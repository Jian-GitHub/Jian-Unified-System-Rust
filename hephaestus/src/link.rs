//! 通往 Apollo 的链路：SSO 会话（换码、内省、登出）与 Google Sheets 代理，全部走 Apollo 的内部接口
//! （`jus_contracts::internal`）。本 crate 因此不依赖 `apollo`。
//!
//! - [`ApolloLink::InProcess`]：单体里由组合根注入 Apollo 的内部路由表，在进程内调用同一套路由，
//!   不经网络、没有缓存，行为与拆分前相同（每个请求都内省，登出与吊销立即生效）。
//! - [`ApolloLink::Http`]：独立服务 `hephaestus` 经集群内的 `apollo-internal:8081` 调用。每个请求有时限
//!   （SSO 3 秒，Sheets 20 秒，Google 在后面），同时在途的请求有上限，不跟随重定向，不走代理；
//!   错误里没有地址与令牌。
//!
//! 故障隔离（只在 Http 时）：内省成功的会话按令牌的 SHA-256 缓存在内存里（从不存原始令牌）。
//!
//! | 距上次成功内省 | Apollo 正常 | Apollo 不可达或 5xx |
//! |---|---|---|
//! | < 60 秒 | 直接用缓存 | 直接用缓存 |
//! | 60 秒 – 15 分钟 | 重新内省 | 读（GET/HEAD）用缓存；写 503 |
//! | > 15 分钟 | 重新内省 | 503 |
//!
//! Apollo 明确回答「无效」（401 credentials、403 forbidden）时立即逐出，回 401/403。所以吊销的生效延迟：
//! 平时不超过 60 秒；Apollo 停机期间写操作不超过 60 秒，读操作不超过 15 分钟，且只限停机前已验证过的会话。
//! 登出先逐出，再请 Apollo 吊销。会话本身的到期时间照常生效。

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use hephaestus_core::Error;
use hermes::http::AppError;
use jus_contracts::internal::{self as wire, SheetsReply, SheetsRequest, SsoExchange, SsoSession, SsoToken};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tower::ServiceExt;

use crate::HError;

/// SSO 调用的时限（计划：3 秒）。
const SSO_TIMEOUT: Duration = Duration::from_secs(3);
/// Sheets 的时限：Apollo 还要向 Google 换令牌、读表格（各 8 秒为限）。
const SHEETS_TIMEOUT: Duration = Duration::from_secs(20);
/// 同时在途的请求上限；排不上队的请求在各自的时限内等待，超时按不可达处理。
const IN_FLIGHT: usize = 32;
/// 回应体上限：Sheets 最多 10000 行 × 100 列的文本（更大的范围 Hephaestus 本来也拒绝）。
const MAX_REPLY: usize = 64 << 20;

/// Sheets 的一次操作。
pub enum SheetsAction<'a> {
    Status,
    Start,
    Finish { state: &'a str, code: &'a str },
    Read { spreadsheet: &'a str, range: &'a str },
    Tabs { spreadsheet: &'a str },
    Disconnect,
}

/// 会话缓存的策略；默认值即上面表格里的 60 秒、15 分钟与 10000 条。
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub fresh: Duration,
    pub stale_reads: Duration,
    pub capacity: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            fresh: Duration::from_secs(60),
            stale_reads: Duration::from_secs(15 * 60),
            capacity: 10_000,
        }
    }
}

pub enum ApolloLink {
    /// Apollo 的内部路由表（`Apollo::internal_router()`），在进程内调用。
    InProcess(Router),
    Http(Remote),
}

pub struct Remote {
    http: reqwest::Client,
    base: String,
    permits: Semaphore,
    sessions: Sessions,
}

impl ApolloLink {
    /// 经 Apollo 的内部端口，例如 `http://apollo-internal.jus.svc:8081`。
    pub fn http(base_url: &str, policy: Policy) -> anyhow::Result<Self> {
        let base = base_url.trim_end_matches('/').to_owned();
        if !(base.starts_with("http://") || base.starts_with("https://")) {
            anyhow::bail!("[apollo] internal_url must be an http(s) URL, got {base:?}");
        }
        let http = reqwest::Client::builder()
            .connect_timeout(SSO_TIMEOUT)
            // 令牌只发给配置的这一个地址：不跟随重定向，不经环境变量里的代理。
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            // 空闲连接 5 秒就关：Service 换了后端（切流量、改 selector）后不再黏在旧 Pod 上。
            // 网格里由 sidecar 按请求负载均衡，这里只防没有 sidecar 时的 keep-alive 黏连。
            .pool_idle_timeout(std::time::Duration::from_secs(5))
            .build()?;
        Ok(Self::Http(Remote {
            http,
            base,
            permits: Semaphore::new(IN_FLIGHT),
            sessions: Sessions::new(policy),
        }))
    }

    /// 授权码换会话。Http 时顺手放进缓存，回调之后的第一个请求不必再内省。
    pub async fn exchange(&self, req: &SsoExchange) -> Result<SsoSession, AppError> {
        let session: SsoSession = self.call(wire::SSO_EXCHANGE_ROUTE, SSO_TIMEOUT, req).await?;
        if let Self::Http(r) = self {
            r.sessions.put(&session.token, session.clone());
        }
        Ok(session)
    }

    /// 一个请求的会话。`write` 是不安全方法（Apollo 不可达时只有读能用缓存）。
    pub async fn session(&self, client: &str, token: &str, write: bool) -> Result<SsoSession, HError> {
        let req = SsoToken {
            client: client.into(),
            token: token.into(),
        };
        match self {
            Self::InProcess(_) => Ok(self.call(wire::SSO_INTROSPECT_ROUTE, SSO_TIMEOUT, &req).await?),
            Self::Http(r) => {
                r.sessions
                    .check(token, write, async || {
                        self.call(wire::SSO_INTROSPECT_ROUTE, SSO_TIMEOUT, &req).await
                    })
                    .await
            }
        }
    }

    /// 登出：先从缓存逐出，再请 Apollo 结束会话并吊销背后的授权。
    pub async fn revoke(&self, client: &str, token: &str) -> Result<(), AppError> {
        if let Self::Http(r) = self {
            r.sessions.evict(token);
        }
        let req = SsoToken {
            client: client.into(),
            token: token.into(),
        };
        let _: serde_json::Value = self.call(wire::SSO_REVOKE_ROUTE, SSO_TIMEOUT, &req).await?;
        Ok(())
    }

    /// 经 Apollo 操作 Google Sheets；账户由会话令牌决定。
    pub async fn sheets(&self, client: &str, token: &str, action: SheetsAction<'_>) -> Result<SheetsReply, AppError> {
        let mut req = SheetsRequest {
            client: client.into(),
            token: token.into(),
            ..SheetsRequest::default()
        };
        let name = match action {
            SheetsAction::Status => "status",
            SheetsAction::Start => "start",
            SheetsAction::Finish { state, code } => {
                (req.state, req.code) = (state.into(), code.into());
                "finish"
            }
            SheetsAction::Read { spreadsheet, range } => {
                (req.spreadsheet, req.range) = (spreadsheet.into(), range.into());
                "read"
            }
            SheetsAction::Tabs { spreadsheet } => {
                req.spreadsheet = spreadsheet.into();
                "tabs"
            }
            SheetsAction::Disconnect => "disconnect",
        };
        self.call(&wire::sheets_path(name), SHEETS_TIMEOUT, &req).await
    }

    /// Apollo 的内部接口是否可达：用空令牌内省，任何带错误码的回答都说明可达。只用于就绪报告。
    pub async fn ping(&self) -> bool {
        let req = SsoToken {
            client: String::new(),
            token: String::new(),
        };
        let res: Result<serde_json::Value, _> = self
            .call(wire::SSO_INTROSPECT_ROUTE, Duration::from_secs(1), &req)
            .await;
        !matches!(res, Err(AppError::Unavailable(_)))
    }

    async fn call<Q: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        limit: Duration,
        req: &Q,
    ) -> Result<R, AppError> {
        let body = serde_json::to_vec(req).map_err(AppError::unavailable)?;
        let (status, bytes) = match self {
            Self::InProcess(router) => {
                let request = Request::post(path)
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .map_err(AppError::unavailable)?;
                let res = router.clone().oneshot(request).await.map_err(AppError::unavailable)?;
                let status = res.status();
                let bytes = axum::body::to_bytes(res.into_body(), MAX_REPLY)
                    .await
                    .map_err(AppError::unavailable)?;
                (status, bytes.to_vec())
            }
            Self::Http(r) => tokio::time::timeout(limit, r.post(path, body))
                .await
                .map_err(|_| AppError::unavailable("apollo: timed out"))??,
        };
        decode(status, &bytes)
    }
}

impl Remote {
    async fn post(&self, path: &str, body: Vec<u8>) -> Result<(StatusCode, Vec<u8>), AppError> {
        let _permit = self.permits.acquire().await.map_err(AppError::unavailable)?;
        let fail = |e: reqwest::Error| AppError::unavailable(format!("apollo: {}", e.without_url()));
        let mut res = self
            .http
            .post(format!("{}{path}", self.base))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(fail)?;
        let status = StatusCode::from_u16(res.status().as_u16()).map_err(AppError::unavailable)?;
        let mut bytes = Vec::new();
        while let Some(chunk) = res.chunk().await.map_err(fail)? {
            if bytes.len() + chunk.len() > MAX_REPLY {
                return Err(AppError::unavailable("apollo: reply is too large"));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok((status, bytes))
    }
}

/// 只信带稳定错误码的失败；没有错误码的 4xx/5xx（网关、Envoy、地址配错）一律当作暂时故障。
fn decode<R: DeserializeOwned>(status: StatusCode, bytes: &[u8]) -> Result<R, AppError> {
    if status.is_success() {
        return serde_json::from_slice(bytes).map_err(|_| AppError::unavailable("apollo: malformed reply"));
    }
    let code = serde_json::from_slice::<wire::Failure>(bytes).map(|f| f.error);
    Err(match code.as_deref() {
        Ok(wire::CREDENTIALS) => AppError::Credentials,
        Ok(wire::FORBIDDEN) => AppError::Forbidden,
        Ok(wire::INVALID) => AppError::Invalid,
        Ok(wire::NOT_FOUND) => AppError::NotFound,
        Ok(wire::CONFLICT) => AppError::Conflict,
        _ => AppError::unavailable(format!("apollo: HTTP {}", status.as_u16())),
    })
}

// ───────────────────────────── 会话缓存 ─────────────────────────────

#[derive(Clone)]
struct Entry {
    session: SsoSession,
    /// 会话的到期时间（Unix 秒）；到期即失效，与 Apollo 无关。
    expires: i64,
    /// 上次 Apollo 确认它有效的时刻。
    checked: Instant,
}

struct Sessions {
    policy: Policy,
    map: Mutex<HashMap<[u8; 32], Entry>>,
}

fn key(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn unix_now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

impl Sessions {
    fn new(policy: Policy) -> Self {
        Self {
            policy,
            map: Mutex::default(),
        }
    }

    fn get(&self, token: &str) -> Option<Entry> {
        let mut map = self.map.lock().expect("not poisoned");
        let k = key(token);
        let entry = map.get(&k)?.clone();
        if entry.expires <= unix_now() {
            map.remove(&k);
            return None;
        }
        Some(entry)
    }

    fn put(&self, token: &str, mut session: SsoSession) {
        session.token.clear();
        let Ok(expires) =
            time::OffsetDateTime::parse(&session.expires_at, &time::format_description::well_known::Rfc3339)
        else {
            return;
        };
        let entry = Entry {
            session,
            expires: expires.unix_timestamp(),
            checked: Instant::now(),
        };
        let mut map = self.map.lock().expect("not poisoned");
        let k = key(token);
        if map.len() >= self.policy.capacity && !map.contains_key(&k) {
            let now = unix_now();
            map.retain(|_, e| e.expires > now && e.checked.elapsed() < self.policy.stale_reads);
            if map.len() >= self.policy.capacity
                && let Some(oldest) = map.iter().min_by_key(|(_, e)| e.checked).map(|(k, _)| *k)
            {
                map.remove(&oldest);
            }
        }
        map.insert(k, entry);
    }

    fn evict(&self, token: &str) {
        self.map.lock().expect("not poisoned").remove(&key(token));
    }

    /// 按策略决定：用缓存、重新内省、还是在 Apollo 不可达时退回缓存（只限读）。
    async fn check(
        &self,
        token: &str,
        write: bool,
        introspect: impl AsyncFnOnce() -> Result<SsoSession, AppError>,
    ) -> Result<SsoSession, HError> {
        let cached = self.get(token);
        if let Some(e) = &cached
            && e.checked.elapsed() < self.policy.fresh
        {
            return Ok(e.session.clone());
        }
        let e = match introspect().await {
            Ok(session) => {
                self.put(token, session.clone());
                return Ok(session);
            }
            Err(e @ (AppError::Credentials | AppError::Forbidden)) => {
                self.evict(token);
                return Err(e.into());
            }
            Err(e) => e,
        };
        let Some(entry) = cached else {
            return Err(e.into());
        };
        if write {
            metrics::counter!("hephaestus_session_fallback_total", "outcome" => "refused").increment(1);
            tracing::warn!(error = ?e, "apollo is unreachable: refusing a write with an unconfirmed session");
            return Err(HError(Error::new(
                "UNAVAILABLE",
                "Sign-in cannot be confirmed right now, so changes are paused. Please retry in a minute.",
            )));
        }
        if entry.checked.elapsed() >= self.policy.stale_reads {
            return Err(e.into());
        }
        metrics::counter!("hephaestus_session_fallback_total", "outcome" => "served").increment(1);
        tracing::warn!(error = ?e, "apollo is unreachable: serving a read from the session cache");
        Ok(entry.session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(expires_in: i64) -> SsoSession {
        let at = time::OffsetDateTime::now_utc() + time::Duration::seconds(expires_in);
        SsoSession {
            token: "raw".into(),
            account: 7,
            display_name: "Ada".into(),
            given_name: "Ada".into(),
            middle_name: String::new(),
            family_name: String::new(),
            csrf_token: "c".repeat(43),
            expires_at: at.format(&time::format_description::well_known::Rfc3339).unwrap(),
            scope: 4,
        }
    }

    fn sessions(capacity: usize) -> Sessions {
        Sessions::new(Policy {
            fresh: Duration::from_millis(150),
            stale_reads: Duration::from_millis(500),
            capacity,
        })
    }

    async fn down() -> Result<SsoSession, AppError> {
        Err(AppError::unavailable("apollo: connection refused"))
    }

    /// 60 秒内不问 Apollo；之后 Apollo 不可达时读用缓存、写 503；超过 15 分钟读也 503；
    /// Apollo 明说无效时立即逐出，之后不可达也不会把它救回来。
    #[tokio::test]
    async fn fresh_then_stale_reads_then_refusal() {
        let s = sessions(10);
        let ok = s.check("t1", false, async || Ok(session(3600))).await.unwrap();
        assert_eq!(ok.account, 7);
        let fresh = s
            .check("t1", true, async || -> Result<SsoSession, AppError> {
                panic!("fresh entries are not revalidated")
            })
            .await;
        assert!(fresh.is_ok());

        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(s.check("t1", false, down).await.unwrap().csrf_token, "c".repeat(43));
        let refused = s.check("t1", true, down).await.unwrap_err();
        assert_eq!(refused.0.code, "UNAVAILABLE");
        assert!(refused.0.message.contains("changes are paused"));

        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(s.check("t1", false, down).await.is_err(), "超过可读期限");

        // Apollo 回来：重新确认；随后明说已吊销：逐出。
        assert!(s.check("t1", true, async || Ok(session(3600))).await.is_ok());
        tokio::time::sleep(Duration::from_millis(200)).await;
        let revoked = s
            .check("t1", false, async || Err(AppError::Credentials))
            .await
            .unwrap_err();
        assert_eq!(revoked.0.code, "UNAUTHENTICATED");
        assert!(s.get("t1").is_none());
        assert!(s.check("t1", false, down).await.is_err(), "逐出后不会被缓存救回");
        let forbidden = s
            .check("t1", false, async || Err(AppError::Forbidden))
            .await
            .unwrap_err();
        assert_eq!(forbidden.0.code, "FORBIDDEN");
    }

    /// 键是令牌的 SHA-256，存的会话里没有令牌；到期的会话不算；容量有界。
    #[test]
    fn keyed_by_hash_expiring_and_bounded() {
        let s = sessions(3);
        s.put("secret-token", session(3600));
        {
            let map = s.map.lock().unwrap();
            let digest: [u8; 32] = Sha256::digest(b"secret-token").into();
            assert!(map.contains_key(&digest));
            assert!(map.values().all(|e| e.session.token.is_empty()), "缓存里没有令牌");
        }
        s.put("old", session(-1));
        assert!(s.get("old").is_none(), "过期的会话不用");
        for t in ["a", "b", "c", "d"] {
            s.put(t, session(3600));
        }
        assert!(s.map.lock().unwrap().len() <= 3);
        assert!(s.get("d").is_some(), "最新的留下");
        s.evict("d");
        assert!(s.get("d").is_none());
    }

    /// 只信带错误码的失败：网关或 Envoy 的 401/403/404 当作暂时故障，不当成「令牌无效」。
    #[test]
    fn only_coded_failures_are_trusted() {
        let coded = |code: &str| format!(r#"{{"code":401,"message":"x","error":"{code}"}}"#).into_bytes();
        let decoded = |status: u16, body: &[u8]| {
            decode::<serde_json::Value>(StatusCode::from_u16(status).unwrap(), body).unwrap_err()
        };
        assert!(matches!(decoded(401, &coded(wire::CREDENTIALS)), AppError::Credentials));
        assert!(matches!(decoded(403, &coded(wire::FORBIDDEN)), AppError::Forbidden));
        assert!(matches!(decoded(400, &coded(wire::INVALID)), AppError::Invalid));
        assert!(matches!(decoded(404, &coded(wire::NOT_FOUND)), AppError::NotFound));
        assert!(matches!(decoded(409, &coded(wire::CONFLICT)), AppError::Conflict));
        assert!(matches!(
            decoded(503, &coded(wire::UNAVAILABLE)),
            AppError::Unavailable(_)
        ));
        assert!(matches!(decoded(401, b"RBAC: access denied"), AppError::Unavailable(_)));
        assert!(matches!(decoded(404, b""), AppError::Unavailable(_)));
        assert!(matches!(
            decode::<SsoSession>(StatusCode::OK, b"{}").unwrap_err(),
            AppError::Unavailable(_)
        ));
    }
}

/// 端到端：真实的 Apollo（内部路由挂在真实的 TCP 端口上）+ 经 HTTP 链路的 Hephaestus。需要 `JUS_TEST_DATABASE_URL`。
#[cfg(test)]
mod e2e {
    use super::*;
    use crate::flow::{Reply, World, login, send};
    use axum::http::header;
    use serde_json::{Value, json};
    use std::net::SocketAddr;

    /// Apollo 的内部端口：可以停下再在同一地址上重新开。
    struct Internal {
        router: Router,
        addr: SocketAddr,
        stop: Option<(tokio::sync::oneshot::Sender<()>, tokio::task::JoinHandle<()>)>,
    }

    impl Internal {
        async fn start(router: Router) -> Self {
            let mut s = Self {
                router,
                addr: "127.0.0.1:0".parse().unwrap(),
                stop: None,
            };
            s.up().await;
            s
        }

        async fn up(&mut self) {
            let listener = tokio::net::TcpListener::bind(self.addr).await.unwrap();
            self.addr = listener.local_addr().unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            let app = self.router.clone();
            let task = tokio::spawn(async move {
                let shutdown = async move {
                    let _ = rx.await;
                };
                axum::serve(listener, app)
                    .with_graceful_shutdown(shutdown)
                    .await
                    .unwrap();
            });
            self.stop = Some((tx, task));
        }

        /// 停下并等到连接全部关闭：之后的请求连接被拒。
        async fn down(&mut self) {
            if let Some((tx, task)) = self.stop.take() {
                let _ = tx.send(());
                task.await.unwrap();
            }
        }

        fn url(&self) -> String {
            format!("http://{}", self.addr)
        }
    }

    fn req(method: &str, path: &str, cookie: &str, csrf: &str) -> axum::http::request::Builder {
        axum::http::Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, cookie)
            .header("x-csrf-token", csrf)
    }

    async fn get(app: &Router, path: &str, cookie: &str) -> Reply {
        send(app, req("GET", path, cookie, "").body(Body::empty()).unwrap()).await
    }

    async fn post(app: &Router, path: &str, cookie: &str, csrf: &str, body: Value) -> Reply {
        let r = req("POST", path, cookie, csrf).header("content-type", "application/json");
        send(app, r.body(Body::from(body.to_string())).unwrap()).await
    }

    fn token_of(cookie: &str) -> &str {
        cookie.split_once('=').unwrap().1
    }

    /// 经内部接口的完整登录（换码）、带 CSRF 的写、登出即吊销；单体签发的旧 Cookie 换到 HTTP 链路照常可用；
    /// 内部路径不在任何对外路由上。
    #[tokio::test]
    async fn sso_over_the_internal_api() {
        let Some(w) = World::new().await else { return };
        let mut internal = Internal::start(w.apollo.internal_router()).await;
        let remote = w.app_with(ApolloLink::http(&internal.url(), Policy::default()).unwrap());

        // 旧 Cookie（进程内链路签发）在 HTTP 链路上照常可用：Cookie 与协议都没变。
        let me = get(&remote, "/api/v1/session", &w.cookie).await;
        assert_eq!(me.status, StatusCode::OK, "{}", me.json);
        assert_eq!(me.json["csrf_token"], w.csrf.as_str());

        // 新登录：授权码经内部接口换会话。
        let (cookie, csrf) = login(&remote, &w.token).await;
        let made = post(&remote, "/api/v2/clients", &cookie, &csrf, json!({"name": "Remote"})).await;
        assert_eq!(made.status, StatusCode::OK, "{}", made.json);
        let no_csrf = post(&remote, "/api/v2/clients", &cookie, "", json!({"name": "x"})).await;
        assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);
        // 反过来，HTTP 链路签发的会话在单体里也可用（回滚不掉线）。
        assert_eq!(get(&w.app, "/api/v1/session", &cookie).await.status, StatusCode::OK);

        // 内部路径不在对外路由上（Apollo 与 Hephaestus 都没有）。
        for app in [&remote, &w.app] {
            let probe = axum::http::Request::post(wire::SSO_INTROSPECT_ROUTE)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"client": "hephaestus", "token": token_of(&cookie)}).to_string(),
                ))
                .unwrap();
            assert_eq!(send(app, probe).await.status, StatusCode::NOT_FOUND);
        }
        assert!(
            ApolloLink::http(&internal.url(), Policy::default())
                .unwrap()
                .ping()
                .await
        );

        // 登出：Apollo 里的会话结束，两条链路上都立即无效。
        let out = send(
            &remote,
            req("DELETE", "/api/v1/session", &cookie, &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(out.status, StatusCode::OK, "{}", out.json);
        assert_eq!(
            get(&remote, "/api/v1/session", &cookie).await.status,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            get(&w.app, "/api/v1/session", &cookie).await.status,
            StatusCode::UNAUTHORIZED
        );
        internal.down().await;
    }

    /// Apollo 停机：60 秒（这里 1 秒）内照常；之后读用缓存、写 503；超过可读期限读也 503；Apollo 回来即恢复；
    /// Apollo 明说已吊销立即 401，且之后停机也不会被缓存救回。
    #[tokio::test]
    async fn apollo_outage_is_isolated() {
        let Some(w) = World::new().await else { return };
        let mut internal = Internal::start(w.apollo.internal_router()).await;
        let policy = Policy {
            fresh: Duration::from_secs(1),
            stale_reads: Duration::from_secs(3),
            capacity: 100,
        };
        let remote = w.app_with(ApolloLink::http(&internal.url(), policy).unwrap());
        let (cookie, csrf) = login(&remote, &w.token).await;
        let checked = Instant::now();

        internal.down().await;
        assert!(!ApolloLink::http(&internal.url(), policy).unwrap().ping().await);
        assert_eq!(get(&remote, "/api/v2/book", &cookie).await.status, StatusCode::OK);
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert_eq!(
            get(&remote, "/api/v2/book", &cookie).await.status,
            StatusCode::OK,
            "读用缓存"
        );
        let write = post(&remote, "/api/v2/clients", &cookie, &csrf, json!({"name": "x"})).await;
        assert_eq!(write.status, StatusCode::SERVICE_UNAVAILABLE, "{}", write.json);
        assert!(write.json["message"].as_str().unwrap().contains("changes are paused"));
        tokio::time::sleep(Duration::from_secs(3).saturating_sub(checked.elapsed()) + Duration::from_millis(200)).await;
        assert_eq!(
            get(&remote, "/api/v2/book", &cookie).await.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "超过可读期限"
        );

        internal.up().await;
        assert_eq!(get(&remote, "/api/v2/book", &cookie).await.status, StatusCode::OK);
        let write = post(&remote, "/api/v2/clients", &cookie, &csrf, json!({"name": "y"})).await;
        assert_eq!(write.status, StatusCode::OK, "{}", write.json);

        // 在 Apollo 里吊销（不经这个 Hephaestus）：缓存期满后的第一次检查即 401。
        apollo::sso::revoke(&w.apollo, "hephaestus", token_of(&cookie))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert_eq!(
            get(&remote, "/api/v2/book", &cookie).await.status,
            StatusCode::UNAUTHORIZED
        );
        internal.down().await;
        assert_eq!(
            get(&remote, "/api/v2/book", &cookie).await.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "已逐出：停机时不会被缓存救回"
        );
    }

    /// Sheets 经内部接口：状态、未绑定 Google 的 409、连接（假的 Google 换令牌与 userinfo）、读表格的输入错误、断开；
    /// 账户取自会话令牌，无效令牌是 401。
    #[tokio::test]
    async fn sheets_over_the_internal_api() {
        let subject = format!("g-{}", &crate::random_hex()[..16]);
        let sub = subject.clone();
        let google = Router::new()
            .route(
                "/token",
                axum::routing::post(|| async {
                    axum::Json(json!({"access_token": "a", "refresh_token": "r",
                        "scope": "openid https://www.googleapis.com/auth/spreadsheets.readonly"}))
                }),
            )
            .route(
                "/userinfo",
                axum::routing::get(move || async move { axum::Json(json!({ "sub": sub })) }),
            );
        let fake = Internal::start(google).await;
        let base = fake.url();
        let Some(w) = World::with(|ac| {
            ac.sheets = Some(apollo::oauth::ProviderConfig {
                client_id: "c".into(),
                client_secret: "s".into(),
                redirect_url: "https://h.test/api/v1/google/callback".into(),
                auth_url: None,
                token_url: Some(format!("{base}/token")),
                userinfo_url: Some(format!("{base}/userinfo")),
            });
        })
        .await
        else {
            return;
        };
        let internal = Internal::start(w.apollo.internal_router()).await;
        let remote = w.app_with(ApolloLink::http(&internal.url(), Policy::default()).unwrap());
        let (cookie, csrf) = login(&remote, &w.token).await;

        let status = get(&remote, "/api/v1/google/status", &cookie).await;
        assert_eq!(status.json, json!({"url": "", "bound": false, "connected": false}));
        let unbound = post(&remote, "/api/v1/google/connect", &cookie, &csrf, json!({})).await;
        assert_eq!(unbound.status, StatusCode::CONFLICT, "{}", unbound.json);

        let owner: i64 = get(&remote, "/api/v1/session", &cookie).await.json["owner_id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        sqlx::query("INSERT INTO apollo.identity (account_id, provider, subject) VALUES ($1, 'google', $2)")
            .bind(owner)
            .bind(&subject)
            .execute(&w.db)
            .await
            .unwrap();
        let start = post(&remote, "/api/v1/google/connect", &cookie, &csrf, json!({})).await;
        assert_eq!(start.status, StatusCode::OK, "{}", start.json);
        let url = url::Url::parse(start.json["url"].as_str().unwrap()).unwrap();
        let state = url.query_pairs().find(|(k, _)| k == "state").unwrap().1.into_owned();
        let google_cookie = start.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        let back = get(
            &remote,
            &format!("/api/v1/google/callback?state={state}&code=xyz"),
            &format!("{cookie}; {google_cookie}"),
        )
        .await;
        assert_eq!(
            back.headers[header::LOCATION],
            "https://h.test/settings?google=connected"
        );
        let status = get(&remote, "/api/v1/google/status", &cookie).await;
        assert_eq!(
            (status.json["bound"].clone(), status.json["connected"].clone()),
            (json!(true), json!(true))
        );

        let bad = post(
            &remote,
            "/api/v2/sheets/peek",
            &cookie,
            &csrf,
            json!({"spreadsheet": "short"}),
        )
        .await;
        assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", bad.json);
        assert_eq!(bad.json["message"], "check the spreadsheet link and the tab name");

        let off = post(&remote, "/api/v1/google/disconnect", &cookie, &csrf, json!({})).await;
        assert_eq!(off.json["connected"], false);

        // 直接打内部接口：无效令牌 401（credentials），未知操作 404（not_found）。
        let link = ApolloLink::http(&internal.url(), Policy::default()).unwrap();
        let denied = link.sheets("hephaestus", &"x".repeat(43), SheetsAction::Status).await;
        assert!(matches!(denied, Err(AppError::Credentials)));
        let unknown: Result<Value, _> = link.call(&wire::sheets_path("bogus"), SSO_TIMEOUT, &json!({})).await;
        assert!(matches!(unknown, Err(AppError::NotFound)));
    }
}
