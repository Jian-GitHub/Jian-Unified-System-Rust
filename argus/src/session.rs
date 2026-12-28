//! 登录：经 Apollo SSO（授权码 + PKCE）换来会话，之后每个请求向 Apollo 的内部接口内省。
//!
//! 任何 Apollo 账户都能进来，看到的只有自己的东西；第一次来的是空的。每个接口都拿 [`Me::owner`] 去限定范围。
//!
//! Apollo 出事时恰恰最需要这个面板，所以内省成功的会话在内存里留着（只留令牌的 SHA-256）：
//! 60 秒内直接用；之后重新内省；Apollo 不可达时，读再宽限到 1 小时，写不宽限。
//! Apollo 明确说无效就立即失效。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{FromRequestParts, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{delete, get};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hermes::http::{AppError, AppResult, ClientIp, activity, same};
use hmac::{Hmac, Mac};
use jus_contracts::internal::{self as wire, SsoExchange, SsoSession, SsoToken};
use jus_kernel::AccountId;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{Argus, now, phone, random_hex};

const FRESH: Duration = Duration::from_secs(60);
const STALE_READS: Duration = Duration::from_secs(3600);
const COOKIE: &str = "argus_session";
const STATE_COOKIE: &str = "argus_sso";

pub fn routes() -> Router<Arc<Argus>> {
    Router::new()
        .route("/api/v1/auth/start", activity("argus.login.start", get(start)))
        .route("/api/v1/auth/callback", activity("argus.login.finish", get(callback)))
        .route(
            "/api/v1/session",
            activity("argus.session.read", get(session)).merge(activity("argus.logout", delete(logout))),
        )
}

// ───────────────────────────── 通往 Apollo ─────────────────────────────

pub struct ApolloLink {
    http: reqwest::Client,
    base: String,
    sessions: Mutex<HashMap<[u8; 32], (SsoSession, Instant)>>,
    attempts: Mutex<HashMap<std::net::IpAddr, (u32, Instant)>>,
}

impl ApolloLink {
    pub fn new(base: &str) -> anyhow::Result<Self> {
        if !base.starts_with("http://") && !base.starts_with("https://") {
            anyhow::bail!("[apollo] internal_url must be an http(s) URL");
        }
        Ok(Self {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(3))
                // 令牌只发给配置的这一个地址；空闲连接很快关掉，切换后端后不黏在旧 Pod 上。
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .pool_idle_timeout(Duration::from_secs(5))
                .build()?,
            base: base.trim_end_matches('/').to_owned(),
            sessions: Mutex::default(),
            attempts: Mutex::default(),
        })
    }

    pub(crate) async fn call<R: DeserializeOwned>(&self, path: &str, body: &impl Serialize) -> AppResult<R> {
        let fail = |e: reqwest::Error| AppError::unavailable(format!("apollo: {}", e.without_url()));
        let res = self
            .http
            .post(format!("{}{path}", self.base))
            .json(body)
            .send()
            .await
            .map_err(fail)?;
        let status = res.status();
        let bytes = res.bytes().await.map_err(fail)?;
        if status.is_success() {
            return serde_json::from_slice(&bytes).map_err(|_| AppError::unavailable("apollo: malformed reply"));
        }
        // 只信带稳定错误码的拒绝；没有错误码的 4xx/5xx（网关、地址配错）都是暂时故障，不是“令牌无效”。
        let code = serde_json::from_slice::<wire::Failure>(&bytes).map(|f| f.error);
        Err(match code.as_deref() {
            Ok(wire::CREDENTIALS) => AppError::Credentials,
            Ok(wire::FORBIDDEN) => AppError::Forbidden,
            _ => AppError::unavailable(format!("apollo: HTTP {}", status.as_u16())),
        })
    }

    async fn introspect(&self, client: &str, token: &str, write: bool) -> AppResult<SsoSession> {
        let key: [u8; 32] = Sha256::digest(token).into();
        let known = self.sessions.lock().expect("not poisoned").get(&key).cloned();
        let known = known.filter(|(s, _)| seconds_left(s) > 0);
        if let Some((s, checked)) = &known
            && checked.elapsed() < FRESH
        {
            return Ok(s.clone());
        }
        let req = SsoToken {
            client: client.into(),
            token: token.into(),
        };
        match self.call::<SsoSession>(wire::SSO_INTROSPECT_ROUTE, &req).await {
            Ok(s) => {
                self.remember(key, s.clone());
                Ok(s)
            }
            Err(e @ AppError::Unavailable(_)) => match known {
                Some((s, checked)) if !write && checked.elapsed() < STALE_READS => Ok(s),
                _ => Err(e),
            },
            Err(e) => {
                self.sessions.lock().expect("not poisoned").remove(&key);
                Err(e)
            }
        }
    }

    fn remember(&self, key: [u8; 32], mut s: SsoSession) {
        s.token.clear();
        let mut map = self.sessions.lock().expect("not poisoned");
        map.retain(|_, (s, checked)| checked.elapsed() < STALE_READS && seconds_left(s) > 0);
        map.insert(key, (s, Instant::now()));
    }

    /// 登录入口每个 IP 每分钟最多 10 次。
    pub(crate) fn allow(&self, ip: ClientIp) -> bool {
        let Some(ip) = ip.0 else { return true };
        let mut map = self.attempts.lock().expect("not poisoned");
        map.retain(|_, (_, since)| since.elapsed() < Duration::from_secs(60));
        if map.len() > 10_000 {
            return false;
        }
        let e = map.entry(ip).or_insert((0, Instant::now()));
        e.0 += 1;
        e.0 <= 10
    }
}

fn seconds_left(s: &SsoSession) -> i64 {
    time::OffsetDateTime::parse(&s.expires_at, &time::format_description::well_known::Rfc3339)
        .map_or(0, |t| t.unix_timestamp() - now())
}

// ───────────────────────────── 请求的身份 ─────────────────────────────

/// 已登录的这个人。写请求同时验过 CSRF。
pub struct Me {
    /// 他的 Apollo 账户 id：只能碰 `owner_id` 等于它的东西。
    pub owner: i64,
    how: How,
}

enum How {
    /// 网页：Apollo 的会话与它的令牌。
    Web(Box<SsoSession>, String),
    /// 手机应用自己的钥匙（`phone.rs`），与它有没有带上改动的那一把。
    Phone(phone::Phone, bool),
}

impl Me {
    /// 手机没带改动钥匙：只能看，也看不到会泄密的部分。
    pub(crate) fn only_looks(&self) -> bool {
        matches!(self.how, How::Phone(_, false))
    }

    /// 从哪台手机来；网页是 None。
    pub(crate) fn phone(&self) -> Option<i64> {
        match &self.how {
            How::Phone(p, _) => Some(p.id),
            How::Web(..) => None,
        }
    }
}

fn owner(view: &SsoSession) -> AppResult<i64> {
    i64::try_from(view.account).map_err(|_| AppError::Credentials)
}

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

impl FromRequestParts<Arc<Argus>> for Me {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, a: &Arc<Argus>) -> AppResult<Self> {
        let write = !matches!(parts.method, Method::GET | Method::HEAD);
        if let Some(p) = phone::bearer(a, &parts.headers)? {
            // 没带改动钥匙的手机只能看：捡到手机的人改不了任何东西
            let edits = p.may_edit(&parts.headers);
            if write && !edits {
                return Err(AppError::Forbidden);
            }
            return Ok(Self {
                owner: p.owner,
                how: How::Phone(p, edits),
            });
        }
        let token = cookie(&parts.headers, COOKIE)
            .filter(|t| !t.is_empty())
            .ok_or(AppError::Credentials)?
            .to_owned();
        let view = a.apollo.introspect(&a.config.client_id, &token, write).await?;
        if write {
            let csrf = parts.headers.get("x-csrf-token").map_or(&[][..], |v| v.as_bytes());
            if csrf.is_empty() || !same(csrf, view.csrf_token.as_bytes()) {
                return Err(AppError::Forbidden);
            }
        }
        let account = AccountId::new(view.account).ok_or(AppError::Credentials)?;
        hermes::http::record_user(account);
        Ok(Self {
            owner: owner(&view)?,
            how: How::Web(Box::new(view), token),
        })
    }
}

/// 所有浏览器接口的公共头与来源检查：带 Origin 的请求只接受面板自己的前端。
pub async fn guard(State(a): State<Arc<Argus>>, req: Request, next: Next) -> Response {
    let origin = req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let mut res = if origin.is_none_or(|o| o == a.config.public_url) {
        next.run(req).await
    } else {
        AppError::Forbidden.into_response()
    };
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    res
}

// ───────────────────────────── 登录与登出 ─────────────────────────────

/// 登录途中记在浏览器里的东西，带签名。
#[derive(Serialize, Deserialize)]
struct Pending {
    state: String,
    verifier: String,
    return_to: String,
    /// 手机应用登录时，它的 challenge；网页登录是空的。
    #[serde(default)]
    app: String,
    expires: i64,
}

impl Argus {
    fn sign(&self, raw: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.config.state_secret.as_bytes()).expect("any key");
        mac.update(raw.as_bytes());
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    }

    fn set_cookie(&self, name: &str, value: &str, path: &str, age: i64) -> HeaderValue {
        let secure = if self.config.public_url.starts_with("https://") {
            "; Secure"
        } else {
            ""
        };
        HeaderValue::from_str(&format!(
            "{name}={value}; Path={path}; Max-Age={age}; HttpOnly; SameSite=Lax{secure}"
        ))
        .expect("cookie is ASCII")
    }

    fn callback_url(&self) -> String {
        format!("{}/api/v1/auth/callback", self.config.public_url)
    }

    /// 拿 Apollo 的授权码换会话；第一次来的人顺便得到默认规则。
    pub(crate) async fn redeem(&self, code: String, verifier: String) -> AppResult<SsoSession> {
        let exchange = SsoExchange {
            client: self.config.client_id.clone(),
            code,
            redirect_uri: self.callback_url(),
            verifier,
        };
        let view = self
            .apollo
            .call::<SsoSession>(wire::SSO_EXCHANGE_ROUTE, &exchange)
            .await?;
        if seconds_left(&view) <= 0 || view.token.is_empty() {
            return Err(AppError::Credentials);
        }
        // 默认规则没给成不该挡住登录：库坏了的时候也要进得来，下次登录会再给
        if let Ok(me) = owner(&view)
            && let Err(e) = self.welcome(me).await
        {
            tracing::warn!(error = %e, "default rules were not created");
        }
        Ok(view)
    }

    /// 手机用自己的钥匙：记下这是谁，会话用不上，当场还回去。
    pub(crate) async fn keep_person(&self, view: SsoSession) -> AppResult<(i64, Value)> {
        let (me, person) = (owner(&view)?, person(&view));
        let req = SsoToken {
            client: self.config.client_id.clone(),
            token: view.token,
        };
        let _ = self.apollo.call::<Value>(wire::SSO_REVOKE_ROUTE, &req).await;
        Ok((me, person))
    }
}

/// 只允许站内路径，防止开放重定向。
fn safe_return(raw: &str) -> &str {
    let ok = raw.starts_with('/')
        && !raw.starts_with("//")
        && !raw.contains(|c: char| c == '\\' || c.is_control())
        && !raw.starts_with("/api/")
        && !raw.starts_with("/auth/");
    if ok { raw } else { "/" }
}

pub(crate) fn too_many() -> Response {
    (StatusCode::TOO_MANY_REQUESTS, [(header::RETRY_AFTER, "60")]).into_response()
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct StartReq {
    return_to: String,
    app: String,
}

async fn start(State(a): State<Arc<Argus>>, ip: ClientIp, Query(q): Query<StartReq>) -> AppResult<Response> {
    if !a.apollo.allow(ip) {
        return Ok(too_many());
    }
    if !q.app.is_empty() && !phone::is_challenge(&q.app) {
        return Err(AppError::Invalid);
    }
    let p = Pending {
        state: random_hex(),
        verifier: random_hex(),
        return_to: safe_return(&q.return_to).to_owned(),
        app: q.app,
        expires: now() + 300,
    };
    let raw = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&p).expect("serialisable"));
    let mut url = url::Url::parse(&a.config.authorize_url).map_err(AppError::unavailable)?;
    url.query_pairs_mut()
        .append_pair("client_id", &a.config.client_id)
        .append_pair("redirect_uri", &a.callback_url())
        .append_pair("state", &p.state)
        .append_pair("code_challenge", &URL_SAFE_NO_PAD.encode(Sha256::digest(&p.verifier)))
        .append_pair("code_challenge_method", "S256");
    let signed = format!("{raw}.{}", a.sign(&raw));
    let mut res = Redirect::to(url.as_str()).into_response();
    res.headers_mut().append(
        header::SET_COOKIE,
        a.set_cookie(STATE_COOKIE, &signed, "/api/v1/auth", 300),
    );
    Ok(res)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CallbackReq {
    code: String,
    state: String,
    error: String,
}

async fn callback(
    State(a): State<Arc<Argus>>,
    ip: ClientIp,
    headers: HeaderMap,
    Query(q): Query<CallbackReq>,
) -> Response {
    if !a.apollo.allow(ip) {
        return too_many();
    }
    let go = |path: &str, session: Option<HeaderValue>| {
        let mut res = Redirect::to(path).into_response();
        let clear = a.set_cookie(STATE_COOKIE, "", "/api/v1/auth", 0);
        for c in [Some(clear), session].into_iter().flatten() {
            res.headers_mut().append(header::SET_COOKIE, c);
        }
        res
    };
    let site = |path: &str| format!("{}{path}", a.config.public_url);
    let pending = cookie(&headers, STATE_COOKIE)
        .and_then(|c| c.split_once('.'))
        .filter(|(raw, sig)| same(sig.as_bytes(), a.sign(raw).as_bytes()))
        .and_then(|(raw, _)| URL_SAFE_NO_PAD.decode(raw).ok())
        .and_then(|b| serde_json::from_slice::<Pending>(&b).ok())
        .filter(|p| p.expires > now() && same(p.state.as_bytes(), q.state.as_bytes()));
    let Some(p) = pending else {
        return go(&site("/auth/error?reason=invalid_callback"), None);
    };
    let fail = |reason: &str| match p.app.is_empty() {
        true => go(&site(&format!("/auth/error?reason={reason}")), None),
        false => go(&format!("{}?error={reason}", phone::BACK), None),
    };
    if !q.error.is_empty() || q.code.is_empty() {
        return fail("denied");
    }
    let view = match a.redeem(q.code, p.verifier.clone()).await {
        Ok(v) => v,
        Err(AppError::Forbidden) => return fail("denied"),
        Err(AppError::Credentials) => return fail("invalid_callback"),
        Err(_) => return fail("unavailable"),
    };
    if !p.app.is_empty() {
        let Ok((me, person)) = a.keep_person(view).await else {
            return fail("invalid_callback");
        };
        let code = a.codes.issue(me, person, p.app);
        return go(&format!("{}?code={code}", phone::BACK), None);
    }
    let left = seconds_left(&view);
    let session = a.set_cookie(COOKIE, &view.token, "/", left);
    go(&site(safe_return(&p.return_to)), Some(session))
}

fn person(v: &SsoSession) -> Value {
    json!({ "display_name": v.display_name,
            "name": { "given": v.given_name, "middle": v.middle_name, "family": v.family_name } })
}

async fn session(State(a): State<Arc<Argus>>, me: Me) -> hermes::http::Data<Value> {
    let (person, csrf) = match &me.how {
        How::Web(v, _) => (person(v), Some(&v.csrf_token)),
        How::Phone(p, _) => (p.person.clone(), None),
    };
    hermes::http::Data(json!({
        "display_name": person["display_name"],
        "name": person["name"],
        "csrf_token": csrf,
        // 前端拼安装命令、决定给不给“指标”这种探测方式与集群的流量
        "agent_url": a.config.agent_url,
        "install_url": format!("{}/install.sh", a.config.agent_url),
        "metrics": a.config.metrics_url.is_some() && a.owns_cluster(me.owner),
    }))
}

async fn logout(State(a): State<Arc<Argus>>, me: Me) -> AppResult<Response> {
    // 手机到不了这里：它的写请求在身份那一关就挡下了，退出走 /api/v1/phone
    let How::Web(_, token) = me.how else {
        return Err(AppError::Forbidden);
    };
    let key: [u8; 32] = Sha256::digest(&token).into();
    a.apollo.sessions.lock().expect("not poisoned").remove(&key);
    let req = SsoToken {
        client: a.config.client_id.clone(),
        token,
    };
    a.apollo.call::<Value>(wire::SSO_REVOKE_ROUTE, &req).await?;
    let clear = a.set_cookie(COOKIE, "", "/", 0);
    Ok((
        [(header::SET_COOKIE, clear)],
        Json(json!({ "code": 200, "message": "success", "data": { "ok": true } })),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn return_paths_stay_on_site() {
        assert_eq!(safe_return("/servers/1?tab=net"), "/servers/1?tab=net");
        for bad in [
            "https://evil.test",
            "//evil.test",
            "/api/v1/session",
            "/auth/x",
            "/a\\b",
            "",
        ] {
            assert_eq!(safe_return(bad), "/", "{bad}");
        }
    }
}
