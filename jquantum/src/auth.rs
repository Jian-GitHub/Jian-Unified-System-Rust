//! JQuantum 的认证：子系统令牌（JQuantum 权限）怎么校验，启动时三选一。
//!
//! - [`Auth::InProcess`]：单体里调用 Apollo 的在线校验（查库：吊销、到期、认证版本、权限），即拆分前的行为。
//!   校验函数由组合根注入（[`OnlineCheck`]），本 crate 因此不依赖 `apollo`。
//! - [`Auth::Guard`]：独立服务 `jquantum-api` 本地验签（`apollo_guard`：只凭 JWKS 公钥），再查吊销快照
//!   （NATS KV 跟随）。快照过旧时敏感操作失败即关闭（503），普通读取照常。
//! - [`Auth::Shadow`]：仍按在线校验放行，同时跑一遍本地验签并比较，计数
//!   `jquantum_auth_shadow_total{outcome=agree|guard_stricter|guard_looser|guard_error}`，不一致时记 warn（不记令牌）。
//!   用它在生产上验证吊销 KV，再把 JQuantum 拆出去信任本地验签。
//!
//! 每条路由都声明自己的 [`Access`]（见 `lib.rs` 的路由表）：花资源或改数据的是 `Sensitive`，
//! 读自己作业与集群容量的是 `Read`。已吊销的令牌两种都拒绝；只有“快照过旧”区分两者。

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use apollo_core::values::Scope;
use apollo_guard::{Revocations, SnapshotTable, Verifier, VerifyError};
use axum::http::{HeaderMap, StatusCode, header};
use hermes::http::AppError;
use jus_kernel::AccountId;
use sqlx::PgPool;

use crate::JError;

/// 本服务 schema 里的吊销快照：重启时先恢复，NATS 不可用时仍记得已知的吊销。
pub const SNAPSHOT: SnapshotTable = SnapshotTable::new("jquantum");

/// 在线校验：给定令牌与所需权限，返回令牌的主人。单体里由 `Apollo::check_grant` 实现。
pub type OnlineCheck =
    Arc<dyn Fn(String, Scope) -> Pin<Box<dyn Future<Output = Result<AccountId, AppError>> + Send>> + Send + Sync>;

/// 路由的敏感度：吊销快照过旧时，`Sensitive` 拒绝（503），`Read` 照常。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// 花资源或改数据：提交作业（上传、排队、占用集群）。
    Sensitive,
    /// 只读调用者自己的东西：作业结果、集群容量。
    Read,
}

/// 本地验签的两半：公钥（JWKS）与吊销快照。
#[derive(Clone)]
pub struct Guard {
    pub verifier: Arc<Verifier>,
    pub revocations: Arc<Revocations>,
}

impl Guard {
    /// 恢复本 schema 的吊销快照，开始跟随 NATS KV，并每 30 秒存一次快照。公钥由调用者装载
    /// （独立服务从 Apollo 的 JWKS 地址拉取，单体直接取 Apollo 自己的公钥）。
    pub async fn start(verifier: Verifier, db: &PgPool, bus: &hermes::bus::Bus) -> Self {
        let revocations = Arc::new(Revocations::default());
        match SNAPSHOT.restore(db, &revocations).await {
            Ok(n) => tracing::info!(entries = n, "revocation snapshot restored"),
            Err(e) => tracing::warn!(error = %e, "restoring the revocation snapshot failed; waiting for NATS"),
        }
        drop(apollo_guard::watch(bus.jetstream().clone(), revocations.clone()));
        drop(SNAPSHOT.spawn(db.clone(), revocations.clone()));
        Self {
            verifier: Arc::new(verifier),
            revocations,
        }
    }

    async fn check(&self, token: &str, access: Access) -> Result<AccountId, VerifyError> {
        let principal = self.verifier.verify_grant(token, Scope::JQUANTUM).await?;
        self.revocations.check(&principal, access == Access::Sensitive)?;
        Ok(principal.account)
    }
}

pub enum Auth {
    InProcess(OnlineCheck),
    Guard(Guard),
    Shadow { primary: OnlineCheck, guard: Guard },
}

/// 拒绝的种类；对外的形状与拆分前相同（[`Denied::response`]）。
#[derive(Debug)]
enum Denied {
    Missing,
    Invalid,
    Scope,
    Stale,
    Unavailable(String),
}

impl Denied {
    fn online(e: AppError) -> Self {
        match e {
            AppError::Unavailable(reason) => Self::Unavailable(reason),
            AppError::Forbidden => Self::Scope,
            _ => Self::Invalid,
        }
    }

    /// 受众不含 jquantum 与权限不含 JQuantum 是同一回事（受众由权限生成），都按拆分前的 403 回答。
    fn guard(e: VerifyError) -> Self {
        match e {
            VerifyError::InsufficientScope | VerifyError::Audience => Self::Scope,
            VerifyError::Stale => Self::Stale,
            _ => Self::Invalid,
        }
    }

    fn response(self) -> JError {
        match self {
            Self::Missing => JError(StatusCode::UNAUTHORIZED, "missing token".into()),
            Self::Invalid => JError(StatusCode::UNAUTHORIZED, "invalid token".into()),
            Self::Scope => JError(StatusCode::FORBIDDEN, "token lacks JQuantum permission".into()),
            Self::Stale => {
                tracing::warn!("revocation data is stale: refusing a sensitive request");
                JError(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "token revocation data is not up to date; please retry shortly".into(),
                )
            }
            Self::Unavailable(reason) => JError::unavailable(reason),
        }
    }
}

impl Auth {
    /// 校验请求的令牌（`Authorization` 头，可带或不带 `Bearer `），返回调用者并写进追踪的 `enduser.id`。
    pub async fn caller(&self, headers: &HeaderMap, access: Access) -> Result<AccountId, JError> {
        let token = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(|raw| raw.strip_prefix("Bearer ").unwrap_or(raw).trim());
        let decided = match (self, token) {
            (_, None) => Err(Denied::Missing),
            (Self::InProcess(check), Some(token)) => online(check, token).await,
            (Self::Guard(guard), Some(token)) => guard.check(token, access).await.map_err(Denied::guard),
            (Self::Shadow { primary, guard }, Some(token)) => {
                let (decided, outcome) = shadow(primary, guard, token, access).await;
                if let Some(outcome) = outcome {
                    metrics::counter!("jquantum_auth_shadow_total", "outcome" => outcome).increment(1);
                }
                decided
            }
        };
        let account = decided.map_err(Denied::response)?;
        hermes::http::record_user(account);
        Ok(account)
    }
}

async fn online(check: &OnlineCheck, token: &str) -> Result<AccountId, Denied> {
    check(token.to_owned(), Scope::JQUANTUM).await.map_err(Denied::online)
}

/// 影子模式：两条路径同时跑，按在线校验的结果放行；返回比较的结果（在线校验自己出错时不比较，返回 None）。
async fn shadow(
    primary: &OnlineCheck,
    guard: &Guard,
    token: &str,
    access: Access,
) -> (Result<AccountId, Denied>, Option<&'static str>) {
    let (decided, local) = tokio::join!(online(primary, token), guard.check(token, access));
    let outcome = compare(&decided, &local);
    if let Some(outcome) = outcome.filter(|o| *o != "agree") {
        let account = decided.as_ref().ok().or(local.as_ref().ok()).map(|a| a.get());
        let guard_said = local.as_ref().err().map(ToString::to_string);
        tracing::warn!(
            outcome,
            ?account,
            ?access,
            ?guard_said,
            "jquantum auth shadow disagrees"
        );
    }
    (decided, outcome)
}

/// 只比较放行与否：两边都拒绝（理由不同也算）是 agree。本地验签因吊销数据过旧或拿不到公钥而拒绝了
/// 在线校验放行的请求，是基础设施的问题而不是判断不同，记为 guard_error。
fn compare(online: &Result<AccountId, Denied>, local: &Result<AccountId, VerifyError>) -> Option<&'static str> {
    Some(match (online, local) {
        (Err(Denied::Unavailable(_)), _) => return None,
        (Ok(_), Ok(_)) | (Err(_), Err(_)) => "agree",
        (Ok(_), Err(VerifyError::Stale | VerifyError::UnknownKey)) => "guard_error",
        (Ok(_), Err(_)) => "guard_stricter",
        (Err(_), Ok(_)) => "guard_looser",
    })
}

#[cfg(test)]
mod tests {
    //! 真实的 Apollo（dev 依赖）签发令牌；需要 `JUS_TEST_DATABASE_URL`，Guard 的端到端另需 `JUS_TEST_NATS_URL`，没有就跳过。
    use super::*;
    use crate::JQuantum;
    use crate::flow::{self, BELL, archive};
    use apollo::Apollo;
    use async_nats::jetstream;
    use axum::Router;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use jus_contracts::revocation::{AUTH_VERSIONS, REVOKED_GRANTS, Update};
    use serde_json::{Value, json};
    use std::time::Duration;
    use tower::ServiceExt;

    fn online_check(apollo: &Arc<Apollo>) -> OnlineCheck {
        let apollo = apollo.clone();
        Arc::new(move |token, scope| {
            let apollo = apollo.clone();
            Box::pin(async move { apollo.check_grant(&token, scope).await })
        })
    }

    fn verifier(jwks_url: Option<String>) -> Verifier {
        Verifier::new(apollo_guard::Config {
            issuer: apollo_guard::DEFAULT_ISSUER.into(),
            audience: "jquantum".into(),
            jwks_url,
            require_audience: true,
        })
    }

    async fn call(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    fn cluster(token: &str) -> Request<Body> {
        Request::post("/v1/job/clusterInfo")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    }

    fn submit(token: &str) -> Request<Body> {
        let boundary = "jquantum-auth-boundary";
        let mut body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"ariadne\"; filename=\"a.zip\"\r\n\
             Content-Type: application/zip\r\n\r\n"
        )
        .into_bytes();
        body.extend_from_slice(&archive(BELL, "{}"));
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        Request::post("/v1/job/submit")
            .header(header::AUTHORIZATION, token)
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(Body::from(body))
            .unwrap()
    }

    #[test]
    fn shadow_compares_decisions_not_reasons() {
        let a = AccountId::new(7).unwrap();
        type Case = (
            Result<AccountId, Denied>,
            Result<AccountId, VerifyError>,
            Option<&'static str>,
        );
        let cases: [Case; 8] = [
            (Ok(a), Ok(a), Some("agree")),
            (Err(Denied::Invalid), Err(VerifyError::Signature), Some("agree")),
            (Err(Denied::Scope), Err(VerifyError::Audience), Some("agree")),
            (Err(Denied::Invalid), Err(VerifyError::Stale), Some("agree")),
            (Ok(a), Err(VerifyError::Revoked), Some("guard_stricter")),
            (Ok(a), Err(VerifyError::Stale), Some("guard_error")),
            (Err(Denied::Invalid), Ok(a), Some("guard_looser")),
            (Err(Denied::Unavailable("db".into())), Ok(a), None),
        ];
        for (online, local, want) in cases {
            assert_eq!(compare(&online, &local), want, "{online:?} vs {local:?}");
        }
    }

    /// 影子模式按在线校验放行，并如实记下两边的分歧：本地快照里有、库里没有的吊销（guard_stricter），
    /// 库里有、还没送到本地的吊销（guard_looser），快照过旧（guard_error）。只需要 PostgreSQL。
    #[tokio::test]
    async fn shadow_decides_online_and_counts_disagreements() {
        let _serial = flow::SERIAL.lock().await;
        let Some((db, apollo, account, token)) = flow::setup().await else {
            return;
        };
        let v = verifier(None);
        v.set_jwks(&apollo.jwks());
        let guard = Guard {
            verifier: Arc::new(v),
            revocations: Arc::new(Revocations::default()),
        };
        let primary = online_check(&apollo);
        let run = |token: String, access| {
            let (primary, guard) = (primary.clone(), guard.clone());
            async move {
                let (decided, outcome) = shadow(&primary, &guard, &token, access).await;
                (decided.is_ok(), outcome)
            }
        };

        assert_eq!(run(token.clone(), Access::Read).await, (true, Some("agree")));
        assert_eq!(run("forged".into(), Access::Read).await, (false, Some("agree")));
        // 从未同步：敏感操作本地拒绝，在线放行。
        assert_eq!(run(token.clone(), Access::Sensitive).await, (true, Some("guard_error")));

        // 本地快照比库新（例如库还没提交、或 KV 里有多余的吊销）：本地更严，按在线放行。
        let grant = guard
            .verifier
            .verify_grant(&token, Scope::JQUANTUM)
            .await
            .unwrap()
            .grant_id;
        guard.revocations.apply(Update::GrantRevoked {
            grant,
            account: account.get(),
            expires_at: i64::MAX / 2,
        });
        assert_eq!(run(token.clone(), Access::Read).await, (true, Some("guard_stricter")));

        // 库里吊销了、KV 还没送到（publish_revocations 关着）：本地更松，按在线拒绝。
        let (other, other_token) = apollo::grant::grant_for_tests(&apollo, Scope::JQUANTUM).await;
        sqlx::query("UPDATE apollo.grant_token SET revoked = TRUE WHERE account_id = $1")
            .bind(other.get() as i64)
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(
            run(other_token.clone(), Access::Read).await,
            (false, Some("guard_looser"))
        );

        // 经路由：形状与在线校验相同。
        let app = JQuantum::new(
            db.clone(),
            Auth::Shadow {
                primary: primary.clone(),
                guard: guard.clone(),
            },
        )
        .router();
        assert_eq!(call(&app, cluster(&token)).await.0, StatusCode::OK);
        let (status, body) = call(&app, cluster(&other_token)).await;
        assert_eq!(
            (status, body["message"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("invalid token"))
        );

        for a in [account, other] {
            sqlx::query("DELETE FROM apollo.account WHERE id = $1")
                .bind(a.get() as i64)
                .execute(&db)
                .await
                .unwrap();
        }
    }

    /// Guard 端到端：真实的 Apollo 经 HTTP 提供 JWKS 并签发授权，jquantum 本地验签放行；全局登出后，
    /// 吊销经 Apollo 的发件箱 → NATS KV → watch 送到，同一令牌被拒（401）；快照过旧时敏感路由 503、普通路由照常；
    /// Apollo 停了，已缓存的公钥照常验签。
    #[tokio::test]
    async fn guard_verifies_locally_and_follows_revocations() {
        let _serial = flow::SERIAL.lock().await;
        let (Ok(db_url), Ok(nats_url)) = (
            std::env::var("JUS_TEST_DATABASE_URL"),
            std::env::var("JUS_TEST_NATS_URL"),
        ) else {
            return;
        };
        let db = PgPool::connect(&db_url).await.unwrap();
        hermes::db::migrate_all(&db).await.unwrap();
        let mut config = apollo::Config::ephemeral("https://id.test");
        config.publish_revocations = true;
        let apollo = Apollo::new(db.clone(), config).unwrap();
        sqlx::query("DELETE FROM apollo.event_outbox WHERE published_at IS NULL")
            .execute(&db)
            .await
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let apollo_url = format!("http://{}", listener.local_addr().unwrap());
        let apollo_server = {
            let router = apollo.router();
            tokio::spawn(async move { axum::serve(listener, router).await })
        };

        // 正式环境由 Hermes 管理端声明 KV 桶；测试每次重建，免得上一轮的吊销冒名顶替这一轮的账号。
        let bus = hermes::bus::connect(&hermes::bus::Config {
            url: nats_url.clone(),
            nkey_file: None,
            creds_file: None,
            name: "jquantum-test".into(),
        })
        .await
        .unwrap();
        let js = jetstream::new(async_nats::connect(&nats_url).await.unwrap());
        for bucket in [AUTH_VERSIONS, REVOKED_GRANTS] {
            let _ = js.delete_key_value(bucket).await;
            let kv = jetstream::kv::Config {
                bucket: bucket.into(),
                history: 1,
                ..Default::default()
            };
            js.create_key_value(kv).await.unwrap();
        }
        let v = verifier(Some(format!("{apollo_url}/.well-known/jwks.json")));
        assert!(v.refresh().await.unwrap(), "JWKS over HTTP");
        let guard = Guard::start(v, &db, &bus).await;
        drop(hermes::outbox::Outbox::new("apollo").spawn(db.clone(), bus.clone()));
        let app = JQuantum::new(db.clone(), Auth::Guard(guard.clone())).router();

        // 一个真实注册的账户，经 Apollo 的接口签发 JQuantum 授权。
        let web = reqwest::Client::new();
        let apollo_call = |path: &str, token: Option<&str>, body: Value| {
            let mut req = web.post(format!("{apollo_url}{path}")).json(&body);
            if let Some(t) = token {
                req = req.bearer_auth(t);
            }
            async move {
                let res = req.send().await.unwrap();
                assert!(res.status().is_success(), "{}", res.status());
                res.json::<Value>().await.unwrap()["data"].clone()
            }
        };
        let email = format!("jq{}@example.com", crate::job_id().replace('-', ""));
        let session = apollo_call(
            "/v1/account/registration",
            None,
            json!({"email": email, "password": "Correct-Horse-9", "confirm_password": "Correct-Horse-9"}),
        )
        .await["token"]
            .as_str()
            .unwrap()
            .to_owned();
        let grant = |session: String, scope: Scope| {
            let call = &apollo_call;
            async move {
                let body = json!({"name": "t", "scope": [scope.bits()]});
                let data = call("/v1/account/security/GenerateSubsystemToken", Some(&session), body).await;
                data["token"]["value"].as_str().unwrap().to_owned()
            }
        };
        let token = grant(session.clone(), Scope::JQUANTUM).await;
        let account = guard
            .verifier
            .verify_grant(&token, Scope::JQUANTUM)
            .await
            .unwrap()
            .account;

        let synced = || async {
            for _ in 0..100 {
                if guard.revocations.staleness() < apollo_guard::MAX_STALENESS {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            panic!("revocation watch never synced");
        };
        synced().await;
        let (status, body) = call(&app, submit(&token)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(call(&app, cluster(&token)).await.0, StatusCode::OK);
        let (status, body) = call(&app, cluster("not-a-token")).await;
        assert_eq!((status, body["code"].as_u64()), (StatusCode::UNAUTHORIZED, Some(401)));
        let hephaestus_only = grant(session.clone(), Scope::HEPHAESTUS).await;
        assert_eq!(
            call(&app, cluster(&hephaestus_only)).await.0,
            StatusCode::FORBIDDEN,
            "与在线校验同形"
        );

        // 全局登出：认证版本前进，经发件箱 → KV → watch 送到本地。
        apollo_call("/v1/sso/logout", Some(&session), json!({})).await;
        let mut status = StatusCode::OK;
        for _ in 0..100 {
            status = call(&app, submit(&token)).await.0;
            if status == StatusCode::UNAUTHORIZED {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(status, StatusCode::UNAUTHORIZED, "吊销到达后敏感路由拒绝");
        assert_eq!(
            call(&app, cluster(&token)).await.0,
            StatusCode::UNAUTHORIZED,
            "已吊销的一律拒绝"
        );

        // 快照过旧（从未同步的快照）：敏感路由 503，普通路由照常。
        let stale = JQuantum::new(
            db.clone(),
            Auth::Guard(Guard {
                verifier: guard.verifier.clone(),
                revocations: Arc::new(Revocations::default()),
            }),
        )
        .router();
        let fresh = grant(apollo.issue_for_operator(account).await.unwrap(), Scope::JQUANTUM).await;
        let (status, body) = call(&stale, submit(&fresh)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(body["message"].as_str().unwrap().contains("revocation"), "{body}");
        assert_eq!(call(&stale, cluster(&fresh)).await.0, StatusCode::OK);

        // Apollo 停了：已缓存的公钥照常验签，登出之后签发的新授权放行。
        apollo_server.abort();
        let _ = apollo_server.await;
        assert_eq!(call(&app, submit(&fresh)).await.0, StatusCode::OK);

        sqlx::query("DELETE FROM apollo.account WHERE id = $1")
            .bind(account.get() as i64)
            .execute(&db)
            .await
            .unwrap();
    }
}
