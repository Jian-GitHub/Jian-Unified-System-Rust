//! 内部接口：只给集群里的其他服务调用。挂在单独的监听端口（jus-server 的 `internal_listen`，k8s 里是
//! 只在集群内可达的 Service `apollo-internal:8081`），从不并进 [`Apollo::router`]，所以公网网关到不了。
//! 路径与类型在 `jus_contracts::internal`。
//!
//! - 封好的信：Hermes 管理端为一封通知邮件取「封好的信」。收件地址归 Apollo：这里解密通知邮箱、
//!   渲染正文（称呼在里面），整体封给家里发信端的公钥（`[apollo] mail_seal_public_key`），只交出密文。
//!   管理端、NATS 与 JP 上的日志因此从不见明文地址与称呼；回应、错误与日志里都没有地址。
//! - SSO 与 Sheets：独立部署的 Hephaestus（以及单体里进程内的 Hephaestus，走同一个路由表）换会话、内省、
//!   登出，经 Apollo 读 Google 表格。Google 的刷新令牌不出 Apollo；Sheets 的账户取自会话令牌，
//!   调用方不能替别人操作。失败带稳定的错误码（[`jus_contracts::internal::Failure`]），语义与进程内调用相同。

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequest, Path, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use crypto_box::PublicKey;
use jus_contracts::internal::{self as wire, NO_RECIPIENT, SEALED_MAIL_ROUTE, SealRequest, SealedMail};
use jus_contracts::mail::Sealed;
use jus_kernel::AccountId;
use serde::de::DeserializeOwned;
use serde_json::json;

use crate::Apollo;
use crate::sso::{self, SessionView, SheetsAction};
use hermes::http::{AppError, AppResult, Body, activity};

/// 内部路由。请求体只有几段纯文本，64 KiB 足够。
pub fn routes() -> Router<Arc<Apollo>> {
    Router::new()
        .route(
            SEALED_MAIL_ROUTE,
            activity("apollo.internal.sealed_mail", post(sealed_mail)),
        )
        .route(
            wire::SSO_EXCHANGE_ROUTE,
            activity("apollo.internal.sso.exchange", post(sso_exchange)),
        )
        .route(
            wire::SSO_INTROSPECT_ROUTE,
            activity("apollo.internal.sso.introspect", post(sso_introspect)),
        )
        .route(
            wire::SSO_REVOKE_ROUTE,
            activity("apollo.internal.sso.revoke", post(sso_revoke)),
        )
        .route(wire::GRANT_ROUTE, activity("apollo.internal.grant", post(grant)))
        .route(wire::SHEETS_ROUTE, activity("apollo.internal.sheets", post(sheets)))
        .layer(DefaultBodyLimit::max(64 * 1024))
}

/// `[apollo] mail_seal_public_key`：发信端的 X25519 公钥（Base64，`hermes keygen-seal` 打印的那一个）。
pub(crate) fn seal_key(raw: Option<&str>) -> anyhow::Result<Option<PublicKey>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let bytes = STANDARD
        .decode(raw.trim())
        .map_err(|e| anyhow::anyhow!("mail_seal_public_key: {e}"))?;
    let key = PublicKey::from_slice(&bytes).map_err(|_| anyhow::anyhow!("mail_seal_public_key must be 32 bytes"))?;
    Ok(Some(key))
}

/// 封好的信：`Ok(None)` 表示账户不存在或没有（可解密的）通知邮箱。没有配置发信端公钥时为 Unavailable。
pub async fn seal_mail(apollo: &Apollo, account: AccountId, paragraphs: &[String]) -> AppResult<Option<String>> {
    let key = apollo
        .mail_seal
        .as_ref()
        .ok_or_else(|| AppError::unavailable("mail_seal_public_key is not configured"))?;
    let Some((email, name)) = crate::account::notification_target(apollo, account).await? else {
        return Ok(None);
    };
    let sealed = Sealed {
        to: email.expose().to_owned(),
        html: hermes::mail::render(&name, paragraphs),
    };
    let plain = serde_json::to_vec(&sealed).expect("plain struct serializes");
    let boxed = key
        .seal(&mut crypto_box::aead::OsRng, &plain)
        .map_err(|_| AppError::unavailable("sealing failed"))?;
    Ok(Some(STANDARD.encode(boxed)))
}

async fn sealed_mail(
    State(apollo): State<Arc<Apollo>>,
    Path(id): Path<u64>,
    Body(req): Body<SealRequest>,
) -> AppResult<Response> {
    let account = AccountId::new(id).ok_or(AppError::Invalid)?;
    Ok(match seal_mail(&apollo, account, &req.paragraphs).await? {
        Some(sealed) => axum::Json(SealedMail { sealed }).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            axum::Json(json!({ "code": 404, "message": NO_RECIPIENT })),
        )
            .into_response(),
    })
}

// ───────────────────────────── SSO 与 Sheets ─────────────────────────────

/// 内部接口的失败：状态码 + 稳定错误码。`Unavailable` 的原因只进日志（数据库、Google 的状态，没有令牌）。
pub struct Fail(pub AppError);

impl IntoResponse for Fail {
    fn into_response(self) -> Response {
        let (status, error) = match &self.0 {
            AppError::Credentials | AppError::Challenge => (StatusCode::UNAUTHORIZED, wire::CREDENTIALS),
            AppError::Forbidden => (StatusCode::FORBIDDEN, wire::FORBIDDEN),
            AppError::Invalid => (StatusCode::BAD_REQUEST, wire::INVALID),
            AppError::NotFound => (StatusCode::NOT_FOUND, wire::NOT_FOUND),
            AppError::Conflict | AppError::LastCredential => (StatusCode::CONFLICT, wire::CONFLICT),
            AppError::Unavailable(reason) => {
                tracing::error!(%reason, "internal request failed");
                (StatusCode::SERVICE_UNAVAILABLE, wire::UNAVAILABLE)
            }
        };
        let body = json!({ "code": status.as_u16(), "message": error, "error": error });
        let mut res = (status, axum::Json(body)).into_response();
        res.extensions_mut().insert(hermes::http::Outcome(self.0.outcome()));
        res
    }
}

impl From<AppError> for Fail {
    fn from(e: AppError) -> Self {
        Self(e)
    }
}

/// JSON 请求体；解析失败是带错误码的 400。
pub struct Wire<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for Wire<T> {
    type Rejection = Fail;

    async fn from_request(req: Request, state: &S) -> Result<Self, Fail> {
        let bytes = Bytes::from_request(req, state)
            .await
            .map_err(|_| Fail(AppError::Invalid))?;
        serde_json::from_slice(&bytes)
            .map(Self)
            .map_err(|_| Fail(AppError::Invalid))
    }
}

fn session(view: SessionView) -> Result<wire::SsoSession, Fail> {
    let account = view
        .account
        .ok_or_else(|| AppError::unavailable("session without account"))?;
    Ok(wire::SsoSession {
        token: view.token,
        account: account.get(),
        display_name: view.display_name,
        given_name: view.given_name,
        middle_name: view.middle_name,
        family_name: view.family_name,
        csrf_token: view.csrf_token,
        expires_at: view.expires_at,
        scope: view.scope,
    })
}

async fn sso_exchange(
    State(apollo): State<Arc<Apollo>>,
    Wire(req): Wire<wire::SsoExchange>,
) -> Result<axum::Json<wire::SsoSession>, Fail> {
    let view = sso::exchange(&apollo, &req.client, &req.code, &req.redirect_uri, &req.verifier).await?;
    Ok(axum::Json(session(view)?))
}

async fn sso_introspect(
    State(apollo): State<Arc<Apollo>>,
    Wire(req): Wire<wire::SsoToken>,
) -> Result<axum::Json<wire::SsoSession>, Fail> {
    let view = sso::introspect(&apollo, &req.client, &req.token).await?;
    if let Some(account) = view.account {
        hermes::http::record_user(account);
    }
    Ok(axum::Json(session(view)?))
}

async fn sso_revoke(
    State(apollo): State<Arc<Apollo>>,
    Wire(req): Wire<wire::SsoToken>,
) -> Result<axum::Json<serde_json::Value>, Fail> {
    sso::revoke(&apollo, &req.client, &req.token).await?;
    Ok(axum::Json(json!({})))
}

async fn grant(
    State(apollo): State<Arc<Apollo>>,
    Wire(req): Wire<wire::GrantToken>,
) -> Result<axum::Json<wire::GrantAccount>, Fail> {
    let scope = apollo_core::values::Scope::from_bits(req.scope).ok_or(AppError::Invalid)?;
    let account = apollo.check_grant(&req.token, scope).await?;
    hermes::http::record_user(account);
    Ok(axum::Json(wire::GrantAccount { account: account.get() }))
}

/// Sheets：先内省会话得到账户，再代它操作。
async fn sheets(
    State(apollo): State<Arc<Apollo>>,
    Path(action): Path<String>,
    Wire(req): Wire<wire::SheetsRequest>,
) -> Result<axum::Json<wire::SheetsReply>, Fail> {
    let action = match action.as_str() {
        "status" => SheetsAction::Status,
        "start" => SheetsAction::Start,
        "finish" => SheetsAction::Finish {
            state: &req.state,
            code: &req.code,
        },
        "read" => SheetsAction::Read {
            spreadsheet: &req.spreadsheet,
            range: &req.range,
        },
        "tabs" => SheetsAction::Tabs {
            spreadsheet: &req.spreadsheet,
        },
        "disconnect" => SheetsAction::Disconnect,
        _ => return Err(Fail(AppError::NotFound)),
    };
    let account = sso::introspect(&apollo, &req.client, &req.token)
        .await?
        .account
        .ok_or_else(|| AppError::unavailable("session without account"))?;
    hermes::http::record_user(account);
    let r = sso::sheets(&apollo, account, action).await?;
    Ok(axum::Json(wire::SheetsReply {
        url: r.url,
        bound: r.bound,
        connected: r.connected,
        rows: r.rows,
        tabs: r.tabs,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow;
    use axum::body::Body as HttpBody;
    use axum::http::Request;
    use crypto_box::SecretKey;
    use http_body_util::BodyExt;
    use serde_json::Value;
    use tower::ServiceExt;

    #[test]
    fn contracts_name_the_same_scope() {
        assert_eq!(wire::GRANT_ARGUS, apollo_core::values::Scope::ARGUS.bits());
    }

    async fn post_json(router: &Router, path: &str, body: Value) -> (StatusCode, String) {
        let req = Request::post(path)
            .header("content-type", "application/json")
            .body(HttpBody::from(body.to_string()))
            .unwrap();
        let res = router.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    /// 只有发信端的私钥能打开；回应里没有明文地址与称呼；没有通知邮箱是带标记的 404；未配置是 503；
    /// 内部路径不在对外路由上。
    #[tokio::test]
    async fn sealed_mail_for_the_sender_only() {
        let secret = SecretKey::generate(&mut crypto_box::aead::OsRng);
        let mut config = crate::Config::ephemeral("https://id.test");
        config.mail_seal_public_key = Some(STANDARD.encode(secret.public_key().as_bytes()));
        let Some(c) = flow::Client::new(config).await else {
            return;
        };
        let internal = c.apollo.internal_router();
        let email = flow::unique_email();
        let id: i64 = sqlx::query_scalar("SELECT nextval('apollo.account_id')")
            .fetch_one(&c.apollo.db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO apollo.account (id, language, given_name) VALUES ($1, 'en', 'Ada')")
            .bind(id)
            .execute(&c.apollo.db)
            .await
            .unwrap();
        let path = jus_contracts::internal::sealed_mail_path(id);
        let body = json!({"paragraphs": ["<b>job</b> done"]});

        // 没有通知邮箱：带标记的 404。
        let (status, text) = post_json(&internal, &path, body.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["message"], NO_RECIPIENT);
        let (status, _) = post_json(
            &internal,
            &jus_contracts::internal::sealed_mail_path(i64::MAX),
            body.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // 有通知邮箱：封好的信，只有发信端打得开。
        sqlx::query("UPDATE apollo.account SET notification_email = $2 WHERE id = $1")
            .bind(id)
            .bind(crate::account::seal_for_tests(&c.apollo, &email))
            .execute(&c.apollo.db)
            .await
            .unwrap();
        let (status, text) = post_json(&internal, &path, body.clone()).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert!(!text.contains(&email) && !text.contains("Ada"), "回应里没有明文");
        let sealed: SealedMail = serde_json::from_str(&text).unwrap();
        let plain = secret.unseal(&STANDARD.decode(&sealed.sealed).unwrap()).unwrap();
        let opened: Sealed = serde_json::from_slice(&plain).unwrap();
        assert_eq!(opened.to, email);
        assert!(opened.html.contains("Hello Ada") && opened.html.contains("&lt;b&gt;job"));
        let stranger = SecretKey::generate(&mut crypto_box::aead::OsRng);
        assert!(stranger.unseal(&STANDARD.decode(&sealed.sealed).unwrap()).is_err());

        // 对外路由上没有内部路径。
        let (status, _) = c.call(&path, None, body.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(
            post_json(&internal, "/internal/v1/accounts/0/sealed-mail", body.clone())
                .await
                .0,
            StatusCode::BAD_REQUEST
        );

        // 没有配置发信端公钥：503，不是 404（管理端稍后重试，而不是放弃）。
        let unconfigured =
            crate::Apollo::new(c.apollo.db.clone(), crate::Config::ephemeral("https://id.test")).unwrap();
        let (status, text) = post_json(&unconfigured.internal_router(), &path, body).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{text}");
        assert!(seal_key(Some("AAAA")).is_err() && seal_key(None).unwrap().is_none());

        sqlx::query("DELETE FROM apollo.account WHERE id = $1")
            .bind(id)
            .execute(&c.apollo.db)
            .await
            .unwrap();
    }
}
