//! 会话：经 Apollo SSO 登录（授权码 + PKCE）、每个请求的会话内省（经 `link`）与 CSRF 校验、来源检查、登出。

use std::sync::Arc;

use axum::Router;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{delete, get};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hephaestus_core::Error;
use hermes::http::{AppError, ClientIp, activity};
use jus_contracts::internal::SsoExchange;
use jus_kernel::AccountId;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{HError, HResult, Hephaestus, Out, Params, random_hex};

pub fn routes() -> Router<Arc<Hephaestus>> {
    Router::new()
        .route(
            "/api/v1/auth/start",
            activity("hephaestus.login.start", get(auth_start)),
        )
        .route(
            "/api/v1/auth/callback",
            activity("hephaestus.login.finish", get(auth_callback)),
        )
        .route(
            "/api/v1/session",
            activity("hephaestus.session.read", get(session)).merge(activity("hephaestus.logout", delete(logout))),
        )
        .route("/api/v1/health/ready", get(health))
}

// ───────────────────────────── 请求上下文 ─────────────────────────────

pub(crate) fn read_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

/// 一个已登录的请求：所有者、会话令牌与 If-Match 版本。
pub struct Ctx {
    pub owner: AccountId,
    pub display_name: String,
    /// 名字三段：给前端按语言排顺序。
    pub name: [String; 3],
    pub csrf_token: String,
    pub expires_at: String,
    pub token: String,
    /// If-Match 给出的版本；0 表示没给。
    pub version: i64,
}

impl FromRequestParts<Arc<Hephaestus>> for Ctx {
    type Rejection = HError;

    async fn from_request_parts(parts: &mut Parts, h: &Arc<Hephaestus>) -> Result<Self, HError> {
        let headers = &parts.headers;
        let text = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).map(str::to_owned);
        let unsafe_method = !matches!(parts.method, Method::GET | Method::HEAD);
        let csrf = text("x-csrf-token").unwrap_or_default();
        if unsafe_method && csrf.is_empty() {
            return Err(Error::new("FORBIDDEN", "CSRF token is required").into());
        }
        let version = match text("if-match") {
            None => 0,
            Some(raw) => raw
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .and_then(|v| hephaestus_core::parse_id(v).ok())
                .ok_or_else(|| Error::invalid("If-Match must be a quoted version"))?,
        };
        let token = read_cookie(headers, &h.config.cookie_name)
            .unwrap_or_default()
            .to_owned();
        if token.is_empty() {
            return Err(Error::new("UNAUTHENTICATED", "Apollo login required").into());
        }
        let view = h.apollo.session(&h.config.client_id, &token, unsafe_method).await?;
        if unsafe_method && !hermes::http::same(csrf.as_bytes(), view.csrf_token.as_bytes()) {
            return Err(Error::new("FORBIDDEN", "invalid CSRF token").into());
        }
        let owner =
            AccountId::new(view.account).ok_or_else(|| Error::new("UNAUTHENTICATED", "Apollo login required"))?;
        hermes::http::record_user(owner);
        Ok(Self {
            owner,
            display_name: view.display_name,
            name: [view.given_name, view.middle_name, view.family_name],
            csrf_token: view.csrf_token,
            expires_at: view.expires_at,
            token,
            version,
        })
    }
}

/// 所有 Hephaestus 响应的公共头，以及来源检查：带 Origin 的跨源请求只接受配置里的前端。
pub(crate) async fn guard(State(h): State<Arc<Hephaestus>>, req: Request, next: Next) -> Response {
    let origin = req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let allowed = origin.is_none_or(|o| o == h.config.public_url || h.config.origins.iter().any(|a| a == o));
    let mut res = if allowed {
        next.run(req).await
    } else {
        HError(Error::new("FORBIDDEN", "origin is not allowed")).into_response()
    };
    let headers = res.headers_mut();
    headers.insert("x-request-id", HeaderValue::from_str(&random_hex()[..24]).expect("hex"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    res
}

// ───────────────────────────── SSO 登录 ─────────────────────────────

#[derive(Serialize, Deserialize)]
struct Pending {
    state: String,
    verifier: String,
    return_to: String,
    expires: i64,
}

/// 只允许站内路径，并排除接口、登录页与认证回调，防止开放重定向。
fn safe_return(raw: &str) -> String {
    let ok = raw.starts_with('/')
        && !raw.starts_with("//")
        && !raw.contains(['\\', '\r', '\n'])
        && !raw.starts_with("/api/")
        && !raw.starts_with("/auth/")
        && raw.split(['?', '#']).next() != Some("/login");
    if ok { raw.to_owned() } else { "/".into() }
}

fn unix_now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn too_many() -> Response {
    let mut res = HError(Error::new("RATE_LIMITED", "retry login later")).into_response();
    res.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    res
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct StartReq {
    return_to: String,
}

/// 开始登录：生成 state 与 PKCE，签名后放进只在认证路径可见的 Cookie，然后跳到 Apollo 的授权页。
async fn auth_start(State(h): State<Arc<Hephaestus>>, ip: ClientIp, Params(q): Params<StartReq>) -> Response {
    if !h.allow(ip.0) {
        return too_many();
    }
    let p = Pending {
        state: random_hex(),
        verifier: random_hex(),
        return_to: safe_return(&q.return_to),
        expires: unix_now() + 300,
    };
    let raw = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&p).expect("serialisable"));
    let mut url = match url::Url::parse(&h.config.authorize_url) {
        Ok(u) => u,
        Err(e) => return HError::unavailable(e).into_response(),
    };
    url.query_pairs_mut()
        .append_pair("client_id", &h.config.client_id)
        .append_pair("redirect_uri", &format!("{}/api/v1/auth/callback", h.config.public_url))
        .append_pair("state", &p.state)
        // PKCE S256（RFC 7636）：BASE64URL(SHA256(verifier))。
        .append_pair("code_challenge", &URL_SAFE_NO_PAD.encode(Sha256::digest(&p.verifier)))
        .append_pair("code_challenge_method", "S256");
    let mut res = Redirect::to(url.as_str()).into_response();
    *res.status_mut() = StatusCode::FOUND;
    let cookie = h.cookie(
        &format!("{}_sso", h.config.cookie_name),
        &format!("{raw}.{}", h.sign(&raw)),
        "/api/v1/auth",
        300,
    );
    res.headers_mut().append(header::SET_COOKIE, cookie);
    res
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CallbackReq {
    code: String,
    state: String,
    error: String,
}

/// 授权回调：核对 state，经 Apollo 的内部接口用授权码与 PKCE 换会话，写会话 Cookie。
async fn auth_callback(
    State(h): State<Arc<Hephaestus>>,
    ip: ClientIp,
    headers: HeaderMap,
    Params(q): Params<CallbackReq>,
) -> Response {
    if !h.allow(ip.0) {
        return too_many();
    }
    let state_name = format!("{}_sso", h.config.cookie_name);
    let clear = h.cookie(&state_name, "", "/api/v1/auth", 0);
    let go = |path: String, cookie: Option<HeaderValue>| {
        let mut res = Redirect::to(&format!("{}{path}", h.config.public_url)).into_response();
        res.headers_mut().append(header::SET_COOKIE, clear.clone());
        if let Some(c) = cookie {
            res.headers_mut().append(header::SET_COOKIE, c);
        }
        res
    };
    let fail = |reason: &str| go(format!("/auth/error?reason={reason}"), None);
    let pending = read_cookie(&headers, &state_name)
        .filter(|c| c.len() <= 4096)
        .and_then(|c| h.verify(c))
        .and_then(|raw| URL_SAFE_NO_PAD.decode(raw).ok())
        .and_then(|b| serde_json::from_slice::<Pending>(&b).ok())
        .filter(|p| p.expires > unix_now() && !q.state.is_empty())
        .filter(|p| hermes::http::same(p.state.as_bytes(), q.state.as_bytes()));
    let Some(p) = pending else {
        return fail("invalid_callback");
    };
    if !q.error.is_empty() || q.code.is_empty() {
        return fail("denied");
    }
    let redirect = format!("{}/api/v1/auth/callback", h.config.public_url);
    let exchange = SsoExchange {
        client: h.config.client_id.clone(),
        code: q.code,
        redirect_uri: redirect,
        verifier: p.verifier,
    };
    let view = match h.apollo.exchange(&exchange).await {
        Ok(v) => v,
        Err(AppError::Forbidden) => return fail("denied"),
        Err(AppError::Credentials) => return fail("invalid_callback"),
        Err(_) => return fail("unavailable"),
    };
    let age = time::OffsetDateTime::parse(&view.expires_at, &time::format_description::well_known::Rfc3339)
        .map(|t| t.unix_timestamp() - unix_now())
        .unwrap_or(0);
    if !(1..=8 * 3600).contains(&age) || view.token.is_empty() {
        return fail("invalid_callback");
    }
    let session = h.cookie(&h.config.cookie_name, &view.token, "/", age);
    go(safe_return(&p.return_to), Some(session))
}

async fn session(ctx: Ctx) -> Out<Value> {
    Out(json!({
        "owner_id": ctx.owner.to_string(),
        "display_name": ctx.display_name,
        "name": {"given": ctx.name[0], "middle": ctx.name[1], "family": ctx.name[2]},
        "csrf_token": ctx.csrf_token,
        "expires_at": ctx.expires_at,
    }))
}

/// 登出：结束 Apollo 里的这个会话（连同它背后的授权），并清掉 Cookie。
async fn logout(State(h): State<Arc<Hephaestus>>, ctx: Ctx) -> HResult<Response> {
    h.apollo.revoke(&h.config.client_id, &ctx.token).await?;
    let mut res = Out(json!({})).into_response();
    res.headers_mut()
        .append(header::SET_COOKIE, h.cookie(&h.config.cookie_name, "", "/", 0));
    Ok(res)
}

async fn health(State(h): State<Arc<Hephaestus>>) -> HResult<Out<Value>> {
    sqlx::query("SELECT 1").execute(&h.db).await?;
    Ok(Out(json!({ "status": "ready" })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn return_paths_stay_on_site() {
        assert_eq!(safe_return("/records?x=1"), "/records?x=1");
        for bad in [
            "https://evil.test",
            "//evil.test",
            "/api/v1/session",
            "/login",
            "/auth/x",
            "/a\\b",
        ] {
            assert_eq!(safe_return(bad), "/", "{bad}");
        }
    }

    #[test]
    fn cookies_are_read_by_exact_name() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_static("a_sso=1; a=2"));
        assert_eq!(read_cookie(&h, "a"), Some("2"));
        assert_eq!(read_cookie(&h, "b"), None);
    }
}
