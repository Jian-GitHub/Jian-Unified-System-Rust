//! 会话：经 Apollo SSO 登录（授权码 + PKCE）、每个请求的会话内省（经 `link`）与 CSRF 校验、来源检查、登出。
//! 文件末尾是 Hephaestus 的端到端测试，从登录一路走到导入与报表。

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

/// 一个已登录的请求：所有者、会话令牌、If-Match 版本与幂等键。
pub struct Ctx {
    pub owner: AccountId,
    pub display_name: String,
    pub csrf_token: String,
    pub expires_at: String,
    pub token: String,
    /// If-Match 给出的版本；0 表示没给。
    pub version: i64,
    pub idempotency: Option<String>,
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
            csrf_token: view.csrf_token,
            expires_at: view.expires_at,
            token,
            version,
            idempotency: text("idempotency-key"),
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
    if ok { raw.to_owned() } else { "/dashboard".into() }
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
            assert_eq!(safe_return(bad), "/dashboard", "{bad}");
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

/// 端到端：Apollo 注册 → SSO 登录 → 记录 → 导入 → 报表 → 登出 → 删号级联。
/// 需要 `JUS_TEST_DATABASE_URL`；没有就跳过。
#[cfg(test)]
pub(crate) mod flow {
    use super::*;
    use crate::{ApolloLink, Config};
    use apollo::Apollo;
    use axum::Router;
    use axum::body::Body as HttpBody;
    use http_body_util::BodyExt;
    use sqlx::PgPool;
    use std::collections::HashMap;
    use tower::ServiceExt;

    /// 一个注册好的 Apollo 账户，经单体式的进程内链路登录了 Hephaestus。
    pub(crate) struct World {
        pub app: Router,
        pub cookie: String,
        pub csrf: String,
        pub apollo: Arc<Apollo>,
        pub db: PgPool,
        /// Apollo 的账户令牌（授权页用它）。
        pub token: String,
        pub config: Config,
    }

    pub(crate) struct Reply {
        pub status: StatusCode,
        pub headers: HeaderMap,
        pub json: Value,
    }

    pub(crate) async fn send(app: &Router, req: axum::http::Request<HttpBody>) -> Reply {
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        Reply {
            status,
            headers,
            json: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }

    fn set_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
        headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|v| v.starts_with(&format!("{name}=")))
            .map(|v| v.split(';').next().unwrap().to_owned())
    }

    /// 浏览器：开始登录 → Apollo 授权（账户令牌）→ 回调。返回会话 Cookie 与 CSRF 令牌。
    /// `app` 同时挂着 Apollo 的对外路由（授权页）与 Hephaestus。
    pub(crate) async fn login(app: &Router, token: &str) -> (String, String) {
        let start = send(
            app,
            axum::http::Request::get("/api/v1/auth/start?return_to=/records")
                .body(HttpBody::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(start.status, StatusCode::FOUND);
        let location = url::Url::parse(start.headers[header::LOCATION].to_str().unwrap()).unwrap();
        let q: HashMap<String, String> = location.query_pairs().into_owned().collect();
        let state_cookie = set_cookie(&start.headers, "heph_sso").unwrap();
        let code = send(
            app,
            axum::http::Request::post("/v1/sso/authorize")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(HttpBody::from(
                    json!({"client_id": q["client_id"], "redirect_uri": q["redirect_uri"],
                           "code_challenge": q["code_challenge"]})
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        let code = code.json["code"].as_str().unwrap().to_owned();
        let back = send(
            app,
            axum::http::Request::get(format!("/api/v1/auth/callback?code={code}&state={}", q["state"]))
                .header(header::COOKIE, &state_cookie)
                .body(HttpBody::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(back.headers[header::LOCATION], "https://h.test/records");
        let cookie = set_cookie(&back.headers, "heph").unwrap();
        let me = send(
            app,
            axum::http::Request::get("/api/v1/session")
                .header(header::COOKIE, &cookie)
                .body(HttpBody::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(me.status, StatusCode::OK, "{}", me.json);
        (cookie, me.json["csrf_token"].as_str().unwrap().to_owned())
    }

    impl World {
        pub async fn new() -> Option<Self> {
            Self::with(|_| {}).await
        }

        /// `configure` 可以改 Apollo 的配置（例如接上假的 Google）。
        pub async fn with(configure: impl FnOnce(&mut apollo::Config)) -> Option<Self> {
            let url = std::env::var("JUS_TEST_DATABASE_URL").ok()?;
            let db = PgPool::connect(&url).await.unwrap();
            hermes::db::migrate_all(&db).await.unwrap();
            let mut ac = apollo::Config::ephemeral("https://id.test");
            ac.sso_clients.push(apollo::sso::ClientConfig {
                id: "hephaestus".into(),
                redirect_uris: vec!["https://h.test/api/v1/auth/callback".into()],
                scope: 4,
                enabled: true,
            });
            configure(&mut ac);
            let apollo = Apollo::new(db.clone(), ac).unwrap();
            let config = Config {
                client_id: "hephaestus".into(),
                authorize_url: "https://id.test/authorize".into(),
                public_url: "https://h.test".into(),
                state_secret: "x".repeat(32),
                cookie_name: "heph".into(),
                cookie_secure: true,
                origins: vec![],
                aimerhq: None,
            };
            let mut w = Self {
                app: Router::new(),
                cookie: String::new(),
                csrf: String::new(),
                apollo,
                db,
                token: String::new(),
                config,
            };
            w.app = w.app_with(ApolloLink::InProcess(w.apollo.internal_router()));

            // Apollo 账户
            let email = format!("h{}@example.com", &random_hex()[..12]);
            let pw = "Correct-Horse-9";
            let reg = send(
                &w.app,
                axum::http::Request::post("/v1/account/registration")
                    .header("content-type", "application/json")
                    .body(HttpBody::from(
                        json!({"email": email, "password": pw, "confirm_password": pw}).to_string(),
                    ))
                    .unwrap(),
            )
            .await;
            w.token = reg.json["data"]["token"].as_str().unwrap().to_owned();
            (w.cookie, w.csrf) = login(&w.app, &w.token).await;
            Some(w)
        }

        /// 同一个 Apollo 与数据库上的另一个 Hephaestus（指定链路），连同 Apollo 的对外路由。
        pub fn app_with(&self, link: ApolloLink) -> Router {
            let h = Hephaestus::new(self.db.clone(), link, self.config.clone()).unwrap();
            self.apollo.router().merge(h.router())
        }

        fn req(&self, method: &str, path: &str) -> axum::http::request::Builder {
            axum::http::Request::builder()
                .method(method)
                .uri(path)
                .header(header::COOKIE, &self.cookie)
                .header("x-csrf-token", &self.csrf)
        }

        async fn json(&self, method: &str, path: &str, version: Option<&str>, body: Value) -> Reply {
            let mut r = self
                .req(method, path)
                .header("content-type", "application/json")
                .header("idempotency-key", random_hex());
            if let Some(v) = version {
                r = r.header(header::IF_MATCH, format!("\"{v}\""));
            }
            send(&self.app, r.body(HttpBody::from(body.to_string())).unwrap()).await
        }
    }

    fn day(date: &str, customer: &str, gross: &str) -> Value {
        json!({"data": {"service_date": date, "customer": customer, "job_type": "Repair",
                        "team_size": 1, "duration_minutes": 60, "gross_cents": gross, "expense_cents": "0"}})
    }

    #[tokio::test]
    async fn income_lifecycle() {
        let Some(w) = World::new().await else { return };

        // CSRF 与幂等
        let no_csrf = axum::http::Request::post("/api/v1/work-records")
            .header(header::COOKIE, &w.cookie)
            .header("content-type", "application/json")
            .body(HttpBody::from(day("2026-12-01", "Cafe", "10000").to_string()))
            .unwrap();
        assert_eq!(send(&w.app, no_csrf).await.status, StatusCode::FORBIDDEN);
        let key = random_hex();
        let create = |key: String| {
            w.req("POST", "/api/v1/work-records")
                .header("idempotency-key", key)
                .header("content-type", "application/json")
                .body(HttpBody::from(day("2026-12-01", "Cafe", "10000").to_string()))
                .unwrap()
        };
        let a = send(&w.app, create(key.clone())).await;
        assert_eq!(a.status, StatusCode::OK, "{}", a.json);
        assert_eq!(a.headers[header::ETAG], "\"1\"");
        let b = send(&w.app, create(key)).await;
        assert_eq!(a.json["id"], b.json["id"], "同一个幂等键得到同一条记录");
        let id = a.json["id"].as_str().unwrap().to_owned();

        // 乐观锁
        let path = format!("/api/v1/work-records/{id}");
        let change = json!({"changes": [{"field": "customer", "value": "Bakery"}]});
        let edited = w.json("PATCH", &path, Some("1"), change.clone()).await;
        assert_eq!(
            (edited.status, edited.json["version"].as_str()),
            (StatusCode::OK, Some("2"))
        );
        assert_eq!(
            w.json("PATCH", &path, Some("1"), change.clone()).await.status,
            StatusCode::CONFLICT
        );
        assert_eq!(
            w.json("PATCH", &path, None, change).await.status,
            StatusCode::PRECONDITION_REQUIRED
        );

        // 导入：来源 → 上传 CSV → 映射预览 → 提交
        let source = w.json("POST", "/api/v1/sources", None, json!({"label": "Sheet"})).await;
        let source_id = source.json["id"].as_str().unwrap().to_owned();
        let csv = "Date,Customer,Gross,Ref\n2026-12-02,Bar,120.50,R1\n2026-12-09,Inn,80,R2\n";
        let boundary = "XBOUNDARY";
        let form = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"source_id\"\r\n\r\n{source_id}\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"jobs.csv\"\r\n\
             Content-Type: text/csv\r\n\r\n{csv}\r\n--{boundary}--\r\n"
        );
        let staged = send(
            &w.app,
            w.req("POST", "/api/v1/imports")
                .header("idempotency-key", random_hex())
                .header("content-type", format!("multipart/form-data; boundary={boundary}"))
                .body(HttpBody::from(form))
                .unwrap(),
        )
        .await;
        assert_eq!(staged.status, StatusCode::OK, "{}", staged.json);
        assert!(staged.json.get("grid").is_none());
        let batch = staged.json["id"].as_str().unwrap().to_owned();
        let mapping = json!({"sheet": "CSV", "header_row": 1, "date_format": "iso", "duration_format": "minutes",
            "empty_expense_zero": true, "default_team_size": 1,
            "columns": [{"field": "service_date", "column": 0}, {"field": "customer", "column": 1},
                        {"field": "gross", "column": 2}, {"field": "source_key", "column": 3}]});
        let preview = w
            .json("PUT", &format!("/api/v1/imports/{batch}/mapping"), Some("1"), mapping)
            .await;
        assert_eq!(preview.status, StatusCode::OK, "{}", preview.json);
        assert_eq!(
            (preview.json["row_count"].as_i64(), preview.json["error_count"].as_i64()),
            (Some(2), Some(0))
        );
        let rows = send(
            &w.app,
            w.req("GET", &format!("/api/v1/imports/{batch}/rows"))
                .body(HttpBody::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(rows.json["items"][0]["data"]["gross_cents"], "12050");
        let selection = preview.json["selection_hash"].clone();
        let committed = w
            .json(
                "POST",
                &format!("/api/v1/imports/{batch}/commit"),
                Some("2"),
                json!({"selection_hash": selection}),
            )
            .await;
        assert_eq!(
            (committed.status, committed.json["inserted"].as_i64()),
            (StatusCode::OK, Some(2)),
            "{}",
            committed.json
        );

        // 报表与列表
        let summary = send(
            &w.app,
            w.req("GET", "/api/v1/income-summary?rate_bps=1000")
                .body(HttpBody::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(summary.json["gross_cents"], "30050", "{}", summary.json);
        assert_eq!(summary.json["tax_estimate_cents"], "3005");
        let page = send(
            &w.app,
            w.req("GET", "/api/v1/work-records?limit=2&sort=date-asc")
                .body(HttpBody::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(page.json["items"][0]["data"]["customer"], "Bakery");
        let cursor = page.json["next_cursor"].as_str().unwrap().to_owned();
        let next = send(
            &w.app,
            w.req(
                "GET",
                &format!("/api/v1/work-records?limit=2&sort=date-asc&cursor={cursor}"),
            )
            .body(HttpBody::empty())
            .unwrap(),
        )
        .await;
        assert_eq!(next.json["items"].as_array().unwrap().len(), 1);
        let wrong = send(
            &w.app,
            w.req("GET", &format!("/api/v1/work-records?limit=2&cursor={cursor}"))
                .body(HttpBody::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(wrong.status, StatusCode::UNPROCESSABLE_ENTITY, "游标属于另一个查询");
        let series = send(
            &w.app,
            w.req("GET", "/api/v1/income-series?group_by=week")
                .body(HttpBody::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(series.json["items"].as_array().unwrap().len(), 2);
        let csv = send(
            &w.app,
            w.req("GET", "/api/v1/income-export.csv")
                .body(HttpBody::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(csv.headers[header::CONTENT_TYPE], "text/csv; charset=utf-8");

        // 归档与修订
        let archived = w.json("POST", &format!("{path}/archive"), Some("2"), json!({})).await;
        assert!(archived.json["archived"].as_bool().unwrap());
        let revisions = send(
            &w.app,
            w.req("GET", &format!("{path}/revisions"))
                .body(HttpBody::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(revisions.json["items"].as_array().unwrap().len(), 3);

        // 登出后会话立即失效
        let out = send(
            &w.app,
            w.req("DELETE", "/api/v1/session").body(HttpBody::empty()).unwrap(),
        )
        .await;
        assert_eq!(out.status, StatusCode::OK);
        let after = send(&w.app, w.req("GET", "/api/v1/session").body(HttpBody::empty()).unwrap()).await;
        assert_eq!(after.status, StatusCode::UNAUTHORIZED);
    }
}
