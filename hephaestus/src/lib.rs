//! Hephaestus 的外壳：HTTP 入口与 Postgres。规格见 `spec/hephaestus.md`，规则都在 `hephaestus-core`。
//!
//! 浏览器是另一个源上的 SPA，用 HttpOnly Cookie 保存一个 Apollo SSO 会话；每个请求都经 Apollo 的
//! 内部接口内省这个会话（`link`：单体里在进程内、每次都问，独立服务经网络、带有界的缓存），
//! 所以 Apollo 里的登出、改密、吊销授权立即（独立服务：60 秒内）生效。所有者就是 Apollo 账户。
//!
//! 本文件：配置、错误、请求与响应的形状、写事务。`session`：登录、会话、CSRF 与来源检查；
//! `link`：通往 Apollo 的链路与会话缓存；`book`：开票人、付款方、工作线；`ledger`：条目与概览；
//! `sync`：Google 连接、来源表与同步；`invoices`：发票与 PDF。独立服务的组合根是 `main.rs`（二进制 `hephaestus`）。

/// 拼出来的 SQL：只拼源码里的常量与占位符序号，值一律绑定。
macro_rules! sql {
    ($($t:tt)*) => {
        sqlx::AssertSqlSafe(format!($($t)*))
    };
}

pub mod book;
pub mod invoices;
pub mod ledger;
pub mod link;
pub mod session;
pub mod sync;

#[cfg(test)]
mod flow;

pub use link::{ApolloLink, Policy};
pub use session::Ctx;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{FromRequestParts, Query, Request};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hephaestus_core::Error;
use hermes::http::AppError;
use hmac::{Hmac, Mac};
use jus_kernel::AccountId;
use rand_core::{OsRng, RngCore};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use sqlx::{PgConnection, PgPool};

/// `[hephaestus]` 配置段。
#[derive(Clone, Deserialize)]
pub struct Config {
    /// 在 Apollo `sso_clients` 里登记的客户端 id。
    #[serde(default = "default_client")]
    pub client_id: String,
    /// Apollo 账户站上的授权页，例如 `https://account.example.com/authorize`。
    pub authorize_url: String,
    /// Hephaestus 前端的源，例如 `https://hephaestus.example.com`。
    pub public_url: String,
    /// 签名登录与 Google 回调 Cookie 的密钥，至少 32 个字符。
    pub state_secret: String,
    #[serde(default = "default_cookie")]
    pub cookie_name: String,
    #[serde(default = "secure")]
    pub cookie_secure: bool,
    /// 允许带 Origin 头访问的前端源。
    #[serde(default)]
    pub origins: Vec<String>,
}

fn default_client() -> String {
    "hephaestus".into()
}
fn default_cookie() -> String {
    "hephaestus_session".into()
}
fn secure() -> bool {
    true
}

pub struct Hephaestus {
    pub(crate) db: PgPool,
    pub(crate) apollo: ApolloLink,
    pub(crate) config: Config,
    attempts: Mutex<HashMap<IpAddr, (u32, Instant)>>,
}

impl Hephaestus {
    pub fn new(db: PgPool, apollo: ApolloLink, mut config: Config) -> anyhow::Result<Arc<Self>> {
        if config.state_secret.len() < 32 {
            anyhow::bail!("hephaestus.state_secret needs at least 32 characters");
        }
        for raw in [&config.authorize_url, &config.public_url] {
            let u = url::Url::parse(raw)?;
            let local = matches!(u.host_str(), Some("localhost" | "127.0.0.1"));
            if u.scheme() != "https" && !local {
                anyhow::bail!("{raw} must be https");
            }
        }
        config.public_url = config.public_url.trim_end_matches('/').to_owned();
        Ok(Arc::new(Self {
            db,
            apollo,
            config,
            attempts: Mutex::default(),
        }))
    }

    pub fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .merge(session::routes())
            .merge(book::routes())
            .merge(ledger::routes())
            .merge(sync::routes())
            .merge(invoices::routes())
            .layer(axum::middleware::from_fn_with_state(self.clone(), session::guard))
            .layer(axum::extract::DefaultBodyLimit::max(1 << 20))
            .with_state(self.clone())
    }

    /// Apollo 的内部接口是否可达（独立服务的就绪报告用；不影响就绪）。
    pub async fn apollo_reachable(&self) -> bool {
        self.apollo.ping().await
    }

    pub(crate) fn sign(&self, raw: &str) -> String {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(self.config.state_secret.as_bytes()).expect("any key");
        mac.update(raw.as_bytes());
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    }

    pub(crate) fn verify(&self, signed: &str) -> Option<String> {
        let (raw, sig) = signed.split_once('.')?;
        let expected = self.sign(raw);
        hermes::http::same(sig.as_bytes(), expected.as_bytes()).then(|| raw.to_owned())
    }

    pub(crate) fn cookie(&self, name: &str, value: &str, path: &str, max_age: i64) -> HeaderValue {
        let secure = if self.config.cookie_secure { "; Secure" } else { "" };
        HeaderValue::from_str(&format!(
            "{name}={value}; Path={path}; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}"
        ))
        .expect("cookie is ASCII")
    }

    /// 登录入口每个 IP 每分钟最多 10 次。
    fn allow(&self, ip: Option<IpAddr>) -> bool {
        let Some(ip) = ip else { return true };
        let mut attempts = self.attempts.lock().expect("not poisoned");
        let now = Instant::now();
        attempts.retain(|_, (_, until)| *until > now);
        if attempts.len() > 10_000 {
            return false;
        }
        let entry = attempts.entry(ip).or_insert((0, now + Duration::from_secs(60)));
        entry.0 += 1;
        entry.0 <= 10
    }

    /// 一个写事务：同一所有者的写操作串行执行，读到的就是提交前不会再变的状态。
    pub(crate) async fn write(&self, owner: AccountId) -> HResult<sqlx::Transaction<'static, sqlx::Postgres>> {
        let mut tx = self.db.begin().await?;
        lock_owner(&mut tx, owner).await?;
        Ok(tx)
    }
}

/// id 以字符串进出 JSON（int64 在浏览器里会丢精度）。
pub(crate) fn id_str<S: serde::Serializer>(v: &i64, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&v.to_string())
}

pub(crate) fn opt_id_str<S: serde::Serializer>(v: &Option<i64>, s: S) -> Result<S::Ok, S::Error> {
    match v {
        Some(n) => s.serialize_str(&n.to_string()),
        None => s.serialize_none(),
    }
}

pub(crate) fn owner_id(owner: AccountId) -> i64 {
    owner.get() as i64
}

/// 同一所有者的写操作串行执行（事务级咨询锁，命名空间 7 只给 Hephaestus 用）。
pub(crate) async fn lock_owner(tx: &mut PgConnection, owner: AccountId) -> HResult<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(7, ($1 % 2147483647)::int)")
        .bind(owner_id(owner))
        .execute(tx)
        .await?;
    Ok(())
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn random_hex() -> String {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    hex(&b)
}

// ───────────────────────────── 错误 ─────────────────────────────

/// 对前端的错误形状与 Go 版一致：`{"code","message","request_id","field_errors":[]}`。
#[derive(Debug)]
pub struct HError(pub Error);

pub type HResult<T> = Result<T, HError>;

impl HError {
    pub fn unavailable(e: impl std::fmt::Display) -> Self {
        tracing::error!(reason = %e, "hephaestus request failed");
        Self(Error::new("UNAVAILABLE", "income service unavailable"))
    }
}

impl From<Error> for HError {
    fn from(e: Error) -> Self {
        Self(e)
    }
}

impl From<sqlx::Error> for HError {
    fn from(e: sqlx::Error) -> Self {
        match &e {
            sqlx::Error::RowNotFound => Self(Error::not_found()),
            sqlx::Error::Database(d) if d.is_unique_violation() => Self(Error::stale()),
            // 复合外键挡住了别的账户（或不存在）的 id
            sqlx::Error::Database(d) if d.is_foreign_key_violation() => Self(Error::invalid("unknown reference")),
            _ => Self::unavailable(e),
        }
    }
}

impl From<AppError> for HError {
    fn from(e: AppError) -> Self {
        Self(match e {
            AppError::Credentials => Error::new("UNAUTHENTICATED", "Apollo login required"),
            AppError::Forbidden => Error::new("FORBIDDEN", "Apollo denied subsystem access"),
            AppError::Invalid => Error::invalid("invalid request"),
            AppError::NotFound => Error::not_found(),
            other => return Self::unavailable(format!("{other:?}")),
        })
    }
}

impl IntoResponse for HError {
    fn into_response(self) -> Response {
        let status = match self.0.code {
            "INVALID_ARGUMENT" => StatusCode::UNPROCESSABLE_ENTITY,
            "NOT_FOUND" => StatusCode::NOT_FOUND,
            "UNAUTHENTICATED" => StatusCode::UNAUTHORIZED,
            "FORBIDDEN" => StatusCode::FORBIDDEN,
            "VERSION_CONFLICT" | "CONFLICT" => StatusCode::CONFLICT,
            "PRECONDITION_REQUIRED" => StatusCode::PRECONDITION_REQUIRED,
            "TOO_LARGE" => StatusCode::PAYLOAD_TOO_LARGE,
            "RATE_LIMITED" => StatusCode::TOO_MANY_REQUESTS,
            _ => StatusCode::SERVICE_UNAVAILABLE,
        };
        let body = json!({ "code": self.0.code, "message": self.0.message, "field_errors": [] });
        let mut res = (status, Json(body)).into_response();
        res.extensions_mut().insert(hermes::http::Outcome(outcome(self.0.code)));
        res
    }
}

/// 审计里的结果名：错误码的小写形式（静态表，避免为每个请求分配字符串）。
fn outcome(code: &str) -> &'static str {
    match code {
        "INVALID_ARGUMENT" => "invalid",
        "NOT_FOUND" => "not_found",
        "UNAUTHENTICATED" => "denied",
        "FORBIDDEN" => "forbidden",
        "VERSION_CONFLICT" => "version_conflict",
        "CONFLICT" => "conflict",
        "PRECONDITION_REQUIRED" => "precondition_required",
        "TOO_LARGE" => "too_large",
        "RATE_LIMITED" => "rate_limited",
        _ => "error",
    }
}

/// JSON 响应；对象里有 `version` 时同时给出 ETag，前端用它做 If-Match。
pub struct Out<T>(pub T);

impl<T: Serialize> IntoResponse for Out<T> {
    fn into_response(self) -> Response {
        let value = match serde_json::to_value(&self.0) {
            Ok(v) => v,
            Err(e) => return HError::unavailable(e).into_response(),
        };
        let mut res = Json(&value).into_response();
        if let Some(v) = value.get("version").and_then(Value::as_str).filter(|v| !v.is_empty())
            && let Ok(tag) = HeaderValue::from_str(&format!("\"{v}\""))
        {
            res.headers_mut().insert(header::ETAG, tag);
        }
        res
    }
}

/// 查询参数解析失败统一为 422，不把 serde 的细节透露出去。
pub struct Params<T>(pub T);

impl<T: DeserializeOwned, S: Send + Sync> FromRequestParts<S> for Params<T> {
    type Rejection = HError;
    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, HError> {
        Query::<T>::from_request_parts(parts, state)
            .await
            .map(|Query(v)| Self(v))
            .map_err(|_| Error::invalid("invalid request fields").into())
    }
}

/// JSON 请求体；空体视为 `{}`。
pub struct Body<T>(pub T);

impl<T: DeserializeOwned, S: Send + Sync> axum::extract::FromRequest<S> for Body<T> {
    type Rejection = HError;
    async fn from_request(req: Request, state: &S) -> Result<Self, HError> {
        let bytes = axum::body::Bytes::from_request(req, state)
            .await
            .map_err(|_| HError(Error::new("TOO_LARGE", "request body is too large")))?;
        let raw = if bytes.is_empty() { &b"{}"[..] } else { &bytes[..] };
        serde_json::from_slice(raw)
            .map(Self)
            .map_err(|_| Error::invalid("invalid request fields").into())
    }
}
