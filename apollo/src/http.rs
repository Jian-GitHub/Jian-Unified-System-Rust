//! HTTP 的公共部分：错误、响应信封、请求体与登录态的提取。
//!
//! 对前端的 v1 契约与 Go 版逐字节保持一致：
//! 成功是 `200 {"code":200,"message":"success","data":…}`；
//! 失败是对应的 HTTP 状态码加 `{"code":状态码,"message":…}`。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::Json;
use axum::extract::{ConnectInfo, FromRequest, FromRequestParts, Request};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use jus_kernel::AccountId;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;

use crate::Apollo;
use apollo_core::values::AuthVersion;

/// 应用层的全部失败。传输层只在这里做一次映射。
#[derive(Debug)]
pub enum AppError {
    /// 输入不合法（值对象构造失败、JSON 解析失败）。
    Invalid,
    /// 凭证错误、令牌过期或认证版本不符。对外从不区分“账户不存在”与“密码错误”。
    Credentials,
    /// 人机验证失败。
    Challenge,
    /// 权限不足、SSO 客户端已停用。
    Forbidden,
    /// 只用于调用者自己的资源。
    NotFound,
    /// 邮箱已注册、外部身份已被占用。
    Conflict,
    /// INV-01：不能移除最后一种登录方式。
    LastCredential,
    /// 数据库或第三方暂时不可用。
    Unavailable(String),
}

impl AppError {
    pub fn unavailable(e: impl std::fmt::Display) -> Self {
        Self::Unavailable(e.to_string())
    }

    fn status_and_message(&self) -> (StatusCode, &'static str) {
        match self {
            Self::Invalid => (StatusCode::BAD_REQUEST, "invalid input"),
            Self::Credentials => (StatusCode::UNAUTHORIZED, "invalid credentials"),
            Self::Challenge => (StatusCode::UNAUTHORIZED, "challenge rejected"),
            Self::Forbidden => (StatusCode::FORBIDDEN, "access denied"),
            Self::NotFound => (StatusCode::NOT_FOUND, "resource not found"),
            Self::Conflict => (StatusCode::CONFLICT, "resource already exists"),
            Self::LastCredential => (StatusCode::CONFLICT, "at least one login credential is required"),
            Self::Unavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, "service unavailable"),
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        if let Self::Unavailable(reason) = &self {
            tracing::error!(%reason, "request failed");
        }
        let (status, message) = self.status_and_message();
        (status, Json(json!({ "code": status.as_u16(), "message": message }))).into_response()
    }
}

impl From<sqlx::Error> for AppError {
    fn from(e: sqlx::Error) -> Self {
        match &e {
            sqlx::Error::RowNotFound => Self::NotFound,
            sqlx::Error::Database(d) if d.is_unique_violation() => Self::Conflict,
            _ => Self::unavailable(e),
        }
    }
}

impl From<apollo_core::values::Invalid> for AppError {
    fn from(_: apollo_core::values::Invalid) -> Self {
        Self::Invalid
    }
}

impl From<apollo_core::credential::CredentialError> for AppError {
    fn from(e: apollo_core::credential::CredentialError) -> Self {
        use apollo_core::credential::CredentialError as E;
        match e {
            E::LastCredential => Self::LastCredential,
            E::PasskeyNotFound | E::ProviderNotLinked(_) => Self::NotFound,
            E::ProviderLinked(_) | E::PasskeyExists | E::AlreadyOpen => Self::Conflict,
            E::PasswordNotVerified | E::CounterRegression(_) | E::NotOpen => Self::Credentials,
            E::LegacyHash | E::NothingToRehash => Self::Invalid,
        }
    }
}

pub type AppResult<T> = Result<T, AppError>;

/// 成功响应的信封。
pub struct Data<T>(pub T);

impl<T: Serialize> IntoResponse for Data<T> {
    fn into_response(self) -> Response {
        Json(json!({ "code": 200, "message": "success", "data": self.0 })).into_response()
    }
}

/// `{"ok": true}`，Go 版大量接口的返回体。
pub fn done() -> Data<serde_json::Value> {
    Data(json!({ "ok": true }))
}

/// JSON 请求体。任何解析失败都统一为 400 invalid input，不把 serde 的细节透露出去。
pub struct Body<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for Body<T> {
    type Rejection = AppError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = axum::body::Bytes::from_request(req, state)
            .await
            .map_err(|_| AppError::Invalid)?;
        // 允许空体当作 {}：Go 版的 Empty 请求前端有时不带体。
        let bytes = if bytes.is_empty() {
            axum::body::Bytes::from_static(b"{}")
        } else {
            bytes
        };
        serde_json::from_slice(&bytes).map(Body).map_err(|_| AppError::Invalid)
    }
}

/// 已登录的账户。从 `Authorization: Bearer <jwt>` 中取出，并核对当前认证版本（INV-06）。
pub struct Session {
    pub account: AccountId,
    pub auth_version: AuthVersion,
}

impl FromRequestParts<Arc<Apollo>> for Session {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, apollo: &Arc<Apollo>) -> Result<Self, Self::Rejection> {
        let raw = parts
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .ok_or(AppError::Credentials)?;
        let token = raw.strip_prefix("Bearer ").unwrap_or(raw);
        apollo.authenticate(token).await
    }
}

/// 客户端 IP：与 Go 版一致，依次信任 CF-Connecting-IP、X-Forwarded-For 第一项、X-Real-IP、对端地址。
pub struct ClientIp(pub Option<IpAddr>);

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
        Ok(ClientIp(client_ip(&parts.headers).or(peer)))
    }
}

fn client_ip(headers: &HeaderMap) -> Option<IpAddr> {
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).map(str::trim);
    header("cf-connecting-ip")
        .or_else(|| {
            header("x-forwarded-for")
                .and_then(|v| v.split(',').next())
                .map(str::trim)
        })
        .or_else(|| header("x-real-ip"))
        .and_then(|v| v.parse().ok())
}
