//! Apollo 的 HTTP 部分：登录态的提取。错误、信封、请求体与审计是各服务共用的外壳，在 `hermes::http`。

use std::sync::Arc;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use jus_kernel::AccountId;

use hermes::http::AppError;

use crate::Apollo;
use apollo_core::values::AuthVersion;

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

/// 内核的值对象构造失败：400 invalid input。
pub(crate) fn invalid(_: apollo_core::values::Invalid) -> AppError {
    AppError::Invalid
}

/// 凭据集合的领域错误映射到 HTTP。
pub(crate) fn credential(e: apollo_core::credential::CredentialError) -> AppError {
    use apollo_core::credential::CredentialError as E;
    match e {
        E::LastCredential => AppError::LastCredential,
        E::PasskeyNotFound | E::ProviderNotLinked(_) => AppError::NotFound,
        E::ProviderLinked(_) | E::PasskeyExists | E::AlreadyOpen => AppError::Conflict,
        E::PasswordNotVerified | E::CounterRegression(_) | E::NotOpen => AppError::Credentials,
        E::LegacyHash | E::NothingToRehash => AppError::Invalid,
    }
}
