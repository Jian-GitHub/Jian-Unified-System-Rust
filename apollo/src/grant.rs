//! 子系统令牌：签发、列出、吊销，JWKS 公钥，以及供其他上下文调用的在线校验。
//!
//! 令牌是 EdDSA 签名的 JWT，子系统可以只拿 JWKS 公钥离线验签；
//! 需要实时吊销语义时，同进程的上下文调用 [`check`]，它同时核对吊销、到期、认证版本与权限。

use std::sync::Arc;
use std::time::Duration;

use apollo_core::grant::{Grant, GrantId};
use apollo_core::values::{AuthVersion, Label, Scope};
use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use jus_kernel::AccountId;
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::Apollo;
use crate::account::date_json;
use crate::http::{Session, invalid};
use crate::passkey::PageReq;
use crate::store::{self, from_time, to_time};
use hermes::http::{AppError, AppResult, Body, Data, activity, done};

pub fn routes() -> Router<Arc<Apollo>> {
    Router::new()
        .route(
            "/v1/account/security/GenerateSubsystemToken",
            activity("apollo.grant.issue", post(generate)),
        )
        .route(
            "/v1/account/security/GetTenSubsystemTokens",
            activity("apollo.grant.list", post(list)),
        )
        .route(
            "/v1/account/security/RemoveSubsystemToken",
            activity("apollo.grant.revoke", post(remove)),
        )
        .route("/.well-known/jwks.json", get(jwks))
}

#[derive(Deserialize)]
struct GenerateReq {
    #[serde(default)]
    name: String,
    scope: Vec<u8>,
}

/// 未命名的令牌取 5 个大写十六进制字符作名字（Go 版取 UUID 的前 5 位，效果相同）。
fn default_name() -> String {
    format!("{:05X}", OsRng.next_u32() & 0xF_FFFF)
}

async fn generate(
    State(apollo): State<Arc<Apollo>>,
    s: Session,
    Body(req): Body<GenerateReq>,
) -> AppResult<Data<Value>> {
    let name = if req.name.trim().is_empty() {
        default_name()
    } else {
        req.name
    };
    let label = Label::parse(&name).map_err(invalid)?;
    // 每一项必须是单个已知位；组合由并集得到（INV-05）。
    let scope = req
        .scope
        .iter()
        .map(|b| Scope::from_bits(*b).filter(|s| s.bits().is_power_of_two()))
        .try_fold(None::<Scope>, |acc, s| s.map(|s| Some(acc.map_or(s, |a| a.union(s)))))
        .flatten()
        .ok_or(AppError::Invalid)?;
    let (grant, value) = issue(&apollo, s.account, label, scope).await?;
    Ok(Data(json!({ "token": view(&grant, value) })))
}

/// 签发并保存一个令牌。SSO 交换时也用它为浏览器会话签发 Hephaestus 授权。
pub(crate) async fn issue(
    apollo: &Apollo,
    account: AccountId,
    name: Label,
    scope: Scope,
) -> AppResult<(Grant, String)> {
    let now = apollo.now();
    let lifetime = Duration::from_secs(apollo.config.grant_days * 86_400);
    let version = AuthVersion::new(
        store::auth_version(&apollo.db, account)
            .await?
            .ok_or(AppError::Credentials)?,
    );
    let expires = now.plus(lifetime);
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO apollo.grant_token (account_id, name, scope, issued_at, expires_at, issued_under)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(account.get() as i64)
    .bind(name.as_str())
    .bind(i16::from(scope.bits()))
    .bind(to_time(now))
    .bind(to_time(expires))
    .bind(version.get() as i64)
    .fetch_one(&apollo.db)
    .await?;
    let grant_id = GrantId::new(id as u64).ok_or(AppError::unavailable("zero grant id"))?;
    let grant = Grant::issue(grant_id, account, name, scope, now, lifetime, version).map_err(AppError::unavailable)?;
    let value = apollo.tokens.issue_grant(account, id as u64, scope, now, expires);
    Ok((grant, value))
}

/// 测试辅助：造一个最小账户并签发一个子系统令牌，供其他上下文的集成测试使用。
#[doc(hidden)]
pub async fn grant_for_tests(apollo: &Apollo, scope: Scope) -> (AccountId, String) {
    let id: i64 = sqlx::query_scalar("SELECT nextval('apollo.account_id')")
        .fetch_one(&apollo.db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO apollo.account (id, language) VALUES ($1, 'en')")
        .bind(id)
        .execute(&apollo.db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO apollo.credential_view (account_id, auth_version, has_password) VALUES ($1, 0, false)")
        .bind(id)
        .execute(&apollo.db)
        .await
        .unwrap();
    let account = AccountId::new(id as u64).unwrap();
    let (_, token) = issue(apollo, account, Label::parse("test").unwrap(), scope)
        .await
        .unwrap();
    (account, token)
}

fn view(g: &Grant, value: String) -> Value {
    json!({
        "id": g.id().get().to_string(),
        "value": value,
        "name": g.name().as_str(),
        "date": date_json(Some(to_time(g.issued_at()))),
    })
}

fn restore(r: &PgRow) -> AppResult<Grant> {
    let bad = || AppError::unavailable("invalid grant row");
    Ok(Grant::restore(
        GrantId::new(r.get::<i64, _>("id") as u64).ok_or_else(bad)?,
        store::id(r.get("account_id"))?,
        Label::parse(&r.get::<String, _>("name")).map_err(|_| bad())?,
        Scope::from_bits(r.get::<i16, _>("scope") as u8).ok_or_else(bad)?,
        from_time(r.get("issued_at")),
        from_time(r.get("expires_at")),
        AuthVersion::new(r.get::<i64, _>("issued_under") as u64),
        r.get("revoked"),
    ))
}

/// 列表不再返回令牌本身：令牌只在签发时出现一次，库里也不保存。`value` 字段保留为空串以兼容前端。
async fn list(State(apollo): State<Arc<Apollo>>, s: Session, Body(req): Body<PageReq>) -> AppResult<Data<Value>> {
    if !(1..=100_000).contains(&req.page) {
        return Err(AppError::Invalid);
    }
    let rows = sqlx::query(
        "SELECT * FROM apollo.grant_token WHERE account_id = $1 AND NOT revoked AND expires_at > now()
         ORDER BY issued_at DESC, id DESC LIMIT 10 OFFSET $2",
    )
    .bind(s.account.get() as i64)
    .bind((req.page - 1) * 10)
    .fetch_all(&apollo.db)
    .await?;
    let tokens = rows
        .iter()
        .map(|r| restore(r).map(|g| view(&g, String::new())))
        .collect::<AppResult<Vec<_>>>()?;
    Ok(Data(json!({ "tokens": tokens })))
}

#[derive(Deserialize)]
struct IdReq {
    id: String,
}

async fn remove(State(apollo): State<Arc<Apollo>>, s: Session, Body(req): Body<IdReq>) -> AppResult<Data<Value>> {
    let id: i64 = req.id.parse().map_err(|_| AppError::Invalid)?;
    revoke(&apollo, s.account, id).await?;
    Ok(done())
}

pub(crate) async fn revoke(apollo: &Apollo, account: AccountId, id: i64) -> AppResult<()> {
    let row = sqlx::query("SELECT * FROM apollo.grant_token WHERE id = $1 AND account_id = $2 FOR UPDATE")
        .bind(id)
        .bind(account.get() as i64)
        .fetch_optional(&apollo.db)
        .await?
        .ok_or(AppError::NotFound)?;
    let mut grant = restore(&row)?;
    grant.revoke();
    sqlx::query("UPDATE apollo.grant_token SET revoked = $2 WHERE id = $1")
        .bind(id)
        .bind(grant.is_revoked())
        .execute(&apollo.db)
        .await?;
    Ok(())
}

async fn jwks(State(apollo): State<Arc<Apollo>>) -> Json<Value> {
    Json(apollo.tokens.jwks())
}

/// 在线校验一个子系统令牌：签名、吊销、到期、认证版本、权限（INV-05、INV-06）。
pub async fn check(apollo: &Apollo, token: &str, required: Scope) -> AppResult<AccountId> {
    let claims = apollo.tokens.verify_grant(token).ok_or(AppError::Credentials)?;
    let row = sqlx::query("SELECT * FROM apollo.grant_token WHERE id = $1 AND account_id = $2")
        .bind(claims.token_id as i64)
        .bind(claims.id as i64)
        .fetch_optional(&apollo.db)
        .await?
        .ok_or(AppError::Credentials)?;
    let grant = restore(&row)?;
    let current = AuthVersion::new(
        store::auth_version(&apollo.db, grant.owner())
            .await?
            .ok_or(AppError::Credentials)?,
    );
    grant.check(apollo.now(), current, required).map_err(|e| match e {
        apollo_core::grant::Denied::InsufficientScope => AppError::Forbidden,
        _ => AppError::Credentials,
    })?;
    Ok(grant.owner())
}
