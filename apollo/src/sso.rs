//! 浏览器 SSO（授权码 + PKCE）与 Google Sheets 代理。
//!
//! Hephaestus 是另一个源（origin）上的浏览器应用：用户在 Apollo 授权，Hephaestus 的服务端换取不透明会话令牌。
//! 在模块化单体里，Hephaestus 直接调用 [`introspect`] 与 [`sheets`]；HTTP 路由保留给进程外的客户端。

use std::sync::Arc;

use apollo_core::ceremony::{Ceremony, CeremonyId, SheetsConnect, SheetsConnectPayload, SsoCode, SsoCodePayload};
use apollo_core::credential::CredentialCommand;
use apollo_core::values::{AuthVersion, Label, Scope};
use axum::Router;
use axum::extract::State;
use axum::routing::post;
use jus_kernel::AccountId;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;
use time::format_description::well_known::Rfc3339;
use url::Url;

use crate::Apollo;
use crate::crypto::{pkce_challenge, random_token, same, sha256_hex};
use crate::http::{AppError, AppResult, Body, Data, Session, done};
use crate::oauth::authorize_url;
use crate::store::{self, Codec, to_time};

pub fn routes() -> Router<Arc<Apollo>> {
    Router::new()
        .route("/v1/sso/logout", post(logout))
        .route("/v1/sso/authorize", post(authorize))
        .route("/v1/sso/exchange", post(exchange_route))
        .route("/v1/sso/introspect", post(introspect_route))
        .route("/v1/sso/revoke", post(revoke_route))
        .route("/v1/sso/google-sheets", post(sheets_route))
}

#[derive(Clone, Deserialize)]
pub struct ClientConfig {
    pub id: String,
    pub secret: String,
    pub redirect_uris: Vec<String>,
    /// 当前只有 Hephaestus（4）。
    pub scope: u8,
    #[serde(default = "enabled")]
    pub enabled: bool,
}

fn enabled() -> bool {
    true
}

const SESSION_HOURS: i64 = 8;

/// 会话内省的结果。字段名与 Go 版 SSOSessionResp 一致。
#[derive(Serialize, Clone, Debug)]
pub struct SessionView {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub token: String,
    pub subject: String,
    pub display_name: String,
    pub csrf_token: String,
    pub expires_at: String,
    pub scope: u8,
    #[serde(skip)]
    pub account: Option<AccountId>,
}

fn is_proof(raw: &str) -> bool {
    raw.len() == 43 && raw.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_verifier(raw: &str) -> bool {
    (43..=128).contains(&raw.len()) && raw.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}

impl Apollo {
    /// 认出一个 SSO 客户端。`secret` 为 None 时只查身份不验密钥（浏览器授权阶段）。
    fn client(&self, id: &str, secret: Option<&str>) -> AppResult<&ClientConfig> {
        let c = self
            .config
            .sso_clients
            .iter()
            .find(|c| c.id == id)
            .ok_or(AppError::Credentials)?;
        if secret.is_some_and(|s| !same(s.as_bytes(), c.secret.as_bytes())) {
            return Err(AppError::Credentials);
        }
        if !c.enabled {
            return Err(AppError::Forbidden);
        }
        Ok(c)
    }
}

impl Codec for SsoCode {
    fn encode(p: &SsoCodePayload) -> Value {
        json!({ "account": p.account.get(), "auth_version": p.auth_version.get(), "client": p.client_id,
                "redirect": p.redirect_uri, "challenge": p.code_challenge })
    }
    fn decode(v: &Value) -> Option<SsoCodePayload> {
        Some(SsoCodePayload {
            account: AccountId::new(v["account"].as_u64()?)?,
            auth_version: AuthVersion::new(v["auth_version"].as_u64()?),
            client_id: v["client"].as_str()?.to_owned(),
            redirect_uri: v["redirect"].as_str()?.to_owned(),
            code_challenge: v["challenge"].as_str()?.to_owned(),
        })
    }
}

impl Codec for SheetsConnect {
    fn encode(p: &SheetsConnectPayload) -> Value {
        json!({ "account": p.account.get(), "verifier": p.pkce_verifier })
    }
    fn decode(v: &Value) -> Option<SheetsConnectPayload> {
        Some(SheetsConnectPayload {
            account: AccountId::new(v["account"].as_u64()?)?,
            pkce_verifier: v["verifier"].as_str()?.to_owned(),
        })
    }
}

// ───────────────────────────── 浏览器授权 ─────────────────────────────

/// 全局登出：认证版本前进，所有账户令牌、SSO 会话与子系统令牌一并失效。
async fn logout(State(apollo): State<Arc<Apollo>>, s: Session) -> AppResult<Data<Value>> {
    apollo
        .execute(s.account, |_| Ok(CredentialCommand::RevokeAllSessions))
        .await?;
    sqlx::query("DELETE FROM apollo.sso_session WHERE account_id = $1")
        .bind(s.account.get() as i64)
        .execute(&apollo.db)
        .await?;
    Ok(done())
}

#[derive(Deserialize)]
struct AuthorizeReq {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
}

async fn authorize(
    State(apollo): State<Arc<Apollo>>,
    s: Session,
    Body(req): Body<AuthorizeReq>,
) -> AppResult<Data<Value>> {
    let c = apollo.client(&req.client_id, None)?;
    if !c.redirect_uris.contains(&req.redirect_uri) || !is_proof(&req.code_challenge) {
        return Err(AppError::Invalid);
    }
    let code = CeremonyId::parse(&random_token()).expect("random token");
    let payload = SsoCodePayload {
        account: s.account,
        auth_version: s.auth_version,
        client_id: req.client_id,
        redirect_uri: req.redirect_uri,
        code_challenge: req.code_challenge,
    };
    store::put_ceremony(
        &apollo.db,
        &Ceremony::<SsoCode>::start(code.clone(), apollo.now(), payload),
        Some(s.account),
    )
    .await?;
    Ok(Data(json!({ "code": code.as_str() })))
}

// ───────────────────────────── 客户端服务端调用 ─────────────────────────────

/// 授权码换会话。成功时同时签发一个 Hephaestus 子系统授权，用户可在 Apollo 里看到并吊销它。
pub async fn exchange(
    apollo: &Apollo,
    client: &str,
    secret: &str,
    code: &str,
    redirect: &str,
    verifier: &str,
) -> AppResult<SessionView> {
    let c = apollo.client(client, Some(secret))?.clone();
    if !is_proof(code) || !is_verifier(verifier) {
        return Err(AppError::Credentials);
    }
    let (a, _) = store::take_ceremony::<SsoCode>(&apollo.db, code, apollo.now()).await?;
    let challenge_ok = same(a.code_challenge.as_bytes(), pkce_challenge(verifier).as_bytes());
    if a.client_id != client || a.redirect_uri != redirect || !challenge_ok {
        return Err(AppError::Credentials);
    }
    if store::auth_version(&apollo.db, a.account).await? != Some(a.auth_version.get()) {
        return Err(AppError::Credentials);
    }
    let scope = Scope::from_bits(c.scope).ok_or(AppError::unavailable("bad client scope"))?;
    let (grant, _) = crate::grant::issue(apollo, a.account, Label::parse("Hephaestus browser")?, scope).await?;
    let token = random_token();
    let expires = (to_time(apollo.now()) + time::Duration::hours(SESSION_HOURS)).min(to_time(grant.expires_at()));
    sqlx::query(
        "INSERT INTO apollo.sso_session (token_hash, client_id, account_id, auth_version, grant_id, csrf, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(sha256_hex(&token))
    .bind(client)
    .bind(a.account.get() as i64)
    .bind(a.auth_version.get() as i64)
    .bind(grant.id().get() as i64)
    .bind(random_token())
    .bind(expires)
    .execute(&apollo.db)
    .await?;
    let mut view = introspect(apollo, client, secret, &token).await?;
    view.token = token;
    Ok(view)
}

/// 会话是否仍然有效：未过期、认证版本未变、背后的子系统授权未被吊销且权限覆盖客户端。
pub async fn introspect(apollo: &Apollo, client: &str, secret: &str, token: &str) -> AppResult<SessionView> {
    let c = apollo.client(client, Some(secret))?;
    if !is_proof(token) {
        return Err(AppError::Credentials);
    }
    let row =
        sqlx::query("SELECT * FROM apollo.sso_session WHERE token_hash = $1 AND client_id = $2 AND expires_at > now()")
            .bind(sha256_hex(token))
            .bind(client)
            .fetch_optional(&apollo.db)
            .await?
            .ok_or(AppError::Credentials)?;
    let account = store::id(row.get("account_id"))?;
    if store::auth_version(&apollo.db, account).await? != Some(row.get::<i64, _>("auth_version") as u64) {
        return Err(AppError::Credentials);
    }
    let active: Option<i16> = sqlx::query_scalar(
        "SELECT scope FROM apollo.grant_token WHERE id = $1 AND account_id = $2 AND NOT revoked AND expires_at > now()",
    )
    .bind(row.get::<i64, _>("grant_id"))
    .bind(account.get() as i64)
    .fetch_optional(&apollo.db)
    .await?;
    let held = active
        .and_then(|s| Scope::from_bits(s as u8))
        .ok_or(AppError::Credentials)?;
    let wanted = Scope::from_bits(c.scope).ok_or(AppError::Forbidden)?;
    if !held.contains(wanted) {
        return Err(AppError::Forbidden);
    }
    let (given, _, family) = store::raw_name(&apollo.db, account).await?;
    let expires: time::OffsetDateTime = row.get("expires_at");
    Ok(SessionView {
        token: String::new(),
        subject: account.to_string(),
        display_name: format!("{given} {family}").trim().to_owned(),
        csrf_token: row.get("csrf"),
        expires_at: expires.format(&Rfc3339).unwrap_or_default(),
        scope: c.scope,
        account: Some(account),
    })
}

/// 结束一个会话并吊销它背后的授权。停用的客户端也必须能关闭自己的会话，所以不检查 enabled。
pub async fn revoke(apollo: &Apollo, client: &str, secret: &str, token: &str) -> AppResult<()> {
    let c = apollo
        .config
        .sso_clients
        .iter()
        .find(|c| c.id == client)
        .ok_or(AppError::Credentials)?;
    if !same(secret.as_bytes(), c.secret.as_bytes()) {
        return Err(AppError::Credentials);
    }
    if !is_proof(token) {
        return Ok(());
    }
    let row = sqlx::query(
        "DELETE FROM apollo.sso_session WHERE token_hash = $1 AND client_id = $2 RETURNING account_id, grant_id",
    )
    .bind(sha256_hex(token))
    .bind(client)
    .fetch_optional(&apollo.db)
    .await?;
    if let Some(row) = row {
        let _ = crate::grant::revoke(apollo, store::id(row.get("account_id"))?, row.get("grant_id")).await;
    }
    Ok(())
}

#[derive(Deserialize)]
struct ExchangeReq {
    client_id: String,
    client_secret: String,
    code: String,
    redirect_uri: String,
    code_verifier: String,
}

async fn exchange_route(State(apollo): State<Arc<Apollo>>, Body(r): Body<ExchangeReq>) -> AppResult<Data<SessionView>> {
    Ok(Data(
        exchange(
            &apollo,
            &r.client_id,
            &r.client_secret,
            &r.code,
            &r.redirect_uri,
            &r.code_verifier,
        )
        .await?,
    ))
}

#[derive(Deserialize)]
struct TokenReq {
    client_id: String,
    client_secret: String,
    token: String,
}

async fn introspect_route(State(apollo): State<Arc<Apollo>>, Body(r): Body<TokenReq>) -> AppResult<Data<SessionView>> {
    Ok(Data(
        introspect(&apollo, &r.client_id, &r.client_secret, &r.token).await?,
    ))
}

async fn revoke_route(State(apollo): State<Arc<Apollo>>, Body(r): Body<TokenReq>) -> AppResult<Data<Value>> {
    revoke(&apollo, &r.client_id, &r.client_secret, &r.token).await?;
    Ok(done())
}

// ───────────────────────────── Google Sheets 代理 ─────────────────────────────
// Google 的 refresh token 永不离开 Apollo（FR-11）。授权必须来自账户已绑定的那个 Google 身份。

const SHEETS_SCOPE: &str = "https://www.googleapis.com/auth/spreadsheets.readonly";

#[derive(Serialize, Default, Debug)]
pub struct SheetsResult {
    pub url: String,
    pub bound: bool,
    pub connected: bool,
    pub rows: Vec<Vec<String>>,
}

/// Sheets 的一次操作：status、start、finish、read、disconnect。
pub enum SheetsAction<'a> {
    Status,
    Start,
    Finish { state: &'a str, code: &'a str },
    Read { spreadsheet: &'a str, range: &'a str },
    Disconnect,
}

/// 账户绑定的 Google 身份 (行 id, subject)。
async fn google_identity(apollo: &Apollo, account: AccountId) -> AppResult<Option<(i64, String)>> {
    let row = sqlx::query("SELECT id, subject FROM apollo.identity WHERE account_id = $1 AND provider = 'google'")
        .bind(account.get() as i64)
        .fetch_optional(&apollo.db)
        .await?;
    Ok(row.map(|r| (r.get(0), r.get(1))))
}

pub async fn sheets(apollo: &Apollo, account: AccountId, action: SheetsAction<'_>) -> AppResult<SheetsResult> {
    let mut out = SheetsResult::default();
    let config = apollo
        .config
        .sheets
        .as_ref()
        .ok_or(AppError::unavailable("Google Sheets is not configured"))?;
    let id = account.get() as i64;
    if let SheetsAction::Disconnect = action {
        sqlx::query("DELETE FROM apollo.google_connection WHERE account_id = $1")
            .bind(id)
            .execute(&apollo.db)
            .await?;
        return Ok(out);
    }
    let Some((identity_id, subject)) = google_identity(apollo, account).await? else {
        return if let SheetsAction::Status = action {
            Ok(out)
        } else {
            Err(AppError::Forbidden)
        };
    };
    out.bound = true;
    let connection = sqlx::query("SELECT identity_id, refresh FROM apollo.google_connection WHERE account_id = $1")
        .bind(id)
        .fetch_optional(&apollo.db)
        .await?
        .filter(|r| r.get::<i64, _>(0) == identity_id)
        .and_then(|r| apollo.vault.open(&r.get::<String, _>(1)));

    match action {
        SheetsAction::Status => out.connected = connection.is_some(),
        SheetsAction::Start => {
            let state = CeremonyId::parse(&random_token()).expect("random token");
            let verifier = random_token();
            let url = authorize_url(
                config
                    .auth_url
                    .as_deref()
                    .unwrap_or("https://accounts.google.com/o/oauth2/v2/auth"),
                config,
                &format!("openid https://www.googleapis.com/auth/userinfo.profile {SHEETS_SCOPE}"),
                state.as_str(),
                &verifier,
            );
            let mut url = Url::parse(&url).map_err(AppError::unavailable)?;
            url.query_pairs_mut()
                .append_pair("access_type", "offline")
                .append_pair("include_granted_scopes", "true")
                .append_pair("prompt", "consent");
            let payload = SheetsConnectPayload {
                account,
                pkce_verifier: verifier,
            };
            store::put_ceremony(
                &apollo.db,
                &Ceremony::<SheetsConnect>::start(state, apollo.now(), payload),
                Some(account),
            )
            .await?;
            out.url = url.into();
        }
        SheetsAction::Finish { state, code } => {
            if code.is_empty() || code.len() > 4096 {
                return Err(AppError::Invalid);
            }
            let (pending, _) = store::take_ceremony::<SheetsConnect>(&apollo.db, state, apollo.now()).await?;
            if pending.account != account {
                return Err(AppError::Forbidden);
            }
            let token = apollo
                .exchange_code(
                    config,
                    "https://oauth2.googleapis.com/token",
                    code,
                    &pending.pkce_verifier,
                )
                .await?;
            let granted = token["scope"]
                .as_str()
                .unwrap_or_default()
                .split(' ')
                .any(|s| s == SHEETS_SCOPE);
            let refresh = token["refresh_token"]
                .as_str()
                .filter(|r| !r.is_empty() && r.len() <= 2048);
            let (Some(refresh), true) = (refresh, granted) else {
                return Err(AppError::Forbidden);
            };
            let access = token["access_token"].as_str().unwrap_or_default();
            let profile = apollo
                .fetch_json(
                    config
                        .userinfo_url
                        .as_deref()
                        .unwrap_or("https://openidconnect.googleapis.com/v1/userinfo"),
                    access,
                )
                .await?;
            if profile["sub"].as_str() != Some(subject.as_str()) {
                return Err(AppError::Forbidden);
            }
            sqlx::query(
                "INSERT INTO apollo.google_connection (account_id, identity_id, refresh) VALUES ($1, $2, $3)
                 ON CONFLICT (account_id) DO UPDATE SET identity_id = $2, refresh = $3, updated_at = now()",
            )
            .bind(id)
            .bind(identity_id)
            .bind(apollo.vault.seal(refresh))
            .execute(&apollo.db)
            .await?;
            out.connected = true;
        }
        SheetsAction::Read { spreadsheet, range } => {
            let refresh = connection.ok_or(AppError::Forbidden)?;
            out.rows = read_sheet(apollo, config, &refresh, spreadsheet, range).await?;
            out.connected = true;
        }
        SheetsAction::Disconnect => unreachable!("handled above"),
    }
    Ok(out)
}

/// 从表格链接或裸 ID 中取出 (ID, resourcekey)。
pub fn spreadsheet_reference(raw: &str) -> AppResult<(String, Option<String>)> {
    let raw = raw.trim();
    let ok = |s: &str, min| {
        (min..=200).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    let (id, key) = if raw.contains("://") {
        let u = Url::parse(raw).map_err(|_| AppError::Invalid)?;
        if u.scheme() != "https" || u.host_str() != Some("docs.google.com") {
            return Err(AppError::Invalid);
        }
        let parts: Vec<&str> = u.path().trim_matches('/').split('/').collect();
        if parts.len() < 3 || parts[0] != "spreadsheets" || parts[1] != "d" {
            return Err(AppError::Invalid);
        }
        let key = u
            .query_pairs()
            .find(|(k, _)| k == "resourcekey")
            .map(|(_, v)| v.into_owned());
        (parts[2].to_owned(), key)
    } else {
        (raw.to_owned(), None)
    };
    if !ok(&id, 10) || key.as_deref().is_some_and(|k| !ok(k, 6)) {
        return Err(AppError::Invalid);
    }
    Ok((id, key))
}

async fn read_sheet(
    apollo: &Apollo,
    config: &crate::oauth::ProviderConfig,
    refresh: &str,
    spreadsheet: &str,
    range: &str,
) -> AppResult<Vec<Vec<String>>> {
    let (id, key) = spreadsheet_reference(spreadsheet)?;
    if range.is_empty() || range.len() > 200 {
        return Err(AppError::Invalid);
    }
    let token: Value = apollo
        .web
        .post(
            config
                .token_url
                .as_deref()
                .unwrap_or("https://oauth2.googleapis.com/token"),
        )
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh),
            ("client_id", config.client_id.as_str()),
            ("client_secret", config.client_secret.as_str()),
        ])
        .send()
        .await
        .map_err(AppError::unavailable)?
        .json()
        .await
        .map_err(AppError::unavailable)?;
    let access = token["access_token"].as_str().ok_or(AppError::Forbidden)?;
    let mut url = Url::parse("https://sheets.googleapis.com/v4/spreadsheets/").expect("static");
    url.path_segments_mut()
        .expect("base")
        .pop_if_empty()
        .extend([id.as_str(), "values", range]);
    url.query_pairs_mut()
        .append_pair("majorDimension", "ROWS")
        .append_pair("valueRenderOption", "FORMATTED_VALUE");
    let mut request = apollo.web.get(url).bearer_auth(access);
    if let Some(key) = key {
        request = request.header("X-Goog-Drive-Resource-Keys", format!("{id}/{key}"));
    }
    let response = request.send().await.map_err(AppError::unavailable)?;
    match response.status().as_u16() {
        200 => {}
        401 => return Err(AppError::Forbidden),
        400 => return Err(AppError::Invalid),
        404 | 403 => return Err(AppError::NotFound),
        code => return Err(AppError::unavailable(format!("Google Sheets status {code}"))),
    }
    let body: Value = response.json().await.map_err(AppError::unavailable)?;
    let cell = |v: &Value| {
        v.as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| if v.is_null() { String::new() } else { v.to_string() })
    };
    Ok(body["values"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|row| row.as_array().into_iter().flatten().map(cell).collect())
        .collect())
}

#[derive(Deserialize)]
struct SheetsReq {
    client_id: String,
    client_secret: String,
    token: String,
    action: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    spreadsheet: String,
    #[serde(default)]
    range: String,
}

async fn sheets_route(State(apollo): State<Arc<Apollo>>, Body(r): Body<SheetsReq>) -> AppResult<Data<SheetsResult>> {
    let session = introspect(&apollo, &r.client_id, &r.client_secret, &r.token).await?;
    let account = session.account.ok_or(AppError::Credentials)?;
    let action = match r.action.as_str() {
        "status" => SheetsAction::Status,
        "start" => SheetsAction::Start,
        "finish" => SheetsAction::Finish {
            state: &r.state,
            code: &r.code,
        },
        "read" => SheetsAction::Read {
            spreadsheet: &r.spreadsheet,
            range: &r.range,
        },
        "disconnect" => SheetsAction::Disconnect,
        _ => return Err(AppError::Invalid),
    };
    Ok(Data(sheets(&apollo, account, action).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spreadsheet_links_and_ids() {
        let (id, key) =
            spreadsheet_reference("https://docs.google.com/spreadsheets/d/1AbCdEfGhIjK_lmn/edit?resourcekey=0-abcdef")
                .unwrap();
        assert_eq!((id.as_str(), key.as_deref()), ("1AbCdEfGhIjK_lmn", Some("0-abcdef")));
        assert!(spreadsheet_reference("1AbCdEfGhIjK").is_ok());
        assert!(spreadsheet_reference("http://docs.google.com/spreadsheets/d/1AbCdEfGhIjK").is_err());
        assert!(spreadsheet_reference("https://evil.com/spreadsheets/d/1AbCdEfGhIjK").is_err());
        assert!(spreadsheet_reference("short").is_err());
    }
}
