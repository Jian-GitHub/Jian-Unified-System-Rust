//! Passkey：用 Passkey 注册新账户、在已登录账户上绑定、可发现凭证登录、列出与删除。
//!
//! 协议细节交给 webauthn-rs；这里只做三件事：保存握手状态（INV-03）、
//! 把验证结果交给内核（INV-02、INV-01）、维持与 Go 版相同的 HTTP 形状。

use std::sync::Arc;

use apollo_core::ceremony::{
    Ceremony, CeremonyId, PasskeyLink, PasskeyLinkPayload, PasskeyLogin, PasskeyLoginPayload, PasskeyRegistration,
    PasskeyRegistrationPayload,
};
use apollo_core::credential::{CredentialCommand, SignInMethod, VerifiedPasskey};
use apollo_core::values::{CredentialId, Label, PasskeyMaterial, SignCount};
use axum::Router;
use axum::extract::State;
use axum::routing::post;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use jus_kernel::AccountId;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use webauthn_rs::prelude::*;

use crate::account::{date_json, login_data};
use crate::crypto::random_token;
use crate::http::{Session, invalid};
use crate::store::{self, Codec};
use crate::{Apollo, WebAuthnConfig};
use hermes::http::{AppError, AppResult, Body, ClientIp, Data, activity};

pub fn routes() -> Router<Arc<Apollo>> {
    Router::new()
        .route(
            "/v1/passkeys/registration/start",
            activity("apollo.passkey.register_start", post(registration_start)),
        )
        .route(
            "/v1/passkeys/registration/finish",
            activity("apollo.account.register_passkey", post(registration_finish)),
        )
        .route(
            "/v1/passkeys/login/start",
            activity("apollo.login.passkey_start", post(login_start)),
        )
        .route(
            "/v1/passkeys/login/finish",
            activity("apollo.login.passkey", post(login_finish)),
        )
        .route(
            "/v1/passkeys/bind/start",
            activity("apollo.passkey.bind_start", post(bind_start)),
        )
        .route(
            "/v1/passkeys/bind/finish",
            activity("apollo.passkey.bind", post(bind_finish)),
        )
        .route(
            "/v1/account/security/GetTenPasskeys",
            activity("apollo.passkey.list", post(list)),
        )
        .route(
            "/v1/account/security/RemovePasskey",
            activity("apollo.passkey.remove", post(remove)),
        )
}

pub fn build(c: &WebAuthnConfig) -> anyhow::Result<Webauthn> {
    let mut origins = c.origins.iter().map(|o| Url::parse(o));
    let first = origins
        .next()
        .ok_or_else(|| anyhow::anyhow!("webauthn.origins is empty"))??;
    let mut builder = WebauthnBuilder::new(&c.rp_id, &first)?.rp_name(&c.rp_name);
    for origin in origins {
        builder = builder.append_allowed_origin(&origin?);
    }
    Ok(builder.build()?)
}

/// 新注册的 Passkey 用账户 id 派生 WebAuthn 用户句柄（16 字节）。
/// Go 版的句柄是 8 字节大端账户 id；登录时两种都认，迁移来的 Passkey 继续可用。
fn user_handle(account: AccountId) -> Uuid {
    Uuid::from_u64_pair(0, account.get())
}

fn handle_owner(handle: &[u8]) -> Option<u64> {
    match handle.len() {
        16 => Uuid::from_slice(handle)
            .ok()
            .map(|u| u.as_u64_pair())
            .filter(|(hi, _)| *hi == 0)
            .map(|(_, lo)| lo),
        8 => Some(u64::from_be_bytes(handle.try_into().ok()?)),
        _ => None,
    }
}

/// 与 Go 版一致：常驻密钥（可发现凭证）必需，否则之后无法免用户名登录。
fn require_resident_key(options: &CreationChallengeResponse) -> AppResult<String> {
    let mut v = serde_json::to_value(options).map_err(AppError::unavailable)?;
    let selection = &mut v["publicKey"]["authenticatorSelection"];
    selection["residentKey"] = json!("required");
    selection["requireResidentKey"] = json!(true);
    Ok(v.to_string())
}

fn serialize<T: serde::Serialize>(v: &T) -> Vec<u8> {
    serde_json::to_vec(v).expect("webauthn state serializes")
}

fn state_json(bytes: &[u8]) -> Value {
    json!(STANDARD.encode(bytes))
}

fn state_bytes(v: &Value) -> Option<Vec<u8>> {
    STANDARD.decode(v.as_str()?).ok()
}

impl Codec for PasskeyRegistration {
    fn encode(p: &PasskeyRegistrationPayload) -> Value {
        json!({ "state": state_json(&p.webauthn_state), "name": p.name.as_str(),
                "region": store::region_str(p.region), "language": p.language.as_str() })
    }
    fn decode(v: &Value) -> Option<PasskeyRegistrationPayload> {
        Some(PasskeyRegistrationPayload {
            webauthn_state: state_bytes(&v["state"])?,
            name: Label::parse(v["name"].as_str()?).ok()?,
            region: store::parse_region(v["region"].as_str()?),
            language: apollo_core::values::Language::parse(v["language"].as_str()?).ok()?,
        })
    }
}

impl Codec for PasskeyLink {
    fn encode(p: &PasskeyLinkPayload) -> Value {
        json!({ "account": p.account.get(), "state": state_json(&p.webauthn_state), "name": p.name.as_str() })
    }
    fn decode(v: &Value) -> Option<PasskeyLinkPayload> {
        Some(PasskeyLinkPayload {
            account: AccountId::new(v["account"].as_u64()?)?,
            webauthn_state: state_bytes(&v["state"])?,
            name: Label::parse(v["name"].as_str()?).ok()?,
        })
    }
}

impl Codec for PasskeyLogin {
    fn encode(p: &PasskeyLoginPayload) -> Value {
        json!({ "state": state_json(&p.webauthn_state) })
    }
    fn decode(v: &Value) -> Option<PasskeyLoginPayload> {
        Some(PasskeyLoginPayload {
            webauthn_state: state_bytes(&v["state"])?,
        })
    }
}

fn ceremony_id() -> CeremonyId {
    CeremonyId::parse(&random_token()).expect("random token is a valid ceremony id")
}

/// webauthn-rs 的 Passkey 序列化后就是内核保管的不透明材料。ETL 也用它转换 Go 版的 Passkey。
pub fn verified(passkey: &Passkey) -> AppResult<VerifiedPasskey> {
    let counter = serde_json::to_value(passkey)
        .ok()
        .and_then(|v| v["cred"]["counter"].as_u64())
        .unwrap_or(0);
    Ok(VerifiedPasskey {
        id: CredentialId::new(passkey.cred_id().to_vec()).map_err(invalid)?,
        material: PasskeyMaterial(serialize(passkey)),
        sign_count: SignCount::new(counter as u32),
    })
}

fn ceremony_response(options: String, id: &CeremonyId) -> Data<Value> {
    Data(json!({ "options_json": options, "session_id": id.as_str() }))
}

// ───────────────────────────── 用 Passkey 注册 ─────────────────────────────

#[derive(Deserialize)]
struct RegStartReq {
    #[serde(default)]
    user_name: String,
    #[serde(default)]
    display_name: String,
}

async fn registration_start(
    State(apollo): State<Arc<Apollo>>,
    ip: ClientIp,
    Body(req): Body<RegStartReq>,
) -> AppResult<Data<Value>> {
    let name = [&req.user_name, &req.display_name]
        .into_iter()
        .find(|s| !s.trim().is_empty())
        .map_or("Passkey", |s| s);
    let label = Label::parse(name).map_err(invalid)?;
    let account = store::next_account_id(&apollo.db).await?;
    let (options, state) = apollo
        .webauthn
        .start_passkey_registration(user_handle(account), label.as_str(), label.as_str(), None)
        .map_err(|_| AppError::Invalid)?;
    let id = ceremony_id();
    let payload = PasskeyRegistrationPayload {
        webauthn_state: serialize(&state),
        name: label,
        region: apollo.region(&ip),
        language: apollo.language_or_default("")?,
    };
    store::put_ceremony(
        &apollo.db,
        &Ceremony::<PasskeyRegistration>::start(id.clone(), apollo.now(), payload),
        Some(account),
    )
    .await?;
    Ok(ceremony_response(require_resident_key(&options)?, &id))
}

#[derive(Deserialize)]
struct RegFinishReq {
    session_id: String,
    credential: String,
    #[serde(default)]
    language: String,
}

async fn registration_finish(
    State(apollo): State<Arc<Apollo>>,
    Body(req): Body<RegFinishReq>,
) -> AppResult<Data<Value>> {
    let (payload, account) =
        store::take_ceremony::<PasskeyRegistration>(&apollo.db, &req.session_id, apollo.now()).await?;
    let account = account.ok_or(AppError::Credentials)?;
    let state: webauthn_rs::prelude::PasskeyRegistration =
        serde_json::from_slice(&payload.webauthn_state).map_err(AppError::unavailable)?;
    let credential: RegisterPublicKeyCredential =
        serde_json::from_str(&req.credential).map_err(|_| AppError::Invalid)?;
    let passkey = apollo
        .webauthn
        .finish_passkey_registration(&credential, &state)
        .map_err(|_| AppError::Credentials)?;
    let language = if req.language.is_empty() {
        payload.language
    } else {
        apollo_core::values::Language::parse(&req.language).map_err(invalid)?
    };

    let profile = apollo_core::account::Account::open(account, payload.region, language);
    let mut tx = apollo.db.begin().await?;
    store::insert_account(&mut tx, &profile, None, None, None, None, apollo.now()).await?;
    let method = SignInMethod::Passkey {
        passkey: verified(&passkey)?,
        name: payload.name,
    };
    apollo.open(&mut tx, account, CredentialCommand::Open(method)).await?;
    tx.commit().await?;
    Ok(Data(json!({ "token": apollo.issue(account).await? })))
}

// ───────────────────────────── 可发现凭证登录 ─────────────────────────────

async fn login_start(State(apollo): State<Arc<Apollo>>) -> AppResult<Data<Value>> {
    let (mut options, state) = apollo
        .webauthn
        .start_discoverable_authentication()
        .map_err(AppError::unavailable)?;
    // webauthn-rs 默认强制条件式 UI；前端是按钮触发的普通登录。
    options.mediation = None;
    let id = ceremony_id();
    let payload = PasskeyLoginPayload {
        webauthn_state: serialize(&state),
    };
    store::put_ceremony(
        &apollo.db,
        &Ceremony::<PasskeyLogin>::start(id.clone(), apollo.now(), payload),
        None,
    )
    .await?;
    Ok(ceremony_response(
        serde_json::to_string(&options).map_err(AppError::unavailable)?,
        &id,
    ))
}

#[derive(Deserialize)]
struct LoginFinishReq {
    session_id: String,
    assertion: String,
}

async fn login_finish(State(apollo): State<Arc<Apollo>>, Body(req): Body<LoginFinishReq>) -> AppResult<Data<Value>> {
    let (payload, _) = store::take_ceremony::<PasskeyLogin>(&apollo.db, &req.session_id, apollo.now()).await?;
    let state: DiscoverableAuthentication =
        serde_json::from_slice(&payload.webauthn_state).map_err(AppError::unavailable)?;
    let assertion: PublicKeyCredential = serde_json::from_str(&req.assertion).map_err(|_| AppError::Invalid)?;

    // 不用 identify_discoverable_authentication：它只认 16 字节句柄，迁移来的 Passkey 是 8 字节。
    let raw_id = assertion.raw_id.to_vec();
    let owner: i64 = sqlx::query_scalar("SELECT account_id FROM apollo.passkey WHERE credential_id = $1")
        .bind(&raw_id)
        .fetch_optional(&apollo.db)
        .await?
        .ok_or(AppError::Credentials)?;
    let account = store::id(owner)?;
    let handle = assertion.get_user_unique_id().ok_or(AppError::Credentials)?;
    if handle_owner(handle) != Some(account.get()) {
        return Err(AppError::Credentials);
    }
    let key = CredentialId::new(raw_id).map_err(invalid)?;
    let mut conn = apollo.db.acquire().await?;
    let credentials = store::load_credentials(&mut conn, account).await?.state;
    drop(conn);
    let stored = credentials.passkeys().get(&key).ok_or(AppError::Credentials)?;
    let passkey: Passkey = serde_json::from_slice(&stored.material.0).map_err(AppError::unavailable)?;
    let result = apollo
        .webauthn
        .finish_discoverable_authentication(&assertion, state, &[DiscoverableKey::from(&passkey)])
        .map_err(|_| AppError::Credentials)?;

    let count = result.counter();
    apollo
        .execute(account, |_| {
            Ok(CredentialCommand::RecordAssertion {
                id: key.clone(),
                sign_count: count,
            })
        })
        .await?;
    store::touch_login(&apollo.db, account, apollo.now()).await?;
    Ok(Data(login_data(&apollo, account).await?))
}

// ───────────────────────────── 已登录账户绑定 ─────────────────────────────

#[derive(Deserialize)]
struct BindStartReq {
    name: String,
}

async fn bind_start(
    State(apollo): State<Arc<Apollo>>,
    s: Session,
    Body(req): Body<BindStartReq>,
) -> AppResult<Data<Value>> {
    let label = Label::parse(&req.name).map_err(invalid)?;
    let mut conn = apollo.db.acquire().await?;
    let credentials = store::load_credentials(&mut conn, s.account).await?.state;
    let exclude: Vec<CredentialID> = credentials
        .passkeys()
        .keys()
        .map(|k| k.as_bytes().to_vec().into())
        .collect();
    let (options, state) = apollo
        .webauthn
        .start_passkey_registration(user_handle(s.account), label.as_str(), label.as_str(), Some(exclude))
        .map_err(|_| AppError::Invalid)?;
    let id = ceremony_id();
    let payload = PasskeyLinkPayload {
        account: s.account,
        webauthn_state: serialize(&state),
        name: label,
    };
    store::put_ceremony(
        &apollo.db,
        &Ceremony::<PasskeyLink>::start(id.clone(), apollo.now(), payload),
        Some(s.account),
    )
    .await?;
    Ok(ceremony_response(require_resident_key(&options)?, &id))
}

#[derive(Deserialize)]
struct BindFinishReq {
    session_id: String,
    credential: String,
    #[serde(default)]
    name: String,
}

async fn bind_finish(
    State(apollo): State<Arc<Apollo>>,
    s: Session,
    Body(req): Body<BindFinishReq>,
) -> AppResult<Data<Value>> {
    let (payload, _) = store::take_ceremony::<PasskeyLink>(&apollo.db, &req.session_id, apollo.now()).await?;
    if payload.account != s.account {
        return Err(AppError::Credentials);
    }
    let state: webauthn_rs::prelude::PasskeyRegistration =
        serde_json::from_slice(&payload.webauthn_state).map_err(AppError::unavailable)?;
    let credential: RegisterPublicKeyCredential =
        serde_json::from_str(&req.credential).map_err(|_| AppError::Invalid)?;
    let passkey = apollo
        .webauthn
        .finish_passkey_registration(&credential, &state)
        .map_err(|_| AppError::Credentials)?;
    let name = if req.name.trim().is_empty() {
        payload.name
    } else {
        Label::parse(&req.name).map_err(invalid)?
    };
    let verified = verified(&passkey)?;
    let id = URL_SAFE_NO_PAD.encode(verified.id.as_bytes());
    apollo
        .execute(s.account, |_| {
            Ok(CredentialCommand::RegisterPasskey {
                passkey: verified.clone(),
                name: name.clone(),
            })
        })
        .await?;
    Ok(Data(
        json!({ "id": id, "name": name.as_str(), "date": date_json(Some(time::OffsetDateTime::now_utc())) }),
    ))
}

// ───────────────────────────── 列出与删除 ─────────────────────────────

#[derive(Deserialize)]
pub(crate) struct PageReq {
    pub page: i64,
}

async fn list(State(apollo): State<Arc<Apollo>>, s: Session, Body(req): Body<PageReq>) -> AppResult<Data<Value>> {
    if !(1..=100_000).contains(&req.page) {
        return Err(AppError::Invalid);
    }
    let rows = sqlx::query(
        "SELECT credential_id, name, created_at FROM apollo.passkey WHERE account_id = $1
         ORDER BY created_at DESC, credential_id LIMIT 10 OFFSET $2",
    )
    .bind(s.account.get() as i64)
    .bind((req.page - 1) * 10)
    .fetch_all(&apollo.db)
    .await?;
    let passkeys: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "id": URL_SAFE_NO_PAD.encode(r.get::<Vec<u8>, _>("credential_id")),
                "name": r.get::<String, _>("name"),
                "date": date_json(r.get("created_at")),
                "isEnabled": true,
            })
        })
        .collect();
    Ok(Data(json!({ "passkeys": passkeys })))
}

#[derive(Deserialize)]
struct RemoveReq {
    id: String,
    /// 新增的可选字段：删除的同时让其他设备退出（INV-06，由用户选择）。
    #[serde(default)]
    sign_out_everywhere: bool,
}

async fn remove(State(apollo): State<Arc<Apollo>>, s: Session, Body(req): Body<RemoveReq>) -> AppResult<Data<Value>> {
    let key = CredentialId::new(URL_SAFE_NO_PAD.decode(&req.id).map_err(|_| AppError::Invalid)?).map_err(invalid)?;
    let sign_out = req.sign_out_everywhere;
    apollo
        .execute(s.account, |_| {
            Ok(CredentialCommand::RemovePasskey {
                id: key.clone(),
                sign_out_everywhere: sign_out,
            })
        })
        .await?;
    apollo.after_credential_change(s.account, sign_out).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_handle_formats_identify_the_owner() {
        let id = AccountId::new(9_007_199_254_740_993).unwrap();
        assert_eq!(handle_owner(user_handle(id).as_bytes()), Some(id.get()));
        assert_eq!(handle_owner(&id.get().to_be_bytes()), Some(id.get()));
        assert_eq!(handle_owner(&[1, 2, 3]), None);
    }
}
