//! 账户：邮箱注册、密码登录、资料与联系方式、改密、删号。
//!
//! 路由前缀 /v1/account，请求与响应形状与 Go 版 v1 一致。

use std::sync::Arc;

use apollo_core::account::{Contact, ContactId, ContactValue, Phone};
use apollo_core::credential::{CredentialCommand, DeletionConfirmed, PasswordVerified, SignInMethod};
use apollo_core::values::{Birthday, CalendarDate, Email, Language, NamePart, Password, PasswordHash, PersonName};
use axum::Router;
use axum::extract::State;
use axum::routing::post;
use jus_kernel::AccountId;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::Apollo;
use crate::http::{Session, invalid};
use crate::store::{self, date_of, region_str};
use hermes::http::{AppError, AppResult, Body, ClientIp, Data, activity, done};

pub fn routes() -> Router<Arc<Apollo>> {
    Router::new()
        .route(
            "/v1/account/registration",
            activity("apollo.account.register", post(register)),
        )
        .route("/v1/account/login", activity("apollo.login.password", post(login)))
        .route(
            "/v1/account/GetUserInfo",
            activity("apollo.account.read", post(user_info)),
        )
        .route(
            "/v1/account/GetUserSecurityInfo",
            activity("apollo.security.read", post(security_info)),
        )
        .route(
            "/v1/account/VerifyToken",
            activity("apollo.token.verify", post(verify_token)),
        )
        .route(
            "/v1/account/UpdateName",
            activity("apollo.profile.name", post(update_name)),
        )
        .route(
            "/v1/account/UpdateBirthday",
            activity("apollo.profile.birthday", post(update_birthday)),
        )
        .route(
            "/v1/account/UpdateLanguage",
            activity("apollo.profile.language", post(update_language)),
        )
        .route(
            "/v1/account/AddContact",
            activity("apollo.contact.add", post(add_contact)),
        )
        .route(
            "/v1/account/RemoveContact",
            activity("apollo.contact.remove", post(remove_contact)),
        )
        .route(
            "/v1/account/ChangePassword",
            activity("apollo.password.change", post(change_password)),
        )
        .route(
            "/v1/account/ChangeNotificationEmail",
            activity("apollo.notification_email.set", post(change_notification_email)),
        )
        .route(
            "/v1/account/RemoveNotificationEmail",
            activity("apollo.notification_email.remove", post(remove_notification_email)),
        )
        .route(
            "/v1/account/DeleteAccount",
            activity("apollo.account.delete", post(delete_account)),
        )
}

impl Apollo {
    /// 按客户端 IP 推断国家；任何不确定都返回 UNKNOWN。
    pub(crate) fn region(&self, ip: &ClientIp) -> apollo_core::values::Region {
        let ip = ip.0;
        let code = self.geo.as_ref().zip(ip).and_then(|(geo, ip)| {
            geo.lookup::<maxminddb::geoip2::Country>(ip)
                .ok()
                .flatten()?
                .country?
                .iso_code
                .map(str::to_owned)
        });
        code.map_or(apollo_core::values::Region::Unknown, |c| store::parse_region(&c))
    }

    pub(crate) fn language_or_default(&self, raw: &str) -> AppResult<Language> {
        let raw = if raw.is_empty() {
            self.config.default_language.as_str()
        } else {
            raw
        };
        Language::parse(raw).map_err(invalid)
    }
}

// ───────────────────────────── 注册与登录 ─────────────────────────────

#[derive(Deserialize)]
struct RegReq {
    email: String,
    password: String,
    confirm_password: String,
    #[serde(default)]
    language: String,
    #[serde(rename = "cloudflareToken", default)]
    cloudflare_token: String,
}

async fn register(State(apollo): State<Arc<Apollo>>, ip: ClientIp, Body(req): Body<RegReq>) -> AppResult<Data<Value>> {
    if req.password != req.confirm_password {
        return Err(AppError::Invalid);
    }
    crate::oauth::verify_turnstile(&apollo, &req.cloudflare_token, ip.0, "register").await?;
    let email = Email::parse(&req.email).map_err(invalid)?;
    let password = Password::parse(req.password).map_err(invalid)?;
    let language = apollo.language_or_default(&req.language)?;
    let region = apollo.region(&ip);
    let hash = apollo.passwords.hash(&password);

    let id = store::next_account_id(&apollo.db).await?;
    let account = apollo_core::account::Account::open(id, region, language);
    let mut tx = apollo.db.begin().await?;
    let sealed = (apollo.vault.index(&email.canonical()), apollo.vault.seal_email(&email));
    store::insert_account(&mut tx, &account, Some(sealed), None, None, None, apollo.now()).await?;
    apollo
        .open(&mut tx, id, CredentialCommand::Open(SignInMethod::Password(hash)))
        .await?;
    tx.commit().await?;
    Ok(Data(json!({ "token": apollo.issue(id).await? })))
}

#[derive(Deserialize)]
struct LoginReq {
    email: String,
    password: String,
    #[serde(rename = "cloudflareToken", default)]
    cloudflare_token: String,
}

async fn login(State(apollo): State<Arc<Apollo>>, ip: ClientIp, Body(req): Body<LoginReq>) -> AppResult<Data<Value>> {
    if req.email.is_empty() || req.password.is_empty() {
        return Err(AppError::Invalid);
    }
    crate::oauth::verify_turnstile(&apollo, &req.cloudflare_token, ip.0, "login").await?;
    let id = check_password(&apollo, &req.email, &req.password).await?;
    Ok(Data(login_data(&apollo, id).await?))
}

/// 邮箱与密码对得上时给出账户。防猜由调用方负责：网页靠人机验证，应用靠限次（`app_login.rs`）。
pub(crate) async fn check_password(apollo: &Apollo, email: &str, password: &str) -> AppResult<AccountId> {
    // 不存在的账户与错误密码：同一个错误，同样的耗时（FR-02）。
    let found = match Email::parse(email) {
        Result::Ok(email) => sqlx::query_scalar::<_, i64>("SELECT id FROM apollo.account WHERE email_index = $1")
            .bind(apollo.vault.index(&email.canonical()))
            .fetch_optional(&apollo.db)
            .await?
            .and_then(|id| AccountId::new(id as u64)),
        Err(_) => None,
    };
    let hash = match found {
        Some(id) => {
            let mut conn = apollo.db.acquire().await?;
            store::load_credentials(&mut conn, id).await?.state.password().cloned()
        }
        None => None,
    };
    if !apollo.passwords.verify(password, hash.as_ref()) {
        return Err(AppError::Credentials);
    }
    let id = found.ok_or(AppError::Credentials)?;

    // 旧 bcrypt 哈希：登录成功的这一刻透明升级为 Argon2id，用户无感。
    if hash.as_ref().is_some_and(PasswordHash::is_legacy)
        && let Result::Ok(password) = Password::parse(password.to_owned())
    {
        let new = apollo.passwords.hash(&password);
        let _ = apollo
            .execute(id, |_| Ok(CredentialCommand::RehashPassword { new: new.clone() }))
            .await;
    }
    store::touch_login(&apollo.db, id, apollo.now()).await?;
    Ok(id)
}

/// 登录成功后给前端的资料（LoginData），密码、Passkey、OAuth 三种登录共用。
pub(crate) async fn login_data(apollo: &Apollo, id: AccountId) -> AppResult<Value> {
    let token = apollo.issue(id).await?;
    let mut conn = apollo.db.acquire().await?;
    let profile = store::load_profile(&mut conn, &apollo.vault, id).await?;
    let (given, middle, family) = store::raw_name(&apollo.db, id).await?;
    let a = &profile.account;
    Ok(json!({
        "token": token,
        "id": id.to_string(),
        "name": { "givenName": given, "middleName": middle, "familyName": family },
        "avatar": a.avatar().map_or("", |v| v.as_str()),
        "locale": region_str(a.region()),
        "language": a.language().as_str(),
        "birthday": birthday_json(a.birthday()),
    }))
}

fn birthday_json(b: Birthday) -> Value {
    match b {
        Birthday::Unknown => json!({ "year": 0, "month": 0, "day": 0 }),
        Birthday::Known(d) => {
            let (year, month, day) = d.parts();
            json!({ "year": year, "month": month, "day": day })
        }
    }
}

/// Go 版用 `{year, month, day}` 表示一切日期。
pub(crate) fn date_json(t: Option<OffsetDateTime>) -> Value {
    match t {
        Some(t) => json!({ "year": t.year(), "month": u8::from(t.month()), "day": t.day() }),
        None => json!({ "year": 0, "month": 0, "day": 0 }),
    }
}

fn rfc3339(t: Option<OffsetDateTime>) -> String {
    t.and_then(|t| t.format(&Rfc3339).ok()).unwrap_or_default()
}

// ───────────────────────────── 资料 ─────────────────────────────

async fn user_info(State(apollo): State<Arc<Apollo>>, s: Session) -> AppResult<Data<Value>> {
    let mut conn = apollo.db.acquire().await?;
    let p = store::load_profile(&mut conn, &apollo.vault, s.account).await?;
    let (given, middle, family) = store::raw_name(&apollo.db, s.account).await?;
    let a = &p.account;
    let (year, month, day) = match a.birthday() {
        Birthday::Known(d) => d.parts(),
        Birthday::Unknown => (0, 0, 0),
    };
    Ok(Data(json!({
        "id": s.account.to_string(),
        "given_name": given,
        "middle_name": middle,
        "family_name": family,
        "avatar": a.avatar().map_or("", |v| v.as_str()),
        "birthday_year": year,
        "birthday_month": month,
        "birthday_day": day,
        "notification_email": a.notification_email().map_or("", |e| e.expose()),
        "locate": region_str(a.region()),
        "language": a.language().as_str(),
        "create_time": rfc3339(p.created_at),
        "last_login_time": rfc3339(p.last_login_at),
    })))
}

#[derive(Serialize)]
struct ContactView {
    id: String,
    value: String,
    #[serde(rename = "type")]
    kind: i64,
    #[serde(rename = "phoneRegion")]
    phone_region: String,
    primary: bool,
}

fn contact_view(c: &Contact) -> ContactView {
    let (value, kind, phone_region) = match &c.value {
        ContactValue::Email(e) => (e.expose().to_owned(), 1, String::new()),
        ContactValue::Phone(p) => (p.number().to_owned(), 2, p.region().to_owned()),
    };
    ContactView {
        id: c.id.get().to_string(),
        value,
        kind,
        phone_region,
        primary: false,
    }
}

async fn security_info(State(apollo): State<Arc<Apollo>>, s: Session) -> AppResult<Data<Value>> {
    let mut conn = apollo.db.acquire().await?;
    let p = store::load_profile(&mut conn, &apollo.vault, s.account).await?;
    let creds = store::load_credentials(&mut conn, s.account).await?.state;
    // 登录邮箱作为只读的“主联系方式”排在最前，id 即账户 id（与 Go 版一致）。
    let mut contacts: Vec<ContactView> = p
        .login_email
        .iter()
        .map(|e| ContactView {
            id: s.account.to_string(),
            value: e.expose().to_owned(),
            kind: 1,
            phone_region: String::new(),
            primary: true,
        })
        .collect();
    contacts.extend(p.account.contacts().iter().map(contact_view));
    let grants: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM apollo.grant_token WHERE account_id = $1 AND NOT revoked AND expires_at > now()",
    )
    .bind(s.account.get() as i64)
    .fetch_one(&apollo.db)
    .await?;
    let has = |name| creds.identities().keys().any(|p| p.as_str() == name);
    Ok(Data(json!({
        "contacts": contacts,
        "passwordUpdatedDate": date_json(p.password_updated_at),
        "accountSecurityTokenNum": grants,
        "passkeysNum": creds.passkeys().len(),
        "thirdPartyAccounts": { "github": has("github"), "google": has("google") },
    })))
}

async fn verify_token(_: Session) -> Data<Value> {
    done()
}

#[derive(Deserialize)]
struct UpdateNameReq {
    given_name: String,
    #[serde(default)]
    middle_name: String,
    family_name: String,
}

async fn update_name(
    State(apollo): State<Arc<Apollo>>,
    s: Session,
    Body(req): Body<UpdateNameReq>,
) -> AppResult<Data<Value>> {
    let name = PersonName {
        given: NamePart::parse(&req.given_name).map_err(invalid)?,
        middle: if req.middle_name.is_empty() {
            None
        } else {
            Some(NamePart::parse(&req.middle_name).map_err(invalid)?)
        },
        family: NamePart::parse(&req.family_name).map_err(invalid)?,
    };
    sqlx::query("UPDATE apollo.account SET given_name = $2, middle_name = $3, family_name = $4 WHERE id = $1")
        .bind(s.account.get() as i64)
        .bind(name.given.as_str())
        .bind(name.middle.as_ref().map_or("", |m| m.as_str()))
        .bind(name.family.as_str())
        .execute(&apollo.db)
        .await?;
    Ok(done())
}

#[derive(Deserialize)]
struct BirthdayReq {
    year: i64,
    month: i64,
    day: i64,
}

async fn update_birthday(
    State(apollo): State<Arc<Apollo>>,
    s: Session,
    Body(req): Body<BirthdayReq>,
) -> AppResult<Data<Value>> {
    let part = |v: i64| u16::try_from(v).map_err(|_| AppError::Invalid);
    let date = CalendarDate::new(part(req.year)?, part(req.month)? as u8, part(req.day)? as u8).map_err(invalid)?;
    let date = date_of(Birthday::Known(date)).ok_or(AppError::Invalid)?;
    if date > OffsetDateTime::now_utc().date() {
        return Err(AppError::Invalid);
    }
    sqlx::query("UPDATE apollo.account SET birthday = $2 WHERE id = $1")
        .bind(s.account.get() as i64)
        .bind(date)
        .execute(&apollo.db)
        .await?;
    Ok(done())
}

#[derive(Deserialize)]
struct LanguageReq {
    language: String,
}

async fn update_language(
    State(apollo): State<Arc<Apollo>>,
    s: Session,
    Body(req): Body<LanguageReq>,
) -> AppResult<Data<Value>> {
    let language = Language::parse(&req.language).map_err(invalid)?;
    sqlx::query("UPDATE apollo.account SET language = $2 WHERE id = $1")
        .bind(s.account.get() as i64)
        .bind(language.as_str())
        .execute(&apollo.db)
        .await?;
    Ok(done())
}

// ───────────────────────────── 联系方式与通知邮箱 ─────────────────────────────

#[derive(Deserialize)]
struct AddContactReq {
    value: String,
    #[serde(rename = "type")]
    kind: i64,
    #[serde(default)]
    phone_region: String,
}

async fn add_contact(
    State(apollo): State<Arc<Apollo>>,
    s: Session,
    Body(req): Body<AddContactReq>,
) -> AppResult<Data<Value>> {
    let value = match req.kind {
        1 if req.phone_region.is_empty() => ContactValue::Email(Email::parse(&req.value).map_err(invalid)?),
        2 => ContactValue::Phone(Phone::parse(&req.value, &req.phone_region).map_err(invalid)?),
        _ => return Err(AppError::Invalid),
    };
    let mut tx = apollo.db.begin().await?;
    sqlx::query("SELECT id FROM apollo.account WHERE id = $1 FOR UPDATE")
        .bind(s.account.get() as i64)
        .fetch_one(&mut *tx)
        .await?;
    let mut profile = store::load_profile(&mut tx, &apollo.vault, s.account).await?;
    let (stored, index, region) = match &value {
        ContactValue::Email(e) => (
            apollo.vault.seal_email(e),
            apollo.vault.index(&e.canonical()),
            String::new(),
        ),
        ContactValue::Phone(p) => (
            p.number().to_owned(),
            apollo.vault.index(p.number()),
            p.region().to_owned(),
        ),
    };
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO apollo.contact (account_id, kind, value, value_index, phone_region) VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(s.account.get() as i64)
    .bind(req.kind as i16)
    .bind(stored)
    .bind(index)
    .bind(region)
    .fetch_one(&mut *tx)
    .await?;
    let contact = Contact {
        id: ContactId::new(id as u64).ok_or(AppError::Invalid)?,
        value,
    };
    // 聚合核对去重与上限；不通过则整个事务回滚。
    profile.account.add_contact(contact.clone()).map_err(|e| match e {
        apollo_core::account::AccountError::DuplicateContact => AppError::Conflict,
        _ => AppError::Invalid,
    })?;
    tx.commit().await?;
    Ok(Data(json!({ "contact": contact_view(&contact) })))
}

#[derive(Deserialize)]
struct IdReq {
    id: String,
}

async fn remove_contact(
    State(apollo): State<Arc<Apollo>>,
    s: Session,
    Body(req): Body<IdReq>,
) -> AppResult<Data<Value>> {
    let id: i64 = req.id.parse().map_err(|_| AppError::Invalid)?;
    // 主联系方式（登录邮箱）的 id 是账户 id，它不在 contact 表里，自然删不掉。
    let deleted = sqlx::query("DELETE FROM apollo.contact WHERE id = $1 AND account_id = $2")
        .bind(id)
        .bind(s.account.get() as i64)
        .execute(&apollo.db)
        .await?;
    if deleted.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    Ok(done())
}

#[derive(Deserialize)]
struct EmailReq {
    email: String,
}

async fn change_notification_email(
    State(apollo): State<Arc<Apollo>>,
    s: Session,
    Body(req): Body<EmailReq>,
) -> AppResult<Data<Value>> {
    let email = Email::parse(&req.email).map_err(invalid)?;
    set_notification(&apollo, s.account, Some(apollo.vault.seal_email(&email))).await
}

async fn remove_notification_email(State(apollo): State<Arc<Apollo>>, s: Session) -> AppResult<Data<Value>> {
    set_notification(&apollo, s.account, None).await
}

async fn set_notification(apollo: &Apollo, account: AccountId, sealed: Option<String>) -> AppResult<Data<Value>> {
    sqlx::query("UPDATE apollo.account SET notification_email = $2 WHERE id = $1")
        .bind(account.get() as i64)
        .bind(sealed)
        .execute(&apollo.db)
        .await?;
    Ok(done())
}

/// 发通知用：通知邮箱的明文与称呼。没有通知邮箱时为 None；称呼缺省为 "User"。
pub async fn notification_target(apollo: &Apollo, account: AccountId) -> AppResult<Option<(Email, String)>> {
    let row = sqlx::query("SELECT notification_email, given_name, family_name FROM apollo.account WHERE id = $1")
        .bind(account.get() as i64)
        .fetch_optional(&apollo.db)
        .await?;
    Ok(row.and_then(|r| {
        let email = apollo.vault.open_email(&r.get::<Option<String>, _>(0)?)?;
        let name = format!("{} {}", r.get::<String, _>(1), r.get::<String, _>(2))
            .trim()
            .to_owned();
        Some((email, if name.is_empty() { "User".into() } else { name }))
    }))
}

/// 测试辅助：用这个 Apollo 的密钥封装一个邮箱，供其他上下文的集成测试直接造数据。
#[doc(hidden)]
pub fn seal_for_tests(apollo: &Apollo, email: &str) -> String {
    apollo.vault.seal_email(&Email::parse(email).expect("test email"))
}

// ───────────────────────────── 改密与删号 ─────────────────────────────

/// 若账户已有密码，验证当前密码并给出凭据；没有密码（只用 Passkey 或第三方登录）时无需验证。
fn verified(
    apollo: &Apollo,
    state: &apollo_core::credential::CredentialSet,
    current: &str,
) -> AppResult<Option<PasswordVerified>> {
    match state.password() {
        None => Ok(None),
        Some(hash) if apollo.passwords.verify(current, Some(hash)) => Ok(Some(PasswordVerified::by_hasher())),
        Some(_) => Err(AppError::Credentials),
    }
}

#[derive(Deserialize)]
struct ChangePasswordReq {
    #[serde(default)]
    current_password: String,
    new_password: String,
    confirm_new_password: String,
    #[serde(default)]
    sign_out_everywhere: bool,
}

async fn change_password(
    State(apollo): State<Arc<Apollo>>,
    s: Session,
    Body(req): Body<ChangePasswordReq>,
) -> AppResult<Data<Value>> {
    if req.new_password != req.confirm_new_password || req.new_password == req.current_password {
        return Err(AppError::Invalid);
    }
    let new = apollo
        .passwords
        .hash(&Password::parse(req.new_password).map_err(invalid)?);
    let sign_out = req.sign_out_everywhere;
    apollo
        .execute(s.account, |state| {
            Ok(CredentialCommand::ChangePassword {
                old: verified(&apollo, state, &req.current_password)?,
                new: new.clone(),
                sign_out_everywhere: sign_out,
            })
        })
        .await?;
    apollo.after_credential_change(s.account, sign_out).await
}

#[derive(Deserialize)]
struct DeleteReq {
    #[serde(default)]
    current_password: String,
    confirmation: String,
}

async fn delete_account(
    State(apollo): State<Arc<Apollo>>,
    s: Session,
    Body(req): Body<DeleteReq>,
) -> AppResult<Data<Value>> {
    let confirmation = req.confirmation;
    apollo
        .execute(s.account, |state| {
            Ok(CredentialCommand::Close {
                old: verified(&apollo, state, &req.current_password)?,
                confirmed: DeletionConfirmed::parse(&confirmation).ok_or(AppError::Invalid)?,
            })
        })
        .await?;
    // 删除即遗忘：资料、联系方式、凭证投影随账户级联删除，事件流也一并抹去。
    // 其他上下文（Hephaestus 的收入记录、JQuantum 的任务）对 apollo.account 有级联外键，同一事务里一起消失。
    let mut tx = apollo.db.begin().await?;
    let id = s.account.get() as i64;
    sqlx::query("DELETE FROM apollo.credential_event WHERE account_id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM apollo.ceremony WHERE account_id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM apollo.account WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(done())
}
