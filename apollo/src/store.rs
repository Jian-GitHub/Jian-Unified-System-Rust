//! Postgres 中被多个功能共用的部分：凭证事件流与它的投影、账户资料、握手状态。
//!
//! 只属于一个功能的查询（子系统令牌、SSO 会话、Sheets 授权）写在那个功能的文件里。
//! 内核类型不实现 serde（内核保持纯粹），所以事件与 JSON 的互译集中写在这里。

use anyhow::Context;
use apollo_core::account::{Account, Avatar, Contact, ContactId, ContactValue, Phone};
use apollo_core::ceremony::{Ceremony, CeremonyId, CeremonyKind};
use apollo_core::credential::{CredentialEvent, CredentialSet, SignInMethod, VerifiedPasskey};
use apollo_core::values::{
    Birthday, CalendarDate, CountryCode, CredentialId, ExternalSubject, Label, Language, NamePart, PasskeyMaterial,
    PasswordHash, PersonName, Provider, Region, SignCount,
};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use jus_kernel::{AccountId, Timestamp};
use serde_json::{Value, json};
use sqlx::{AssertSqlSafe, PgConnection, PgPool, Row};
use time::OffsetDateTime;

use crate::crypto::Vault;
use hermes::http::{AppError, AppResult};

pub fn to_time(t: Timestamp) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(t.unix_millis()) * 1_000_000)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

pub fn from_time(t: OffsetDateTime) -> Timestamp {
    Timestamp::from_unix_millis((t.unix_timestamp_nanos() / 1_000_000) as i64)
}

pub fn id(raw: i64) -> AppResult<AccountId> {
    AccountId::new(raw as u64).ok_or(AppError::unavailable("zero account id in storage"))
}

// ───────────────────────────── 凭证事件流 ─────────────────────────────

/// 已加载的凭证聚合与它的版本号（最后一个事件的 seq）。
pub struct Loaded {
    pub state: CredentialSet,
    pub seq: i32,
}

pub async fn load_credentials(db: &mut PgConnection, account: AccountId) -> AppResult<Loaded> {
    let rows =
        sqlx::query("SELECT seq, event_type, payload FROM apollo.credential_event WHERE account_id = $1 ORDER BY seq")
            .bind(account.get() as i64)
            .fetch_all(&mut *db)
            .await?;
    let mut events = Vec::with_capacity(rows.len());
    let mut seq = 0;
    for row in rows {
        seq = row.get::<i32, _>("seq");
        let kind: String = row.get("event_type");
        let payload: Value = row.get("payload");
        events.push(decode_event(&kind, &payload).ok_or_else(|| AppError::unavailable(format!("bad event {kind}")))?);
    }
    Ok(Loaded {
        state: CredentialSet::replay(&events),
        seq,
    })
}

/// 在调用者的事务里追加一个事件，并同步更新投影。`expected` 是加载时的 seq：
/// 期间若有别人写入，主键冲突即乐观锁失败，调用者应重试整个命令。
pub async fn append(
    tx: &mut PgConnection,
    account: AccountId,
    expected: i32,
    after: &CredentialSet,
    event: &CredentialEvent,
    now: Timestamp,
) -> AppResult<i32> {
    let (kind, payload) = encode_event(event);
    let id = account.get() as i64;
    let at = to_time(now);
    sqlx::query(
        "INSERT INTO apollo.credential_event (account_id, seq, event_type, payload, occurred_at) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(expected + 1)
    .bind(kind)
    .bind(&payload)
    .bind(at)
    .execute(&mut *tx)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(d) if d.is_unique_violation() => AppError::unavailable("concurrent credential change"),
        e => e.into(),
    })?;

    sqlx::query(
        "INSERT INTO apollo.credential_view (account_id, auth_version, has_password) VALUES ($1, $2, $3)
         ON CONFLICT (account_id) DO UPDATE SET auth_version = $2, has_password = $3",
    )
    .bind(id)
    .bind(after.auth_version().get() as i64)
    .bind(after.password().is_some())
    .execute(&mut *tx)
    .await?;

    use CredentialEvent as E;
    match event {
        E::Opened(SignInMethod::Passkey { passkey, name }) => {
            insert_passkey(tx, id, &passkey.id, name, passkey.sign_count, at).await?;
        }
        E::PasskeyRegistered {
            id: key,
            name,
            sign_count,
            ..
        } => {
            insert_passkey(tx, id, key, name, *sign_count, at).await?;
        }
        E::PasskeyAsserted { id: key, sign_count } => {
            sqlx::query("UPDATE apollo.passkey SET sign_count = $2, last_used_at = $3 WHERE credential_id = $1")
                .bind(key.as_bytes())
                .bind(i64::from(sign_count.get()))
                .bind(at)
                .execute(&mut *tx)
                .await?;
        }
        E::PasskeyRemoved { id: key, .. } => {
            sqlx::query("DELETE FROM apollo.passkey WHERE credential_id = $1")
                .bind(key.as_bytes())
                .execute(&mut *tx)
                .await?;
        }
        E::Opened(SignInMethod::Identity { provider, subject }) | E::IdentityLinked { provider, subject } => {
            sqlx::query(
                "INSERT INTO apollo.identity (account_id, provider, subject, created_at) VALUES ($1, $2, $3, $4)",
            )
            .bind(id)
            .bind(provider.as_str())
            .bind(subject.as_str())
            .bind(at)
            .execute(&mut *tx)
            .await?;
        }
        E::IdentityUnlinked { provider, .. } => {
            sqlx::query("DELETE FROM apollo.identity WHERE account_id = $1 AND provider = $2")
                .bind(id)
                .bind(provider.as_str())
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM apollo.google_connection WHERE account_id = $1 AND $2 = 'google'")
                .bind(id)
                .bind(provider.as_str())
                .execute(&mut *tx)
                .await?;
        }
        // 开户时的密码也算一次设置；迁移来的账户已带着 Go 版的时间，不覆盖。
        E::Opened(SignInMethod::Password(_)) => {
            sqlx::query(
                "UPDATE apollo.account SET password_updated_at = COALESCE(password_updated_at, $2) WHERE id = $1",
            )
            .bind(id)
            .bind(at)
            .execute(&mut *tx)
            .await?;
        }
        E::PasswordChanged { .. } => {
            sqlx::query("UPDATE apollo.account SET password_updated_at = $2 WHERE id = $1")
                .bind(id)
                .bind(at)
                .execute(&mut *tx)
                .await?;
        }
        _ => {}
    }
    Ok(expected + 1)
}

async fn insert_passkey(
    tx: &mut PgConnection,
    account: i64,
    key: &CredentialId,
    name: &Label,
    count: SignCount,
    at: OffsetDateTime,
) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO apollo.passkey (credential_id, account_id, name, sign_count, created_at) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(key.as_bytes())
    .bind(account)
    .bind(name.as_str())
    .bind(i64::from(count.get()))
    .bind(at)
    .execute(&mut *tx)
    .await?;
    Ok(())
}

/// 当前认证版本；账户不存在时返回 None。每个已登录请求都读这张小表。
pub async fn auth_version(db: &PgPool, account: AccountId) -> AppResult<Option<u64>> {
    let row = sqlx::query("SELECT auth_version FROM apollo.credential_view WHERE account_id = $1")
        .bind(account.get() as i64)
        .fetch_optional(db)
        .await?;
    Ok(row.map(|r| r.get::<i64, _>(0) as u64))
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn unb64(v: &Value) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(v.as_str()?).ok()
}

fn hash_json(h: &PasswordHash) -> Value {
    json!(h.phc())
}

fn passkey_json(p: &VerifiedPasskey, name: &Label) -> Value {
    json!({ "id": b64(p.id.as_bytes()), "material": STANDARD.encode(&p.material.0), "sign_count": p.sign_count.get(), "name": name.as_str() })
}

pub fn encode_event(event: &CredentialEvent) -> (&'static str, Value) {
    use CredentialEvent as E;
    match event {
        E::Opened(SignInMethod::Password(h)) => ("opened", json!({ "method": "password", "hash": hash_json(h) })),
        E::Opened(SignInMethod::Passkey { passkey, name }) => (
            "opened",
            json!({ "method": "passkey", "passkey": passkey_json(passkey, name) }),
        ),
        E::Opened(SignInMethod::Identity { provider, subject }) => (
            "opened",
            json!({ "method": "identity", "provider": provider.as_str(), "subject": subject.as_str() }),
        ),
        E::PasswordChanged {
            hash,
            sign_out_everywhere,
        } => (
            "password_changed",
            json!({ "hash": hash_json(hash), "sign_out_everywhere": sign_out_everywhere }),
        ),
        E::PasswordRehashed { hash } => ("password_rehashed", json!({ "hash": hash_json(hash) })),
        E::PasskeyRegistered {
            id,
            name,
            material,
            sign_count,
        } => (
            "passkey_registered",
            passkey_json(
                &VerifiedPasskey {
                    id: id.clone(),
                    material: material.clone(),
                    sign_count: *sign_count,
                },
                name,
            ),
        ),
        E::PasskeyAsserted { id, sign_count } => (
            "passkey_asserted",
            json!({ "id": b64(id.as_bytes()), "sign_count": sign_count.get() }),
        ),
        E::PasskeyRemoved {
            id,
            sign_out_everywhere,
        } => (
            "passkey_removed",
            json!({ "id": b64(id.as_bytes()), "sign_out_everywhere": sign_out_everywhere }),
        ),
        E::IdentityLinked { provider, subject } => (
            "identity_linked",
            json!({ "provider": provider.as_str(), "subject": subject.as_str() }),
        ),
        E::IdentityUnlinked {
            provider,
            sign_out_everywhere,
        } => (
            "identity_unlinked",
            json!({ "provider": provider.as_str(), "sign_out_everywhere": sign_out_everywhere }),
        ),
        E::SessionsRevoked => ("sessions_revoked", json!({})),
        E::Closed => ("closed", json!({})),
    }
}

pub fn decode_event(kind: &str, v: &Value) -> Option<CredentialEvent> {
    use CredentialEvent as E;
    let hash = |v: &Value| PasswordHash::parse(v["hash"].as_str()?).ok();
    let provider = |v: &Value| Provider::parse(v["provider"].as_str()?).ok();
    let subject = |v: &Value| ExternalSubject::parse(v["subject"].as_str()?).ok();
    let key = |v: &Value| CredentialId::new(unb64(&v["id"])?).ok();
    let flag = |v: &Value| v["sign_out_everywhere"].as_bool().unwrap_or(false);
    let passkey = |v: &Value| -> Option<(VerifiedPasskey, Label)> {
        let material = PasskeyMaterial(STANDARD.decode(v["material"].as_str()?).ok()?);
        let sign_count = SignCount::new(u32::try_from(v["sign_count"].as_u64()?).ok()?);
        Some((
            VerifiedPasskey {
                id: key(v)?,
                material,
                sign_count,
            },
            Label::parse(v["name"].as_str()?).ok()?,
        ))
    };
    Some(match kind {
        "opened" => E::Opened(match v["method"].as_str()? {
            "password" => SignInMethod::Password(hash(v)?),
            "passkey" => {
                let (passkey, name) = passkey(&v["passkey"])?;
                SignInMethod::Passkey { passkey, name }
            }
            "identity" => SignInMethod::Identity {
                provider: provider(v)?,
                subject: subject(v)?,
            },
            _ => return None,
        }),
        "password_changed" => E::PasswordChanged {
            hash: hash(v)?,
            sign_out_everywhere: flag(v),
        },
        "password_rehashed" => E::PasswordRehashed { hash: hash(v)? },
        "passkey_registered" => {
            let (p, name) = passkey(v)?;
            E::PasskeyRegistered {
                id: p.id,
                name,
                material: p.material,
                sign_count: p.sign_count,
            }
        }
        "passkey_asserted" => E::PasskeyAsserted {
            id: key(v)?,
            sign_count: SignCount::new(u32::try_from(v["sign_count"].as_u64()?).ok()?),
        },
        "passkey_removed" => E::PasskeyRemoved {
            id: key(v)?,
            sign_out_everywhere: flag(v),
        },
        "identity_linked" => E::IdentityLinked {
            provider: provider(v)?,
            subject: subject(v)?,
        },
        "identity_unlinked" => E::IdentityUnlinked {
            provider: provider(v)?,
            sign_out_everywhere: flag(v),
        },
        "sessions_revoked" => E::SessionsRevoked,
        "closed" => E::Closed,
        _ => return None,
    })
}

// ───────────────────────────── 账户资料 ─────────────────────────────

/// 账户资料加上只用于展示的时间信息。
pub struct Profile {
    pub account: Account,
    pub created_at: Option<OffsetDateTime>,
    pub last_login_at: Option<OffsetDateTime>,
    pub password_updated_at: Option<OffsetDateTime>,
    pub login_email: Option<apollo_core::values::Email>,
}

pub fn region_str(r: Region) -> String {
    match r {
        Region::Known(c) => c.as_str().to_owned(),
        Region::Unknown => "UNKNOWN".into(),
    }
}

pub fn parse_region(raw: &str) -> Region {
    CountryCode::parse(raw).map(Region::Known).unwrap_or(Region::Unknown)
}

/// 库里所有用邮箱密钥封的信封：表、主键、列。新增信封列时加在这里，否则换密钥会漏掉它。
const ENVELOPES: [(&str, &str, &str); 4] = [
    ("account", "id", "login_email"),
    ("account", "id", "notification_email"),
    ("contact", "id", "value"),
    ("google_connection", "account_id", "refresh"),
];

/// 换邮箱密钥：把退役私钥封的信封全部换成当前密钥封的，返回（重封的，本来就是新的）。
///
/// 全部在一个事务里：有一封解不开就整体回滚。每封换完当场解开核对。可以重复运行，服务不用停。
pub async fn reseal(db: &PgPool, vault: &Vault) -> anyhow::Result<(usize, usize)> {
    let (mut resealed, mut current) = (0, 0);
    let mut tx = db.begin().await?;
    for (table, key, column) in ENVELOPES {
        let filter = if table == "contact" { "AND kind = 1" } else { "" };
        let select = format!(
            "SELECT {key}, {column} FROM apollo.{table} WHERE {column} IS NOT NULL {filter} ORDER BY {key} FOR UPDATE"
        );
        for row in sqlx::query(AssertSqlSafe(select)).fetch_all(&mut *tx).await? {
            let (id, old): (i64, String) = (row.get(0), row.get(1));
            let Some(new) = vault
                .reseal(&old)
                .with_context(|| format!("apollo.{table}.{column}, {key} {id}"))?
            else {
                current += 1;
                continue;
            };
            // 再问一次 reseal：`None` 说明新信封只凭当前私钥就能解开。
            anyhow::ensure!(
                vault.reseal(&new)?.is_none() && vault.open(&new) == vault.open(&old),
                "resealed envelope differs"
            );
            sqlx::query(AssertSqlSafe(format!(
                "UPDATE apollo.{table} SET {column} = $2 WHERE {key} = $1"
            )))
            .bind(id)
            .bind(new)
            .execute(&mut *tx)
            .await?;
            resealed += 1;
        }
    }
    tx.commit().await?;
    Ok((resealed, current))
}

pub async fn load_profile(db: &mut PgConnection, vault: &Vault, account: AccountId) -> AppResult<Profile> {
    let row = sqlx::query(
        "SELECT given_name, middle_name, family_name, avatar, birthday, region, language, notification_email,
                login_email, created_at, last_login_at, password_updated_at
         FROM apollo.account WHERE id = $1",
    )
    .bind(account.get() as i64)
    .fetch_optional(&mut *db)
    .await?
    .ok_or(AppError::Credentials)?;

    let part = |col: &str| NamePart::parse(row.get::<String, _>(col).as_str()).ok();
    let name = match (part("given_name"), part("family_name")) {
        (Some(given), Some(family)) => Some(PersonName {
            given,
            middle: part("middle_name"),
            family,
        }),
        // OAuth 新建的账户可能只有一个显示名：放在名里，姓留空也照样展示。
        _ => None,
    };
    let birthday = row
        .get::<Option<time::Date>, _>("birthday")
        .and_then(|d| CalendarDate::new(d.year() as u16, d.month() as u8, d.day()).ok())
        .map_or(Birthday::Unknown, Birthday::Known);
    let language =
        Language::parse(&row.get::<String, _>("language")).unwrap_or_else(|_| Language::parse("en").unwrap());
    let open = |col: &str| row.get::<Option<String>, _>(col).and_then(|s| vault.open_email(&s));

    let contact_rows =
        sqlx::query("SELECT id, kind, value, phone_region FROM apollo.contact WHERE account_id = $1 ORDER BY id")
            .bind(account.get() as i64)
            .fetch_all(&mut *db)
            .await?;
    let mut contacts = Vec::new();
    for c in contact_rows {
        let value: String = c.get("value");
        let value = match c.get::<i16, _>("kind") {
            1 => vault.open_email(&value).map(ContactValue::Email),
            _ => Phone::parse(&value, &c.get::<String, _>("phone_region"))
                .ok()
                .map(ContactValue::Phone),
        };
        if let (Some(value), Some(id)) = (value, ContactId::new(c.get::<i64, _>("id") as u64)) {
            contacts.push(Contact { id, value });
        }
    }

    let account = Account::restore(
        account,
        name,
        row.get::<Option<String>, _>("avatar")
            .and_then(|a| Avatar::parse(&a).ok()),
        birthday,
        parse_region(&row.get::<String, _>("region")),
        language,
        open("notification_email"),
        contacts,
    )
    .map_err(AppError::unavailable)?;
    Ok(Profile {
        account,
        created_at: row.get("created_at"),
        last_login_at: row.get("last_login_at"),
        password_updated_at: row.get("password_updated_at"),
        login_email: open("login_email"),
    })
}

/// 姓名原文。OAuth 建的账户可能只有名没有姓，PersonName 表达不了，展示时直接读列。
pub async fn raw_name(db: &PgPool, account: AccountId) -> AppResult<(String, String, String)> {
    let row = sqlx::query("SELECT given_name, middle_name, family_name FROM apollo.account WHERE id = $1")
        .bind(account.get() as i64)
        .fetch_one(db)
        .await?;
    Ok((row.get(0), row.get(1), row.get(2)))
}

pub fn date_of(b: Birthday) -> Option<time::Date> {
    match b {
        Birthday::Unknown => None,
        Birthday::Known(d) => {
            let (y, m, day) = d.parts();
            time::Date::from_calendar_date(i32::from(y), time::Month::try_from(m).ok()?, day).ok()
        }
    }
}

/// 新建账户行。`email` 是（盲索引, 信封），只有邮箱注册的账户才有。
pub async fn insert_account(
    tx: &mut PgConnection,
    account: &Account,
    email: Option<(Vec<u8>, String)>,
    display_name: Option<&str>,
    avatar: Option<&str>,
    notification: Option<String>,
    now: Timestamp,
) -> AppResult<()> {
    let (index, sealed) = email.unzip();
    sqlx::query(
        "INSERT INTO apollo.account (id, email_index, login_email, given_name, avatar, region, language, notification_email, created_at, last_login_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)",
    )
    .bind(account.id().get() as i64)
    .bind(index)
    .bind(sealed)
    .bind(display_name.unwrap_or(""))
    .bind(avatar)
    .bind(region_str(account.region()))
    .bind(account.language().as_str())
    .bind(notification)
    .bind(to_time(now))
    .execute(&mut *tx)
    .await?;
    Ok(())
}

pub async fn next_account_id(db: &PgPool) -> AppResult<AccountId> {
    let raw: i64 = sqlx::query_scalar("SELECT nextval('apollo.account_id')")
        .fetch_one(db)
        .await?;
    id(raw)
}

pub async fn touch_login(db: &PgPool, account: AccountId, now: Timestamp) -> AppResult<()> {
    sqlx::query("UPDATE apollo.account SET last_login_at = $2 WHERE id = $1")
        .bind(account.get() as i64)
        .bind(to_time(now))
        .execute(db)
        .await?;
    Ok(())
}

// ───────────────────────────── 握手状态（INV-03） ─────────────────────────────

/// 握手上下文与 JSON 的互译。每种流程在用到它的功能文件里实现。
pub trait Codec: CeremonyKind {
    fn encode(payload: &Self::Payload) -> Value;
    fn decode(stored: &Value) -> Option<Self::Payload>;
}

pub async fn put_ceremony<K: Codec>(db: &PgPool, ceremony: &Ceremony<K>, account: Option<AccountId>) -> AppResult<()> {
    // 顺手清掉过期的行，不另设定时任务。
    sqlx::query("DELETE FROM apollo.ceremony WHERE expires_at < now() - interval '1 hour'")
        .execute(db)
        .await?;
    sqlx::query("INSERT INTO apollo.ceremony (id, kind, account_id, payload, expires_at) VALUES ($1, $2, $3, $4, $5)")
        .bind(ceremony.id().as_str())
        .bind(ceremony.tag())
        .bind(account.map(|a| a.get() as i64))
        .bind(K::encode(ceremony.payload()))
        .bind(to_time(ceremony.expires_at()))
        .execute(db)
        .await?;
    Ok(())
}

/// 原子地取走并消费一个挑战：跨副本只有一个请求能拿到它（`DELETE … RETURNING`），
/// 读回后再由内核核对流程种类与期限。返回握手上下文与发起者账户。
pub async fn take_ceremony<K: Codec>(
    db: &PgPool,
    raw_id: &str,
    now: Timestamp,
) -> AppResult<(K::Payload, Option<AccountId>)> {
    let id = CeremonyId::parse(raw_id).map_err(|_| AppError::Credentials)?;
    let row = sqlx::query(
        "DELETE FROM apollo.ceremony WHERE id = $1 AND kind = $2 RETURNING account_id, payload, expires_at",
    )
    .bind(id.as_str())
    .bind(K::TAG)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::Credentials)?;
    let payload = K::decode(&row.get::<Value, _>("payload")).ok_or(AppError::Credentials)?;
    let ceremony = Ceremony::<K>::restore(K::TAG, id, from_time(row.get("expires_at")), payload)
        .map_err(|_| AppError::Credentials)?;
    let account = row
        .get::<Option<i64>, _>("account_id")
        .and_then(|a| AccountId::new(a as u64));
    Ok((ceremony.consume(now).map_err(|_| AppError::Credentials)?, account))
}
