//! Apollo：账户、登录方式、联系方式、Google Sheets 授权。
//!
//! 登录方式不是照搬行，而是按时间顺序重放成凭证事件（与线上写入走同一个 `store::append`），
//! 所以迁移后的事件流和投影与新注册的账户没有区别。

use std::collections::{HashMap, HashSet};

use anyhow::Context;
use apollo::crypto::Vault;
use apollo::store;
use apollo_core::credential::{CredentialEvent, CredentialSet, SignInMethod};
use apollo_core::values::{CalendarDate, Email, ExternalSubject, Label, PasswordHash, Provider};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use jus_kernel::{AccountId, Timestamp};
use serde_json::Value;
use sqlx::mysql::MySqlPool;
use sqlx::{PgConnection, Row};
use time::PrimitiveDateTime;
use webauthn_rs::prelude::Passkey;
use webauthn_rs_core::proto::{
    AttestationFormat, AttestationMetadata, AuthenticatorTransport, COSEKey, Credential, ParsedAttestation,
    ParsedAttestationData, RegisteredExtensions, UserVerificationPolicy,
};

use crate::{Report, utc};

/// 迁移全部账户，返回成功迁移的账户 id（其他上下文据此丢弃孤儿数据）。
pub async fn migrate(
    my: &MySqlPool,
    pg: &mut PgConnection,
    vault: &Vault,
    r: &mut Report,
) -> anyhow::Result<HashSet<i64>> {
    let users = sqlx::query(
        "SELECT id, given_name, middle_name, family_name, login_email, password, password_update_time, avatar,
                birthday_year, birthday_month, birthday_day, notification_email, locate, language,
                last_login_time, create_time
         FROM `user` ORDER BY id",
    )
    .fetch_all(my)
    .await
    .context("read apollo users")?;

    let mut seen_index: HashMap<Vec<u8>, i64> = HashMap::new();
    let mut migrated = HashSet::new();
    for u in &users {
        let id: i64 = u.get("id");
        let Some(account) = AccountId::new(id as u64) else {
            r.note(format!("user {id}: zero id, skipped"));
            continue;
        };

        // 登录邮箱：信封原样搬运，盲索引按小写规范形式重算（Go 版区分大小写，会出现“同一邮箱两个账户”）。
        let mut login_email: Option<String> = u.get("login_email");
        let mut index = None;
        if let Some(envelope) = &login_email {
            match vault.open_email(envelope) {
                Some(email) => {
                    let key = vault.index(&email.canonical());
                    if let Some(first) = seen_index.get(&key) {
                        r.note(format!(
                            "user {id}: login email collides (case-insensitively) with user {first}; \
                             password sign-in disabled for {id}, other methods kept"
                        ));
                        r.count("apollo.login_email_collisions");
                        login_email = None;
                    } else {
                        seen_index.insert(key.clone(), id);
                        index = Some(key);
                    }
                }
                None => {
                    r.note(format!(
                        "user {id}: login email cannot be decrypted with these keys; dropped"
                    ));
                    login_email = None;
                }
            }
        }

        let birthday = match (
            u.get::<Option<i64>, _>("birthday_year"),
            u.get::<Option<i64>, _>("birthday_month"),
            u.get::<Option<i64>, _>("birthday_day"),
        ) {
            (Some(y), Some(m), Some(d)) => CalendarDate::new(y as u16, m as u8, d as u8).ok().and_then(|c| {
                let (y, m, d) = c.parts();
                time::Date::from_calendar_date(i32::from(y), time::Month::try_from(m).ok()?, d).ok()
            }),
            _ => None,
        };
        let region: String = u.get("locate");
        sqlx::query(
            "INSERT INTO apollo.account (id, email_index, login_email, given_name, middle_name, family_name, avatar,
               birthday, region, language, notification_email, password_updated_at, created_at, last_login_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
        )
        .bind(id)
        .bind(index)
        .bind(&login_email)
        .bind(u.get::<String, _>("given_name"))
        .bind(u.get::<String, _>("middle_name"))
        .bind(u.get::<String, _>("family_name"))
        .bind(u.get::<Option<String>, _>("avatar").filter(|a| !a.is_empty()))
        .bind(birthday)
        .bind(if region.is_empty() {
            "UNKNOWN".to_owned()
        } else {
            region
        })
        .bind(u.get::<String, _>("language"))
        .bind(
            u.get::<Option<String>, _>("notification_email")
                .filter(|e| !e.is_empty()),
        )
        .bind(u.get::<Option<PrimitiveDateTime>, _>("password_update_time").map(utc))
        .bind(utc(u.get("create_time")))
        .bind(u.get::<Option<PrimitiveDateTime>, _>("last_login_time").map(utc))
        .execute(&mut *pg)
        .await?;
        r.count("apollo.accounts");

        let password: String = u.get("password");
        let created = timestamp(u.get("create_time"));
        let methods = credentials(my, account, &password, login_email.is_some(), created, r).await?;
        if methods.is_empty() {
            r.note(format!(
                "user {id}: no usable sign-in method; the account exists but nobody can sign in"
            ));
            r.count("apollo.accounts_without_methods");
        }
        let mut events = Vec::new();
        for (at, event) in methods {
            events.push(event);
            let after = CredentialSet::replay(&events);
            store::append(
                pg,
                account,
                events.len() as i32 - 1,
                &after,
                events.last().expect("just pushed"),
                at,
            )
            .await
            .map_err(|e| anyhow::anyhow!("user {id}: {e:?}"))?;
        }
        migrated.insert(id);
    }

    identity_names(my, pg).await?;
    contacts(my, pg, vault, &migrated, r).await?;
    sheets(my, pg, &migrated, r).await?;

    let tokens: i64 = sqlx::query_scalar("SELECT count(*) FROM token WHERE is_deleted = 0")
        .fetch_one(my)
        .await?;
    if tokens > 0 {
        r.note(format!(
            "{tokens} subsystem tokens were not migrated: they were signed by the Go keys; users generate new ones"
        ));
    }
    sqlx::query("SELECT setval('apollo.account_id', GREATEST((SELECT max(id) FROM apollo.account), 1))")
        .execute(&mut *pg)
        .await?;
    Ok(migrated)
}

/// 一个账户的全部登录方式，按创建时间排好，第一个是开户事件。
async fn credentials(
    my: &MySqlPool,
    account: AccountId,
    password: &str,
    has_email: bool,
    created: Timestamp,
    r: &mut Report,
) -> anyhow::Result<Vec<(Timestamp, CredentialEvent)>> {
    let id = account.get() as i64;
    let mut methods: Vec<(Timestamp, Method)> = Vec::new();

    if !password.is_empty() {
        match (PasswordHash::parse(password), has_email) {
            (Ok(hash), true) => methods.push((created, Method::Password(hash))),
            (Ok(_), false) => r.note(format!("user {id}: password without a usable login email; dropped")),
            (Err(_), _) => r.note(format!("user {id}: unrecognised password hash format; dropped")),
        }
    }

    let passkeys = sqlx::query(
        "SELECT display_name, credential_json, created_at, is_enabled FROM passkey
         WHERE user_id = ? AND is_deleted = 0 ORDER BY created_at",
    )
    .bind(id)
    .fetch_all(my)
    .await?;
    for p in passkeys {
        if !p.get::<bool, _>("is_enabled") {
            r.note(format!("user {id}: a disabled passkey was not migrated"));
            continue;
        }
        let json: Value = p.get("credential_json");
        let name: String = p.get("display_name");
        match passkey_from_go(&json) {
            Ok(passkey) => {
                let label = Label::parse(&name).unwrap_or_else(|_| Label::parse("Passkey").expect("static"));
                let verified =
                    apollo::passkey::verified(&passkey).map_err(|e| anyhow::anyhow!("user {id} passkey: {e:?}"))?;
                methods.push((timestamp(p.get("created_at")), Method::Passkey(verified, label)));
                r.count("apollo.passkeys");
            }
            Err(e) => r.note(format!(
                "user {id}: passkey \"{name}\" could not be converted ({e}); dropped"
            )),
        }
    }

    let identities =
        sqlx::query("SELECT provider, third_id, create_time FROM third_party WHERE user_id = ? ORDER BY create_time")
            .bind(id)
            .fetch_all(my)
            .await?;
    for i in identities {
        let provider: String = i.get("provider");
        let subject: String = i.get("third_id");
        match (Provider::parse(&provider), ExternalSubject::parse(&subject)) {
            (Ok(p), Ok(s)) => {
                methods.push((timestamp(i.get("create_time")), Method::Identity(p, s)));
                r.count("apollo.identities");
            }
            _ => r.note(format!("user {id}: identity {provider}/{subject} is invalid; dropped")),
        }
    }

    // 稳定排序：同一时刻创建的保持上面的顺序（密码、Passkey、第三方）。
    methods.sort_by_key(|(at, _)| at.unix_millis());
    Ok(methods
        .into_iter()
        .enumerate()
        .map(|(i, (at, m))| (at, m.event(i == 0)))
        .collect())
}

enum Method {
    Password(PasswordHash),
    Passkey(apollo_core::credential::VerifiedPasskey, Label),
    Identity(Provider, ExternalSubject),
}

impl Method {
    fn event(self, first: bool) -> CredentialEvent {
        match (self, first) {
            (Method::Password(hash), true) => CredentialEvent::Opened(SignInMethod::Password(hash)),
            // 一个账户在 Go 版里只能有一个密码，而且密码总在开户时设置。
            (Method::Password(hash), false) => CredentialEvent::PasswordChanged {
                hash,
                sign_out_everywhere: false,
            },
            (Method::Passkey(passkey, name), true) => CredentialEvent::Opened(SignInMethod::Passkey { passkey, name }),
            (Method::Passkey(p, name), false) => CredentialEvent::PasskeyRegistered {
                id: p.id,
                name,
                material: p.material,
                sign_count: p.sign_count,
            },
            (Method::Identity(provider, subject), true) => {
                CredentialEvent::Opened(SignInMethod::Identity { provider, subject })
            }
            (Method::Identity(provider, subject), false) => CredentialEvent::IdentityLinked { provider, subject },
        }
    }
}

/// go-webauthn 的 `webauthn.Credential` JSON → webauthn-rs 的 `Passkey`。
/// 公钥是 COSE 编码的 CBOR，两边一致；其余字段逐个对应，证明链不保留（注册时已验证过）。
pub fn passkey_from_go(json: &Value) -> Result<Passkey, String> {
    let bytes = |key: &str| {
        json[key]
            .as_str()
            .and_then(|s| STANDARD.decode(s).ok())
            .ok_or_else(|| format!("missing {key}"))
    };
    let id = bytes("id")?;
    let cbor: serde_cbor_2::Value = serde_cbor_2::from_slice(&bytes("publicKey")?).map_err(|e| e.to_string())?;
    let cose = COSEKey::try_from(&cbor).map_err(|e| format!("public key: {e:?}"))?;
    let flags = &json["flags"];
    let flag = |k: &str| flags[k].as_bool().unwrap_or(false);
    let transports: Vec<AuthenticatorTransport> = json["transport"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|t| serde_json::from_value(t.clone()).ok())
        .collect();
    let credential = Credential {
        cred_id: id.into(),
        cred: cose,
        counter: json["authenticator"]["signCount"].as_u64().unwrap_or(0) as u32,
        transports: (!transports.is_empty()).then_some(transports),
        user_verified: flag("userVerified"),
        backup_eligible: flag("backupEligible"),
        backup_state: flag("backupState"),
        registration_policy: UserVerificationPolicy::Required,
        extensions: RegisteredExtensions::none(),
        attestation: ParsedAttestation {
            data: ParsedAttestationData::None,
            metadata: AttestationMetadata::None,
        },
        attestation_format: AttestationFormat::None,
    };
    Ok(Passkey::from(credential))
}

/// 第三方账户的显示名不在事件里，补写到投影。
async fn identity_names(my: &MySqlPool, pg: &mut PgConnection) -> anyhow::Result<()> {
    let rows = sqlx::query("SELECT user_id, provider, name FROM third_party")
        .fetch_all(my)
        .await?;
    for row in rows {
        sqlx::query("UPDATE apollo.identity SET name = $3 WHERE account_id = $1 AND provider = $2")
            .bind(row.get::<i64, _>("user_id"))
            .bind(row.get::<String, _>("provider"))
            .bind(row.get::<String, _>("name"))
            .execute(&mut *pg)
            .await?;
    }
    Ok(())
}

/// Go 版联系方式是明文；邮箱改为信封加盲索引，电话保持明文加盲索引。
async fn contacts(
    my: &MySqlPool,
    pg: &mut PgConnection,
    vault: &Vault,
    accounts: &HashSet<i64>,
    r: &mut Report,
) -> anyhow::Result<()> {
    let rows = sqlx::query(
        "SELECT user_id, value, type, phone_region, create_time FROM contact WHERE is_enabled = 1 ORDER BY id",
    )
    .fetch_all(my)
    .await?;
    for row in rows {
        let owner: i64 = row.get("user_id");
        if !accounts.contains(&owner) {
            continue;
        }
        let kind: i64 = row.get("type");
        let value: String = row.get("value");
        let (stored, index) = match kind {
            1 => match Email::parse(&value) {
                Ok(e) => (vault.seal_email(&e), vault.index(&e.canonical())),
                Err(_) => {
                    r.note(format!("user {owner}: contact email {value:?} is invalid; dropped"));
                    continue;
                }
            },
            2 => (value.clone(), vault.index(&value)),
            _ => {
                r.note(format!("user {owner}: contact of unknown type {kind}; dropped"));
                continue;
            }
        };
        let inserted = sqlx::query(
            "INSERT INTO apollo.contact (account_id, kind, value, value_index, phone_region, created_at)
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (account_id, value_index) DO NOTHING",
        )
        .bind(owner)
        .bind(kind as i16)
        .bind(stored)
        .bind(index)
        .bind(row.get::<String, _>("phone_region"))
        .bind(utc(row.get("create_time")))
        .execute(&mut *pg)
        .await?;
        if inserted.rows_affected() == 1 {
            r.count("apollo.contacts");
        } else {
            r.count("apollo.contacts_duplicate");
        }
    }
    Ok(())
}

/// Google Sheets 的刷新令牌与邮箱用同一把 ML-KEM 密钥封装，原样搬运。
async fn sheets(my: &MySqlPool, pg: &mut PgConnection, accounts: &HashSet<i64>, r: &mut Report) -> anyhow::Result<()> {
    let rows = sqlx::query(
        "SELECT t.user_id, g.refresh_cipher FROM google_sheet_connection g JOIN third_party t ON t.id = g.binding_id
         WHERE t.provider = 'google'",
    )
    .fetch_all(my)
    .await;
    // 旧部署可能还没有这张表。
    let Ok(rows) = rows else {
        r.note("google_sheet_connection not found; no Sheets connections migrated".into());
        return Ok(());
    };
    for row in rows {
        let owner: i64 = row.get("user_id");
        if !accounts.contains(&owner) {
            continue;
        }
        let done = sqlx::query(
            "INSERT INTO apollo.google_connection (account_id, identity_id, refresh)
             SELECT account_id, id, $2 FROM apollo.identity WHERE account_id = $1 AND provider = 'google'",
        )
        .bind(owner)
        .bind(row.get::<String, _>("refresh_cipher"))
        .execute(&mut *pg)
        .await?;
        r.count_by("apollo.sheets_connections", done.rows_affected());
    }
    Ok(())
}

fn timestamp(t: PrimitiveDateTime) -> Timestamp {
    Timestamp::from_unix_millis((utc(t).unix_timestamp_nanos() / 1_000_000) as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// P-256 生成元作为公钥：一个真实存在于曲线上的点。
    fn go_credential() -> Value {
        let x = hex("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296");
        let y = hex("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5");
        use serde_cbor_2::Value as C;
        let key = C::Map(
            [
                (C::Integer(1), C::Integer(2)),
                (C::Integer(3), C::Integer(-7)),
                (C::Integer(-1), C::Integer(1)),
                (C::Integer(-2), C::Bytes(x)),
                (C::Integer(-3), C::Bytes(y)),
            ]
            .into_iter()
            .collect(),
        );
        serde_json::json!({
            "id": STANDARD.encode([7u8; 16]),
            "publicKey": STANDARD.encode(serde_cbor_2::to_vec(&key).unwrap()),
            "attestationType": "none",
            "transport": ["internal", "hybrid", "carrier-pigeon"],
            "flags": { "userPresent": true, "userVerified": true, "backupEligible": true, "backupState": true },
            "authenticator": { "AAGUID": "", "signCount": 9, "cloneWarning": false, "attachment": "platform" }
        })
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn converts_go_webauthn_credentials() {
        let passkey = passkey_from_go(&go_credential()).unwrap();
        assert_eq!(passkey.cred_id().as_ref(), &[7u8; 16]);
        let v = apollo::passkey::verified(&passkey).unwrap();
        assert_eq!(v.sign_count.get(), 9);
        let json: Value = serde_json::from_slice(&v.material.0).unwrap();
        assert_eq!(json["cred"]["backup_state"], true);
        assert_eq!(json["cred"]["transports"][0], "internal", "{json}");
    }

    #[test]
    fn rejects_broken_keys() {
        let mut c = go_credential();
        c["publicKey"] = Value::String(STANDARD.encode(b"not cbor"));
        assert!(passkey_from_go(&c).is_err());
    }

    #[test]
    fn first_method_opens_the_account() {
        let hash = PasswordHash::parse("$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy").unwrap();
        assert!(matches!(
            Method::Password(hash.clone()).event(true),
            CredentialEvent::Opened(_)
        ));
        let gh = Method::Identity(Provider::GitHub, ExternalSubject::parse("42").unwrap());
        assert!(matches!(gh.event(false), CredentialEvent::IdentityLinked { .. }));
    }
}
