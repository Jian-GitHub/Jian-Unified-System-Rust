//! 子系统令牌：签发、列出、吊销，JWKS 公钥，以及供其他上下文调用的在线校验。
//!
//! 令牌是 EdDSA 签名的 JWT，子系统可以只拿 JWKS 公钥离线验签；
//! 需要实时吊销语义时，同进程的上下文调用 [`check`]，它同时核对吊销、到期、认证版本与权限。
//! 拆成独立服务后，其他服务用 `apollo_guard` 本地验签；吊销与认证版本的前进在同一事务里写进事件发件箱，
//! 经 NATS KV（`auth_versions`、`revoked_grants`）送达它们（`publish_revocations` 打开时）。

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
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};

use crate::Apollo;
use crate::account::date_json;
use crate::http::{Session, invalid};
use crate::store::{self, from_time, to_time};
use hermes::http::{AppError, AppResult, Body, Data, activity, done};
use hermes::outbox::Outbox;
use jus_contracts::revocation::Update;

const EVENTS: Outbox = Outbox::new("apollo");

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
    let value = apollo
        .tokens
        .issue_grant(account, id as u64, scope, version, now, expires);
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
        "expires": date_json(Some(to_time(g.expires_at()))),
        "scope": (0..8).map(|n| 1u8 << n).filter(|b| g.scope().bits() & b != 0).collect::<Vec<_>>(),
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

#[derive(Deserialize)]
struct ListReq {
    page: i64,
    /// 只要带这个作用域的；不写就是全部。子系统的应用只看自己的那些。
    scope: Option<u8>,
}

/// 列表不再返回令牌本身：令牌只在签发时出现一次，库里也不保存。`value` 字段保留为空串以兼容前端。
async fn list(State(apollo): State<Arc<Apollo>>, s: Session, Body(req): Body<ListReq>) -> AppResult<Data<Value>> {
    if !(1..=100_000).contains(&req.page) {
        return Err(AppError::Invalid);
    }
    let rows = sqlx::query(
        "SELECT * FROM apollo.grant_token WHERE account_id = $1 AND NOT revoked AND expires_at > now()
           AND ($3::smallint IS NULL OR scope & $3 <> 0)
         ORDER BY issued_at DESC, id DESC LIMIT 10 OFFSET $2",
    )
    .bind(s.account.get() as i64)
    .bind((req.page - 1) * 10)
    .bind(req.scope.map(i16::from))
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
    let mut tx = apollo.db.begin().await?;
    let row = sqlx::query("SELECT * FROM apollo.grant_token WHERE id = $1 AND account_id = $2 FOR UPDATE")
        .bind(id)
        .bind(account.get() as i64)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AppError::NotFound)?;
    let mut grant = restore(&row)?;
    grant.revoke();
    sqlx::query("UPDATE apollo.grant_token SET revoked = $2 WHERE id = $1")
        .bind(id)
        .bind(grant.is_revoked())
        .execute(&mut *tx)
        .await?;
    let expires_at = grant.expires_at().unix_millis() / 1000;
    publish(apollo, &mut tx, [revoked(grant.id().get(), account.get(), expires_at)]).await?;
    tx.commit().await?;
    Ok(())
}

fn revoked(grant: u64, account: u64, expires_at: i64) -> Update {
    Update::GrantRevoked {
        grant,
        account,
        expires_at,
    }
}

/// 在调用方的事务里把吊销写进发件箱；`publish_revocations` 关闭时什么都不做。
async fn publish(apollo: &Apollo, tx: &mut PgConnection, updates: impl IntoIterator<Item = Update>) -> AppResult<()> {
    if apollo.config.publish_revocations {
        for u in updates {
            EVENTS.enqueue(tx, &u.subject(), 1, &u.payload()).await?;
        }
    }
    Ok(())
}

/// 尚未到期却已失效的授权：被吊销的，或签发时的认证版本已不是当前的（INV-06）。
async fn dead_grants(tx: &mut PgConnection, account: Option<AccountId>) -> AppResult<Vec<Update>> {
    let rows: Vec<(i64, i64, time::OffsetDateTime)> = sqlx::query_as(
        "SELECT g.id, g.account_id, g.expires_at FROM apollo.grant_token g
         JOIN apollo.credential_view c ON c.account_id = g.account_id
         WHERE g.expires_at > now() AND (g.revoked OR g.issued_under <> c.auth_version)
           AND ($1::bigint IS NULL OR g.account_id = $1)",
    )
    .bind(account.map(|a| a.get() as i64))
    .fetch_all(tx)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(g, a, e)| revoked(g as u64, a as u64, e.unix_timestamp()))
        .collect())
}

/// 认证版本前进（在凭证命令的事务里，投影已更新）：发布新版本；同时把该账户尚未到期的旧授权逐个列为吊销——
/// 旧格式令牌不带认证版本，其他服务只能按授权 id 拒绝它们。
pub(crate) async fn auth_version_bumped(
    apollo: &Apollo,
    tx: &mut PgConnection,
    account: AccountId,
    version: AuthVersion,
) -> AppResult<()> {
    if !apollo.config.publish_revocations {
        return Ok(());
    }
    let mut updates = vec![Update::AuthVersion {
        account: account.get(),
        version: version.get(),
    }];
    updates.extend(dead_grants(tx, Some(account)).await?);
    publish(apollo, tx, updates).await
}

/// 全量补发：所有前进过的认证版本与所有尚未到期却已失效的授权。打开 `publish_revocations` 之前发生的吊销
/// 也因此送达；重复发布无害（KV 只留最新值，消费方单调合并）。返回写入发件箱的条数。
pub async fn republish_revocations(apollo: &Apollo) -> AppResult<usize> {
    if !apollo.config.publish_revocations {
        return Ok(0);
    }
    let mut tx = apollo.db.begin().await?;
    // FOR SHARE：与正在提交的版本前进串行，保证补发的旧值不会排在新值之后写进 KV（KV 只留最后一个值）。
    let versions: Vec<(i64, i64)> =
        sqlx::query_as("SELECT account_id, auth_version FROM apollo.credential_view WHERE auth_version > 0 FOR SHARE")
            .fetch_all(&mut *tx)
            .await?;
    let mut updates: Vec<_> = versions
        .into_iter()
        .map(|(a, v)| Update::AuthVersion {
            account: a as u64,
            version: v as u64,
        })
        .collect();
    updates.extend(dead_grants(&mut tx, None).await?);
    let n = updates.len();
    publish(apollo, &mut tx, updates).await?;
    tx.commit().await?;
    Ok(n)
}

/// 接上总线（独立的 `apollo` 启动时）：先把现存的吊销全量补发进发件箱，再起 apollo 发件箱的转发循环。
/// 补发失败只告警，转发照常，下次启动再补。与单体（jus-server）的转发并存无害：租约 + 消息 id 去重，KV 只留最新值。
pub async fn start_relay(apollo: &Apollo, bus: hermes::bus::Bus) -> tokio::task::JoinHandle<()> {
    match republish_revocations(apollo).await {
        Ok(n) => tracing::info!(entries = n, "revocations republished"),
        Err(e) => tracing::warn!(error = ?e, "republishing revocations failed"),
    }
    EVENTS.spawn(apollo.db.clone(), bus)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, flow};
    use apollo_core::credential::CredentialCommand;
    use apollo_guard::{self as verify, GrantPrincipal, Revocations, Verifier};
    use async_nats::jetstream;
    use jus_contracts::revocation::{AUTH_VERSIONS, REVOKED_GRANTS};

    /// 子系统的应用只列自己作用域的；一枚令牌带着几个作用域，也如实说出来。
    #[tokio::test]
    async fn an_app_lists_only_its_own_scope() {
        let Some(c) = flow::Client::new(Config::ephemeral("https://id.test")).await else {
            return;
        };
        let body = json!({"email": flow::unique_email(), "password": "Correct-Horse-9", "confirm_password": "Correct-Horse-9"});
        let reg = c.ok("/v1/account/registration", None, body).await;
        let session = reg["token"].as_str();
        for scope in [json!([1]), json!([2]), json!([1, 2])] {
            let ask = json!({"name": "t", "scope": scope});
            c.ok("/v1/account/security/GenerateSubsystemToken", session, ask).await;
        }
        let list = "/v1/account/security/GetTenSubsystemTokens";
        let scopes = |v: Value| -> Vec<Value> {
            let all = v["tokens"].as_array().unwrap().iter();
            all.map(|t| t["scope"].clone()).collect()
        };
        let mine = c.ok(list, session, json!({"page": 1, "scope": 2})).await;
        assert_eq!(mine["tokens"][0]["value"], "");
        assert!(mine["tokens"][0]["expires"]["year"].as_i64().unwrap() > 2000);
        assert_eq!(scopes(mine), [json!([1, 2]), json!([2])]);
        assert_eq!(scopes(c.ok(list, session, json!({"page": 1})).await).len(), 3);
    }

    /// Apollo 签发的授权，其他服务只凭 HTTP 提供的 JWKS 就能本地验签；吊销与认证版本的前进
    /// 经发件箱送达 [`Revocations`]。配置了 `JUS_TEST_NATS_URL` 时走真实链路：发件箱 → 转发 → KV → 监听。
    #[tokio::test]
    async fn grants_verify_locally_and_revocations_reach_subscribers() {
        let mut config = Config::ephemeral("https://id.test");
        config.publish_revocations = true;
        let Some(c) = flow::Client::new(config).await else {
            return;
        };
        let (apollo, db) = (c.apollo.clone(), c.apollo.db.clone());
        sqlx::query("DELETE FROM apollo.event_outbox WHERE published_at IS NULL")
            .execute(&db)
            .await
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let jwks_url = format!("http://{}/.well-known/jwks.json", listener.local_addr().unwrap());
        let router = apollo.router();
        tokio::spawn(async move { axum::serve(listener, router).await });
        let verifier = Verifier::new(verify::Config {
            issuer: verify::DEFAULT_ISSUER.into(),
            audience: "jquantum".into(),
            jwks_url: Some(jwks_url),
            require_audience: true,
        });

        let reg = c
            .ok(
                "/v1/account/registration",
                None,
                json!({"email": flow::unique_email(), "password": "Correct-Horse-9", "confirm_password": "Correct-Horse-9"}),
            )
            .await;
        let account = apollo
            .authenticate(reg["token"].as_str().unwrap())
            .await
            .unwrap()
            .account;
        let grant = |scope| issue(&apollo, account, Label::parse("t").unwrap(), scope);
        let (first, second) = (
            grant(Scope::JQUANTUM).await.unwrap(),
            grant(Scope::JQUANTUM).await.unwrap(),
        );
        let local = |token: String| {
            let verifier = &verifier;
            async move { verifier.verify_grant(&token, Scope::JQUANTUM).await }
        };
        let p1 = local(first.1).await.unwrap();
        let p2 = local(second.1).await.unwrap();
        assert_eq!((p1.account, p1.auth_version), (account, Some(0)));
        let hephaestus = grant(Scope::HEPHAESTUS).await.unwrap().1;
        assert_eq!(local(hephaestus).await, Err(verify::VerifyError::Audience));

        let nats = match std::env::var("JUS_TEST_NATS_URL") {
            Ok(url) => Some(nats(&url).await),
            Err(_) => None,
        };
        let revocations = Arc::new(Revocations::default());
        let deliver = |nats: Option<&(hermes::bus::Bus, jetstream::Context)>| {
            let (db, revocations) = (db.clone(), revocations.clone());
            let bus = nats.map(|n| n.0.clone());
            async move {
                let publish = |subject: String, id: String, body: Vec<u8>| {
                    let (bus, revocations) = (bus.clone(), revocations.clone());
                    async move {
                        match bus {
                            Some(bus) => bus.relay_publish(&subject, &id, body).await,
                            None => {
                                // 没有 NATS：按监听者读 KV 条目的方式直接合并。
                                let (bucket, key) = jus_contracts::kv_target(&subject).unwrap();
                                revocations.apply(Update::from_entry(bucket, key, &body).unwrap());
                                Ok(false)
                            }
                        }
                    }
                };
                let mut grace = hermes::bus::Grace::new(hermes::bus::NO_STREAM_GRACE);
                EVENTS.relay(&db, &mut grace, publish).await.unwrap()
            }
        };
        let eventually = |want: Vec<(GrantPrincipal, bool)>| {
            let revocations = revocations.clone();
            async move {
                for _ in 0..100 {
                    if want.iter().all(|(p, revoked)| revocations.is_revoked(p) == *revoked) {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                panic!("revocations did not arrive");
            }
        };

        // 吊销一个授权；监听在吊销之后才开始，靠启动时的全量读取拿到它。
        revoke(&apollo, account, p1.grant_id as i64).await.unwrap();
        assert_eq!(deliver(nats.as_ref()).await, 1);
        if let Some((_, js)) = &nats {
            drop(verify::watch(js.clone(), revocations.clone()));
        }
        eventually(vec![(p1, true), (p2, false)]).await;

        // 全局登出：认证版本前进，旧授权不论新旧格式都失效（新格式靠版本，旧格式靠逐个列出的授权 id）。
        apollo
            .execute(account, |_| Ok(CredentialCommand::RevokeAllSessions))
            .await
            .unwrap();
        assert_eq!(
            deliver(nats.as_ref()).await,
            4,
            "版本 + 三个尚未到期的旧授权（含已吊销的）"
        );
        let legacy_p2 = GrantPrincipal {
            auth_version: None,
            ..p2
        };
        eventually(vec![(p2, true), (legacy_p2, true)]).await;
        let fresh = local(grant(Scope::JQUANTUM).await.unwrap().1).await.unwrap();
        assert_eq!(fresh.auth_version, Some(1));
        assert!(!revocations.is_revoked(&fresh));
        if nats.is_some() {
            assert_eq!(revocations.check(&fresh, true), Ok(()), "已同步，敏感操作放行");
        } else {
            assert_eq!(revocations.check(&fresh, true), Err(verify::VerifyError::Stale));
        }

        // 补发：两个版本前进前就已失效的授权与当前认证版本。
        assert!(republish_revocations(&apollo).await.unwrap() >= 4);
        // 独立的 apollo 启动时（start_relay）：KV 里丢了的条目由补发 + 转发循环重新写回。
        if let Some((bus, js)) = &nats {
            let bumped = Update::AuthVersion {
                account: account.get(),
                version: 1,
            };
            let subject = bumped.subject();
            let (bucket, key) = jus_contracts::kv_target(&subject).unwrap();
            let kv = js.get_key_value(bucket).await.unwrap();
            kv.purge(key).await.unwrap();
            assert!(kv.get(key).await.unwrap().is_none());
            let relay = start_relay(&apollo, bus.clone()).await;
            let mut back = None;
            for _ in 0..100 {
                back = kv.get(key).await.unwrap();
                if back.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            relay.abort();
            let back = back.expect("start_relay republished the auth version");
            assert_eq!(Update::from_entry(bucket, key, &back).unwrap(), bumped);
        }
        sqlx::query("DELETE FROM apollo.event_outbox WHERE published_at IS NULL")
            .execute(&db)
            .await
            .unwrap();
    }

    /// 连上测试用 NATS，重建两个空的 KV 桶（正式环境由 Hermes 管理端声明）。
    async fn nats(url: &str) -> (hermes::bus::Bus, jetstream::Context) {
        let config = hermes::bus::Config {
            url: url.into(),
            nkey_file: None,
            creds_file: None,
            name: "apollo-test".into(),
        };
        let bus = hermes::bus::connect(&config).await.unwrap();
        let js = jetstream::new(async_nats::connect(url).await.unwrap());
        // 每次重建：测试数据库每次从 1 编号，上一轮留下的吊销会冒名顶替这一轮的账号与授权。
        for bucket in [AUTH_VERSIONS, REVOKED_GRANTS] {
            let _ = js.delete_key_value(bucket).await;
            let kv = jetstream::kv::Config {
                bucket: bucket.into(),
                history: 1,
                ..Default::default()
            };
            js.create_key_value(kv).await.unwrap();
        }
        (bus, js)
    }
}
