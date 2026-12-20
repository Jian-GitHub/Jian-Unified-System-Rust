//! 吊销快照：跟随 NATS KV，单调合并，持久化到消费方自己的 schema。只有公开信息（账户 id、版本号、授权 id）。

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_nats::jetstream;
use futures_util::StreamExt;
use serde_json::{Value, json};
use sqlx::{AssertSqlSafe, PgPool};

use super::{GrantPrincipal, LEEWAY, VerifyError, now_secs};

/// 吊销快照超过这个时长没有同步，敏感操作即拒绝。
pub const MAX_STALENESS: Duration = Duration::from_secs(30);
pub const AUTH_VERSIONS: &str = "auth_versions";
pub const REVOKED_GRANTS: &str = "revoked_grants";

/// 一条吊销信息，也是 KV 里的一个键。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Update {
    /// 账户的认证版本前进到 `version`：在更早版本下签发的令牌全部失效。
    AuthVersion { account: u64, version: u64 },
    /// 授权被吊销；`expires_at`（Unix 秒）之后令牌自然失效，这条记录也可以丢掉。
    GrantRevoked { grant: u64, account: u64, expires_at: i64 },
}

impl Update {
    /// 发布主题：`$KV.<bucket>.<key>`。发到这里的消息就是 KV 条目的新值。
    pub fn subject(&self) -> String {
        match self {
            Self::AuthVersion { account, .. } => format!("$KV.{AUTH_VERSIONS}.{account}"),
            Self::GrantRevoked { grant, .. } => format!("$KV.{REVOKED_GRANTS}.{grant}"),
        }
    }

    pub fn payload(&self) -> Value {
        match self {
            Self::AuthVersion { version, .. } => json!({ "version": version }),
            Self::GrantRevoked {
                account, expires_at, ..
            } => json!({ "account": account, "expires_at": expires_at }),
        }
    }

    /// 从 KV 条目还原。值通常是 Hermes 的事件信封（取 `payload`），也接受直接写入的载荷（运维手工吊销）。
    pub fn from_entry(bucket: &str, key: &str, value: &[u8]) -> Option<Self> {
        let v: Value = serde_json::from_slice(value).ok()?;
        let p = v.get("payload").unwrap_or(&v);
        let key: u64 = key.parse().ok()?;
        match bucket {
            AUTH_VERSIONS => Some(Self::AuthVersion {
                account: key,
                version: p["version"].as_u64()?,
            }),
            REVOKED_GRANTS => Some(Self::GrantRevoked {
                grant: key,
                account: p["account"].as_u64()?,
                expires_at: p["expires_at"].as_i64()?,
            }),
            _ => None,
        }
    }
}

/// 本地吊销快照。合并只取每个键的最大值（单调）：重复、乱序、旧快照都不会让被吊销的令牌复活。
#[derive(Default)]
pub struct Revocations {
    state: RwLock<State>,
}

#[derive(Default)]
struct State {
    versions: HashMap<u64, u64>,
    /// 授权 id → 到期时间（Unix 秒）。
    grants: HashMap<u64, i64>,
    synced: HashMap<&'static str, Instant>,
    changes: u64,
}

impl Revocations {
    pub fn apply(&self, update: Update) {
        let mut s = self.state.write().expect("revocations lock");
        let changed = match update {
            Update::AuthVersion { account, version } => {
                let held = s.versions.entry(account).or_default();
                std::mem::replace(held, (*held).max(version)) != *held
            }
            Update::GrantRevoked { grant, expires_at, .. } => {
                let held = s.grants.entry(grant).or_insert(i64::MIN);
                std::mem::replace(held, (*held).max(expires_at)) != *held
            }
        };
        s.changes += u64::from(changed);
    }

    pub fn is_revoked(&self, p: &GrantPrincipal) -> bool {
        let s = self.state.read().expect("revocations lock");
        let current = s.versions.get(&p.account.get()).copied().unwrap_or(0);
        s.grants.contains_key(&p.grant_id) || p.auth_version.is_some_and(|v| v < current)
    }

    /// 距两个 KV 桶中较晚同步的那个已过去多久；从未同步过是 `Duration::MAX`（从快照恢复的不算同步）。
    pub fn staleness(&self) -> Duration {
        let s = self.state.read().expect("revocations lock");
        [AUTH_VERSIONS, REVOKED_GRANTS]
            .iter()
            .map(|b| s.synced.get(b).map_or(Duration::MAX, Instant::elapsed))
            .max()
            .unwrap_or(Duration::MAX)
    }

    /// 放行策略：已吊销一律拒绝；快照过旧时敏感操作拒绝（失败即关闭），普通操作放行。
    pub fn check(&self, p: &GrantPrincipal, sensitive: bool) -> Result<(), VerifyError> {
        let stale = self.staleness();
        metrics::gauge!("apollo_revocations_staleness_seconds").set(stale.as_secs_f64().min(1e9));
        if self.is_revoked(p) {
            Err(VerifyError::Revoked)
        } else if sensitive && stale > MAX_STALENESS {
            Err(VerifyError::Stale)
        } else {
            Ok(())
        }
    }

    fn synced(&self, bucket: &'static str) {
        self.state
            .write()
            .expect("revocations lock")
            .synced
            .insert(bucket, Instant::now());
    }

    /// 丢掉早已到期的授权（多留出两倍容差，确保令牌本身早已被时间检查拒绝）。
    fn prune(&self, now: i64) {
        let mut s = self.state.write().expect("revocations lock");
        s.grants.retain(|_, expires| *expires + 2 * LEEWAY > now);
    }

    fn entries(&self) -> (u64, Vec<(&'static str, i64, i64)>) {
        let s = self.state.read().expect("revocations lock");
        let versions = s.versions.iter().map(|(a, v)| ("account", *a as i64, *v as i64));
        let grants = s.grants.iter().map(|(g, e)| ("grant", *g as i64, *e));
        (s.changes, versions.chain(grants).collect())
    }
}

fn apply_entry(revocations: &Revocations, bucket: &str, entry: &jetstream::kv::Entry) {
    // 删除与清除不撤销吊销（单调）；桶的清理只用于回收空间。
    if entry.operation != jetstream::kv::Operation::Put {
        return;
    }
    match Update::from_entry(bucket, &entry.key, &entry.value) {
        Some(update) => revocations.apply(update),
        None => tracing::warn!(bucket, key = entry.key, "unreadable revocation entry"),
    }
}

/// 在后台跟随两个 KV 桶：先订阅变化，再读全量（两者之间的更新不会漏，重复的由单调合并吸收），
/// 之后每条变化与每 10 秒一次的桶状态查询都记为一次同步。中断后按 1 秒起、最多 30 秒退避重来。
/// 桶由 Hermes 管理端声明；还不存在时同样退避重试。
pub fn watch(js: jetstream::Context, revocations: Arc<Revocations>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let follow = |bucket: &'static str| {
            let (js, revocations) = (js.clone(), revocations.clone());
            async move {
                let mut backoff = Duration::from_secs(1);
                loop {
                    let started = Instant::now();
                    let e = follow(&js, bucket, &revocations).await.unwrap_err();
                    tracing::warn!(bucket, error = %e, "revocation watch interrupted");
                    if started.elapsed() > Duration::from_secs(60) {
                        backoff = Duration::from_secs(1);
                    }
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            }
        };
        tokio::join!(follow(AUTH_VERSIONS), follow(REVOKED_GRANTS));
    })
}

async fn follow(
    js: &jetstream::Context,
    bucket: &'static str,
    revocations: &Revocations,
) -> Result<(), async_nats::Error> {
    let kv = js.get_key_value(bucket).await?;
    let mut changes = kv.watch_all().await?;
    let mut keys = kv.keys().await?;
    while let Some(key) = keys.next().await {
        if let Some(entry) = kv.entry(key?).await? {
            apply_entry(revocations, bucket, &entry);
        }
    }
    revocations.synced(bucket);
    let mut tick = tokio::time::interval(Duration::from_secs(10));
    loop {
        tokio::select! {
            entry = changes.next() => {
                apply_entry(revocations, bucket, &entry.ok_or("watch ended")??);
                revocations.synced(bucket);
            }
            _ = tick.tick() => {
                kv.status().await?;
                revocations.synced(bucket);
                revocations.prune(now_secs());
            }
        }
    }
}

/// 消费方服务自己 schema 里的 `revocation_snapshot` 表：NATS 不可用时重启，仍记得已知的吊销。
#[derive(Clone, Copy, Debug)]
pub struct SnapshotTable {
    schema: &'static str,
}

impl SnapshotTable {
    /// schema 只能是小写字母、数字与下划线（会被拼进 SQL），否则编译失败（const 上下文）或 panic。
    pub const fn new(schema: &'static str) -> Self {
        let bytes = schema.as_bytes();
        assert!(
            !bytes.is_empty() && bytes[0].is_ascii_lowercase(),
            "schema must be an identifier"
        );
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            assert!(
                b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_',
                "schema must be an identifier"
            );
            i += 1;
        }
        Self { schema }
    }

    fn sql(&self, template: &'static str) -> AssertSqlSafe<String> {
        AssertSqlSafe(template.replace("{s}", self.schema))
    }

    /// 读回快照并合并。恢复的数据可能已旧，所以不算同步：敏感操作仍要等 [`watch`] 同步之后才放行。
    pub async fn restore(&self, db: &PgPool, revocations: &Revocations) -> sqlx::Result<usize> {
        let rows: Vec<(String, i64, i64)> =
            sqlx::query_as(self.sql("SELECT kind, key, value FROM {s}.revocation_snapshot"))
                .fetch_all(db)
                .await?;
        for (kind, key, value) in &rows {
            let update = match kind.as_str() {
                "account" => Update::AuthVersion {
                    account: *key as u64,
                    version: *value as u64,
                },
                _ => Update::GrantRevoked {
                    grant: *key as u64,
                    account: 0,
                    expires_at: *value,
                },
            };
            revocations.apply(update);
        }
        Ok(rows.len())
    }

    /// 写入全部条目（每个键只增不减），并删掉早已到期的授权。
    pub async fn save(&self, db: &PgPool, revocations: &Revocations) -> sqlx::Result<()> {
        let (_, entries) = revocations.entries();
        let (mut kinds, mut keys, mut values) = (Vec::new(), Vec::new(), Vec::new());
        for (kind, key, value) in entries {
            kinds.push(kind);
            keys.push(key);
            values.push(value);
        }
        sqlx::query(self.sql(
            "INSERT INTO {s}.revocation_snapshot (kind, key, value)
             SELECT * FROM UNNEST($1::text[], $2::bigint[], $3::bigint[])
             ON CONFLICT (kind, key) DO UPDATE SET value = GREATEST({s}.revocation_snapshot.value, EXCLUDED.value)",
        ))
        .bind(kinds)
        .bind(keys)
        .bind(values)
        .execute(db)
        .await?;
        sqlx::query(self.sql("DELETE FROM {s}.revocation_snapshot WHERE kind = 'grant' AND value < $1"))
            .bind(now_secs() - 2 * LEEWAY)
            .execute(db)
            .await?;
        Ok(())
    }

    /// 在后台每 30 秒保存一次（没有变化就跳过）。
    pub fn spawn(self, db: PgPool, revocations: Arc<Revocations>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut saved = None;
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                let changes = revocations.entries().0;
                if saved == Some(changes) {
                    continue;
                }
                match self.save(&db, &revocations).await {
                    Ok(()) => saved = Some(changes),
                    Err(e) => tracing::warn!(schema = self.schema, error = %e, "saving revocation snapshot failed"),
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::tests::NOW;
    use apollo_core::values::Scope;
    use jus_kernel::AccountId;

    fn principal(grant_id: u64, auth_version: Option<u64>) -> GrantPrincipal {
        GrantPrincipal {
            account: AccountId::new(7).unwrap(),
            grant_id,
            auth_version,
            scope: Scope::JQUANTUM,
            expires_at: NOW,
        }
    }

    #[test]
    fn revocations_are_monotonic_and_fail_closed_when_stale() {
        let r = Revocations::default();
        let version = |v| Update::AuthVersion { account: 7, version: v };
        r.apply(version(3));
        r.apply(version(2));
        assert!(r.is_revoked(&principal(1, Some(2))), "乱序的旧版本不会让令牌复活");
        assert!(!r.is_revoked(&principal(1, Some(3))));
        assert!(!r.is_revoked(&principal(1, None)), "旧格式只能按授权 id 拒绝");
        r.apply(Update::GrantRevoked {
            grant: 1,
            account: 7,
            expires_at: NOW,
        });
        assert!(r.is_revoked(&principal(1, None)) && r.is_revoked(&principal(1, Some(3))));

        // 从未同步：普通操作放行，敏感操作拒绝；吊销的一律拒绝。
        let fresh = principal(2, Some(3));
        assert_eq!(r.staleness(), Duration::MAX);
        assert_eq!(r.check(&fresh, false), Ok(()));
        assert_eq!(r.check(&fresh, true), Err(VerifyError::Stale));
        r.synced(AUTH_VERSIONS);
        assert_eq!(r.check(&fresh, true), Err(VerifyError::Stale), "两个桶都要同步过");
        r.synced(REVOKED_GRANTS);
        assert_eq!(r.check(&fresh, true), Ok(()));
        assert_eq!(r.check(&principal(1, Some(3)), false), Err(VerifyError::Revoked));

        r.prune(NOW + 2 * LEEWAY - 1);
        assert!(r.is_revoked(&principal(1, None)), "到期后仍保留两倍容差");
        r.prune(NOW + 2 * LEEWAY);
        assert!(!r.is_revoked(&principal(1, None)));
    }

    #[test]
    fn updates_round_trip_through_kv_entries() {
        let updates = [
            Update::AuthVersion { account: 7, version: 4 },
            Update::GrantRevoked {
                grant: 9,
                account: 7,
                expires_at: NOW,
            },
        ];
        for u in updates {
            let subject = u.subject();
            let (bucket, key) = subject.strip_prefix("$KV.").unwrap().split_once('.').unwrap();
            let envelope = json!({ "id": "apollo.1", "type": subject, "version": 1, "payload": u.payload() });
            assert_eq!(
                Update::from_entry(bucket, key, envelope.to_string().as_bytes()),
                Some(u)
            );
            assert_eq!(
                Update::from_entry(bucket, key, u.payload().to_string().as_bytes()),
                Some(u)
            );
        }
        assert_eq!(Update::from_entry(AUTH_VERSIONS, "x", b"{\"version\":1}"), None);
        assert_eq!(Update::from_entry("other", "7", b"{\"version\":1}"), None);
    }

    #[test]
    #[should_panic(expected = "schema must be an identifier")]
    fn snapshot_schema_is_an_identifier() {
        SnapshotTable::new("x; DROP TABLE y");
    }

    #[tokio::test]
    async fn snapshot_survives_restart() {
        let Ok(url) = std::env::var("JUS_TEST_DATABASE_URL") else {
            return;
        };
        let db = PgPool::connect(&url).await.unwrap();
        hermes::db::migrate(&db, sqlx::migrate!("../migrations")).await.unwrap();
        const TABLE: SnapshotTable = SnapshotTable::new("jquantum");
        sqlx::query("DELETE FROM jquantum.revocation_snapshot")
            .execute(&db)
            .await
            .unwrap();
        let now = now_secs();
        let before = Revocations::default();
        before.apply(Update::AuthVersion { account: 7, version: 5 });
        before.apply(Update::GrantRevoked {
            grant: 1,
            account: 7,
            expires_at: now + 3600,
        });
        before.apply(Update::GrantRevoked {
            grant: 2,
            account: 7,
            expires_at: now - 3600,
        });
        TABLE.save(&db, &before).await.unwrap();
        let lower = Revocations::default();
        lower.apply(Update::AuthVersion { account: 7, version: 1 });
        TABLE.save(&db, &lower).await.unwrap();

        let after = Revocations::default();
        assert_eq!(TABLE.restore(&db, &after).await.unwrap(), 2, "早已到期的授权被清理");
        assert!(after.is_revoked(&principal(1, Some(5))));
        assert!(after.is_revoked(&principal(3, Some(4))), "快照只增不减");
        assert!(!after.is_revoked(&principal(3, Some(5))));
        assert_eq!(after.staleness(), Duration::MAX, "恢复的快照不算同步");
    }
}
