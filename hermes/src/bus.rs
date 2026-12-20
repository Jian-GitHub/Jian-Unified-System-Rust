//! 消息总线：NATS JetStream 的连接与发布，以及事件发件箱。
//!
//! 服务改了业务数据、要让别的服务知道时，在同一个事务里 `Outbox::enqueue` 一条事件；
//! 转发循环（`Outbox::spawn`）在事务之外把它发到 JetStream，收到 PubAck 后才记为已发布。
//! 因此事件“至少一次”送达：业务回滚则事件不存在；发出后、记账前进程退出，重启后会再发一次，
//! 由消息 id（`Nats-Msg-Id` = "<schema>.<id>"）在 JetStream 的去重窗口内识别为重复。消费者仍须幂等。
//!
//! 这里不声明 stream 与 consumer：拓扑由 Hermes 管理端统一声明。

use std::path::PathBuf;
use std::time::{Duration, Instant};

use async_nats::jetstream::{self, context::PublishError, message::PublishMessage};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{AssertSqlSafe, PgConnection, PgPool};
use time::OffsetDateTime;

/// `[bus]` 配置段。不配置就不连 NATS，事件留在发件箱里，配置好之后补发。
#[derive(Clone, Debug, Deserialize)]
pub struct Config {
    /// 例如 `nats://nats.jus.svc:4222`；多个地址用逗号分隔。开启 websockets 特性的构建（发信端）也认 `wss://`。
    pub url: String,
    /// NKey 种子文件（`SU…`），对应 `hermes nats-config` 生成的用户。
    #[serde(default)]
    pub nkey_file: Option<PathBuf>,
    /// 或者 NATS 的 `.creds` 文件（JWT + NKey，运营者模式）。两者都不写就匿名连接（只用于本机测试）。
    #[serde(default)]
    pub creds_file: Option<PathBuf>,
    /// 连接名，也是 `hermes nats-config` 里的用户名，例如 `jus-server`、`hermes-sender`。
    /// 回复收件箱用 `_INBOX_<name>.>`：权限只放行自己的收件箱，别的用户看不到这条连接收到的回复。
    pub name: String,
}

/// 一条 JetStream 连接。可廉价克隆，所有克隆共用同一条 TCP 连接。
#[derive(Clone)]
pub struct Bus {
    js: jetstream::Context,
}

/// 连接 NATS。连不上时不报错也不阻塞启动：客户端在后台重连，期间的发布失败，由调用方退避重试。
/// 只有配置本身的错误（地址、名字、密钥文件）才返回 Err。
pub async fn connect(c: &Config) -> Result<Bus, async_nats::Error> {
    if c.name.is_empty()
        || !c
            .name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!("bus name {:?} must be letters, digits, '-' or '_'", c.name).into());
    }
    let mut options = async_nats::ConnectOptions::new()
        .name(&c.name)
        .custom_inbox_prefix(inbox_prefix(&c.name))
        .retry_on_initial_connect();
    if let Some(path) = &c.nkey_file {
        let seed = std::fs::read_to_string(path)?;
        options = options.nkey(seed.trim().to_owned());
    }
    if let Some(path) = &c.creds_file {
        options = options.credentials_file(path).await?;
    }
    let client = options.connect(c.url.as_str()).await?;
    Ok(Bus {
        js: jetstream::new(client),
    })
}

/// 一个用户的回复收件箱前缀。`hermes nats-config` 生成的权限与客户端连接用同一个函数。
pub fn inbox_prefix(user: &str) -> String {
    format!("_INBOX_{user}")
}

impl Bus {
    /// 发布一条消息并等到 JetStream 的 PubAck（已持久化）。返回 JetStream 是否判它为重复（同一 `msg_id` 已发过）。
    /// 主题没有 stream 承接时报错：JetStream 发布不会静默丢失。
    pub async fn publish(&self, subject: &str, msg_id: &str, payload: Vec<u8>) -> Result<bool, PublishError> {
        let message = PublishMessage::build().message_id(msg_id).payload(payload.into());
        let ack = self.js.send_publish(subject.to_owned(), message).await?.await?;
        Ok(ack.duplicate)
    }

    /// 发件箱转发用的发布：`$KV.<bucket>.<key>` 主题走 `put_monotonic`，其余走 `publish`。
    pub async fn relay_publish(
        &self,
        subject: &str,
        msg_id: &str,
        payload: Vec<u8>,
    ) -> Result<bool, async_nats::Error> {
        match kv_target(subject) {
            Some((bucket, key)) => Ok(!self.put_monotonic(bucket, key, payload).await?),
            None => Ok(self.publish(subject, msg_id, payload).await?),
        }
    }

    /// 只增不减地写 KV（返回是否写入）。新旧两个值的 `payload.version` 都是整数时，现值不小于新值就不写；
    /// 没有版本号的值（例如吊销的授权，写一次就不再变）与现值相同就不写。其余情况按修订号做 CAS 写入，冲突就重读再比。
    ///
    /// 为什么不直接 put：KV 每个键只留最后一个值，多副本转发会乱序，旧值可能盖掉新值，
    /// 新启动、没有本地快照的订阅者就会读到被“撤销”的吊销。比较的是业务上的版本号而不是发件箱序号：
    /// 数据库从备份恢复后序号会倒退，按序号比较会把之后的新吊销全部当成过时丢掉。
    pub async fn put_monotonic(&self, bucket: &str, key: &str, payload: Vec<u8>) -> Result<bool, async_nats::Error> {
        let ours: Envelope = serde_json::from_slice(&payload)?;
        let store = self.js.get_key_value(bucket).await?;
        let mut last: async_nats::Error = "KV compare-and-set kept conflicting".into();
        for _ in 0..8 {
            let written = match store.entry(key).await? {
                None => store
                    .create(key, payload.clone().into())
                    .await
                    .map(drop)
                    .map_err(Into::into),
                Some(e) => {
                    // 删除标记（Delete/Purge）不算值：照常覆盖。
                    let theirs = (e.operation == jetstream::kv::Operation::Put)
                        .then(|| serde_json::from_slice::<Envelope>(&e.value).ok())
                        .flatten();
                    if theirs.is_some_and(|t| not_newer(&ours.payload, &t.payload)) {
                        return Ok(false);
                    }
                    store
                        .update(key, payload.clone().into(), e.revision)
                        .await
                        .map(drop)
                        .map_err(Into::into)
                }
            };
            match written {
                Ok(()) => return Ok(true),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// 底层的 JetStream 上下文：管理端声明拓扑、两端拉取消费者时用。
    pub fn jetstream(&self) -> &jetstream::Context {
        &self.js
    }
}

/// `$KV.<bucket>.<key>` → (bucket, key)。
fn kv_target(subject: &str) -> Option<(&str, &str)> {
    subject.strip_prefix("$KV.")?.split_once('.')
}

/// 新值 `ours` 是否不比现值 `theirs` 新：都有整数 `version` 时比大小，否则看是否完全相同。
fn not_newer(ours: &Value, theirs: &Value) -> bool {
    match (ours["version"].as_i64(), theirs["version"].as_i64()) {
        (Some(o), Some(t)) => o <= t,
        _ => ours == theirs,
    }
}

/// 总线上每条事件的信封。消费者按 `type` 与 `version` 解释 `payload`，按 `id` 去重。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    /// 全局唯一："<schema>.<发件箱 id>"，同时是 `Nats-Msg-Id`。
    pub id: String,
    /// 事件类型，即发布时的主题，例如 `apollo.account.deleted`。
    #[serde(rename = "type")]
    pub kind: String,
    pub version: i32,
    /// 业务事务提交的时间（入箱时间），不是发布时间。
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: OffsetDateTime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    pub payload: Value,
}

/// 一个服务的事件发件箱：`<schema>.event_outbox`。用 `const` 声明，schema 在编译期校验。
#[derive(Clone, Copy, Debug)]
pub struct Outbox {
    schema: &'static str,
}

/// 每轮最多领取的条数。
const BATCH: i64 = 100;
/// 单条发布（含等 PubAck）的上限。租约（1 分钟）按 BATCH 条都慢到上限也不至于过期的量级来定，
/// 即使过期，另一个副本重发的也是同一个消息 id，由 JetStream 去重。
const PUBLISH_TIMEOUT: Duration = Duration::from_secs(10);

impl Outbox {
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

    /// 写入一条事件。在调用方的事务里执行，业务回滚时事件也不存在。返回它的消息 id。
    pub async fn enqueue(
        &self,
        conn: &mut PgConnection,
        subject: &str,
        version: i32,
        payload: &Value,
    ) -> sqlx::Result<String> {
        let id: i64 = sqlx::query_scalar(
            self.sql("INSERT INTO {s}.event_outbox (subject, version, payload) VALUES ($1, $2, $3) RETURNING id"),
        )
        .bind(subject)
        .bind(version)
        .bind(payload)
        .fetch_one(conn)
        .await?;
        Ok(self.msg_id(id))
    }

    /// 把语句里的 `{s}` 换成 schema。schema 已在 `new` 里校验为标识符，拼进 SQL 是安全的。
    fn sql(&self, template: &'static str) -> AssertSqlSafe<String> {
        AssertSqlSafe(template.replace("{s}", self.schema))
    }

    fn msg_id(&self, id: i64) -> String {
        format!("{}.{id}", self.schema)
    }

    /// 领取一批未发布的事件：写上 1 分钟租约后立即提交（单条语句即一个短事务），发布在事务之外进行。
    /// 返回这次租约的到期时间（同一语句里的 now() 相同，整批一样）与按入箱顺序排好的事件。
    async fn claim(&self, db: &PgPool) -> sqlx::Result<(Option<OffsetDateTime>, Vec<(i64, Envelope)>)> {
        let rows: Vec<(i64, String, i32, Value, OffsetDateTime, OffsetDateTime)> = sqlx::query_as(self.sql(
            "UPDATE {s}.event_outbox SET lease_until = now() + interval '1 minute'
             WHERE id IN (SELECT id FROM {s}.event_outbox
                          WHERE published_at IS NULL AND (lease_until IS NULL OR lease_until < now())
                          ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED)
             RETURNING id, subject, version, payload, created_at, lease_until",
        ))
        .bind(BATCH)
        .fetch_all(db)
        .await?;
        let lease = rows.first().map(|r| r.5);
        let mut batch: Vec<_> = rows
            .into_iter()
            .map(|(id, kind, version, payload, occurred_at, _)| {
                let envelope = Envelope {
                    id: self.msg_id(id),
                    kind,
                    version,
                    occurred_at,
                    trace_id: None,
                    payload,
                };
                (id, envelope)
            })
            .collect();
        // RETURNING 不保证顺序；按入箱顺序发布。
        batch.sort_by_key(|(id, _)| *id);
        Ok((lease, batch))
    }

    /// 转发一轮：领取一批，按顺序逐条交给 `publish`（主题、消息 id、信封 JSON）。
    /// 发出的记为已发布；第一次失败就停下，其余的释放租约留待下一轮，并把错误交给调用方退避。
    /// 返回本轮发布的条数。
    pub async fn relay<F, E>(
        &self,
        db: &PgPool,
        publish: impl Fn(String, String, Vec<u8>) -> F,
    ) -> Result<usize, RelayError<E>>
    where
        F: Future<Output = Result<bool, E>>,
    {
        let (lease, batch) = self.claim(db).await?;
        if batch.is_empty() {
            return Ok(0);
        }
        let mut sent = 0;
        let mut failure = None;
        for (_, envelope) in &batch {
            let body = serde_json::to_vec(envelope).expect("JSON values serialize");
            let attempt = publish(envelope.kind.clone(), envelope.id.clone(), body);
            match tokio::time::timeout(PUBLISH_TIMEOUT, attempt).await {
                Ok(Ok(_)) => sent += 1,
                Ok(Err(e)) => {
                    failure = Some(RelayError::Publish(e));
                    break;
                }
                Err(_) => {
                    failure = Some(RelayError::Timeout);
                    break;
                }
            }
        }
        let ids = |part: &[(i64, Envelope)]| part.iter().map(|(id, _)| *id).collect::<Vec<_>>();
        let (published, rest) = batch.split_at(sent);
        // 发出的无论租约是否还在都记为已发布；没发出的只在租约仍是自己的时候释放
        // （租约过期后别的副本可能已重新领取，不能替它释放，更不能把它已发布的改回未发布）。
        sqlx::query(self.sql(
            "UPDATE {s}.event_outbox SET published_at = CASE WHEN id = ANY($1) THEN now() END,
               lease_until = CASE WHEN lease_until = $3 THEN NULL ELSE lease_until END
             WHERE published_at IS NULL AND (id = ANY($1) OR (id = ANY($2) AND lease_until = $3))",
        ))
        .bind(ids(published))
        .bind(ids(rest))
        .bind(lease)
        .execute(db)
        .await?;
        match failure {
            Some(e) => Err(e),
            None => Ok(sent),
        }
    }

    /// 最老一条未发布事件已等待的秒数，没有积压时为 0。供指标与告警。
    pub async fn oldest_unpublished(&self, db: &PgPool) -> sqlx::Result<f64> {
        sqlx::query_scalar(self.sql(
            "SELECT COALESCE(EXTRACT(EPOCH FROM now() - min(created_at)), 0)::float8
             FROM {s}.event_outbox WHERE published_at IS NULL",
        ))
        .fetch_one(db)
        .await
    }

    /// 在后台持续转发到 `bus`。空闲时每秒查一次；出错按 1 秒起、翻倍、最多 60 秒退避。
    /// 同时维护指标 `outbox_oldest_unpublished_seconds{schema}`，并每小时清理已发布超过 14 天的事件（长于 EVENTS 流的 7 天，留出重放与对账的余量）。
    pub fn spawn(self, db: PgPool, bus: Bus) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let publish = |subject: String, id: String, body: Vec<u8>| {
                let bus = bus.clone();
                async move { bus.relay_publish(&subject, &id, body).await }
            };
            let gauge = metrics::gauge!("outbox_oldest_unpublished_seconds", "schema" => self.schema);
            let mut backoff = Duration::from_secs(1);
            let mut swept = Instant::now();
            loop {
                let pause = match self.relay(&db, publish).await {
                    Ok(n) => {
                        backoff = Duration::from_secs(1);
                        if n as i64 == BATCH {
                            continue;
                        }
                        Duration::from_secs(1)
                    }
                    Err(e) => {
                        tracing::warn!(schema = self.schema, error = %e, ?backoff, "event relay failed");
                        let pause = backoff;
                        backoff = (backoff * 2).min(Duration::from_secs(60));
                        pause
                    }
                };
                match self.oldest_unpublished(&db).await {
                    Ok(age) => gauge.set(age),
                    Err(e) => tracing::warn!(schema = self.schema, error = %e, "event outbox unavailable"),
                }
                if swept.elapsed() > Duration::from_secs(3600) {
                    swept = Instant::now();
                    let sweep = "DELETE FROM {s}.event_outbox WHERE published_at < now() - interval '14 days'";
                    if let Err(e) = sqlx::query(self.sql(sweep)).execute(&db).await {
                        tracing::warn!(schema = self.schema, error = %e, "event outbox cleanup failed");
                    }
                }
                tokio::time::sleep(pause).await;
            }
        })
    }
}

/// 转发一轮的失败。
#[derive(Debug)]
pub enum RelayError<E> {
    Db(sqlx::Error),
    Publish(E),
    Timeout,
}

impl<E> From<sqlx::Error> for RelayError<E> {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(e)
    }
}

impl<E: std::fmt::Display> std::fmt::Display for RelayError<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Db(e) => write!(f, "outbox: {e}"),
            Self::Publish(e) => write!(f, "publish: {e}"),
            Self::Timeout => write!(f, "publish timed out"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const EVENTS: Outbox = Outbox::new("hephaestus");

    #[test]
    #[should_panic(expected = "schema must be an identifier")]
    fn schema_is_an_identifier() {
        Outbox::new("apollo; DROP TABLE x");
    }

    /// 记下发布的消息 id，按 id 决定结果。
    fn recorder<'a>(
        seen: &'a Mutex<Vec<Envelope>>,
        fail: &'a str,
    ) -> impl Fn(String, String, Vec<u8>) -> std::future::Ready<Result<bool, String>> + 'a {
        move |subject, id, body| {
            let envelope: Envelope = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                (envelope.kind.as_str(), envelope.id.as_str()),
                (subject.as_str(), id.as_str())
            );
            seen.lock().unwrap().push(envelope);
            std::future::ready(if id == fail { Err("nats down".into()) } else { Ok(false) })
        }
    }

    async fn put(db: &PgPool, subject: &str) -> String {
        let mut conn = db.acquire().await.unwrap();
        EVENTS
            .enqueue(&mut conn, subject, 1, &serde_json::json!({ "n": subject }))
            .await
            .unwrap()
    }

    /// (已发布, 仍持有租约)
    async fn state(db: &PgPool, msg_id: &str) -> (bool, bool) {
        let id: i64 = msg_id.rsplit('.').next().unwrap().parse().unwrap();
        sqlx::query_as(
            "SELECT published_at IS NOT NULL, lease_until IS NOT NULL FROM hephaestus.event_outbox WHERE id = $1",
        )
        .bind(id)
        .fetch_one(db)
        .await
        .unwrap()
    }

    fn ids(seen: &Mutex<Vec<Envelope>>) -> Vec<String> {
        seen.lock().unwrap().drain(..).map(|e| e.id).collect()
    }

    /// 各场景共用一张表、依次执行：relay 会领取表里所有待发的事件。
    #[tokio::test]
    async fn outbox_relay() {
        let Ok(url) = std::env::var("JUS_TEST_DATABASE_URL") else {
            return;
        };
        let db = PgPool::connect(&url).await.unwrap();
        crate::db::migrate(&db, sqlx::migrate!("../migrations")).await.unwrap();
        sqlx::query("DELETE FROM hephaestus.event_outbox")
            .execute(&db)
            .await
            .unwrap();
        let seen = Mutex::new(Vec::new());

        // 业务回滚，事件也不存在。
        let mut tx = db.begin().await.unwrap();
        EVENTS
            .enqueue(&mut tx, "hephaestus.t.rolled_back", 1, &serde_json::json!({}))
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        assert_eq!(EVENTS.relay(&db, recorder(&seen, "")).await.unwrap(), 0);

        // 第二条发布失败：第一条记为已发布，其余释放租约，错误交给调用方退避。
        let (a, b, c) = (
            put(&db, "hephaestus.t.a").await,
            put(&db, "hephaestus.t.b").await,
            put(&db, "hephaestus.t.c").await,
        );
        let err = EVENTS.relay(&db, recorder(&seen, &b)).await;
        assert!(matches!(err, Err(RelayError::Publish(_))));
        assert_eq!(ids(&seen), [a.clone(), b.clone()]);
        assert_eq!(state(&db, &a).await, (true, false));
        assert_eq!(state(&db, &b).await, (false, false));
        assert_eq!(state(&db, &c).await, (false, false));
        // 下一轮按入箱顺序补发其余的；信封带着类型、版本、载荷与入箱时间。
        assert_eq!(EVENTS.relay(&db, recorder(&seen, "")).await.unwrap(), 2);
        let sent = seen.lock().unwrap().drain(..).collect::<Vec<_>>();
        assert_eq!(
            sent.iter().map(|e| e.id.clone()).collect::<Vec<_>>(),
            [b.clone(), c.clone()]
        );
        assert_eq!((sent[0].kind.as_str(), sent[0].version), ("hephaestus.t.b", 1));
        assert_eq!(sent[0].payload, serde_json::json!({ "n": "hephaestus.t.b" }));
        assert!(sent[0].id.starts_with("hephaestus."));
        assert!((OffsetDateTime::now_utc() - sent[0].occurred_at).whole_seconds() < 60);
        assert_eq!(
            EVENTS.relay(&db, recorder(&seen, "")).await.unwrap(),
            0,
            "已发布的不再发"
        );

        // 慢副本：A 发布途中租约过期，B 领取并发出；A 随后失败，也不能把 B 已发布的改回未发布。
        let d = put(&db, "hephaestus.t.d").await;
        let b_seen = Mutex::new(Vec::new());
        let slow = |_: String, _: String, _: Vec<u8>| {
            let (db, b_seen) = (db.clone(), &b_seen);
            async move {
                sqlx::query("UPDATE hephaestus.event_outbox SET lease_until = now() - interval '1 second'")
                    .execute(&db)
                    .await
                    .unwrap();
                assert_eq!(EVENTS.relay(&db, recorder(b_seen, "")).await.unwrap(), 1);
                Err::<bool, _>("timed out")
            }
        };
        assert!(EVENTS.relay(&db, slow).await.is_err());
        assert_eq!(ids(&b_seen), [d.as_str()]);
        assert_eq!(state(&db, &d).await, (true, false));

        // 两个副本同时转发：每条只发一次。
        let mut all = Vec::new();
        for i in 0..5 {
            all.push(put(&db, &format!("hephaestus.t.x{i}")).await);
        }
        let (r1, r2) = tokio::join!(
            EVENTS.relay(&db, recorder(&seen, "")),
            EVENTS.relay(&db, recorder(&seen, ""))
        );
        assert_eq!(r1.unwrap() + r2.unwrap(), 5);
        let mut published = ids(&seen);
        published.sort();
        all.sort();
        assert_eq!(published, all);

        // 积压指标：只剩一条十分钟前入箱、仍在别人租约里的事件。
        let late = put(&db, "hephaestus.t.late").await;
        sqlx::query(
            "UPDATE hephaestus.event_outbox SET created_at = now() - interval '10 minutes',
               lease_until = now() + interval '1 minute' WHERE published_at IS NULL",
        )
        .execute(&db)
        .await
        .unwrap();
        assert_eq!(
            EVENTS.relay(&db, recorder(&seen, "")).await.unwrap(),
            0,
            "租约中的不领取"
        );
        let oldest = EVENTS.oldest_unpublished(&db).await.unwrap();
        assert!((599.0..700.0).contains(&oldest), "{oldest}");
        assert_eq!(state(&db, &late).await, (false, true));
        sqlx::query("DELETE FROM hephaestus.event_outbox")
            .execute(&db)
            .await
            .unwrap();
    }

    /// 真实的 JetStream：同一个消息 id 发两次，第二次被判为重复；没有 stream 承接的主题发布失败。
    /// 需要 `JUS_TEST_NATS_URL`（开启 JetStream 的 nats-server，例如 `nats-server -js`）；没有就跳过。
    #[tokio::test]
    async fn jetstream_dedupes_by_msg_id() {
        let Ok(url) = std::env::var("JUS_TEST_NATS_URL") else {
            return;
        };
        let config = Config {
            url,
            nkey_file: None,
            creds_file: None,
            name: "hermes-test".into(),
        };
        let bus = connect(&config).await.unwrap();
        let stream = jetstream::stream::Config {
            name: "HERMES_TEST".into(),
            subjects: vec!["hermes.test.>".into()],
            ..Default::default()
        };
        let _ = bus.jetstream().delete_stream("HERMES_TEST").await;
        bus.jetstream().create_stream(stream).await.unwrap();

        let id = "hermes.42";
        assert!(!bus.publish("hermes.test.a", id, b"one".to_vec()).await.unwrap());
        assert!(
            bus.publish("hermes.test.a", id, b"one".to_vec()).await.unwrap(),
            "同一 id 被去重"
        );
        assert!(
            !bus.publish("hermes.test.a", "hermes.43", b"two".to_vec())
                .await
                .unwrap()
        );
        let mut info = bus.jetstream().get_stream("HERMES_TEST").await.unwrap();
        assert_eq!(info.info().await.unwrap().state.messages, 2);
        assert!(bus.publish("nobody.listens", "hermes.44", b"x".to_vec()).await.is_err());
        bus.jetstream().delete_stream("HERMES_TEST").await.unwrap();
    }

    /// KV 只增不减：多副本转发乱序时，序号小的旧值不能盖掉已写入的新值；删除标记之后照常写入。
    #[tokio::test]
    async fn kv_writes_never_go_backwards() {
        assert_eq!(kv_target("$KV.auth_versions.42"), Some(("auth_versions", "42")));
        assert_eq!(kv_target("events.apollo.x"), None);
        assert!(not_newer(
            &serde_json::json!({"version": 2}),
            &serde_json::json!({"version": 3})
        ));
        assert!(!not_newer(
            &serde_json::json!({"version": 4}),
            &serde_json::json!({"version": 3})
        ));
        assert!(not_newer(&serde_json::json!({"a": 1}), &serde_json::json!({"a": 1})));
        let Ok(url) = std::env::var("JUS_TEST_NATS_URL") else {
            return;
        };
        let config = Config {
            url,
            nkey_file: None,
            creds_file: None,
            name: "hermes-test".into(),
        };
        let bus = connect(&config).await.unwrap();
        let js = bus.jetstream();
        let _ = js.delete_key_value("hermes_test_kv").await;
        let store = js
            .create_key_value(jetstream::kv::Config {
                bucket: "hermes_test_kv".into(),
                history: 1,
                ..Default::default()
            })
            .await
            .unwrap();
        let envelope = |id: &str, v: i64| {
            serde_json::to_vec(&Envelope {
                id: id.into(),
                kind: "$KV.hermes_test_kv.7".into(),
                version: 1,
                occurred_at: OffsetDateTime::UNIX_EPOCH,
                trace_id: None,
                payload: serde_json::json!({ "version": v }),
            })
            .unwrap()
        };
        let value = |store: jetstream::kv::Store| async move {
            let raw = store.get("7").await.unwrap().unwrap();
            serde_json::from_slice::<Envelope>(&raw).unwrap().payload["version"].as_i64()
        };
        let subject = "$KV.hermes_test_kv.7";
        assert!(
            !bus.relay_publish(subject, "apollo.11", envelope("apollo.11", 3))
                .await
                .unwrap()
        );
        // 乱序到达的旧值（版本 2）被当作重复丢弃，现值不变。
        assert!(
            bus.relay_publish(subject, "apollo.10", envelope("apollo.10", 2))
                .await
                .unwrap()
        );
        assert_eq!(value(store.clone()).await, Some(3));
        // 同一条重发也是重复。
        assert!(
            bus.relay_publish(subject, "apollo.11", envelope("apollo.11", 3))
                .await
                .unwrap()
        );
        assert!(
            !bus.relay_publish(subject, "apollo.12", envelope("apollo.12", 4))
                .await
                .unwrap()
        );
        assert_eq!(value(store.clone()).await, Some(4));
        // 删除标记不算值：之后的写入照常生效。
        store.delete("7").await.unwrap();
        assert!(
            !bus.relay_publish(subject, "apollo.5", envelope("apollo.5", 9))
                .await
                .unwrap()
        );
        assert_eq!(value(store.clone()).await, Some(9));
        // 普通主题仍走 JetStream 发布（没有 stream 承接则失败）。
        assert!(
            bus.relay_publish("nobody.listens", "hermes.1", b"x".to_vec())
                .await
                .is_err()
        );
        js.delete_key_value("hermes_test_kv").await.unwrap();
    }
}
