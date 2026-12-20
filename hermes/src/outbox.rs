//! 事件发件箱：每个服务在自己的 schema 里有一张 `<schema>.event_outbox`。
//!
//! 服务改了业务数据、要让别的服务知道时，在同一个事务里 `Outbox::enqueue` 一条事件；
//! 转发循环（`Outbox::spawn`）在事务之外把它发到 JetStream，收到 PubAck 后才记为已发布。
//! 因此事件“至少一次”送达：业务回滚则事件不存在；发出后、记账前进程退出，重启后会再发一次，
//! 由消息 id（`Nats-Msg-Id` = "<schema>.<id>"）在 JetStream 的去重窗口内识别为重复。消费者仍须幂等。
//!
//! 发布失败按 `bus::Failure` 分三种处理：
//! - 暂时的（超时、断线、JetStream 暂不可用……）：停在这一条，其余释放租约，退避后从它重来，顺序不变。
//! - 永久的（消息过大、主题非法、被 JetStream 拒绝）：把这一条记为失败（`failed_at`、`failure`），跳过它继续发
//!   后面的。否则一条永远发不出去的事件会挡住这个发件箱之后的全部事件，包括吊销。
//!   跳过只打乱这一条的顺序：它不会再自动发出，直到运维修好原因后 `requeue_failed`；消费者本来就须幂等、容忍重投。
//! - 没有 stream 承接（`Failure::NoStream`）：NATS 刚启动、管理端还没声明拓扑时也会这样。本进程对同一路由
//!   连续观察到它满宽限期（[`NO_STREAM_GRACE`]，10 分钟）才算永久，之前按暂时故障停下重试。
//!   所以部署顺序出错（先转发、后声明拓扑）只会推迟事件，不会成批地把它们记为失败。
//!   宽限期从本进程第一次观察到算起，而不是从事件入箱算起：积压了几小时的事件遇到刚启动的 NATS 也不会被误判。
//!
//! 入箱时就校验主题与大小，违规的业务事务直接失败，而不是把毒消息留在发件箱里。
//!
//! 指标：`outbox_oldest_unpublished_seconds{schema}`（不含已失败的）、`outbox_failed{schema}`（已失败、等人处理的条数）、
//! `outbox_failed_total{schema,reason}`（记为失败的次数）。

use std::time::{Duration, Instant};

use jus_contracts::{Envelope, kv_target, mail, revocation};
use serde_json::Value;
use sqlx::{AssertSqlSafe, PgConnection, PgPool};
use time::OffsetDateTime;

use crate::bus::{Bus, Failure, Grace, NO_STREAM_GRACE};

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
/// 序列化后的信封上限：低于 NATS 默认的 max_payload（1 MiB），给消息头留出余量。
pub const MAX_ENVELOPE: usize = 512 * 1024;
/// 信封里载荷与主题以外的部分（id、版本、时间与键名）的上界。
const ENVELOPE_OVERHEAD: usize = 256;
/// `failure` 列最多记的字符数。
const FAILURE_CHARS: usize = 300;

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
    /// 主题或大小不合规（见 [`validate`]）时返回 `sqlx::Error::Encode`，什么都不写：业务事务随之失败。
    pub async fn enqueue(
        &self,
        conn: &mut PgConnection,
        subject: &str,
        version: i32,
        payload: &Value,
    ) -> sqlx::Result<String> {
        validate(self.schema, subject, payload)
            .map_err(|e| sqlx::Error::Encode(format!("event outbox {}: {e}", self.schema).into()))?;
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

    /// 领取一批待发的事件（未发布、未记为失败）：写上 1 分钟租约后立即提交（单条语句即一个短事务），发布在事务之外进行。
    /// 返回这次租约的到期时间（同一语句里的 now() 相同，整批一样）与按入箱顺序排好的事件。
    async fn claim(&self, db: &PgPool) -> sqlx::Result<(Option<OffsetDateTime>, Vec<(i64, Envelope)>)> {
        let rows: Vec<(i64, String, i32, Value, OffsetDateTime, OffsetDateTime)> = sqlx::query_as(self.sql(
            "UPDATE {s}.event_outbox SET lease_until = now() + interval '1 minute'
             WHERE id IN (SELECT id FROM {s}.event_outbox
                          WHERE published_at IS NULL AND failed_at IS NULL
                            AND (lease_until IS NULL OR lease_until < now())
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
    /// 发出的记为已发布；永久失败的记为失败并跳过；遇到暂时失败就停下，其余的释放租约留待下一轮，并把错误交给调用方退避。
    /// 返回本轮处理掉（发出或记为失败）的条数。
    pub async fn relay<F>(
        &self,
        db: &PgPool,
        grace: &mut Grace,
        publish: impl Fn(String, String, Vec<u8>) -> F,
    ) -> Result<usize, RelayError>
    where
        F: Future<Output = Result<bool, Failure>>,
    {
        let (lease, batch) = self.claim(db).await?;
        if batch.is_empty() {
            return Ok(0);
        }
        let (mut published, mut failed, mut stop) = (Vec::new(), Vec::new(), None);
        for (id, envelope) in &batch {
            let body = serde_json::to_vec(envelope).expect("JSON values serialize");
            let attempt = publish(envelope.kind.clone(), envelope.id.clone(), body);
            let failure = match tokio::time::timeout(PUBLISH_TIMEOUT, attempt).await {
                Ok(Ok(_)) => {
                    grace.clear(&envelope.kind);
                    published.push(*id);
                    continue;
                }
                Ok(Err(f)) => f,
                Err(_) => Failure::Transient("publish timed out".into()),
            };
            match failure.verdict(grace, &envelope.kind) {
                Some(reason) => {
                    tracing::error!(schema = self.schema, id = envelope.id, subject = envelope.kind, reason, error = %failure,
                        "event can never be published: marked failed and skipped");
                    metrics::counter!("outbox_failed_total", "schema" => self.schema, "reason" => reason).increment(1);
                    failed.push((*id, failure.to_string().chars().take(FAILURE_CHARS).collect::<String>()));
                }
                None => {
                    stop = Some(failure);
                    break;
                }
            }
        }
        let rest: Vec<i64> = batch[published.len() + failed.len()..]
            .iter()
            .map(|(id, _)| *id)
            .collect();
        // 记为失败不看租约：别的副本已经发出的（published_at 非空）不动；别的副本随后发出成功，published_at 照常写入，
        // 已发布的不再计入失败，也不会被重新排队。
        if !failed.is_empty() {
            let (ids, reasons): (Vec<i64>, Vec<String>) = failed.iter().cloned().unzip();
            sqlx::query(self.sql(
                "UPDATE {s}.event_outbox o SET failed_at = now(), failure = f.reason, lease_until = NULL
                 FROM unnest($1::bigint[], $2::text[]) AS f(id, reason)
                 WHERE o.id = f.id AND o.published_at IS NULL",
            ))
            .bind(ids)
            .bind(reasons)
            .execute(db)
            .await?;
        }
        // 发出的无论租约是否还在都记为已发布；没发出的只在租约仍是自己的时候释放
        // （租约过期后别的副本可能已重新领取，不能替它释放，更不能把它已发布的改回未发布）。
        if !published.is_empty() || !rest.is_empty() {
            sqlx::query(self.sql(
                "UPDATE {s}.event_outbox SET published_at = CASE WHEN id = ANY($1) THEN now() END,
                   lease_until = CASE WHEN lease_until = $3 THEN NULL ELSE lease_until END
                 WHERE published_at IS NULL AND (id = ANY($1) OR (id = ANY($2) AND lease_until = $3))",
            ))
            .bind(&published)
            .bind(&rest)
            .bind(lease)
            .execute(db)
            .await?;
        }
        match stop {
            Some(e) => Err(RelayError::Publish(e)),
            None => Ok(published.len() + failed.len()),
        }
    }

    /// 积压：最老一条待发事件（不含已失败的）已等待的秒数，没有积压时为 0；以及已失败、等人处理的条数。供指标与告警。
    pub async fn backlog(&self, db: &PgPool) -> sqlx::Result<(f64, i64)> {
        sqlx::query_as(self.sql(
            "SELECT COALESCE(EXTRACT(EPOCH FROM now() - min(created_at) FILTER (WHERE failed_at IS NULL)), 0)::float8,
                    count(*) FILTER (WHERE failed_at IS NOT NULL)
             FROM {s}.event_outbox WHERE published_at IS NULL",
        ))
        .fetch_one(db)
        .await
    }

    /// 把已失败的事件重新排队（清掉 `failed_at`、`failure`），下一轮转发按入箱顺序发出；`ids` 为 None 时全部重排。
    /// 先修好失败的原因（例如声明 stream），否则会再次失败。返回重排的条数。供管理端的死信操作调用。
    pub async fn requeue_failed(&self, db: &PgPool, ids: Option<&[i64]>) -> sqlx::Result<u64> {
        let done = sqlx::query(self.sql(
            "UPDATE {s}.event_outbox SET failed_at = NULL, failure = NULL, lease_until = NULL
             WHERE failed_at IS NOT NULL AND published_at IS NULL AND ($1::bigint[] IS NULL OR id = ANY($1))",
        ))
        .bind(ids)
        .execute(db)
        .await?;
        Ok(done.rows_affected())
    }

    /// 在后台持续转发到 `bus`。空闲时每秒查一次；暂时失败按 1 秒起、翻倍、最多 60 秒退避。
    /// 同时维护指标 `outbox_oldest_unpublished_seconds{schema}`、`outbox_failed{schema}`，
    /// 并每小时清理已发布超过 14 天的事件（长于 EVENTS 流的 7 天，留出重放与对账的余量）。已失败的不清理，等人处理。
    pub fn spawn(self, db: PgPool, bus: Bus) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let publish = |subject: String, id: String, body: Vec<u8>| {
                let bus = bus.clone();
                async move { bus.relay_publish(&subject, &id, body).await }
            };
            let oldest = metrics::gauge!("outbox_oldest_unpublished_seconds", "schema" => self.schema);
            let failed = metrics::gauge!("outbox_failed", "schema" => self.schema);
            let mut grace = Grace::new(NO_STREAM_GRACE);
            let mut backoff = Duration::from_secs(1);
            let mut swept = Instant::now();
            loop {
                let pause = match self.relay(&db, &mut grace, publish).await {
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
                match self.backlog(&db).await {
                    Ok((age, count)) => {
                        oldest.set(age);
                        failed.set(count as f64);
                    }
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

/// 入箱校验，与生成的 NATS 发布权限（hermes-svc 的 `topology`）一致：
/// - 主题是字面主题：非空、ASCII 可见字符、没有空段、没有通配符 `*` `>`；
/// - 只能是本服务名下的 `events.<schema>.…`、业务请求发信的 `mail.requested.v1`，
///   或（只限 Apollo）吊销 KV 的 `$KV.<桶>.<键>`；
/// - 序列化后的信封不超过 [`MAX_ENVELOPE`]。
fn validate(schema: &str, subject: &str, payload: &Value) -> Result<(), String> {
    let literal = !subject.is_empty()
        && subject
            .split('.')
            .all(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic() && b != b'*' && b != b'>'));
    if !literal {
        return Err(format!("subject {subject:?} is not a literal NATS subject"));
    }
    let allowed = match kv_target(subject) {
        Some((bucket, _)) => schema == "apollo" && revocation::BUCKETS.contains(&bucket),
        None => {
            subject == mail::REQUESTED
                || subject
                    .strip_prefix("events.")
                    .and_then(|s| s.strip_prefix(schema))
                    .is_some_and(|s| s.starts_with('.'))
        }
    };
    if !allowed {
        return Err(format!("subject {subject:?} is not one this service may publish"));
    }
    let size = serde_json::to_vec(payload).expect("JSON values serialize").len() + subject.len() + ENVELOPE_OVERHEAD;
    if size > MAX_ENVELOPE {
        return Err(format!("event of about {size} bytes exceeds {MAX_ENVELOPE}"));
    }
    Ok(())
}

/// 转发一轮的失败。发布失败都是暂时的（永久的已记为失败并跳过）。
#[derive(Debug)]
pub enum RelayError {
    Db(sqlx::Error),
    Publish(Failure),
}

impl From<sqlx::Error> for RelayError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(e)
    }
}

impl std::fmt::Display for RelayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Db(e) => write!(f, "outbox: {e}"),
            Self::Publish(e) => write!(f, "publish: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use async_nats::jetstream;

    use crate::bus::{Config, connect};

    const EVENTS: Outbox = Outbox::new("hephaestus");

    #[test]
    #[should_panic(expected = "schema must be an identifier")]
    fn schema_is_an_identifier() {
        Outbox::new("apollo; DROP TABLE x");
    }

    /// 记下发布的消息 id，按 id 决定结果：`fail` 里列出的 id 以对应的失败返回（transient、no_stream 或永久的原因）。
    fn recorder<'a>(
        seen: &'a Mutex<Vec<Envelope>>,
        fail: &'a [(&'a str, &'static str)],
    ) -> impl Fn(String, String, Vec<u8>) -> std::future::Ready<Result<bool, Failure>> + 'a {
        move |subject, id, body| {
            let envelope: Envelope = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                (envelope.kind.as_str(), envelope.id.as_str()),
                (subject.as_str(), id.as_str())
            );
            seen.lock().unwrap().push(envelope);
            let result = match fail.iter().find(|(f, _)| *f == id) {
                None => Ok(false),
                Some((_, "transient")) => Err(Failure::Transient("nats down".into())),
                Some((_, "no_stream")) => Err(Failure::NoStream("no responders".into())),
                Some((_, reason)) => Err(Failure::Permanent {
                    reason,
                    detail: "test".into(),
                }),
            };
            std::future::ready(result)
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

    /// 记为失败的原因（没有失败时为 None）。
    async fn failure(db: &PgPool, schema: &str, msg_id: &str) -> Option<String> {
        let id: i64 = msg_id.rsplit('.').next().unwrap().parse().unwrap();
        let sql = format!("SELECT failure FROM {schema}.event_outbox WHERE id = $1 AND failed_at IS NOT NULL");
        sqlx::query_scalar(AssertSqlSafe(sql))
            .bind(id)
            .fetch_optional(db)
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
        crate::db::migrate_all(&db).await.unwrap();
        sqlx::query("DELETE FROM hephaestus.event_outbox")
            .execute(&db)
            .await
            .unwrap();
        let seen = Mutex::new(Vec::new());
        let grace = &mut Grace::new(NO_STREAM_GRACE);

        // 业务回滚，事件也不存在。
        let mut tx = db.begin().await.unwrap();
        EVENTS
            .enqueue(&mut tx, "events.hephaestus.t.rolled_back", 1, &serde_json::json!({}))
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        assert_eq!(EVENTS.relay(&db, grace, recorder(&seen, &[])).await.unwrap(), 0);

        // 入箱校验：非法主题、超大载荷在业务事务里就报错，什么都不写。
        let mut conn = db.acquire().await.unwrap();
        let blob = serde_json::json!({ "blob": "x".repeat(MAX_ENVELOPE) });
        for (subject, payload) in [
            ("events.hephaestus.*", serde_json::json!({})),
            ("events.apollo.t.a", serde_json::json!({})),
            ("events.hephaestus.t.big", blob),
        ] {
            let result = EVENTS.enqueue(&mut conn, subject, 1, &payload).await;
            assert!(matches!(result, Err(sqlx::Error::Encode(_))), "{subject}: {result:?}");
        }
        drop(conn);
        assert_eq!(EVENTS.relay(&db, grace, recorder(&seen, &[])).await.unwrap(), 0);

        // 第二条发布失败：第一条记为已发布，其余释放租约，错误交给调用方退避。
        let (a, b, c) = (
            put(&db, "events.hephaestus.t.a").await,
            put(&db, "events.hephaestus.t.b").await,
            put(&db, "events.hephaestus.t.c").await,
        );
        let err = EVENTS.relay(&db, grace, recorder(&seen, &[(&b, "transient")])).await;
        assert!(matches!(err, Err(RelayError::Publish(_))));
        assert_eq!(ids(&seen), [a.clone(), b.clone()]);
        assert_eq!(state(&db, &a).await, (true, false));
        assert_eq!(state(&db, &b).await, (false, false));
        assert_eq!(state(&db, &c).await, (false, false));
        // 下一轮按入箱顺序补发其余的；信封带着类型、版本、载荷与入箱时间。
        assert_eq!(EVENTS.relay(&db, grace, recorder(&seen, &[])).await.unwrap(), 2);
        let sent = seen.lock().unwrap().drain(..).collect::<Vec<_>>();
        assert_eq!(
            sent.iter().map(|e| e.id.clone()).collect::<Vec<_>>(),
            [b.clone(), c.clone()]
        );
        assert_eq!((sent[0].kind.as_str(), sent[0].version), ("events.hephaestus.t.b", 1));
        assert_eq!(sent[0].payload, serde_json::json!({ "n": "events.hephaestus.t.b" }));
        assert!(sent[0].id.starts_with("hephaestus."));
        assert!((OffsetDateTime::now_utc() - sent[0].occurred_at).whole_seconds() < 60);
        assert_eq!(
            EVENTS.relay(&db, grace, recorder(&seen, &[])).await.unwrap(),
            0,
            "已发布的不再发"
        );

        // 慢副本：A 发布途中租约过期，B 领取并发出；A 随后失败，也不能把 B 已发布的改回未发布。
        let d = put(&db, "events.hephaestus.t.d").await;
        let b_seen = Mutex::new(Vec::new());
        let slow = |_: String, _: String, _: Vec<u8>| {
            let (db, b_seen) = (db.clone(), &b_seen);
            async move {
                sqlx::query("UPDATE hephaestus.event_outbox SET lease_until = now() - interval '1 second'")
                    .execute(&db)
                    .await
                    .unwrap();
                let other = &mut Grace::new(NO_STREAM_GRACE);
                assert_eq!(EVENTS.relay(&db, other, recorder(b_seen, &[])).await.unwrap(), 1);
                Err::<bool, _>(Failure::Transient("timed out".into()))
            }
        };
        assert!(EVENTS.relay(&db, grace, slow).await.is_err());
        assert_eq!(ids(&b_seen), [d.as_str()]);
        assert_eq!(state(&db, &d).await, (true, false));

        // 两个副本同时转发：每条只发一次。
        let mut all = Vec::new();
        for i in 0..5 {
            all.push(put(&db, &format!("events.hephaestus.t.x{i}")).await);
        }
        let (g1, g2) = (&mut Grace::new(NO_STREAM_GRACE), &mut Grace::new(NO_STREAM_GRACE));
        let (r1, r2) = tokio::join!(
            EVENTS.relay(&db, g1, recorder(&seen, &[])),
            EVENTS.relay(&db, g2, recorder(&seen, &[]))
        );
        assert_eq!(r1.unwrap() + r2.unwrap(), 5);
        let mut published = ids(&seen);
        published.sort();
        all.sort();
        assert_eq!(published, all);

        // 积压指标：只剩一条十分钟前入箱、仍在别人租约里的事件。
        let late = put(&db, "events.hephaestus.t.late").await;
        sqlx::query(
            "UPDATE hephaestus.event_outbox SET created_at = now() - interval '10 minutes',
               lease_until = now() + interval '1 minute' WHERE published_at IS NULL",
        )
        .execute(&db)
        .await
        .unwrap();
        assert_eq!(
            EVENTS.relay(&db, grace, recorder(&seen, &[])).await.unwrap(),
            0,
            "租约中的不领取"
        );
        let (oldest, _) = EVENTS.backlog(&db).await.unwrap();
        assert!((599.0..700.0).contains(&oldest), "{oldest}");
        assert_eq!(state(&db, &late).await, (false, true));

        // 毒消息夹在中间：1、2 发出，3 永久失败（记下原因、跳过），4、5 照常按顺序发出。
        sqlx::query("DELETE FROM hephaestus.event_outbox")
            .execute(&db)
            .await
            .unwrap();
        let mut five = Vec::new();
        for i in 1..=5 {
            five.push(put(&db, &format!("events.hephaestus.t.p{i}")).await);
        }
        let poison = [(five[2].as_str(), "too_large")];
        assert_eq!(EVENTS.relay(&db, grace, recorder(&seen, &poison)).await.unwrap(), 5);
        assert_eq!(ids(&seen), five);
        for (i, id) in five.iter().enumerate() {
            assert_eq!(state(&db, id).await, (i != 2, false), "{id}");
        }
        assert_eq!(
            failure(&db, "hephaestus", &five[2]).await.as_deref(),
            Some("too_large: test")
        );
        assert_eq!(
            EVENTS.backlog(&db).await.unwrap(),
            (0.0, 1),
            "已失败的不算积压，单独计数"
        );
        assert_eq!(
            EVENTS.relay(&db, grace, recorder(&seen, &[])).await.unwrap(),
            0,
            "已失败的不再领取"
        );
        // 修好之后重新排队，下一轮发出。
        assert_eq!(EVENTS.requeue_failed(&db, Some(&[i64::MAX])).await.unwrap(), 0);
        assert_eq!(EVENTS.requeue_failed(&db, None).await.unwrap(), 1);
        assert_eq!(EVENTS.relay(&db, grace, recorder(&seen, &[])).await.unwrap(), 1);
        assert_eq!(ids(&seen), [five[2].clone()]);
        assert_eq!(EVENTS.backlog(&db).await.unwrap(), (0.0, 0));

        // 没有 stream：宽限期内按暂时故障停下（后面的不发，也不记失败）；连续满宽限期才记为失败并跳过。
        let (x, y) = (
            put(&db, "events.hephaestus.t.nostream").await,
            put(&db, "events.hephaestus.t.after").await,
        );
        let no_stream = [(x.as_str(), "no_stream")];
        let err = EVENTS.relay(&db, grace, recorder(&seen, &no_stream)).await;
        assert!(matches!(err, Err(RelayError::Publish(Failure::NoStream(_)))), "{err:?}");
        assert_eq!(ids(&seen), [x.as_str()]);
        assert_eq!(failure(&db, "hephaestus", &x).await, None);
        assert_eq!(state(&db, &y).await, (false, false));
        let expired = &mut Grace::new(Duration::ZERO);
        assert_eq!(
            EVENTS.relay(&db, expired, recorder(&seen, &no_stream)).await.unwrap(),
            2
        );
        assert_eq!(ids(&seen), [x.clone(), y.clone()]);
        assert!(failure(&db, "hephaestus", &x).await.unwrap().starts_with("no stream"));
        assert_eq!(state(&db, &y).await, (true, false));
        sqlx::query("DELETE FROM hephaestus.event_outbox")
            .execute(&db)
            .await
            .unwrap();
    }

    #[test]
    fn enqueue_checks_subject_and_size() {
        let small = serde_json::json!({ "a": 1 });
        let ok = |schema, subject| validate(schema, subject, &small).is_ok();
        assert!(ok("hephaestus", "events.hephaestus.payroll.closed"));
        assert!(ok("jquantum", mail::REQUESTED));
        assert!(ok("apollo", "$KV.revoked_grants.42"));
        assert!(ok("apollo", "$KV.auth_versions.7"));
        for (schema, subject) in [
            ("hephaestus", ""),
            ("hephaestus", "events.hephaestus"),
            ("hephaestus", "events.hephaestus."),
            ("hephaestus", "events.hephaestus..a"),
            ("hephaestus", "events.hephaestus.a b"),
            ("hephaestus", "events.hephaestus.a\tb"),
            ("hephaestus", "events.hephaestus.*"),
            ("hephaestus", "events.hephaestus.>"),
            ("hephaestus", "events.hephaestus.é"),
            ("hephaestus", "events.hephaestusx.a"),
            ("hephaestus", "events.apollo.a"),
            ("hephaestus", "hephaestus.t.a"),
            ("hephaestus", "mail.outbound.v1"),
            ("hephaestus", "$KV.revoked_grants.42"),
            ("apollo", "$KV.other_bucket.1"),
            ("apollo", "$KV.revoked_grants"),
        ] {
            assert!(!ok(schema, subject), "{schema} {subject:?}");
        }
        let blob = |n: usize| serde_json::json!({ "blob": "x".repeat(n) });
        let err = validate("hephaestus", "events.hephaestus.big", &blob(MAX_ENVELOPE)).unwrap_err();
        assert!(err.contains("exceeds"), "{err}");
        assert!(validate("hephaestus", "events.hephaestus.big", &blob(MAX_ENVELOPE - 1024)).is_ok());
    }

    /// 真实的 Postgres 与 JetStream：毒消息夹在中间、宽限期、NATS 不可达、修好后重新排队。
    /// 需要 `JUS_TEST_DATABASE_URL` 与 `JUS_TEST_NATS_URL`；用 jquantum 的发件箱，不与上面共用 hephaestus 的表。
    #[tokio::test]
    async fn relay_through_jetstream() {
        let (Ok(db_url), Ok(nats_url)) = (
            std::env::var("JUS_TEST_DATABASE_URL"),
            std::env::var("JUS_TEST_NATS_URL"),
        ) else {
            return;
        };
        const JQ: Outbox = Outbox::new("jquantum");
        let db = PgPool::connect(&db_url).await.unwrap();
        crate::db::migrate_all(&db).await.unwrap();
        sqlx::query("UPDATE jquantum.event_outbox SET published_at = now() WHERE published_at IS NULL")
            .execute(&db)
            .await
            .unwrap();
        let config = |url: &str| Config {
            url: url.into(),
            nkey_file: None,
            creds_file: None,
            name: "hermes-outbox-test".into(),
        };
        let bus = connect(&config(&nats_url)).await.unwrap();
        let js = bus.jetstream();
        let mut stream = jetstream::stream::Config {
            name: "HERMES_OUTBOX_TEST".into(),
            subjects: vec!["hermes.outboxtest.ok".into()],
            ..Default::default()
        };
        let _ = js.delete_stream(&stream.name).await;
        js.create_stream(&stream).await.unwrap();
        let published = || async {
            let stream = js.get_stream("HERMES_OUTBOX_TEST").await.unwrap();
            let mut ids = Vec::new();
            for seq in 1..=stream.cached_info().state.last_sequence {
                let m = stream.get_raw_message(seq).await.unwrap();
                ids.push(serde_json::from_slice::<Envelope>(&m.payload).unwrap().id);
            }
            ids
        };
        // 拓扑里没有的主题：入箱校验之前留下的行，直接写进表里。
        let mut rows = Vec::new();
        for s in ["ok", "ok", "poison", "ok", "ok"] {
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO jquantum.event_outbox (subject, payload) VALUES ($1, '{}') RETURNING id",
            )
            .bind(format!("hermes.outboxtest.{s}"))
            .fetch_one(&db)
            .await
            .unwrap();
            rows.push(format!("jquantum.{id}"));
        }
        let via = |bus: crate::bus::Bus| {
            move |subject: String, id: String, body: Vec<u8>| {
                let bus = bus.clone();
                async move { bus.relay_publish(&subject, &id, body).await }
            }
        };

        // NATS 不可达：即使过了宽限期也是暂时故障，停下重试，什么都不记为失败。
        let down = connect(&config("nats://127.0.0.1:1")).await.unwrap();
        let err = JQ.relay(&db, &mut Grace::new(Duration::ZERO), via(down)).await;
        assert!(
            matches!(err, Err(RelayError::Publish(Failure::Transient(_)))),
            "{err:?}"
        );
        assert_eq!(JQ.backlog(&db).await.unwrap().1, 0);

        // 宽限期内：1、2 发出，停在没有 stream 的 3。
        let err = JQ.relay(&db, &mut Grace::new(NO_STREAM_GRACE), via(bus.clone())).await;
        assert!(matches!(err, Err(RelayError::Publish(Failure::NoStream(_)))), "{err:?}");
        assert_eq!(published().await, rows[..2]);
        assert_eq!(JQ.backlog(&db).await.unwrap().1, 0);

        // 过了宽限期：3 记为失败，4、5 按顺序发出。
        let mut expired = Grace::new(Duration::ZERO);
        assert_eq!(JQ.relay(&db, &mut expired, via(bus.clone())).await.unwrap(), 3);
        assert_eq!(published().await, [&rows[..2], &rows[3..]].concat());
        assert!(
            failure(&db, "jquantum", &rows[2])
                .await
                .unwrap()
                .starts_with("no stream")
        );
        assert_eq!(JQ.backlog(&db).await.unwrap().1, 1);

        // 声明了 stream 之后重新排队，补发出去。
        stream.subjects.push("hermes.outboxtest.poison".into());
        js.update_stream(&stream).await.unwrap();
        let id: i64 = rows[2].rsplit('.').next().unwrap().parse().unwrap();
        assert_eq!(JQ.requeue_failed(&db, Some(&[id])).await.unwrap(), 1);
        assert_eq!(JQ.relay(&db, &mut expired, via(bus.clone())).await.unwrap(), 1);
        assert_eq!(published().await.last(), Some(&rows[2]));
        assert_eq!(JQ.backlog(&db).await.unwrap(), (0.0, 0));
        js.delete_stream(&stream.name).await.unwrap();
    }
}
