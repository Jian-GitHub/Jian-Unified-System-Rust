//! Hermes 管理端：邮件的控制面。在 JP 上运行（这一阶段寄宿在 jus-server 里，收件人查询还要进程内的 Apollo）。
//!
//! - 声明总线拓扑（`topology::reconcile`）；
//! - 消费 `mail.requested.v1`，按请求 id 幂等记进账本 `hermes.outbox`；
//! - 投递循环领取到期的信（与直连路径同一套租约），查出收件人、渲染正文，把地址与正文封给发信端的公钥，
//!   发 `mail.outbound.v1`，记为已交付（`handed_at`，next_attempt_at 记为截止时间）；
//! - 消费 `mail.result.v1`：发出则记 sent_at 并清空正文，放弃则记原因；截止时间到了仍无回报的，记为失败；
//! - 数死信（`hermes_mail_dead_total`），看发信端心跳（`hermes_sender_last_seen_seconds`）。
//!
//! 管理端从不转发别的服务的事件：各服务从自己的发件箱直接发布。
//! 隐私：收件地址只以封装形式离开本进程，账本里从不存地址；日志里只有账本 id。

use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use crypto_box::PublicKey;
use futures_util::StreamExt;
use jus_kernel::AccountId;
use serde::Deserialize;
use sqlx::{PgPool, Row};
use time::OffsetDateTime;

use hermes::bus::Bus;
use hermes::mail::{self, Lookup, Outcome};
use jus_contracts::Envelope;
use jus_contracts::mail::{DEAD_MAIL, DeadLetter, HEARTBEAT, MailRequest, MailResult, OUTBOUND, Outbound, Sealed};

use crate::topology::{self, DEAD, MAIL, MANAGER_DEAD, MANAGER_REQUESTS, MANAGER_RESULTS};

/// `[hermes_manager]` 配置段。
#[derive(Clone, Deserialize)]
pub struct Config {
    /// 发信端的 X25519 公钥（Base64，`hermes keygen-seal` 打印）。
    pub seal_public_key: String,
    /// 从请求算起，最多等多少小时；过了就放弃（与直连路径相同）。
    #[serde(default = "default_max_age_hours")]
    pub max_age_hours: u64,
}

fn default_max_age_hours() -> u64 {
    72
}

impl Config {
    pub fn key(&self) -> Result<PublicKey, String> {
        let bytes = STANDARD
            .decode(self.seal_public_key.trim())
            .map_err(|e| format!("seal_public_key: {e}"))?;
        PublicKey::from_slice(&bytes).map_err(|_| "seal_public_key must be 32 bytes".to_owned())
    }

    pub fn max_age(&self) -> Duration {
        Duration::from_secs(self.max_age_hours * 3600)
    }
}

/// 把收件地址与正文封给发信端：libsodium 兼容的 sealed box，Base64。
pub fn seal(key: &PublicKey, sealed: &Sealed) -> String {
    let plain = serde_json::to_vec(sealed).expect("plain struct serializes");
    let boxed = key
        .seal(&mut crypto_box::aead::OsRng, &plain)
        .expect("sealing to a valid key cannot fail");
    STANDARD.encode(boxed)
}

/// 一条消息的处理结果：确认，或稍后重投（数据库暂时故障等）。
enum Handled {
    Done,
    Later,
}

/// 记一条发信请求。重投的请求（同一 id）只记一次；账户已删除或载荷无法理解时确认掉，不再重投。
async fn admit(db: &PgPool, body: &[u8]) -> Handled {
    let envelope: Envelope = match serde_json::from_slice(body) {
        Ok(e) => e,
        Err(e) => {
            tracing::error!(error = %e, "malformed mail request dropped");
            return Handled::Done;
        }
    };
    // 新版本的请求等升级后的管理端来处理（管理端先于生产者升级）。
    if envelope.version != 1 {
        tracing::warn!(id = %envelope.id, version = envelope.version, "mail request version not understood yet");
        return Handled::Later;
    }
    let request: MailRequest = match serde_json::from_value(envelope.payload) {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(id = %envelope.id, error = %e, "malformed mail request dropped");
            return Handled::Done;
        }
    };
    let inserted = sqlx::query(
        "INSERT INTO hermes.outbox (account_id, subject, paragraphs, request_id, kind, created_at)
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (request_id) DO NOTHING",
    )
    .bind(request.account_id)
    .bind(&request.subject)
    .bind(serde_json::json!(request.paragraphs))
    .bind(&envelope.id)
    .bind(&request.kind)
    .bind(envelope.occurred_at)
    .execute(db)
    .await;
    match inserted {
        Ok(r) => {
            if r.rows_affected() == 1 {
                tracing::info!(target: "activity", action = "hermes.email.request", id = %envelope.id, kind = %request.kind, "email requested");
            }
            Handled::Done
        }
        // 外键：请求发出后账户已删除，没人可发。
        Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("23503") => {
            tracing::warn!(id = %envelope.id, "mail request for a deleted account dropped");
            Handled::Done
        }
        Err(e) => {
            tracing::warn!(id = %envelope.id, error = %e, "mail request not recorded yet");
            Handled::Later
        }
    }
}

/// 记下发信端的回报。重复的回报无害：已有定论的信不再改动；但“发出”总是胜过“失败”
/// （截止时间附近，管理端可能先记了超时，随后才收到发信端发出的回报）。
async fn apply(db: &PgPool, r: &MailResult) -> sqlx::Result<()> {
    match r.outcome.as_str() {
        "sent" => {
            // 发出后清空正文：账本只留主题与时间备查。
            sqlx::query(
                "UPDATE hermes.outbox SET sent_at = now(), failure = NULL, lease_until = NULL, paragraphs = '[]'
                 WHERE id = $1 AND sent_at IS NULL",
            )
            .bind(r.id)
            .execute(db)
            .await?;
            tracing::info!(target: "activity", action = "hermes.email.send", id = r.id, "email sent");
        }
        "failed" => {
            let reason = r.reason.as_deref().unwrap_or("failed");
            sqlx::query(
                "UPDATE hermes.outbox SET failure = $2, lease_until = NULL
                 WHERE id = $1 AND sent_at IS NULL AND failure IS NULL",
            )
            .bind(r.id)
            .bind(reason)
            .execute(db)
            .await?;
            tracing::warn!(target: "activity", action = "hermes.email.send", outcome = "gave_up", %reason, id = r.id, "email delivery failed");
        }
        other => tracing::error!(id = r.id, outcome = other, "unknown mail result ignored"),
    }
    Ok(())
}

/// 单封交付（含等 PubAck）的上限。领取租约 5 分钟，远长于它。
const PUBLISH_TIMEOUT: Duration = Duration::from_secs(10);

/// 投递一轮：逐封领取到期的信，交给总线。返回本轮领取的封数。
/// `publish(主题, 消息 id, 载荷)` 发到 JetStream 并等 PubAck。
pub async fn dispatch<L, P, E>(
    db: &PgPool,
    recipient: impl Fn(AccountId) -> L,
    key: &PublicKey,
    max_age: Duration,
    publish: impl Fn(&'static str, String, Vec<u8>) -> P,
) -> sqlx::Result<usize>
where
    L: Future<Output = Lookup>,
    P: Future<Output = Result<bool, E>>,
    E: std::fmt::Display,
{
    let mut n = 0;
    while n < mail::BATCH {
        let Some(row) = mail::claim(db).await? else {
            break;
        };
        n += 1;
        let id: i64 = row.get("id");
        let attempt: i32 = row.get("attempts");
        let subject: String = row.get("subject");
        let created: OffsetDateTime = row.get("created_at");
        let deadline = created + max_age;
        let handed = row.get::<Option<OffsetDateTime>, _>("handed_at").is_some();
        let outcome = if handed {
            // 已交付的信只在截止时间到了才会被再次领取：发信端一直没有回报。
            Outcome::Failed("no result from the sender before the deadline".into())
        } else if OffsetDateTime::now_utc() >= deadline {
            Outcome::Retry("expired before handoff".into())
        } else {
            match AccountId::new(row.get::<i64, _>("account_id") as u64) {
                None => Outcome::Failed("no notification email".into()),
                Some(a) => match recipient(a).await {
                    Err(e) => Outcome::Retry(format!("recipient lookup: {e}")),
                    Ok(None) => Outcome::Failed("no notification email".into()),
                    Ok(Some(to)) => {
                        let paragraphs: Vec<String> = serde_json::from_value(row.get("paragraphs")).unwrap_or_default();
                        let sealed = Sealed {
                            to: to.email,
                            html: mail::render(&to.name, &paragraphs),
                        };
                        let outbound = Outbound {
                            id,
                            attempt,
                            subject: subject.clone(),
                            sealed: seal(key, &sealed),
                            expires_at: deadline,
                        };
                        let body = serde_json::to_vec(&outbound).expect("plain struct serializes");
                        let msg_id = format!("hermes.mail.{id}.{attempt}");
                        match tokio::time::timeout(PUBLISH_TIMEOUT, publish(OUTBOUND, msg_id, body)).await {
                            Ok(Ok(_)) => {
                                handed_over(db, id, deadline).await?;
                                tracing::info!(target: "activity", action = "hermes.email.handoff", id, "email handed to the sender");
                                continue;
                            }
                            Ok(Err(e)) => Outcome::Retry(format!("bus: {e}")),
                            Err(_) => Outcome::Retry("bus: publish timed out".into()),
                        }
                    }
                },
            }
        };
        let done = mail::record(db, id, &outcome, max_age).await?;
        let (Outcome::Failed(reason) | Outcome::Retry(reason)) = &outcome else {
            continue;
        };
        let state = if done { "gave_up" } else { "retry" };
        tracing::warn!(target: "activity", action = "hermes.email.handoff", outcome = state, %reason, id, "email not handed over");
        // 该发而没发出的信进死信（没有通知邮箱不算）。
        if done && reason != "no notification email" {
            let dead = DeadLetter {
                id,
                attempt,
                subject,
                reason: reason.clone(),
                by: "manager".into(),
            };
            let body = serde_json::to_vec(&dead).expect("plain struct serializes");
            if let Err(e) = publish(DEAD_MAIL, format!("hermes.dead.{id}.{attempt}"), body).await {
                tracing::warn!(id, error = %e, "dead letter not published");
            }
        }
    }
    mail::sweep(db).await?;
    Ok(n)
}

/// 记为已交付：释放租约；next_attempt_at 记为截止时间，到时仍无回报就由投递循环记为失败。
/// 旧镜像只看 next_attempt_at，因此不会在截止前把已交付的信再经 SMTP 直连发一次。
async fn handed_over(db: &PgPool, id: i64, deadline: OffsetDateTime) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE hermes.outbox SET handed_at = now(), lease_until = NULL, attempts = attempts + 1, next_attempt_at = $2
         WHERE id = $1",
    )
    .bind(id)
    .bind(deadline)
    .execute(db)
    .await?;
    Ok(())
}

/// 持续消费一个持久消费者：逐条交给 `handle`，完成就确认，否则 5 秒后重投。
/// 消费者还没声明、NATS 断开时退避重来。
async fn consume<F, H>(bus: Bus, stream: &'static str, consumer: &'static str, handle: F)
where
    F: Fn(Vec<u8>) -> H,
    H: Future<Output = Handled>,
{
    use async_nats::jetstream::{AckKind, consumer::PullConsumer};
    loop {
        let run = async {
            let c: PullConsumer = bus.jetstream().get_consumer_from_stream(consumer, stream).await?;
            let mut messages = c.messages().await?;
            while let Some(m) = messages.next().await {
                let m = m?;
                let ack = match handle(m.payload.to_vec()).await {
                    Handled::Done => AckKind::Ack,
                    Handled::Later => AckKind::Nak(Some(Duration::from_secs(5))),
                };
                if let Err(e) = m.ack_with(ack).await {
                    tracing::warn!(consumer, error = %e, "ack failed; the message will be redelivered");
                }
            }
            Ok::<_, async_nats::Error>(())
        };
        if let Err(e) = run.await {
            tracing::warn!(consumer, error = %e, "consumer stopped; restarting");
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// 控制面的后台任务：声明拓扑（失败就退避重试，不阻塞启动），然后消费请求、回报与死信，盯着发信端心跳。
/// 不含投递循环：它要查收件人，见 `spawn_dispatcher`。
pub fn spawn(db: PgPool, bus: Bus) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut backoff = Duration::from_secs(1);
        while let Err(e) = topology::reconcile(bus.jetstream()).await {
            tracing::warn!(error = %e, ?backoff, "bus topology not reconciled yet");
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(60));
        }
        let requests = {
            let db = db.clone();
            consume(bus.clone(), MAIL, MANAGER_REQUESTS, move |body| {
                let db = db.clone();
                async move { admit(&db, &body).await }
            })
        };
        let results = consume(bus.clone(), MAIL, MANAGER_RESULTS, move |body| {
            let db = db.clone();
            async move {
                let Ok(result) = serde_json::from_slice::<MailResult>(&body) else {
                    tracing::error!("malformed mail result dropped");
                    return Handled::Done;
                };
                match apply(&db, &result).await {
                    Ok(()) => Handled::Done,
                    Err(e) => {
                        tracing::warn!(id = result.id, error = %e, "mail result not recorded yet");
                        Handled::Later
                    }
                }
            }
        });
        let dead = consume(bus.clone(), DEAD, MANAGER_DEAD, |body| async move {
            let by = serde_json::from_slice::<DeadLetter>(&body).map_or_else(|_| "unknown".to_owned(), |d| d.by);
            metrics::counter!("hermes_mail_dead_total", "by" => by).increment(1);
            Handled::Done
        });
        tokio::join!(requests, results, dead, heartbeat(bus));
    })
}

/// 发信端每 30 秒发一次心跳；这里每 10 秒更新距上次心跳的秒数（从未收到时从启动算起）。
async fn heartbeat(bus: Bus) {
    let gauge = metrics::gauge!("hermes_sender_last_seen_seconds");
    let mut last = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_secs(10));
    loop {
        let mut beats = match bus.jetstream().client().subscribe(HEARTBEAT).await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "heartbeat subscription failed");
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        loop {
            tokio::select! {
                beat = beats.next() => match beat {
                    Some(_) => last = Instant::now(),
                    None => break,
                },
                _ = tick.tick() => gauge.set(last.elapsed().as_secs_f64()),
            }
        }
    }
}

/// 投递循环。收件人查询由组合根注入（账户归 Apollo）。没有查询能力的地方不要启动它：信会留在账本里等。
pub fn spawn_dispatcher<L>(
    db: PgPool,
    bus: Bus,
    recipient: impl Fn(AccountId) -> L + Send + Sync + 'static,
    key: PublicKey,
    max_age: Duration,
) -> tokio::task::JoinHandle<()>
where
    L: Future<Output = Lookup> + Send,
{
    tokio::spawn(async move {
        let publish = |subject: &'static str, id: String, body: Vec<u8>| {
            let bus = bus.clone();
            async move { bus.publish(subject, &id, body).await }
        };
        loop {
            match dispatch(&db, &recipient, &key, max_age, publish).await {
                Ok(n) if n > 0 => continue,
                Ok(_) => {}
                Err(e) => tracing::error!(error = %e, "email ledger unavailable"),
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crypto_box::SecretKey;
    use hermes::mail::Recipient;
    use std::sync::Mutex;

    pub(crate) fn keypair() -> (SecretKey, PublicKey) {
        let secret = SecretKey::generate(&mut crypto_box::aead::OsRng);
        let public = secret.public_key();
        (secret, public)
    }

    #[test]
    fn sealed_recipient_opens_only_with_the_secret_key() {
        let (secret, public) = keypair();
        let config = Config {
            seal_public_key: STANDARD.encode(public.as_bytes()),
            max_age_hours: 72,
        };
        let key = config.key().unwrap();
        let sealed = seal(
            &key,
            &Sealed {
                to: "jian@example.com".into(),
                html: "<div>Hello Jian!</div>".into(),
            },
        );
        assert!(!sealed.contains("jian"), "封装后看不到地址");
        let plain = secret.unseal(&STANDARD.decode(&sealed).unwrap()).unwrap();
        let opened: Sealed = serde_json::from_slice(&plain).unwrap();
        assert_eq!(opened.to, "jian@example.com");
        assert!(keypair().0.unseal(&STANDARD.decode(&sealed).unwrap()).is_err());
        assert!(
            Config {
                seal_public_key: "AAAA".into(),
                max_age_hours: 1
            }
            .key()
            .is_err()
        );
    }

    pub(crate) async fn account(db: &PgPool) -> i64 {
        let id: i64 = sqlx::query_scalar("SELECT nextval('apollo.account_id')")
            .fetch_one(db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO apollo.account (id, language, given_name) VALUES ($1, 'en', 'Jian')")
            .bind(id)
            .execute(db)
            .await
            .unwrap();
        id
    }

    fn envelope(id: &str, account: i64, subject: &str) -> Vec<u8> {
        let payload = MailRequest {
            account_id: account,
            subject: subject.into(),
            paragraphs: vec!["body".into()],
            kind: "test".into(),
        };
        serde_json::to_vec(&Envelope {
            id: id.into(),
            kind: jus_contracts::mail::REQUESTED.into(),
            version: 1,
            occurred_at: OffsetDateTime::now_utc(),
            trace_id: None,
            payload: serde_json::to_value(payload).unwrap(),
        })
        .unwrap()
    }

    /// (attempts, 已交付, 已发出, 放弃原因, 正文段数)
    async fn state(db: &PgPool, request: &str) -> (i32, bool, bool, Option<String>, i32) {
        sqlx::query_as(
            "SELECT attempts, handed_at IS NOT NULL, sent_at IS NOT NULL, failure, jsonb_array_length(paragraphs)
             FROM hermes.outbox WHERE request_id = $1",
        )
        .bind(request)
        .fetch_one(db)
        .await
        .unwrap()
    }

    /// 只用数据库：入账幂等、交付、回报、截止；总线发布用假的。
    #[tokio::test]
    async fn ledger_over_the_bus() {
        let Ok(url) = std::env::var("JUS_TEST_DATABASE_URL") else {
            return;
        };
        let _serial = crate::TEST_DB.lock().await;
        let db = PgPool::connect(&url).await.unwrap();
        hermes::db::migrate(&db, sqlx::migrate!("../migrations")).await.unwrap();
        sqlx::query("UPDATE hermes.outbox SET failure = 'test reset' WHERE sent_at IS NULL AND failure IS NULL")
            .execute(&db)
            .await
            .unwrap();
        let jian = account(&db).await;
        let tag = format!("test.{jian}");
        let max_age = Duration::from_secs(72 * 3600);
        let (secret, key) = keypair();
        let directory = move |a: AccountId| {
            std::future::ready(Ok((a.get() as i64 == jian).then(|| Recipient {
                email: "jian@example.com".into(),
                name: "Jian".into(),
            })))
        };
        let published = Mutex::new(Vec::<(String, String, Vec<u8>)>::new());
        let fail = std::sync::atomic::AtomicBool::new(false);
        let publish = |subject: &'static str, id: String, body: Vec<u8>| {
            published.lock().unwrap().push((subject.to_owned(), id, body));
            let down = fail.load(std::sync::atomic::Ordering::SeqCst);
            std::future::ready(if down { Err("nats down") } else { Ok(false) })
        };

        // 同一请求重投两次只记一封；已删除账户的请求确认掉。
        let a = format!("{tag}.a");
        assert!(matches!(admit(&db, &envelope(&a, jian, "a")).await, Handled::Done));
        assert!(matches!(admit(&db, &envelope(&a, jian, "a")).await, Handled::Done));
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM hermes.outbox WHERE request_id = $1")
            .bind(&a)
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(n, 1);
        assert!(matches!(
            admit(&db, &envelope("test.gone", i64::MAX, "x")).await,
            Handled::Done
        ));
        assert!(matches!(admit(&db, b"not json").await, Handled::Done));

        // 交付：封装后发出，账本记为已交付、推到截止时间，不再领取。
        assert_eq!(dispatch(&db, directory, &key, max_age, publish).await.unwrap(), 1);
        assert_eq!(state(&db, &a).await, (1, true, false, None, 1));
        let (subject, msg_id, body) = published.lock().unwrap().pop().unwrap();
        assert_eq!(subject, OUTBOUND);
        let outbound: Outbound = serde_json::from_slice(&body).unwrap();
        assert_eq!(msg_id, format!("hermes.mail.{}.0", outbound.id));
        assert!(!String::from_utf8_lossy(&body).contains("jian@"), "总线上没有明文地址");
        let opened: Sealed =
            serde_json::from_slice(&secret.unseal(&STANDARD.decode(&outbound.sealed).unwrap()).unwrap()).unwrap();
        assert_eq!(opened.to, "jian@example.com");
        assert!(opened.html.contains("Hello Jian!"));
        assert_eq!(dispatch(&db, directory, &key, max_age, publish).await.unwrap(), 0);

        // 回报发出：记 sent_at、清空正文；重复回报与迟到的失败都不改动。
        let sent = MailResult {
            id: outbound.id,
            attempt: 0,
            outcome: "sent".into(),
            reason: None,
        };
        apply(&db, &sent).await.unwrap();
        apply(&db, &sent).await.unwrap();
        let failed = MailResult {
            outcome: "failed".into(),
            reason: Some("late".into()),
            ..sent
        };
        apply(&db, &failed).await.unwrap();
        assert_eq!(state(&db, &a).await, (1, true, true, None, 0));

        // 总线不通：退避重试，不算交付。
        let b = format!("{tag}.b");
        admit(&db, &envelope(&b, jian, "b")).await;
        fail.store(true, std::sync::atomic::Ordering::SeqCst);
        dispatch(&db, directory, &key, max_age, publish).await.unwrap();
        assert_eq!(state(&db, &b).await, (1, false, false, None, 1));
        fail.store(false, std::sync::atomic::Ordering::SeqCst);
        sqlx::query("UPDATE hermes.outbox SET next_attempt_at = now() WHERE request_id = $1")
            .bind(&b)
            .execute(&db)
            .await
            .unwrap();
        published.lock().unwrap().clear();
        dispatch(&db, directory, &key, max_age, publish).await.unwrap();
        assert_eq!(state(&db, &b).await, (2, true, false, None, 1));
        let msg_id = published.lock().unwrap().pop().unwrap().1;
        assert!(msg_id.ends_with(".1"), "第二次交付换了消息 id：{msg_id}");

        // 截止时间到了仍无回报：记为失败并进死信。
        sqlx::query("UPDATE hermes.outbox SET next_attempt_at = now() WHERE request_id = $1")
            .bind(&b)
            .execute(&db)
            .await
            .unwrap();
        dispatch(&db, directory, &key, max_age, publish).await.unwrap();
        let (_, _, sent, failure, _) = state(&db, &b).await;
        assert!(!sent && failure.unwrap().contains("deadline"));
        let (subject, _, body) = published.lock().unwrap().pop().unwrap();
        assert_eq!(subject, DEAD_MAIL);
        assert_eq!(serde_json::from_slice::<DeadLetter>(&body).unwrap().by, "manager");

        // 没有通知邮箱：放弃，但不进死信。
        let nobody = account(&db).await;
        let c = format!("{tag}.c");
        admit(&db, &envelope(&c, nobody, "c")).await;
        published.lock().unwrap().clear();
        dispatch(&db, directory, &key, max_age, publish).await.unwrap();
        assert_eq!(state(&db, &c).await.3.as_deref(), Some("no notification email"));
        assert!(published.lock().unwrap().is_empty());

        sqlx::query("DELETE FROM apollo.account WHERE id = ANY($1)")
            .bind([jian, nobody])
            .execute(&db)
            .await
            .unwrap();
    }
}
