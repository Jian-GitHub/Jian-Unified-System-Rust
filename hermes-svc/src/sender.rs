//! Hermes 发信端：在家里的服务器上运行（NAT 之后，只有出站连接），旁边是本机 Postfix（127.0.0.1:2525，
//! 不加密、不认证）。不连数据库，只要 NATS、SMTP 与封装密钥。
//!
//! 从 `hermes-sender` 消费者逐封拉取 `mail.outbound.v1`，用私钥打开收件地址与正文，交给 Postfix：
//! - 成功：记进已发日志，回报 `mail.result.v1 {sent}`，确认；
//! - 暂时失败：按退避延后重投（nak），到了最多投递次数就放弃；
//! - 永久失败、已过截止时间、打不开：发 `dead.mail.v1`，回报 `{failed}`，确认。
//!
//! 去重：已发日志（文件，每行一个账本 id，保留最近一万个）。SMTP 250 之后、确认之前进程退出或确认丢失，
//! 重投来的同一封信不会再发，只补回报。局限：250 与写日志之间退出会重发一次；超出最近一万封的重投不能识别。
//! 隐私：发出的回报、死信与日志里没有收件地址（SMTP 回复里像地址的词都抹掉）。

use std::collections::{HashSet, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_nats::jetstream::AckKind;
use async_nats::jetstream::consumer::PullConsumer;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use crypto_box::SecretKey;
use futures_util::StreamExt;
use lettre::message::Mailbox;
use lettre::{AsyncSmtpTransport, Tokio1Executor};
use serde::Deserialize;
use time::OffsetDateTime;

use hermes::bus::Bus;
use hermes::mail::{self, Letter, SendError};
use jus_contracts::mail::{DEAD_MAIL, DeadLetter, HEARTBEAT, MailResult, Outbound, RESULT, Sealed};

use crate::topology::{BACKOFF, MAIL_OUTBOUND, MAX_DELIVER, SENDER};

/// `[sender]` 配置段。
#[derive(Clone, Deserialize)]
pub struct Config {
    /// 本机中继，例如 `host = "127.0.0.1"`、`port = 2525`、`tls = false`，不写用户名密码。
    pub smtp: mail::Config,
    /// `hermes keygen-seal` 写出的私钥文件（Base64，权限 0600）。
    pub secret_key_file: PathBuf,
    /// 已发日志。
    #[serde(default = "default_sent_log")]
    pub sent_log: PathBuf,
}

fn default_sent_log() -> PathBuf {
    "/var/lib/hermes/sent.log".into()
}

/// 已发日志保留的封数。
const KEEP: usize = 10_000;
/// 单封发信的上限，必须远短于 ack_wait（`BACKOFF[0]`，1 分钟）。
const SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// 最近发出的账本 id：内存里一份，文件里追加一份（每次追加都落盘），重启后读回。
struct SentLog {
    path: PathBuf,
    order: VecDeque<i64>,
    ids: HashSet<i64>,
    lines: usize,
}

impl SentLog {
    fn open(path: &Path) -> std::io::Result<Self> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e),
        };
        let all: Vec<i64> = text.lines().filter_map(|l| l.trim().parse().ok()).collect();
        let order: VecDeque<i64> = all[all.len().saturating_sub(KEEP)..].iter().copied().collect();
        Ok(Self {
            path: path.to_owned(),
            ids: order.iter().copied().collect(),
            order,
            lines: all.len(),
        })
    }

    fn contains(&self, id: i64) -> bool {
        self.ids.contains(&id)
    }

    /// 记下一封并落盘。文件长到两倍时只留最近的部分（写临时文件后改名，中途退出也不丢旧日志）。
    fn insert(&mut self, id: i64) -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new().create(true).append(true).open(&self.path)?;
        writeln!(file, "{id}")?;
        file.sync_data()?;
        self.lines += 1;
        if self.ids.insert(id) {
            self.order.push_back(id);
        }
        while self.order.len() > KEEP {
            let old = self.order.pop_front().expect("non-empty");
            self.ids.remove(&old);
        }
        if self.lines > 2 * KEEP {
            let tmp = self.path.with_extension("tmp");
            let text: String = self.order.iter().map(|id| format!("{id}\n")).collect();
            std::fs::write(&tmp, text)?;
            std::fs::rename(&tmp, &self.path)?;
            self.lines = self.order.len();
        }
        Ok(())
    }
}

/// 抹掉 SMTP 回复里的收件地址：含 `@` 的词与地址的本地部分。
fn redact(reason: &str, to: &str) -> String {
    let local = to.split('@').next().unwrap_or_default();
    reason
        .split_whitespace()
        .map(|w| {
            if w.contains('@') || (local.len() >= 3 && w.contains(local)) {
                "<address>"
            } else {
                w
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// 一封信处理完之后对 NATS 的答复。
#[derive(Debug, PartialEq)]
enum Verdict {
    Ack,
    Later(Duration),
}

pub struct Sender {
    bus: Bus,
    key: SecretKey,
    mailer: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
    sent: SentLog,
    backoff: Vec<Duration>,
}

impl Sender {
    pub fn new(bus: Bus, config: &Config) -> Result<Self, async_nats::Error> {
        let text = std::fs::read_to_string(&config.secret_key_file)?;
        let bytes = STANDARD.decode(text.trim())?;
        let key = SecretKey::from_slice(&bytes).map_err(|_| "secret key must be 32 bytes")?;
        Ok(Self {
            bus,
            key,
            mailer: mail::transport(&config.smtp)?,
            from: mail::sender_mailbox(&config.smtp)?,
            sent: SentLog::open(&config.sent_log)?,
            backoff: BACKOFF.to_vec(),
        })
    }

    /// 处理一封信。`delivered` 是 NATS 记的第几次投递（从 1 起）。
    async fn handle(&mut self, body: &[u8], delivered: i64) -> Verdict {
        let out: Outbound = match serde_json::from_slice(body) {
            Ok(o) => o,
            Err(e) => {
                tracing::error!(error = %e, "malformed outbound mail dropped");
                return Verdict::Ack;
            }
        };
        if self.sent.contains(out.id) {
            tracing::info!(id = out.id, "already sent; reporting again");
            return self.report(&out, "sent", None).await;
        }
        if OffsetDateTime::now_utc() >= out.expires_at {
            return self.give_up(&out, "expired before it could be sent".into()).await;
        }
        let opened = STANDARD
            .decode(&out.sealed)
            .ok()
            .and_then(|b| self.key.unseal(&b).ok())
            .and_then(|p| serde_json::from_slice::<Sealed>(&p).ok());
        let Some(Sealed { to, html }) = opened else {
            return self
                .give_up(&out, "cannot open the sealed recipient (wrong key?)".into())
                .await;
        };
        let letter = Letter {
            to: to.clone(),
            subject: out.subject.clone(),
            html,
        };
        let result = match tokio::time::timeout(SEND_TIMEOUT, mail::send_one(&self.mailer, &self.from, letter)).await {
            Ok(r) => r,
            Err(_) => Err(SendError::Transient("send timed out".into())),
        };
        match result {
            Ok(()) => {
                if let Err(e) = self.sent.insert(out.id) {
                    tracing::error!(id = out.id, error = %e, "sent log not written; a redelivery may send twice");
                }
                tracing::info!(target: "activity", action = "hermes.email.send", id = out.id, "email sent");
                self.report(&out, "sent", None).await
            }
            Err(SendError::Permanent(r)) => self.give_up(&out, redact(&r, &to)).await,
            Err(SendError::Transient(r)) if delivered >= MAX_DELIVER => {
                let reason = format!("gave up after {delivered} deliveries: {}", redact(&r, &to));
                self.give_up(&out, reason).await
            }
            Err(SendError::Transient(r)) => {
                let i = (delivered.max(1) as usize - 1).min(self.backoff.len() - 1);
                let delay = self.backoff[i];
                let reason = redact(&r, &to);
                tracing::warn!(target: "activity", action = "hermes.email.send", outcome = "retry", %reason, id = out.id, ?delay, "email delivery failed");
                Verdict::Later(delay)
            }
        }
    }

    /// 放弃：先发死信，再回报失败，都落进 JetStream 之后才确认。任何一步失败就稍后重来。
    async fn give_up(&self, out: &Outbound, reason: String) -> Verdict {
        tracing::warn!(target: "activity", action = "hermes.email.send", outcome = "gave_up", %reason, id = out.id, "email delivery failed");
        let dead = DeadLetter {
            id: out.id,
            attempt: out.attempt,
            subject: out.subject.clone(),
            reason: reason.clone(),
            by: "sender".into(),
        };
        let body = serde_json::to_vec(&dead).expect("plain struct serializes");
        let msg_id = format!("hermes.dead.{}.{}", out.id, out.attempt);
        if let Err(e) = self.bus.publish(DEAD_MAIL, &msg_id, body).await {
            tracing::warn!(id = out.id, error = %e, "dead letter not published");
            return Verdict::Later(Duration::from_secs(30));
        }
        self.report(out, "failed", Some(reason)).await
    }

    async fn report(&self, out: &Outbound, outcome: &str, reason: Option<String>) -> Verdict {
        let result = MailResult {
            id: out.id,
            attempt: out.attempt,
            outcome: outcome.into(),
            reason,
        };
        let body = serde_json::to_vec(&result).expect("plain struct serializes");
        let msg_id = format!("hermes.result.{}.{}", out.id, out.attempt);
        match self.bus.publish(RESULT, &msg_id, body).await {
            Ok(_) => Verdict::Ack,
            Err(e) => {
                tracing::warn!(id = out.id, error = %e, "mail result not published");
                Verdict::Later(Duration::from_secs(30))
            }
        }
    }

    /// 一直拉取：一次一封（ack_wait 从交到本进程时起算，不囤积）。出错退避重来。
    pub async fn run(mut self) {
        let heartbeat = {
            let client = self.bus.jetstream().client();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(30));
                loop {
                    tick.tick().await;
                    let beat = serde_json::json!({ "at": OffsetDateTime::now_utc().unix_timestamp() });
                    if let Err(e) = client.publish(HEARTBEAT, beat.to_string().into()).await {
                        tracing::warn!(error = %e, "heartbeat not published");
                    }
                }
            })
        };
        loop {
            if let Err(e) = self.serve().await {
                tracing::warn!(error = %e, "sender stopped pulling; restarting");
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
            if heartbeat.is_finished() {
                tracing::error!("heartbeat task stopped");
            }
        }
    }

    async fn serve(&mut self) -> Result<(), async_nats::Error> {
        let consumer: PullConsumer = self
            .bus
            .jetstream()
            .get_consumer_from_stream(SENDER, MAIL_OUTBOUND)
            .await?;
        let mut messages = consumer
            .stream()
            .max_messages_per_batch(1)
            .expires(Duration::from_secs(30))
            .messages()
            .await?;
        tracing::info!("sender pulling mail");
        while let Some(m) = messages.next().await {
            let m = m?;
            let delivered = m.info().map(|i| i.delivered).unwrap_or(1);
            let ack = match self.handle(&m.payload, delivered).await {
                Verdict::Ack => AckKind::Ack,
                Verdict::Later(d) => AckKind::Nak(Some(d)),
            };
            if let Err(e) = m.ack_with(ack).await {
                tracing::warn!(error = %e, "ack failed; the message will be redelivered");
            }
        }
        Ok(())
    }
}

// 假 SMTP 等工具只有端到端测试用（要管理端）；只开 sender 特性时不算死代码。
#[cfg(test)]
#[cfg_attr(not(feature = "manager"), allow(dead_code, unused_imports))]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// 两个总线端到端测试共用同一组持久消费者与 stream，还会清空 stream：并发跑会互相吞掉对方的信。逐个跑。
    static BUS_E2E: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// 清掉上一轮留下的状态：stream 清空，持久消费者删掉重建（未确认、退避中的投递一并消失）。
    async fn fresh_topology(js: &async_nats::jetstream::Context) {
        use crate::topology::{DEAD, MAIL, MANAGER_DEAD, MANAGER_REQUESTS, MANAGER_RESULTS, SENDER};
        for (stream, consumer) in [
            (MAIL, MANAGER_REQUESTS),
            (MAIL, MANAGER_RESULTS),
            (DEAD, MANAGER_DEAD),
            (MAIL_OUTBOUND, SENDER),
        ] {
            if let Ok(s) = js.get_stream(stream).await {
                let _ = s.delete_consumer(consumer).await;
            }
        }
        crate::topology::reconcile(js).await.unwrap();
        for s in [MAIL, MAIL_OUTBOUND, DEAD] {
            js.get_stream(s).await.unwrap().purge().await.unwrap();
        }
    }
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[test]
    fn redacts_addresses_from_smtp_replies() {
        let r = redact(
            "550 5.1.1 <jian.qi@example.com>: Recipient address rejected: jian.qi unknown",
            "jian.qi@example.com",
        );
        assert_eq!(r, "550 5.1.1 <address> Recipient address rejected: <address> unknown");
        assert_eq!(redact("451 4.3.0 try later", "a@b"), "451 4.3.0 try later");
    }

    #[test]
    fn sent_log_survives_restart_and_stays_bounded() {
        let dir = std::env::temp_dir().join(format!("hermes-sent-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sent.log");
        let _ = std::fs::remove_file(&path);
        let mut log = SentLog::open(&path).unwrap();
        for id in 1..=(2 * KEEP as i64 + 5) {
            log.insert(id).unwrap();
        }
        let log = SentLog::open(&path).unwrap();
        assert!(log.contains(2 * KEEP as i64 + 5));
        assert!(!log.contains(1), "只留最近一万封");
        assert!(log.lines <= 2 * KEEP);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 假的 SMTP 中继：明文、不认证。按收件人决定 RCPT 的回复：`busy` 第一次 451，`gone` 550，其余 250。
    /// 收下的信记在 `received`（收件人, 正文）。
    pub(crate) async fn fake_smtp() -> (u16, Arc<Mutex<Vec<(String, String)>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = Arc::new(Mutex::new(Vec::new()));
        let busy_once = Arc::new(Mutex::new(HashSet::new()));
        let log = received.clone();
        tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let (log, busy_once) = (log.clone(), busy_once.clone());
                tokio::spawn(async move {
                    let (r, mut w) = socket.into_split();
                    let mut lines = BufReader::new(r).lines();
                    w.write_all(b"220 fake ESMTP\r\n").await.unwrap();
                    let mut rcpt = String::new();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let upper = line.to_ascii_uppercase();
                        let reply: String = if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                            "250 fake".into()
                        } else if upper.starts_with("RCPT TO:") {
                            rcpt = line[8..].trim().trim_matches(['<', '>']).to_owned();
                            if rcpt.starts_with("gone") {
                                format!("550 5.1.1 <{rcpt}>: Recipient address rejected")
                            } else if rcpt.starts_with("busy") && busy_once.lock().unwrap().insert(rcpt.clone()) {
                                "451 4.3.0 try again later".into()
                            } else {
                                "250 ok".into()
                            }
                        } else if upper == "DATA" {
                            w.write_all(b"354 go ahead\r\n").await.unwrap();
                            let mut data = String::new();
                            while let Ok(Some(l)) = lines.next_line().await {
                                if l == "." {
                                    break;
                                }
                                data.push_str(&l);
                                data.push('\n');
                            }
                            log.lock().unwrap().push((rcpt.clone(), data));
                            "250 queued".into()
                        } else if upper == "QUIT" {
                            let _ = w.write_all(b"221 bye\r\n").await;
                            return;
                        } else {
                            "250 ok".into()
                        };
                        if w.write_all(format!("{reply}\r\n").as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (port, received)
    }

    fn relay(port: u16) -> mail::Config {
        toml::from_str(&format!(
            "host = \"127.0.0.1\"\nport = {port}\ntls = false\nfrom = \"noreply@example.com\""
        ))
        .unwrap()
    }

    /// 端到端（需要 PostgreSQL 与 NATS）：业务发件箱 → 转发 → 管理端入账 → 封装交付 → 发信端经明文 SMTP 发出 → 回报 → 账本。
    /// 另有：451 延后重投后只发一次；550 进死信并记失败（原因里没有地址）；发出后的重投（含重启）不再发。
    #[cfg(feature = "manager")]
    #[tokio::test]
    async fn mail_end_to_end_over_the_bus() {
        let _bus = BUS_E2E.lock().await;
        let (Ok(db_url), Ok(nats_url)) = (
            std::env::var("JUS_TEST_DATABASE_URL"),
            std::env::var("JUS_TEST_NATS_URL"),
        ) else {
            return;
        };
        let _serial = crate::TEST_DB.lock().await;
        let db = sqlx::PgPool::connect(&db_url).await.unwrap();
        hermes::db::migrate_all(&db).await.unwrap();
        sqlx::query("UPDATE hermes.outbox SET failure = 'test reset' WHERE sent_at IS NULL AND failure IS NULL")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("UPDATE jquantum.event_outbox SET published_at = now() WHERE published_at IS NULL")
            .execute(&db)
            .await
            .unwrap();
        let bus = hermes::bus::connect(&hermes::bus::Config {
            url: nats_url,
            nkey_file: None,
            creds_file: None,
            name: "hermes-e2e".into(),
        })
        .await
        .unwrap();
        fresh_topology(bus.jetstream()).await;
        let dead_before = bus
            .jetstream()
            .get_stream(crate::topology::DEAD)
            .await
            .unwrap()
            .info()
            .await
            .unwrap()
            .state
            .messages;

        // 三个账户：ok、busy（第一次 451）、gone（550）。
        let mut accounts = Vec::new();
        for _ in 0..3 {
            accounts.push(crate::manager::tests::account(&db).await);
        }
        let tag = accounts[0];
        let emails: Vec<String> = ["ok", "busy", "gone"]
            .iter()
            .map(|p| format!("{p}.{tag}@example.com"))
            .collect();
        let book: Vec<(i64, String)> = accounts.iter().copied().zip(emails.iter().cloned()).collect();

        // 业务在自己的事务里请求发信，转发循环发到总线。
        const JQ: hermes::outbox::Outbox = hermes::outbox::Outbox::new("jquantum");
        let mut requests = Vec::new();
        for (i, a) in accounts.iter().enumerate() {
            let mut tx = db.begin().await.unwrap();
            let account = jus_kernel::AccountId::new(*a as u64).unwrap();
            let paragraphs = [format!("letter {i}")];
            let refs: Vec<&str> = paragraphs.iter().map(String::as_str).collect();
            requests.push(
                mail::request(&mut tx, JQ, account, &format!("subject {i}"), &refs, "test")
                    .await
                    .unwrap(),
            );
            tx.commit().await.unwrap();
        }
        let publish = |subject: String, id: String, body: Vec<u8>| {
            let bus = bus.clone();
            async move { bus.relay_publish(&subject, &id, body).await }
        };
        let mut grace = hermes::bus::Grace::new(hermes::bus::NO_STREAM_GRACE);
        assert_eq!(JQ.relay(&db, &mut grace, publish).await.unwrap(), 3);

        // 管理端：入账与回报的消费者在后台；交付由测试驱动。
        let manager = crate::manager::spawn(db.clone(), bus.clone());
        let (secret, key) = crate::manager::tests::keypair();
        let directory = crate::manager::RecipientSource::local(
            move |a: jus_kernel::AccountId| {
                let hit = book
                    .iter()
                    .find(|(id, _)| *id == a.get() as i64)
                    .map(|(_, e)| e.clone());
                std::future::ready(Ok(hit.map(|email| mail::Recipient {
                    email,
                    name: "Jian".into(),
                })))
            },
            key.clone(),
        );
        let dir = std::env::temp_dir().join(format!("hermes-e2e-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("seal.key"), STANDARD.encode(secret.to_bytes())).unwrap();
        let _ = std::fs::remove_file(dir.join("sent.log"));
        let (port, received) = fake_smtp().await;
        let config = Config {
            smtp: relay(port),
            secret_key_file: dir.join("seal.key"),
            sent_log: dir.join("sent.log"),
        };
        let mut sender = Sender::new(bus.clone(), &config).unwrap();
        sender.backoff = vec![Duration::from_secs(1)];
        let sender_task = tokio::spawn(sender.run());

        let ledger = |request: String| {
            let db = db.clone();
            async move {
                sqlx::query_as::<_, (i64, bool, Option<String>, i32)>(
                    "SELECT id, sent_at IS NOT NULL, failure, jsonb_array_length(paragraphs)
                     FROM hermes.outbox WHERE request_id = $1",
                )
                .bind(request)
                .fetch_optional(&db)
                .await
                .unwrap()
            }
        };
        let max_age = Duration::from_secs(72 * 3600);
        let mut settled = false;
        for _ in 0..150 {
            crate::manager::dispatch(&db, &directory, max_age, |s, id, b| {
                let bus = bus.clone();
                async move { bus.publish(s, &id, b).await }
            })
            .await
            .unwrap();
            let mut done = 0;
            for r in &requests {
                if let Some((_, sent, failure, _)) = ledger(r.clone()).await
                    && (sent || failure.is_some())
                {
                    done += 1;
                }
            }
            if done == 3 {
                settled = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(settled, "三封信都有了结局");

        let (ok_id, ok_sent, _, ok_paragraphs) = ledger(requests[0].clone()).await.unwrap();
        assert!(ok_sent && ok_paragraphs == 0, "发出并清空正文");
        assert!(ledger(requests[1].clone()).await.unwrap().1, "451 之后重投发出");
        let (_, gone_sent, gone_failure, _) = ledger(requests[2].clone()).await.unwrap();
        let gone_failure = gone_failure.unwrap();
        assert!(!gone_sent && gone_failure.contains("550"), "{gone_failure}");
        assert!(!gone_failure.contains("gone."), "失败原因里没有地址：{gone_failure}");

        let mails = received.lock().unwrap().clone();
        let count = |email: &str| mails.iter().filter(|(to, _)| to == email).count();
        assert_eq!((count(&emails[0]), count(&emails[1]), count(&emails[2])), (1, 1, 0));
        assert!(mails.iter().any(|(_, data)| data.contains("letter 0")));

        // 发出后的重投（例如确认丢失）：不再发，只补回报。换一个消息 id 以绕过 JetStream 去重，再重启发信端。
        sender_task.abort();
        let duplicate = Outbound {
            id: ok_id,
            attempt: 9,
            subject: "subject 0".into(),
            sealed: crate::manager::seal(
                &key,
                &Sealed {
                    to: emails[0].clone(),
                    html: "dup".into(),
                },
            ),
            expires_at: OffsetDateTime::now_utc() + Duration::from_secs(3600),
        };
        let body = serde_json::to_vec(&duplicate).unwrap();
        bus.publish(jus_contracts::mail::OUTBOUND, &format!("dup.{ok_id}"), body)
            .await
            .unwrap();
        let sender_task = tokio::spawn(Sender::new(bus.clone(), &config).unwrap().run());
        let mut drained = false;
        for _ in 0..50 {
            let mut s = bus.jetstream().get_stream(MAIL_OUTBOUND).await.unwrap();
            if s.info().await.unwrap().state.messages == 0 {
                drained = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(drained, "重投的信已确认");
        assert_eq!(received.lock().unwrap().len(), mails.len(), "没有再发");

        let mut dead = bus.jetstream().get_stream(crate::topology::DEAD).await.unwrap();
        assert_eq!(
            dead.info().await.unwrap().state.messages,
            dead_before + 1,
            "550 进了死信"
        );

        sender_task.abort();
        manager.abort();
        sqlx::query("DELETE FROM apollo.account WHERE id = ANY($1)")
            .bind(&accounts)
            .execute(&db)
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// 端到端（需要 PostgreSQL 与 NATS）：独立的管理端经 Apollo 的内部接口（真实路由、单独端口）取封好的信 →
    /// 总线 → 发信端 → 假 SMTP。管理端从头到尾不见明文：它拿到的、交给总线的、记在账本里的都没有地址与称呼。
    /// Apollo 不可达时信留在账本里按退避重试；没有通知邮箱的放弃。
    #[cfg(feature = "manager")]
    #[tokio::test]
    async fn standalone_manager_gets_sealed_mail_from_apollo() {
        let _bus = BUS_E2E.lock().await;
        use crate::manager::RecipientSource;
        let (Ok(db_url), Ok(nats_url)) = (
            std::env::var("JUS_TEST_DATABASE_URL"),
            std::env::var("JUS_TEST_NATS_URL"),
        ) else {
            return;
        };
        let _serial = crate::TEST_DB.lock().await;
        let db = sqlx::PgPool::connect(&db_url).await.unwrap();
        hermes::db::migrate_all(&db).await.unwrap();
        sqlx::query("UPDATE hermes.outbox SET failure = 'test reset' WHERE sent_at IS NULL AND failure IS NULL")
            .execute(&db)
            .await
            .unwrap();
        let bus = hermes::bus::connect(&hermes::bus::Config {
            url: nats_url,
            nkey_file: None,
            creds_file: None,
            name: "hermes-e2e-apollo".into(),
        })
        .await
        .unwrap();
        fresh_topology(bus.jetstream()).await;

        // Apollo：配置发信端公钥，内部接口挂在单独的端口上。
        let (secret, public) = crate::manager::tests::keypair();
        let mut ac = apollo::Config::ephemeral("https://id.test");
        ac.mail_seal_public_key = Some(STANDARD.encode(public.as_bytes()));
        let apollo = apollo::Apollo::new(db.clone(), ac).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let internal = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(axum::serve(listener, apollo.internal_router()).into_future());

        let ada = crate::manager::tests::account(&db).await;
        let nobody = crate::manager::tests::account(&db).await;
        let email = format!("ada.{ada}@example.com");
        sqlx::query("UPDATE apollo.account SET given_name = 'Ada', notification_email = $2 WHERE id = $1")
            .bind(ada)
            .bind(apollo::account::seal_for_tests(&apollo, &email))
            .execute(&db)
            .await
            .unwrap();
        let mut ids = Vec::new();
        for a in [ada, nobody] {
            let mut conn = db.acquire().await.unwrap();
            let account = jus_kernel::AccountId::new(a as u64).unwrap();
            mail::enqueue(&mut conn, account, "standalone", &["sealed by Apollo"])
                .await
                .unwrap();
            ids.push(
                sqlx::query_scalar::<_, i64>("SELECT max(id) FROM hermes.outbox")
                    .fetch_one(&db)
                    .await
                    .unwrap(),
            );
        }
        let ledger = |id: i64| {
            let db = db.clone();
            async move {
                sqlx::query_as::<_, (i32, bool, bool, Option<String>, String)>(
                    "SELECT attempts, handed_at IS NOT NULL, sent_at IS NOT NULL, failure, row_to_json(o)::text
                     FROM hermes.outbox o WHERE id = $1",
                )
                .bind(id)
                .fetch_one(&db)
                .await
                .unwrap()
            }
        };
        let max_age = Duration::from_secs(72 * 3600);
        let publish = |s: &'static str, id: String, b: Vec<u8>| {
            let bus = bus.clone();
            async move { bus.publish(s, &id, b).await }
        };

        // Apollo 不可达：两封都留在账本里退避重试，没有放弃。
        let down = RecipientSource::apollo("http://127.0.0.1:1").unwrap();
        assert_eq!(crate::manager::dispatch(&db, &down, max_age, publish).await.unwrap(), 2);
        for id in &ids {
            let (attempts, handed, sent, failure, _) = ledger(*id).await;
            assert_eq!((attempts, handed, sent, failure), (1, false, false, None));
        }
        sqlx::query("UPDATE hermes.outbox SET next_attempt_at = now() WHERE id = ANY($1)")
            .bind(&ids)
            .execute(&db)
            .await
            .unwrap();

        // 管理端拿到的只有密文。
        let source = RecipientSource::apollo(&internal).unwrap();
        let account = jus_kernel::AccountId::new(ada as u64).unwrap();
        let sealed = source.seal(account, &["x".into()]).await.unwrap().unwrap();
        assert!(!sealed.contains("ada.") && !sealed.contains("Ada"));
        let opened: Sealed =
            serde_json::from_slice(&secret.unseal(&STANDARD.decode(&sealed).unwrap()).unwrap()).unwrap();
        assert_eq!(opened.to, email);

        // 独立的管理端（记回报 + 投递循环）与发信端跑起来。
        let manager = crate::manager::spawn(db.clone(), bus.clone());
        let dispatcher = crate::manager::spawn_dispatcher(db.clone(), bus.clone(), source, max_age);
        let dir = std::env::temp_dir().join(format!("hermes-e2e-apollo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("seal.key"), STANDARD.encode(secret.to_bytes())).unwrap();
        let _ = std::fs::remove_file(dir.join("sent.log"));
        let (port, received) = fake_smtp().await;
        let config = Config {
            smtp: relay(port),
            secret_key_file: dir.join("seal.key"),
            sent_log: dir.join("sent.log"),
        };
        let sender = tokio::spawn(Sender::new(bus.clone(), &config).unwrap().run());

        let mut settled = false;
        for _ in 0..100 {
            let (_, _, sent, _, _) = ledger(ids[0]).await;
            let (_, _, _, failure, _) = ledger(ids[1]).await;
            if sent && failure.is_some() {
                settled = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(settled, "有通知邮箱的发出，没有的放弃");
        assert_eq!(ledger(ids[1]).await.3.as_deref(), Some("no notification email"));
        let mails = received.lock().unwrap().clone();
        assert_eq!(mails.len(), 1);
        assert_eq!(mails[0].0, email);
        assert!(mails[0].1.contains("Hello Ada!") && mails[0].1.contains("sealed by Apollo"));
        for id in &ids {
            let row = ledger(*id).await.4;
            assert!(
                !row.contains("ada.") && !row.contains("Ada"),
                "账本里没有地址与称呼：{row}"
            );
        }

        server.abort();
        for task in [manager, dispatcher, sender] {
            task.abort();
        }
        sqlx::query("DELETE FROM apollo.account WHERE id = ANY($1)")
            .bind([ada, nobody])
            .execute(&db)
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
