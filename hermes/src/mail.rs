//! 通知邮件。业务只把“给某个账户发什么”写进发件箱（与业务改动同一事务），
//! 投递循环在后台逐封领取到期的信（短事务写租约后立即提交），在事务之外查出收件地址、经 SMTP 发出，
//! 每封信的结果各自记一次。暂时失败按指数退避重试，直到超过最长投递时间；永久失败立即放弃。
//!
//! 与 Go 版的区别：不再关闭 TLS 证书校验；称呼与正文都转义成 HTML；密码只来自配置，不写进代码。
//!
//! 两条投递路径，同一张账本（`hermes.outbox`）：
//! - 直连：本进程查收件人、经 SMTP 发出（`spawn`）。没有配置管理端时用它，即今天的生产行为。
//! - 总线：业务经自己的事件发件箱发 `mail.requested.v1`（`request`），管理端记账、封装收件地址后发
//!   `mail.outbound.v1`，家里的发信端交给本机 Postfix 并回报 `mail.result.v1`（见 `manager`、`sender`）。

use std::time::Duration;

use jus_kernel::AccountId;
use lettre::message::{Mailbox, header::ContentType};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, PgPool, Row};
use time::OffsetDateTime;

use crate::bus::Outbox;

#[derive(Clone, Deserialize)]
pub struct Config {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    /// 用户名与密码要么都写，要么都不写（本机 Postfix 中继不认证）。
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    pub from: String,
    #[serde(default = "default_name")]
    pub display_name: String,
    /// false：465 端口直接 TLS；true：587 端口 STARTTLS。
    #[serde(default)]
    pub starttls: bool,
    /// false：明文 SMTP，只用于本机中继（例如家里发信端旁的 Postfix，127.0.0.1:2525）。
    #[serde(default = "default_tls")]
    pub tls: bool,
    /// 从入箱算起，暂时失败最多重试多少小时后放弃。RFC 5321 §4.5.4.1 对一般邮件建议 4–5 天；
    /// 通知信过了三天已失去意义，默认 72。
    #[serde(default = "default_max_age_hours")]
    pub max_age_hours: u64,
}

fn default_port() -> u16 {
    465
}
fn default_tls() -> bool {
    true
}
fn default_name() -> String {
    "Hermes".into()
}
fn default_max_age_hours() -> u64 {
    72
}

/// 每轮最多处理的封数。
pub(crate) const BATCH: usize = 20;
/// 单封信从领取到记下结果的上限。租约（5 分钟）远长于它，所以租约不会在发信途中过期。
const SEND_TIMEOUT: Duration = Duration::from_secs(120);

/// 把一封信放进发件箱。在调用方的事务里执行，业务回滚时信也不会发出。
pub async fn enqueue(
    conn: &mut PgConnection,
    account: AccountId,
    subject: &str,
    paragraphs: &[&str],
) -> sqlx::Result<()> {
    sqlx::query("INSERT INTO hermes.outbox (account_id, subject, paragraphs) VALUES ($1, $2, $3)")
        .bind(account.get() as i64)
        .bind(subject)
        .bind(serde_json::json!(paragraphs))
        .execute(conn)
        .await?;
    Ok(())
}

/// 业务请求发信的主题。载荷是 `MailRequest`，信封 id 即请求 id，管理端按它幂等入账。
pub const REQUESTED: &str = "mail.requested.v1";

/// `mail.requested.v1` 的载荷。只有账户，没有地址：地址由管理端向 Apollo 查。
#[derive(Debug, Serialize, Deserialize)]
pub struct MailRequest {
    pub account_id: i64,
    pub subject: String,
    pub paragraphs: Vec<String>,
    /// 信的种类，例如 `jquantum.job.started`，只用于统计与排障。
    pub kind: String,
}

/// 经总线请求发一封信：写进调用方自己的事件发件箱，与业务改动同一事务；由该服务的转发循环发到总线。
/// 不跨 schema 写 Hermes 的表，拆成独立服务后也成立。返回请求的消息 id。
pub async fn request(
    conn: &mut PgConnection,
    outbox: Outbox,
    account: AccountId,
    subject: &str,
    paragraphs: &[&str],
    kind: &str,
) -> sqlx::Result<String> {
    let payload = MailRequest {
        account_id: account.get() as i64,
        subject: subject.to_owned(),
        paragraphs: paragraphs.iter().map(|p| p.to_string()).collect(),
        kind: kind.to_owned(),
    };
    let payload = serde_json::to_value(payload).expect("plain struct serializes");
    outbox.enqueue(conn, REQUESTED, 1, &payload).await
}

/// `mail.outbound.v1`：管理端交给发信端的一封信。收件地址与正文只以封装（sealed box）的形式出现。
#[derive(Debug, Serialize, Deserialize)]
pub struct Outbound {
    /// 账本 id。发信端按它去重、回报。
    pub id: i64,
    /// 第几次交付（消息 id 的一部分）。
    pub attempt: i32,
    pub subject: String,
    /// Base64：`Sealed` 的 JSON 对发信端公钥的 sealed box。
    pub sealed: String,
    /// 过了这个时间就不再发：账本已按超时记为失败。
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// 封装的内容：只有发信端能打开。
#[derive(Serialize, Deserialize)]
pub struct Sealed {
    pub to: String,
    pub html: String,
}

/// `mail.result.v1`：发信端回报一封信的结局。原因里不含收件地址（发信端已抹去）。
#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct MailResult {
    pub id: i64,
    pub attempt: i32,
    /// `sent` 或 `failed`。暂时失败由发信端按退避重投，不回报。
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// `dead.mail.v1`：放弃投递的信，供运维查看与告警。不含收件地址与正文。
#[derive(Debug, Serialize, Deserialize)]
pub struct DeadLetter {
    pub id: i64,
    pub attempt: i32,
    pub subject: String,
    pub reason: String,
    /// `sender` 或 `manager`。
    pub by: String,
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// 正文：一句问候加若干段落，全部转义；段内换行保留为 `<br>`。
pub fn render(name: &str, paragraphs: &[String]) -> String {
    let mut html = format!("<div>Hello {}!</div>", escape(name));
    for p in paragraphs {
        html.push_str(&format!("<div>{}</div>", escape(p).replace('\n', "<br>")));
    }
    html
}

/// 收件人：通知邮箱的明文与称呼。
pub struct Recipient {
    pub email: String,
    pub name: String,
}

/// 收件人查询的结果：`Ok(None)` 表示账户确实没有通知邮箱（放弃这封信）；`Err` 是暂时故障（稍后重试）。
pub type Lookup = Result<Option<Recipient>, String>;

/// 一封待发的信。
pub struct Letter {
    pub to: String,
    pub subject: String,
    pub html: String,
}

/// 发信失败的两类。
#[derive(Debug)]
pub enum SendError {
    /// 稍后再试：4xx、连不上、TLS、超时、认证失败，以及查不到收件人时的数据库故障。
    Transient(String),
    /// 不再重试：收件地址无效，或服务器对这封信给出 5xx。
    Permanent(String),
}

/// 哪些 SMTP 回复码说明“这封信本身”发不出去。5xx 才是永久失败，但两类除外：
/// 50x（命令语法）与 53x（认证，RFC 4954）是我们这边配置或协议的问题，对每封信都一样，
/// 当成永久失败会把整箱信一起丢掉，所以按暂时失败重试，由积压指标告警。
fn permanent(code: Option<u16>) -> bool {
    matches!(code, Some(510..=529 | 540..=599))
}

fn classify(e: lettre::transport::smtp::Error) -> SendError {
    if permanent(e.status().map(u16::from)) {
        SendError::Permanent(e.to_string())
    } else {
        SendError::Transient(e.to_string())
    }
}

/// 一封信的结局。
pub(crate) enum Outcome {
    Sent,
    Failed(String),
    Retry(String),
}

/// 领取一封到期的信：写上 5 分钟租约后立即提交（单条语句即一个短事务），行锁不会跨过发信。
/// 同时把 next_attempt_at 推到租约末尾——上一版镜像只看 next_attempt_at，滚动发布期间也不会与本版重复领取。
/// 进程在发信途中退出时，租约到期后这封信会被任一副本重新领取。
pub(crate) async fn claim(db: &PgPool) -> sqlx::Result<Option<PgRow>> {
    sqlx::query(
        "UPDATE hermes.outbox SET lease_until = now() + interval '5 minutes',
           next_attempt_at = now() + interval '5 minutes'
         WHERE id = (SELECT id FROM hermes.outbox
                     WHERE sent_at IS NULL AND failure IS NULL AND next_attempt_at <= now()
                       AND (lease_until IS NULL OR lease_until < now())
                     ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED)
         RETURNING id, account_id, subject, paragraphs, attempts, created_at, handed_at",
    )
    .fetch_optional(db)
    .await
}

/// 记下一封信的结局并释放租约。暂时失败退避 min(2^attempts, 60) 分钟；超过最长投递时间就放弃。
/// 返回这封信是否已有定论（发出或放弃）。
pub(crate) async fn record(db: &PgPool, id: i64, outcome: &Outcome, max_age: Duration) -> sqlx::Result<bool> {
    let (sent, reason) = match outcome {
        Outcome::Sent => (true, None),
        Outcome::Failed(r) | Outcome::Retry(r) => (false, Some(r.as_str())),
    };
    let give_up_now = matches!(outcome, Outcome::Failed(_));
    sqlx::query_scalar(
        "UPDATE hermes.outbox SET attempts = attempts + 1, lease_until = NULL,
           sent_at = CASE WHEN $2 THEN now() END,
           next_attempt_at = now() + make_interval(mins => LEAST(1 << LEAST(attempts, 6), 60)),
           failure = CASE WHEN NOT $2 AND ($3 OR created_at < now() - make_interval(secs => $5)) THEN $4 END
         WHERE id = $1
         RETURNING sent_at IS NOT NULL OR failure IS NOT NULL",
    )
    .bind(id)
    .bind(sent)
    .bind(give_up_now)
    .bind(reason)
    .bind(max_age.as_secs_f64())
    .fetch_optional(db)
    .await
    .map(|done| done.unwrap_or(true))
}

/// 投递一轮：逐封领取到期的信，用 `recipient` 查出收件人（账户归 Apollo 管，由组合根注入），交给 `send`。
/// 每封的结局各自提交，后面的信出错不会让前面已发出的信重发。返回本轮领取的封数。
pub async fn deliver<L, F>(
    db: &PgPool,
    recipient: impl Fn(AccountId) -> L,
    max_age: Duration,
    send: impl Fn(Letter) -> F,
) -> sqlx::Result<usize>
where
    L: Future<Output = Lookup>,
    F: Future<Output = Result<(), SendError>>,
{
    let mut n = 0;
    while n < BATCH {
        let Some(row) = claim(db).await? else {
            break;
        };
        n += 1;
        let id: i64 = row.get("id");
        let outcome = match AccountId::new(row.get::<i64, _>("account_id") as u64) {
            None => Outcome::Failed("no notification email".into()),
            // 查询出错（数据库抖动等）只是暂时的；只有确实没有通知邮箱才放弃。
            Some(a) => match recipient(a).await {
                Err(e) => Outcome::Retry(format!("recipient lookup: {e}")),
                Ok(None) => Outcome::Failed("no notification email".into()),
                Ok(Some(to)) => {
                    let paragraphs: Vec<String> = serde_json::from_value(row.get("paragraphs")).unwrap_or_default();
                    let letter = Letter {
                        to: to.email,
                        subject: row.get("subject"),
                        html: render(&to.name, &paragraphs),
                    };
                    match tokio::time::timeout(SEND_TIMEOUT, send(letter)).await {
                        Ok(Ok(())) => Outcome::Sent,
                        Ok(Err(SendError::Permanent(r))) => Outcome::Failed(r),
                        Ok(Err(SendError::Transient(r))) => Outcome::Retry(r),
                        Err(_) => Outcome::Retry("send timed out".into()),
                    }
                }
            },
        };
        let done = record(db, id, &outcome, max_age).await?;
        match &outcome {
            Outcome::Sent => tracing::info!(target: "activity", action = "hermes.email.send", id, "email sent"),
            Outcome::Failed(reason) | Outcome::Retry(reason) => {
                let outcome = if done { "gave_up" } else { "retry" };
                if done {
                    metrics::counter!("hermes_mail_dead_total", "by" => "direct").increment(1);
                }
                tracing::warn!(target: "activity", action = "hermes.email.send", outcome, %reason, id, "email delivery failed");
            }
        }
    }
    sweep(db).await?;
    Ok(n)
}

/// 已发出或已放弃的信保留 30 天备查，之后删除。
pub(crate) async fn sweep(db: &PgPool) -> sqlx::Result<()> {
    sqlx::query(
        "DELETE FROM hermes.outbox WHERE (sent_at IS NOT NULL OR failure IS NOT NULL)
           AND created_at < now() - interval '30 days'",
    )
    .execute(db)
    .await?;
    Ok(())
}

/// 积压：尚未发出也未放弃的封数，以及其中最老一封已等待的秒数（没有积压时为 0）。供指标与告警。
pub async fn backlog(db: &PgPool) -> sqlx::Result<(i64, f64)> {
    sqlx::query_as(
        "SELECT count(*), COALESCE(EXTRACT(EPOCH FROM now() - min(created_at)), 0)::float8
         FROM hermes.outbox WHERE sent_at IS NULL AND failure IS NULL",
    )
    .fetch_one(db)
    .await
}

/// SMTP 连接。`tls = false` 只用于本机中继：不加密也不认证（地址仍在本机，不出网）。
pub(crate) fn transport(c: &Config) -> Result<AsyncSmtpTransport<Tokio1Executor>, lettre::transport::smtp::Error> {
    let mut builder = if !c.tls {
        AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&c.host)
    } else if c.starttls {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&c.host)?
    } else {
        AsyncSmtpTransport::<Tokio1Executor>::relay(&c.host)?
    };
    if let (Some(user), Some(password)) = (&c.username, &c.password) {
        builder = builder.credentials(Credentials::new(user.clone(), password.clone()));
    }
    Ok(builder.port(c.port).timeout(Some(Duration::from_secs(20))).build())
}

/// 发件人：`显示名 <地址>`。
pub(crate) fn sender_mailbox(c: &Config) -> Result<Mailbox, lettre::address::AddressError> {
    format!("{} <{}>", c.display_name, c.from).parse()
}

pub(crate) async fn send_one(
    mailer: &AsyncSmtpTransport<Tokio1Executor>,
    from: &Mailbox,
    l: Letter,
) -> Result<(), SendError> {
    let to: Mailbox =
        l.to.parse()
            .map_err(|e| SendError::Permanent(format!("recipient: {e}")))?;
    let message = Message::builder()
        .from(from.clone())
        .to(to)
        .subject(l.subject)
        .header(ContentType::TEXT_HTML)
        .body(l.html)
        .map_err(|e| SendError::Permanent(e.to_string()))?;
    mailer.send(message).await.map(|_| ()).map_err(classify)
}

/// 在后台持续投递。没有配置 SMTP 时信留在发件箱里，配置好之后再发。
pub fn spawn<L>(
    db: PgPool,
    recipient: impl Fn(AccountId) -> L + Send + Sync + 'static,
    config: Config,
) -> tokio::task::JoinHandle<()>
where
    L: Future<Output = Lookup> + Send,
{
    tokio::spawn(async move {
        let mailer = match transport(&config) {
            Ok(m) => m,
            Err(e) => {
                tracing::error!(error = %e, "invalid SMTP configuration; email delivery is off");
                return;
            }
        };
        let from = match sender_mailbox(&config) {
            Ok(m) => m,
            Err(e) => {
                tracing::error!(error = %e, "invalid sender address; email delivery is off");
                return;
            }
        };
        let max_age = Duration::from_secs(config.max_age_hours * 3600);
        let (mailer, from) = (&mailer, &from);
        let send = move |l| send_one(mailer, from, l);
        loop {
            match deliver(&db, &recipient, max_age, send).await {
                Ok(n) if n > 0 => continue,
                Ok(_) => {}
                Err(e) => tracing::error!(error = %e, "email outbox unavailable"),
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_bodies_are_escaped() {
        let html = render("<b>Eve</b>", &["Job <1> done\nok".into()]);
        assert_eq!(
            html,
            "<div>Hello &lt;b&gt;Eve&lt;/b&gt;!</div><div>Job &lt;1&gt; done<br>ok</div>"
        );
    }

    #[test]
    fn only_message_specific_5xx_is_permanent() {
        for code in [550, 551, 552, 553, 554, 521, 556, 541] {
            assert!(permanent(Some(code)), "{code}");
        }
        // 4xx 与连接、TLS、超时（无回复码）都是暂时的；认证（53x）与命令语法（50x）是配置问题，也重试。
        for code in [
            None,
            Some(421),
            Some(450),
            Some(451),
            Some(452),
            Some(500),
            Some(502),
            Some(530),
            Some(535),
        ] {
            assert!(!permanent(code), "{code:?}");
        }
    }

    const DAY: Duration = Duration::from_secs(72 * 3600);

    /// 一个账户。收件地址不在库里，由下面的假目录给出：测试因此不依赖 Apollo 的密钥。
    async fn account(db: &PgPool) -> i64 {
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

    /// 假的收件人目录：`jian` 有通知邮箱，其他账户没有。
    fn directory(jian: i64) -> impl Fn(AccountId) -> std::future::Ready<Lookup> {
        move |a: AccountId| {
            std::future::ready(Ok((a.get() as i64 == jian).then(|| Recipient {
                email: "jian@example.com".into(),
                name: "Jian".into(),
            })))
        }
    }

    async fn put(db: &PgPool, account: i64, subject: &str) -> i64 {
        let mut conn = db.acquire().await.unwrap();
        enqueue(&mut conn, AccountId::new(account as u64).unwrap(), subject, &["body"])
            .await
            .unwrap();
        sqlx::query_scalar("SELECT max(id) FROM hermes.outbox")
            .fetch_one(db)
            .await
            .unwrap()
    }

    /// (attempts, 已发出, 放弃原因, 仍持有租约, 推迟到将来)
    async fn state(db: &PgPool, id: i64) -> (i32, bool, Option<String>, bool, bool) {
        sqlx::query_as(
            "SELECT attempts, sent_at IS NOT NULL, failure, lease_until IS NOT NULL, next_attempt_at > now()
             FROM hermes.outbox WHERE id = $1",
        )
        .bind(id)
        .fetch_one(db)
        .await
        .unwrap()
    }

    async fn make_due(db: &PgPool, id: i64) {
        sqlx::query("UPDATE hermes.outbox SET next_attempt_at = now(), lease_until = NULL WHERE id = $1")
            .bind(id)
            .execute(db)
            .await
            .unwrap();
    }

    /// 记下收到的主题，按主题决定结果。
    fn recorder(
        seen: &std::sync::Mutex<Vec<String>>,
        result: impl Fn(&str) -> Result<(), SendError>,
    ) -> impl Fn(Letter) -> std::future::Ready<Result<(), SendError>> {
        move |l: Letter| {
            seen.lock().unwrap().push(l.subject.clone());
            std::future::ready(result(&l.subject))
        }
    }

    /// 各场景共用一个库、依次执行：deliver 会领取库里所有到期的信，并行的测试会互相干扰。
    #[tokio::test]
    async fn outbox_delivery() {
        let Ok(url) = std::env::var("JUS_TEST_DATABASE_URL") else {
            return;
        };
        let _serial = crate::TEST_DB.lock().await;
        let db = PgPool::connect(&url).await.unwrap();
        sqlx::migrate!("../migrations").run(&db).await.unwrap();
        // 别的测试留下的信先了结，免得被这里的回调领走。
        sqlx::query("UPDATE hermes.outbox SET failure = 'test reset' WHERE sent_at IS NULL AND failure IS NULL")
            .execute(&db)
            .await
            .unwrap();
        let jian = account(&db).await;
        let dir = directory(jian);
        let seen = std::sync::Mutex::new(Vec::new());
        let ok = |_: &str| Ok(());

        // 暂时失败：退避重试，释放租约；之后发出，收件人与称呼正确。
        let a = put(&db, jian, "transient").await;
        let n = deliver(&db, &dir, DAY, |_| async {
            Err(SendError::Transient("421 busy".into()))
        })
        .await
        .unwrap();
        assert_eq!(n, 1);
        assert_eq!(state(&db, a).await, (1, false, None, false, true), "失败后退避");
        make_due(&db, a).await;
        let html = std::sync::Mutex::new(String::new());
        deliver(&db, &dir, DAY, |l| {
            assert_eq!(l.to, "jian@example.com");
            *html.lock().unwrap() = l.html;
            async { Ok(()) }
        })
        .await
        .unwrap();
        assert!(html.lock().unwrap().contains("Hello Jian!"));
        assert_eq!(state(&db, a).await, (2, true, None, false, true));

        // 永久失败：立即放弃。
        let b = put(&db, jian, "permanent").await;
        deliver(&db, &dir, DAY, |_| async {
            Err(SendError::Permanent("550 no such user".into()))
        })
        .await
        .unwrap();
        assert_eq!(state(&db, b).await.2.as_deref(), Some("550 no such user"));

        // 查收件人时数据库出错：重试，而不是当成“没有通知邮箱”。
        let c = put(&db, jian, "lookup error").await;
        let broken = |_| std::future::ready(Err("pool timed out".to_owned()));
        deliver(&db, broken, DAY, recorder(&seen, ok)).await.unwrap();
        let (attempts, sent, failure, _, later) = state(&db, c).await;
        assert_eq!(
            (attempts, sent, failure, later),
            (1, false, None, true),
            "查询出错只是暂时的"
        );
        assert!(seen.lock().unwrap().is_empty());
        // 确实没有通知邮箱：放弃。
        let nobody = account(&db).await;
        let d = put(&db, nobody, "no email").await;
        deliver(&db, &dir, DAY, recorder(&seen, ok)).await.unwrap();
        assert_eq!(state(&db, d).await.2.as_deref(), Some("no notification email"));
        make_due(&db, c).await;
        deliver(&db, &dir, DAY, recorder(&seen, ok)).await.unwrap();
        assert!(state(&db, c).await.1);
        seen.lock().unwrap().clear();

        // 第二封信记录结果时出错：第一封已单独提交为已发出，不会再发。发信期间不持有行锁，
        // 所以发信回调里可以给表加约束（需要表级排它锁）。
        let first = put(&db, jian, "first").await;
        let second = put(&db, jian, "second").await;
        let err = deliver(&db, &dir, DAY, |l| {
            seen.lock().unwrap().push(l.subject.clone());
            let db = db.clone();
            async move {
                if l.subject == "second" {
                    sqlx::query("ALTER TABLE hermes.outbox ADD CONSTRAINT test_break CHECK (attempts = 0) NOT VALID")
                        .execute(&db)
                        .await
                        .unwrap();
                }
                Ok(())
            }
        })
        .await;
        assert!(err.is_err());
        sqlx::query("ALTER TABLE hermes.outbox DROP CONSTRAINT test_break")
            .execute(&db)
            .await
            .unwrap();
        assert!(state(&db, first).await.1, "第一封已记为发出");
        let (_, sent, _, leased, _) = state(&db, second).await;
        assert!(!sent && leased, "第二封仍在租约中");
        // 租约到期前没人能再领它；到期后任一副本都能领取，第一封不会重发。
        deliver(&db, &dir, DAY, recorder(&seen, ok)).await.unwrap();
        assert_eq!(*seen.lock().unwrap(), ["first", "second"]);
        sqlx::query(
            "UPDATE hermes.outbox SET lease_until = now() - interval '1 second', next_attempt_at = now() WHERE id = $1",
        )
        .bind(second)
        .execute(&db)
        .await
        .unwrap();
        deliver(&db, &dir, DAY, recorder(&seen, ok)).await.unwrap();
        assert_eq!(*seen.lock().unwrap(), ["first", "second", "second"]);
        assert!(state(&db, second).await.1);
        seen.lock().unwrap().clear();

        // 超过最长投递时间后，暂时失败也放弃。
        let old = put(&db, jian, "old").await;
        sqlx::query("UPDATE hermes.outbox SET created_at = now() - interval '73 hours' WHERE id = $1")
            .bind(old)
            .execute(&db)
            .await
            .unwrap();
        deliver(&db, &dir, DAY, |_| async {
            Err(SendError::Transient("421 busy".into()))
        })
        .await
        .unwrap();
        assert_eq!(state(&db, old).await.2.as_deref(), Some("421 busy"));

        // 两个副本同时投递：每封信只发一次。
        let ids = [
            put(&db, jian, "x1").await,
            put(&db, jian, "x2").await,
            put(&db, jian, "x3").await,
        ];
        let (r1, r2) = tokio::join!(
            deliver(&db, &dir, DAY, recorder(&seen, ok)),
            deliver(&db, &dir, DAY, recorder(&seen, ok))
        );
        assert_eq!(r1.unwrap() + r2.unwrap(), 3);
        let mut subjects = seen.lock().unwrap().clone();
        subjects.sort();
        assert_eq!(subjects, ["x1", "x2", "x3"]);
        for id in ids {
            assert!(state(&db, id).await.1);
        }

        // 积压指标：只剩一封未到期的信。
        let late = put(&db, jian, "late").await;
        sqlx::query(
            "UPDATE hermes.outbox SET created_at = now() - interval '10 minutes',
               next_attempt_at = now() + interval '1 hour' WHERE id = $1",
        )
        .bind(late)
        .execute(&db)
        .await
        .unwrap();
        let (pending, oldest) = backlog(&db).await.unwrap();
        assert_eq!(pending, 1);
        assert!((599.0..700.0).contains(&oldest), "{oldest}");

        sqlx::query("DELETE FROM apollo.account WHERE id = ANY($1)")
            .bind([jian, nobody])
            .execute(&db)
            .await
            .unwrap();
    }
}
