//! Hermes：通知邮件。业务只把“给某个账户发什么”写进发件箱（与业务改动同一事务），
//! 投递循环在后台取出到期的信，向 Apollo 解密收件地址，经 SMTP 发出；失败按指数退避重试。
//!
//! 与 Go 版的区别：不再关闭 TLS 证书校验；称呼与正文都转义成 HTML；密码只来自配置，不写进代码。

use std::sync::Arc;
use std::time::Duration;

use apollo::Apollo;
use jus_kernel::AccountId;
use lettre::message::{Mailbox, header::ContentType};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::Deserialize;
use sqlx::{PgConnection, PgPool, Row};

#[derive(Clone, Deserialize)]
pub struct Config {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub username: String,
    pub password: String,
    pub from: String,
    #[serde(default = "default_name")]
    pub display_name: String,
    /// false：465 端口直接 TLS；true：587 端口 STARTTLS。
    #[serde(default)]
    pub starttls: bool,
}

fn default_port() -> u16 {
    465
}
fn default_name() -> String {
    "Hermes".into()
}

const MAX_ATTEMPTS: i32 = 8;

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

/// 一封待发的信。
pub struct Letter {
    pub to: String,
    pub subject: String,
    pub html: String,
}

/// 投递一轮：取出到期的信，逐封交给 `send`。返回本轮处理的封数。
pub async fn deliver<F>(db: &PgPool, apollo: &Apollo, send: impl Fn(Letter) -> F) -> sqlx::Result<usize>
where
    F: Future<Output = Result<(), String>>,
{
    let mut tx = db.begin().await?;
    let due = sqlx::query(
        "SELECT id, account_id, subject, paragraphs, attempts FROM hermes.outbox
         WHERE sent_at IS NULL AND failure IS NULL AND next_attempt_at <= now()
         ORDER BY id LIMIT 20 FOR UPDATE SKIP LOCKED",
    )
    .fetch_all(&mut *tx)
    .await?;
    for row in &due {
        let id: i64 = row.get("id");
        let attempts: i32 = row.get("attempts");
        let account = AccountId::new(row.get::<i64, _>("account_id") as u64);
        let target = match account {
            Some(a) => apollo::account::notification_target(apollo, a).await.ok().flatten(),
            None => None,
        };
        let Some((email, name)) = target else {
            sqlx::query("UPDATE hermes.outbox SET failure = 'no notification email' WHERE id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            continue;
        };
        let paragraphs: Vec<String> = serde_json::from_value(row.get("paragraphs")).unwrap_or_default();
        let letter = Letter {
            to: email.expose().to_owned(),
            subject: row.get("subject"),
            html: render(&name, &paragraphs),
        };
        match send(letter).await {
            Ok(()) => {
                sqlx::query("UPDATE hermes.outbox SET sent_at = now(), attempts = attempts + 1 WHERE id = $1")
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                tracing::info!(target: "activity", action = "hermes.email.send", id, "email sent");
            }
            Err(reason) => {
                let give_up = attempts + 1 >= MAX_ATTEMPTS;
                let outcome = if give_up { "gave_up" } else { "retry" };
                tracing::warn!(target: "activity", action = "hermes.email.send", outcome, %reason, id, "email delivery failed");
                sqlx::query(
                    "UPDATE hermes.outbox SET attempts = attempts + 1,
                       next_attempt_at = now() + make_interval(mins => (1 << LEAST(attempts, 10))::int),
                       failure = CASE WHEN $2 THEN $3 END
                     WHERE id = $1",
                )
                .bind(id)
                .bind(give_up)
                .bind(reason)
                .execute(&mut *tx)
                .await?;
            }
        }
    }
    tx.commit().await?;
    // 已发出或已放弃的信保留 30 天备查。
    sqlx::query(
        "DELETE FROM hermes.outbox WHERE (sent_at IS NOT NULL OR failure IS NOT NULL)
           AND created_at < now() - interval '30 days'",
    )
    .execute(db)
    .await?;
    Ok(due.len())
}

fn transport(c: &Config) -> Result<AsyncSmtpTransport<Tokio1Executor>, lettre::transport::smtp::Error> {
    let builder = if c.starttls {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&c.host)?
    } else {
        AsyncSmtpTransport::<Tokio1Executor>::relay(&c.host)?
    };
    Ok(builder
        .port(c.port)
        .credentials(Credentials::new(c.username.clone(), c.password.clone()))
        .timeout(Some(Duration::from_secs(20)))
        .build())
}

async fn send_one(mailer: &AsyncSmtpTransport<Tokio1Executor>, from: &Mailbox, l: Letter) -> Result<(), String> {
    let to: Mailbox = l.to.parse().map_err(|e| format!("recipient: {e}"))?;
    let message = Message::builder()
        .from(from.clone())
        .to(to)
        .subject(l.subject)
        .header(ContentType::TEXT_HTML)
        .body(l.html)
        .map_err(|e| e.to_string())?;
    mailer.send(message).await.map(|_| ()).map_err(|e| e.to_string())
}

/// 在后台持续投递。没有配置 SMTP 时信留在发件箱里，配置好之后再发。
pub fn spawn(db: PgPool, apollo: Arc<Apollo>, config: Config) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mailer = match transport(&config) {
            Ok(m) => m,
            Err(e) => {
                tracing::error!(error = %e, "invalid SMTP configuration; email delivery is off");
                return;
            }
        };
        let from: Mailbox = match format!("{} <{}>", config.display_name, config.from).parse() {
            Ok(m) => m,
            Err(e) => {
                tracing::error!(error = %e, "invalid sender address; email delivery is off");
                return;
            }
        };
        let (mailer, from) = (&mailer, &from);
        let send = move |l| send_one(mailer, from, l);
        loop {
            match deliver(&db, &apollo, send).await {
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

    #[tokio::test]
    async fn outbox_retries_then_delivers() {
        let Ok(url) = std::env::var("JUS_TEST_DATABASE_URL") else {
            return;
        };
        let db = PgPool::connect(&url).await.unwrap();
        sqlx::migrate!("../migrations").run(&db).await.unwrap();
        let apollo = Apollo::new(db.clone(), apollo::Config::ephemeral("https://id.test")).unwrap();
        // 一个有通知邮箱的账户
        let id: i64 = sqlx::query_scalar("SELECT nextval('apollo.account_id')")
            .fetch_one(&db)
            .await
            .unwrap();
        let account = AccountId::new(id as u64).unwrap();
        let sealed = apollo::account::seal_for_tests(&apollo, "jian@example.com");
        sqlx::query(
            "INSERT INTO apollo.account (id, language, notification_email, given_name) VALUES ($1, 'en', $2, 'Jian')",
        )
        .bind(id)
        .bind(sealed)
        .execute(&db)
        .await
        .unwrap();
        let mut conn = db.acquire().await.unwrap();
        enqueue(&mut conn, account, "Job finished", &["Your job is done."])
            .await
            .unwrap();

        deliver(&db, &apollo, |_| async { Err::<(), _>("smtp down".to_string()) })
            .await
            .unwrap();
        let (attempts, due_later): (i32, bool) =
            sqlx::query_as("SELECT attempts, next_attempt_at > now() FROM hermes.outbox WHERE account_id = $1")
                .bind(id)
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!((attempts, due_later), (1, true), "失败后退避");

        sqlx::query("UPDATE hermes.outbox SET next_attempt_at = now() WHERE account_id = $1")
            .bind(id)
            .execute(&db)
            .await
            .unwrap();
        let seen = std::sync::Mutex::new(Vec::new());
        deliver(&db, &apollo, |l| {
            seen.lock().unwrap().push((l.to, l.html));
            async { Ok(()) }
        })
        .await
        .unwrap();
        let seen = seen.into_inner().unwrap();
        assert!(
            seen.iter()
                .any(|(to, html)| to == "jian@example.com" && html.contains("Hello Jian!"))
        );
        sqlx::query("DELETE FROM apollo.account WHERE id = $1")
            .bind(id)
            .execute(&db)
            .await
            .unwrap();
    }
}
