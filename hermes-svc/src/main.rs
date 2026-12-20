//! Hermes 的独立进程。
//!
//! 用法：
//!   hermes --role=sender  [--config 路径]   家里的发信端：NATS → 本机 Postfix（不连数据库）
//!   hermes --role=manager [--config 路径]   JP 上的控制面：声明拓扑、入账请求、记回报、数死信、看心跳
//!   hermes nats-config <users.toml>         生成 nats-server 的用户与权限片段
//!   hermes keygen-seal <私钥文件>            生成发信端的封装密钥对：私钥写进文件（0600），打印公钥
//!   hermes keygen-nkey <种子文件>            生成一个 NATS 用户的 NKey：种子写进文件（0600），打印公钥
//!
//! 配置路径：`--config`，否则 HERMES_CONFIG，否则 ./hermes.toml。
//!
//! 独立的管理端这一阶段不跑投递循环：查收件人还需要进程内的 Apollo（以后改为经 HTTP 查询）。
//! 投递循环寄宿在 jus-server 里；同时运行两者无害，信只由 jus-server 交付。迁移也由 jus-server 执行。

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{Context, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;

#[derive(Deserialize)]
struct Config {
    /// 管理端需要；发信端不连数据库。
    database_url: Option<String>,
    bus: hermes::bus::Config,
    sender: Option<hermes_svc::sender::Config>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize, usage: &str| args.get(i).cloned().with_context(|| format!("usage: {usage}"));
    match args.first().map(String::as_str) {
        Some("nats-config") => {
            let path = arg(1, "hermes nats-config <users.toml>")?;
            let text = std::fs::read_to_string(&path).with_context(|| format!("read {path}"))?;
            let users = toml::from_str(&text).with_context(|| format!("parse {path}"))?;
            print!(
                "{}",
                hermes_svc::topology::nats_config(&users).map_err(anyhow::Error::msg)?
            );
            Ok(())
        }
        Some("keygen-seal") => {
            let path = arg(1, "hermes keygen-seal <secret-key-file>")?;
            let secret = crypto_box::SecretKey::generate(&mut crypto_box::aead::OsRng);
            write_secret(Path::new(&path), &STANDARD.encode(secret.to_bytes()))?;
            println!(
                "seal_public_key = \"{}\"",
                STANDARD.encode(secret.public_key().as_bytes())
            );
            Ok(())
        }
        Some("keygen-nkey") => {
            let path = arg(1, "hermes keygen-nkey <seed-file>")?;
            let pair = nkeys::KeyPair::new_user();
            write_secret(Path::new(&path), &pair.seed()?)?;
            println!("{}", pair.public_key());
            Ok(())
        }
        _ => run(&args).await,
    }
}

/// 写私密文件：新建、权限 0600，已存在就拒绝（不覆盖已在用的密钥）。
fn write_secret(path: &Path, text: &str) -> anyhow::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    writeln!(file, "{text}")?;
    Ok(())
}

async fn run(args: &[String]) -> anyhow::Result<()> {
    let mut role = None;
    let mut path = std::env::var("HERMES_CONFIG").unwrap_or_else(|_| "hermes.toml".into());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if let Some(r) = a.strip_prefix("--role=") {
            role = Some(r.to_owned());
        } else if let Some(p) = a.strip_prefix("--config=") {
            path = p.to_owned();
        } else if a == "--config" {
            path = it.next().context("--config needs a path")?.clone();
        } else {
            bail!("unknown argument {a:?}; see the usage at the top of hermes-svc/src/main.rs");
        }
    }
    let text = std::fs::read_to_string(&path).with_context(|| format!("read {path}"))?;
    let config: Config = toml::from_str(&text).with_context(|| format!("parse {path}"))?;
    let bus = hermes::bus::connect(&config.bus)
        .await
        .map_err(|e| anyhow::anyhow!("connect to NATS: {e}"))?;
    match role.as_deref() {
        Some("sender") => {
            let c = config.sender.context("[sender] is required for --role=sender")?;
            let sender = hermes_svc::sender::Sender::new(bus, &c).map_err(|e| anyhow::anyhow!("sender: {e}"))?;
            tracing::info!(relay = %c.smtp.host, port = c.smtp.port, "hermes sender started");
            tokio::select! {
                _ = sender.run() => {}
                _ = shutdown() => {}
            }
        }
        Some("manager") => {
            let url = config
                .database_url
                .context("database_url is required for --role=manager")?;
            let db = hermes::db::connect(&hermes::db::Config::new(url, "hermes-manager"))
                .await
                .context("connect to PostgreSQL")?;
            tracing::warn!("standalone manager: recipient lookup is not available here, so it does not hand mail over");
            let task = hermes_svc::manager::spawn(db, bus);
            tracing::info!("hermes manager started");
            tokio::select! {
                _ = task => bail!("manager stopped"),
                _ = shutdown() => {}
            }
        }
        _ => bail!("usage: hermes --role=manager|sender [--config path]"),
    }
    tracing::info!("hermes stopped");
    Ok(())
}

/// SIGTERM 或 Ctrl-C。发信途中退出的那封信没有确认，按退避重投（已发日志挡住已发出的）。
async fn shutdown() {
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            s.recv().await;
            return;
        }
        std::future::pending::<()>().await
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term => {}
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn example_configs_parse() {
        let sender: super::Config = toml::from_str(
            r#"
            [bus]
            url = "wss://nats.example.com:443"
            nkey_file = "/etc/hermes/nkey.seed"
            name = "hermes-sender"

            [sender]
            secret_key_file = "/etc/hermes/seal.key"
            [sender.smtp]
            host = "127.0.0.1"
            port = 2525
            tls = false
            from = "noreply@example.com"
            "#,
        )
        .unwrap();
        let smtp = &sender.sender.unwrap().smtp;
        assert!(!smtp.tls && smtp.username.is_none());
        assert!(sender.database_url.is_none());
    }
}
