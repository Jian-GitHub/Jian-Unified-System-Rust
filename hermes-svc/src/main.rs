//! Hermes 的独立进程。
//!
//! 用法：
//!   hermes --role=sender  [--config 路径]   家里的发信端：NATS → 本机 Postfix（不连数据库）
//!   hermes --role=manager [--config 路径] [--migrate-only]
//!                                           JP 上的控制面：迁移 hermes schema，声明拓扑、入账请求、经 Apollo 内部接口
//!                                           取封好的信交给总线、记回报、数死信、看心跳。--migrate-only：只迁移就退出
//!                                           （k8s 的 initContainer），不连 NATS
//!   hermes render --out <目录> [--users users.toml] [--mtls permissive|strict] [--dry-run]
//!                 [--gateway-sa 命名空间/SA] [--monitoring-sa 命名空间/SA] [--trust-domain 域] [--server-name 名字]
//!                 [--db-role-prefix 前缀]
//!                                           从通信地图（map.rs）生成 nats-server.conf（给了 --users 才生成）、
//!                                           istio-authz.yaml、db-roles.sql、services.md
//!   hermes nats-config <users.toml>         只打印 nats-server 的用户与权限片段
//!   hermes keygen-seal <私钥文件>            生成发信端的封装密钥对：私钥写进文件（0600），打印公钥
//!   hermes keygen-nkey <种子文件>            生成一个 NATS 用户的 NKey：种子写进文件（0600），打印公钥
//!
//! 配置路径：`--config`，否则 HERMES_CONFIG，否则 ./hermes.toml。
//!
//! 独立的管理端拥有 hermes schema：启动时自己迁移它（Apollo 的 schema 要先迁移好，外键指向 apollo.account）。
//! 按服务分数据库角色之后（`db-roles.sql`），迁移由 initContainer 以 `hermes_migrator` 跑 `--migrate-only`；
//! 主容器的运行时角色 `hermes` 没有 DDL 权限，启动时的迁移在已是最新时什么都不做（`hermes::db::migrate_schema`）。
//! 配置了 `[hermes_manager] apollo_internal_url` 才跑投递循环；本进程从不见明文收件地址。
//! 与寄宿在 jus-server 里的管理端同时运行无害：两边按同一套租约领取，每封信只交付一次。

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
    bus: Option<hermes::bus::Config>,
    sender: Option<hermes_svc::sender::Config>,
    /// 管理端：`apollo_internal_url`（投递循环经它取封好的信）与 `max_age_hours`。
    hermes_manager: Option<hermes_svc::manager::Config>,
    /// 管理端：配置了就在 `metrics_listen`（默认 0.0.0.0:9464）上暴露指标，含邮件发件箱积压
    /// （`hermes_outbox_pending`、`hermes_outbox_oldest_unsent_seconds`）、死信与发信端心跳。
    telemetry: Option<hermes::telemetry::Config>,
}

/// 管理端的连接池：只有入账、回报与逐封交付几条短语句，4 条连接足够。与通信地图里 hermes-manager 的
/// 数据库身份一致（角色的连接上限按它算，测试检查）。
const MANAGER_POOL: u32 = 4;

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
            print!("{}", hermes_svc::map::nats_config(&users).map_err(anyhow::Error::msg)?);
            Ok(())
        }
        Some("render") => render(&args[1..]),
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

/// `hermes render`：参数见文件头。生成物覆盖目录里的同名文件（都是生成的，不该手改）。
fn render(args: &[String]) -> anyhow::Result<()> {
    let mut o = hermes_svc::render::Options::default();
    let (mut out, mut users) = (None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || it.next().with_context(|| format!("{a} needs a value"));
        match a.as_str() {
            "--out" => out = Some(value()?.clone()),
            "--users" => users = Some(value()?.clone()),
            "--gateway-sa" => o.gateway_sa = value()?.clone(),
            "--monitoring-sa" => o.monitoring_sa = value()?.clone(),
            "--trust-domain" => o.trust_domain = value()?.clone(),
            "--server-name" => o.nats.name = value()?.clone(),
            "--db-role-prefix" => o.db_role_prefix = value()?.clone(),
            "--mtls" => {
                o.mtls = match value()?.as_str() {
                    "permissive" => hermes_svc::render::Mtls::Permissive,
                    "strict" => hermes_svc::render::Mtls::Strict,
                    m => bail!("--mtls {m:?}: expected permissive or strict"),
                }
            }
            "--dry-run" => o.dry_run = true,
            _ => bail!("unknown argument {a:?}; see the usage at the top of hermes-svc/src/main.rs"),
        }
    }
    let out = out.context("usage: hermes render --out <dir> [--users users.toml] ...")?;
    let users: Option<hermes_svc::map::NatsUsers> = match &users {
        Some(path) => {
            let text = std::fs::read_to_string(path).with_context(|| format!("read {path}"))?;
            Some(toml::from_str(&text).with_context(|| format!("parse {path}"))?)
        }
        None => None,
    };
    if users.is_none() {
        eprintln!("no --users: nats-server.conf is not rendered");
    }
    std::fs::create_dir_all(&out).with_context(|| format!("create {out}"))?;
    for (name, text) in hermes_svc::render::render(&o, users.as_ref()).map_err(anyhow::Error::msg)? {
        let path = Path::new(&out).join(name);
        std::fs::write(&path, text).with_context(|| format!("write {}", path.display()))?;
        println!("{}", path.display());
    }
    Ok(())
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
    let mut migrate_only = false;
    let mut path = std::env::var("HERMES_CONFIG").unwrap_or_else(|_| "hermes.toml".into());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if let Some(r) = a.strip_prefix("--role=") {
            role = Some(r.to_owned());
        } else if let Some(p) = a.strip_prefix("--config=") {
            path = p.to_owned();
        } else if a == "--config" {
            path = it.next().context("--config needs a path")?.clone();
        } else if a == "--migrate-only" {
            migrate_only = true;
        } else {
            bail!("unknown argument {a:?}; see the usage at the top of hermes-svc/src/main.rs");
        }
    }
    let text = std::fs::read_to_string(&path).with_context(|| format!("read {path}"))?;
    let config: Config = toml::from_str(&text).with_context(|| format!("parse {path}"))?;
    let bus = || async {
        let c = config.bus.as_ref().context("[bus] is required")?;
        hermes::bus::connect(c)
            .await
            .map_err(|e| anyhow::anyhow!("connect to NATS: {e}"))
    };
    match role.as_deref() {
        Some("sender") if !migrate_only => {
            let c = config
                .sender
                .as_ref()
                .context("[sender] is required for --role=sender")?;
            let sender =
                hermes_svc::sender::Sender::new(bus().await?, c).map_err(|e| anyhow::anyhow!("sender: {e}"))?;
            tracing::info!(relay = %c.smtp.host, port = c.smtp.port, "hermes sender started");
            tokio::select! {
                _ = sender.run() => {}
                _ = shutdown() => {}
            }
        }
        Some("manager") => {
            let url = config
                .database_url
                .clone()
                .context("database_url is required for --role=manager")?;
            let db = hermes::db::Config {
                max_connections: MANAGER_POOL,
                ..hermes::db::Config::new(url, "hermes-manager")
            };
            let db = hermes::db::connect(&db).await.context("connect to PostgreSQL")?;
            hermes::db::migrate_schema(&db, "hermes")
                .await
                .context("run hermes migrations")?;
            if migrate_only {
                tracing::info!("hermes schema migrated");
                return Ok(());
            }
            if let Some(t) = &config.telemetry {
                let handle = hermes::telemetry::metrics_only()?;
                let (listen, db) = (t.metrics_listen, db.clone());
                tokio::spawn(async move {
                    // 邮件账本归管理端所有：由它出积压指标（jus-server 退役后告警仍有数据）。
                    if let Err(e) = hermes::telemetry::serve_metrics(listen, handle, db, true).await {
                        tracing::error!(error = %e, "metrics endpoint stopped");
                    }
                });
            }
            let bus = bus().await?;
            let task = hermes_svc::manager::spawn(db.clone(), bus.clone());
            let apollo = config
                .hermes_manager
                .as_ref()
                .and_then(|m| Some((m.apollo_internal_url.as_deref()?, m.max_age())));
            let dispatcher = match apollo {
                Some((apollo, max_age)) => {
                    let source = hermes_svc::manager::RecipientSource::apollo(apollo).map_err(anyhow::Error::msg)?;
                    tracing::info!(apollo, "email goes over the bus; recipients come sealed from Apollo");
                    hermes_svc::manager::spawn_dispatcher(db, bus, source, max_age)
                }
                None => {
                    tracing::warn!("[hermes_manager] apollo_internal_url is not set: mail stays in the ledger");
                    tokio::spawn(std::future::pending())
                }
            };
            tracing::info!("hermes manager started");
            tokio::select! {
                _ = task => bail!("manager stopped"),
                _ = dispatcher => bail!("dispatcher stopped"),
                _ = shutdown() => {}
            }
        }
        _ => bail!("usage: hermes --role=manager [--migrate-only] | --role=sender [--config path]"),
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
    fn manager_pool_matches_the_map() {
        let db = hermes_svc::map::identity("hermes-manager").unwrap().db.unwrap();
        assert_eq!((db.schema, db.pool), ("hermes", super::MANAGER_POOL));
    }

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

        let manager: super::Config = toml::from_str(
            r#"
            database_url = "postgres://hermes@db/jus"
            [bus]
            url = "nats://nats.jus.svc:4222"
            name = "hermes-manager"
            [hermes_manager]
            apollo_internal_url = "http://apollo-internal.jus.svc:8081"
            "#,
        )
        .unwrap();
        let m = manager.hermes_manager.unwrap();
        assert!(m.seal_public_key.is_none() && m.max_age_hours == 72);
        assert!(hermes_svc::manager::RecipientSource::apollo(&m.apollo_internal_url.unwrap()).is_ok());
    }
}
