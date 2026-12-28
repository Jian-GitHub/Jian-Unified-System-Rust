//! argus：监控面板的后端，独立服务。
//!
//! 用法（配置文件由 ARGUS_CONFIG 指定，默认 ./argus.toml）：
//!   argus                 启动服务
//!   argus --migrate-only  只迁移 argus schema 就退出（k8s 的 initContainer）
//!   argus --version       打印版本就退出（镜像冒烟，不读配置、不连网络）
//!
//! 探针：`/healthz` 存活；`/readyz` 就绪：数据库可达、迁移齐全。Apollo 是否可达不影响就绪。

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, bail};
use argus::{Argus, EVENTS};
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use hermes::telemetry;
use serde::Deserialize;
use sqlx::PgPool;

const SCHEMA: &str = "argus";

#[derive(Deserialize)]
struct Config {
    database_url: String,
    #[serde(default = "default_listen")]
    listen: SocketAddr,
    #[serde(default = "default_connections")]
    max_connections: u32,
    apollo: ApolloConfig,
    argus: argus::Config,
    /// NATS：告警邮件的请求经事件发件箱由它转发。不配置时留在发件箱里，Webhook 不受影响。
    bus: Option<hermes::bus::Config>,
    #[serde(default)]
    telemetry: telemetry::Config,
}

#[derive(Deserialize)]
struct ApolloConfig {
    /// Apollo 内部接口的地址，例如 `http://apollo-internal.jus.svc:8081`。
    internal_url: String,
}

fn default_listen() -> SocketAddr {
    "0.0.0.0:8080".parse().expect("static address")
}
fn default_connections() -> u32 {
    4
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let migrate_only = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => false,
        ["--migrate-only"] => true,
        ["--version"] => {
            println!("argus {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        _ => bail!("usage: argus [--migrate-only | --version]"),
    };
    let path = std::env::var("ARGUS_CONFIG").unwrap_or_else(|_| "argus.toml".into());
    let text = std::fs::read_to_string(&path).with_context(|| format!("read {path}"))?;
    let config: Config = toml::from_str(&text).with_context(|| format!("parse {path}"))?;
    let telemetry = if migrate_only {
        telemetry::logs_only();
        None
    } else {
        Some(telemetry::init(&config.telemetry, "argus")?)
    };
    let db = hermes::db::connect(&hermes::db::Config {
        max_connections: config.max_connections,
        ..hermes::db::Config::new(&config.database_url, "argus")
    })
    .await
    .context("connect to PostgreSQL")?;
    if migrate_only {
        hermes::db::migrate_schema(&db, SCHEMA)
            .await
            .context("migrate the argus schema")?;
        tracing::info!("argus migrations done");
        return Ok(());
    }

    let argus = Argus::new(db.clone(), &config.apollo.internal_url, config.argus).await?;
    argus.spawn();
    match config.bus {
        // 总线连不上不能挡住面板启动：监控要在别的东西都坏了的时候还活着。后台一直重试。
        Some(c) => {
            let db = db.clone();
            tokio::spawn(async move {
                loop {
                    match hermes::bus::connect(&c).await {
                        Ok(bus) => {
                            let _ = EVENTS.spawn(db, bus).await;
                            return;
                        }
                        Err(e) => tracing::warn!(error = %e, "cannot connect to NATS; retrying"),
                    }
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
            });
        }
        None => tracing::info!("bus is not configured: mail alerts stay in the outbox"),
    }

    // 探针不进访问日志与 RED 指标。
    let app = argus
        .router()
        .route_layer(axum::middleware::from_fn(telemetry::observe))
        .merge(
            axum::Router::new()
                .route("/healthz", get(|| async { "ok" }))
                .route("/readyz", get(ready))
                .with_state(db.clone()),
        );
    let _guard = telemetry.map(|(guard, handle)| {
        let listen = config.telemetry.metrics_listen;
        tokio::spawn(async move {
            if let Err(e) = telemetry::serve_metrics(listen, handle, db, false).await {
                tracing::error!(error = %e, "metrics endpoint stopped");
            }
        });
        guard
    });
    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind {}", config.listen))?;
    tracing::info!(listen = %config.listen, "argus started");
    // 实时推送是长连接，优雅退出会一直等它：给 5 秒，之后直接结束，浏览器会自己重连。
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).with_graceful_shutdown(
        async move {
            hermes::http::shutdown().await;
            let _ = tx.send(());
        },
    );
    tokio::select! {
        r = server => r?,
        _ = async { let _ = rx.await; tokio::time::sleep(Duration::from_secs(5)).await } => {}
    }
    tracing::info!("argus stopped");
    Ok(())
}

async fn ready(State(db): State<PgPool>) -> StatusCode {
    match tokio::time::timeout(Duration::from_secs(2), hermes::db::pending(&db, SCHEMA)).await {
        Ok(Ok(p)) if p.is_empty() => StatusCode::OK,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_parses_with_defaults() {
        let c: Config = toml::from_str(
            r#"
            database_url = "postgres://postgres.jus.svc:5432/jus"
            [apollo]
            internal_url = "http://apollo-internal.jus.svc:8081"
            [argus]
            authorize_url = "https://account.example.com/authorize"
            public_url = "https://argus.example.com"
            agent_url = "https://argus-api.example.com"
            state_secret = "0123456789abcdef0123456789abcdef"
            cluster_owner = 1
            "#,
        )
        .unwrap();
        assert_eq!((c.max_connections, c.listen.port()), (4, 8080));
        assert_eq!((c.argus.client_id.as_str(), c.argus.language.as_str()), ("argus", "zh"));
        assert_eq!(c.argus.agent_dir, "/usr/local/share/argus-agent");
    }
}
