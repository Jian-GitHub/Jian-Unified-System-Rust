//! JUS 的组合根：读配置、连数据库、跑迁移、装配所有上下文、启动 HTTP。
//!
//! 用法：
//!   jus-server                  按 JUS_CONFIG（默认 ./jus.toml）启动
//!   jus-server keygen           生成一套新的密钥，粘贴进配置
//!
//! 所有上下文在同一个进程里，彼此直接调用 Rust 函数；HTTP 是唯一对外的门。

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::Context;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderValue, Method, header};
use serde::Deserialize;
use sqlx::postgres::PgPoolOptions;
use tower_http::cors::CorsLayer;

#[derive(Deserialize)]
struct Config {
    database_url: String,
    #[serde(default = "default_listen")]
    listen: SocketAddr,
    /// 允许跨源调用的前端地址（例如账户站与 Hephaestus）。
    #[serde(default)]
    cors_origins: Vec<String>,
    apollo: apollo::Config,
    /// 不配置就不挂载 Hephaestus。
    hephaestus: Option<hephaestus::Config>,
}

fn default_listen() -> SocketAddr {
    "0.0.0.0:8080".parse().expect("static address")
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .json()
        .init();

    if std::env::args().nth(1).as_deref() == Some("keygen") {
        keygen();
        return Ok(());
    }

    let path = std::env::var("JUS_CONFIG").unwrap_or_else(|_| "jus.toml".into());
    let text = std::fs::read_to_string(&path).with_context(|| format!("read {path}"))?;
    let config: Config = toml::from_str(&text).with_context(|| format!("parse {path}"))?;
    url_check(&config.apollo.frontend_url)?;
    if config.apollo.turnstile.is_none() {
        tracing::warn!("Turnstile is not configured: password login skips the human check");
    }

    let db = PgPoolOptions::new()
        .max_connections(20)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&config.database_url)
        .await
        .context("connect to PostgreSQL")?;
    sqlx::migrate!("../migrations")
        .run(&db)
        .await
        .context("run migrations")?;

    let apollo = apollo::Apollo::new(db.clone(), config.apollo)?;
    // 每个上下文自带请求体上限：Apollo 只收小 JSON，Hephaestus 要收表格文件。
    let mut app = apollo
        .router()
        .layer(DefaultBodyLimit::max(64 * 1024))
        .route("/healthz", axum::routing::get(|| async { "ok" }));
    if let Some(c) = config.hephaestus {
        app = app.merge(hephaestus::Hephaestus::new(db.clone(), apollo.clone(), c)?.router());
    }
    let app = app.layer(cors(&config.cors_origins)?);

    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    tracing::info!(listen = %config.listen, "jus-server started");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

fn url_check(raw: &str) -> anyhow::Result<()> {
    raw.parse::<axum::http::Uri>()
        .with_context(|| format!("invalid URL {raw}"))?;
    Ok(())
}

fn cors(origins: &[String]) -> anyhow::Result<CorsLayer> {
    let origins = origins
        .iter()
        .map(|o| HeaderValue::from_str(o))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(CorsLayer::new()
        .allow_origin(origins)
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::PATCH, Method::DELETE])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::IF_MATCH,
            "x-csrf-token".parse()?,
            "idempotency-key".parse()?,
        ])
        .expose_headers([header::ETAG, "x-request-id".parse()?])
        .allow_credentials(true))
}

fn keygen() {
    let (public, private) = apollo::crypto::Vault::generate();
    let random = || apollo::crypto::random_token();
    println!("[apollo.keys]");
    println!("email_public = \"{public}\"");
    println!("email_private = \"{private}\"");
    println!("email_index = \"{}\"", base64_of(random()));
    println!("signing = \"{}\"", apollo::crypto::Tokens::generate_seed());
    println!("cookie = \"{}\"", random());
}

/// 随机令牌本身就是 32 字节的 URL 安全 Base64；盲索引密钥要标准 Base64，这里转一下。
fn base64_of(token: String) -> String {
    use apollo::crypto::reencode_standard;
    reencode_standard(&token)
}

#[cfg(test)]
mod tests {
    #[test]
    fn example_config_parses() {
        let text = include_str!("../../jus.example.toml");
        let config: super::Config = toml::from_str(text).expect("jus.example.toml must stay valid");
        assert_eq!(config.apollo.sso_clients[0].scope, 4);
        assert!(config.hephaestus.is_some());
    }
}
