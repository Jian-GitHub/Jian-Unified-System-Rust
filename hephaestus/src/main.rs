//! hephaestus：Hephaestus 的收入 API 作为独立服务（BFF）。可以单独部署、单独回滚；Apollo 短暂停机时，
//! 已登录的用户照常读（写操作 60 秒后暂停），不会每个请求都失败。
//!
//! 用法（配置文件由 HEPHAESTUS_CONFIG 指定，默认 ./hephaestus.toml）：
//!   hephaestus                 启动服务
//!   hephaestus --migrate-only  只迁移 hephaestus schema 就退出（k8s 的 initContainer）
//!   hephaestus --version       打印版本就退出（镜像冒烟，不读配置、不连网络）
//!
//! 登录与会话全部经 Apollo 的内部接口（`[apollo] internal_url`，集群内的 `apollo-internal:8081`），
//! 本二进制不链接 Apollo 服务端。浏览器看到的接口、Cookie 与单体里完全相同：单体签发的会话 Cookie 直接可用，
//! 切换不需要重新登录。会话缓存与吊销的生效延迟见 `link.rs` 开头。
//!
//! 启动时不迁移：迁移由 initContainer 以 `--migrate-only` 先做（Apollo 的 schema 要已迁移，外键指向
//! `apollo.account`）。服务本身只检查本二进制认识的迁移都已应用，否则不就绪。
//!
//! 探针：`/healthz` 存活；`/readyz` 就绪：数据库可达、迁移齐全。Apollo 是否可达只报告、不影响就绪：
//! Apollo 停了，本服务仍能用缓存的会话服务读请求，摘掉它只会让情况更糟。

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, bail};
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use hephaestus::{ApolloLink, Hephaestus, Policy};
use hermes::telemetry;
use serde::Deserialize;
use serde_json::json;
use sqlx::PgPool;
use std::sync::Arc;
use tower_http::cors::CorsLayer;

const SCHEMA: &str = "hephaestus";

#[derive(Deserialize)]
struct Config {
    database_url: String,
    #[serde(default = "default_listen")]
    listen: SocketAddr,
    #[serde(default = "default_connections")]
    max_connections: u32,
    apollo: ApolloConfig,
    /// 与单体里相同的 `[hephaestus]` 段（含 `[hephaestus.aimerhq]`）。
    hephaestus: hephaestus::Config,
    /// NATS：本服务事件发件箱的转发（NATS 用户 `hephaestus`）。不配置就不转发，事件留在发件箱里。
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
    6
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let migrate_only = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => false,
        ["--migrate-only"] => true,
        ["--version"] => {
            println!("hephaestus {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        _ => bail!("usage: hephaestus [--migrate-only | --version]"),
    };
    let path = std::env::var("HEPHAESTUS_CONFIG").unwrap_or_else(|_| "hephaestus.toml".into());
    let text = std::fs::read_to_string(&path).with_context(|| format!("read {path}"))?;
    let config: Config = toml::from_str(&text).with_context(|| format!("parse {path}"))?;
    let (_guard, metrics) = if migrate_only {
        telemetry::logs_only();
        (None, None)
    } else {
        let (g, m) = telemetry::init(&config.telemetry, "hephaestus")?;
        (Some(g), Some(m))
    };
    let db = hermes::db::Config {
        max_connections: config.max_connections,
        ..hermes::db::Config::new(&config.database_url, "hephaestus")
    };
    let db = hermes::db::connect(&db).await.context("connect to PostgreSQL")?;
    if migrate_only {
        hermes::db::migrate_schema(&db, SCHEMA)
            .await
            .context("migrate the hephaestus schema")?;
        tracing::info!("hephaestus migrations done");
        return Ok(());
    }
    match hermes::db::pending(&db, SCHEMA).await {
        Ok(p) if p.is_empty() => {}
        Ok(p) => tracing::warn!(pending = ?p, "hephaestus migrations are not applied yet: not ready"),
        Err(e) => tracing::warn!(error = %e, "cannot read the hephaestus migrations: not ready"),
    }

    let cors = cors(&config.hephaestus)?;
    let link = ApolloLink::http(&config.apollo.internal_url, Policy::default())?;
    let h = Hephaestus::new(db.clone(), link, config.hephaestus)?;
    match &config.bus {
        Some(c) => {
            let bus = hermes::bus::connect(c)
                .await
                .map_err(|e| anyhow::anyhow!("connect to NATS: {e}"))?;
            // 与单体的转发并存无害（租约 + 消息 id 去重）。
            drop(hermes::outbox::Outbox::new(SCHEMA).spawn(db.clone(), bus));
        }
        None => tracing::info!("bus is not configured: hephaestus events stay in the outbox"),
    }

    let probes = Probes {
        db: db.clone(),
        h: h.clone(),
    };
    // 探针不进访问日志与 RED 指标。
    let app = h
        .router()
        .route_layer(axum::middleware::from_fn(telemetry::observe))
        .layer(cors)
        .merge(probes.router());
    if let Some(handle) = metrics {
        let (listen, db) = (config.telemetry.metrics_listen, db.clone());
        tokio::spawn(async move {
            if let Err(e) = telemetry::serve_metrics(listen, handle, db, false).await {
                tracing::error!(error = %e, "metrics endpoint stopped");
            }
        });
    }
    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind {}", config.listen))?;
    tracing::info!(listen = %config.listen, "hephaestus started");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(hermes::http::shutdown())
        .await?;
    tracing::info!("hephaestus stopped");
    Ok(())
}

/// 跨源调用：与单体的 CORS 相同，只允许 `[hephaestus]` 的前端源（`public_url` 与 `origins`）。
fn cors(c: &hephaestus::Config) -> anyhow::Result<CorsLayer> {
    let origins = std::iter::once(c.public_url.trim_end_matches('/'))
        .chain(c.origins.iter().map(String::as_str))
        .map(HeaderValue::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(CorsLayer::new()
        .allow_origin(origins)
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::PATCH, Method::DELETE])
        .allow_headers([
            header::CONTENT_TYPE,
            header::IF_MATCH,
            "x-csrf-token".parse()?,
            "idempotency-key".parse()?,
        ])
        .expose_headers([header::ETAG, "x-request-id".parse()?])
        .allow_credentials(true))
}

/// 存活与就绪探针。
#[derive(Clone)]
struct Probes {
    db: PgPool,
    h: Arc<Hephaestus>,
}

impl Probes {
    fn router(self) -> axum::Router {
        axum::Router::new()
            .route("/healthz", get(|| async { "ok" }))
            .route("/readyz", get(ready))
            .with_state(self)
    }
}

/// 就绪：数据库可达且迁移齐全。Apollo 可达与否只报告（`apollo`）。
async fn ready(State(p): State<Probes>) -> impl IntoResponse {
    let pending = tokio::time::timeout(Duration::from_secs(2), hermes::db::pending(&p.db, SCHEMA));
    let (pending, apollo) = tokio::join!(pending, p.h.apollo_reachable());
    let (database, migrations) = match pending {
        Ok(Ok(versions)) => (true, Some(versions)),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "readiness: database check failed");
            (false, None)
        }
        Err(_) => (false, None),
    };
    let ready = database && migrations.as_ref().is_some_and(Vec::is_empty);
    let body = json!({
        "ready": ready,
        "database": database,
        "migrations_pending": migrations,
        "apollo": apollo,
    });
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use serde_json::Value;
    use sqlx::postgres::PgConnectOptions;
    use sqlx::{AssertSqlSafe, Executor};
    use std::str::FromStr;
    use tower::ServiceExt;

    const EXAMPLE: &str = r#"
        database_url = "postgres://hephaestus:x@postgres.jus.svc:5432/jus"
        [apollo]
        internal_url = "http://127.0.0.1:9"
        [hephaestus]
        authorize_url = "https://account.example.com/authorize"
        public_url = "https://hephaestus.example.com"
        state_secret = "0123456789abcdef0123456789abcdef"
        origins = ["https://hephaestus.example.com"]
        [hephaestus.aimerhq]
        owner = "A"
        [bus]
        url = "nats://nats.jus.svc:4222"
        name = "hephaestus"
    "#;

    #[test]
    fn config_parses_with_defaults() {
        let c: Config = toml::from_str(EXAMPLE).unwrap();
        assert_eq!((c.max_connections, c.listen.port()), (6, 8080));
        assert_eq!(c.hephaestus.client_id, "hephaestus");
        assert!(c.hephaestus.aimerhq.is_some() && c.bus.is_some());
        drop(cors(&c.hephaestus).unwrap());
        assert!(ApolloLink::http("apollo-internal:8081", Policy::default()).is_err());
    }

    /// 新库：hephaestus 的迁移没跑时不就绪；`--migrate-only` 做的事之后就绪；Apollo 不可达只报告。
    #[tokio::test]
    async fn readiness_waits_for_migrations_not_apollo() {
        let Ok(url) = std::env::var("JUS_TEST_DATABASE_URL") else {
            return;
        };
        let name = "hephaestus_ready";
        let admin = PgPool::connect(&url).await.unwrap();
        let reset = format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)");
        admin.execute(AssertSqlSafe(reset.clone())).await.unwrap();
        admin
            .execute(AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .await
            .unwrap();
        let db = PgPool::connect_with(PgConnectOptions::from_str(&url).unwrap().database(name))
            .await
            .unwrap();
        hermes::db::migrate_schema(&db, "apollo").await.unwrap();
        let c: Config = toml::from_str(EXAMPLE).unwrap();
        let link = ApolloLink::http(&c.apollo.internal_url, Policy::default()).unwrap();
        let probes = Probes {
            db: db.clone(),
            h: Hephaestus::new(db.clone(), link, c.hephaestus).unwrap(),
        };
        let readyz = async || {
            let res = probes
                .clone()
                .router()
                .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = res.status();
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            (status, serde_json::from_slice::<Value>(&bytes).unwrap())
        };
        let (status, body) = readyz().await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(
            (body["database"].clone(), body["apollo"].clone()),
            (json!(true), json!(false))
        );

        hermes::db::migrate_schema(&db, SCHEMA).await.unwrap();
        let (status, body) = readyz().await;
        assert_eq!(status, StatusCode::OK, "Apollo 不可达不影响就绪：{body}");
        assert_eq!(body["migrations_pending"], json!([]));

        db.close().await;
        admin.execute(AssertSqlSafe(reset)).await.unwrap();
    }
}
