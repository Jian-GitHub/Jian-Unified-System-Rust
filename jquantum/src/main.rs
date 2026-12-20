//! jquantum-api：JQuantum 的 HTTP 接口作为独立服务。可以单独部署、单独回滚，Apollo 停了也照常服务。
//!
//! 用法（配置文件由 JQUANTUM_CONFIG 指定，默认 ./jquantum-api.toml）：
//!   jquantum-api                 启动服务
//!   jquantum-api --migrate-only  只迁移 jquantum schema 就退出（k8s 的 initContainer）
//!   jquantum-api --version       打印版本就退出（镜像冒烟，不读配置、不连网络）
//!
//! 认证永远是本地验签（`auth::Auth::Guard`）：公钥从 Apollo 的 JWKS 地址拉取并缓存（每 10 分钟重拉），
//! 吊销跟随 NATS KV，快照存进 jquantum schema。所以 `[auth] jwks_url` 与 `[bus]` 都必须配置，否则拒绝启动：
//!
//! | 进程           | 认证方式                | 需要                                 |
//! |----------------|-------------------------|--------------------------------------|
//! | jus-server     | in_process（默认）      | 无                                   |
//! | jus-server     | shadow（`[jquantum]`）  | `[bus]`；Apollo 的 publish_revocations |
//! | jquantum-api   | guard（唯一）           | `[auth] jwks_url`、`[bus]`            |
//!
//! 不跑计算节点：同一文件里的 `[worker]` 被忽略，计算节点仍是 `jus-server worker`。
//!
//! 启动时不迁移：迁移由 initContainer 以 `--migrate-only` 先做（Apollo、Hephaestus 的 schema 要已迁移，
//! jquantum 的表以它们为模板）。服务本身只检查本二进制认识的迁移都已应用，否则不就绪。
//!
//! 探针：`/healthz` 存活（进程在就回 ok）；`/readyz` 就绪：数据库可达、迁移齐全、JWKS 至少装载过一次。
//! 吊销快照的新旧只报告、不影响就绪：快照过旧时普通读取照常，只有敏感操作回 503。

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, bail};
use apollo_guard::{Revocations, Verifier};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use hermes::telemetry;
use jquantum::auth::{Auth, Guard};
use serde::Deserialize;
use serde_json::json;
use sqlx::PgPool;

const SCHEMA: &str = "jquantum";

#[derive(Deserialize)]
struct Config {
    database_url: String,
    #[serde(default = "default_listen")]
    listen: SocketAddr,
    /// 连接池上限。接口只做小查询，计算节点另有自己的池。
    #[serde(default = "default_connections")]
    max_connections: u32,
    /// 本地验签：issuer 与 Apollo 的 `[apollo] issuer` 一致，audience 必须是 jquantum，jwks_url 必填。
    auth: apollo_guard::Config,
    /// NATS：吊销 KV 的跟随与本服务事件发件箱的转发。必填。
    bus: Option<hermes::bus::Config>,
    #[serde(default)]
    telemetry: telemetry::Config,
}

fn default_listen() -> SocketAddr {
    "0.0.0.0:8080".parse().expect("static address")
}
fn default_connections() -> u32 {
    4
}

impl Config {
    /// 配置不能支撑本地验签时拒绝启动，而不是带着永远不新鲜的快照让敏感操作一直 503。
    fn check(&self) -> anyhow::Result<()> {
        if self.auth.audience != "jquantum" {
            bail!("[auth] audience must be \"jquantum\", got {:?}", self.auth.audience);
        }
        if self.auth.jwks_url.is_none() {
            bail!("[auth] jwks_url is required: jquantum-api verifies tokens with Apollo's public keys");
        }
        if self.bus.is_none() {
            bail!(
                "[bus] is required: jquantum-api follows token revocations over NATS KV \
                 (to validate them first, run jus-server with [jquantum] auth = \"shadow\")"
            );
        }
        Ok(())
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let migrate_only = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => false,
        ["--migrate-only"] => true,
        ["--version"] => {
            println!("jquantum-api {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        _ => bail!("usage: jquantum-api [--migrate-only | --version]"),
    };
    let path = std::env::var("JQUANTUM_CONFIG").unwrap_or_else(|_| "jquantum-api.toml".into());
    let text = std::fs::read_to_string(&path).with_context(|| format!("read {path}"))?;
    let config: Config = toml::from_str(&text).with_context(|| format!("parse {path}"))?;
    let (_guard, metrics) = if migrate_only {
        telemetry::logs_only();
        (None, None)
    } else {
        config.check()?;
        let (g, m) = telemetry::init(&config.telemetry, "jquantum-api")?;
        (Some(g), Some(m))
    };
    let db = hermes::db::Config {
        max_connections: config.max_connections,
        ..hermes::db::Config::new(&config.database_url, "jquantum-api")
    };
    let db = hermes::db::connect(&db).await.context("connect to PostgreSQL")?;
    if migrate_only {
        hermes::db::migrate_schema(&db, SCHEMA)
            .await
            .context("migrate the jquantum schema")?;
        tracing::info!("jquantum migrations done");
        return Ok(());
    }
    let pending = hermes::db::pending(&db, SCHEMA).await;
    match &pending {
        Ok(p) if p.is_empty() => {}
        Ok(p) => tracing::warn!(pending = ?p, "jquantum migrations are not applied yet: not ready"),
        Err(e) => tracing::warn!(error = %e, "cannot read the jquantum migrations: not ready"),
    }

    let bus = hermes::bus::connect(config.bus.as_ref().expect("checked"))
        .await
        .map_err(|e| anyhow::anyhow!("connect to NATS: {e}"))?;
    let guard = Guard::start(Verifier::new(config.auth.clone()), &db, &bus).await;
    let jwks = Arc::new(AtomicBool::new(false));
    load_jwks(guard.verifier.clone(), jwks.clone());
    // 本服务的事件（计算节点请求发信等）也在 jquantum 的发件箱里；与单体的转发并存无害（租约 + 消息 id 去重）。
    drop(hermes::outbox::Outbox::new(SCHEMA).spawn(db.clone(), bus));

    let probes = Probes {
        db: db.clone(),
        jwks,
        revocations: guard.revocations.clone(),
    };
    // 探针不进访问日志与 RED 指标（每 10 秒一次的 /readyz 会淹没真正的请求）。
    let app = jquantum::JQuantum::new(db.clone(), Auth::Guard(guard))
        .router()
        .route_layer(axum::middleware::from_fn(telemetry::observe))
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
    tracing::info!(listen = %config.listen, "jquantum-api started");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(hermes::http::shutdown())
        .await?;
    tracing::info!("jquantum-api stopped");
    Ok(())
}

/// 首次装载 JWKS：Apollo 还没起来时每 5 秒重试，装上之后交给每 10 分钟一次的定时重拉。
/// 装载过一次就一直有公钥（重拉失败或拿到空集都保留旧的），Apollo 之后停了也照常验签。
fn load_jwks(verifier: Arc<Verifier>, loaded: Arc<AtomicBool>) {
    tokio::spawn(async move {
        loop {
            match verifier.refresh().await {
                Ok(true) => break,
                Ok(false) => tracing::warn!("apollo JWKS has no usable key yet; retrying"),
                Err(e) => tracing::warn!(error = %e, "fetching apollo JWKS failed; retrying"),
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        loaded.store(true, Ordering::Relaxed);
        tracing::info!("apollo JWKS loaded");
        drop(verifier.spawn_refresh());
    });
}

/// 存活与就绪探针。
#[derive(Clone)]
struct Probes {
    db: PgPool,
    jwks: Arc<AtomicBool>,
    revocations: Arc<Revocations>,
}

impl Probes {
    fn router(self) -> axum::Router {
        axum::Router::new()
            .route("/healthz", get(|| async { "ok" }))
            .route("/readyz", get(ready))
            .with_state(self)
    }
}

/// 就绪：数据库可达且迁移齐全、JWKS 装载过。吊销快照的新旧只报告（`revocations_staleness_seconds`，从未同步为 null）。
async fn ready(State(p): State<Probes>) -> impl IntoResponse {
    let pending = tokio::time::timeout(Duration::from_secs(2), hermes::db::pending(&p.db, SCHEMA)).await;
    let (database, migrations) = match pending {
        Ok(Ok(versions)) => (true, Some(versions)),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "readiness: database check failed");
            (false, None)
        }
        Err(_) => (false, None),
    };
    let jwks = p.jwks.load(Ordering::Relaxed);
    let migrated = migrations.as_ref().is_some_and(Vec::is_empty);
    let staleness = p.revocations.staleness();
    let body = json!({
        "ready": database && migrated && jwks,
        "database": database,
        "migrations_pending": migrations,
        "jwks": jwks,
        "revocations_staleness_seconds": (staleness != Duration::MAX).then_some(staleness.as_secs_f64()),
    });
    let status = if database && migrated && jwks {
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

    async fn readyz(probes: &Probes) -> (StatusCode, Value) {
        let res = probes
            .clone()
            .router()
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    /// 新库：jquantum 的迁移没跑时不就绪；`--migrate-only` 做的事（只迁移 jquantum schema）之后迁移齐全；
    /// JWKS 装载过才就绪；吊销快照从未同步只报告，不影响就绪。
    #[tokio::test]
    async fn readiness_waits_for_migrations_and_jwks() {
        let Ok(url) = std::env::var("JUS_TEST_DATABASE_URL") else {
            return;
        };
        let name = "jquantum_api_ready";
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
        // 部署顺序：Apollo、Hephaestus 先迁移（jquantum 的表以它们为模板、外键指向 apollo.account）。
        for schema in ["apollo", "hephaestus"] {
            hermes::db::migrate_schema(&db, schema).await.unwrap();
        }
        let probes = Probes {
            db: db.clone(),
            jwks: Arc::new(AtomicBool::new(true)),
            revocations: Arc::new(Revocations::default()),
        };
        let (status, body) = readyz(&probes).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["database"], true);
        let pending = body["migrations_pending"].as_array().unwrap().len();
        assert_eq!(pending, hermes::db::migrator(SCHEMA).unwrap().iter().count());

        hermes::db::migrate_schema(&db, SCHEMA).await.unwrap();
        let (status, body) = readyz(&probes).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["revocations_staleness_seconds"], Value::Null, "从未同步只报告");
        assert!(hermes::db::pending(&db, SCHEMA).await.unwrap().is_empty());

        probes.jwks.store(false, Ordering::Relaxed);
        let (status, body) = readyz(&probes).await;
        assert_eq!(
            (status, &body["jwks"]),
            (StatusCode::SERVICE_UNAVAILABLE, &json!(false))
        );

        db.close().await;
        admin.execute(AssertSqlSafe(reset)).await.unwrap();
    }

    #[test]
    fn config_must_support_local_verification() {
        let base = r#"
            database_url = "postgres://localhost/jus"
            [auth]
            audience = "jquantum"
            jwks_url = "http://apollo.jus.svc:8080/.well-known/jwks.json"
            [bus]
            url = "nats://nats.jus.svc:4222"
            name = "jquantum-api"
            [worker]
            work_dir = "/ignored"
        "#;
        let config: Config = toml::from_str(base).unwrap();
        config.check().unwrap();
        assert_eq!((config.max_connections, config.listen.port()), (4, 8080));
        assert_eq!(config.auth.issuer, apollo_guard::DEFAULT_ISSUER);

        let without_bus: String = base
            .lines()
            .take_while(|l| !l.contains("[bus]"))
            .collect::<Vec<_>>()
            .join("\n");
        let config: Config = toml::from_str(&without_bus).unwrap();
        assert!(config.check().unwrap_err().to_string().contains("[bus]"));
        let config: Config =
            toml::from_str(&base.replace("audience = \"jquantum\"", "audience = \"hephaestus\"")).unwrap();
        assert!(config.check().is_err());
        let config: Config = toml::from_str(&base.replace("jwks_url", "# jwks_url")).unwrap();
        assert!(config.check().unwrap_err().to_string().contains("jwks_url"));
    }
}
