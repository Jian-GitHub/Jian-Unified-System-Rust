//! apollo：Apollo（身份与认证）作为独立服务。可以单独部署、单独回滚；其他服务停了它照常签发与校验。
//!
//! 用法（配置文件由 APOLLO_CONFIG 指定，默认 ./apollo.toml）：
//!   apollo                 启动服务
//!   apollo --migrate-only  只迁移 apollo schema 就退出（k8s 的 initContainer）
//!   apollo --reseal        换邮箱密钥：把 `retired_email_private` 封的数据重封成当前密钥，然后退出
//!   apollo --version       打印版本就退出（镜像冒烟，不读配置、不连网络）
//!
//! 两个监听端口：`listen` 是对外的接口（入口网关路由到这里），`internal_listen` 是只给集群内其他服务的
//! 内部接口（Hermes 管理端取封好的信，Hephaestus 的 SSO 与 Sheets），k8s 里是 Service `apollo-internal:8081`，
//! 网关永远到不了。独立部署时内部端口必填：Hermes 管理端与 Hephaestus 只经它找 Apollo。SIGTERM 时两个端口一起
//! 停止接新连接，在途请求做完再退出。
//!
//! 本二进制只有 Apollo：不承载 Hermes 管理端、不投递邮件、不挂 JQuantum 与 Hephaestus（它们是各自的服务）。
//! Apollo 自己不发信：通知邮件由各业务服务经总线请求，Hermes 管理端经内部接口向 Apollo 取封好的信
//! （`[apollo] mail_seal_public_key`，收件地址只以密文离开本进程）。
//!
//! 配置了 `[bus]`（NATS 用户 `apollo`）时：启动时把现存的吊销全量补发一遍（`[apollo] publish_revocations = true` 时），
//! 并转发 apollo schema 的事件发件箱。与单体的转发并存无害（租约 + 消息 id 去重）。
//!
//! 启动时不迁移：迁移由 initContainer 以 `--migrate-only` 先做（apollo 是依赖链的头，不依赖别的 schema）。
//! 探针：`/healthz` 存活；`/readyz` 就绪：数据库可达、本二进制认识的 apollo 迁移都已应用。

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, bail};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use hermes::telemetry;
use serde::Deserialize;
use serde_json::json;
use sqlx::PgPool;
use tokio::net::TcpListener;
use tower_http::cors::CorsLayer;

const SCHEMA: &str = "apollo";

#[derive(Deserialize)]
struct Config {
    database_url: String,
    #[serde(default = "default_listen")]
    listen: SocketAddr,
    /// 内部接口的端口（例如 0.0.0.0:8081）。独立部署时必填。
    internal_listen: SocketAddr,
    /// 连接池上限：登录、令牌与 SSO 都是短事务。
    #[serde(default = "default_connections")]
    max_connections: u32,
    /// 允许跨源调用的前端地址（账户站），与单体的 `cors_origins` 相同。
    #[serde(default)]
    cors_origins: Vec<String>,
    /// 与单体里相同的 `[apollo]` 段（密钥、OAuth、SSO 客户端、publish_revocations、mail_seal_public_key）。
    apollo: apollo::Config,
    /// NATS：吊销的补发与 apollo 事件发件箱的转发（NATS 用户 `apollo`）。不配置就不转发，事件留在发件箱里。
    bus: Option<hermes::bus::Config>,
    #[serde(default)]
    telemetry: telemetry::Config,
}

fn default_listen() -> SocketAddr {
    "0.0.0.0:8080".parse().expect("static address")
}
fn default_connections() -> u32 {
    8
}

/// 单体配置里有、本服务不管的段。照抄 jus.toml 时这些会被忽略，启动时说一声，免得以为它们生效了。
const NOT_HERE: &[&str] = &["hermes", "hermes_manager", "hephaestus", "jquantum", "worker"];

fn ignored_sections(text: &str) -> Vec<&'static str> {
    let table: toml::Table = toml::from_str(text).unwrap_or_default();
    NOT_HERE.iter().copied().filter(|k| table.contains_key(*k)).collect()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (migrate_only, reseal) = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => (false, false),
        ["--migrate-only"] => (true, false),
        ["--reseal"] => (false, true),
        ["--version"] => {
            println!("apollo {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        _ => bail!("usage: apollo [--migrate-only | --reseal | --version]"),
    };
    let path = std::env::var("APOLLO_CONFIG").unwrap_or_else(|_| "apollo.toml".into());
    let text = std::fs::read_to_string(&path).with_context(|| format!("read {path}"))?;
    let config: Config = toml::from_str(&text).with_context(|| format!("parse {path}"))?;
    let (_guard, metrics) = if migrate_only || reseal {
        telemetry::logs_only();
        (None, None)
    } else {
        let (g, m) = telemetry::init(&config.telemetry, "apollo")?;
        (Some(g), Some(m))
    };
    let db = hermes::db::Config {
        max_connections: config.max_connections,
        ..hermes::db::Config::new(&config.database_url, "apollo")
    };
    let db = hermes::db::connect(&db).await.context("connect to PostgreSQL")?;
    if migrate_only {
        hermes::db::migrate_schema(&db, SCHEMA)
            .await
            .context("migrate the apollo schema")?;
        tracing::info!("apollo migrations done");
        return Ok(());
    }
    if reseal {
        let (resealed, current) = apollo::store::reseal(&db, &config.apollo.keys.vault()?).await?;
        tracing::info!(resealed, current, "envelopes now use the current email key");
        return Ok(());
    }
    match hermes::db::pending(&db, SCHEMA).await {
        Ok(p) if p.is_empty() => {}
        Ok(p) => tracing::warn!(pending = ?p, "apollo migrations are not applied yet: not ready"),
        Err(e) => tracing::warn!(error = %e, "cannot read the apollo migrations: not ready"),
    }
    for section in ignored_sections(&text) {
        tracing::warn!(
            section,
            "ignored: the apollo service does not host this (it is a separate service)"
        );
    }
    config
        .apollo
        .frontend_url
        .parse::<axum::http::Uri>()
        .with_context(|| format!("invalid frontend_url {}", config.apollo.frontend_url))?;
    if config.apollo.turnstile.is_none() {
        tracing::warn!("Turnstile is not configured: password login skips the human check");
    }
    if config.apollo.mail_seal_public_key.is_none() {
        tracing::warn!("[apollo] mail_seal_public_key is not set: sealed mail answers 503, email waits in Hermes");
    }

    let cors = cors(&config.cors_origins)?;
    let apollo = apollo::Apollo::new(db.clone(), config.apollo)?;
    match &config.bus {
        Some(c) => {
            let bus = hermes::bus::connect(c)
                .await
                .map_err(|e| anyhow::anyhow!("connect to NATS: {e}"))?;
            drop(apollo.start_relay(bus).await);
        }
        None if apollo.publishes_revocations() => tracing::warn!(
            "[apollo] publish_revocations without [bus]: revocations stay in the outbox until NATS is configured"
        ),
        None => tracing::info!("bus is not configured: apollo events stay in the outbox"),
    }
    let (public, internal) = routers(&apollo, cors, Probes { db: db.clone() });
    if let Some(handle) = metrics {
        let (listen, db) = (config.telemetry.metrics_listen, db.clone());
        tokio::spawn(async move {
            if let Err(e) = telemetry::serve_metrics(listen, handle, db, false).await {
                tracing::error!(error = %e, "metrics endpoint stopped");
            }
        });
    }
    let bind = async |addr: SocketAddr| TcpListener::bind(addr).await.with_context(|| format!("bind {addr}"));
    let (a, b) = (bind(config.listen).await?, bind(config.internal_listen).await?);
    tracing::info!(listen = %config.listen, internal = %config.internal_listen, "apollo started");
    serve(a, public, b, internal, hermes::http::shutdown()).await?;
    tracing::info!("apollo stopped");
    Ok(())
}

/// 对外与内部两张路由表。内部路由只在内部端口上；探针只在对外端口上（k8s 探的是它），
/// 且不进访问日志与 RED 指标。每张表自带请求体上限：Apollo 只收小 JSON。
fn routers(apollo: &std::sync::Arc<apollo::Apollo>, cors: CorsLayer, probes: Probes) -> (Router, Router) {
    let public = apollo
        .router()
        .layer(DefaultBodyLimit::max(64 * 1024))
        .route_layer(axum::middleware::from_fn(telemetry::observe))
        .layer(cors)
        .merge(probes.router());
    let internal = apollo
        .internal_router()
        .route_layer(axum::middleware::from_fn(telemetry::observe));
    (public, internal)
}

/// 两个端口共用一个停机信号：`stop` 完成后两边都不再接新连接，在途请求做完才返回。任一端口出错，整个进程退出。
async fn serve(
    public: TcpListener,
    public_app: Router,
    internal: TcpListener,
    internal_app: Router,
    stop: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let (tx, rx) = tokio::sync::watch::channel(());
    tokio::spawn(async move {
        stop.await;
        drop(tx);
    });
    let stopped = |mut rx: tokio::sync::watch::Receiver<()>| async move {
        // 发送端丢弃时 changed() 返回 Err：就是停机的信号。
        while rx.changed().await.is_ok() {}
    };
    let a = axum::serve(public, public_app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(stopped(rx.clone()));
    let b = axum::serve(
        internal,
        internal_app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(stopped(rx));
    tokio::try_join!(a.into_future(), b.into_future())?;
    Ok(())
}

/// 跨源调用：与单体的 CORS 相同。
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

/// 存活与就绪探针。
#[derive(Clone)]
struct Probes {
    db: PgPool,
}

impl Probes {
    fn router(self) -> Router {
        Router::new()
            .route("/healthz", get(|| async { "ok" }))
            .route("/readyz", get(ready))
            .with_state(self)
    }
}

/// 就绪：数据库可达且 apollo 迁移齐全。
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
    let ready = database && migrations.as_ref().is_some_and(Vec::is_empty);
    let body = json!({ "ready": ready, "database": database, "migrations_pending": migrations });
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
        database_url = "postgres://apollo:x@postgres.jus.svc:5432/jus"
        internal_listen = "0.0.0.0:8081"
        cors_origins = ["https://account.example.com"]
        [apollo]
        frontend_url = "https://account.example.com"
        publish_revocations = true
        [apollo.keys]
        email_public = "p"
        email_private = "s"
        email_index = "i"
        signing = "k"
        cookie = "c"
        [apollo.webauthn]
        rp_id = "account.example.com"
        rp_name = "JUS"
        origins = ["https://account.example.com"]
        [bus]
        url = "nats://nats.jus.svc:4222"
        nkey_file = "/etc/apollo/nats.nkey"
        name = "apollo"
        [hermes]
        host = "smtp.example.com"
        from = "a@example.com"
    "#;

    #[test]
    fn config_parses_with_defaults_and_needs_the_internal_port() {
        let c: Config = toml::from_str(EXAMPLE).unwrap();
        assert_eq!(
            (c.max_connections, c.listen.port(), c.internal_listen.port()),
            (8, 8080, 8081)
        );
        assert!(c.apollo.publish_revocations && c.bus.is_some());
        drop(cors(&c.cors_origins).unwrap());
        assert_eq!(ignored_sections(EXAMPLE), ["hermes"], "照抄的发信配置被忽略并告警");
        let without = EXAMPLE.replace("internal_listen = \"0.0.0.0:8081\"", "");
        assert!(toml::from_str::<Config>(&without).is_err(), "内部端口必填");
    }

    /// 一个能起来的 Apollo：临时密钥；数据库连接是惰性的，不碰数据库的路由不需要它。
    fn apollo(db: PgPool) -> std::sync::Arc<apollo::Apollo> {
        apollo::Apollo::new(db, apollo::Config::ephemeral("https://account.test")).unwrap()
    }

    fn lazy_db() -> PgPool {
        PgPool::connect_lazy("postgres://nobody@127.0.0.1:9/none").unwrap()
    }

    /// 两个端口都起来；内部路由只在内部端口上，探针与公开路由只在对外端口上；停机信号让两个端口一起退出。
    #[tokio::test]
    async fn both_listeners_serve_their_own_routes_and_stop_together() {
        let db = lazy_db();
        let (public, internal) = routers(&apollo(db.clone()), cors(&[]).unwrap(), Probes { db });
        let (a, b) = (
            TcpListener::bind("127.0.0.1:0").await.unwrap(),
            TcpListener::bind("127.0.0.1:0").await.unwrap(),
        );
        let (pa, ia) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve(a, public, b, internal, async {
            let _ = stopped.await;
        }));
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let get = |addr: SocketAddr, path: &str| http.get(format!("http://{addr}{path}")).send();
        assert_eq!(get(pa, "/healthz").await.unwrap().status(), 200);
        assert_eq!(get(pa, "/.well-known/jwks.json").await.unwrap().status(), 200);
        assert_eq!(get(ia, "/healthz").await.unwrap().status(), 404, "探针不在内部端口");
        assert_eq!(get(ia, "/.well-known/jwks.json").await.unwrap().status(), 404);

        let introspect = jus_contracts::internal::SSO_INTROSPECT_ROUTE;
        let post = |addr: SocketAddr| {
            http.post(format!("http://{addr}{introspect}"))
                .json(&json!({ "client": "nobody", "token": "t" }))
                .send()
        };
        assert_eq!(post(pa).await.unwrap().status(), 404, "网关到得了的端口上没有内部路由");
        let res = post(ia).await.unwrap();
        assert_ne!(res.status(), 404);
        let body: Value = res.json().await.unwrap();
        assert!(body["error"].is_string(), "内部接口的稳定错误码：{body}");

        stop.send(()).unwrap();
        let done = tokio::time::timeout(Duration::from_secs(5), server).await;
        done.expect("both listeners stop").unwrap().unwrap();
        assert!(get(pa, "/healthz").await.is_err() && get(ia, "/healthz").await.is_err());
    }

    /// 新库：apollo 的迁移没跑时不就绪；`--migrate-only` 做的事之后就绪；数据库不可达时不就绪。
    #[tokio::test]
    async fn readiness_waits_for_migrations() {
        let probes = |db| Probes { db };
        let readyz = async |p: Probes| {
            let res = p
                .router()
                .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = res.status();
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            (status, serde_json::from_slice::<Value>(&bytes).unwrap())
        };
        let (status, body) = readyz(probes(lazy_db())).await;
        assert_eq!(
            (status, body["database"].clone()),
            (StatusCode::SERVICE_UNAVAILABLE, json!(false))
        );

        let Ok(url) = std::env::var("JUS_TEST_DATABASE_URL") else {
            return;
        };
        let name = "apollo_ready";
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
        let (status, body) = readyz(probes(db.clone())).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["database"], json!(true));
        assert!(!body["migrations_pending"].as_array().unwrap().is_empty());

        // `apollo --migrate-only` 只迁移 apollo schema：不需要别的 schema，也不建它们。
        hermes::db::migrate_schema(&db, SCHEMA).await.unwrap();
        let (status, body) = readyz(probes(db.clone())).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["migrations_pending"], json!([]));
        let other: Option<String> = sqlx::query_scalar(
            "SELECT nspname::text FROM pg_namespace WHERE nspname IN ('hephaestus', 'jquantum', 'hermes')",
        )
        .fetch_optional(&db)
        .await
        .unwrap();
        assert_eq!(other, None);

        db.close().await;
        admin.execute(AssertSqlSafe(reset)).await.unwrap();
    }
}
