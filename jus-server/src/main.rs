//! JUS 的组合根：读配置、连数据库、跑迁移、装配所有上下文、启动 HTTP。
//!
//! 用法：
//!   jus-server                  按 JUS_CONFIG（默认 ./jus.toml）启动
//!   jus-server worker           JQuantum 计算节点（MPI Pod 里运行，只读 database_url 与 [worker]）
//!   jus-server keygen           生成一套新的密钥，粘贴进配置
//!   jus-server token <账户 id>  运维：为某个账户签发登录令牌（黑盒对比、排障；能读配置的人本来就握有全部密钥）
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

mod telemetry;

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
    /// 不配置就不发邮件：信留在发件箱里，配置好之后补发。
    hermes: Option<hermes::Config>,
    /// 追踪、指标的去处；不写就只有日志与本地指标端口。
    #[serde(default)]
    telemetry: telemetry::Config,
}

/// 计算节点只需要数据库与 MPI 环境，不需要 Apollo 的密钥。
#[derive(Deserialize)]
struct WorkerConfig {
    database_url: String,
    worker: jquantum::worker::Config,
}

fn default_listen() -> SocketAddr {
    "0.0.0.0:8080".parse().expect("static address")
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let command = std::env::args().nth(1);
    if command.as_deref() == Some("keygen") {
        telemetry::logs_only();
        keygen();
        return Ok(());
    }

    let path = std::env::var("JUS_CONFIG").unwrap_or_else(|_| "jus.toml".into());
    let text = std::fs::read_to_string(&path).with_context(|| format!("read {path}"))?;
    if command.as_deref() == Some("worker") {
        telemetry::logs_only();
        let config: WorkerConfig = toml::from_str(&text).with_context(|| format!("parse {path}"))?;
        let db = PgPoolOptions::new()
            .max_connections(4)
            .connect(&config.database_url)
            .await
            .context("connect to PostgreSQL")?;
        return jquantum::worker::run(db, config.worker).await;
    }
    let config: Config = toml::from_str(&text).with_context(|| format!("parse {path}"))?;
    // 命令行用途只要日志；服务进程装上追踪与指标，guard 活到 main 结束，退出前把追踪发完。
    let (_guard, metrics) = if command.is_some() {
        telemetry::logs_only();
        (None, None)
    } else {
        let (g, m) = telemetry::init(&config.telemetry)?;
        (Some(g), Some(m))
    };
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
    migrate(&db).await.context("run migrations")?;

    let apollo = apollo::Apollo::new(db.clone(), config.apollo)?;
    if command.as_deref() == Some("token") {
        let id: u64 = std::env::args()
            .nth(2)
            .context("usage: jus-server token <account-id>")?
            .parse()?;
        let account = jus_kernel::AccountId::new(id).context("account id must be non-zero")?;
        let token = apollo
            .issue_for_operator(account)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        println!("{token}");
        return Ok(());
    }
    // 每个上下文自带请求体上限：Apollo 只收小 JSON，Hephaestus 要收表格文件。
    let mut app = apollo
        .router()
        .layer(DefaultBodyLimit::max(64 * 1024))
        .route("/healthz", axum::routing::get(|| async { "ok" }));
    if let Some(c) = config.hephaestus {
        app = app.merge(hephaestus::Hephaestus::new(db.clone(), apollo.clone(), c)?.router());
    }
    app = app.merge(jquantum::JQuantum::new(db.clone(), apollo.clone()).router());
    match config.hermes {
        Some(c) => drop(hermes::spawn(db.clone(), apollo.clone(), c)),
        None => tracing::warn!("Hermes is not configured: notification emails stay in the outbox"),
    }
    // observe 用 route_layer 才能读到匹配的路由模板（/v1/user/{id} 而不是具体 id），指标的基数因此有界。
    let app = app
        .route_layer(axum::middleware::from_fn(telemetry::observe))
        .layer(cors(&config.cors_origins)?);
    if let Some(handle) = metrics {
        let (listen, db) = (config.telemetry.metrics_listen, db.clone());
        tokio::spawn(async move {
            if let Err(e) = telemetry::serve_metrics(listen, handle, db).await {
                tracing::error!(error = %e, "metrics endpoint stopped");
            }
        });
    }

    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    tracing::info!(listen = %config.listen, "jus-server started");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown())
        .await?;
    tracing::info!("jus-server stopped");
    Ok(())
}

/// k8s 先发 SIGTERM 再等宽限期：收到后不再接新连接，把手上的请求做完。
async fn shutdown() {
    let term = async {
        #[cfg(unix)]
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

/// 启动时的迁移。
///
/// 回滚安全：新版本加了迁移之后，`kubectl rollout undo` 回到的旧镜像不认识库里那条更新的迁移。
/// sqlx 默认对此报 VersionMissing，旧版本会崩溃重启，回滚就失效了。所以这里忽略「已应用但本二进制不认识」的迁移；
/// 本二进制认识但未应用的照常应用，已应用迁移的校验和不符照常报错。
/// 这依赖迁移只做扩展（见 README「迁移规则」，CI 检查）：新迁移不破坏旧代码读写的结构。
async fn migrate(db: &sqlx::PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    let mut migrator = sqlx::migrate!("../migrations");
    migrator.set_ignore_missing(true);
    migrator.run(db).await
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
        assert!(config.hephaestus.is_some() && config.hermes.is_some());
        let worker: super::WorkerConfig = toml::from_str(text).expect("the worker reads the same file");
        assert_eq!(worker.worker.mpirun_args, ["--allow-run-as-root"]);
    }

    /// 回滚演练：旧二进制面对多了一条「未来」迁移的库，照常启动；校验和被改则拒绝启动。
    /// 在独立的临时库里跑，不污染其他测试共用的库。需要 `JUS_TEST_DATABASE_URL`；没有就跳过。
    #[tokio::test]
    async fn startup_migration_survives_rollback() {
        use sqlx::Connection;
        use sqlx::migrate::MigrateError;
        use sqlx::postgres::{PgConnectOptions, PgConnection};
        use std::str::FromStr;

        let Ok(url) = std::env::var("JUS_TEST_DATABASE_URL") else {
            return;
        };
        let admin = sqlx::PgPool::connect(&url).await.unwrap();
        let reset = "DROP DATABASE IF EXISTS jus_rollback_test WITH (FORCE)";
        sqlx::query(reset).execute(&admin).await.unwrap();
        sqlx::query("CREATE DATABASE jus_rollback_test")
            .execute(&admin)
            .await
            .unwrap();
        let options = PgConnectOptions::from_str(&url).unwrap().database("jus_rollback_test");
        let db = sqlx::PgPool::connect_with(options.clone()).await.unwrap();

        // 库停在第一条迁移，另有一条本二进制不认识的未来迁移（新版本写入后又回滚）。
        let embedded = sqlx::migrate!("../migrations");
        let versions: Vec<i64> = embedded.iter().map(|m| m.version).collect();
        embedded.run_to(versions[0], &db).await.unwrap();
        sqlx::query(
            "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) \
             VALUES (99991231000001, 'future', true, '\\x00', 0)",
        )
        .execute(&db)
        .await
        .unwrap();

        // sqlx 默认行为正是要修的问题。它报错时不释放会话级迁移锁，所以用一条单独的连接，用完关掉。
        let mut conn = PgConnection::connect_with(&options).await.unwrap();
        let plain = sqlx::migrate!("../migrations").run(&mut conn).await;
        conn.close().await.unwrap();
        assert!(
            matches!(plain, Err(MigrateError::VersionMissing(99991231000001))),
            "{plain:?}"
        );
        // 启动路径：忽略未来迁移，补上较旧的未应用迁移；重复启动也无事。
        super::migrate(&db).await.unwrap();
        super::migrate(&db).await.unwrap();
        let applied: Vec<i64> = sqlx::query_scalar("SELECT version FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&db)
            .await
            .unwrap();
        assert_eq!(applied, [versions, vec![99991231000001]].concat());

        // 已应用迁移被改过（校验和不符）仍然拒绝启动。
        sqlx::query("UPDATE _sqlx_migrations SET checksum = '\\x00' WHERE version = $1")
            .bind(applied[0])
            .execute(&db)
            .await
            .unwrap();
        let tampered = super::migrate(&db).await;
        assert!(
            matches!(tampered, Err(MigrateError::VersionMismatch(v)) if v == applied[0]),
            "{tampered:?}"
        );

        db.close().await;
        sqlx::query(reset).execute(&admin).await.unwrap();
    }
}
