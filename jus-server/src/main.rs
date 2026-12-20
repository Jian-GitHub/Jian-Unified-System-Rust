//! JUS 的组合根：读配置、连数据库、跑迁移、装配所有上下文、启动 HTTP。
//!
//! 用法：
//!   jus-server                  按 JUS_CONFIG（默认 ./jus.toml）启动
//!   jus-server worker           JQuantum 计算节点（MPI Pod 里运行，只读 database_url 与 [worker]）
//!   jus-server keygen           生成一套新的密钥，粘贴进配置
//!   jus-server token <账户 id>  运维：为某个账户签发登录令牌（黑盒对比、排障；能读配置的人本来就握有全部密钥）
//!   jus-server migrate          只按依赖顺序迁移全部 schema 就退出（k8s 的 initContainer 或发布前手动执行）
//!
//! 所有上下文在同一个进程里，彼此直接调用 Rust 函数；HTTP 是唯一对外的门。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderValue, Method, header};
use hermes::outbox::Outbox;
use hermes::telemetry;
use serde::Deserialize;
use tower_http::cors::CorsLayer;

#[derive(Deserialize)]
struct Config {
    database_url: String,
    #[serde(default = "default_listen")]
    listen: SocketAddr,
    /// 只给集群内其他服务的内部接口（Apollo 的 `/internal/v1/…`），单独的端口，例如 0.0.0.0:8081。
    /// 不配置就不开；对外的网关只路由 `listen`，永远到不了这里。
    #[serde(default)]
    internal_listen: Option<SocketAddr>,
    /// 允许跨源调用的前端地址（例如账户站与 Hephaestus）。
    #[serde(default)]
    cors_origins: Vec<String>,
    apollo: apollo::Config,
    /// 不配置就不挂载 Hephaestus。
    hephaestus: Option<hephaestus::Config>,
    /// 直连 SMTP 发信。不配置就不发邮件：信留在发件箱里，配置好之后补发。
    hermes: Option<hermes::mail::Config>,
    /// 经总线投递（与 `[bus]` 一起配置才生效，此时不再直连 SMTP）：收件地址封给家里的发信端。
    hermes_manager: Option<hermes_svc::manager::Config>,
    /// NATS JetStream。不配置就不转发事件：事件留在各上下文的发件箱里，配置好之后补发。
    bus: Option<hermes::bus::Config>,
    /// 是否在本进程里跑 Hermes 控制面（声明拓扑、请求入账、记回报、数死信）。独立的 hermes 管理端接手后设为 false，
    /// 免得两个进程同时消费同一组持久消费者、指标出自两处。默认 true（拆分前的行为）。
    #[serde(default = "yes")]
    hermes_control_plane: bool,
    /// 追踪、指标的去处；不写就只有日志与本地指标端口。
    #[serde(default)]
    telemetry: telemetry::Config,
    /// JQuantum 的令牌校验方式；不写就是拆分前的在线校验。
    #[serde(default)]
    jquantum: JQuantumConfig,
}

#[derive(Default, Deserialize)]
struct JQuantumConfig {
    #[serde(default)]
    auth: JQuantumAuth,
}

/// `in_process`：调用 Apollo 的在线校验（默认，拆分前的行为）。`shadow`：仍按在线校验放行，同时本地验签、
/// 跟随吊销 KV 并比较（`jquantum_auth_shadow_total`），拆出 jquantum-api 之前用它在生产上验证吊销链路。需要 `[bus]`。
#[derive(Default, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum JQuantumAuth {
    #[default]
    InProcess,
    Shadow,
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
        let db = hermes::db::Config {
            max_connections: 4,
            acquire_timeout: Duration::from_secs(30),
            ..hermes::db::Config::new(&config.database_url, "jquantum-worker")
        };
        let db = hermes::db::connect(&db).await.context("connect to PostgreSQL")?;
        return jquantum::worker::run(db, config.worker).await;
    }
    let config: Config = toml::from_str(&text).with_context(|| format!("parse {path}"))?;
    // 命令行用途只要日志；服务进程装上追踪与指标，guard 活到 main 结束，退出前把追踪发完。
    let (_guard, metrics) = if command.is_some() {
        telemetry::logs_only();
        (None, None)
    } else {
        let (g, m) = telemetry::init(&config.telemetry, "jus-server")?;
        (Some(g), Some(m))
    };
    url_check(&config.apollo.frontend_url)?;
    if config.apollo.turnstile.is_none() {
        tracing::warn!("Turnstile is not configured: password login skips the human check");
    }
    let shadow = config.jquantum.auth == JQuantumAuth::Shadow;
    if shadow && config.bus.is_none() {
        anyhow::bail!("[jquantum] auth = \"shadow\" needs [bus]: the local check follows revocations over NATS KV");
    }
    if shadow && !config.apollo.publish_revocations {
        tracing::warn!("[jquantum] auth = \"shadow\" without [apollo] publish_revocations: expect guard_looser");
    }
    let guard_config = apollo_guard::Config {
        issuer: config.apollo.issuer.clone(),
        audience: "jquantum".into(),
        jwks_url: None,
        require_audience: false,
    };

    let db = hermes::db::Config {
        max_connections: 20,
        ..hermes::db::Config::new(&config.database_url, "jus-server")
    };
    let db = hermes::db::connect(&db).await.context("connect to PostgreSQL")?;
    // 过渡期的单体拥有全部 schema：按依赖顺序（Apollo 在前）逐个迁移。
    hermes::db::migrate_all(&db).await.context("run migrations")?;
    if command.as_deref() == Some("migrate") {
        tracing::info!("migrations done");
        return Ok(());
    }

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
        // Hephaestus 经 Apollo 的内部路由表登录：单体里在进程内调用，不经网络、不缓存（与拆分前相同）。
        let link = hephaestus::ApolloLink::InProcess(apollo.internal_router());
        app = app.merge(hephaestus::Hephaestus::new(db.clone(), link, c)?.router());
    }
    let bus = match &config.bus {
        Some(c) => {
            let bus = hermes::bus::connect(c)
                .await
                .map_err(|e| anyhow::anyhow!("connect to NATS: {e}"))?;
            // 打开 publish_revocations 之前的吊销也要送达各服务的本地验签：每次启动全量补发一遍（重复无害）。
            match apollo.republish_revocations().await {
                Ok(n) => tracing::info!(entries = n, "revocations republished"),
                Err(e) => tracing::warn!(error = ?e, "republishing revocations failed"),
            }
            for outbox in [
                Outbox::new("apollo"),
                Outbox::new("hephaestus"),
                Outbox::new("jquantum"),
            ] {
                drop(outbox.spawn(db.clone(), bus.clone()));
            }
            // 控制面：声明拓扑、请求入账、记回报、数死信。入账的信由下面任一条投递路径发出。
            if config.hermes_control_plane {
                drop(hermes_svc::manager::spawn(db.clone(), bus.clone()));
            } else {
                tracing::info!("hermes control plane is hosted by the standalone hermes manager");
            }
            Some(bus)
        }
        None => {
            tracing::info!("bus is not configured: events stay in the outboxes");
            None
        }
    };
    // JQuantum 的令牌校验：在线校验由这里注入（jquantum 不依赖 apollo）；影子模式另起本地验签，公钥直接取 Apollo 自己的。
    let online: jquantum::auth::OnlineCheck = {
        let apollo = apollo.clone();
        Arc::new(move |token, scope| {
            let apollo = apollo.clone();
            Box::pin(async move { apollo.check_grant(&token, scope).await })
        })
    };
    let auth = match &bus {
        Some(bus) if shadow => {
            let verifier = apollo_guard::Verifier::new(guard_config);
            verifier.set_jwks(&apollo.jwks());
            let guard = jquantum::auth::Guard::start(verifier, &db, bus).await;
            tracing::info!("jquantum auth: shadow (in-process decides, local verification compared)");
            jquantum::Auth::Shadow { primary: online, guard }
        }
        _ => jquantum::Auth::InProcess(online),
    };
    app = app.merge(jquantum::JQuantum::new(db.clone(), auth).router());
    // 收件地址归 Apollo：Hermes 只拿到解密后的地址与称呼。
    let recipient = {
        let apollo = apollo.clone();
        move |account| {
            let apollo = apollo.clone();
            async move {
                match apollo::account::notification_target(&apollo, account).await {
                    Ok(target) => Ok(target.map(|(email, name)| hermes::mail::Recipient {
                        email: email.expose().to_owned(),
                        name,
                    })),
                    Err(e) => Err(format!("{e:?}")),
                }
            }
        }
    };
    match (bus, config.hermes_manager, config.hermes) {
        (Some(bus), Some(m), _) => {
            let key = m.key().map_err(anyhow::Error::msg)?;
            let source = hermes_svc::manager::RecipientSource::local(recipient, key);
            drop(hermes_svc::manager::spawn_dispatcher(
                db.clone(),
                bus,
                source,
                m.max_age(),
            ));
            tracing::info!("email goes over the bus to the Hermes sender");
        }
        (_, manager, Some(c)) => {
            if manager.is_some() {
                tracing::warn!("[hermes_manager] needs [bus]; sending email directly over SMTP");
            }
            drop(hermes::mail::spawn(db.clone(), recipient, c));
        }
        (_, _, None) => tracing::warn!("Hermes is not configured: notification emails stay in the outbox"),
    }
    // observe 用 route_layer 才能读到匹配的路由模板（/v1/user/{id} 而不是具体 id），指标的基数因此有界。
    let app = app
        .route_layer(axum::middleware::from_fn(telemetry::observe))
        .layer(cors(&config.cors_origins)?);
    if let Some(handle) = metrics {
        let (listen, db) = (config.telemetry.metrics_listen, db.clone());
        tokio::spawn(async move {
            if let Err(e) = telemetry::serve_metrics(listen, handle, db, true).await {
                tracing::error!(error = %e, "metrics endpoint stopped");
            }
        });
    }

    if let Some(addr) = config.internal_listen {
        // 内部接口单独一个端口与路由表；同样记访问日志与指标（路由模板里只有账户 id，没有地址）。
        let internal = apollo
            .internal_router()
            .route_layer(axum::middleware::from_fn(telemetry::observe));
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("bind internal_listen {addr}"))?;
        tracing::info!(listen = %addr, "internal API started");
        tokio::spawn(async move {
            let serve = axum::serve(listener, internal.into_make_service_with_connect_info::<SocketAddr>());
            if let Err(e) = serve.with_graceful_shutdown(hermes::http::shutdown()).await {
                tracing::error!(error = %e, "internal API stopped");
            }
        });
    }
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    tracing::info!(listen = %config.listen, "jus-server started");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(hermes::http::shutdown())
        .await?;
    tracing::info!("jus-server stopped");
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

fn yes() -> bool {
    true
}

#[cfg(test)]
mod tests {
    #[test]
    fn example_config_parses() {
        let text = include_str!("../../jus.example.toml");
        let config: super::Config = toml::from_str(text).expect("jus.example.toml must stay valid");
        assert_eq!(config.apollo.sso_clients[0].scope, 4);
        assert!(config.hephaestus.is_some() && config.hermes.is_some());
        assert!(config.jquantum.auth == super::JQuantumAuth::InProcess, "默认在线校验");
        let shadow: super::Config = toml::from_str(&format!("{text}\n[jquantum]\nauth = \"shadow\"\n")).unwrap();
        assert!(shadow.jquantum.auth == super::JQuantumAuth::Shadow);
        let worker: super::WorkerConfig = toml::from_str(text).expect("the worker reads the same file");
        assert_eq!(worker.worker.mpirun_args, ["--allow-run-as-root"]);
        // 注释掉的 [hephaestus.aimerhq] 示例去掉注释后也要能解析。
        let block: String = text
            .lines()
            .skip_while(|l| !l.starts_with("# [hephaestus.aimerhq]"))
            .take_while(|l| l.starts_with('#'))
            .map(|l| format!("{}\n", l.trim_start_matches('#').trim_start()))
            .collect();
        let config: super::Config = toml::from_str(&format!("{text}\n{block}")).expect("aimerhq example must parse");
        let rules = config.hephaestus.unwrap().aimerhq.expect("aimerhq example");
        assert_eq!(
            (rules.paired_customers.len(), rules.special_jobs[0].people.len()),
            (2, 2)
        );
    }
}
