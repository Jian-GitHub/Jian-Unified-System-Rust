//! 可观测性：一处装配，三种信号。每个服务的二进制（jus-server、jquantum-api……）用同一套，只有服务名不同。
//! 在特性 `telemetry` 之后：家里的发信端只要日志，不必编进 OpenTelemetry 与 Prometheus。
//!
//! - **日志**：JSON 写到 stdout，由集群的采集器收走。每个请求一行访问日志（健康检查与指标抓取除外）。
//! - **追踪**：配置了 `[telemetry] otlp_endpoint` 时，经 OTLP/HTTP 发往 OpenTelemetry Collector。
//!   入站请求按 W3C `traceparent` 接上 Istio 网关的链路；超过 1 秒的 SQL（sqlx 的慢语句警告）作为事件挂在请求的段上。
//! - **指标**：Prometheus 格式，在单独的内部端口（默认 9464）暴露，不经过网关，不对外。
//!
//! 业务活动有两个来源，汇到同一条时间序列 `jus_activity_total{action,outcome}`：
//! - 对外接口：路由上挂的活动名（`hermes::http::activity`）与失败种类随响应扩展带回这里，
//!   写进那一行访问日志与追踪属性。一次请求一行日志，回答谁、做了什么、结果、耗时、链路。
//! - 后台与领域事实（凭证事件、量子作业、邮件投递）：`target: "activity"` 的 tracing 事件，
//!   由下面的 ActivityCounter 计数。业务代码只写一行。

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::http::{Activity, Outcome};
use axum::extract::{MatchedPath, Request};
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};
use opentelemetry::propagation::Extractor;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider};
use serde::Deserialize;
use tracing::field::{Field, Visit};
use tracing::{Instrument, Subscriber};
use tracing_opentelemetry::OpenTelemetrySpanExt;
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

#[derive(Clone, Deserialize)]
pub struct Config {
    /// OpenTelemetry Collector 的 OTLP/HTTP 地址，例如 `http://otel-collector.observability:4318`。不配置就不发追踪。
    pub otlp_endpoint: Option<String>,
    /// 根采样率（0 到 1）。上游（网关）已决定采样时跟随上游。
    #[serde(default = "default_ratio")]
    pub sample_ratio: f64,
    /// 指标端口：只给集群内的抓取器访问。
    #[serde(default = "default_metrics")]
    pub metrics_listen: SocketAddr,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            otlp_endpoint: None,
            sample_ratio: default_ratio(),
            metrics_listen: default_metrics(),
        }
    }
}

fn default_ratio() -> f64 {
    0.2
}
fn default_metrics() -> SocketAddr {
    "0.0.0.0:9464".parse().expect("static address")
}

/// 进程退出时要把缓冲的追踪发完。
pub struct Guard(Option<SdkTracerProvider>);

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = p.shutdown();
        }
    }
}

/// 只有日志（keygen、token、worker 等命令行用途）。
/// 只装指标记录器，不动日志与追踪（日志已由调用方初始化的进程用，例如 hermes 管理端）。
pub fn metrics_only() -> anyhow::Result<PrometheusHandle> {
    Ok(PrometheusBuilder::new().install_recorder()?)
}

pub fn logs_only() {
    let _ = tracing_subscriber::registry()
        .with(filter())
        .with(tracing_subscriber::fmt::layer().json())
        .try_init();
}

fn filter() -> EnvFilter {
    EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,sqlx=warn".into())
}

/// 装好日志、追踪与指标。`service` 是追踪里的服务名（`service.name`）。返回的 Guard 要活到进程结束。
pub fn init(config: &Config, service: &'static str) -> anyhow::Result<(Guard, PrometheusHandle)> {
    let metrics = PrometheusBuilder::new()
        .set_buckets_for_metric(
            Matcher::Suffix("duration_seconds".into()),
            &[0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0],
        )?
        .install_recorder()?;

    let provider = match &config.otlp_endpoint {
        Some(endpoint) => {
            use opentelemetry_otlp::WithExportConfig;
            let exporter = opentelemetry_otlp::SpanExporter::builder()
                .with_http()
                .with_endpoint(format!("{}/v1/traces", endpoint.trim_end_matches('/')))
                .with_timeout(Duration::from_secs(5))
                .build()?;
            let resource = opentelemetry_sdk::Resource::builder()
                .with_service_name(service)
                .with_attribute(opentelemetry::KeyValue::new(
                    "service.version",
                    env!("CARGO_PKG_VERSION"),
                ))
                .build();
            Some(
                SdkTracerProvider::builder()
                    .with_batch_exporter(exporter)
                    .with_sampler(Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(
                        config.sample_ratio.clamp(0.0, 1.0),
                    ))))
                    .with_resource(resource)
                    .build(),
            )
        }
        None => None,
    };
    opentelemetry::global::set_text_map_propagator(opentelemetry_sdk::propagation::TraceContextPropagator::new());

    let otel = provider
        .as_ref()
        .map(|p| tracing_opentelemetry::layer().with_tracer(p.tracer(service)));
    tracing_subscriber::registry()
        .with(filter())
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_current_span(true)
                .with_span_list(false),
        )
        .with(otel)
        .with(ActivityCounter)
        .try_init()?;
    Ok((Guard(provider), metrics))
}

/// 内部指标端口。`mail_backlog`：同时采通知邮件发件箱（`hermes.mail_outbox`）的积压，只有拥有它的进程才开。
pub async fn serve_metrics(
    listen: SocketAddr,
    handle: PrometheusHandle,
    db: sqlx::PgPool,
    mail_backlog: bool,
) -> anyhow::Result<()> {
    // 连接池与进程的状态每 15 秒采一次。
    tokio::spawn(async move {
        let started = Instant::now();
        loop {
            metrics::gauge!("jus_db_pool_connections").set(db.size() as f64);
            metrics::gauge!("jus_db_pool_idle").set(db.num_idle() as f64);
            metrics::gauge!("jus_uptime_seconds").set(started.elapsed().as_secs_f64());
            // 发件箱积压：最老一封未发出的信等了多久。SMTP 故障、认证失效或 Hermes 未配置时它会一直涨。
            if mail_backlog {
                match crate::mail::backlog(&db).await {
                    Ok((pending, oldest)) => {
                        metrics::gauge!("hermes_outbox_pending").set(pending as f64);
                        metrics::gauge!("hermes_outbox_oldest_unsent_seconds").set(oldest);
                    }
                    Err(e) => tracing::warn!(error = %e, "email outbox backlog unavailable"),
                }
            }
            tokio::time::sleep(Duration::from_secs(15)).await;
        }
    });
    let app = axum::Router::new().route(
        "/metrics",
        axum::routing::get(move || {
            let handle = handle.clone();
            async move { handle.render() }
        }),
    );
    let listener = tokio::net::TcpListener::bind(listen).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

static REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

struct Headers<'a>(&'a HeaderMap);

impl Extractor for Headers<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }
    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(HeaderName::as_str).collect()
    }
}

/// 每个请求：一段追踪（接上上游的 traceparent）、一行访问日志、RED 指标、`x-request-id`。
/// 处理函数里的 Session / Ctx 会把账户写进这段追踪的 `enduser.id`。
pub async fn observe(mut req: Request, next: Next) -> Response {
    let started = Instant::now();
    let method = req.method().as_str().to_owned();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "unmatched".to_owned(), |p| p.as_str().to_owned());
    let request_id = req
        .headers()
        .get(&REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty() && v.len() <= 128)
        .map_or_else(new_request_id, str::to_owned);
    if let Ok(v) = HeaderValue::from_str(&request_id) {
        req.headers_mut().insert(REQUEST_ID.clone(), v);
    }
    let parent = opentelemetry::global::get_text_map_propagator(|p| p.extract(&Headers(req.headers())));
    let span = tracing::info_span!(
        "http",
        otel.name = %format!("{method} {route}"),
        otel.kind = "server",
        http.request.method = %method,
        http.route = %route,
        http.response.status_code = tracing::field::Empty,
        otel.status_code = tracing::field::Empty,
        request_id = %request_id,
        trace_id = tracing::field::Empty,
        enduser.id = tracing::field::Empty,
        activity = tracing::field::Empty,
        outcome = tracing::field::Empty,
    );
    let _ = span.set_parent(parent);
    // 日志里带上 trace_id，Grafana 可以从任何一行日志跳到它的整条链路。
    {
        use opentelemetry::trace::TraceContextExt;
        let trace = span.context().span().span_context().trace_id();
        if trace != opentelemetry::trace::TraceId::INVALID {
            span.record("trace_id", trace.to_string());
        }
    }

    let mut res = next.run(req).instrument(span.clone()).await;
    let status = res.status().as_u16();
    let elapsed = started.elapsed();
    span.record("http.response.status_code", i64::from(status));
    if status >= 500 {
        span.record("otel.status_code", "ERROR");
    }
    if let Ok(v) = HeaderValue::from_str(&request_id) {
        res.headers_mut().insert(REQUEST_ID.clone(), v);
    }

    let action = res.extensions().get::<Activity>().map(|a| a.0);
    let outcome = match res.extensions().get::<Outcome>() {
        Some(o) => o.0,
        None if status < 400 => "ok",
        None if status < 500 => "rejected",
        None => "error",
    };
    if let Some(action) = action {
        span.record("activity", action);
        span.record("outcome", outcome);
        metrics::counter!("jus_activity_total", "action" => action, "outcome" => outcome).increment(1);
    }
    let class = format!("{}xx", status / 100);
    metrics::counter!("jus_http_requests_total", "route" => route.clone(), "method" => method.clone(), "status" => class)
        .increment(1);
    metrics::histogram!("jus_http_request_duration_seconds", "route" => route.clone(), "method" => method.clone())
        .record(elapsed.as_secs_f64());
    if route != "/healthz" {
        span.in_scope(|| {
            tracing::info!(target: "access", status, latency_ms = elapsed.as_millis() as u64, "{method} {route}");
        });
    }
    res
}

fn new_request_id() -> String {
    use rand_core::RngCore;
    let mut b = [0u8; 12];
    rand_core::OsRng.fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// 把 `target: "activity"` 的事件计入 `jus_activity_total{action,outcome}`。
struct ActivityCounter;

#[derive(Default)]
struct ActivityFields {
    action: Option<String>,
    outcome: Option<String>,
}

impl Visit for ActivityFields {
    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "action" => self.action = Some(value.to_owned()),
            "outcome" => self.outcome = Some(value.to_owned()),
            _ => {}
        }
    }
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let text = format!("{value:?}").trim_matches('"').to_owned();
        self.record_str(field, &text);
    }
}

/// 活动事件的 (action, outcome)；不是活动事件就是 None。没写 outcome 的算成功。
fn activity(event: &tracing::Event<'_>) -> Option<(String, String)> {
    if event.metadata().target() != "activity" {
        return None;
    }
    let mut f = ActivityFields::default();
    event.record(&mut f);
    Some((f.action?, f.outcome.unwrap_or_else(|| "ok".into())))
}

impl<S: Subscriber> Layer<S> for ActivityCounter {
    fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
        if let Some((action, outcome)) = activity(event) {
            metrics::counter!("jus_activity_total", "action" => action, "outcome" => outcome).increment(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct Seen(Arc<Mutex<Vec<(String, String)>>>);

    impl<S: Subscriber> Layer<S> for Seen {
        fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
            if let Some(a) = activity(event) {
                self.0.lock().unwrap().push(a);
            }
        }
    }

    #[test]
    fn only_activity_events_are_counted() {
        let seen = Seen::default();
        let subscriber = tracing_subscriber::registry().with(seen.clone());
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "activity", action = "apollo.login", outcome = "denied", "login");
            tracing::info!(target: "activity", action = %"hephaestus.import", "import");
            tracing::info!(action = "not.activity", "other target");
            tracing::info!(target: "activity", "no action field");
        });
        assert_eq!(
            *seen.0.lock().unwrap(),
            [
                ("apollo.login".into(), "denied".into()),
                ("hephaestus.import".into(), "ok".into())
            ]
        );
    }
}
