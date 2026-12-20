//! Hermes：系统内外通信的基座与邮件的发件箱。
//!
//! 每个服务的二进制都链接这个库，用同一套方式连数据库、连消息总线、对外提供 HTTP：
//! - `db`：连接池与回滚安全的启动迁移；
//! - `http`：错误与响应信封、请求体、活动审计、客户端 IP；
//! - `bus`：NATS JetStream 的连接与发布（按消息 id 去重），发布失败的分类（暂时 / 永久）；
//! - `outbox`：各服务自己的事件发件箱、入箱校验与转发循环；
//! - `mail`：通知邮件的发件箱与 SMTP 投递，以及经总线请求发信（`mail::request`）；
//! - `telemetry`（特性 `telemetry`）：JSON 日志、OTLP 追踪、Prometheus 指标与每个请求的观测中间件。
//!
//! 总线上的信封、主题与载荷在 `jus-contracts`；管理端与家里的发信端（以及二进制 `hermes`）在 `hermes-svc`，
//! 它们复用这里的账本与 SMTP 投递。
//!
//! 它不依赖任何业务上下文（Apollo、Hephaestus、JQuantum）；需要业务数据时（例如收件地址）由组合根注入。
//! Hermes 作为独立服务运行时只做管理（声明拓扑、发信），从不做消息的中转站。

pub mod bus;
pub mod db;
pub mod http;
pub mod mail;
pub mod outbox;
#[cfg(feature = "telemetry")]
pub mod telemetry;
