//! Hermes：系统内外通信的基座与邮件。
//!
//! 每个服务的二进制都链接这个库，用同一套方式连数据库、连消息总线、对外提供 HTTP：
//! - `db`：连接池与回滚安全的启动迁移；
//! - `http`：错误与响应信封、请求体、活动审计、客户端 IP；
//! - `bus`：NATS JetStream 的连接与发布（按消息 id 去重），以及各服务自己的事件发件箱与转发循环；
//! - `mail`：通知邮件的发件箱与 SMTP 投递，以及经总线请求发信（`mail::request`）。
//!
//! 管理与发信的代码只在开了特性时编译，别的服务不链接它们：
//! - `manager`：控制面（`topology` 声明拓扑与权限，`manager` 记账、封装收件地址、交给总线）；
//! - `sender`：家里的发信端（`sender`），从总线拉信交给本机 Postfix；
//! - `cli`：二进制 `hermes --role=manager|sender`、`hermes nats-config`、`hermes keygen-seal`。
//!
//! 它不依赖任何业务上下文（Apollo、Hephaestus、JQuantum）；需要业务数据时（例如收件地址）由组合根注入。
//! Hermes 作为独立服务运行时只做管理（声明拓扑、发信），从不做消息的中转站。

pub mod bus;
pub mod db;
pub mod http;
pub mod mail;
#[cfg(feature = "manager")]
pub mod manager;
#[cfg(feature = "sender")]
pub mod sender;
#[cfg(any(feature = "manager", feature = "sender"))]
pub mod topology;

/// 用 `hermes.outbox` 的测试依次执行：投递循环会领取库里所有到期的信，并行的测试会互相干扰。
#[cfg(test)]
pub(crate) static TEST_DB: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
