//! Hermes 的服务：管理端与家里的发信端。业务服务不链接这里，只链接基座 `hermes` 与契约 `jus-contracts`。
//!
//! - `map`：通信地图即代码（谁在总线上发收什么、谁能调谁的哪些 HTTP 路由）；`render` 从它生成 nats-server 配置、
//!   Istio 授权策略、数据库角色（`dbroles`）与 services.md；
//! - `manager`（特性 manager）：控制面。`topology` 声明拓扑，`manager` 记账、取封好的信、交给总线；
//!   寄宿在 jus-server 里时进程内查收件人并封装，独立运行时经 Apollo 的内部接口拿密文；
//! - `sender`（特性 sender）：家里的发信端，从总线拉信交给本机 Postfix；
//! - `cli`：二进制 `hermes --role=manager|sender`、`hermes render`、`hermes nats-config`、`hermes keygen-seal`、`hermes keygen-nkey`。
//!
//! 账本（`hermes.outbox`）的领取、记账与 SMTP 投递在 `hermes::mail`，直连路径与这里共用一套。

#[cfg(any(feature = "manager", feature = "sender"))]
pub mod dbroles;
#[cfg(feature = "manager")]
pub mod manager;
#[cfg(any(feature = "manager", feature = "sender"))]
pub mod map;
#[cfg(any(feature = "manager", feature = "sender"))]
pub mod render;
#[cfg(feature = "sender")]
pub mod sender;
#[cfg(any(feature = "manager", feature = "sender"))]
pub mod topology;

/// 用 `hermes.outbox` 的测试依次执行：投递循环会领取库里所有到期的信，并行的测试会互相干扰。
#[cfg(all(test, feature = "manager"))]
pub(crate) static TEST_DB: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
