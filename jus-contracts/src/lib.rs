//! 服务之间的线上契约：总线上的信封、主题与载荷。只有数据类型与常量，没有 I/O。
//!
//! 生产者与消费者各自链接这个 crate，拆成独立部署的服务后也用同一份定义：
//! - [`Envelope`]：事件发件箱发出的每条消息的信封；`$KV.<桶>.<键>` 主题的拼与拆；
//! - [`events`]：业务事件的主题 `events.<服务>.…`；
//! - [`revocation`]：Apollo 写、各服务读的吊销 KV（`auth_versions`、`revoked_grants`）；
//! - [`mail`]：业务 → Hermes 管理端 → 家里的发信端之间的发信请求、交付、回报与死信；
//! - [`internal`]：服务之间的同步内部接口（`/internal/v1/…`，只在集群内的单独端口上）。
//!
//! 只改格式时：只增字段、只增版本（`.v2` 主题或信封的 `version`），消费者先于生产者升级。

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;

/// 总线上每条事件的信封。消费者按 `type` 与 `version` 解释 `payload`，按 `id` 去重。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    /// 全局唯一："<schema>.<发件箱 id>"，同时是 `Nats-Msg-Id`。
    pub id: String,
    /// 事件类型，即发布时的主题，例如 `apollo.account.deleted`。
    #[serde(rename = "type")]
    pub kind: String,
    pub version: i32,
    /// 业务事务提交的时间（入箱时间），不是发布时间。
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: OffsetDateTime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    pub payload: Value,
}

/// KV 条目的发布主题：`$KV.<bucket>.<key>`。发到这里的消息就是该键的新值。
pub fn kv_subject(bucket: &str, key: impl std::fmt::Display) -> String {
    format!("$KV.{bucket}.{key}")
}

/// `$KV.<bucket>.<key>` → (bucket, key)；不是 KV 主题时为 None。
pub fn kv_target(subject: &str) -> Option<(&str, &str)> {
    subject.strip_prefix("$KV.")?.split_once('.')
}

/// 业务事件：`events.<服务>.…`。每个服务只能发自己名下的主题（NATS 权限按它生成）。
pub mod events {
    /// 全部业务事件（EVENTS stream 承接的主题）。
    pub const ALL: &str = "events.>";

    /// 一个服务名下的全部事件主题：`events.<service>.>`。
    pub fn of(service: &str) -> String {
        format!("events.{service}.>")
    }
}

/// 吊销：Apollo 经事件发件箱写进两个 KV 桶，各服务本地验签时跟随（见 apollo-guard）。只有公开信息。
pub mod revocation {
    use serde_json::{Value, json};

    /// 账户 → 认证版本。
    pub const AUTH_VERSIONS: &str = "auth_versions";
    /// 被吊销的授权 id → 到期时间。
    pub const REVOKED_GRANTS: &str = "revoked_grants";
    /// 吊销状态的两个 KV 桶，都只由 Apollo 写。
    pub const BUCKETS: [&str; 2] = [AUTH_VERSIONS, REVOKED_GRANTS];

    /// 一条吊销信息，也是 KV 里的一个键。
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Update {
        /// 账户的认证版本前进到 `version`：在更早版本下签发的令牌全部失效。
        AuthVersion { account: u64, version: u64 },
        /// 授权被吊销；`expires_at`（Unix 秒）之后令牌自然失效，这条记录也可以丢掉。
        GrantRevoked { grant: u64, account: u64, expires_at: i64 },
    }

    impl Update {
        /// 发布主题：`$KV.<bucket>.<key>`。发到这里的消息就是 KV 条目的新值。
        pub fn subject(&self) -> String {
            match self {
                Self::AuthVersion { account, .. } => super::kv_subject(AUTH_VERSIONS, account),
                Self::GrantRevoked { grant, .. } => super::kv_subject(REVOKED_GRANTS, grant),
            }
        }

        pub fn payload(&self) -> Value {
            match self {
                Self::AuthVersion { version, .. } => json!({ "version": version }),
                Self::GrantRevoked {
                    account, expires_at, ..
                } => json!({ "account": account, "expires_at": expires_at }),
            }
        }

        /// 从 KV 条目还原。值通常是 Hermes 的事件信封（取 `payload`），也接受直接写入的载荷（运维手工吊销）。
        pub fn from_entry(bucket: &str, key: &str, value: &[u8]) -> Option<Self> {
            let v: Value = serde_json::from_slice(value).ok()?;
            let p = v.get("payload").unwrap_or(&v);
            let key: u64 = key.parse().ok()?;
            match bucket {
                AUTH_VERSIONS => Some(Self::AuthVersion {
                    account: key,
                    version: p["version"].as_u64()?,
                }),
                REVOKED_GRANTS => Some(Self::GrantRevoked {
                    grant: key,
                    account: p["account"].as_u64()?,
                    expires_at: p["expires_at"].as_i64()?,
                }),
                _ => None,
            }
        }
    }
}

/// 通知邮件经总线的往来。收件地址与正文只以封装（sealed box）的形式出现在总线上。
///
/// - `mail.requested.v1`  业务 → 管理端：给某个账户发什么（经业务自己的事件发件箱转发）；
/// - `mail.outbound.v1`   管理端 → 发信端：封装好收件地址的一封信；
/// - `mail.result.v1`     发信端 → 管理端：发出或放弃；
/// - `dead.mail.v1`       放弃投递的信（不含地址与正文）；
/// - `hermes.sender.heartbeat.v1`  发信端心跳（核心 NATS，不入 stream）。
pub mod mail {
    use serde::{Deserialize, Serialize};
    use time::OffsetDateTime;

    /// 业务请求发信的主题。载荷是 [`MailRequest`]，信封 id 即请求 id，管理端按它幂等入账。
    pub const REQUESTED: &str = "mail.requested.v1";
    pub const OUTBOUND: &str = "mail.outbound.v1";
    pub const RESULT: &str = "mail.result.v1";
    pub const DEAD_MAIL: &str = "dead.mail.v1";
    pub const HEARTBEAT: &str = "hermes.sender.heartbeat.v1";

    /// `mail.requested.v1` 的载荷。只有账户，没有地址：地址由管理端向 Apollo 查。
    #[derive(Debug, Serialize, Deserialize)]
    pub struct MailRequest {
        pub account_id: i64,
        pub subject: String,
        pub paragraphs: Vec<String>,
        /// 信的种类，例如 `jquantum.job.started`，只用于统计与排障。
        pub kind: String,
    }

    /// `mail.outbound.v1`：管理端交给发信端的一封信。收件地址与正文只以封装（sealed box）的形式出现。
    #[derive(Debug, Serialize, Deserialize)]
    pub struct Outbound {
        /// 账本 id。发信端按它去重、回报。
        pub id: i64,
        /// 第几次交付（消息 id 的一部分）。
        pub attempt: i32,
        pub subject: String,
        /// Base64：`Sealed` 的 JSON 对发信端公钥的 sealed box。
        pub sealed: String,
        /// 过了这个时间就不再发：账本已按超时记为失败。
        #[serde(with = "time::serde::rfc3339")]
        pub expires_at: OffsetDateTime,
    }

    /// 封装的内容：只有发信端能打开。
    #[derive(Serialize, Deserialize)]
    pub struct Sealed {
        pub to: String,
        pub html: String,
    }

    /// `mail.result.v1`：发信端回报一封信的结局。原因里不含收件地址（发信端已抹去）。
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    pub struct MailResult {
        pub id: i64,
        pub attempt: i32,
        /// `sent` 或 `failed`。暂时失败由发信端按退避重投，不回报。
        pub outcome: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<String>,
    }

    /// `dead.mail.v1`：放弃投递的信，供运维查看与告警。不含收件地址与正文。
    #[derive(Debug, Serialize, Deserialize)]
    pub struct DeadLetter {
        pub id: i64,
        pub attempt: i32,
        pub subject: String,
        pub reason: String,
        /// `sender` 或 `manager`。
        pub by: String,
    }
}

/// 服务之间的同步内部接口。路径都在 `/internal/v1/` 之下，只挂在服务的内部监听端口（例如 Apollo 的
/// `internal_listen`），从不并进对外路由，所以公网网关到不了。调用方自带超时，失败按各自的重试策略处理。
pub mod internal {
    use serde::{Deserialize, Serialize};

    /// Apollo：为一封通知邮件查出收件人并封装（axum 路由模板）。
    pub const SEALED_MAIL_ROUTE: &str = "/internal/v1/accounts/{id}/sealed-mail";

    /// [`SEALED_MAIL_ROUTE`] 的具体路径。
    pub fn sealed_mail_path(account: i64) -> String {
        format!("/internal/v1/accounts/{account}/sealed-mail")
    }

    /// `POST` [`SEALED_MAIL_ROUTE`] 的请求：信的正文段落（纯文本，Apollo 渲染时转义）。
    #[derive(Debug, Serialize, Deserialize)]
    pub struct SealRequest {
        pub paragraphs: Vec<String>,
    }

    /// `200` 的回应：[`super::mail::Sealed`]（收件地址与渲染好的正文）对发信端公钥的 sealed box，Base64，
    /// 直接放进 [`super::mail::Outbound::sealed`]。调用方（Hermes 管理端）因此从不见明文地址与称呼。
    #[derive(Debug, Serialize, Deserialize)]
    pub struct SealedMail {
        pub sealed: String,
    }

    /// 账户不存在或没有通知邮箱：`404`，信封 `{"code":404,"message":NO_RECIPIENT}`。
    /// 调用方只在看到这个 message 时放弃这封信；别的 404（例如地址配错、打到了别的服务）按暂时故障重试。
    pub const NO_RECIPIENT: &str = "no_recipient";

    // ── Hephaestus → Apollo：浏览器 SSO 会话与 Google Sheets 代理 ──
    // 会话令牌是 Apollo 签发的不透明令牌（浏览器 Cookie 里那一个）：只在 exchange 的回应里出现一次，
    // 之后只在请求体里（从不在路径、查询串里），Apollo 只存它的 SHA-256。

    /// 授权码 + PKCE 换会话：请求 [`SsoExchange`]，`200` 回 [`SsoSession`]（带 `token`）。
    pub const SSO_EXCHANGE_ROUTE: &str = "/internal/v1/sso/exchange";
    /// 会话内省：请求 [`SsoToken`]，`200` 回 [`SsoSession`]（不带 `token`）；无效是 `401` + [`CREDENTIALS`]。
    pub const SSO_INTROSPECT_ROUTE: &str = "/internal/v1/sso/introspect";
    /// 结束会话并吊销它背后的授权：请求 [`SsoToken`]，`200` 回 `{}`；令牌本来就无效也是 `200`。
    pub const SSO_REVOKE_ROUTE: &str = "/internal/v1/sso/revoke";
    /// 在线校验一枚子系统令牌（用户自己在 Apollo 里生成的）：请求 [`GrantToken`]，`200` 回 [`GrantAccount`]；
    /// 无效或已吊销是 `401` + [`CREDENTIALS`]，权限不够是 `403` + [`FORBIDDEN`]。给不常发生、要吊销当场生效的事用；
    /// 高频的校验用 `apollo-guard` 在本地做。
    pub const GRANT_ROUTE: &str = "/internal/v1/sso/grant";
    /// Google Sheets 的一次操作（axum 路由模板），`{action}` 是 [`SHEETS_ACTIONS`] 之一：
    /// 请求 [`SheetsRequest`]，`200` 回 [`SheetsReply`]。账户取自会话令牌，调用方不能替别人操作。
    pub const SHEETS_ROUTE: &str = "/internal/v1/sheets/{action}";
    pub const SHEETS_ACTIONS: [&str; 6] = ["status", "start", "finish", "read", "tabs", "disconnect"];

    /// [`SHEETS_ROUTE`] 的具体路径。
    pub fn sheets_path(action: &str) -> String {
        format!("/internal/v1/sheets/{action}")
    }

    #[derive(Debug, Serialize, Deserialize)]
    pub struct SsoExchange {
        pub client: String,
        pub code: String,
        pub redirect_uri: String,
        pub verifier: String,
    }

    #[derive(Debug, Serialize, Deserialize)]
    pub struct SsoToken {
        pub client: String,
        pub token: String,
    }

    /// Argus 的权限位（`apollo_core::values::Scope::ARGUS`；`apollo::internal` 的测试核对两边一致）。
    pub const GRANT_ARGUS: u8 = 2;

    #[derive(Debug, Serialize, Deserialize)]
    pub struct GrantToken {
        pub token: String,
        /// 需要的权限位。
        pub scope: u8,
    }

    /// 令牌是谁的。
    #[derive(Debug, Serialize, Deserialize)]
    pub struct GrantAccount {
        pub account: u64,
    }

    /// 一个有效的会话。字段与 Apollo 的 `sso::SessionView` 相同，另加数字形式的 `account`。
    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    pub struct SsoSession {
        /// 只有 exchange 的回应带它。
        #[serde(default, skip_serializing_if = "String::is_empty")]
        pub token: String,
        pub account: u64,
        pub display_name: String,
        /// 名字的三段（旧版 Apollo 不发，缺省为空）。
        #[serde(default)]
        pub given_name: String,
        #[serde(default)]
        pub middle_name: String,
        #[serde(default)]
        pub family_name: String,
        pub csrf_token: String,
        /// RFC 3339。
        pub expires_at: String,
        pub scope: u8,
    }

    /// Sheets 请求：会话令牌决定账户；其余字段按操作取用（finish：state、code；read：spreadsheet、range）。
    #[derive(Debug, Default, Serialize, Deserialize)]
    #[serde(default)]
    pub struct SheetsRequest {
        pub client: String,
        pub token: String,
        pub state: String,
        pub code: String,
        pub spreadsheet: String,
        pub range: String,
    }

    #[derive(Debug, Default, Serialize, Deserialize)]
    #[serde(default)]
    pub struct SheetsReply {
        pub url: String,
        pub bound: bool,
        pub connected: bool,
        pub rows: Vec<Vec<String>>,
        /// `tabs` 动作：表格里各工作表的名字，按表格里的顺序。
        pub tabs: Vec<String>,
    }

    /// 失败的回应体：`{"code":<状态码>,"message":…,"error":<下面的稳定错误码>}`。调用方只信这个字段：
    /// 没有它的 4xx/5xx（网关、Envoy、地址配错）一律按暂时故障处理，不当成「令牌无效」。
    #[derive(Debug, Serialize, Deserialize)]
    pub struct Failure {
        pub error: String,
    }

    /// `401`：令牌或授权码无效、过期、认证版本已变、授权已吊销。
    pub const CREDENTIALS: &str = "credentials";
    /// `403`：客户端已停用、权限不足；Sheets：没有绑定 Google 或没有授权。
    pub const FORBIDDEN: &str = "forbidden";
    /// `400`：输入不合法（表格链接、范围）。
    pub const INVALID: &str = "invalid";
    /// `404`：Sheets：表格没有共享给绑定的 Google 账户。
    pub const NOT_FOUND: &str = "not_found";
    /// `409`：冲突。
    pub const CONFLICT: &str = "conflict";
    /// `503`：Apollo 的数据库或 Google 暂时不可用。
    pub const UNAVAILABLE: &str = "unavailable";
}

#[cfg(test)]
mod tests {
    use super::revocation::{AUTH_VERSIONS, Update};
    use super::*;
    use serde_json::json;

    #[test]
    fn kv_subjects_round_trip() {
        assert_eq!(kv_subject("auth_versions", 42), "$KV.auth_versions.42");
        assert_eq!(kv_target("$KV.auth_versions.42"), Some(("auth_versions", "42")));
        assert_eq!(kv_target("events.apollo.x"), None);
        assert_eq!(events::of("apollo"), "events.apollo.>");
        assert_eq!(
            internal::SEALED_MAIL_ROUTE.replace("{id}", "42"),
            internal::sealed_mail_path(42)
        );
        for action in internal::SHEETS_ACTIONS {
            assert_eq!(
                internal::SHEETS_ROUTE.replace("{action}", action),
                internal::sheets_path(action)
            );
        }
    }

    #[test]
    fn updates_round_trip_through_kv_entries() {
        let updates = [
            Update::AuthVersion { account: 7, version: 4 },
            Update::GrantRevoked {
                grant: 9,
                account: 7,
                expires_at: 1_700_000_000,
            },
        ];
        for u in updates {
            let subject = u.subject();
            let (bucket, key) = kv_target(&subject).unwrap();
            let envelope = json!({ "id": "apollo.1", "type": subject, "version": 1, "payload": u.payload() });
            assert_eq!(
                Update::from_entry(bucket, key, envelope.to_string().as_bytes()),
                Some(u)
            );
            assert_eq!(
                Update::from_entry(bucket, key, u.payload().to_string().as_bytes()),
                Some(u)
            );
        }
        assert_eq!(Update::from_entry(AUTH_VERSIONS, "x", b"{\"version\":1}"), None);
        assert_eq!(Update::from_entry("other", "7", b"{\"version\":1}"), None);
    }
}
