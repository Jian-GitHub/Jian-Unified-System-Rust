//! 总线拓扑即代码：JetStream 的 stream、consumer、KV 桶，以及按服务划分的 NATS 用户权限，都在这里声明。
//!
//! 管理端启动时 `reconcile` 一遍（幂等：不存在就建，存在就按声明更新）；`hermes nats-config` 从同一份声明
//! 生成 nats-server 的用户与权限片段。限额都刻意定得小：NATS 跑在 2 核节点上，max_mem 64M、max_file 1G。
//!
//! 主题：
//! - `mail.requested.v1`  业务 → 管理端：给某个账户发什么（经业务自己的事件发件箱转发）；
//! - `mail.outbound.v1`   管理端 → 发信端：封装好收件地址的一封信；
//! - `mail.result.v1`     发信端 → 管理端：发出或放弃；
//! - `dead.mail.v1`       放弃投递的信（不含地址与正文）；
//! - `events.<服务>.…`    业务事件；
//! - `hermes.sender.heartbeat.v1`  发信端心跳（核心 NATS，不入 stream）。

use std::time::Duration;

/// 请求与结果：limits 保留 7 天，可回放、可审计。没有收件地址。
pub const MAIL: &str = "MAIL";
/// 待发的信：work-queue，发信端确认后即删除，封装的地址不在 NATS 里久留。
/// work-queue 要求各消费者的过滤主题互不重叠，这里只有发信端一个消费者，正合适；
/// 也因此它不能与 `MAIL` 合成一个 `mail.>` 的 stream（请求与结果各有消费者，还要留存）。
pub const MAIL_OUTBOUND: &str = "MAIL_OUTBOUND";
pub const EVENTS: &str = "EVENTS";
pub const DEAD: &str = "DEAD";

pub const OUTBOUND: &str = "mail.outbound.v1";
pub const RESULT: &str = "mail.result.v1";
pub const DEAD_MAIL: &str = "dead.mail.v1";
pub const HEARTBEAT: &str = "hermes.sender.heartbeat.v1";

pub const MANAGER_REQUESTS: &str = "hermes-manager-requests";
pub const MANAGER_RESULTS: &str = "hermes-manager-results";
pub const MANAGER_DEAD: &str = "hermes-manager-dead";
pub const SENDER: &str = "hermes-sender";

/// KV 桶，都只由 Apollo 写：令牌版本、已吊销的授权、验签公钥。
/// 吊销状态的两个 KV。JWKS 不放 KV：公钥由 apollo 的 HTTPS 端点发布，验签方自己拉取缓存，
/// 这样总线（及其管理端）出事也伪造不了令牌，管理端也不持有任何签名材料。
pub const BUCKETS: [&str; 2] = ["auth_versions", "revoked_grants"];

/// 发信端的重投间隔：没有确认（进程退出、卡住）时按它重投，暂时失败时发信端也按它延后（nak）。
/// NATS 让 ack_wait 等于第一档，所以单封发信（含 SMTP 超时）必须远短于 1 分钟。
pub const BACKOFF: [Duration; 4] = [
    Duration::from_secs(60),
    Duration::from_secs(5 * 60),
    Duration::from_secs(15 * 60),
    Duration::from_secs(3600),
];
/// 最多投递次数：1+5+15 分钟后每小时一次，约两天，与账本的 72 小时截止相当。到了就放弃并进死信。
pub const MAX_DELIVER: i64 = 50;

const MIB: i64 = 1024 * 1024;
const DAY: Duration = Duration::from_secs(24 * 3600);

#[cfg(feature = "manager")]
pub use declare::{buckets, consumers, reconcile, streams};

#[cfg(feature = "manager")]
mod declare {
    use super::*;
    use async_nats::jetstream::consumer::{DeliverPolicy, pull};
    use async_nats::jetstream::stream::{Config, DiscardPolicy, RetentionPolicy, StorageType};
    use async_nats::jetstream::{self, kv};

    const REQUESTED: &str = crate::mail::REQUESTED;

    fn stream(name: &str, subjects: &[&str], retention: RetentionPolicy, max_age: Duration, max_bytes: i64) -> Config {
        Config {
            name: name.into(),
            subjects: subjects.iter().map(|s| s.to_string()).collect(),
            retention,
            storage: StorageType::File,
            max_age,
            max_bytes,
            duplicate_window: Duration::from_secs(120),
            ..Default::default()
        }
    }

    /// 四个 stream，合计不超过 640MiB 文件存储。
    pub fn streams() -> Vec<Config> {
        let outbound = Config {
            // 满了就拒绝新信（管理端稍后重交），而不是丢掉还没发的。
            discard: DiscardPolicy::New,
            // 管理端领取一封信的租约是 5 分钟：进程在发布后、记账前退出，到期重交时仍在去重窗口里。
            duplicate_window: Duration::from_secs(600),
            ..stream(
                MAIL_OUTBOUND,
                &[OUTBOUND],
                RetentionPolicy::WorkQueue,
                7 * DAY,
                64 * MIB,
            )
        };
        vec![
            stream(MAIL, &[REQUESTED, RESULT], RetentionPolicy::Limits, 7 * DAY, 256 * MIB),
            outbound,
            stream(EVENTS, &["events.>"], RetentionPolicy::Limits, 7 * DAY, 256 * MIB),
            stream(DEAD, &["dead.>"], RetentionPolicy::Limits, 30 * DAY, 64 * MIB),
        ]
    }

    pub fn buckets() -> Vec<kv::Config> {
        let bucket = |name: &str, max_age: Duration, max_bytes: i64| kv::Config {
            bucket: name.into(),
            history: 1,
            max_age,
            max_bytes,
            storage: StorageType::File,
            ..Default::default()
        };
        vec![
            bucket(BUCKETS[0], Duration::ZERO, 16 * MIB),
            // 吊销记录只需活过令牌的最长寿命。grant_days 生产是 7、配置上限可到 90，取 100 天留余量；
            // 过期由订阅方按记录里的 expires_at 自己清理，这里只是兜底回收。
            bucket(BUCKETS[1], 100 * DAY, 16 * MIB),
        ]
    }

    /// (stream, 持久拉取消费者)。
    pub fn consumers() -> Vec<(&'static str, pull::Config)> {
        let durable = |name: &str, filter: &str| pull::Config {
            durable_name: Some(name.into()),
            filter_subject: filter.into(),
            ack_wait: Duration::from_secs(30),
            max_ack_pending: 100,
            ..Default::default()
        };
        vec![
            (MAIL, durable(MANAGER_REQUESTS, REQUESTED)),
            (MAIL, durable(MANAGER_RESULTS, RESULT)),
            (
                DEAD,
                pull::Config {
                    // 只数建好之后进来的死信。
                    deliver_policy: DeliverPolicy::New,
                    ..durable(MANAGER_DEAD, "dead.mail.>")
                },
            ),
            (
                MAIL_OUTBOUND,
                pull::Config {
                    ack_wait: BACKOFF[0],
                    max_deliver: MAX_DELIVER,
                    backoff: BACKOFF.to_vec(),
                    max_ack_pending: 10,
                    ..durable(SENDER, OUTBOUND)
                },
            ),
        ]
    }

    /// 按声明建立或更新全部拓扑。可重复执行；不删除声明之外的东西。
    pub async fn reconcile(js: &jetstream::Context) -> Result<(), async_nats::Error> {
        for config in streams() {
            let name = config.name.clone();
            js.create_or_update_stream(config).await?;
            tracing::info!(stream = %name, "stream reconciled");
        }
        for config in buckets() {
            let name = config.bucket.clone();
            js.create_or_update_key_value(config).await?;
            tracing::info!(bucket = %name, "kv bucket reconciled");
        }
        for (stream, config) in consumers() {
            let name = config.durable_name.clone().unwrap_or_default();
            js.create_consumer_on_stream(config, stream).await?;
            tracing::info!(stream, consumer = %name, "consumer reconciled");
        }
        Ok(())
    }
}

/// 一个 NATS 用户能发布、能订阅的主题。
#[derive(Debug, PartialEq)]
pub struct Permissions {
    pub user: &'static str,
    pub publish: Vec<String>,
    pub subscribe: Vec<String>,
}

/// 业务服务：发自己的事件与发信请求，读 KV（本地验签要吊销快照；JWKS 走 apollo 的 HTTPS）。
fn service(user: &'static str) -> Permissions {
    let mut publish = vec![format!("events.{user}.>"), crate::mail::REQUESTED.to_owned()];
    for b in BUCKETS {
        // 读 KV：桶信息、直接读取、监听（有序消费者及其流控回复）。
        publish.extend([
            format!("$JS.API.STREAM.INFO.KV_{b}"),
            format!("$JS.API.DIRECT.GET.KV_{b}.>"),
            format!("$JS.API.CONSUMER.CREATE.KV_{b}"),
            format!("$JS.API.CONSUMER.CREATE.KV_{b}.>"),
            format!("$JS.API.CONSUMER.DELETE.KV_{b}.>"),
            format!("$JS.FC.KV_{b}.>"),
        ]);
    }
    if user == "apollo" {
        publish.extend(BUCKETS.iter().map(|b| format!("$KV.{b}.>")));
    }
    Permissions {
        user,
        publish,
        subscribe: vec![],
    }
}

/// 拉取一个持久消费者并确认：取下一批、确认、查看消费者信息。
fn pull(stream: &str, consumer: &str) -> [String; 3] {
    [
        format!("$JS.API.CONSUMER.MSG.NEXT.{stream}.{consumer}"),
        format!("$JS.ACK.{stream}.{consumer}.>"),
        format!("$JS.API.CONSUMER.INFO.{stream}.{consumer}"),
    ]
}

fn manager() -> Permissions {
    let mut publish = vec![
        // 控制面：声明 stream、KV 与消费者。没有删除与清空。
        "$JS.API.INFO".to_owned(),
        "$JS.API.STREAM.CREATE.*".to_owned(),
        "$JS.API.STREAM.UPDATE.*".to_owned(),
        "$JS.API.STREAM.INFO.*".to_owned(),
        "$JS.API.CONSUMER.CREATE.>".to_owned(),
        OUTBOUND.to_owned(),
        "dead.mail.>".to_owned(),
    ];
    publish.extend(pull(MAIL, MANAGER_REQUESTS));
    publish.extend(pull(MAIL, MANAGER_RESULTS));
    publish.extend(pull(DEAD, MANAGER_DEAD));
    Permissions {
        user: "hermes-manager",
        publish,
        subscribe: vec![HEARTBEAT.to_owned()],
    }
}

/// 发信端在家里，最不受信：只能拉自己的消费者、回报结果、发死信与心跳。
fn sender() -> Permissions {
    let mut publish = pull(MAIL_OUTBOUND, SENDER).to_vec();
    publish.extend([RESULT.to_owned(), "dead.mail.>".to_owned(), HEARTBEAT.to_owned()]);
    Permissions {
        user: SENDER,
        publish,
        subscribe: vec![],
    }
}

/// 全部用户。`jus-server` 是这一阶段的单体，同时承载 Apollo、Hephaestus、JQuantum 与管理端，权限取并集。
/// 每个用户都只能订阅自己的回复收件箱（`bus::inbox_prefix`）。
pub fn permissions() -> Vec<Permissions> {
    let parts = [service("apollo"), service("hephaestus"), service("jquantum"), manager()];
    let mut monolith = Permissions {
        user: "jus-server",
        publish: vec![],
        subscribe: vec![],
    };
    let union = |list: &mut Vec<String>, more: &[String]| {
        for s in more {
            if !list.contains(s) {
                list.push(s.clone());
            }
        }
    };
    for p in &parts {
        union(&mut monolith.publish, &p.publish);
        union(&mut monolith.subscribe, &p.subscribe);
    }
    let mut all: Vec<_> = parts.into_iter().chain([sender(), monolith]).collect();
    for p in &mut all {
        p.subscribe.insert(0, format!("{}.>", crate::bus::inbox_prefix(p.user)));
    }
    all
}

/// `hermes nats-config` 的输入：用户名 → NKey 公钥（`U…`）。只为列出的用户生成。
#[derive(serde::Deserialize)]
pub struct NatsUsers {
    pub users: std::collections::BTreeMap<String, String>,
}

/// 生成 nats-server 配置片段（账户 JUS，开启 JetStream）。未知用户名或不像 NKey 用户公钥的值报错。
pub fn nats_config(input: &NatsUsers) -> Result<String, String> {
    let all = permissions();
    let quote = |items: &[String]| {
        items
            .iter()
            .map(|s| format!("            \"{s}\"\n"))
            .collect::<String>()
    };
    let mut users = String::new();
    for (name, key) in &input.users {
        let p = all
            .iter()
            .find(|p| p.user == name)
            .ok_or_else(|| format!("unknown user {name:?}"))?;
        let valid = key.len() == 56 && key.starts_with('U') && key.bytes().all(|b| b.is_ascii_alphanumeric());
        if !valid {
            return Err(format!(
                "{name}: {key:?} is not an NKey user public key (U…, 56 characters)"
            ));
        }
        users.push_str(&format!(
            "      # {name}\n      {{\n        nkey: \"{key}\"\n        permissions: {{\n          publish: {{ allow: [\n{}          ] }}\n          subscribe: {{ allow: [\n{}          ] }}\n        }}\n      }}\n",
            quote(&p.publish),
            quote(&p.subscribe)
        ));
    }
    Ok(format!(
        "# 由 `hermes nats-config` 生成：NATS 用户与权限。不要手改：改 hermes/src/topology.rs 后重新生成。\n\
         # 服务器另需：jetstream {{ store_dir: \"/data\", max_memory_store: 64MB, max_file_store: 1GB }}\n\
         # 家里的发信端经 WebSocket 连入时另需：websocket {{ port: 8080, no_tls: true }}（TLS 在入口终结）。\n\
         accounts {{\n  JUS {{\n    jetstream: enabled\n    users: [\n{users}    ]\n  }}\n}}\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(user: &str) -> Permissions {
        permissions().into_iter().find(|p| p.user == user).unwrap()
    }

    #[test]
    fn only_apollo_writes_kv() {
        for p in permissions() {
            let writes_kv = p.publish.iter().any(|s| s.starts_with("$KV."));
            assert_eq!(writes_kv, p.user == "apollo" || p.user == "jus-server", "{}", p.user);
        }
        for b in BUCKETS {
            assert!(of("apollo").publish.contains(&format!("$KV.{b}.>")));
        }
    }

    #[test]
    fn sender_can_only_pull_its_consumer_and_report() {
        let p = of(SENDER);
        let expected = [
            "$JS.API.CONSUMER.MSG.NEXT.MAIL_OUTBOUND.hermes-sender",
            "$JS.ACK.MAIL_OUTBOUND.hermes-sender.>",
            "$JS.API.CONSUMER.INFO.MAIL_OUTBOUND.hermes-sender",
            "mail.result.v1",
            "dead.mail.>",
            "hermes.sender.heartbeat.v1",
        ];
        assert_eq!(p.publish, expected);
        assert_eq!(p.subscribe, ["_INBOX_hermes-sender.>"]);
        // 不能发请求、不能冒充管理端发信、不能碰别的 stream 或 JS API。
        for denied in [
            "mail.requested.v1",
            "mail.outbound.v1",
            "$JS.API.>",
            "$JS.API.STREAM.CREATE.*",
            "events.apollo.>",
        ] {
            assert!(!p.publish.iter().any(|s| s == denied), "{denied}");
        }
    }

    #[test]
    fn manager_declares_but_never_deletes() {
        let p = of("hermes-manager");
        assert!(p.publish.iter().any(|s| s == "$JS.API.STREAM.CREATE.*"));
        assert!(
            !p.publish
                .iter()
                .any(|s| s.contains("DELETE") || s.contains("PURGE") || s == "$JS.API.>")
        );
        assert!(!p.publish.iter().any(|s| s.starts_with("events.") || s == RESULT));
        assert_eq!(p.subscribe, ["_INBOX_hermes-manager.>", HEARTBEAT]);
    }

    #[test]
    fn services_publish_only_their_own_events() {
        let p = of("hephaestus");
        assert!(p.publish.contains(&"events.hephaestus.>".to_owned()));
        assert!(!p.publish.iter().any(|s| s.starts_with("events.apollo")));
        assert!(!p.publish.iter().any(|s| s == OUTBOUND || s.starts_with("$JS.ACK")));
        // 每个用户只订阅自己的收件箱，没有 `_INBOX.>` 这样能偷看别人回复的通配。
        for p in permissions() {
            assert!(!p.subscribe.iter().any(|s| s == "_INBOX.>" || s == ">"), "{}", p.user);
        }
    }

    #[test]
    fn config_text_lists_requested_users() {
        let key = format!("U{}", "A".repeat(55));
        let input = NatsUsers {
            users: [("hermes-sender".to_owned(), key.clone())].into(),
        };
        let text = nats_config(&input).unwrap();
        assert!(text.contains(&format!("nkey: \"{key}\"")));
        assert!(text.contains("\"$JS.ACK.MAIL_OUTBOUND.hermes-sender.>\""));
        assert!(!text.contains("$KV."), "未列出的用户不生成");
        let bad = |name: &str, key: &str| NatsUsers {
            users: [(name.to_owned(), key.to_owned())].into(),
        };
        assert!(nats_config(&bad("mallory", &key)).is_err());
        assert!(nats_config(&bad("apollo", "SUAAAA")).is_err(), "种子不是公钥");
    }
}
