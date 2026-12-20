//! 总线拓扑即代码：JetStream 的 stream、consumer、KV 桶，以及按服务划分的 NATS 用户权限，都在这里声明。
//!
//! 管理端启动时 `reconcile` 一遍（幂等：不存在就建，存在就按声明更新）。谁能发、能收哪些主题在通信地图
//! （`crate::map`），`hermes render` 从地图与这里的声明生成 nats-server 的配置。限额都刻意定得小：NATS 跑在 2 核节点上，max_mem 64M、max_file 1G。
//!
//! 主题与载荷是服务之间的契约，定义在 `jus_contracts`（`mail`、`events`、`revocation`）；这里只决定
//! 它们落在哪个 stream、由哪个消费者读、哪个用户能发能收。

use std::time::Duration;

use crate::map::NatsUsers;
use jus_contracts::mail::{OUTBOUND, REQUESTED, RESULT};
#[cfg(feature = "manager")]
use jus_contracts::{events, revocation::BUCKETS};

/// 请求与结果：limits 保留 7 天，可回放、可审计。没有收件地址。
pub const MAIL: &str = "MAIL";
/// 待发的信：work-queue，发信端确认后即删除，封装的地址不在 NATS 里久留。
/// work-queue 要求各消费者的过滤主题互不重叠，这里只有发信端一个消费者，正合适；
/// 也因此它不能与 `MAIL` 合成一个 `mail.>` 的 stream（请求与结果各有消费者，还要留存）。
pub const MAIL_OUTBOUND: &str = "MAIL_OUTBOUND";
pub const EVENTS: &str = "EVENTS";
pub const DEAD: &str = "DEAD";
/// 全部 stream（不含 KV 桶背后的 `KV_<桶>`）。管理端的 NATS 权限只放行声明这几个。
pub const STREAMS: [&str; 4] = [MAIL, MAIL_OUTBOUND, EVENTS, DEAD];

pub const MANAGER_REQUESTS: &str = "hermes-manager-requests";
pub const MANAGER_RESULTS: &str = "hermes-manager-results";
pub const MANAGER_DEAD: &str = "hermes-manager-dead";
pub const SENDER: &str = "hermes-sender";
/// 管理端的死信消费者读的主题：所有 `dead.mail.*`。
pub const DEAD_FILTER: &str = "dead.mail.>";

/// 全部持久拉取消费者：(stream, 名字, 过滤主题)。管理端按它声明（`consumers`），NATS 权限按它放行
/// 各自的 `$JS.API.CONSUMER.CREATE.<stream>.<名字>.<过滤主题>`（`crate::map`），两边不会对不上。
pub const DURABLES: [(&str, &str, &str); 4] = [
    (MAIL, MANAGER_REQUESTS, REQUESTED),
    (MAIL, MANAGER_RESULTS, RESULT),
    (DEAD, MANAGER_DEAD, DEAD_FILTER),
    (MAIL_OUTBOUND, SENDER, OUTBOUND),
];

// KV 桶只有吊销状态的两个（`jus_contracts::revocation::BUCKETS`），都只由 Apollo 写。JWKS 不放 KV：
// 公钥由 apollo 的 HTTPS 端点发布，验签方自己拉取缓存，这样总线（及其管理端）出事也伪造不了令牌，
// 管理端也不持有任何签名材料。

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

/// NATS 的 max_payload：1 MiB。必须容得下发件箱的信封上限（`hermes::outbox::MAX_ENVELOPE`，512 KiB）加消息头。
pub const MAX_PAYLOAD: usize = 1024 * 1024;
// 编译期检查：信封上限加 64 KiB 的消息头余量要发得出去。
const _: () = assert!(MAX_PAYLOAD >= hermes::outbox::MAX_ENVELOPE + 64 * 1024);
/// JetStream 的上限：NATS 跑在 2 核节点上，内存 64 MiB、文件 1 GiB（拓扑里各 stream 的 max_bytes 合计在内）。
pub const MAX_MEMORY_STORE: i64 = 64 * 1024 * 1024;
pub const MAX_FILE_STORE: i64 = 1024 * 1024 * 1024;

/// NATS 服务器本身：名字、端口与 JetStream 目录。生产用默认值（端口与通信地图一致）；测试换成空闲端口与临时目录。
#[derive(Clone, Debug)]
pub struct Server {
    pub name: String,
    pub client_port: u16,
    pub websocket_port: u16,
    pub monitor_port: u16,
    pub store_dir: String,
}

impl Default for Server {
    fn default() -> Self {
        Self {
            name: "jus-nats".into(),
            client_port: crate::map::NATS_CLIENT,
            websocket_port: crate::map::NATS_WEBSOCKET,
            monitor_port: crate::map::NATS_MONITOR,
            store_dir: "/data".into(),
        }
    }
}

/// 完整的 nats-server 配置：服务器、JetStream 限额、WebSocket 与账户 JUS 的用户（`map::accounts`）。
pub fn server_conf(o: &Server, users: &NatsUsers, header: &str) -> Result<String, String> {
    if users.users.is_empty() {
        return Err("users.toml lists no users: a NATS server without users accepts anonymous clients".into());
    }
    Ok(format!(
        "# {header}\n\
         # 改 hermes-svc/src/map.rs 或 topology.rs 后重新生成。只含 NKey 公钥，没有秘密；放进 ConfigMap。\n\
         server_name: \"{name}\"\n\
         listen: \"0.0.0.0:{client}\"\n\
         # 监测（/varz、/connz、/jsz）。Istio 只放行监测的身份。\n\
         http: \"0.0.0.0:{monitor}\"\n\
         # 发件箱的信封上限 512 KiB（hermes::outbox::MAX_ENVELOPE）加消息头的余量。\n\
         max_payload: {MAX_PAYLOAD}\n\
         jetstream {{\n  store_dir: \"{store}\"\n  max_memory_store: {MAX_MEMORY_STORE}\n  max_file_store: {MAX_FILE_STORE}\n}}\n\
         # 家里的发信端经入口网关（wss://…:443）连进来：TLS 在网关终结，到这里是网格内的 mTLS。\n\
         # WebSocket 连接用下面同一套 NKey 用户认证。\n\
         websocket {{\n  port: {ws}\n  no_tls: true\n}}\n\
         # 不设 no_auth_user：每个连接都要 NKey 认证。不设 system_account：没有用户需要系统事件，监测走 HTTP，\n\
         # 服务器自动建的 $SYS 账户里没有用户，谁也登不进去。\n\
         {accounts}",
        name = o.name,
        client = o.client_port,
        monitor = o.monitor_port,
        store = o.store_dir,
        ws = o.websocket_port,
        accounts = crate::map::accounts(users)?,
    ))
}

#[cfg(feature = "manager")]
const MIB: i64 = 1024 * 1024;
#[cfg(feature = "manager")]
const DAY: Duration = Duration::from_secs(24 * 3600);

#[cfg(feature = "manager")]
pub use declare::{buckets, consumers, reconcile, streams};

#[cfg(feature = "manager")]
mod declare {
    use super::*;
    use async_nats::jetstream::consumer::{DeliverPolicy, pull};
    use async_nats::jetstream::stream::{Config, DiscardPolicy, RetentionPolicy, StorageType};
    use async_nats::jetstream::{self, kv};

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
            stream(EVENTS, &[events::ALL], RetentionPolicy::Limits, 7 * DAY, 256 * MIB),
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

    /// (stream, 持久拉取消费者)，顺序与名字取自 [`DURABLES`]。
    pub fn consumers() -> Vec<(&'static str, pull::Config)> {
        DURABLES
            .iter()
            .map(|&(stream, name, filter)| {
                let base = pull::Config {
                    durable_name: Some(name.into()),
                    filter_subject: filter.into(),
                    ack_wait: Duration::from_secs(30),
                    max_ack_pending: 100,
                    ..Default::default()
                };
                let config = match name {
                    // 只数建好之后进来的死信。
                    MANAGER_DEAD => pull::Config {
                        deliver_policy: DeliverPolicy::New,
                        ..base
                    },
                    SENDER => pull::Config {
                        ack_wait: BACKOFF[0],
                        max_deliver: MAX_DELIVER,
                        backoff: BACKOFF.to_vec(),
                        max_ack_pending: 10,
                        ..base
                    },
                    _ => base,
                };
                (stream, config)
            })
            .collect()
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

#[cfg(test)]
mod tests {
    use super::*;

    fn users() -> NatsUsers {
        let key = |c: char| format!("U{}", c.to_string().repeat(55));
        NatsUsers {
            users: [
                ("jus-server".to_owned(), key('A')),
                ("hermes-sender".to_owned(), key('B')),
            ]
            .into(),
        }
    }

    #[cfg(feature = "manager")]
    #[test]
    fn declarations_match_the_names_the_permissions_use() {
        let names: Vec<_> = streams().into_iter().map(|c| c.name).collect();
        assert_eq!(names, STREAMS);
        for ((stream, config), (s, name, filter)) in consumers().iter().zip(DURABLES) {
            assert_eq!(
                (*stream, config.durable_name.as_deref(), config.filter_subject.as_str()),
                (s, Some(name), filter)
            );
        }
        // 死信 stream 收全部 `dead.>`，管理端的消费者只读邮件的死信。
        assert!(DEAD_FILTER.starts_with("dead.") && jus_contracts::mail::DEAD_MAIL.starts_with("dead.mail."));
    }

    #[test]
    fn nats_config_fits_the_outbox_and_topology() {
        let text = server_conf(&Server::default(), &users(), "h").unwrap();
        for needle in [
            "listen: \"0.0.0.0:4222\"",
            "http: \"0.0.0.0:8222\"",
            "max_payload: 1048576",
            "store_dir: \"/data\"",
            "max_memory_store: 67108864",
            "max_file_store: 1073741824",
            "port: 8443\n  no_tls: true",
            "jetstream: enabled",
        ] {
            assert!(text.contains(needle), "{needle}");
        }
        assert!(!text.contains("no_auth_user") || text.contains("不设 no_auth_user"));
        #[cfg(feature = "manager")]
        {
            let streams: i64 = crate::topology::streams().iter().map(|s| s.max_bytes).sum();
            let kv: i64 = crate::topology::buckets().iter().map(|b| b.max_bytes).sum();
            assert!(streams + kv <= MAX_FILE_STORE, "{streams} + {kv}");
        }
    }

    /// 真实的 nats-server：`-t` 校验生成的配置，再启动它，按生成的用户与权限走一遍各身份真实的用法。
    /// 需要 `JUS_TEST_NATS_BIN`（nats-server 可执行文件）；没有就跳过。只停自己启动的那个进程。
    #[cfg(feature = "cli")]
    #[tokio::test]
    async fn rendered_config_runs_on_a_real_server() {
        use jus_contracts::mail::{OUTBOUND, REQUESTED, RESULT};
        use serde_json::{Value, json};
        use std::process::{Command, Stdio};

        let Ok(bin) = std::env::var("JUS_TEST_NATS_BIN") else {
            eprintln!("JUS_TEST_NATS_BIN not set; skipping");
            return;
        };
        let dir = std::env::temp_dir().join(format!("hermes-render-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let free = || {
            std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        };
        let o = Server {
            client_port: free(),
            websocket_port: free(),
            monitor_port: free(),
            store_dir: dir.join("js").display().to_string(),
            ..Server::default()
        };
        let mut seeds = std::collections::BTreeMap::new();
        let mut users = NatsUsers {
            users: Default::default(),
        };
        for name in ["apollo", "hephaestus", "jquantum", "hermes-manager", SENDER] {
            let pair = nkeys::KeyPair::new_user();
            let path = dir.join(format!("{name}.seed"));
            std::fs::write(&path, pair.seed().unwrap()).unwrap();
            users.users.insert(name.to_owned(), pair.public_key());
            seeds.insert(name, path);
        }
        let conf = dir.join("nats-server.conf");
        let text = server_conf(&o, &users, "h").unwrap();
        std::fs::write(&conf, &text).unwrap();
        let checked = Command::new(&bin).arg("-t").arg("-c").arg(&conf).output().unwrap();
        assert!(checked.status.success(), "{}", String::from_utf8_lossy(&checked.stderr));

        struct Process(std::process::Child);
        impl Drop for Process {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut command = Command::new(&bin);
        command.arg("-c").arg(&conf).stdout(Stdio::null()).stderr(Stdio::null());
        let server = Process(command.spawn().unwrap());
        let url = format!("nats://127.0.0.1:{}", o.client_port);
        for _ in 0..100 {
            if std::net::TcpStream::connect(("127.0.0.1", o.client_port)).is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(async_nats::connect(&url).await.is_err(), "匿名连接被拒");
        let bus = |name: &'static str, url: String| {
            let c = hermes::bus::Config {
                url,
                nkey_file: Some(seeds[name].clone()),
                creds_file: None,
                name: name.to_owned(),
            };
            async move { hermes::bus::connect(&c).await.unwrap() }
        };
        let envelope = |id: &str, payload: Value| {
            let e = jus_contracts::Envelope {
                id: id.to_owned(),
                kind: "test".into(),
                version: 1,
                occurred_at: time::OffsetDateTime::now_utc(),
                trace_id: None,
                payload,
            };
            serde_json::to_vec(&e).unwrap()
        };

        // 管理端：按自己的（收窄过的）权限声明全部拓扑。
        let manager = bus("hermes-manager", url.clone()).await;
        crate::topology::reconcile(manager.jetstream()).await.unwrap();
        // Apollo 写吊销 KV；Hephaestus 不能写。
        let apollo = bus("apollo", url.clone()).await;
        let kv = jus_contracts::kv_subject("auth_versions", 7);
        apollo
            .relay_publish(&kv, "apollo.1", envelope("apollo.1", json!({ "version": 2 })))
            .await
            .unwrap();
        let heph = bus("hephaestus", url.clone()).await;
        assert!(
            heph.relay_publish(&kv, "h.1", envelope("h.1", json!({ "version": 9 })))
                .await
                .is_err()
        );
        // JQuantum 请求发信、跟随吊销 KV；不能冒充管理端交付。
        let jq = bus("jquantum", url.clone()).await;
        jq.relay_publish(REQUESTED, "jquantum.1", envelope("jquantum.1", json!({})))
            .await
            .unwrap();
        let store = jq.jetstream().get_key_value("auth_versions").await.unwrap();
        assert!(store.entry("7").await.unwrap().is_some());
        let _watch = store.watch_all().await.unwrap();
        assert!(jq.publish(OUTBOUND, "jq.x", b"{}".to_vec()).await.is_err());
        // 管理端交付一封；家里的发信端经 WebSocket 拉到、确认、回报。
        manager.publish(OUTBOUND, "m.1", b"{}".to_vec()).await.unwrap();
        let sender = bus(SENDER, format!("ws://127.0.0.1:{}", o.websocket_port)).await;
        let consumer: async_nats::jetstream::consumer::PullConsumer = sender
            .jetstream()
            .get_consumer_from_stream(SENDER, MAIL_OUTBOUND)
            .await
            .unwrap();
        use futures_util::StreamExt;
        let mut batch = consumer.fetch().max_messages(1).messages().await.unwrap();
        let msg = batch.next().await.unwrap().unwrap();
        msg.ack().await.unwrap();
        sender.publish(RESULT, "s.1", b"{}".to_vec()).await.unwrap();
        assert!(sender.publish(REQUESTED, "s.x", b"{}".to_vec()).await.is_err());

        drop(server);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
