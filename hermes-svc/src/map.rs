//! 通信地图即代码：每个服务身份在总线上能发、能收什么，能同步调用谁的哪些 HTTP 路由，自己开哪些端口。
//!
//! 这是 Hermes 控制面的唯一来源。`hermes render`（`crate::render`）从这里生成 nats-server 的配置（用户与权限）、
//! Istio 的 AuthorizationPolicy 与 PeerAuthentication，以及给人看的 `services.md`；`hermes nats-config` 只打印
//! 其中的用户段。改通信关系只改这里，再重新生成；生成物头一行带地图的指纹，指纹相同就是同一份地图。
//!
//! 身份就是 k8s ServiceAccount 的名字（命名空间 [`NAMESPACE`]），Istio 按 mTLS 证书里的
//! `cluster.local/ns/jus/sa/<身份>` 认人；NATS 用户名一般与身份相同。JQuantum 例外：身份是 `jquantum-api`，
//! NATS 用户名是事件来源名 `jquantum`（`events.jquantum.>`、schema `jquantum`、`[bus] name = "jquantum"`）。
//!
//! 最小权限：每个用户只放行代码里真正用到的主题与 JetStream API（逐条见各函数）；HTTP 只放行列出的
//! 端口、方法与路径前缀，内部端口（`:8081`）永远不对入口网关开放。

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::dbroles::Db;
use crate::topology::{
    DEAD, DURABLES, MAIL, MAIL_OUTBOUND, MANAGER_DEAD, MANAGER_REQUESTS, MANAGER_RESULTS, SENDER, STREAMS,
};
use jus_contracts::mail::{DEAD_MAIL, HEARTBEAT, OUTBOUND, REQUESTED, RESULT};
use jus_contracts::revocation::BUCKETS;
use jus_contracts::{events, kv_subject};

pub const NAMESPACE: &str = "jus";
/// 对外的 HTTP 端口（入口网关路由到这里）。
pub const PUBLIC: u16 = 8080;
/// 集群内部接口（`/internal/v1/…`），入口网关永远到不了。
pub const INTERNAL: u16 = 8081;
pub const METRICS: u16 = 9464;
pub const NATS_CLIENT: u16 = 4222;
/// 家里的发信端经入口网关（443，TLS 在那里终结）连进来的 WebSocket 端口。
pub const NATS_WEBSOCKET: u16 = 8443;
pub const NATS_MONITOR: u16 = 8222;
/// Apollo 发布验签公钥的地址（`apollo::grant` 的路由，apollo-guard 拉取）。
pub const JWKS_PATH: &str = "/.well-known/jwks.json";

/// 一个端口对谁开放。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    /// 入口网关（公网流量）可达，但不含 `/internal/*`；集群里的调用方另按 [`Call`] 放行。
    Public,
    /// 只有地图里列出的调用方（[`Call`]）可达。
    Internal,
    /// 只有监测的身份可达（`hermes render --monitoring-sa`）。
    Monitoring,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Port {
    pub number: u16,
    /// `http` 或 `tcp`：k8s Service 的端口名要以它开头（或写 appProtocol），Istio 才按 HTTP 解析、能按路径授权。
    /// NATS 的 4222 是服务器先说话的协议，必须声明为 tcp，否则协议探测会卡住连接。
    pub protocol: &'static str,
    pub exposure: Exposure,
}

const fn port(number: u16, protocol: &'static str, exposure: Exposure) -> Port {
    Port {
        number,
        protocol,
        exposure,
    }
}

/// 一条同步调用（或 TCP 连接）：调用方 → 被调用身份的端口。
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct Call {
    pub to: &'static str,
    pub port: u16,
    /// HTTP 方法；TCP 连接为空。
    pub method: &'static str,
    /// Istio 的路径写法：精确路径，或以 `*` 结尾的前缀（Istio 不支持中间的通配）。TCP 连接为空。
    pub paths: &'static [&'static str],
    /// 还没实现的调用：策略先放好，上线时不必再改 Istio。生成物里标为 planned。
    pub planned: bool,
    pub why: &'static str,
}

const fn nats(why: &'static str) -> Call {
    Call {
        to: "nats",
        port: NATS_CLIENT,
        method: "",
        paths: &[],
        planned: false,
        why,
    }
}

/// 业务服务在总线上做的事；NATS 权限按它生成。
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct BusUse {
    /// 本地验签（apollo-guard）：跟随吊销 KV，并经 HTTPS 取 JWKS（要有对 Apollo [`JWKS_PATH`] 的调用）。
    pub verifies_tokens: bool,
    /// 写吊销 KV（只有 Apollo）。
    pub writes_revocations: bool,
    /// 经事件发件箱请求发信（`mail.requested.v1`）。
    pub requests_mail: bool,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Bus {
    Service(BusUse),
    Manager,
    Sender,
}

/// 地图里的一个身份。
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Identity {
    /// ServiceAccount 名。
    pub id: &'static str,
    pub role: &'static str,
    /// Pod 的 `app` 标签（AuthorizationPolicy 的选择器）。空：不在集群里跑（家里的发信端）。
    pub workloads: &'static [&'static str],
    /// 同一进程里还承载的身份（过渡期的单体）：NATS 权限、调用与被调用都取它们的并集。
    pub hosts: &'static [&'static str],
    pub nats_user: Option<&'static str>,
    pub bus: Option<Bus>,
    pub ports: &'static [Port],
    pub calls: &'static [Call],
    /// 数据库身份（`crate::dbroles` 生成角色与权限）。None：不连数据库，或仍用共用角色 `jus`（过渡期的单体）。
    pub db: Option<Db>,
}

const APP_PORTS: &[Port] = &[
    port(PUBLIC, "http", Exposure::Public),
    port(METRICS, "http", Exposure::Monitoring),
];
const APOLLO_PORTS: &[Port] = &[
    port(PUBLIC, "http", Exposure::Public),
    port(INTERNAL, "http", Exposure::Internal),
    port(METRICS, "http", Exposure::Monitoring),
];

/// 每个服务的存活与就绪探针。
const HEALTH: &[&str] = &["/healthz", "/readyz"];

/// 外键都指向 `apollo.account (id)`（`ON DELETE CASCADE`）：属主为将来的迁移保留 REFERENCES。
/// 运行时角色不需要它：外键检查以被引用表属主的身份执行（见 `crate::dbroles`）。
const ACCOUNT_FK: &[(&str, &str)] = &[("apollo.account", "id")];

/// 全部身份。顺序就是生成物里的顺序。
pub const MAP: &[Identity] = &[
    Identity {
        id: "apollo",
        role: "身份与认证；签发令牌、写吊销 KV、为管理端封装收件人",
        workloads: &["apollo"],
        hosts: &[],
        nats_user: Some("apollo"),
        bus: Some(Bus::Service(BusUse {
            verifies_tokens: false,
            writes_revocations: true,
            requests_mail: false,
        })),
        ports: APOLLO_PORTS,
        calls: &[nats("事件发件箱转发、写吊销 KV")],
        // 只读写 apollo.*；删账户经外键级联到别的 schema，级联以引用表属主的身份执行，不需要别的权限。
        db: Some(Db {
            schema: "apollo",
            role: "apollo",
            pool: 8,
            statement_timeout_s: 15,
            references: &[],
        }),
    },
    Identity {
        id: "hephaestus",
        role: "收入记录；会话经 Apollo 的 SSO",
        workloads: &["hephaestus"],
        hosts: &[],
        nats_user: Some("hephaestus"),
        bus: Some(Bus::Service(BusUse {
            verifies_tokens: false,
            writes_revocations: false,
            requests_mail: false,
        })),
        ports: APP_PORTS,
        calls: &[
            nats("事件发件箱转发"),
            // hephaestus/src/link.rs 的 ApolloLink::Http；路径见 jus_contracts::internal::SSO_*_ROUTE。
            Call {
                to: "apollo",
                port: INTERNAL,
                method: "POST",
                paths: &["/internal/v1/sso/*"],
                planned: false,
                why: "SSO：exchange 授权码、introspect 会话（带有界缓存）、revoke 登出",
            },
            // jus_contracts::internal::SHEETS_ROUTE：Google 的刷新令牌不出 Apollo，账户取自会话令牌。
            Call {
                to: "apollo",
                port: INTERNAL,
                method: "POST",
                paths: &["/internal/v1/sheets/*"],
                planned: false,
                why: "Google Sheets：授权状态、连接、断开、读表格",
            },
        ],
        // 只读写 hephaestus.*。statement_timeout 放宽到 60 秒：导入提交在一个事务里逐行写（最多约 1 万行），
        // 同一所有者的其他写操作在咨询锁（pg_advisory_xact_lock）上等它，等待也算在语句里。
        db: Some(Db {
            schema: "hephaestus",
            role: "hephaestus",
            pool: 6,
            statement_timeout_s: 60,
            references: ACCOUNT_FK,
        }),
    },
    Identity {
        id: "jquantum-api",
        role: "量子电路作业的提交与结果；本地验签；作业通知请求发信",
        workloads: &["jquantum-api"],
        hosts: &[],
        nats_user: Some("jquantum"),
        bus: Some(Bus::Service(BusUse {
            verifies_tokens: true,
            writes_revocations: false,
            requests_mail: true,
        })),
        ports: APP_PORTS,
        calls: &[
            nats("事件发件箱转发、跟随吊销 KV"),
            Call {
                to: "apollo",
                port: PUBLIC,
                method: "GET",
                paths: &[JWKS_PATH],
                planned: false,
                why: "本地验签取公钥（apollo-guard，带缓存与限速）",
            },
        ],
        // 只读写 jquantum.*（含吊销快照）；作业通知经本服务的事件发件箱请求，不写 hermes.outbox。
        // 计算节点（`jus-server worker`）不在地图里：`mail_via_bus = false` 时它直接写 hermes.outbox，仍用 jus。
        db: Some(Db {
            schema: "jquantum",
            role: "jquantum",
            pool: 4,
            statement_timeout_s: 15,
            references: ACCOUNT_FK,
        }),
    },
    Identity {
        id: "argus",
        role: "服务器与服务监控面板；会话经 Apollo 的 SSO；告警邮件请求发信",
        workloads: &["argus"],
        hosts: &[],
        nats_user: Some("argus"),
        bus: Some(Bus::Service(BusUse {
            verifies_tokens: false,
            writes_revocations: false,
            requests_mail: true,
        })),
        ports: APP_PORTS,
        calls: &[
            nats("事件发件箱转发"),
            // argus/src/session.rs；路径见 jus_contracts::internal::SSO_*_ROUTE。
            Call {
                to: "apollo",
                port: INTERNAL,
                method: "POST",
                paths: &["/internal/v1/sso/*"],
                planned: false,
                why: "SSO：exchange 授权码、introspect 会话（带有界缓存）、revoke 登出",
            },
            // 面板里登记的集群内 HTTP 探测只到得了这两个路径。
            Call {
                to: "apollo",
                port: PUBLIC,
                method: "GET",
                paths: HEALTH,
                planned: false,
                why: "服务探测",
            },
            Call {
                to: "hephaestus",
                port: PUBLIC,
                method: "GET",
                paths: HEALTH,
                planned: false,
                why: "服务探测",
            },
            Call {
                to: "jquantum-api",
                port: PUBLIC,
                method: "GET",
                paths: HEALTH,
                planned: false,
                why: "服务探测",
            },
        ],
        // 只读写 argus.*，不引用别的 schema。
        db: Some(Db {
            schema: "argus",
            role: "argus",
            pool: 4,
            statement_timeout_s: 15,
            references: &[],
        }),
    },
    Identity {
        id: "hermes-manager",
        role: "Hermes 控制面：声明拓扑、发信账本、取封好的信交给总线、数死信、看心跳",
        workloads: &["hermes-manager"],
        hosts: &[],
        nats_user: Some("hermes-manager"),
        bus: Some(Bus::Manager),
        ports: &[],
        calls: &[
            nats("声明拓扑、消费请求与回报、交付待发的信"),
            Call {
                to: "apollo",
                port: INTERNAL,
                method: "POST",
                paths: &["/internal/v1/accounts/*"],
                planned: false,
                why: "封好的信（jus_contracts::internal::SEALED_MAIL_ROUTE）：只拿到密文",
            },
        ],
        // 只读写 hermes.*：收件人经 Apollo 的内部接口拿密文，不读 apollo.account。池的大小见 main.rs 的 MANAGER_POOL。
        db: Some(Db {
            schema: "hermes",
            role: "hermes",
            pool: 4,
            statement_timeout_s: 15,
            references: ACCOUNT_FK,
        }),
    },
    Identity {
        id: "hermes-sender",
        role: "家里的发信端：经入口网关的 WebSocket 连 NATS，拉信交给本机 Postfix",
        workloads: &[],
        hosts: &[],
        nats_user: Some(SENDER),
        bus: Some(Bus::Sender),
        ports: &[],
        calls: &[Call {
            to: "nats",
            port: NATS_WEBSOCKET,
            method: "",
            paths: &[],
            planned: false,
            why: "wss://…:443 经入口网关；Istio 看到的来源是网关",
        }],
        db: None,
    },
    Identity {
        id: "jus-server",
        role: "过渡期的单体：承载 Apollo、Hephaestus、JQuantum 与 Hermes 管理端",
        workloads: &["jus-server", "jus-server-canary"],
        hosts: &["apollo", "hephaestus", "jquantum-api", "hermes-manager"],
        nats_user: Some("jus-server"),
        bus: None,
        ports: APOLLO_PORTS,
        calls: &[nats("全部承载服务的总线往来")],
        // 过渡期仍用共用角色 jus（迁移全部 schema）；jus 是每个属主的成员，权限不变，也是各服务的回滚路径。
        db: None,
    },
    Identity {
        id: "nats",
        role: "NATS JetStream 服务器",
        workloads: &["nats"],
        hosts: &[],
        nats_user: None,
        bus: None,
        ports: &[
            port(NATS_CLIENT, "tcp", Exposure::Internal),
            port(NATS_WEBSOCKET, "http", Exposure::Public),
            port(NATS_MONITOR, "http", Exposure::Monitoring),
        ],
        calls: &[],
        db: None,
    },
];

pub fn identity(id: &str) -> Option<&'static Identity> {
    MAP.iter().find(|i| i.id == id)
}

impl Identity {
    /// 进程内的身份：自己与承载的。
    fn covers(&self, id: &str) -> bool {
        self.id == id || self.hosts.contains(&id)
    }

    /// 实际发出的调用：自己的加上承载的，去掉进程内就能完成的（目标是自己或承载的）；
    /// 同一目标、端口、方法与路径只留第一条（自己的说明优先）。
    pub fn effective_calls(&self) -> Vec<Call> {
        let hosted = self.hosts.iter().filter_map(|h| identity(h));
        let mut out: Vec<Call> = Vec::new();
        for c in self.calls.iter().chain(hosted.flat_map(|h| h.calls.iter())) {
            let same = |o: &Call| (o.to, o.port, o.method, o.paths) == (c.to, c.port, c.method, c.paths);
            if !self.covers(c.to) && !out.iter().any(same) {
                out.push(*c);
            }
        }
        out
    }

    /// 打到本身份某个端口上的调用：(调用方, 调用)。目标是本身份或它承载的身份。
    pub fn incoming(&self, port: u16) -> Vec<(&'static Identity, Call)> {
        MAP.iter()
            .filter(|from| from.id != self.id)
            .flat_map(|from| from.effective_calls().into_iter().map(move |c| (from, c)))
            .filter(|(_, c)| c.port == port && self.covers(c.to))
            .collect()
    }
}

/// 一个 NATS 用户能发布、能订阅的主题。
#[derive(Debug, PartialEq, Serialize)]
pub struct Permissions {
    pub user: &'static str,
    pub publish: Vec<String>,
    pub subscribe: Vec<String>,
}

/// 业务服务：发自己的事件；按需请求发信、读写吊销 KV（JWKS 走 apollo 的 HTTPS，不在总线上）。
fn service(user: &'static str, u: BusUse) -> Vec<String> {
    let mut publish = vec![events::of(user)];
    if u.requests_mail {
        publish.push(REQUESTED.to_owned());
    }
    // STREAM.NAMES：发布得到 no responders 时，发件箱按主题查 stream，分辨“没有 stream”与“JetStream 暂不可用”。
    publish.push("$JS.API.STREAM.NAMES".to_owned());
    for b in BUCKETS {
        if !(u.verifies_tokens || u.writes_revocations) {
            break;
        }
        // 桶信息与直接读取：跟随者读现值，Apollo 的单调写入（put_monotonic）先读再比。
        publish.extend([
            format!("$JS.API.STREAM.INFO.KV_{b}"),
            format!("$JS.API.DIRECT.GET.KV_{b}.>"),
        ]);
        if u.verifies_tokens {
            // 监听：有序消费者的建立、重建与流控回复。
            publish.extend([
                format!("$JS.API.CONSUMER.CREATE.KV_{b}"),
                format!("$JS.API.CONSUMER.CREATE.KV_{b}.>"),
                format!("$JS.API.CONSUMER.DELETE.KV_{b}.>"),
                format!("$JS.FC.KV_{b}.>"),
            ]);
        }
    }
    if u.writes_revocations {
        publish.extend(BUCKETS.iter().map(|b| kv_subject(b, ">")));
    }
    publish
}

/// 拉取一个持久消费者并确认：取下一批、确认（含 nak 与延后）、查看消费者信息。
fn pull(stream: &str, consumer: &str) -> [String; 3] {
    [
        format!("$JS.API.CONSUMER.MSG.NEXT.{stream}.{consumer}"),
        format!("$JS.ACK.{stream}.{consumer}.>"),
        format!("$JS.API.CONSUMER.INFO.{stream}.{consumer}"),
    ]
}

/// 管理端：只声明拓扑里列出的 stream 与消费者（没有删除与清空，也建不了别的消费者去读别的 stream）、
/// 交付待发的信、发死信、拉自己的三个消费者、听心跳。
fn manager() -> (Vec<String>, Vec<String>) {
    let streams: Vec<String> = STREAMS
        .iter()
        .map(|s| s.to_string())
        .chain(BUCKETS.iter().map(|b| format!("KV_{b}")))
        .collect();
    // $JS.API.INFO：客户端建 KV 桶前先查账户的 JetStream 限额。
    let mut publish = vec!["$JS.API.INFO".to_owned()];
    for op in ["CREATE", "UPDATE", "INFO"] {
        publish.extend(streams.iter().map(|s| format!("$JS.API.STREAM.{op}.{s}")));
    }
    publish.extend(
        DURABLES
            .iter()
            .map(|(stream, name, filter)| format!("$JS.API.CONSUMER.CREATE.{stream}.{name}.{filter}")),
    );
    publish.extend([OUTBOUND.to_owned(), DEAD_MAIL.to_owned()]);
    publish.extend(pull(MAIL, MANAGER_REQUESTS));
    publish.extend(pull(MAIL, MANAGER_RESULTS));
    publish.extend(pull(DEAD, MANAGER_DEAD));
    (publish, vec![HEARTBEAT.to_owned()])
}

/// 发信端在家里，最不受信：只能拉自己的消费者、回报结果、发死信与心跳。
fn sender() -> Vec<String> {
    let mut publish = pull(MAIL_OUTBOUND, SENDER).to_vec();
    publish.extend([RESULT.to_owned(), DEAD_MAIL.to_owned(), HEARTBEAT.to_owned()]);
    publish
}

fn own(i: &Identity, user: &'static str) -> (Vec<String>, Vec<String>) {
    match i.bus {
        Some(Bus::Service(u)) => (service(user, u), vec![]),
        Some(Bus::Manager) => manager(),
        Some(Bus::Sender) => (sender(), vec![]),
        None => (vec![], vec![]),
    }
}

/// 全部 NATS 用户，按地图顺序。承载别的身份的（jus-server）取并集，各自的事件主题仍按被承载者的名字。
/// 每个用户都只能订阅自己的回复收件箱（`bus::inbox_prefix`），没有 `_INBOX.>` 这样能偷看别人回复的通配。
pub fn permissions() -> Vec<Permissions> {
    let union = |list: &mut Vec<String>, more: Vec<String>| {
        for s in more {
            if !list.contains(&s) {
                list.push(s);
            }
        }
    };
    MAP.iter()
        .filter_map(|i| {
            let user = i.nats_user?;
            let (mut publish, mut subscribe) = own(i, user);
            for hosted in i.hosts.iter().filter_map(|h| identity(h)) {
                let (p, s) = own(hosted, hosted.nats_user.unwrap_or(user));
                union(&mut publish, p);
                union(&mut subscribe, s);
            }
            subscribe.insert(0, format!("{}.>", hermes::bus::inbox_prefix(user)));
            Some(Permissions {
                user,
                publish,
                subscribe,
            })
        })
        .collect()
}

/// 地图的指纹：地图与由它推出的 NATS 权限的 SHA-256 前 12 位十六进制。生成物的头一行带它。
pub fn fingerprint() -> String {
    let canonical = serde_json::to_vec(&(MAP, permissions())).expect("plain data serializes");
    fingerprint_of(&canonical)
}

pub(crate) fn fingerprint_of(bytes: &[u8]) -> String {
    Sha256::digest(bytes)[..6].iter().map(|b| format!("{b:02x}")).collect()
}

/// `users.toml`：NATS 用户名 → NKey 公钥（`U…`，`hermes keygen-nkey` 打印的）。只为列出的用户生成。
#[derive(Debug, serde::Deserialize)]
pub struct NatsUsers {
    pub users: std::collections::BTreeMap<String, String>,
}

/// nats-server 的账户段（账户 JUS，开启 JetStream）。未知用户名或不像 NKey 用户公钥的值报错。
pub fn accounts(input: &NatsUsers) -> Result<String, String> {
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
        "accounts {{\n  JUS {{\n    jetstream: enabled\n    users: [\n{users}    ]\n  }}\n}}\n"
    ))
}

/// `hermes nats-config`：只有用户与权限的片段，拼进手里已有的服务器配置。完整的配置用 `hermes render`。
pub fn nats_config(input: &NatsUsers) -> Result<String, String> {
    Ok(format!(
        "# 由 `hermes nats-config` 生成（地图 {}）：NATS 用户与权限。不要手改：改 hermes-svc/src/map.rs 后重新生成。\n\
         # 完整的服务器配置（JetStream、WebSocket、max_payload）用 `hermes render`。\n{}",
        fingerprint(),
        accounts(input)?
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(user: &str) -> Permissions {
        permissions().into_iter().find(|p| p.user == user).unwrap()
    }

    #[test]
    fn map_is_consistent() {
        let mut ids: Vec<_> = MAP.iter().map(|i| i.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), MAP.len(), "身份不重复");
        for i in MAP {
            for h in i.hosts {
                let hosted = identity(h).unwrap_or_else(|| panic!("{}: unknown host {h}", i.id));
                // 承载者要开被承载者的全部端口，调用方才找得到它。
                for p in hosted.ports {
                    assert!(
                        i.ports.iter().any(|q| q.number == p.number),
                        "{} lacks port {}",
                        i.id,
                        p.number
                    );
                }
            }
            for c in i.calls {
                let target = MAP
                    .iter()
                    .find(|t| t.covers(c.to))
                    .unwrap_or_else(|| panic!("{} → {}", i.id, c.to));
                let port = target
                    .ports
                    .iter()
                    .find(|p| p.number == c.port)
                    .expect("target opens the port");
                assert_ne!(port.exposure, Exposure::Monitoring, "{} → {}:{}", i.id, c.to, c.port);
                if port.protocol == "tcp" {
                    assert!(c.method.is_empty() && c.paths.is_empty(), "TCP 不能按路径授权");
                } else if port.exposure == Exposure::Internal {
                    assert!(!c.method.is_empty() && !c.paths.is_empty(), "{} → {}", i.id, c.to);
                }
                for p in c.paths {
                    let wildcard = p.find('*');
                    assert!(
                        wildcard.is_none() || wildcard == Some(p.len() - 1),
                        "Istio 只认结尾的 *：{p}"
                    );
                }
            }
            // 在集群里、有 NATS 用户的身份都连 nats:4222（Istio 按它放行）；发信端经网关。
            let connects = i.calls.iter().any(|c| c.to == "nats" && c.port == NATS_CLIENT);
            assert_eq!(connects, i.nats_user.is_some() && !i.workloads.is_empty(), "{}", i.id);
            // 本地验签要取 JWKS。
            let verifies = matches!(i.bus, Some(Bus::Service(u)) if u.verifies_tokens);
            let jwks = i.calls.iter().any(|c| c.to == "apollo" && c.paths == [JWKS_PATH]);
            assert_eq!(verifies, jwks, "{}", i.id);
        }
    }

    #[test]
    fn internal_route_matches_the_contract() {
        let manager = identity("hermes-manager").unwrap();
        let call = manager.calls.iter().find(|c| c.to == "apollo").unwrap();
        let prefix = call.paths[0].trim_end_matches('*');
        assert!(jus_contracts::internal::SEALED_MAIL_ROUTE.starts_with(prefix));
        assert!(jus_contracts::internal::sealed_mail_path(7).starts_with(prefix));
        assert_eq!((call.port, call.method), (INTERNAL, "POST"));

        // Hephaestus 的每条内部路由都落在它被放行的前缀里。
        use jus_contracts::internal as wire;
        let heph = identity("hephaestus").unwrap();
        let allowed = |route: &str| {
            heph.calls.iter().any(|c| {
                c.to == "apollo"
                    && (c.port, c.method) == (INTERNAL, "POST")
                    && !c.planned
                    && c.paths.iter().any(|p| route.starts_with(p.trim_end_matches('*')))
            })
        };
        let sheets = wire::SHEETS_ACTIONS.map(wire::sheets_path);
        for route in [
            wire::SSO_EXCHANGE_ROUTE,
            wire::SSO_INTROSPECT_ROUTE,
            wire::SSO_REVOKE_ROUTE,
            wire::GRANT_ROUTE,
        ]
        .into_iter()
        .chain(sheets.iter().map(String::as_str))
        {
            assert!(allowed(route), "{route}");
        }
    }

    #[test]
    fn monolith_takes_the_union_and_calls_nothing_it_hosts() {
        let server = identity("jus-server").unwrap();
        assert_eq!(server.effective_calls(), [server.calls[0]], "只连 NATS，一条");
        // 独立的管理端调单体里的 Apollo：渲染到 jus-server 与 apollo 两处。
        for callee in ["apollo", "jus-server"] {
            let callers: Vec<_> = identity(callee)
                .unwrap()
                .incoming(INTERNAL)
                .iter()
                .map(|(f, _)| f.id)
                .collect();
            assert_eq!(
                callers,
                ["hephaestus", "hephaestus", "argus", "hermes-manager"],
                "{callee}"
            );
        }
        let union = of("jus-server");
        for part in ["apollo", "hephaestus", "jquantum", "hermes-manager"] {
            for s in of(part).publish {
                assert!(union.publish.contains(&s), "{part}: {s}");
            }
        }
        assert!(union.publish.contains(&"events.jquantum.>".to_owned()));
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
        // 只有本地验签的才监听吊销；Hephaestus 两样都不碰。
        assert!(!of("apollo").publish.iter().any(|s| s.contains("CONSUMER")));
        assert!(of("jquantum").publish.iter().any(|s| s == "$JS.FC.KV_auth_versions.>"));
        assert_eq!(
            of("hephaestus").publish,
            ["events.hephaestus.>", "$JS.API.STREAM.NAMES"]
        );
    }

    #[test]
    fn sender_can_only_pull_its_consumer_and_report() {
        let p = of(SENDER);
        let expected = [
            "$JS.API.CONSUMER.MSG.NEXT.MAIL_OUTBOUND.hermes-sender",
            "$JS.ACK.MAIL_OUTBOUND.hermes-sender.>",
            "$JS.API.CONSUMER.INFO.MAIL_OUTBOUND.hermes-sender",
            "mail.result.v1",
            "dead.mail.v1",
            "hermes.sender.heartbeat.v1",
        ];
        assert_eq!(p.publish, expected);
        assert_eq!(p.subscribe, ["_INBOX_hermes-sender.>"]);
        for denied in [REQUESTED, OUTBOUND, "$JS.API.>", "events.apollo.>"] {
            assert!(!p.publish.iter().any(|s| s == denied), "{denied}");
        }
    }

    #[test]
    fn manager_declares_only_the_topology() {
        let p = of("hermes-manager");
        assert!(
            p.publish
                .contains(&"$JS.API.STREAM.CREATE.KV_revoked_grants".to_owned())
        );
        assert!(
            p.publish
                .contains(&"$JS.API.CONSUMER.CREATE.DEAD.hermes-manager-dead.dead.mail.>".to_owned())
        );
        for s in &p.publish {
            assert!(!s.contains("DELETE") && !s.contains("PURGE"), "{s}");
            // 没有 `*`/`>` 的 stream 或消费者名：建不了拓扑之外的 stream 与消费者。
            if let Some(rest) = s.strip_prefix("$JS.API.") {
                let name = rest.split('.').nth(2).unwrap_or("");
                assert!(name != "*" && name != ">", "{s}");
            }
        }
        assert!(
            !p.publish
                .iter()
                .any(|s| s.starts_with("events.") || s == RESULT || s.starts_with("$KV."))
        );
        assert_eq!(p.subscribe, ["_INBOX_hermes-manager.>", HEARTBEAT]);
    }

    #[test]
    fn services_publish_only_their_own_events() {
        let p = of("hephaestus");
        assert!(!p.publish.iter().any(|s| s.starts_with("events.apollo")));
        assert!(!p.publish.iter().any(|s| s == OUTBOUND || s.starts_with("$JS.ACK")));
        assert!(of("jquantum").publish.contains(&REQUESTED.to_owned()));
        assert!(
            !of("apollo").publish.contains(&REQUESTED.to_owned()),
            "Apollo 不请求发信"
        );
        for p in permissions() {
            assert!(!p.subscribe.iter().any(|s| s == "_INBOX.>" || s == ">"), "{}", p.user);
            assert!(!p.publish.iter().any(|s| s == ">" || s == "$JS.API.>"), "{}", p.user);
        }
    }

    #[test]
    fn accounts_list_requested_users() {
        let key = format!("U{}", "A".repeat(55));
        let input = NatsUsers {
            users: [("hermes-sender".to_owned(), key.clone())].into(),
        };
        let text = nats_config(&input).unwrap();
        assert!(text.contains(&format!("nkey: \"{key}\"")));
        assert!(text.contains("\"$JS.ACK.MAIL_OUTBOUND.hermes-sender.>\""));
        assert!(text.contains(&fingerprint()));
        assert!(!text.contains("$KV."), "未列出的用户不生成");
        let bad = |name: &str, key: &str| NatsUsers {
            users: [(name.to_owned(), key.to_owned())].into(),
        };
        assert!(nats_config(&bad("mallory", &key)).is_err());
        assert!(nats_config(&bad("apollo", "SUAAAA")).is_err(), "种子不是公钥");
    }
}
