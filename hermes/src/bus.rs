//! 消息总线：NATS JetStream 的连接与发布，以及发布失败的分类。
//!
//! 事件发件箱（`crate::outbox`）经这里的 `relay_publish` 把事件发到 JetStream；失败时按 [`Failure`] 决定
//! 停下重试还是跳过那一条。分类以 async-nats 0.53 的错误种类为准，认不出的一律按暂时故障处理：
//! 把暂时故障当成永久会丢掉事件（例如吊销），把永久故障当成暂时只是停下并告警（即以前的行为）。
//! “没有 stream”介于两者之间：按宽限期（[`Grace`]）决定，部署顺序出错（先转发、后声明拓扑）不会成批丢事件。
//!
//! 这里不声明 stream 与 consumer：拓扑由 Hermes 管理端统一声明。信封（`Envelope`）是契约，在 `jus_contracts`。

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use async_nats::jetstream::context::{
    GetStreamByNameErrorKind, GetStreamError, GetStreamErrorKind, KeyValueErrorKind, PublishErrorKind,
};
use async_nats::jetstream::kv::{CreateErrorKind, EntryErrorKind, UpdateErrorKind};
use async_nats::jetstream::{self, ErrorCode, context::PublishError, message::PublishMessage};
use jus_contracts::{Envelope, kv_target};
use serde::Deserialize;
use serde_json::Value;

/// 旧路径：发件箱已移到 `crate::outbox`。保留到并行的分支都改用新路径为止。
pub use crate::outbox::Outbox;

/// `[bus]` 配置段。不配置就不连 NATS，事件留在发件箱里，配置好之后补发。
#[derive(Clone, Debug, Deserialize)]
pub struct Config {
    /// 例如 `nats://nats.jus.svc:4222`；多个地址用逗号分隔。开启 websockets 特性的构建（发信端）也认 `wss://`。
    pub url: String,
    /// NKey 种子文件（`SU…`），对应 `hermes nats-config` 生成的用户。
    #[serde(default)]
    pub nkey_file: Option<PathBuf>,
    /// 或者 NATS 的 `.creds` 文件（JWT + NKey，运营者模式）。两者都不写就匿名连接（只用于本机测试）。
    #[serde(default)]
    pub creds_file: Option<PathBuf>,
    /// 连接名，也是 `hermes nats-config` 里的用户名，例如 `jus-server`、`hermes-sender`。
    /// 回复收件箱用 `_INBOX_<name>.>`：权限只放行自己的收件箱，别的用户看不到这条连接收到的回复。
    pub name: String,
}

/// 选定进程级的 rustls 加密实现：依赖里同时编进了 aws-lc-rs 与 ring，rustls 不会自己挑，
/// 第一次建立 TLS 连接（发信端经 wss:// 连总线）时会在后台任务里 panic。重复调用无害。
pub fn tls_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// 一条 JetStream 连接。可廉价克隆，所有克隆共用同一条 TCP 连接。
#[derive(Clone)]
pub struct Bus {
    js: jetstream::Context,
}

/// 连接 NATS。连不上时不报错也不阻塞启动：客户端在后台重连，期间的发布失败，由调用方退避重试。
/// 只有配置本身的错误（地址、名字、密钥文件）才返回 Err。
pub async fn connect(c: &Config) -> Result<Bus, async_nats::Error> {
    tls_provider();
    if c.name.is_empty()
        || !c
            .name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!("bus name {:?} must be letters, digits, '-' or '_'", c.name).into());
    }
    let mut options = async_nats::ConnectOptions::new()
        .name(&c.name)
        .custom_inbox_prefix(inbox_prefix(&c.name))
        .retry_on_initial_connect();
    if let Some(path) = &c.nkey_file {
        let seed = std::fs::read_to_string(path)?;
        options = options.nkey(seed.trim().to_owned());
    }
    if let Some(path) = &c.creds_file {
        options = options.credentials_file(path).await?;
    }
    let client = options.connect(c.url.as_str()).await?;
    Ok(Bus {
        js: jetstream::new(client),
    })
}

/// 一个用户的回复收件箱前缀。`hermes nats-config` 生成的权限与客户端连接用同一个函数。
pub fn inbox_prefix(user: &str) -> String {
    format!("_INBOX_{user}")
}

impl Bus {
    /// 发布一条消息并等到 JetStream 的 PubAck（已持久化）。返回 JetStream 是否判它为重复（同一 `msg_id` 已发过）。
    /// 主题没有 stream 承接时报错：JetStream 发布不会静默丢失。
    pub async fn publish(&self, subject: &str, msg_id: &str, payload: Vec<u8>) -> Result<bool, PublishError> {
        let message = PublishMessage::build().message_id(msg_id).payload(payload.into());
        let ack = self.js.send_publish(subject.to_owned(), message).await?.await?;
        Ok(ack.duplicate)
    }

    /// 发件箱转发用的发布：`$KV.<bucket>.<key>` 主题走 `put_monotonic`，其余走 `publish`。失败已分好类。
    pub async fn relay_publish(&self, subject: &str, msg_id: &str, payload: Vec<u8>) -> Result<bool, Failure> {
        if let Some((bucket, key)) = kv_target(subject) {
            return Ok(!self.put_monotonic(bucket, key, payload).await?);
        }
        match self.publish(subject, msg_id, payload).await {
            Ok(duplicate) => Ok(duplicate),
            Err(e) => Err(match classify(&e) {
                Failure::NoStream(detail) => self.confirm_no_stream(subject, detail).await,
                other => other,
            }),
        }
    }

    /// 发布得到 no responders 时 async-nats 报 `StreamNotFound`，但 JetStream 正在启动、重启或选主时也是这样。
    /// 按主题查一次 stream（`$JS.API.STREAM.NAMES`）：确实没有才是 `NoStream`；查到了、或查询本身失败，都按暂时故障。
    async fn confirm_no_stream(&self, subject: &str, detail: String) -> Failure {
        match self.js.stream_by_subject(subject).await {
            Err(e) if e.kind() == GetStreamByNameErrorKind::NotFound => Failure::NoStream(detail),
            // 发布只拒绝含空白的主题；空段、首尾的点要到这里才查出来。
            Err(e) if e.kind() == GetStreamByNameErrorKind::InvalidSubject => permanent("invalid_subject", e),
            Ok(stream) => Failure::Transient(format!("{detail} (stream {stream} matches the subject)")),
            Err(e) => Failure::Transient(format!("{detail}; stream lookup failed: {e}")),
        }
    }

    /// 只增不减地写 KV（返回是否写入）。新旧两个值的 `payload.version` 都是整数时，现值不小于新值就不写；
    /// 没有版本号的值（例如吊销的授权，写一次就不再变）与现值相同就不写。其余情况按修订号做 CAS 写入，冲突就重读再比。
    ///
    /// 为什么不直接 put：KV 每个键只留最后一个值，多副本转发会乱序，旧值可能盖掉新值，
    /// 新启动、没有本地快照的订阅者就会读到被“撤销”的吊销。比较的是业务上的版本号而不是发件箱序号：
    /// 数据库从备份恢复后序号会倒退，按序号比较会把之后的新吊销全部当成过时丢掉。
    pub async fn put_monotonic(&self, bucket: &str, key: &str, payload: Vec<u8>) -> Result<bool, Failure> {
        let ours: Envelope = serde_json::from_slice(&payload).map_err(|e| permanent("bad_envelope", e))?;
        let store = self.js.get_key_value(bucket).await.map_err(|e| match e.kind() {
            KeyValueErrorKind::InvalidStoreName => permanent("invalid_subject", e),
            _ => classify(&e),
        })?;
        for _ in 0..8 {
            let entry = store.entry(key).await.map_err(|e| match e.kind() {
                EntryErrorKind::InvalidKey => permanent("invalid_subject", e),
                _ => classify(&e),
            })?;
            // Err(None)：CAS 冲突，重读再比；Err(Some)：其他失败，交给调用方。
            let written: Result<(), Option<Failure>> = match entry {
                None => store
                    .create(key, payload.clone().into())
                    .await
                    .map(drop)
                    .map_err(|e| match e.kind() {
                        CreateErrorKind::AlreadyExists => None,
                        CreateErrorKind::InvalidKey => Some(permanent("invalid_subject", e)),
                        _ => Some(classify(&e)),
                    }),
                Some(e) => {
                    // 删除标记（Delete/Purge）不算值：照常覆盖。
                    let theirs = (e.operation == jetstream::kv::Operation::Put)
                        .then(|| serde_json::from_slice::<Envelope>(&e.value).ok())
                        .flatten();
                    if theirs.is_some_and(|t| not_newer(&ours.payload, &t.payload)) {
                        return Ok(false);
                    }
                    store
                        .update(key, payload.clone().into(), e.revision)
                        .await
                        .map(drop)
                        .map_err(|e| match e.kind() {
                            UpdateErrorKind::WrongLastRevision => None,
                            UpdateErrorKind::InvalidKey => Some(permanent("invalid_subject", e)),
                            _ => Some(classify(&e)),
                        })
                }
            };
            match written {
                Ok(()) => return Ok(true),
                Err(None) => {}
                Err(Some(f)) => return Err(f),
            }
        }
        Err(Failure::Transient("KV compare-and-set kept conflicting".into()))
    }

    /// 底层的 JetStream 上下文：管理端声明拓扑、两端拉取消费者时用。
    pub fn jetstream(&self) -> &jetstream::Context {
        &self.js
    }
}

/// 新值 `ours` 是否不比现值 `theirs` 新：都有整数 `version` 时比大小，否则看是否完全相同。
fn not_newer(ours: &Value, theirs: &Value) -> bool {
    match (ours["version"].as_i64(), theirs["version"].as_i64()) {
        (Some(o), Some(t)) => o <= t,
        _ => ours == theirs,
    }
}

/// 一次发布失败的性质，决定发件箱停下重试还是跳过这一条（见 `crate::outbox`）。
#[derive(Debug)]
pub enum Failure {
    /// 稍后重试可能成功：超时、断线、在途确认已满、JetStream 暂不可用（5xx）、KV 的 CAS 冲突用尽等。
    Transient(String),
    /// 没有 stream（或 KV 桶）承接这个主题。NATS 刚启动、管理端还没声明拓扑时也是这样，
    /// 所以按宽限期（[`Grace`]）决定它是暂时的还是永久的。
    NoStream(String),
    /// 重试也不会成功。`reason` 是指标标签（`too_large`、`invalid_subject`、`bad_envelope`、`rejected`）；
    /// `detail` 是错误文本，不含载荷。
    Permanent { reason: &'static str, detail: String },
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transient(d) => write!(f, "{d}"),
            Self::NoStream(d) => write!(f, "no stream: {d}"),
            Self::Permanent { reason, detail } => write!(f, "{reason}: {detail}"),
        }
    }
}

/// 没有 stream 承接的宽限期：连续这么久之后才把事件记为失败。
pub const NO_STREAM_GRACE: Duration = Duration::from_secs(600);
/// 两次“没有 stream”相隔超过它就重新计时：转发退避最长 60 秒，更长的间隔说明中途停过，不算连续。
const GRACE_GAP: Duration = Duration::from_secs(180);

impl Failure {
    /// 是否永久：永久的返回指标用的原因，暂时的返回 None。没有 stream 的按宽限期决定。
    pub fn verdict(&self, grace: &mut Grace, subject: &str) -> Option<&'static str> {
        match self {
            Self::Transient(_) => None,
            Self::NoStream(_) => grace.expired(subject).then_some("no_stream"),
            Self::Permanent { reason, .. } => Some(reason),
        }
    }
}

/// 每条路由（普通主题本身；KV 为 `$KV.<桶>`，桶在则所有键都在）连续“没有 stream”的起止时间。
/// 只在本进程内存里：重启后重新计时，偏保守。该路由发布成功一次就清掉。
pub struct Grace {
    period: Duration,
    seen: HashMap<String, (Instant, Instant)>,
}

impl Grace {
    pub fn new(period: Duration) -> Self {
        Self {
            period,
            seen: HashMap::new(),
        }
    }

    /// 记一次“没有 stream”，返回是否已连续满宽限期。
    fn expired(&mut self, subject: &str) -> bool {
        let now = Instant::now();
        let (first, last) = self.seen.entry(route(subject).to_owned()).or_insert((now, now));
        if now - *last > GRACE_GAP {
            *first = now;
        }
        *last = now;
        now - *first >= self.period
    }

    pub fn clear(&mut self, subject: &str) {
        if !self.seen.is_empty() {
            self.seen.remove(route(subject));
        }
    }
}

fn route(subject: &str) -> &str {
    match kv_target(subject) {
        Some((bucket, _)) => &subject[..4 + bucket.len()],
        None => subject,
    }
}

fn permanent(reason: &'static str, e: impl std::fmt::Display) -> Failure {
    Failure::Permanent {
        reason,
        detail: e.to_string(),
    }
}

/// 给一个 async-nats 的错误分类：顺着 source 链找到第一个能判断的错误。
/// - `PublishError`：`StreamNotFound`（发布得到 no responders）→ 没有 stream；`MaxPayloadExceeded`（客户端按服务器的
///   max_payload 拒发）→ 永久；`TimedOut`、`BrokenPipe`、`MaxAckPending` → 暂时；`WrongLastSequence`、
///   `WrongLastMessageId` 只出现在 KV 的 CAS 写入，是冲突 → 暂时；`Other` 看它的来源。
/// - `async_nats::SubjectError`（主题格式非法）→ 永久。
/// - JetStream API 错误（`jetstream::Error`，含 `GetStreamError` 里的）→ 见 [`api`]。
/// - 其余（例如发出请求失败、应答解析失败）→ 暂时。
///
/// 发布权限不足（Permissions Violation）在客户端只表现为等不到确认（`TimedOut`），无法与网络超时区分，只能按暂时故障：
/// 入箱时的主题校验（`Outbox::enqueue`）与生成的 NATS 权限一致，正是为了不让这种事件进入发件箱。
pub fn classify(err: &(dyn std::error::Error + 'static)) -> Failure {
    let detail = err.to_string();
    let mut cur = Some(err);
    while let Some(e) = cur {
        if let Some(e) = e.downcast_ref::<PublishError>() {
            match e.kind() {
                PublishErrorKind::StreamNotFound => return Failure::NoStream(detail),
                PublishErrorKind::MaxPayloadExceeded => return permanent("too_large", detail),
                PublishErrorKind::Other => {}
                _ => return Failure::Transient(detail),
            }
        } else if let Some(e) = e.downcast_ref::<jetstream::Error>() {
            return api(e, detail);
        } else if let Some(e) = e.downcast_ref::<GetStreamError>() {
            if let GetStreamErrorKind::JetStream(e) = e.kind() {
                return api(&e, detail);
            }
        } else if e.is::<async_nats::SubjectError>() {
            return permanent("invalid_subject", detail);
        }
        cur = e.source();
    }
    Failure::Transient(detail)
}

/// JetStream API 的错误：stream 不存在（10059，取 KV 桶时）→ 没有 stream；消息或消息头超过 stream 的上限
/// （10054、10097）→ 永久 `too_large`；stream 已封存（10109）→ 永久 `rejected`。其余一律暂时：
/// 5xx 本来就是暂时的（例如 discard=new 的 stream 已满、存储失败、集群不可用），其他 4xx 没有逐一核实能否重试成功，
/// 宁可停下告警也不丢事件。
fn api(e: &jetstream::Error, detail: String) -> Failure {
    match e.error_code() {
        ErrorCode::STREAM_NOT_FOUND => Failure::NoStream(detail),
        ErrorCode::STREAM_MESSAGE_EXCEEDS_MAXIMUM | ErrorCode::STREAM_HEADER_EXCEEDS_MAXIMUM => {
            permanent("too_large", detail)
        }
        ErrorCode::STREAM_SEALED => permanent("rejected", detail),
        _ => Failure::Transient(detail),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::OffsetDateTime;

    fn reason(f: &Failure) -> &str {
        match f {
            Failure::Transient(_) => "transient",
            Failure::NoStream(_) => "no_stream",
            Failure::Permanent { reason, .. } => reason,
        }
    }

    /// 只看错误种类的分类，不需要 NATS。
    #[test]
    fn publish_error_kinds_are_classified() {
        let kind = |k| reason(&classify(&PublishError::new(k))).to_owned();
        assert_eq!(kind(PublishErrorKind::StreamNotFound), "no_stream");
        assert_eq!(kind(PublishErrorKind::MaxPayloadExceeded), "too_large");
        for k in [
            PublishErrorKind::TimedOut,
            PublishErrorKind::BrokenPipe,
            PublishErrorKind::MaxAckPending,
            PublishErrorKind::WrongLastSequence,
            PublishErrorKind::Other,
        ] {
            assert_eq!(kind(k), "transient", "{k:?}");
        }
        let subject = PublishError::with_source(PublishErrorKind::Other, async_nats::SubjectError::InvalidFormat);
        assert_eq!(reason(&classify(&subject)), "invalid_subject");
        let api = |code: u64, status: usize| {
            let e: jetstream::Error =
                serde_json::from_value(serde_json::json!({"code": status, "err_code": code, "description": "x"}))
                    .unwrap();
            reason(&classify(&PublishError::with_source(PublishErrorKind::Other, e))).to_owned()
        };
        assert_eq!(api(10054, 400), "too_large");
        assert_eq!(api(10109, 400), "rejected");
        assert_eq!(api(10077, 503), "transient", "discard=new 的 stream 已满");
        assert_eq!(api(10158, 409), "transient", "未核实的 4xx 按暂时");
    }

    /// 真实的 JetStream 返回的各种失败。需要 `JUS_TEST_NATS_URL`。
    #[tokio::test]
    async fn relay_failures_are_classified() {
        let Ok(url) = std::env::var("JUS_TEST_NATS_URL") else {
            return;
        };
        let config = Config {
            url,
            nkey_file: None,
            creds_file: None,
            name: "hermes-test".into(),
        };
        let bus = connect(&config).await.unwrap();
        let js = bus.jetstream();
        let _ = js.delete_stream("HERMES_CLASSIFY").await;
        js.create_stream(jetstream::stream::Config {
            name: "HERMES_CLASSIFY".into(),
            subjects: vec!["hermes.classify.>".into()],
            max_message_size: 100,
            ..Default::default()
        })
        .await
        .unwrap();
        let fail = |subject: &'static str, body: Vec<u8>| {
            let bus = bus.clone();
            async move { reason(&bus.relay_publish(subject, "hermes.1", body).await.unwrap_err()).to_owned() }
        };
        assert_eq!(
            fail("nobody.listens", b"x".to_vec()).await,
            "no_stream",
            "查过确实没有 stream"
        );
        assert_eq!(
            fail("hermes.classify.a", vec![b'x'; 200]).await,
            "too_large",
            "超过 stream 的上限"
        );
        assert_eq!(
            fail("hermes.classify.a", vec![b'x'; 2 << 20]).await,
            "too_large",
            "超过服务器的 max_payload"
        );
        assert_eq!(fail("hermes.classify.a b", b"x".to_vec()).await, "invalid_subject");
        assert_eq!(fail("hermes.classify..a", b"x".to_vec()).await, "invalid_subject");
        assert_eq!(fail("$KV.hermes_test_kv.1", b"not json".to_vec()).await, "bad_envelope");
        let envelope = serde_json::to_vec(&Envelope {
            id: "apollo.1".into(),
            kind: "$KV.no_such_bucket.1".into(),
            version: 1,
            occurred_at: OffsetDateTime::UNIX_EPOCH,
            trace_id: None,
            payload: serde_json::json!({}),
        })
        .unwrap();
        assert_eq!(fail("$KV.no_such_bucket.1", envelope).await, "no_stream", "KV 桶不存在");
        js.delete_stream("HERMES_CLASSIFY").await.unwrap();
    }

    /// 真实的 JetStream：同一个消息 id 发两次，第二次被判为重复；没有 stream 承接的主题发布失败。
    /// 需要 `JUS_TEST_NATS_URL`（开启 JetStream 的 nats-server，例如 `nats-server -js`）；没有就跳过。
    #[tokio::test]
    async fn jetstream_dedupes_by_msg_id() {
        let Ok(url) = std::env::var("JUS_TEST_NATS_URL") else {
            return;
        };
        let config = Config {
            url,
            nkey_file: None,
            creds_file: None,
            name: "hermes-test".into(),
        };
        let bus = connect(&config).await.unwrap();
        let stream = jetstream::stream::Config {
            name: "HERMES_TEST".into(),
            subjects: vec!["hermes.test.>".into()],
            ..Default::default()
        };
        let _ = bus.jetstream().delete_stream("HERMES_TEST").await;
        bus.jetstream().create_stream(stream).await.unwrap();

        let id = "hermes.42";
        assert!(!bus.publish("hermes.test.a", id, b"one".to_vec()).await.unwrap());
        assert!(
            bus.publish("hermes.test.a", id, b"one".to_vec()).await.unwrap(),
            "同一 id 被去重"
        );
        assert!(
            !bus.publish("hermes.test.a", "hermes.43", b"two".to_vec())
                .await
                .unwrap()
        );
        let mut info = bus.jetstream().get_stream("HERMES_TEST").await.unwrap();
        assert_eq!(info.info().await.unwrap().state.messages, 2);
        assert!(bus.publish("nobody.listens", "hermes.44", b"x".to_vec()).await.is_err());
        bus.jetstream().delete_stream("HERMES_TEST").await.unwrap();
    }

    /// KV 只增不减：多副本转发乱序时，序号小的旧值不能盖掉已写入的新值；删除标记之后照常写入。
    #[tokio::test]
    async fn kv_writes_never_go_backwards() {
        assert_eq!(kv_target("$KV.auth_versions.42"), Some(("auth_versions", "42")));
        assert_eq!(kv_target("events.apollo.x"), None);
        assert!(not_newer(
            &serde_json::json!({"version": 2}),
            &serde_json::json!({"version": 3})
        ));
        assert!(!not_newer(
            &serde_json::json!({"version": 4}),
            &serde_json::json!({"version": 3})
        ));
        assert!(not_newer(&serde_json::json!({"a": 1}), &serde_json::json!({"a": 1})));
        let Ok(url) = std::env::var("JUS_TEST_NATS_URL") else {
            return;
        };
        let config = Config {
            url,
            nkey_file: None,
            creds_file: None,
            name: "hermes-test".into(),
        };
        let bus = connect(&config).await.unwrap();
        let js = bus.jetstream();
        let _ = js.delete_key_value("hermes_test_kv").await;
        let store = js
            .create_key_value(jetstream::kv::Config {
                bucket: "hermes_test_kv".into(),
                history: 1,
                ..Default::default()
            })
            .await
            .unwrap();
        let envelope = |id: &str, v: i64| {
            serde_json::to_vec(&Envelope {
                id: id.into(),
                kind: "$KV.hermes_test_kv.7".into(),
                version: 1,
                occurred_at: OffsetDateTime::UNIX_EPOCH,
                trace_id: None,
                payload: serde_json::json!({ "version": v }),
            })
            .unwrap()
        };
        let value = |store: jetstream::kv::Store| async move {
            let raw = store.get("7").await.unwrap().unwrap();
            serde_json::from_slice::<Envelope>(&raw).unwrap().payload["version"].as_i64()
        };
        let subject = "$KV.hermes_test_kv.7";
        assert!(
            !bus.relay_publish(subject, "apollo.11", envelope("apollo.11", 3))
                .await
                .unwrap()
        );
        // 乱序到达的旧值（版本 2）被当作重复丢弃，现值不变。
        assert!(
            bus.relay_publish(subject, "apollo.10", envelope("apollo.10", 2))
                .await
                .unwrap()
        );
        assert_eq!(value(store.clone()).await, Some(3));
        // 同一条重发也是重复。
        assert!(
            bus.relay_publish(subject, "apollo.11", envelope("apollo.11", 3))
                .await
                .unwrap()
        );
        assert!(
            !bus.relay_publish(subject, "apollo.12", envelope("apollo.12", 4))
                .await
                .unwrap()
        );
        assert_eq!(value(store.clone()).await, Some(4));
        // 删除标记不算值：之后的写入照常生效。
        store.delete("7").await.unwrap();
        assert!(
            !bus.relay_publish(subject, "apollo.5", envelope("apollo.5", 9))
                .await
                .unwrap()
        );
        assert_eq!(value(store.clone()).await, Some(9));
        // 普通主题仍走 JetStream 发布（没有 stream 承接则失败）。
        assert!(
            bus.relay_publish("nobody.listens", "hermes.1", b"x".to_vec())
                .await
                .is_err()
        );
        js.delete_key_value("hermes_test_kv").await.unwrap();
    }

    #[test]
    fn grace_counts_per_route() {
        let mut grace = Grace::new(NO_STREAM_GRACE);
        assert!(!grace.expired("events.apollo.a"));
        assert!(!grace.expired("events.apollo.a"), "十分钟之内");
        assert_eq!(route("$KV.revoked_grants.42"), "$KV.revoked_grants");
        assert_eq!(route("events.apollo.a"), "events.apollo.a");
        let mut now = Grace::new(Duration::ZERO);
        assert!(now.expired("$KV.revoked_grants.1"));
        now.clear("$KV.revoked_grants.2");
        assert!(now.seen.is_empty(), "同一个桶的任一键发布成功就清掉");
    }

    /// 经 wss:// 连总线前必须已有进程级加密实现，否则 rustls 在后台任务里 panic（家里发信端踩过）。
    #[test]
    fn tls_provider_is_installed_before_tls() {
        tls_provider();
        tls_provider();
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());
    }
}
