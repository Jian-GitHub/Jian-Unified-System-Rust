//! Argus：服务器与服务监控面板的后端。规格见 `spec/argus.md`，判定规则都在 `argus-core`。
//!
//! 机器上的探针（`argus-agent`）每 3 秒主动上报；面板把最新读数留在内存里推给浏览器，每分钟的平均值落库。
//! 每样东西都归一个 Apollo 账户（`owner_id`），谁登录看到谁的；集群（流量图、指标、内网地址）只属于 `cluster_owner`。
//! 实时状态在内存里，所以只能跑一个副本；重启后几秒内由探针重新填满，已经报过的事从账本里恢复，不会重报。
//!
//! 本文件：配置、内存里的世界（[`World`]）、从库里装载、后台的节拍。
//! `session`：登录；`enroll`：一条命令登记机器；`ssh`：经 SSH 代装；`fleet`：服务器、探针上报、实时推送与历史；
//! `services`：服务探测与可用率；`traffic`：流量图（Istio 的指标 + k8s 的 Pod）；`web`：图里 nginx 的那一段；`origin`：请求来自哪些地方（`cloudflare`：只有它看得见的那些）；`alerts`：规则、事件、通知（文字在 `note`）；
//! `phone`：手机应用的登录与响铃。独立服务的组合根是 `main.rs`。

pub mod alerts;
mod alias;
mod cloudflare;
pub mod enroll;
pub mod fleet;
mod note;
mod origin;
pub mod phone;
pub mod services;
pub mod session;
pub mod ssh;
pub mod traffic;
pub mod web;

#[cfg(test)]
mod flow;

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use argus_core::watch::Watch;
use axum::Router;
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use sqlx::PgPool;
use tokio::sync::watch;

/// 本服务的事件发件箱：告警邮件经它请求 Hermes 发送。
pub const EVENTS: hermes::outbox::Outbox = hermes::outbox::Outbox::new("argus");

/// `[argus]` 配置段。
#[derive(Clone, Deserialize)]
pub struct Config {
    /// 在 Apollo `sso_clients` 里登记的客户端 id。
    #[serde(default = "default_client")]
    pub client_id: String,
    /// Apollo 账户站上的授权页。
    pub authorize_url: String,
    /// 面板前端的源，例如 `https://argus.example.com`。
    pub public_url: String,
    /// 签名登录 Cookie 的密钥，至少 32 个字符。
    pub state_secret: String,
    /// 本服务所在的集群是谁的（Apollo 账户 id）。只有他看得到 Istio 的流量与 k8s 的 Pod、能查指标库、
    /// 能让面板去探测内网地址；别人的探测与 Webhook 只能去公网。不写 = 谁都不行。
    pub cluster_owner: Option<u64>,
    /// 机器直达本服务的地址（不经前端的代理）：探针上报、登记，也从这里取安装脚本。
    pub agent_url: String,
    /// 探针安装包所在的目录，镜像里自带。
    #[serde(default = "default_agent_dir")]
    pub agent_dir: String,
    /// Prometheus 兼容的查询地址；给了才有“指标”这种探测，也才有流量图。
    pub metrics_url: Option<String>,
    /// VictoriaLogs 的查询地址；给了，地球上才有经入口网关来的那些请求。
    pub logs_url: Option<String>,
    /// Cloudflare 的接口；测试时换成替身。
    #[serde(default = "default_cloudflare")]
    pub cloudflare_url: String,
    /// GeoLite2-City.mmdb 的路径；不给就说不出请求来自哪里。
    pub geoip: Option<String>,
    /// k8s API 的地址。在集群里跑时不用写，按 ServiceAccount 自动连；写了是为了在外面调试（不带凭据）。
    pub kubernetes_url: Option<String>,
    /// Webhook 与邮件用的语言：zh en ja ko。手机按应用自己的。
    #[serde(default = "default_language")]
    pub language: String,
    /// 通知里的时刻按这个时区写（相对 UTC 的分钟数）。
    #[serde(default)]
    pub utc_offset_minutes: i32,
}

fn default_client() -> String {
    "argus".into()
}
fn default_agent_dir() -> String {
    "/usr/local/share/argus-agent".into()
}
fn default_cloudflare() -> String {
    "https://api.cloudflare.com/client/v4".into()
}
fn default_language() -> String {
    "zh".into()
}

pub struct Argus {
    pub(crate) db: PgPool,
    pub(crate) config: Config,
    pub(crate) apollo: session::ApolloLink,
    pub(crate) http: reqwest::Client,
    /// 只到得了公网的那一个：替集群主人以外的人发 Webhook。
    pub(crate) outside: reqwest::Client,
    pub(crate) prober: argus_agent::Prober,
    pub(crate) outside_prober: argus_agent::Prober,
    pub(crate) mesh: traffic::Mesh,
    pub(crate) atlas: origin::Atlas,
    pub(crate) asking_cloudflare: tokio::sync::Mutex<()>,
    pub(crate) codes: phone::Codes,
    pub(crate) tries: ssh::Tries,
    pub(crate) downloads: enroll::Downloads,
    world: Mutex<World>,
    /// 每个节拍的时刻；打开着的浏览器各自据此取自己那一帧。
    pub(crate) live: watch::Sender<i64>,
    reloading: tokio::sync::Mutex<()>,
    started: i64,
}

/// 内存里的世界：配置（库里那份的镜像）加上只有内存里才有的实时状态。锁从不跨越 await。
#[derive(Default)]
pub(crate) struct World {
    pub servers: BTreeMap<i64, fleet::Server>,
    pub services: BTreeMap<i64, services::Service>,
    pub rules: BTreeMap<i64, alerts::Rule>,
    pub channels: Vec<alerts::Channel>,
    pub phones: BTreeMap<i64, phone::Phone>,
    /// (规则, 服务器) → 持续判定。
    pub watches: HashMap<(i64, i64), Watch>,
    pub aliases: alias::Aliases,
    /// 探测任务表的版本；从启动时刻起步，重启后探针手里的旧表一定对不上。
    pub tasks_rev: u64,
}

pub(crate) fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn client() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
}

/// 一个账户最多有多少样同类的东西。没有人手工加到这么多；拦的是拿面板当仓库的。
pub(crate) fn room(count: usize) -> hermes::http::AppResult<()> {
    (count < 200).then_some(()).ok_or(hermes::http::AppError::Conflict)
}

pub(crate) fn random_hex() -> String {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// 排队写库的活。
enum Job {
    Book(alerts::Event),
    Flush(i64),
    Prune,
}

impl Argus {
    /// 装配并从库里装载。库必须已经迁移好。
    pub async fn new(db: PgPool, apollo_url: &str, mut config: Config) -> anyhow::Result<Arc<Self>> {
        if config.state_secret.len() < 32 {
            anyhow::bail!("argus.state_secret needs at least 32 characters");
        }
        for u in [&config.authorize_url, &config.public_url, &config.agent_url] {
            url::Url::parse(u)?;
        }
        if !enroll::plain_url(&config.agent_url) {
            anyhow::bail!("argus.agent_url goes into a shell script: plain characters only");
        }
        config.public_url = config.public_url.trim_end_matches('/').to_owned();
        config.agent_url = config.agent_url.trim_end_matches('/').to_owned();
        let a = Arc::new(Self {
            db,
            apollo: session::ApolloLink::new(apollo_url)?,
            prober: argus_agent::Prober::new()?,
            outside_prober: argus_agent::Prober::outside()?,
            mesh: traffic::Mesh::new(config.kubernetes_url.as_deref())?,
            atlas: origin::Atlas::open(config.geoip.as_deref())?,
            asking_cloudflare: tokio::sync::Mutex::new(()),
            codes: phone::Codes::default(),
            tries: ssh::Tries::default(),
            downloads: enroll::Downloads::open(&config.agent_dir),
            http: client().build()?,
            outside: argus_agent::public_only(client()).build()?,
            world: Mutex::new(World {
                tasks_rev: now() as u64 * 1000,
                ..World::default()
            }),
            live: watch::Sender::new(0),
            reloading: tokio::sync::Mutex::new(()),
            started: now(),
            config,
        });
        a.reload().await?;
        a.restore_watches().await?;
        Ok(a)
    }

    pub(crate) fn owns_cluster(&self, owner: i64) -> bool {
        self.config.cluster_owner.is_some_and(|o| i64::try_from(o) == Ok(owner))
    }

    pub(crate) fn world(&self) -> MutexGuard<'_, World> {
        self.world.lock().expect("not poisoned")
    }

    /// 从库里重读全部配置，保留每个对象已有的实时状态。每次改动之后调用一遍，内存与库因此不会各说各话。
    pub(crate) async fn reload(&self) -> sqlx::Result<()> {
        // 一次一个：否则先读到旧数据的那次可能后写入，把刚做的改动盖掉。
        let _turn = self.reloading.lock().await;
        let servers = fleet::load(&self.db).await?;
        let services = services::load(&self.db).await?;
        let rules = alerts::load(&self.db).await?;
        let channels = alerts::channels(&self.db).await?;
        let phones = phone::load(&self.db).await?;
        let aliases = alias::load(&self.db).await?;
        let mut guard = self.world();
        let w = &mut *guard;
        let mut old = std::mem::take(&mut w.servers);
        w.servers = servers
            .into_iter()
            .map(|s| {
                let was = old.remove(&s.id);
                (s.id, s.keep(was))
            })
            .collect();
        let mut old = std::mem::take(&mut w.services);
        w.services = services
            .into_iter()
            .map(|s| {
                let was = old.remove(&s.id);
                (s.id, s.keep(was))
            })
            .collect();
        w.rules = rules.into_iter().map(|r| (r.id, r)).collect();
        let (rules, servers) = (&w.rules, &w.servers);
        w.watches
            .retain(|(r, s), _| servers.get(s).zip(rules.get(r)).is_some_and(|(s, r)| r.covers(s)));
        w.aliases = aliases;
        w.apply_aliases();
        w.channels = channels;
        w.phones = phones.into_iter().map(|p| (p.id, p)).collect();
        w.tasks_rev += 1;
        Ok(())
    }

    pub fn router(self: &Arc<Self>) -> Router {
        let browser = Router::new()
            .merge(session::routes())
            .merge(fleet::routes())
            .merge(services::routes())
            .merge(alerts::routes())
            .merge(traffic::routes())
            .merge(origin::routes())
            .merge(cloudflare::routes())
            .merge(alias::routes())
            .merge(phone::routes())
            .merge(ssh::routes())
            .layer(axum::middleware::from_fn_with_state(self.clone(), session::guard));
        browser
            .merge(fleet::agent_routes())
            .merge(enroll::agent_routes())
            .layer(axum::extract::DefaultBodyLimit::max(1 << 20))
            .with_state(self.clone())
    }

    /// 后台：判定与推送（每 2 秒）、写库、面板自己的探测（每秒看一次谁到点了）。
    ///
    /// 写库单独排队：数据库卡住时，画面照样刷新，告警照样判定、照样发。
    pub fn spawn(self: &Arc<Self>) {
        let (jobs, mut queue) = tokio::sync::mpsc::unbounded_channel::<Job>();
        let a = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(2));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut minute = now() / 60;
            loop {
                tick.tick().await;
                let t = now();
                let events = a.judge(t);
                a.live.send_replace(t);
                a.announce(&events);
                for e in events {
                    let _ = jobs.send(Job::Book(e));
                }
                if t / 60 != minute {
                    let _ = jobs.send(Job::Flush(minute * 60));
                    if (t / 60) % 60 == 0 {
                        let _ = jobs.send(Job::Prune);
                    }
                    minute = t / 60;
                }
            }
        });
        let a = self.clone();
        tokio::spawn(async move {
            while let Some(job) = queue.recv().await {
                let what = match &job {
                    Job::Book(_) => "incident",
                    Job::Flush(_) => "samples",
                    Job::Prune => "pruning",
                };
                let result = match job {
                    Job::Book(e) => a.book(&e).await,
                    Job::Flush(minute) => a.flush(minute).await,
                    Job::Prune => a.prune().await,
                };
                if let Err(e) = result {
                    tracing::error!(error = %e, what, "database write failed");
                }
            }
        });
        let a = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                a.probe_due(now());
            }
        });
        let a = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(300));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                if let Err(e) = a.sync_cloudflare(None).await {
                    tracing::error!(error = %e, "syncing with Cloudflare failed");
                }
            }
        });
    }

    async fn prune(&self) -> sqlx::Result<()> {
        for sql in [
            "DELETE FROM argus.sample WHERE at < now() - interval '30 days'",
            "DELETE FROM argus.web WHERE at < now() - interval '8 days'",
            "DELETE FROM argus.origin WHERE at < now() - interval '31 days'",
            "DELETE FROM argus.domain WHERE at < now() - interval '31 days'",
            "DELETE FROM argus.slot WHERE at < now() - interval '31 days'",
            "DELETE FROM argus.incident WHERE closed_at < now() - interval '180 days'",
            "DELETE FROM argus.phone WHERE seen_at < now() - interval '90 days'",
        ] {
            sqlx::query(sql).execute(&self.db).await?;
        }
        Ok(())
    }

    /// 刚启动时探针还没来得及上报，不能据此说谁离线了。
    pub(crate) fn settled(&self, now: i64) -> bool {
        now - self.started >= 60
    }
}
