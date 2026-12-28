//! 流量：谁在找谁、多快、错了多少。图与曲线来自 Istio 边车的指标（经 Prometheus 兼容的查询接口，和 Kiali 同源），
//! 副本、重启次数、镜像来自 k8s 的 Pod 列表。两边都只读；拼图的规则在 `argus_core::mesh`。nginx 的那一段在 `web.rs`。
//!
//! 集群只给它的主人看（`cluster_owner`）；别人的图里只有自己机器上的 nginx。
//! 没配置 `metrics_url` 就只有 nginx 的那一段；k8s 连不上时图照样有，只是没有副本那几项。

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use argus_core::mesh::{self, Aliases, Edge, Moment, Node, Raw, Row};
use axum::Router;
use axum::extract::{Query, State};
use axum::routing::get;
use hermes::http::{AppError, AppResult, Data, activity};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::session::Me;
use crate::web::{Places, ServiceList};
use crate::{Argus, World, now};

/// 同一时段的图在这段时间里共用一份：开着几个窗口都只查一遍。
const FRESH: Duration = Duration::from_secs(10);
/// 抓取每 30 秒一次，速率的窗口短于两分钟就会抖。
const MIN_WINDOW_S: i64 = 120;
const SA: &str = "/var/run/secrets/kubernetes.io/serviceaccount";

pub fn routes() -> Router<Arc<Argus>> {
    Router::new()
        .route("/api/v1/traffic", activity("argus.traffic.graph", get(overview)))
        .route("/api/v1/traffic/node", activity("argus.traffic.node", get(node)))
        .route("/api/v1/traffic/edge", activity("argus.traffic.edge", get(edge)))
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq, Hash)]
pub(crate) enum Span {
    #[serde(rename = "5m")]
    Minutes,
    #[serde(rename = "1h")]
    Hour,
    #[serde(rename = "6h")]
    Hours,
    #[serde(rename = "1d")]
    Day,
    #[serde(rename = "7d")]
    Week,
    /// 只有“从哪里来”用得到，别的没留这么久。
    #[serde(rename = "30d")]
    Month,
}

impl Span {
    /// 总秒数；曲线上一点代表的秒数。5 分钟的图太短，曲线仍画最近一小时。
    pub(crate) fn span_and_step(self) -> (i64, i64) {
        match self {
            Self::Minutes => (300, 30),
            Self::Hour => (3600, 30),
            Self::Hours => (6 * 3600, 180),
            Self::Day => (86_400, 600),
            Self::Week => (7 * 86_400, 3600),
            Self::Month => (30 * 86_400, 14_400),
        }
    }
}

/// 图、归并用的服务表与 Pod，都是一次查询的结果。
pub(crate) struct View {
    made: Instant,
    owner: i64,
    /// 看的人是不是集群的主人；不是就一条指标也不查。
    pub cluster: bool,
    at: i64,
    nodes: BTreeSet<Node>,
    edges: Vec<Edge>,
    known: Aliases,
    /// k8s 答不上来就是 None。
    pods: Option<Vec<Pod>>,
    places: Places,
    /// 入口网关替哪些域名开着门；可能是 `*.example.com`。
    gated: Vec<String>,
}

pub struct Mesh {
    kube: Option<Kube>,
    views: Mutex<HashMap<(i64, Span), Arc<View>>>,
    turn: tokio::sync::Mutex<()>,
}

impl Mesh {
    pub fn new(url: Option<&str>) -> anyhow::Result<Self> {
        Ok(Self {
            kube: Kube::new(url)?,
            views: Mutex::default(),
            turn: tokio::sync::Mutex::new(()),
        })
    }
}

// ───────────────────────────── 查指标 ─────────────────────────────

/// 曲线的起止与步长；None = 此刻。
type Window = Option<(i64, i64, i64)>;

#[derive(Deserialize)]
struct Answer {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    data: Option<Found>,
}
#[derive(Deserialize)]
struct Found {
    result: Vec<Series>,
}
#[derive(Deserialize)]
struct Series {
    metric: BTreeMap<String, String>,
    #[serde(default)]
    value: Option<(f64, String)>,
    #[serde(default)]
    values: Vec<(f64, String)>,
}

impl Argus {
    pub(crate) async fn prom(&self, promql: &str, window: Window) -> Result<Vec<Row>, String> {
        let base = self.config.metrics_url.as_deref().ok_or("metrics are not configured")?;
        let base = base.trim_end_matches('/');
        // 带着成串标签的查询放在正文里，不受网址长度的限制
        let mut form = vec![("query", promql.to_owned())];
        let path = match window {
            None => "query",
            Some((start, end, step)) => {
                form.extend([
                    ("start", start.to_string()),
                    ("end", end.to_string()),
                    ("step", step.to_string()),
                ]);
                "query_range"
            }
        };
        let send = self.http.post(format!("{base}/api/v1/{path}")).form(&form).send();
        let res = send.await.map_err(|e| e.without_url().to_string())?;
        let body: Answer = res.json().await.map_err(|e| e.without_url().to_string())?;
        if let Some(e) = body.error {
            return Err(e.chars().take(200).collect());
        }
        let series = body.data.map(|d| d.result).unwrap_or_default();
        let point = |(at, v): (f64, String)| Some((at as i64, v.parse().ok()?));
        Ok(series
            .into_iter()
            .map(|s| Row {
                labels: s.metric,
                points: s.value.into_iter().chain(s.values).filter_map(point).collect(),
            })
            .collect())
    }

    /// 拼图要的三种原料，按 `only`（标签匹配，可空）收窄。各查各的，同时进行。
    async fn raw(&self, only: &str, rate_s: i64, window: Window) -> Result<Raw, String> {
        const ENDS: &str = "reporter, source_workload, source_workload_namespace, destination_workload, \
            destination_workload_namespace, destination_service, destination_service_name, \
            destination_service_namespace, connection_security_policy";
        let sum = |metric: &str, by: &str| format!("sum by ({ENDS}{by}) (rate({metric}{{{only}}}[{rate_s}s])) > 0");
        let requests = sum("istio_requests_total", ", request_protocol, response_code");
        let buckets = sum("istio_request_duration_milliseconds_bucket", ", le");
        let [up, down] = ["request", "response"].map(|m| sum(&format!("istio_{m}_bytes_sum"), ""));
        let [sent, received] = ["sent", "received"].map(|m| sum(&format!("istio_tcp_{m}_bytes_total"), ""));
        let (requests, buckets, up, down, sent, received) = tokio::try_join!(
            self.prom(&requests, window),
            self.prom(&buckets, window),
            self.prom(&up, window),
            self.prom(&down, window),
            self.prom(&sent, window),
            self.prom(&received, window),
        )?;
        let tcp = sent.into_iter().chain(received).map(|mut r| {
            r.labels.insert("wire".into(), "tcp".into());
            r
        });
        Ok(Raw {
            requests,
            buckets,
            bytes: tcp.chain(up).chain(down).collect(),
        })
    }

    pub(crate) async fn view(&self, owner: i64, span: Span) -> AppResult<Arc<View>> {
        let cached = || {
            let views = self.mesh.views.lock().expect("not poisoned");
            views.get(&(owner, span)).filter(|v| v.made.elapsed() < FRESH).cloned()
        };
        if let Some(v) = cached() {
            return Ok(v);
        }
        let _turn = self.mesh.turn.lock().await;
        if let Some(v) = cached() {
            return Ok(v);
        }
        let seconds = span.span_and_step().0;
        let cluster = self.owns_cluster(owner);
        let kube = || self.mesh.kube.as_ref().filter(|_| cluster);
        let warn = |what: &'static str| move |e: &anyhow::Error| tracing::warn!(error = %e, "listing {what} failed");
        let (raw, pods, services, gated) = tokio::join!(
            async {
                match self.config.metrics_url {
                    Some(_) if cluster => self.raw("", seconds, None).await,
                    _ => Ok(Raw::default()),
                }
            },
            async { kube()?.pods().await.inspect_err(warn("pods")).ok() },
            async { kube()?.services().await.inspect_err(warn("services")).ok() },
            async { kube()?.gated().await.inspect_err(warn("virtual services")).ok() },
        );
        let raw = raw.map_err(unreachable)?;
        let mut known = mesh::aliases(&[&raw.requests[..], &raw.bytes].concat());
        // 没有边车的一方，发送方往往只报得出服务名；k8s 里有同名的工作负载，那就是它
        for p in pods.iter().flatten().filter(|p| p.live) {
            let key = (p.ns.clone(), p.workload.clone());
            known
                .entry(key)
                .or_insert_with(|| Node::Workload(p.ns.clone(), p.workload.clone()));
        }
        let (mut nodes, mut edges) = mesh::graph(&raw, &known);
        let (at, seen) = (now(), pods.as_deref().unwrap_or_default());
        let places = self.places(owner, services, seen);
        let web = self.web_edges(owner, &places, seen, at, seconds).await?;
        nodes.extend(web.0);
        edges.extend(web.1);
        let v = Arc::new(View {
            made: Instant::now(),
            owner,
            cluster,
            at,
            places,
            nodes,
            edges,
            known,
            pods,
            gated: gated.unwrap_or_default(),
        });
        let mut views = self.mesh.views.lock().expect("not poisoned");
        views.retain(|_, v| v.made.elapsed() < FRESH);
        views.insert((owner, span), v.clone());
        Ok(v)
    }
}

fn unreachable(e: String) -> AppError {
    tracing::warn!(error = %e, "metrics query failed");
    AppError::Unavailable(e)
}

// ───────────────────────────── 查 k8s ─────────────────────────────

/// 只读的 k8s 客户端，只会三件事：列出 Pod、Service 与 VirtualService。
struct Kube {
    http: reqwest::Client,
    base: String,
    /// 令牌会轮换，每次现读。
    token: Option<&'static str>,
}

/// 一个 Pod 里我们关心的几件事；环境变量、挂载这些不解析，也就不会漏出去。
pub(crate) struct Pod {
    pub ns: String,
    name: String,
    pub workload: String,
    pub labels: BTreeMap<String, String>,
    phase: String,
    /// 正在删的、已经跑完的不算副本。
    pub live: bool,
    ready: bool,
    restarts: u64,
    since: i64,
    pub node: String,
    images: Vec<String>,
    meshed: bool,
    /// 没起来的原因，例如 `CrashLoopBackOff`。
    trouble: String,
}

impl Kube {
    fn new(url: Option<&str>) -> anyhow::Result<Option<Self>> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none());
        if let Some(url) = url {
            let base = url.trim_end_matches('/').to_owned();
            return Ok(Some(Self {
                http: http.build()?,
                base,
                token: None,
            }));
        }
        let Ok(ca) = std::fs::read(format!("{SA}/ca.crt")) else {
            return Ok(None);
        };
        Ok(Some(Self {
            http: http
                .tls_certs_only(reqwest::Certificate::from_pem_bundle(&ca)?)
                .build()?,
            base: "https://kubernetes.default.svc".into(),
            token: Some("/var/run/secrets/kubernetes.io/serviceaccount/token"),
        }))
    }

    async fn pods(&self) -> anyhow::Result<Vec<Pod>> {
        // 跑完的 Pod 记录会越积越多，在服务器那边就滤掉
        let list: PodList = self
            .list("api/v1/pods?fieldSelector=status.phase!%3DSucceeded,status.phase!%3DFailed")
            .await?;
        Ok(list.items.into_iter().map(Pod::from).collect())
    }

    async fn services(&self) -> anyhow::Result<ServiceList> {
        self.list("api/v1/services").await
    }

    /// 挂在网关上的路由写着的域名；只在网格里头用的（没写 `gateways`，或写的是 `mesh`）不算。
    async fn gated(&self) -> anyhow::Result<Vec<String>> {
        let list: RouteList = self.list("apis/networking.istio.io/v1/virtualservices").await?;
        let open = list.items.into_iter().map(|r| r.spec);
        let open = open.filter(|s| s.gateways.iter().any(|g| g != "mesh"));
        Ok(open.flat_map(|s| s.hosts).collect())
    }

    async fn list<T: serde::de::DeserializeOwned>(&self, what: &str) -> anyhow::Result<T> {
        let mut req = self.http.get(format!("{}/{what}", self.base));
        if let Some(path) = self.token {
            req = req.bearer_auth(tokio::fs::read_to_string(path).await?.trim());
        }
        Ok(req.send().await?.error_for_status()?.json().await?)
    }
}

/// Istio 的 VirtualService，只写出用得到的字段。
#[derive(Deserialize)]
struct RouteList {
    items: Vec<Route>,
}
#[derive(Deserialize)]
struct Route {
    spec: RouteSpec,
}
#[derive(Deserialize)]
struct RouteSpec {
    #[serde(default)]
    hosts: Vec<String>,
    #[serde(default)]
    gateways: Vec<String>,
}

/// k8s 的 Pod，只写出用得到的字段。
#[derive(Deserialize)]
struct PodList {
    items: Vec<RawPod>,
}
#[derive(Deserialize)]
struct RawPod {
    metadata: Meta,
    spec: Spec,
    #[serde(default)]
    status: Status,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Meta {
    name: String,
    namespace: String,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    owner_references: Vec<Owner>,
    deletion_timestamp: Option<String>,
}
#[derive(Deserialize)]
struct Owner {
    kind: String,
    name: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Spec {
    #[serde(default)]
    node_name: String,
    #[serde(default)]
    containers: Vec<Container>,
    #[serde(default)]
    init_containers: Vec<Container>,
}
#[derive(Deserialize)]
struct Container {
    name: String,
    #[serde(default)]
    image: String,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Status {
    phase: String,
    start_time: Option<String>,
    container_statuses: Vec<ContainerStatus>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContainerStatus {
    #[serde(default)]
    ready: bool,
    #[serde(default)]
    restart_count: u64,
    #[serde(default)]
    state: BTreeMap<String, Value>,
}

impl From<RawPod> for Pod {
    fn from(p: RawPod) -> Self {
        let (m, s) = (p.metadata, p.status);
        let workload = match m.owner_references.first() {
            // ReplicaSet 的名字是 Deployment 的名字加模板哈希
            Some(o) if o.kind == "ReplicaSet" => {
                let hash = m.labels.get("pod-template-hash").map(|h| format!("-{h}"));
                let name = hash.and_then(|h| o.name.strip_suffix(&h).map(str::to_owned));
                name.unwrap_or_else(|| o.name.clone())
            }
            // 静态 Pod 归节点管，它自己就是工作负载
            Some(o) if o.kind != "Node" => o.name.clone(),
            _ => m.name.clone(),
        };
        let since = s
            .start_time
            .as_deref()
            .and_then(|t| time::OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339).ok());
        let trouble = s.container_statuses.iter().find_map(|c| {
            let why = c.state.get("waiting")?["reason"].as_str()?;
            Some(why.to_owned())
        });
        let is_proxy = |c: &Container| c.name == "istio-proxy";
        let meshed = p.spec.containers.iter().chain(&p.spec.init_containers).any(is_proxy);
        let mut images: Vec<String> = p
            .spec
            .containers
            .iter()
            .filter(|c| !is_proxy(c))
            .map(|c| c.image.clone())
            .collect();
        if images.is_empty() {
            images = p.spec.containers.into_iter().map(|c| c.image).collect();
        }
        Self {
            live: m.deletion_timestamp.is_none() && !matches!(&s.phase[..], "Succeeded" | "Failed"),
            ready: !s.container_statuses.is_empty() && s.container_statuses.iter().all(|c| c.ready),
            restarts: s.container_statuses.iter().map(|c| c.restart_count).sum(),
            since: since.map_or(0, time::OffsetDateTime::unix_timestamp),
            trouble: trouble.unwrap_or_default(),
            phase: s.phase,
            node: p.spec.node_name,
            ns: m.namespace,
            name: m.name,
            labels: m.labels,
            workload,
            images,
            meshed,
        }
    }
}

// ───────────────────────────── 三个读接口 ─────────────────────────────

impl View {
    /// 图上的点，外加 k8s 里有、这段时间没有流量的工作负载。
    fn all_nodes(&self) -> BTreeSet<Node> {
        let pods = self.pods.iter().flatten().filter(|p| p.live);
        let idle = pods.map(|p| Node::Workload(p.ns.clone(), p.workload.clone()));
        self.nodes.iter().cloned().chain(idle).collect()
    }

    /// 这个服务背后是谁。
    pub(crate) fn behind(&self, ns: &str, service: &str) -> Node {
        let (ns, name) = (ns.to_owned(), service.to_owned());
        self.known
            .get(&(ns.clone(), name.clone()))
            .cloned()
            .unwrap_or(Node::Service(ns, name))
    }

    /// 从 `from` 出去的线是不是全都到 `to`。
    pub(crate) fn only_to(&self, from: &Node, to: &str) -> bool {
        let id = from.id();
        let mut out = self.edges.iter().filter(|e| e.from == id).peekable();
        out.peek().is_some() && out.all(|e| e.to == to)
    }

    /// 入口网关替这个域名开着门。
    pub(crate) fn gated(&self, host: &str) -> bool {
        self.gated.iter().any(|g| match g.strip_prefix('*') {
            Some(rest) => rest.is_empty() || host.ends_with(rest),
            None => g == host,
        })
    }

    fn pods_of<'a>(&'a self, n: &'a Node) -> impl Iterator<Item = &'a Pod> {
        self.pods
            .iter()
            .flatten()
            .filter(move |p| p.live && matches!(n, Node::Workload(ns, name) if *ns == p.ns && *name == p.workload))
    }

    pub(crate) fn describe(&self, w: &World, n: &Node) -> Value {
        let id = n.id();
        let (ns, name) = n.place();
        // 站点与本机端口没有命名空间，归在它们所在的机器名下
        let server = match n {
            Node::Site(at, _) | Node::Port(at, _) => Some(*at),
            _ => None,
        };
        let named = |at: i64| w.servers.get(&at).map_or("", |s| &s.name);
        let ns = server.map_or(ns, named);
        // nginx 转进网格的请求，接收方的边车也报了一遍（算在没有边车的来客名下）；有它报的就不加 nginx 这边的
        let told = self.edges.iter().any(|e| e.to == id && !e.from.starts_with("web:"));
        let sum = |inward: bool, f: fn(&Edge) -> f64| -> f64 {
            let mine = self.edges.iter().filter(|e| match inward {
                true => e.to == id && !(told && e.from.starts_with("web:")),
                false => e.from == id,
            });
            mine.map(f).sum()
        };
        let pods: Vec<&Pod> = self.pods_of(n).collect();
        let replicas = (!pods.is_empty()).then(|| (pods.iter().filter(|p| p.ready).count(), pods.len()));
        let (rps, failed) = (sum(true, |e| e.rps), sum(true, |e| e.failed));
        // 在哪几台机器上：没登记进面板的集群节点，用它在集群里的名字
        let on: BTreeSet<&str> = match server {
            Some(at) => [named(at)].into(),
            None if matches!(n, Node::Domain(_)) => ["Cloudflare"].into(),
            None => pods
                .iter()
                .filter(|p| !p.node.is_empty())
                .map(|p| self.places.at_node(&p.node).map_or(&p.node[..], named))
                .collect(),
        };
        json!({
            "id": id, "kind": n.kind(), "ns": ns, "name": w.alias(self.owner, &id).unwrap_or(name), "original": name, "server": server, "on": on,
            "rps_in": rps, "failed_in": failed, "refused_in": sum(true, |e| e.refused), "bytes_in": sum(true, |e| e.bytes),
            "rps_out": sum(false, |e| e.rps), "failed_out": sum(false, |e| e.failed), "bytes_out": sum(false, |e| e.bytes),
            "replicas": replicas, "restarts": pods.iter().map(|p| p.restarts).sum::<u64>(),
            "meshed": (!pods.is_empty()).then(|| pods.iter().all(|p| p.meshed)),
            "health": mesh::verdict(rps, failed, replicas),
        })
    }
}

#[derive(Deserialize)]
pub(crate) struct GraphReq {
    pub range: Span,
}

async fn overview(State(a): State<Arc<Argus>>, me: Me, Query(q): Query<GraphReq>) -> AppResult<Data<Value>> {
    let v = a.view(me.owner, q.range).await?;
    let w = a.world();
    Ok(Data(json!({
        "at": v.at, "configured": (v.cluster && a.config.metrics_url.is_some()) || !v.edges.is_empty(),
        "cluster": v.cluster, "kubernetes": v.pods.is_some(),
        "nodes": v.all_nodes().iter().map(|n| v.describe(&w, n)).collect::<Vec<_>>(),
        "edges": v.edges,
    })))
}

/// 标签值写进 PromQL 的字符串。
fn quoted(v: &str) -> String {
    format!(
        "\"{}\"",
        v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
    )
}

/// 选中一端的标签匹配。目的端可能只留下服务名，所以工作负载要多查一遍它背后的那些服务。
fn matchers(n: &Node, side: &str, known: &Aliases) -> Vec<String> {
    let workload = |ns: &str, name: &str| {
        format!(
            "{side}_workload={}, {side}_workload_namespace={}",
            quoted(name),
            quoted(ns)
        )
    };
    let service = |name: &str| {
        format!(
            "destination_workload=\"unknown\", destination_service_name={}",
            quoted(name)
        )
    };
    match n {
        Node::Workload(ns, name) => {
            let mut out = vec![workload(ns, name)];
            if side == "destination" {
                let behind = known.iter().filter(|(_, w)| *w == n);
                out.extend(behind.map(|((_, s), _)| service(s)));
            }
            out
        }
        Node::Service(_, s) | Node::Outside(s) => vec![service(s)],
        Node::Unknown if side == "source" => vec!["source_workload=\"unknown\"".into()],
        // 不在 Istio 的指标里
        Node::Site(..) | Node::Port(..) | Node::Visitors | Node::Domain(_) => vec![],
        Node::Unknown => vec!["destination_workload=\"unknown\", destination_service_name=~\"unknown|\"".into()],
    }
}

impl Argus {
    /// 选中的连线随时间的变化。`from`、`to` 至少给一个。
    async fn curve(&self, v: &View, from: Option<&Node>, to: Option<&Node>, span: Span) -> AppResult<Value> {
        let (seconds, step) = span.span_and_step();
        let seconds = seconds.max(3600);
        let end = v.at / step * step;
        let window = Some((end - seconds, end, step));
        let any = || vec![String::new()];
        let metered = v.cluster && self.config.metrics_url.is_some();
        let sources = from.map_or_else(any, |n| matchers(n, "source", &v.known));
        let targets = to.map_or_else(any, |n| matchers(n, "destination", &v.known));
        let mut raw = Raw::default();
        for s in sources.iter().filter(|_| metered) {
            for t in &targets {
                let only: Vec<&str> = [&s[..], t].into_iter().filter(|m| !m.is_empty()).collect();
                let part = self
                    .raw(&only.join(", "), step.max(MIN_WINDOW_S), window)
                    .await
                    .map_err(unreachable)?;
                raw.requests.extend(part.requests);
                raw.buckets.extend(part.buckets);
                raw.bytes.extend(part.bytes);
            }
        }
        let keep = |a: &Node, b: &Node| from.is_none_or(|n| n == a) && to.is_none_or(|n| n == b);
        let mut points = mesh::series(&raw, &v.known, keep);
        let seen = v.pods.as_deref().unwrap_or_default();
        let web = self
            .web_series(v.owner, &v.places, seen, (end - seconds, end, step), keep)
            .await?;
        for m in web {
            match points.iter_mut().find(|p| p.at == m.at) {
                Some(p) => {
                    (p.ok, p.refused) = (p.ok + m.ok, p.refused + m.refused);
                    (p.failed, p.bytes) = (p.failed + m.failed, p.bytes + m.bytes);
                }
                None => points.push(m),
            }
        }
        if !points.is_empty() {
            // 没有请求的时刻指标里没有点，补成 0：没人来也是一种事实，不该断线。延迟仍空着
            let told: BTreeSet<i64> = points.iter().map(|p| p.at).collect();
            let quiet = (0..=seconds / step)
                .map(|i| end - seconds + i * step)
                .filter(|at| !told.contains(at));
            points.extend(quiet.map(|at| Moment {
                at,
                ..Moment::default()
            }));
            points.sort_by_key(|p| p.at);
        }
        Ok(json!({ "from": end - seconds, "to": end, "step": step, "points": points }))
    }

    /// 每个 Pod 的 CPU（核）与内存（字节）曲线。旧 Pod 也要，发过版的那段曲线才不会断。
    async fn usage(&self, v: &View, n: &Node, span: Span) -> AppResult<Value> {
        let Node::Workload(ns, name) = n else {
            return Ok(Value::Null);
        };
        if !v.cluster || self.config.metrics_url.is_none() {
            return Ok(Value::Null);
        }
        let (seconds, step) = span.span_and_step();
        let end = v.at / step * step;
        let window = Some((end - seconds.max(3600), end, step));
        // 名字-模板哈希-随机、名字-随机（DaemonSet）、名字-序号（StatefulSet）、名字本身（静态 Pod）；字母表与 k8s 的一致
        let (abc, name) = ("[bcdfghjklmnpqrstvwxz2456789]", name.replace('.', "\\."));
        let pod = quoted(&format!("{name}((-{abc}{{6,10}})?-{abc}{{5}}|-[0-9]+)?"));
        let only = format!(
            "namespace={}, pod=~{pod}, container!=\"\", container!=\"POD\"",
            quoted(ns)
        );
        let rate = step.max(MIN_WINDOW_S);
        let cpu = format!("sum by (pod) (rate(container_cpu_usage_seconds_total{{{only}}}[{rate}s]))");
        let mem = format!("sum by (pod) (container_memory_working_set_bytes{{{only}}})");
        let (cpu, mem) = tokio::try_join!(self.prom(&cpu, window), self.prom(&mem, window)).map_err(unreachable)?;
        let lines = |rows: Vec<Row>| -> Vec<Value> {
            let one = |mut r: Row| json!({ "pod": r.labels.remove("pod"), "points": r.points });
            rows.into_iter().map(one).collect()
        };
        Ok(json!({ "cpu": lines(cpu), "mem": lines(mem) }))
    }
}

#[derive(Deserialize)]
struct NodeReq {
    id: String,
    range: Span,
}

/// 一个点：它自己、与它相连的线、进来的流量（没有进来的就画出去的）、CPU 与内存、每个 Pod。
async fn node(State(a): State<Arc<Argus>>, me: Me, Query(q): Query<NodeReq>) -> AppResult<Data<Value>> {
    let v = a.view(me.owner, q.range).await?;
    let n = Node::parse(&q.id).ok_or(AppError::NotFound)?;
    // 入口网关这样的，进来的多半看不见（没有边车的来客），只看得见出去的：只有 nginx 转来的那点，不足以代表它
    let gate = |e: &&Edge| e.to == q.id && !e.from.starts_with("web:");
    let inward = v.edges.iter().any(|e| gate(&e)) || !v.edges.iter().any(|e| e.from == q.id);
    let (from, to) = if inward { (None, Some(&n)) } else { (Some(&n), None) };
    let (curve, usage) = tokio::try_join!(a.curve(&v, from, to, q.range), a.usage(&v, &n, q.range))?;
    let pods: Vec<Value> = v
        .pods_of(&n)
        .map(|p| {
            json!({
                "name": p.name, "phase": p.phase, "ready": p.ready, "restarts": p.restarts, "since": p.since,
                "node": p.node, "images": p.images, "trouble": p.trouble,
            })
        })
        .collect();
    let edges: Vec<&Edge> = v.edges.iter().filter(|e| e.to == q.id || e.from == q.id).collect();
    let peers: BTreeSet<&str> = edges.iter().flat_map(|e| [&e.from[..], &e.to]).collect();
    let nodes = v.nodes.iter().filter(|n| peers.contains(&n.id()[..]));
    let w = a.world();
    Ok(Data(json!({
        "at": v.at, "node": v.describe(&w, &n), "edges": edges, "peers": nodes.map(|n| v.describe(&w, n)).collect::<Vec<_>>(),
        "inward": inward, "curve": curve, "usage": usage, "pods": pods,
    })))
}

#[derive(Deserialize)]
struct EdgeReq {
    from: String,
    to: String,
    range: Span,
}

async fn edge(State(a): State<Arc<Argus>>, me: Me, Query(q): Query<EdgeReq>) -> AppResult<Data<Value>> {
    let v = a.view(me.owner, q.range).await?;
    let (from, to) = Node::parse(&q.from).zip(Node::parse(&q.to)).ok_or(AppError::NotFound)?;
    let curve = a.curve(&v, Some(&from), Some(&to), q.range).await?;
    let w = a.world();
    Ok(Data(json!({
        "at": v.at, "from": v.describe(&w, &from), "to": v.describe(&w, &to),
        // 这段时间没有流量时是 null，页面仍在
        "edge": v.edges.iter().find(|e| e.from == q.from && e.to == q.to), "curve": curve,
    })))
}
