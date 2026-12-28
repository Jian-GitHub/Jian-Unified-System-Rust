//! 流量图：把 Istio 边车报的指标拼成“谁在找谁、多快、错了多少”。与 Kiali 同一份数据、同一套口径。
//!
//! 同一个请求会被报两遍：发起方的边车一遍（`reporter="source"`），接收方的边车一遍（`"destination"`）。
//! 一条连线只信一边，否则流量翻倍。优先信发起方：连不上对方时，只有它知道。

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::Serialize;

/// 一条聚合后的序列：标签与若干个点（此刻的图只有一个点，曲线有很多个）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Row {
    pub labels: BTreeMap<String, String>,
    pub points: Vec<(i64, f64)>,
}

impl Row {
    fn get(&self, k: &str) -> &str {
        self.labels.get(k).map_or("", String::as_str)
    }

    /// Istio 用 `unknown` 表示不知道。
    fn known(&self, k: &str) -> Option<&str> {
        Some(self.get(k)).filter(|v| !v.is_empty() && *v != "unknown")
    }

    fn total(&self) -> f64 {
        self.points.iter().map(|p| p.1).sum()
    }
}

/// 图上的一个点。`id` 用在网址里。
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Node {
    /// 网格里的工作负载：命名空间、名字。
    Workload(String, String),
    /// 只知道服务名、不知道背后是谁：没有边车的工作负载，或一次都没连通过。
    Service(String, String),
    /// 集群外面的主机，或没有登记的去处（`PassthroughCluster`）。
    Outside(String),
    /// 没有边车的来客。
    Unknown,
    /// 某台机器（面板里的编号）上 nginx 的一个站点。
    Site(i64, String),
    /// 某台机器本机的一个端口：nginx 把请求转给了它，但说不出那是谁。
    Port(i64, String),
    /// nginx 前面的来客。
    Visitors,
    /// Cloudflare 上的一个域名：请求不经过 nginx 与网格，只有它说得出来处，所以只在“从哪里来”里出现。
    Domain(String),
}

impl Node {
    pub fn id(&self) -> String {
        match self {
            Self::Workload(ns, n) => format!("{ns}/{n}"),
            Self::Service(ns, n) => format!("svc:{ns}/{n}"),
            Self::Outside(h) => format!("out:{h}"),
            Self::Unknown => "unknown".into(),
            Self::Site(at, n) => format!("web:{at}/{n}"),
            Self::Port(at, n) => format!("port:{at}/{n}"),
            Self::Visitors => "visitors".into(),
            Self::Domain(h) => format!("cf:{h}"),
        }
    }

    /// `id` 的反面。换个时段，一个点可能没有流量、不在图上了，它的页面仍要打得开。字符集收紧，它会写进查询里。
    pub fn parse(id: &str) -> Option<Self> {
        let name = |s: &str| {
            let fine = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'*' | b':');
            (!s.is_empty() && s.len() <= 253 && s.bytes().all(fine)).then(|| s.to_owned())
        };
        let pair = |s: &str| s.split_once('/').and_then(|(ns, n)| Some((name(ns)?, name(n)?)));
        if id == "unknown" {
            return Some(Self::Unknown);
        }
        if id == "visitors" {
            return Some(Self::Visitors);
        }
        let local = |s: &str| pair(s).and_then(|(at, n)| Some((at.parse().ok()?, n)));
        if let Some(s) = id.strip_prefix("web:") {
            return local(s).map(|(at, n)| Self::Site(at, n));
        }
        if let Some(s) = id.strip_prefix("port:") {
            return local(s).map(|(at, n)| Self::Port(at, n));
        }
        if let Some(h) = id.strip_prefix("cf:") {
            return name(h).map(Self::Domain);
        }
        if let Some(h) = id.strip_prefix("out:") {
            return name(h).map(Self::Outside);
        }
        match id.strip_prefix("svc:") {
            Some(s) => pair(s).map(|(ns, n)| Self::Service(ns, n)),
            None => pair(id).map(|(ns, n)| Self::Workload(ns, n)),
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Workload(..) => "workload",
            Self::Service(..) => "service",
            Self::Outside(_) => "outside",
            Self::Unknown => "unknown",
            Self::Site(..) => "site",
            Self::Port(..) => "port",
            Self::Visitors => "visitors",
            Self::Domain(_) => "domain",
        }
    }

    pub fn place(&self) -> (&str, &str) {
        match self {
            Self::Workload(ns, n) | Self::Service(ns, n) => (ns, n),
            Self::Outside(h) | Self::Site(_, h) | Self::Port(_, h) | Self::Domain(h) => ("", h),
            Self::Unknown | Self::Visitors => ("", ""),
        }
    }
}

/// (命名空间, 服务) → 它背后的工作负载。一次请求失败得早，指标里就只有服务名；有了这张表仍能归到同一个点上。
pub type Aliases = HashMap<(String, String), Node>;

pub fn aliases(rows: &[Row]) -> Aliases {
    let mut best: HashMap<(String, String), (f64, Node)> = HashMap::new();
    for r in rows {
        let (Some(w), Some(service)) = (r.known("destination_workload"), r.known("destination_service_name")) else {
            continue;
        };
        let ns = r.get("destination_workload_namespace");
        let key = (r.get("destination_service_namespace").to_owned(), service.to_owned());
        let slot = best.entry(key).or_insert((f64::MIN, Node::Unknown));
        if r.total() > slot.0 {
            *slot = (r.total(), Node::Workload(ns.into(), w.into()));
        }
    }
    best.into_iter().map(|(k, (_, n))| (k, n)).collect()
}

fn ends(r: &Row, known: &Aliases) -> (Node, Node) {
    let from = r.known("source_workload").map_or(Node::Unknown, |w| {
        Node::Workload(r.get("source_workload_namespace").into(), w.into())
    });
    let to = match (r.known("destination_workload"), r.known("destination_service_name")) {
        (Some(w), _) => Node::Workload(r.get("destination_workload_namespace").into(), w.into()),
        // 命名空间有时只写在全名里：rabbitmq.messaging.svc.cluster.local
        (None, Some(s)) => match r.known("destination_service_namespace").or_else(|| {
            let mut parts = r.get("destination_service").split('.').skip(1);
            parts.next().filter(|_| parts.next() == Some("svc"))
        }) {
            Some(ns) if !s.contains('.') => {
                let key = (ns.to_owned(), s.to_owned());
                known.get(&key).cloned().unwrap_or(Node::Service(key.0, key.1))
            }
            _ => Node::Outside(s.into()),
        },
        (None, None) => Node::Unknown,
    };
    (from, to)
}

type Pair = (Node, Node);

/// 每条连线只留一边报的序列。
fn one_side<'a>(rows: &'a [Row], known: &Aliases) -> Vec<(Pair, &'a Row)> {
    let placed: Vec<(Pair, &Row)> = rows.iter().map(|r| (ends(r, known), r)).collect();
    let told: BTreeSet<Pair> = placed
        .iter()
        .filter(|(_, r)| r.get("reporter") == "source")
        .map(|(p, _)| p.clone())
        .collect();
    placed
        .into_iter()
        .filter(|(p, r)| (r.get("reporter") == "source") == told.contains(p))
        .collect()
}

/// 响应码分三类。`0` 是对方没有答话，和 5xx 一样算错；4xx 多半是来客的问题，单独记，不算这项服务坏了。
fn class(code: &str) -> usize {
    match code.as_bytes().first() {
        Some(b'4') => 1,
        Some(b'5' | b'0') => 2,
        _ => 0,
    }
}

/// 桶里数出来的分位数，与 PromQL 的 `histogram_quantile` 同法：桶内按直线估。
fn quantile(buckets: &BTreeMap<u64, f64>, q: f64) -> Option<f64> {
    let bound = |bits: &u64| f64::from_bits(*bits);
    let total = *buckets.values().next_back()?;
    if total.is_nan() || total <= 0.0 {
        return None;
    }
    let want = q * total;
    let (mut low, mut below) = (0.0, 0.0);
    for (le, n) in buckets {
        let (le, n) = (bound(le), n.max(below));
        if n >= want {
            // 落在最后那个没有上界的桶里：只知道不小于前一个界
            return Some(if le.is_infinite() || n <= below {
                low
            } else {
                low + (le - low) * (want - below) / (n - below)
            });
        }
        (low, below) = (le, n);
    }
    Some(low)
}

/// 桶的上界；位模式的大小顺序与正数一致，可以当有序的键。
fn le(r: &Row) -> Option<u64> {
    let v: f64 = if r.get("le") == "+Inf" {
        f64::INFINITY
    } else {
        r.get("le").parse().ok()?
    };
    (v >= 0.0).then(|| v.to_bits())
}

/// 从指标取来的原料。HTTP 与 gRPC 的请求数、耗时的桶、往返的字节（HTTP 的正文与 TCP 的收发都在里面）。
#[derive(Default)]
pub struct Raw {
    pub requests: Vec<Row>,
    pub buckets: Vec<Row>,
    pub bytes: Vec<Row>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
    /// `http`、`grpc`、`tcp`。
    pub protocols: BTreeSet<String>,
    /// 每秒请求数；纯 TCP 的连线是 0。
    pub rps: f64,
    pub codes: BTreeMap<String, f64>,
    /// 每秒 4xx 与每秒出错（5xx 与没有答话）。
    pub refused: f64,
    pub failed: f64,
    pub p50: Option<f64>,
    pub p95: Option<f64>,
    pub p99: Option<f64>,
    /// 每秒字节，两个方向相加。
    pub bytes: f64,
    /// 是否全程双向 TLS；只有接收方的边车知道，它没有报就是 null。
    pub secure: Option<bool>,
}

/// 一段时间里的平均，画成图。没有流量的连线不出现。
pub fn graph(raw: &Raw, known: &Aliases) -> (BTreeSet<Node>, Vec<Edge>) {
    let mut edges: BTreeMap<Pair, Edge> = BTreeMap::new();
    for (pair, r) in one_side(&raw.requests, known) {
        let n = r.total();
        if n.is_nan() || n <= 0.0 {
            continue;
        }
        let e = edges.entry(pair).or_default();
        let code = Some(r.get("response_code")).filter(|c| !c.is_empty()).unwrap_or("0");
        e.rps += n;
        *e.codes.entry(code.to_owned()).or_default() += n;
        match class(code) {
            1 => e.refused += n,
            2 => e.failed += n,
            _ => {}
        }
        let protocol = Some(r.get("request_protocol"))
            .filter(|p| !p.is_empty())
            .unwrap_or("http");
        e.protocols.insert(protocol.to_owned());
    }
    for (pair, r) in one_side(&raw.bytes, known) {
        let n = r.total();
        if n.is_nan() || n <= 0.0 {
            continue;
        }
        let e = edges.entry(pair).or_default();
        e.bytes += n;
        if r.get("wire") == "tcp" {
            e.protocols.insert("tcp".into());
        }
    }
    let mut hist: BTreeMap<Pair, BTreeMap<u64, f64>> = BTreeMap::new();
    for (pair, r) in one_side(&raw.buckets, known) {
        if let Some(le) = le(r) {
            *hist.entry(pair).or_default().entry(le).or_default() += r.total();
        }
    }
    for (pair, h) in &hist {
        if let Some(e) = edges.get_mut(pair) {
            (e.p50, e.p95, e.p99) = (quantile(h, 0.5), quantile(h, 0.95), quantile(h, 0.99));
        }
    }
    for r in raw.requests.iter().chain(&raw.bytes) {
        if r.get("reporter") != "destination" || r.total() <= 0.0 {
            continue;
        }
        if let Some(e) = edges.get_mut(&ends(r, known)) {
            let mtls = r.get("connection_security_policy") == "mutual_tls";
            e.secure = Some(e.secure.unwrap_or(true) && mtls);
        }
    }
    let nodes = edges.keys().flat_map(|(a, b)| [a.clone(), b.clone()]).collect();
    let edges = edges
        .into_iter()
        .map(|((a, b), e)| Edge {
            from: a.id(),
            to: b.id(),
            ..e
        })
        .collect();
    (nodes, edges)
}

/// 曲线上的一刻。
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Moment {
    pub at: i64,
    pub ok: f64,
    pub refused: f64,
    pub failed: f64,
    pub p50: Option<f64>,
    pub p95: Option<f64>,
    pub p99: Option<f64>,
    pub bytes: f64,
}

/// 选中的连线合起来随时间怎么变。分位数从合并后的桶里算，不能拿各条连线的分位数去平均。
pub fn series(raw: &Raw, known: &Aliases, keep: impl Fn(&Node, &Node) -> bool) -> Vec<Moment> {
    let mut out: BTreeMap<i64, Moment> = BTreeMap::new();
    let mut hist: BTreeMap<i64, BTreeMap<u64, f64>> = BTreeMap::new();
    let mut each = |rows: &[Row], f: &mut dyn FnMut(&mut Moment, &Row, f64)| {
        for ((a, b), r) in one_side(rows, known) {
            if keep(&a, &b) {
                for &(at, v) in r.points.iter().filter(|p| p.1.is_finite()) {
                    f(out.entry(at).or_default(), r, v);
                }
            }
        }
    };
    each(&raw.requests, &mut |m, r, v| match class(r.get("response_code")) {
        0 => m.ok += v,
        1 => m.refused += v,
        _ => m.failed += v,
    });
    each(&raw.bytes, &mut |m, _, v| m.bytes += v);
    for ((a, b), r) in one_side(&raw.buckets, known) {
        if let Some(le) = le(r).filter(|_| keep(&a, &b)) {
            for &(at, v) in r.points.iter().filter(|p| p.1.is_finite()) {
                *hist.entry(at).or_default().entry(le).or_default() += v;
            }
        }
    }
    out.into_iter()
        .map(|(at, m)| {
            let h = hist.get(&at);
            let q = |q| h.and_then(|h| quantile(h, q));
            Moment {
                at,
                p50: q(0.5),
                p95: q(0.95),
                p99: q(0.99),
                ..m
            }
        })
        .collect()
}

/// 点的好坏：出错的请求过一成是坏了，过百分之一是有异样。副本一个都没有就绪也是坏了，缺几个是有异样。
pub fn verdict(rps: f64, failed: f64, replicas: Option<(usize, usize)>) -> &'static str {
    let share = if rps > 0.0 { failed / rps } else { 0.0 };
    match replicas {
        Some((0, 1..)) => "down",
        _ if share >= 0.1 => "down",
        Some((ready, all)) if ready < all => "partial",
        _ if share >= 0.01 => "partial",
        _ => "up",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(labels: &str, v: f64) -> Row {
        let short = |k: &str| match k {
            "by" => "reporter".into(),
            "src" => "source_workload".into(),
            "srcns" => "source_workload_namespace".into(),
            "dst" => "destination_workload".into(),
            "dstns" => "destination_workload_namespace".into(),
            "svc" => "destination_service_name".into(),
            "svcns" => "destination_service_namespace".into(),
            "code" => "response_code".into(),
            "tls" => "connection_security_policy".into(),
            k => k.to_owned(),
        };
        Row {
            labels: labels
                .split_whitespace()
                .map(|p| p.split_once('=').unwrap())
                .map(|(k, v)| (short(k), v.to_owned()))
                .collect(),
            points: vec![(100, v)],
        }
    }
    const A_TO_B: &str = "src=a srcns=jus dst=b dstns=jus svc=b-api svcns=jus";

    #[test]
    fn a_request_reported_twice_counts_once() {
        let raw = Raw {
            requests: vec![
                row(&format!("by=source {A_TO_B} code=200 tls=unknown"), 9.0),
                row(&format!("by=destination {A_TO_B} code=200 tls=mutual_tls"), 9.0),
            ],
            ..Raw::default()
        };
        let (nodes, edges) = graph(&raw, &aliases(&raw.requests));
        assert_eq!(nodes.len(), 2);
        assert_eq!((edges[0].rps, edges[0].secure), (9.0, Some(true)));
    }

    /// 连不上对方：只有发起方报，而且不知道对方是哪个工作负载，只知道服务名。它仍是同一条连线上的错误。
    #[test]
    fn a_failed_connection_lands_on_the_same_edge() {
        let raw = Raw {
            requests: vec![
                row(&format!("by=source {A_TO_B} code=200"), 9.0),
                row(
                    "by=source src=a srcns=jus dst=unknown dstns=unknown svc=b-api svcns=jus code=503",
                    1.0,
                ),
            ],
            ..Raw::default()
        };
        let known = aliases(&raw.requests);
        let (nodes, edges) = graph(&raw, &known);
        assert_eq!((nodes.len(), edges.len()), (2, 1));
        assert_eq!((edges[0].rps, edges[0].failed), (10.0, 1.0));
        assert_eq!(verdict(10.0, 1.0, None), "down");
        let m = series(&raw, &known, |_, b| b.id() == "jus/b");
        assert_eq!((m.len(), m[0].ok, m[0].failed), (1, 9.0, 1.0));
    }

    #[test]
    fn strangers_and_the_outside_have_their_own_nodes() {
        let raw = Raw {
            requests: vec![
                row(
                    "by=destination src=unknown dst=b dstns=jus svc=b svcns=jus code=200",
                    1.0,
                ),
                row(
                    "by=source src=b srcns=jus dst=unknown svc=api.github.com svcns=unknown code=200",
                    1.0,
                ),
                row(
                    "by=source src=b srcns=jus dst=unknown svc=PassthroughCluster svcns=unknown code=200",
                    1.0,
                ),
                row("by=source src=b srcns=jus dst=unknown svc=nats svcns=jus code=200", 1.0),
                row(
                    "by=source src=b srcns=jus dst=unknown svc=mq destination_service=mq.msg.svc.cluster.local code=200",
                    1.0,
                ),
                row(
                    "by=source src=b srcns=jus dst=b dstns=jus svc=b svcns=jus code=200",
                    0.0,
                ),
            ],
            ..Raw::default()
        };
        let (nodes, edges) = graph(&raw, &aliases(&raw.requests));
        let ids: Vec<String> = nodes.iter().map(Node::id).collect();
        assert_eq!(
            ids,
            [
                "jus/b",
                "svc:jus/nats",
                "svc:msg/mq",
                "out:PassthroughCluster",
                "out:api.github.com",
                "unknown"
            ]
        );
        assert!(nodes.iter().all(|n| Node::parse(&n.id()).as_ref() == Some(n)));
        for bad in ["", "jus", "jus/", "jus/a\"b", "out:", "svc:x", "a/b/c"] {
            assert_eq!(Node::parse(bad), None, "{bad}");
        }
        assert_eq!(edges.len(), 5, "没有流量的连线不画");
    }

    #[test]
    fn quantiles_interpolate_and_stop_at_the_last_known_bound() {
        let h = |v: &[(f64, f64)]| v.iter().map(|(le, n)| (le.to_bits(), *n)).collect::<BTreeMap<_, _>>();
        let b = h(&[(10.0, 50.0), (20.0, 90.0), (f64::INFINITY, 100.0)]);
        assert_eq!(quantile(&b, 0.5), Some(10.0));
        assert_eq!(quantile(&b, 0.7), Some(15.0));
        assert_eq!(quantile(&b, 0.99), Some(20.0));
        assert_eq!(quantile(&h(&[(10.0, 0.0), (f64::INFINITY, 0.0)]), 0.5), None);
        assert_eq!(quantile(&BTreeMap::new(), 0.5), None);
    }

    #[test]
    fn tcp_edges_have_bytes_but_no_requests() {
        let raw = Raw {
            bytes: vec![row(&format!("by=source {A_TO_B} wire=tcp"), 2048.0)],
            ..Raw::default()
        };
        let (_, edges) = graph(&raw, &Aliases::new());
        assert_eq!((edges[0].rps, edges[0].bytes, edges[0].p95), (0.0, 2048.0, None));
        assert!(edges[0].protocols.contains("tcp"));
    }

    #[test]
    fn health_follows_errors_and_replicas() {
        assert_eq!(verdict(100.0, 0.0, Some((1, 1))), "up");
        assert_eq!(verdict(100.0, 2.0, None), "partial");
        assert_eq!(verdict(100.0, 0.0, Some((1, 2))), "partial");
        assert_eq!(verdict(0.0, 0.0, Some((0, 1))), "down");
        assert_eq!(verdict(0.0, 0.0, Some((0, 0))), "up", "有意缩到零的不算坏");
    }
}
