//! 流量图里 nginx 的那一段：来客 → 站点 → 去向。次数由各台机器上的探针从访问日志汇总后上报，每分钟一格存在自己的库里
//! （Istio 的指标里没有它们）。去向若是集群里的一个服务，就接到那个工作负载上，两段流量于是连成一条。

use std::collections::{BTreeMap, BTreeSet};

use argus_core::mesh::{Edge, Moment, Node};
use argus_core::nginx::Hits;
use serde::Deserialize;
use sqlx::Row;

use crate::Argus;
use crate::traffic::Pod;

/// 库里的一格是一分钟。
const CELL_S: i64 = 60;

/// 判断一个去向是谁要知道的事。
#[derive(Default)]
pub(crate) struct Places {
    /// 服务器编号 → 它在集群里的节点名；不是节点就是空的。
    servers: BTreeMap<i64, Option<String>>,
    services: Vec<Service>,
}

/// k8s 的服务，只写出用得到的字段。
#[derive(Deserialize)]
pub(crate) struct ServiceList {
    items: Vec<Service>,
}
#[derive(Deserialize)]
struct Service {
    metadata: Meta,
    spec: Spec,
}
#[derive(Deserialize)]
struct Meta {
    name: String,
    namespace: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Spec {
    #[serde(default, rename = "clusterIP")]
    cluster_ip: String,
    #[serde(default)]
    ports: Vec<Port>,
    #[serde(default)]
    selector: BTreeMap<String, String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Port {
    port: u16,
    #[serde(default)]
    node_port: u16,
}

/// 一组汇总：哪台机器的哪个站点、交给谁、答了什么；次数与字节。
struct Tally {
    at: i64,
    server: i64,
    site: String,
    target: String,
    code: String,
    hits: f64,
    bytes: f64,
}

impl Tally {
    fn failed(&self) -> bool {
        self.code.starts_with('5')
    }
    fn refused(&self) -> bool {
        self.code.starts_with('4')
    }
}

impl Places {
    /// 集群的这个节点是面板里的哪台机器。
    pub(crate) fn at_node(&self, node: &str) -> Option<i64> {
        let mut all = self.servers.iter();
        all.find(|(_, n)| n.as_deref() == Some(node)).map(|(id, _)| *id)
    }

    /// 去向是谁。集群的节点上，转给集群 IP 或 NodePort 的，就是那个服务背后的工作负载。
    fn who(&self, server: i64, target: &str, pods: &[Pod]) -> Option<Node> {
        let (host, port) = target.rsplit_once(':')?;
        let port: u16 = port.parse().ok()?;
        if self.servers.get(&server).is_some_and(Option::is_some) {
            let mine = |s: &&Service| {
                let ip = s.spec.cluster_ip == host;
                s.spec
                    .ports
                    .iter()
                    .any(|p| (ip && p.port == port) || p.node_port == port)
            };
            if let Some(s) = self.services.iter().find(mine) {
                let (ns, want) = (&s.metadata.namespace, &s.spec.selector);
                let behind = pods.iter().find(|p| {
                    p.live && p.ns == *ns && !want.is_empty() && want.iter().all(|(k, v)| p.labels.get(k) == Some(v))
                });
                return Some(match behind {
                    Some(p) => Node::Workload(ns.clone(), p.workload.clone()),
                    None => Node::Service(ns.clone(), s.metadata.name.clone()),
                });
            }
        }
        let here = host == "localhost" || host.starts_with("127.") || host == "[::1]";
        Some(if here {
            Node::Port(server, target.to_owned())
        } else {
            Node::Outside(target.to_owned())
        })
    }

    /// 一组汇总是哪几条线：来客到站点，再到去向（nginx 自己答的没有后一条）。
    fn hops(&self, t: &Tally, pods: &[Pod]) -> Vec<(Node, Node)> {
        let site = Node::Site(t.server, t.site.clone());
        let mut out = vec![(Node::Visitors, site.clone())];
        out.extend(self.who(t.server, &t.target, pods).map(|to| (site, to)));
        out
    }
}

impl Argus {
    pub(crate) fn places(&self, owner: i64, services: Option<ServiceList>, pods: &[Pod]) -> Places {
        let nodes: BTreeSet<&str> = pods.iter().map(|p| &p.node[..]).filter(|n| !n.is_empty()).collect();
        let w = self.world();
        let servers = w.servers.values().filter(|s| s.owner == owner).map(|s| {
            let node = s.host.as_ref().map(|h| h.name.clone());
            (s.id, node.filter(|n| nodes.contains(&n[..])))
        });
        Places {
            servers: servers.collect(),
            services: services.map(|l| l.items).unwrap_or_default(),
        }
    }

    /// 存下探针报来的汇总。它报的字不可全信：写不进网址的名字不要。
    pub(crate) async fn record_web(&self, server: i64, web: Vec<Hits>, t: i64) -> sqlx::Result<()> {
        // 同一格先合并，一条语句里同一行不能改两次
        let mut cells: BTreeMap<(String, String, i32), (i64, i64)> = BTreeMap::new();
        for h in web.into_iter().take(5000) {
            let fine = |n: Node| Node::parse(&n.id()).is_some();
            if !fine(Node::Site(0, h.site.clone())) || !(100..1000).contains(&h.code) {
                continue;
            }
            let target = Some(h.target).filter(|t| fine(Node::Port(0, t.clone())));
            let cell = cells
                .entry((h.site, target.unwrap_or_default(), h.code.into()))
                .or_default();
            let add = |a: i64, b: u64| a.saturating_add(b.min(1 << 50) as i64);
            *cell = (add(cell.0, h.n), add(cell.1, h.bytes));
        }
        if cells.is_empty() {
            return Ok(());
        }
        let (keys, sums): (Vec<_>, Vec<_>) = cells.into_iter().unzip();
        sqlx::query(
            "INSERT INTO argus.web AS w (server_id, at, site, target, code, hits, bytes)
             SELECT s.id, to_timestamp($2), x.site, x.target, x.code, x.hits, x.bytes
             FROM unnest($3::text[], $4::text[], $5::int[], $6::bigint[], $7::bigint[]) AS x (site, target, code, hits, bytes)
             JOIN argus.server s ON s.id = $1
             ON CONFLICT (server_id, at, site, target, code) DO UPDATE
               SET hits = w.hits + excluded.hits, bytes = w.bytes + excluded.bytes",
        )
        .bind(server)
        .bind((t.div_euclid(CELL_S) * CELL_S) as f64)
        .bind(keys.iter().map(|k| &k.0[..]).collect::<Vec<_>>())
        .bind(keys.iter().map(|k| &k.1[..]).collect::<Vec<_>>())
        .bind(keys.iter().map(|k| k.2).collect::<Vec<_>>())
        .bind(sums.iter().map(|s| s.0).collect::<Vec<_>>())
        .bind(sums.iter().map(|s| s.1).collect::<Vec<_>>())
        .execute(&self.db)
        .await?;
        Ok(())
    }

    /// `from` 到 `to` 之间的汇总，每 `step` 秒一组。
    async fn tallies(&self, owner: i64, from: i64, to: i64, step: i64) -> sqlx::Result<Vec<Tally>> {
        let rows = sqlx::query(
            "SELECT floor(extract(epoch FROM at) / $3)::bigint * $3 AS t, server_id, site, target, code,
                    sum(hits)::float8 AS hits, sum(bytes)::float8 AS bytes
             FROM argus.web JOIN argus.server s ON s.id = server_id
             WHERE s.owner_id = $4 AND at >= to_timestamp($1) AND at < to_timestamp($2)
             GROUP BY t, server_id, site, target, code",
        )
        .bind(from as f64)
        .bind(to as f64)
        .bind(step)
        .bind(owner)
        .fetch_all(&self.db)
        .await?;
        rows.iter()
            .map(|r| {
                Ok(Tally {
                    at: r.try_get("t")?,
                    server: r.try_get("server_id")?,
                    site: r.try_get("site")?,
                    target: r.try_get("target")?,
                    code: r.try_get::<i32, _>("code")?.to_string(),
                    hits: r.try_get("hits")?,
                    bytes: r.try_get("bytes")?,
                })
            })
            .collect()
    }

    /// 最近 `seconds` 秒的平均，画成图上的线。
    pub(crate) async fn web_edges(
        &self,
        owner: i64,
        places: &Places,
        pods: &[Pod],
        now: i64,
        seconds: i64,
    ) -> sqlx::Result<(BTreeSet<Node>, Vec<Edge>)> {
        let mut edges: BTreeMap<(Node, Node), Edge> = BTreeMap::new();
        // 分组用不着时间：一格盖住整段
        for t in self.tallies(owner, now - seconds, now + 1, 1 << 40).await? {
            for pair in places.hops(&t, pods) {
                let e = edges.entry(pair).or_default();
                let rps = t.hits / seconds as f64;
                e.rps += rps;
                e.bytes += t.bytes / seconds as f64;
                *e.codes.entry(t.code.clone()).or_default() += rps;
                e.failed += if t.failed() { rps } else { 0.0 };
                e.refused += if t.refused() { rps } else { 0.0 };
                e.protocols.insert("http".into());
            }
        }
        let nodes = edges.keys().flat_map(|(a, b)| [a.clone(), b.clone()]).collect();
        let named = edges.into_iter().map(|((a, b), e)| Edge {
            from: a.id(),
            to: b.id(),
            ..e
        });
        Ok((nodes, named.collect()))
    }

    /// 选中的线随时间的变化，时刻与 Istio 那条曲线的对齐：每一点说的都是它之前那一格。
    pub(crate) async fn web_series(
        &self,
        owner: i64,
        places: &Places,
        pods: &[Pod],
        (start, end, step): (i64, i64, i64),
        keep: impl Fn(&Node, &Node) -> bool,
    ) -> sqlx::Result<Vec<Moment>> {
        let cell = step.max(CELL_S);
        let mut cells: BTreeMap<i64, Moment> = BTreeMap::new();
        for t in self.tallies(owner, start - 2 * cell, end, cell).await? {
            for (a, b) in places.hops(&t, pods) {
                if keep(&a, &b) {
                    let (m, rps) = (cells.entry(t.at).or_default(), t.hits / cell as f64);
                    m.bytes += t.bytes / cell as f64;
                    match (t.failed(), t.refused()) {
                        (true, _) => m.failed += rps,
                        (_, true) => m.refused += rps,
                        _ => m.ok += rps,
                    }
                }
            }
        }
        let grid = (0..=(end - start) / step).map(|i| start + i * step);
        Ok(grid
            .filter_map(|at| {
                let m = cells.get(&((at.div_euclid(cell) - 1) * cell))?;
                Some(Moment { at, ..m.clone() })
            })
            .collect())
    }
}
