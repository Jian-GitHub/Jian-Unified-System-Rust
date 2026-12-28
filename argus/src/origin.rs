//! 请求从哪里来。三个来处：各台机器的 nginx（探针报来网段与次数，查出城市后存库），集群的入口网关
//! （访问日志在 VictoriaLogs 里，用时现查，只给集群的主人），和 Cloudflare 的统计（`cloudflare.rs`，定时取来存库）。访客的地址只在内存里停留到查完为止，不存、不写日志、不给界面。

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use argus_core::mesh::Node;
use argus_core::nginx::{Callers, cloudflare, inside};
use axum::Router;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::routing::get;
use hermes::http::{AppResult, Data, activity};
use maxminddb::geoip2::City;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;

use crate::session::Me;
use crate::traffic::{GraphReq, Span, View};
use crate::{Argus, now};

/// 库里的一格是五分钟。
const CELL_S: i64 = 300;
const FRESH: Duration = Duration::from_secs(30);
/// 说不出城市的三种情形，见迁移里的说明。
const NOWHERE: i64 = 0;
const INSIDE: i64 = -1;
const RELAYED: i64 = -2;
/// 只知道国家的，编号从这里往上排。
const LANDS: i64 = 2_000_000_000;
/// 一次最多从日志库取这么多个（服务, 地址）；多的那些是零头。
const MOST: usize = 5000;

pub fn routes() -> Router<Arc<Argus>> {
    Router::new().route(
        "/api/v1/traffic/origins",
        activity("argus.traffic.origins", get(origins)),
    )
}

/// 地球上的一个地方。
#[derive(Clone)]
pub(crate) struct Spot {
    id: i64,
    country: String,
    names: Value,
    lat: f64,
    lon: f64,
}

/// (谁, 哪里) → (次数, 其中没答好的)
type Tally<K> = BTreeMap<(K, i64), (i64, i64)>;
/// 入口网关那一份：按集群里的服务（命名空间, 名字）。
type Entry = Arc<(Tally<(String, String)>, HashMap<i64, Spot>)>;

pub(crate) struct Atlas {
    geo: Option<maxminddb::Reader<Vec<u8>>>,
    entries: Mutex<HashMap<Span, (Instant, Entry)>>,
    turn: tokio::sync::Mutex<()>,
}

impl Atlas {
    pub(crate) fn open(path: Option<&str>) -> anyhow::Result<Self> {
        Ok(Self {
            geo: path.map(maxminddb::Reader::open_readfile).transpose()?,
            entries: Mutex::default(),
            turn: tokio::sync::Mutex::new(()),
        })
    }

    fn spot(&self, ip: IpAddr) -> Option<Spot> {
        let c: City = self.geo.as_ref()?.lookup(ip).ok()??;
        let at = c.location.as_ref()?;
        let (lat, lon) = (at.latitude?, at.longitude?);
        let land = c.country?;
        let city = c.city.and_then(|c| Some((c.geoname_id?, c.names?)));
        let names = city.as_ref().map(|(_, n)| {
            let say = |k: &str| n.get(k).copied();
            json!({ "en": say("en"), "zh": say("zh-CN"), "ja": say("ja") })
        });
        Some(Spot {
            id: city.map_or(land.geoname_id?, |(id, _)| id).into(),
            country: land.iso_code?.to_owned(),
            names: names.unwrap_or(json!({})),
            lat,
            lon,
        })
    }

    /// 查出是哪里，把那个地方记进 `seen`。
    fn place(&self, ip: IpAddr, seen: &mut HashMap<i64, Spot>) -> i64 {
        match ip {
            _ if inside(ip) => INSIDE,
            _ if cloudflare(ip) => RELAYED,
            _ => self.spot(ip).map_or(NOWHERE, |s| {
                let id = s.id;
                seen.entry(id).or_insert(s);
                id
            }),
        }
    }

    /// 查不出城市时，画在它说的那个国家（编号由国家码算出，不与 GeoNames 的撞）。
    pub(crate) fn place_or_land(&self, ip: IpAddr, land: &str, seen: &mut HashMap<i64, Spot>) -> i64 {
        let id = self.place(ip, seen);
        let (NOWHERE, &[a @ b'A'..=b'Z', b @ b'A'..=b'Z']) = (id, land.as_bytes()) else {
            return id;
        };
        let Some((lat, lon)) = capital(land) else { return id };
        let id = LANDS + i64::from(a) * 256 + i64::from(b);
        seen.entry(id).or_insert_with(|| Spot {
            id,
            country: land.to_owned(),
            names: json!({}),
            lat,
            lon,
        });
        id
    }

    /// 经 Cloudflare 来的这个请求，来客在哪个国家的哪里。
    pub(crate) fn visitor(&self, headers: &HeaderMap) -> Option<Home> {
        let ip = headers.get("cf-connecting-ip")?.to_str().ok()?.parse().ok()?;
        self.spot(ip).map(|s| (s.country, (s.lat, s.lon)))
    }
}

/// 一台服务器的地址查出来的地方：国家码，（纬度，经度）。
pub(crate) type Home = (String, (f64, f64));

/// 服务器画在地球上的哪里。国家码说了算，它可以由人改；地址查出来的只在国家对得上时才用，因为它更细：
/// 机房的地址常被地理库算到公司注册的国家去。对不上就画在那个国家的首都。
pub(crate) fn home(region: &str, found: Option<&Home>) -> Option<(f64, f64)> {
    match found {
        Some((land, at)) if region.is_empty() || region == land => Some(*at),
        _ => capital(region).or(found.map(|f| f.1)),
    }
}

fn capital(region: &str) -> Option<(f64, f64)> {
    let mut at = include_str!("../data/capitals.txt")
        .lines()
        .find_map(|l| l.strip_prefix(region)?.strip_prefix(' '))?
        .split(' ')
        .map(|n| n.parse().ok());
    Some((at.next()??, at.next()??))
}

/// 入口网关：所在的命名空间与名字。
const GATEWAY: [&str; 2] = ["istio-system", "istio-ingressgateway"];

/// 日志库答的一行；数也是写成字符串的。
#[derive(Deserialize)]
struct Line {
    #[serde(default)]
    upstream: String,
    client_ip: String,
    n: String,
    bad: String,
}

/// `outbound|8080||shop.jus.svc.cluster.local;` → (`jus`, `shop`)；末尾的分号是 Istio 加的，新旧版本不一样。
fn upstream(cluster: &str) -> Option<(String, String)> {
    let host = cluster
        .trim_end_matches(';')
        .rsplit('|')
        .next()?
        .strip_suffix(".svc.cluster.local")?;
    let (name, ns) = host.split_once('.')?;
    Some((ns.to_owned(), name.to_owned()))
}

impl Spot {
    /// 从连着 `argus.place` 查出的一行里读；说不出地方的没有。
    fn read(id: i64, r: &sqlx::postgres::PgRow) -> sqlx::Result<Option<Self>> {
        let Some(country) = r.try_get("country")? else {
            return Ok(None);
        };
        Ok(Some(Self {
            id,
            country,
            names: r.try_get("names")?,
            lat: r.try_get::<f32, _>("lat")?.into(),
            lon: r.try_get::<f32, _>("lon")?.into(),
        }))
    }
}

/// Cloudflare 说的那一份。
#[derive(Default)]
struct Told {
    hits: Vec<(Node, i64, (i64, i64))>,
    spots: HashMap<i64, Spot>,
    /// 这些 nginx 站点由它来说。
    sites: HashSet<Node>,
    /// 接上了没有、取到哪里、有什么毛病。
    link: Value,
}

impl Argus {
    /// 这个域名由入口网关来说：它记得一次不落。
    pub(crate) fn gate_tells(&self, v: &View, host: &str) -> bool {
        v.cluster && self.config.logs_url.is_some() && v.gated(host)
    }

    async fn domains(&self, owner: i64, from: i64, v: &View) -> AppResult<Told> {
        let Some(link) = crate::cloudflare::link(self, owner).await? else {
            return Ok(Told::default());
        };
        let sites = crate::cloudflare::sites(self, owner).await?;
        let rows = sqlx::query(
            "SELECT d.host, d.place, sum(d.hits)::bigint AS hits, sum(d.bad)::bigint AS bad, p.country, p.names, p.lat, p.lon
             FROM argus.domain d LEFT JOIN argus.place p ON p.id = d.place
             WHERE d.owner_id = $1 AND d.at > to_timestamp($2)
             GROUP BY d.host, d.place, p.id",
        )
        .bind(owner)
        .bind((from - CELL_S) as f64)
        .fetch_all(&self.db)
        .await?;
        let mut told = Told {
            link: json!({ "problem": link.problem, "synced": link.synced }),
            ..Told::default()
        };
        for r in &rows {
            let (host, place): (String, i64) = (r.try_get("host")?, r.try_get("place")?);
            if link.skip.contains(&host) || self.gate_tells(v, &host) {
                continue;
            }
            let site = sites.get(&host).cloned();
            told.sites.extend(site.clone());
            if let Some(s) = Spot::read(place, r)? {
                told.spots.insert(place, s);
            }
            let sums = (r.try_get("hits")?, r.try_get("bad")?);
            told.hits.push((site.unwrap_or(Node::Domain(host)), place, sums));
        }
        Ok(told)
    }

    /// 存下探针报来的来处。站点的名字不可全信，写不进网址的不要。
    pub(crate) async fn record_callers(&self, server: i64, callers: Vec<Callers>, t: i64) -> sqlx::Result<()> {
        let (mut cells, mut seen) = (Tally::<String>::new(), HashMap::new());
        for c in callers.into_iter().take(MOST) {
            if Node::parse(&Node::Site(0, c.site.clone()).id()).is_none() {
                continue;
            }
            let cell = cells.entry((c.site, self.atlas.place(c.block, &mut seen))).or_default();
            let add = |a: i64, b: u64| a.saturating_add(b.min(1 << 50) as i64);
            *cell = (add(cell.0, c.n), add(cell.1, c.bad));
        }
        if cells.is_empty() {
            return Ok(());
        }
        self.save_places(seen).await?;
        let (keys, sums): (Vec<_>, Vec<_>) = cells.into_iter().unzip();
        sqlx::query(
            "INSERT INTO argus.origin AS o (server_id, at, site, place, hits, bad)
             SELECT s.id, to_timestamp($2), x.site, x.place, x.hits, x.bad
             FROM unnest($3::text[], $4::bigint[], $5::bigint[], $6::bigint[]) AS x (site, place, hits, bad)
             JOIN argus.server s ON s.id = $1
             ON CONFLICT (server_id, at, site, place) DO UPDATE SET hits = o.hits + excluded.hits, bad = o.bad + excluded.bad",
        )
        .bind(server)
        .bind((t.div_euclid(CELL_S) * CELL_S) as f64)
        .bind(keys.iter().map(|k| &k.0[..]).collect::<Vec<_>>())
        .bind(keys.iter().map(|k| k.1).collect::<Vec<_>>())
        .bind(sums.iter().map(|s| s.0).collect::<Vec<_>>())
        .bind(sums.iter().map(|s| s.1).collect::<Vec<_>>())
        .execute(&self.db)
        .await?;
        Ok(())
    }

    pub(crate) async fn save_places(&self, seen: HashMap<i64, Spot>) -> sqlx::Result<()> {
        let spots: Vec<Spot> = seen.into_values().collect();
        sqlx::query(
            "INSERT INTO argus.place (id, country, names, lat, lon)
             SELECT * FROM unnest($1::bigint[], $2::text[], $3::jsonb[], $4::float8[], $5::float8[])
             ON CONFLICT DO NOTHING",
        )
        .bind(spots.iter().map(|s| s.id).collect::<Vec<_>>())
        .bind(spots.iter().map(|s| &s.country[..]).collect::<Vec<_>>())
        .bind(spots.iter().map(|s| s.names.clone()).collect::<Vec<_>>())
        .bind(spots.iter().map(|s| s.lat).collect::<Vec<_>>())
        .bind(spots.iter().map(|s| s.lon).collect::<Vec<_>>())
        .execute(&self.db)
        .await?;
        Ok(())
    }

    /// 入口网关接待了谁。网关前面是 Cloudflare 的隧道，`client_ip` 是它转告的访客地址。
    async fn entry(&self, span: Span) -> Result<Entry, String> {
        let Some(base) = self.config.logs_url.as_deref() else {
            return Ok(Entry::default());
        };
        let cached = || {
            let all = self.atlas.entries.lock().expect("not poisoned");
            all.get(&span).filter(|e| e.0.elapsed() < FRESH).map(|e| e.1.clone())
        };
        if let Some(e) = cached() {
            return Ok(e);
        }
        let _turn = self.atlas.turn.lock().await;
        if let Some(e) = cached() {
            return Ok(e);
        }
        // 探针每几秒报一次数，面板与探针还不停地探测：不拿掉它们，地球上只剩自己
        let query = format!(
            "_time:{}s {{\"k8s.namespace.name\"=\"istio-system\"}} client_ip:* !path:=\"/agent/v1/report\" \
             !user_agent:=\"Argus\" !user_agent:=\"argus-agent/\"* | stats by (upstream, client_ip) \
             count() n, count() if (status:>=400) bad | sort by (n) desc | limit {MOST}",
            span.span_and_step().0
        );
        let send = self
            .http
            .post(format!("{}/select/logsql/query", base.trim_end_matches('/')))
            .form(&[("query", query)])
            .send();
        let told = async { send.await?.error_for_status()?.text().await };
        let told = told.await.map_err(|e: reqwest::Error| e.without_url().to_string())?;
        let (mut tally, mut seen) = (Tally::new(), HashMap::new());
        for l in told.lines().filter_map(|l| serde_json::from_str::<Line>(l).ok()) {
            let Ok(ip) = l.client_ip.parse() else { continue };
            // 找错了门的，网关自己答 404；日志格式里没配 upstream 的，说不出转给了谁：都算在网关头上
            let to = upstream(&l.upstream).unwrap_or_else(|| GATEWAY.map(str::to_owned).into());
            let cell: &mut (i64, i64) = tally.entry((to, self.atlas.place(ip, &mut seen))).or_default();
            cell.0 += l.n.parse().unwrap_or(0);
            cell.1 += l.bad.parse().unwrap_or(0);
        }
        let e = Entry::new((tally, seen));
        let mut all = self.atlas.entries.lock().expect("not poisoned");
        all.insert(span, (Instant::now(), e.clone()));
        Ok(e)
    }
}

/// 谁（图上的点）从哪里来了多少次。界面要按服务器、命名空间、服务筛选，所以不在这里合并。
async fn origins(State(a): State<Arc<Argus>>, me: Me, Query(q): Query<GraphReq>) -> AppResult<Data<Value>> {
    // 图只用来认人，一个月的图没有那么多数据可画
    let v = a
        .view(me.owner, if q.range == Span::Month { Span::Week } else { q.range })
        .await?;
    let (at, seconds) = (now(), q.range.span_and_step().0);
    let rows = sqlx::query(
        "SELECT o.server_id, o.site, o.place, sum(o.hits)::bigint AS hits, sum(o.bad)::bigint AS bad, p.country, p.names, p.lat, p.lon
         FROM argus.origin o JOIN argus.server s ON s.id = o.server_id LEFT JOIN argus.place p ON p.id = o.place
         WHERE s.owner_id = $1 AND o.at > to_timestamp($2)
         GROUP BY o.server_id, o.site, o.place, p.id",
    )
    .bind(me.owner)
    // 压着起点的那一格也算上：宁可多几分钟，不要最近的五分钟是空的
    .bind((at - seconds - CELL_S) as f64)
    .fetch_all(&a.db)
    .await?;
    let mut told = a.domains(me.owner, at - seconds, &v).await?;
    let (mut tally, mut spots) = (Tally::<Node>::new(), HashMap::<i64, Spot>::new());
    let mut add = |who: Node, place: i64, hits: i64, bad: i64| {
        let cell = tally.entry((who, place)).or_default();
        *cell = (cell.0 + hits, cell.1 + bad);
    };
    for r in &rows {
        let (site, place) = (
            Node::Site(r.try_get("server_id")?, r.try_get("site")?),
            r.try_get("place")?,
        );
        // 转给入口网关的站点，同一批请求网关也记了，而且记得更清楚
        if v.cluster && a.config.logs_url.is_some() && v.only_to(&site, &GATEWAY.join("/")) {
            continue;
        }
        // Cloudflare 说得出这个站点的来处，就用它的：它看得更全，也有我们装上之前的
        if told.sites.contains(&site) {
            continue;
        }
        if let Some(s) = Spot::read(place, r)? {
            spots.insert(place, s);
        }
        add(site, place, r.try_get("hits")?, r.try_get("bad")?);
    }
    for (who, place, (hits, bad)) in told.hits.drain(..) {
        add(who, place, hits, bad);
    }
    spots.extend(told.spots.drain());
    let mut partial = false;
    if v.cluster {
        match a.entry(q.range).await {
            Ok(e) => {
                spots.extend(e.1.iter().map(|(id, s)| (*id, s.clone())));
                for (((ns, name), place), (hits, bad)) in &e.0 {
                    // 没人在网格里找网关，所以它的服务对不上名字，直接认工作负载
                    let who = if [ns, name] == GATEWAY {
                        Node::Workload(ns.clone(), name.clone())
                    } else {
                        v.behind(ns, name)
                    };
                    add(who, *place, *hits, *bad);
                }
            }
            // 日志库答不上来，就只有 nginx 那一半，并且说清楚
            Err(e) => {
                tracing::warn!(error = %e, "reading the gateway log failed");
                partial = true;
            }
        }
    }
    let w = a.world();
    let mut who: Vec<&Node> = tally.keys().map(|(n, _)| n).collect();
    who.dedup();
    let index: HashMap<&Node, usize> = who.iter().enumerate().map(|(i, n)| (*n, i)).collect();
    let homes = w.servers.values().filter(|s| s.owner == me.owner);
    Ok(Data(json!({
        "at": at, "configured": a.atlas.geo.is_some(), "partial": partial, "cloudflare": told.link,
        "nodes": who.iter().map(|n| v.describe(&w, n)).collect::<Vec<_>>(),
        "places": spots.values().map(|s| json!({ "id": s.id, "country": s.country, "names": s.names, "lat": s.lat, "lon": s.lon })).collect::<Vec<_>>(),
        "homes": homes.filter_map(|s| s.home().map(|(lat, lon)| json!({ "name": s.name, "lat": lat, "lon": lon }))).collect::<Vec<_>>(),
        // [谁（nodes 里的第几个）, 地方, 次数, 其中没答好的]
        "hits": tally.iter().map(|((n, p), (hits, bad))| (index[n], *p, *hits, *bad)).collect::<Vec<_>>(),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_upstreams_name_a_service() {
        let shop = upstream("outbound|8080||shop.jus.svc.cluster.local");
        assert_eq!(shop, Some(("jus".into(), "shop".into())));
        assert_eq!(upstream("outbound|8080||shop.jus.svc.cluster.local;"), shop);
        assert_eq!(upstream("BlackHoleCluster"), None);
        assert_eq!(upstream("outbound|443||example.com"), None);
    }

    #[test]
    fn the_region_decides_where_a_server_stands() {
        let (ashburn, osaka) = (("US".to_owned(), (39.0, -77.5)), ("JP".to_owned(), (34.7, 135.5)));
        let tokyo = Some((35.69, 139.69));
        assert_eq!(home("JP", Some(&ashburn)), tokyo, "地址查错了国家");
        assert_eq!(home("JP", Some(&osaka)), Some(osaka.1), "国家对得上就用更细的");
        assert_eq!(home("JP", None), tokyo);
        assert_eq!(home("", Some(&ashburn)), Some(ashburn.1));
        assert_eq!(home("AQ", Some(&ashburn)), Some(ashburn.1), "没有首都");
        assert_eq!(home("", None), None);
        for l in include_str!("../data/capitals.txt").lines().skip(1) {
            let (lat, lon) = capital(&l[..2]).expect(l);
            assert!(lat.abs() <= 90.0 && lon.abs() <= 180.0, "{l}");
        }
    }
}
