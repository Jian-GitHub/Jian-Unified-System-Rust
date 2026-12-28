//! 服务器：增删改、探针上报、推给浏览器的实时画面、历史曲线。

use std::collections::VecDeque;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use argus_core::watch::online;
use argus_core::{Host, Mean, Point, REPORT_ROUTE, Reply, Report, State as Reading};
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Sse;
use axum::response::sse::{Event, KeepAlive};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use futures_util::{Stream, StreamExt, stream};
use hermes::http::{AppError, AppResult, Body, Data, activity, done};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use time::{Date, OffsetDateTime};

use crate::origin::{self, Home};
use crate::session::Me;
use crate::{Argus, now, random_hex, room};

/// 内存里留的实时点数：每 3 秒一个，约 10 分钟。
const RECENT: usize = 200;
/// 一条实时推送最长这么久就由服务器结束，浏览器自动重连、重新验一次身份。
const STREAM_FOR: Duration = Duration::from_secs(600);

pub fn routes() -> Router<Arc<Argus>> {
    Router::new()
        .route("/api/v1/snapshot", activity("argus.live.read", get(snapshot)))
        .route("/api/v1/live", activity("argus.live.stream", get(live)))
        .route("/api/v1/servers", activity("argus.server.add", post(add)))
        .route(
            "/api/v1/servers/{id}",
            activity("argus.server.edit", put(edit))
                .merge(activity("argus.server.remove", axum::routing::delete(remove))),
        )
        .route("/api/v1/servers/{id}/key", activity("argus.server.rekey", post(rekey)))
        .route(
            "/api/v1/servers/{id}/history",
            activity("argus.server.history", get(history)),
        )
}

/// 探针的入口：身份是密钥，不是会话，也不受来源检查约束。
pub fn agent_routes() -> Router<Arc<Argus>> {
    Router::new().route(REPORT_ROUTE, activity("argus.agent.report", post(report)))
}

/// 一台服务器：库里的设置，加上只在内存里的实时状态。
pub(crate) struct Server {
    pub id: i64,
    pub owner: i64,
    pub name: String,
    sort: i32,
    /// 原名；`name` 是给人看的那个，有别名就是别名（`alias.rs`）。
    original: String,
    region: String,
    plan: String,
    expires_on: Option<Date>,
    pub key_hash: Vec<u8>,
    pub host: Option<Host>,
    pub state: Reading,
    /// 0 = 从未上报。
    pub last_seen: i64,
    recent: VecDeque<Point>,
    mean: Mean,
    /// 由它上报时的地址查出的国家与地方；画在哪里看 [`Server::home`]。
    spot: Option<Home>,
}

pub(crate) async fn load(db: &PgPool) -> sqlx::Result<Vec<Server>> {
    let rows = sqlx::query(
        "SELECT id, owner_id, name, sort, region, plan, expires_on, key_hash, host, last_seen FROM argus.server",
    )
    .fetch_all(db)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(Server {
                id: r.try_get("id")?,
                owner: r.try_get("owner_id")?,
                name: r.try_get("name")?,
                original: r.try_get("name")?,
                sort: r.try_get("sort")?,
                region: r.try_get("region")?,
                plan: r.try_get("plan")?,
                expires_on: r.try_get("expires_on")?,
                key_hash: r.try_get("key_hash")?,
                host: r
                    .try_get::<Option<Value>, _>("host")?
                    .and_then(|v| serde_json::from_value(v).ok()),
                state: Reading::default(),
                last_seen: r
                    .try_get::<Option<OffsetDateTime>, _>("last_seen")?
                    .map_or(0, OffsetDateTime::unix_timestamp),
                recent: VecDeque::new(),
                mean: Mean::default(),
                spot: None,
            })
        })
        .collect()
}

impl Server {
    /// 重读配置时接过原有的实时状态。
    pub(crate) fn keep(self, old: Option<Server>) -> Self {
        match old {
            Some(o) => Self {
                host: o.host,
                state: o.state,
                last_seen: o.last_seen,
                recent: o.recent,
                mean: o.mean,
                spot: o.spot,
                ..self
            },
            None => self,
        }
    }

    /// 画在地球上的哪里（纬度、经度）。
    pub(crate) fn home(&self) -> Option<(f64, f64)> {
        origin::home(&self.region, self.spot.as_ref())
    }

    fn view(&self, t: i64) -> Value {
        let on = online(t, self.last_seen);
        json!({
            "id": self.id, "name": self.name, "original": self.original, "sort": self.sort, "region": self.region,
            "plan": self.plan, "expires_on": self.expires_on.map(|d| d.to_string()),
            "online": on, "last_seen": self.last_seen, "host": self.host,
            // 离线的机器没有“此刻”
            "state": on.then_some(&self.state),
        })
    }
}

// ───────────────────────────── 实时画面 ─────────────────────────────

impl Argus {
    /// `owner` 此刻看到的一切。
    pub(crate) fn frame(&self, owner: i64, t: i64) -> Value {
        let w = self.world();
        let mut servers: Vec<_> = w.servers.values().filter(|s| s.owner == owner).collect();
        servers.sort_by_key(|s| (std::cmp::Reverse(s.sort), s.id));
        let mut services: Vec<_> = w.services.values().filter(|s| s.owner == owner).collect();
        services.sort_by_key(|s| (std::cmp::Reverse(s.sort), s.id));
        let mine = |(_, s): &(i64, i64)| w.servers.get(s).is_some_and(|s| s.owner == owner);
        let open = w.watches.iter().filter(|(k, x)| x.open && mine(k)).count()
            + services.iter().map(|s| s.open_incidents()).sum::<usize>();
        json!({
            "now": t,
            "servers": servers.iter().map(|s| s.view(t)).collect::<Vec<_>>(),
            "services": services.iter().map(|s| s.view(t)).collect::<Vec<_>>(),
            "open_incidents": open,
        })
    }
}

async fn snapshot(State(a): State<Arc<Argus>>, me: Me) -> Data<Value> {
    Data(a.frame(me.owner, now()))
}

async fn live(State(a): State<Arc<Argus>>, me: Me) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let frame = move |a: &Argus, t: i64| Ok(Event::default().data(a.frame(me.owner, t).to_string()));
    let phone = me.phone();
    let first = stream::iter([frame(&a, now())]);
    let mut rx = a.live.subscribe();
    rx.mark_unchanged();
    let rest = stream::unfold((a, rx), move |(a, mut rx)| async move {
        rx.changed().await.ok()?;
        // 手机一移除，它正看着的画面就停在这里
        if phone.is_some_and(|id| !a.world().phones.contains_key(&id)) {
            return None;
        }
        let t = *rx.borrow_and_update();
        Some((frame(&a, t), (a, rx)))
    });
    let stream = first.chain(rest).take_until(tokio::time::sleep(STREAM_FOR));
    Sse::new(stream).keep_alive(KeepAlive::default())
}

// ───────────────────────────── 探针上报 ─────────────────────────────

pub(crate) fn hash(key: &str) -> Vec<u8> {
    Sha256::digest(key).to_vec()
}

/// Cloudflare 给出的国家码；`XX`（未知）与 `T1`（Tor）不算。
fn country(headers: &HeaderMap) -> Option<&str> {
    let c = headers.get("cf-ipcountry")?.to_str().ok()?;
    (c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()) && c != "XX").then_some(c)
}

async fn report(State(a): State<Arc<Argus>>, headers: HeaderMap, Body(r): Body<Report>) -> AppResult<Json<Reply>> {
    let key = hash(crate::enroll::bearer(&headers)?);
    let t = now();
    let (id, reply, host, region) = {
        let mut guard = a.world();
        let w = &mut *guard;
        let s = w
            .servers
            .values_mut()
            .find(|s| s.key_hash == key)
            .ok_or(AppError::Credentials)?;
        s.state = r.state.sane();
        s.last_seen = t;
        if s.spot.is_none() {
            s.spot = a.atlas.visitor(&headers);
        }
        s.mean.add(&s.state);
        s.recent.push_back(s.state.point(t));
        if s.recent.len() > RECENT {
            s.recent.pop_front();
        }
        let host = r.host.filter(|h| s.host.as_ref() != Some(h));
        if let Some(h) = &host {
            s.host = Some(h.clone());
        }
        let region = country(&headers).filter(|_| s.region.is_empty());
        if let Some(c) = region {
            s.region = c.to_owned();
        }
        let (id, want_host) = (s.id, s.host.is_none());
        let stale = r.tasks_rev != w.tasks_rev;
        let reply = Reply {
            want_host,
            tasks_rev: w.tasks_rev,
            tasks: stale.then(|| w.services.values().filter_map(|s| s.task_for(id)).collect()),
        };
        (id, reply, host, region)
    };
    if host.is_some() || region.is_some() {
        sqlx::query("UPDATE argus.server SET host = COALESCE($2, host), region = COALESCE($3, region) WHERE id = $1")
            .bind(id)
            .bind(host.map(|h| json!(h)))
            .bind(region)
            .execute(&a.db)
            .await?;
    }
    a.record(id, r.probes, t).await?;
    a.record_web(id, r.web, t).await?;
    // 前一样已经记下了；这里失败不让探针重报，否则次数会算两遍
    if let Err(e) = a.record_callers(id, r.callers, t).await {
        tracing::warn!(error = %e, "recording where requests come from failed");
    }
    Ok(Json(reply))
}

impl Argus {
    /// 把刚结束的这一分钟落库：每台有上报的机器一个平均点，顺带记下最后见到它的时刻。
    pub(crate) async fn flush(&self, minute: i64) -> sqlx::Result<()> {
        let points: Vec<(i64, i64, Point)> = self
            .world()
            .servers
            .values_mut()
            .filter_map(|s| Some((s.id, s.last_seen, s.mean.take(minute)?)))
            .collect();
        for (id, seen, p) in points {
            let figures = [
                p.cpu, p.mem, p.swap, p.disk, p.load, p.net_in, p.net_out, p.tcp, p.udp, p.procs,
            ]
            .map(|v| v as f32);
            // 从 server 表选出：期间被删掉的机器什么都不写。
            sqlx::query(
                "WITH s AS (UPDATE argus.server SET last_seen = to_timestamp($2) WHERE id = $1 RETURNING id)
                 INSERT INTO argus.sample (server_id, at, figures) SELECT id, to_timestamp($3), $4 FROM s
                 ON CONFLICT DO NOTHING",
            )
            .bind(id)
            .bind(seen as f64)
            .bind(minute as f64)
            .bind(&figures[..])
            .execute(&self.db)
            .await?;
        }
        Ok(())
    }
}

// ───────────────────────────── 历史 ─────────────────────────────

/// 曲线的时间范围与一个点代表的秒数：每张图三百个点上下，再密屏幕也分不出来。
#[derive(Clone, Copy, Deserialize, PartialEq)]
pub(crate) enum Range {
    #[serde(rename = "live")]
    Live,
    #[serde(rename = "1d")]
    Day,
    #[serde(rename = "7d")]
    Week,
    #[serde(rename = "30d")]
    Month,
}

impl Range {
    pub(crate) fn span_and_step(self) -> (i64, i64) {
        match self {
            Self::Live | Self::Day => (86_400, 300),
            Self::Week => (7 * 86_400, 1800),
            Self::Month => (30 * 86_400, 7200),
        }
    }
}

#[derive(Deserialize)]
struct HistoryReq {
    range: Range,
}

#[derive(Serialize)]
struct History {
    /// 相邻两点正常相隔的秒数；隔得更远说明中间没有数据，曲线应当断开。
    step: i64,
    points: Vec<Point>,
}

async fn history(
    State(a): State<Arc<Argus>>,
    me: Me,
    Path(id): Path<i64>,
    Query(q): Query<HistoryReq>,
) -> AppResult<Data<History>> {
    {
        let w = a.world();
        let s = w.servers.get(&id).filter(|s| s.owner == me.owner);
        let s = s.ok_or(AppError::NotFound)?;
        if q.range == Range::Live {
            return Ok(Data(History {
                step: argus_core::REPORT_EVERY_S as i64,
                points: s.recent.iter().copied().collect(),
            }));
        }
    }
    let (span, step) = q.range.span_and_step();
    let rows = sqlx::query(
        "SELECT floor(extract(epoch FROM at) / $3)::bigint * $3 AS t,
                ARRAY[avg(figures[1]), avg(figures[2]), avg(figures[3]), avg(figures[4]), avg(figures[5]),
                      avg(figures[6]), avg(figures[7]), avg(figures[8]), avg(figures[9]), avg(figures[10])] AS f
         FROM argus.sample WHERE server_id = $1 AND at >= to_timestamp($2) GROUP BY t ORDER BY t",
    )
    .bind(id)
    .bind((now() - span) as f64)
    .bind(step)
    .fetch_all(&a.db)
    .await?;
    let points = rows
        .iter()
        .map(|r| {
            let f: Vec<f64> = r.try_get("f")?;
            let f = |i: usize| f.get(i).copied().unwrap_or_default();
            Ok(Point {
                at: r.try_get("t")?,
                cpu: f(0),
                mem: f(1),
                swap: f(2),
                disk: f(3),
                load: f(4),
                net_in: f(5),
                net_out: f(6),
                tcp: f(7),
                udp: f(8),
                procs: f(9),
            })
        })
        .collect::<sqlx::Result<_>>()?;
    Ok(Data(History { step, points }))
}

// ───────────────────────────── 增删改 ─────────────────────────────

#[derive(Deserialize)]
struct Draft {
    name: String,
    #[serde(default)]
    sort: i32,
    #[serde(default)]
    region: String,
    #[serde(default)]
    plan: String,
    #[serde(default)]
    expires_on: Option<String>,
}

impl Draft {
    /// 去掉首尾空白并校验，给出续费日。
    fn check(&mut self) -> AppResult<Option<Date>> {
        for s in [&mut self.name, &mut self.region, &mut self.plan] {
            *s = s.trim().to_owned();
        }
        self.region.make_ascii_uppercase();
        let region =
            self.region.is_empty() || (self.region.len() == 2 && self.region.bytes().all(|b| b.is_ascii_uppercase()));
        let short = |s: &str, max: usize| s.chars().count() <= max;
        if self.name.is_empty() || !short(&self.name, 60) || !short(&self.plan, 120) || !region {
            return Err(AppError::Invalid);
        }
        let format = time::macros::format_description!("[year]-[month]-[day]");
        self.expires_on
            .as_deref()
            .filter(|d| !d.is_empty())
            .map(|d| Date::parse(d, format).map_err(|_| AppError::Invalid))
            .transpose()
    }
}

async fn add(State(a): State<Arc<Argus>>, me: Me, Body(mut d): Body<Draft>) -> AppResult<Data<Value>> {
    let expires = d.check()?;
    room(a.world().servers.values().filter(|s| s.owner == me.owner).count())?;
    let key = random_hex();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO argus.server (name, sort, region, plan, expires_on, key_hash, owner_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(&d.name)
    .bind(d.sort)
    .bind(&d.region)
    .bind(&d.plan)
    .bind(expires)
    .bind(hash(&key))
    .bind(me.owner)
    .fetch_one(&a.db)
    .await?;
    a.reload().await?;
    Ok(Data(json!({ "id": id, "key": key })))
}

async fn edit(
    State(a): State<Arc<Argus>>,
    me: Me,
    Path(id): Path<i64>,
    Body(mut d): Body<Draft>,
) -> AppResult<Data<Value>> {
    let expires = d.check()?;
    let n = sqlx::query(
        "UPDATE argus.server SET name = $2, sort = $3, region = $4, plan = $5, expires_on = $6
         WHERE id = $1 AND owner_id = $7",
    )
    .bind(id)
    .bind(&d.name)
    .bind(d.sort)
    .bind(&d.region)
    .bind(&d.plan)
    .bind(expires)
    .bind(me.owner)
    .execute(&a.db)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(AppError::NotFound);
    }
    a.reload().await?;
    Ok(done())
}

/// 换一把密钥；旧的立即失效，那台机器在重装探针之前会显示离线。
async fn rekey(State(a): State<Arc<Argus>>, me: Me, Path(id): Path<i64>) -> AppResult<Data<Value>> {
    let key = random_hex();
    let n = sqlx::query("UPDATE argus.server SET key_hash = $2 WHERE id = $1 AND owner_id = $3")
        .bind(id)
        .bind(hash(&key))
        .bind(me.owner)
        .execute(&a.db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(AppError::NotFound);
    }
    a.reload().await?;
    Ok(Data(json!({ "id": id, "key": key })))
}

/// 删除服务器连同它的历史；从探测它的服务与只盯着它的规则里一并去掉。
async fn remove(State(a): State<Arc<Argus>>, me: Me, Path(id): Path<i64>) -> AppResult<Data<Value>> {
    let mut tx = a.db.begin().await?;
    for sql in [
        // 规则的名单空了就是“全部”：只盯着这一台的规则随它一起删，不能变成盯着所有机器。
        "DELETE FROM argus.rule WHERE servers = ARRAY[$1]",
        "UPDATE argus.rule SET servers = array_remove(servers, $1) WHERE $1 = ANY(servers)",
        "UPDATE argus.service SET servers = array_remove(servers, $1),
                paused = paused OR (NOT panel AND servers = ARRAY[$1]) WHERE $1 = ANY(servers)",
        "DELETE FROM argus.slot WHERE prober = $1",
        "UPDATE argus.incident SET closed_at = now() WHERE kind = 'rule' AND subject_id = $1 AND closed_at IS NULL",
        // 它自己的别名，与它名下站点、端口的
        "DELETE FROM argus.alias WHERE thing ~ ('^(server:' || $1 || '$|(web|port):' || $1 || '/)')",
    ] {
        sqlx::query(sql).bind(id).execute(&mut *tx).await?;
    }
    // 不是他的就删不到行，上面几条随事务一起作废
    let n = sqlx::query("DELETE FROM argus.server WHERE id = $1 AND owner_id = $2")
        .bind(id)
        .bind(me.owner)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(AppError::NotFound);
    }
    tx.commit().await?;
    a.reload().await?;
    Ok(done())
}
