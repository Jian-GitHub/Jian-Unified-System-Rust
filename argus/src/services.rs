//! 服务：一项服务 = 一个目标 + 一组探测点（面板自己与若干机器上的探针）。
//!
//! 结果每 5 分钟归一行计数落库；此刻的健康由各探测点最近的结果综合得出（`argus_core::watch::health`）。

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use argus_core::watch::{Eye, Health, Watch, health};
use argus_core::{Kind, Probe, Task};
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::routing::{delete, get, post, put};
use hermes::http::{AppError, AppResult, Body, Data, activity, done};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, Row};

use crate::fleet::Range;
use crate::session::Me;
use crate::{Argus, now, room};

/// 面板自己作为探测点时的编号。
pub(crate) const PANEL: i64 = 0;
const SLOT_S: i64 = 300;
/// 证书剩余不足这么多天就提醒。自动续期通常在 30 天时完成，走到这里说明续期坏了。
const CERT_DAYS: i32 = 7;

pub fn routes() -> Router<Arc<Argus>> {
    Router::new()
        .route("/api/v1/services", activity("argus.service.add", post(add)))
        .route("/api/v1/services/uptime", activity("argus.service.uptime", get(uptime)))
        .route(
            "/api/v1/services/latency",
            activity("argus.service.latency", get(latency)),
        )
        .route(
            "/api/v1/services/{id}",
            activity("argus.service.edit", put(edit)).merge(activity("argus.service.remove", delete(remove))),
        )
}

pub(crate) struct Service {
    pub id: i64,
    pub owner: i64,
    pub name: String,
    /// 原名；`name` 有别名就是别名。
    original: String,
    task: Task,
    tolerance: u32,
    panel: bool,
    servers: Vec<i64>,
    pub notify: bool,
    paused: bool,
    pub sort: i32,
    eyes: BTreeMap<i64, Eye>,
    pub cert_days: Option<i32>,
    pub down: Watch,
    pub expiring: Watch,
    /// 面板下一次探测的时刻。
    due: i64,
}

pub(crate) async fn load(db: &PgPool) -> sqlx::Result<Vec<Service>> {
    let rows = sqlx::query("SELECT * FROM argus.service").fetch_all(db).await?;
    rows.iter()
        .map(|r| {
            let id = r.try_get("id")?;
            let n = |c: &str| r.try_get::<i32, _>(c).map(|v| v.max(0) as u32);
            Ok(Service {
                id,
                owner: r.try_get("owner_id")?,
                name: r.try_get("name")?,
                original: r.try_get("name")?,
                task: Task {
                    service: id,
                    // CHECK 约束保证认识
                    kind: Kind::parse(r.try_get("kind")?).unwrap_or(Kind::Http),
                    target: r.try_get("target")?,
                    expect: r.try_get("expect")?,
                    every_s: n("every_s")?,
                    timeout_s: n("timeout_s")?,
                },
                tolerance: n("tolerance")?,
                panel: r.try_get("panel")?,
                servers: r.try_get("servers")?,
                notify: r.try_get("notify")?,
                paused: r.try_get("paused")?,
                sort: r.try_get("sort")?,
                eyes: BTreeMap::new(),
                cert_days: None,
                down: Watch::default(),
                expiring: Watch::default(),
                due: 0,
            })
        })
        .collect()
}

impl Service {
    /// 重读配置时接过原有的实时状态；目标换了或停了，过去的结果就与它无关了。
    pub(crate) fn keep(mut self, old: Option<Service>) -> Self {
        let Some(o) = old else { return self };
        let same =
            o.task.kind == self.task.kind && o.task.target == self.task.target && o.task.expect == self.task.expect;
        if !same || self.paused {
            return self;
        }
        self.eyes = o.eyes;
        self.eyes.retain(|from, _| match *from {
            PANEL => self.panel,
            id => self.servers.contains(&id),
        });
        Self {
            cert_days: o.cert_days,
            down: o.down,
            expiring: o.expiring,
            due: o.due.min(now() + i64::from(self.task.every_s)),
            ..self
        }
    }

    pub(crate) fn task_for(&self, server: i64) -> Option<Task> {
        (!self.paused && self.servers.contains(&server)).then(|| self.task.clone())
    }

    fn watched_by(&self, from: i64) -> bool {
        !self.paused
            && if from == PANEL {
                self.panel
            } else {
                self.servers.contains(&from)
            }
    }

    pub(crate) fn health(&self, t: i64) -> Health {
        health(self.eyes.values(), t, i64::from(self.task.every_s), self.tolerance)
    }

    pub(crate) fn cert_expiring(&self) -> bool {
        self.cert_days.is_some_and(|d| d < CERT_DAYS)
    }

    pub(crate) fn open_incidents(&self) -> usize {
        usize::from(self.down.open) + usize::from(self.expiring.open)
    }

    /// 失败的原因，取最近的一条。
    pub(crate) fn complaint(&self) -> String {
        let worst = self.eyes.values().filter(|e| e.fails > 0).max_by_key(|e| e.at);
        worst.map(|e| e.detail.clone()).unwrap_or_default()
    }

    pub(crate) fn view(&self, t: i64) -> Value {
        let ok: Vec<f64> = self
            .eyes
            .values()
            .filter(|e| e.fails == 0)
            .map(|e| e.latency_ms)
            .collect();
        let latency = (!ok.is_empty()).then(|| ok.iter().sum::<f64>() / ok.len() as f64);
        json!({
            "id": self.id, "name": self.name, "original": self.original, "kind": self.task.kind.name(), "target": self.task.target,
            "expect": self.task.expect, "every_s": self.task.every_s, "timeout_s": self.task.timeout_s,
            "tolerance": self.tolerance, "panel": self.panel, "servers": self.servers, "notify": self.notify,
            "paused": self.paused, "sort": self.sort,
            "health": self.health(t), "latency_ms": latency, "cert_days": self.cert_days,
            "eyes": self.eyes.iter().map(|(from, e)| json!({
                "from": from, "up": e.fails == 0, "at": e.at, "latency_ms": e.latency_ms, "detail": e.detail,
            })).collect::<Vec<_>>(),
        })
    }
}

// ───────────────────────────── 探测与记账 ─────────────────────────────

impl Argus {
    /// 面板自己到点的探测，各跑各的，慢的不拖累别人。
    pub(crate) fn probe_due(self: &Arc<Self>, t: i64) {
        let due: Vec<(i64, Task)> = self
            .world()
            .services
            .values_mut()
            .filter(|s| s.watched_by(PANEL) && s.due <= t)
            .map(|s| {
                s.due = t + i64::from(s.task.every_s);
                (s.owner, s.task.clone())
            })
            .collect();
        for (owner, task) in due {
            let a = self.clone();
            tokio::spawn(async move {
                let probe = match (task.kind, a.owns_cluster(owner)) {
                    (Kind::Metric, true) => a.query(&task).await,
                    (_, true) => a.prober.run(&task).await,
                    // 面板在集群里，替别人探测时只去公网
                    (_, false) => a.outside_prober.run(&task).await,
                };
                if let Err(e) = a.record(PANEL, vec![probe], now()).await {
                    tracing::error!(error = %e, service = task.service, "probe result was not saved");
                }
            });
        }
    }

    /// 查一次 Prometheus：有结果且每条都不为 0 就是好的。
    async fn query(&self, task: &Task) -> Probe {
        let result = tokio::time::timeout(Duration::from_secs(u64::from(task.timeout_s)), async {
            let rows = self.prom(&task.target, None).await?;
            let values: Vec<f64> = rows.iter().flat_map(|r| r.points.iter().map(|p| p.1)).collect();
            match values.iter().find(|v| **v == 0.0 || v.is_nan()) {
                _ if values.is_empty() => Err("no data".to_owned()),
                Some(v) => Err(format!("value is {v}")),
                None => Ok(()),
            }
        })
        .await
        .unwrap_or_else(|_| Err("timed out".into()));
        Probe {
            service: task.service,
            up: result.is_ok(),
            latency_ms: 0.0,
            detail: result.err().unwrap_or_default(),
            cert_days: None,
            ago_s: 0,
        }
    }

    /// 记下一个探测点的一批结果。没派给它的（刚改过设置，或者胡说的）一律不收。
    pub(crate) async fn record(&self, from: i64, probes: Vec<Probe>, t: i64) -> sqlx::Result<()> {
        // (服务, 格子) → (成功, 失败, 延迟之和)：同一格先合并，一条语句里同一行不能改两次。
        let mut slots: BTreeMap<(i64, i64), (i32, i32, f64)> = BTreeMap::new();
        {
            let mut w = self.world();
            for p in probes {
                let Some(s) = w.services.get_mut(&p.service).filter(|s| s.watched_by(from)) else {
                    continue;
                };
                let at = t - i64::from(p.ago_s.min(86_400));
                let ms = if p.latency_ms.is_finite() {
                    p.latency_ms.clamp(0.0, 60_000.0)
                } else {
                    0.0
                };
                let eye = s.eyes.entry(from).or_default();
                if at >= eye.at {
                    let detail: String = p.detail.chars().take(200).collect();
                    eye.see(at, p.up, ms, &detail);
                }
                if p.cert_days.is_some() {
                    s.cert_days = p.cert_days;
                }
                let slot = slots.entry((p.service, at.div_euclid(SLOT_S) * SLOT_S)).or_default();
                if p.up {
                    slot.0 += 1;
                    slot.2 += ms;
                } else {
                    slot.1 += 1;
                }
            }
        }
        if slots.is_empty() {
            return Ok(());
        }
        let (keys, sums): (Vec<_>, Vec<_>) = slots.into_iter().unzip();
        sqlx::query(
            "INSERT INTO argus.slot AS s (service_id, prober, at, ok, bad, latency)
             SELECT x.service, $1, to_timestamp(x.at), x.ok, x.bad, x.latency
             FROM unnest($2::bigint[], $3::float8[], $4::int[], $5::int[], $6::float8[]) AS x (service, at, ok, bad, latency)
             WHERE EXISTS (SELECT FROM argus.service v WHERE v.id = x.service)
             ON CONFLICT (service_id, prober, at) DO UPDATE
               SET ok = s.ok + excluded.ok, bad = s.bad + excluded.bad, latency = s.latency + excluded.latency",
        )
        .bind(from)
        .bind(keys.iter().map(|k| k.0).collect::<Vec<_>>())
        .bind(keys.iter().map(|k| k.1 as f64).collect::<Vec<_>>())
        .bind(sums.iter().map(|s| s.0).collect::<Vec<_>>())
        .bind(sums.iter().map(|s| s.1).collect::<Vec<_>>())
        .bind(sums.iter().map(|s| s.2).collect::<Vec<_>>())
        .execute(&self.db)
        .await?;
        Ok(())
    }
}

// ───────────────────────────── 可用率与延迟 ─────────────────────────────

#[derive(Deserialize)]
struct UptimeReq {
    /// 浏览器所在时区相对 UTC 的分钟数：“一天”按看的人的日历分。
    #[serde(default)]
    offset: i64,
}

/// 每项服务最近 30 天，每天一格：`[几天前, 成功, 失败, 平均毫秒]`，没有数据的日子不列。
async fn uptime(State(a): State<Arc<Argus>>, me: Me, Query(q): Query<UptimeReq>) -> AppResult<Data<Value>> {
    let shift = q.offset.clamp(-14 * 60, 14 * 60) * 60;
    let today = (now() + shift).div_euclid(86_400);
    let rows: Vec<(i64, i64, i64, i64, f64)> = sqlx::query_as(
        "SELECT service_id, floor((extract(epoch FROM at) + $1) / 86400)::bigint AS day,
                sum(ok)::bigint, sum(bad)::bigint, sum(latency) / greatest(sum(ok), 1)
         FROM argus.slot JOIN argus.service v ON v.id = service_id
         WHERE v.owner_id = $3 AND at >= to_timestamp($2) GROUP BY service_id, day ORDER BY day",
    )
    .bind(shift as f64)
    .bind(((today - 29) * 86_400 - shift) as f64)
    .bind(me.owner)
    .fetch_all(&a.db)
    .await?;
    let mut out: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for (service, day, ok, bad, ms) in rows {
        out.entry(service.to_string())
            .or_default()
            .push(json!([today - day, ok, bad, ms]));
    }
    Ok(Data(json!(out)))
}

#[derive(Deserialize)]
struct LatencyReq {
    range: Range,
    service: Option<i64>,
    server: Option<i64>,
}

/// 延迟曲线：给定服务时每个探测点一条，给定服务器时每项服务一条。点是 `[时刻, 平均毫秒或 null, 失败的比例]`。
async fn latency(State(a): State<Arc<Argus>>, me: Me, Query(q): Query<LatencyReq>) -> AppResult<Data<Value>> {
    if q.service.is_none() && q.server.is_none() {
        return Err(AppError::Invalid);
    }
    let (span, step) = q.range.span_and_step();
    let rows: Vec<(i64, i64, i64, i64, i64, f64)> = sqlx::query_as(
        "SELECT service_id, prober, floor(extract(epoch FROM at) / $4)::bigint * $4 AS t,
                sum(ok)::bigint, sum(bad)::bigint, sum(latency)
         FROM argus.slot JOIN argus.service v ON v.id = service_id
         WHERE v.owner_id = $5 AND ($1::bigint IS NULL OR service_id = $1) AND ($2::bigint IS NULL OR prober = $2) AND at >= to_timestamp($3)
         GROUP BY service_id, prober, t ORDER BY service_id, prober, t",
    )
    .bind(q.service)
    .bind(q.server)
    .bind((now() - span) as f64)
    .bind(step)
    .bind(me.owner)
    .fetch_all(&a.db)
    .await?;
    let mut series: BTreeMap<(i64, i64), Vec<Value>> = BTreeMap::new();
    for (service, prober, t, ok, bad, sum) in rows {
        let ms = (ok > 0).then_some(sum / ok as f64);
        let loss = bad as f64 / (ok + bad).max(1) as f64;
        series.entry((service, prober)).or_default().push(json!([t, ms, loss]));
    }
    let series: Vec<Value> = series
        .into_iter()
        .map(|((service, prober), points)| json!({ "service": service, "prober": prober, "points": points }))
        .collect();
    Ok(Data(json!({ "step": step, "series": series })))
}

// ───────────────────────────── 增删改 ─────────────────────────────

#[derive(Deserialize)]
struct Draft {
    name: String,
    kind: String,
    target: String,
    #[serde(default)]
    expect: String,
    every_s: i32,
    timeout_s: i32,
    tolerance: i32,
    panel: bool,
    servers: Vec<i64>,
    notify: bool,
    paused: bool,
    #[serde(default)]
    sort: i32,
}

impl Draft {
    fn check(&mut self, a: &Argus, owner: i64) -> AppResult<()> {
        self.name = self.name.trim().to_owned();
        self.target = self.target.trim().to_owned();
        self.expect = self.expect.trim().to_owned();
        self.servers.sort_unstable();
        self.servers.dedup();
        let kind = Kind::parse(&self.kind).ok_or(AppError::Invalid)?;
        if kind == Kind::Metric {
            // 只有面板查得到
            self.panel = true;
            self.servers.clear();
        }
        let known = {
            let w = a.world();
            let mine = |s| w.servers.get(s).is_some_and(|s| s.owner == owner);
            self.servers.iter().all(mine)
        };
        let ok = !self.name.is_empty()
            && self.name.chars().count() <= 60
            && self.expect.chars().count() <= 200
            && kind.accepts(&self.target)
            && (10..=86_400).contains(&self.every_s)
            && (1..=60).contains(&self.timeout_s)
            && (1..=100).contains(&self.tolerance)
            && (self.panel || !self.servers.is_empty())
            && known
            && (kind != Kind::Metric || a.owns_cluster(owner));
        ok.then_some(()).ok_or(AppError::Invalid)
    }
}

async fn save(a: &Argus, owner: i64, id: Option<i64>, d: &Draft) -> AppResult<i64> {
    let sql = match id {
        None => {
            "INSERT INTO argus.service (name, kind, target, expect, every_s, timeout_s, tolerance, panel, servers, notify, paused, sort, owner_id)
             VALUES ($2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) RETURNING COALESCE($1, id)"
        }
        Some(_) => {
            "UPDATE argus.service SET name = $2, kind = $3, target = $4, expect = $5, every_s = $6, timeout_s = $7,
                    tolerance = $8, panel = $9, servers = $10, notify = $11, paused = $12, sort = $13
             WHERE id = $1 AND owner_id = $14 RETURNING id"
        }
    };
    let id = sqlx::query_scalar(sql)
        .bind(id)
        .bind(&d.name)
        .bind(&d.kind)
        .bind(&d.target)
        .bind(&d.expect)
        .bind(d.every_s)
        .bind(d.timeout_s)
        .bind(d.tolerance)
        .bind(d.panel)
        .bind(&d.servers)
        .bind(d.notify)
        .bind(d.paused)
        .bind(d.sort)
        .bind(owner)
        .fetch_one(&a.db)
        .await?;
    a.reload().await?;
    Ok(id)
}

async fn add(State(a): State<Arc<Argus>>, me: Me, Body(mut d): Body<Draft>) -> AppResult<Data<Value>> {
    d.check(&a, me.owner)?;
    room(a.world().services.values().filter(|s| s.owner == me.owner).count())?;
    Ok(Data(json!({ "id": save(&a, me.owner, None, &d).await? })))
}

async fn edit(
    State(a): State<Arc<Argus>>,
    me: Me,
    Path(id): Path<i64>,
    Body(mut d): Body<Draft>,
) -> AppResult<Data<Value>> {
    d.check(&a, me.owner)?;
    save(&a, me.owner, Some(id), &d).await?;
    // 换了目标或停了之后，不再有判定能替那件事收尾
    let (down, expiring) = a
        .world()
        .services
        .get(&id)
        .map_or((false, false), |s| (s.down.open, s.expiring.open));
    sqlx::query(
        "UPDATE argus.incident SET closed_at = now() WHERE subject_id = $1 AND closed_at IS NULL
         AND ((kind = 'service' AND NOT $2) OR (kind = 'cert' AND NOT $3))",
    )
    .bind(id)
    .bind(down)
    .bind(expiring)
    .execute(&a.db)
    .await?;
    Ok(done())
}

async fn remove(State(a): State<Arc<Argus>>, me: Me, Path(id): Path<i64>) -> AppResult<Data<Value>> {
    let mut tx = a.db.begin().await?;
    sqlx::query(
        "UPDATE argus.incident SET closed_at = now()
         WHERE kind IN ('service', 'cert') AND subject_id = $1 AND closed_at IS NULL",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    let n = sqlx::query("DELETE FROM argus.service WHERE id = $1 AND owner_id = $2")
        .bind(id)
        .bind(me.owner)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(AppError::NotFound);
    }
    sqlx::query("DELETE FROM argus.alias WHERE thing = 'service:' || $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    a.reload().await?;
    Ok(done())
}
