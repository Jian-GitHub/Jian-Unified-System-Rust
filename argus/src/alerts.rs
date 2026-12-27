//! 告警：规则、事件账本、通知。
//!
//! 每个节拍把世界过一遍（[`Argus::judge`]，纯内存），翻转的事先发 Webhook（[`Argus::announce`]），再记账（[`Argus::book`]）。
//! 数据库坏了也照样发 Webhook：那正是最需要知道的时候。邮件经事件发件箱请求 Hermes，与账本同一事务。

use std::sync::Arc;

use argus_core::Host;
use argus_core::watch::{Change, Health, Metric, Rule as Judge, Sight, Watch};
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::routing::{delete, get, post, put};
use hermes::http::{AppError, AppResult, Body, Data, activity, done};
use jus_kernel::AccountId;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use time::OffsetDateTime;

use crate::fleet::Server;
use crate::session::Me;
use crate::{Argus, EVENTS, World, now, room};

pub fn routes() -> Router<Arc<Argus>> {
    Router::new()
        .route("/api/v1/alerts", activity("argus.alert.read", get(settings)))
        .route("/api/v1/incidents", activity("argus.incident.read", get(incidents)))
        .route("/api/v1/incidents/{id}", activity("argus.incident.one", get(incident)))
        .route("/api/v1/rules", activity("argus.rule.add", post(add_rule)))
        .route(
            "/api/v1/rules/{id}",
            activity("argus.rule.edit", put(edit_rule)).merge(activity("argus.rule.remove", delete(remove_rule))),
        )
        .route("/api/v1/channels", activity("argus.channel.add", post(add_channel)))
        .route(
            "/api/v1/channels/{id}",
            activity("argus.channel.edit", put(edit_channel))
                .merge(activity("argus.channel.remove", delete(remove_channel))),
        )
        .route(
            "/api/v1/channels/{id}/test",
            activity("argus.channel.test", post(test_channel)),
        )
}

pub(crate) struct Rule {
    pub id: i64,
    owner: i64,
    judge: Judge,
    /// 空 = 他的全部。
    servers: Vec<i64>,
    enabled: bool,
}

impl Rule {
    pub(crate) fn covers(&self, s: &Server) -> bool {
        self.enabled && self.owner == s.owner && (self.servers.is_empty() || self.servers.contains(&s.id))
    }

    fn view(&self) -> Value {
        json!({ "id": self.id, "metric": self.judge.metric, "above": self.judge.above, "for_s": self.judge.for_s,
                "servers": self.servers, "enabled": self.enabled })
    }
}

pub(crate) async fn load(db: &PgPool) -> sqlx::Result<Vec<Rule>> {
    let rows = sqlx::query("SELECT id, owner_id, metric, above, for_s, servers, enabled FROM argus.rule")
        .fetch_all(db)
        .await?;
    let mut rules = Vec::new();
    for r in rows {
        // 回滚到旧版本时，新版本才有的读数不认识：跳过这条规则，而不是起不来。
        let Some(metric) = Metric::parse(r.try_get("metric")?) else {
            continue;
        };
        rules.push(Rule {
            id: r.try_get("id")?,
            owner: r.try_get("owner_id")?,
            judge: Judge {
                metric,
                above: r.try_get("above")?,
                for_s: i64::from(r.try_get::<i32, _>("for_s")?),
            },
            servers: r.try_get("servers")?,
            enabled: r.try_get("enabled")?,
        });
    }
    Ok(rules)
}

// ───────────────────────────── 判定 ─────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum What {
    /// (规则, 读数, 阈值)
    Rule(i64, Metric, f64),
    Service,
    Cert,
}

/// 一件事开始了或结束了。
#[derive(Clone, Debug)]
pub(crate) struct Event {
    /// 谁的事：记在他名下，通知他的渠道。
    pub owner: i64,
    pub what: What,
    pub change: Change,
    pub subject_id: i64,
    pub subject: String,
    pub value: Option<f64>,
    pub detail: String,
    pub at: i64,
    pub notify: bool,
}

impl World {
    fn judge(&mut self, t: i64, settled: bool) -> Vec<Event> {
        let mut out = Vec::new();
        let unknown = Host::default();
        for r in self.rules.values() {
            for s in self.servers.values().filter(|s| r.covers(s) && s.last_seen > 0) {
                if r.judge.metric == Metric::Offline && !settled {
                    continue;
                }
                let sight = Sight {
                    last_seen: s.last_seen,
                    host: s.host.as_ref().unwrap_or(&unknown),
                    state: &s.state,
                };
                let watch = self.watches.entry((r.id, s.id)).or_default();
                if let Some((change, value)) = r.judge.step(watch, t, &sight) {
                    out.push(Event {
                        owner: s.owner,
                        what: What::Rule(r.id, r.judge.metric, r.judge.above),
                        change,
                        subject_id: s.id,
                        subject: s.name.clone(),
                        value: Some(value),
                        detail: String::new(),
                        at: t,
                        notify: true,
                    });
                }
            }
        }
        for s in self.services.values_mut() {
            // 有的探测点看得到就不算故障；没有新鲜结果时保持原状。
            let health = s.health(t);
            let down = if health == Health::Waiting {
                None
            } else {
                s.down.step(t, health == Health::Down, 0)
            };
            let expiring = s
                .expiring
                .step(t, s.cert_expiring(), 0)
                .filter(|_| s.cert_days.is_some());
            let days = s.cert_days.map(f64::from);
            for (what, change, value, detail) in [
                (What::Service, down, None, s.complaint()),
                (What::Cert, expiring, days, String::new()),
            ] {
                if let Some(change) = change {
                    out.push(Event {
                        owner: s.owner,
                        what,
                        change,
                        subject_id: s.id,
                        subject: s.name.clone(),
                        value,
                        detail: if change == Change::Opened {
                            detail
                        } else {
                            String::new()
                        },
                        at: t,
                        notify: s.notify,
                    });
                }
            }
        }
        out
    }
}

impl Argus {
    /// 第一次来的账户：给三条开箱即用的规则（失联两分钟、内存与磁盘将满）。之后他删掉的不会再长回来。
    pub(crate) async fn welcome(&self, owner: i64) -> sqlx::Result<()> {
        let made = sqlx::query(
            "WITH a AS (INSERT INTO argus.account (id) VALUES ($1) ON CONFLICT DO NOTHING RETURNING id)
             INSERT INTO argus.rule (owner_id, metric, above, for_s)
             SELECT a.id, r.metric, r.above, r.for_s
             FROM a, (VALUES ('offline', 0, 120), ('memory', 90, 300), ('disk', 90, 300)) AS r (metric, above, for_s)",
        )
        .bind(owner)
        .execute(&self.db)
        .await?;
        if made.rows_affected() > 0 {
            self.reload().await?;
        }
        Ok(())
    }

    pub(crate) fn judge(&self, t: i64) -> Vec<Event> {
        self.world().judge(t, self.settled(t))
    }

    /// 启动时从账本恢复：没结束的事接着看，不重报。它所属的规则、服务已不在了的，就此了结。
    pub(crate) async fn restore_watches(&self) -> sqlx::Result<()> {
        let rows: Vec<(i64, String, Option<i64>, i64)> =
            sqlx::query_as("SELECT id, kind, rule_id, subject_id FROM argus.incident WHERE closed_at IS NULL")
                .fetch_all(&self.db)
                .await?;
        let mut orphans = Vec::new();
        {
            let mut w = self.world();
            for (id, kind, rule, subject) in rows {
                let open = Watch::restored(true);
                let service = w.services.get_mut(&subject);
                match (kind.as_str(), service) {
                    ("service", Some(s)) => s.down = open,
                    ("cert", Some(s)) => {
                        s.expiring = open;
                        // 第一次探测回来之前不知道天数；先当作仍不足，免得一启动就报“恢复”
                        s.cert_days = Some(0);
                    }
                    ("rule", _) => match rule.filter(|r| {
                        w.servers
                            .get(&subject)
                            .zip(w.rules.get(r))
                            .is_some_and(|(s, r)| r.covers(s))
                    }) {
                        Some(r) => {
                            w.watches.insert((r, subject), open);
                        }
                        _ => orphans.push(id),
                    },
                    _ => orphans.push(id),
                }
            }
        }
        sqlx::query("UPDATE argus.incident SET closed_at = now() WHERE id = ANY($1)")
            .bind(orphans)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    /// 立即发出 Webhook，不等数据库：渠道就在内存里。
    pub(crate) fn announce(self: &Arc<Self>, events: &[Event]) {
        for e in events {
            tracing::info!(target: "activity", action = "argus.incident", outcome = ?e.change,
                           subject = %e.subject, what = ?e.what, "incident");
            if e.notify {
                let note = self.note(e);
                let channels = self.world().channels.clone();
                for c in channels
                    .into_iter()
                    .filter(|c| c.owner == e.owner && c.enabled && c.kind == "webhook")
                {
                    let (a, note) = (self.clone(), note.clone());
                    tokio::spawn(async move {
                        // 再试两次：对端偶尔抽风，不值得漏掉一条告警。
                        for wait in [0, 5, 30] {
                            tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
                            match a.webhook(&c, &note).await {
                                Ok(()) => return,
                                Err(e) => tracing::warn!(channel = c.id, reason = %e, "notification failed"),
                            }
                        }
                    });
                }
            }
        }
    }

    /// 记进账本；账本与邮件请求在同一事务里。
    pub(crate) async fn book(&self, e: &Event) -> sqlx::Result<()> {
        let (kind, rule, metric, above) = match e.what {
            What::Rule(id, m, above) => ("rule", Some(id), m.name(), (m != Metric::Offline).then_some(above)),
            What::Service => ("service", None, "", None),
            What::Cert => ("cert", None, "", None),
        };
        let mut tx = self.db.begin().await?;
        match e.change {
            Change::Opened => {
                sqlx::query(
                    "INSERT INTO argus.incident (kind, rule_id, subject_id, subject, metric, above, value, detail, opened_at, owner_id)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, to_timestamp($9), $10)",
                )
                .bind(kind)
                .bind(rule)
                .bind(e.subject_id)
                .bind(&e.subject)
                .bind(metric)
                .bind(above)
                .bind(e.value)
                .bind(&e.detail)
                .bind(e.at as f64)
                .bind(e.owner)
                .execute(&mut *tx)
                .await?;
            }
            Change::Closed => {
                sqlx::query(
                    "UPDATE argus.incident SET closed_at = to_timestamp($4)
                     WHERE kind = $1 AND rule_id IS NOT DISTINCT FROM $2 AND subject_id = $3 AND closed_at IS NULL",
                )
                .bind(kind)
                .bind(rule)
                .bind(e.subject_id)
                .bind(e.at as f64)
                .execute(&mut *tx)
                .await?;
            }
        }
        if e.notify {
            let mail: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT FROM argus.channel WHERE owner_id = $1 AND enabled AND kind = 'mail')",
            )
            .bind(e.owner)
            .fetch_one(&mut *tx)
            .await?;
            if mail {
                self.mail(&mut tx, e.owner, &self.note(e)).await?;
            }
        }
        tx.commit().await
    }

    async fn mail(&self, conn: &mut sqlx::PgConnection, owner: i64, note: &Note) -> sqlx::Result<()> {
        let Some(to) = u64::try_from(owner).ok().and_then(AccountId::new) else {
            return Ok(());
        };
        let body: Vec<&str> = [note.detail.as_str(), &note.time]
            .into_iter()
            .filter(|p| !p.is_empty())
            .collect();
        hermes::mail::request(
            conn,
            EVENTS,
            to,
            &format!("[Argus] {}", note.title),
            &body,
            "argus.alert",
        )
        .await?;
        Ok(())
    }

    async fn webhook(&self, c: &Channel, note: &Note) -> Result<(), String> {
        let client = if self.owns_cluster(c.owner) {
            &self.http
        } else if argus_agent::may_visit(&c.url) {
            &self.outside
        } else {
            return Err(argus_agent::NOT_PUBLIC.into());
        };
        let res = client
            .post(&c.url)
            .header("content-type", "application/json")
            .body(note.fill(&c.body))
            .send()
            .await
            // 网址里通常带着令牌，不进日志
            .map_err(|e| e.without_url().to_string())?;
        if res.status().is_success() {
            Ok(())
        } else {
            Err(format!("HTTP {}", res.status().as_u16()))
        }
    }
}

// ───────────────────────────── 通知的文字 ─────────────────────────────

/// 一条通知。
#[derive(Clone, Debug)]
struct Note {
    title: String,
    detail: String,
    time: String,
}

/// 没写模板时的正文。
const DEFAULT_BODY: &str = r#"{"title":"{title}","detail":"{detail}","time":"{time}"}"#;

impl Note {
    /// 填模板。值按 JSON 字符串转义，名字里有引号也坏不了请求体；一次扫过，值里的花括号不会再被当成占位符。
    fn fill(&self, template: &str) -> String {
        let mut rest = if template.trim().is_empty() {
            DEFAULT_BODY
        } else {
            template
        };
        let mut out = String::new();
        while let Some(i) = rest.find('{') {
            out.push_str(&rest[..i]);
            rest = &rest[i..];
            let hit = [
                ("{title}", &self.title),
                ("{detail}", &self.detail),
                ("{time}", &self.time),
            ]
            .into_iter()
            .find(|(k, _)| rest.starts_with(k));
            match hit {
                Some((k, v)) => {
                    let quoted = serde_json::to_string(v).expect("a string");
                    out.push_str(&quoted[1..quoted.len() - 1]);
                    rest = &rest[k.len()..];
                }
                None => {
                    out.push('{');
                    rest = &rest[1..];
                }
            }
        }
        out + rest
    }
}

impl Argus {
    fn note(&self, e: &Event) -> Note {
        let zh = self.config.language != "en";
        let pick = |a: &str, b: &str| if zh { a.to_owned() } else { b.to_owned() };
        let opened = e.change == Change::Opened;
        let value = e.value.unwrap_or_default();
        let (title, detail) = match e.what {
            What::Rule(_, Metric::Offline, _) if opened => (
                pick("失去联系", "is offline"),
                if zh {
                    format!("已有 {value:.0} 秒没有上报。")
                } else {
                    format!("No report for {value:.0} seconds.")
                },
            ),
            What::Rule(_, Metric::Offline, _) => (pick("恢复联系", "is back online"), String::new()),
            What::Rule(_, m, above) => {
                let (name, unit) = metric_label(m, zh);
                let title = match (zh, opened) {
                    (true, true) => format!("{name}过高"),
                    (true, false) => format!("{name}恢复正常"),
                    (false, true) => format!("{name} is high"),
                    (false, false) => format!("{name} is back to normal"),
                };
                let (v, a) = (trim(value), trim(above));
                let detail = if zh {
                    format!("当前 {v}{unit}，阈值 {a}{unit}。")
                } else {
                    format!("Now {v}{unit}, threshold {a}{unit}.")
                };
                (title, detail)
            }
            What::Service if opened => (pick("服务不可用", "is down"), e.detail.clone()),
            What::Service => (pick("服务恢复", "is up again"), String::new()),
            What::Cert if opened => (
                pick("证书即将到期", "certificate is expiring"),
                if zh {
                    format!("还剩 {value:.0} 天。")
                } else {
                    format!("{value:.0} days left.")
                },
            ),
            What::Cert => (pick("证书已续期", "certificate was renewed"), String::new()),
        };
        Note {
            title: format!("{} {title}", e.subject),
            detail,
            time: self.clock(e.at),
        }
    }

    fn clock(&self, at: i64) -> String {
        let shift = self.config.utc_offset_minutes;
        let local =
            OffsetDateTime::from_unix_timestamp(at + i64::from(shift) * 60).unwrap_or(OffsetDateTime::UNIX_EPOCH);
        let format = time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]:[second]");
        let sign = if shift < 0 { '-' } else { '+' };
        let (h, m) = (shift.abs() / 60, shift.abs() % 60);
        format!("{} (UTC{sign}{h:02}:{m:02})", local.format(format).unwrap_or_default())
    }
}

fn metric_label(m: Metric, zh: bool) -> (&'static str, &'static str) {
    let (cn, en, unit) = match m {
        Metric::Offline => ("失联", "Offline", "s"),
        Metric::Cpu => ("CPU 占用", "CPU usage", "%"),
        Metric::Memory => ("内存占用", "Memory usage", "%"),
        Metric::Disk => ("磁盘占用", "Disk usage", "%"),
        Metric::Load => ("每核负载", "Load per core", ""),
        Metric::NetIn => ("下载速度", "Inbound traffic", " MB/s"),
        Metric::NetOut => ("上传速度", "Outbound traffic", " MB/s"),
        Metric::Connections => ("连接数", "Connection count", ""),
        Metric::Temperature => ("温度", "Temperature", "°C"),
    };
    (if zh { cn } else { en }, unit)
}

/// 至多一位小数，不留多余的 `.0`。
fn trim(v: f64) -> String {
    let s = format!("{v:.1}");
    s.strip_suffix(".0").map(str::to_owned).unwrap_or(s)
}

// ───────────────────────────── 事件与规则 ─────────────────────────────

#[derive(Deserialize)]
struct Page {
    before: Option<i64>,
}

/// 事件，未结束的在最前，其余新的在前；每页 50 条，用最后一条的 id 翻页。
const INCIDENT: &str = "SELECT id, kind, subject_id, subject, metric, above, value, detail,
    extract(epoch FROM opened_at)::bigint AS opened, extract(epoch FROM closed_at)::bigint AS closed
    FROM argus.incident";

fn view(r: &sqlx::postgres::PgRow) -> sqlx::Result<Value> {
    Ok(json!({
        "id": r.try_get::<i64, _>("id")?,
        "kind": r.try_get::<String, _>("kind")?,
        "subject_id": r.try_get::<i64, _>("subject_id")?,
        "subject": r.try_get::<String, _>("subject")?,
        "metric": r.try_get::<String, _>("metric")?,
        "above": r.try_get::<Option<f64>, _>("above")?,
        "value": r.try_get::<Option<f64>, _>("value")?,
        "detail": r.try_get::<String, _>("detail")?,
        "opened_at": r.try_get::<i64, _>("opened")?,
        "closed_at": r.try_get::<Option<i64>, _>("closed")?,
    }))
}

async fn incident(State(a): State<Arc<Argus>>, me: Me, Path(id): Path<i64>) -> AppResult<Data<Value>> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{INCIDENT} WHERE id = $1 AND owner_id = $2"
    )))
    .bind(id)
    .bind(me.owner)
    .fetch_optional(&a.db)
    .await?
    .ok_or(AppError::NotFound)?;
    Ok(Data(view(&row)?))
}

async fn incidents(State(a): State<Arc<Argus>>, me: Me, Query(q): Query<Page>) -> AppResult<Data<Value>> {
    let open = match q.before {
        None => {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "{INCIDENT} WHERE owner_id = $1 AND closed_at IS NULL ORDER BY id DESC LIMIT 200"
            )))
            .bind(me.owner)
            .fetch_all(&a.db)
            .await?
        }
        Some(_) => Vec::new(),
    };
    let past = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{INCIDENT} WHERE owner_id = $2 AND closed_at IS NOT NULL AND ($1::bigint IS NULL OR id < $1) ORDER BY id DESC LIMIT 51"
    )))
    .bind(q.before)
    .bind(me.owner)
    .fetch_all(&a.db)
    .await?;
    let list = |rows: &[sqlx::postgres::PgRow]| rows.iter().map(view).collect::<sqlx::Result<Vec<_>>>();
    Ok(Data(json!({
        "open": list(&open)?,
        "past": list(&past[..past.len().min(50)])?,
        "more": past.len() > 50,
    })))
}

async fn settings(State(a): State<Arc<Argus>>, me: Me) -> Data<Value> {
    let w = a.world();
    let rules: Vec<Value> = w
        .rules
        .values()
        .filter(|r| r.owner == me.owner)
        .map(Rule::view)
        .collect();
    let channels: Vec<&Channel> = w.channels.iter().filter(|c| c.owner == me.owner).collect();
    Data(json!({ "rules": rules, "channels": channels }))
}

#[derive(Deserialize)]
struct RuleDraft {
    metric: Metric,
    #[serde(default)]
    above: f64,
    for_s: i32,
    servers: Vec<i64>,
    enabled: bool,
}

impl RuleDraft {
    fn check(&self, a: &Argus, owner: i64) -> AppResult<()> {
        let percent = matches!(self.metric, Metric::Cpu | Metric::Memory | Metric::Disk);
        let range = if percent { 1.0..=100.0 } else { 0.0..=1e9 };
        let w = a.world();
        let ok = (0..=86_400).contains(&self.for_s)
            && (self.metric == Metric::Offline || range.contains(&self.above))
            && self
                .servers
                .iter()
                .all(|s| w.servers.get(s).is_some_and(|s| s.owner == owner));
        ok.then_some(()).ok_or(AppError::Invalid)
    }
}

async fn add_rule(State(a): State<Arc<Argus>>, me: Me, Body(d): Body<RuleDraft>) -> AppResult<Data<Value>> {
    d.check(&a, me.owner)?;
    room(a.world().rules.values().filter(|r| r.owner == me.owner).count())?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO argus.rule (metric, above, for_s, servers, enabled, owner_id) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(d.metric.name())
    .bind(d.above)
    .bind(d.for_s)
    .bind(&d.servers)
    .bind(d.enabled)
    .bind(me.owner)
    .fetch_one(&a.db)
    .await?;
    a.reload().await?;
    Ok(Data(json!({ "id": id })))
}

/// 改过的规则从头判定：按旧条件报出的事就此了结，新条件若仍成立会重新报。
async fn edit_rule(
    State(a): State<Arc<Argus>>,
    me: Me,
    Path(id): Path<i64>,
    Body(d): Body<RuleDraft>,
) -> AppResult<Data<Value>> {
    d.check(&a, me.owner)?;
    let n = sqlx::query(
        "UPDATE argus.rule SET metric = $2, above = $3, for_s = $4, servers = $5, enabled = $6 WHERE id = $1 AND owner_id = $7",
    )
    .bind(id)
    .bind(d.metric.name())
    .bind(d.above)
    .bind(d.for_s)
    .bind(&d.servers)
    .bind(d.enabled)
    .bind(me.owner)
    .execute(&a.db)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(AppError::NotFound);
    }
    forget_rule(&a, id).await?;
    Ok(done())
}

async fn remove_rule(State(a): State<Arc<Argus>>, me: Me, Path(id): Path<i64>) -> AppResult<Data<Value>> {
    let n = sqlx::query("DELETE FROM argus.rule WHERE id = $1 AND owner_id = $2")
        .bind(id)
        .bind(me.owner)
        .execute(&a.db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(AppError::NotFound);
    }
    forget_rule(&a, id).await?;
    Ok(done())
}

async fn forget_rule(a: &Argus, id: i64) -> AppResult<()> {
    a.world().watches.retain(|(r, _), _| *r != id);
    sqlx::query(
        "UPDATE argus.incident SET closed_at = now() WHERE kind = 'rule' AND rule_id = $1 AND closed_at IS NULL",
    )
    .bind(id)
    .execute(&a.db)
    .await?;
    a.reload().await?;
    Ok(())
}

// ───────────────────────────── 通知渠道 ─────────────────────────────

#[derive(Clone, Serialize, sqlx::FromRow)]
pub(crate) struct Channel {
    id: i64,
    #[serde(skip)]
    #[sqlx(rename = "owner_id")]
    owner: i64,
    name: String,
    kind: String,
    url: String,
    body: String,
    enabled: bool,
}

pub(crate) async fn channels(db: &PgPool) -> sqlx::Result<Vec<Channel>> {
    sqlx::query_as("SELECT id, owner_id, name, kind, url, body, enabled FROM argus.channel ORDER BY id")
        .fetch_all(db)
        .await
}

#[derive(Deserialize)]
struct ChannelDraft {
    name: String,
    kind: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    body: String,
    enabled: bool,
}

impl ChannelDraft {
    fn check(&mut self) -> AppResult<()> {
        self.name = self.name.trim().to_owned();
        self.url = self.url.trim().to_owned();
        let sample = Note {
            title: "t".into(),
            detail: "d".into(),
            time: "0".into(),
        };
        let ok = (1..=60).contains(&self.name.chars().count())
            && match self.kind.as_str() {
                "mail" => true,
                "webhook" => {
                    self.url.len() <= 1000
                        && argus_core::Kind::Http.accepts(&self.url)
                        && url::Url::parse(&self.url).is_ok()
                        && self.body.len() <= 4000
                        && serde_json::from_str::<Value>(&sample.fill(&self.body)).is_ok()
                }
                _ => false,
            };
        ok.then_some(()).ok_or(AppError::Invalid)
    }
}

async fn add_channel(State(a): State<Arc<Argus>>, me: Me, Body(mut d): Body<ChannelDraft>) -> AppResult<Data<Value>> {
    d.check()?;
    room(a.world().channels.iter().filter(|c| c.owner == me.owner).count())?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO argus.channel (name, kind, url, body, enabled, owner_id) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(&d.name)
    .bind(&d.kind)
    .bind(&d.url)
    .bind(&d.body)
    .bind(d.enabled)
    .bind(me.owner)
    .fetch_one(&a.db)
    .await?;
    a.reload().await?;
    Ok(Data(json!({ "id": id })))
}

async fn edit_channel(
    State(a): State<Arc<Argus>>,
    me: Me,
    Path(id): Path<i64>,
    Body(mut d): Body<ChannelDraft>,
) -> AppResult<Data<Value>> {
    d.check()?;
    let n =
        sqlx::query("UPDATE argus.channel SET name = $2, kind = $3, url = $4, body = $5, enabled = $6 WHERE id = $1 AND owner_id = $7")
            .bind(id)
            .bind(&d.name)
            .bind(&d.kind)
            .bind(&d.url)
            .bind(&d.body)
            .bind(d.enabled)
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

async fn remove_channel(State(a): State<Arc<Argus>>, me: Me, Path(id): Path<i64>) -> AppResult<Data<Value>> {
    let n = sqlx::query("DELETE FROM argus.channel WHERE id = $1 AND owner_id = $2")
        .bind(id)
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

/// 真的发一条，把对端的回答原样告诉人。
async fn test_channel(State(a): State<Arc<Argus>>, me: Me, Path(id): Path<i64>) -> AppResult<Data<Value>> {
    let c = a
        .world()
        .channels
        .iter()
        .find(|c| c.id == id && c.owner == me.owner)
        .cloned()
        .ok_or(AppError::NotFound)?;
    let zh = a.config.language != "en";
    let note = Note {
        title: if zh { "测试通知" } else { "Test notification" }.into(),
        detail: if zh {
            "收到这条，说明渠道可用。"
        } else {
            "If you can read this, the channel works."
        }
        .into(),
        time: a.clock(now()),
    };
    let error = if c.kind == "mail" {
        let mut conn = a.db.acquire().await?;
        a.mail(&mut conn, me.owner, &note).await?;
        None
    } else {
        a.webhook(&c, &note).await.err()
    };
    Ok(Data(json!({ "ok": error.is_none(), "error": error })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_stay_valid_json() {
        let note = Note {
            title: "a \"b\"\n{detail}".into(),
            detail: "d".into(),
            time: "t".into(),
        };
        for template in ["", r#"{"chat_id":1,"text":"{title}: {detail}","x":{"y":"{time}"}}"#] {
            let v: Value = serde_json::from_str(&note.fill(template)).unwrap();
            let text = v["title"].as_str().or(v["text"].as_str()).unwrap();
            assert!(text.starts_with("a \"b\"\n{detail}"), "值里的占位符不再展开：{text}");
        }
    }

    #[test]
    fn numbers_read_like_numbers() {
        assert_eq!((trim(90.0), trim(93.26)), ("90".into(), "93.3".into()));
    }
}
