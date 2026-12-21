//! 账本：工作条目的存取、列表、修改、回收站、CSV 导出与概览。规则在 `hephaestus_core::entry`，这里只做存取。

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::{get, patch, post};
use hephaestus_core::entry::{self, Basis, Facts, Figures, Line, RateCard, State as EntryState};
use hephaestus_core::{Day, Error, check_version, fold, parse_id, plain_money, text};
use hermes::http::activity;
use jus_kernel::AccountId;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use sqlx::types::Json;

use crate::book::{profile, rate_card, streams};
use crate::{Body, Ctx, HResult, Hephaestus, Out, Params, id_str, opt_id_str, owner_id};

pub fn routes() -> Router<Arc<Hephaestus>> {
    Router::new()
        .route(
            "/api/v2/entries",
            activity("hephaestus.entry.list", get(list)).merge(activity("hephaestus.entry.create", post(create))),
        )
        .route(
            "/api/v2/entries/{id}",
            activity("hephaestus.entry.read", get(read))
                .merge(activity("hephaestus.entry.update", patch(update)))
                .merge(activity("hephaestus.entry.delete", axum::routing::delete(remove))),
        )
        .route(
            "/api/v2/entries/{id}/restore",
            activity("hephaestus.entry.restore", post(restore)),
        )
        .route("/api/v2/entries.csv", activity("hephaestus.entry.export", get(export)))
        .route("/api/v2/overview", activity("hephaestus.overview", get(overview)))
}

// ───────────────────────────── 条目的存取 ─────────────────────────────

/// 一行条目连同它所在发票的状态。
#[derive(sqlx::FromRow, Clone)]
pub(crate) struct Row {
    pub id: i64,
    pub version: i64,
    pub stream_id: i64,
    pub sheet_id: Option<i64>,
    pub row_key: Option<String>,
    pub base: Json<Facts>,
    pub overrides: Json<BTreeMap<String, String>>,
    /// 所有者认过的修改：字段 → 改的时候表格里的值。
    pub acked: Json<BTreeMap<String, String>>,
    pub date: String,
    pub title: String,
    pub job: String,
    pub detail: String,
    pub minutes: i32,
    pub team: i32,
    pub pay_cents: Option<i64>,
    pub pay_basis: String,
    pub estimate_cents: Option<i64>,
    pub expense_cents: Option<i64>,
    pub expense_note: String,
    pub note: String,
    pub invoice_id: Option<i64>,
    pub invoice_status: Option<String>,
    pub invoice_number: Option<String>,
    pub deleted: bool,
    pub missing: bool,
}

pub(crate) const SELECT_ROW: &str = "SELECT e.id, e.version, e.stream_id, e.sheet_id, e.row_key, e.base, e.overrides, e.acked,
        e.date::text AS date, e.title, e.job, e.detail, e.minutes, e.team, e.pay_cents, e.pay_basis,
        e.estimate_cents, e.expense_cents,
        e.expense_note, e.note, e.invoice_id, i.status AS invoice_status, i.number AS invoice_number, e.deleted, e.missing
   FROM hephaestus.entry e
   LEFT JOIN hephaestus.invoice i ON i.owner_id = e.owner_id AND i.id = e.invoice_id";

impl Row {
    /// 同步进来的（或从 v1 迁移来的）条目有行键；手工条目没有。
    pub fn sourced(&self) -> bool {
        self.row_key.is_some()
    }

    pub fn basis(&self) -> Basis {
        Basis::parse(&self.pay_basis)
    }

    /// 发票作废后条目回到“待开票”：作废的发票不算。
    pub fn state(&self) -> EntryState {
        EntryState::of(self.basis(), self.invoice_status.as_deref())
    }
}

pub(crate) async fn load(conn: &mut PgConnection, owner: AccountId, id: i64) -> HResult<Row> {
    Ok(sqlx::query_as(sql!("{SELECT_ROW} WHERE e.owner_id = $1 AND e.id = $2"))
        .bind(owner_id(owner))
        .bind(id)
        .fetch_one(conn)
        .await?)
}

/// 把这些字段记为所有者认过的修改（值 = 当时表格里的值）。
pub(crate) async fn ack(
    tx: &mut PgConnection,
    owner: AccountId,
    id: i64,
    seen: &BTreeMap<String, String>,
) -> HResult<()> {
    if seen.is_empty() {
        return Ok(());
    }
    sqlx::query("UPDATE hephaestus.entry SET acked = acked || $3 WHERE owner_id = $1 AND id = $2")
        .bind(owner_id(owner))
        .bind(id)
        .bind(Json(seen))
        .execute(tx)
        .await?;
    Ok(())
}

/// 由 base 与修改算出有效值并写回（版本加一）。
pub(crate) async fn store(
    tx: &mut PgConnection,
    owner: AccountId,
    row: &Row,
    base: &Facts,
    overrides: &BTreeMap<String, String>,
    card: &RateCard,
) -> HResult<()> {
    let (f, basis) = entry::resolve(base, overrides, row.sourced(), card, row.estimate_cents)?;
    sqlx::query(
        "UPDATE hephaestus.entry SET base = $3, overrides = $4, date = $5::date, title = $6, job = $7, detail = $8,
                minutes = $9, team = $10, pay_cents = $11, pay_basis = $12, expense_cents = $13, expense_note = $14,
                estimate_cents = CASE WHEN $12 = 'estimate' THEN $11 ELSE estimate_cents END,
                version = version + 1, updated_at = now()
          WHERE owner_id = $1 AND id = $2",
    )
    .bind(owner_id(owner))
    .bind(row.id)
    .bind(Json(base))
    .bind(Json(overrides))
    .bind(f.date.to_string())
    .bind(&f.title)
    .bind(&f.job)
    .bind(&f.detail)
    .bind(f.minutes as i32)
    .bind(f.team as i32)
    .bind(f.pay)
    .bind(basis.as_str())
    .bind(f.expense)
    .bind(&f.expense_note)
    .execute(tx)
    .await?;
    Ok(())
}

/// 新建一个条目，返回 id。
pub(crate) async fn insert(
    tx: &mut PgConnection,
    owner: AccountId,
    stream: i64,
    source: Option<(i64, &str)>,
    base: &Facts,
    note: &str,
    card: &RateCard,
) -> HResult<i64> {
    let (f, basis) = entry::resolve(base, &BTreeMap::new(), source.is_some(), card, None)?;
    Ok(sqlx::query_scalar(
        "INSERT INTO hephaestus.entry (owner_id, stream_id, sheet_id, row_key, base, date, title, job, detail, minutes,
                team, pay_cents, pay_basis, expense_cents, expense_note, note, estimate_cents)
         VALUES ($1, $2, $3, $4, $5, $6::date, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
                 CASE WHEN $13 = 'estimate' THEN $12 END) RETURNING id",
    )
    .bind(owner_id(owner))
    .bind(stream)
    .bind(source.map(|s| s.0))
    .bind(source.map(|s| s.1))
    .bind(Json(base))
    .bind(f.date.to_string())
    .bind(&f.title)
    .bind(&f.job)
    .bind(&f.detail)
    .bind(f.minutes as i32)
    .bind(f.team as i32)
    .bind(f.pay)
    .bind(basis.as_str())
    .bind(f.expense)
    .bind(&f.expense_note)
    .bind(note)
    .fetch_one(tx)
    .await?)
}

// ───────────────────────────── 条目的接口 ─────────────────────────────

/// 给浏览器看的一条条目。
#[derive(Serialize)]
pub(crate) struct View {
    #[serde(serialize_with = "id_str")]
    id: i64,
    #[serde(serialize_with = "id_str")]
    version: i64,
    #[serde(serialize_with = "id_str")]
    stream_id: i64,
    date: String,
    title: String,
    job: String,
    detail: String,
    minutes: i32,
    team: i32,
    #[serde(with = "hephaestus_core::cents")]
    pay: Option<i64>,
    pay_basis: String,
    #[serde(with = "hephaestus_core::cents")]
    expense: Option<i64>,
    expense_note: String,
    note: String,
    state: EntryState,
    #[serde(serialize_with = "opt_id_str")]
    invoice_id: Option<i64>,
    invoice_number: Option<String>,
    /// 来自表格（否则是手工记的）。
    sourced: bool,
    /// 所有者改过的字段 → 表格里的值（同一种字符串写法）。
    changed: BTreeMap<String, String>,
    missing: bool,
    deleted: bool,
}

impl From<&Row> for View {
    fn from(r: &Row) -> Self {
        // 改过、表格里本来有值的字段都列出来（编辑时看得到表格的值，可一键恢复）；
        // 算不算“不一致”另看认没认过（列表筛选与概览）
        let changed = if r.sourced() {
            entry::conflicts(&r.base.0, &r.overrides.0, &BTreeMap::new())
                .into_iter()
                .map(|k| (k.to_owned(), entry::field(&r.base.0, k)))
                .collect()
        } else {
            BTreeMap::new()
        };
        Self {
            id: r.id,
            version: r.version,
            stream_id: r.stream_id,
            date: r.date.clone(),
            title: r.title.clone(),
            job: r.job.clone(),
            detail: r.detail.clone(),
            minutes: r.minutes,
            team: r.team,
            pay: r.pay_cents,
            pay_basis: r.pay_basis.clone(),
            expense: r.expense_cents,
            expense_note: r.expense_note.clone(),
            note: r.note.clone(),
            state: r.state(),
            invoice_id: r.invoice_id.filter(|_| r.invoice_status.as_deref() != Some("void")),
            invoice_number: r
                .invoice_number
                .clone()
                .filter(|_| r.invoice_status.as_deref() != Some("void")),
            sourced: r.sourced(),
            changed,
            missing: r.missing,
            deleted: r.deleted,
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ListReq {
    from: String,
    to: String,
    stream: String,
    state: String,
    q: String,
    deleted: bool,
    /// `日期|id`：上一页最后一条。
    cursor: String,
    limit: i64,
}

/// 按日期倒序（同一天按 id 倒序）的一页条目。
async fn list(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Params(q): Params<ListReq>) -> HResult<Out<Value>> {
    let limit = if q.limit == 0 { 100 } else { q.limit.clamp(1, 500) };
    let mut sql = format!("{SELECT_ROW} WHERE e.owner_id = $1 AND e.deleted = $2");
    let mut args: Vec<String> = Vec::new();
    let mut bind = |sql: &mut String, cond: &str, v: String| {
        args.push(v);
        sql.push_str(&cond.replace('?', &format!("${}", args.len() + 2)));
    };
    if !q.from.is_empty() {
        bind(&mut sql, " AND e.date >= ?::date", Day::parse(&q.from)?.to_string());
    }
    if !q.to.is_empty() {
        bind(&mut sql, " AND e.date <= ?::date", Day::parse(&q.to)?.to_string());
    }
    if !q.stream.is_empty() {
        bind(
            &mut sql,
            " AND e.stream_id = ?::bigint",
            parse_id(&q.stream)?.to_string(),
        );
    }
    if !q.q.is_empty() {
        let needle = text(&q.q, 100, "search")?.replace(['%', '_', '\\'], "");
        // 同一个参数用五次：`?` 全部换成同一个序号
        bind(
            &mut sql,
            " AND (e.title ILIKE ? OR e.job ILIKE ? OR e.detail ILIKE ? OR e.note ILIKE ? OR e.expense_note ILIKE ?)",
            format!("%{needle}%"),
        );
    }
    match q.state.as_str() {
        "" => {}
        "pending" => sql.push_str(" AND e.pay_basis = 'pending' AND (i.status IS NULL OR i.status = 'void')"),
        "unbilled" => sql.push_str(" AND e.pay_basis <> 'pending' AND (i.status IS NULL OR i.status = 'void')"),
        "drafted" => sql.push_str(" AND i.status = 'draft'"),
        "billed" => sql.push_str(" AND i.status = 'issued'"),
        "paid" => sql.push_str(" AND i.status = 'paid'"),
        // 与 entry::conflicts 同一条规则：只算表格里本来有值、又被改过的字段
        "changed" => sql.push_str(
            " AND (e.missing OR (e.row_key IS NOT NULL AND EXISTS (SELECT 1 FROM jsonb_each_text(e.overrides) o
                 WHERE coalesce(e.base->>o.key, '') <> ''
                   AND NOT (o.key = 'team' AND e.base->>'team' = '1')
                   AND NOT (o.key = 'minutes' AND e.base->>'minutes' = '0')
                   AND (e.acked->>o.key) IS DISTINCT FROM coalesce(e.base->>o.key, ''))))",
        ),
        _ => return Err(Error::invalid("unknown state filter").into()),
    }
    if !q.cursor.is_empty() {
        let (d, id) = q
            .cursor
            .split_once('|')
            .ok_or_else(|| Error::invalid("invalid cursor"))?;
        bind(&mut sql, " AND (e.date, e.id) < (?::date, ", Day::parse(d)?.to_string());
        bind(&mut sql, "?::bigint)", parse_id(id)?.to_string());
    }
    sql.push_str(&format!(" ORDER BY e.date DESC, e.id DESC LIMIT {}", limit + 1));
    let mut query = sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(sql))
        .bind(owner_id(ctx.owner))
        .bind(q.deleted);
    for a in &args {
        query = query.bind(a);
    }
    let mut conn = h.db.acquire().await?;
    let mut rows = query.fetch_all(&mut *conn).await?;
    let next = (rows.len() as i64 > limit).then(|| {
        rows.truncate(limit as usize);
        let last = rows.last().expect("limit ≥ 1");
        format!("{}|{}", last.date, last.id)
    });
    Ok(Out(json!({
        "items": rows.iter().map(View::from).collect::<Vec<_>>(),
        "next_cursor": next,
    })))
}

async fn read(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Path(id): Path<String>) -> HResult<Out<View>> {
    let mut conn = h.db.acquire().await?;
    Ok(Out(View::from(&load(&mut conn, ctx.owner, parse_id(&id)?).await?)))
}

#[derive(Deserialize)]
struct CreateReq {
    stream_id: String,
    facts: Facts,
    #[serde(default)]
    note: String,
}

async fn create(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Body(r): Body<CreateReq>) -> HResult<Out<View>> {
    let stream = parse_id(&r.stream_id)?;
    let facts = r.facts.checked()?;
    let note = text(&r.note, 2000, "note")?;
    let mut tx = h.write(ctx.owner).await?;
    let card = rate_card(&mut tx, ctx.owner, stream).await?;
    let id = insert(&mut tx, ctx.owner, stream, None, &facts, &note, &card).await?;
    let row = load(&mut tx, ctx.owner, id).await?;
    tx.commit().await?;
    Ok(Out(View::from(&row)))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct UpdateReq {
    /// 字段 → 新值（[`entry::apply`] 的写法）。对同步来的条目，写回表格里的值就是撤销修改。
    changes: BTreeMap<String, String>,
    note: Option<String>,
    stream_id: Option<String>,
}

async fn update(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Body(r): Body<UpdateReq>,
) -> HResult<Out<View>> {
    let id = parse_id(&id)?;
    if r.changes.len() > entry::FIELDS.len() {
        return Err(Error::invalid("too many changes").into());
    }
    let mut tx = h.write(ctx.owner).await?;
    let row = load(&mut tx, ctx.owner, id).await?;
    check_version(row.version, ctx.version)?;
    if row.deleted {
        return Err(Error::conflict("restore the entry before editing it").into());
    }
    let stream = match &r.stream_id {
        Some(s) => parse_id(s)?,
        None => row.stream_id,
    };
    if stream != row.stream_id {
        if row.sheet_id.is_some() {
            return Err(Error::conflict("entries from a sheet stay in the sheet's work type").into());
        }
        sqlx::query("UPDATE hephaestus.entry SET stream_id = $3 WHERE owner_id = $1 AND id = $2")
            .bind(owner_id(ctx.owner))
            .bind(id)
            .bind(stream)
            .execute(&mut *tx)
            .await?;
    }
    let card = rate_card(&mut tx, ctx.owner, stream).await?;
    let (base, overrides) = if row.sourced() {
        let mut o = row.overrides.0.clone();
        for (k, v) in &r.changes {
            if entry::field(&row.base.0, k) == *v {
                o.remove(k);
            } else {
                o.insert(k.clone(), v.clone());
            }
        }
        (row.base.0.clone(), o)
    } else {
        (entry::apply(&row.base.0, &r.changes)?, BTreeMap::new())
    };
    store(&mut tx, ctx.owner, &row, &base, &overrides, &card).await?;
    if row.sourced() {
        // 这次亲手改的字段：记下改的时候表格里是什么，以后表格不变就不再算不一致
        let seen: BTreeMap<String, String> = r
            .changes
            .keys()
            .filter(|k| overrides.contains_key(*k))
            .map(|k| (k.clone(), entry::field(&base, k)))
            .collect();
        ack(&mut tx, ctx.owner, id, &seen).await?;
    }
    if let Some(note) = &r.note {
        sqlx::query("UPDATE hephaestus.entry SET note = $3 WHERE owner_id = $1 AND id = $2")
            .bind(owner_id(ctx.owner))
            .bind(id)
            .bind(text(note, 2000, "note")?)
            .execute(&mut *tx)
            .await?;
    }
    let row = load(&mut tx, ctx.owner, id).await?;
    tx.commit().await?;
    Ok(Out(View::from(&row)))
}

/// 移入回收站。在草稿上的从草稿上拿下；在已开出的发票上的不能删（先作废发票）。
async fn remove(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Path(id): Path<String>) -> HResult<Out<View>> {
    let id = parse_id(&id)?;
    let mut tx = h.write(ctx.owner).await?;
    let row = load(&mut tx, ctx.owner, id).await?;
    check_version(row.version, ctx.version)?;
    if matches!(row.invoice_status.as_deref(), Some("issued" | "paid")) {
        return Err(Error::conflict("this entry is on an issued invoice; void the invoice first").into());
    }
    trash(&mut tx, ctx.owner, id, true).await?;
    let row = load(&mut tx, ctx.owner, id).await?;
    tx.commit().await?;
    Ok(Out(View::from(&row)))
}

async fn restore(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Path(id): Path<String>) -> HResult<Out<View>> {
    let id = parse_id(&id)?;
    let mut tx = h.write(ctx.owner).await?;
    let row = load(&mut tx, ctx.owner, id).await?;
    check_version(row.version, ctx.version)?;
    trash(&mut tx, ctx.owner, id, false).await?;
    let row = load(&mut tx, ctx.owner, id).await?;
    tx.commit().await?;
    Ok(Out(View::from(&row)))
}

async fn trash(tx: &mut PgConnection, owner: AccountId, id: i64, deleted: bool) -> HResult<()> {
    sqlx::query(
        "UPDATE hephaestus.entry SET deleted = $3, version = version + 1, updated_at = now(),
                invoice_id = CASE WHEN $3 THEN NULL ELSE invoice_id END
          WHERE owner_id = $1 AND id = $2",
    )
    .bind(owner_id(owner))
    .bind(id)
    .bind(deleted)
    .execute(tx)
    .await?;
    Ok(())
}

/// CSV 导出（UTF-8 带 BOM，Excel 直接打开不乱码）。以 = + - @ 开头的文本前面加 `'`，防公式注入。
async fn export(State(h): State<Arc<Hephaestus>>, ctx: Ctx) -> HResult<impl IntoResponse> {
    let mut conn = h.db.acquire().await?;
    let names: BTreeMap<i64, String> = streams(&mut conn, ctx.owner)
        .await?
        .into_iter()
        .map(|s| (s.id, s.name))
        .collect();
    let rows: Vec<Row> = sqlx::query_as(sql!(
        "{SELECT_ROW} WHERE e.owner_id = $1 AND NOT e.deleted ORDER BY e.date, e.id"
    ))
    .bind(owner_id(ctx.owner))
    .fetch_all(&mut *conn)
    .await?;
    let cell = |s: &str| {
        let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
            format!("'{s}")
        } else {
            s.to_owned()
        };
        if s.contains([',', '"', '\n', '\r']) {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s
        }
    };
    let money = |v: Option<i64>| v.map(plain_money).unwrap_or_default();
    let mut out = String::from(
        "\u{feff}date,work type,title,job,detail,hours,team,pay,pay basis,expense,expense note,note,state,invoice\r\n",
    );
    for r in &rows {
        let state = serde_json::to_value(r.state())
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        let fields = [
            r.date.clone(),
            names.get(&r.stream_id).cloned().unwrap_or_default(),
            r.title.clone(),
            r.job.clone(),
            r.detail.clone(),
            format!("{:.2}", f64::from(r.minutes) / 60.0),
            r.team.to_string(),
            money(r.pay_cents),
            r.pay_basis.clone(),
            money(r.expense_cents),
            r.expense_note.clone(),
            r.note.clone(),
            state,
            r.invoice_number
                .clone()
                .filter(|_| r.invoice_status.as_deref() != Some("void"))
                .unwrap_or_default(),
        ];
        out.push_str(&fields.iter().map(|f| cell(f)).collect::<Vec<_>>().join(","));
        out.push_str("\r\n");
    }
    Ok((
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"hephaestus-entries.csv\"",
            ),
        ],
        out,
    ))
}

// ───────────────────────────── 概览 ─────────────────────────────

#[derive(Deserialize, Default)]
#[serde(default)]
struct OverviewReq {
    /// `YYYY-MM`；空 = 今天所在的月。
    month: String,
    /// 浏览器的本地日期，判断逾期用；空 = UTC 今天。
    today: String,
}

#[derive(sqlx::FromRow)]
struct InvoiceSum {
    status: String,
    total_cents: i64,
    due_date: Option<String>,
    paid_on: Option<String>,
    paid_cents: Option<i64>,
}

async fn overview(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Params(q): Params<OverviewReq>) -> HResult<Out<Value>> {
    let today = if q.today.is_empty() {
        utc_today()
    } else {
        Day::parse(&q.today)?
    };
    let month = if q.month.is_empty() {
        today.month_start()
    } else {
        Day::parse_month(&q.month)?
    };
    let mut conn = h.db.acquire().await?;
    let rows: Vec<(Row, bool)> = {
        let rows: Vec<Row> = sqlx::query_as(sql!("{SELECT_ROW} WHERE e.owner_id = $1 AND NOT e.deleted"))
            .bind(owner_id(ctx.owner))
            .fetch_all(&mut *conn)
            .await?;
        let billable: BTreeMap<i64, bool> = streams(&mut conn, ctx.owner)
            .await?
            .into_iter()
            .map(|s| (s.id, s.billable && s.client_id.is_some()))
            .collect();
        rows.into_iter()
            .map(|r| {
                let b = billable.get(&r.stream_id).copied().unwrap_or(true);
                (r, b)
            })
            .collect()
    };
    let lines: Vec<(Line, i64, bool)> = rows
        .iter()
        .filter_map(|(r, billable)| {
            Some((
                Line {
                    date: Day::parse(&r.date).ok()?,
                    minutes: i64::from(r.minutes),
                    pay: r.pay_cents,
                    basis: r.basis(),
                    expense: r.expense_cents,
                    state: r.state(),
                },
                r.stream_id,
                *billable,
            ))
        })
        .collect();
    let in_month: Vec<&Line> = lines
        .iter()
        .map(|(l, _, _)| l)
        .filter(|l| l.date >= month && l.date < month.next_month())
        .collect();
    let figures = Figures::of(in_month.iter().copied());
    let mut by_stream: BTreeMap<i64, Figures> = BTreeMap::new();
    for (l, s, _) in &lines {
        if l.date >= month && l.date < month.next_month() {
            by_stream.entry(*s).or_default().add(l);
        }
    }
    let unbilled = lines
        .iter()
        .filter(|(l, _, billable)| *billable && l.state == EntryState::Unbilled)
        .fold((0i64, 0i64), |(n, sum), (l, _, _)| {
            (n + 1, sum + l.pay.unwrap_or(0) + l.expense.unwrap_or(0))
        });
    let pending = lines.iter().filter(|(l, _, _)| l.state == EntryState::Pending).count();
    let changed = rows
        .iter()
        .filter(|(r, _)| {
            r.missing || (r.sourced() && !entry::conflicts(&r.base.0, &r.overrides.0, &r.acked.0).is_empty())
        })
        .count();
    // 开票在月初：上个月（及更早）的工作核对完、表里填了实际才开。本月的只是进行中，不催；
    // 更早的还是估算的，提醒去表里填实际
    let this_month = today.month_start();
    let open: Vec<&Line> = lines
        .iter()
        .filter(|(l, _, billable)| *billable && l.state == EntryState::Unbilled)
        .map(|(l, _, _)| l)
        .collect();
    let sum = |ls: &[&&Line]| {
        ls.iter()
            .map(|l| l.pay.unwrap_or(0) + l.expense.unwrap_or(0))
            .sum::<i64>()
    };
    let ready: Vec<&&Line> = open
        .iter()
        .filter(|l| l.date < this_month && l.basis != Basis::Estimate)
        .collect();
    let waiting = open
        .iter()
        .filter(|l| l.date < this_month && l.basis == Basis::Estimate)
        .count();
    let current: Vec<&&Line> = open.iter().filter(|l| l.date >= this_month).collect();

    let invoices: Vec<InvoiceSum> = sqlx::query_as(
        "SELECT status, total_cents, due_date::text AS due_date, paid_on::text AS paid_on, paid_cents
           FROM hephaestus.invoice WHERE owner_id = $1 AND status <> 'void'",
    )
    .bind(owner_id(ctx.owner))
    .fetch_all(&mut *conn)
    .await?;
    let issued: Vec<&InvoiceSum> = invoices.iter().filter(|i| i.status == "issued").collect();
    let outstanding: i64 = issued.iter().map(|i| i.total_cents).sum();
    let overdue: Vec<&&InvoiceSum> = issued
        .iter()
        .filter(|i| {
            i.due_date
                .as_deref()
                .and_then(|d| Day::parse(d).ok())
                .is_some_and(|d| d < today)
        })
        .collect();
    let drafts = invoices.iter().filter(|i| i.status == "draft").count();

    // 最近 12 个月：做了多少（按工作月）与收到多少（按收款月；日期不详的不进任何一个月）
    let only_lines: Vec<Line> = lines.iter().map(|(l, _, _)| l.clone()).collect();
    let months: Vec<Value> = entry::months(&only_lines, month, 12)
        .into_iter()
        .map(|(key, f)| {
            let received: i64 = invoices
                .iter()
                .filter(|i| i.paid_on.as_deref().is_some_and(|d| d.starts_with(&key)))
                .map(|i| i.paid_cents.unwrap_or(0))
                .sum();
            json!({ "month": key, "services": f.services.to_string(), "estimated": f.estimated.to_string(),
                    "expenses": f.expenses.to_string(),
                    "received": received.to_string() })
        })
        .collect();
    // 按天：所选月份最后一天往前 26 周，给趋势（日、周）与日历；只列有工作的日子
    let last = month.next_month().plus_days(-1);
    let first = last.plus_days(-181);
    let mut by_day: BTreeMap<Day, Figures> = BTreeMap::new();
    for (l, _, _) in &lines {
        if l.date >= first && l.date <= last {
            by_day.entry(l.date).or_default().add(l);
        }
    }
    let days: Vec<Value> = by_day
        .into_iter()
        .map(|(d, f)| {
            json!({ "date": d.to_string(), "services": f.services.to_string(), "estimated": f.estimated.to_string(),
                    "expenses": f.expenses.to_string(), "minutes": f.minutes, "entries": f.entries, "pending": f.pending })
        })
        .collect();
    let profile = profile(&mut conn, ctx.owner).await?;
    // 税由付款方代扣：这个月的服务报酬里会被扣掉多少，到手多少（报销不扣税）
    let set_aside = (i128::from(figures.services) * i128::from(profile.tax_bps) / 10_000) as i64;
    let take_home = figures.services - set_aside + figures.expenses;
    Ok(Out(json!({
        "month": month.month_key(),
        "figures": figures,
        "set_aside": set_aside.to_string(),
        "withheld": set_aside.to_string(),
        "take_home": take_home.to_string(),
        "from": first.to_string(),
        "days": days,
        "tax_bps": profile.tax_bps,
        "streams": by_stream.into_iter().map(|(id, f)| json!({ "stream_id": id.to_string(), "figures": f })).collect::<Vec<_>>(),
        "unbilled": { "entries": unbilled.0, "amount": unbilled.1.to_string(),
                      "ready": ready.len(), "ready_amount": sum(&ready).to_string(),
                      "waiting": waiting,
                      "current": current.len(), "current_amount": sum(&current).to_string() },
        "outstanding": { "invoices": issued.len(), "amount": outstanding.to_string(),
                         "overdue": overdue.len(), "overdue_amount": overdue.iter().map(|i| i.total_cents).sum::<i64>().to_string() },
        "pending": pending,
        "changed": changed,
        "drafts": drafts,
        "months": months,
    })))
}

pub(crate) fn utc_today() -> Day {
    let d = time::OffsetDateTime::now_utc().date();
    Day::from_ymd(d.year(), u8::from(d.month()).into(), d.day().into()).expect("valid date")
}

/// 行键的前缀（不含序号），供同步认领手工条目。与 `sheet::row_stem` 相同。
pub(crate) fn stem_of(r: &Row) -> String {
    format!("{}|{}|{}", r.date, fold(&r.title), fold(&r.job))
}
