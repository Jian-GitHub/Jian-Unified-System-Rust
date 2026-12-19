//! 工作记录与报表：创建、列表、编辑、归档、覆盖、修订历史；汇总、日历、序列与 CSV 导出。

use std::sync::Arc;

use apollo::http::activity;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::{delete, get, patch, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hephaestus_core::record::{
    Change, Data, Filter, Period, Record, Summary, check_reason, export_csv, periods, total,
};
use hephaestus_core::{Error, check_version, parse_id};
use jus_kernel::AccountId;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgConnection, Postgres, QueryBuilder};

use crate::{Body, Ctx, HError, HResult, Hephaestus, Out, Params, owner_id};

pub fn routes() -> Router<Arc<Hephaestus>> {
    Router::new()
        .route(
            "/api/v1/work-records",
            activity("hephaestus.record.create", post(create)).merge(activity("hephaestus.record.list", get(list))),
        )
        .route(
            "/api/v1/work-records/{id}",
            activity("hephaestus.record.read", get(get_one)).merge(activity("hephaestus.record.update", patch(update))),
        )
        .route(
            "/api/v1/work-records/{id}/archive",
            activity("hephaestus.record.archive", post(archive)),
        )
        .route(
            "/api/v1/work-records/{id}/restore",
            activity("hephaestus.record.restore", post(restore)),
        )
        .route(
            "/api/v1/work-records/{id}/overrides/{field}",
            activity("hephaestus.record.clear_override", delete(clear_override)),
        )
        .route(
            "/api/v1/work-records/{id}/revisions",
            activity("hephaestus.record.revisions", get(revisions)),
        )
        .route(
            "/api/v1/income-summary",
            activity("hephaestus.report.summary", get(summary)),
        )
        .route(
            "/api/v1/income-calendar",
            activity("hephaestus.report.calendar", get(calendar)),
        )
        .route(
            "/api/v1/income-series",
            activity("hephaestus.report.series", get(series)),
        )
        .route(
            "/api/v1/income-export.csv",
            activity("hephaestus.report.export", get(export)),
        )
}

// ───────────────────────────── 存储 ─────────────────────────────

fn decode(snapshot: Value) -> HResult<Record> {
    serde_json::from_value(snapshot).map_err(HError::unavailable)
}

pub(crate) async fn load(tx: &mut PgConnection, owner: AccountId, id: i64) -> HResult<Record> {
    let snapshot: Value =
        sqlx::query_scalar("SELECT snapshot FROM hephaestus.work_record WHERE owner_id = $1 AND id = $2")
            .bind(owner_id(owner))
            .bind(id)
            .fetch_one(tx)
            .await?;
    decode(snapshot)
}

#[derive(Serialize)]
struct Revision<'a> {
    #[serde(with = "hephaestus_core::record::int_str")]
    version: i64,
    action: &'a str,
    reason: &'a str,
    before: Option<&'a Record>,
    after: &'a Record,
    created_at: String,
}

/// 保存一条记录并写下修订。`before` 为 None 是新建；否则按它的版本做乐观锁。
pub(crate) async fn save(
    tx: &mut PgConnection,
    owner: AccountId,
    r: &mut Record,
    before: Option<&Record>,
    action: &str,
    reason: &str,
) -> HResult<()> {
    r.refresh()?;
    check_reason(reason)?;
    match before {
        None => {
            r.id = sqlx::query_scalar("SELECT nextval(pg_get_serial_sequence('hephaestus.work_record', 'id'))")
                .fetch_one(&mut *tx)
                .await?;
            r.version = 1;
        }
        Some(b) => r.version = b.version + 1,
    }
    let date = time::Date::parse(
        &r.data.service_date,
        time::macros::format_description!("[year]-[month]-[day]"),
    )
    .map_err(HError::unavailable)?;
    let (source, key) = if r.source_id == 0 {
        (None, None)
    } else {
        (Some(r.source_id), Some(r.source_key.as_str()))
    };
    let snapshot = serde_json::to_value(&*r).map_err(HError::unavailable)?;
    let d = &r.data;
    let mut q = QueryBuilder::<Postgres>::new("");
    if before.is_none() {
        q.push(
            "INSERT INTO hephaestus.work_record (id, owner_id, version, source_id, source_key, service_date, job_type,
             customer, detail, note, team_size, gross_cents, expense_cents, archived, snapshot) VALUES (",
        );
        let mut v = q.separated(", ");
        v.push_bind(r.id)
            .push_bind(owner_id(owner))
            .push_bind(r.version)
            .push_bind(source)
            .push_bind(key);
        v.push_bind(date)
            .push_bind(&d.job_type)
            .push_bind(&d.customer)
            .push_bind(&d.detail)
            .push_bind(&d.note);
        v.push_bind(d.team_size as i32)
            .push_bind(d.gross)
            .push_bind(d.expense)
            .push_bind(r.archived);
        v.push_bind(&snapshot);
        q.push(")");
    } else {
        q.push("UPDATE hephaestus.work_record SET version = ")
            .push_bind(r.version);
        q.push(", source_id = ")
            .push_bind(source)
            .push(", source_key = ")
            .push_bind(key);
        q.push(", service_date = ")
            .push_bind(date)
            .push(", job_type = ")
            .push_bind(&d.job_type);
        q.push(", customer = ")
            .push_bind(&d.customer)
            .push(", detail = ")
            .push_bind(&d.detail);
        q.push(", note = ")
            .push_bind(&d.note)
            .push(", team_size = ")
            .push_bind(d.team_size as i32);
        q.push(", gross_cents = ")
            .push_bind(d.gross)
            .push(", expense_cents = ")
            .push_bind(d.expense);
        q.push(", archived = ")
            .push_bind(r.archived)
            .push(", snapshot = ")
            .push_bind(&snapshot);
        q.push(" WHERE owner_id = ")
            .push_bind(owner_id(owner))
            .push(" AND id = ")
            .push_bind(r.id);
        q.push(" AND version = ").push_bind(r.version - 1);
    }
    if q.build().execute(&mut *tx).await?.rows_affected() != 1 {
        return Err(Error::stale().into());
    }
    let revision = Revision {
        version: r.version,
        action,
        reason,
        before,
        after: r,
        created_at: Hephaestus::now(),
    };
    sqlx::query("INSERT INTO hephaestus.revision (record_id, version, snapshot) VALUES ($1, $2, $3)")
        .bind(r.id)
        .bind(r.version)
        .bind(serde_json::to_value(&revision).map_err(HError::unavailable)?)
        .execute(&mut *tx)
        .await?;
    Ok(())
}

/// 按筛选条件取记录。排序与分页在数据库里做；`limit` 为 None 时取全部（报表用，上限 100000）。
pub(crate) async fn query(
    h: &Hephaestus,
    owner: AccountId,
    f: &Filter,
    page: Option<(i64, i64)>,
) -> HResult<Vec<Record>> {
    let mut q = QueryBuilder::<Postgres>::new("SELECT snapshot FROM hephaestus.work_record WHERE owner_id = ");
    q.push_bind(owner_id(owner));
    if f.archived != "all" {
        q.push(" AND archived = ").push_bind(f.archived == "archived");
    }
    let day = |s: &str| time::Date::parse(s, time::macros::format_description!("[year]-[month]-[day]")).ok();
    if let Some(from) = day(&f.from) {
        q.push(" AND service_date >= ").push_bind(from);
    }
    if let Some(to) = day(&f.to) {
        q.push(" AND service_date <= ").push_bind(to);
    }
    if !f.kind.is_empty() {
        q.push(" AND job_type = ").push_bind(&f.kind);
    }
    match f.team.as_str() {
        "solo" => q.push(" AND team_size = 1"),
        "team" => q.push(" AND team_size > 1"),
        _ => &mut q,
    };
    if !f.search.is_empty() {
        let needle = f.search.to_lowercase();
        q.push(" AND (strpos(lower(customer), ").push_bind(needle.clone());
        q.push(") > 0 OR strpos(lower(detail), ").push_bind(needle.clone());
        q.push(") > 0 OR strpos(lower(note), ").push_bind(needle).push(") > 0)");
    }
    q.push(" ORDER BY ");
    match f.sort.as_str() {
        "date-asc" => q.push("service_date ASC, id ASC"),
        "gross-desc" => q.push("gross_cents DESC NULLS LAST, id DESC"),
        "cash-desc" => q
            .push("(gross_cents - floor((gross_cents * ")
            .push_bind(f.rate())
            .push(" + 5000) / 10000) + expense_cents) DESC NULLS LAST, id DESC"),
        _ => q.push("service_date DESC, id DESC"),
    };
    let (limit, offset) = page.unwrap_or((100_001, 0));
    q.push(" LIMIT ").push_bind(limit).push(" OFFSET ").push_bind(offset);
    let rows: Vec<Value> = q.build_query_scalar().fetch_all(&h.db).await?;
    rows.into_iter().map(decode).collect()
}

/// 报表用：同一筛选下的全部记录。
async fn all(h: &Hephaestus, owner: AccountId, f: &Filter) -> HResult<Vec<Record>> {
    f.validate()?;
    let rows = query(h, owner, f, None).await?;
    if rows.len() > 100_000 {
        return Err(Error::invalid("narrow range to 100000 records").into());
    }
    Ok(rows)
}

// ───────────────────────────── 记录 ─────────────────────────────

#[derive(Deserialize, Serialize, Default)]
#[serde(default)]
struct CreateReq {
    data: Data,
}

async fn create(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Body(req): Body<CreateReq>) -> HResult<Out<Record>> {
    let data = req.data;
    let r = h
        .command(&ctx, "record.create", true, &data, async |tx| {
            let mut r = Record::new(data.clone());
            save(tx, ctx.owner, &mut r, None, "created", "").await?;
            Ok(r)
        })
        .await?;
    Ok(Out(r))
}

#[derive(Serialize, Deserialize)]
struct Cursor {
    offset: i64,
    hash: String,
}

async fn list(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Params(f): Params<Filter>) -> HResult<Out<Value>> {
    f.validate()?;
    let offset = if f.cursor.is_empty() {
        0
    } else {
        let c: Cursor = URL_SAFE_NO_PAD
            .decode(&f.cursor)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .filter(|c: &Cursor| (0..=100_000).contains(&c.offset))
            .ok_or_else(|| Error::invalid("invalid cursor"))?;
        if c.hash != f.fingerprint() {
            return Err(Error::invalid("cursor belongs to a different query").into());
        }
        c.offset
    };
    let limit = f.limit();
    let mut items = query(&h, ctx.owner, &f, Some((limit + 1, offset))).await?;
    let mut next = String::new();
    if items.len() as i64 > limit {
        items.truncate(limit as usize);
        let c = Cursor {
            offset: offset + limit,
            hash: f.fingerprint(),
        };
        next = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&c).map_err(HError::unavailable)?);
    }
    Ok(Out(json!({ "items": items, "next_cursor": next })))
}

async fn get_one(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Path(id): Path<String>) -> HResult<Out<Record>> {
    let id = parse_id(&id)?;
    let mut conn = h.db.acquire().await?;
    Ok(Out(load(&mut conn, ctx.owner, id).await?))
}

#[derive(Deserialize, Serialize, Default)]
#[serde(default)]
struct UpdateReq {
    changes: Vec<Change>,
    reason: String,
}

/// 记录的一次状态变化：读出、核对 If-Match、改、保存，整个过程在一条幂等命令里。
async fn mutate(
    h: &Hephaestus,
    ctx: &Ctx,
    id: &str,
    action: &'static str,
    reason: &str,
    change: impl FnOnce(&mut Record) -> hephaestus_core::Result<()>,
    input: &impl Serialize,
) -> HResult<Out<Record>> {
    let id = parse_id(id)?;
    let version = ctx.version;
    let input = json!({ "id": id, "version": version, "action": action, "input": input });
    let r = h
        .command(ctx, &format!("record.{action}"), false, &input, async |tx| {
            let mut r = load(tx, ctx.owner, id).await?;
            check_version(r.version, version)?;
            let before = r.clone();
            change(&mut r)?;
            save(tx, ctx.owner, &mut r, Some(&before), action, reason).await?;
            Ok(r)
        })
        .await?;
    Ok(Out(r))
}

async fn update(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Body(req): Body<UpdateReq>,
) -> HResult<Out<Record>> {
    mutate(
        &h,
        &ctx,
        &id,
        "updated",
        &req.reason,
        |r| r.edit(&req.changes, &req.reason),
        &req,
    )
    .await
}

async fn archive(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Path(id): Path<String>) -> HResult<Out<Record>> {
    mutate(
        &h,
        &ctx,
        &id,
        "archived",
        "",
        |r| {
            r.archived = true;
            Ok(())
        },
        &(),
    )
    .await
}

async fn restore(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Path(id): Path<String>) -> HResult<Out<Record>> {
    mutate(
        &h,
        &ctx,
        &id,
        "restored",
        "",
        |r| {
            r.archived = false;
            Ok(())
        },
        &(),
    )
    .await
}

#[derive(Deserialize, Serialize, Default)]
#[serde(default)]
struct ReasonReq {
    reason: String,
}

async fn clear_override(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    Path((id, field)): Path<(String, String)>,
    Body(req): Body<ReasonReq>,
) -> HResult<Out<Record>> {
    let input = json!({ "field": field, "reason": req.reason });
    mutate(
        &h,
        &ctx,
        &id,
        "override-cleared",
        &req.reason,
        |r| r.clear_override(&field, &req.reason),
        &input,
    )
    .await
}

async fn revisions(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Path(id): Path<String>) -> HResult<Out<Value>> {
    let id = parse_id(&id)?;
    let mut conn = h.db.acquire().await?;
    load(&mut conn, ctx.owner, id).await?;
    let items: Vec<Value> = sqlx::query_scalar(
        "SELECT snapshot FROM hephaestus.revision WHERE record_id = $1 ORDER BY version DESC LIMIT 1000",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    Ok(Out(json!({ "items": items })))
}

// ───────────────────────────── 报表 ─────────────────────────────

async fn summary(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Params(f): Params<Filter>) -> HResult<Out<Summary>> {
    Ok(Out(total(&all(&h, ctx.owner, &f).await?, f.rate())?))
}

#[derive(Serialize)]
struct PeriodList {
    items: Vec<Period>,
}

async fn calendar(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Params(f): Params<Filter>) -> HResult<Out<PeriodList>> {
    let items = periods(&all(&h, ctx.owner, &f).await?, &f, true)?;
    Ok(Out(PeriodList { items }))
}

async fn series(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Params(f): Params<Filter>) -> HResult<Out<PeriodList>> {
    let items = periods(&all(&h, ctx.owner, &f).await?, &f, false)?;
    Ok(Out(PeriodList { items }))
}

async fn export(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Params(f): Params<Filter>) -> HResult<impl IntoResponse> {
    let csv = export_csv(&all(&h, ctx.owner, &f).await?, f.rate())?;
    Ok((
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"income.csv\""),
        ],
        csv,
    ))
}
