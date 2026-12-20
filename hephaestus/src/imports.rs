//! 导入：来源、上传、映射预览、逐行审阅、提交、取消、回收站，以及经 Apollo 读取 Google Sheets。

use std::sync::Arc;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Multipart, Path, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post, put};
use hephaestus_core::import::{self, Batch, Grid, Known, Mapping, Needs};
use hephaestus_core::record::Record;
use hephaestus_core::{Error, go_hash, parse_id};
use hermes::http::{AppError, activity};
use jus_contracts::internal::SheetsReply;
use jus_kernel::AccountId;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;

use crate::link::SheetsAction;
use crate::records::save;
use crate::session::read_cookie;
use crate::{Body, Ctx, HError, HResult, Hephaestus, Out, Params, owner_id};

pub fn routes() -> Router<Arc<Hephaestus>> {
    Router::new()
        .route(
            "/api/v1/sources",
            activity("hephaestus.source.create", post(create_source))
                .merge(activity("hephaestus.source.list", get(list_sources))),
        )
        .route(
            "/api/v1/sources/{id}",
            activity("hephaestus.source.delete", delete(delete_source)),
        )
        .route(
            "/api/v1/imports",
            activity(
                "hephaestus.import.upload",
                post(stage).layer(DefaultBodyLimit::max(crate::files::MAX_FILE + (1 << 20))),
            )
            .merge(activity("hephaestus.import.list", get(list_batches))),
        )
        .route(
            "/api/v1/imports/{id}",
            activity("hephaestus.import.read", get(get_batch)),
        )
        .route(
            "/api/v1/imports/{id}/trash",
            activity("hephaestus.import.trash", post(trash)),
        )
        .route(
            "/api/v1/imports/{id}/sheet",
            activity("hephaestus.import.sheet", get(read_sheet)),
        )
        .route(
            "/api/v1/imports/{id}/mapping",
            activity("hephaestus.import.map", put(preview)),
        )
        .route(
            "/api/v1/imports/{id}/rows",
            activity("hephaestus.import.rows", get(rows)),
        )
        .route(
            "/api/v1/imports/{id}/commit",
            activity("hephaestus.import.commit", post(commit)),
        )
        .route(
            "/api/v1/imports/{id}/cancel",
            activity("hephaestus.import.cancel", post(cancel)),
        )
        .route(
            "/api/v1/google/status",
            activity("hephaestus.google.status", get(google_status)),
        )
        .route(
            "/api/v1/google/connect",
            activity("hephaestus.google.connect", post(google_connect)),
        )
        .route(
            "/api/v1/google/disconnect",
            activity("hephaestus.google.disconnect", post(google_disconnect)),
        )
        .route(
            "/api/v1/google/callback",
            activity("hephaestus.google.callback", get(google_callback)),
        )
        .route(
            "/api/v1/google/imports",
            activity("hephaestus.import.google", post(google_stage)),
        )
}

// ───────────────────────────── 存储 ─────────────────────────────

#[derive(Serialize, Deserialize)]
struct Source {
    #[serde(with = "hephaestus_core::record::int_str")]
    id: i64,
    label: String,
    kind: String,
}

async fn source(tx: &mut PgConnection, owner: AccountId, id: i64) -> HResult<Source> {
    let label: String =
        sqlx::query_scalar("SELECT label FROM hephaestus.source WHERE owner_id = $1 AND id = $2 AND NOT deleted")
            .bind(owner_id(owner))
            .bind(id)
            .fetch_one(tx)
            .await?;
    Ok(Source {
        id,
        label,
        kind: "manual_file".into(),
    })
}

async fn load_batch(tx: &mut PgConnection, owner: AccountId, id: i64) -> HResult<Batch> {
    let snapshot: Value =
        sqlx::query_scalar("SELECT snapshot FROM hephaestus.import_batch WHERE owner_id = $1 AND id = $2")
            .bind(owner_id(owner))
            .bind(id)
            .fetch_one(tx)
            .await?;
    serde_json::from_value(snapshot).map_err(HError::unavailable)
}

async fn save_batch(tx: &mut PgConnection, owner: AccountId, b: &mut Batch) -> HResult<()> {
    if b.id == 0 {
        b.id = sqlx::query_scalar("SELECT nextval(pg_get_serial_sequence('hephaestus.import_batch', 'id'))")
            .fetch_one(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO hephaestus.import_batch (id, owner_id, source_id, content_hash, snapshot)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(b.id)
        .bind(owner_id(owner))
        .bind(b.source_id)
        .bind(&b.content_hash)
        .bind(serde_json::to_value(&*b).map_err(HError::unavailable)?)
        .execute(tx)
        .await?;
    } else {
        sqlx::query("UPDATE hephaestus.import_batch SET snapshot = $3 WHERE owner_id = $1 AND id = $2")
            .bind(owner_id(owner))
            .bind(b.id)
            .bind(serde_json::to_value(&*b).map_err(HError::unavailable)?)
            .execute(tx)
            .await?;
    }
    Ok(())
}

/// 预览与提交要看的现有记录，一次查完交给内核。
async fn known(tx: &mut PgConnection, owner: AccountId, source: i64, needs: &Needs) -> HResult<Known> {
    let dates: Vec<time::Date> = needs
        .dates
        .iter()
        .filter_map(|d| time::Date::parse(d, time::macros::format_description!("[year]-[month]-[day]")).ok())
        .collect();
    let rows: Vec<Value> = sqlx::query_scalar(
        "SELECT snapshot FROM hephaestus.work_record WHERE owner_id = $1
           AND (id = ANY($2) OR (source_id = $3 AND source_key = ANY($4)) OR service_date = ANY($5))
         FOR UPDATE",
    )
    .bind(owner_id(owner))
    .bind(&needs.ids)
    .bind(source)
    .bind(&needs.source_keys)
    .bind(&dates)
    .fetch_all(tx)
    .await?;
    let records = rows
        .into_iter()
        .map(|v| serde_json::from_value::<Record>(v).map_err(HError::unavailable))
        .collect::<HResult<_>>()?;
    Ok(Known { records })
}

// ───────────────────────────── 来源 ─────────────────────────────

#[derive(Deserialize, Default)]
#[serde(default)]
struct SourceReq {
    label: String,
}

async fn create_source(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Body(req): Body<SourceReq>) -> HResult<Out<Source>> {
    let label = req.label.trim().to_owned();
    if label.is_empty() || label.len() > 200 {
        return Err(Error::invalid("source label is required, max 200 bytes").into());
    }
    let s = h
        .command(&ctx, "source.create", true, &label, async |tx| {
            let id: i64 =
                sqlx::query_scalar("INSERT INTO hephaestus.source (owner_id, label) VALUES ($1, $2) RETURNING id")
                    .bind(owner_id(ctx.owner))
                    .bind(&label)
                    .fetch_one(tx)
                    .await?;
            Ok(Source {
                id,
                label: label.clone(),
                kind: "manual_file".into(),
            })
        })
        .await?;
    Ok(Out(s))
}

async fn list_sources(State(h): State<Arc<Hephaestus>>, ctx: Ctx) -> HResult<Out<Value>> {
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT id, label FROM hephaestus.source WHERE owner_id = $1 AND NOT deleted ORDER BY id DESC LIMIT 1000",
    )
    .bind(owner_id(ctx.owner))
    .fetch_all(&h.db)
    .await?;
    let items: Vec<Source> = rows
        .into_iter()
        .map(|(id, label)| Source {
            id,
            label,
            kind: "manual_file".into(),
        })
        .collect();
    Ok(Out(json!({ "items": items })))
}

/// 删除来源只是隐藏它：已导入的记录与历史都保留。
async fn delete_source(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Path(id): Path<String>) -> HResult<Out<Value>> {
    let id = parse_id(&id)?;
    h.command(&ctx, "source.delete", true, &id, async |tx| {
        source(tx, ctx.owner, id).await?;
        sqlx::query("UPDATE hephaestus.source SET deleted = TRUE WHERE owner_id = $1 AND id = $2")
            .bind(owner_id(ctx.owner))
            .bind(id)
            .execute(tx)
            .await?;
        Ok(json!({}))
    })
    .await
    .map(Out)
}

// ───────────────────────────── 上传与批次 ─────────────────────────────

/// 新建批次；同一来源、同一内容且仍可编辑的批次直接复用。
async fn stage_grid(
    h: &Hephaestus,
    ctx: &Ctx,
    source_id: i64,
    grid: Grid,
    hash: String,
    origin: Batch,
) -> HResult<Value> {
    let input = (source_id, hash.clone());
    h.command(ctx, "import.stage", true, &input, async |tx| {
        source(tx, ctx.owner, source_id).await?;
        let reusable: Option<Value> = sqlx::query_scalar(
            "SELECT snapshot FROM hephaestus.import_batch
             WHERE owner_id = $1 AND source_id = $2 AND content_hash = $3
               AND snapshot->>'status' IN ('uploaded', 'awaiting_review') AND NOT (snapshot->>'deleted')::boolean
             ORDER BY id DESC LIMIT 1",
        )
        .bind(owner_id(ctx.owner))
        .bind(source_id)
        .bind(&hash)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(v) = reusable {
            let b: Batch = serde_json::from_value(v).map_err(HError::unavailable)?;
            return Ok(b.view());
        }
        let mut b = Batch::new(source_id, grid, hash, Hephaestus::now());
        b.filename = origin.filename;
        b.spreadsheet = origin.spreadsheet;
        b.range = origin.range;
        save_batch(tx, ctx.owner, &mut b).await?;
        Ok(b.view())
    })
    .await
}

/// multipart：一个 `source_id` 字段和一个 `file` 文件。
async fn stage(State(h): State<Arc<Hephaestus>>, ctx: Ctx, mut form: Multipart) -> HResult<Out<Value>> {
    let bad = |m: &str| HError(Error::invalid(m));
    let (mut source_id, mut file) = (None, None);
    while let Some(field) = form.next_field().await.map_err(|_| bad("invalid multipart body"))? {
        match field.name() {
            Some("source_id") if source_id.is_none() => {
                let text = field.text().await.map_err(|_| bad("invalid source_id"))?;
                source_id = Some(parse_id(text.trim())?);
            }
            Some("file") if file.is_none() => {
                let name = field.file_name().unwrap_or_default().to_owned();
                let bytes = field
                    .bytes()
                    .await
                    .map_err(|_| HError(Error::new("TOO_LARGE", "file exceeds 10 MiB")))?;
                file = Some((name, bytes));
            }
            _ => return Err(bad("unknown or duplicate multipart field")),
        }
    }
    let (Some(source_id), Some((filename, bytes))) = (source_id, file) else {
        return Err(bad("file and source_id are required"));
    };
    let grid = crate::files::parse(&bytes, &filename)?;
    let hash: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    let origin = Batch {
        filename,
        ..Batch::default()
    };
    Ok(Out(stage_grid(&h, &ctx, source_id, grid, hash, origin).await?))
}

async fn list_batches(State(h): State<Arc<Hephaestus>>, ctx: Ctx) -> HResult<Out<Value>> {
    let items: Vec<Value> = sqlx::query_scalar(
        "SELECT snapshot - 'grid' - 'rows' - 'content_hash' FROM hephaestus.import_batch
         WHERE owner_id = $1 ORDER BY id DESC LIMIT 200",
    )
    .bind(owner_id(ctx.owner))
    .fetch_all(&h.db)
    .await?;
    Ok(Out(json!({ "items": items })))
}

async fn get_batch(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Path(id): Path<String>) -> HResult<Out<Value>> {
    let mut conn = h.db.acquire().await?;
    Ok(Out(load_batch(&mut conn, ctx.owner, parse_id(&id)?).await?.view()))
}

/// 对一个批次的一次改动，在幂等命令里完成。
async fn change_batch(
    h: &Hephaestus,
    ctx: &Ctx,
    id: &str,
    operation: &str,
    key_required: bool,
    input: &impl Serialize,
    work: impl AsyncFnOnce(&mut PgConnection, &mut Batch) -> HResult<()>,
) -> HResult<Out<Value>> {
    let id = parse_id(id)?;
    let input = json!({ "id": id, "version": ctx.version, "input": input });
    h.command(ctx, operation, key_required, &input, async |tx| {
        let mut b = load_batch(tx, ctx.owner, id).await?;
        work(tx, &mut b).await?;
        save_batch(tx, ctx.owner, &mut b).await?;
        Ok(b.view())
    })
    .await
    .map(Out)
}

#[derive(Deserialize, Serialize, Default)]
#[serde(default)]
struct TrashReq {
    deleted: bool,
}

/// 放进或移出回收站：只影响导入历史，从不回滚已导入的记录。
async fn trash(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Body(req): Body<TrashReq>,
) -> HResult<Out<Value>> {
    let version = ctx.version;
    change_batch(&h, &ctx, &id, "import.trash", true, &req, async |_, b| {
        Ok(b.trash(version, req.deleted)?)
    })
    .await
}

async fn cancel(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Path(id): Path<String>) -> HResult<Out<Value>> {
    let version = ctx.version;
    change_batch(&h, &ctx, &id, "import.cancel", false, &(), async |_, b| {
        Ok(b.cancel(version)?)
    })
    .await
}

async fn preview(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Body(m): Body<Mapping>,
) -> HResult<Out<Value>> {
    import::validate_mapping(&m)?;
    let version = ctx.version;
    let owner = ctx.owner;
    change_batch(&h, &ctx, &id, "import.preview", false, &m, async |tx, b| {
        let needs = import::preview_needs(b, &m, &h.aimerhq)?;
        let known = known(tx, owner, b.source_id, &needs).await?;
        Ok(import::preview(b, version, m.clone(), &known, &h.aimerhq)?)
    })
    .await
}

#[derive(Deserialize, Serialize, Default)]
#[serde(default)]
struct CommitReq {
    selection_hash: String,
}

/// 提交：把审阅过的行写成记录（每条一个修订），批次进入 committed。
async fn commit(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Body(req): Body<CommitReq>,
) -> HResult<Out<Value>> {
    let version = ctx.version;
    let owner = ctx.owner;
    change_batch(&h, &ctx, &id, "import.commit", true, &req, async |tx, b| {
        source(tx, owner, b.source_id).await?;
        let known = known(tx, owner, b.source_id, &import::commit_needs(b)).await?;
        let Some(writes) = import::commit(b, version, &req.selection_hash, &known)? else {
            return Ok(());
        };
        let reason = format!("import batch {}", b.id);
        for mut w in writes {
            save(tx, owner, &mut w.after, w.before.as_ref(), w.action, &reason).await?;
        }
        Ok(())
    })
    .await
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PageReq {
    sheet: String,
    cursor: String,
    limit: i64,
}

fn offset(cursor: &str, len: usize) -> HResult<usize> {
    if cursor.is_empty() {
        return Ok(0);
    }
    cursor
        .parse::<usize>()
        .ok()
        .filter(|n| *n <= len)
        .ok_or_else(|| Error::invalid("invalid cursor").into())
}

/// 原始表格，按 100 行一页。
async fn read_sheet(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Params(q): Params<PageReq>,
) -> HResult<Out<Value>> {
    let mut conn = h.db.acquire().await?;
    let b = load_batch(&mut conn, ctx.owner, parse_id(&id)?).await?;
    let name = if q.sheet.is_empty() {
        b.sheets.first().cloned().unwrap_or_default()
    } else {
        q.sheet
    };
    let grid = b
        .grid
        .sheets
        .get(&name)
        .ok_or_else(|| Error::invalid("unknown sheet"))?;
    let start = offset(&q.cursor, grid.len())?;
    let end = (start + 100).min(grid.len());
    let items: Vec<Value> = (start..end)
        .map(|i| json!({ "row": i + 1, "cells": grid[i] }))
        .collect();
    let next = if end < grid.len() {
        end.to_string()
    } else {
        String::new()
    };
    Ok(Out(
        json!({ "sheet": name, "items": items, "next_cursor": next, "total": grid.len() }),
    ))
}

/// 预览结果，按页取。
async fn rows(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Params(q): Params<PageReq>,
) -> HResult<Out<Value>> {
    let mut conn = h.db.acquire().await?;
    let b = load_batch(&mut conn, ctx.owner, parse_id(&id)?).await?;
    let limit = if q.limit == 0 { 50 } else { q.limit };
    if !(1..=200).contains(&limit) {
        return Err(Error::invalid("invalid row page").into());
    }
    let start = offset(&q.cursor, b.rows.len())?;
    let end = (start + limit as usize).min(b.rows.len());
    let next = if end < b.rows.len() {
        end.to_string()
    } else {
        String::new()
    };
    Ok(Out(json!({ "items": &b.rows[start..end], "next_cursor": next })))
}

// ───────────────────────────── Google Sheets ─────────────────────────────
// 刷新令牌只在 Apollo 里；Hephaestus 只看到读出来的单元格。

fn google_error(e: AppError) -> HError {
    HError(match e {
        AppError::Forbidden => Error::conflict("Bind Google in Apollo first, then connect Google Sheets again"),
        AppError::Invalid => Error::invalid("Check spreadsheet link and range"),
        AppError::NotFound => Error::invalid("Google spreadsheet is not shared with the linked Google account"),
        AppError::Credentials => Error::new("UNAUTHENTICATED", "Apollo login required"),
        other => return HError::unavailable(format!("{other:?}")),
    })
}

#[derive(Serialize)]
struct Connection {
    url: String,
    bound: bool,
    connected: bool,
}

async fn sheets(h: &Hephaestus, ctx: &Ctx, action: SheetsAction<'_>) -> HResult<SheetsReply> {
    h.apollo
        .sheets(&h.config.client_id, &ctx.token, action)
        .await
        .map_err(google_error)
}

fn connection(r: SheetsReply) -> Connection {
    Connection {
        url: r.url,
        bound: r.bound,
        connected: r.connected,
    }
}

async fn google_status(State(h): State<Arc<Hephaestus>>, ctx: Ctx) -> HResult<Out<Connection>> {
    Ok(Out(connection(sheets(&h, &ctx, SheetsAction::Status).await?)))
}

fn google_cookie_name(h: &Hephaestus) -> String {
    format!("{}_google", h.config.cookie_name)
}

/// 开始连接：Apollo 给出 Google 授权地址；把其中的 state 签名后存进只在回调路径可见的 Cookie。
async fn google_connect(State(h): State<Arc<Hephaestus>>, ctx: Ctx) -> HResult<Response> {
    let r = sheets(&h, &ctx, SheetsAction::Start).await?;
    let state = url::Url::parse(&r.url)
        .ok()
        .and_then(|u| u.query_pairs().find(|(k, _)| k == "state").map(|(_, v)| v.into_owned()))
        .ok_or_else(|| HError::unavailable("Google authorization URL has no state"))?;
    let cookie = h.cookie(
        &google_cookie_name(&h),
        &format!("{state}.{}", h.sign(&state)),
        "/api/v1/google",
        300,
    );
    let mut res = Out(connection(r)).into_response();
    res.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(res)
}

async fn google_disconnect(State(h): State<Arc<Hephaestus>>, ctx: Ctx) -> HResult<Response> {
    let r = sheets(&h, &ctx, SheetsAction::Disconnect).await?;
    let mut res = Out(connection(r)).into_response();
    res.headers_mut().append(
        header::SET_COOKIE,
        h.cookie(&google_cookie_name(&h), "", "/api/v1/google", 0),
    );
    Ok(res)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct GoogleCallbackReq {
    state: String,
    code: String,
    error: String,
}

/// Google 授权回调：state 必须与签名 Cookie 一致，然后交给 Apollo 换取并保管刷新令牌。
async fn google_callback(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    headers: HeaderMap,
    Params(q): Params<GoogleCallbackReq>,
) -> Response {
    let name = google_cookie_name(&h);
    let signed = read_cookie(&headers, &name).and_then(|c| h.verify(c));
    let ok = q.error.is_empty() && !q.state.is_empty() && q.state.len() <= 128 && signed.as_deref() == Some(&q.state);
    let result = if ok
        && sheets(
            &h,
            &ctx,
            SheetsAction::Finish {
                state: &q.state,
                code: &q.code,
            },
        )
        .await
        .is_ok()
    {
        "connected"
    } else {
        "failed"
    };
    let mut res = Redirect::to(&format!("{}/imports/new?google={result}", h.config.public_url)).into_response();
    res.headers_mut()
        .append(header::SET_COOKIE, h.cookie(&name, "", "/api/v1/google", 0));
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct GoogleStageReq {
    source_id: String,
    spreadsheet: String,
    range: String,
}

async fn google_stage(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    Body(req): Body<GoogleStageReq>,
) -> HResult<Out<Value>> {
    let source_id = parse_id(&req.source_id)?;
    {
        let mut conn = h.db.acquire().await?;
        source(&mut conn, ctx.owner, source_id).await?;
    }
    let read = SheetsAction::Read {
        spreadsheet: &req.spreadsheet,
        range: &req.range,
    };
    let rows = match h.apollo.sheets(&h.config.client_id, &ctx.token, read).await {
        Ok(r) => r.rows,
        Err(AppError::Forbidden) => {
            return Err(Error::conflict("Google Sheets authorization required; connect again").into());
        }
        Err(e) => return Err(google_error(e)),
    };
    if rows.is_empty() || rows.len() > 10_000 {
        return Err(Error::invalid("Google range must contain 1..10000 rows").into());
    }
    if rows.iter().any(|r| r.len() > 100) {
        return Err(Error::invalid("Google range exceeds 100 columns").into());
    }
    // Google 给的是格式化后的文本；日期与金额格式由映射明确选择。
    let mut grid = Grid::default();
    grid.sheets.insert("Google Sheets".into(), rows);
    let hash = go_hash(&("google-sheets", &req.spreadsheet, &req.range, &grid));
    let origin = Batch {
        spreadsheet: req.spreadsheet.clone(),
        range: req.range.clone(),
        ..Batch::default()
    };
    Ok(Out(stage_grid(&h, &ctx, source_id, grid, hash, origin).await?))
}
