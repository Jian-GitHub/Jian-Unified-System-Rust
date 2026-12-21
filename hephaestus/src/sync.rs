//! 来源表：Google 连接、来源表的增改、预览与同步。比较规则在 `hephaestus_core::sheet`，这里只做读表与存取。
//!
//! 同步分两步：预览给出计划（新增、变化、消失、问题）和计划的哈希；应用时重新读表、重算计划，
//! 哈希相同才写入。所有者看到的就是写进去的，中间表格变了就请他重新看一遍。

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, patch, post};
use hephaestus_core::entry::{self, FIELDS, Facts};
use hephaestus_core::sheet::{self, Existing, MAX_COLS, MAX_ROWS, Mapping};
use hephaestus_core::{Day, Error, parse_id, text};
use hermes::http::{AppError, activity};
use jus_contracts::internal::SheetsReply;
use jus_kernel::AccountId;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use sqlx::types::Json;

use crate::book::rate_card;
use crate::ledger::{Row, SELECT_ROW, ack, insert, load, stem_of, store};
use crate::link::SheetsAction;
use crate::session::read_cookie;
use crate::{Body, Ctx, HError, HResult, Hephaestus, Out, Params, id_str, owner_id};

pub fn routes() -> Router<Arc<Hephaestus>> {
    Router::new()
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
        .route("/api/v2/sheets", activity("hephaestus.sheet.create", post(create)))
        .route("/api/v2/sheets/peek", activity("hephaestus.sheet.peek", post(peek)))
        .route("/api/v2/sheets/tabs", activity("hephaestus.sheet.tabs", post(tabs)))
        .route(
            "/api/v2/sheets/{id}",
            activity("hephaestus.sheet.update", patch(update)),
        )
        .route(
            "/api/v2/sheets/{id}/preview",
            activity("hephaestus.sheet.preview", post(preview)),
        )
        .route(
            "/api/v2/sheets/{id}/apply",
            activity("hephaestus.sheet.apply", post(apply)),
        )
}

// ───────────────────────────── Google ─────────────────────────────
// 刷新令牌只在 Apollo 里；Hephaestus 只看到读出来的单元格（格式化后的文本）。

fn google_error(e: AppError) -> HError {
    HError(match e {
        AppError::Forbidden => Error::conflict("connect Google Sheets in Settings first"),
        AppError::Invalid => Error::invalid("check the spreadsheet link and the tab name"),
        AppError::NotFound => Error::invalid("the spreadsheet is not shared with your Google account"),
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

impl From<SheetsReply> for Connection {
    fn from(r: SheetsReply) -> Self {
        Self {
            url: r.url,
            bound: r.bound,
            connected: r.connected,
        }
    }
}

async fn google(h: &Hephaestus, ctx: &Ctx, action: SheetsAction<'_>) -> HResult<SheetsReply> {
    h.apollo
        .sheets(&h.config.client_id, &ctx.token, action)
        .await
        .map_err(google_error)
}

const GOOGLE_PATH: &str = "/api/v1/google";

fn google_cookie(h: &Hephaestus) -> String {
    format!("{}_google", h.config.cookie_name)
}

async fn google_status(State(h): State<Arc<Hephaestus>>, ctx: Ctx) -> HResult<Out<Connection>> {
    Ok(Out(google(&h, &ctx, SheetsAction::Status).await?.into()))
}

/// 开始连接：Apollo 给出 Google 授权地址；把其中的 state 签名后存进只在回调路径可见的 Cookie。
async fn google_connect(State(h): State<Arc<Hephaestus>>, ctx: Ctx) -> HResult<Response> {
    let r = google(&h, &ctx, SheetsAction::Start).await?;
    let state = url::Url::parse(&r.url)
        .ok()
        .and_then(|u| u.query_pairs().find(|(k, _)| k == "state").map(|(_, v)| v.into_owned()))
        .ok_or_else(|| HError::unavailable("Google authorization URL has no state"))?;
    let cookie = h.cookie(
        &google_cookie(&h),
        &format!("{state}.{}", h.sign(&state)),
        GOOGLE_PATH,
        300,
    );
    let mut res = Out(Connection::from(r)).into_response();
    res.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(res)
}

async fn google_disconnect(State(h): State<Arc<Hephaestus>>, ctx: Ctx) -> HResult<Response> {
    let r = google(&h, &ctx, SheetsAction::Disconnect).await?;
    let mut res = Out(Connection::from(r)).into_response();
    res.headers_mut()
        .append(header::SET_COOKIE, h.cookie(&google_cookie(&h), "", GOOGLE_PATH, 0));
    Ok(res)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CallbackReq {
    state: String,
    code: String,
    error: String,
}

/// Google 授权回调：state 必须与签名 Cookie 一致，然后交给 Apollo 换取并保管刷新令牌。回到设置页。
async fn google_callback(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    headers: HeaderMap,
    Params(q): Params<CallbackReq>,
) -> Response {
    let name = google_cookie(&h);
    let signed = read_cookie(&headers, &name).and_then(|c| h.verify(c));
    let ok = q.error.is_empty() && !q.state.is_empty() && q.state.len() <= 128 && signed.as_deref() == Some(&q.state);
    let finish = SheetsAction::Finish {
        state: &q.state,
        code: &q.code,
    };
    let result = if ok && google(&h, &ctx, finish).await.is_ok() {
        "connected"
    } else {
        "failed"
    };
    let mut res = Redirect::to(&format!("{}/settings?google={result}", h.config.public_url)).into_response();
    res.headers_mut()
        .append(header::SET_COOKIE, h.cookie(&name, "", GOOGLE_PATH, 0));
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

/// 读一个工作表的全部单元格。`tab` 空 = 第一个工作表。
async fn read_rows(h: &Hephaestus, ctx: &Ctx, spreadsheet: &str, tab: &str) -> HResult<Vec<Vec<String>>> {
    let last = column_name(MAX_COLS - 1);
    let range = if tab.is_empty() {
        format!("A1:{last}{MAX_ROWS}")
    } else {
        format!("'{}'!A1:{last}{MAX_ROWS}", tab.replace('\'', "''"))
    };
    let read = SheetsAction::Read {
        spreadsheet,
        range: &range,
    };
    let mut rows = google(h, ctx, read).await?.rows;
    rows.truncate(MAX_ROWS);
    for r in &mut rows {
        r.truncate(MAX_COLS);
    }
    Ok(rows)
}

/// 0 → A，25 → Z，26 → AA。
fn column_name(i: usize) -> String {
    let mut n = i + 1;
    let mut out = Vec::new();
    while n > 0 {
        n -= 1;
        out.push(b'A' + (n % 26) as u8);
        n /= 26;
    }
    out.reverse();
    String::from_utf8(out).expect("ASCII")
}

// ───────────────────────────── 来源表 ─────────────────────────────

#[derive(Serialize, sqlx::FromRow)]
pub(crate) struct Sheet {
    #[serde(serialize_with = "id_str")]
    pub id: i64,
    #[serde(serialize_with = "id_str")]
    pub stream_id: i64,
    pub spreadsheet: String,
    pub tab: String,
    pub mapping: Json<Mapping>,
    pub synced_at: Option<String>,
    #[serde(serialize_with = "id_str")]
    pub version: i64,
}

const SHEET_COLUMNS: &str = "id, stream_id, spreadsheet, tab, mapping, synced_at::text AS synced_at, version";

pub(crate) async fn sheets(conn: &mut PgConnection, owner: AccountId) -> HResult<Vec<Sheet>> {
    Ok(sqlx::query_as(sql!(
        "SELECT {SHEET_COLUMNS} FROM hephaestus.sheet WHERE owner_id = $1 AND NOT deleted ORDER BY id"
    ))
    .bind(owner_id(owner))
    .fetch_all(conn)
    .await?)
}

async fn sheet(conn: &mut PgConnection, owner: AccountId, id: i64) -> HResult<Sheet> {
    Ok(sqlx::query_as(sql!(
        "SELECT {SHEET_COLUMNS} FROM hephaestus.sheet WHERE owner_id = $1 AND id = $2 AND NOT deleted"
    ))
    .bind(owner_id(owner))
    .bind(id)
    .fetch_one(conn)
    .await?)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SheetReq {
    stream_id: String,
    spreadsheet: String,
    tab: String,
    mapping: Option<Mapping>,
    /// 只在修改时有意义：不再同步这张表（已同步进来的条目留下，变成手工条目）。
    deleted: bool,
}

impl SheetReq {
    fn place(&self) -> HResult<(String, String)> {
        let spreadsheet = text(&self.spreadsheet, 500, "spreadsheet link")?;
        if spreadsheet.is_empty() {
            return Err(Error::invalid("paste the spreadsheet link").into());
        }
        Ok((spreadsheet, text(&self.tab, 100, "tab name")?))
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct TodayReq {
    /// 浏览器的本地日期：没有日期列的表，新行记为这一天。空 = UTC 今天。
    today: String,
}

impl TodayReq {
    fn day(&self) -> HResult<Day> {
        Ok(if self.today.is_empty() {
            crate::ledger::utc_today()
        } else {
            Day::parse(&self.today)?
        })
    }
}

/// 表格里有哪些工作表（标签页），给所有者点选。
async fn tabs(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Body(r): Body<SheetReq>) -> HResult<Out<Value>> {
    let spreadsheet = text(&r.spreadsheet, 500, "spreadsheet link")?;
    if spreadsheet.is_empty() {
        return Err(Error::invalid("paste the spreadsheet link").into());
    }
    let reply = google(
        &h,
        &ctx,
        SheetsAction::Tabs {
            spreadsheet: &spreadsheet,
        },
    )
    .await?;
    Ok(Out(json!({ "tabs": reply.tabs })))
}

/// 先看一眼：读表、猜映射，并按给出的（或猜出的）映射解析前 30 行。不写入任何东西。
async fn peek(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    Params(q): Params<TodayReq>,
    Body(r): Body<SheetReq>,
) -> HResult<Out<Value>> {
    let (spreadsheet, tab) = r.place()?;
    let rows = read_rows(&h, &ctx, &spreadsheet, &tab).await?;
    let mapping = match r.mapping {
        Some(m) => m.checked()?,
        None => Mapping::guess(&rows),
    };
    let sample = rows.len().min(30);
    let (parsed, problems) = sheet::parse(&rows[..sample], &mapping, q.day()?);
    Ok(Out(json!({
        "rows": &rows[..sample],
        "total_rows": rows.len(),
        "mapping": mapping,
        "parsed": parsed,
        "problems": problems,
    })))
}

async fn create(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Body(r): Body<SheetReq>) -> HResult<Out<Sheet>> {
    let (spreadsheet, tab) = r.place()?;
    let stream = parse_id(&r.stream_id)?;
    let mapping = r
        .mapping
        .ok_or_else(|| Error::invalid("choose which column is which"))?
        .checked()?;
    let mut tx = h.write(ctx.owner).await?;
    rate_card(&mut tx, ctx.owner, stream).await?;
    let s: Sheet = sqlx::query_as(sql!(
        "INSERT INTO hephaestus.sheet (owner_id, stream_id, spreadsheet, tab, mapping) VALUES ($1, $2, $3, $4, $5)
         RETURNING {SHEET_COLUMNS}"
    ))
    .bind(owner_id(ctx.owner))
    .bind(stream)
    .bind(spreadsheet)
    .bind(tab)
    .bind(Json(&mapping))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Out(s))
}

/// 改链接、工作表或映射；或者不再同步（`deleted`）。工作线不能改：条目跟着工作线走。
async fn update(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Body(r): Body<SheetReq>,
) -> HResult<Out<Value>> {
    let id = parse_id(&id)?;
    let mut tx = h.write(ctx.owner).await?;
    let current = sheet(&mut tx, ctx.owner, id).await?;
    hephaestus_core::check_version(current.version, ctx.version)?;
    if r.deleted {
        // 条目留下（表格给的原值与所有者的修改都还在）；行键保留，将来重新加这张表时还能被认领
        sqlx::query(
            "UPDATE hephaestus.entry SET sheet_id = NULL, missing = FALSE, version = version + 1
              WHERE owner_id = $1 AND sheet_id = $2",
        )
        .bind(owner_id(ctx.owner))
        .bind(id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE hephaestus.sheet SET deleted = TRUE, version = version + 1 WHERE owner_id = $1 AND id = $2",
        )
        .bind(owner_id(ctx.owner))
        .bind(id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(Out(json!({ "id": id.to_string(), "deleted": true })));
    }
    let (spreadsheet, tab) = r.place()?;
    let mapping = match r.mapping {
        Some(m) => m.checked()?,
        None => current.mapping.0,
    };
    let s: Sheet = sqlx::query_as(sql!(
        "UPDATE hephaestus.sheet SET spreadsheet = $3, tab = $4, mapping = $5, version = version + 1
          WHERE owner_id = $1 AND id = $2 RETURNING {SHEET_COLUMNS}"
    ))
    .bind(owner_id(ctx.owner))
    .bind(id)
    .bind(spreadsheet)
    .bind(tab)
    .bind(Json(&mapping))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Out(serde_json::to_value(s).map_err(HError::unavailable)?))
}

// ───────────────────────────── 同步 ─────────────────────────────

/// 计划要比较的已有条目：这张表的，以及同一工作线里还不属于任何来源表的（v1 迁移来的、手工记的），
/// 后者按行键认领。手工条目没有行键，按 日期|标题|类型 与同名的先后次序现算一个。
async fn existing(conn: &mut PgConnection, owner: AccountId, s: &Sheet) -> HResult<(Vec<Existing>, HashMap<i64, Row>)> {
    let rows: Vec<Row> = sqlx::query_as(sql!(
        "{SELECT_ROW} WHERE e.owner_id = $1 AND (e.sheet_id = $2 OR (e.sheet_id IS NULL AND e.stream_id = $3))
          ORDER BY e.id"
    ))
    .bind(owner_id(owner))
    .bind(s.id)
    .bind(s.stream_id)
    .fetch_all(conn)
    .await?;
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut out = Vec::new();
    for r in &rows {
        let key = match &r.row_key {
            Some(k) => k.clone(),
            None => {
                let stem = stem_of(r);
                let n = seen.entry(stem.clone()).or_insert(0);
                *n += 1;
                format!("{stem}|{n}")
            }
        };
        out.push(Existing {
            id: r.id,
            key,
            base: r.base.0.clone(),
            deleted: r.deleted,
            missing: r.missing,
            linked: r.sheet_id == Some(s.id),
        });
    }
    Ok((out, rows.into_iter().map(|r| (r.id, r)).collect()))
}

async fn preview(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Params(q): Params<TodayReq>,
) -> HResult<Out<Value>> {
    let id = parse_id(&id)?;
    let today = q.day()?;
    let mut conn = h.db.acquire().await?;
    let s = sheet(&mut conn, ctx.owner, id).await?;
    let rows = read_rows(&h, &ctx, &s.spreadsheet, &s.tab).await?;
    let (parsed, problems) = sheet::parse(&rows, &s.mapping.0, today);
    let (existing, _) = existing(&mut conn, ctx.owner, &s).await?;
    let plan = sheet::plan(parsed, problems, &existing);
    // 保存的金额列不合先估后核的规则：一并给出改好的映射，所有者一键改用后再预览
    let advice = s.mapping.0.advise(&rows);
    let mut out = serde_json::to_value(&plan).map_err(HError::unavailable)?;
    out["advice"] = json!(advice);
    Ok(Out(out))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ApplyReq {
    hash: String,
    /// 所有者在预览里取消勾选的项：`a:<行键>`（新增）、`u:<条目 id>`（变更）、`g:<条目 id>`（消失）。
    /// 新增的进回收站（以后同步不再提），变更保留现在的值（记为所有者的修改），消失的改为手工条目。
    skip: Vec<String>,
}

/// 应用预览过的计划。表格在预览之后变了（哈希不同）就拒绝，请所有者重新预览。
async fn apply(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Params(q): Params<TodayReq>,
    Body(r): Body<ApplyReq>,
) -> HResult<Out<Value>> {
    let id = parse_id(&id)?;
    let today = q.day()?;
    // 先在事务外读表（可能要几秒），再在写事务里按最新的库重算计划
    let rows = {
        let mut conn = h.db.acquire().await?;
        let s = sheet(&mut conn, ctx.owner, id).await?;
        read_rows(&h, &ctx, &s.spreadsheet, &s.tab).await?
    };
    let mut tx = h.write(ctx.owner).await?;
    let s = sheet(&mut tx, ctx.owner, id).await?;
    let (parsed, problems) = sheet::parse(&rows, &s.mapping.0, today);
    let (existing, by_id) = existing(&mut tx, ctx.owner, &s).await?;
    let plan = sheet::plan(parsed, problems, &existing);
    if plan.hash != r.hash {
        return Err(Error::conflict("the sheet changed since the preview; review it again").into());
    }
    if r.skip.len() > MAX_ROWS * 2 {
        return Err(Error::invalid("too many skipped items").into());
    }
    let skip: std::collections::HashSet<&str> = r.skip.iter().map(String::as_str).collect();
    let skipped = |kind: &str, id: &str| skip.contains(format!("{kind}:{id}").as_str());
    let card = rate_card(&mut tx, ctx.owner, s.stream_id).await?;
    for a in &plan.added {
        let id = insert(
            &mut tx,
            ctx.owner,
            s.stream_id,
            Some((s.id, &a.key)),
            &a.facts,
            "",
            &card,
        )
        .await?;
        if skipped("a", &a.key) {
            // 进回收站：计划把回收站里的条目当作“不变”，这一行以后不会再被提出来；想要时从回收站恢复
            sqlx::query("UPDATE hephaestus.entry SET deleted = TRUE WHERE owner_id = $1 AND id = $2")
                .bind(owner_id(ctx.owner))
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
    }
    for u in &plan.updated {
        let before = by_id
            .get(&u.id)
            .ok_or_else(|| HError::unavailable("planned entry vanished"))?;
        let mut overrides = before.overrides.0.clone();
        if u.adopt && before.row_key.is_none() {
            // 认领手工条目：表格里空着而手工记过的字段，变成所有者的修改，不丢
            overrides = kept_by_hand(&before.base.0, &u.facts);
        }
        let keep = skipped("u", &u.id.to_string());
        if keep && u.returned && u.diffs.is_empty() {
            continue; // 不认它回来：仍标着“表格里已不存在”
        }
        if keep {
            // 保留现在的值：表格的新值进 base，旧值记为所有者的修改（已有的修改不动）。条目上会显示“与表格不同”
            for d in &u.diffs {
                overrides.entry(d.field.clone()).or_insert_with(|| d.before.clone());
            }
        }
        // 与表格现在写的一样的修改已不是修改（例如改对映射后，表格读出的工资正好是当初手工改成的数）
        overrides.retain(|f, v| entry::field(&u.facts, f) != *v);
        sqlx::query(
            "UPDATE hephaestus.entry SET sheet_id = $3, row_key = $4, missing = FALSE WHERE owner_id = $1 AND id = $2",
        )
        .bind(owner_id(ctx.owner))
        .bind(u.id)
        .bind(s.id)
        .bind(&u.key)
        .execute(&mut *tx)
        .await?;
        let row = load(&mut tx, ctx.owner, u.id).await?;
        store(&mut tx, ctx.owner, &row, &u.facts, &overrides, &card).await?;
        if keep {
            // 选了保留自己的值：这是认过的决定，表格这一格再变才重新提
            let seen: BTreeMap<String, String> = u
                .diffs
                .iter()
                .filter(|d| overrides.contains_key(&d.field))
                .map(|d| (d.field.clone(), entry::field(&u.facts, &d.field)))
                .collect();
            ack(&mut tx, ctx.owner, u.id, &seen).await?;
        }
    }
    for g in &plan.gone {
        if skipped("g", &g.id.to_string()) {
            // 留下它：脱离这张表，变成手工条目，以后不再报“消失”
            sqlx::query(
                "UPDATE hephaestus.entry SET sheet_id = NULL, row_key = NULL, version = version + 1, updated_at = now()
                  WHERE owner_id = $1 AND id = $2",
            )
            .bind(owner_id(ctx.owner))
            .bind(g.id)
            .execute(&mut *tx)
            .await?;
            continue;
        }
        sqlx::query(
            "UPDATE hephaestus.entry SET missing = TRUE, version = version + 1, updated_at = now()
              WHERE owner_id = $1 AND id = $2",
        )
        .bind(owner_id(ctx.owner))
        .bind(g.id)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("UPDATE hephaestus.sheet SET synced_at = now() WHERE owner_id = $1 AND id = $2")
        .bind(owner_id(ctx.owner))
        .bind(s.id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Out(json!({
        "added": plan.added.len(),
        "updated": plan.updated.len(),
        "gone": plan.gone.len(),
        "unchanged": plan.unchanged,
        "problems": plan.problems.len(),
        "skipped": r.skip.iter().filter(|k| {
            let (kind, id) = k.split_once(':').unwrap_or(("", ""));
            match kind {
                "a" => plan.added.iter().any(|a| a.key == id),
                "u" => plan.updated.iter().any(|u| u.id.to_string() == id),
                "g" => plan.gone.iter().any(|g| g.id.to_string() == id),
                _ => false,
            }
        }).count(),
    })))
}

/// 手工条目被表格认领时要保留的修改：表格里为空、手工记了值的字段。
fn kept_by_hand(manual: &Facts, sheet: &Facts) -> BTreeMap<String, String> {
    FIELDS
        .iter()
        .filter_map(|f| {
            let (mine, theirs) = (entry::field(manual, f), entry::field(sheet, f));
            // 时长 0、人数 1 就是表格里没填
            let blank = |f: &str, v: &str| v.is_empty() || (f == "minutes" && v == "0") || (f == "team" && v == "1");
            (blank(f, &theirs) && !blank(f, &mine)).then(|| ((*f).to_owned(), mine))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn column_names() {
        assert_eq!(column_name(0), "A");
        assert_eq!(column_name(25), "Z");
        assert_eq!(column_name(26), "AA");
        assert_eq!(column_name(MAX_COLS - 1), "BH");
    }

    #[test]
    fn adoption_keeps_what_only_the_owner_wrote() {
        let day = hephaestus_core::Day::parse("2026-03-02").unwrap();
        let manual = Facts {
            title: "A".into(),
            pay: Some(1000),
            expense_note: "parking".into(),
            ..Facts::new(day)
        };
        let sheet = Facts {
            title: "A".into(),
            detail: "from the sheet".into(),
            ..Facts::new(day)
        };
        let kept = kept_by_hand(&manual, &sheet);
        assert_eq!(kept.get("pay").map(String::as_str), Some("1000"));
        assert_eq!(kept.get("expense_note").map(String::as_str), Some("parking"));
        assert!(!kept.contains_key("detail"));
    }
}
