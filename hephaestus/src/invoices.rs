//! 发票：草稿、开出、收款、作废与 PDF。行项目与冻结的规则在 `hephaestus_core::invoice`，版式在 `pdf`。
//!
//! 草稿把条目“占住”（entry.invoice_id），工作行的金额每次读都由这些条目重新算；开出时冻结成 Doc，
//! 之后只读快照。作废会放开条目，可选地立刻生成一张接替它的草稿。

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use hephaestus_core::invoice::{self, Doc, Issue, Line, Party, Status, StreamLabels, Work};
use hephaestus_core::{Day, Error, check_version, parse_id, text};
use hermes::http::activity;
use jus_kernel::AccountId;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use sqlx::types::Json;

use crate::book::{profile, streams};
use crate::ledger::{Row, SELECT_ROW, View, utc_today};
use crate::{Body, Ctx, HError, HResult, Hephaestus, Out, Params, id_str, opt_id_str, owner_id};

pub fn routes() -> Router<Arc<Hephaestus>> {
    Router::new()
        .route(
            "/api/v2/invoices",
            activity("hephaestus.invoice.list", get(list)).merge(activity("hephaestus.invoice.draft", post(draft))),
        )
        .route(
            "/api/v2/invoices/{id}",
            activity("hephaestus.invoice.read", get(read))
                .merge(activity("hephaestus.invoice.edit", axum::routing::patch(edit)))
                .merge(activity("hephaestus.invoice.discard", axum::routing::delete(discard))),
        )
        .route(
            "/api/v2/invoices/{id}/issue",
            activity("hephaestus.invoice.issue", post(issue)),
        )
        .route(
            "/api/v2/invoices/{id}/payment",
            activity("hephaestus.invoice.payment", post(payment)),
        )
        .route(
            "/api/v2/invoices/{id}/void",
            activity("hephaestus.invoice.void", post(void)),
        )
        .route(
            "/api/v2/invoices/{id}/pdf",
            activity("hephaestus.invoice.pdf", get(pdf)),
        )
}

// ───────────────────────────── 存取 ─────────────────────────────

#[derive(Serialize, sqlx::FromRow)]
struct Invoice {
    #[serde(serialize_with = "id_str")]
    id: i64,
    #[serde(serialize_with = "id_str")]
    client_id: i64,
    status: String,
    number: Option<String>,
    period_from: String,
    period_to: String,
    lines: Json<Vec<Line>>,
    #[serde(rename = "total", with = "hephaestus_core::cents_req")]
    total_cents: i64,
    issue_date: Option<String>,
    due_date: Option<String>,
    #[serde(skip)]
    doc: Option<Json<Doc>>,
    imported: bool,
    #[serde(rename = "paid", with = "hephaestus_core::cents")]
    paid_cents: Option<i64>,
    paid_on: Option<String>,
    void_reason: Option<String>,
    #[serde(serialize_with = "opt_id_str")]
    replaces_id: Option<i64>,
    #[serde(serialize_with = "id_str")]
    version: i64,
}

const COLUMNS: &str = "id, client_id, status, number, period_from::text AS period_from, period_to::text AS period_to,
    lines, total_cents, issue_date::text AS issue_date, due_date::text AS due_date, doc, imported, paid_cents,
    paid_on::text AS paid_on, void_reason, replaces_id, version";

impl Invoice {
    fn status(&self) -> Status {
        Status::parse(&self.status).unwrap_or(Status::Void)
    }

    fn period(&self) -> HResult<(Day, Day)> {
        Ok((Day::parse(&self.period_from)?, Day::parse(&self.period_to)?))
    }

    fn expect(&self, wanted: &[Status], action: &str) -> HResult<()> {
        if wanted.contains(&self.status()) {
            Ok(())
        } else {
            Err(Error::conflict(format!("a {} invoice cannot be {action}", self.status)).into())
        }
    }
}

async fn load(conn: &mut PgConnection, owner: AccountId, id: i64) -> HResult<Invoice> {
    Ok(sqlx::query_as(sql!(
        "SELECT {COLUMNS} FROM hephaestus.invoice WHERE owner_id = $1 AND id = $2"
    ))
    .bind(owner_id(owner))
    .bind(id)
    .fetch_one(conn)
    .await?)
}

/// 发票占着的条目（按日期）。
async fn entries(conn: &mut PgConnection, owner: AccountId, id: i64) -> HResult<Vec<Row>> {
    Ok(sqlx::query_as(sql!(
        "{SELECT_ROW} WHERE e.owner_id = $1 AND e.invoice_id = $2 AND NOT e.deleted ORDER BY e.date, e.id"
    ))
    .bind(owner_id(owner))
    .bind(id)
    .fetch_all(conn)
    .await?)
}

/// 草稿的行：由占着的条目重新算出工作行，保留所有者改过的文字与手填的行。
async fn fresh_lines(conn: &mut PgConnection, owner: AccountId, inv: &Invoice, rows: &[Row]) -> HResult<Vec<Line>> {
    let labels: Vec<StreamLabels> = streams(conn, owner)
        .await?
        .into_iter()
        .map(|s| StreamLabels {
            id: s.id,
            service: if s.service_label.is_empty() {
                s.name.clone()
            } else {
                s.service_label
            },
            expense: if s.expense_label.is_empty() {
                format!("{} expenses", s.name)
            } else {
                s.expense_label
            },
        })
        .collect();
    let work: Vec<Work> = rows
        .iter()
        .map(|r| Work {
            stream: r.stream_id,
            pay: r.pay_cents.unwrap_or(0),
            expense: r.expense_cents.unwrap_or(0),
        })
        .collect();
    Ok(invoice::refresh(&inv.lines.0, &labels, &work))
}

/// 草稿刷新后写回行与合计（开出、修改、读之前都做，读到的永远是当下的数）。
/// 草稿上的条目后来变得不能开票了（报酬又成了未知、换到不开票的工作线），先放回去。
async fn refresh(tx: &mut PgConnection, owner: AccountId, inv: &mut Invoice) -> HResult<Vec<Row>> {
    if inv.status() == Status::Draft {
        sqlx::query(
            "UPDATE hephaestus.entry e SET invoice_id = NULL, version = e.version + 1, updated_at = now()
               FROM hephaestus.stream s
              WHERE e.owner_id = $1 AND e.invoice_id = $2 AND s.owner_id = e.owner_id AND s.id = e.stream_id
                AND (e.pay_basis = 'pending' OR NOT s.billable)",
        )
        .bind(owner_id(owner))
        .bind(inv.id)
        .execute(&mut *tx)
        .await?;
    }
    let rows = entries(tx, owner, inv.id).await?;
    if inv.status() == Status::Draft {
        let lines = fresh_lines(tx, owner, inv, &rows).await?;
        let total = invoice::total(&lines);
        if lines != inv.lines.0 || total != inv.total_cents {
            sqlx::query("UPDATE hephaestus.invoice SET lines = $3, total_cents = $4 WHERE owner_id = $1 AND id = $2")
                .bind(owner_id(owner))
                .bind(inv.id)
                .bind(Json(&lines))
                .bind(total)
                .execute(&mut *tx)
                .await?;
            inv.lines = Json(lines);
            inv.total_cents = total;
        }
    }
    Ok(rows)
}

/// 一张发票连同它的条目。草稿另给两个数：这个付款方报酬还未知、开不进来的条目数（`pending`），
/// 以及期间之前还没开票的条目数（`earlier`）。开出后的发票给出 `out_of_sync`：条目后来又变了，
/// 按现在的条目算出的工作行与冻结的不一样了（发票本身不变）。
async fn detail(tx: &mut PgConnection, owner: AccountId, mut inv: Invoice) -> HResult<Value> {
    let rows = refresh(tx, owner, &mut inv).await?;
    let mut v = serde_json::to_value(&inv).map_err(HError::unavailable)?;
    // 公司按开票人设置的比例代扣服务报酬的税：发票照总额开，到账的是总额减去代扣
    let bps = crate::book::profile(tx, owner).await?.tax_bps;
    let withheld = invoice::withholding(&inv.lines.0, bps);
    v["withholding"] = json!(withheld.to_string());
    v["expected"] = json!((inv.total_cents - withheld).to_string());
    match inv.status() {
        Status::Draft => {
            let pending: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM hephaestus.entry e
                   JOIN hephaestus.stream s ON s.owner_id = e.owner_id AND s.id = e.stream_id
                  WHERE e.owner_id = $1 AND s.client_id = $2 AND s.billable AND NOT e.deleted
                    AND e.pay_basis = 'pending' AND e.date <= $3::date AND e.invoice_id IS NULL",
            )
            .bind(owner_id(owner))
            .bind(inv.client_id)
            .bind(&inv.period_to)
            .fetch_one(&mut *tx)
            .await?;
            let (from, _) = inv.period()?;
            let earlier = available(tx, owner, inv.client_id, None, from.plus_days(-1))
                .await?
                .len();
            v["pending"] = json!(pending);
            v["earlier"] = json!(earlier);
        }
        Status::Issued | Status::Paid => {
            let frozen: Vec<&Line> = inv.lines.0.iter().filter(|l| l.kind != invoice::Kind::Other).collect();
            let now = fresh_lines(tx, owner, &inv, &rows).await?;
            let now: Vec<&Line> = now.iter().filter(|l| l.kind != invoice::Kind::Other).collect();
            let same = frozen.len() == now.len()
                && frozen
                    .iter()
                    .zip(&now)
                    .all(|(a, b)| (a.kind, a.stream, a.amount) == (b.kind, b.stream, b.amount));
            v["out_of_sync"] = json!(!same);
        }
        Status::Void => {
            // 作废时开的替代草稿（重开发票时也要能跳过去，不只在作废那一次响应里）
            let replacement: Option<i64> = sqlx::query_scalar(
                "SELECT id FROM hephaestus.invoice WHERE owner_id = $1 AND replaces_id = $2 ORDER BY id DESC LIMIT 1",
            )
            .bind(owner_id(owner))
            .bind(inv.id)
            .fetch_optional(&mut *tx)
            .await?;
            v["replacement_id"] = json!(replacement.map(|n| n.to_string()));
        }
    }
    v["entries"] = json!(rows.iter().map(View::from).collect::<Vec<_>>());
    Ok(v)
}

/// 未开票、报酬已知、属于这个付款方的可开票工作线、没被别的发票占着的条目。
async fn available(
    conn: &mut PgConnection,
    owner: AccountId,
    client: i64,
    from: Option<Day>,
    to: Day,
) -> HResult<Vec<i64>> {
    Ok(sqlx::query_scalar(
        "SELECT e.id FROM hephaestus.entry e
           JOIN hephaestus.stream s ON s.owner_id = e.owner_id AND s.id = e.stream_id
           LEFT JOIN hephaestus.invoice i ON i.owner_id = e.owner_id AND i.id = e.invoice_id
          WHERE e.owner_id = $1 AND s.client_id = $2 AND s.billable AND NOT e.deleted AND e.pay_basis <> 'pending'
            AND (i.id IS NULL OR i.status = 'void') AND e.date <= $4::date AND ($3::date IS NULL OR e.date >= $3::date)
          ORDER BY e.date, e.id",
    )
    .bind(owner_id(owner))
    .bind(client)
    .bind(from.map(|d| d.to_string()))
    .bind(to.to_string())
    .fetch_all(conn)
    .await?)
}

async fn claim(tx: &mut PgConnection, owner: AccountId, invoice: Option<i64>, ids: &[i64]) -> HResult<()> {
    sqlx::query(
        "UPDATE hephaestus.entry SET invoice_id = $3, version = version + 1, updated_at = now()
          WHERE owner_id = $1 AND id = ANY($2)",
    )
    .bind(owner_id(owner))
    .bind(ids)
    .bind(invoice)
    .execute(tx)
    .await?;
    Ok(())
}

async fn release_all(tx: &mut PgConnection, owner: AccountId, invoice: i64) -> HResult<Vec<i64>> {
    Ok(sqlx::query_scalar(
        "UPDATE hephaestus.entry SET invoice_id = NULL, version = version + 1, updated_at = now()
          WHERE owner_id = $1 AND invoice_id = $2 RETURNING id",
    )
    .bind(owner_id(owner))
    .bind(invoice)
    .fetch_all(tx)
    .await?)
}

// ───────────────────────────── 接口 ─────────────────────────────

/// 全部发票：草稿在前，然后按开票日倒序。草稿的合计按当下的条目算。
async fn list(State(h): State<Arc<Hephaestus>>, ctx: Ctx) -> HResult<Out<Value>> {
    let mut tx = h.write(ctx.owner).await?;
    let mut all: Vec<Invoice> = sqlx::query_as(sql!(
        "SELECT {COLUMNS} FROM hephaestus.invoice WHERE owner_id = $1
          ORDER BY status = 'draft' DESC, issue_date DESC NULLS FIRST, id DESC LIMIT 1000"
    ))
    .bind(owner_id(ctx.owner))
    .fetch_all(&mut *tx)
    .await?;
    for inv in all.iter_mut().filter(|i| i.status() == Status::Draft) {
        refresh(&mut tx, ctx.owner, inv).await?;
    }
    tx.commit().await?;
    Ok(Out(json!({ "items": all })))
}

async fn read(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Path(id): Path<String>) -> HResult<Out<Value>> {
    let id = parse_id(&id)?;
    let mut tx = h.write(ctx.owner).await?;
    let inv = load(&mut tx, ctx.owner, id).await?;
    let v = detail(&mut tx, ctx.owner, inv).await?;
    tx.commit().await?;
    Ok(Out(v))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct DraftReq {
    client_id: String,
    period_from: String,
    period_to: String,
    /// 把这段时间之前还没开票的也带上。
    include_earlier: bool,
}

/// 新草稿：占住这个付款方在这段时间里（可选地连同更早的）未开票的条目。没有条目也可以（补录历史发票）。
async fn draft(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Body(r): Body<DraftReq>) -> HResult<Out<Value>> {
    let client = parse_id(&r.client_id)?;
    let (from, to) = (Day::parse(&r.period_from)?, Day::parse(&r.period_to)?);
    if to < from {
        return Err(Error::invalid("the period ends before it starts").into());
    }
    let mut tx = h.write(ctx.owner).await?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO hephaestus.invoice (owner_id, client_id, status, period_from, period_to)
         VALUES ($1, $2, 'draft', $3::date, $4::date) RETURNING id",
    )
    .bind(owner_id(ctx.owner))
    .bind(client)
    .bind(from.to_string())
    .bind(to.to_string())
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(d) if d.is_foreign_key_violation() => Error::invalid("unknown client").into(),
        e => HError::from(e),
    })?;
    let ids = available(&mut tx, ctx.owner, client, (!r.include_earlier).then_some(from), to).await?;
    claim(&mut tx, ctx.owner, Some(id), &ids).await?;
    let inv = load(&mut tx, ctx.owner, id).await?;
    let v = detail(&mut tx, ctx.owner, inv).await?;
    tx.commit().await?;
    Ok(Out(v))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct EditReq {
    /// 换抬头（例如作废重开给另一个法律实体）。已在草稿上的条目留着。
    client_id: Option<String>,
    period_from: Option<String>,
    period_to: Option<String>,
    lines: Option<Vec<Line>>,
    /// 加进来的条目（必须可开票、未被占用）。
    add: Vec<String>,
    /// 拿下的条目。
    remove: Vec<String>,
}

async fn edit(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Body(r): Body<EditReq>,
) -> HResult<Out<Value>> {
    let id = parse_id(&id)?;
    let mut tx = h.write(ctx.owner).await?;
    let inv = load(&mut tx, ctx.owner, id).await?;
    check_version(inv.version, ctx.version)?;
    inv.expect(&[Status::Draft], "edited")?;
    let (mut from, mut to) = inv.period()?;
    if let Some(f) = &r.period_from {
        from = Day::parse(f)?;
    }
    if let Some(t) = &r.period_to {
        to = Day::parse(t)?;
    }
    if to < from {
        return Err(Error::invalid("the period ends before it starts").into());
    }
    let client = match &r.client_id {
        Some(c) => parse_id(c)?,
        None => inv.client_id,
    };
    if r.add.len() + r.remove.len() > 1000 {
        return Err(Error::invalid("too many entries at once").into());
    }
    let remove = r.remove.iter().map(|s| parse_id(s)).collect::<Result<Vec<_>, _>>()?;
    sqlx::query(
        "UPDATE hephaestus.entry SET invoice_id = NULL, version = version + 1, updated_at = now()
          WHERE owner_id = $1 AND invoice_id = $2 AND id = ANY($3)",
    )
    .bind(owner_id(ctx.owner))
    .bind(id)
    .bind(&remove)
    .execute(&mut *tx)
    .await?;
    if !r.add.is_empty() {
        let add = r.add.iter().map(|s| parse_id(s)).collect::<Result<Vec<_>, _>>()?;
        let open = available(&mut tx, ctx.owner, client, None, Day::parse("9999-12-31")?).await?;
        if add.iter().any(|a| !open.contains(a)) {
            return Err(Error::conflict("some entries are already on an invoice or cannot be billed").into());
        }
        claim(&mut tx, ctx.owner, Some(id), &add).await?;
    }
    let rows = entries(&mut tx, ctx.owner, id).await?;
    let mut lines = fresh_lines(&mut tx, ctx.owner, &inv, &rows).await?;
    if let Some(wanted) = r.lines {
        lines = invoice::edit_lines(&lines, wanted)?;
    }
    sqlx::query(
        "UPDATE hephaestus.invoice SET period_from = $3::date, period_to = $4::date, lines = $5, total_cents = $6,
                client_id = $7, version = version + 1, updated_at = now()
          WHERE owner_id = $1 AND id = $2",
    )
    .bind(owner_id(ctx.owner))
    .bind(id)
    .bind(from.to_string())
    .bind(to.to_string())
    .bind(Json(&lines))
    .bind(invoice::total(&lines))
    .bind(client)
    .execute(&mut *tx)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(d) if d.is_foreign_key_violation() => Error::invalid("unknown client").into(),
        e => HError::from(e),
    })?;
    let inv = load(&mut tx, ctx.owner, id).await?;
    let v = detail(&mut tx, ctx.owner, inv).await?;
    tx.commit().await?;
    Ok(Out(v))
}

/// 丢掉草稿，条目回到待开票。
async fn discard(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Path(id): Path<String>) -> HResult<Out<Value>> {
    let id = parse_id(&id)?;
    let mut tx = h.write(ctx.owner).await?;
    let inv = load(&mut tx, ctx.owner, id).await?;
    check_version(inv.version, ctx.version)?;
    inv.expect(&[Status::Draft], "discarded")?;
    release_all(&mut tx, ctx.owner, id).await?;
    // 接替它的草稿被丢掉时，别的发票不会再指向它
    sqlx::query("DELETE FROM hephaestus.invoice WHERE owner_id = $1 AND id = $2")
        .bind(owner_id(ctx.owner))
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Out(json!({ "id": id.to_string(), "discarded": true })))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct IssueReq {
    /// 浏览器的本地日期。
    issue_date: String,
    /// 补录已经寄出的历史发票：编号与开票日按原件填写。
    imported: bool,
    number: String,
}

/// 冻结一张发票要的东西。`number` 与 `issue_date` 由调用方决定（开出用真的，预览用 DRAFT 与今天）。
async fn freeze(tx: &mut PgConnection, owner: AccountId, inv: &mut Invoice, number: String, day: Day) -> HResult<Doc> {
    refresh(tx, owner, inv).await?;
    let me = profile(tx, owner).await?;
    let (name, address, terms): (String, String, Option<i32>) =
        sqlx::query_as("SELECT name, address, terms_days FROM hephaestus.client WHERE owner_id = $1 AND id = $2")
            .bind(owner_id(owner))
            .bind(inv.client_id)
            .fetch_one(&mut *tx)
            .await?;
    let (from, to) = inv.period()?;
    Ok(Issue {
        number,
        issue_date: day,
        terms_days: i64::from(terms.unwrap_or(me.terms_days)),
        period_from: from,
        period_to: to,
        from: Party {
            name: me.name,
            address: me.address,
        },
        bill_to: Party { name, address },
        lines: inv.lines.0.clone(),
        currency: me.currency,
    }
    .freeze()?)
}

async fn issue(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Body(r): Body<IssueReq>,
) -> HResult<Out<Value>> {
    let id = parse_id(&id)?;
    let day = Day::parse(&r.issue_date)?;
    let today = utc_today();
    if r.imported {
        if day > today.plus_days(1) {
            return Err(Error::invalid("a past invoice cannot be dated in the future").into());
        }
    } else if day < today.plus_days(-1) || day > today.plus_days(1) {
        // 编号带着开票日；只接受浏览器所在时区的“今天”
        return Err(Error::invalid("the issue date must be today").into());
    }
    let mut tx = h.write(ctx.owner).await?;
    let mut inv = load(&mut tx, ctx.owner, id).await?;
    check_version(inv.version, ctx.version)?;
    inv.expect(&[Status::Draft], "issued")?;
    let used: Vec<String> =
        sqlx::query_scalar("SELECT number FROM hephaestus.invoice WHERE owner_id = $1 AND number IS NOT NULL")
            .bind(owner_id(ctx.owner))
            .fetch_all(&mut *tx)
            .await?;
    let number = if r.imported {
        let n = invoice::check_number(&r.number)?;
        if used.contains(&n) {
            return Err(Error::conflict(format!("invoice {n} already exists")).into());
        }
        n
    } else {
        invoice::next_number(day, &used)?
    };
    let doc = freeze(&mut tx, ctx.owner, &mut inv, number, day).await?;
    sqlx::query(
        "UPDATE hephaestus.invoice SET status = 'issued', number = $3, issue_date = $4::date, due_date = $5::date,
                doc = $6, lines = $7, total_cents = $8, imported = $9, version = version + 1, updated_at = now()
          WHERE owner_id = $1 AND id = $2",
    )
    .bind(owner_id(ctx.owner))
    .bind(id)
    .bind(&doc.number)
    .bind(doc.issue_date.to_string())
    .bind(doc.due_date.to_string())
    .bind(Json(&doc))
    .bind(Json(&doc.lines))
    .bind(doc.total)
    .bind(r.imported)
    .execute(&mut *tx)
    .await?;
    let inv = load(&mut tx, ctx.owner, id).await?;
    let v = detail(&mut tx, ctx.owner, inv).await?;
    tx.commit().await?;
    Ok(Out(v))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PaymentReq {
    /// false = 撤销收款，回到已开出。
    paid: bool,
    /// 空 = 收到了，日期不详。
    paid_on: String,
    /// 空 = 应到账的数（总额减去公司代扣的税）。
    #[serde(with = "hephaestus_core::cents")]
    amount: Option<i64>,
}

async fn payment(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Body(r): Body<PaymentReq>,
) -> HResult<Out<Value>> {
    let id = parse_id(&id)?;
    let mut tx = h.write(ctx.owner).await?;
    let inv = load(&mut tx, ctx.owner, id).await?;
    check_version(inv.version, ctx.version)?;
    if r.paid {
        inv.expect(&[Status::Issued, Status::Paid], "marked paid")?;
        let paid_on = if r.paid_on.is_empty() {
            None
        } else {
            Some(Day::parse(&r.paid_on)?)
        };
        if paid_on.is_some_and(|d| d > utc_today().plus_days(1)) {
            return Err(Error::invalid("the payment date is in the future").into());
        }
        // 没填金额 = 按应到账（总额减去公司代扣）
        let bps = crate::book::profile(&mut tx, ctx.owner).await?.tax_bps;
        let amount = r
            .amount
            .unwrap_or(inv.total_cents - invoice::withholding(&inv.lines.0, bps));
        if amount <= 0 {
            return Err(Error::invalid("the amount received must be above zero").into());
        }
        sqlx::query(
            "UPDATE hephaestus.invoice SET status = 'paid', paid_cents = $3, paid_on = $4::date,
                    version = version + 1, updated_at = now()
              WHERE owner_id = $1 AND id = $2",
        )
        .bind(owner_id(ctx.owner))
        .bind(id)
        .bind(amount)
        .bind(paid_on.map(|d| d.to_string()))
        .execute(&mut *tx)
        .await?;
    } else {
        inv.expect(&[Status::Paid], "marked unpaid")?;
        sqlx::query(
            "UPDATE hephaestus.invoice SET status = 'issued', paid_cents = NULL, paid_on = NULL,
                    version = version + 1, updated_at = now()
              WHERE owner_id = $1 AND id = $2",
        )
        .bind(owner_id(ctx.owner))
        .bind(id)
        .execute(&mut *tx)
        .await?;
    }
    let inv = load(&mut tx, ctx.owner, id).await?;
    let v = detail(&mut tx, ctx.owner, inv).await?;
    tx.commit().await?;
    Ok(Out(v))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct VoidReq {
    reason: String,
    /// 立刻生成一张接替它的草稿（同一付款方、同一期间、同样的条目与行；抬头之后可以换）。
    replace: bool,
}

/// 作废一张已开出（未收款）的发票。编号不再使用；条目回到待开票，或转到接替的草稿上。
async fn void(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Body(r): Body<VoidReq>,
) -> HResult<Out<Value>> {
    let id = parse_id(&id)?;
    let reason = text(&r.reason, 500, "reason")?;
    if reason.is_empty() {
        return Err(Error::invalid("say why the invoice is void").into());
    }
    let mut tx = h.write(ctx.owner).await?;
    let inv = load(&mut tx, ctx.owner, id).await?;
    check_version(inv.version, ctx.version)?;
    inv.expect(&[Status::Issued], "voided (mark it unpaid first if it was paid)")?;
    let released = release_all(&mut tx, ctx.owner, id).await?;
    sqlx::query(
        "UPDATE hephaestus.invoice SET status = 'void', void_reason = $3, version = version + 1, updated_at = now()
          WHERE owner_id = $1 AND id = $2",
    )
    .bind(owner_id(ctx.owner))
    .bind(id)
    .bind(&reason)
    .execute(&mut *tx)
    .await?;
    if r.replace {
        let new: i64 = sqlx::query_scalar(
            "INSERT INTO hephaestus.invoice (owner_id, client_id, status, period_from, period_to, lines, replaces_id)
             VALUES ($1, $2, 'draft', $3::date, $4::date, $5, $6) RETURNING id",
        )
        .bind(owner_id(ctx.owner))
        .bind(inv.client_id)
        .bind(&inv.period_from)
        .bind(&inv.period_to)
        .bind(&inv.lines)
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        claim(&mut tx, ctx.owner, Some(new), &released).await?;
    }
    let inv = load(&mut tx, ctx.owner, id).await?;
    let v = detail(&mut tx, ctx.owner, inv).await?;
    tx.commit().await?;
    Ok(Out(v))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PdfReq {
    /// 草稿预览用的日期（浏览器的今天）。
    today: String,
}

/// PDF：开出的发票按冻结的快照渲染（作废的盖上 VOID）；草稿渲染一份编号为 DRAFT 的预览。
async fn pdf(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Params(q): Params<PdfReq>,
) -> HResult<impl IntoResponse> {
    let id = parse_id(&id)?;
    let mut tx = h.write(ctx.owner).await?;
    let mut inv = load(&mut tx, ctx.owner, id).await?;
    let (doc, void) = match (&inv.doc, inv.status()) {
        (Some(doc), status) => (doc.0.clone(), status == Status::Void),
        (None, _) => {
            let today = if q.today.is_empty() {
                utc_today()
            } else {
                Day::parse(&q.today)?
            };
            (
                freeze(&mut tx, ctx.owner, &mut inv, "DRAFT".into(), today).await?,
                false,
            )
        }
    };
    tx.commit().await?;
    let bytes = hephaestus_core::pdf::render(&doc, void);
    Ok((
        [
            (header::CONTENT_TYPE, "application/pdf".to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("inline; filename=\"Invoice_{}.pdf\"", doc.number),
            ),
            (header::CACHE_CONTROL, "private, no-store".to_owned()),
        ],
        bytes,
    ))
}
