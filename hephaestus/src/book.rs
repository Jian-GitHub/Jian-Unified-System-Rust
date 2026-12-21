//! 账本的设置：开票人、付款方、工作线（含费率卡），以及应用启动时一次取回的全部设置。

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::routing::{get, patch, post, put};
use hephaestus_core::entry::RateCard;
use hephaestus_core::{Day, Error, check_version, parse_id, text};
use hermes::http::activity;
use jus_kernel::AccountId;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use sqlx::types::Json;

use crate::ledger::{Row, SELECT_ROW, store};
use crate::{Body, Ctx, HResult, Hephaestus, Out, id_str, opt_id_str, owner_id};

pub fn routes() -> Router<Arc<Hephaestus>> {
    Router::new()
        .route("/api/v2/book", activity("hephaestus.book.read", get(book)))
        .route(
            "/api/v2/profile",
            activity("hephaestus.profile.update", put(put_profile)),
        )
        .route(
            "/api/v2/clients",
            activity("hephaestus.client.create", post(create_client)),
        )
        .route(
            "/api/v2/clients/{id}",
            activity("hephaestus.client.update", patch(update_client)),
        )
        .route(
            "/api/v2/streams",
            activity("hephaestus.stream.create", post(create_stream)),
        )
        .route(
            "/api/v2/streams/{id}",
            activity("hephaestus.stream.update", patch(update_stream)),
        )
        .route(
            "/api/v2/receipts",
            activity("hephaestus.receipt.list", get(list_receipts)),
        )
        .route(
            "/api/v2/receipts/{month}",
            activity("hephaestus.receipt.put", put(put_receipt)).merge(activity(
                "hephaestus.receipt.delete",
                axum::routing::delete(delete_receipt),
            )),
        )
}

fn parse_opt_id(raw: &str) -> HResult<Option<i64>> {
    Ok(if raw.is_empty() { None } else { Some(parse_id(raw)?) })
}

#[derive(Serialize, Deserialize, sqlx::FromRow, Default)]
#[serde(default)]
pub(crate) struct Profile {
    pub name: String,
    pub address: String,
    pub phone: String,
    pub email: String,
    pub terms_days: i32,
    pub currency: String,
    pub tax_bps: i32,
    #[serde(serialize_with = "id_str", skip_deserializing)]
    pub version: i64,
}

pub(crate) async fn profile(conn: &mut PgConnection, owner: AccountId) -> HResult<Profile> {
    let p: Option<Profile> = sqlx::query_as(
        "SELECT name, address, phone, email, terms_days, currency, tax_bps, version FROM hephaestus.profile WHERE owner_id = $1",
    )
    .bind(owner_id(owner))
    .fetch_optional(conn)
    .await?;
    Ok(p.unwrap_or(Profile {
        terms_days: 15,
        currency: "NZD".into(),
        version: 0,
        ..Profile::default()
    }))
}

#[derive(Serialize, sqlx::FromRow)]
pub(crate) struct Client {
    #[serde(serialize_with = "id_str")]
    pub id: i64,
    pub name: String,
    pub address: String,
    pub terms_days: Option<i32>,
    pub archived: bool,
    #[serde(serialize_with = "id_str")]
    pub version: i64,
}

#[derive(Serialize, sqlx::FromRow)]
pub(crate) struct Stream {
    #[serde(serialize_with = "id_str")]
    pub id: i64,
    pub name: String,
    #[serde(serialize_with = "opt_id_str")]
    pub client_id: Option<i64>,
    pub service_label: String,
    pub expense_label: String,
    pub billable: bool,
    pub rates: Json<RateCard>,
    pub position: i32,
    pub archived: bool,
    #[serde(serialize_with = "id_str")]
    pub version: i64,
}

pub(crate) async fn clients(conn: &mut PgConnection, owner: AccountId) -> HResult<Vec<Client>> {
    Ok(sqlx::query_as(
        "SELECT id, name, address, terms_days, archived, version FROM hephaestus.client WHERE owner_id = $1 ORDER BY archived, name, id",
    )
    .bind(owner_id(owner))
    .fetch_all(conn)
    .await?)
}

pub(crate) async fn streams(conn: &mut PgConnection, owner: AccountId) -> HResult<Vec<Stream>> {
    Ok(sqlx::query_as(
        "SELECT id, name, client_id, service_label, expense_label, billable, rates, position, archived, version
           FROM hephaestus.stream WHERE owner_id = $1 ORDER BY archived, position, id",
    )
    .bind(owner_id(owner))
    .fetch_all(conn)
    .await?)
}

/// 应用一启动要的全部设置：开票人、付款方、工作线、来源表。
async fn book(State(h): State<Arc<Hephaestus>>, ctx: Ctx) -> HResult<Out<Value>> {
    let mut conn = h.db.acquire().await?;
    Ok(Out(json!({
        "profile": profile(&mut conn, ctx.owner).await?,
        "clients": clients(&mut conn, ctx.owner).await?,
        "streams": streams(&mut conn, ctx.owner).await?,
        "sheets": crate::sync::sheets(&mut conn, ctx.owner).await?,
    })))
}

async fn put_profile(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Body(p): Body<Profile>) -> HResult<Out<Profile>> {
    let name = text(&p.name, 200, "name")?;
    let address = text(&p.address, 1000, "address")?;
    let phone = text(&p.phone, 50, "phone")?;
    let email = text(&p.email, 200, "email")?;
    if !(0..=365).contains(&p.terms_days) || !(0..=10_000).contains(&p.tax_bps) {
        return Err(Error::invalid("payment terms must be 0..365 days and the tax rate 0..100%").into());
    }
    let currency = p.currency.trim().to_uppercase();
    if currency.len() != 3 || !currency.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(Error::invalid("currency is a three-letter code such as NZD").into());
    }
    let mut tx = h.write(ctx.owner).await?;
    let current = profile(&mut tx, ctx.owner).await?;
    if current.version > 0 {
        check_version(current.version, ctx.version)?;
    }
    let saved: Profile = sqlx::query_as(
        "INSERT INTO hephaestus.profile (owner_id, name, address, phone, email, terms_days, currency, tax_bps)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (owner_id) DO UPDATE SET name = $2, address = $3, phone = $4, email = $5, terms_days = $6,
             currency = $7, tax_bps = $8, version = hephaestus.profile.version + 1
         RETURNING name, address, phone, email, terms_days, currency, tax_bps, version",
    )
    .bind(owner_id(ctx.owner))
    .bind(name)
    .bind(address)
    .bind(phone)
    .bind(email)
    .bind(p.terms_days)
    .bind(currency)
    .bind(p.tax_bps)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Out(saved))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ClientReq {
    name: String,
    address: String,
    terms_days: Option<i32>,
    archived: bool,
}

impl ClientReq {
    fn checked(&self) -> HResult<(String, String)> {
        let name = text(&self.name, 200, "client name")?;
        if name.is_empty() {
            return Err(Error::invalid("the client needs a name").into());
        }
        if self.terms_days.is_some_and(|d| !(0..=365).contains(&d)) {
            return Err(Error::invalid("payment terms must be 0..365 days").into());
        }
        Ok((name, text(&self.address, 1000, "address")?))
    }
}

const CLIENT_COLUMNS: &str = "id, name, address, terms_days, archived, version";

async fn create_client(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Body(r): Body<ClientReq>) -> HResult<Out<Client>> {
    let (name, address) = r.checked()?;
    let mut tx = h.write(ctx.owner).await?;
    let c: Client = sqlx::query_as(sql!(
        "INSERT INTO hephaestus.client (owner_id, name, address, terms_days) VALUES ($1, $2, $3, $4) RETURNING {CLIENT_COLUMNS}"
    ))
    .bind(owner_id(ctx.owner))
    .bind(name)
    .bind(address)
    .bind(r.terms_days)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Out(c))
}

async fn update_client(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Body(r): Body<ClientReq>,
) -> HResult<Out<Client>> {
    let id = parse_id(&id)?;
    let (name, address) = r.checked()?;
    let mut tx = h.write(ctx.owner).await?;
    let version: i64 = sqlx::query_scalar("SELECT version FROM hephaestus.client WHERE owner_id = $1 AND id = $2")
        .bind(owner_id(ctx.owner))
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    check_version(version, ctx.version)?;
    let c: Client = sqlx::query_as(sql!(
        "UPDATE hephaestus.client SET name = $3, address = $4, terms_days = $5, archived = $6, version = version + 1
          WHERE owner_id = $1 AND id = $2 RETURNING {CLIENT_COLUMNS}"
    ))
    .bind(owner_id(ctx.owner))
    .bind(id)
    .bind(name)
    .bind(address)
    .bind(r.terms_days)
    .bind(r.archived)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Out(c))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct StreamReq {
    name: String,
    client_id: String,
    service_label: String,
    expense_label: String,
    billable: Option<bool>,
    rates: RateCard,
    position: i32,
    archived: bool,
}

const STREAM_COLUMNS: &str =
    "id, name, client_id, service_label, expense_label, billable, rates, position, archived, version";

impl StreamReq {
    fn checked(self) -> HResult<(String, Option<i64>, String, String, RateCard, Self)> {
        let name = text(&self.name, 100, "name")?;
        if name.is_empty() {
            return Err(Error::invalid("the work type needs a name").into());
        }
        let client = parse_opt_id(&self.client_id)?;
        let service = text(&self.service_label, 200, "service line")?;
        let expense = text(&self.expense_label, 200, "expense line")?;
        let rates = self.rates.clone().checked()?;
        Ok((name, client, service, expense, rates, self))
    }
}

async fn create_stream(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Body(r): Body<StreamReq>) -> HResult<Out<Stream>> {
    let (name, client, service, expense, rates, r) = r.checked()?;
    let mut tx = h.write(ctx.owner).await?;
    let s: Stream = sqlx::query_as(sql!(
        "INSERT INTO hephaestus.stream (owner_id, name, client_id, service_label, expense_label, billable, rates, position)
         VALUES ($1, $2, $3, $4, $5, $6, $7,
                 coalesce((SELECT max(position) + 1 FROM hephaestus.stream WHERE owner_id = $1), 0))
         RETURNING {STREAM_COLUMNS}"
    ))
    .bind(owner_id(ctx.owner))
    .bind(name)
    .bind(client)
    .bind(service)
    .bind(expense)
    .bind(r.billable.unwrap_or(true))
    .bind(Json(&rates))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Out(s))
}

/// 改工作线。费率卡变了，就重新估算这条线上报酬来自估算或未知、且不在已开出发票上的条目。
async fn update_stream(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Body(r): Body<StreamReq>,
) -> HResult<Out<Stream>> {
    let id = parse_id(&id)?;
    let (name, client, service, expense, rates, r) = r.checked()?;
    let mut tx = h.write(ctx.owner).await?;
    let (version, old): (i64, Json<RateCard>) =
        sqlx::query_as("SELECT version, rates FROM hephaestus.stream WHERE owner_id = $1 AND id = $2")
            .bind(owner_id(ctx.owner))
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    check_version(version, ctx.version)?;
    let s: Stream = sqlx::query_as(sql!(
        "UPDATE hephaestus.stream SET name = $3, client_id = $4, service_label = $5, expense_label = $6,
                billable = $7, rates = $8, position = $9, archived = $10, version = version + 1
          WHERE owner_id = $1 AND id = $2 RETURNING {STREAM_COLUMNS}"
    ))
    .bind(owner_id(ctx.owner))
    .bind(id)
    .bind(name)
    .bind(client)
    .bind(service)
    .bind(expense)
    .bind(r.billable.unwrap_or(true))
    .bind(Json(&rates))
    .bind(r.position)
    .bind(r.archived)
    .fetch_one(&mut *tx)
    .await?;
    if old.0 != rates {
        let rows: Vec<Row> = sqlx::query_as(sql!(
            "{SELECT_ROW} WHERE e.owner_id = $1 AND e.stream_id = $2 AND e.pay_basis IN ('estimate', 'pending')
               AND (i.status IS NULL OR i.status IN ('draft', 'void'))"
        ))
        .bind(owner_id(ctx.owner))
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            store(&mut tx, ctx.owner, &row, &row.base.0, &row.overrides.0, &rates).await?;
        }
    }
    tx.commit().await?;
    Ok(Out(s))
}

pub(crate) async fn rate_card(conn: &mut PgConnection, owner: AccountId, stream: i64) -> HResult<RateCard> {
    let r: Json<RateCard> = sqlx::query_scalar("SELECT rates FROM hephaestus.stream WHERE owner_id = $1 AND id = $2")
        .bind(owner_id(owner))
        .bind(stream)
        .fetch_optional(conn)
        .await?
        .ok_or_else(|| Error::invalid("unknown work type"))?;
    Ok(r.0)
}

// ───────────────────────────── 每月实收 ─────────────────────────────

/// 某个工作月实际到账的钱（已被代扣过税），由所有者手填，用来核对账本算出的税后应收。
#[derive(Serialize, Deserialize, sqlx::FromRow, Default)]
#[serde(default)]
pub(crate) struct Receipt {
    #[serde(skip_deserializing)]
    pub month: String,
    pub received_cents: i64,
    pub received_on: Option<String>,
    pub note: String,
    #[serde(serialize_with = "id_str", skip_deserializing)]
    pub version: i64,
}

const RECEIPT_COLUMNS: &str =
    "to_char(month, 'YYYY-MM') AS month, received_cents, received_on::text AS received_on, note, version";

async fn list_receipts(State(h): State<Arc<Hephaestus>>, ctx: Ctx) -> HResult<Out<Vec<Receipt>>> {
    let mut conn = h.db.acquire().await?;
    Ok(Out(sqlx::query_as(sql!(
        "SELECT {RECEIPT_COLUMNS} FROM hephaestus.receipt WHERE owner_id = $1 ORDER BY month DESC"
    ))
    .bind(owner_id(ctx.owner))
    .fetch_all(&mut *conn)
    .await?))
}

async fn put_receipt(
    State(h): State<Arc<Hephaestus>>,
    ctx: Ctx,
    Path(month): Path<String>,
    Body(r): Body<Receipt>,
) -> HResult<Out<Receipt>> {
    let month = Day::parse_month(&month)?;
    if !(0..=100_000_000_000).contains(&r.received_cents) {
        return Err(Error::invalid("the amount received must be zero or more").into());
    }
    let received_on = match r.received_on.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(d) => Some(Day::parse(d)?.to_string()),
    };
    let note = text(&r.note, 200, "note")?;
    let mut tx = h.write(ctx.owner).await?;
    let current: Option<i64> =
        sqlx::query_scalar("SELECT version FROM hephaestus.receipt WHERE owner_id = $1 AND month = $2::date")
            .bind(owner_id(ctx.owner))
            .bind(month.to_string())
            .fetch_optional(&mut *tx)
            .await?;
    if let Some(v) = current {
        check_version(v, ctx.version)?;
    }
    let saved: Receipt = sqlx::query_as(sql!(
        "INSERT INTO hephaestus.receipt (owner_id, month, received_cents, received_on, note)
         VALUES ($1, $2::date, $3, $4::date, $5)
         ON CONFLICT (owner_id, month) DO UPDATE SET received_cents = $3, received_on = $4::date, note = $5,
             version = hephaestus.receipt.version + 1
         RETURNING {RECEIPT_COLUMNS}"
    ))
    .bind(owner_id(ctx.owner))
    .bind(month.to_string())
    .bind(r.received_cents)
    .bind(received_on)
    .bind(note)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Out(saved))
}

async fn delete_receipt(State(h): State<Arc<Hephaestus>>, ctx: Ctx, Path(month): Path<String>) -> HResult<Out<Value>> {
    let month = Day::parse_month(&month)?;
    let mut tx = h.write(ctx.owner).await?;
    let current: i64 =
        sqlx::query_scalar("SELECT version FROM hephaestus.receipt WHERE owner_id = $1 AND month = $2::date")
            .bind(owner_id(ctx.owner))
            .bind(month.to_string())
            .fetch_one(&mut *tx)
            .await?;
    check_version(current, ctx.version)?;
    sqlx::query("DELETE FROM hephaestus.receipt WHERE owner_id = $1 AND month = $2::date")
        .bind(owner_id(ctx.owner))
        .bind(month.to_string())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Out(json!({})))
}
