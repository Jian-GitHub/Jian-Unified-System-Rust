//! 问 Cloudflare 各个域名的访客从哪里来：隧道直通后端的、Pages 上的网站，请求不经过 nginx 与入口网关，只有它看得见。
//!
//! 每人在设置里填一枚只读统计的令牌，封着存库，不再给界面。每五分钟取一次，第一次把它留着的三十天一并取来。
//! 次数是它抽样后放大的，算估算；访客的地址与别处一样，查出城市就丢。取不到只在来处那一页说一声，别的照常。
//!
//! 同一个请求不算两遍：入口网关已经记着的域名用网关的；nginx 有同名站点的，算在那个站点上，替下 nginx 自己那份
//! （见 `origin.rs`）；对不上名字的重复，由人在设置里关掉。

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argus_core::mesh::Node;
use axum::Router;
use axum::extract::State;
use axum::routing::{get, put};
use hermes::http::{AppError, AppResult, Body, Data, activity, done};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use zeroize::Zeroizing;

use crate::session::Me;
use crate::traffic::Span;
use crate::{Argus, now};

const EVERY_S: i64 = 300;
const HOUR_S: i64 = 3600;
const DAY_S: i64 = 86_400;
/// 它留三十一天，一次最多查三十天。
const BACK_S: i64 = 30 * DAY_S;
/// 落下这么多就先按小时补，剩下的尾巴按五分钟取。
const BEHIND_S: i64 = 6 * HOUR_S;
/// 刚过去的一刻钟，它的数还会再长一点，下一次重取。
const SETTLING_S: i64 = 900;
/// 一次查询每个域最多答这么多行。
const MOST: usize = 10_000;
/// 一次查询最多带这么多个域。
const ZONES: usize = 10;

pub fn routes() -> Router<Arc<Argus>> {
    Router::new()
        .route(
            "/api/v1/cloudflare",
            activity("argus.cloudflare.show", get(show))
                .merge(activity("argus.cloudflare.connect", put(connect)))
                .merge(activity(
                    "argus.cloudflare.disconnect",
                    axum::routing::delete(disconnect),
                )),
        )
        .route("/api/v1/cloudflare/skip", activity("argus.cloudflare.skip", put(skip)))
}

/// 为什么取不到。前两种要人来改，后一种过会儿自己会好。
#[derive(Clone, Copy, Debug, PartialEq)]
enum Problem {
    /// 令牌不对或已经作废。
    Token,
    /// 令牌是真的，但缺权限，或一个域都没选。
    Scope,
    Unreachable,
}

impl Problem {
    fn name(self) -> &'static str {
        match self {
            Self::Token => "token",
            Self::Scope => "scope",
            Self::Unreachable => "unreachable",
        }
    }

    fn told(status: u16, errors: &[Told]) -> Self {
        let says = |w: &str| errors.iter().any(|e| e.message.to_ascii_lowercase().contains(w));
        match status {
            400 | 401 => Self::Token,
            _ if says("invalid access token") || says("invalid api token") => Self::Token,
            403 => Self::Scope,
            _ if says("authoriz") || says("permission") || says("does not have access") => Self::Scope,
            _ => Self::Unreachable,
        }
    }
}

#[derive(Deserialize)]
struct Told {
    #[serde(default)]
    message: String,
}

/// 两种接口的答复：REST 的在 `result`，GraphQL 的在 `data`。
#[derive(Deserialize)]
struct Answer<T> {
    errors: Option<Vec<Told>>,
    #[serde(alias = "data")]
    result: Option<T>,
}

#[derive(Deserialize)]
struct Zone {
    id: String,
}
#[derive(Deserialize)]
struct Found {
    viewer: Viewer,
}
#[derive(Deserialize)]
struct Viewer {
    zones: Vec<Groups>,
}
#[derive(Deserialize)]
struct Groups {
    all: Vec<Group>,
    bad: Vec<Group>,
}
#[derive(Deserialize)]
struct Group {
    count: i64,
    dimensions: Dimensions,
}
#[derive(Deserialize)]
struct Dimensions {
    at: String,
    #[serde(rename = "clientRequestHTTPHost")]
    host: String,
    #[serde(rename = "clientIP")]
    ip: String,
    #[serde(rename = "clientCountryName", default)]
    country: String,
}

/// (五分钟或一小时的起点, 域名, 地方) → (次数, 其中没答好的)
type Cells = BTreeMap<(i64, String, i64), (i64, i64)>;

/// 从 `from` 起该取到哪里、多细。落得远就一天一天按小时取，最后至少留两小时按五分钟取：
/// 下一次会把最后一刻钟重取一遍，不能咬进一小时一格的里面。
fn chunk(from: i64, end: i64) -> (i64, i64, i64) {
    if end - from <= BEHIND_S {
        return (from, end, EVERY_S);
    }
    let from = from.div_euclid(HOUR_S) * HOUR_S;
    let last = (end - 2 * HOUR_S).div_euclid(HOUR_S) * HOUR_S;
    (from, last.min(from + DAY_S), HOUR_S)
}

/// `Shop.Example.com:443` → `shop.example.com`；写不进网址的不要，那是乱敲门的。
fn host(raw: &str) -> Option<String> {
    let name = raw.split(':').next()?.trim_end_matches('.').to_ascii_lowercase();
    Node::parse(&Node::Domain(name.clone()).id()).map(|_| name)
}

impl Argus {
    fn cipher(&self) -> Aes256Gcm {
        let key = Sha256::new_with_prefix(b"argus cloudflare token\0")
            .chain_update(self.config.state_secret.as_bytes())
            .finalize();
        Aes256Gcm::new(&key)
    }

    fn seal(&self, token: &str) -> Vec<u8> {
        let mut out = vec![0u8; 12];
        OsRng.fill_bytes(&mut out);
        let sealed = self.cipher().encrypt(Nonce::from_slice(&out), token.as_bytes());
        out.extend(sealed.expect("AES-GCM encryption"));
        out
    }

    /// 换过 `state_secret` 就打不开了，当作令牌失效，请人重填。
    fn unseal(&self, sealed: &[u8]) -> Result<Zeroizing<String>, Problem> {
        let (nonce, body) = sealed.split_at_checked(12).ok_or(Problem::Token)?;
        let plain = self.cipher().decrypt(Nonce::from_slice(nonce), body);
        let plain = plain.map_err(|_| Problem::Token)?;
        String::from_utf8(plain).map(Zeroizing::new).map_err(|_| Problem::Token)
    }

    async fn ask<T: serde::de::DeserializeOwned>(
        &self,
        token: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<T, Problem> {
        let url = format!("{}{path}", self.config.cloudflare_url.trim_end_matches('/'));
        let req = match body {
            Some(b) => self.http.post(url).json(&b),
            None => self.http.get(url),
        };
        let lost = |e: reqwest::Error| {
            tracing::warn!(error = %e.without_url(), "asking Cloudflare failed");
            Problem::Unreachable
        };
        let res = req
            .timeout(Duration::from_secs(30))
            .bearer_auth(token)
            .send()
            .await
            .map_err(lost)?;
        let status = res.status().as_u16();
        let told: Answer<T> = match res.json().await {
            Ok(a) => a,
            Err(_) if status != 200 => return Err(Problem::told(status, &[])),
            Err(e) => return Err(lost(e)),
        };
        let errors = told.errors.unwrap_or_default();
        match told.result {
            Some(r) if status == 200 && errors.is_empty() => Ok(r),
            _ => {
                let said = errors.first().map_or("", |e| &e.message[..]);
                let why = Problem::told(status, &errors);
                tracing::warn!(status, said, why = why.name(), "Cloudflare refused");
                Err(why)
            }
        }
    }

    /// 令牌够得着的那些域。
    async fn zones(&self, token: &str) -> Result<Vec<String>, Problem> {
        let zones: Vec<Zone> = self.ask(token, "/zones?per_page=50", None).await?;
        if zones.is_empty() {
            return Err(Problem::Scope);
        }
        Ok(zones.into_iter().map(|z| z.id).collect())
    }

    /// 这段时间里谁从哪里来了多少。答满了（多半漏了零头）就是 None，请换短一点的时段再问。
    async fn callers(
        &self,
        token: &str,
        zones: &[String],
        (from, to, grain): (i64, i64, i64),
        seen: &mut Seen,
    ) -> Result<Option<Cells>, Problem> {
        let at = if grain == HOUR_S {
            "datetimeHour"
        } else {
            "datetimeFiveMinutes"
        };
        // 只要访客自己发的：Pages 的函数与 Worker 转手的那一遍不算。探针的上报、面板的探测、面板页面自己的取数也不算
        let own = "requestSource: \"eyeball\", userAgent_neq: \"Argus\", userAgent_notlike: \"argus-agent/%\", \
                   clientRequestHTTPHost_neq: $agent, \
                   OR: [{ clientRequestHTTPHost_neq: $panel }, { clientRequestPath_notlike: \"/api/%\" }]";
        let part = |name: &str, more: &str| {
            format!(
                "{name}: httpRequestsAdaptiveGroups(limit: {MOST}, orderBy: [count_DESC], \
                 filter: {{ datetime_geq: $from, datetime_lt: $to, {own}{more} }}) \
                 {{ count dimensions {{ at: {at} clientRequestHTTPHost clientIP clientCountryName }} }}"
            )
        };
        let query = format!(
            "query ($zones: [string!], $from: Time, $to: Time, $agent: string, $panel: string) \
             {{ viewer {{ zones(filter: {{ zoneTag_in: $zones }}) {{ {} {} }} }} }}",
            part("all", ""),
            part("bad", ", edgeResponseStatus_geq: 400")
        );
        let name = |u: &str| url::Url::parse(u).ok().and_then(|u| u.host_str().map(str::to_owned));
        let time = |t: i64| {
            let t = OffsetDateTime::from_unix_timestamp(t).expect("a sane clock");
            t.format(&Rfc3339).expect("RFC 3339")
        };
        let mut cells = Cells::new();
        for some in zones.chunks(ZONES) {
            let vars = json!({ "zones": some, "from": time(from), "to": time(to),
                               "agent": name(&self.config.agent_url), "panel": name(&self.config.public_url) });
            let body = json!({ "query": query, "variables": vars });
            let found: Found = self.ask(token, "/graphql", Some(body)).await?;
            for z in found.viewer.zones {
                if z.all.len() >= MOST && to - from > HOUR_S {
                    return Ok(None);
                }
                for (g, bad) in z.all.iter().map(|g| (g, false)).chain(z.bad.iter().map(|g| (g, true))) {
                    let d = &g.dimensions;
                    let (Some(host), Ok(at), Ok(ip)) =
                        (host(&d.host), OffsetDateTime::parse(&d.at, &Rfc3339), d.ip.parse())
                    else {
                        continue;
                    };
                    let place = self.atlas.place_or_land(ip, &d.country, seen);
                    let cell = cells.entry((at.unix_timestamp(), host, place)).or_default();
                    match bad {
                        true => cell.1 += g.count,
                        false => cell.0 += g.count,
                    }
                }
            }
        }
        // 两份各自抽样，没答好的可能反而多出一点
        for c in cells.values_mut() {
            c.0 = c.0.max(c.1);
        }
        Ok(Some(cells))
    }

    /// 从上次取到的地方接着取。取完一段存一段，断在哪里，下次就从哪里接。
    async fn sync(&self, owner: i64, sealed: &[u8], synced: Option<i64>) -> Result<(), Problem> {
        let token = self.unseal(sealed)?;
        let zones = self.zones(&token).await?;
        let end = now().div_euclid(EVERY_S) * EVERY_S;
        let mut from = synced.map_or(0, |s| s - SETTLING_S).max(end - BACK_S);
        while from < end {
            let (start, mut to, grain) = chunk(from, end);
            let mut seen = Seen::new();
            let cells = loop {
                match self.callers(&token, &zones, (start, to, grain), &mut seen).await? {
                    Some(c) => break c,
                    None => to = start + ((to - start) / 2 / HOUR_S).max(1) * HOUR_S,
                }
            };
            let saved = self.save_domains(owner, sealed, (start, to), cells, seen).await;
            saved.map_err(|e| {
                tracing::error!(error = %e, "saving what Cloudflare said failed");
                Problem::Unreachable
            })?;
            from = to;
        }
        Ok(())
    }

    async fn save_domains(
        &self,
        owner: i64,
        sealed: &[u8],
        (from, to): (i64, i64),
        cells: Cells,
        seen: Seen,
    ) -> sqlx::Result<()> {
        self.save_places(seen).await?;
        let mut tx = self.db.begin().await?;
        // 取的时候令牌被换掉或删掉了，这份就不要了
        let still = "UPDATE argus.cloudflare SET synced = to_timestamp($3) WHERE owner_id = $1 AND token = $2";
        let still = sqlx::query(still).bind(owner).bind(sealed).bind(to as f64);
        if still.execute(&mut *tx).await?.rows_affected() == 0 {
            return Ok(());
        }
        sqlx::query(
            "DELETE FROM argus.domain WHERE owner_id = $1 AND at >= to_timestamp($2) AND at < to_timestamp($3)",
        )
        .bind(owner)
        .bind(from as f64)
        .bind(to as f64)
        .execute(&mut *tx)
        .await?;
        let (keys, sums): (Vec<_>, Vec<_>) = cells.into_iter().unzip();
        sqlx::query(
            "INSERT INTO argus.domain (owner_id, at, host, place, hits, bad)
             SELECT $1, to_timestamp(x.at), x.host, x.place, x.hits, x.bad
             FROM unnest($2::float8[], $3::text[], $4::bigint[], $5::bigint[], $6::bigint[]) AS x (at, host, place, hits, bad)",
        )
        .bind(owner)
        .bind(keys.iter().map(|k| k.0 as f64).collect::<Vec<_>>())
        .bind(keys.iter().map(|k| &k.1[..]).collect::<Vec<_>>())
        .bind(keys.iter().map(|k| k.2).collect::<Vec<_>>())
        .bind(sums.iter().map(|s| s.0).collect::<Vec<_>>())
        .bind(sums.iter().map(|s| s.1).collect::<Vec<_>>())
        .execute(&mut *tx)
        .await?;
        tx.commit().await
    }

    /// 把每个人的都取一遍；`only` 只取他的。要人来改的毛病，一小时才再试一次。
    pub(crate) async fn sync_cloudflare(&self, only: Option<i64>) -> sqlx::Result<()> {
        let _turn = self.asking_cloudflare.lock().await;
        let rows = sqlx::query(
            "SELECT owner_id, token, extract(epoch FROM synced)::bigint AS synced, problem
             FROM argus.cloudflare WHERE $1::bigint IS NULL OR owner_id = $1",
        )
        .bind(only)
        .fetch_all(&self.db)
        .await?;
        for r in rows {
            let (owner, sealed): (i64, Vec<u8>) = (r.try_get("owner_id")?, r.try_get("token")?);
            let stuck = matches!(r.try_get::<Option<&str>, _>("problem")?, Some("token" | "scope"));
            if only.is_none() && stuck && now().div_euclid(EVERY_S) % (HOUR_S / EVERY_S) != 0 {
                continue;
            }
            let problem = self.sync(owner, &sealed, r.try_get("synced")?).await.err();
            sqlx::query("UPDATE argus.cloudflare SET problem = $3 WHERE owner_id = $1 AND token = $2")
                .bind(owner)
                .bind(&sealed)
                .bind(problem.map(Problem::name))
                .execute(&self.db)
                .await?;
        }
        Ok(())
    }
}

pub(crate) type Seen = HashMap<i64, crate::origin::Spot>;

/// 这个人的那一份：接上了没有、有什么毛病、哪些域名不要。
pub(crate) struct Link {
    pub problem: Option<String>,
    pub synced: Option<i64>,
    pub skip: HashSet<String>,
}

pub(crate) async fn link(a: &Argus, owner: i64) -> sqlx::Result<Option<Link>> {
    let row = sqlx::query(
        "SELECT problem, extract(epoch FROM synced)::bigint AS synced, skip FROM argus.cloudflare WHERE owner_id = $1",
    )
    .bind(owner)
    .fetch_optional(&a.db)
    .await?;
    row.map(|r| {
        Ok(Link {
            problem: r.try_get("problem")?,
            synced: r.try_get("synced")?,
            skip: r.try_get::<Vec<String>, _>("skip")?.into_iter().collect(),
        })
    })
    .transpose()
}

/// 域名 → 同名的 nginx 站点。
pub(crate) async fn sites(a: &Argus, owner: i64) -> sqlx::Result<HashMap<String, Node>> {
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT DISTINCT o.server_id, o.site FROM argus.origin o JOIN argus.server s ON s.id = o.server_id WHERE s.owner_id = $1",
    )
    .bind(owner)
    .fetch_all(&a.db)
    .await?;
    Ok(rows.into_iter().map(|(at, s)| (s.clone(), Node::Site(at, s))).collect())
}

async fn show(State(a): State<Arc<Argus>>, me: Me) -> AppResult<Data<Value>> {
    let Some(link) = link(&a, me.owner).await? else {
        return Ok(Data(json!({ "connected": false })));
    };
    let (v, sites) = (a.view(me.owner, Span::Hour).await?, sites(&a, me.owner).await?);
    let hosts: Vec<(String, i64)> = sqlx::query_as(
        "SELECT host, sum(hits)::bigint FROM argus.domain WHERE owner_id = $1 AND at > now() - interval '30 days'
         GROUP BY host ORDER BY 2 DESC, 1 LIMIT 500",
    )
    .bind(me.owner)
    .fetch_all(&a.db)
    .await?;
    // 网关与 nginx 已经记着的，不用人管；其余的由人说了算
    let hosts = hosts.into_iter().map(|(h, n)| {
        let state = match () {
            () if a.gate_tells(&v, &h) => "gateway",
            () if link.skip.contains(&h) => "off",
            () if sites.contains_key(&h) => "nginx",
            () => "on",
        };
        json!({ "host": h, "hits": n, "state": state })
    });
    Ok(Data(
        json!({ "connected": true, "problem": link.problem, "synced": link.synced, "hosts": hosts.collect::<Vec<_>>() }),
    ))
}

#[derive(Deserialize)]
struct Wanted {
    token: Zeroizing<String>,
}

/// 当场问一次，答得上来才存；答不上来说清楚是哪一种。
async fn connect(State(a): State<Arc<Argus>>, me: Me, Body(w): Body<Wanted>) -> AppResult<Data<Value>> {
    let token = w.token.trim();
    if token.is_empty() || token.len() > 200 || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Ok(Data(json!({ "ok": false, "problem": Problem::Token.name() })));
    }
    let end = now().div_euclid(EVERY_S) * EVERY_S;
    let tried = async {
        let zones = a.zones(token).await?;
        a.callers(token, &zones, (end - EVERY_S, end, EVERY_S), &mut Seen::new())
            .await?;
        Ok(zones.len())
    };
    let zones = match tried.await {
        Ok(n) => n,
        Err(why) => {
            let why: Problem = why;
            return Ok(Data(json!({ "ok": false, "problem": why.name() })));
        }
    };
    // 换了一枚，够得着的域可能也换了：从头取，旧的由新的盖掉
    sqlx::query(
        "INSERT INTO argus.cloudflare (owner_id, token) VALUES ($1, $2)
         ON CONFLICT (owner_id) DO UPDATE SET token = excluded.token, synced = NULL, problem = NULL",
    )
    .bind(me.owner)
    .bind(a.seal(token))
    .execute(&a.db)
    .await?;
    let (b, owner) = (a.clone(), me.owner);
    tokio::spawn(async move {
        if let Err(e) = b.sync_cloudflare(Some(owner)).await {
            tracing::error!(error = %e, "the first Cloudflare sync failed");
        }
    });
    Ok(Data(json!({ "ok": true, "zones": zones })))
}

async fn disconnect(State(a): State<Arc<Argus>>, me: Me) -> AppResult<Data<Value>> {
    let q = sqlx::query("DELETE FROM argus.cloudflare WHERE owner_id = $1").bind(me.owner);
    q.execute(&a.db).await?;
    Ok(done())
}

#[derive(Deserialize)]
struct Skip {
    host: String,
    skip: bool,
}

async fn skip(State(a): State<Arc<Argus>>, me: Me, Body(w): Body<Skip>) -> AppResult<Data<Value>> {
    let name = host(&w.host).ok_or(AppError::Invalid)?;
    let r = sqlx::query(
        "UPDATE argus.cloudflare SET skip = array_remove(skip, $2) || CASE WHEN $3 THEN ARRAY[$2] ELSE '{}'::text[] END
         WHERE owner_id = $1 AND cardinality(skip) < 1000",
    )
    .bind(me.owner)
    .bind(name)
    .bind(w.skip)
    .execute(&a.db)
    .await?;
    (r.rows_affected() == 1).then(done).ok_or(AppError::NotFound)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::flow::Browser;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;

    #[test]
    fn chunks_meet_and_never_split_an_hour() {
        let end = 1_798_460_700; // 某个整五分钟，不在整点
        let (mut from, mut hourly, mut n) = (end - BACK_S, true, 0);
        while from < end {
            let (start, to, grain) = chunk(from, end);
            assert!(start <= from && to > start && to - start <= DAY_S, "{from} {to}");
            assert!(n == 0 || start == from, "段与段首尾相接");
            assert!(hourly || grain == EVERY_S, "细的之后不再有粗的");
            assert!(grain == EVERY_S || (start % HOUR_S, to % HOUR_S) == (0, 0));
            hourly = grain == HOUR_S;
            if !hourly {
                assert!(to - start >= SETTLING_S, "下一次重取不会咬进一小时一格的里面");
            }
            (from, n) = (to, n + 1);
        }
        assert_eq!(chunk(end - SETTLING_S, end), (end - SETTLING_S, end, EVERY_S));
    }

    #[test]
    fn refusals_say_what_to_fix() {
        let said = |m: &str| vec![Told { message: m.into() }];
        assert_eq!(Problem::told(401, &said("Authentication error")), Problem::Token);
        assert_eq!(Problem::told(403, &said("Invalid access token")), Problem::Token);
        assert_eq!(
            Problem::told(403, &said("Unauthorized to access requested resource")),
            Problem::Scope
        );
        assert_eq!(
            Problem::told(200, &said("not authorized for that zone")),
            Problem::Scope
        );
        assert_eq!(Problem::told(502, &[]), Problem::Unreachable);
        assert_eq!(host("Shop.Example.com:443").as_deref(), Some("shop.example.com"));
        assert_eq!(host("a b"), None);
    }

    /// Cloudflare 的替身：每次问都答同样几行，时刻落在问的那段的开头。
    pub(crate) fn cloudflare() -> Router {
        async fn zones(h: HeaderMap) -> axum::response::Response {
            let told = |m: &str| {
                axum::Json(json!({ "success": false, "errors": [{ "code": 1, "message": m }], "result": null }))
            };
            match h["authorization"].to_str().unwrap() {
                "Bearer good" | "Bearer half" => {
                    axum::Json(json!({ "errors": [], "result": [{ "id": "z1", "name": "a.test" }] })).into_response()
                }
                "Bearer empty" => axum::Json(json!({ "errors": [], "result": [] })).into_response(),
                _ => (StatusCode::FORBIDDEN, told("Invalid access token")).into_response(),
            }
        }
        async fn graphql(h: HeaderMap, axum::Json(q): axum::Json<Value>) -> axum::Json<Value> {
            if h["authorization"] == "Bearer half" {
                return axum::Json(json!({ "data": null, "errors": [{ "message": "not authorized for that zone" }] }));
            }
            let v = &q["variables"];
            assert_eq!((&v["agent"], &v["panel"]), (&json!("api.a.test"), &json!("a.test")));
            let row = |host: &str, ip: &str, land: &str, n: i64| json!({ "count": n, "dimensions": { "at": v["from"], "clientRequestHTTPHost": host, "clientIP": ip, "clientCountryName": land } });
            let all = [
                row("blog.test", "81.2.69.142", "GB", 7),
                row("Blog.test:443", "81.2.69.160", "GB", 1),
                row("blog.test", "203.0.113.9", "NZ", 2),
                row("shop.test", "81.2.69.142", "GB", 50),
                row("gate.a.test", "81.2.69.142", "GB", 1000),
                row("copy.test", "81.2.69.142", "GB", 3),
            ];
            let bad = [row("blog.test", "203.0.113.9", "NZ", 1)];
            axum::Json(json!({ "data": { "viewer": { "zones": [{ "all": all, "bad": bad }] } }, "errors": null }))
        }
        Router::new()
            .route("/zones", get(zones))
            .route("/graphql", axum::routing::post(graphql))
    }

    /// 接上之后，别处看不见的域名有了来处；网关与 nginx 记着的不重复算；关掉的不算；拔掉就都没了。
    pub(crate) async fn domains_have_origins(a: &Arc<Argus>, b: &Browser, stranger: &Browser, site: &str) {
        let connect = async |who: &Browser, token: &str| {
            let r = who
                .call("PUT", "/api/v1/cloudflare", Some(json!({ "token": token })))
                .await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.json);
            r.json["data"].clone()
        };
        for (token, why) in [("wrong", "token"), ("empty", "scope"), ("half", "scope"), ("", "token")] {
            assert_eq!(
                connect(b, token).await,
                json!({ "ok": false, "problem": why }),
                "{token}"
            );
        }
        assert_eq!(
            b.get("/api/v1/cloudflare").await,
            json!({ "connected": false }),
            "答不上来就不存"
        );
        assert_eq!(connect(b, " good\n").await, json!({ "ok": true, "zones": 1 }));
        a.sync_cloudflare(None).await.unwrap(); // 与后台那次排着队，等它回来时历史已经齐了
        a.sync_cloudflare(None).await.unwrap(); // 再取一遍，重叠的一刻钟不会算两次

        let sealed: Vec<u8> = sqlx::query_scalar("SELECT token FROM argus.cloudflare")
            .fetch_one(&a.db)
            .await
            .unwrap();
        assert!(!sealed.windows(4).any(|w| w == b"good"), "令牌封着");
        let shown = b.get("/api/v1/cloudflare").await;
        assert!(
            shown["synced"].is_i64() && shown["problem"].is_null() && !shown.to_string().contains("good"),
            "{shown}"
        );
        let state = |v: &Value, h: &str| {
            v["hosts"].as_array().unwrap().iter().find(|x| x["host"] == h).unwrap()["state"].clone()
        };
        assert_eq!(state(&shown, "blog.test"), "on");
        assert_eq!(state(&shown, "shop.test"), "nginx");
        assert_eq!(state(&shown, "gate.a.test"), "gateway");
        let off = json!({ "host": "copy.test", "skip": true });
        assert_eq!(
            b.call("PUT", "/api/v1/cloudflare/skip", Some(off.clone())).await.status,
            StatusCode::OK
        );
        assert_eq!(
            stranger.call("PUT", "/api/v1/cloudflare/skip", Some(off)).await.status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(state(&b.get("/api/v1/cloudflare").await, "copy.test"), "off");

        let o = b.get("/api/v1/traffic/origins?range=30d").await;
        assert_eq!(o["cloudflare"]["problem"], Value::Null);
        let nodes = o["nodes"].as_array().unwrap();
        let land = |id: &Value| {
            o["places"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["id"] == *id)
                .map(|p| p["country"].clone())
        };
        // 每段答一遍，所以只看比例
        let sum = |id: &str, country: &str| -> (i64, i64) {
            let hits = o["hits"].as_array().unwrap().iter();
            let mine = hits
                .filter(|h| nodes[h[0].as_u64().unwrap() as usize]["id"] == id && land(&h[1]) == Some(json!(country)));
            mine.fold((0, 0), |a, h| {
                (a.0 + h[2].as_i64().unwrap(), a.1 + h[3].as_i64().unwrap())
            })
        };
        let times = sum("cf:blog.test", "GB").0 / 8;
        assert!(times > 29, "三十天都补上了：{times}");
        assert_eq!(sum("cf:blog.test", "GB"), (8 * times, 0), "大小写与端口不分家");
        assert_eq!(
            sum("cf:blog.test", "NZ"),
            (2 * times, times),
            "查不出城市就画在那个国家"
        );
        assert_eq!(
            sum(site, "GB"),
            (50 * times, 0),
            "算在 nginx 的同名站点上，并替下它自己那份"
        );
        assert!(
            !nodes
                .iter()
                .any(|n| n["id"] == "cf:gate.a.test" || n["id"] == "cf:copy.test"),
            "{o}"
        );
        assert!(
            !o.to_string().contains("81.2.69") && !o.to_string().contains("203.0.113"),
            "访客的地址不给界面"
        );
        let theirs = stranger.get("/api/v1/traffic/origins?range=30d").await;
        assert_eq!((&theirs["hits"], &theirs["cloudflare"]), (&json!([]), &Value::Null));

        assert_eq!(
            b.call("DELETE", "/api/v1/cloudflare", None).await.status,
            StatusCode::OK
        );
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM argus.domain")
            .fetch_one(&a.db)
            .await
            .unwrap();
        assert_eq!(left, 0);
    }
}
