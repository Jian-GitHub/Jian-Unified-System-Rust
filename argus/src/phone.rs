//! 手机应用（仓库 Jian-Unified-System-iOS）：登录一次就记住，以及出事时让手机响。
//!
//! 登录有两条路，最后都换成一把长期钥匙：
//! - 邮箱与密码：应用自己的界面，直接交给 Apollo（`/v1/sso/password`），拿到的授权码连同自己藏着的 verifier 交到
//!   这里，我们再去 Apollo 换。密码从不经过 Argus。
//! - 通行密钥与第三方账户只能在系统的登录窗口里走：借用网页那一套，最后不发 Cookie，而是经 `argus://` 交给应用
//!   一个一次性的码；别的应用即使截到，没有 verifier 也换不了。
//!
//! 其实是两把：平时用的那把只能看、只能收通知；改动另要一把（请求头 [`EDIT`]），手机把它锁在面容 ID 或锁屏密码后面。
//! 网页面板里能看到每一台，随时移除，两把一起作废。
//!
//! 直接向苹果推送要付费的开发者账号，所以响铃借用 App Store 里的 Bark：我们发给 Bark，点开通知由 `argus://` 回到应用里
//! 出事的那一页。哪天有了账号，换掉的只是 [`Argus::ring`] 发往哪里。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use argus_core::watch::Change;
use axum::Router;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hermes::http::{AppError, AppResult, Body, ClientIp, Data, activity, done, same};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use time::OffsetDateTime;

use crate::alerts::{Event, What};
use crate::note::{LANGS, Note};
use crate::session::{Me, too_many};
use crate::{Argus, now, random_hex, room};

/// 应用登记的自定义网址，登录完回到这里。
pub(crate) const BACK: &str = "argus://signed-in";
/// 改动钥匙放在这个请求头里。
const EDIT: &str = "x-argus-edit";
const CODE_FOR: Duration = Duration::from_secs(120);
const IDLE_DAYS: i64 = 90;
/// 最近来过的时刻隔这么久才写一次库。
const SEEN_EVERY_S: i64 = 3600;

pub fn routes() -> Router<Arc<Argus>> {
    Router::new()
        .route("/api/v1/phone/claim", activity("argus.phone.claim", post(claim)))
        .route("/api/v1/phone/sign-in", activity("argus.phone.sign_in", post(sign_in)))
        .route(
            "/api/v1/phone",
            activity("argus.phone.register", put(register)).merge(activity("argus.phone.leave", delete(leave))),
        )
        .route("/api/v1/phones", activity("argus.phone.list", get(list)))
        .route("/api/v1/phones/{id}", activity("argus.phone.remove", delete(remove)))
        .route("/api/v1/phones/{id}/test", activity("argus.phone.test", post(test)))
}

#[derive(Clone)]
pub(crate) struct Phone {
    pub id: i64,
    pub owner: i64,
    name: String,
    model: String,
    pub person: Value,
    token_hash: Vec<u8>,
    /// 早先登录的手机没有这一把，只能看。
    edit_hash: Option<Vec<u8>>,
    lang: String,
    /// `https://主机/钥匙`；没开通知就没有。
    bark: Option<String>,
    created: i64,
    seen: i64,
}

pub(crate) async fn load(db: &PgPool) -> sqlx::Result<Vec<Phone>> {
    let rows = sqlx::query("SELECT * FROM argus.phone").fetch_all(db).await?;
    let at = |r: &sqlx::postgres::PgRow, c: &str| r.try_get::<OffsetDateTime, _>(c).map(OffsetDateTime::unix_timestamp);
    rows.iter()
        .map(|r| {
            Ok(Phone {
                id: r.try_get("id")?,
                owner: r.try_get("owner_id")?,
                name: r.try_get("name")?,
                model: r.try_get("model")?,
                person: r.try_get("person")?,
                token_hash: r.try_get("token_hash")?,
                edit_hash: r.try_get("edit_hash")?,
                lang: r.try_get("lang")?,
                bark: r.try_get("bark")?,
                created: at(r, "created_at")?,
                seen: at(r, "seen_at")?,
            })
        })
        .collect()
}

// ───────────────────────────── 登录 ─────────────────────────────

/// 登录完、还没被应用领走的那几个。只在内存里：重启丢了，再登一次就是。
#[derive(Default)]
pub(crate) struct Codes(Mutex<HashMap<[u8; 32], Waiting>>);

struct Waiting {
    owner: i64,
    person: Value,
    challenge: String,
    since: Instant,
}

/// 应用给的 challenge：SHA-256 的 base64url，43 个字符。
pub(crate) fn is_challenge(s: &str) -> bool {
    s.len() == 43 && URL_SAFE_NO_PAD.decode(s).is_ok_and(|b| b.len() == 32)
}

impl Codes {
    pub(crate) fn issue(&self, owner: i64, person: Value, challenge: String) -> String {
        let code = random_hex();
        let mut map = self.0.lock().expect("not poisoned");
        map.retain(|_, w| w.since.elapsed() < CODE_FOR);
        let waiting = Waiting {
            owner,
            person,
            challenge,
            since: Instant::now(),
        };
        map.insert(Sha256::digest(&code).into(), waiting);
        code
    }

    /// 只能领一次；verifier 不对，码也就此作废。
    fn take(&self, code: &str, verifier: &str) -> Option<(i64, Value)> {
        let key: [u8; 32] = Sha256::digest(code).into();
        let w = self.0.lock().expect("not poisoned").remove(&key)?;
        let proof = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier));
        (w.since.elapsed() < CODE_FOR && same(proof.as_bytes(), w.challenge.as_bytes())).then_some((w.owner, w.person))
    }
}

#[derive(Deserialize)]
struct Claim {
    code: String,
    verifier: String,
    name: String,
    #[serde(default)]
    model: String,
}

/// 码是我们自己发的：人从系统的登录窗口回来。
async fn claim(State(a): State<Arc<Argus>>, ip: ClientIp, Body(c): Body<Claim>) -> AppResult<Response> {
    if !a.apollo.allow(ip) {
        return Ok(too_many());
    }
    let who = a.codes.take(&c.code, &c.verifier).ok_or(AppError::Credentials)?;
    hand_key(&a, who, &c).await
}

/// 码是 Apollo 直接发给应用的。
async fn sign_in(State(a): State<Arc<Argus>>, ip: ClientIp, Body(c): Body<Claim>) -> AppResult<Response> {
    if !a.apollo.allow(ip) {
        return Ok(too_many());
    }
    let view = a.redeem(c.code.clone(), c.verifier.clone()).await?;
    let who = a.keep_person(view).await?;
    hand_key(&a, who, &c).await
}

async fn hand_key(a: &Arc<Argus>, (owner, person): (i64, Value), c: &Claim) -> AppResult<Response> {
    room(a.world().phones.values().filter(|p| p.owner == owner).count())?;
    let short = |s: &str| s.trim().chars().take(60).collect::<String>();
    let name = Some(short(&c.name))
        .filter(|n| !n.is_empty())
        .unwrap_or("iPhone".into());
    let (token, edit) = (random_hex(), random_hex());
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO argus.phone (owner_id, name, model, person, token_hash, edit_hash)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(owner)
    .bind(name)
    .bind(short(&c.model))
    .bind(&person)
    .bind(Sha256::digest(&token).to_vec())
    .bind(Sha256::digest(&edit).to_vec())
    .fetch_one(&a.db)
    .await?;
    a.reload().await?;
    Ok(Data(json!({ "id": id, "token": token, "edit": edit, "person": person })).into_response())
}

/// 请求头里带着哪台手机的钥匙。没带是 None，带了但不认识是错误。
pub(crate) fn bearer(a: &Arc<Argus>, headers: &HeaderMap) -> AppResult<Option<Phone>> {
    let Some(v) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let token = v.to_str().ok().and_then(|v| v.strip_prefix("Bearer "));
    let hash = Sha256::digest(token.ok_or(AppError::Credentials)?).to_vec();
    let t = now();
    let (phone, stale) = {
        let mut w = a.world();
        let p = w.phones.values_mut().find(|p| p.token_hash == hash);
        let p = p
            .filter(|p| t - p.seen < IDLE_DAYS * 86_400)
            .ok_or(AppError::Credentials)?;
        let stale = t - p.seen >= SEEN_EVERY_S;
        if stale {
            p.seen = t;
        }
        (p.clone(), stale)
    };
    if stale {
        let (db, id) = (a.db.clone(), phone.id);
        tokio::spawn(async move {
            let saved = sqlx::query("UPDATE argus.phone SET seen_at = now() WHERE id = $1").bind(id);
            if let Err(e) = saved.execute(&db).await {
                tracing::warn!(error = %e, "phone visit was not saved");
            }
        });
    }
    Ok(Some(phone))
}

impl Phone {
    /// 这个请求带着这台手机的改动钥匙。
    pub(crate) fn may_edit(&self, headers: &HeaderMap) -> bool {
        let given = headers.get(EDIT).map(|v| Sha256::digest(v.as_bytes()));
        matches!((given, &self.edit_hash), (Some(g), Some(h)) if same(&g, h))
    }
}

impl FromRequestParts<Arc<Argus>> for Phone {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, a: &Arc<Argus>) -> AppResult<Self> {
        bearer(a, &parts.headers)?.ok_or(AppError::Credentials)
    }
}

// ───────────────────────────── 手机自己的事 ─────────────────────────────

#[derive(Deserialize)]
struct Register {
    /// 应用界面的语言，通知也用它。
    lang: String,
    /// Bark 里复制来的网址；空 = 不要通知了，不给 = 照旧（只是换了界面语言）。
    bark: Option<String>,
}

async fn register(State(a): State<Arc<Argus>>, p: Phone, Body(r): Body<Register>) -> AppResult<Data<Value>> {
    let lang = LANGS.into_iter().find(|l| *l == r.lang).unwrap_or(LANGS[0]);
    let bark = match r.bark.as_deref().map(str::trim) {
        None => p.bark,
        Some("") => None,
        Some(url) => Some(bell(url).ok_or(AppError::Invalid)?),
    };
    let mut tx = a.db.begin().await?;
    // 重装或换了账户登录：同一个 Bark 只归最后登记的那台，免得一件事响两遍、或响给前一个人
    sqlx::query("UPDATE argus.phone SET bark = NULL WHERE bark = $1 AND id <> $2")
        .bind(&bark)
        .bind(p.id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE argus.phone SET bark = $2, lang = $3 WHERE id = $1")
        .bind(p.id)
        .bind(&bark)
        .bind(lang)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    a.reload().await?;
    Ok(Data(json!({ "bark": bark })))
}

async fn leave(State(a): State<Arc<Argus>>, p: Phone) -> AppResult<Data<Value>> {
    drop_phone(&a, p.owner, p.id).await
}

// ───────────────────────────── 网页里看到的手机 ─────────────────────────────

async fn list(State(a): State<Arc<Argus>>, me: Me) -> Data<Value> {
    let w = a.world();
    let mine = w.phones.values().filter(|p| p.owner == me.owner);
    let phones: Vec<Value> = mine
        .map(|p| {
            json!({ "id": p.id, "name": p.name, "model": p.model, "created_at": p.created, "seen_at": p.seen,
                    "bell": p.bark.is_some(), "here": me.phone() == Some(p.id) })
        })
        .collect();
    Data(json!({ "phones": phones }))
}

async fn remove(State(a): State<Arc<Argus>>, me: Me, Path(id): Path<i64>) -> AppResult<Data<Value>> {
    drop_phone(&a, me.owner, id).await
}

async fn drop_phone(a: &Argus, owner: i64, id: i64) -> AppResult<Data<Value>> {
    let gone = sqlx::query("DELETE FROM argus.phone WHERE id = $1 AND owner_id = $2")
        .bind(id)
        .bind(owner)
        .execute(&a.db)
        .await?;
    if gone.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    a.reload().await?;
    Ok(done())
}

/// 真的响一声，把 Bark 的回答原样告诉人。手机自己也能调，所以两种身份都认。
async fn test(
    State(a): State<Arc<Argus>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    req: Parts,
) -> AppResult<Data<Value>> {
    let owner = match bearer(&a, &headers)? {
        Some(p) if p.id == id => p.owner,
        Some(_) => return Err(AppError::NotFound),
        None => {
            let mut req = req;
            Me::from_request_parts(&mut req, &a).await?.owner
        }
    };
    let phone = a.world().phones.get(&id).filter(|p| p.owner == owner).cloned();
    let phone = phone.ok_or(AppError::NotFound)?;
    let body = a.message(&Note::test(&phone.lang, String::new()), "settings", "test", true);
    let error = match &phone.bark {
        None => Some("notifications are off on this phone".to_owned()),
        Some(bark) => a.knock(owner, bark, &body).await.err().map(|r| r.to_string()),
    };
    Ok(Data(json!({ "ok": error.is_none(), "error": error })))
}

// ───────────────────────────── 响铃 ─────────────────────────────

/// 认出 Bark 给的网址，只留“主机 + 钥匙”；人多半整条复制来，后面还跟着示例文字。
fn bell(raw: &str) -> Option<String> {
    let url = url::Url::parse(raw).ok().filter(|u| {
        (u.scheme() == "https" || cfg!(test) && u.host_str() == Some("127.0.0.1")) && u.username().is_empty()
    })?;
    let key = url.path_segments()?.next().filter(|k| (8..=100).contains(&k.len()))?;
    let plain = key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    plain.then(|| format!("{}/{key}", url.origin().ascii_serialization()))
}

#[derive(Debug)]
enum Refused {
    /// 再试也一样：钥匙不对，或 Bark 已经从手机上删掉。
    No(String),
    /// 过一会儿再试。
    Later(String),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::No(why) | Self::Later(why)) = self;
        f.write_str(why)
    }
}

/// 点开去应用里的哪一页，以及“同一件事”的记号：恢复的那条顶掉出事的那条，锁屏上一件事只占一行，说的是它现在的样子。
fn place(e: &Event) -> (String, String) {
    let id = e.subject_id;
    match e.what {
        What::Rule(rule, m, _) => (format!("servers/{id}"), format!("argus-{}-{rule}-{id}", m.name())),
        What::Service => (format!("services/{id}"), format!("argus-service-{id}")),
        What::Cert => (format!("services/{id}"), format!("argus-cert-{id}")),
    }
}

impl Argus {
    /// 出事的能穿过专注模式，恢复的不必。
    fn message(&self, note: &Note, page: &str, id: &str, urgent: bool) -> Value {
        // 没有详情时只发一句，不然标题与正文一模一样
        let (title, body) = match note.detail.is_empty() {
            true => (None, &note.title),
            false => (Some(&note.title), &note.detail),
        };
        json!({
            "title": title,
            "body": body,
            "url": format!("argus://{page}"),
            "id": id,
            "group": "Argus",
            "icon": format!("{}/icon-192.png", self.config.public_url),
            "level": if urgent { "timeSensitive" } else { "active" },
        })
    }

    async fn knock(&self, owner: i64, bark: &str, body: &Value) -> Result<(), Refused> {
        let client = self.caller(owner, bark).map_err(Refused::No)?;
        let res = client.post(bark).json(body).send().await;
        let res = res.map_err(|e| Refused::Later(e.without_url().to_string()))?;
        let status = res.status();
        if status.is_success() {
            return Ok(());
        }
        let said: Value = res.json().await.unwrap_or_default();
        let said: String = said["message"].as_str().unwrap_or_default().chars().take(200).collect();
        let why = format!("HTTP {} {said}", status.as_u16()).trim_end().to_owned();
        Err(match status.as_u16() {
            429 | 500.. => Refused::Later(why),
            _ => Refused::No(why),
        })
    }

    /// 让他的每一台手机响。各响各的，一时不应就再试两次。
    pub(crate) fn ring(self: &Arc<Self>, e: &Event) {
        let phones: Vec<(i64, String, String)> = {
            let w = self.world();
            let mine = w.phones.values().filter(|p| p.owner == e.owner);
            mine.filter_map(|p| Some((p.id, p.lang.clone(), p.bark.clone()?)))
                .collect()
        };
        let (page, id) = place(e);
        let (owner, urgent) = (e.owner, e.change == Change::Opened);
        for (phone, lang, bark) in phones {
            let body = self.message(&Note::of(e, &lang, String::new()), &page, &id, urgent);
            let a = self.clone();
            tokio::spawn(async move {
                for wait in [0, 5, 30] {
                    tokio::time::sleep(Duration::from_secs(wait)).await;
                    match a.knock(owner, &bark, &body).await {
                        Ok(()) => return,
                        Err(Refused::No(why)) => {
                            tracing::error!(phone, reason = %why, "Bark refused the notification");
                            return;
                        }
                        Err(Refused::Later(why)) => tracing::warn!(phone, reason = %why, "notification failed"),
                    }
                }
            });
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::flow::{Reply, cookie, login_to, send};
    use axum::body::Body as HttpBody;
    use axum::http::{Request, StatusCode};

    async fn ask(app: &Router, path: &str, body: &Value) -> Reply {
        let r = Request::post(path).header("content-type", "application/json");
        send(app, r.body(HttpBody::from(body.to_string())).unwrap()).await
    }

    fn proof(verifier: &str) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(verifier))
    }

    /// 经系统的登录窗口：网页那一套走完，拿一次性的码换两把钥匙（看的、改的）。
    pub(crate) async fn sign_in(app: &Router, apollo: &Router, token: &str) -> (String, String) {
        let verifier = random_hex();
        let back = login_to(app, apollo, token, &format!("app={}", proof(&verifier))).await;
        assert_eq!(cookie(&back, "argus_session"), None, "手机不留网页会话");
        let to = back.headers[header::LOCATION].to_str().unwrap();
        let code = to.strip_prefix("argus://signed-in?code=").unwrap();
        let claim = json!({ "code": code, "verifier": verifier, "name": " Jian's iPhone ", "model": "iPhone17,1" });
        let made = ask(app, "/api/v1/phone/claim", &claim).await;
        assert_eq!(made.status, StatusCode::OK, "{}", made.json);
        let again = ask(app, "/api/v1/phone/claim", &claim).await;
        assert_eq!(again.status, StatusCode::UNAUTHORIZED, "码只能用一次");
        let key = |name: &str| made.json["data"][name].as_str().unwrap().to_owned();
        (key("token"), key("edit"))
    }

    /// 在应用自己的界面里登录：码由 Apollo 直接发给应用（那一半在 `apollo/src/app_login.rs` 里测）。
    pub(crate) async fn sign_in_here(app: &Router, apollo: &Router, token: &str) -> String {
        let verifier = random_hex();
        let wanted = json!({ "client_id": "argus", "redirect_uri": "https://a.test/api/v1/auth/callback",
                             "code_challenge": proof(&verifier) });
        let mut keys = Vec::new();
        for verifier in [random_hex(), verifier] {
            let r = Request::post("/v1/sso/authorize")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"));
            let code = send(apollo, r.body(HttpBody::from(wanted.to_string())).unwrap()).await;
            let body = json!({ "code": code.json["code"], "verifier": verifier, "name": "" });
            keys.push(ask(app, "/api/v1/phone/sign-in", &body).await);
        }
        assert_eq!(keys[0].status, StatusCode::UNAUTHORIZED, "截到码的人没有 verifier");
        assert_eq!(keys[1].status, StatusCode::OK, "{}", keys[1].json);
        keys[1].json["data"]["token"].as_str().unwrap().to_owned()
    }

    pub(crate) async fn on_phone(app: &Router, key: &str, method: &str, path: &str, body: Value) -> Reply {
        with_edit(app, key, None, method, path, body).await
    }

    async fn with_edit(app: &Router, key: &str, edit: Option<&str>, method: &str, path: &str, body: Value) -> Reply {
        let mut r = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {key}"));
        if let Some(edit) = edit {
            r = r.header(EDIT, edit);
        }
        send(app, r.body(HttpBody::from(body.to_string())).unwrap()).await
    }

    /// 带上改动钥匙才改得了，也才看得到渠道的全文。
    pub(crate) async fn phone_edits(app: &Router, key: &str, edit: &str) {
        let new = json!({ "name": "from phone" });
        let wrong = with_edit(app, key, Some(key), "POST", "/api/v1/servers", new.clone()).await;
        assert_eq!(wrong.status, StatusCode::FORBIDDEN, "看的那把改不了");
        let alone = with_edit(app, edit, Some(edit), "GET", "/api/v1/snapshot", json!({})).await;
        assert_eq!(alone.status, StatusCode::UNAUTHORIZED, "改的那把单独没用");
        let made = with_edit(app, key, Some(edit), "POST", "/api/v1/servers", new).await;
        assert_eq!(made.status, StatusCode::OK, "{}", made.json);
        let path = format!("/api/v1/servers/{}", made.json["data"]["id"]);
        let gone = with_edit(app, key, Some(edit), "DELETE", &path, json!({})).await;
        assert_eq!(gone.status, StatusCode::OK);
        let shown = with_edit(app, key, Some(edit), "GET", "/api/v1/alerts", json!({})).await;
        assert!(shown.json.to_string().contains("/hook"), "{}", shown.json);
    }

    #[test]
    fn a_bark_address_is_cut_to_its_key() {
        let key = "AbCdEf123456";
        for raw in [
            "https://api.day.app/AbCdEf123456",
            "https://api.day.app/AbCdEf123456/推送内容?x=1",
        ] {
            assert_eq!(bell(raw), Some(format!("https://api.day.app/{key}")));
        }
        for bad in [
            "http://api.day.app/AbCdEf123456",
            "https://api.day.app/",
            "https://u@api.day.app/AbCdEf123456",
            "AbCdEf123456",
        ] {
            assert_eq!(bell(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_code_works_once_and_only_with_its_verifier() {
        let codes = Codes::default();
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest("secret"));
        assert!(is_challenge(&challenge) && !is_challenge("short") && !is_challenge(&"=".repeat(43)));
        let code = codes.issue(1, json!({}), challenge.clone());
        assert!(codes.take(&code, "guess").is_none());
        assert!(codes.take(&code, "secret").is_none(), "猜错一次就作废");
        let code = codes.issue(1, json!({}), challenge);
        assert_eq!(codes.take(&code, "secret").unwrap().0, 1);
        assert!(codes.take(&code, "secret").is_none());
    }
}
