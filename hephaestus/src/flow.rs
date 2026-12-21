//! 端到端测试：真实的 Apollo（同一个 Postgres）注册账户 → SSO 登录 Hephaestus → 设置、同步、条目、概览、
//! 发票 → 登出。`World` 也给 `link` 的链路测试用。需要 `JUS_TEST_DATABASE_URL`；没有就跳过。

use std::collections::HashMap;
use std::sync::Arc;

use apollo::Apollo;
use axum::Router;
use axum::body::Body as HttpBody;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{ApolloLink, Config, Hephaestus, random_hex};

/// 一个注册好的 Apollo 账户，经单体式的进程内链路登录了 Hephaestus。
pub(crate) struct World {
    pub app: Router,
    pub cookie: String,
    pub csrf: String,
    pub apollo: Arc<Apollo>,
    pub db: PgPool,
    /// Apollo 的账户令牌（授权页用它）。
    pub token: String,
    pub config: Config,
}

pub(crate) struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub json: Value,
}

pub(crate) async fn send(app: &Router, req: axum::http::Request<HttpBody>) -> Reply {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    Reply {
        status,
        headers,
        json: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

fn set_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(&format!("{name}=")))
        .map(|v| v.split(';').next().unwrap().to_owned())
}

/// 浏览器：开始登录 → Apollo 授权（账户令牌）→ 回调。返回会话 Cookie 与 CSRF 令牌。
/// `app` 同时挂着 Apollo 的对外路由（授权页）与 Hephaestus。
pub(crate) async fn login(app: &Router, token: &str) -> (String, String) {
    let start = send(
        app,
        axum::http::Request::get("/api/v1/auth/start?return_to=/records")
            .body(HttpBody::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(start.status, StatusCode::FOUND);
    let location = url::Url::parse(start.headers[header::LOCATION].to_str().unwrap()).unwrap();
    let q: HashMap<String, String> = location.query_pairs().into_owned().collect();
    let state_cookie = set_cookie(&start.headers, "heph_sso").unwrap();
    let code = send(
        app,
        axum::http::Request::post("/v1/sso/authorize")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(HttpBody::from(
                json!({"client_id": q["client_id"], "redirect_uri": q["redirect_uri"],
                       "code_challenge": q["code_challenge"]})
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    let code = code.json["code"].as_str().unwrap().to_owned();
    let back = send(
        app,
        axum::http::Request::get(format!("/api/v1/auth/callback?code={code}&state={}", q["state"]))
            .header(header::COOKIE, &state_cookie)
            .body(HttpBody::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(back.headers[header::LOCATION], "https://h.test/records");
    let cookie = set_cookie(&back.headers, "heph").unwrap();
    let me = send(
        app,
        axum::http::Request::get("/api/v1/session")
            .header(header::COOKIE, &cookie)
            .body(HttpBody::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.json);
    assert!(
        ["given", "middle", "family"]
            .iter()
            .all(|k| me.json["name"][k].is_string()),
        "{}",
        me.json
    );
    (cookie, me.json["csrf_token"].as_str().unwrap().to_owned())
}

impl World {
    pub async fn new() -> Option<Self> {
        Self::with(|_| {}).await
    }

    /// `configure` 可以改 Apollo 的配置（例如接上假的 Google）。
    pub async fn with(configure: impl FnOnce(&mut apollo::Config)) -> Option<Self> {
        let url = std::env::var("JUS_TEST_DATABASE_URL").ok()?;
        let db = PgPool::connect(&url).await.unwrap();
        hermes::db::migrate_all(&db).await.unwrap();
        let mut ac = apollo::Config::ephemeral("https://id.test");
        ac.sso_clients.push(apollo::sso::ClientConfig {
            id: "hephaestus".into(),
            redirect_uris: vec!["https://h.test/api/v1/auth/callback".into()],
            scope: 4,
            enabled: true,
        });
        configure(&mut ac);
        let apollo = Apollo::new(db.clone(), ac).unwrap();
        let config = Config {
            client_id: "hephaestus".into(),
            authorize_url: "https://id.test/authorize".into(),
            public_url: "https://h.test".into(),
            state_secret: "x".repeat(32),
            cookie_name: "heph".into(),
            cookie_secure: true,
            origins: vec![],
        };
        let mut w = Self {
            app: Router::new(),
            cookie: String::new(),
            csrf: String::new(),
            apollo,
            db,
            token: String::new(),
            config,
        };
        w.app = w.app_with(ApolloLink::InProcess(w.apollo.internal_router()));

        // Apollo 账户
        let email = format!("h{}@example.com", &random_hex()[..12]);
        let pw = "Correct-Horse-9";
        let reg = send(
            &w.app,
            axum::http::Request::post("/v1/account/registration")
                .header("content-type", "application/json")
                .body(HttpBody::from(
                    json!({"email": email, "password": pw, "confirm_password": pw}).to_string(),
                ))
                .unwrap(),
        )
        .await;
        w.token = reg.json["data"]["token"].as_str().unwrap().to_owned();
        (w.cookie, w.csrf) = login(&w.app, &w.token).await;
        Some(w)
    }

    /// 同一个 Apollo 与数据库上的另一个 Hephaestus（指定链路），连同 Apollo 的对外路由。
    pub fn app_with(&self, link: ApolloLink) -> Router {
        let h = Hephaestus::new(self.db.clone(), link, self.config.clone()).unwrap();
        self.apollo.router().merge(h.router())
    }

    fn req(&self, method: &str, path: &str) -> axum::http::request::Builder {
        axum::http::Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, &self.cookie)
            .header("x-csrf-token", &self.csrf)
    }

    async fn json(&self, method: &str, path: &str, version: Option<&str>, body: Value) -> Reply {
        let mut r = self.req(method, path).header("content-type", "application/json");
        if let Some(v) = version {
            r = r.header(header::IF_MATCH, format!("\"{v}\""));
        }
        send(&self.app, r.body(HttpBody::from(body.to_string())).unwrap()).await
    }
}

impl World {
    async fn get(&self, path: &str) -> Reply {
        send(&self.app, self.req("GET", path).body(HttpBody::empty()).unwrap()).await
    }

    async fn bytes(&self, path: &str) -> (StatusCode, Vec<u8>) {
        let res = self
            .app
            .clone()
            .oneshot(self.req("GET", path).body(HttpBody::empty()).unwrap())
            .await
            .unwrap();
        let status = res.status();
        (status, res.into_body().collect().await.unwrap().to_bytes().to_vec())
    }

    /// 换成一条读表时返回 `rows` 的链路（其余照常走 Apollo）：真的 Apollo 会去问 Google。
    fn fake_sheets(&mut self, rows: Arc<std::sync::Mutex<Vec<Vec<String>>>>) {
        let read = jus_contracts::internal::sheets_path("read");
        let tabs = jus_contracts::internal::sheets_path("tabs");
        let router = self.apollo.internal_router().layer(axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let (rows, read, tabs) = (rows.clone(), read.clone(), tabs.clone());
                async move {
                    if req.uri().path() == tabs {
                        return axum::Json(json!({"connected": true, "tabs": ["Rewards", "Me"]})).into_response();
                    }
                    if req.uri().path() == read {
                        let rows = rows.lock().unwrap().clone();
                        return axum::Json(json!({"url": "", "bound": true, "connected": true, "rows": rows}))
                            .into_response();
                    }
                    next.run(req).await
                }
            },
        ));
        self.app = self.app_with(ApolloLink::InProcess(router));
    }
}

fn grid(rows: &[&[&str]]) -> Vec<Vec<String>> {
    rows.iter()
        .map(|r| r.iter().map(|c| (*c).to_owned()).collect())
        .collect()
}

fn version(r: &Reply) -> String {
    r.json["version"]
        .as_str()
        .unwrap_or_else(|| panic!("{} {}", r.status, r.json))
        .to_owned()
}

/// 账本的一生：设置 → 同步一张表（预览、应用、改动、消失）→ 手工条目与修改 → 概览 → 发票
/// （草稿、开出、收款、作废与接替、补录历史发票、PDF）→ 停止同步 → 登出。示例数字都是假的。
#[tokio::test]
async fn ledger_lifecycle() {
    let Some(mut w) = World::new().await else { return };
    let rows = Arc::new(std::sync::Mutex::new(grid(&[
        &["Date", "Customer", "Job", "Hours", "Pay", "Parking"],
        &["2/11/2026", "Cafe", "Repair", "2", "", ""],
        &["3/11/2026", "Bar", "Install", "1", "120.50", "5"],
        &[],
        &["", "Testing", "", "12", "300", ""],
        &["", "", "", "", "420.50", ""],
    ])));
    w.fake_sheets(rows.clone());

    // CSRF：写操作没有令牌就拒绝
    let no_csrf = axum::http::Request::post("/api/v2/clients")
        .header(header::COOKIE, &w.cookie)
        .header("content-type", "application/json")
        .body(HttpBody::from(json!({"name": "X"}).to_string()))
        .unwrap();
    assert_eq!(send(&w.app, no_csrf).await.status, StatusCode::FORBIDDEN);

    // 设置：开票人、付款方、工作线（时薪 50，按人数平分）
    let me = json!({"name": "A", "address": "1 Example Street\nTown", "terms_days": 7, "currency": "NZD",
                    "tax_bps": 2000});
    let p = w.json("PUT", "/api/v2/profile", None, me.clone()).await;
    assert_eq!((p.status, version(&p)), (StatusCode::OK, "1".into()), "{}", p.json);
    assert_eq!(
        w.json("PUT", "/api/v2/profile", None, me.clone()).await.status,
        StatusCode::PRECONDITION_REQUIRED
    );
    assert_eq!(
        w.json("PUT", "/api/v2/profile", Some("1"), me).await.status,
        StatusCode::OK
    );
    let c = w
        .json(
            "POST",
            "/api/v2/clients",
            None,
            json!({"name": "B Ltd", "address": "2 Road"}),
        )
        .await;
    assert_eq!(c.status, StatusCode::OK, "{}", c.json);
    let client = c.json["id"].as_str().unwrap().to_owned();
    let s = w
        .json(
            "POST",
            "/api/v2/streams",
            None,
            json!({"name": "Install", "client_id": client, "service_label": "Installation services",
                   "expense_label": "Parking", "rates": {"rules": [{"match": ["repair"], "hourly": "5000"}]}}),
        )
        .await;
    assert_eq!(s.status, StatusCode::OK, "{}", s.json);
    let stream = s.json["id"].as_str().unwrap().to_owned();

    // 先看一眼：猜出表头与列
    let peek = w
        .json(
            "POST",
            "/api/v2/sheets/peek",
            None,
            json!({"spreadsheet": "https://sheet.test/d/x"}),
        )
        .await;
    assert_eq!(peek.status, StatusCode::OK, "{}", peek.json);
    assert_eq!(peek.json["mapping"]["header_row"], 1);
    assert_eq!(peek.json["mapping"]["columns"]["date"], json!([0]));
    assert_eq!(peek.json["total_rows"], 6);

    let mapping = json!({"header_row": 1, "date_format": "dmy", "hours": true,
        "columns": {"date": [0], "title": [1], "job": [2], "duration": [3], "pay": [4], "expense": [5]}});
    let sheet = w
        .json(
            "POST",
            "/api/v2/sheets",
            None,
            json!({"stream_id": stream, "spreadsheet": "https://sheet.test/d/x", "mapping": mapping}),
        )
        .await;
    assert_eq!(sheet.status, StatusCode::OK, "{}", sheet.json);
    let sheet_path = format!("/api/v2/sheets/{}", sheet.json["id"].as_str().unwrap());

    // 预览 → 应用：两行新增，没有日期的一行列为问题，小计行静默跳过
    let plan = w.json("POST", &format!("{sheet_path}/preview"), None, json!({})).await;
    assert_eq!(plan.status, StatusCode::OK, "{}", plan.json);
    assert_eq!(plan.json["added"].as_array().unwrap().len(), 2);
    assert_eq!(plan.json["problems"][0]["label"], "Testing");
    let stale = w
        .json("POST", &format!("{sheet_path}/apply"), None, json!({"hash": "x"}))
        .await;
    assert_eq!(stale.status, StatusCode::CONFLICT);
    let applied = w
        .json(
            "POST",
            &format!("{sheet_path}/apply"),
            None,
            json!({"hash": plan.json["hash"]}),
        )
        .await;
    assert_eq!(applied.json["added"], 2, "{}", applied.json);

    let list = w.get("/api/v2/entries").await;
    let items = list.json["items"].as_array().unwrap().clone();
    assert_eq!(items.len(), 2);
    let bar = items.iter().find(|e| e["title"] == "Bar").unwrap().clone();
    let cafe = items.iter().find(|e| e["title"] == "Cafe").unwrap().clone();
    assert_eq!(
        (cafe["pay"].as_str(), cafe["pay_basis"].as_str()),
        (Some("10000"), Some("estimate"))
    );
    assert_eq!(
        (bar["pay"].as_str(), bar["expense"].as_str()),
        (Some("12050"), Some("500"))
    );
    assert_eq!(bar["state"], "unbilled");

    // 所有者改了一个同步来的字段：修改保留，表格里的值也看得到；版本不对 409，没给 428
    let bar_path = format!("/api/v2/entries/{}", bar["id"].as_str().unwrap());
    let change = json!({"changes": {"title": "Bar and Grill"}});
    assert_eq!(
        w.json("PATCH", &bar_path, Some("99"), change.clone()).await.status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        w.json("PATCH", &bar_path, None, change.clone()).await.status,
        StatusCode::PRECONDITION_REQUIRED
    );
    let edited = w
        .json("PATCH", &bar_path, Some(bar["version"].as_str().unwrap()), change)
        .await;
    assert_eq!(edited.json["title"], "Bar and Grill", "{}", edited.json);
    assert_eq!(edited.json["changed"]["title"], "Bar");

    // 手工条目，之后被表格认领：表格里空着的报酬保留为所有者的修改
    let manual = w
        .json(
            "POST",
            "/api/v2/entries",
            None,
            json!({"stream_id": stream, "note": "quick", "facts": {"date": "2026-11-05", "title": "Inn",
                   "job": "Install", "detail": "", "minutes": 60, "team": 1, "pay": "8000", "expense": null,
                   "expense_note": ""}}),
        )
        .await;
    assert_eq!(
        (manual.status, manual.json["pay_basis"].as_str()),
        (StatusCode::OK, Some("manual")),
        "{}",
        manual.json
    );

    // 表格变了：Cafe 那一行删了，Bar 的报酬改了，Inn 出现了
    *rows.lock().unwrap() = grid(&[
        &["Date", "Customer", "Job", "Hours", "Pay", "Parking"],
        &["3/11/2026", "Bar", "Install", "1", "130", "5"],
        &["5/11/2026", "Inn", "Install", "1", "", ""],
    ]);
    let plan = w.json("POST", &format!("{sheet_path}/preview"), None, json!({})).await;
    assert_eq!(
        (
            plan.json["added"].as_array().unwrap().len(),
            plan.json["updated"].as_array().unwrap().len(),
            plan.json["gone"].as_array().unwrap().len()
        ),
        (0, 2, 1),
        "{}",
        plan.json
    );
    w.json(
        "POST",
        &format!("{sheet_path}/apply"),
        None,
        json!({"hash": plan.json["hash"]}),
    )
    .await;
    let bar = w.get(&bar_path).await;
    assert_eq!(
        (bar.json["title"].as_str(), bar.json["pay"].as_str()),
        (Some("Bar and Grill"), Some("13000"))
    );
    let inn = w
        .get(&format!("/api/v2/entries/{}", manual.json["id"].as_str().unwrap()))
        .await;
    assert_eq!(
        (inn.json["sourced"].as_bool(), inn.json["pay"].as_str()),
        (Some(true), Some("8000")),
        "{}",
        inn.json
    );
    let changed = w.get("/api/v2/entries?state=changed").await;
    assert_eq!(
        changed.json["items"].as_array().unwrap().len(),
        1,
        "只有 Cafe 消失了：Bar 的名字是所有者亲手改的（改时表格写 Bar，之后没变），认过了；
         Inn 的报酬是表格空着时补上的。两者都不算不一致"
    );
    let found = w.get("/api/v2/entries?q=grill").await;
    assert_eq!(found.json["items"].as_array().unwrap().len(), 1);
    let page = w.get("/api/v2/entries?limit=2").await;
    let next = w
        .get(&format!(
            "/api/v2/entries?limit=2&cursor={}",
            page.json["next_cursor"].as_str().unwrap()
        ))
        .await;
    assert_eq!(next.json["items"].as_array().unwrap().len(), 1);

    // 概览：11 月三条，服务 100 + 130 + 80，报销 5，建议预留 20%
    let o = w.get("/api/v2/overview?month=2026-11&today=2026-12-20").await;
    assert_eq!(o.json["figures"]["services"], "31000", "{}", o.json);
    assert_eq!(o.json["set_aside"], "6200");
    assert_eq!(
        (o.json["withheld"].as_str(), o.json["take_home"].as_str()),
        (Some("6200"), Some("25300"))
    );
    let days = o.json["days"].as_array().unwrap();
    assert_eq!(days.len(), 3, "{days:?}");
    assert!(days.iter().all(|d| d["date"].as_str().unwrap().starts_with("2026-11")));
    assert_eq!(o.json["unbilled"]["entries"], 3);

    // 草稿：占住 11 月的三条；加一行奖励
    let d = w
        .json(
            "POST",
            "/api/v2/invoices",
            None,
            json!({"client_id": client, "period_from": "2026-11-01", "period_to": "2026-11-30"}),
        )
        .await;
    assert_eq!(d.status, StatusCode::OK, "{}", d.json);
    assert_eq!(
        (d.json["total"].as_str(), d.json["entries"].as_array().unwrap().len()),
        (Some("31500"), 3)
    );
    let inv = format!("/api/v2/invoices/{}", d.json["id"].as_str().unwrap());
    let lines = json!([{"kind": "other", "label": "Bonus", "amount": "3000"}]);
    let d = w.json("PATCH", &inv, Some(&version(&d)), json!({"lines": lines})).await;
    assert_eq!(d.json["total"], "34500", "{}", d.json);
    let (status, pdf) = w.bytes(&format!("{inv}/pdf?today=2026-12-20")).await;
    assert_eq!((status, &pdf[..5]), (StatusCode::OK, &b"%PDF-"[..]));
    assert_eq!(
        w.get("/api/v2/entries?state=drafted").await.json["items"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        (d.json["pending"].as_i64(), d.json["earlier"].as_i64()),
        (Some(0), Some(0))
    );

    // 开出：编号 = 开票日 + 当日序号；之后条目不能删，草稿不能再改
    let today = crate::ledger::utc_today().to_string();
    let issued = w
        .json(
            "POST",
            &format!("{inv}/issue"),
            Some(&version(&d)),
            json!({"issue_date": today}),
        )
        .await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.json);
    let number = issued.json["number"].as_str().unwrap().to_owned();
    assert_eq!(number, format!("{}001", today.replace('-', "")));
    let bar = w.get(&bar_path).await;
    assert_eq!(bar.json["state"], "billed");
    assert_eq!(
        w.json("DELETE", &bar_path, Some(&version(&bar)), json!({}))
            .await
            .status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        w.json("PATCH", &inv, Some(&version(&issued)), json!({"lines": []}))
            .await
            .status,
        StatusCode::CONFLICT
    );
    assert_eq!(issued.json["out_of_sync"], false);
    let raised = w
        .json(
            "PATCH",
            &bar_path,
            Some(&version(&bar)),
            json!({"changes": {"pay": "14000"}}),
        )
        .await;
    assert_eq!(raised.json["state"], "billed", "{}", raised.json);
    let issued = w.get(&inv).await;
    assert_eq!(
        (issued.json["out_of_sync"].as_bool(), issued.json["total"].as_str()),
        (Some(true), Some("34500"))
    );

    // 收款（日期不详）→ 撤销 → 作废并接替：条目转到新草稿，手填的行也带过去
    let paid = w
        .json(
            "POST",
            &format!("{inv}/payment"),
            Some(&version(&issued)),
            json!({"paid": true}),
        )
        .await;
    assert_eq!(
        (paid.json["status"].as_str(), paid.json["paid"].as_str()),
        (Some("paid"), Some("28300")),
        "没填金额：按应到账（34500 减去服务 31000 的 20% 代扣）"
    );
    assert_eq!(
        (paid.json["withholding"].as_str(), paid.json["expected"].as_str()),
        (Some("6200"), Some("28300"))
    );
    let unpaid = w
        .json(
            "POST",
            &format!("{inv}/payment"),
            Some(&version(&paid)),
            json!({"paid": false}),
        )
        .await;
    let void = w
        .json(
            "POST",
            &format!("{inv}/void"),
            Some(&version(&unpaid)),
            json!({"reason": "wrong rate", "replace": true}),
        )
        .await;
    assert_eq!(void.json["status"], "void", "{}", void.json);
    let next = w
        .get(&format!(
            "/api/v2/invoices/{}",
            void.json["replacement_id"].as_str().unwrap()
        ))
        .await;
    assert_eq!(
        (next.json["total"].as_str(), next.json["replaces_id"].clone()),
        (Some("35500"), d.json["id"].clone()),
        "接替的草稿按现在的条目算"
    );
    let reopened = w.get(&inv).await;
    assert_eq!(
        reopened.json["replacement_id"], void.json["replacement_id"],
        "重开作废发票也能找到替代草稿"
    );
    // 换抬头：重开给另一个法律实体
    let other = w.json("POST", "/api/v2/clients", None, json!({"name": "C Ltd"})).await;
    let moved = w
        .json(
            "PATCH",
            &format!("/api/v2/invoices/{}", void.json["replacement_id"].as_str().unwrap()),
            Some(&version(&next)),
            json!({"client_id": other.json["id"]}),
        )
        .await;
    assert_eq!(
        (
            moved.json["client_id"].clone(),
            moved.json["entries"].as_array().unwrap().len()
        ),
        (other.json["id"].clone(), 3),
        "{}",
        moved.json
    );
    let next = moved;
    let (status, _) = w.bytes(&format!("{inv}/pdf")).await;
    assert_eq!(status, StatusCode::OK, "作废的发票照样能下载（盖 VOID）");

    // 补录一张历史发票：没有条目，编号与日期按原件；同一编号不能用两次
    let old = w
        .json(
            "POST",
            "/api/v2/invoices",
            None,
            json!({"client_id": client, "period_from": "2026-08-01", "period_to": "2026-08-31"}),
        )
        .await;
    let old_path = format!("/api/v2/invoices/{}", old.json["id"].as_str().unwrap());
    let old = w
        .json(
            "PATCH",
            &old_path,
            Some(&version(&old)),
            json!({"lines": [{"kind": "other", "label": "Services", "amount": "1000"}]}),
        )
        .await;
    let past = json!({"issue_date": "2026-09-04", "imported": true, "number": number});
    assert_eq!(
        w.json("POST", &format!("{old_path}/issue"), Some(&version(&old)), past)
            .await
            .status,
        StatusCode::CONFLICT
    );
    let past = json!({"issue_date": "2026-09-04", "imported": true, "number": "20260904001"});
    let old = w
        .json("POST", &format!("{old_path}/issue"), Some(&version(&old)), past)
        .await;
    assert_eq!(
        (old.status, old.json["due_date"].as_str()),
        (StatusCode::OK, Some("2026-09-11")),
        "{}",
        old.json
    );
    let not_today = json!({"issue_date": "2026-01-01"});
    assert_eq!(
        w.json(
            "POST",
            &format!(
                "/api/v2/invoices/{}/issue",
                void.json["replacement_id"].as_str().unwrap()
            ),
            Some(&version(&next)),
            not_today
        )
        .await
        .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let all = w.get("/api/v2/invoices").await;
    assert_eq!(all.json["items"][0]["status"], "draft", "草稿在前");
    assert_eq!(all.json["items"].as_array().unwrap().len(), 3);

    // CSV 与设置的总览
    let (status, csv) = w.bytes("/api/v2/entries.csv").await;
    assert_eq!(status, StatusCode::OK);
    assert!(String::from_utf8(csv).unwrap().contains("Bar and Grill"));
    let book = w.get("/api/v2/book").await;
    assert_eq!(book.json["sheets"].as_array().unwrap().len(), 1);

    // 停止同步：条目留下，变回手工条目
    let sheet = &book.json["sheets"][0];
    let off = w
        .json(
            "PATCH",
            &sheet_path,
            Some(sheet["version"].as_str().unwrap()),
            json!({"deleted": true}),
        )
        .await;
    assert_eq!(off.status, StatusCode::OK, "{}", off.json);
    assert_eq!(
        w.get("/api/v2/entries").await.json["items"].as_array().unwrap().len(),
        3
    );

    // 登出后会话立即失效
    let out = send(
        &w.app,
        w.req("DELETE", "/api/v1/session").body(HttpBody::empty()).unwrap(),
    )
    .await;
    assert_eq!(out.status, StatusCode::OK);
    assert_eq!(w.get("/api/v2/book").await.status, StatusCode::UNAUTHORIZED);
}

/// 多人共用、没有日期列的奖励表：按条件只留自己的行，同一个工作表连两次分出演示与签单；
/// 新行记为同步那天，之后同步不改日期。人名、商户、金额都是编的。
#[tokio::test]
async fn shared_undated_sheet() {
    let Some(mut w) = World::new().await else { return };
    let rows = Arc::new(std::sync::Mutex::new(grid(&[
        &["Owner", "Shop", "Demo", "Demo reward", "Signed", "Signed reward"],
        &["B", "Shop One", "yes", "30", "", ""],
        &["Me", "Shop Two", "yes", "30", "signed", "70"],
        &["Me", "Shop Three", "no", "", "", ""],
    ])));
    w.fake_sheets(rows.clone());
    let tabs = w
        .json(
            "POST",
            "/api/v2/sheets/tabs",
            None,
            json!({"spreadsheet": "https://sheet.test/d/x"}),
        )
        .await;
    assert_eq!(tabs.json["tabs"], json!(["Rewards", "Me"]), "{}", tabs.json);

    let s = w
        .json(
            "POST",
            "/api/v2/streams",
            None,
            json!({"name": "Leads", "billable": false}),
        )
        .await;
    assert_eq!(s.status, StatusCode::OK, "{}", s.json);
    let stream = s.json["id"].as_str().unwrap().to_owned();
    let connect = |stage: &str| {
        let (flag, pay, op, value, label) = match stage {
            "demo" => (2, 3, "is", "yes", "Demo"),
            _ => (4, 5, "filled", "", "Signed"),
        };
        json!({"stream_id": stream, "spreadsheet": "https://sheet.test/d/x", "tab": "Rewards",
            "mapping": {"header_row": 1, "columns": {"title": [1], "pay": [pay]}, "job_label": label,
                "filters": [{"column": 0, "op": "is", "value": "me"}, {"column": flag, "op": op, "value": value}]}})
    };
    let mut totals = Vec::new();
    for stage in ["demo", "signed"] {
        let sheet = w.json("POST", "/api/v2/sheets", None, connect(stage)).await;
        assert_eq!(sheet.status, StatusCode::OK, "{}", sheet.json);
        let path = format!("/api/v2/sheets/{}", sheet.json["id"].as_str().unwrap());
        let plan = w
            .json("POST", &format!("{path}/preview?today=2026-12-21"), None, json!({}))
            .await;
        assert_eq!(
            plan.json["added"].as_array().unwrap().len(),
            1,
            "{stage}: {}",
            plan.json
        );
        let applied = w
            .json(
                "POST",
                &format!("{path}/apply?today=2026-12-21"),
                None,
                json!({"hash": plan.json["hash"]}),
            )
            .await;
        assert_eq!(applied.json["added"], 1, "{}", applied.json);
        // 另一天再同步：不变，日期不跟着变
        let again = w
            .json("POST", &format!("{path}/preview?today=2027-01-05"), None, json!({}))
            .await;
        assert_eq!(
            (
                again.json["unchanged"].clone(),
                again.json["added"].as_array().unwrap().len()
            ),
            (json!(1), 0)
        );
        totals.push(stage);
    }
    let list = w.get("/api/v2/entries").await;
    let got: Vec<_> = list.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["title"].as_str().unwrap(),
                e["job"].as_str().unwrap(),
                e["pay"].as_str().unwrap(),
                e["date"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(got.len(), 2, "{got:?}");
    assert!(got.contains(&("Shop Two", "Demo", "3000", "2026-12-21")), "{got:?}");
    assert!(got.contains(&("Shop Two", "Signed", "7000", "2026-12-21")), "{got:?}");
}

/// 预览里取消勾选：新增的进回收站且不再被提出，变更保留原值（成为所有者的修改），消失的变成手工条目。
#[tokio::test]
async fn preview_items_can_be_skipped() {
    let Some(mut w) = World::new().await else { return };
    let rows = Arc::new(std::sync::Mutex::new(grid(&[
        &["Date", "Customer", "Job", "Hours", "Pay"],
        &["2/11/2026", "Cafe", "Repair", "2", "60"],
        &["3/11/2026", "Bar", "Install", "1", "120"],
        &["4/11/2026", "Deli", "Install", "1", "90"],
    ])));
    w.fake_sheets(rows.clone());
    let s = w
        .json("POST", "/api/v2/streams", None, json!({"name": "Install"}))
        .await;
    let stream = s.json["id"].as_str().unwrap().to_owned();
    let mapping =
        json!({"header_row": 1, "columns": {"date": [0], "title": [1], "job": [2], "duration": [3], "pay": [4]}});
    let sheet = w
        .json(
            "POST",
            "/api/v2/sheets",
            None,
            json!({"stream_id": stream, "spreadsheet": "https://sheet.test/d/x", "mapping": mapping}),
        )
        .await;
    let path = format!("/api/v2/sheets/{}", sheet.json["id"].as_str().unwrap());
    let sync = |skip: Vec<String>| {
        let (w, path) = (&w, &path);
        async move {
            let plan = w.json("POST", &format!("{path}/preview"), None, json!({})).await;
            let applied = w
                .json(
                    "POST",
                    &format!("{path}/apply"),
                    None,
                    json!({"hash": plan.json["hash"], "skip": skip}),
                )
                .await;
            assert_eq!(applied.status, StatusCode::OK, "{}", applied.json);
            (plan.json, applied.json)
        }
    };
    async fn titles(w: &World, deleted: bool) -> Vec<(String, String)> {
        let q = if deleted {
            "/api/v2/entries?deleted=true"
        } else {
            "/api/v2/entries"
        };
        let list = w.get(q).await;
        let mut t: Vec<(String, String)> = list.json["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e["title"].as_str().unwrap().to_owned(),
                    e["pay"].as_str().unwrap_or("").to_owned(),
                )
            })
            .collect();
        t.sort();
        t
    }

    // 第一次：不要 Deli
    let plan = w.json("POST", &format!("{path}/preview"), None, json!({})).await;
    let deli = plan.json["added"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["facts"]["title"] == "Deli")
        .unwrap()["key"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, applied) = sync(vec![format!("a:{deli}")]).await;
    assert_eq!(
        (applied["added"].clone(), applied["skipped"].clone()),
        (json!(3), json!(1))
    );
    assert_eq!(
        titles(&w, false).await,
        [("Bar".into(), "12000".into()), ("Cafe".into(), "6000".into())]
    );
    assert_eq!(titles(&w, true).await, [("Deli".into(), "9000".into())], "进了回收站");
    let (again, _) = sync(vec![]).await;
    assert_eq!(
        (again["added"].as_array().unwrap().len(), again["unchanged"].clone()),
        (0, json!(3)),
        "不再提出"
    );

    // 表里 Cafe 的工资改了、Bar 被删了：都不接受
    *rows.lock().unwrap() = grid(&[
        &["Date", "Customer", "Job", "Hours", "Pay"],
        &["2/11/2026", "Cafe", "Repair", "2", "75"],
        &["4/11/2026", "Deli", "Install", "1", "90"],
    ]);
    let plan = w.json("POST", &format!("{path}/preview"), None, json!({})).await;
    let cafe = plan.json["updated"][0]["id"].as_str().unwrap().to_owned();
    let bar = plan.json["gone"][0]["id"].as_str().unwrap().to_owned();
    let (_, applied) = sync(vec![format!("u:{cafe}"), format!("g:{bar}")]).await;
    assert_eq!(applied["skipped"], 2, "{applied}");
    assert_eq!(
        titles(&w, false).await,
        [("Bar".into(), "12000".into()), ("Cafe".into(), "6000".into())],
        "Cafe 保留原值，Bar 留下"
    );
    let entry = w.get("/api/v2/entries").await.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["title"] == "Cafe")
        .unwrap()
        .clone();
    assert_eq!(entry["changed"]["pay"], "7500", "条目上看得到表格现在的值：{entry}");
    let (quiet, _) = sync(vec![]).await;
    assert!(
        quiet["updated"].as_array().unwrap().is_empty() && quiet["gone"].as_array().unwrap().is_empty(),
        "{quiet}"
    );
}

/// v1 → v3 的数据迁移：用 v1 允许、v3 不允许的数据（控制字符、超长备注、500 人、没有客户与类型、清空的覆盖、
/// 手工记录、同名重复）建一个 v1 的库，再跑 v3 的迁移；每个条目都必须能被 v3 的规则原样读出并保存。
#[tokio::test]
async fn migrates_v1_records() {
    use sqlx::postgres::PgConnectOptions;
    use sqlx::{AssertSqlSafe, Executor};
    use std::str::FromStr;

    let Ok(url) = std::env::var("JUS_TEST_DATABASE_URL") else {
        return;
    };
    let name = "hephaestus_v1_migration";
    let admin = PgPool::connect(&url).await.unwrap();
    let reset = format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)");
    admin.execute(AssertSqlSafe(reset.clone())).await.unwrap();
    admin
        .execute(AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .await
        .unwrap();
    let db = PgPool::connect_with(PgConnectOptions::from_str(&url).unwrap().database(name))
        .await
        .unwrap();

    // 迁移到 v3 之前的样子
    hermes::db::migrate_schema(&db, "apollo").await.unwrap();
    db.execute("CREATE SCHEMA hephaestus").await.unwrap();
    let mut before = hermes::db::migrator("hephaestus").unwrap();
    before.migrations = before
        .migrations
        .iter()
        .filter(|m| m.version < 20261221000001)
        .cloned()
        .collect::<Vec<_>>()
        .into();
    before.run(&db).await.unwrap();

    let snap = |customer: &str, job: &str, gross: &str, extra: &str| {
        format!(
            r#"{{"service_date":"2026-08-04","customer":"{customer}","job_type":"{job}","detail":"","note":"",
                "duration_minutes":30,"team_size":1,"gross_cents":{gross},"expense_cents":null{extra}}}"#
        )
    };
    let records = [
        // (id, source, archived, base, data, overrides)
        (
            10,
            "3",
            false,
            snap("  Cafe \\t One ", "Repair", "\"8000\"", ""),
            snap("Cafe", "Repair", "\"9000\"", ""),
            r#"[{"field":"customer","value":"Cafe\r","clear":false},{"field":"gross_cents","value":"9000","clear":false}]"#,
        ),
        (
            11,
            "3",
            false,
            snap("Bar", "Install", "null", ""),
            snap(
                "Bar",
                "Install",
                "\"8000\"",
                r#","wage_basis":"rule_estimate","team_size":500"#,
            ),
            "[]",
        ),
        (
            12,
            "3",
            true,
            snap("Inn", "Other", "\"500\"", ""),
            snap("Inn", "Other", "null", ""),
            r#"[{"field":"gross_cents","value":"","clear":true}]"#,
        ),
        (
            13,
            "3",
            false,
            snap("Bar", "Repair", "\"100\"", ""),
            snap("Bar", "Repair", "\"100\"", ""),
            "[]",
        ),
        (
            14,
            "3",
            false,
            snap("BAR", "Repair", "\"200\"", ""),
            snap("BAR", "Repair", "\"200\"", ""),
            "[]",
        ),
        (
            15,
            "3",
            false,
            snap("", "", "\"300\"", ""),
            snap("", "", "\"300\"", ""),
            "[]",
        ),
        (
            16,
            "NULL",
            false,
            snap("Kiosk", "", "\"400\"", ""),
            snap("Kiosk", "", "\"400\"", ""),
            "[]",
        ),
    ];
    let mut seed = String::from(
        "INSERT INTO apollo.account (id, language) VALUES (7, 'en');
         INSERT INTO hephaestus.source (id, owner_id, label) VALUES (3, 7, 'Sheet A');",
    );
    for (id, source, archived, base, data, overrides) in &records {
        let long_note = if *id == 13 { "x".repeat(300) } else { String::new() };
        let data = data.replace(r#""note":"""#, &format!(r#""note":"{long_note}""#));
        seed.push_str(&format!(
            "INSERT INTO hephaestus.work_record (id, owner_id, version, source_id, service_date, job_type, customer,
                 detail, note, team_size, archived, snapshot)
             VALUES ({id}, 7, 1, {source}, '2026-08-04', '', '', '', '', 1, {archived},
                 jsonb_build_object('base', '{base}'::jsonb, 'data', '{data}'::jsonb, 'overrides', '{overrides}'::jsonb));"
        ));
    }
    db.execute(AssertSqlSafe(seed)).await.unwrap();

    hermes::db::migrate_schema(&db, "hephaestus").await.unwrap();

    let rows: Vec<crate::ledger::Row> =
        sqlx::query_as(AssertSqlSafe(format!("{} ORDER BY e.id", crate::ledger::SELECT_ROW)))
            .fetch_all(&db)
            .await
            .unwrap();
    assert_eq!(rows.len(), records.len());
    for r in &rows {
        // v3 的规则能原样读出：再保存一次不会被拒绝，有效值也不变
        let (f, _) = hephaestus_core::entry::resolve(
            &r.base.0,
            &r.overrides.0,
            r.sourced(),
            &Default::default(),
            r.estimate_cents,
        )
        .unwrap_or_else(|e| panic!("entry {} would be rejected: {}", r.id, e.message));
        assert_eq!(
            (f.title.as_str(), f.pay),
            (r.title.as_str(), r.pay_cents),
            "entry {}",
            r.id
        );
    }
    let by = |i: usize| &rows[i];
    assert_eq!(
        (by(0).row_key.as_deref(), by(0).pay_basis.as_str()),
        (Some("2026-08-04|cafe one|repair|1"), "manual")
    );
    assert_eq!(
        by(0).overrides.0.get("title").map(String::as_str),
        Some("Cafe"),
        "控制字符清掉了"
    );
    assert_eq!(
        (by(1).team, by(1).pay_basis.as_str(), by(1).estimate_cents),
        (100, "estimate", Some(8000))
    );
    assert_eq!((by(2).deleted, by(2).pay_basis.as_str()), (true, "pending"));
    assert_eq!(
        (by(3).expense_note.len(), by(3).note.len()),
        (200, 300),
        "超长备注完整保留在条目备注里"
    );
    assert_eq!(
        (by(3).row_key.as_deref(), by(4).row_key.as_deref()),
        (Some("2026-08-04|bar|repair|1"), Some("2026-08-04|bar|repair|2"))
    );
    assert_eq!(by(5).title, "Untitled");
    assert_eq!((by(6).row_key.as_deref(), by(6).pay_basis.as_str()), (None, "manual"));
    let manual: String = sqlx::query_scalar("SELECT name FROM hephaestus.stream WHERE id = $1")
        .bind(by(6).stream_id)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(manual, "Manual");

    db.close().await;
    admin.execute(AssertSqlSafe(reset)).await.unwrap();
}

/// 每月实收：按工作月记一笔到账，可改可删，改要带版本；格式不对的月份与负数拒绝。示例数字都是假的。
#[tokio::test]
async fn monthly_receipts() {
    let Some(w) = World::new().await else { return };
    assert_eq!(w.get("/api/v2/receipts").await.json, json!([]));
    let body = json!({"received_cents": 12345, "received_on": "2026-12-03", "note": "bank"});
    let r = w.json("PUT", "/api/v2/receipts/2026-11", None, body.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(
        (r.json["month"].as_str(), r.json["received_on"].as_str(), version(&r)),
        (Some("2026-11"), Some("2026-12-03"), "1".into())
    );
    // 已有的那个月：没带版本要求先读，带对了才能改
    assert_eq!(
        w.json("PUT", "/api/v2/receipts/2026-11", None, body.clone())
            .await
            .status,
        StatusCode::PRECONDITION_REQUIRED
    );
    let r = w
        .json(
            "PUT",
            "/api/v2/receipts/2026-11",
            Some("1"),
            json!({"received_cents": 20000, "received_on": ""}),
        )
        .await;
    assert_eq!(
        (r.status, r.json["received_on"].clone()),
        (StatusCode::OK, Value::Null),
        "{}",
        r.json
    );
    w.json("PUT", "/api/v2/receipts/2026-10", None, json!({"received_cents": 100}))
        .await;
    let list = w.get("/api/v2/receipts").await.json;
    assert_eq!(list.as_array().map(Vec::len), Some(2));
    assert_eq!(
        (list[0]["month"].as_str(), list[0]["received_cents"].as_i64()),
        (Some("2026-11"), Some(20000))
    );
    for (path, b) in [
        ("/api/v2/receipts/2026-13", json!({"received_cents": 1})),
        ("/api/v2/receipts/2026-09", json!({"received_cents": -1})),
        (
            "/api/v2/receipts/2026-09",
            json!({"received_cents": 1, "received_on": "3/12/2026"}),
        ),
    ] {
        assert_eq!(
            w.json("PUT", path, None, b).await.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{path}"
        );
    }
    assert_eq!(
        w.json("DELETE", "/api/v2/receipts/2026-10", Some("1"), json!({}))
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(w.get("/api/v2/receipts").await.json.as_array().map(Vec::len), Some(1));
}
