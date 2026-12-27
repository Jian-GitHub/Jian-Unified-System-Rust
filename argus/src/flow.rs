//! 端到端测试：真实的 Apollo（同一个 Postgres，内部接口走真 HTTP）登录 → 加服务器 → 探针上报 → 实时画面与历史
//! → 服务探测 → 告警开合与通知 → 重启恢复。需要 `JUS_TEST_DATABASE_URL`；没有就跳过。
//!
//! argus 的表只有一份、不分所有者，所以整条流程放在一个测试里，开头清空。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use argus_core::watch::Change;
use axum::Router;
use axum::body::Body as HttpBody;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{Argus, Config, now, random_hex};

struct Reply {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    json: Value,
}

async fn send(app: &Router, req: Request<HttpBody>) -> Reply {
    let res = app.clone().oneshot(req).await.unwrap();
    let (status, headers) = (res.status(), res.headers().clone());
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Reply { status, headers, json }
}

fn cookie(r: &Reply, name: &str) -> Option<String> {
    r.headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(&format!("{name}=")))
        .map(|v| v.split(';').next().unwrap().to_owned())
}

async fn serve(app: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await });
    at
}

struct Browser {
    app: Router,
    cookie: String,
    csrf: String,
}

impl Browser {
    async fn call(&self, method: &str, path: &str, body: Option<Value>) -> Reply {
        let r = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, &self.cookie)
            .header("x-csrf-token", &self.csrf)
            .header("content-type", "application/json");
        let body = body.map_or(HttpBody::empty(), |b| HttpBody::from(b.to_string()));
        send(&self.app, r.body(body).unwrap()).await
    }

    async fn get(&self, path: &str) -> Value {
        let r = self.call("GET", path, None).await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.json);
        r.json["data"].clone()
    }

    async fn put_new(&self, path: &str, body: Value) -> Value {
        let r = self.call("POST", path, Some(body)).await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.json);
        r.json["data"].clone()
    }
}

/// 浏览器走一遍登录，返回回调的结果。`apollo` 是账户站的对外接口。
async fn login(app: &Router, apollo: &Router, token: &str) -> Reply {
    let start = Request::get("/api/v1/auth/start?return_to=/servers/1");
    let start = send(app, start.body(HttpBody::empty()).unwrap()).await;
    let to = url::Url::parse(start.headers[header::LOCATION].to_str().unwrap()).unwrap();
    let q: HashMap<String, String> = to.query_pairs().into_owned().collect();
    let ask = json!({ "client_id": q["client_id"], "redirect_uri": q["redirect_uri"], "code_challenge": q["code_challenge"] });
    let code = Request::post("/v1/sso/authorize")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(HttpBody::from(ask.to_string()));
    let code = send(apollo, code.unwrap()).await.json["code"]
        .as_str()
        .unwrap()
        .to_owned();
    let back = Request::get(format!("/api/v1/auth/callback?code={code}&state={}", q["state"]))
        .header(header::COOKIE, cookie(&start, "argus_sso").unwrap());
    send(app, back.body(HttpBody::empty()).unwrap()).await
}

/// 注册一个 Apollo 账户，返回它的令牌与 id。
async fn register(apollo: &Router, db: &PgPool) -> (String, u64) {
    let before: i64 = sqlx::query_scalar("SELECT COALESCE(max(id), 0) FROM apollo.account")
        .fetch_one(db)
        .await
        .unwrap();
    let pw = "Correct-Horse-9";
    let body =
        json!({ "email": format!("a{}@example.com", &random_hex()[..12]), "password": pw, "confirm_password": pw });
    let r = Request::post("/v1/account/registration")
        .header("content-type", "application/json")
        .body(HttpBody::from(body.to_string()));
    let r = send(apollo, r.unwrap()).await;
    let token = r.json["data"]["token"].as_str().unwrap().to_owned();
    let id: i64 = sqlx::query_scalar("SELECT max(id) FROM apollo.account WHERE id > $1")
        .bind(before)
        .fetch_one(db)
        .await
        .unwrap();
    (token, id as u64)
}

fn report(rev: u64, mem: u64, probes: Value) -> Value {
    json!({
        "host": { "os": "Debian 13", "kernel": "6.12", "arch": "arm64", "cpu": "Neoverse", "cores": 2,
                  "mem_total": 1000, "swap_total": 0, "disk_total": 1000, "boot": 1, "agent": "0.1.0" },
        "state": { "cpu": 12.5, "mem": mem, "swap": 0, "disk": 400, "load": [0.5, 0.4, 0.3], "net_in": 10, "net_out": 20,
                   "net_in_speed": 5, "net_out_speed": 6, "tcp": 7, "udp": 8, "procs": 9, "temp": null },
        "tasks_rev": rev, "probes": probes,
    })
}

async fn agent(app: &Router, key: &str, body: Value) -> Reply {
    let r = Request::post(argus_core::REPORT_ROUTE)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {key}"))
        .header("cf-ipcountry", "JP");
    send(app, r.body(HttpBody::from(body.to_string())).unwrap()).await
}

async fn settle(a: &Arc<Argus>, t: i64) -> Vec<(Change, String)> {
    let events = a.judge(t);
    a.announce(&events);
    for e in &events {
        a.book(e).await.unwrap();
    }
    events.into_iter().map(|e| (e.change, e.subject)).collect()
}

#[tokio::test]
async fn the_whole_story() {
    let Ok(url) = std::env::var("JUS_TEST_DATABASE_URL") else {
        return;
    };
    let db = PgPool::connect(&url).await.unwrap();
    hermes::db::migrate_all(&db).await.unwrap();
    sqlx::raw_sql(
        "TRUNCATE argus.server, argus.rule, argus.service, argus.channel, argus.incident, argus.slot, argus.event_outbox CASCADE;
         INSERT INTO argus.rule (metric, above, for_s) VALUES ('memory', 90, 300)",
    )
    .execute(&db)
    .await
    .unwrap();

    // ── 登录：名单里的进得来，别人不行 ──
    let mut ac = apollo::Config::ephemeral("https://id.test");
    ac.sso_clients.push(apollo::sso::ClientConfig {
        id: "argus".into(),
        redirect_uris: vec!["https://a.test/api/v1/auth/callback".into()],
        scope: 4,
        enabled: true,
    });
    let id = apollo::Apollo::new(db.clone(), ac).unwrap();
    let (site, internal) = (id.router(), serve(id.internal_router()).await);
    let (mine, me) = register(&site, &db).await;
    let (theirs, _) = register(&site, &db).await;
    let config = Config {
        client_id: "argus".into(),
        authorize_url: "https://id.test/authorize".into(),
        public_url: "https://a.test".into(),
        state_secret: "x".repeat(32),
        admins: vec![me],
        agent_url: "https://api.a.test".into(),
        install_url: "https://a.test/install.sh".into(),
        metrics_url: None,
        language: "zh".into(),
        utc_offset_minutes: 780,
    };
    let a = Argus::new(db.clone(), &internal, config.clone()).await.unwrap();
    let app = a.router();
    let stranger = login(&app, &site, &theirs).await;
    assert_eq!(
        stranger.headers[header::LOCATION],
        "https://a.test/auth/error?reason=not_admin"
    );
    assert!(cookie(&stranger, "argus_session").is_none());
    let back = login(&app, &site, &mine).await;
    assert_eq!(back.headers[header::LOCATION], "https://a.test/servers/1");
    let mut b = Browser {
        cookie: cookie(&back, "argus_session").unwrap(),
        csrf: String::new(),
        app: app.clone(),
    };
    let anonymous = send(&app, Request::get("/api/v1/snapshot").body(HttpBody::empty()).unwrap()).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    let no_csrf = b.call("POST", "/api/v1/servers", Some(json!({ "name": "x" }))).await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);
    b.csrf = b.get("/api/v1/session").await["csrf_token"].as_str().unwrap().into();
    let foreign = Request::get("/api/v1/snapshot")
        .header(header::COOKIE, &b.cookie)
        .header(header::ORIGIN, "https://evil.test");
    let foreign = send(&app, foreign.body(HttpBody::empty()).unwrap()).await;
    assert_eq!(foreign.status, StatusCode::FORBIDDEN);

    // ── 服务器与上报 ──
    let made = b
        .put_new(
            "/api/v1/servers",
            json!({ "name": "tokyo", "expires_on": "2027-03-01" }),
        )
        .await;
    let (server, key) = (made["id"].as_i64().unwrap(), made["key"].as_str().unwrap().to_owned());
    let shown = b.get("/api/v1/snapshot").await;
    assert_eq!(shown["servers"][0]["online"], false);
    assert!(!shown.to_string().contains("key"), "密钥与它的摘要都不出现在画面里");
    assert_eq!(
        agent(&app, "wrong", report(0, 500, json!([]))).await.status,
        StatusCode::UNAUTHORIZED
    );
    let first = agent(&app, &key, report(0, 500, json!([]))).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.json);
    let shown = b.get("/api/v1/snapshot").await;
    let s = &shown["servers"][0];
    assert_eq!(
        (&s["online"], &s["region"], &s["expires_on"]),
        (&json!(true), &json!("JP"), &json!("2027-03-01"))
    );
    assert_eq!((&s["state"]["cpu"], &s["host"]["cores"]), (&json!(12.5), &json!(2)));
    let minute = now() / 60 * 60;
    a.flush(minute).await.unwrap();
    let day = b.get(&format!("/api/v1/servers/{server}/history?range=1d")).await;
    assert_eq!((&day["step"], &day["points"][0]["cpu"]), (&json!(300), &json!(12.5)));
    let live = b.get(&format!("/api/v1/servers/{server}/history?range=live")).await;
    assert_eq!(live["points"].as_array().unwrap().len(), 1);

    // ── 服务：面板与探针各看各的 ──
    let web = serve(Router::new().route("/", axum::routing::get(|| async { "hello" }))).await;
    let draft = json!({ "name": "web", "kind": "http", "target": web, "every_s": 60, "timeout_s": 5, "tolerance": 1,
                        "panel": true, "servers": [server], "notify": true, "paused": false });
    let service = b.put_new("/api/v1/services", draft.clone()).await["id"]
        .as_i64()
        .unwrap();
    let mut bad = draft.clone();
    bad["target"] = json!("ftp://x");
    assert_eq!(
        b.call("POST", "/api/v1/services", Some(bad)).await.status,
        StatusCode::BAD_REQUEST
    );
    a.probe_due(now());
    for _ in 0..100 {
        if b.get("/api/v1/snapshot").await["services"][0]["health"] == "up" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let r = agent(&app, &key, report(0, 500, json!([]))).await.json;
    assert_eq!(r["tasks"][0]["service"], service);
    let rev = r["tasks_rev"].as_u64().unwrap();
    let probe = |up: bool, ago: u32, service: i64| {
        json!({ "service": service, "up": up, "latency_ms": 30.0, "detail": if up { "" } else { "refused" },
                "cert_days": null, "ago_s": ago })
    };
    // 同一批里有两条落在同一格、一条不归它管
    let batch = json!([probe(true, 1, service), probe(false, 0, service), probe(true, 0, 999)]);
    let r = agent(&app, &key, report(rev, 500, batch)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert!(r.json["tasks"].is_null(), "表没变就不重发");
    let shown = b.get("/api/v1/snapshot").await;
    assert_eq!(shown["services"][0]["health"], "partial", "{shown}");
    assert!(settle(&a, now()).await.is_empty(), "有一处看得到就不算故障");
    let up = b.get("/api/v1/services/uptime?offset=780").await;
    let today = &up[service.to_string()][0];
    assert_eq!(
        (&today[0], &today[1], &today[2]),
        (&json!(0), &json!(2), &json!(1)),
        "{up}"
    );
    let lines = b
        .get(&format!("/api/v1/services/latency?range=1d&server={server}"))
        .await;
    assert_eq!(lines["series"][0]["prober"], server);

    // ── 告警 ──
    let heard: Arc<Mutex<Vec<Value>>> = Arc::default();
    let ear = heard.clone();
    let hook = serve(Router::new().route(
        "/hook",
        axum::routing::post(move |axum::Json(v): axum::Json<Value>| async move {
            ear.lock().unwrap().push(v);
        }),
    ))
    .await;
    let body = r#"{"text":"{title} | {detail}"}"#;
    let channel =
        json!({ "name": "hook", "kind": "webhook", "url": format!("{hook}/hook"), "body": body, "enabled": true });
    let channel = b.put_new("/api/v1/channels", channel).await["id"].as_i64().unwrap();
    b.put_new(
        "/api/v1/channels",
        json!({ "name": "me", "kind": "mail", "enabled": true }),
    )
    .await;
    let tested = b.put_new(&format!("/api/v1/channels/{channel}/test"), json!({})).await;
    assert_eq!(tested["ok"], true, "{tested}");

    // 只剩内存规则（90%，5 分钟）；改成立即生效
    let alerts = b.get("/api/v1/alerts").await;
    let rule = alerts["rules"][0]["id"].as_i64().unwrap();
    let set =
        |enabled: bool| json!({ "metric": "memory", "above": 90, "for_s": 0, "servers": [server], "enabled": enabled });
    let path = format!("/api/v1/rules/{rule}");
    assert_eq!(b.call("PUT", &path, Some(set(true))).await.status, StatusCode::OK);
    agent(&app, &key, report(rev, 950, json!([]))).await;
    let t = now();
    assert_eq!(settle(&a, t).await, [(Change::Opened, "tokyo".to_owned())]);
    assert!(settle(&a, t + 2).await.is_empty(), "同一件事只报一次");
    let ledger = b.get("/api/v1/incidents").await;
    assert_eq!(
        (&ledger["open"][0]["value"], &ledger["open"][0]["above"]),
        (&json!(95.0), &json!(90.0))
    );
    let mails = "SELECT count(*) FROM argus.event_outbox";
    let mails_now: i64 = sqlx::query_scalar(mails).fetch_one(&db).await.unwrap();
    assert_eq!(mails_now, 1);

    // 重启：账本里没结束的接着看，不重报；恢复时照常了结
    let again = Argus::new(db.clone(), &internal, config).await.unwrap();
    let app2 = again.router();
    agent(&app2, &key, report(0, 950, json!([]))).await;
    assert!(settle(&again, now()).await.is_empty());
    agent(&app2, &key, report(0, 100, json!([]))).await;
    assert_eq!(settle(&again, now()).await, [(Change::Closed, "tokyo".to_owned())]);
    let ledger = b.get("/api/v1/incidents").await;
    assert_eq!(ledger["open"].as_array().unwrap().len(), 0);
    assert!(ledger["past"][0]["closed_at"].is_i64());
    for _ in 0..100 {
        if heard.lock().unwrap().len() == 3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let texts: Vec<String> = heard
        .lock()
        .unwrap()
        .iter()
        .map(|v| v["text"].as_str().unwrap().into())
        .collect();
    assert!(
        texts.iter().any(|t| t == "tokyo 内存占用过高 | 当前 95%，阈值 90%。"),
        "{texts:?}"
    );
    assert!(
        texts.iter().any(|t| t.starts_with("tokyo 内存占用恢复正常")),
        "{texts:?}"
    );

    // ── 换密钥、删除 ──
    let new = b.put_new(&format!("/api/v1/servers/{server}/key"), json!({})).await;
    assert_eq!(
        agent(&app, &key, report(0, 1, json!([]))).await.status,
        StatusCode::UNAUTHORIZED
    );
    let new = new["key"].as_str().unwrap();
    assert_eq!(agent(&app, new, report(0, 1, json!([]))).await.status, StatusCode::OK);
    assert_eq!(
        b.call("DELETE", &format!("/api/v1/servers/{server}"), None)
            .await
            .status,
        StatusCode::OK
    );
    let shown = b.get("/api/v1/snapshot").await;
    assert_eq!(shown["servers"], json!([]));
    assert_eq!(shown["services"][0]["servers"], json!([]));
    assert_eq!(
        b.get("/api/v1/alerts").await["rules"],
        json!([]),
        "只盯着它的规则随它一起删"
    );
    assert_eq!(
        b.call("DELETE", &format!("/api/v1/services/{service}"), None)
            .await
            .status,
        StatusCode::OK
    );

    // ── 登出 ──
    assert_eq!(b.call("DELETE", "/api/v1/session", None).await.status, StatusCode::OK);
    assert_eq!(
        b.call("GET", "/api/v1/snapshot", None).await.status,
        StatusCode::UNAUTHORIZED
    );
}
