//! 端到端测试：真实的 Apollo（同一个 Postgres，内部接口走真 HTTP）登录 → 加服务器 → 探针上报 → 实时画面与历史
//! → 服务探测 → 告警开合与通知 → 重启恢复 → 流量图。需要 `JUS_TEST_DATABASE_URL`；没有就跳过。
//!
//! 另有一个外人从头跟到尾：什么也看不到、改不动，他自己的探测与通知也到不了内网。
//! 后台的判定看的是全部账户，所以整条流程放在一个测试里，开头清空。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use argus_core::watch::Change;
use axum::Router;
use axum::body::Body as HttpBody;
use axum::http::{Request, StatusCode, header};
use axum::routing::{get, post};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::alias::tests::aliases_show_everywhere;
use crate::cloudflare::tests::{cloudflare, domains_have_origins};
use crate::phone::tests::{on_phone, phone_edits, sign_in, sign_in_here};
use crate::{Argus, Config, now, random_hex};

pub(crate) struct Reply {
    pub status: StatusCode,
    pub headers: axum::http::HeaderMap,
    pub json: Value,
}

pub(crate) async fn send(app: &Router, req: Request<HttpBody>) -> Reply {
    let res = app.clone().oneshot(req).await.unwrap();
    let (status, headers) = (res.status(), res.headers().clone());
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Reply { status, headers, json }
}

pub(crate) fn cookie(r: &Reply, name: &str) -> Option<String> {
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

/// Prometheus 的替身：网关 → 某服务每秒 9 次，另有 1 次没连上（只有发起方知道，且说不出对方是谁）。
/// 同一批请求接收方也报了一遍，不能算两次。
fn prometheus() -> Router {
    async fn answer(uri: axum::http::Uri, body: String) -> axum::Json<Value> {
        let q: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes()).into_owned().collect();
        let (query, ranged) = (&q["query"], uri.path().ends_with("query_range"));
        let row = |labels: Value, v: f64| match ranged {
            true => json!({ "metric": labels, "values": [[1000, v.to_string()], [1030, v.to_string()]] }),
            false => json!({ "metric": labels, "value": [1000.5, v.to_string()] }),
        };
        let hop = |by: &str, reached: bool, extra: Value| {
            let to = if reached {
                ("shop", "jus")
            } else {
                ("unknown", "unknown")
            };
            let mut l = json!({
                "reporter": by, "source_workload": "gate", "source_workload_namespace": "edge",
                "destination_workload": to.0, "destination_workload_namespace": to.1,
                "destination_service_name": "shop-api", "destination_service_namespace": "jus",
                "connection_security_policy": if by == "source" { "unknown" } else { "mutual_tls" },
            });
            l.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            l
        };
        let missed = query.contains("destination_workload=\"unknown\"");
        let whole = !query.contains("destination_workload=");
        let mut rows = vec![];
        if query.contains("istio_requests_total") {
            let http = |code: &str| json!({ "request_protocol": "http", "response_code": code });
            if !missed {
                rows.push(row(hop("source", true, http("200")), 9.0));
                rows.push(row(hop("destination", true, http("200")), 9.0));
            }
            if missed && query.contains("shop-api") || whole {
                rows.push(row(hop("source", false, http("503")), 1.0));
            }
        } else if query.contains("duration_milliseconds_bucket") && !missed {
            rows.push(row(hop("source", true, json!({ "le": "10" })), 9.0));
            rows.push(row(hop("source", true, json!({ "le": "+Inf" })), 9.0));
        } else if query.contains("istio_tcp") && whole {
            // 队列没有边车，发起方只说得出服务名
            let l = json!({ "reporter": "source", "source_workload": "shop", "source_workload_namespace": "jus",
                "destination_workload": "unknown", "destination_service_name": "queue", "destination_service_namespace": "jus", "wire": "tcp" });
            rows.push(row(l, 50.0));
        } else if query.contains("container_cpu") {
            rows.push(row(json!({ "pod": "shop-6f9c-abcde" }), 0.02));
        }
        axum::Json(json!({ "status": "success", "data": { "resultType": "x", "result": rows } }))
    }
    Router::new()
        .route("/api/v1/query", post(answer))
        .route("/api/v1/query_range", post(answer))
}

/// VictoriaLogs 的替身：伦敦来了 9 次（2 次没答好），内网 1 次，还有 4 次找错了门，算在网关头上。
fn logs() -> Router {
    async fn answer(body: String) -> String {
        let q: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes()).into_owned().collect();
        assert!(q["query"].starts_with("_time:3600s "), "{}", q["query"]);
        let row = |to: &str, ip: &str, n: &str, bad: &str| {
            json!({ "upstream": to, "client_ip": ip, "n": n, "bad": bad }).to_string() + "\n"
        };
        row(
            "outbound|8080||shop-api.jus.svc.cluster.local;",
            "81.2.69.142",
            "9",
            "2",
        ) + &row("outbound|8080||shop-api.jus.svc.cluster.local", "10.0.0.1", "1", "0")
            + &row("-", "81.2.69.142", "4", "4")
    }
    Router::new().route("/select/logsql/query", post(answer))
}

fn kubernetes() -> Router {
    let pod = |name: &str, kind: &str, owner: &str, ready: bool| {
        json!({
            "metadata": { "name": name, "namespace": "jus", "labels": { "pod-template-hash": "6f9c" },
                          "ownerReferences": [{ "kind": kind, "name": owner }] },
            "spec": { "nodeName": "n1", "containers": [
                { "name": "app", "image": "shop:1", "env": [{ "name": "TOKEN", "value": "hush" }] }, { "name": "istio-proxy" }] },
            "status": { "phase": "Running", "startTime": "2026-12-01T00:00:00Z", "containerStatuses": [
                { "ready": ready, "restartCount": 3, "state": if ready { json!({}) } else { json!({ "waiting": { "reason": "CrashLoopBackOff" } }) } }] },
        })
    };
    let list = json!({ "items": [
        pod("shop-6f9c-abcde", "ReplicaSet", "shop-6f9c", true),
        pod("queue-0", "StatefulSet", "queue", false),
        pod("quiet-0", "StatefulSet", "quiet", true),
    ] });
    let services = json!({ "items": [{ "metadata": { "name": "shop-api", "namespace": "jus" }, "spec": {
        "clusterIP": "10.96.0.7", "ports": [{ "port": 80, "nodePort": 30080 }], "selector": { "pod-template-hash": "6f9c" } } }] });
    Router::new()
        .route("/api/v1/pods", get(move || async move { axum::Json(list) }))
        .route("/api/v1/services", get(move || async move { axum::Json(services) }))
        .route("/apis/networking.istio.io/v1/virtualservices", get(async || {
            let route = |host: &str, gate: &str| json!({ "spec": { "hosts": [host], "gateways": [gate] } });
            axum::Json(json!({ "items": [route("*.a.test", "edge/public"), route("blog.test", "mesh"), { "spec": { "hosts": ["blog.test"] } }] }))
        }))
}

pub(crate) struct Browser {
    app: Router,
    cookie: String,
    csrf: String,
}

impl Browser {
    async fn open(app: &Router, apollo: &Router, token: &str) -> Self {
        let back = login(app, apollo, token).await;
        Self {
            cookie: cookie(&back, "argus_session").unwrap(),
            csrf: String::new(),
            app: app.clone(),
        }
    }

    pub(crate) async fn call(&self, method: &str, path: &str, body: Option<Value>) -> Reply {
        let r = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, &self.cookie)
            .header("x-csrf-token", &self.csrf)
            .header("content-type", "application/json");
        let body = body.map_or(HttpBody::empty(), |b| HttpBody::from(b.to_string()));
        send(&self.app, r.body(body).unwrap()).await
    }

    pub(crate) async fn get(&self, path: &str) -> Value {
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

/// 外人眼里的面板是空的；他猜得到编号也没用。他自己加的东西照常能用，但只到得了公网，也不会惊动别人。
async fn not_theirs(a: &Arc<Argus>, s: &Browser, server: i64, service: i64, channel: i64, rule: i64) {
    assert_eq!(s.get("/api/v1/session").await["metrics"], false);
    let blank = |v: &Value| (v["servers"].clone(), v["services"].clone(), v["open_incidents"].clone());
    let nothing = (json!([]), json!([]), json!(0));
    assert_eq!(blank(&s.get("/api/v1/snapshot").await), nothing);
    let r = Request::get("/api/v1/live").header(header::COOKIE, &s.cookie);
    let live = s.app.clone().oneshot(r.body(HttpBody::empty()).unwrap()).await.unwrap();
    let mut live = live.into_body();
    for _ in 0..2 {
        let frame = live.frame().await.unwrap().unwrap().into_data().unwrap();
        let text = String::from_utf8(frame.to_vec()).unwrap();
        let v: Value = serde_json::from_str(text.trim().strip_prefix("data: ").unwrap()).unwrap();
        assert_eq!(blank(&v), nothing, "后续的推送也只有自己的");
        a.live.send_replace(now());
    }
    let ledger = s.get("/api/v1/incidents").await;
    assert_eq!((&ledger["open"], &ledger["past"]), (&json!([]), &json!([])));
    assert_eq!(s.get("/api/v1/services/uptime").await, json!({}));
    for q in [format!("service={service}"), format!("server={server}")] {
        let lines = s.get(&format!("/api/v1/services/latency?range=1d&{q}")).await;
        assert_eq!(lines["series"], json!([]));
    }
    let g = s.get("/api/v1/traffic?range=1h").await;
    assert_eq!(
        (&g["nodes"], &g["edges"], &g["configured"], &g["cluster"]),
        (&json!([]), &json!([]), &json!(false), &json!(false)),
        "集群与别人机器上的 nginx 都不给看"
    );
    let shop = s.get("/api/v1/traffic/node?id=jus/shop&range=1h").await;
    assert_eq!(
        (&shop["pods"], &shop["usage"], &shop["edges"]),
        (&json!([]), &json!(null), &json!([]))
    );
    assert_eq!(shop["curve"]["points"], json!([]));
    let line = s.get("/api/v1/traffic/edge?from=edge/gate&to=jus/shop&range=1h").await;
    assert_eq!((&line["edge"], &line["curve"]["points"]), (&json!(null), &json!([])));

    let incident: i64 = sqlx::query_scalar("SELECT max(id) FROM argus.incident")
        .fetch_one(&a.db)
        .await
        .unwrap();
    let probe = |servers: Value, panel: bool, kind: &str, target: &str| {
        json!({ "name": "x", "kind": kind, "target": target,
        "every_s": 60, "timeout_s": 5, "tolerance": 1, "panel": panel, "servers": servers, "notify": true, "paused": false })
    };
    let web = probe(json!([]), true, "http", "http://localhost:1/");
    let watch =
        |servers: Value| json!({ "metric": "cpu", "above": 1, "for_s": 0, "servers": servers, "enabled": true });
    let hook = |url: &str| json!({ "name": "h", "kind": "webhook", "url": url, "enabled": true });
    for (method, path, body) in [
        ("GET", format!("/api/v1/servers/{server}/history?range=live"), None),
        ("GET", format!("/api/v1/servers/{server}/history?range=1d"), None),
        ("GET", format!("/api/v1/incidents/{incident}"), None),
        (
            "PUT",
            format!("/api/v1/servers/{server}"),
            Some(json!({ "name": "mine now" })),
        ),
        ("POST", format!("/api/v1/servers/{server}/key"), Some(json!({}))),
        ("DELETE", format!("/api/v1/servers/{server}"), None),
        ("PUT", format!("/api/v1/services/{service}"), Some(web.clone())),
        ("DELETE", format!("/api/v1/services/{service}"), None),
        ("PUT", format!("/api/v1/rules/{rule}"), Some(watch(json!([])))),
        ("DELETE", format!("/api/v1/rules/{rule}"), None),
        (
            "PUT",
            format!("/api/v1/channels/{channel}"),
            Some(hook("https://example.com")),
        ),
        ("DELETE", format!("/api/v1/channels/{channel}"), None),
        ("POST", format!("/api/v1/channels/{channel}/test"), Some(json!({}))),
    ] {
        assert_eq!(
            s.call(method, &path, body).await.status,
            StatusCode::NOT_FOUND,
            "{method} {path}"
        );
    }
    for (path, body) in [
        (
            "/api/v1/services",
            probe(json!([server]), false, "http", "https://example.com"),
        ),
        ("/api/v1/services", probe(json!([]), true, "metric", "up")),
        ("/api/v1/rules", watch(json!([server]))),
    ] {
        assert_eq!(
            s.call("POST", path, Some(body)).await.status,
            StatusCode::BAD_REQUEST,
            "{path}"
        );
    }

    settle(a, now()).await; // 别人攒着没判的事先了结，下面数的只剩他的
    let own = s.put_new("/api/v1/services", web).await["id"].as_i64().unwrap();
    a.probe_due(now());
    let mut seen = Value::Null;
    for _ in 0..100 {
        seen = s.get("/api/v1/snapshot").await["services"][0].clone();
        if seen["health"] != "waiting" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(
        (&seen["health"], &seen["eyes"][0]["detail"]),
        (&json!("down"), &json!(argus_agent::NOT_PUBLIC))
    );
    for inside in ["http://127.0.0.1:1/", "http://localhost:1/"] {
        let id = s.put_new("/api/v1/channels", hook(inside)).await["id"].clone();
        let told = s.put_new(&format!("/api/v1/channels/{id}/test"), json!({})).await;
        assert_eq!(told["ok"], false, "{told}");
    }
    let mails = "SELECT count(*) FROM argus.event_outbox";
    let before: i64 = sqlx::query_scalar(mails).fetch_one(&a.db).await.unwrap();
    let events = settle(a, now()).await;
    assert_eq!(events, [(Change::Opened, "x".to_owned())]);
    let after: i64 = sqlx::query_scalar(mails).fetch_one(&a.db).await.unwrap();
    assert_eq!(before, after, "他的事不发到别人的邮箱");
    assert_eq!(s.get("/api/v1/incidents").await["open"].as_array().unwrap().len(), 1);
    assert_eq!(
        s.call("DELETE", &format!("/api/v1/services/{own}"), None).await.status,
        StatusCode::OK
    );
}

/// 浏览器走一遍登录，返回回调的结果。`apollo` 是账户站的对外接口。
async fn login(app: &Router, apollo: &Router, token: &str) -> Reply {
    login_to(app, apollo, token, "return_to=/servers/1").await
}

pub(crate) async fn login_to(app: &Router, apollo: &Router, token: &str, how: &str) -> Reply {
    let start = Request::get(format!("/api/v1/auth/start?{how}"));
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

pub(crate) fn report(rev: u64, mem: u64, probes: Value) -> Value {
    json!({
        "host": { "name": "n1", "os": "Debian 13", "kernel": "6.12", "arch": "arm64", "cpu": "Neoverse", "cores": 2,
                  "mem_total": 1000, "swap_total": 0, "disk_total": 1000, "boot": 1, "agent": "0.1.0" },
        "state": { "cpu": 12.5, "mem": mem, "swap": 0, "disk": 400, "load": [0.5, 0.4, 0.3], "net_in": 10, "net_out": 20,
                   "net_in_speed": 5, "net_out_speed": 6, "tcp": 7, "udp": 8, "procs": 9, "temp": null },
        "tasks_rev": rev, "probes": probes,
    })
}

pub(crate) async fn agent(app: &Router, key: &str, body: Value) -> Reply {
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
        "TRUNCATE argus.server, argus.rule, argus.service, argus.channel, argus.incident, argus.slot, argus.event_outbox, argus.account CASCADE",
    )
    .execute(&db)
    .await
    .unwrap();

    // ── 登录：谁都进得来，各看各的 ──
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
    let (theirs, them) = register(&site, &db).await;
    let (prometheus, kubernetes) = (serve(prometheus()).await, serve(kubernetes()).await);
    let agent_dir = std::env::temp_dir().join(format!("argus-agent-{}", std::process::id()));
    std::fs::create_dir_all(&agent_dir).unwrap();
    std::fs::write(agent_dir.join("argus-agent-x86_64-linux.tar.gz"), "agent").unwrap();
    let config = Config {
        client_id: "argus".into(),
        authorize_url: "https://id.test/authorize".into(),
        public_url: "https://a.test".into(),
        state_secret: "x".repeat(32),
        cluster_owner: Some(me),
        agent_url: "https://api.a.test".into(),
        agent_dir: agent_dir.to_str().unwrap().into(),
        metrics_url: Some(prometheus),
        logs_url: Some(serve(logs()).await),
        cloudflare_url: serve(cloudflare()).await,
        geoip: Some(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/GeoLite2-City-Test.mmdb").into()),
        kubernetes_url: Some(kubernetes),
        language: "zh".into(),
        utc_offset_minutes: 780,
    };
    let a = Argus::new(db.clone(), &internal, config.clone()).await.unwrap();
    let app = a.router();
    let mut stranger = Browser::open(&app, &site, &theirs).await;
    stranger.csrf = stranger.get("/api/v1/session").await["csrf_token"]
        .as_str()
        .unwrap()
        .into();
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
    // 每个账户第一次来都有三条默认规则，删掉的再登录也不会长回来；本文只留内存那一条
    for metric in ["offline", "disk"] {
        let rules = b.get("/api/v1/alerts").await["rules"].clone();
        let gone = rules
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["metric"] == metric)
            .unwrap()["id"]
            .clone();
        let path = format!("/api/v1/rules/{gone}");
        assert_eq!(stranger.call("DELETE", &path, None).await.status, StatusCode::NOT_FOUND);
        assert_eq!(b.call("DELETE", &path, None).await.status, StatusCode::OK);
    }
    login(&app, &site, &mine).await;
    assert_eq!(b.get("/api/v1/alerts").await["rules"].as_array().unwrap().len(), 1);
    let theirs = stranger.get("/api/v1/alerts").await;
    assert_eq!(theirs["rules"].as_array().unwrap().len(), 3);
    let foreign = Request::get("/api/v1/snapshot")
        .header(header::COOKIE, &b.cookie)
        .header(header::ORIGIN, "https://evil.test");
    let foreign = send(&app, foreign.body(HttpBody::empty()).unwrap()).await;
    assert_eq!(foreign.status, StatusCode::FORBIDDEN);

    crate::enroll::tests::by_token(&app, &a, &site, (&b, &mine, me), &stranger).await;
    crate::ssh::tests::by_ssh(&a, me as i64, them as i64).await;
    for s in b.get("/api/v1/snapshot").await["servers"].as_array().unwrap() {
        b.call("DELETE", &format!("/api/v1/servers/{}", s["id"]), None).await;
    }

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

    // ── 手机应用：只能看；登记了 Bark 就跟着响 ──
    let rung: Arc<Mutex<Vec<Value>>> = Arc::default();
    let ear = rung.clone();
    let bark = serve(Router::new().route(
        "/AbCdEf123456",
        post(move |axum::Json(v): axum::Json<Value>| async move {
            ear.lock().unwrap().push(v);
        }),
    ))
    .await;
    let (phone, edit) = sign_in(&app, &site, &mine).await;
    let seen = on_phone(&app, &phone, "GET", "/api/v1/snapshot", json!({})).await;
    assert_eq!(seen.json["data"]["servers"][0]["name"], "tokyo");
    let who = on_phone(&app, &phone, "GET", "/api/v1/session", json!({})).await;
    assert_eq!(
        (who.status, &who.json["data"]["csrf_token"]),
        (StatusCode::OK, &Value::Null)
    );
    let shown = on_phone(&app, &phone, "GET", "/api/v1/alerts", json!({})).await.json;
    assert!(!shown.to_string().contains("/hook"), "网址里的令牌不给手机：{shown}");
    let denied = on_phone(&app, &phone, "POST", "/api/v1/servers", json!({ "name": "x" })).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    phone_edits(&app, &phone, &edit).await;
    let bad = on_phone(
        &app,
        &phone,
        "PUT",
        "/api/v1/phone",
        json!({ "lang": "ja", "bark": "hello" }),
    )
    .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    let set = json!({ "lang": "ja", "bark": format!("{bark}/AbCdEf123456/hello") });
    let set = on_phone(&app, &phone, "PUT", "/api/v1/phone", set).await;
    assert_eq!(set.json["data"]["bark"], format!("{bark}/AbCdEf123456"), "{}", set.json);
    // 只换语言，响铃照旧
    let kept = on_phone(&app, &phone, "PUT", "/api/v1/phone", json!({ "lang": "ja" })).await;
    assert_eq!(kept.json["data"], set.json["data"]);
    let own = on_phone(&app, &phone, "GET", "/api/v1/phones", json!({})).await.json;
    assert_eq!(own["data"]["phones"][0]["here"], true);
    let listed = b.get("/api/v1/phones").await["phones"][0].clone();
    assert_eq!(listed["here"], false);
    assert_eq!(
        (&listed["name"], &listed["bell"]),
        (&json!("Jian's iPhone"), &json!(true))
    );
    let id = listed["id"].as_i64().unwrap();
    let path = format!("/api/v1/phones/{id}/test");
    assert_eq!(
        on_phone(&app, &phone, "POST", &path, json!({})).await.json["data"]["ok"],
        true
    );
    assert_eq!(stranger.call("POST", &path, None).await.status, StatusCode::NOT_FOUND);
    let row = format!("/api/v1/phones/{id}");
    assert_eq!(stranger.call("DELETE", &row, None).await.status, StatusCode::NOT_FOUND);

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

    for _ in 0..100 {
        if rung.lock().unwrap().len() == 3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let rings = rung.lock().unwrap().clone();
    let [_, opened, closed] = &rings[..] else {
        panic!("{rings:?}")
    };
    assert_eq!(opened["title"], "tokyo のメモリ使用率が高くなっています");
    assert_eq!(opened["url"], format!("argus://servers/{server}"));
    assert_eq!(
        (&opened["level"], &closed["level"]),
        (&json!("timeSensitive"), &json!("active"))
    );
    assert_eq!(opened["id"], closed["id"], "恢复顶掉出事的那条");
    // 在网页里移除，手机立刻什么都看不到；手机自己退出也一样
    assert_eq!(b.call("DELETE", &row, None).await.status, StatusCode::OK);
    let gone = on_phone(&app, &phone, "GET", "/api/v1/snapshot", json!({})).await;
    assert_eq!(gone.status, StatusCode::UNAUTHORIZED);
    let phone = sign_in_here(&app, &site, &mine).await;
    assert_eq!(
        on_phone(&app, &phone, "DELETE", "/api/v1/phone", json!({}))
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(b.get("/api/v1/phones").await["phones"], json!([]));

    // ── 事件的详情 ──
    let all = b.get("/api/v1/incidents").await;
    let first = all["past"][0].clone();
    assert_eq!(all["total"], all["past"].as_array().unwrap().len());
    let one = b.get("/api/v1/incidents?page=1&size=1").await;
    assert_eq!((&one["past"], &one["more"]), (&json!([first]), &json!(false)));
    let none = b.get("/api/v1/incidents?page=2&size=1").await;
    assert_eq!((&none["past"], &none["total"]), (&json!([]), &json!(1)));
    assert_eq!(b.get(&format!("/api/v1/incidents/{}", first["id"])).await, first);
    assert_eq!(
        b.call("GET", "/api/v1/incidents/0", None).await.status,
        StatusCode::NOT_FOUND
    );

    // ── 流量图：nginx 的一段由探针上报，Istio 的一段查指标 ──
    let hit = |target: &str, code: u16, n: u64| json!({ "site": "shop.test", "target": target, "code": code, "n": n, "bytes": 3600 });
    let mut body = report(0, 500, json!([]));
    body["web"] = json!([hit("shop.test:30080", 200, 3600), hit("localhost:3000", 502, 7200), hit("", 404, 36),
                         hit("bad\"target", 404, 36), { "site": "a b", "code": 200, "n": 1, "bytes": 1 }]);
    let from = |site: &str, block: &str, n: u64| json!({ "site": site, "block": block, "n": n, "bad": 1 });
    body["callers"] = json!([
        from("shop.test", "81.2.69.160", 30),
        from("shop.test", "172.68.1.0", 5),
        from("a b", "81.2.69.0", 1)
    ]);
    assert_eq!(agent(&app, &key, body).await.status, StatusCode::OK);
    let g = b.get("/api/v1/traffic?range=1h").await;
    let edges = g["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 5, "{g}");
    let find = |from: &str, to: &str| edges.iter().find(|e| e["from"] == from && e["to"] == to).unwrap();
    let (site, port) = (
        format!("web:{server}/shop.test"),
        format!("port:{server}/localhost:3000"),
    );
    let came = find("visitors", &site);
    assert_eq!(
        came["codes"],
        json!({ "200": 1.0, "404": 0.02, "502": 2.0 }),
        "写不进网址的去向不认，次数照算"
    );
    assert_eq!(find(&site, "jus/shop")["rps"], 1.0, "NodePort 背后的工作负载");
    assert_eq!(find(&site, &port)["failed"], 2.0);
    assert!(
        edges.iter().any(|e| e["to"] == "jus/queue"),
        "按服务名认出同名的工作负载"
    );
    let e = edges.iter().find(|e| e["from"] == "edge/gate").unwrap();
    assert_eq!((&e["from"], &e["to"]), (&json!("edge/gate"), &json!("jus/shop")));
    assert_eq!(
        (&e["rps"], &e["failed"], &e["secure"]),
        (&json!(10.0), &json!(1.0), &json!(true))
    );
    let node = |id: &str| {
        g["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(
        (&node("jus/shop")["replicas"], &node("jus/shop")["health"]),
        (&json!([1, 1]), &json!("down"))
    );
    assert_eq!(node("jus/queue")["health"], "down", "没起来的说得出来");
    node("jus/quiet"); // 没有流量的也在
    let shop = b.get("/api/v1/traffic/node?id=jus/shop&range=1h").await;
    assert_eq!(shop["curve"]["points"][0]["ok"], 9.0);
    assert_eq!(shop["curve"]["points"][0]["failed"], 1.0, "没连上的那些也在曲线里");
    assert_eq!(shop["pods"][0]["restarts"], 3);
    assert_eq!(shop["usage"]["cpu"][0]["pod"], "shop-6f9c-abcde");
    assert!(!shop.to_string().contains("hush"), "Pod 的环境变量不外传");
    let web = b.get(&format!("/api/v1/traffic/node?id={site}&range=1h")).await;
    assert_eq!(
        (&web["node"]["ns"], &web["node"]["health"]),
        (&json!("tokyo"), &json!("down")),
        "{web}"
    );
    let line = b.get("/api/v1/traffic/edge?from=edge/gate&to=jus/shop&range=1h").await;
    assert_eq!(line["edge"]["codes"], json!({ "200": 9.0, "503": 1.0 }));
    let bad = b.call("GET", "/api/v1/traffic/node?id=jus/a%22b&range=1h", None).await;
    assert_eq!(bad.status, StatusCode::NOT_FOUND);

    // ── 从哪里来 ──
    let o = b.get("/api/v1/traffic/origins?range=1h").await;
    let london = &o["places"][0];
    assert_eq!(
        (o["places"].as_array().unwrap().len(), &london["country"]),
        (1, &json!("GB")),
        "{o}"
    );
    assert_eq!(
        (&london["names"]["en"], &london["names"]["ja"]),
        (&json!("London"), &json!("ロンドン"))
    );
    let who = |id: &str| {
        o["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .position(|n| n["id"] == id)
            .unwrap()
    };
    let (shop, nginx, gate) = (who("jus/shop"), who(&site), who("istio-system/istio-ingressgateway"));
    let mut hits = o["hits"].as_array().unwrap().clone();
    hits.sort_by_key(|h| h[2].as_i64());
    let want = [
        json!([shop, -1, 1, 0]),
        json!([gate, london["id"], 4, 4]),
        json!([nginx, -2, 5, 1]),
        json!([shop, london["id"], 9, 2]),
        json!([nginx, london["id"], 30, 1]),
    ];
    assert_eq!(hits, want, "Cloudflare 的机房与内网不算地方");
    assert!(!o.to_string().contains("81.2.69"), "访客的地址不给界面");
    assert_eq!(
        (&o["homes"][0]["lat"], &o["homes"][0]["lon"]),
        (&json!(35.69), &json!(139.69)),
        "地址查不出时画在国家码的首都"
    );
    let theirs = stranger.get("/api/v1/traffic/origins?range=1h").await;
    assert_eq!((&theirs["hits"], &theirs["homes"]), (&json!([]), &json!([])));

    domains_have_origins(&a, &b, &stranger, &site).await;
    aliases_show_everywhere(&b, &stranger, server, service, &site).await;

    // ── 外人：看不到、改不动，也不能借面板伸手进内网 ──
    not_theirs(&a, &stranger, server, service, channel, rule).await;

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
