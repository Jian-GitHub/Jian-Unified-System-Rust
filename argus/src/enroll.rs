//! 一台机器怎么加进来。三条路，终点都是同一件事：机器上有一把只属于它自己的密钥，面板只存它的摘要。
//!
//! - **一条命令**：每台机器都一样。脚本要一枚 Apollo 令牌（作用域含 Argus），拿它来 [`ENROLL_ROUTE`] 换自己的密钥，
//!   令牌用完就丢，不留在机器上。令牌只能登记机器，看不到面板里的任何东西；吊销它不影响已经登记的机器。
//! - **SSH**（`ssh.rs`）：人在面板里填地址与凭据，面板连上去把同一个脚本跑一遍。凭据只在这一次请求的内存里，不落库、不进日志；
//!   主机指纹先给人看，他认了才登录。
//! - 编辑里“更换密钥”给出的命令（`fleet::rekey`）：直接带着密钥。
//!
//! 脚本编进本服务，由 `/install.sh` 给出，面板的地址已经填好，所以命令很短，脚本与面板的版本也总是一致。
//! 探针的安装包装在同一个镜像里，由 [`DOWNLOAD_ROUTE`] 给出：机器只要连得上面板就装得了，不用去 GitHub。

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use hermes::http::{AppError, AppResult, Body, ClientIp, Data, activity};
use jus_contracts::internal::{self as wire, GrantAccount, GrantToken};
use jus_kernel::AccountId;
use serde::Deserialize;
use serde_json::json;

use crate::session::too_many;
use crate::{Argus, fleet, random_hex, room};

const SCRIPT: &str = include_str!("../../deploy/argus-agent/install.sh");
/// 脚本里等着填面板地址的那一行。
const PANEL_LINE: &str = "\nPANEL=\n";
pub const ENROLL_ROUTE: &str = "/agent/v1/enroll";
pub const KEY_ROUTE: &str = "/agent/v1/key";
pub const DOWNLOAD_ROUTE: &str = "/agent/v1/download/{file}";

/// 机器来的请求：身份是令牌或密钥，不是会话。
pub fn agent_routes() -> Router<Arc<Argus>> {
    Router::new()
        .route("/install.sh", activity("argus.agent.script", get(install_sh)))
        .route(DOWNLOAD_ROUTE, activity("argus.agent.download", get(download)))
        .route(ENROLL_ROUTE, activity("argus.agent.enroll", post(enroll)))
        .route(KEY_ROUTE, activity("argus.agent.key", get(known)))
}

// ───────────────────────────── 一条命令 ─────────────────────────────

/// 填好面板地址的安装脚本。地址在启动时验过：只有网址里的普通字符，放进单引号是安全的。
pub(crate) fn script(panel: &str) -> String {
    SCRIPT.replacen(PANEL_LINE, &format!("\nPANEL='{panel}'\n"), 1)
}

/// 放得进 shell 单引号、也放得进一条命令的地址。
pub(crate) fn plain_url(url: &str) -> bool {
    url.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b":/.-_[]".contains(&b))
}

async fn install_sh(State(a): State<Arc<Argus>>) -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        script(&a.config.agent_url),
    )
}

/// 探针的安装包：每种架构一个压缩包和它的 SHA-256。启动时读进内存（共几 MB），同时来多少台机器都只有这一份。
pub(crate) struct Downloads(HashMap<String, Bytes>);

impl Downloads {
    /// 缺了哪个就少哪个，不耽误面板启动：本地开发时整个目录都没有。
    pub(crate) fn open(dir: &str) -> Self {
        let mut files = HashMap::new();
        for arch in ["x86_64", "aarch64"] {
            for end in ["", ".sha256"] {
                let name = format!("argus-agent-{arch}-linux.tar.gz{end}");
                match std::fs::read(Path::new(dir).join(&name)) {
                    Ok(b) => drop(files.insert(name, b.into())),
                    Err(e) => tracing::warn!(dir, file = name, error = %e, "agent download is missing"),
                }
            }
        }
        Self(files)
    }
}

async fn download(
    State(a): State<Arc<Argus>>,
    axum::extract::Path(file): axum::extract::Path<String>,
) -> AppResult<Response> {
    let body = a.downloads.0.get(&file).cloned().ok_or(AppError::NotFound)?;
    // 不让 Cloudflare 按扩展名缓存：升级后新的校验和会对上旧的压缩包
    let headers = [
        (header::CONTENT_TYPE, "application/octet-stream"),
        (header::CACHE_CONTROL, "no-store"),
    ];
    Ok((headers, body).into_response())
}

pub(crate) fn bearer(headers: &HeaderMap) -> AppResult<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok()?.strip_prefix("Bearer "))
        .ok_or(AppError::Credentials)
}

#[derive(Deserialize)]
struct Newcomer {
    #[serde(default)]
    name: String,
}

/// 机器报上来的主机名，收拾成能当名字用的样子。
pub(crate) fn tidy(name: &str) -> String {
    let name: String = name.trim().chars().filter(|c| !c.is_control()).take(60).collect();
    if name.is_empty() { "server".into() } else { name }
}

/// 令牌 → 新机器与它的密钥。令牌每次都由 Apollo 在线校验：吊销当场生效。
async fn enroll(
    State(a): State<Arc<Argus>>,
    ip: ClientIp,
    headers: HeaderMap,
    Body(new): Body<Newcomer>,
) -> AppResult<Response> {
    if !a.apollo.allow(ip) {
        return Ok(too_many());
    }
    let req = GrantToken {
        token: bearer(&headers)?.to_owned(),
        scope: wire::GRANT_ARGUS,
    };
    let GrantAccount { account } = a.apollo.call(wire::GRANT_ROUTE, &req).await?;
    let owner = i64::try_from(account).map_err(|_| AppError::Credentials)?;
    hermes::http::record_user(AccountId::new(account).ok_or(AppError::Credentials)?);
    let (id, key) = a.admit(owner, &tidy(&new.name)).await?;
    Ok(Data(json!({ "id": id, "key": key })).into_response())
}

/// 这把密钥还认不认。脚本据此决定是升级，还是重新登记（面板里已经删掉的机器）。
async fn known(State(a): State<Arc<Argus>>, headers: HeaderMap) -> AppResult<StatusCode> {
    let key = fleet::hash(bearer(&headers)?);
    let known = a.world().servers.values().any(|s| s.key_hash == key);
    known.then_some(StatusCode::NO_CONTENT).ok_or(AppError::Credentials)
}

impl Argus {
    /// 只有名字的新机器；其余的事实由它自己报。
    pub(crate) async fn admit(&self, owner: i64, name: &str) -> AppResult<(i64, String)> {
        room(self.world().servers.values().filter(|s| s.owner == owner).count())?;
        let key = random_hex();
        let id =
            sqlx::query_scalar("INSERT INTO argus.server (name, key_hash, owner_id) VALUES ($1, $2, $3) RETURNING id")
                .bind(name)
                .bind(fleet::hash(&key))
                .bind(owner)
                .fetch_one(&self.db)
                .await?;
        self.reload().await?;
        Ok((id, key))
    }

    /// 装失败、或那台机器早就在了：收回刚发的名额。已经报到的不收。
    pub(crate) async fn dismiss(&self, id: i64) -> AppResult<()> {
        if self.world().servers.get(&id).is_some_and(|s| s.last_seen == 0) {
            sqlx::query("DELETE FROM argus.server WHERE id = $1")
                .bind(id)
                .execute(&self.db)
                .await?;
            self.reload().await?;
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::flow::{Browser, agent, report, send};
    use axum::body::Body as HttpBody;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use serde_json::Value;
    use tower::ServiceExt;

    #[test]
    fn the_script_knows_its_panel() {
        let s = script("https://api.a.test");
        assert!(s.contains("\nPANEL='https://api.a.test'\n") && !s.contains(PANEL_LINE));
        assert!(plain_url("http://[::1]:8080") && !plain_url("https://a.test/'x"));
    }

    #[test]
    fn hostnames_become_names() {
        assert_eq!(tidy(" web-1\n"), "web-1");
        assert_eq!(tidy("\u{7}"), "server");
        assert_eq!(tidy(&"长".repeat(99)).chars().count(), 60);
    }

    /// 一条命令那条路：Apollo 里生成令牌 → 换机器的密钥 → 上报；权限不够、被吊销的都不行。
    pub(crate) async fn by_token(
        app: &Router,
        a: &Argus,
        apollo: &Router,
        mine: (&Browser, &str, u64),
        stranger: &Browser,
    ) {
        let (b, session, me) = mine;
        let account = async |action: &str, body: Value| {
            let r = Request::post(format!("/v1/account/security/{action}"))
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {session}"));
            let r = send(apollo, r.body(HttpBody::from(body.to_string())).unwrap()).await;
            assert_eq!(r.status, StatusCode::OK, "{action}: {}", r.json);
            r.json["data"]["token"].clone()
        };
        let ask = async |method: &str, path: &str, bearer: &str| {
            let r = Request::builder()
                .method(method)
                .uri(path)
                .header("content-type", "application/json");
            let r = r.header("authorization", format!("Bearer {bearer}"));
            send(app, r.body(HttpBody::from(r#"{"name":"web-1"}"#)).unwrap()).await
        };
        let script = Request::get("/install.sh").body(HttpBody::empty()).unwrap();
        let script = app
            .clone()
            .oneshot(script)
            .await
            .unwrap()
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert!(String::from_utf8_lossy(&script).contains("PANEL='https://api.a.test'"));

        let fetch = async |file: &str| {
            let r = Request::get(format!("/agent/v1/download/{file}"));
            let r = app.clone().oneshot(r.body(HttpBody::empty()).unwrap()).await.unwrap();
            (r.status(), r.into_body().collect().await.unwrap().to_bytes())
        };
        let file = "argus-agent-x86_64-linux.tar.gz";
        assert_eq!(fetch(file).await, (StatusCode::OK, "agent".into()));
        assert_eq!(fetch("argus-agent-aarch64-linux.tar.gz").await.0, StatusCode::NOT_FOUND);
        assert_eq!(fetch("..%2Fsecret").await.0, StatusCode::NOT_FOUND, "只给名单上的");

        let narrow = account("GenerateSubsystemToken", json!({ "name": "q", "scope": [1] })).await;
        let denied = ask("POST", ENROLL_ROUTE, narrow["value"].as_str().unwrap()).await;
        assert_eq!(denied.status, StatusCode::FORBIDDEN);
        assert_eq!(
            ask("POST", ENROLL_ROUTE, "nonsense").await.status,
            StatusCode::UNAUTHORIZED
        );

        let token = account("GenerateSubsystemToken", json!({ "name": "machines", "scope": [2] })).await;
        let value = token["value"].as_str().unwrap();
        let made = ask("POST", ENROLL_ROUTE, value).await;
        assert_eq!(made.status, StatusCode::OK, "{}", made.json);
        let key = made.json["data"]["key"].as_str().unwrap();
        assert_eq!(ask("GET", KEY_ROUTE, key).await.status, StatusCode::NO_CONTENT);
        assert_eq!(
            ask("GET", KEY_ROUTE, value).await.status,
            StatusCode::UNAUTHORIZED,
            "令牌不是密钥"
        );
        assert_eq!(agent(app, key, report(0, 500, json!([]))).await.status, StatusCode::OK);
        let mine = b.get("/api/v1/snapshot").await["servers"].clone();
        assert_eq!((&mine[0]["name"], &mine[0]["online"]), (&json!("web-1"), &json!(true)));
        assert_eq!(a.world().servers.values().next().unwrap().owner, me as i64);
        assert_eq!(stranger.get("/api/v1/snapshot").await["servers"], json!([]));

        // 吊销令牌：不能再加新的，已经加进来的照常
        account("RemoveSubsystemToken", json!({ "id": token["id"] })).await;
        assert_eq!(ask("POST", ENROLL_ROUTE, value).await.status, StatusCode::UNAUTHORIZED);
        assert_eq!(ask("GET", KEY_ROUTE, key).await.status, StatusCode::NO_CONTENT);
        let id = &made.json["data"]["id"];
        b.call("DELETE", &format!("/api/v1/servers/{id}"), None).await;
        assert_eq!(ask("GET", KEY_ROUTE, key).await.status, StatusCode::UNAUTHORIZED);
    }
}
