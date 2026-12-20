//! JQuantum 外壳：Python 客户端提交电路、取回结果、查看集群容量的 HTTP 接口。
//! 作业存在 PostgreSQL 里；真正的模拟由 `worker` 在 MPI 节点上完成。
//!
//! 接口形状沿用 Go 版，现有 Python 客户端不用改：
//!   POST /v1/job/submit          multipart 字段 `ariadne`：内含 structure.json 与 params.json 的 zip
//!   POST /v1/job/retrieveResult  {"jobId"} → {"code":200,"message","result": base64}
//!   POST /v1/job/clusterInfo     → {"code":200,"message","totalCpu","totalMem","maxQubits","nodes"}
//! 认证用 Apollo 签发的子系统令牌（JQuantum 权限），`Authorization` 头可带或不带 `Bearer `。
//!
//! 与 Go 版的区别：取结果时校验作业属于令牌的主人；结构在提交时就校验，坏电路不会进队列。

pub mod worker;

use std::io::Read;
use std::sync::Arc;

use apollo::Apollo;
use apollo_core::values::Scope;
use axum::extract::{DefaultBodyLimit, Multipart, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine;
use hermes::http::{AppError, activity};
use jquantum_core::{Capacity, Circuit, JobState, Node};
use jus_kernel::AccountId;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, Row};

/// 压缩包与解压后每个文件的上限。参数文件随电路规模线性增长，32 MiB 足够几百万个门。
const MAX_UPLOAD: usize = 32 * 1024 * 1024;

/// 心跳超过这个时间的节点不再算进集群。
pub(crate) const NODE_FRESH_SECS: f64 = 30.0;

pub struct JQuantum {
    db: PgPool,
    apollo: Arc<Apollo>,
}

impl JQuantum {
    pub fn new(db: PgPool, apollo: Arc<Apollo>) -> Arc<Self> {
        Arc::new(Self { db, apollo })
    }

    pub fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/v1/job/submit", activity("jquantum.job.submit", post(submit)))
            .route(
                "/v1/job/retrieveResult",
                activity("jquantum.job.result", post(retrieve_result)),
            )
            .route(
                "/v1/job/clusterInfo",
                activity("jquantum.cluster.info", post(cluster_info)),
            )
            .layer(DefaultBodyLimit::max(MAX_UPLOAD + 64 * 1024))
            .with_state(self.clone())
    }

    async fn caller(&self, headers: &HeaderMap) -> Result<AccountId, JError> {
        let raw = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or(JError(StatusCode::UNAUTHORIZED, "missing token".into()))?;
        let token = raw.strip_prefix("Bearer ").unwrap_or(raw).trim();
        let account = self
            .apollo
            .check_grant(token, Scope::JQUANTUM)
            .await
            .map_err(|e| match e {
                AppError::Unavailable(reason) => JError::unavailable(reason),
                AppError::Forbidden => JError(StatusCode::FORBIDDEN, "token lacks JQuantum permission".into()),
                _ => JError(StatusCode::UNAUTHORIZED, "invalid token".into()),
            })?;
        hermes::http::record_user(account);
        Ok(account)
    }
}

/// 错误统一为 HTTP 状态 + `{"code","message"}`，与 Apollo 一致。
#[derive(Debug)]
pub struct JError(StatusCode, String);

impl JError {
    fn invalid(message: impl Into<String>) -> Self {
        Self(StatusCode::UNPROCESSABLE_ENTITY, message.into())
    }

    fn unavailable(reason: impl std::fmt::Display) -> Self {
        tracing::error!(%reason, "jquantum storage unavailable");
        Self(StatusCode::SERVICE_UNAVAILABLE, "service unavailable".into())
    }
}

impl From<sqlx::Error> for JError {
    fn from(e: sqlx::Error) -> Self {
        Self::unavailable(e)
    }
}

impl IntoResponse for JError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "code": self.0.as_u16(), "message": self.1 }))).into_response()
    }
}

fn ok(mut body: Value) -> Json<Value> {
    body["code"] = json!(200);
    body["message"] = json!("success");
    Json(body)
}

// ───────────────────────────── 提交 ─────────────────────────────

async fn submit(
    State(jq): State<Arc<JQuantum>>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Result<Json<Value>, JError> {
    let owner = jq.caller(&headers).await?;
    let mut archive = None;
    while let Some(field) = form.next_field().await.map_err(|e| JError::invalid(e.body_text()))? {
        if field.name() == Some("ariadne") {
            archive = Some(field.bytes().await.map_err(|e| JError::invalid(e.body_text()))?);
        }
    }
    let archive = archive.ok_or_else(|| JError::invalid("missing field `ariadne`"))?;
    let (structure, params) = unpack(&archive).map_err(JError::invalid)?;
    let circuit = Circuit::parse(&structure).map_err(JError::invalid)?;
    serde_json::from_slice::<Value>(&params).map_err(|e| JError::invalid(format!("params.json: {e}")))?;

    let id = job_id();
    sqlx::query("INSERT INTO jquantum.job (id, owner_id, structure, params) VALUES ($1, $2, $3, $4)")
        .bind(&id)
        .bind(owner.get() as i64)
        .bind(serde_json::to_value(&circuit).map_err(|e| JError::invalid(e.to_string()))?)
        .bind(params)
        .execute(&jq.db)
        .await?;
    tracing::info!(job = %id, owner = owner.get(), qubits = circuit.num_qubits, "job queued");
    Ok(ok(json!({ "jobId": id })))
}

/// 从 zip 里取出两个文件；忽略目录前缀，其余文件不看。
fn unpack(archive: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(archive)).map_err(|e| format!("not a zip file: {e}"))?;
    let (mut structure, mut params) = (None, None);
    for i in 0..zip.len() {
        let mut file = zip.by_index(i).map_err(|e| format!("zip: {e}"))?;
        let name = file.name().map_err(|e| format!("zip: {e}"))?.into_owned();
        let slot = match name.rsplit('/').next() {
            Some("structure.json") => &mut structure,
            Some("params.json") => &mut params,
            _ => continue,
        };
        let mut bytes = Vec::new();
        // 按解压后的真实长度限流，不信任 zip 头里声明的大小。
        (&mut file)
            .take(MAX_UPLOAD as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("zip: {e}"))?;
        if bytes.len() > MAX_UPLOAD {
            return Err(format!("{name} is larger than {} MiB", MAX_UPLOAD / 1024 / 1024));
        }
        *slot = Some(bytes);
    }
    match (structure, params) {
        (Some(s), Some(p)) => Ok((s, p)),
        _ => Err("archive must contain structure.json and params.json".into()),
    }
}

/// UUID v4 文本，与 Go 版作业号同一形式。
fn job_id() -> String {
    use rand_core::RngCore;
    let mut b = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

// ───────────────────────────── 结果与容量 ─────────────────────────────

#[derive(Deserialize)]
struct ResultRequest {
    #[serde(rename = "jobId")]
    job_id: String,
}

async fn retrieve_result(
    State(jq): State<Arc<JQuantum>>,
    headers: HeaderMap,
    Json(req): Json<ResultRequest>,
) -> Result<Json<Value>, JError> {
    let owner = jq.caller(&headers).await?;
    let row = sqlx::query("SELECT state, result, error FROM jquantum.job WHERE id = $1 AND owner_id = $2")
        .bind(&req.job_id)
        .bind(owner.get() as i64)
        .fetch_optional(&jq.db)
        .await?
        .ok_or(JError(StatusCode::NOT_FOUND, "job not found".into()))?;
    let state = JobState::from_code(row.get("state")).unwrap_or(JobState::RunningError);
    if state != JobState::Finished {
        let message = match row.get::<Option<String>, _>("error") {
            Some(e) => format!("{}: {e}", state.describe()),
            None => state.describe().into(),
        };
        // 还在排队或运行算“冲突”（稍后再来），失败算“不可处理”。
        let status = if matches!(state, JobState::Queued | JobState::Processing) {
            StatusCode::CONFLICT
        } else {
            StatusCode::UNPROCESSABLE_ENTITY
        };
        return Err(JError(status, message));
    }
    let result: Vec<u8> = row.get::<Option<Vec<u8>>, _>("result").unwrap_or_default();
    Ok(ok(
        json!({ "result": base64::engine::general_purpose::STANDARD.encode(result) }),
    ))
}

async fn cluster_info(State(jq): State<Arc<JQuantum>>, headers: HeaderMap) -> Result<Json<Value>, JError> {
    jq.caller(&headers).await?;
    let c = cluster(&jq.db).await?;
    Ok(ok(serde_json::to_value(c).unwrap_or_default()))
}

/// 由最近仍在心跳的节点算出集群容量。
pub(crate) async fn nodes(db: &PgPool) -> sqlx::Result<Vec<Node>> {
    let rows = sqlx::query(
        "SELECT ip, cpus, mem_bytes FROM jquantum.worker
         WHERE seen_at > now() - make_interval(secs => $1) ORDER BY name",
    )
    .bind(NODE_FRESH_SECS)
    .fetch_all(db)
    .await?;
    Ok(rows
        .iter()
        .map(|r| Node {
            ip: r.get("ip"),
            cpus: r.get::<i32, _>("cpus").max(0) as u64,
            mem_bytes: r.get::<i64, _>("mem_bytes").max(0) as u64,
        })
        .collect())
}

async fn cluster(db: &PgPool) -> sqlx::Result<Capacity> {
    Ok(jquantum_core::capacity(&nodes(db).await?))
}

#[cfg(test)]
pub(crate) mod flow {
    //! 端到端：真实的 Apollo 令牌、真实的 PostgreSQL。没有 `JUS_TEST_DATABASE_URL` 时跳过。
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use std::io::Write;
    use tower::ServiceExt;

    /// 两个测试共用作业队列，串行运行以免互相取走作业。
    pub(crate) static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    pub(crate) async fn setup() -> Option<(PgPool, Arc<Apollo>, AccountId, String)> {
        let url = std::env::var("JUS_TEST_DATABASE_URL").ok()?;
        let db = PgPool::connect(&url).await.unwrap();
        sqlx::migrate!("../migrations").run(&db).await.unwrap();
        let apollo = Apollo::new(db.clone(), apollo::Config::ephemeral("https://id.test")).unwrap();
        let (account, token) = apollo::grant::grant_for_tests(&apollo, Scope::JQUANTUM).await;
        Some((db, apollo, account, token))
    }

    pub(crate) fn archive(structure: &str, params: &str) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default();
        zip.start_file("structure.json", options).unwrap();
        zip.write_all(structure.as_bytes()).unwrap();
        zip.start_file("params.json", options).unwrap();
        zip.write_all(params.as_bytes()).unwrap();
        zip.finish().unwrap().into_inner()
    }

    async fn call(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    fn upload(token: &str, zip: &[u8]) -> Request<Body> {
        let boundary = "jquantum-test-boundary";
        let mut body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"ariadne\"; filename=\"thread.zip\"\r\n\
             Content-Type: application/zip\r\n\r\n"
        )
        .into_bytes();
        body.extend_from_slice(zip);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        Request::post("/v1/job/submit")
            .header(header::AUTHORIZATION, token)
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(Body::from(body))
            .unwrap()
    }

    fn post_json(path: &str, token: &str, body: Value) -> Request<Body> {
        Request::post(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    pub(crate) const BELL: &str = r#"{"num_qubits":2,"shots":100,"patterns":{},"sequence":["h","cx"]}"#;

    #[tokio::test]
    async fn submit_poll_and_fetch() {
        let _serial = SERIAL.lock().await;
        let Some((db, apollo, account, token)) = setup().await else {
            return;
        };
        let app = JQuantum::new(db.clone(), apollo).router();

        let (status, body) = call(&app, upload("not-a-token", &archive(BELL, "{}"))).await;
        assert_eq!((status, body["code"].as_u64()), (StatusCode::UNAUTHORIZED, Some(401)));

        let bad = archive(r#"{"num_qubits":2,"patterns":{},"sequence":["system(\"rm\")"]}"#, "{}");
        let (status, _) = call(&app, upload(&token, &bad)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "未知的门不进队列");

        let (status, body) = call(&app, upload(&token, &archive(BELL, r#"{"h":[]}"#))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let job = body["jobId"].as_str().unwrap().to_owned();
        assert_eq!(job.len(), 36);

        let (status, body) = call(
            &app,
            post_json("/v1/job/retrieveResult", &token, json!({ "jobId": job })),
        )
        .await;
        assert_eq!(
            (status, body["message"].as_str()),
            (StatusCode::CONFLICT, Some("job is queued"))
        );

        sqlx::query("UPDATE jquantum.job SET state = 2, result = $2 WHERE id = $1")
            .bind(&job)
            .bind(b"{\"counts\":{}}".to_vec())
            .execute(&db)
            .await
            .unwrap();
        let (status, body) = call(
            &app,
            post_json("/v1/job/retrieveResult", &token, json!({ "jobId": job })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(body["result"].as_str().unwrap())
            .unwrap();
        assert_eq!(bytes, b"{\"counts\":{}}");

        let (status, body) = call(&app, post_json("/v1/job/clusterInfo", &token, json!({}))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body["maxQubits"].is_u64() && body["nodes"].is_u64(), "{body}");

        sqlx::query("DELETE FROM apollo.account WHERE id = $1")
            .bind(account.get() as i64)
            .execute(&db)
            .await
            .unwrap();
    }

    #[test]
    fn job_ids_are_uuid_v4() {
        let id = job_id();
        assert_eq!(id.as_bytes()[14], b'4');
        assert!(matches!(id.as_bytes()[19], b'8' | b'9' | b'a' | b'b'));
    }
}
