//! 计算节点：`jus-server worker` 在每个装有 MPI 与 QuEST 的 Pod 里运行。
//!
//! 每个节点都向 `jquantum.worker` 心跳，报告自己的核数与内存；集群容量和 MPI hostfile 都由
//! 最近仍在心跳的节点算出。一个 MPI 作业会占满整个集群，所以同一时刻只运行一个作业：
//! 拿到全局咨询锁的节点负责取作业、生成并编译 C++、用 mpirun 在所有节点上执行，其余节点只做 MPI 主机。
//!
//! `work_dir` 必须是所有节点共享的卷（例如 ReadWriteMany 的 PVC），因为每个 MPI 进程都要在
//! 同一路径读到程序与 params.json。

use std::path::{Path, PathBuf};
use std::time::Duration;

use jquantum_core::{Circuit, JobState};
use jus_kernel::AccountId;
use serde::Deserialize;
use sqlx::{PgPool, Row};
use tokio::process::Command;

/// 本服务的事件发件箱。
const EVENTS: hermes::outbox::Outbox = hermes::outbox::Outbox::new("jquantum");

/// 全局咨询锁：(8, 0) 表示“集群正在运行一个作业”。
const CLUSTER_LOCK: (i32, i32) = (8, 0);

#[derive(Clone, Deserialize)]
pub struct Config {
    /// 共享卷上的作业目录。
    pub work_dir: PathBuf,
    /// 含 `quest/include/quest.h` 与 `quest/include/jquantum.h` 的目录。
    pub include_dir: PathBuf,
    /// 含 libQuEST 与 libjquantum 的目录；运行时作为 LD_LIBRARY_PATH 传给每个进程。
    pub lib_dir: PathBuf,
    #[serde(default = "default_mpicxx")]
    pub mpicxx: String,
    #[serde(default = "default_mpirun")]
    pub mpirun: String,
    /// 附加给 mpirun 的参数，例如容器里以 root 运行时的 `--allow-run-as-root`。
    #[serde(default)]
    pub mpirun_args: Vec<String>,
    #[serde(default = "default_compile_minutes")]
    pub compile_minutes: u64,
    #[serde(default = "default_run_hours")]
    pub run_hours: u64,
    /// 每个节点留给系统的内存。
    #[serde(default = "default_reserved_mib")]
    pub reserved_mib: u64,
    /// true：通知邮件经本服务的事件发件箱请求（`mail.requested.v1`，Hermes 管理端入账）；
    /// false（默认）：直接写 Hermes 的发件箱，即总线部署之前的行为。
    #[serde(default)]
    pub mail_via_bus: bool,
}

fn default_mpicxx() -> String {
    "mpicxx".into()
}
fn default_mpirun() -> String {
    "mpirun".into()
}
fn default_compile_minutes() -> u64 {
    10
}
fn default_run_hours() -> u64 {
    24
}
fn default_reserved_mib() -> u64 {
    2048
}

/// 本节点的身份：Pod 名与 Pod IP（由 k8s Downward API 注入），本地开发时退回主机名与回环地址。
struct Me {
    name: String,
    ip: String,
}

impl Me {
    fn from_env() -> Self {
        let name = std::env::var("POD_NAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "local".into());
        let ip = std::env::var("POD_IP").unwrap_or_else(|_| "127.0.0.1".into());
        Self { name, ip }
    }
}

/// 一直运行：心跳、收拾上次崩溃留下的作业、轮流尝试成为集群的执行者。
pub async fn run(db: PgPool, config: Config) -> anyhow::Result<()> {
    let me = Me::from_env();
    tokio::fs::create_dir_all(config.work_dir.join("jobs")).await?;
    interrupted(&db, &me.name, config.mail_via_bus).await?;
    tracing::info!(worker = %me.name, ip = %me.ip, "jquantum worker started");

    let heartbeat = {
        let (db, name, ip, reserved) = (db.clone(), me.name.clone(), me.ip.clone(), config.reserved_mib);
        tokio::spawn(async move {
            loop {
                if let Err(e) = beat(&db, &name, &ip, reserved).await {
                    tracing::warn!(error = %e, "heartbeat failed");
                }
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        })
    };
    // 等第一轮心跳落库，集群里至少有自己。
    tokio::time::sleep(Duration::from_secs(1)).await;

    loop {
        match lead(&db, &config, &me).await {
            Ok(true) => continue,
            Ok(false) => {}
            Err(e) => tracing::error!(error = %e, "jquantum worker loop"),
        }
        if heartbeat.is_finished() {
            anyhow::bail!("heartbeat task stopped");
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

async fn beat(db: &PgPool, name: &str, ip: &str, reserved_mib: u64) -> sqlx::Result<()> {
    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) as i32;
    let total = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|m| mem_total(&m))
        .unwrap_or(0);
    let mem = total.saturating_sub(reserved_mib * 1024 * 1024);
    sqlx::query(
        "INSERT INTO jquantum.worker (name, ip, cpus, mem_bytes, seen_at) VALUES ($1, $2, $3, $4, now())
         ON CONFLICT (name) DO UPDATE SET ip = $2, cpus = $3, mem_bytes = $4, seen_at = now()",
    )
    .bind(name)
    .bind(ip)
    .bind(cpus)
    .bind(mem as i64)
    .execute(db)
    .await?;
    // 早已消失的节点不再留着。
    sqlx::query("DELETE FROM jquantum.worker WHERE seen_at < now() - interval '1 day'")
        .execute(db)
        .await?;
    Ok(())
}

/// `/proc/meminfo` 的 MemTotal，单位字节。
fn mem_total(meminfo: &str) -> Option<u64> {
    let line = meminfo.lines().find(|l| l.starts_with("MemTotal:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb * 1024)
}

/// 本节点上次崩溃时正在跑的作业：标记为运行失败并通知主人。
async fn interrupted(db: &PgPool, name: &str, via_bus: bool) -> sqlx::Result<()> {
    let rows = sqlx::query("SELECT id, owner_id FROM jquantum.job WHERE state = 1 AND worker = $1")
        .bind(name)
        .fetch_all(db)
        .await?;
    for r in rows {
        let job = Job {
            id: r.get("id"),
            owner: owner(&r),
        };
        finish(
            db,
            &job,
            Outcome::Failed(JobState::RunningError, "the worker restarted during the run".into()),
            via_bus,
        )
        .await?;
    }
    Ok(())
}

fn owner(r: &sqlx::postgres::PgRow) -> Option<AccountId> {
    AccountId::new(r.get::<i64, _>("owner_id") as u64)
}

struct Job {
    id: String,
    owner: Option<AccountId>,
}

enum Outcome {
    Done(Vec<u8>),
    Failed(JobState, String),
}

/// 尝试成为执行者并跑一个作业。返回是否跑了作业（跑了就立刻再看队列）。
async fn lead(db: &PgPool, config: &Config, me: &Me) -> anyhow::Result<bool> {
    // 咨询锁属于连接：整个作业期间拿着这条连接，连接断开时锁自动释放。
    let mut lock = db.acquire().await?;
    let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1, $2)")
        .bind(CLUSTER_LOCK.0)
        .bind(CLUSTER_LOCK.1)
        .fetch_one(&mut *lock)
        .await?;
    if !got {
        return Ok(false);
    }
    let ran = claim_and_run(db, config, me).await;
    sqlx::query("SELECT pg_advisory_unlock($1, $2)")
        .bind(CLUSTER_LOCK.0)
        .bind(CLUSTER_LOCK.1)
        .execute(&mut *lock)
        .await?;
    ran
}

async fn claim_and_run(db: &PgPool, config: &Config, me: &Me) -> anyhow::Result<bool> {
    let mut tx = db.begin().await?;
    let Some(row) = sqlx::query(
        "UPDATE jquantum.job SET state = 1, worker = $1, started_at = now()
         WHERE id = (SELECT id FROM jquantum.job WHERE state = 0 ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED)
         RETURNING id, owner_id, structure, params",
    )
    .bind(&me.name)
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Ok(false);
    };
    let job = Job {
        id: row.get("id"),
        owner: owner(&row),
    };
    if let Some(account) = job.owner {
        let body = format!("Your Quantum Computing Job (Job ID: {}) has started.", job.id);
        let subject = "JQuantum Job is Processing";
        notify(
            &mut tx,
            config.mail_via_bus,
            account,
            subject,
            &[&body],
            "jquantum.job.started",
        )
        .await?;
    }
    tx.commit().await?;
    tracing::info!(target: "activity", action = "jquantum.job.start", job = %job.id, "job started");

    let structure: serde_json::Value = row.get("structure");
    let params: Vec<u8> = row.get("params");
    let dir = config.work_dir.join("jobs").join(&job.id);
    let outcome = match execute(db, config, &dir, &job.id, &structure, &params).await {
        Ok(outcome) => outcome,
        Err(e) => Outcome::Failed(JobState::RunningError, format!("worker error: {e}")),
    };
    if let Err(e) = tokio::fs::remove_dir_all(&dir).await {
        tracing::warn!(error = %e, job = %job.id, "could not remove job directory");
    }
    finish(db, &job, outcome, config.mail_via_bus).await?;
    Ok(true)
}

/// 生成、编译、运行。只有基础设施故障才返回 Err；电路本身的问题是 `Outcome::Failed`。
async fn execute(
    db: &PgPool,
    config: &Config,
    dir: &Path,
    id: &str,
    structure: &serde_json::Value,
    params: &[u8],
) -> anyhow::Result<Outcome> {
    let circuit = Circuit::parse(&serde_json::to_vec(structure)?).map_err(anyhow::Error::msg)?;
    let nodes = crate::nodes(db).await?;
    let capacity = jquantum_core::capacity(&nodes);
    if circuit.num_qubits > capacity.max_qubits {
        return Ok(Outcome::Failed(
            JobState::RunningError,
            format!(
                "the circuit needs {} qubits; the cluster fits {}",
                circuit.num_qubits, capacity.max_qubits
            ),
        ));
    }
    // 每个进程至少要分到一个振幅。
    let np = capacity.processes.min(1u64 << circuit.num_qubits.min(62)).max(1);

    tokio::fs::create_dir_all(dir).await?;
    let dir_text = dir
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("work_dir must be valid UTF-8"))?;
    tokio::fs::write(dir.join("params.json"), params).await?;
    tokio::fs::write(dir.join("main.cpp"), jquantum_core::generate(&circuit, dir_text, id)).await?;
    tokio::fs::write(dir.join("hosts"), jquantum_core::hostfile(&nodes)).await?;

    let mut compile = Command::new(&config.mpicxx);
    compile
        .arg(dir.join("main.cpp"))
        .arg("-o")
        .arg(dir.join("program"))
        .arg(format!("-I{}", config.include_dir.display()))
        .arg(format!("-L{}", config.lib_dir.display()))
        .args(["-lQuEST-fp2+mt+mpi", "-lm", "-lstdc++", "-ljquantum"]);
    if let Err(reason) = step(compile, Duration::from_secs(config.compile_minutes * 60)).await {
        return Ok(Outcome::Failed(JobState::CompilationError, reason));
    }

    let mut mpirun = Command::new(&config.mpirun);
    mpirun
        .args(&config.mpirun_args)
        .args(["-x", "LD_LIBRARY_PATH", "--hostfile"])
        .arg(dir.join("hosts"))
        .arg("-np")
        .arg(np.to_string())
        .arg(dir.join("program"))
        .env("LD_LIBRARY_PATH", &config.lib_dir)
        .current_dir(dir);
    if let Err(reason) = step(mpirun, Duration::from_secs(config.run_hours * 3600)).await {
        return Ok(Outcome::Failed(JobState::RunningError, reason));
    }
    match tokio::fs::read(dir.join("result.json")).await {
        Ok(result) => Ok(Outcome::Done(result)),
        Err(e) => Ok(Outcome::Failed(
            JobState::RunningError,
            format!("no result was written: {e}"),
        )),
    }
}

/// 运行一个外部命令；失败时返回 stderr 的末尾（足够看出原因，又不会把整页编译错误写进数据库）。
async fn step(mut cmd: Command, limit: Duration) -> Result<(), String> {
    cmd.kill_on_drop(true).stdin(std::process::Stdio::null());
    let output = match tokio::time::timeout(limit, cmd.output()).await {
        Err(_) => return Err(format!("timed out after {} minutes", limit.as_secs() / 60)),
        Ok(Err(e)) => return Err(format!("could not start: {e}")),
        Ok(Ok(o)) => o,
    };
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let tail: String = stderr
        .trim()
        .chars()
        .rev()
        .take(4000)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    Err(format!("{}: {tail}", output.status))
}

/// 写入结果并通知主人，在同一个事务里。
async fn finish(db: &PgPool, job: &Job, outcome: Outcome, via_bus: bool) -> sqlx::Result<()> {
    let mut tx = db.begin().await?;
    let (subject, body) = match &outcome {
        Outcome::Done(result) => {
            sqlx::query("UPDATE jquantum.job SET state = 2, result = $2, finished_at = now() WHERE id = $1")
                .bind(&job.id)
                .bind(result)
                .execute(&mut *tx)
                .await?;
            tracing::info!(target: "activity", action = "jquantum.job.finish", job = %job.id, "job finished");
            ("JQuantum Job is Finished (Success)", String::new())
        }
        Outcome::Failed(state, reason) => {
            sqlx::query("UPDATE jquantum.job SET state = $2, error = $3, finished_at = now() WHERE id = $1")
                .bind(&job.id)
                .bind(*state as i16)
                .bind(reason)
                .execute(&mut *tx)
                .await?;
            tracing::warn!(target: "activity", action = "jquantum.job.finish", outcome = "failed", job = %job.id, %reason, "job failed");
            ("JQuantum Job is Finished (Failed)", format!("Error info:\n{reason}"))
        }
    };
    if let Some(account) = job.owner {
        let head = format!("Your Quantum Computing Job (Job ID: {}) is finished now.", job.id);
        let paragraphs: Vec<&str> = [head.as_str(), body.as_str()]
            .into_iter()
            .filter(|p| !p.is_empty())
            .collect();
        notify(&mut tx, via_bus, account, subject, &paragraphs, "jquantum.job.finished").await?;
    }
    tx.commit().await
}

/// 在调用方的事务里给作业主人发一封通知：经总线请求，或直接写 Hermes 的发件箱。
async fn notify(
    conn: &mut sqlx::PgConnection,
    via_bus: bool,
    account: AccountId,
    subject: &str,
    paragraphs: &[&str],
    kind: &str,
) -> sqlx::Result<()> {
    if via_bus {
        hermes::mail::request(conn, EVENTS, account, subject, paragraphs, kind).await?;
        Ok(())
    } else {
        hermes::mail::enqueue(conn, account, subject, paragraphs).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow;

    #[test]
    fn reads_mem_total() {
        assert_eq!(mem_total("MemFree: 1 kB\nMemTotal:  2048 kB\n"), Some(2 * 1024 * 1024));
        assert_eq!(mem_total("nothing"), None);
    }

    /// 两条通知路径：默认直接写 Hermes 的发件箱；开关打开后写进本服务的事件发件箱（mail.requested.v1）。
    #[tokio::test]
    async fn notifications_follow_the_mail_switch() {
        let _serial = flow::SERIAL.lock().await;
        let Some((db, _apollo, account, _)) = flow::setup().await else {
            return;
        };
        let mut tx = db.begin().await.unwrap();
        notify(&mut tx, false, account, "direct", &["a"], "test").await.unwrap();
        notify(&mut tx, true, account, "via bus", &["b"], "test.kind")
            .await
            .unwrap();
        let direct: Vec<String> = sqlx::query_scalar("SELECT subject FROM hermes.outbox WHERE account_id = $1")
            .bind(account.get() as i64)
            .fetch_all(&mut *tx)
            .await
            .unwrap();
        assert_eq!(direct, ["direct"]);
        let (subject, payload): (String, serde_json::Value) =
            sqlx::query_as("SELECT subject, payload FROM jquantum.event_outbox WHERE payload->>'account_id' = $1")
                .bind(account.get().to_string())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert_eq!(subject, jus_contracts::mail::REQUESTED);
        assert_eq!(payload["subject"], "via bus");
        assert_eq!(payload["paragraphs"], serde_json::json!(["b"]));
        assert_eq!(payload["kind"], "test.kind");
        // 业务回滚时两种通知都不存在。
        tx.rollback().await.unwrap();
        let left: i64 = sqlx::query_scalar(
            "SELECT (SELECT count(*) FROM hermes.outbox WHERE account_id = $1)
                  + (SELECT count(*) FROM jquantum.event_outbox WHERE payload->>'account_id' = $1::text)",
        )
        .bind(account.get() as i64)
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(left, 0);
        sqlx::query("DELETE FROM apollo.account WHERE id = $1")
            .bind(account.get() as i64)
            .execute(&db)
            .await
            .unwrap();
    }

    /// 用 shell 脚本冒充 mpicxx 与 mpirun：编译成功、运行时写出 result.json；再看编译失败的路径。
    #[tokio::test]
    async fn runs_a_job_end_to_end_with_fake_mpi() {
        let _serial = flow::SERIAL.lock().await;
        let Some((db, _apollo, account, _)) = flow::setup().await else {
            return;
        };
        // 其他测试可能留着作业：只跑本测试的。
        let id = format!("test-{}", account.get());
        let insert = |id: String, structure: &'static str| {
            let db = db.clone();
            async move {
                sqlx::query(
                    "INSERT INTO jquantum.job (id, owner_id, structure, params) VALUES ($1, $2, $3::jsonb, $4)",
                )
                .bind(id)
                .bind(account.get() as i64)
                .bind(structure)
                .bind(b"{}".to_vec())
                .execute(&db)
                .await
                .unwrap();
            }
        };
        insert(id.clone(), flow::BELL).await;

        let root = std::env::temp_dir().join(format!("jq-{}", account.get()));
        std::fs::create_dir_all(&root).unwrap();
        let script = |name: &str, body: &str| {
            let path = root.join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            let _ = std::process::Command::new("chmod").arg("+x").arg(&path).status();
            path.to_string_lossy().into_owned()
        };
        let config = Config {
            work_dir: root.clone(),
            include_dir: root.clone(),
            lib_dir: root.clone(),
            // 参数里第一个是 main.cpp，第三个是输出程序路径
            mpicxx: script("mpicxx", "grep -q exportToJson \"$1\" && touch \"$3\""),
            // 最后一个参数是程序；在它所在目录写结果
            mpirun: script(
                "mpirun",
                "for a; do p=$a; done; echo '{\"ok\":1}' > \"$(dirname \"$p\")/result.json\"",
            ),
            mpirun_args: vec![],
            compile_minutes: 1,
            run_hours: 1,
            reserved_mib: 0,
            mail_via_bus: false,
        };
        let me = Me {
            name: format!("w-{}", account.get()),
            ip: "127.0.0.1".into(),
        };
        beat(&db, &me.name, &me.ip, 0).await.unwrap();

        // 队列里可能还有别人的作业：跑到本测试的作业结束为止。
        let state = |id: String| {
            let db = db.clone();
            async move {
                sqlx::query_scalar::<_, i16>("SELECT state FROM jquantum.job WHERE id = $1")
                    .bind(id)
                    .fetch_one(&db)
                    .await
                    .unwrap()
            }
        };
        for _ in 0..20 {
            if state(id.clone()).await == 2 {
                break;
            }
            lead(&db, &config, &me).await.unwrap();
        }
        assert_eq!(state(id.clone()).await, 2);
        let result: Vec<u8> = sqlx::query_scalar("SELECT result FROM jquantum.job WHERE id = $1")
            .bind(&id)
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(result, b"{\"ok\":1}\n");
        assert!(!root.join("jobs").join(&id).exists(), "作业目录已清理");

        let broken = Config {
            mpicxx: script("cc-broken", "echo 'syntax error' >&2; exit 1"),
            ..config
        };
        let id2 = format!("test2-{}", account.get());
        insert(id2.clone(), flow::BELL).await;
        for _ in 0..20 {
            if state(id2.clone()).await < 0 {
                break;
            }
            lead(&db, &broken, &me).await.unwrap();
        }
        assert_eq!(state(id2.clone()).await, -1);

        let mails: i64 = sqlx::query_scalar("SELECT count(*) FROM hermes.outbox WHERE account_id = $1")
            .bind(account.get() as i64)
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(mails, 4, "开始与结束各一封，两个作业");

        sqlx::query("DELETE FROM jquantum.worker WHERE name = $1")
            .bind(&me.name)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("DELETE FROM apollo.account WHERE id = $1")
            .bind(account.get() as i64)
            .execute(&db)
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }
}
