//! 一次性迁移：Go 版的 MySQL → Rust 版的 PostgreSQL。停机切换时运行一次，没有双写。
//!
//! 用法：
//!   JUS_CONFIG=jus.toml jus-etl --datetime-offset +08:00 --apollo mysql://… [--hephaestus mysql://…] [--jquantum mysql://… --jquantum-dir /path] [--commit]
//!
//! 目标库读 jus.toml 的 database_url，邮箱密钥读 [apollo.keys]（必须与 Go 版的 ML-KEM 密钥相同，
//! 否则旧信封解不开）。整个迁移在一个事务里：默认只演练并回滚，打印报告；确认报告后加 `--commit`。
//! 目标库必须是空的（已跑过迁移、没有账户）。
//!
//! MySQL 的 DATETIME 没有时区：Go 版按连接串的 loc 写入当地时间。线上 Apollo 的连接串是
//! loc=Asia/Shanghai，所以必须明确给出 `--datetime-offset +08:00`；这个参数没有默认值，
//! 因为猜错会让所有时间整体偏移几个小时（第一次黑盒对比就是这样发现的）。

mod apollo;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::mysql::MySqlPool;
use sqlx::postgres::PgPool;
use sqlx::{Connection, PgConnection, Row};
use time::{OffsetDateTime, PrimitiveDateTime, UtcOffset};

#[derive(Deserialize)]
struct Config {
    database_url: String,
    apollo: ApolloKeys,
}

#[derive(Deserialize)]
struct ApolloKeys {
    keys: ::apollo::Keys,
}

/// 迁移报告：计数与需要人看一眼的说明。
#[derive(Default)]
pub struct Report {
    counts: BTreeMap<&'static str, u64>,
    notes: Vec<String>,
}

impl Report {
    pub fn count(&mut self, what: &'static str) {
        self.count_by(what, 1);
    }

    pub fn count_by(&mut self, what: &'static str, n: u64) {
        *self.counts.entry(what).or_default() += n;
    }

    pub fn note(&mut self, note: String) {
        self.notes.push(note);
    }

    fn print(&self) {
        println!("── counts ──");
        for (k, v) in &self.counts {
            println!("{k:40} {v}");
        }
        println!("── notes ({}) ──", self.notes.len());
        for n in &self.notes {
            println!("- {n}");
        }
    }
}

/// Go 写入 DATETIME 时所用的时区偏移；由 `--datetime-offset` 设定一次。
static DATETIME_OFFSET: std::sync::OnceLock<UtcOffset> = std::sync::OnceLock::new();

/// MySQL 的无时区时间 → 绝对时刻。
pub fn utc(t: PrimitiveDateTime) -> OffsetDateTime {
    let offset = DATETIME_OFFSET.get().copied().unwrap_or(UtcOffset::UTC);
    t.assume_offset(offset).to_offset(UtcOffset::UTC)
}

fn parse_offset(raw: &str) -> anyhow::Result<UtcOffset> {
    let format = time::macros::format_description!("[offset_hour sign:mandatory]:[offset_minute]");
    UtcOffset::parse(raw, &format).with_context(|| format!("--datetime-offset {raw}: expected like +08:00 or +00:00"))
}

struct Args {
    apollo: String,
    hephaestus: Option<String>,
    jquantum: Option<String>,
    jquantum_dir: Option<PathBuf>,
    offset: Option<UtcOffset>,
    commit: bool,
}

fn args() -> anyhow::Result<Args> {
    let mut a = Args {
        apollo: String::new(),
        hephaestus: None,
        jquantum: None,
        jquantum_dir: None,
        offset: None,
        commit: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = || it.next().with_context(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--apollo" => a.apollo = value()?,
            "--hephaestus" => a.hephaestus = Some(value()?),
            "--jquantum" => a.jquantum = Some(value()?),
            "--jquantum-dir" => a.jquantum_dir = Some(value()?.into()),
            "--datetime-offset" => a.offset = Some(parse_offset(&value()?)?),
            "--commit" => a.commit = true,
            other => bail!("unknown argument {other}"),
        }
    }
    if a.apollo.is_empty() {
        bail!("--apollo mysql://… is required");
    }
    let Some(offset) = a.offset else {
        bail!("--datetime-offset is required: the time zone of Go's MySQL DSN (loc=Asia/Shanghai → +08:00)");
    };
    let _ = DATETIME_OFFSET.set(offset);
    Ok(a)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = args()?;
    let path = std::env::var("JUS_CONFIG").unwrap_or_else(|_| "jus.toml".into());
    let config: Config = toml::from_str(&std::fs::read_to_string(&path).with_context(|| format!("read {path}"))?)
        .with_context(|| format!("parse {path}"))?;
    let k = &config.apollo.keys;
    let vault = ::apollo::crypto::Vault::new(&k.email_public, &k.email_private, &k.email_index)?;

    let pg_pool = PgPool::connect(&config.database_url)
        .await
        .context("connect to PostgreSQL")?;
    sqlx::migrate!("../migrations")
        .run(&pg_pool)
        .await
        .context("run migrations")?;
    let mut pg = pg_pool.acquire().await?.detach();
    let existing: i64 = sqlx::query_scalar("SELECT count(*) FROM apollo.account")
        .fetch_one(&mut pg)
        .await?;
    if existing > 0 {
        bail!("the target database already has {existing} accounts; the migration runs once, into an empty database");
    }

    let mut report = Report::default();
    let mut tx = pg.begin().await?;
    let apollo_db = MySqlPool::connect(&args.apollo)
        .await
        .context("connect to the Apollo MySQL")?;
    let accounts = apollo::migrate(&apollo_db, &mut tx, &vault, &mut report).await?;

    if let Some(url) = &args.hephaestus {
        let db = MySqlPool::connect(url)
            .await
            .context("connect to the Hephaestus MySQL")?;
        hephaestus(&db, &mut tx, &accounts, &mut report).await?;
    }
    if let Some(url) = &args.jquantum {
        let db = MySqlPool::connect(url).await.context("connect to the JQuantum MySQL")?;
        jquantum(&db, &mut tx, args.jquantum_dir.as_deref(), &accounts, &mut report).await?;
    }

    report.print();
    if args.commit {
        tx.commit().await?;
        println!("committed");
    } else {
        tx.rollback().await?;
        println!("dry run: rolled back; re-run with --commit to keep the data");
    }
    Ok(())
}

// ───────────────────────────── Hephaestus ─────────────────────────────

/// Go 版的 owners 表换成 Apollo 账户：`apollo_subject` 就是账户 id 的十进制。
/// 记录、来源、批次保留原 id，快照原样搬运（指纹与 Go 版逐字节一致，重复导入仍能识别）。
async fn hephaestus(
    my: &MySqlPool,
    pg: &mut PgConnection,
    accounts: &HashSet<i64>,
    r: &mut Report,
) -> anyhow::Result<()> {
    let mut owners: HashMap<i64, i64> = HashMap::new();
    for row in sqlx::query("SELECT id, apollo_subject FROM owners")
        .fetch_all(my)
        .await?
    {
        let id: i64 = row.get("id");
        let subject: Option<String> = row.get("apollo_subject");
        match subject.as_deref().and_then(|s| s.parse::<i64>().ok()) {
            Some(account) if accounts.contains(&account) => {
                owners.insert(id, account);
            }
            _ => {
                r.note(format!(
                    "hephaestus owner {id} (subject {subject:?}) has no migrated Apollo account; its data is skipped"
                ));
                r.count("hephaestus.owners_skipped");
            }
        }
    }

    for row in sqlx::query("SELECT id, owner_id, label, deleted FROM sources ORDER BY id")
        .fetch_all(my)
        .await?
    {
        let Some(owner) = owners.get(&row.get::<i64, _>("owner_id")) else {
            continue;
        };
        sqlx::query("INSERT INTO hephaestus.source (id, owner_id, label, deleted) VALUES ($1, $2, $3, $4)")
            .bind(row.get::<i64, _>("id"))
            .bind(owner)
            .bind(row.get::<String, _>("label"))
            .bind(row.get::<bool, _>("deleted"))
            .execute(&mut *pg)
            .await?;
        r.count("hephaestus.sources");
    }

    let mut records = HashSet::new();
    let rows = sqlx::query(
        "SELECT id, owner_id, version, source_id, source_key, service_date, job_type, customer, detail, note,
                team_size, gross_cents, expense_cents, archived, snapshot
         FROM work_records ORDER BY id",
    )
    .fetch_all(my)
    .await?;
    for row in rows {
        let Some(owner) = owners.get(&row.get::<i64, _>("owner_id")) else {
            continue;
        };
        let id: i64 = row.get("id");
        sqlx::query(
            "INSERT INTO hephaestus.work_record (id, owner_id, version, source_id, source_key, service_date, job_type,
               customer, detail, note, team_size, gross_cents, expense_cents, archived, snapshot)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
        )
        .bind(id)
        .bind(owner)
        .bind(row.get::<i64, _>("version"))
        .bind(row.get::<Option<i64>, _>("source_id"))
        .bind(row.get::<Option<String>, _>("source_key"))
        .bind(row.get::<time::Date, _>("service_date"))
        .bind(row.get::<String, _>("job_type"))
        .bind(row.get::<String, _>("customer"))
        .bind(row.get::<String, _>("detail"))
        .bind(row.get::<String, _>("note"))
        .bind(row.get::<i32, _>("team_size"))
        .bind(row.get::<Option<i64>, _>("gross_cents"))
        .bind(row.get::<Option<i64>, _>("expense_cents"))
        .bind(row.get::<bool, _>("archived"))
        .bind(row.get::<Value, _>("snapshot"))
        .execute(&mut *pg)
        .await?;
        records.insert(id);
        r.count("hephaestus.records");
    }

    for row in sqlx::query("SELECT record_id, version, snapshot FROM record_revisions")
        .fetch_all(my)
        .await?
    {
        let record: i64 = row.get("record_id");
        if !records.contains(&record) {
            continue;
        }
        sqlx::query("INSERT INTO hephaestus.revision (record_id, version, snapshot) VALUES ($1, $2, $3)")
            .bind(record)
            .bind(row.get::<i64, _>("version"))
            .bind(row.get::<Value, _>("snapshot"))
            .execute(&mut *pg)
            .await?;
        r.count("hephaestus.revisions");
    }

    let rows = sqlx::query("SELECT id, owner_id, source_id, content_hash, snapshot FROM import_batches ORDER BY id")
        .fetch_all(my)
        .await?;
    for row in rows {
        let Some(owner) = owners.get(&row.get::<i64, _>("owner_id")) else {
            continue;
        };
        sqlx::query(
            "INSERT INTO hephaestus.import_batch (id, owner_id, source_id, content_hash, snapshot)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(row.get::<i64, _>("id"))
        .bind(owner)
        .bind(row.get::<i64, _>("source_id"))
        .bind(row.get::<String, _>("content_hash"))
        .bind(row.get::<Value, _>("snapshot"))
        .execute(&mut *pg)
        .await?;
        r.count("hephaestus.import_batches");
    }
    // 幂等键只防短时间内的重复提交，没有搬运的价值。

    sqlx::query(
        "SELECT setval(pg_get_serial_sequence('hephaestus.' || t, 'id'),
                       GREATEST(COALESCE(m, 0), 1))
         FROM (VALUES ('source', (SELECT max(id) FROM hephaestus.source)),
                      ('work_record', (SELECT max(id) FROM hephaestus.work_record)),
                      ('import_batch', (SELECT max(id) FROM hephaestus.import_batch))) AS s(t, m)",
    )
    .execute(&mut *pg)
    .await?;
    Ok(())
}

// ───────────────────────────── JQuantum ─────────────────────────────

/// Go 版只在 MySQL 里存状态，电路、参数与结果在磁盘上：`<dir>/<user>/<job>/{structure,params,result}.json`。
/// 没给目录或文件缺失时，作业仍然迁移（历史可见），只是没有结果。
async fn jquantum(
    my: &MySqlPool,
    pg: &mut PgConnection,
    dir: Option<&Path>,
    accounts: &HashSet<i64>,
    r: &mut Report,
) -> anyhow::Result<()> {
    let rows = sqlx::query("SELECT id, user_id, num_qubits, status, create_time FROM job WHERE deleted = 0")
        .fetch_all(my)
        .await?;
    for row in rows {
        let owner: i64 = row.get("user_id");
        let id: String = row.get("id");
        if !accounts.contains(&owner) {
            r.count("jquantum.jobs_without_owner");
            continue;
        }
        let files = dir.map(|d| d.join(owner.to_string()).join(&id));
        let read = |name: &str| files.as_ref().and_then(|f| std::fs::read(f.join(name)).ok());
        let structure = read("structure.json")
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .unwrap_or_else(|| {
                json!({ "num_qubits": row.get::<Option<i64>, _>("num_qubits").unwrap_or(0), "patterns": {}, "sequence": [] })
            });
        let params = read("params.json").unwrap_or_else(|| b"{}".to_vec());
        let result = read("result.json");
        let (state, error) = job_state(row.get("status"), result.is_some());
        sqlx::query(
            "INSERT INTO jquantum.job (id, owner_id, state, structure, params, result, error, created_at, finished_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, CASE WHEN $3 <> 0 THEN $8 END)",
        )
        .bind(&id)
        .bind(owner)
        .bind(state)
        .bind(structure)
        .bind(params)
        .bind(result)
        .bind(error)
        .bind(utc(row.get("create_time")))
        .execute(&mut *pg)
        .await?;
        r.count("jquantum.jobs");
        if error.is_some() && state == -2 {
            r.count("jquantum.jobs_marked_failed");
        }
    }
    Ok(())
}

/// Go 的状态 → 新状态。排队或运行中的作业在停机切换时不会再完成，标成失败让主人重新提交。
fn job_state(status: i64, has_result: bool) -> (i16, Option<&'static str>) {
    match status {
        2 if has_result => (2, None),
        2 => (-2, Some("the result file was not found during the migration")),
        0 | 1 => (
            -2,
            Some("interrupted by the migration to the new system; please submit again"),
        ),
        -1 => (-1, None),
        _ => (-2, Some("unknown state in the old system")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shanghai_local_times_become_utc() {
        let offset = parse_offset("+08:00").unwrap();
        let local = time::macros::datetime!(2026-09-20 07:44:21);
        assert_eq!(
            local.assume_offset(offset).to_offset(UtcOffset::UTC),
            time::macros::datetime!(2026-09-19 23:44:21 UTC)
        );
        assert_eq!(parse_offset("+00:00").unwrap(), UtcOffset::UTC);
        assert!(parse_offset("8").is_err() && parse_offset("Asia/Shanghai").is_err());
    }

    #[test]
    fn unfinished_jobs_become_failures() {
        assert_eq!(job_state(2, true), (2, None));
        assert_eq!(job_state(2, false).0, -2);
        assert_eq!(job_state(0, false).0, -2);
        assert_eq!(job_state(1, false).0, -2);
        assert_eq!(job_state(-1, false), (-1, None));
    }

    #[test]
    fn example_config_is_enough_for_the_etl() {
        let config: Config = toml::from_str(include_str!("../../jus.example.toml")).unwrap();
        assert!(!config.database_url.is_empty());
    }
}
