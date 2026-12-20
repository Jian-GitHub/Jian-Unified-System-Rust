//! 数据库：连接池与启动迁移。每个服务的二进制都用这里的两步：`connect` 然后 `migrate`。

use std::str::FromStr;
use std::time::Duration;

use sqlx::PgPool;
use sqlx::migrate::{MigrateError, Migrator};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

/// 连接池的设置。超时为 None 时沿用 PostgreSQL 服务器的默认（不限）。
#[derive(Clone, Debug)]
pub struct Config {
    pub url: String,
    /// 在 `pg_stat_activity` 里看到的名字，通常是服务名。
    pub application_name: String,
    pub max_connections: u32,
    /// 池满时等一条连接的上限；超过就报错，而不是让请求无限排队。
    pub acquire_timeout: Duration,
    /// 单条语句的上限（`statement_timeout`）。
    pub statement_timeout: Option<Duration>,
    /// 事务里空闲的上限（`idle_in_transaction_session_timeout`），防止忘记提交的事务一直持有锁。
    pub idle_in_transaction_timeout: Option<Duration>,
}

impl Config {
    pub fn new(url: impl Into<String>, application_name: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            application_name: application_name.into(),
            max_connections: 10,
            acquire_timeout: Duration::from_secs(5),
            statement_timeout: None,
            idle_in_transaction_timeout: None,
        }
    }
}

/// 建连接池。超时作为连接的启动参数传给服务器，对池里每条连接都生效，不需要额外的 `SET`。
pub async fn connect(c: &Config) -> sqlx::Result<PgPool> {
    let mut options = PgConnectOptions::from_str(&c.url)?.application_name(&c.application_name);
    let millis = |d: Duration| d.as_millis().to_string();
    if let Some(d) = c.statement_timeout {
        options = options.options([("statement_timeout", millis(d))]);
    }
    if let Some(d) = c.idle_in_transaction_timeout {
        options = options.options([("idle_in_transaction_session_timeout", millis(d))]);
    }
    PgPoolOptions::new()
        .max_connections(c.max_connections)
        .acquire_timeout(c.acquire_timeout)
        .connect_with(options)
        .await
}

/// 启动时的迁移。调用方传入 `sqlx::migrate!("../migrations")`。
///
/// 回滚安全：新版本加了迁移之后，`kubectl rollout undo` 回到的旧镜像不认识库里那条更新的迁移。
/// sqlx 默认对此报 VersionMissing，旧版本会崩溃重启，回滚就失效了。所以这里忽略「已应用但本二进制不认识」的迁移；
/// 本二进制认识但未应用的照常应用，已应用迁移的校验和不符照常报错。
/// 这依赖迁移只做扩展（见 README「迁移规则」，CI 检查）：新迁移不破坏旧代码读写的结构。
pub async fn migrate(db: &PgPool, mut migrator: Migrator) -> Result<(), MigrateError> {
    migrator.set_ignore_missing(true);
    migrator.run(db).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::Connection;
    use sqlx::postgres::PgConnection;

    /// 启动参数里的超时对池里的连接生效，名字也带上了。
    #[tokio::test]
    async fn pool_applies_session_settings() {
        let Ok(url) = std::env::var("JUS_TEST_DATABASE_URL") else {
            return;
        };
        let config = Config {
            statement_timeout: Some(Duration::from_secs(3)),
            idle_in_transaction_timeout: Some(Duration::from_secs(7)),
            ..Config::new(url, "hermes-test")
        };
        let db = connect(&config).await.unwrap();
        let row: (String, String, String) = sqlx::query_as(
            "SELECT current_setting('statement_timeout'), current_setting('idle_in_transaction_session_timeout'),
                    current_setting('application_name')",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(row, ("3s".into(), "7s".into(), "hermes-test".into()));
        let slow = sqlx::query("SELECT pg_sleep(5)").execute(&db).await;
        assert!(slow.is_err(), "超过 statement_timeout 的语句被取消");
    }

    /// 回滚演练：旧二进制面对多了一条「未来」迁移的库，照常启动；校验和被改则拒绝启动。
    /// 在独立的临时库里跑，不污染其他测试共用的库。需要 `JUS_TEST_DATABASE_URL`；没有就跳过。
    #[tokio::test]
    async fn startup_migration_survives_rollback() {
        let Ok(url) = std::env::var("JUS_TEST_DATABASE_URL") else {
            return;
        };
        let admin = PgPool::connect(&url).await.unwrap();
        let reset = "DROP DATABASE IF EXISTS jus_rollback_test WITH (FORCE)";
        sqlx::query(reset).execute(&admin).await.unwrap();
        sqlx::query("CREATE DATABASE jus_rollback_test")
            .execute(&admin)
            .await
            .unwrap();
        let options = PgConnectOptions::from_str(&url).unwrap().database("jus_rollback_test");
        let db = PgPool::connect_with(options.clone()).await.unwrap();

        // 库停在第一条迁移，另有一条本二进制不认识的未来迁移（新版本写入后又回滚）。
        let embedded = sqlx::migrate!("../migrations");
        let versions: Vec<i64> = embedded.iter().map(|m| m.version).collect();
        embedded.run_to(versions[0], &db).await.unwrap();
        sqlx::query(
            "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) \
             VALUES (99991231000001, 'future', true, '\\x00', 0)",
        )
        .execute(&db)
        .await
        .unwrap();

        // sqlx 默认行为正是要修的问题。它报错时不释放会话级迁移锁，所以用一条单独的连接，用完关掉。
        let mut conn = PgConnection::connect_with(&options).await.unwrap();
        let plain = sqlx::migrate!("../migrations").run(&mut conn).await;
        conn.close().await.unwrap();
        assert!(
            matches!(plain, Err(MigrateError::VersionMissing(99991231000001))),
            "{plain:?}"
        );
        // 启动路径：忽略未来迁移，补上较旧的未应用迁移；重复启动也无事。
        migrate(&db, sqlx::migrate!("../migrations")).await.unwrap();
        migrate(&db, sqlx::migrate!("../migrations")).await.unwrap();
        let applied: Vec<i64> = sqlx::query_scalar("SELECT version FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&db)
            .await
            .unwrap();
        assert_eq!(applied, [versions, vec![99991231000001]].concat());

        // 已应用迁移被改过（校验和不符）仍然拒绝启动。
        sqlx::query("UPDATE _sqlx_migrations SET checksum = '\\x00' WHERE version = $1")
            .bind(applied[0])
            .execute(&db)
            .await
            .unwrap();
        let tampered = migrate(&db, sqlx::migrate!("../migrations")).await;
        assert!(
            matches!(tampered, Err(MigrateError::VersionMismatch(v)) if v == applied[0]),
            "{tampered:?}"
        );

        db.close().await;
        sqlx::query(reset).execute(&admin).await.unwrap();
    }
}
