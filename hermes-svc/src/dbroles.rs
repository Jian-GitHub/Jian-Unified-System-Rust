//! 数据库角色即代码：通信地图（`crate::map`）里每个服务的数据库身份（[`Db`]）生成 `db-roles.sql`，
//! 是 `hermes render` 的生成物之一（确定性输出，头一行带地图指纹）。
//!
//! 每个服务三个角色，名字由地图里的运行时角色名 `<r>` 推出（`--db-role-prefix` 给所有角色加前缀，
//! 只给测试与几个环境共用一个集群时用；角色是整个集群共有的）：
//! - `<r>_owner`：NOLOGIN，拥有本服务的 schema 与其中全部对象，只用于迁移；
//! - `<r>_migrator`：登录角色，`<r>_owner` 的成员（INHERIT FALSE、SET TRUE），登录时即 `SET ROLE <r>_owner`
//!   （`ALTER ROLE … SET role`）。initContainer 的 `--migrate-only` 换成它的 DSN 就行，代码不用改；
//!   新迁移建的对象都归属主，默认权限（`ALTER DEFAULT PRIVILEGES FOR ROLE <r>_owner`）自动授给运行时角色；
//! - `<r>`：运行时登录角色，只有本 schema 的 DML（表的增删改查、序列取值），迁移记录表只读
//!   （`hermes::db::pending` 判断就绪要读它）。连接数上限、statement_timeout、事务内空闲上限都按角色设。
//!
//! 跨 schema 的访问（逐条查过各服务的 SQL，测试用的除外）：运行时一条都没有。外键在 PostgreSQL 里以表的属主
//! 身份执行（ri_triggers：查被引用表用被引用表属主的身份，级联动作用引用表属主的身份），所以别的服务插入
//! 引用 `apollo.account` 的行不需要读它，Apollo 的运行时角色删账户也能级联删掉别的 schema 里的行。
//! 只有属主为将来的迁移保留新外键要的 `REFERENCES (id) ON apollo.account`（[`Db::references`]）。
//!
//! 共用角色 `jus`（拆分前唯一的角色）原样保留，作回滚路径：它成为每个属主的成员（INHERIT），读写、迁移全部
//! schema 的能力不变；它（回滚后的 jus-server）将来建的对象由默认权限同样授给运行时角色。
//! 不生成 DROP，也不碰口令：登录角色建成 `PASSWORD NULL`（不能登录），口令由运维另行设置。

use std::fmt::Write as _;

use serde::Serialize;

use crate::map::{Identity, MAP};

/// 拆分前的共用角色：回滚路径，只加不减。
pub const LEGACY_ROLE: &str = "jus";
/// 事务里空闲的上限：忘记提交的事务不能一直持有锁。没有哪条路径在事务里等外部调用（导入先读表格再开事务）。
pub const IDLE_IN_TRANSACTION_S: u32 = 30;
/// 迁移角色的连接数上限：`--migrate-only` 只用一条连接，滚动时最多两三个 initContainer 同时跑（迁移锁让它们排队）。
pub const MIGRATOR_CONNECTIONS: u32 = 3;

/// 一个服务的数据库身份。
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Db {
    /// 本服务拥有、只由它迁移的 schema（`hermes::db::SCHEMAS` 之一）。
    pub schema: &'static str,
    /// 运行时登录角色名；属主 `<role>_owner`、迁移角色 `<role>_migrator` 由它推出。
    pub role: &'static str,
    /// 连接池大小（服务配置的 `max_connections`）。角色的连接数上限是它的两倍：滚动更新时新旧 Pod 并存。
    pub pool: u32,
    /// 运行时角色的 statement_timeout，秒。
    pub statement_timeout_s: u32,
    /// 属主对别的 schema 的 `REFERENCES`：(表, 列)。将来的迁移加指向它的外键时要；运行时角色不需要（见文件头）。
    pub references: &'static [(&'static str, &'static str)],
}

/// 一个服务的三个角色名。
struct Names {
    runtime: String,
    owner: String,
    migrator: String,
}

fn names(prefix: &str, db: &Db) -> Names {
    let runtime = format!("{prefix}{}", db.role);
    Names {
        owner: format!("{runtime}_owner"),
        migrator: format!("{runtime}_migrator"),
        runtime,
    }
}

/// 地图里有数据库身份的服务，按地图顺序（也是迁移的依赖顺序：Apollo 在前）。
pub fn services() -> impl Iterator<Item = (&'static Identity, Db)> {
    MAP.iter().filter_map(|i| Some((i, i.db?)))
}

/// 名字会直接拼进 SQL：只许小写字母、数字、下划线，字母或下划线开头，PostgreSQL 的 63 字节以内。
fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// `db-roles.sql`。前缀不是合法的标识符开头时报错。
pub fn render(prefix: &str, header: &str) -> Result<String, String> {
    if !prefix.is_empty() && !identifier(prefix) {
        return Err(format!(
            "--db-role-prefix {prefix:?}: lowercase letters, digits and _ only"
        ));
    }
    let legacy = format!("{prefix}{LEGACY_ROLE}");
    let all: Vec<(&Identity, Db, Names)> = services().map(|(i, db)| (i, db, names(prefix, &db))).collect();
    let mut sql = format!(
        "-- {header}\n\
         -- 数据库角色：每个服务一个属主（NOLOGIN，拥有 schema，只用于迁移）、一个迁移用登录角色（登录即 SET ROLE 属主）、\n\
         -- 一个运行时登录角色（只有本 schema 的 DML）。由 `hermes render` 从 hermes-svc/src/map.rs 生成，不要手改。\n\
         --\n\
         -- 以超级用户在业务库里执行，可以重复执行（幂等，一个事务）：\n\
         --   psql -v ON_ERROR_STOP=1 -U postgres -d jus -f db-roles.sql\n\
         -- 前提：库已按现在的方式迁移好（以 {legacy} 身份）。从零建库也是先这样迁移，再执行本文件。\n\
         -- 回滚后的 jus-server 以 {legacy} 身份建了新对象时，再执行一次本文件，属主归位。\n\
         --\n\
         -- 本文件收回 PUBLIC 对本库的 CONNECT、TEMPORARY：执行之前看还有谁在连（不在下面角色里的要先单独授予）：\n\
         --   SELECT DISTINCT usename, application_name FROM pg_stat_activity WHERE datname = current_database();\n\
         --\n\
         -- 口令不在这里：登录角色建成 PASSWORD NULL（不能登录），之后逐个设置（psql 里，口令不进历史与日志）：\n"
    );
    for (_, _, n) in &all {
        let _ = writeln!(sql, "--   \\password {}\n--   \\password {}", n.runtime, n.migrator);
    }
    let _ = write!(
        sql,
        "--\n\
         -- 上线：执行本文件 → 一次只切一个服务：initContainer（--migrate-only）用 <r>_migrator、主容器用 <r>\n\
         --   （配置里的 database_url 去掉用户名与口令，每个容器用环境变量 PGUSER、PGPASSWORD 给，口令各放一个 Secret）\n\
         --   → 就绪、日志里没有 permission denied、业务检查通过 → 下一个服务。顺序随意（各自只碰自己的 schema）。\n\
         -- 回滚：把那个服务的 DSN 改回 {legacy}（本文件不删除、不削弱它）。迁移角色最多 {MIGRATOR_CONNECTIONS} 条连接，不设超时。\n\
         -- 身份与上限：\n"
    );
    for (i, db, n) in &all {
        let _ = writeln!(
            sql,
            "--   {:<15} schema {:<11} {} / {} / {}  池 {}，运行时角色最多 {} 条连接，statement_timeout {}s",
            i.id,
            db.schema,
            n.runtime,
            n.migrator,
            n.owner,
            db.pool,
            db.pool * 2,
            db.statement_timeout_s
        );
    }
    // 改属主要对每张表取 ACCESS EXCLUSIVE 锁、持到提交：等不到锁就整体放弃（什么都没改），别让线上请求排在它后面。
    sql.push_str(
        "\nBEGIN;\n-- 拿不到表锁（有长事务）就放弃整个文件，稍后重跑；不让线上请求排在它后面。\nSET LOCAL lock_timeout = '5s';\n",
    );
    for (i, db, n) in &all {
        service(&mut sql, i, db, n, &legacy);
    }

    sql.push_str("\n-- ── 属主的跨 schema 权限：只为将来的迁移加外键（运行时角色没有任何跨 schema 的权限）。\n");
    for (i, db, n) in &all {
        for (table, column) in db.references {
            let schema = table.split('.').next().unwrap_or(table);
            let _ = writeln!(
                sql,
                "-- {}：外键指向 {table} ({column})\n\
                 GRANT USAGE ON SCHEMA {schema} TO {owner};\n\
                 GRANT REFERENCES ({column}) ON {table} TO {owner};",
                i.id,
                owner = n.owner
            );
        }
    }

    let runtime_and_migrators: Vec<&str> = all
        .iter()
        .flat_map(|(_, _, n)| [n.runtime.as_str(), n.migrator.as_str()])
        .collect();
    let owners: Vec<&str> = all.iter().map(|(_, _, n)| n.owner.as_str()).collect();
    let _ = write!(
        sql,
        "\n-- ── 库级：只有列出的角色能连（不再靠 PUBLIC）。临时表给 {legacy}（拆分前它就有，回滚路径不变）和各属主：\n\
         -- 迁移以属主身份执行（迁移角色登录即 SET role 属主），回填数据常用临时表与 pg_temp 函数；运行时角色仍然没有。\n\
         -- public schema 不许任何人建对象（PostgreSQL 15 起的默认，这里再确认一次）。\n\
         DO $$\n\
         BEGIN\n  \
           EXECUTE format('GRANT CONNECT ON DATABASE %I TO {}', current_database());\n  \
           EXECUTE format('GRANT TEMPORARY ON DATABASE %I TO {}', current_database());\n  \
           IF EXISTS (SELECT FROM pg_roles WHERE rolname = '{legacy}') THEN\n    \
             EXECUTE format('GRANT CONNECT, TEMPORARY ON DATABASE %I TO {legacy}', current_database());\n  \
           END IF;\n  \
           EXECUTE format('REVOKE CONNECT, TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());\n\
         END $$;\n\
         REVOKE CREATE ON SCHEMA public FROM PUBLIC;\n\
         \nCOMMIT;\n",
        runtime_and_migrators.join(", "),
        owners.join(", ")
    );
    Ok(sql)
}

/// 一个服务的角色、属主、运行时权限与回滚路径。
fn service(sql: &mut String, i: &Identity, db: &Db, n: &Names, legacy: &str) {
    let (s, r, o, m) = (db.schema, &n.runtime, &n.owner, &n.migrator);
    let attrs = "NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS";
    let dml = "SELECT, INSERT, UPDATE, DELETE";
    let _ = write!(
        sql,
        "\n-- ── {id}：{role}\n\
         DO $$\n\
         BEGIN\n  \
           IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{o}') THEN CREATE ROLE {o} NOLOGIN; END IF;\n  \
           IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{m}') THEN CREATE ROLE {m} LOGIN PASSWORD NULL; END IF;\n  \
           IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{r}') THEN CREATE ROLE {r} LOGIN PASSWORD NULL; END IF;\n\
         END $$;\n\
         ALTER ROLE {o} NOLOGIN {attrs};\n\
         ALTER ROLE {m} LOGIN {attrs} NOINHERIT CONNECTION LIMIT {ml};\n\
         ALTER ROLE {r} LOGIN {attrs} NOINHERIT CONNECTION LIMIT {rl};\n\
         -- 迁移角色只能经 SET ROLE 用属主的权限，登录时自动切换：建的对象归属主。\n\
         GRANT {o} TO {m} WITH INHERIT FALSE, SET TRUE;\n\
         ALTER ROLE {m} SET role = '{o}';\n\
         ALTER ROLE {m} SET search_path = {s};\n\
         ALTER ROLE {r} SET search_path = {s};\n\
         ALTER ROLE {r} SET statement_timeout = '{st}s';\n\
         ALTER ROLE {r} SET idle_in_transaction_session_timeout = '{idle}s';\n\
         -- 属主拥有 schema 与其中的表、视图、独立的序列（表的 identity/serial 序列随表转移，不能单独改）。\n\
         CREATE SCHEMA IF NOT EXISTS {s} AUTHORIZATION {o};\n\
         ALTER SCHEMA {s} OWNER TO {o};\n\
         DO $$\n\
         DECLARE obj record;\n\
         BEGIN\n  \
           FOR obj IN\n    \
             SELECT c.oid::regclass AS name,\n           \
                    CASE c.relkind WHEN 'S' THEN 'SEQUENCE' WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW'\n                           \
                                   WHEN 'f' THEN 'FOREIGN TABLE' ELSE 'TABLE' END AS kind\n      \
             FROM pg_class c\n     \
             WHERE c.relnamespace = '{s}'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')\n       \
               AND c.relowner <> '{o}'::regrole\n       \
               AND NOT EXISTS (SELECT FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid\n                                                  \
                                AND d.deptype IN ('a', 'i'))\n     \
             ORDER BY c.oid\n  \
           LOOP\n    \
             EXECUTE format('ALTER %s %s OWNER TO %I', obj.kind, obj.name, '{o}');\n  \
           END LOOP;\n\
         END $$;\n\
         REVOKE ALL ON SCHEMA {s} FROM PUBLIC;\n\
         -- 运行时：本 schema 的 DML，迁移记录只读；以后的迁移建的表与序列由默认权限自动授予。\n\
         GRANT USAGE ON SCHEMA {s} TO {r};\n\
         GRANT {dml} ON ALL TABLES IN SCHEMA {s} TO {r};\n\
         GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA {s} TO {r};\n\
         ALTER DEFAULT PRIVILEGES FOR ROLE {o} IN SCHEMA {s} GRANT {dml} ON TABLES TO {r};\n\
         ALTER DEFAULT PRIVILEGES FOR ROLE {o} IN SCHEMA {s} GRANT USAGE, SELECT ON SEQUENCES TO {r};\n\
         DO $$\n\
         BEGIN\n  \
           IF to_regclass('{s}._sqlx_migrations') IS NOT NULL THEN\n    \
             REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON {s}._sqlx_migrations FROM {r};\n  \
           END IF;\n\
         END $$;\n\
         -- 回滚路径：{legacy} 是属主的成员，能力不变；它建的新对象同样授给运行时角色。\n\
         DO $$\n\
         BEGIN\n  \
           IF EXISTS (SELECT FROM pg_roles WHERE rolname = '{legacy}') THEN\n    \
             GRANT {o} TO {legacy} WITH INHERIT TRUE, SET TRUE;\n    \
             ALTER DEFAULT PRIVILEGES FOR ROLE {legacy} IN SCHEMA {s} GRANT {dml} ON TABLES TO {r};\n    \
             ALTER DEFAULT PRIVILEGES FOR ROLE {legacy} IN SCHEMA {s} GRANT USAGE, SELECT ON SEQUENCES TO {r};\n  \
           END IF;\n\
         END $$;\n",
        id = i.id,
        role = i.role,
        ml = MIGRATOR_CONNECTIONS,
        rl = db.pool * 2,
        st = db.statement_timeout_s,
        idle = IDLE_IN_TRANSACTION_S,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sql(prefix: &str) -> String {
        render(prefix, "h").unwrap()
    }

    #[test]
    fn every_service_gets_three_roles_and_nothing_secret() {
        let text = sql("");
        assert!(text.starts_with("-- h\n"));
        assert_eq!(text, sql(""), "确定性");
        let ids: Vec<_> = services().map(|(i, _)| i.id).collect();
        assert_eq!(ids, ["apollo", "hephaestus", "jquantum-api", "argus", "hermes-manager"]);
        for (_, db) in services() {
            assert!(hermes::db::SCHEMAS.contains(&db.schema), "{}", db.schema);
            assert!(identifier(db.role) && identifier(&format!("{}_migrator", db.role)));
            let r = db.role;
            for needle in [
                format!("CREATE ROLE {r}_owner NOLOGIN;"),
                format!("CREATE ROLE {r} LOGIN PASSWORD NULL;"),
                format!(
                    "ALTER ROLE {r} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT CONNECTION LIMIT {};",
                    db.pool * 2
                ),
                format!("ALTER ROLE {r}_migrator SET role = '{r}_owner';"),
                format!(
                    "ALTER DEFAULT PRIVILEGES FOR ROLE {r}_owner IN SCHEMA {} GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {r};",
                    db.schema
                ),
                format!("GRANT {r}_owner TO jus WITH INHERIT TRUE, SET TRUE;"),
            ] {
                assert!(text.contains(&needle), "{needle}");
            }
        }
        // 口令只出现在注释里的 \password 提示；没有 DROP，也不削弱 jus。
        for line in text.lines().filter(|l| !l.starts_with("--")) {
            let upper = line.to_ascii_uppercase();
            assert!(!upper.contains("PASSWORD") || line.contains("PASSWORD NULL"), "{line}");
            assert!(!upper.contains("DROP "), "{line}");
            assert!(!(upper.contains("REVOKE") && line.contains(" jus")), "{line}");
        }
        assert!(text.contains("REVOKE CONNECT, TEMPORARY ON DATABASE %I FROM PUBLIC"));
        assert!(text.contains("REVOKE CREATE ON SCHEMA public FROM PUBLIC;"));
        assert_eq!(text.matches("\nBEGIN;\n").count(), 1);
        assert!(text.ends_with("COMMIT;\n"));
    }

    /// 运行时角色的每条授权都落在自己的 schema 里；跨 schema 的只有属主的 REFERENCES 与看得见名字的 USAGE。
    #[test]
    fn runtime_roles_stay_in_their_schema() {
        let text = sql("");
        let runtimes: Vec<Db> = services().map(|(_, db)| db).collect();
        for line in text
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("GRANT ") || l.starts_with("ALTER DEFAULT"))
        {
            let Some((what, grantee)) = line.trim_end_matches(';').rsplit_once(" TO ") else {
                continue;
            };
            let grantee = grantee.split_whitespace().next().unwrap();
            if let Some(db) = runtimes.iter().find(|db| db.role == grantee) {
                let own =
                    what.contains(&format!("SCHEMA {}", db.schema)) || what.contains(&format!("ON {}.", db.schema));
                assert!(own, "{line}");
            } else if grantee.ends_with("_owner") && what.starts_with("GRANT USAGE ON SCHEMA") {
                let schema = what.rsplit(' ').next().unwrap();
                let owner_of = runtimes.iter().find(|db| format!("{}_owner", db.role) == grantee);
                let references = owner_of
                    .unwrap()
                    .references
                    .iter()
                    .any(|(t, _)| t.starts_with(&format!("{schema}.")));
                assert!(references, "{line}");
            }
        }
        // Hephaestus、JQuantum、Hermes 的表有外键指向 apollo.account；Apollo 与 Argus 不引用别人。
        for (i, db) in services() {
            let refs: Vec<_> = db.references.iter().map(|(t, c)| format!("{t}.{c}")).collect();
            let want: &[&str] = if matches!(i.id, "apollo" | "argus") {
                &[]
            } else {
                &["apollo.account.id"]
            };
            assert_eq!(refs, want, "{}", i.id);
        }
    }

    #[test]
    fn prefix_renames_every_role() {
        let text = sql("w9t_");
        assert!(text.contains("CREATE ROLE w9t_apollo_owner NOLOGIN;"));
        assert!(text.contains("GRANT w9t_hermes_owner TO w9t_jus WITH INHERIT TRUE, SET TRUE;"));
        assert!(text.contains("GRANT REFERENCES (id) ON apollo.account TO w9t_jquantum_owner;"));
        assert!(!text.contains(" apollo_owner"), "没有漏掉前缀的角色");
        for bad in ["W9T_", "9a_", "a-b", "x; DROP"] {
            assert!(render(bad, "h").is_err(), "{bad}");
        }
    }

    /// 真实的 PostgreSQL（需要 JUS_TEST_DATABASE_URL，且是超级用户：要建角色）：按现在的方式（共用角色）迁移好的库，
    /// 执行生成的 SQL 两次，然后逐个服务验证：运行时角色能做本服务的事、碰不到别人的表、不能改迁移记录、不能建对象；
    /// 迁移角色以属主身份迁移（含一条新迁移，默认权限把新表授给运行时角色）；Apollo 删账户级联到别的 schema；
    /// 共用角色照旧能读写与迁移全部 schema（回滚路径）。角色是集群共有的：带前缀，测完删除。
    #[tokio::test]
    async fn roles_on_real_postgres() {
        let Ok(url) = std::env::var("JUS_TEST_DATABASE_URL") else {
            return;
        };
        if let Err(e) = real::run(&url).await {
            panic!("{e}");
        }
    }

    mod real {
        use std::str::FromStr;

        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use sqlx::{AssertSqlSafe, Executor, PgPool};

        use super::super::{names, render, services};

        const PREFIX: &str = "dbroles_t_";
        const DB: &str = "jus_dbroles_test";
        const PASSWORD: &str = "dbroles-test-only";

        type R<T> = Result<T, String>;

        fn err(context: &str) -> impl Fn(sqlx::Error) -> String + '_ {
            move |e| format!("{context}: {e}")
        }

        async fn exec(db: &PgPool, sql: &str) -> R<()> {
            db.execute(sqlx::raw_sql(AssertSqlSafe(sql.to_owned())))
                .await
                .map(drop)
                .map_err(err(sql))
        }

        /// 期望权限不足（SQLSTATE 42501）。
        async fn denied(db: &PgPool, sql: &str) -> R<()> {
            match db.execute(sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))).await {
                Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42501") => Ok(()),
                other => Err(format!("{sql}: expected permission denied, got {other:?}")),
            }
        }

        async fn login(base: &PgConnectOptions, role: &str) -> R<PgPool> {
            let options = base.clone().username(role).password(PASSWORD);
            PgPoolOptions::new()
                .max_connections(2)
                .connect_with(options)
                .await
                .map_err(err(role))
        }

        async fn cleanup(admin: &PgPool) -> R<()> {
            exec(admin, &format!("DROP DATABASE IF EXISTS {DB} WITH (FORCE)")).await?;
            let mut roles = vec![format!("{PREFIX}jus")];
            for (_, db) in services() {
                let n = names(PREFIX, &db);
                roles.extend([n.migrator, n.runtime, n.owner]);
            }
            for r in roles.iter().rev() {
                exec(admin, &format!("DROP ROLE IF EXISTS {r}")).await?;
            }
            Ok(())
        }

        pub async fn run(url: &str) -> R<()> {
            let admin = PgPool::connect(url).await.map_err(err("connect"))?;
            let superuser: bool = sqlx::query_scalar("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
                .fetch_one(&admin)
                .await
                .map_err(err("rolsuper"))?;
            if !superuser {
                eprintln!("roles_on_real_postgres skipped: JUS_TEST_DATABASE_URL is not a superuser");
                return Ok(());
            }
            cleanup(&admin).await?;
            let result = scenario(&admin, url).await;
            cleanup(&admin).await?;
            result
        }

        async fn scenario(admin: &PgPool, url: &str) -> R<()> {
            let base = PgConnectOptions::from_str(url).map_err(err("url"))?.database(DB);
            // 生产库的样子：共用角色 jus 拥有这个库，库内一切由它建（含 public._sqlx_migrations），数据由它写入。
            let jus = format!("{PREFIX}jus");
            exec(admin, &format!("CREATE ROLE {jus} LOGIN PASSWORD '{PASSWORD}'")).await?;
            exec(admin, &format!("CREATE DATABASE {DB} OWNER {jus}")).await?;
            let legacy = login(&base, &jus).await?;
            hermes::db::migrate_all(&legacy)
                .await
                .map_err(|e| format!("migrate as jus: {e}"))?;
            let account: i64 = sqlx::query_scalar("SELECT nextval('apollo.account_id')")
                .fetch_one(&legacy)
                .await
                .map_err(err("account id"))?;
            exec(
                &legacy,
                &format!("INSERT INTO apollo.account (id, language) VALUES ({account}, 'en')"),
            )
            .await?;

            let roles = render(PREFIX, "test")?;
            let target = PgPool::connect_with(base.clone())
                .await
                .map_err(err("connect test db"))?;
            exec(&target, &roles).await?;
            exec(&target, &roles)
                .await
                .map_err(|e| format!("second run (idempotent): {e}"))?;
            for (_, db) in services() {
                let n = names(PREFIX, &db);
                for role in [&n.runtime, &n.migrator] {
                    exec(&target, &format!("ALTER ROLE {role} PASSWORD '{PASSWORD}'")).await?;
                }
            }
            // 没有列出的角色连不上了（PUBLIC 的 CONNECT 已收回）。
            exec(
                admin,
                &format!("CREATE ROLE {PREFIX}stranger LOGIN PASSWORD '{PASSWORD}'"),
            )
            .await?;
            let stranger = login(&base, &format!("{PREFIX}stranger")).await;
            exec(admin, &format!("DROP ROLE {PREFIX}stranger")).await?;
            if stranger.is_ok() {
                return Err("a role outside the map can still connect".into());
            }

            let mut pools = Vec::new();
            for (i, db) in services() {
                let n = names(PREFIX, &db);
                let pool = login(&base, &n.runtime).await?;
                let settings: (i32, i32, String) = sqlx::query_as(
                    "SELECT extract(epoch FROM current_setting('statement_timeout')::interval)::int,
                            extract(epoch FROM current_setting('idle_in_transaction_session_timeout')::interval)::int,
                            current_setting('search_path')",
                )
                .fetch_one(&pool)
                .await
                .map_err(err("settings"))?;
                let want = (db.statement_timeout_s as i32, 30, db.schema.to_owned());
                if settings != want {
                    return Err(format!("{}: settings {settings:?}, want {want:?}", i.id));
                }
                // 就绪判断与独立管理端启动时的迁移（已是最新：不发 DDL）。
                let pending = hermes::db::pending(&pool, db.schema)
                    .await
                    .map_err(|e| format!("{}: {e}", i.id))?;
                if !pending.is_empty() {
                    return Err(format!("{}: pending {pending:?}", i.id));
                }
                hermes::db::migrate_schema(&pool, db.schema)
                    .await
                    .map_err(|e| format!("{}: migrate_schema as runtime role: {e}", i.id))?;
                // 不能改迁移记录、不能建对象、不能建临时表。
                denied(&pool, &format!("DELETE FROM {}._sqlx_migrations", db.schema)).await?;
                denied(&pool, &format!("CREATE TABLE {}.intruder (x int)", db.schema)).await?;
                denied(&pool, "CREATE TABLE public.intruder (x int)").await?;
                denied(&pool, "CREATE TEMP TABLE intruder (x int)").await?;
                pools.push((i.id, db, pool));
            }

            // 各服务的事（真实的代码路径或照抄的语句），都在自己的 schema 里。
            for (id, _, pool) in &pools {
                let mut tx = pool.begin().await.map_err(err("begin"))?;
                match *id {
                    "apollo" => {
                        let other: i64 = sqlx::query_scalar("SELECT nextval('apollo.account_id')")
                            .fetch_one(&mut *tx)
                            .await
                            .map_err(err("apollo nextval"))?;
                        sqlx::query("INSERT INTO apollo.account (id, language) VALUES ($1, 'en')")
                            .bind(other)
                            .execute(&mut *tx)
                            .await
                            .map_err(err("apollo register"))?;
                        sqlx::query("UPDATE apollo.account SET language = 'zh' WHERE id = $1")
                            .bind(other)
                            .execute(&mut *tx)
                            .await
                            .map_err(err("apollo update"))?;
                        hermes::outbox::Outbox::new("apollo")
                            .enqueue(&mut tx, "events.apollo.test.v1", 1, &serde_json::json!({}))
                            .await
                            .map_err(err("apollo outbox"))?;
                    }
                    "hephaestus" => {
                        let source: i64 = sqlx::query_scalar(
                            "INSERT INTO hephaestus.source (owner_id, label) VALUES ($1, 'test') RETURNING id",
                        )
                        .bind(account)
                        .fetch_one(&mut *tx)
                        .await
                        .map_err(err("hephaestus source"))?;
                        sqlx::query("SELECT pg_advisory_xact_lock(7, ($1 % 2147483647)::int)")
                            .bind(account)
                            .execute(&mut *tx)
                            .await
                            .map_err(err("hephaestus lock"))?;
                        sqlx::query(
                            "INSERT INTO hephaestus.work_record (owner_id, version, source_id, source_key, service_date,
                               job_type, customer, detail, note, team_size, snapshot)
                             VALUES ($1, 1, $2, 'k', '2026-12-20', 'install', 'c', 'd', '', 1, '{}')",
                        )
                        .bind(account)
                        .bind(source)
                        .execute(&mut *tx)
                        .await
                        .map_err(err("hephaestus record"))?;
                    }
                    "jquantum-api" => {
                        sqlx::query(
                            "INSERT INTO jquantum.job (id, owner_id, structure, params) VALUES ('w9-job', $1, '{}', '\\x00')",
                        )
                        .bind(account)
                        .execute(&mut *tx)
                        .await
                        .map_err(err("jquantum job"))?;
                        sqlx::query("DELETE FROM jquantum.revocation_snapshot")
                            .execute(&mut *tx)
                            .await
                            .map_err(err("jquantum snapshot"))?;
                        hermes::outbox::Outbox::new("jquantum")
                            .enqueue(&mut tx, "events.jquantum.test.v1", 1, &serde_json::json!({}))
                            .await
                            .map_err(err("jquantum outbox"))?;
                    }
                    "argus" => {
                        sqlx::query(
                            "INSERT INTO argus.server (owner_id, name, key_hash) VALUES (1, 'dbroles', '\\x00')",
                        )
                        .execute(&mut *tx)
                        .await
                        .map_err(err("argus server"))?;
                        hermes::outbox::Outbox::new("argus")
                            .enqueue(&mut tx, "events.argus.test.v1", 1, &serde_json::json!({}))
                            .await
                            .map_err(err("argus outbox"))?;
                    }
                    _ => {
                        let id = jus_kernel::AccountId::new(account as u64).ok_or("account id")?;
                        hermes::mail::enqueue(&mut tx, id, "dbroles", &["test"])
                            .await
                            .map_err(err("hermes enqueue"))?;
                    }
                }
                tx.commit().await.map_err(err("commit"))?;
                if *id == "hermes-manager" {
                    let claimed = hermes::mail::claim(pool).await.map_err(err("hermes claim"))?;
                    if claimed.is_none() {
                        return Err("hermes: nothing claimed".into());
                    }
                    hermes::mail::backlog(pool).await.map_err(err("hermes backlog"))?;
                }
                // 碰不到别的服务的表。
                for (other, other_db, _) in &pools {
                    if other != id {
                        let table = if other_db.schema == "hermes" {
                            "outbox"
                        } else {
                            "event_outbox"
                        };
                        denied(pool, &format!("SELECT 1 FROM {}.{table} LIMIT 1", other_db.schema)).await?;
                    }
                }
            }

            // 迁移角色：以属主身份重做 hermes 的最后一条迁移（完整路径，含镜像的跳过），再加一条新迁移：
            // 新表归属主，默认权限把它授给运行时角色。
            let (_, hermes_db, hermes_pool) = pools
                .iter()
                .find(|(id, _, _)| *id == "hermes-manager")
                .ok_or("hermes")?;
            let n = names(PREFIX, hermes_db);
            let migrator = login(&base, &n.migrator).await?;
            let who: (String, String) = sqlx::query_as("SELECT session_user::text, current_user::text")
                .fetch_one(&migrator)
                .await
                .map_err(err("whoami"))?;
            if who != (n.migrator.clone(), n.owner.clone()) {
                return Err(format!("migrator runs as {who:?}"));
            }
            exec(
                &target,
                "DROP INDEX hermes.outbox_request;
                 ALTER TABLE hermes.outbox DROP COLUMN request_id, DROP COLUMN kind, DROP COLUMN handed_at;
                 DELETE FROM hermes._sqlx_migrations WHERE version = 20261220000004",
            )
            .await?;
            hermes::db::migrate_schema(&migrator, "hermes")
                .await
                .map_err(|e| format!("migrate hermes as migrator: {e}"))?;
            exec(
                hermes_pool,
                "UPDATE hermes.outbox SET kind = 'k', request_id = 'w9-request'",
            )
            .await?;

            let dir = std::env::temp_dir().join(format!("dbroles-test-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../migrations/hermes");
            for entry in std::fs::read_dir(&source).map_err(|e| e.to_string())? {
                let path = entry.map_err(|e| e.to_string())?.path();
                std::fs::copy(&path, dir.join(path.file_name().ok_or("name")?)).map_err(|e| e.to_string())?;
            }
            std::fs::write(
                dir.join("99991231000002_dbroles_test.sql"),
                // 新迁移加指向 apollo.account 的外键：靠属主的列级 REFERENCES（赫淮斯托斯 v3 迁移就是这样）。
                "CREATE TABLE hermes.dbroles_test (id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, note TEXT,\n\
                 owner_id BIGINT REFERENCES apollo.account (id) ON DELETE CASCADE);\n\
                 CREATE TEMP TABLE dbroles_scratch (x int) ON COMMIT DROP;\n\
                 CREATE FUNCTION pg_temp.dbroles_fold(t text) RETURNS text LANGUAGE sql AS 'SELECT lower(t)';\n",
            )
            .map_err(|e| e.to_string())?;
            let mut future = sqlx::migrate::Migrator::new(dir.as_path())
                .await
                .map_err(|e| e.to_string())?;
            future.set_ignore_missing(true);
            future.dangerous_set_table_name("hermes._sqlx_migrations");
            let applied = future.run(&migrator).await.map_err(|e| format!("new migration: {e}"));
            let _ = std::fs::remove_dir_all(&dir);
            applied?;
            let owner: String = sqlx::query_scalar(
                "SELECT pg_get_userbyid(relowner)::text FROM pg_class WHERE oid = 'hermes.dbroles_test'::regclass",
            )
            .fetch_one(&target)
            .await
            .map_err(err("owner"))?;
            if owner != n.owner {
                return Err(format!("new table owned by {owner}"));
            }
            exec(
                hermes_pool,
                "INSERT INTO hermes.dbroles_test (note) VALUES ('granted by default privileges')",
            )
            .await?;
            // 迁移角色不能借属主之外的权限：别的 schema 的表照样碰不到。
            denied(&migrator, "SELECT 1 FROM apollo.account LIMIT 1").await?;

            // Apollo 的运行时角色删账户：外键以引用表属主的身份级联，别的 schema 里的行随之删除。
            let (_, _, apollo) = pools.iter().find(|(id, _, _)| *id == "apollo").ok_or("apollo")?;
            sqlx::query("DELETE FROM apollo.account WHERE id = $1")
                .bind(account)
                .execute(apollo)
                .await
                .map_err(err("apollo delete account"))?;
            let left: i64 = sqlx::query_scalar(
                "SELECT (SELECT count(*) FROM hephaestus.source WHERE owner_id = $1)
                      + (SELECT count(*) FROM hephaestus.work_record WHERE owner_id = $1)
                      + (SELECT count(*) FROM jquantum.job WHERE owner_id = $1)
                      + (SELECT count(*) FROM hermes.outbox WHERE account_id = $1)",
            )
            .bind(account)
            .fetch_one(&target)
            .await
            .map_err(err("cascade"))?;
            if left != 0 {
                return Err(format!("{left} rows survived the account deletion"));
            }

            // 回滚路径：共用角色照旧读写全部 schema、照旧迁移（已是最新）。
            exec(
                &legacy,
                "SELECT count(*) FROM apollo.account; UPDATE hephaestus.source SET label = label;
                 DELETE FROM jquantum.job WHERE false; UPDATE hermes.outbox SET kind = kind;
                 INSERT INTO hermes.dbroles_test (note) VALUES ('jus still writes')",
            )
            .await?;
            hermes::db::migrate_all(&legacy)
                .await
                .map_err(|e| format!("migrate as jus after: {e}"))?;

            for (_, _, pool) in pools {
                pool.close().await;
            }
            for pool in [migrator, legacy, target] {
                pool.close().await;
            }
            Ok(())
        }
    }
}
