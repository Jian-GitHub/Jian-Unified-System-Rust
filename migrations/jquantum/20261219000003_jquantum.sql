-- JQuantum：量子电路模拟任务。任务内容与结果都在数据库里，API 与计算节点之间只共享 PostgreSQL。
-- 拆分自 legacy/20261219000003_hermes_jquantum.sql，语句逐字相同，只有 CREATE SCHEMA 加了 IF NOT EXISTS（迁移记录表就在本 schema 里，见 hermes::db）。
CREATE SCHEMA IF NOT EXISTS jquantum;

CREATE TABLE jquantum.job (
    id          TEXT PRIMARY KEY,                 -- UUID，与 Go 版相同的形式
    owner_id    BIGINT NOT NULL REFERENCES apollo.account (id) ON DELETE CASCADE,
    state       SMALLINT NOT NULL DEFAULT 0 CHECK (state BETWEEN -2 AND 2),
    structure   JSONB NOT NULL,
    params      BYTEA NOT NULL,
    result      BYTEA,
    error       TEXT,
    worker      TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at  TIMESTAMPTZ,
    finished_at TIMESTAMPTZ
);
CREATE INDEX job_queue ON jquantum.job (created_at) WHERE state = 0;
CREATE INDEX job_owner ON jquantum.job (owner_id, created_at);

-- 计算节点的心跳：集群容量与 MPI hostfile 都由最近仍在报告的节点算出。
CREATE TABLE jquantum.worker (
    name      TEXT PRIMARY KEY,
    ip        TEXT NOT NULL,
    cpus      INT NOT NULL,
    mem_bytes BIGINT NOT NULL,
    seen_at   TIMESTAMPTZ NOT NULL
);
