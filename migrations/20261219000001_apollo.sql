-- Apollo：身份与认证。所有表都在 apollo schema 中，其他上下文不得直接读写。

CREATE SCHEMA IF NOT EXISTS apollo;

-- 账户 ID 由序列产生；ETL 导入 Go 版 Snowflake ID 后用 setval 把序列推到最大值之后。
CREATE SEQUENCE apollo.account_id;

-- 账户资料（状态存储）。邮箱只有密文与带密钥的 HMAC 盲索引（INV-07）。
CREATE TABLE apollo.account (
    id                  BIGINT PRIMARY KEY,
    email_index         BYTEA UNIQUE,                 -- HMAC-SHA256(登录邮箱)；无密码账户为 NULL
    login_email         TEXT,                         -- ML-KEM-768 + AES-256-GCM 信封
    given_name          TEXT NOT NULL DEFAULT '',
    middle_name         TEXT NOT NULL DEFAULT '',
    family_name         TEXT NOT NULL DEFAULT '',
    avatar              TEXT,
    birthday            DATE,
    region              TEXT NOT NULL DEFAULT 'UNKNOWN',
    language            TEXT NOT NULL,
    notification_email  TEXT,                         -- 信封
    password_updated_at TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login_at       TIMESTAMPTZ
);

CREATE TABLE apollo.contact (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id  BIGINT NOT NULL REFERENCES apollo.account (id) ON DELETE CASCADE,
    kind        SMALLINT NOT NULL CHECK (kind IN (1, 2)), -- 1 邮箱（value 为信封）、2 电话（明文）
    value       TEXT NOT NULL,
    value_index BYTEA NOT NULL,                            -- HMAC，用于去重
    phone_region TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (account_id, value_index)
);

-- CredentialSet 的事件流：唯一事件溯源的聚合。
CREATE TABLE apollo.credential_event (
    position       BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE, -- 全局顺序
    account_id     BIGINT NOT NULL,
    seq            INT NOT NULL,                               -- 聚合内版本，乐观并发
    event_type     TEXT NOT NULL,
    schema_version SMALLINT NOT NULL DEFAULT 1,
    payload        JSONB NOT NULL,
    occurred_at    TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (account_id, seq)
);

-- 以下三张表是事件流的投影，在追加事件的同一事务内更新。
CREATE TABLE apollo.credential_view (
    account_id   BIGINT PRIMARY KEY REFERENCES apollo.account (id) ON DELETE CASCADE,
    auth_version BIGINT NOT NULL,
    has_password BOOLEAN NOT NULL
);

CREATE TABLE apollo.passkey (
    credential_id BYTEA PRIMARY KEY,
    account_id    BIGINT NOT NULL REFERENCES apollo.account (id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    sign_count    BIGINT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL,
    last_used_at  TIMESTAMPTZ
);
CREATE INDEX passkey_account ON apollo.passkey (account_id, created_at);

-- INV-04 的全局一半：(provider, subject) 只属于一个账户。
CREATE TABLE apollo.identity (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id BIGINT NOT NULL REFERENCES apollo.account (id) ON DELETE CASCADE,
    provider   TEXT NOT NULL,
    subject    TEXT NOT NULL,
    name       TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (provider, subject),
    UNIQUE (account_id, provider)
);

-- 握手的短暂状态（INV-03）。消费即删除：DELETE … RETURNING。
CREATE TABLE apollo.ceremony (
    id         TEXT PRIMARY KEY,
    kind       TEXT NOT NULL,
    account_id BIGINT,
    payload    JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX ceremony_expiry ON apollo.ceremony (expires_at);

-- 子系统令牌。令牌本身只在签发时返回一次，库里不存。
CREATE TABLE apollo.grant_token (
    id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id   BIGINT NOT NULL REFERENCES apollo.account (id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    scope        SMALLINT NOT NULL CHECK (scope BETWEEN 1 AND 7),
    issued_at    TIMESTAMPTZ NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL,
    issued_under BIGINT NOT NULL,
    revoked      BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX grant_account ON apollo.grant_token (account_id, issued_at DESC);

-- 浏览器 SSO 会话（Hephaestus）。只存令牌的 SHA-256。
CREATE TABLE apollo.sso_session (
    token_hash   TEXT PRIMARY KEY,
    client_id    TEXT NOT NULL,
    account_id   BIGINT NOT NULL REFERENCES apollo.account (id) ON DELETE CASCADE,
    auth_version BIGINT NOT NULL,
    grant_id     BIGINT NOT NULL,
    csrf         TEXT NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL
);

-- Google Sheets 的离线授权，refresh token 以信封保存。
CREATE TABLE apollo.google_connection (
    account_id  BIGINT PRIMARY KEY REFERENCES apollo.account (id) ON DELETE CASCADE,
    identity_id BIGINT NOT NULL,
    refresh     TEXT NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
