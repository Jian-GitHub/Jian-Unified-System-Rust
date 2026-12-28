-- 不经过 nginx 与入口网关的请求（隧道直通后端的、Pages 上的网站），来处问 Cloudflare 的统计。
CREATE TABLE argus.cloudflare (
    owner_id BIGINT PRIMARY KEY,                -- apollo.account.id
    token    BYTEA  NOT NULL,                   -- 只读统计的令牌，用 state_secret 派生的密钥封着
    skip     TEXT[] NOT NULL DEFAULT '{}',      -- 主人说不要算的域名（多半是别处已经记着的）
    synced   TIMESTAMPTZ,                       -- 取到了哪一刻；空的是还没取过
    problem  TEXT                               -- token、scope、unreachable；空的是一切正常
);

-- 每个域名五分钟一格，补历史时一小时一格。只存到城市，访客的地址查完就丢。
CREATE TABLE argus.domain (
    owner_id BIGINT NOT NULL REFERENCES argus.cloudflare (owner_id) ON DELETE CASCADE,
    at       TIMESTAMPTZ NOT NULL,
    host     TEXT   NOT NULL,
    place    BIGINT NOT NULL,                   -- 同 argus.origin；只知道国家的，编号由国家码算出
    hits     BIGINT NOT NULL,                   -- Cloudflare 抽样后放大的，是估算
    bad      BIGINT NOT NULL,
    PRIMARY KEY (owner_id, at, host, place)
);
CREATE INDEX domain_at ON argus.domain (at);
