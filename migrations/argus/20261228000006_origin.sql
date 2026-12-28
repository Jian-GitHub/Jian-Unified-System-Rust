-- 请求来自哪里。只存到城市：访客的地址查完就丢，不落库。
CREATE TABLE argus.place (
    id      BIGINT PRIMARY KEY,                 -- GeoNames 的编号：城市，说不出城市的是国家
    country CHAR(2) NOT NULL,
    names   JSONB  NOT NULL,                    -- 城市名 {"en": …, "zh": …, "ja": …}；国家级的是空的，由界面按语言写
    lat     REAL   NOT NULL,
    lon     REAL   NOT NULL
);

-- 各台机器的 nginx 每五分钟一格；入口网关的不在这里，用时现查日志库。
CREATE TABLE argus.origin (
    server_id BIGINT NOT NULL REFERENCES argus.server (id) ON DELETE CASCADE,
    at        TIMESTAMPTZ NOT NULL,
    site      TEXT   NOT NULL,
    place     BIGINT NOT NULL,                  -- argus.place.id；0 查不出，-1 内网，-2 只看得到 Cloudflare 的机房
    hits      BIGINT NOT NULL,
    bad       BIGINT NOT NULL,                  -- 其中答了 4xx、5xx 的
    PRIMARY KEY (server_id, at, site, place)
);
CREATE INDEX origin_at ON argus.origin (at);
