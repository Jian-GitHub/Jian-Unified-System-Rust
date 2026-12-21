-- 每月实收：所有者自己记下某个工作月实际到账多少（已被代扣过税），用来和账本算出的税后应收对账。
-- 一个工作月一行；只增不改，旧镜像不认识这张表也照常工作。
CREATE TABLE hephaestus.receipt (
    owner_id       BIGINT NOT NULL REFERENCES apollo.account (id) ON DELETE CASCADE,
    -- 工作月的 1 号（钱是为哪个月的工作付的，不是哪天到账）
    month          DATE NOT NULL CHECK (extract(day FROM month) = 1),
    received_cents BIGINT NOT NULL CHECK (received_cents BETWEEN 0 AND 100000000000),
    received_on    DATE,
    note           TEXT NOT NULL DEFAULT '' CHECK (length(note) <= 200),
    version        BIGINT NOT NULL DEFAULT 1,
    PRIMARY KEY (owner_id, month)
);
