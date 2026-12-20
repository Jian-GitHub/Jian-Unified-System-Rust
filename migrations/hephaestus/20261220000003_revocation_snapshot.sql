-- 本地验签的吊销快照：消费方服务（Hephaestus、JQuantum）各在自己的 schema 里存一份从 NATS KV 同步来的吊销，
-- 重启时先恢复，NATS 暂时不可用也记得已知的吊销。kind = 'account'：key 是账户 id，value 是已知最大的认证版本；
-- kind = 'grant'：key 是被吊销的授权 id，value 是它的到期时间（Unix 秒），过期后删除。
-- 只增不改：新表，旧镜像不读它，回滚镜像后照常工作。
-- 拆分自 legacy/20261220000003_revocation_snapshot.sql，语句逐字相同；JQuantum 的同名表以这张为模板。
CREATE TABLE hephaestus.revocation_snapshot (
    kind  TEXT NOT NULL CHECK (kind IN ('account', 'grant')),
    key   BIGINT NOT NULL,
    value BIGINT NOT NULL,
    PRIMARY KEY (kind, key)
);
