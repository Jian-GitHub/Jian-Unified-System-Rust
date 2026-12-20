-- 本地验签的吊销快照（见 hephaestus/20261220000003_revocation_snapshot.sql）。
-- 只增不改：新表，旧镜像不读它，回滚镜像后照常工作。
-- 拆分自 legacy/20261220000003_revocation_snapshot.sql，语句逐字相同；依赖 Hephaestus 的这一版先迁移。
CREATE TABLE jquantum.revocation_snapshot (LIKE hephaestus.revocation_snapshot INCLUDING ALL);
