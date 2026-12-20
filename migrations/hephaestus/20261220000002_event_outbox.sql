-- 事件发件箱（见 apollo/20261220000002_event_outbox.sql）：与 Apollo 的同名表结构相同。
-- 只增不改：新表，旧镜像不读它，回滚镜像后照常工作。
-- 拆分自 legacy/20261220000002_event_outbox.sql，语句逐字相同；依赖 Apollo 的这一版先迁移。
CREATE TABLE hephaestus.event_outbox (LIKE apollo.event_outbox INCLUDING ALL);
