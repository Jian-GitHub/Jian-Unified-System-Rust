-- Hermes：经消息总线投递的账本字段。
-- request_id：业务经总线请求发信时的消息 id（"<schema>.<id>"），管理端按它幂等入账（重投的请求不会记两封）。
-- kind：信的种类，只用于统计与排障。
-- handed_at：已封装收件地址并交给总线（发信端）的时间；此后等发信端回报，next_attempt_at 记为截止时间。
-- 只增不改：新增可空列与唯一索引（NULL 互不冲突，直连路径照旧写入）。旧镜像不读这些列，回滚镜像后照常工作。
ALTER TABLE hermes.outbox ADD COLUMN request_id TEXT;
ALTER TABLE hermes.outbox ADD COLUMN kind TEXT;
ALTER TABLE hermes.outbox ADD COLUMN handed_at TIMESTAMPTZ;
CREATE UNIQUE INDEX outbox_request ON hermes.outbox (request_id);
