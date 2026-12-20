-- 事件发件箱：记下永远发不出去的事件（hermes::outbox）。
-- failed_at：判定为永久失败的时间（消息过大、主题非法、没有 stream 承接超过宽限期、被 JetStream 拒绝……），
--   转发循环跳过它继续发后面的，不再自动重试；修好原因后由 Outbox::requeue_failed 清空，重新排队。
-- failure：原因与错误文本（不含载荷），供排障。
-- 只增不改：新增可空列。旧镜像不认识这两列，会照旧领取已失败的事件、再次失败并停在那里，与没有这一列时相同。
-- IF NOT EXISTS：从头建库时 Apollo 的迁移全部先跑，之后各服务以它为模板（LIKE ... INCLUDING ALL）建的同名表已经带着这两列。
ALTER TABLE hephaestus.event_outbox ADD COLUMN IF NOT EXISTS failed_at TIMESTAMPTZ;
ALTER TABLE hephaestus.event_outbox ADD COLUMN IF NOT EXISTS failure TEXT;
