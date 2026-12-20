-- Hermes：投递租约。领取一封信时写入租约到期时间并立即提交，发信在事务之外进行；
-- 进程在发信途中退出时，租约过期后其他副本会重新领取。
-- 只增不改：新增可空列，旧镜像不读它，回滚镜像后仍能照常工作。
ALTER TABLE hermes.outbox ADD COLUMN lease_until TIMESTAMPTZ;
