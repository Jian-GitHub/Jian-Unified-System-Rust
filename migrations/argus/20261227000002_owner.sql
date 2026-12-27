-- 面板跟着账号走：服务器、服务、规则、渠道、事件都归一个 Apollo 账户，谁登录看到谁的，新账户是空的。
-- 历史（sample、slot、web）跟着所属的服务器或服务，不另记。owner_id 是 apollo.account.id，不跨 schema 引用。
-- contract: 第一版从未部署过，库里只有上一条迁移插入的三条默认规则；别处若真有数据，下面的 NOT NULL 会报错而不是猜它归谁。
DELETE FROM argus.rule;   -- 默认规则改为每个账户第一次登录时各得一份（argus/src/alerts.rs 的 welcome）
ALTER TABLE argus.server   ADD COLUMN owner_id BIGINT NOT NULL;
ALTER TABLE argus.service  ADD COLUMN owner_id BIGINT NOT NULL;
ALTER TABLE argus.rule     ADD COLUMN owner_id BIGINT NOT NULL;
ALTER TABLE argus.channel  ADD COLUMN owner_id BIGINT NOT NULL;
ALTER TABLE argus.incident ADD COLUMN owner_id BIGINT NOT NULL;
CREATE INDEX incident_owner ON argus.incident (owner_id, id);

-- 来过的账户：第一次登录给默认规则，删掉的不会再长回来。
CREATE TABLE argus.account (
    id         BIGINT PRIMARY KEY,              -- apollo.account.id
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
