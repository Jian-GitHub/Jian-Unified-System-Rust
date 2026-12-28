-- 别名：给服务器、服务，以及流量图上的任何一个点起一个自己认得的名字。原名不动，清掉别名就回来。
CREATE TABLE argus.alias (
    owner_id BIGINT NOT NULL,                   -- apollo.account.id
    thing    TEXT   NOT NULL,                   -- server:3、service:5，或流量图上的点（argus_core::mesh::Node::id）
    name     TEXT   NOT NULL CHECK (length(name) BETWEEN 1 AND 60),
    PRIMARY KEY (owner_id, thing)
);
