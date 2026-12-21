-- 所有者认过的修改：字段 → 改的时候表格里是什么。表格后来没变，这处修改就不再算“与表格不一致”；
-- 表格那一格又被改了，才重新提出来。只增不改，旧镜像不读这一列。
ALTER TABLE hephaestus.entry ADD COLUMN acked JSONB NOT NULL DEFAULT '{}' CHECK (pg_column_size(acked) <= 8192);

-- 已有的修改都是所有者亲手做的纠正：按现在表格里的值记为认过
UPDATE hephaestus.entry e
   SET acked = (SELECT jsonb_object_agg(o.key, coalesce(e.base ->> o.key, '')) FROM jsonb_each_text(e.overrides) o)
 WHERE e.overrides <> '{}';
