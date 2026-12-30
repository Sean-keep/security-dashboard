-- ============================================================
-- 资产威胁评分（风险参考分）查询索引（2026-12-30 第二轮复审）
-- 为什么：评分改批量聚合后固定 3 条 SQL——addresses 按域名筛选
--   + end_time 时间窗（24h/7d）聚合、blocklist 按域名批量查
--   active 封堵 IP。没有组合索引时台账涨大就是全表扫描。
-- 口径提醒：评分是风险参考分（addresses 台账按 IP+日累加、
--   域名取最新一次的近似归属），不是逐攻击事件精确统计；
--   本次不建 domain+ip+date 事件聚合表——写入路径有两条
--   （规则执行器 upsert、地址台账手工增删改），且历史台账
--   无法回填出逐事件明细，建表也只能从上线日起累计。将来
--   若要精确口径，需单独排期改写入路径并如实标注历史缺口。
-- 幂等：information_schema 守卫，可重复执行。
-- ============================================================

SET @has_idx := (
  SELECT COUNT(*) FROM information_schema.STATISTICS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME   = 'addresses'
    AND INDEX_NAME   = 'ix_addresses_domain_end'
);
SET @ddl := IF(
  @has_idx = 0,
  'ALTER TABLE addresses ADD INDEX ix_addresses_domain_end (domain, end_time)',
  'SELECT "ix_addresses_domain_end already present, skipping" AS note'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @has_idx := (
  SELECT COUNT(*) FROM information_schema.STATISTICS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME   = 'blocklist'
    AND INDEX_NAME   = 'ix_blocklist_domain_status'
);
SET @ddl := IF(
  @has_idx = 0,
  'ALTER TABLE blocklist ADD INDEX ix_blocklist_domain_status (domain, status)',
  'SELECT "ix_blocklist_domain_status already present, skipping" AS note'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
