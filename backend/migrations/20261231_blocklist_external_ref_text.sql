-- ============================================================
-- blocklist.external_ref 改 TEXT（2026-12-31）
-- 为什么：脚本渠道 external_ref 是含 500 字输出摘要的 JSON，
--   全长约 570 字，超过原 VARCHAR(256)；MySQL 严格模式下脚本
--   已执行封堵、落账却报 Data too long 失败，台账与实际不一致。
--   CF 多 Zone JSON 同理可能超长。幂等：已是 TEXT 跳过，
--   可重复执行（部署脚本每次全量重跑迁移）。
-- ============================================================
SET @ddl := (SELECT IF(COUNT(*) > 0,
  'ALTER TABLE blocklist MODIFY COLUMN external_ref TEXT NULL',
  'SELECT "blocklist.external_ref already TEXT or missing" AS note')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='blocklist'
    AND COLUMN_NAME='external_ref' AND DATA_TYPE <> 'text');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
