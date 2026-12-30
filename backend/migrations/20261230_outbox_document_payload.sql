-- ============================================================
-- notification_outbox.payload 扩 MEDIUMTEXT（2026-12-30）
-- 定时报告改 TG sendDocument 发 Word 文档，文档 base64 存 outbox
-- payload 走失败重试；TEXT 只有 64KB 会截断/报错丢通知。
-- 幂等：已是 mediumtext 时跳过，可重复执行。启动 create_all
-- 只建新表，存量库靠本迁移扩列。
-- ============================================================
SET @ddl := (SELECT IF(DATA_TYPE <> 'mediumtext',
  'ALTER TABLE notification_outbox MODIFY COLUMN payload MEDIUMTEXT NOT NULL',
  'SELECT "notification_outbox.payload already mediumtext" AS note')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='notification_outbox' AND COLUMN_NAME='payload');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
