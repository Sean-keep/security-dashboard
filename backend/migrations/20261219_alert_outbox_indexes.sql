-- Migration: alert handling workflow + notification outbox + scheduler index
--            (2026-12-19 comprehensive hardening, module B)
--
-- 1. alerts 处置闭环列：assignee / due_at / resolved_by / resolution_reason
--    (resolved_at 已存在)。人工关单写 resolved_by=用户名，系统自动关单
--    写 resolved_by='system'，支撑 MTTR 与「谁关的单」审计。
-- 2. notification_outbox 表：Telegram 等通知先落库再发送，失败指数退避
--    重试（上限 5 次后 failed），不再同步链路里丢通知。payload 中的
--    bot_token 为 enc:v1: 密文，不是明文。
-- 3. rule_execution_logs 复合索引 (rule_id, executed_at)：调度状态快照
--    只取每规则最近 N 条，日志积累后不再全表扫描。
--
-- 时间口径不变：naive Asia/Shanghai（见 app/utils/timezone.py）。
-- Idempotent: guarded by information_schema, safe to run more than once.
-- Alembic baseline (backend/alembic) covers the same schema; this file is
-- for the existing manual-SQL upgrade path. Run one or the other.

SET @has_assignee := (
  SELECT COUNT(*) FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME   = 'alerts'
    AND COLUMN_NAME  = 'assignee'
);
SET @ddl := IF(
  @has_assignee = 0,
  'ALTER TABLE alerts ADD COLUMN assignee VARCHAR(64) NOT NULL DEFAULT ''''',
  'SELECT "alerts.assignee already present, skipping" AS note'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @has_due := (
  SELECT COUNT(*) FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME   = 'alerts'
    AND COLUMN_NAME  = 'due_at'
);
SET @ddl := IF(
  @has_due = 0,
  'ALTER TABLE alerts ADD COLUMN due_at DATETIME NULL',
  'SELECT "alerts.due_at already present, skipping" AS note'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @has_resolved_by := (
  SELECT COUNT(*) FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME   = 'alerts'
    AND COLUMN_NAME  = 'resolved_by'
);
SET @ddl := IF(
  @has_resolved_by = 0,
  'ALTER TABLE alerts ADD COLUMN resolved_by VARCHAR(64) NOT NULL DEFAULT ''''',
  'SELECT "alerts.resolved_by already present, skipping" AS note'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @has_reason := (
  SELECT COUNT(*) FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME   = 'alerts'
    AND COLUMN_NAME  = 'resolution_reason'
);
SET @ddl := IF(
  @has_reason = 0,
  'ALTER TABLE alerts ADD COLUMN resolution_reason VARCHAR(255) NOT NULL DEFAULT ''''',
  'SELECT "alerts.resolution_reason already present, skipping" AS note'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

-- 历史 auto_resolved 行回填 resolved_by='system'（状态本身已能区分，
-- 回填后按 resolved_by 统计口径统一）。
UPDATE alerts SET resolved_by = 'system'
WHERE status = 'auto_resolved' AND (resolved_by = '' OR resolved_by IS NULL);

CREATE TABLE IF NOT EXISTS notification_outbox (
  id              INT NOT NULL AUTO_INCREMENT,
  channel         VARCHAR(32)  NOT NULL DEFAULT 'telegram',
  recipient       VARCHAR(255) NOT NULL DEFAULT '',
  payload         TEXT         NOT NULL,
  status          VARCHAR(16)  NOT NULL DEFAULT 'pending',
  attempts        INT          NOT NULL DEFAULT 0,
  next_attempt_at DATETIME     NULL,
  last_error      TEXT         NOT NULL,
  created_at      DATETIME     NOT NULL,
  updated_at      DATETIME     NOT NULL,
  sent_at         DATETIME     NULL,
  PRIMARY KEY (id),
  INDEX ix_notification_outbox_status_next (status, next_attempt_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

SET @has_idx := (
  SELECT COUNT(*) FROM information_schema.STATISTICS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME   = 'rule_execution_logs'
    AND INDEX_NAME   = 'ix_rule_execution_logs_rule_executed'
);
SET @ddl := IF(
  @has_idx = 0,
  'ALTER TABLE rule_execution_logs ADD INDEX ix_rule_execution_logs_rule_executed (rule_id, executed_at)',
  'SELECT "ix_rule_execution_logs_rule_executed already present, skipping" AS note'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
