-- 夜评批次2 计数与归属（2027-01-01，P1-8/12）：
-- 1) count_watermarks：计数水位按 (scope, entity, rule_key) 隔离，
--    不同窗口规则交替跑同一 IP 不再互相覆盖快照虚高/恒零。
--    存量 last_window_count 不回填（无法区分是哪条规则的快照），
--    每条规则首轮按基线处理、不虚加整窗。
-- 2) alerts.telegram_pending：TG 跃迁入队失败/超上限待补推标记，
--    存量默认 0 不补推风暴。
-- 幂等：CREATE TABLE IF NOT EXISTS + information_schema 守卫。

CREATE TABLE IF NOT EXISTS count_watermarks (
  id         INT          NOT NULL AUTO_INCREMENT,
  scope      VARCHAR(32)  NOT NULL,
  entity_key VARCHAR(512) NOT NULL,
  rule_key   VARCHAR(128) NOT NULL,
  snapshot   INT          NOT NULL DEFAULT 0,
  prev_end   DATETIME     NULL,
  created_at DATETIME     NOT NULL,
  updated_at DATETIME     NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_count_watermarks_scope_entity_rule (scope, entity_key, rule_key),
  KEY ix_count_watermarks_scope_entity (scope, entity_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

SET @has := (
  SELECT COUNT(*) FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME = 'alerts' AND COLUMN_NAME = 'telegram_pending'
);
SET @ddl := IF(@has = 0,
  'ALTER TABLE alerts ADD COLUMN telegram_pending INT NOT NULL DEFAULT 0',
  'SELECT "alerts.telegram_pending already present, skipping" AS note');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
