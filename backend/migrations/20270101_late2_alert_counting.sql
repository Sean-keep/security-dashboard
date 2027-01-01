-- 深夜评批次2 告警计数（2027-01-01，P1-14）：
-- alerts.telegram_pending_actions：多 telegram 动作各自的待补推键
-- JSON 数组。旧共用布尔 telegram_pending 保留作任一待补推镜像，
-- 存量 pending=1 且新列为空的行按 legacy 待补推由首个 telegram
-- 动作认领补推，不丢。
-- 幂等：information_schema 守卫。

SET @has := (
  SELECT COUNT(*) FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME = 'alerts'
    AND COLUMN_NAME = 'telegram_pending_actions'
);
SET @ddl := IF(@has = 0,
  'ALTER TABLE alerts ADD COLUMN telegram_pending_actions TEXT NULL',
  'SELECT "alerts.telegram_pending_actions already present, skipping" AS note');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
