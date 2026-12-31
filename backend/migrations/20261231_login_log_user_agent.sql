-- 登录记录客户端标识（2026-12-31）：operation_logs 加 user_agent，
-- 日志中心登录记录显示登录账号/登录地址(IP)/登录时间/客户端，
-- 并给账号/IP/结果加索引支撑筛选。幂等可重复执行。
SET @ddl := (SELECT IF(COUNT(*) = 0,
  'ALTER TABLE operation_logs ADD COLUMN user_agent VARCHAR(512) NULL AFTER ip_address',
  'SELECT "operation_logs.user_agent already exists" AS note')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='operation_logs'
    AND COLUMN_NAME='user_agent');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @ddl := (SELECT IF(COUNT(*) = 0,
  'ALTER TABLE operation_logs ADD KEY ix_operation_logs_username (username)',
  'SELECT "ix_operation_logs_username already exists" AS note')
  FROM information_schema.STATISTICS
  WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='operation_logs'
    AND INDEX_NAME='ix_operation_logs_username');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @ddl := (SELECT IF(COUNT(*) = 0,
  'ALTER TABLE operation_logs ADD KEY ix_operation_logs_ip_address (ip_address)',
  'SELECT "ix_operation_logs_ip_address already exists" AS note')
  FROM information_schema.STATISTICS
  WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='operation_logs'
    AND INDEX_NAME='ix_operation_logs_ip_address');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @ddl := (SELECT IF(COUNT(*) = 0,
  'ALTER TABLE operation_logs ADD KEY ix_operation_logs_status (status)',
  'SELECT "ix_operation_logs_status already exists" AS note')
  FROM information_schema.STATISTICS
  WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='operation_logs'
    AND INDEX_NAME='ix_operation_logs_status');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
