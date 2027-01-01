-- 批量封堵任务恢复/fencing（2027-01-01 晚评审 P1-7/8）。
-- worker_token+generation+lease_expires_at：认领写 token 并递增
-- generation，进度/心跳/收尾 CAS 校验；lease 过期由恢复清扫
-- 原子重排队（generation 再递增），旧 worker 写入失效。
-- 幂等：列已存在跳过，可重复执行。存量 running 行 lease 为空，
-- 应用层按 updated_at 兜底判过期后恢复。
SET @ddl := (SELECT IF(COUNT(*) = 0,
  'ALTER TABLE block_batch_jobs ADD COLUMN worker_token VARCHAR(64) NOT NULL DEFAULT '''' AFTER cancel_requested',
  'SELECT "block_batch_jobs.worker_token already exists" AS note')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='block_batch_jobs'
    AND COLUMN_NAME='worker_token');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
SET @ddl := (SELECT IF(COUNT(*) = 0,
  'ALTER TABLE block_batch_jobs ADD COLUMN generation INT NOT NULL DEFAULT 0 AFTER worker_token',
  'SELECT "block_batch_jobs.generation already exists" AS note')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='block_batch_jobs'
    AND COLUMN_NAME='generation');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
SET @ddl := (SELECT IF(COUNT(*) = 0,
  'ALTER TABLE block_batch_jobs ADD COLUMN lease_expires_at DATETIME NULL AFTER generation',
  'SELECT "block_batch_jobs.lease_expires_at already exists" AS note')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='block_batch_jobs'
    AND COLUMN_NAME='lease_expires_at');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
