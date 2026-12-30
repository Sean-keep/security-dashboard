-- ============================================================
-- 巡检报告定时执行：报告行记录来源/周期/发送结果（2026-12-30）
-- 幂等：information_schema 守卫，可重复执行。
-- ============================================================
SET @ddl := (SELECT IF(COUNT(*)=0,
  'ALTER TABLE inspection_reports ADD COLUMN source VARCHAR(20) DEFAULT ''manual''',
  'SELECT "inspection_reports.source already present" AS note')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='inspection_reports' AND COLUMN_NAME='source');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
SET @ddl := (SELECT IF(COUNT(*)=0,
  'ALTER TABLE inspection_reports ADD COLUMN schedule_period VARCHAR(20) DEFAULT ''''',
  'SELECT "inspection_reports.schedule_period already present" AS note')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='inspection_reports' AND COLUMN_NAME='schedule_period');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
SET @ddl := (SELECT IF(COUNT(*)=0,
  'ALTER TABLE inspection_reports ADD COLUMN delivery_status VARCHAR(30) DEFAULT ''''',
  'SELECT "inspection_reports.delivery_status already present" AS note')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='inspection_reports' AND COLUMN_NAME='delivery_status');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
SET @ddl := (SELECT IF(COUNT(*)=0,
  'ALTER TABLE inspection_reports ADD COLUMN delivery_detail VARCHAR(500) DEFAULT ''''',
  'SELECT "inspection_reports.delivery_detail already present" AS note')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='inspection_reports' AND COLUMN_NAME='delivery_detail');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
