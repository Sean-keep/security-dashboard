-- ============================================================
-- 定时报告执行心跳（2026-12-31）：scheduled_report_runs 加
-- heartbeat_at。旧回收口径「running 超 2 小时回收」按
-- started_at 判死，会误杀还活着的长任务并并发重跑；新口径
-- 执行期间线程每 30s 刷新 heartbeat_at，心跳失效（>5 分钟
-- 未刷新）或超最大运行时间（6 小时）才原子回收，心跳新鲜
-- 不回收。幂等：列已存在跳过，可重复执行。启动 create_all
-- 只建新表，存量库靠本迁移补列。
-- ============================================================
SET @ddl := (SELECT IF(COUNT(*) = 0,
  'ALTER TABLE scheduled_report_runs ADD COLUMN heartbeat_at DATETIME NULL AFTER started_at',
  'SELECT "scheduled_report_runs.heartbeat_at already exists" AS note')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='scheduled_report_runs'
    AND COLUMN_NAME='heartbeat_at');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

-- 存量行回填：心跳以 started_at 为准（与应用层 NULL 兜底一致），
-- 正在跑的旧执行若 started_at 已久会被判失效回收，属预期。
UPDATE scheduled_report_runs
SET heartbeat_at = started_at
WHERE heartbeat_at IS NULL;
