-- ============================================================
-- 告警 fingerprint 未关闭唯一（2027-01-01 评审 P1-12）
-- 为什么：fingerprint 只有普通索引，去重靠执行器先查后写；
--   手动执行与调度并发、或动作部分提交后重试，都会插出同
--   fingerprint 的重复 pending 告警并重复推送。加生成列
--   active_fingerprint（pending/confirmed 时 = fingerprint，
--   已关闭/空 fingerprint 时 = NULL）+ 唯一键做 DB 最后一道闸；
--   执行器撞键回退复用赢家那行（rule_executor._claim）。
-- 顺序不可换：先合并存量重复未关闭行（同 fingerprint 保留
--   id 最大一条，event_count 求和、last_seen_at 取最大并入
--   保留行，其余行置 resolved 留痕不删）→ 再加生成列 →
--   最后加唯一键。直接加键会因存量重复行失败。
-- 幂等：合并无重复即无操作（唯一键已在时更不可能有重复），
--   生成列/唯一键用 information_schema 守卫，可重复执行。
-- 注意：合并会改存量重复行的 status。部署脚本升级时已先
--   mysqldump 备份；手工跑本脚本前请先备份 alerts。
-- ============================================================

-- 1. 合并重复未关闭行：计数/最近出现并入保留行（id 最大）
UPDATE alerts keep_row
JOIN (
  SELECT fingerprint,
         MAX(id) AS keep_id,
         SUM(COALESCE(event_count, 0)) AS total_count,
         MAX(last_seen_at) AS max_seen
    FROM alerts
   WHERE status IN ('pending', 'confirmed')
     AND fingerprint IS NOT NULL AND fingerprint <> ''
   GROUP BY fingerprint
  HAVING COUNT(*) > 1
) dup ON dup.keep_id = keep_row.id
   SET keep_row.event_count = dup.total_count,
       keep_row.last_seen_at = dup.max_seen;

-- 2. 非保留的重复行置 resolved 留痕（不删行，处置记录可查）
UPDATE alerts r
JOIN alerts keep_row
  ON keep_row.fingerprint = r.fingerprint
 AND keep_row.id > r.id
 AND keep_row.status IN ('pending', 'confirmed')
   SET r.status = 'resolved',
       r.resolved_by = 'system',
       r.resolution_reason = 'duplicate_fingerprint_merged',
       r.resolved_at = COALESCE(r.resolved_at, NOW())
 WHERE r.status IN ('pending', 'confirmed')
   AND r.fingerprint IS NOT NULL AND r.fingerprint <> '';

-- 3. 生成列（守卫：已存在则跳过）。表达式与模型
--    Alert.active_fingerprint / init SQL 逐字等价。
SET @has_col := (
  SELECT COUNT(*) FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME   = 'alerts'
    AND COLUMN_NAME  = 'active_fingerprint'
);
SET @ddl := IF(
  @has_col = 0,
  'ALTER TABLE alerts ADD COLUMN active_fingerprint VARCHAR(64) GENERATED ALWAYS AS (CASE WHEN status IN (''pending'', ''confirmed'') AND fingerprint IS NOT NULL AND fingerprint <> '''' THEN fingerprint ELSE NULL END) STORED',
  'SELECT "alerts.active_fingerprint already present, skipping" AS note'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

-- 4. 唯一键（守卫：已存在则跳过）
SET @has_uq := (
  SELECT COUNT(*) FROM information_schema.STATISTICS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME   = 'alerts'
    AND INDEX_NAME   = 'uq_alerts_active_fingerprint'
);
SET @ddl := IF(
  @has_uq = 0,
  'ALTER TABLE alerts ADD UNIQUE KEY uq_alerts_active_fingerprint (active_fingerprint)',
  'SELECT "uq_alerts_active_fingerprint already present, skipping" AS note'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
