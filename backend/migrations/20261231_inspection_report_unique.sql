-- ============================================================
-- 巡检报告同日同人唯一（2026-12-31 第三轮复审）
-- 为什么：报告生成是「同日同人覆盖」，旧实现只有应用层先查后写，
--   并发双击/双请求都查到无行时会各插一行，列表出现两份同日报告。
--   加 UNIQUE(report_date, created_by) 做最后一道闸，保存处撞键
--   回退更新已有行（backend/app/api/reports.py）。
-- 顺序不可换：先回填 created_by NULL（唯一键里 NULL 互不相等，
--   不回填等于留后门）→ 再清理重复历史（同 report_date+created_by
--   保留 id 最大一条，即最新生成的那份）→ 再收紧 NOT NULL →
--   最后加唯一键。直接加键会因存量重复行失败。
-- 幂等：回填/去重无命中即无操作，NOT NULL 收紧重复执行无害，
--   唯一键用 information_schema 守卫，可重复执行不报错。
-- 注意：去重是删行。部署脚本升级时已先 mysqldump 备份；手工跑
--   本脚本前请先备份 inspection_reports。
-- ============================================================

-- 1. created_by NULL 回填默认作者，与模型 default 一致
UPDATE inspection_reports SET created_by = 'admin' WHERE created_by IS NULL;

-- 2. 清理重复历史：同 (report_date, created_by) 只保留 id 最大一条
DELETE r FROM inspection_reports r
JOIN inspection_reports keep_row
  ON keep_row.report_date = r.report_date
 AND keep_row.created_by  = r.created_by
 AND keep_row.id > r.id;

-- 3. created_by 收紧 NOT NULL（重复执行无害）
ALTER TABLE inspection_reports
  MODIFY COLUMN created_by VARCHAR(100) NOT NULL DEFAULT 'admin';

-- 4. 唯一键（守卫：已存在则跳过）
SET @has_uq := (
  SELECT COUNT(*) FROM information_schema.STATISTICS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME   = 'inspection_reports'
    AND INDEX_NAME   = 'uq_inspection_reports_date_creator'
);
SET @ddl := IF(
  @has_uq = 0,
  'ALTER TABLE inspection_reports ADD UNIQUE KEY uq_inspection_reports_date_creator (report_date, created_by)',
  'SELECT "uq_inspection_reports_date_creator already present, skipping" AS note'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
