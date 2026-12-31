-- 计数水位快照列（2026-12-31，代码级评审 P1-12）：
-- 规则每分钟跑、时间窗 5~10 分钟时，同一批日志被窗口总数反复
-- 累加进 addresses.attack_count / alerts.event_count /
-- address_domains.attack_count，台账/报告/威胁评分系统性虚高。
-- last_window_count 存上一轮窗口计数，应用层只累增量
-- （rule_executor._window_delta）。存量行默认 0，首轮只建基线
-- 不累加，历史虚高数字不回溯修正（无法区分真实累计）。
-- 幂等：information_schema 守卫，重复执行安全；表不存在时跳过
-- （address_domains 由同日更早的迁移建表，排序在前）。

SET @has := (
  SELECT COUNT(*) FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME = 'addresses' AND COLUMN_NAME = 'last_window_count'
);
SET @ddl := IF(@has = 0,
  'ALTER TABLE addresses ADD COLUMN last_window_count INT NOT NULL DEFAULT 0',
  'SELECT "addresses.last_window_count already present, skipping" AS note');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @has := (
  SELECT COUNT(*) FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME = 'alerts' AND COLUMN_NAME = 'last_window_count'
);
SET @ddl := IF(@has = 0,
  'ALTER TABLE alerts ADD COLUMN last_window_count INT NOT NULL DEFAULT 0',
  'SELECT "alerts.last_window_count already present, skipping" AS note');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @has_tbl := (
  SELECT COUNT(*) FROM information_schema.TABLES
  WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'address_domains'
);
SET @has := (
  SELECT COUNT(*) FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME = 'address_domains' AND COLUMN_NAME = 'last_window_count'
);
SET @ddl := IF(@has_tbl > 0 AND @has = 0,
  'ALTER TABLE address_domains ADD COLUMN last_window_count INT NOT NULL DEFAULT 0',
  'SELECT "address_domains.last_window_count already present or table absent, skipping" AS note');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
