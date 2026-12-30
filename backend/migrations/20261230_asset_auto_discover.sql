-- ============================================================
-- 资产自动识别（2026-12-30）：攻击域名自动建资产，待确认不自动封。
-- source=manual/auto_discovered；confirmed=0 为自动识别待确认。
-- 存量资产默认 manual+已确认，行为不变。幂等：information_schema 守卫。
-- ============================================================

SET @has_source := (
  SELECT COUNT(*) FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME   = 'domain_assets'
    AND COLUMN_NAME  = 'source'
);
SET @ddl := IF(
  @has_source = 0,
  'ALTER TABLE domain_assets ADD COLUMN source VARCHAR(32) DEFAULT ''manual''',
  'SELECT "domain_assets.source already present, skipping" AS note'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @has_confirmed := (
  SELECT COUNT(*) FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME   = 'domain_assets'
    AND COLUMN_NAME  = 'confirmed'
);
SET @ddl := IF(
  @has_confirmed = 0,
  'ALTER TABLE domain_assets ADD COLUMN confirmed TINYINT(1) NOT NULL DEFAULT 1',
  'SELECT "domain_assets.confirmed already present, skipping" AS note'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
