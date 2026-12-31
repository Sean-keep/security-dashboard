-- 资产等级 S1-S5（2026-12-31）：domain_assets 加 asset_level，
-- 评分「目标资产重要性」固定分（S1=10/S2=8/S3=6/S4=3/S5=1），
-- 不随攻击变化。存量默认 S3。幂等可重复执行。
SET @ddl := (SELECT IF(COUNT(*) = 0,
  'ALTER TABLE domain_assets ADD COLUMN asset_level VARCHAR(8) NOT NULL DEFAULT ''S3'' AFTER importance',
  'SELECT "domain_assets.asset_level already exists" AS note')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='domain_assets'
    AND COLUMN_NAME='asset_level');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
