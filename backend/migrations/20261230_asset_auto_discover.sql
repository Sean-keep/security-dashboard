-- ============================================================
-- 资产自动识别（2026-12-30）：攻击域名自动建资产，待确认不自动封。
-- source=manual/auto_discovered；confirmed=0 为自动识别待确认。
-- 存量资产默认 manual+已确认，行为不变。幂等：information_schema 守卫。
--
-- 顺序守卫（代码级评审 P1-19）：本文件按文件名序排在建表的
-- 20261230_whitelist_assets.sql 之前。从 2026-12-30 之前版本
-- 跨版本升级、且新代码后端还没启动过（create_all 没建过表）时，
-- 直接 ALTER 不存在的 domain_assets 会让部署在代码已更新、
-- 服务已停的状态下中止。所以先按当前完整结构建表（已存在
-- 则无操作），后面的 ADD COLUMN 守卫自然跳过；存量已有表
-- 走 ALTER 补列，语义不变。
-- ============================================================

CREATE TABLE IF NOT EXISTS domain_assets (
  id               INT          NOT NULL AUTO_INCREMENT,
  domain           VARCHAR(256) NOT NULL,
  business_line    VARCHAR(128) DEFAULT '',
  owner            VARCHAR(128) DEFAULT '',
  importance       VARCHAR(32)  DEFAULT 'medium',
  allow_auto_block TINYINT(1)   NOT NULL DEFAULT 1,
  enabled          TINYINT(1)   NOT NULL DEFAULT 1,
  remark           TEXT         NULL,
  cf_zone_id       VARCHAR(64)  DEFAULT '',
  cf_zone_name     VARCHAR(256) DEFAULT '',
  created_by       VARCHAR(128) DEFAULT '',
  source           VARCHAR(32)  DEFAULT 'manual',
  confirmed        TINYINT(1)   NOT NULL DEFAULT 1,
  created_at       DATETIME     NOT NULL,
  updated_at       DATETIME     NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_domain_assets_domain (domain),
  KEY ix_domain_assets_domain (domain)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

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
