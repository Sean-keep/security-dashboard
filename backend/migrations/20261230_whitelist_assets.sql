-- ============================================================
-- 封堵白名单 + 域名资产（2026-12-30）
-- 为什么：白名单从设置页文本/地址台账标记升级为独立模块
--   （IP/CIDR、原因、到期、启用状态），所有渠道封堵前统一查；
--   域名资产登记主域名，自动封堵只封资产内域名，资产页带
--   威胁评分。旧白名单数据由页面「迁移旧白名单」或接口幂等
--   同步进新表，旧配置读取兼容保留。幂等，可重复执行。
-- ============================================================

CREATE TABLE IF NOT EXISTS whitelist_entries (
  id         INT          NOT NULL AUTO_INCREMENT,
  value      VARCHAR(64)  NOT NULL,
  reason     TEXT         NULL,
  created_by VARCHAR(128) DEFAULT '',
  expires_at DATETIME     NULL,
  enabled    TINYINT(1)   NOT NULL DEFAULT 1,
  source     VARCHAR(32)  DEFAULT 'manual',
  created_at DATETIME     NOT NULL,
  updated_at DATETIME     NOT NULL,
  PRIMARY KEY (id),
  KEY ix_whitelist_entries_value (value),
  KEY ix_whitelist_enabled_expires (enabled, expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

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
