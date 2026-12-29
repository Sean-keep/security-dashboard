-- ============================================================
-- 自动封堵台账 blocklist（2026-12-29）
-- 为什么：规则命中自动封堵 Cloudflare / GCP 两途径，需要一张台账
--   记录每个 IP 在每个途径的封堵状态、到期时间与失败原因，
--   到期解封与失败重试都以它为准。幂等，可重复执行。
-- 配置项（cf_*/gcp_*/auto_block_*）存 system_config，由页面首次
--   保存时创建，本迁移不预置（尤其 auto_block_enabled 不预置，
--   缺键 = 关闭，升级不改变现有行为）。
-- ============================================================

CREATE TABLE IF NOT EXISTS blocklist (
  id           INT          NOT NULL AUTO_INCREMENT,
  ip           VARCHAR(64)  NOT NULL,
  channel      VARCHAR(32)  NOT NULL,
  source       VARCHAR(256) DEFAULT '',
  reason       TEXT         NULL,
  blocked_at   DATETIME     NULL,
  expires_at   DATETIME     NULL,
  status       VARCHAR(32)  DEFAULT 'active',
  operator     VARCHAR(128) DEFAULT '',
  error        TEXT         NULL,
  external_ref VARCHAR(256) DEFAULT '',
  created_at   DATETIME     NOT NULL,
  updated_at   DATETIME     NOT NULL,
  PRIMARY KEY (id),
  KEY ix_blocklist_ip (ip),
  KEY ix_blocklist_channel (channel),
  KEY ix_blocklist_status (status),
  KEY ix_blocklist_ip_channel_status (ip, channel, status),
  KEY ix_blocklist_status_expires (status, expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
