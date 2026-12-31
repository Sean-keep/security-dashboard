-- ============================================================
-- 安全评审 P1：远程接收兼容模式 + Refresh 会话撤销（2026-12-30）
--
-- 1) ingest_endpoints 新增 allow_anonymous / allowed_ips：
--    新建接口默认严格模式（必须 X-Ingest-Token）。本脚本首次执行时
--    把**当时已存在的**接口统一标为兼容模式（allow_anonymous=1），
--    因为旧语义下 token 对所有接口都是可选的，源端可能根本没带；
--    直接切严格会断供。管理员在远程接口管理页逐个配白名单/关闭。
--    重复执行不会再标记 —— 之后新建的严格接口不会被误标兼容。
-- 2) user_sessions 新表：refresh token 的 jti 落库，支持一次性轮换、
--    登出/改密/管理员踢出撤销。存量 refresh token 无会话行，刷新时
--    被拒并要求重新登录（无宽限期，access token 不受影响）。
--
-- 幂等：information_schema 守卫 + CREATE TABLE IF NOT EXISTS，
-- 可重复执行。
-- ============================================================

SET @has_allow_anonymous := (
  SELECT COUNT(*) FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME   = 'ingest_endpoints'
    AND COLUMN_NAME  = 'allow_anonymous'
);
SET @ddl := IF(
  @has_allow_anonymous = 0,
  'ALTER TABLE ingest_endpoints ADD COLUMN allow_anonymous TINYINT(1) NOT NULL DEFAULT 0 COMMENT ''兼容模式：允许无 token 推送（存量接口迁移标记）''',
  'SELECT "ingest_endpoints.allow_anonymous already present, skipping" AS note'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @ddl := (SELECT IF(COUNT(*)=0,
  'ALTER TABLE ingest_endpoints ADD COLUMN allowed_ips TEXT NULL COMMENT ''兼容模式源 IP 白名单（IP/CIDR，逗号分隔，空=不限）''',
  'SELECT "ingest_endpoints.allowed_ips already present, skipping" AS note')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='ingest_endpoints' AND COLUMN_NAME='allowed_ips');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

-- 仅首次加列时标记存量接口为兼容模式（见文件头说明）。
SET @ddl := IF(
  @has_allow_anonymous = 0,
  'UPDATE ingest_endpoints SET allow_anonymous = 1',
  'SELECT "compat marking already done, skipping" AS note'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

CREATE TABLE IF NOT EXISTS user_sessions (
  id          INT          NOT NULL AUTO_INCREMENT,
  jti         VARCHAR(64)  NOT NULL COMMENT 'refresh token 的 jti',
  user_id     INT          NOT NULL COMMENT '所属用户',
  expires_at  DATETIME     NOT NULL COMMENT '与 JWT exp 对齐的过期时间（naive local）',
  revoked_at  DATETIME     NULL COMMENT '撤销时间，空=有效',
  created_at  DATETIME     NOT NULL,
  last_used_at DATETIME    NULL COMMENT '最近一次轮换使用时间',
  user_agent  VARCHAR(512) DEFAULT '' COMMENT '签发时 User-Agent',
  ip_address  VARCHAR(64)  DEFAULT '' COMMENT '签发时来源 IP',
  PRIMARY KEY (id),
  UNIQUE KEY ix_user_sessions_jti (jti),
  KEY ix_user_sessions_user_id (user_id),
  KEY ix_user_sessions_user_revoked (user_id, revoked_at),
  CONSTRAINT fk_user_sessions_user_id FOREIGN KEY (user_id)
    REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 封堵回查字段 + 并发唯一约束（同 IP+渠道，CF 再按域名，只一条 active/pending；
-- 脚本渠道排除靠进程内锁）。
SET @ddl := (SELECT IF(COUNT(*)=0,
  'ALTER TABLE blocklist ADD COLUMN last_checked_at DATETIME NULL',
  'SELECT "blocklist.last_checked_at already present, skipping" AS note')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='blocklist' AND COLUMN_NAME='last_checked_at');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
SET @ddl := (SELECT IF(COUNT(*)=0,
  'ALTER TABLE blocklist ADD COLUMN verify_status VARCHAR(32) NOT NULL DEFAULT ''''',
  'SELECT "blocklist.verify_status already present, skipping" AS note')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='blocklist' AND COLUMN_NAME='verify_status');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
SET @ddl := (SELECT IF(COUNT(*)=0,
  'ALTER TABLE blocklist ADD COLUMN verify_error TEXT NULL',
  'SELECT "blocklist.verify_error already present, skipping" AS note')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='blocklist' AND COLUMN_NAME='verify_error');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
-- 加唯一键前预检去重（代码级评审 P1-20）：存量若已有同
-- IP+渠道（CF 再按域名）的多条 active/pending 行，直接 ADD
-- UNIQUE 会失败、部署中止且无提示。仅在 active_key 列还不
-- 存在时执行（已加键的库唯一约束保证无重复，重跑跳过）：
-- 每组保留一条（active 优先于 pending，同状态保留 id 最大
-- 的最新一条），其余标 removed 并在 error 留痕——外部规则
-- 里的 IP 不动，保留行继续代表这次封堵，解封/到期走保留行。
SET @has_active_key := (
  SELECT COUNT(*) FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME   = 'blocklist'
    AND COLUMN_NAME  = 'active_key'
);
SET @ddl := IF(
  @has_active_key = 0,
  'UPDATE blocklist b JOIN blocklist keep_row ON keep_row.ip = b.ip AND keep_row.channel = b.channel AND (CASE WHEN keep_row.channel = ''cloudflare'' THEN COALESCE(keep_row.domain, '''') ELSE '''' END) = (CASE WHEN b.channel = ''cloudflare'' THEN COALESCE(b.domain, '''') ELSE '''' END) AND keep_row.channel <> ''script'' AND keep_row.status IN (''active'', ''pending'') AND ((keep_row.status = ''active'' AND b.status = ''pending'') OR (keep_row.status = b.status AND keep_row.id > b.id)) SET b.status = ''removed'', b.error = CONCAT(COALESCE(b.error, ''''), '' [迁移去重: 同IP/渠道/域名重复active/pending行, 保留id='', keep_row.id, '']''), b.updated_at = NOW() WHERE b.channel <> ''script'' AND b.status IN (''active'', ''pending'')',
  'SELECT "blocklist.active_key already present, dedupe skipped" AS note'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
SET @ddl := (SELECT IF(COUNT(*)=0,
  'ALTER TABLE blocklist ADD COLUMN active_key VARCHAR(384) GENERATED ALWAYS AS (CASE WHEN channel <> ''script'' AND status IN (''active'',''pending'') THEN CONCAT(ip, ''|'', channel, ''|'', CASE WHEN channel = ''cloudflare'' THEN COALESCE(domain, '''') ELSE '''' END) ELSE NULL END) STORED, ADD UNIQUE KEY uq_blocklist_active_key (active_key)',
  'SELECT "blocklist.active_key already present, skipping" AS note')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='blocklist' AND COLUMN_NAME='active_key');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
