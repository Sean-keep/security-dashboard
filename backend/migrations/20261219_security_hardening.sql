-- 安全加固（2026-12-19，A 模块：后端安全边界）
--
-- 内容：
--   1. users.must_change_password —— 初始管理员/重置密码后强制改密。
--      本迁移不翻转存量账号（不知道谁的密码还是初始密码，贸然全翻会把
--      正常用户一起赶去改密）；初始 admin 种子应直接写 1。存量部署若
--      admin 仍是初始密码，请手动执行：
--        UPDATE users SET must_change_password = 1 WHERE username = 'admin';
--   2. ingest_endpoints.token / remote_hosts.token 列宽 64 → 128
--      （sha256: 前缀 + 64 hex = 71 字符），并把存量明文 token 就地
--      哈希 —— 源端出示的明文不变，校验走 verify_token，无需轮换。
--   3. system_config.metrics_token 明文就地哈希（同上，抓取端不变）。
--      其余密钥类 SystemConfig（password/api_key/...）由应用层在下次
--      保存时 AES-GCM 加密（enc:v1:），SQL 无法做 AES-GCM，不在此处理；
--      旧明文在加密前可正常读取。
--   4. role_permissions 平滑补入新权限点 execute_scripts /
--      manage_scripts / block_ip 的默认值（sys_admin 三者、sec_admin
--      execute_scripts），不动管理员已调整的旧权限；补完打
--      hardening-v1 标记（与 app/core/permissions.py 一致），之后
--      管理员把新权限全部收回也不会被补回来。
--   5. es_verify_certs / grafana_verify_certs 缺失时补 'true'。
--      已有行不翻转 —— 存量 'false' 可能是自签证书的显式选择；
--      若当初只是种子默认值，请在系统配置页改回 true。
--
-- 幂等：重复执行安全（information_schema 守卫 + 前缀/FIND_IN_SET 条件）。

-- ── 1. users.must_change_password ──────────────────────────────────
SET @has_col := (
  SELECT COUNT(*) FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME   = 'users'
    AND COLUMN_NAME  = 'must_change_password'
);
SET @ddl := IF(
  @has_col = 0,
  'ALTER TABLE users ADD COLUMN must_change_password TINYINT(1) NOT NULL DEFAULT 0',
  'SELECT "users.must_change_password already present, skipping" AS note'
);
PREPARE stmt FROM @ddl;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

-- ── 2. token 列扩宽 + 存量明文哈希 ─────────────────────────────────
SET @len := (
  SELECT COALESCE(MAX(CHARACTER_MAXIMUM_LENGTH), 0)
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME   = 'ingest_endpoints'
    AND COLUMN_NAME  = 'token'
);
SET @ddl := IF(
  @len > 0 AND @len < 128,
  'ALTER TABLE ingest_endpoints MODIFY COLUMN token VARCHAR(128) NULL',
  'SELECT "ingest_endpoints.token width ok / table absent, skipping" AS note'
);
PREPARE stmt FROM @ddl;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @len := (
  SELECT COALESCE(MAX(CHARACTER_MAXIMUM_LENGTH), 0)
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME   = 'remote_hosts'
    AND COLUMN_NAME  = 'token'
);
SET @ddl := IF(
  @len > 0 AND @len < 128,
  'ALTER TABLE remote_hosts MODIFY COLUMN token VARCHAR(128) NOT NULL',
  'SELECT "remote_hosts.token width ok / table absent, skipping" AS note'
);
PREPARE stmt FROM @ddl;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

-- 明文 → sha256: 哈希。已哈希（sha256: 前缀）的行条件不命中，天然幂等。
UPDATE ingest_endpoints
   SET token = CONCAT('sha256:', SHA2(token, 256))
 WHERE token IS NOT NULL AND token <> '' AND token NOT LIKE 'sha256:%';

UPDATE remote_hosts
   SET token = CONCAT('sha256:', SHA2(token, 256))
 WHERE token IS NOT NULL AND token <> '' AND token NOT LIKE 'sha256:%';

-- ── 3. metrics_token 哈希 ──────────────────────────────────────────
UPDATE system_config
   SET `value` = CONCAT('sha256:', SHA2(`value`, 256))
 WHERE `key` = 'metrics_token'
   AND `value` IS NOT NULL AND `value` <> ''
   AND `value` NOT LIKE 'sha256:%';

-- ── 4. role_permissions 新权限点平滑补入 ───────────────────────────
CREATE TABLE IF NOT EXISTS role_permissions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    role VARCHAR(32) NOT NULL,
    permissions TEXT,
    updated_at DATETIME NULL,
    updated_by VARCHAR(64) DEFAULT '',
    UNIQUE KEY uk_role_permissions_role (role)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO role_permissions (role, permissions, updated_by) VALUES
    ('sys_admin',   'manage_accounts,manage_system,operate,execute_scripts,manage_scripts,block_ip', 'seed|hardening-v1'),
    ('sec_admin',   'manage_authz,operate,execute_scripts', 'seed|hardening-v1'),
    ('audit_admin', 'audit',   'seed|hardening-v1'),
    ('operator',    'operate', 'seed|hardening-v1'),
    ('viewer',      '',        'seed|hardening-v1');

-- 存量矩阵（整表无新权限点且无标记）才补默认值；已迁移/已勾选过的
-- 矩阵靠标记与 FIND_IN_SET 双重守卫，不会被覆盖。逐个权限点补，
-- 避免 CONCAT 出重复项。
SET @needs_fill := (
  SELECT COUNT(*) = 0 FROM role_permissions
  WHERE updated_by LIKE '%hardening-v1%'
     OR FIND_IN_SET('execute_scripts', permissions) > 0
     OR FIND_IN_SET('manage_scripts', permissions) > 0
     OR FIND_IN_SET('block_ip', permissions) > 0
);

UPDATE role_permissions
   SET permissions = TRIM(BOTH ',' FROM CONCAT_WS(',', NULLIF(permissions, ''), 'execute_scripts'))
 WHERE @needs_fill = 1 AND role IN ('sys_admin', 'sec_admin')
   AND FIND_IN_SET('execute_scripts', permissions) = 0;

UPDATE role_permissions
   SET permissions = TRIM(BOTH ',' FROM CONCAT_WS(',', NULLIF(permissions, ''), 'manage_scripts'))
 WHERE @needs_fill = 1 AND role = 'sys_admin'
   AND FIND_IN_SET('manage_scripts', permissions) = 0;

UPDATE role_permissions
   SET permissions = TRIM(BOTH ',' FROM CONCAT_WS(',', NULLIF(permissions, ''), 'block_ip'))
 WHERE @needs_fill = 1 AND role = 'sys_admin'
   AND FIND_IN_SET('block_ip', permissions) = 0;

UPDATE role_permissions
   SET updated_by = LEFT(
         CASE WHEN updated_by IS NULL OR updated_by = ''
              THEN 'hardening-v1'
              ELSE CONCAT(updated_by, '|hardening-v1') END, 64)
 WHERE updated_by NOT LIKE '%hardening-v1%';

-- ── 5. TLS 校验默认行（只补缺失，不翻转已有显式配置） ─────────────
INSERT IGNORE INTO system_config (`key`, `value`, label, description, group_name) VALUES
  ('es_verify_certs',      'true', 'ES 验证证书',      'https 时是否验证证书 (true/false)，默认 true', 'es'),
  ('grafana_verify_certs', 'true', 'Grafana 验证证书', '是否验证 Grafana TLS 证书 (true/false)，默认 true', 'grafana');
