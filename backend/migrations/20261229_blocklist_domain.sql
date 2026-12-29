-- ============================================================
-- 封堵台账加攻击域名列（2026-12-29）
-- 为什么：CF 封堵按攻击域名路由——攻击打哪个域名，就只在那个
--   域名 Zone 的安全规则里封。台账需记录攻击域名，解封/到期/
--   重试据此只动对应 Zone。旧行 domain 为空，解封仍按其
--   external_ref 记录的 Zone（旧多 Zone 记录覆盖全部）兼容。
-- 幂等：information_schema 守卫，可重复执行。
-- ============================================================

SET @has_domain := (
  SELECT COUNT(*) FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME   = 'blocklist'
    AND COLUMN_NAME  = 'domain'
);
SET @ddl := IF(
  @has_domain = 0,
  'ALTER TABLE blocklist ADD COLUMN domain VARCHAR(256) DEFAULT '''' AFTER channel',
  'SELECT "blocklist.domain already present, skipping" AS note'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
