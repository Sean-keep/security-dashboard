-- 业务读权限三件套（2026-12-31 晚评审 P1-1/2/4）
--
-- 新增权限点 view_business / view_raw_logs / export_alerts。此前业务读
-- 接口只要求登录：审计管理员可看全部业务数据并导出告警，viewer 可
-- Lucene 直查原始日志。默认授权：
--   sys_admin / sec_admin / operator：三者皆有
--   viewer：仅 view_business（只读业务，不能查原始日志、不能导出）
--   audit_admin：三者皆无（只看审计，不看业务）
--
-- 存量矩阵平滑补入：整表无任一新权限点且无 bizperm-v1 标记时才补
-- 默认值，不动管理员已调整的旧勾选；补完打标记，之后管理员把新权限
-- 全部收回也不会被补回来（与 app/core/permissions.py 一致）。
-- 幂等：重复执行安全。

CREATE TABLE IF NOT EXISTS role_permissions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    role VARCHAR(32) NOT NULL,
    permissions TEXT,
    updated_at DATETIME NULL,
    updated_by VARCHAR(64) DEFAULT '',
    UNIQUE KEY uk_role_permissions_role (role)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO role_permissions (role, permissions, updated_by) VALUES
    ('sys_admin',   'manage_accounts,manage_system,operate,execute_scripts,manage_scripts,block_ip,view_business,view_raw_logs,export_alerts', 'seed|hardening-v1|bizperm-v1'),
    ('sec_admin',   'manage_authz,operate,execute_scripts,view_business,view_raw_logs,export_alerts', 'seed|hardening-v1|bizperm-v1'),
    ('audit_admin', 'audit', 'seed|hardening-v1|bizperm-v1'),
    ('operator',    'operate,view_business,view_raw_logs,export_alerts', 'seed|hardening-v1|bizperm-v1'),
    ('viewer',      'view_business', 'seed|hardening-v1|bizperm-v1');

SET @needs_fill := (
  SELECT COUNT(*) = 0 FROM role_permissions
  WHERE updated_by LIKE '%bizperm-v1%'
     OR FIND_IN_SET('view_business', permissions) > 0
     OR FIND_IN_SET('view_raw_logs', permissions) > 0
     OR FIND_IN_SET('export_alerts', permissions) > 0
);

UPDATE role_permissions
   SET permissions = TRIM(BOTH ',' FROM CONCAT_WS(',', NULLIF(permissions, ''), 'view_business'))
 WHERE @needs_fill = 1 AND role IN ('sys_admin', 'sec_admin', 'operator', 'viewer')
   AND FIND_IN_SET('view_business', permissions) = 0;

UPDATE role_permissions
   SET permissions = TRIM(BOTH ',' FROM CONCAT_WS(',', NULLIF(permissions, ''), 'view_raw_logs'))
 WHERE @needs_fill = 1 AND role IN ('sys_admin', 'sec_admin', 'operator')
   AND FIND_IN_SET('view_raw_logs', permissions) = 0;

UPDATE role_permissions
   SET permissions = TRIM(BOTH ',' FROM CONCAT_WS(',', NULLIF(permissions, ''), 'export_alerts'))
 WHERE @needs_fill = 1 AND role IN ('sys_admin', 'sec_admin', 'operator')
   AND FIND_IN_SET('export_alerts', permissions) = 0;

UPDATE role_permissions
   SET updated_by = LEFT(
         CASE WHEN updated_by IS NULL OR updated_by = ''
              THEN 'bizperm-v1'
              ELSE CONCAT(updated_by, '|bizperm-v1') END, 64)
 WHERE updated_by NOT LIKE '%bizperm-v1%';
