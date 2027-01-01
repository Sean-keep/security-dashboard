"""Startup one-off migrations + idempotent seeding.

Extracted from ``app.main``. Everything here is idempotent and safe to run
on every boot; failures are logged, never fatal (a seed hiccup must not
take the API down).
"""
from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger(__name__)


def migrate_login_logs() -> None:
    """One-off: copy historical login_logs into the operation-log centre."""
    try:
        from app.models.base import SessionLocal as _SL
        from app.models.user import LoginLog as _LoginLog
        from app.models.operation_log import OperationLog as _OperationLog

        _mig_db = _SL()
        try:
            if _mig_db.query(_OperationLog).filter(_OperationLog.log_type == "login").first():
                return
            _old_logs = _mig_db.query(_LoginLog).order_by(_LoginLog.created_at.asc()).all()
            for _ll in _old_logs:
                _mig_db.add(_OperationLog(
                    log_type="login",
                    username=_ll.username or "",
                    action="登录",
                    ip_address=_ll.ip_address,
                    status="success" if _ll.status == "success" else "failure",
                    detail=_ll.reason or "",
                    created_at=_ll.created_at,
                ))
            _mig_db.commit()
            if _old_logs:
                logger.info(f"已迁移 {len(_old_logs)} 条历史登录日志到日志中心")
        finally:
            _mig_db.close()
    except Exception as _e:
        logger.warning(f"登录日志迁移失败: {_e}")


def migrate_legacy_roles() -> None:
    """旧角色名 → 三权分立角色名。

    唯一需要改写的存量是 ``admin``：它以前一个人握着账号+授权+审计，正是三权
    分立要拆开的那把「全能钥匙」。迁到 ``sys_admin``（账号+系统配置+业务），
    授权和审计需要另外建号 —— 安全管理员 / 审计管理员。

    ``operator`` / ``viewer`` 语义没变，不动。
    """
    try:
        from app.models.base import SessionLocal
        from app.models.user import User

        _db = SessionLocal()
        try:
            rows = _db.query(User).filter(User.role == "admin").all()
            for u in rows:
                u.role = "sys_admin"
            if rows:
                _db.commit()
                logger.info(f"旧角色迁移完成：{len(rows)} 个 admin → sys_admin")
        finally:
            _db.close()
    except Exception as _e:
        logger.warning(f"旧角色迁移失败: {_e}")


def seed_role_permissions() -> None:
    """把内置默认矩阵补进 role_permissions 表（只补缺失，不覆盖已有勾选）。

    不挂在 SEED_SYSTEM_CONFIG 上：矩阵是 RBAC 的落库形态，跟 users 表一个级别，
    不是可选的种子数据。系统管理员之后在界面上改，改的是表里的行。
    """
    try:
        from app.models.base import SessionLocal
        from app.core.permissions import ensure_role_permissions

        _rp_db = SessionLocal()
        try:
            ensure_role_permissions(_rp_db)
            logger.info("角色权限矩阵初始化完成")
        finally:
            _rp_db.close()
    except Exception as _e:
        logger.warning(f"初始化角色权限矩阵失败: {_e}")


def seed_system_config() -> None:
    """Seed system-config defaults (idempotent)."""
    if not settings.SEED_SYSTEM_CONFIG:
        return
    try:
        from app.models.base import SessionLocal
        from app.models.config import SystemConfig

        _cfg_db = SessionLocal()
        try:
            _defaults = [
                ("prometheus_url", "http://localhost:9090", "Prometheus 地址", "Prometheus 服务地址", "prometheus"),
                ("prometheus_user", "", "Prometheus 用户名", "Basic Auth 用户名（可选）", "prometheus"),
                ("prometheus_password", "", "Prometheus 密码", "Basic Auth 密码（可选）", "prometheus"),
                ("es_host", "", "ES 地址", "Elasticsearch 主机地址", "es"),
                ("es_port", "9200", "ES 端口", "Elasticsearch 端口", "es"),
                ("es_scheme", "https", "ES 协议", "http 或 https", "es"),
                ("es_verify_certs", "true", "ES 验证证书", "https 时是否验证证书 (true/false)", "es"),
                ("es_user", "", "ES 用户名", "Elasticsearch 用户名（可选）", "es"),
                ("es_password", "", "ES 密码", "Elasticsearch 密码（可选）", "es"),
                ("es_index", "security-logs-*", "ES 索引", "查询使用的索引通配符", "es"),
                ("mysql_host", "localhost", "MySQL 地址", "MySQL 主机地址", "mysql"),
                ("mysql_port", "3306", "MySQL 端口", "MySQL 端口", "mysql"),
                ("mysql_user", "root", "MySQL 用户", "MySQL 用户名", "mysql"),
                ("mysql_password", "", "MySQL 密码", "MySQL 密码", "mysql"),
                ("mysql_database", "security_dashboard", "MySQL 数据库", "数据库名", "mysql"),
                ("grafana_url", "", "Grafana 地址", "Grafana URL，如 http://192.168.1.100:3000", "grafana"),
                ("grafana_auth_mode", "apikey", "Grafana 认证方式", "apikey 或 basic", "grafana"),
                ("grafana_api_key", "", "Grafana API Key", "API Key（可选）", "grafana"),
                ("grafana_user", "", "Grafana 用户名", "Basic Auth 用户名（可选）", "grafana"),
                ("grafana_password", "", "Grafana 密码", "Basic Auth 密码（可选）", "grafana"),
                # 安全策略。早先这几项只在 settings 里兜底、从不进 SystemConfig，
                # 于是 PUT /settings/config 会静默丢弃它们 —— 管理员改了却没生效。
                ("login_max_attempts", "5", "登录失败锁定阈值",
                 "连续失败多少次后锁定账号（需重启生效）", "security"),
                ("login_lockout_minutes", "15", "登录锁定时长（分钟）",
                 "锁定多少分钟后自动解锁（需重启生效）", "security"),
                ("virustotal_api_key", "", "VirusTotal API Key",
                 "可选；配置后告警详情可查 IP 信誉", "security"),
                # 数据保留（天）。0 = 不清理。每日 03:17 由调度器执行。
                ("retention_ingest_logs_days", "30", "推送数据保留（天）",
                 "ingest_logs 超过该天数自动删除；0 = 不清理", "retention"),
                ("retention_execution_logs_days", "30", "规则执行记录保留（天）",
                 "0 = 不清理", "retention"),
                ("retention_operation_logs_days", "90", "操作日志保留（天）",
                 "0 = 不清理", "retention"),
                ("retention_login_logs_days", "90", "登录日志保留（天）",
                 "0 = 不清理", "retention"),
                ("retention_remote_executions_days", "30", "远程执行结果保留（天）",
                 "0 = 不清理", "retention"),
                ("retention_alerts_resolved_days", "180", "已结束告警保留（天）",
                 "只清 resolved / auto_resolved / false_positive；pending/confirmed 不动。0 = 不清理", "retention"),
                ("retention_notification_outbox_days", "30", "通知队列已送达保留（天）",
                 "notification_outbox 已送达超该天数删除、失败按 3 倍天数；待发送不删。0 = 不清理", "retention"),
                ("retention_address_domain_daily_days", "90", "逐日域名计数保留（天）",
                 "address_domain_daily 超过该天数自动删除；0 = 不清理", "retention"),
                # ── 界面外观（UI 管理）。全站一套，不是个人偏好。──
                ("ui_theme", "light", "主题模式", "light 或 dark", "ui"),
                ("ui_primary_color", "#409eff", "主色", "Element Plus 主色（十六进制）", "ui"),
                ("ui_density", "default", "表格密度", "default / small / large", "ui"),
                ("ui_sidebar_collapse", "false", "侧边栏默认折叠", "true 或 false", "ui"),
                ("ui_site_title", "安全巡检平台", "站点标题", "侧边栏左上角显示的名称", "ui"),
                # ── 脚本运行时。留空 = 随应用解释器（sys.executable）。──
                # 优先级：env SCRIPT_PYTHON_BIN（部署期硬钉）> 这里 > sys.executable。
                ("script_python_bin", "", "Python 解释器",
                 "留空 = 随应用解释器；否则填绝对路径。仅作用于 Python 脚本与 pip，Shell 脚本不受影响", "script"),
                # /metrics token via header only (Authorization: Bearer / X-Metrics-Token)
                ("metrics_token", "", "Metrics 令牌",
                 "非空时 /metrics 须带 Authorization: Bearer 或 X-Metrics-Token 请求头；留空则开放抓取", "security"),
            ]
            for _key, _val, _label, _desc, _grp in _defaults:
                if not _cfg_db.query(SystemConfig).filter(SystemConfig.key == _key).first():
                    _cfg_db.add(SystemConfig(
                        key=_key, value=_val, label=_label,
                        description=_desc, group_name=_grp,
                    ))
            _cfg_db.commit()
            logger.info("系统配置初始化完成")
        finally:
            _cfg_db.close()
    except Exception as _e:
        logger.warning(f"初始化系统配置失败: {_e}")



# Backwards-compatible private aliases (old app.main names).
_migrate_login_logs = migrate_login_logs
_migrate_legacy_roles = migrate_legacy_roles
_seed_role_permissions = seed_role_permissions
_seed_system_config = seed_system_config
