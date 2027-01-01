"""
Application Configuration

All settings come from environment variables / `.env`. Secrets have **no**
insecure fallback: the app refuses to start with a placeholder key unless
`ALLOW_INSECURE_DEFAULTS=1` (dev/test only).
"""
from functools import lru_cache
from typing import List, Optional

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Known-placeholder secrets that must never reach production.
_INSECURE_SECRETS = {
    "",
    "sec-sys-2024-safe-key",
    "jwt-sec-key-2024",
    "your-secret-key-min-32-chars",
    "your-jwt-secret-key",
    "changeme",
    "secret",
}


class Settings(BaseSettings):
    """Application settings from environment variables"""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    # Application
    APP_NAME: str = "Security Dashboard API"
    APP_VERSION: str = "2.0.0"
    DEBUG: bool = False
    # Dev/test only: allow placeholder secrets and short passwords.
    ALLOW_INSECURE_DEFAULTS: bool = False

    # Security
    SECRET_KEY: str = ""
    JWT_SECRET_KEY: str = ""
    # 落库密钥（SystemConfig 密码/API key 等）的 AES-GCM 加密主密钥。
    # 未设置时从 SECRET_KEY 派生并警告（兼容兜底）；生产应单独设置，
    # 否则轮换 SECRET_KEY 会使存量密文不可解。见 app/core/secrets.py。
    SECRET_ENCRYPTION_KEY: str = ""
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 8 * 60
    JWT_REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    ACCESS_COOKIE_NAME: str = "sd_access"
    REFRESH_COOKIE_NAME: str = "sd_refresh"
    # 生产默认 True：auth cookie 只走 HTTPS。本地 http 开发要么显式
    # COOKIE_SECURE=0，要么开 ALLOW_INSECURE_DEFAULTS=1（该模式下
    # cookie 不打 Secure，见 app/api/auth.py）。经 Cloudflare/Nginx
    # 做 TLS 终止、回源走 http 的部署也应保持 True —— 浏览器看到的
    # 是 https。存量 http 部署升级后若登录不上，在 .env 显式置 0
    # 并尽快上 HTTPS；启动时置 0 会打警告日志。
    COOKIE_SECURE: bool = True
    # Comma-separated origins. Empty = same-origin only (no cross-site calls).
    ALLOWED_ORIGINS: str = "http://localhost:3000,http://localhost:5173,http://localhost"
    # Only trust X-Real-IP / X-Forwarded-For when a reverse proxy we control
    # sits in front. Otherwise those headers are client-spoofable.
    TRUSTED_PROXY_HEADERS: bool = False
    # CSRF 端口严格模式（夜评 P1-7 + 深夜 P1-9）：默认开。
    # Origin 带非默认端口就必须有同端口 Host/X-Forwarded-Host/
    # X-Forwarded-Port 佐证，同 IP 其他端口应用借 cookie 发写
    # 请求会被拦。正常浏览器同源写请求带 Sec-Fetch-Site:
    # same-origin（跨端口是 same-site，伪造不了），内网 IP:端口
    # 与 CF 拓扑不受影响；无该头的 cookie 客户端请用 Bearer、
    # 把确切 Origin 写进 ALLOWED_ORIGINS、让反代透传端口，
    # 或显式 CSRF_STRICT_PORT=0 回退（不推荐）。
    CSRF_STRICT_PORT: bool = True
    # 即使 TRUSTED_PROXY_HEADERS=1，也只有对端（socket peer）落在这些
    # 网段内才采信转发头 —— 内网直连后端伪造 X-Real-IP 绕登录白名单
    # 正是评审 P1-1。默认仅回环（同机 Nginx 回环反代的拓扑）；反代在
    # 其它机器/容器网段时把它的来源网段显式填进来（逗号分隔 CIDR）。
    # 过宽条目（v4 </8、v6 </16，如 0.0.0.0/0）会被丢弃并告警，
    # 不会变成无条件采信。空 = 谁都不信。compose 拓扑由
    # docker-compose.yml 透传私网段默认值（前端容器反代）。
    TRUSTED_PROXY_CIDRS: str = "127.0.0.1/32,::1/128"
    # 后端监听地址。默认只绑回环：页面/API 经同机 Nginx 反代访问，
    # 内网直连 5000 端口伪造转发头/绕白名单的路从源头关掉。确需直连
    # （容器端口映射、内网 IP:端口直访）时显式设 0.0.0.0 —— 那意味着
    # 任何能连到该端口的人都能直达后端，登录白名单只剩对端 IP 判定
    # （转发头仍只认 TRUSTED_PROXY_CIDRS 内的对端），务必配合防火墙
    # 只放行反代/可信网段。start.sh 同名环境变量优先于此值。
    BACKEND_BIND_HOST: str = "127.0.0.1"

    # Password policy
    PASSWORD_MIN_LENGTH: int = 8

    # MySQL
    MYSQL_HOST: str = "localhost"
    MYSQL_PORT: int = 3306
    MYSQL_USER: str = "root"
    MYSQL_PASSWORD: str = ""
    MYSQL_DATABASE: str = "security_dashboard"
    # Explicit opt-in to SQLite. MySQL is NOT silently assumed when the
    # password is empty — that hid misconfiguration in production.
    USE_SQLITE: bool = False

    DB_POOL_SIZE: int = 5
    DB_MAX_OVERFLOW: int = 10

    # Elasticsearch
    ES_HOST: str = "localhost"
    ES_PORT: int = 9200
    ES_SCHEME: str = "https"
    ES_USER: str = ""
    ES_PASSWORD: str = ""
    ES_INDEX: str = "security-logs-*"
    # 默认校验证书；内网自签证书需显式置 false（会打警告日志）。
    ES_VERIFY_CERTS: bool = True
    GRAFANA_VERIFY_CERTS: bool = True

    # Login security
    LOGIN_MAX_ATTEMPTS: int = 5
    LOGIN_LOCKOUT_MINUTES: int = 15

    # Script execution (inspection / blocking). Scripts run as the app user and
    # are NOT a security sandbox — see app/api/inspect.py.
    # 默认关闭：脚本执行是 RCE 面。此值只是默认值 —— 日常开关在
    # 系统设置 → 安全设置（SystemConfig，见 services/script_execution.py），
    # 页面设置优先、即时生效；页面从没动过开关时才以此为准。
    ENABLE_SCRIPT_EXECUTION: bool = False
    SCRIPT_TIMEOUT_SECONDS: int = 30
    SCRIPT_MEMORY_LIMIT_MB: int = 512
    # 脚本隔离（见 app/api/inspect.py）：专用低权限用户 + rlimit + 最小 env
    # + 临时工作目录。默认开启。置 false 回退旧同用户方式（仍保留
    # 限额/最小 env）。
    SCRIPT_ISOLATION_ENABLED: bool = True
    SCRIPT_RUN_USER: str = "secscript"
    # 隔离降级策略（三态，不要改回 bool 默认值；晚评审 P1-4 起
    # 默认拒绝，降级必须有人明示确认风险，判定见
    # services/script_execution.degraded_risk_state）：
    #   true  —— fail-closed：隔离不可用（用户不存在 / sudo 降权失败 /
    #            解释器对隔离用户不可执行 / 网络防火墙未生效）时
    #            拒绝执行。新部署由 deploy-ubuntu.sh 在
    #            secscript+sudoers 实测降权成功后写入 backend/.env，
    #            默认即严格。
    #   false —— 显式降级确认：以平台用户执行，日志与结果明确告警。
    #            旧回退开关（改完重启后端），部署脚本不覆盖。
    #   未设置（None）—— 存量部署的 .env 没有这一键：与 true 同样
    #            默认拒绝，不再静默降级以平台用户跑（可读 .env）。
    #            存量脚本不打死：重跑部署脚本修隔离（实测降权成功
    #            缺键自动补 true），或系统管理员在系统设置 → 安全
    #            设置开启「降级执行风险确认」（即时生效+审计）。
    # 页面风险确认开关一旦拨过以页面为准（关掉即拒绝，哪怕
    # .env=false）；隔离真生效时根本不进降级判定。
    SCRIPT_ISOLATION_STRICT: Optional[bool] = None

    @field_validator("SCRIPT_ISOLATION_STRICT", mode="before")
    @classmethod
    def _empty_strict_is_unset(cls, value):
        # .env 里写了键但留空（SCRIPT_ISOLATION_STRICT=）按未设置
        # 处理（存量未设置，默认拒绝降级），不能让解析错误把后端打不起来。
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @property
    def script_isolation_strict_enabled(self) -> bool:
        """.env 是否显式 true。降级放行判定不在这里——见
        services/script_execution.degraded_risk_state（页面开关优先）。"""
        return self.SCRIPT_ISOLATION_STRICT is True

    @property
    def script_isolation_strict_state(self) -> str:
        """true=显式严格 / false=显式降级确认 / unset=存量未设置（默认拒绝）。"""
        if self.SCRIPT_ISOLATION_STRICT is None:
            return "unset"
        return "true" if self.SCRIPT_ISOLATION_STRICT else "false"
    SCRIPT_FILE_SIZE_LIMIT_MB: int = 16
    SCRIPT_MAX_PROCESSES: int = 64
    SCRIPT_MAX_OUTPUT_BYTES: int = 200_000
    # Python 脚本出网默认放行（查短信网关余额等），但拦截私网/回环/链路
    # 本地（含云元数据 169.254.169.254）。内网接口确需访问时把主机名/IP
    # 填进白名单（逗号分隔），或整体关闭拦截（不推荐）。
    SCRIPT_BLOCK_PRIVATE_NETWORK: bool = True
    SCRIPT_NETWORK_ALLOWLIST: str = ""
    # Shell 无进程内网络守卫，靠 OS 级防火墙：deploy-ubuntu.sh 给
    # secscript uid 装 iptables/ip6tables owner 规则（私网/回环/链路
    # 本地/metadata DROP，公网放行，白名单 IP/CIDR 先 ACCEPT），成功
    # 后写此标记文件。标记缺失=防火墙未生效：STRICT 时 Shell 拒绝
    # 执行，降级时结果明示网络未隔离。Python 另有进程内守卫兜底。
    SCRIPT_NETWORK_FIREWALL_MARKER: str = "/etc/security-dashboard/script-firewall.ok"
    # Interpreter for user scripts and for `python -m pip`. Empty = sys.executable,
    # i.e. the same one running this app, so a script can import whatever the app
    # can. Don't leave it as a bare "python3": that resolves through the app
    # process's PATH and silently falls back to system packages when the service
    # is started without the venv activated. Don't hardcode /usr/bin/python3
    # either — the venv and the Docker image don't agree on that path.
    SCRIPT_PYTHON_BIN: str = ""
    # pip 安装白名单（逗号分隔）。条目可写包名（任意固定版本）或
    # name==version（只允许该版本）。默认空 = 不允许安装任何包。
    PIP_ALLOWED_PACKAGES: str = ""
    # pip 以隔离用户（secscript）运行，装进专用脚本 venv（其
    # site-packages 供巡检脚本 import），不装进应用 venv——隔离用户
    # 能写应用 venv 等于能给平台进程投毒。空 = backend/data/script-venv；
    # 部署脚本预建并 chown 给隔离用户，手工部署须同样处理。
    SCRIPT_PIP_VENV_DIR: str = ""

    # Unauthenticated ingest (/api/remote/ingest/{name})
    INGEST_MAX_BODY_BYTES: int = 1_048_576  # 1 MiB
    INGEST_RATE_LIMIT_PER_MINUTE: int = 120

    # Startup seeding (system config defaults). Set false to skip.
    SEED_SYSTEM_CONFIG: bool = True

    # 调度器单实例锁文件（仅 SQLite/非 MySQL 时用文件锁；MySQL 用
    # GET_LOCK 跨机互斥）。空 = 系统临时目录下默认名。双实例部署时
    # 两边必须指向同一路径（同机）才有效，跨机请用 MySQL。
    SCHEDULER_LOCK_FILE: str = ""
    # 锁机制本身出错（GET_LOCK 异常/返回 NULL、锁文件打不开等）时默认
    # fail-closed：不启动调度、待机重试，状态页显示锁失败原因 —— 宁可
    # 不跑也不能双实例重复执行规则/报告/解封。确知单实例且锁环境修
    # 不好时显式置 true 降级 fail-open（无锁运行，状态页持续告警）。
    SCHEDULER_LOCK_FAIL_OPEN: bool = False

    @model_validator(mode="after")
    def _check_secrets(self) -> "Settings":
        if self.SCRIPT_ISOLATION_STRICT is None:
            import logging

            logging.getLogger(__name__).warning(
                "SCRIPT_ISOLATION_STRICT 未设置（存量 .env 无此键）："
                "脚本隔离不可用时将默认拒绝执行，不再降级以平台用户"
                "运行。恢复方式：重跑 scripts/deploy-ubuntu.sh（实测"
                "secscript 降权成功后自动补 "
                "SCRIPT_ISOLATION_STRICT=true），或由系统管理员在"
                "系统设置 → 安全设置开启「降级执行风险确认」（即时"
                "生效、记录审计）；确需长期降级则显式设 false 并重启。"
            )
        bad = []
        if self.SECRET_KEY in _INSECURE_SECRETS:
            bad.append("SECRET_KEY")
        if self.JWT_SECRET_KEY in _INSECURE_SECRETS:
            bad.append("JWT_SECRET_KEY")
        if bad and not self.ALLOW_INSECURE_DEFAULTS:
            raise ValueError(
                f"Refusing to start: {', '.join(bad)} missing or set to a known "
                f"placeholder. Generate with `openssl rand -hex 32`, or set "
                f"ALLOW_INSECURE_DEFAULTS=1 for local development only."
            )
        if not self.USE_SQLITE and not self.MYSQL_PASSWORD and not self.ALLOW_INSECURE_DEFAULTS:
            raise ValueError(
                "Refusing to start: MYSQL_PASSWORD is empty. Set it, or set "
                "USE_SQLITE=1 for local development."
            )
        if not self.ALLOW_INSECURE_DEFAULTS:
            # 不直接断存量，只在启动时把风险喊出来（每次启动都喊，
            # 直到配好为止 —— 一次性警告很容易被部署日志淹没）。
            import logging

            logger = logging.getLogger(__name__)
            if not (self.SECRET_ENCRYPTION_KEY or "").strip():
                logger.warning(
                    "SECRET_ENCRYPTION_KEY 未单独配置：落库密钥加密临时从 "
                    "SECRET_KEY 派生，轮换 SECRET_KEY 将使存量密文不可解。"
                    "存量部署首次单独配置时，先把 SECRET_ENCRYPTION_KEY "
                    "设为与当前 SECRET_KEY 相同的值（派生结果不变、存量"
                    "密文可继续解），之后轮换 SECRET_KEY 不再受影响；"
                    "全新部署直接 openssl rand -hex 32 并备份。直接换"
                    "全新值会使存量密文不可解，见 docs/migrations.md。"
                )
            elif self.SECRET_ENCRYPTION_KEY in _INSECURE_SECRETS:
                logger.warning(
                    "SECRET_ENCRYPTION_KEY 是已知占位值，等同未配置，"
                    "请换成 openssl rand -hex 32 生成的独立密钥。"
                )
            if not self.COOKIE_SECURE:
                logger.warning(
                    "COOKIE_SECURE=0：auth cookie 不带 Secure 属性，"
                    "明文 HTTP 下可被窃听截获。生产（HTTPS / Cloudflare "
                    "或 Nginx TLS 终止）应置 1。"
                )
            if (self.BACKEND_BIND_HOST or "").strip() in ("0.0.0.0", "::", ""):
                logger.warning(
                    "BACKEND_BIND_HOST=%s：后端监听全部网卡，任何能连到"
                    "该端口的人都可直达后端（绕过 Nginx）。转发头仍只认 "
                    "TRUSTED_PROXY_CIDRS 内的对端，但请用防火墙只放行"
                    "反代/可信网段，或改回 127.0.0.1 经同机反代访问。",
                    self.BACKEND_BIND_HOST,
                )
            if self.TRUSTED_PROXY_HEADERS and not (
                    self.TRUSTED_PROXY_CIDRS or "").strip():
                logger.warning(
                    "TRUSTED_PROXY_HEADERS=1 但 TRUSTED_PROXY_CIDRS 为空："
                    "谁的转发头都不采信，登录 IP 按对端（反代）地址判定，"
                    "白名单需含反代地址；要按访客 IP 判定请把反代来源"
                    "网段填进 TRUSTED_PROXY_CIDRS。"
                )
        return self

    @property
    def allowed_origins(self) -> List[str]:
        return [o.strip() for o in self.ALLOWED_ORIGINS.split(",") if o.strip()]

    @property
    def pip_allowed_packages(self) -> List[str]:
        """PIP_ALLOWED_PACKAGES 拆分后的条目（原样保留 name==version 形式）。"""
        return [p.strip() for p in self.PIP_ALLOWED_PACKAGES.split(",") if p.strip()]

    def _mysql_url(self, driver: str) -> str:
        # URL.create 负责转义用户名/密码里的 @ : / # 等特殊字符 —— 明文拼接
        # 会让带特殊字符的强密码把 URL 解析成另一台主机/另一个库。
        from sqlalchemy.engine import URL

        return URL.create(
            driver,
            username=self.MYSQL_USER,
            password=self.MYSQL_PASSWORD,
            host=self.MYSQL_HOST,
            port=self.MYSQL_PORT,
            database=self.MYSQL_DATABASE,
            query={"charset": "utf8mb4"},
        ).render_as_string(hide_password=False)

    @property
    def database_url(self) -> str:
        if self.USE_SQLITE:
            import os
            sqlite_path = os.path.join(os.path.dirname(__file__), "..", "data", "security.db")
            os.makedirs(os.path.dirname(sqlite_path), exist_ok=True)
            return f"sqlite:///{sqlite_path}"
        return self._mysql_url("mysql+pymysql")

    @property
    def async_database_url(self) -> str:
        if self.USE_SQLITE:
            return self.database_url
        return self._mysql_url("mysql+aiomysql")


@lru_cache
def get_settings() -> Settings:
    """Get cached settings instance"""
    return Settings()


# Global settings instance
settings = get_settings()


def config_bool(value, default: bool = True) -> bool:
    """解析 SystemConfig 里的布尔字符串。

    只有显式的 false/0/no/off 才算关；缺失/空/无法识别一律回 ``default``。
    TLS 校验开关靠它保证「默认开、显式关」—— 旧逻辑 ``== "true"`` 让
    缺失配置和写错的值都静默变成不校验。
    """
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("false", "0", "no", "off"):
        return False
    if text in ("true", "1", "yes", "on"):
        return True
    return default


# SystemConfig key → .env / 环境变量属性。部署时 ES/MySQL/登录策略常只写
# 在 backend/.env，DB 里只有种子默认值或空值；设置页只读 DB 就会显示
# 未配置/空白（Grafana 是页面填的存 DB，所以只有它能显示）。
ENV_CONFIG_MAP = {
    "es_host": "ES_HOST",
    "es_port": "ES_PORT",
    "es_scheme": "ES_SCHEME",
    "es_verify_certs": "ES_VERIFY_CERTS",
    "es_user": "ES_USER",
    "es_password": "ES_PASSWORD",
    "es_index": "ES_INDEX",
    "mysql_host": "MYSQL_HOST",
    "mysql_port": "MYSQL_PORT",
    "mysql_user": "MYSQL_USER",
    "mysql_password": "MYSQL_PASSWORD",
    "mysql_database": "MYSQL_DATABASE",
    "login_max_attempts": "LOGIN_MAX_ATTEMPTS",
    "login_lockout_minutes": "LOGIN_LOCKOUT_MINUTES",
    "script_python_bin": "SCRIPT_PYTHON_BIN",
}

# 启动种子写入的占位默认值。DB 值等于它且 .env 显式配了不同的值时，
# 种子值不是用户在页面填的，不能遮住 .env 的实际生效值。
SEEDED_CONFIG_DEFAULTS = {
    "es_port": "9200",
    "es_scheme": "https",
    "es_verify_certs": "true",
    "es_index": "security-logs-*",
    "mysql_host": "localhost",
    "mysql_port": "3306",
    "mysql_user": "root",
    "mysql_database": "security_dashboard",
    "grafana_auth_mode": "apikey",
    "login_max_attempts": "5",
    "login_lockout_minutes": "15",
}


def _env_config_text(key: str) -> tuple[str, bool]:
    """返回 (.env 生效值文本, 是否显式配置过)。"""
    attr = ENV_CONFIG_MAP.get(key)
    if not attr:
        return "", False
    value = getattr(settings, attr, "")
    if isinstance(value, bool):
        text = "true" if value else "false"
    else:
        text = "" if value is None else str(value)
    return text, attr in settings.model_fields_set


def effective_config_value(key: str, db_value) -> tuple[str, str]:
    """实际生效值 + 来源（db=页面配置 / env=.env / default=默认值）。

    页面保存（DB 非空且非种子占位）优先；DB 空或只有种子默认值时回退
    .env。script_python_bin 例外：env 是部署期硬钉，优先级最高。
    密钥同样走这里判生效，但调用方不得把返回值回传前端。
    """
    db_text = "" if db_value is None else str(db_value)
    env_text, env_explicit = _env_config_text(key)
    if key == "script_python_bin" and env_text.strip():
        return env_text, "env"
    seeded = SEEDED_CONFIG_DEFAULTS.get(key)
    if db_text.strip():
        if seeded is not None and db_text.strip() == seeded:
            if env_explicit and env_text.strip() != db_text.strip():
                return env_text, "env"
            if env_explicit:
                return db_text, "env"
            return db_text, "default"
        return db_text, "db"
    if env_text.strip():
        return env_text, "env" if env_explicit else "default"
    return db_text, "default"


def es_verify_certs_from_config(raw) -> bool:
    """ES TLS 校验开关的统一解析：SystemConfig 值优先，缺失/无法识别
    回落环境变量 ES_VERIFY_CERTS（默认开）；只有显式 false 才关并警告。
    所有构造 ESConfig 的路径都走这里，避免各写一份 ``== "true"``
    把 1/yes/on 误读成不校验。"""
    verify = config_bool(raw, default=settings.ES_VERIFY_CERTS)
    if not verify:
        import logging

        logging.getLogger(__name__).warning(
            "ES TLS 证书校验已显式关闭（es_verify_certs=false），存在中间人风险"
        )
    return verify
