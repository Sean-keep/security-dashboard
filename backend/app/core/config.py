"""
Application Configuration

All settings come from environment variables / `.env`. Secrets have **no**
insecure fallback: the app refuses to start with a placeholder key unless
`ALLOW_INSECURE_DEFAULTS=1` (dev/test only).
"""
from functools import lru_cache
from typing import List

from pydantic import model_validator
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
    COOKIE_SECURE: bool = False  # set true when serving over HTTPS
    # Comma-separated origins. Empty = same-origin only (no cross-site calls).
    ALLOWED_ORIGINS: str = "http://localhost:3000,http://localhost:5173,http://localhost"
    # Only trust X-Real-IP / X-Forwarded-For when a reverse proxy we control
    # sits in front. Otherwise those headers are client-spoofable.
    TRUSTED_PROXY_HEADERS: bool = False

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

    # Unauthenticated ingest (/api/remote/ingest/{name})
    INGEST_MAX_BODY_BYTES: int = 1_048_576  # 1 MiB
    INGEST_RATE_LIMIT_PER_MINUTE: int = 120

    # Startup seeding (system config defaults). Set false to skip.
    SEED_SYSTEM_CONFIG: bool = True

    @model_validator(mode="after")
    def _check_secrets(self) -> "Settings":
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
