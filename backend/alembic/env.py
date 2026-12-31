"""Alembic environment.

DB URL resolution order:
1. ``-x dburl=<url>`` on the alembic CLI (tests / one-off checks),
2. ``ALEMBIC_DATABASE_URL`` environment variable,
3. ``app.core.config.settings.database_url`` (the app's own config).

``target_metadata`` is the full model metadata (``app.models`` imports every
model), so autogenerate sees the whole schema. Works for SQLite and MySQL;
``render_as_batch`` is enabled for SQLite ALTER limitations.
"""
import os
import sys
from logging.config import fileConfig

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from alembic import context  # noqa: E402
from sqlalchemy import engine_from_config, pool  # noqa: E402

# 显式给了迁移目标（-x dburl / ALEMBIC_DATABASE_URL）时，迁移进程不需要
# 应用的真实密钥：给 settings 校验占位值（仅本进程、仅在缺失时），
# 否则 app.models 的 import 链会在连库前就因 SECRET_KEY 缺失报错，
# 离线/一次性迁移无从下手。没给目标、走应用配置时不注入，校验照旧。
if context.get_x_argument(as_dictionary=True).get("dburl") or os.environ.get(
    "ALEMBIC_DATABASE_URL", ""
).strip():
    os.environ.setdefault("ALLOW_INSECURE_DEFAULTS", "1")
    os.environ.setdefault("SECRET_KEY", "alembic-migration-placeholder")
    os.environ.setdefault("JWT_SECRET_KEY", "alembic-migration-placeholder")

import app.models  # noqa: E402,F401  (registers every model on Base.metadata)
from app.models.base import Base  # noqa: E402

config = context.config

if config.config_file_name is not None:
    try:
        # disable_existing_loggers=False：默认 True 会把已创建的
        # app logger 全部禁用，进程内跑迁移（测试）后后续日志
        # 断言/审计日志静默消失（全量测试顺序污染根因之一）。
        fileConfig(config.config_file_name,
                   disable_existing_loggers=False)
    except Exception:
        pass

target_metadata = Base.metadata


def _database_url() -> str:
    x_args = context.get_x_argument(as_dictionary=True)
    if x_args.get("dburl"):
        return x_args["dburl"]
    env_url = os.environ.get("ALEMBIC_DATABASE_URL", "").strip()
    if env_url:
        return env_url
    from app.core.config import settings

    return settings.database_url


def run_migrations_offline() -> None:
    context.configure(
        url=_database_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        render_as_batch=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    cfg = config.get_section(config.config_ini_section, {})
    cfg["sqlalchemy.url"] = _database_url()
    connectable = engine_from_config(
        cfg,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            render_as_batch=connection.dialect.name == "sqlite",
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
