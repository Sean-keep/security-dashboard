"""Baseline: full schema as of 2026-12-19 hardening (alert workflow
columns, notification_outbox, execution-log composite index, forced
password change, hashed-token columns).

Idempotent by design, because production DBs already exist via create_all()
+ manual SQL migrations (backend/migrations/*.sql):
- Empty DB: ``alembic upgrade head`` creates every table.
- Existing DB: missing tables/columns/indexes are added, present ones are
  skipped, and the 20261219 data steps (plaintext token hashing,
  role-permission fill, TLS seed rows) are applied idempotently — the
  same end state as running both manual SQL files
  (20261219_security_hardening.sql + 20261219_alert_outbox_indexes.sql).
  Run Alembic **or** the SQL files, not both; an up-to-date existing DB
  may ``alembic stamp head`` instead of upgrading. See docs/migrations.md.

Revision ID: 20261219_0001
Revises:
Create Date: 2026-12-19
"""
import hashlib

import sqlalchemy as sa
from alembic import op

revision = "20261219_0001"
down_revision = None
branch_labels = None
depends_on = None

_ALERT_COLUMNS = [
    ("assignee", sa.Column("assignee", sa.String(64), nullable=False, server_default="")),
    ("due_at", sa.Column("due_at", sa.DateTime(), nullable=True)),
    ("resolved_by", sa.Column("resolved_by", sa.String(64), nullable=False, server_default="")),
    ("resolution_reason", sa.Column("resolution_reason", sa.String(255), nullable=False, server_default="")),
]

# 与 app/core/permissions.py 的默认矩阵/迁移标记保持一致（迁移文件不
# import app 业务模块，避免 settings 校验把离线迁移挡在门外）。
_ROLE_DEFAULTS = {
    "sys_admin": "manage_accounts,manage_system,operate,execute_scripts,manage_scripts,block_ip",
    "sec_admin": "manage_authz,operate,execute_scripts",
    "audit_admin": "audit",
    "operator": "operate",
    "viewer": "",
}
_NEW_PERMISSIONS = {"execute_scripts", "manage_scripts", "block_ip"}
_HARDENING_MARKER = "hardening-v1"


def _columns(bind, table):
    inspector = sa.inspect(bind)
    if table not in inspector.get_table_names():
        return {}
    return {c["name"]: c for c in inspector.get_columns(table)}


def _indexes(bind, table):
    inspector = sa.inspect(bind)
    if table not in inspector.get_table_names():
        return set()
    return {i["name"] for i in inspector.get_indexes(table)}


def _hash_plaintext_tokens(bind, table, column="token"):
    """存量明文 token 就地哈希（sha256: 前缀），已哈希的行不命中，幂等。"""
    if column not in _columns(bind, table):
        return
    rows = bind.execute(
        sa.text(f"SELECT id, {column} FROM {table} WHERE {column} IS NOT NULL AND {column} <> ''")
    ).fetchall()
    for row_id, value in rows:
        if value.startswith("sha256:"):
            continue
        hashed = "sha256:" + hashlib.sha256(value.encode()).hexdigest()
        bind.execute(
            sa.text(f"UPDATE {table} SET {column} = :v WHERE id = :id"),
            {"v": hashed, "id": row_id},
        )


def _widen_token_column(bind, table):
    col = _columns(bind, table).get("token")
    if col is None:
        return
    length = getattr(col["type"], "length", None)
    if length is not None and length < 128:
        with op.batch_alter_table(table) as batch_op:
            batch_op.alter_column(
                "token",
                existing_type=col["type"],
                type_=sa.String(128),
                existing_nullable=col["nullable"],
            )


def _fill_role_permissions(bind):
    """与 20261219_security_hardening.sql 第 4 节等价：补缺失角色行；
    存量矩阵（无新权限点、无标记）补新权限点默认值并打标记。"""
    if "role_permissions" not in sa.inspect(bind).get_table_names():
        return
    rows = bind.execute(
        sa.text("SELECT id, role, permissions, updated_by FROM role_permissions")
    ).fetchall()
    by_role = {r[1]: r for r in rows}
    # 先判断存量矩阵状态，再补行 —— 补建的种子行带标记，若先补行再判断，
    # 部分角色缺失的存量矩阵会被误判成已迁移、旧行补不到新权限。
    migrated = any(_HARDENING_MARKER in (r[3] or "") for r in rows)
    has_new = any(
        _NEW_PERMISSIONS & {p for p in (r[2] or "").split(",") if p} for r in rows
    )
    for role, perms in _ROLE_DEFAULTS.items():
        if role not in by_role:
            bind.execute(
                sa.text(
                    "INSERT INTO role_permissions (role, permissions, updated_by) "
                    "VALUES (:role, :perms, :by)"
                ),
                {"role": role, "perms": perms, "by": f"seed|{_HARDENING_MARKER}"},
            )
    if not migrated and not has_new:
        for row_id, role, perms, _by in rows:
            defaults = {
                p for p in _ROLE_DEFAULTS.get(role, "").split(",") if p
            } & _NEW_PERMISSIONS
            current = {p for p in (perms or "").split(",") if p}
            merged = current | defaults
            if merged != current:
                # 保持原有顺序，新权限点追加在后。
                ordered = [p for p in (perms or "").split(",") if p]
                ordered += [p for p in _ROLE_DEFAULTS[role].split(",") if p in merged and p not in ordered]
                bind.execute(
                    sa.text("UPDATE role_permissions SET permissions = :p WHERE id = :id"),
                    {"p": ",".join(ordered), "id": row_id},
                )
    if not migrated:
        for row_id, _role, _perms, updated_by in rows:
            base = (updated_by or "").strip()
            stamped = f"{base}|{_HARDENING_MARKER}" if base else _HARDENING_MARKER
            bind.execute(
                sa.text("UPDATE role_permissions SET updated_by = :by WHERE id = :id"),
                {"by": stamped[:64], "id": row_id},
            )


def _seed_tls_config(bind):
    """es/grafana verify_certs 缺失时补 'true'，已有显式配置不翻转。"""
    cols = _columns(bind, "system_config")
    if "key" not in cols:
        return
    existing = {
        r[0]
        for r in bind.execute(
            sa.text(
                "SELECT `key` FROM system_config "
                "WHERE `key` IN ('es_verify_certs', 'grafana_verify_certs')"
            )
        ).fetchall()
    }
    seeds = [
        ("es_verify_certs", "ES 验证证书", "https 时是否验证证书 (true/false)，默认 true", "es"),
        ("grafana_verify_certs", "Grafana 验证证书", "是否验证 Grafana TLS 证书 (true/false)，默认 true", "grafana"),
    ]
    for key, label, desc, group in seeds:
        if key in existing:
            continue
        bind.execute(
            sa.text(
                "INSERT INTO system_config (`key`, `value`, label, description, group_name) "
                "VALUES (:k, 'true', :label, :desc, :grp)"
            ),
            {"k": key, "label": label, "desc": desc, "grp": group},
        )


def upgrade() -> None:
    bind = op.get_bind()
    # Create any missing tables from current model metadata (checkfirst).
    import app.models  # noqa: F401
    from app.models.base import Base

    Base.metadata.create_all(bind=bind, checkfirst=True)

    # Existing alerts table: add workflow columns if absent.
    existing = _columns(bind, "alerts")
    for name, column in _ALERT_COLUMNS:
        if name not in existing:
            op.add_column("alerts", column)

    # Backfill system-resolved rows for uniform resolved_by statistics.
    if "resolved_by" in _columns(bind, "alerts"):
        op.execute(
            "UPDATE alerts SET resolved_by = 'system' "
            "WHERE status = 'auto_resolved' AND (resolved_by = '' OR resolved_by IS NULL)"
        )

    # ── security_hardening 部分（与 20261219_security_hardening.sql 等价）──
    # users.must_change_password：只补列，不翻转存量账号（见 SQL 文件头）。
    if "must_change_password" not in _columns(bind, "users"):
        op.add_column(
            "users",
            sa.Column(
                "must_change_password",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            ),
        )
    # token 列扩宽到 128（sha256: + 64 hex = 71 字符）+ 存量明文哈希。
    for table in ("ingest_endpoints", "remote_hosts"):
        _widen_token_column(bind, table)
        _hash_plaintext_tokens(bind, table)
    # system_config.metrics_token 明文哈希（抓取端出示的明文不变）。
    if "value" in _columns(bind, "system_config"):
        rows = bind.execute(
            sa.text(
                "SELECT id, `value` FROM system_config WHERE `key` = 'metrics_token' "
                "AND `value` IS NOT NULL AND `value` <> ''"
            )
        ).fetchall()
        for row_id, value in rows:
            if not value.startswith("sha256:"):
                bind.execute(
                    sa.text("UPDATE system_config SET `value` = :v WHERE id = :id"),
                    {
                        "v": "sha256:" + hashlib.sha256(value.encode()).hexdigest(),
                        "id": row_id,
                    },
                )
    _fill_role_permissions(bind)
    _seed_tls_config(bind)

    # Composite index for scheduler snapshot recent-log queries.
    if "ix_rule_execution_logs_rule_executed" not in _indexes(bind, "rule_execution_logs"):
        op.create_index(
            "ix_rule_execution_logs_rule_executed",
            "rule_execution_logs",
            ["rule_id", "executed_at"],
        )


def downgrade() -> None:
    bind = op.get_bind()
    if "ix_rule_execution_logs_rule_executed" in _indexes(bind, "rule_execution_logs"):
        op.drop_index("ix_rule_execution_logs_rule_executed", table_name="rule_execution_logs")
    inspector = sa.inspect(bind)
    if "notification_outbox" in inspector.get_table_names():
        op.drop_table("notification_outbox")
    # 数据步骤（token 哈希、权限补入、TLS 种子）不可逆，不回滚。
    if "must_change_password" in _columns(bind, "users"):
        with op.batch_alter_table("users") as batch_op:
            batch_op.drop_column("must_change_password")
    existing = _columns(bind, "alerts")
    for name, _column in reversed(_ALERT_COLUMNS):
        if name in existing:
            with op.batch_alter_table("alerts") as batch_op:
                batch_op.drop_column(name)
