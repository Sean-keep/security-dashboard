"""Baseline: full schema as of 2026-12-19 hardening (incl. alert workflow
columns, notification_outbox, execution-log composite index).

Idempotent by design, because production DBs already exist via create_all()
+ manual SQL migrations (backend/migrations/*.sql):
- Empty DB: ``alembic upgrade head`` creates every table.
- Existing DB: missing tables/columns/indexes are added, present ones are
  skipped. Equivalently, an up-to-date existing DB may
  ``alembic stamp head`` instead of upgrading.
- The manual SQL file migrations/20261219_alert_outbox_indexes.sql covers
  the same change for the non-Alembic upgrade path; run one or the other.

Revision ID: 20261219_0001
Revises:
Create Date: 2026-12-19
"""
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


def _columns(bind, table):
    inspector = sa.inspect(bind)
    if table not in inspector.get_table_names():
        return set()
    return {c["name"] for c in inspector.get_columns(table)}


def _indexes(bind, table):
    inspector = sa.inspect(bind)
    if table not in inspector.get_table_names():
        return set()
    return {i["name"] for i in inspector.get_indexes(table)}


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
    existing = _columns(bind, "alerts")
    for name, _column in reversed(_ALERT_COLUMNS):
        if name in existing:
            with op.batch_alter_table("alerts") as batch_op:
                batch_op.drop_column(name)
