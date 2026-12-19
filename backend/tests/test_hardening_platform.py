"""2026-12-19 hardening module B: alert workflow, notification outbox,
scheduler snapshot bounds, /metrics header token, rule JSON validation,
telegram bot_token encryption, structured logging, Alembic baseline.
"""
import hashlib
import json
from datetime import timedelta

import pytest

from tests.conftest import login_headers


def _alert(db, **kw):
    from app.models.alert import Alert

    alert = Alert(title=kw.pop("title", "t"), content="c", **kw)
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


# ── 告警处置闭环 ────────────────────────────────────────────────────


def test_alert_assign_due_resolve_stamps_resolver(client, admin_user, db_session):
    alert = _alert(db_session)
    h = login_headers(client)
    resp = client.put(
        f"/api/alerts/{alert.id}",
        json={"assignee": "operator", "due_at": "2026-12-20 12:00:00"},
        headers=h,
    )
    data = resp.json()["data"]
    assert data["assignee"] == "operator"
    assert data["due_at"] == "2026-12-20 12:00:00"

    resp = client.put(
        f"/api/alerts/{alert.id}",
        json={"status": "resolved", "resolution_reason": "已封禁源 IP"},
        headers=h,
    )
    data = resp.json()["data"]
    assert data["status"] == "resolved"
    assert data["resolved_by"] == "admin"
    assert data["resolved_at"]
    assert data["resolution_reason"] == "已封禁源 IP"

    # 重新打开清掉解决盖章
    resp = client.put(f"/api/alerts/{alert.id}", json={"status": "pending"}, headers=h)
    data = resp.json()["data"]
    assert data["resolved_by"] == ""
    assert data["resolved_at"] is None


def test_alert_csv_export_has_workflow_columns(client, admin_user, db_session):
    _alert(db_session, assignee="operator", resolved_by="admin",
           resolution_reason="done", status="resolved")
    h = login_headers(client)
    resp = client.get("/api/alerts/export", headers=h)
    assert resp.status_code == 200
    text = resp.content.decode("utf-8-sig")
    header = text.splitlines()[0]
    for col in ("负责人", "处理截止", "解决人", "解决原因"):
        assert col in header
    assert "operator" in text and "done" in text


def test_batch_update_assign_and_resolve(client, admin_user, db_session):
    a1 = _alert(db_session, title="a1")
    a2 = _alert(db_session, title="a2")
    h = login_headers(client)
    resp = client.post(
        "/api/alerts/batch-update",
        json={"ids": [a1.id, a2.id], "status": "resolved", "assignee": "op"},
        headers=h,
    )
    assert resp.json()["code"] == 200
    db_session.expire_all()
    from app.models.alert import Alert

    rows = db_session.query(Alert).all()
    assert all(r.assignee == "op" and r.resolved_by == "admin" and r.resolved_at for r in rows)


# ── notification outbox ─────────────────────────────────────────────


def _fake_telegram(monkeypatch, outcomes):
    from app.services import telegram_notify as tn

    calls = []

    def _send(bot_token, chat_id, text, **kw):
        calls.append((bot_token, chat_id, text))
        ok = outcomes.pop(0) if outcomes else True
        return ok, "" if ok else "模拟失败"

    monkeypatch.setattr(tn, "send_telegram", _send)
    return calls


def _stored(db, row_id):
    from app.models.notification_outbox import NotificationOutbox

    db.expire_all()
    return db.query(NotificationOutbox).filter_by(id=row_id).one()


def _make_due(db, row_id):
    from app.models.notification_outbox import NotificationOutbox
    from app.utils.timezone import local_now

    db.query(NotificationOutbox).filter_by(id=row_id).update(
        {"next_attempt_at": local_now() - timedelta(seconds=1)}
    )
    db.commit()


def test_outbox_success_marks_sent_and_encrypts_token(db_session, monkeypatch):
    calls = _fake_telegram(monkeypatch, [True])
    from app.models.notification_outbox import NotificationOutbox
    from app.services.notification_outbox import enqueue_telegram

    row = enqueue_telegram(db_session, "SECRET-TOKEN", "-1001", "hello")
    assert row.status == "sent"
    assert row.attempts == 1
    assert row.sent_at is not None
    assert calls == [("SECRET-TOKEN", "-1001", "hello")]
    stored = db_session.query(NotificationOutbox).one()
    assert "SECRET-TOKEN" not in stored.payload
    assert "enc:v1:" in stored.payload


def test_outbox_failure_backoff_then_retry_success(db_session, monkeypatch):
    _fake_telegram(monkeypatch, [False, True])
    from app.services.notification_outbox import (
        enqueue_telegram,
        process_notification_outbox,
    )
    from app.utils.timezone import local_now

    row = enqueue_telegram(db_session, "T", "C", "hi")
    assert row.status == "pending"
    assert row.attempts == 1
    assert row.next_attempt_at > local_now()
    assert "模拟失败" in row.last_error

    # 未到期不重试
    assert process_notification_outbox(db_session)["processed"] == 0
    # 到期后重试成功（返回行是 detached，改期要走 DB）
    _make_due(db_session, row.id)
    result = process_notification_outbox(db_session)
    assert result == {"processed": 1, "sent": 1, "failed": 0, "deferred": 0}
    stored = _stored(db_session, row.id)
    assert stored.status == "sent" and stored.attempts == 2


def test_outbox_gives_up_after_max_attempts(db_session, monkeypatch):
    _fake_telegram(monkeypatch, [False] * 10)
    from app.services.notification_outbox import (
        MAX_ATTEMPTS,
        enqueue_telegram,
        process_notification_outbox,
    )
    from app.utils.timezone import local_now

    row = enqueue_telegram(db_session, "T", "C", "hi")
    for _ in range(MAX_ATTEMPTS - 1):  # 首发已算 1 次
        _make_due(db_session, row.id)
        process_notification_outbox(db_session)
    stored = _stored(db_session, row.id)
    assert stored.status == "failed"
    assert stored.attempts == MAX_ATTEMPTS
    assert stored.next_attempt_at is None
    # failed 不再自动重试
    assert process_notification_outbox(db_session)["processed"] == 0


def test_rule_executor_telegram_goes_through_outbox(db_session, monkeypatch):
    calls = _fake_telegram(monkeypatch, [False])
    from app.models.notification_outbox import NotificationOutbox
    from app.services.rule_executor import RuleExecutor

    ex = RuleExecutor(db_session)
    ex.process_actions(
        [{"type": "telegram", "bot_token": "T", "chat_id": "C", "_rule_name": "r"}],
        [{"src_ip": "1.2.3.4", "server_name": "a.com"}],
    )
    assert len(calls) == 1
    rows = db_session.query(NotificationOutbox).all()
    assert len(rows) == 1
    assert rows[0].status == "pending"  # 失败不丢，等重试
    assert rows[0].recipient == "C"


# ── 调度状态有界查询 ────────────────────────────────────────────────


def test_scheduler_snapshot_bounded_streak(db_session):
    from app.models.execution_log import RuleExecutionLog
    from app.models.rule import Rule
    from app.services.scheduler_status import RECENT_LOGS_PER_RULE, scheduler_snapshot
    from app.utils.timezone import local_now

    rule = Rule(name="r", schedule_type="interval", schedule_value="5 minutes",
                is_enabled=True, stages="[]", actions="[]", nodes="[]",
                output_mapping="{}", es_index="x")
    db_session.add(rule)
    db_session.commit()
    base = local_now()
    # 远超窗口的连续失败：streak 被界定在窗口大小，结果字段保持兼容
    for i in range(RECENT_LOGS_PER_RULE + 30):
        db_session.add(RuleExecutionLog(
            rule_id=rule.id, rule_name="r", status="error",
            executed_at=base - timedelta(minutes=i), duration_ms=5,
            triggered_by="scheduler",
        ))
    db_session.commit()

    snap = scheduler_snapshot(db_session)
    job = [j for j in snap["jobs"] if j["rule_id"] == rule.id][0]
    assert job["consecutive_failures"] == RECENT_LOGS_PER_RULE
    assert job["last_status"] == "error"
    assert snap["consecutive_failures_max"] == RECENT_LOGS_PER_RULE
    assert "counts_24h" in snap and "problems" in snap


def test_execution_log_composite_index_exists(db_session):
    from sqlalchemy import inspect as sa_inspect

    names = {i["name"] for i in sa_inspect(db_session.bind).get_indexes("rule_execution_logs")}
    assert "ix_rule_execution_logs_rule_executed" in names


# ── /metrics 请求头 token ───────────────────────────────────────────


def test_metrics_token_sha256_storage(client, admin_user, db_session):
    from app.models.config import SystemConfig

    digest = hashlib.sha256(b"s3cret").hexdigest()
    db_session.add(SystemConfig(
        key="metrics_token", value=f"sha256:{digest}", label="metrics_token",
        description="", group_name="security",
    ))
    db_session.commit()
    assert client.get("/metrics").status_code == 401
    assert client.get("/metrics?token=s3cret").status_code == 401
    assert client.get(
        "/metrics", headers={"Authorization": "Bearer s3cret"}
    ).status_code == 200
    assert client.get(
        "/metrics", headers={"X-Metrics-Token": "wrong"}
    ).status_code == 403


def test_verify_metrics_token_plaintext_and_hash():
    from app.services.scheduler_status import verify_metrics_token

    assert verify_metrics_token("abc", "abc")
    assert not verify_metrics_token("abc", "abd")
    assert verify_metrics_token("sha256:" + hashlib.sha256(b"abc").hexdigest(), "abc")
    assert not verify_metrics_token("sha256:" + hashlib.sha256(b"abc").hexdigest(), "abd")
    assert verify_metrics_token("", "anything")


# ── 规则 JSON schema 校验 ───────────────────────────────────────────


def test_validate_rule_config_rejects_bad_shapes():
    from app.schemas.rule import validate_rule_config

    assert validate_rule_config([{"id": "s1", "index": "i"}], [{"type": "telegram"}], {}) is None
    assert validate_rule_config({"not": "list"}, None, None)
    assert validate_rule_config([{"index": "i"}], None, None)  # 缺 id
    assert validate_rule_config([{"id": "s1"}], None, None)  # 缺 index
    assert validate_rule_config(None, [{"type": "bogus"}], None)
    assert validate_rule_config(None, [{"no_type": 1}], None)
    assert validate_rule_config(None, None, {"a": 123})
    assert validate_rule_config(None, [{"type": "telegram", "bot_token": 123}], None)
    # 未知附加字段放行
    assert validate_rule_config(
        [{"id": "s1", "index": "i", "future_field": {"x": 1}}],
        [{"type": "create_alert", "future": True}],
        {"a": {"from_stage": "s1", "field": "f"}},
    ) is None


def test_create_rule_rejects_unknown_action_type(client, admin_user):
    h = login_headers(client)
    resp = client.post("/api/rules", json={
        "name": "bad-action", "schedule_type": "once", "schedule_value": "",
        "stages": [], "nodes": [], "actions": [{"type": "shell_exec"}],
    }, headers=h)
    assert resp.json()["code"] == 400


def test_run_rule_bad_stages_json_is_error_not_legacy_fallback(db_session):
    from app.models.execution_log import RuleExecutionLog
    from app.models.rule import Rule
    from app.services.rule_runner import run_rule

    rule = Rule(name="corrupt", schedule_type="once", schedule_value="",
                is_enabled=True, stages="{not json", actions="[]", nodes="[]",
                output_mapping="{}", es_index="x", source_type="logs")
    db_session.add(rule)
    db_session.commit()
    result = run_rule(db_session, rule.id, triggered_by="manual")
    assert result.status == "error"
    assert "配置损坏" in (result.error or "")
    log = db_session.query(RuleExecutionLog).filter_by(rule_id=rule.id).one()
    assert log.status == "error"
    assert "配置损坏" in (log.error_message or "")


def test_run_rule_bad_actions_shape_is_error(db_session):
    from app.models.rule import Rule
    from app.services.rule_runner import run_rule

    rule = Rule(name="corrupt2", schedule_type="once", schedule_value="",
                is_enabled=True, stages="[]", actions='[{"type":"bogus"}]',
                nodes="[]", output_mapping="{}", es_index="x", source_type="logs")
    db_session.add(rule)
    db_session.commit()
    result = run_rule(db_session, rule.id, triggered_by="manual")
    assert result.status == "error"
    assert "配置损坏" in (result.error or "")


# ── bot_token 加密落库 ──────────────────────────────────────────────


def test_create_rule_encrypts_bot_token_at_rest(client, admin_user, db_session):
    h = login_headers(client)
    resp = client.post("/api/rules", json={
        "name": "tg-rule", "schedule_type": "once", "schedule_value": "",
        "stages": [], "nodes": [],
        "actions": [{"type": "telegram", "bot_token": "PLAIN-TOKEN", "chat_id": "-1"}],
    }, headers=h)
    assert resp.json()["code"] == 200
    assert "PLAIN-TOKEN" not in resp.text

    from app.core.secret_compat import decrypt_secret
    from app.models.rule import Rule

    rule = db_session.query(Rule).filter_by(name="tg-rule").one()
    assert "PLAIN-TOKEN" not in rule.actions
    stored = json.loads(rule.actions)[0]["bot_token"]
    assert stored.startswith("enc:v1:")
    assert decrypt_secret(stored) == "PLAIN-TOKEN"


def test_update_masked_bot_token_keeps_existing(client, admin_user, db_session):
    from app.core.secret_compat import MASKED_SECRET, encrypt_secret
    from app.models.rule import Rule

    rule = Rule(name="r", schedule_type="once", schedule_value="", is_enabled=True,
                stages="[]", nodes="[]", output_mapping="{}", es_index="x",
                actions=json.dumps([{
                    "type": "telegram",
                    "bot_token": encrypt_secret("KEEP-ME"),
                    "chat_id": "-1",
                }]))
    db_session.add(rule)
    db_session.commit()
    h = login_headers(client)
    resp = client.put(f"/api/rules/{rule.id}", json={
        "actions": [{"type": "telegram", "bot_token": MASKED_SECRET, "chat_id": "-2"}],
    }, headers=h)
    assert resp.json()["code"] == 200
    db_session.expire_all()
    from app.core.secret_compat import decrypt_secret

    stored = json.loads(db_session.get(Rule, rule.id).actions)[0]
    assert decrypt_secret(stored["bot_token"]) == "KEEP-ME"
    assert stored["chat_id"] == "-2"


def test_secret_compat_legacy_plaintext_passthrough():
    from app.core.secret_compat import decrypt_secret, encrypt_secret

    assert decrypt_secret("legacy-plain") == "legacy-plain"
    enc = encrypt_secret("abc")
    assert enc.startswith("enc:v1:")
    assert encrypt_secret(enc) == enc  # 不重复加密
    assert decrypt_secret(enc) == "abc"
    assert encrypt_secret("") == ""


# ── 结构化日志 / 请求 ID ────────────────────────────────────────────


def test_request_id_echoed_and_generated(client, admin_user):
    resp = client.get("/health", headers={"X-Request-ID": "req-123"})
    assert resp.headers.get("x-request-id") == "req-123"
    resp = client.get("/health")
    assert resp.headers.get("x-request-id")


def test_json_log_formatter_includes_request_id():
    import logging

    from app.core.logging import JsonFormatter, request_id_var

    token = request_id_var.set("rid-42")
    try:
        record = logging.LogRecord(
            "test", logging.INFO, __file__, 1, "hello %s", ("world",), None
        )
        record.rule_id = 7
        payload = json.loads(JsonFormatter().format(record))
    finally:
        request_id_var.reset(token)
    assert payload["message"] == "hello world"
    assert payload["request_id"] == "rid-42"
    assert payload["rule_id"] == 7
    assert payload["level"] == "INFO"


# ── 时区 / 种子默认值 ───────────────────────────────────────────────


def test_timezone_helpers():
    from datetime import datetime, timezone

    from app.utils.timezone import local_now, to_local, to_utc, utc_now

    assert local_now().tzinfo is None
    assert utc_now().tzinfo is not None
    # UTC 00:00 = 上海 08:00
    assert to_local(datetime(2026, 12, 19, 0, 0, tzinfo=timezone.utc)).hour == 8
    assert to_utc(datetime(2026, 12, 19, 8, 0)).hour == 0
    assert to_local(None) is None


def test_es_verify_certs_seed_default_true(db_session, monkeypatch):
    from app.models.config import SystemConfig
    from app.services import startup_seed

    # seed 写的是 SessionLocal（真实库），这里只钉住种子表里的默认值：
    import inspect as _inspect

    src = _inspect.getsource(startup_seed.seed_system_config)
    assert '("es_verify_certs", "true"' in src
    from app.services.es_service import ESConfig

    assert ESConfig().verify_certs is True


# ── Alembic 基线 ────────────────────────────────────────────────────


def test_alembic_upgrade_head_on_empty_sqlite(tmp_path):
    alembic = pytest.importorskip("alembic")
    from alembic.config import Config

    from alembic import command

    db_path = tmp_path / "fresh.db"
    cfg = Config("alembic.ini")
    cfg.set_main_option("script_location", "alembic")
    cfg.cmd_opts = type("O", (), {"x": [f"dburl=sqlite:///{db_path}"]})()
    command.upgrade(cfg, "head")
    # 幂等：再升一次不炸
    command.upgrade(cfg, "head")

    import sqlite3

    conn = sqlite3.connect(db_path)
    tables = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    assert "notification_outbox" in tables
    assert "alerts" in tables
    alert_cols = {r[1] for r in conn.execute("PRAGMA table_info(alerts)")}
    assert {"assignee", "due_at", "resolved_by", "resolution_reason"} <= alert_cols
    indexes = {r[1] for r in conn.execute("PRAGMA index_list(rule_execution_logs)")}
    assert "ix_rule_execution_logs_rule_executed" in indexes


# ── outbox 认领 / 事务边界（审查修复）───────────────────────────────
def test_outbox_claim_blocks_concurrent_attempt_and_recovers_after_lease(
    db_session, monkeypatch
):
    calls = _fake_telegram(monkeypatch, [True, True])
    from app.models.notification_outbox import NotificationOutbox
    from app.services.notification_outbox import (
        attempt_delivery,
        enqueue,
        process_notification_outbox,
    )
    from app.utils.timezone import local_now

    row = enqueue(db_session, "telegram", "C", {"bot_token": "T", "chat_id": "C", "text": "hi"})
    # 模拟另一 worker 已认领（sending 且租约未过期）：调度器与直接尝试都不重发。
    db_session.query(NotificationOutbox).filter_by(id=row.id).update(
        {"status": "sending", "attempts": 1,
         "next_attempt_at": local_now() + timedelta(seconds=300)}
    )
    db_session.commit()
    assert process_notification_outbox(db_session)["processed"] == 0
    assert attempt_delivery(db_session, row) is False
    assert calls == []
    # 租约过期（认领者崩溃）→ 回收重试并成功。
    _make_due(db_session, row.id)
    result = process_notification_outbox(db_session)
    assert result == {"processed": 1, "sent": 1, "failed": 0, "deferred": 0}
    assert len(calls) == 1
    stored = _stored(db_session, row.id)
    assert stored.status == "sent" and stored.attempts == 2


def test_enqueue_telegram_failure_swallowed_and_caller_txn_untouched(
    db_session, monkeypatch
):
    from app.models.alert import Alert
    from app.services import notification_outbox as outbox

    # 调用方 session 里有未提交的变更：入队成功也不能替它 commit。
    pending = Alert(title="uncommitted", content="c")
    db_session.add(pending)
    _fake_telegram(monkeypatch, [True])
    row = outbox.enqueue_telegram(db_session, "T", "C", "hi")
    assert row.status == "sent"
    assert pending in db_session.new  # 仍未落库，事务边界没被碰
    db_session.rollback()

    # 入队本身失败（加密炸了）：只记日志、返回 failed 行，不抛给规则执行。
    def _boom(_value):
        raise RuntimeError("encrypt exploded")

    monkeypatch.setattr(outbox, "encrypt_secret", _boom)
    row = outbox.enqueue_telegram(db_session, "T", "C", "hi")
    assert row.status == "failed" and row.id is None
    assert "encrypt exploded" in row.last_error


def test_outbox_mysql_ddl_has_no_text_literal_default():
    """MySQL 不允许 TEXT 列带字面量默认值（ERROR 1101），建表 DDL 钉住。"""
    from sqlalchemy.dialects import mysql
    from sqlalchemy.schema import CreateTable

    from app.models.notification_outbox import NotificationOutbox

    ddl = str(CreateTable(NotificationOutbox.__table__).compile(dialect=mysql.dialect()))
    assert "payload TEXT NOT NULL DEFAULT" not in ddl
    assert "last_error TEXT NOT NULL DEFAULT" not in ddl


def test_alembic_upgrade_head_on_existing_legacy_sqlite(tmp_path):
    """存量库（缺 must_change_password、token 列窄、明文 token、无新权限点）
    直接 upgrade head 应补齐到与两个 20261219 SQL 等价的终态。"""
    alembic = pytest.importorskip("alembic")
    import hashlib
    import sqlite3

    from alembic import command
    from alembic.config import Config

    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE users (id INTEGER PRIMARY KEY, username VARCHAR(64));
        INSERT INTO users VALUES (1, 'admin');
        CREATE TABLE alerts (id INTEGER PRIMARY KEY, title VARCHAR(256), status VARCHAR(32));
        INSERT INTO alerts VALUES (1, 't', 'auto_resolved');
        CREATE TABLE ingest_endpoints (id INTEGER PRIMARY KEY, token VARCHAR(64));
        INSERT INTO ingest_endpoints VALUES (1, 'plain-ingest-token');
        CREATE TABLE remote_hosts (id INTEGER PRIMARY KEY, token VARCHAR(64) NOT NULL);
        INSERT INTO remote_hosts VALUES (1, 'plain-host-token');
        CREATE TABLE system_config (id INTEGER PRIMARY KEY, `key` VARCHAR(128), `value` TEXT,
                                    label VARCHAR(128), description VARCHAR(256), group_name VARCHAR(64));
        INSERT INTO system_config (`key`, `value`) VALUES ('metrics_token', 'plain-metrics');
        CREATE TABLE role_permissions (id INTEGER PRIMARY KEY, role VARCHAR(32) UNIQUE,
                                       permissions TEXT, updated_at DATETIME, updated_by VARCHAR(64));
        INSERT INTO role_permissions (role, permissions, updated_by)
            VALUES ('sys_admin', 'manage_accounts,manage_system,operate', 'admin');
        CREATE TABLE rule_execution_logs (id INTEGER PRIMARY KEY, rule_id INTEGER, executed_at DATETIME);
        """
    )
    conn.commit()
    conn.close()

    cfg = Config("alembic.ini")
    cfg.set_main_option("script_location", "alembic")
    cfg.cmd_opts = type("O", (), {"x": [f"dburl=sqlite:///{db_path}"]})()
    command.upgrade(cfg, "head")
    command.upgrade(cfg, "head")  # 幂等

    conn = sqlite3.connect(db_path)
    user_cols = {r[1] for r in conn.execute("PRAGMA table_info(users)")}
    assert "must_change_password" in user_cols
    assert conn.execute("SELECT must_change_password FROM users WHERE id=1").fetchone()[0] in (0, False)
    alert_cols = {r[1] for r in conn.execute("PRAGMA table_info(alerts)")}
    assert {"assignee", "due_at", "resolved_by", "resolution_reason"} <= alert_cols
    assert conn.execute("SELECT resolved_by FROM alerts WHERE id=1").fetchone()[0] == "system"
    expect = lambda plain: "sha256:" + hashlib.sha256(plain.encode()).hexdigest()
    assert conn.execute("SELECT token FROM ingest_endpoints WHERE id=1").fetchone()[0] == expect("plain-ingest-token")
    assert conn.execute("SELECT token FROM remote_hosts WHERE id=1").fetchone()[0] == expect("plain-host-token")
    assert conn.execute(
        "SELECT `value` FROM system_config WHERE `key`='metrics_token'"
    ).fetchone()[0] == expect("plain-metrics")
    assert conn.execute(
        "SELECT `value` FROM system_config WHERE `key`='es_verify_certs'"
    ).fetchone()[0] == "true"
    perms = dict(conn.execute("SELECT role, permissions FROM role_permissions"))
    assert {"execute_scripts", "manage_scripts", "block_ip"} <= set(perms["sys_admin"].split(","))
    assert "execute_scripts" in perms["sec_admin"].split(",")
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "notification_outbox" in tables
    conn.close()


def test_alembic_explicit_dburl_works_without_app_secrets(tmp_path):
    """-x dburl 时不该被应用密钥校验挡住（离线/一次性迁移）。"""
    pytest.importorskip("alembic")
    import os
    import subprocess
    import sys

    db_path = tmp_path / "offline.db"
    env = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", "")}
    proc = subprocess.run(
        [sys.executable, "-m", "alembic", "-x", f"dburl=sqlite:///{db_path}",
         "upgrade", "head"],
        capture_output=True, text=True, env=env, timeout=120,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert db_path.exists()
