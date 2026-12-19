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
    # 到期后重试成功
    row.next_attempt_at = local_now() - timedelta(seconds=1)
    db_session.commit()
    result = process_notification_outbox(db_session)
    assert result == {"processed": 1, "sent": 1, "failed": 0, "deferred": 0}
    db_session.refresh(row)
    assert row.status == "sent" and row.attempts == 2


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
        row.next_attempt_at = local_now() - timedelta(seconds=1)
        db_session.commit()
        process_notification_outbox(db_session)
        db_session.refresh(row)
    assert row.status == "failed"
    assert row.attempts == MAX_ATTEMPTS
    assert row.next_attempt_at is None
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
