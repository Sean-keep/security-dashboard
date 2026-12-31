"""第二轮复审整改 C：报告模板权限、发送配置权限、定时执行占位、
调度器锁 fail-closed。

- 模板含 script_ids 保存需 execute_scripts（定时自动执行的已授权
  清单），run-now 含脚本再校验；报告只执行 is_active 脚本，
  停用/删除跳过。
- SMTP/TG Token/收件人/发送渠道改动需 manage_system，operate
  只能改启用/周期/时间/范围（未改动的回传不算越权）。
- 定时执行记录表 claim_key 原子占位防并发，running 心跳失效回收
  （心跳新鲜不回收，见 test_review4_timezone_heartbeat），
  手动 run-now 与定时分开记账、不更新 last_run_date。
- 调度器锁出错默认 fail-closed 待机，显式配置才 fail-open；
  状态页显示锁失败原因；持锁连接失效重新抢锁。
"""
import json
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch

from app.models.scheduled_report_run import ScheduledReportRun
from app.models.script import Script
from app.services import scheduled_report as sr
from tests.conftest import login_headers

NOW = datetime(2026, 12, 30, 9, 5)


def _script(db, name="probe", is_active=True, content="print('ran')"):
    s = Script(name=name, script_type="python", content=content,
               is_active=is_active)
    db.add(s)
    db.commit()
    db.refresh(s)
    return s


def _save_template(client, headers, script_ids):
    return client.put("/api/reports/summary-template", headers=headers, json={
        "template": "速览",
        "config": {"script_ids": script_ids, "endpoint_ids": [],
                   "include_addresses": False, "include_monitoring": False,
                   "section_order": []},
    })


def _schedule_payload(**kw):
    base = {"enabled": True, "frequency": "daily", "weekday": 1,
            "run_time": "09:00", "range_days": 1, "channels": [],
            "tg_chat_id": "", "email_recipients": [], "smtp_host": "",
            "smtp_port": 465, "smtp_user": "", "smtp_from": "",
            "smtp_use_ssl": True}
    base.update(kw)
    return base


# ── 1. 报告模板权限 ────────────────────────────────────────────────

def test_operator_cannot_add_scripts_to_template(client, db_session, operator_user):
    script = _script(db_session)
    h = login_headers(client, "operator", "OperPass1")
    resp = _save_template(client, h, [script.id])
    assert resp.status_code == 403, resp.text
    assert "execute_scripts" in resp.text
    # 不含脚本的模板 operate 照常保存
    resp = _save_template(client, h, [])
    assert resp.status_code == 200, resp.text


def test_template_script_validation(client, db_session):
    active = _script(db_session, "active")
    inactive = _script(db_session, "inactive", is_active=False)
    h = login_headers(client)
    assert _save_template(client, h, [active.id]).status_code == 200
    # 本接口沿用 Response(code=400) 约定（HTTP 200 + code 字段）
    resp = _save_template(client, h, [inactive.id])
    assert resp.json()["code"] == 400 and "已停用" in resp.text
    resp = _save_template(client, h, [999999])
    assert resp.json()["code"] == 400 and "不存在" in resp.text


def test_operator_run_now_with_template_scripts_rejected(
        client, db_session, operator_user):
    script = _script(db_session)
    admin_h = login_headers(client)
    assert _save_template(client, admin_h, [script.id]).status_code == 200
    assert client.put("/api/reports/schedule", headers=admin_h,
                      json=_schedule_payload()).status_code == 200
    op_h = login_headers(client, "operator", "OperPass1")
    resp = client.post("/api/reports/schedule/run-now", headers=op_h, json={})
    assert resp.status_code == 403, resp.text
    assert "execute_scripts" in resp.text
    # 持 execute_scripts 的管理员可以立即执行
    resp = client.post("/api/reports/schedule/run-now", headers=admin_h, json={})
    assert resp.status_code == 200, resp.text


def test_operator_run_now_without_scripts_ok(client, db_session, operator_user):
    admin_h = login_headers(client)
    assert _save_template(client, admin_h, []).status_code == 200
    assert client.put("/api/reports/schedule", headers=admin_h,
                      json=_schedule_payload()).status_code == 200
    op_h = login_headers(client, "operator", "OperPass1")
    resp = client.post("/api/reports/schedule/run-now", headers=op_h, json={})
    assert resp.status_code == 200, resp.text


def test_report_only_runs_active_scripts(client, db_session):
    from app.models.script_run import ScriptRunLog

    active = _script(db_session, "active", content="print('active-ran')")
    inactive = _script(db_session, "inactive", is_active=False,
                       content="print('inactive-ran')")
    h = login_headers(client)
    resp = client.post("/api/reports/inspection", headers=h, json={
        "script_ids": [active.id, inactive.id, 999999],
        "include_addresses": False, "include_monitoring": False})
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]
    assert data["script_count"] == 1
    assert data["scripts"][0]["name"] == "active"
    skipped = {s["id"]: s["reason"] for s in data["skipped_scripts"]}
    assert skipped[inactive.id] == "脚本已停用"
    assert skipped[999999] == "脚本已删除"
    runs = db_session.query(ScriptRunLog).all()
    assert [r.script_id for r in runs] == [active.id]


def test_scheduled_skips_deactivated_template_script(db_session):
    script = _script(db_session)
    from app.models.config import SystemConfig
    db_session.add(SystemConfig(
        key="report_template", group_name="report",
        value=json.dumps({"summary_text": "速览", "config": {
            "script_ids": [script.id], "include_addresses": False,
            "include_monitoring": False}})))
    sr.save_config(db_session, _schedule_payload())
    script.is_active = False
    db_session.commit()
    result = sr.run_scheduled_report(db_session, now=NOW)
    assert result["status"] == "archived"
    from app.models.inspection_report import InspectionReport
    rec = db_session.query(InspectionReport).one()
    assert rec.script_count == 0


# ── 1b. 发送配置 manage_system ─────────────────────────────────────

def test_operator_cannot_change_sending_config(client, db_session, operator_user):
    admin_h = login_headers(client)
    assert client.put("/api/reports/schedule", headers=admin_h,
                      json=_schedule_payload()).status_code == 200
    op_h = login_headers(client, "operator", "OperPass1")
    # 改收件人 / 填 TG Token / 改渠道 / 改 SMTP 都需 manage_system
    for payload in (
        _schedule_payload(email_recipients=["evil@example.com"]),
        _schedule_payload(tg_bot_token="123:evil"),
        _schedule_payload(channels=["telegram"], tg_chat_id="-1"),
        _schedule_payload(smtp_host="smtp.evil.example.com"),
        _schedule_payload(smtp_password="evil-pw"),
    ):
        resp = client.put("/api/reports/schedule", headers=op_h, json=payload)
        assert resp.status_code == 403, (payload, resp.text)
        assert "manage_system" in resp.text
    # 只改时间（发送配置原样回传）operate 可以
    resp = client.put("/api/reports/schedule", headers=op_h,
                      json=_schedule_payload(run_time="10:30"))
    assert resp.status_code == 200, resp.text
    # 管理员（manage_system）改收件人可以
    resp = client.put("/api/reports/schedule", headers=admin_h, json=_schedule_payload(
        run_time="10:30", channels=["email"],
        email_recipients=["ops@example.com"],
        smtp_host="smtp.example.com", smtp_user="bot@example.com"))
    assert resp.status_code == 200, resp.text


# ── 4. 定时执行占位 ────────────────────────────────────────────────

def _save_schedule(db):
    sr.save_config(db, _schedule_payload())


def test_manual_run_does_not_skip_scheduled(db_session):
    _save_schedule(db_session)
    with patch("app.api.reports._compute_server_metrics",
               return_value=([], "", None)):
        manual = sr.run_scheduled_report(db_session, now=NOW, force=True,
                                         triggered_by="operator")
        assert manual["status"] == "archived" and manual["trigger"] == "manual"
        # 手动不更新 last_run_date
        assert sr.get_config(db_session)["last_run_date"] == ""
        # 当天定时照常执行
        scheduled = sr.run_scheduled_report(
            db_session, now=NOW + timedelta(minutes=5))
        assert scheduled["status"] == "archived"
        assert scheduled["trigger"] == "scheduled"
        assert sr.get_config(db_session)["last_run_date"] == "2026-12-30"
        # 定时同一天不重复；手动可再跑
        again = sr.run_scheduled_report(db_session, now=NOW + timedelta(hours=1))
        assert again["status"] == "skipped"
        manual2 = sr.run_scheduled_report(
            db_session, now=NOW + timedelta(hours=1), force=True)
        assert manual2["status"] == "archived"
    runs = db_session.query(ScheduledReportRun).order_by(
        ScheduledReportRun.id).all()
    assert [r.trigger for r in runs] == ["manual", "scheduled", "manual"]
    assert all(r.status == "archived" for r in runs)


def test_claim_blocks_concurrent_scheduled(db_session):
    _save_schedule(db_session)
    # 已有心跳新鲜的 running 占位（另一实例正在跑）→ 跳过，不重复执行
    db_session.add(ScheduledReportRun(
        claim_key="scheduled:default:2026-12-30", plan_key="default",
        run_date="2026-12-30", trigger="scheduled", status="running",
        started_at=NOW - timedelta(minutes=10),
        heartbeat_at=NOW - timedelta(seconds=30)))
    db_session.commit()
    result = sr.run_scheduled_report(db_session, now=NOW)
    assert result["status"] == "skipped"
    from app.models.inspection_report import InspectionReport
    assert db_session.query(InspectionReport).count() == 0


def test_stale_running_claim_recovered(db_session):
    _save_schedule(db_session)
    stale = ScheduledReportRun(
        claim_key="scheduled:default:2026-12-30", plan_key="default",
        run_date="2026-12-30", trigger="scheduled", status="running",
        started_at=NOW - timedelta(hours=3))
    db_session.add(stale)
    db_session.commit()
    with patch("app.api.reports._compute_server_metrics",
               return_value=([], "", None)):
        result = sr.run_scheduled_report(db_session, now=NOW)
    assert result["status"] == "archived"
    db_session.refresh(stale)
    assert stale.status == "archived"
    assert stale.started_at == NOW
    # 回收重跑后同一天不再重复
    assert sr.run_scheduled_report(
        db_session, now=NOW + timedelta(hours=1))["status"] == "skipped"


def test_finished_claim_not_rerun(db_session):
    _save_schedule(db_session)
    db_session.add(ScheduledReportRun(
        claim_key="scheduled:default:2026-12-30", plan_key="default",
        run_date="2026-12-30", trigger="scheduled", status="failed",
        started_at=NOW - timedelta(hours=5),
        finished_at=NOW - timedelta(hours=5)))
    db_session.commit()
    assert sr.run_scheduled_report(db_session, now=NOW)["status"] == "skipped"


# ── 3. 调度器锁 fail-closed ────────────────────────────────────────

def _fake_mysql_engine(get_lock_result=None, side_effect=None):
    conn = MagicMock()
    if side_effect is not None:
        conn.execute.side_effect = side_effect
    else:
        conn.execute.return_value.scalar.return_value = get_lock_result
    engine = MagicMock()
    engine.dialect.name = "mysql"
    engine.connect.return_value = conn
    return engine, conn


def _lock_service(monkeypatch):
    from app.services import scheduler_service as ss

    svc = ss.SchedulerService()
    stamps = []
    monkeypatch.setattr(
        svc, "_stamp_lock_status",
        lambda state, error="": stamps.append((state, error)) or
        setattr(svc, "_lock_state", state) or setattr(svc, "_lock_error", error))
    return ss, svc, stamps


def test_scheduler_lock_error_fail_closed(monkeypatch):
    from app.core.config import settings

    ss, svc, stamps = _lock_service(monkeypatch)
    engine, _ = _fake_mysql_engine(side_effect=RuntimeError("conn refused"))
    monkeypatch.setattr(ss, "engine", engine)
    monkeypatch.setattr(settings, "SCHEDULER_LOCK_FAIL_OPEN", False)
    assert svc._acquire_instance_lock() is False
    assert svc._lock_state == "error"
    assert "conn refused" in svc._lock_error
    assert svc._lock_conn is None


def test_scheduler_lock_error_fail_open_only_when_configured(monkeypatch):
    from app.core.config import settings

    ss, svc, stamps = _lock_service(monkeypatch)
    engine, _ = _fake_mysql_engine(side_effect=RuntimeError("conn refused"))
    monkeypatch.setattr(ss, "engine", engine)
    monkeypatch.setattr(settings, "SCHEDULER_LOCK_FAIL_OPEN", True)
    assert svc._acquire_instance_lock() is True
    assert svc._lock_state == "fail_open"


def test_scheduler_lock_held_by_other_standby(monkeypatch):
    ss, svc, stamps = _lock_service(monkeypatch)
    engine, conn = _fake_mysql_engine(get_lock_result=0)
    monkeypatch.setattr(ss, "engine", engine)
    assert svc._acquire_instance_lock() is False
    assert svc._lock_state == "standby"
    conn.close.assert_called()


def test_scheduler_lock_null_result_is_error(monkeypatch):
    from app.core.config import settings

    ss, svc, stamps = _lock_service(monkeypatch)
    engine, _ = _fake_mysql_engine(get_lock_result=None)
    monkeypatch.setattr(ss, "engine", engine)
    monkeypatch.setattr(settings, "SCHEDULER_LOCK_FAIL_OPEN", False)
    assert svc._acquire_instance_lock() is False
    assert svc._lock_state == "error"


def test_scheduler_lock_watchdog_reacquires_or_stands_by(monkeypatch):
    ss, svc, stamps = _lock_service(monkeypatch)
    svc._lock_conn = MagicMock()
    monkeypatch.setattr(svc, "verify_instance_lock", lambda: False)
    monkeypatch.setattr(svc, "_release_instance_lock",
                        lambda: setattr(svc, "_lock_conn", None))
    # 重新抢到 → 继续跑，不停调度
    monkeypatch.setattr(svc, "_acquire_instance_lock", lambda: True)
    svc._scheduler = MagicMock(running=True)
    svc._lock_watchdog()
    svc._scheduler.shutdown.assert_not_called()
    # 抢不到 → 停本实例待机，避免拿失效锁双跑
    svc._lock_conn = MagicMock()
    monkeypatch.setattr(svc, "_acquire_instance_lock", lambda: False)
    svc._lock_watchdog()
    svc._scheduler.shutdown.assert_called_once_with(wait=False)


def test_scheduler_status_shows_lock_error(db_session):
    from app.models.config import SystemConfig
    from app.services.scheduler_status import scheduler_snapshot
    from app.utils.timezone import local_now

    now_iso = local_now().isoformat(timespec="seconds")
    db_session.add(SystemConfig(
        key="scheduler_lock_status", group_name="runtime",
        value=json.dumps({"state": "error",
                          "error": "RuntimeError: conn refused",
                          "at": now_iso})))
    db_session.add(SystemConfig(
        key="scheduler_standby_heartbeat", group_name="runtime", value=now_iso))
    db_session.commit()
    snap = scheduler_snapshot(db_session)
    assert snap["lock_state"] == "error"
    assert "conn refused" in snap["lock_error"]
    assert any("单实例锁获取失败" in p and "fail-closed" in p
               for p in snap["problems"])
    assert snap["healthy"] is False


# ── TG Word 文档附件 ───────────────────────────────────────────────

def test_render_docx_is_real_ooxml_without_summary_line():
    import io
    import zipfile

    data = {"report_date": "2026-12-29", "generated_at": "2026-12-30 09:00:00",
            "summary_text": "速览内容", "address_count": 0,
            "servers": [{}] * 8, "script_count": 2,
            "addresses": [], "scripts": [
                {"name": "s1", "exit_code": 0, "stdout": "x" * 5000, "stderr": ""}],
            "ingested": []}
    text = sr.render_report_text(data)
    assert "攻击地址: 0" not in text and "监控服务器: 8" not in text
    blob = sr.render_report_docx(data)
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        assert "[Content_Types].xml" in zf.namelist()
        document = zf.read("word/document.xml").decode("utf-8")
    assert "安全巡检报告" in document and "速览内容" in document
    assert "攻击地址: 0" not in document
    assert sr.report_filename(data).endswith(".docx")
    assert len(sr.report_caption(data)) < 200


def test_send_telegram_document_multipart(monkeypatch):
    from app.services import telegram_notify as tn

    captured = {}

    class _Resp:
        status_code = 200

        def json(self):
            return {"ok": True}

    def _post(url, **kw):
        captured["url"] = url
        captured.update(kw)
        return _Resp()

    monkeypatch.setattr(tn.httpx, "post", _post)
    ok, err = tn.send_telegram_document(
        "tok", "-1001", "巡检报告_2026-12-29.docx", b"PK\x03\x04fake",
        caption="简短说明" * 500, mime_type=sr.DOCX_MIME)
    assert ok and err == ""
    assert captured["url"].endswith("/sendDocument")
    filename, content, mime = captured["files"]["document"]
    assert filename.endswith(".docx") and content.startswith(b"PK")
    assert mime == sr.DOCX_MIME
    assert len(captured["data"]["caption"]) <= 1024
    assert captured["data"]["chat_id"] == "-1001"


def test_tg_document_goes_through_outbox_retry(db_session, monkeypatch):
    """TG 文档入 outbox：首次发送失败留 pending 重试，不丢、不发全文。"""
    from app.models.notification_outbox import NotificationOutbox
    from app.services import telegram_notify as tn

    _save_schedule(db_session)
    sr.save_config(db_session, _schedule_payload(
        channels=["telegram"], tg_chat_id="-1001", tg_bot_token="123:abc"))
    calls = []

    def _fail_document(token, chat_id, filename, content, caption="", mime_type=""):
        calls.append((filename, len(content), caption))
        return False, "network down"

    monkeypatch.setattr(tn, "send_telegram_document", _fail_document)
    with patch("app.api.reports._compute_server_metrics",
               return_value=([], "", None)):
        result = sr.run_scheduled_report(db_session, now=NOW)
    # 入队待重试记 queued，不再假报 sent（P1-17 入队≠送达）
    assert result["status"] == "queued"
    rows = db_session.query(NotificationOutbox).all()
    doc_rows = [r for r in rows if '"kind": "document"' in (r.payload or "")]
    assert len(doc_rows) == 1
    assert doc_rows[0].status == "pending"
    assert doc_rows[0].attempts == 1
    assert doc_rows[0].next_attempt_at is not None
    assert calls and calls[0][0].endswith(".docx")
    assert "完整报告见附件" in calls[0][2]
    # payload 里是文档 base64，不是报告全文文本消息
    assert "content_b64" in doc_rows[0].payload
