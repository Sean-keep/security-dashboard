"""巡检报告定时执行：到期触发、发送选择、失败记录、密钥不可看。"""
from datetime import datetime
from unittest.mock import MagicMock, patch

from app.models.inspection_report import InspectionReport
from app.services import scheduled_report as sr


def _save(db, **kw):
    base = {"enabled": True, "frequency": "daily", "run_time": "09:00",
            "range_days": 1, "channels": []}
    base.update(kw)
    return sr.save_config(db, base)


def test_due_logic(db_session):
    cfg = dict(sr.DEFAULTS, enabled=True, run_time="09:00")
    assert not sr.is_due(cfg, datetime(2026, 12, 30, 8, 59))
    assert sr.is_due(cfg, datetime(2026, 12, 30, 9, 0))
    cfg["last_run_date"] = "2026-12-30"
    assert not sr.is_due(cfg, datetime(2026, 12, 30, 10, 0))
    cfg = dict(sr.DEFAULTS, enabled=True, frequency="weekly", weekday=3,
               run_time="09:00")
    # 2026-12-30 是周三
    assert sr.is_due(cfg, datetime(2026, 12, 30, 9, 30))
    assert not sr.is_due(cfg, datetime(2026, 12, 31, 9, 30))


def test_archive_only(db_session):
    _save(db_session)
    with patch("app.api.reports._compute_server_metrics",
               return_value=([], "", "未连接")):
        result = sr.run_scheduled_report(db_session, now=datetime(2026, 12, 30, 9, 5))
    assert result["status"] == "archived"
    rec = db_session.query(InspectionReport).one()
    assert rec.source == "scheduled"
    assert rec.delivery_status == "archived"
    assert rec.report_date == "2026-12-29"
    # 同一天不重复跑
    again = sr.run_scheduled_report(db_session, now=datetime(2026, 12, 30, 10, 0))
    assert again["status"] == "skipped"


def test_telegram_and_email(db_session):
    _save(db_session, channels=["telegram", "email"], tg_chat_id="-1001",
          tg_bot_token="123:abc", email_recipients=["ops@example.com"],
          smtp_host="smtp.example.com", smtp_user="bot@example.com",
          smtp_password="secret-pw")
    state = sr.config_state(db_session)
    assert state["tg_bot_token_set"] and state["smtp_password_set"]
    assert "123:abc" not in str(state) and "secret-pw" not in str(state)
    fake_smtp = MagicMock()
    with patch("app.api.reports._compute_server_metrics",
               return_value=([], "", None)), \
         patch.object(sr, "_send_telegram_document", return_value=MagicMock(status="sent")) as tg, \
         patch("smtplib.SMTP_SSL", return_value=fake_smtp):
        result = sr.run_scheduled_report(db_session, now=datetime(2026, 12, 30, 9, 5))
    assert result["status"] == "sent"
    tg.assert_called_once()
    fake_smtp.login.assert_called_once_with("bot@example.com", "secret-pw")
    msg = fake_smtp.send_message.call_args[0][0]
    assert msg["To"] == "ops@example.com"
    assert any(a.get_filename().endswith(".docx") for a in msg.iter_attachments())


def test_send_failure_recorded(db_session):
    _save(db_session, channels=["email"], email_recipients=["ops@example.com"],
          smtp_host="smtp.example.com", smtp_user="bot@example.com")
    with patch("app.api.reports._compute_server_metrics",
               return_value=([], "", None)), \
         patch("smtplib.SMTP_SSL", side_effect=OSError("connect refused")):
        result = sr.run_scheduled_report(db_session, now=datetime(2026, 12, 30, 9, 5))
    assert result["status"] == "failed"
    rec = db_session.query(InspectionReport).one()
    assert rec.delivery_status == "failed"
    assert "邮箱发送失败" in rec.delivery_detail
    cfg = sr.get_config(db_session)
    assert cfg["last_status"] == "failed" and cfg["last_error"]


def test_generation_failure_recorded(db_session):
    _save(db_session)
    with patch("app.api.reports.generate_inspection_report",
               side_effect=RuntimeError("boom")):
        result = sr.run_scheduled_report(db_session, now=datetime(2026, 12, 30, 9, 5))
    assert result["status"] == "failed"
    cfg = sr.get_config(db_session)
    assert cfg["last_status"] == "failed"
    assert "boom" in cfg["last_error"]


def test_save_validation(db_session):
    try:
        sr.save_config(db_session, {"enabled": True, "channels": ["email"]})
        raise AssertionError("should reject")
    except sr.ScheduledReportError as exc:
        assert "收件邮箱" in str(exc)
