"""第四轮评审 P2：时间戳时区统一 + 定时报告执行心跳。

时区：库内 naive 时间一律北京时间。无时区 .timestamp() / 无参
astimezone() 跟宿主机 TZ，UTC 宿主机上同一北京时间会偏 8 小时。
下面在 TZ=UTC 与 TZ=Asia/Shanghai 下断言同一北京时间得到同一
epoch / 同一展示。

心跳：scheduled_report_runs.heartbeat_at 执行期间线程定期刷新；
原子回收只回收心跳失效（或超最大运行时间）者，心跳有效不回收。
"""
import os
import time as time_mod
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

from app.models.scheduled_report_run import ScheduledReportRun
from app.services import scheduled_report as sr
from app.utils.timezone import local_now, to_local, to_utc

REPO = Path(__file__).resolve().parents[2]
BEIJING = datetime(2026, 12, 30, 9, 0, 0)  # naive 北京时间
EXPECTED_EPOCH = int(datetime(2026, 12, 30, 1, 0, 0,
                              tzinfo=timezone.utc).timestamp())
NOW = datetime(2026, 12, 30, 9, 5)


@pytest.fixture(params=["UTC", "Asia/Shanghai"])
def host_tz(request):
    if not hasattr(time_mod, "tzset"):
        pytest.skip("平台无 tzset")
    old = os.environ.get("TZ")
    os.environ["TZ"] = request.param
    time_mod.tzset()
    try:
        yield request.param
    finally:
        if old is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = old
        time_mod.tzset()


# ── 时区 ──────────────────────────────────────────────────────────────

def test_beijing_naive_epoch_same_under_any_host_tz(host_tz):
    assert int(to_utc(BEIJING).timestamp()) == EXPECTED_EPOCH
    # aware UTC -> naive 北京时间往返一致
    assert to_local(datetime(2026, 12, 30, 1, 0, tzinfo=timezone.utc)) == BEIJING


def test_metric_row_epoch_ms_beijing_anchored(host_tz):
    from app.services.metric_rule_engine import MetricConfig, build_metric_row
    cfg = MetricConfig(promql="up", operator=">", threshold=0,
                       duration_seconds=300)
    row = build_metric_row(cfg, {"instance": "web-01"}, "k", 1.0,
                           breach_since=BEIJING - timedelta(minutes=5),
                           now=BEIJING)
    assert row["end_time"] == EXPECTED_EPOCH * 1000
    assert row["start_time"] == (EXPECTED_EPOCH - 300) * 1000


def test_scheduler_status_last_success_epoch_beijing(host_tz):
    from app.services.scheduler_status import render_prometheus_text
    snap = {"heartbeat_age_seconds": 1, "last_activity_age_seconds": 1,
            "running": True, "jobs": [{
                "rule_id": 7, "last_status": "success",
                "last_run": "2026-12-30 09:00:00",
                "duration_ms": 100, "consecutive_failures": 0}],
            "stale_rules": 0, "counts_24h": {}}
    text = render_prometheus_text(snap)
    assert f'rule_last_success_timestamp{{rule_id="7"}} {EXPECTED_EPOCH}' in text


def test_remote_sent_at_aware_converted_to_beijing(host_tz):
    from app.api.remote import _parse_sent_at
    assert _parse_sent_at("2026-12-30T01:00:00Z") == BEIJING
    assert _parse_sent_at("2026-12-30T09:00:00+08:00") == BEIJING
    # naive 按约定已是北京时间，原样保留
    assert _parse_sent_at("2026-12-30T09:00:00") == BEIJING


def test_cron_preview_is_beijing_time(host_tz):
    from app.services.rule_runner import preview_schedule
    runs = preview_schedule("cron", "0 9 * * *", count=3)["next_runs"]
    assert len(runs) == 3
    assert all(r.endswith("09:00:00") for r in runs), runs


def test_stamp_age_handles_aware_iso(host_tz):
    from app.services.scheduler_status import stamp_age_seconds
    from app.utils.timezone import utc_now
    stamp = (utc_now() - timedelta(seconds=60)).isoformat()
    age = stamp_age_seconds(stamp)
    assert age is not None and 55 <= age <= 70


def test_report_monitoring_window_end_epoch_beijing(host_tz, db_session):
    captured = {}

    def fake_metrics(db, end_ts, window):
        captured["end_ts"] = end_ts
        return [], "", None

    from app.api.reports import generate_inspection_report
    with patch("app.api.reports._compute_server_metrics", fake_metrics):
        generate_inspection_report(
            db_session, created_by="admin", date="2026-12-29",
            include_addresses=False, include_monitoring=True)
    # 2026-12-29 23:59:59 北京时间
    expected = int(datetime(2026, 12, 29, 15, 59, 59,
                            tzinfo=timezone.utc).timestamp())
    assert captured["end_ts"] == expected


def test_no_bare_timestamp_or_astimezone_in_scope_files():
    scope = [
        "backend/app/api/reports.py",
        "backend/app/services/metric_rule_engine.py",
        "backend/app/services/scheduler_status.py",
        "backend/app/api/remote.py",
        "backend/app/services/rule_runner.py",
        "backend/app/services/scheduled_report.py",
    ]
    for rel in scope:
        lines = (REPO / rel).read_text().splitlines()
        for i, line in enumerate(lines):
            code = line.split("#", 1)[0]
            assert ".astimezone()" not in code, (rel, line)
            if ".timestamp()" in code:
                # to_utc(...) 可跨行：往前看两行内须有 to_utc 定锚
                window = "\n".join(lines[max(0, i - 2):i + 1])
                assert "to_utc" in window, (rel, line)


# ── 心跳 ──────────────────────────────────────────────────────────────

def _save_schedule(db):
    sr.save_config(db, {"enabled": True, "frequency": "daily", "weekday": 1,
                        "run_time": "09:00", "range_days": 1, "channels": []})


def _running(db, *, started_at, heartbeat_at):
    row = ScheduledReportRun(
        claim_key="scheduled:default:2026-12-30", plan_key="default",
        run_date="2026-12-30", trigger="scheduled", status="running",
        started_at=started_at, heartbeat_at=heartbeat_at)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def _run(db):
    with patch("app.api.reports._compute_server_metrics",
               return_value=([], "", None)):
        return sr.run_scheduled_report(db, now=NOW)


def test_fresh_heartbeat_long_running_not_reclaimed(db_session):
    """started 3 小时前但心跳新鲜 = 长任务还活着，不回收不重跑。"""
    _save_schedule(db_session)
    row = _running(db_session, started_at=NOW - timedelta(hours=3),
                   heartbeat_at=NOW - timedelta(seconds=30))
    assert _run(db_session)["status"] == "skipped"
    db_session.refresh(row)
    assert row.status == "running"
    assert row.started_at == NOW - timedelta(hours=3)


def test_stale_heartbeat_reclaimed_atomically(db_session):
    """心跳失效（>5 分钟未刷新）即使 started 不久也回收重跑。"""
    _save_schedule(db_session)
    row = _running(db_session, started_at=NOW - timedelta(minutes=30),
                   heartbeat_at=NOW - timedelta(minutes=10))
    assert _run(db_session)["status"] == "archived"
    db_session.refresh(row)
    assert row.status == "archived"
    assert row.started_at == NOW
    assert row.heartbeat_at == NOW


def test_fresh_heartbeat_over_max_runtime_reclaimed(db_session):
    """心跳新鲜但超过最大运行时间（主执行挂死、心跳线程独活）仍回收。"""
    _save_schedule(db_session)
    row = _running(
        db_session,
        started_at=NOW - timedelta(seconds=sr.MAX_RUNNING_SECONDS + 60),
        heartbeat_at=NOW - timedelta(seconds=30))
    assert _run(db_session)["status"] == "archived"
    db_session.refresh(row)
    assert row.started_at == NOW


def test_null_heartbeat_falls_back_to_started_at(db_session):
    """存量行 heartbeat_at 为 NULL 时按 started_at 判存活。"""
    _save_schedule(db_session)
    row = _running(db_session, started_at=NOW - timedelta(minutes=1),
                   heartbeat_at=None)
    assert _run(db_session)["status"] == "skipped"  # 刚开始，视为活着
    row.started_at = NOW - timedelta(hours=3)
    db_session.commit()
    assert _run(db_session)["status"] == "archived"  # 久无心跳，回收


def test_heartbeat_thread_refreshes_during_execution(db_session):
    past = local_now() - timedelta(minutes=10)
    row = _running(db_session, started_at=past, heartbeat_at=past)
    with sr._run_heartbeat(db_session, row, interval=0.05):
        time_mod.sleep(0.25)
    db_session.expire_all()
    refreshed = db_session.get(ScheduledReportRun, row.id)
    assert refreshed.heartbeat_at > past
    assert abs((local_now() - refreshed.heartbeat_at).total_seconds()) < 60
    # 退出后线程停下，心跳不再前进
    stopped_at = refreshed.heartbeat_at
    time_mod.sleep(0.2)
    db_session.expire_all()
    assert db_session.get(ScheduledReportRun, row.id).heartbeat_at == stopped_at


def test_touch_heartbeat_ownership_guard(db_session):
    from sqlalchemy.orm import sessionmaker
    factory = sessionmaker(bind=db_session.get_bind())
    row = _running(db_session, started_at=NOW, heartbeat_at=NOW)
    # 所有权不符（占位已被回收重跑，started_at 变了）→ 不续命
    assert sr._touch_heartbeat(factory, row.id,
                               NOW - timedelta(hours=1), now=NOW) is False
    db_session.refresh(row)
    assert row.heartbeat_at == NOW
    # 本执行 → 刷新
    later = NOW + timedelta(seconds=30)
    assert sr._touch_heartbeat(factory, row.id, NOW, now=later) is True
    db_session.refresh(row)
    assert row.heartbeat_at == later
    # 已结束 → 不再刷新
    row.status = "archived"
    db_session.commit()
    assert sr._touch_heartbeat(factory, row.id, NOW, now=later) is False


def test_finish_run_does_not_overwrite_reclaimed_run(db_session):
    row = _running(db_session, started_at=NOW, heartbeat_at=NOW)
    # 占位已被回收：DB 里 started_at 是新执行的
    row.started_at = NOW + timedelta(hours=7)
    db_session.commit()
    stale_owner = ScheduledReportRun(id=row.id, started_at=NOW)
    sr._finish_run(db_session, stale_owner, NOW + timedelta(hours=7),
                   "failed", "旧执行收尾")
    db_session.refresh(row)
    assert row.status == "running"
    assert row.detail in (None, "")


def test_heartbeat_column_in_model_migration_init_and_schema_check():
    assert "heartbeat_at" in ScheduledReportRun.__table__.columns
    migration = (REPO / "backend/migrations"
                 / "20261231_scheduled_report_heartbeat.sql").read_text()
    assert "ADD COLUMN heartbeat_at" in migration
    assert "information_schema.COLUMNS" in migration  # 幂等
    init_sql = (REPO / "docs/mysql_init_dashboard.sql").read_text()
    assert "heartbeat_at DATETIME" in init_sql
    check_sql = (REPO / "scripts/check_mysql_schema.sql").read_text()
    assert "('scheduled_report_runs','heartbeat_at'" in check_sql
