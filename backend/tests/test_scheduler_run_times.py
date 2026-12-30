"""执行时间显示回归（2026-12-30）。

1. 巡检报告定时任务的执行时间选择框消失：el-time-picker 没在
   frontend/src/main.js 按需注册，构建不报错、页面上控件直接没了。
2. 调度中心 last/next run 显示 —：load_all_rules 在 start() 之前挂
   job，pending job 的 next_run_time=None 被写回规则表抹掉执行时间，
   reconcile 又因参数没变跳过重挂，永远恢复不了。
"""
from datetime import datetime, timedelta
from pathlib import Path

from sqlalchemy.orm import sessionmaker

from app.models.config import SystemConfig
from app.models.rule import Rule
from app.services.scheduler_status import scheduler_snapshot
from app.utils.timezone import local_now

FRONTEND = Path(__file__).resolve().parents[2] / "frontend"


def _rule(db, **kw):
    rule = Rule(name=kw.pop("name", "r"), schedule_type="interval",
                schedule_value="5 minutes", is_enabled=True, **kw)
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return rule


# ── 1. el-time-picker 注册 ───────────────────────────────────────────
def test_el_time_picker_registered():
    main = (FRONTEND / "src/main.js").read_text(encoding="utf-8")
    assert "ElTimePicker" in main
    comp = (FRONTEND / "src/views/InspectionReport/components"
            "/ScheduledReport.vue").read_text(encoding="utf-8")
    assert "<el-time-picker" in comp and "form.run_time" in comp


# ── 2. pending job 不能抹掉 next_run ─────────────────────────────────
def test_touch_next_run_never_wipes_with_none(db_session, engine, monkeypatch):
    import app.services.scheduler_service as sched_mod

    rule = _rule(db_session, next_run=local_now() + timedelta(minutes=5))
    original = rule.next_run
    monkeypatch.setattr(
        sched_mod, "SessionLocal",
        sessionmaker(autocommit=False, autoflush=False, bind=engine))

    svc = sched_mod.SchedulerService()
    # 未 start 时挂 job（旧启动顺序）→ next_run_time 为 None
    svc.add_rule_job(rule)
    db_session.expire_all()
    assert db_session.query(Rule).get(rule.id).next_run == original

    # load_all_rules 未启动时直接跳过，不挂 pending job
    svc2 = sched_mod.SchedulerService()
    svc2.load_all_rules()
    assert svc2.scheduler.get_jobs() == []


def test_next_run_written_after_start(db_session, engine, monkeypatch, tmp_path):
    import app.services.scheduler_service as sched_mod

    rule = _rule(db_session, next_run=None)
    monkeypatch.setattr(
        sched_mod, "SessionLocal",
        sessionmaker(autocommit=False, autoflush=False, bind=engine))
    monkeypatch.setattr(sched_mod.settings, "SCHEDULER_LOCK_FILE",
                        str(tmp_path / "scheduler.lock"))
    svc = sched_mod.SchedulerService()
    try:
        assert svc.start() is True
        svc.load_all_rules()
        db_session.expire_all()
        nxt = db_session.query(Rule).get(rule.id).next_run
        assert nxt is not None
        # naive 北京时间、约 5 分钟后
        assert nxt.tzinfo is None
        assert abs((nxt - local_now()).total_seconds() - 300) < 60
    finally:
        svc.stop()


# ── 3. 快照：next_run 缺失推算展示、last_run 兜底、待机提示 ─────────
def test_snapshot_estimates_next_run_and_falls_back_last(db_session):
    last = local_now() - timedelta(minutes=3)
    _rule(db_session, next_run=None, last_run=last)
    snap = scheduler_snapshot(db_session)
    job = next(j for j in snap["jobs"] if j["rule_id"] is not None)
    assert job["next_run"]  # 不再是空白 —
    assert job["next_run_estimated"] is True
    assert job["last_run"] == last.strftime("%Y-%m-%d %H:%M:%S")


def test_snapshot_standby_problem(db_session):
    db_session.add(SystemConfig(
        key="scheduler_standby_heartbeat",
        value=local_now().isoformat(timespec="seconds"),
        label="x", group_name="runtime"))
    db_session.commit()
    snap = scheduler_snapshot(db_session)
    assert snap["standby"] is True
    assert any("待机" in p for p in snap["problems"])
