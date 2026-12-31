"""Scheduler status snapshot + Prometheus text export.

Extracted from ``app.main`` (which had grown past 550 lines). The snapshot
is shared by ``GET /api/scheduler/status``, ``/api/scheduler/health`` and
``/metrics`` so the three can never drift apart.

Performance: the old implementation loaded **every** execution log of every
enabled rule and scanned them in Python (metric rules write one row per
minute, so this grew without bound). Now a window function keeps only the
most recent ``RECENT_LOGS_PER_RULE`` rows per rule — enough for last-run
info and a bounded consecutive-failure streak — backed by the composite
index ``ix_rule_execution_logs_rule_executed (rule_id, executed_at)``.
Window functions work on SQLite and MySQL 8.
"""
from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timedelta
from typing import List, Optional

from sqlalchemy import func

from app.core.logging import get_logger
from app.utils.timezone import format_dt, local_now, to_local, to_utc

logger = get_logger(__name__)

# Bounded look-back per rule for last-run + consecutive-failure streak.
RECENT_LOGS_PER_RULE = 50


def stamp_age_seconds(value: str) -> Optional[int]:
    """ISO 时间戳距今多少秒。解析失败 / 空 → None。"""
    if not value:
        return None
    try:
        ts = datetime.fromisoformat(value)
        # 带时区的 ISO 先换算成 naive 北京时间再与 local_now 相减；
        # naive 按库内约定本就是北京时间，to_local 原样返回。
        # （旧写法 aware-naive 相减抛 TypeError 被吞，心跳年龄恒为 None。）
        return max(0, int((local_now() - to_local(ts)).total_seconds()))
    except (ValueError, TypeError):
        return None


def _recent_logs_by_rule(db, rule_ids) -> dict:
    """{rule_id: [logs newest-first, at most RECENT_LOGS_PER_RULE]} in ONE query."""
    from app.models.execution_log import RuleExecutionLog

    if not rule_ids:
        return {}
    rn = func.row_number().over(
        partition_by=RuleExecutionLog.rule_id,
        order_by=(RuleExecutionLog.executed_at.desc(), RuleExecutionLog.id.desc()),
    ).label("rn")
    subq = (
        db.query(RuleExecutionLog.id.label("id"), rn)
        .filter(RuleExecutionLog.rule_id.in_(rule_ids))
        .subquery()
    )
    rows = (
        db.query(RuleExecutionLog)
        .join(subq, RuleExecutionLog.id == subq.c.id)
        .filter(subq.c.rn <= RECENT_LOGS_PER_RULE)
        .order_by(
            RuleExecutionLog.rule_id.asc(),
            RuleExecutionLog.executed_at.desc(),
            RuleExecutionLog.id.desc(),
        )
        .all()
    )
    by_rule: dict = {}
    for row in rows:
        by_rule.setdefault(row.rule_id, []).append(row)
    return by_rule


def scheduler_snapshot(db) -> dict:
    """调度器状态一次算完：心跳、任务、最近执行、毛病清单。"""
    from app.models.config import SystemConfig
    from app.models.rule import Rule
    from app.models.execution_log import RuleExecutionLog
    from app.services.scheduler_service import (
        HEARTBEAT_STALE_SECONDS, LOCK_STATUS_KEY, STANDBY_KEY)

    stamps = {
        r.key: (r.value or "")
        for r in db.query(SystemConfig)
        .filter(SystemConfig.key.in_(
            ["scheduler_heartbeat", "scheduler_last_activity", STANDBY_KEY,
             LOCK_STATUS_KEY]))
        .all()
    }
    # 单实例锁状态（held/standby/error/fail_open + 失败原因）：锁
    # fail-closed 待机时状态页必须说清为什么没跑，不能只显示心跳过期。
    lock_state, lock_error, lock_at = "", "", ""
    if stamps.get(LOCK_STATUS_KEY):
        try:
            import json as _json

            parsed = _json.loads(stamps[LOCK_STATUS_KEY])
            lock_state = str(parsed.get("state") or "")
            lock_error = str(parsed.get("error") or "")
            lock_at = str(parsed.get("at") or "")
        except (ValueError, AttributeError):
            pass
    lock_age = stamp_age_seconds(lock_at)
    lock_fresh = lock_age is not None and lock_age < HEARTBEAT_STALE_SECONDS
    heartbeat_at = stamps.get("scheduler_heartbeat") or ""
    activity_at = stamps.get("scheduler_last_activity") or ""
    standby_at = stamps.get(STANDBY_KEY) or ""
    hb_age = stamp_age_seconds(heartbeat_at)
    act_age = stamp_age_seconds(activity_at)
    standby_age = stamp_age_seconds(standby_at)
    # 待机心跳新鲜 = 有实例没抢到单实例锁在待机。主心跳也新鲜时是
    # 「重复启动了一个」；主心跳过期时是「只有待机实例、没人在跑」。
    standby_fresh = standby_age is not None and standby_age < HEARTBEAT_STALE_SECONDS

    # 进程心跳是「主循环还在转」；活动心跳是「最近一次真正跑完的任务」。
    problems: List[str] = []
    scheduler_running = hb_age is not None and hb_age < HEARTBEAT_STALE_SECONDS
    if lock_fresh and lock_state == "error":
        problems.append(
            f"调度器单实例锁获取失败（fail-closed 待机重试，未运行任务）："
            f"{lock_error or '未知错误'}；修复锁环境，或确知单实例时设 "
            f"SCHEDULER_LOCK_FAIL_OPEN=true 降级")
    elif lock_fresh and lock_state == "fail_open":
        problems.append(
            f"调度器单实例锁失败但已降级无锁运行"
            f"（SCHEDULER_LOCK_FAIL_OPEN=true）：{lock_error or '未知错误'}；"
            f"若另有实例在跑会重复执行")
    if not scheduler_running:
        if lock_fresh and lock_state == "error":
            pass  # 锁失败原因已在上面说清，不再叠心跳过期噪声
        elif standby_fresh:
            problems.append(
                "调度器待机中：单实例锁被其他实例占用，本实例未运行任务；"
                "若没有其他调度器在跑，检查是否有旧进程残留占锁")
        elif hb_age is None:
            problems.append("调度器从未写过心跳，进程可能没起来")
        else:
            problems.append(f"调度器心跳已过期 {hb_age} 秒（阈值 {HEARTBEAT_STALE_SECONDS} 秒）")
    elif standby_fresh:
        problems.append("另有一个调度器实例在待机（单实例锁防重复，任务只跑一份）")

    rules = (
        db.query(Rule)
        .filter(Rule.is_enabled.is_(True), Rule.schedule_type.in_(["interval", "cron"]))
        .all()
    )

    recent_by_rule = _recent_logs_by_rule(db, [r.id for r in rules])

    now = local_now()
    cutoff_24h = now - timedelta(hours=24)
    jobs = []
    stale_rules = 0
    consecutive_failures_max = 0
    for r in rules:
        recent = recent_by_rule.get(r.id, [])
        last_log = recent[0] if recent else None
        last_status = last_log.status if last_log else None
        schedule = f"{r.schedule_type}: {r.schedule_value}"

        schedule_error = None
        try:
            from app.services.rule_runner import parse_schedule

            parse_schedule(r.schedule_type, r.schedule_value)
        except Exception as exc:  # ScheduleError 都算
            schedule_error = str(exc)
            problems.append(f"「{r.name}」调度参数非法，已跳过排期：{schedule_error}")

        # 连续失败：从最近一条往前数，success 就停（有界，见模块头）。
        streak = 0
        for row in recent:
            if row.status == "error":
                streak += 1
            else:
                break
        consecutive_failures_max = max(consecutive_failures_max, streak)
        if streak >= 3:
            problems.append(f"「{r.name}」已连续失败 {streak} 次")

        is_stale = False
        if r.next_run and r.next_run < now - timedelta(minutes=10):
            is_stale = True
            stale_rules += 1
            problems.append(f"「{r.name}」下次执行时间已过（{format_dt(r.next_run)}），可能没被调度")

        # 表里 next_run 缺失/已过期时按调度参数推算展示，页面不能一片
        # 「—」；推算值标 estimated（interval 的相位以调度器内存为准）。
        next_run_disp = format_dt(r.next_run)
        next_run_estimated = False
        if (not r.next_run or is_stale) and not schedule_error:
            try:
                from app.services.rule_runner import preview_schedule

                _pv = preview_schedule(r.schedule_type, r.schedule_value, count=1)
                _nxt = (_pv.get("next_runs") or [None])[0]
                if _nxt:
                    next_run_disp = _nxt
                    next_run_estimated = True
            except Exception:
                pass

        jobs.append({
            "id": f"rule_{r.id}",
            "rule_id": r.id,
            "name": r.name,
            "next_run": next_run_disp,
            "next_run_estimated": next_run_estimated,
            "last_run": format_dt(last_log.executed_at) if last_log else format_dt(r.last_run),
            "last_status": last_status,
            "duration_ms": (last_log.duration_ms or 0) if last_log else 0,
            "triggered_by": (last_log.triggered_by or "") if last_log else "",
            "schedule": schedule,
            "schedule_error": schedule_error,
            "stale": is_stale,
            "consecutive_failures": streak,
            "is_enabled": bool(r.is_enabled),
        })

    # 内置保留清理任务不在 rules 表里，但调度器里挂着。
    try:
        from app.services.rule_runner import preview_schedule

        _ret = preview_schedule("cron", "17 3 * * *", count=1)
        _ret_next = (_ret.get("next_runs") or [None])[0]
    except Exception:
        _ret_next = None
    jobs.append({
        "id": "retention_daily",
        "rule_id": None,
        "name": "每日数据保留清理",
        "next_run": _ret_next,
        "last_run": None,
        "last_status": None,
        "duration_ms": 0,
        "triggered_by": "scheduler",
        "schedule": "cron: 17 3 * * *",
        "schedule_error": None,
        "stale": False,
        "consecutive_failures": 0,
        "is_enabled": True,
    })

    # 近 24h 执行统计（含漏跑），不跟规则表挂钩。
    counts = {"success": 0, "error": 0, "missed": 0}
    status_rows = (
        db.query(RuleExecutionLog.status, func.count(RuleExecutionLog.id))
        .filter(RuleExecutionLog.executed_at >= cutoff_24h)
        .group_by(RuleExecutionLog.status)
        .all()
    )
    for status_name, n in status_rows:
        key = status_name if status_name in counts else "success"
        counts[key] += int(n)

    return {
        "running": scheduler_running,
        "standby": bool(standby_fresh and not scheduler_running),
        "standby_at": standby_at or None,
        "lock_state": lock_state or None,
        "lock_error": lock_error or None,
        "lock_at": lock_at or None,
        "heartbeat_at": heartbeat_at or None,
        "heartbeat_age_seconds": hb_age,
        "last_activity_at": activity_at or None,
        "last_activity_age_seconds": act_age,
        "stale_threshold_seconds": HEARTBEAT_STALE_SECONDS,
        "stale_rules": stale_rules,
        "consecutive_failures_max": consecutive_failures_max,
        "counts_24h": counts,
        "jobs": jobs,
        "problems": problems,
        "healthy": scheduler_running and not problems,
    }


def verify_metrics_token(stored: str, provided: str) -> bool:
    """Constant-time check of a /metrics token.

    ``stored`` may be legacy plaintext or ``sha256:<hex>`` (hashed at rest);
    both are accepted during migration. Empty stored = open scrape (caller
    decides); this helper only answers "does provided match stored".
    """
    stored = (stored or "").strip()
    provided = provided or ""
    if not stored:
        return True
    if not provided:
        return False
    if stored.startswith("sha256:"):
        digest = hashlib.sha256(provided.encode()).hexdigest()
        return hmac.compare_digest(digest, stored[len("sha256:"):].strip().lower())
    return hmac.compare_digest(provided, stored)


def render_prometheus_text(snap: dict) -> str:
    """Prometheus 文本格式（手写，不引 prometheus_client）。只放计数/时长，
    不放规则名/查询语句（label 基数 + 信息泄露）。"""
    hb_age = snap["heartbeat_age_seconds"]
    act_age = snap["last_activity_age_seconds"]
    lines = [
        "# HELP scheduler_up 调度器进程心跳是否新鲜（1=是）",
        "# TYPE scheduler_up gauge",
        f"scheduler_up {1 if snap['running'] else 0}",
        "# HELP scheduler_heartbeat_age_seconds 进程心跳距今秒数",
        "# TYPE scheduler_heartbeat_age_seconds gauge",
        f"scheduler_heartbeat_age_seconds {hb_age if hb_age is not None else -1}",
        "# HELP scheduler_last_activity_age_seconds 最近一次任务跑完距今秒数",
        "# TYPE scheduler_last_activity_age_seconds gauge",
        f"scheduler_last_activity_age_seconds {act_age if act_age is not None else -1}",
        "# HELP scheduler_jobs 已排期任务数（含内置 retention）",
        "# TYPE scheduler_jobs gauge",
        f"scheduler_jobs {len(snap['jobs'])}",
        "# HELP scheduler_stale_rules next_run 已过期的规则数",
        "# TYPE scheduler_stale_rules gauge",
        f"scheduler_stale_rules {snap['stale_rules']}",
        "# HELP rule_runs_24h 近 24 小时执行次数，按 status 分",
        "# TYPE rule_runs_24h gauge",
    ]
    for status, n in snap["counts_24h"].items():
        lines.append(f'rule_runs_24h{{status="{status}"}} {n}')
    lines.append(f'rule_missed_24h {snap["counts_24h"].get("missed", 0)}')

    lines.append("# HELP rule_last_success_timestamp 规则最近一次成功执行的时间戳（秒）")
    lines.append("# TYPE rule_last_success_timestamp gauge")
    lines.append("# HELP rule_last_run_duration_seconds 规则最近一次执行耗时（秒）")
    lines.append("# TYPE rule_last_run_duration_seconds gauge")
    lines.append("# HELP rule_consecutive_failures 规则连续失败次数")
    lines.append("# TYPE rule_consecutive_failures gauge")
    for job in snap["jobs"]:
        rid = job.get("rule_id")
        if rid is None:
            continue
        ts = "0"
        if job.get("last_status") == "success" and job.get("last_run"):
            try:
                # last_run 是 naive 北京时间字符串：to_utc 定锚后取 epoch，
                # 无时区 .timestamp() 在 UTC 宿主机上会偏 8 小时。
                ts = str(int(to_utc(datetime.strptime(
                    job["last_run"], "%Y-%m-%d %H:%M:%S")).timestamp()))
            except (ValueError, TypeError):
                ts = "0"
        lines.append(f'rule_last_success_timestamp{{rule_id="{rid}"}} {ts}')
        lines.append(
            f'rule_last_run_duration_seconds{{rule_id="{rid}"}} '
            f"{(job.get('duration_ms') or 0) / 1000.0:.3f}"
        )
        lines.append(
            f'rule_consecutive_failures{{rule_id="{rid}"}} {job.get("consecutive_failures") or 0}'
        )
    return "\n".join(lines) + "\n"
