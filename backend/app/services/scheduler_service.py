"""
规则调度器服务

架构：uvicorn（web）和 run_scheduler.py（调度器）是两个进程，APScheduler 的
JobStore 又是内存型，所以两边够不着对方的 job。**不引 IPC**，改成定时对账 ——
一个 tick 内收敛，进程崩了也能自愈。

        rules.py 改规则  →  置 scheduler_dirty = 1（SystemConfig）
        run_scheduler.py →  每 5 秒看一眼脏位，有就 reconcile
                         →  每 60 秒兜底全量对账一次 + 写进程心跳

对账时**不能**无脑重加 job：IntervalTrigger 一被 replace 就把起算点重置，每分钟
reconcile 一次的话定时规则永远不会触发。所以 `_job_specs` 记着「调度参数指纹」，
没变就不碰。

业务逻辑不在这里 —— 跑规则统一走 `app.services.rule_runner.run_rule`。

单实例锁：`start()` 先抢一把进程外锁（MySQL `GET_LOCK` 跨机互斥，
SQLite/其它走文件锁），抢不到的实例只待机、不启动 job，避免误起
两个 run_scheduler 时规则/报告/解封被重复执行。锁随进程退出或
`stop()` 释放，待机实例在主循环里重试 `start()` 即可接管。

锁机制本身出错（GET_LOCK 异常/返回 NULL、锁文件打不开）默认
fail-closed：不启动调度、待机重试，锁失败原因写运行态键供状态页
显示；只有显式 `SCHEDULER_LOCK_FAIL_OPEN=true` 才降级无锁运行。
持锁期间 watchdog 定期验活持锁连接，失效立即重新抢锁，抢不到
就停掉本实例 job 待机 —— 不能拿着一把已失效的锁继续跑。
"""
import json

from app.utils.timezone import local_now, to_local

from apscheduler.events import (
    EVENT_JOB_MAX_INSTANCES,
    EVENT_JOB_MISSED,
    JobEvent,
)
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger

from app.core.config import settings
from app.models.base import SessionLocal, engine
from app.models.rule import Rule
from app.models.config import SystemConfig
from app.services import rule_runner
from app.core.logging import get_logger

logger = get_logger(__name__)


# 运行态键。不是配置，GET /settings/config 会把 runtime 分组过滤掉。
HEARTBEAT_KEY = "scheduler_heartbeat"       # 进程主循环还活着
LAST_ACTIVITY_KEY = "scheduler_last_activity"  # 最近一次真正跑完的任务
DIRTY_KEY = "scheduler_dirty"               # 规则表被改过，调度器该对账了
STANDBY_KEY = "scheduler_standby_heartbeat"  # 待机实例（没抢到单实例锁）的心跳
LOCK_STATUS_KEY = "scheduler_lock_status"    # 单实例锁状态 JSON（held/standby/error/fail_open + 原因）
LOCK_NAME = "security_dashboard_scheduler"

# 心跳超过这个秒数就认为调度器停了。60 秒一轮写一次，留一倍余量。
HEARTBEAT_STALE_SECONDS = 300


class SchedulerService:
    """调度器服务单例（单进程使用；模块底部有全局实例）。"""

    def __init__(self):
        self._scheduler = BackgroundScheduler()
        # job_id -> (schedule_type, schedule_value)，用来判断「调度参数变没变」
        self._job_specs: dict = {}
        # 单实例锁的持有凭据：MySQL 是专用连接，文件锁是打开的文件对象。
        self._lock_conn = None
        self._lock_file = None
        self._lock_denied_logged = False
        self._standby_stamped_at = 0.0
        self._lock_error = ""
        self._lock_state = ""          # held | standby | error | fail_open
        self._lock_stamped_at = 0.0
        self._listen_events()

    # ── 单实例锁 ──────────────────────────────────────────────────
    def _stamp_lock_status(self, state: str, error: str = "") -> None:
        """锁状态落运行态键，状态页/心跳据此显示锁失败原因。

        同状态重复落库节流 60 秒（待机重试每 5 秒一轮）；状态变化
        立即落。落库失败只记日志，不能反过来把调度器打挂。
        """
        import time

        now = time.monotonic()
        if (state == self._lock_state and error == self._lock_error
                and now - self._lock_stamped_at < 60):
            return
        self._lock_state = state
        self._lock_error = error
        self._lock_stamped_at = now
        db = SessionLocal()
        try:
            row = db.query(SystemConfig).filter(
                SystemConfig.key == LOCK_STATUS_KEY).first()
            value = json.dumps({
                "state": state,
                "error": error[:500],
                "at": local_now().isoformat(timespec="seconds"),
            }, ensure_ascii=False)
            if row is None:
                db.add(SystemConfig(key=LOCK_STATUS_KEY, value=value,
                                    label=LOCK_STATUS_KEY,
                                    description="调度器运行态",
                                    group_name="runtime"))
            else:
                row.value = value
                row.updated_at = local_now()
            db.commit()
        except Exception as exc:
            try:
                db.rollback()
            except Exception:
                pass
            logger.warning(f"Failed to stamp scheduler lock status: {exc}")
        finally:
            db.close()

    def _lock_failed(self, exc) -> bool:
        """锁机制本身出错：默认 fail-closed 待机重试。

        只有显式 SCHEDULER_LOCK_FAIL_OPEN=true 才降级无锁运行
        （状态页持续告警）。返回是否允许启动调度。
        """
        error = f"{type(exc).__name__}: {exc}"
        if getattr(settings, "SCHEDULER_LOCK_FAIL_OPEN", False):
            logger.error(
                "scheduler instance lock failed (%s); "
                "SCHEDULER_LOCK_FAIL_OPEN=true, proceeding WITHOUT lock "
                "(duplicate execution risk if another instance runs)", error)
            self._stamp_lock_status("fail_open", error)
            return True
        logger.error(
            "scheduler instance lock failed (%s); fail-closed, "
            "standing by and retrying (set SCHEDULER_LOCK_FAIL_OPEN=true "
            "only if certain this is the sole instance)", error)
        self._stamp_lock_status("error", error)
        return False

    def _acquire_instance_lock(self) -> bool:
        """抢调度器单实例锁。已持有直接 True；抢不到 False（待机）。

        MySQL 用 GET_LOCK：锁绑定在专用连接上，连接不断锁不丢，
        进程崩溃连接断开自动释放，待机实例下个 tick 重试即可接管。
        非 MySQL（SQLite 开发/单机）用文件锁 flock，同机互斥。
        锁被别人持有（GET_LOCK=0 / flock 冲突）→ 待机；锁机制本身
        出错 → fail-closed 待机（见 _lock_failed），不再 fail-open
        裸跑 —— 双实例重复执行比暂时不跑更糟。
        """
        if self._lock_conn is not None or self._lock_file is not None:
            return True
        try:
            if engine.dialect.name == "mysql":
                from sqlalchemy import text

                conn = engine.connect()
                try:
                    got = conn.execute(
                        text(f"SELECT GET_LOCK('{LOCK_NAME}', 0)")
                    ).scalar()
                except Exception:
                    conn.close()
                    raise
                if got == 1:
                    self._lock_conn = conn
                    self._stamp_lock_status("held")
                    return True
                conn.close()
                if got == 0:
                    self._stamp_lock_status("standby", "单实例锁被其他调度器实例持有")
                    return False
                # GET_LOCK 返回 NULL = 出错（超时/连接问题），不是被占
                return self._lock_failed(
                    RuntimeError(f"GET_LOCK returned {got!r}"))
            import errno
            import fcntl
            import os
            import tempfile

            path = (getattr(settings, "SCHEDULER_LOCK_FILE", "") or "").strip() or os.path.join(
                tempfile.gettempdir(), "security-dashboard-scheduler.lock"
            )
            fh = open(path, "a+")
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                fh.close()
                if exc.errno in (errno.EACCES, errno.EAGAIN):
                    self._stamp_lock_status("standby", "单实例锁被其他调度器实例持有")
                    return False
                raise
            self._lock_file = fh
            self._stamp_lock_status("held")
            return True
        except Exception as exc:
            return self._lock_failed(exc)

    def verify_instance_lock(self) -> bool:
        """验活持锁凭据。MySQL 查 IS_USED_LOCK 是否仍是本连接持有；
        文件锁查句柄未关。没持锁（fail-open 裸跑）返回 False。"""
        if self._lock_conn is not None:
            try:
                from sqlalchemy import text

                holder = self._lock_conn.execute(
                    text(f"SELECT IS_USED_LOCK('{LOCK_NAME}')")).scalar()
                mine = self._lock_conn.execute(
                    text("SELECT CONNECTION_ID()")).scalar()
                return holder is not None and int(holder) == int(mine)
            except Exception as exc:
                logger.warning(f"scheduler lock connection check failed: {exc}")
                return False
        if self._lock_file is not None:
            return not self._lock_file.closed
        return False

    def _lock_watchdog(self) -> None:
        """定期验活持锁连接（start 时挂 60 秒 interval job）。

        连接断了锁就没了，另一个实例可能已经接管 —— 本实例若继续
        跑 job 就是双跑。失效先重新抢锁：抢回（新连接）继续跑；
        抢不到停掉本实例调度待机，主循环重试 start() 接管。
        fail-open 裸跑没有锁可验，只持续告警状态。
        """
        if self._lock_conn is None and self._lock_file is None:
            if self._lock_state == "fail_open":
                self._stamp_lock_status("fail_open", self._lock_error)
            return
        if self.verify_instance_lock():
            self._stamp_lock_status("held")
            return
        logger.error("scheduler instance lock lost (connection invalid); "
                     "trying to re-acquire")
        self._release_instance_lock()
        if self._acquire_instance_lock():
            logger.warning("scheduler instance lock re-acquired")
            return
        logger.error("scheduler instance lock re-acquire failed; "
                     "stopping this instance to stand by")
        if self._scheduler.running:
            self._scheduler.shutdown(wait=False)

    def _release_instance_lock(self) -> None:
        if self._lock_conn is not None:
            try:
                from sqlalchemy import text

                self._lock_conn.execute(
                    text(f"SELECT RELEASE_LOCK('{LOCK_NAME}')")
                )
            except Exception:
                pass
            try:
                self._lock_conn.close()
            except Exception:
                pass
            self._lock_conn = None
        if self._lock_file is not None:
            try:
                self._lock_file.close()  # 关文件即释放 flock
            except Exception:
                pass
            self._lock_file = None

    @property
    def scheduler(self):
        return self._scheduler

    # ── 生命周期 ──────────────────────────────────────────────────
    def start(self) -> bool:
        """启动调度器。抢不到单实例锁时待机返回 False，不启动任何 job。"""
        if self._scheduler.running:
            return True
        if not self._acquire_instance_lock():
            self._stamp_standby()
            if not self._lock_denied_logged:
                # run_scheduler 主循环每 tick 都会重试 start，只喊一次
                # 免得日志被待机重试刷屏。锁出错（fail-closed）与锁被
                # 占（待机）分开说，状态页也有锁状态键可看。
                if self._lock_state == "error":
                    logger.error(
                        "scheduler lock acquisition failed (%s); "
                        "fail-closed standby, retrying", self._lock_error)
                else:
                    logger.warning(
                        "another scheduler instance holds the lock; "
                        "this instance stands by without running jobs"
                    )
                self._lock_denied_logged = True
            return False
        self._lock_denied_logged = False
        self._standby_stamped_at = 0.0
        self._scheduler.start()
        self.write_heartbeat()
        self._add_lock_watchdog_job()
        self._add_retention_job()
        self._add_outbox_job()
        self._add_auto_block_expiry_job()
        self._add_batch_recovery_job()
        self._add_scheduled_report_job()
        logger.info(f"Started at {local_now()}")
        return True

    def stop(self):
        if self._scheduler.running:
            self._scheduler.shutdown(wait=False)
            logger.info(f"Stopped at {local_now()}")
        self._release_instance_lock()

    # ── 心跳 / 脏标记 ────────────────────────────────────────────
    @staticmethod
    def _stamp(key: str) -> None:
        db = SessionLocal()
        try:
            row = db.query(SystemConfig).filter(SystemConfig.key == key).first()
            stamp = local_now().isoformat(timespec="seconds")
            if row is None:
                # group_name=runtime —— 别出现在系统设置页上
                db.add(SystemConfig(key=key, value=stamp, label=key,
                                    description="调度器运行态", group_name="runtime"))
            else:
                row.value = stamp
                row.updated_at = local_now()
            db.commit()
        except Exception as exc:
            try:
                db.rollback()
            except Exception:
                pass
            logger.warning(f"Failed to stamp {key}: {exc}")
        finally:
            db.close()

    def _stamp_standby(self) -> None:
        """待机也要留痕：状态页据此明确提示「待机中」而不是一片空白。

        run_scheduler 每 5 秒重试 start()，落库节流到 60 秒一次。
        """
        import time

        now = time.monotonic()
        if now - self._standby_stamped_at < 60:
            return
        self._standby_stamped_at = now
        self._stamp(STANDBY_KEY)

    @classmethod
    def write_heartbeat(cls) -> None:
        """进程级心跳：主循环还在转。**不代表任务在跑** —— 线程池卡死也照写不误，
        所以还要有 `write_activity()` 那条「最近一次真正跑完」。"""
        cls._stamp(HEARTBEAT_KEY)

    @classmethod
    def write_activity(cls) -> None:
        """任务级心跳：最近一次真正跑完（成功或失败都算）的任务。"""
        cls._stamp(LAST_ACTIVITY_KEY)

    @staticmethod
    def mark_dirty() -> None:
        """规则表被改动了。web 进程调这个，调度器下一个 tick（≤5 秒）就对账。

        没有 IPC 也能把「新建规则要等最多一分钟才生效」压到秒级。
        """
        db = SessionLocal()
        try:
            row = db.query(SystemConfig).filter(SystemConfig.key == DIRTY_KEY).first()
            if row is None:
                db.add(SystemConfig(key=DIRTY_KEY, value="1", label=DIRTY_KEY,
                                    description="调度器运行态", group_name="runtime"))
            else:
                row.value = "1"
                row.updated_at = local_now()
            db.commit()
        except Exception as exc:
            try:
                db.rollback()
            except Exception:
                pass
            logger.warning(f"Failed to mark dirty: {exc}")
        finally:
            db.close()

    @staticmethod
    def consume_dirty() -> bool:
        """读并清掉脏位。返回「刚才有没有人改过规则表」。"""
        db = SessionLocal()
        try:
            row = db.query(SystemConfig).filter(SystemConfig.key == DIRTY_KEY).first()
            if row is None or (row.value or "") != "1":
                return False
            row.value = "0"
            row.updated_at = local_now()
            db.commit()
            return True
        except Exception as exc:
            try:
                db.rollback()
            except Exception:
                pass
            logger.warning(f"Failed to consume dirty flag: {exc}")
            return False
        finally:
            db.close()

    # ── 漏跑监听 ─────────────────────────────────────────────────
    def _listen_events(self) -> None:
        """APScheduler 的漏跑/丢弃事件落到执行日志里。

        `misfire_grace_time` 一过这一轮被整个吞掉、`max_instances=1` 把并发触发
        直接丢弃 —— 这两件事以前一点痕迹都不留，于是「灯是绿的但一条没跑」能一直
        糊弄下去。落了 `status='missed'` 之后界面上就露馅了。
        """

        def _on_missed(event: JobEvent) -> None:
            self._record_skip(event, reason=f"错过触发窗口（misfire_grace_time） job_id={event.job_id}")

        def _on_max_instances(event: JobEvent) -> None:
            self._record_skip(event, reason=f"上一轮还没跑完，本轮被丢弃（max_instances=1） job_id={event.job_id}")

        self._scheduler.add_listener(_on_missed, EVENT_JOB_MISSED)
        self._scheduler.add_listener(_on_max_instances, EVENT_JOB_MAX_INSTANCES)

    @staticmethod
    def _record_skip(event: JobEvent, *, reason: str) -> None:
        job_id = str(getattr(event, "job_id", "") or "")
        if not job_id.startswith("rule_"):
            return
        try:
            rid = int(job_id.split("_", 1)[1])
        except (ValueError, IndexError):
            return
        name = ""
        try:
            db = SessionLocal()
            try:
                rule = db.query(Rule).filter(Rule.id == rid).first()
                name = rule.name if rule else ""
            finally:
                db.close()
        except Exception:
            pass
        logger.warning(f"MISSED rule_{rid} ({name}): {reason}")
        rule_runner.record_missed_run(rid, rule_name=name, reason=reason)

    # ── 内置任务 ─────────────────────────────────────────────────
    def _add_lock_watchdog_job(self):
        """每 60 秒验活持锁连接，失效重新抢锁/待机（见 _lock_watchdog）。"""
        try:
            from apscheduler.triggers.interval import IntervalTrigger

            self._scheduler.add_job(
                self._lock_watchdog,
                trigger=IntervalTrigger(seconds=60),
                id="scheduler_lock_watchdog",
                name="调度器单实例锁验活",
                replace_existing=True,
                misfire_grace_time=300,
                coalesce=True,
                max_instances=1,
            )
        except Exception as exc:
            logger.warning(f"failed to register lock watchdog job: {exc}")

    def _add_retention_job(self):
        """每天 03:17 清一次旧日志。

        刻意避开整点 —— 整点是备份/巡检脚本的默认档期，抢同一个 MySQL 连接池
        会互相拖慢。replace_existing + 独立 job_id，reconcile 不会碰它。
        """

        def _run_retention():
            try:
                from app.services.retention import run_retention
                deleted = run_retention()
                if deleted:
                    logger.info(f"Retention pruned: {deleted}")
                SchedulerService.write_activity()
            except Exception as exc:
                logger.warning(f"Retention failed: {exc}")

        try:
            self._scheduler.add_job(
                _run_retention,
                trigger=CronTrigger(hour=3, minute=17),
                id="retention_daily",
                name="每日数据保留清理",
                replace_existing=True,
                misfire_grace_time=3600,
                coalesce=True,
                max_instances=1,
            )
        except Exception as exc:
            logger.warning(f"Failed to register retention job: {exc}")

    def _add_outbox_job(self):
        """每 60 秒重试到期的通知 outbox（失败退避，见 notification_outbox）。"""

        def _run_outbox():
            db = SessionLocal()
            try:
                from app.services.notification_outbox import process_notification_outbox

                process_notification_outbox(db)
            except Exception as exc:
                logger.warning("notification outbox processing failed: %s", exc)
            finally:
                db.close()

        try:
            from apscheduler.triggers.interval import IntervalTrigger

            self._scheduler.add_job(
                _run_outbox,
                trigger=IntervalTrigger(seconds=60),
                id="notification_outbox",
                name="通知重试队列",
                replace_existing=True,
                misfire_grace_time=300,
                coalesce=True,
                max_instances=1,
            )
        except Exception as exc:
            logger.warning("failed to register outbox job: %s", exc)

    def _add_auto_block_expiry_job(self):
        """每 5 分钟扫到期封堵台账并解封（Cloudflare/GCP）。

        开关关闭时也跑：已封的 IP 到期必须解，不能因为关了自动封堵
        就把人永久封在外面。解封失败保留 active，下一轮重试。
        """
        def _run_expiry():
            db = SessionLocal()
            try:
                from app.services.auto_block import (
                    expire_due_blocks, verify_active_blocks)
                expire_due_blocks(db)
                # 封堵状态回查：外部规则与台账不一致标异常，不自动删/重封
                verify_active_blocks(db)
            except Exception as exc:
                logger.warning("auto_block expiry sweep failed: %s", exc)
            finally:
                db.close()

        try:
            from apscheduler.triggers.interval import IntervalTrigger
            self._scheduler.add_job(
                _run_expiry,
                trigger=IntervalTrigger(minutes=5),
                id="auto_block_expiry",
                name="封堵到期解封",
                replace_existing=True,
                misfire_grace_time=300,
                coalesce=True,
                max_instances=1,
            )
        except Exception as exc:
            logger.warning("failed to register auto_block expiry job: %s", exc)

    def _add_batch_recovery_job(self):
        """每分钟清扫批量封堵任务（晚评审 P1-7）：queued 重新
        派发、lease 过期 running 重排队续跑。不依赖属主轮询，
        关浏览器/进程重启后任务不永久排队占限流名额。
        启动即跑一轮（next_run_time=now）。"""
        def _run_recovery():
            db = SessionLocal()
            try:
                from app.services.auto_block import recover_batch_jobs
                recover_batch_jobs(db, SessionLocal)
            except Exception as exc:
                logger.warning("batch job recovery sweep failed: %s", exc)
            finally:
                db.close()

        try:
            from apscheduler.triggers.interval import IntervalTrigger
            self._scheduler.add_job(
                _run_recovery,
                trigger=IntervalTrigger(minutes=1),
                id="block_batch_recovery",
                name="批量封堵任务恢复清扫",
                replace_existing=True,
                misfire_grace_time=300,
                coalesce=True,
                max_instances=1,
                next_run_time=local_now(),
            )
        except Exception as exc:
            logger.warning(
                "failed to register batch recovery job: %s", exc)

    def _add_scheduled_report_job(self):
        """每分钟检查巡检报告定时计划是否到期（配置在报告页，存 DB）。"""
        def _run_report():
            db = SessionLocal()
            try:
                from app.services.scheduled_report import run_scheduled_report
                run_scheduled_report(db)
            except Exception as exc:
                logger.warning("scheduled report check failed: %s", exc)
            finally:
                db.close()
        try:
            from apscheduler.triggers.interval import IntervalTrigger
            self._scheduler.add_job(
                _run_report, trigger=IntervalTrigger(minutes=1),
                id="scheduled_report", name="巡检报告定时执行",
                replace_existing=True, misfire_grace_time=3600,
                coalesce=True, max_instances=1)
        except Exception as exc:
            logger.warning("failed to register scheduled report job: %s", exc)

    # ── 规则 job ─────────────────────────────────────────────────
    def add_rule_job(self, rule):
        """把一条规则挂上调度器。调度参数非法就**不挂**，并如实说出口。"""
        if not rule.is_enabled:
            return

        job_id = f"rule_{rule.id}"
        if self._scheduler.get_job(job_id):
            self._scheduler.remove_job(job_id)

        if rule.schedule_type == "once":
            # 手动执行，不需要调度
            self._job_specs.pop(job_id, None)
            return

        try:
            trigger = rule_runner.parse_schedule(rule.schedule_type, rule.schedule_value)
        except rule_runner.ScheduleError as exc:
            # 早先这里是 print 一下就 return —— 规则照常保存、永远不跑、界面上
            # 还看不出来。现在至少日志里说清楚，且 status 接口会把它标红。
            logger.warning(f"Rule {rule.id} 「{rule.name}」不排期：{exc}")
            self._job_specs.pop(job_id, None)
            return

        rule_id = rule.id

        def execute_scheduled_rule(rule_id=rule_id):
            """调度器线程里的入口：开独立 session，跑完记账并打活动心跳。"""
            db = SessionLocal()
            try:
                rule_obj = db.query(Rule).filter(Rule.id == rule_id).first()
                if not rule_obj or not rule_obj.is_enabled:
                    return
                rule_runner.run_rule(db, rule_id, triggered_by="scheduler")
            finally:
                db.close()
                SchedulerService.write_activity()
                # 跑完把推进后的下次时间写回表，否则界面一直停在刚跑过的时刻
                self._touch_next_run(rule_id, job_id)

        try:
            self._scheduler.add_job(
                execute_scheduled_rule,
                trigger=trigger,
                id=job_id,
                name=rule.name,
                replace_existing=True,
                # 进程重启/短暂卡顿不该把这一轮整个吞掉，也不该并发跑同一个规则
                misfire_grace_time=300,
                coalesce=True,
                max_instances=1,
            )
            self._job_specs[job_id] = (
                rule.schedule_type,
                (rule.schedule_value or "").strip(),
            )
            self._touch_next_run(rule_id, job_id)
            logger.info(
                "added job for rule %s (id=%s, type=%s, value=%s)",
                rule.name, rule.id, rule.schedule_type, rule.schedule_value,
                extra={"event": "scheduler.job.added", "rule_id": rule.id},
            )
        except Exception as e:
            logger.warning(f"Failed to add job for rule {rule.id}: {e}")
            logger.exception("failed to add job for rule %s", rule.id)

    def _touch_next_run(self, rule_id: int, job_id: str) -> None:
        """把 APScheduler 算出来的 next_run_time 写回规则表，界面上才看得见下次几点跑。

        job 还没被调度器启动（pending）时 next_run_time 是 None —— 这时
        **绝不能写回**：早先 load_all_rules 在 start() 之前挂 job，这里把
        每条规则的 next_run 抹成 NULL，reconcile 又因参数没变跳过重挂，
        执行时间就再也回不来了（2026-12-30 用户报「执行时间不见了」）。
        """
        job = self._scheduler.get_job(job_id)
        nxt = getattr(job, "next_run_time", None) if job else None
        if nxt is None:
            return
        db = SessionLocal()
        try:
            rule = db.query(Rule).filter(Rule.id == rule_id).first()
            if rule is not None:
                # APScheduler 给的是带时区时间，DB 约定存 naive 北京时间
                rule.next_run = to_local(nxt)
                db.commit()
        except Exception as e:
            logger.warning(f"Failed to update next_run for rule {rule_id}: {e}")
        finally:
            db.close()

    def _sync_next_runs(self, rule_ids) -> None:
        """把已挂 job 的 next_run_time 批量同步回规则表（一次 session）。

        reconcile 每分钟跑：参数没变的 job 不重挂，但 next_run 会随每次
        触发推进，只靠挂载时写一次界面必然过期/空白，这里兜底对齐。
        """
        pending = {}
        for rid in rule_ids:
            job = self._scheduler.get_job(f"rule_{rid}")
            nxt = getattr(job, "next_run_time", None) if job else None
            if nxt is not None:
                pending[rid] = to_local(nxt)
        if not pending:
            return
        db = SessionLocal()
        try:
            changed = False
            for rule in db.query(Rule).filter(Rule.id.in_(list(pending))).all():
                if rule.next_run != pending[rule.id]:
                    rule.next_run = pending[rule.id]
                    changed = True
            if changed:
                db.commit()
        except Exception as e:
            logger.warning(f"Failed to sync next_run: {e}")
        finally:
            db.close()

    def remove_rule_job(self, rule_id):
        job_id = f"rule_{rule_id}"
        if self._scheduler.get_job(job_id):
            self._scheduler.remove_job(job_id)
            logger.info(f"Removed job for rule ID: {rule_id}")
        self._job_specs.pop(job_id, None)

    def reconcile(self) -> None:
        """让内存里的 job 集合跟规则表对齐。

        新建/改周期/停用/删除都靠这里收敛 —— web 进程改完只 `mark_dirty()`。
        """
        db = SessionLocal()
        try:
            desired = {
                r.id: r
                for r in db.query(Rule).filter(
                    Rule.is_enabled.is_(True),
                    Rule.schedule_type.in_(["interval", "cron"]),
                ).all()
            }
        finally:
            db.close()

        # 1) 清掉已经不该跑的：规则被删、被停用、或改成了「手动执行」
        for job in list(self._scheduler.get_jobs()):
            if not str(job.id).startswith("rule_"):
                continue
            try:
                rid = int(str(job.id).split("_", 1)[1])
            except (ValueError, IndexError):
                continue
            if rid not in desired:
                self.remove_rule_job(rid)

        # 2) 只在调度参数真变了的时候重建；没变就别碰，否则定时器时钟被清零
        for rid, rule in desired.items():
            job_id = f"rule_{rid}"
            spec = (rule.schedule_type, (rule.schedule_value or "").strip())
            if self._scheduler.get_job(job_id) is not None and self._job_specs.get(job_id) == spec:
                continue
            self.add_rule_job(rule)

        # 3) next_run 对齐：不重挂的 job 下次时间也要跟上内存里的排期
        self._sync_next_runs(desired.keys())

    def load_all_rules(self):
        if not self._scheduler.running:
            # 没启动（或待机）时挂 job 只会得到 next_run_time=None 的
            # pending job，还会把表里的执行时间抹掉 —— 先 start 再 load。
            logger.warning("scheduler not running (standby?); skip loading rules")
            return
        self.reconcile()
        logger.info(f"Loaded {len(self._job_specs)} scheduled rules")


# 全局实例
scheduler_service = SchedulerService()
