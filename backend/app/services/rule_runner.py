"""
规则执行 —— 手动执行和定时执行的**唯一**实现。

早先这里有两份完整拷贝：`scheduler_service.execute_scheduled_rule`（一个定义在
`add_rule_job` 内部的 90 行闭包）和 `api.rules.execute_rule_endpoint`（又 90 行）。
两份都在做「解析 stages → 查 ES → 反向映射 → 挂规则元数据 → 跑 actions → 存原始
日志 → 更新 last_run → 写执行日志」。手动和定时执行因此会逐渐走样，修一处漏一处。

调度器（独立进程）和 API（uvicorn）现在都只调 `run_rule()`。差别只在
``triggered_by`` 这个标记上 —— 它决定执行日志里怎么写，不决定业务怎么跑。

这个模块同时被两套解释器 import：web 用 venv 的 python，调度器用系统
python3.10。所以**不要**在这里引入 requirements 之外的依赖。
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from app.utils.timezone import LOCAL_TZ, local_now, to_local
from app.core.logging import get_logger

logger = get_logger(__name__)


# ── 规则级执行互斥（评审 P1-12）──────────────────────────────────
# 同一规则手动执行与调度并发时，两个进程会各查一遍 ES、各跑
# 一遍 actions：重复告警/通知/封堵。进程内锁 + MySQL GET_LOCK
# 跨进程（与 auto_block 同口径，锁绑专用连接）；拿不到锁直接
# 跳过并记 skipped 执行日志明示，不排队堵 HTTP 请求、不裸跑。
_RULE_LOCKS: Dict[int, threading.Lock] = {}
_RULE_LOCKS_GUARD = threading.Lock()


def _acquire_rule_lock(db, rule_id: int):
    """返回 (acquired, release)。acquired=False 时 release 为 no-op。"""
    with _RULE_LOCKS_GUARD:
        lock = _RULE_LOCKS.setdefault(rule_id, threading.Lock())
    if not lock.acquire(blocking=False):
        return False, lambda: None
    conn = None
    name = None
    bind = db.get_bind() if db is not None else None
    if bind is not None and bind.dialect.name == "mysql":
        from sqlalchemy import text as sa_text
        database = bind.url.database or ""
        digest = hashlib.sha256(
            f"{database}|rule-run|{rule_id}".encode("utf-8")
        ).hexdigest()[:40]
        name = f"secdb-rule-{digest}"
        try:
            conn = bind.connect()
            got = conn.execute(
                sa_text("SELECT GET_LOCK(:name, 0)"),
                {"name": name}).scalar()
        except Exception as exc:
            # 锁机制本身出错：明示跳过，不无锁裸跑假成功
            logger.warning(
                "rule %s run lock failed, skipping: %s", rule_id, exc)
            if conn is not None:
                conn.close()
            lock.release()
            return False, lambda: None
        if got != 1:
            conn.close()
            lock.release()
            return False, lambda: None

    def _release():
        try:
            if conn is not None:
                from sqlalchemy import text as sa_text
                try:
                    conn.execute(
                        sa_text("SELECT RELEASE_LOCK(:name)"),
                        {"name": name})
                except Exception:
                    logger.warning("release rule run lock failed",
                                   exc_info=True)
                finally:
                    conn.close()
        finally:
            lock.release()

    return True, _release


@contextmanager
def _rule_run_lock(db, rule_id: int):
    """yield True=拿到锁可执行；False=同规则正在执行，本次跳过。"""
    acquired, release = _acquire_rule_lock(db, rule_id)
    try:
        yield acquired
    finally:
        release()


class ScheduleError(ValueError):
    """调度参数非法。

    转成 API 的 400、界面上的红字、调度器里的「这条规则不排期」。
    早先这个错误是 ``print`` 一下就 ``return`` —— 用户存了条错 cron，规则照常
    保存、永远不跑、界面上还看不出来。
    """


# ── 调度参数解析 / 预览 ────────────────────────────────────────────
_INTERVAL_UNITS = {
    "second": 1, "seconds": 1,
    "minute": 60, "minutes": 60,
    "hour": 3600, "hours": 3600,
    "day": 86400, "days": 86400,
}


def parse_schedule(schedule_type: str, schedule_value: str):
    """把规则表里的调度参数变成 APScheduler Trigger。不合法抛 ``ScheduleError``。

    ``schedule_type == "once"``（手动执行）返回 ``None`` —— 没有 trigger，语义上
    就是「不排期」，不是错误。
    """
    from apscheduler.triggers.cron import CronTrigger
    from apscheduler.triggers.interval import IntervalTrigger

    stype = (schedule_type or "").strip()
    svalue = (schedule_value or "").strip()

    if stype == "once":
        return None

    if stype == "interval":
        parts = svalue.split()
        if len(parts) != 2:
            raise ScheduleError(
                f"执行周期应写成「数字 + 单位」，例如 5 minutes，现在是「{svalue or '（空）'}」"
            )
        try:
            value = int(parts[0])
        except ValueError:
            raise ScheduleError(f"执行周期的数字不合法：「{parts[0]}」") from None
        if value <= 0:
            raise ScheduleError("执行周期必须大于 0")

        unit = parts[1].lower()
        if unit not in _INTERVAL_UNITS:
            raise ScheduleError(
                f"不认识的时间单位「{parts[1]}」，可用：seconds / minutes / hours / days"
            )
        return IntervalTrigger(seconds=value * _INTERVAL_UNITS[unit],
                               timezone=LOCAL_TZ)

    if stype == "cron":
        if not svalue:
            raise ScheduleError("Cron 表达式不能为空（分 时 日 月 周，如 0 9 * * *）")
        try:
            # cron 表达式按北京时间解读（与报告 run_time 同口径）：不给
            # timezone 时 APScheduler 跟宿主机 TZ，UTC 宿主机上「0 9」
            # 会变成北京时间 17 点跑，预览与实际还会各说各话。
            return CronTrigger.from_crontab(svalue, timezone=LOCAL_TZ)
        except Exception as exc:
            raise ScheduleError(f"Cron 表达式「{svalue}」不合法：{exc}") from exc

    raise ScheduleError(f"未知的执行方式「{stype}」，应为 once / interval / cron")


def next_runs(trigger, count: int = 3) -> List[datetime]:
    """从现在起的接下来几次触发时间。给界面上「下次执行: …」用。

    用游标推进而不是拿 ``previous_fire_time`` 往后推 —— 后者在 CronTrigger 上
    会原地打转（同一个 fire time 反复返回），实测过。
    """
    out: List[datetime] = []
    cursor = datetime.now(LOCAL_TZ)
    for _ in range(count):
        nxt = trigger.get_next_fire_time(None, cursor)
        if nxt is None:
            break
        out.append(nxt)
        cursor = nxt + timedelta(microseconds=1)
    return out


def preview_schedule(schedule_type: str, schedule_value: str, count: int = 3) -> Dict[str, Any]:
    """调度参数预检。表单实时回显 + 保存前校验走的是同一条路。

    返回 ``{valid, error?, next_runs: [str], note?}``。**故意不抛异常** ——
    预览是个「边打字边问」的接口，打到一半的表达式本来就该回 ``valid: false``。
    """
    try:
        trigger = parse_schedule(schedule_type, schedule_value)
    except ScheduleError as exc:
        return {"valid": False, "error": str(exc), "next_runs": [], "schedule_type": schedule_type}

    if trigger is None:
        return {
            "valid": True,
            "error": None,
            "next_runs": [],
            "note": "手动执行，不排期",
            "schedule_type": schedule_type,
        }

    runs = next_runs(trigger, count)
    return {
        "valid": True,
        "error": None,
        "next_runs": [
            # 预览一律北京时间展示，不跟宿主机 TZ
            to_local(dt).strftime("%Y-%m-%d %H:%M:%S") for dt in runs
        ],
        "schedule_type": schedule_type,
        "schedule_value": (schedule_value or "").strip(),
    }


# ── 规则执行 ────────────────────────────────────────────────────────
@dataclass
class RuleRunResult:
    rule_id: int
    rule_name: str
    triggered_by: str            # scheduler / manual
    # success / partial（ES 降级/截断/动作失败，结果不完整）/
    # error / skipped（同规则并发跳过）
    status: str = "success"
    total: int = 0               # ES 查回来几条
    written: int = 0             # actions 写进去几条
    alert_count: int = 0         # 新建告警几条
    duration_ms: int = 0
    error: Optional[str] = None
    preview: List[Any] = field(default_factory=list)   # 只有手动执行才会带
    degraded_reasons: List[Any] = field(default_factory=list)
    action_failures: List[Any] = field(default_factory=list)
    truncated: bool = False


def _get_es_config_from_db(db):
    from app.core.config import effective_config_value, es_verify_certs_from_config
    from app.services.es_service import ESConfig
    from app.models.config import SystemConfig

    keys = ["es_host", "es_port", "es_scheme", "es_verify_certs",
            "es_user", "es_password", "es_index"]
    vals = {}
    for key in keys:
        row = db.query(SystemConfig).filter(SystemConfig.key == key).first()
        vals[key] = row.value if row else ""
    vals = {k: effective_config_value(k, v)[0] for k, v in vals.items()}
    return ESConfig(
        host=vals.get("es_host", "localhost"),
        port=int(vals.get("es_port", "9200") or "9200"),
        scheme=vals.get("es_scheme", "https"),
        verify_certs=es_verify_certs_from_config(vals.get("es_verify_certs")),
        user=vals.get("es_user", ""),
        password=vals.get("es_password", ""),
        default_index=vals.get("es_index", "security-logs-*"),
    )


# 落库字段白名单（夜评 P1-4）：完整 _source 可能含 Cookie/token 等
# 敏感字段，存进告警表等于长期留存 + 详情回吐。只留评分/态势/详情
# 真正用到的字段（域名变体、路径、状态、时间、源 IP）。
_RAW_DOC_FIELDS = frozenset({
    "@timestamp", "log_time", "src_ip", "ip_address", "ip", "remote_addr",
    "server_name", "http_host", "domain", "hostname", "vhost",
    "request_host", "http.host", "host.name",
    "request_url", "request_uri", "uri", "path", "request_method",
    "request_status", "status", "request_leng", "bytes",
    "log_level", "error_msg", "request", "pid", "log_topics",
})
_RAW_VALUE_MAX_CHARS = 2000


def _whitelist_raw_doc(doc) -> dict:
    if not isinstance(doc, dict):
        return {}
    out = {}
    for key, value in doc.items():
        if key == "host" and isinstance(value, dict):
            name = value.get("name")
            if name:
                out["host"] = {"name": str(name)[:_RAW_VALUE_MAX_CHARS]}
            continue
        if key == "http" and isinstance(value, dict):
            host = value.get("host")
            if host:
                out["http"] = {"host": str(host)[:_RAW_VALUE_MAX_CHARS]}
            continue
        if key not in _RAW_DOC_FIELDS:
            continue
        if isinstance(value, str) and len(value) > _RAW_VALUE_MAX_CHARS:
            value = value[:_RAW_VALUE_MAX_CHARS]
        out[key] = value
    return out


def store_raw_logs_for_alerts(db, es, stages, alert_ids) -> None:
    """给**本轮新建**的告警挂上 ES 原始日志。

    早先签名是 ``(db, es, stages, rule_id)``,内部按「最近 1 分钟 + 同 src_ip」
    猜哪些告警要挂 —— 一份 500 条的 ES JSON 会写进同 IP 的所有告警（包括几周前
    那条已 resolved 的），既错又爆库。调用方现在直接把本轮新建的 alert id 递进来。
    """
    from app.models.alert import Alert

    if not alert_ids:
        return
    try:
        if not stages:
            return
        stage1 = stages[0]
        index = stage1.get("index") or es.config.default_index
        filters = stage1.get("filters", [])
        time_window = stage1.get("time_window", {})

        alerts = db.query(Alert).filter(Alert.id.in_(list(alert_ids))).all()
        if not alerts:
            return

        for alert in alerts:
            ip = (alert.src_ip or "").strip()
            if not ip or alert.raw_logs:
                continue
            try:
                ip_filter = {"field": "src_ip", "operator": "equals", "value": ip}
                query_filters = (list(filters) if isinstance(filters, list) else []) + [ip_filter]
                raw_docs = es.execute_query(index, query_filters, time_window, limit=500)
                if raw_docs:
                    alert.raw_logs = json.dumps(
                        [_whitelist_raw_doc(d) for d in raw_docs],
                        ensure_ascii=False, default=str)
            except Exception as e:
                logger.warning("failed to fetch raw logs for alert %s: %s", alert.id, e)

        db.commit()
    except Exception as e:
        logger.warning("failed to store raw logs: %s", e)



def window_fingerprint(stages, output_mapping, actions, rule=None) -> str:
    """计数水位隔离指纹（深夜评 P1-13）：stages（窗口/过滤/
    索引）+ output_mapping + 动作字段映射任一变更即新水位，
    旧快照不与新口径计数相减。"""
    action_mappings = [a.get("mapping") for a in actions or []
                       if isinstance(a, dict) and a.get("mapping")]
    if stages:
        basis = {"stages": stages, "output_mapping": output_mapping,
                 "action_mappings": action_mappings}
    else:
        basis = {"nodes": getattr(rule, "nodes", ""),
                 "es_index": getattr(rule, "es_index", ""),
                 "output_mapping": output_mapping,
                 "action_mappings": action_mappings}
    return hashlib.sha1(json.dumps(
        basis, sort_keys=True, ensure_ascii=False,
        default=str).encode("utf-8", "replace")).hexdigest()[:16]

def run_rule(
    db,
    rule_id: int,
    *,
    triggered_by: str = "manual",
    keep_preview: bool = False,
) -> RuleRunResult:
    """跑一次规则。ES 查询 + actions 写入 + 执行日志，全在这里。

    ``triggered_by`` 只影响执行日志里的标记（``scheduler`` / ``manual``），不影响
    业务逻辑 —— 定时跑和手动点「执行」必须跑出一样的东西。

    出错时返回 ``status="error"`` 而**不抛**：调用方（调度器线程 / HTTP handler）
    都希望拿到一个可记账的结果，而不是自己再包一层 try。``error`` 里是给用户看的
    摘要（截断到 2000 字符，和旧行为一致）。
    """
    from app.models.rule import Rule
    from app.services.es_service import ESService
    from app.services.rule_executor import (
        RuleExecutor,
        record_execution_log,
        reverse_output_mapping,
    )

    started = time.monotonic()
    result = RuleRunResult(rule_id=rule_id, rule_name="", triggered_by=triggered_by)

    rule = db.query(Rule).filter(Rule.id == rule_id).first()
    if not rule:
        result.status = "error"
        result.error = f"规则 {rule_id} 不存在"
        return result

    result.rule_name = rule.name or ""
    logger.info(
        "executing rule %s (id=%s, by=%s)", result.rule_name, rule_id, triggered_by,
        extra={"event": "rule.run.start", "rule_id": rule_id, "triggered_by": triggered_by},
    )

    # 规则级互斥（P1-12）：同规则并发（手动 vs 调度）跳过并记
    # skipped 执行日志，不重复查 ES/跑 actions 假成功
    _acquired, _release_lock = _acquire_rule_lock(db, rule_id)
    if not _acquired:
        result.status = "skipped"
        result.error = "同规则正在执行，本次跳过（未重复执行）"
        result.duration_ms = int((time.monotonic() - started) * 1000)
        try:
            record_execution_log(
                db,
                rule_id=rule_id,
                rule_name=result.rule_name,
                alert_count=0,
                detail={"trigger": triggered_by,
                        "reason": "rule_already_running"},
                status="skipped",
                error_message=result.error,
                duration_ms=result.duration_ms,
                triggered_by=triggered_by,
            )
        except Exception:
            pass
        return result

    es_degraded: List[Any] = []
    es_count_degraded = False
    es_block_degraded = False
    es_truncated = False
    es_agg_warnings: List[Any] = []
    try:
        stages: List[Any] = []
        output_mapping: Dict[str, Any] = {}
        metric_outcome = None

        try:
            actions = json.loads(rule.actions or "[]")
        except Exception as exc:
            raise ValueError(f"规则配置损坏：actions 不是合法 JSON（{exc}）") from exc
        from app.schemas.rule import validate_rule_config as _validate_actions

        cfg_err = _validate_actions(None, actions, None)
        if cfg_err:
            raise ValueError(cfg_err)

        if (rule.source_type or "logs") == "metric":
            # 指标规则：走 Grafana/Prometheus，**完全不碰 ES**（ES 可能根本没配）。
            # 计时状态的推进、恢复通知都在 metric_rule_engine 里完成。
            from app.services import metric_rule_engine

            metric_outcome = metric_rule_engine.evaluate_metric_rule(db, rule)
            # 恢复行绝不进 process_actions —— 那里只认「又命中了」，会开新告警，
            # 于是回落后的低于阈值的值反而会开出一条新单。引擎已经分开放进
            # `outcome.recoveries` 了，这里再滤一次是双保险。
            results = [r for r in metric_outcome.rows if not r.get("recovery")]
        else:
            es = ESService(config=_get_es_config_from_db(db))

            # 坏配置明确报错（落 error 执行日志），绝不静默降级成空 stages
            # 走旧 nodes 路径 —— 那会让规则「跑成功但查的不是它配的东西」。
            from app.schemas.rule import validate_rule_config

            try:
                stages = json.loads(rule.stages) if rule.stages else []
                output_mapping = json.loads(rule.output_mapping) if rule.output_mapping else {}
            except Exception as exc:
                raise ValueError(
                    f"规则配置损坏：stages/output_mapping 不是合法 JSON（{exc}）"
                ) from exc
            cfg_err = validate_rule_config(stages, None, output_mapping)
            if cfg_err:
                raise ValueError(cfg_err)

            if stages:
                results = es.execute_multi_stage_rule(stages, output_mapping)
            else:
                try:
                    nodes = json.loads(rule.nodes or "[]")
                except Exception as exc:
                    raise ValueError(f"规则配置损坏：nodes 不是合法 JSON（{exc}）") from exc
                if not isinstance(nodes, list) or not all(
                    isinstance(n, dict) for n in nodes
                ):
                    raise ValueError("规则配置损坏：nodes 必须是对象数组")
                results = es.execute_query(rule.es_index, nodes)

            # ES 降级/截断快照（P1-8/9）：必须在 actions 与原始
            # 日志回填之前取，后者会重置 es 的降级状态
            es_degraded = list(getattr(es, "last_degraded_reasons", []))
            # 深夜评 P1-10/15：计数冻结只认计数降级（展示截断
            # 不冻，否则长期截断计数永久恒 0）；自动封堵降待
            # 确认只认封堵降级。旧 mock 无分级属性时退回全降级。
            es_count_degraded = bool(getattr(
                es, "last_count_degraded",
                bool(es_degraded)))
            es_block_degraded = bool(getattr(
                es, "last_block_degraded", bool(es_degraded)))
            es_truncated = bool(getattr(es, "last_truncated", False))
            es_agg_warnings = list(
                getattr(es, "last_aggregation_warnings", []))

            # 反向映射 output_mapping 字段（中→英），确保 Action mapping 能匹配
            results = reverse_output_mapping(output_mapping, results)

        result.total = len(results)

        # 给每个动作带上规则元数据（create_alert / telegram 都要用）。
        # write_mysql 忽略这几个键也没副作用。
        # 窗口指纹（夜评 P1-8）：stages/nodes 配置哈希进水位
        # 隔离键，规则改窗口/过滤/索引即新水位首轮建基线，
        # 不同规则/不同窗口互不覆盖快照。
        # 深夜评 P1-13：指纹必须含 output_mapping 与动作字段
        # 映射，改映射/别名后旧快照不能再与新计数相减。
        _window_fp = window_fingerprint(
            stages, output_mapping, actions, rule)
        for act in actions:
            act["_rule_id"] = rule.id
            act["_rule_name"] = rule.name
            act["_rule_severity"] = getattr(rule, "severity", "medium")
            act["_window_fingerprint"] = _window_fp

        executor = RuleExecutor(db)
        # 计数降级轮次计数是部分值：不推进水位（P1-8）；
        # 展示截断轮次已返回行计数精确，照常推进（深夜评
        # P1-10），状态仍 partial。封堵降级单独传（P1-15）。
        written = executor.process_actions(
            actions, results,
            degraded=es_count_degraded,
            block_degraded=es_block_degraded)
        result.written = written or 0
        result.alert_count = executor.last_alert_count or 0

        # 指标规则没有 ES 原始日志可挂；stages 为空时这里本来也会自动跳过，
        # 这个条件只是把意图写明白。
        if executor.created_alert_ids and stages and metric_outcome is None:
            store_raw_logs_for_alerts(db, es, stages, executor.created_alert_ids)

        rule.last_run = local_now()
        rule.run_count = (rule.run_count or 0) + 1
        db.commit()

        result.duration_ms = int((time.monotonic() - started) * 1000)
        if keep_preview:
            result.preview = list(results[:20])

        # partial 判定（P1-8/9/11）：ES 部分失败/截断、任一动作
        # 失败（含 TG 未送达待重试）都不报 success。已查到的
        # 结果与已成功的动作照常生效，状态明示不完整。
        result.degraded_reasons = es_degraded
        result.truncated = es_truncated
        result.action_failures = list(executor.action_failures)
        partial_reasons = []
        if es_degraded:
            partial_reasons.append(
                "ES 查询降级：" + "、".join(
                    str(r.get("kind")) for r in es_degraded))
        if es_truncated:
            partial_reasons.append("结果截断，部分命中未处理")
        if executor.action_failure_count:
            partial_reasons.append(
                f"动作失败 {executor.action_failure_count} 项")
        if partial_reasons:
            result.status = "partial"
            result.error = "；".join(partial_reasons)[:2000]

        detail: Dict[str, Any] = {
            "trigger": triggered_by,
            "total_results": result.total,
            "mysql_written": executor.last_mysql_written,
            "alert_created": result.alert_count,
            "total_written": result.written,
            # 动作失败账（P1-11）：TG/封堵失败数进详情，不只写日志
            "telegram_sent": executor.last_telegram_sent,
            "telegram_failed": executor.last_telegram_failed,
            "telegram_deferred": executor.last_telegram_deferred,
            "blocked": executor.last_blocked,
            "block_failed": executor.last_block_failed,
            "block_skipped": executor.last_block_skipped,
            "action_failures": executor.action_failures[:20],
            "action_failure_count": executor.action_failure_count,
            # ES 降级/截断账（P1-8/9）
            "es_degraded": es_degraded,
            "count_degraded": es_count_degraded,
            "block_degraded": es_block_degraded,
            "truncated": es_truncated,
            "aggregation_warnings": es_agg_warnings[:20],
            # 计数口径诊断：窗口总数→增量（重叠窗不重复累加，P1-12）
            "counting": "window_snapshot_delta",
            "count_diagnostics": executor.count_diagnostics[:20],
        }
        if metric_outcome is not None:
            # 无数据 / 恢复计数等指标规则特有的账，写进 detail 一起记。
            detail.update(metric_outcome.to_detail())
        if stages:
            # 每 stage 查询摘要/返回数 + 域名来源，定位阶段2为空用
            detail["stage_diagnostics"] = getattr(
                es, "last_stage_diagnostics", [])
            detail["domain_sources"] = [
                r.get("_domain_source", "none") for r in results[:20]
                if isinstance(r, dict)]

        record_execution_log(
            db,
            rule_id=rule.id,
            rule_name=result.rule_name,
            alert_count=result.alert_count,
            detail=detail,
            status=result.status,
            error_message=result.error if result.status != "success" else None,
            duration_ms=result.duration_ms,
            triggered_by=triggered_by,
        )

        logger.info(
            "rule %s %s: %s results, %s written, %sms",
            result.rule_name, result.status, result.total,
            result.written, result.duration_ms,
            extra={"event": "rule.run.ok", "rule_id": rule_id,
                   "duration_ms": result.duration_ms, "total": result.total},
        )

    except Exception as e:
        try:
            db.rollback()
        except Exception:
            pass
        result.status = "error"
        result.error = str(e)[:2000]
        result.duration_ms = int((time.monotonic() - started) * 1000)
        logger.exception(
            "rule %s failed: %s", result.rule_name or rule_id, e,
            extra={"event": "rule.run.failed", "rule_id": rule_id,
                   "duration_ms": result.duration_ms},
        )
        try:
            record_execution_log(
                db,
                rule_id=rule_id,
                rule_name=result.rule_name,
                alert_count=0,
                detail={"trigger": triggered_by,
                        "es_degraded": es_degraded,
                        "truncated": es_truncated},
                status="error",
                error_message=result.error,
                duration_ms=result.duration_ms,
                triggered_by=triggered_by,
            )
        except Exception:
            pass
    finally:
        _release_lock()

    return result


def record_missed_run(rule_id: int, rule_name: str = "", reason: str = "错过触发窗口", *, db=None) -> None:
    """把「漏跑」记进执行日志。

    APScheduler 的 ``misfire_grace_time`` 一过就把这一轮整个吞掉，什么痕迹都不留。
    ``max_instances=1`` 也一样 —— 并发触发直接丢弃。这两件事以前在界面上完全看
    不见，于是「调度器绿着灯但一条规则都没跑」能一直糊弄下去。

    ``db`` 可注入 —— 调度器线程不传，自己开 SessionLocal；测试传进来的
    in-memory session。**别在这里默认开 SessionLocal**：那会写到另一个库去。
    """
    from app.services.rule_executor import record_execution_log

    def _write(session):
        record_execution_log(
            session,
            rule_id=rule_id,
            rule_name=rule_name or "",
            alert_count=0,
            detail={"trigger": "scheduler", "reason": reason},
            status="missed",
            error_message=reason,
            duration_ms=0,
            triggered_by="scheduler",
        )

    if db is not None:
        _write(db)
        return

    from app.models.base import SessionLocal
    own = SessionLocal()
    try:
        _write(own)
    finally:
        own.close()
