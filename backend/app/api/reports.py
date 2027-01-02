"""
巡检报告 API
- POST /api/reports/inspection   生成报告（自动入库；可勾选脚本执行）
- GET  /api/reports              分页列表（只读）
- GET  /api/reports/{id}        预览（含 scripts stdout，只读）
- DELETE /api/reports/{id}      删除

生成是写操作（入库 + 可能执行脚本），只能 POST：GET 会被浏览器
顶层导航带上 SameSite=Lax cookie 跨站触发（<img>/链接预取即可
让管理员浏览器生成报告并跑脚本），故 GET /inspection 直接 405。
"""
import json
import time as _time
from datetime import datetime, timedelta
from typing import List, Optional

from fastapi import APIRouter, Body, Depends, Query
from pydantic import BaseModel, field_validator
from sqlalchemy import and_, case, func, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.base import get_db
from app.models.user import User
from app.models.address import Address
from app.models.address_domain import AddressDomain
from app.models.alert import Alert
from app.models.blocklist import BlocklistEntry
from app.models.script import Script
from app.models.inspection_report import InspectionReport
from app.models.ingest_endpoint import IngestEndpoint
from app.models.ingest_log import IngestLog
from app.models.ingest_sender import IngestSender
from app.models.config import SystemConfig
from app.api.security import get_current_user
from fastapi import HTTPException
from app.core.permissions import has_permission, require_permission
from app.api.inspect import (
    _compute_server_metrics,
    _record_script_run,
    _require_script_execution_enabled,
    _run_script,
)
from app.core.logging import get_logger
from app.utils.timezone import format_dt, local_now, now_cst, to_utc
from app.schemas.common import Response

logger = get_logger(__name__)

router = APIRouter(prefix="/api/reports", tags=["Reports"])


# ── Pydantic ──────────────────────────────────────────────────────────────────
class ReportGenResp(BaseModel):
    id: int
    report_date: str
    generated_at: str


def _save_inspection_report(db, *, report_date, created_by, fields):
    """同日同人一份报告的 upsert：查到覆盖、查不到插入、并发撞唯一键
    回退更新赢家那行（最后写入者胜，与重复点「生成」的覆盖语义一致）。

    先查后写本身挡不住并发：两个请求都查到无行、各插一行。唯一键
    uq_inspection_reports_date_creator 让输家 commit 时拿
    IntegrityError，这里回滚后重查已有行再覆盖，而不是把 500 抛给
    用户。重试上限 3 次：每轮都重新查-写，极端竞态下仍撞键就把
    IntegrityError 原样抛出（不无限重试、不吞真错误；非唯一键的
    IntegrityError 重查后更新同一行也会再次失败，最终照样抛出）。
    """
    creator = created_by or "admin"
    last_exc = None
    for _attempt in range(3):
        rec = (
            db.query(InspectionReport)
            .filter(
                InspectionReport.report_date == report_date,
                InspectionReport.created_by == creator,
            )
            # 迁移前存量若还有重复行，覆盖 id 最大那条（与迁移
            # 清理保留口径一致），不随便挑一行。
            .order_by(InspectionReport.id.desc())
            .first()
        )
        if rec is None:
            rec = InspectionReport(report_date=report_date, created_by=creator)
            db.add(rec)
        for key, value in fields.items():
            setattr(rec, key, value)
        try:
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            last_exc = exc
            logger.warning(
                "巡检报告保存撞唯一键（report_date=%s created_by=%s），"
                "回退更新已有记录", report_date, creator)
            continue
        db.refresh(rec)
        return rec
    raise last_exc


# 报告封堵清单上限（P1-22）：24 小时窗口大封堵量时清单只取前
# 这么多条（按封堵时间升序），汇总走 SQL 全量聚合不随截断
# 缩水，summary.truncated/shown 明示；证据查询只看窗口前
# 回看期内的记录，不再全历史拉取、历史域名不跨时污染本条。
_REPORT_BLOCKLIST_LIMIT = 1000
# 封堵清单固定取生成报告前 24 小时滚动窗口（手动/定时同一口径），
# 不随报告日期/自然日/range_days 漂移：早上生成的报告也要含昨天
# 白天封的记录，生成时刻之后的记录不提前进报告。
_REPORT_BLOCKLIST_WINDOW_HOURS = 24
_REPORT_EVIDENCE_LOOKBACK_DAYS = 7
_REPORT_EVIDENCE_ROW_LIMIT = 20000


def _chunks(values, size=500):
    values = sorted(values)
    for i in range(0, len(values), size):
        yield values[i:i + size]


def _report_blocklist(db, window_start, window_end):
    """报告窗口内封堵 IP 清单 + 汇总统计。

    窗口由调用方传入（生成报告前 24 小时滚动窗口，含两端），按
    封堵时间（pending 尚未下发用落账时间）过滤；清单与汇总共用
    同一窗口，窗口起止随 summary 落快照供各端标注。清单只含
    攻击地址/攻击域名/攻击时间/封堵时间/渠道五字段（状态等只进
    汇总，不进清单行）。清单封顶 _REPORT_BLOCKLIST_LIMIT
    条（只取展示所需列），汇总 total/独立IP/状态/渠道走 SQL
    全量聚合，截断在 summary 明示。攻击域名优先台账域名
    （CF 逐域名一条），GCP/脚本台账域名为空时用 IP 关联域名
    补全——只认证据时间在 [窗口前回看期, 本条封堵时间] 内的
    关联，历史域名/封堵后新攻击的域名不填进本条。攻击时间取
    封堵前最近一次攻击证据（同证据窗），查不到留空不编造。
    """
    effective_at = func.coalesce(BlocklistEntry.blocked_at,
                                 BlocklistEntry.created_at)
    in_window = (effective_at >= window_start, effective_at <= window_end)
    entries = (
        db.query(BlocklistEntry.ip, BlocklistEntry.domain,
                 BlocklistEntry.blocked_at, BlocklistEntry.created_at,
                 BlocklistEntry.channel)
        .filter(*in_window)
        .order_by(effective_at.asc(), BlocklistEntry.id.asc())
        .limit(_REPORT_BLOCKLIST_LIMIT)
        .all()
    )
    # 汇总全量口径（SQL 聚合，不随清单截断缩水）
    total, distinct_ips = (
        db.query(func.count(BlocklistEntry.id),
                 func.count(func.distinct(BlocklistEntry.ip)))
        .filter(*in_window).one())
    by_status = {k or "": int(n) for k, n in (
        db.query(BlocklistEntry.status, func.count(BlocklistEntry.id))
        .filter(*in_window).group_by(BlocklistEntry.status).all())}
    by_channel = {k or "": int(n) for k, n in (
        db.query(BlocklistEntry.channel, func.count(BlocklistEntry.id))
        .filter(*in_window).group_by(BlocklistEntry.channel).all())}
    ledger_domains = {d for (d,) in (
        db.query(func.distinct(BlocklistEntry.domain))
        .filter(*in_window, BlocklistEntry.domain.isnot(None),
                BlocklistEntry.domain != "").all()) if d}
    # 补全域名全量 distinct：清单截断时只数已展示条目的补全
    # 域名会让 distinct_domains 缩水，却宣称「汇总为全量口径」。
    # 改 SQL join 全量求 distinct：台账域名为空的窗口条目，
    # 关联/台账证据域名在证据窗内且首次出现不晚于该条封堵
    # 时间（与逐条 filled 判定同语义，exists 一条即计入）。
    evidence_floor_early = window_start - timedelta(
        days=_REPORT_EVIDENCE_LOOKBACK_DAYS)
    empty_domain_entry = and_(
        *in_window,
        or_(BlocklistEntry.domain.is_(None),
            BlocklistEntry.domain == ""))
    assoc_seen = func.coalesce(AddressDomain.last_attack_at,
                               AddressDomain.created_at)
    assoc_first = case(
        (and_(AddressDomain.created_at.isnot(None),
              or_(AddressDomain.last_attack_at.is_(None),
                  AddressDomain.created_at
                  <= AddressDomain.last_attack_at)),
         AddressDomain.created_at),
        else_=AddressDomain.last_attack_at)
    filled_domains = {d for (d,) in (
        db.query(func.distinct(AddressDomain.domain))
        .join(BlocklistEntry,
              and_(BlocklistEntry.ip == AddressDomain.ip_address,
                   empty_domain_entry))
        .filter(AddressDomain.domain.isnot(None),
                AddressDomain.domain != "",
                assoc_seen >= evidence_floor_early,
                assoc_seen <= window_end,
                or_(assoc_first.is_(None),
                    assoc_first <= effective_at))
        .all()) if d}
    addr_seen_expr = func.coalesce(Address.end_time,
                                   Address.start_time,
                                   Address.created_at)
    addr_first = case(
        (and_(Address.start_time.isnot(None),
              or_(Address.created_at.is_(None),
                  Address.start_time <= Address.created_at)),
         Address.start_time),
        else_=Address.created_at)
    filled_domains |= {d for (d,) in (
        db.query(func.distinct(Address.domain))
        .join(BlocklistEntry,
              and_(BlocklistEntry.ip == Address.ip_address,
                   empty_domain_entry))
        .filter(Address.domain.isnot(None), Address.domain != "",
                addr_seen_expr >= evidence_floor_early,
                addr_seen_expr <= window_end,
                or_(addr_first.is_(None),
                    addr_first <= effective_at))
        .all()) if d}

    evidence_floor = window_start - timedelta(
        days=_REPORT_EVIDENCE_LOOKBACK_DAYS)
    ips = sorted({e.ip for e in entries if e.ip})
    # ip -> [(domain, first_seen, last_seen)]，逐条按封堵时间过滤
    domains_by_ip = {}
    attack_by_ip_domain = {}
    attack_by_ip = {}
    evidence_truncated = False

    def _add_domain(ip, domain, first_seen, last_seen):
        if not domain:
            return
        rows = domains_by_ip.setdefault(ip, [])
        for i, (d, f, l) in enumerate(rows):
            if d == domain:
                firsts = [t for t in (f, first_seen) if t]
                lasts = [t for t in (l, last_seen) if t]
                rows[i] = (d, min(firsts) if firsts else None,
                           max(lasts) if lasts else None)
                return
        rows.append((domain, first_seen, last_seen))

    if ips:
        for chunk in _chunks(ips):
            assoc_rows = (
                db.query(AddressDomain.ip_address, AddressDomain.domain,
                         AddressDomain.last_attack_at,
                         AddressDomain.created_at)
                .filter(AddressDomain.ip_address.in_(chunk),
                        func.coalesce(AddressDomain.last_attack_at,
                                      AddressDomain.created_at)
                        >= evidence_floor,
                        func.coalesce(AddressDomain.last_attack_at,
                                      AddressDomain.created_at)
                        <= window_end)
                .limit(_REPORT_EVIDENCE_ROW_LIMIT + 1)
                .all())
            evidence_truncated = evidence_truncated or \
                len(assoc_rows) > _REPORT_EVIDENCE_ROW_LIMIT
            assoc_rows = assoc_rows[:_REPORT_EVIDENCE_ROW_LIMIT]
            for ip, domain, last_attack_at, created_at in assoc_rows:
                seen = last_attack_at or created_at
                # 回填行 created_at 是回填时间，首次出现取两者较早
                firsts = [t for t in (created_at, last_attack_at) if t]
                _add_domain(ip, domain,
                            min(firsts) if firsts else None, seen)
                if seen:
                    attack_by_ip_domain.setdefault(
                        (ip, domain), []).append(seen)
                    attack_by_ip.setdefault(ip, []).append(seen)
            addr_seen = func.coalesce(Address.end_time,
                                      Address.start_time,
                                      Address.created_at)
            addr_rows = (
                db.query(Address.ip_address, Address.domain,
                         Address.start_time, Address.end_time,
                         Address.created_at)
                .filter(Address.ip_address.in_(chunk),
                        addr_seen >= evidence_floor,
                        addr_seen <= window_end)
                .limit(_REPORT_EVIDENCE_ROW_LIMIT + 1)
                .all())
            evidence_truncated = evidence_truncated or \
                len(addr_rows) > _REPORT_EVIDENCE_ROW_LIMIT
            addr_rows = addr_rows[:_REPORT_EVIDENCE_ROW_LIMIT]
            for ip, domain, start_time, end_time, created_at in addr_rows:
                seen = end_time or start_time or created_at
                firsts = [t for t in (start_time, created_at) if t]
                _add_domain(ip, domain,
                            min(firsts) if firsts else None, seen)
                if seen:
                    attack_by_ip.setdefault(ip, []).append(seen)
                    if domain:
                        attack_by_ip_domain.setdefault(
                            (ip, domain), []).append(seen)
            alert_seen = func.coalesce(Alert.last_seen_at,
                                       Alert.created_at)
            alert_rows = (
                db.query(Alert.src_ip, Alert.last_seen_at,
                         Alert.created_at)
                .filter(Alert.src_ip.in_(chunk),
                        alert_seen >= evidence_floor,
                        alert_seen <= window_end)
                .order_by(alert_seen.desc())
                .limit(_REPORT_EVIDENCE_ROW_LIMIT + 1)
                .all())
            evidence_truncated = evidence_truncated or \
                len(alert_rows) > _REPORT_EVIDENCE_ROW_LIMIT
            alert_rows = alert_rows[:_REPORT_EVIDENCE_ROW_LIMIT]
            for ip, last_seen_at, created_at in alert_rows:
                seen = last_seen_at or created_at
                if seen:
                    attack_by_ip.setdefault(ip, []).append(seen)

    items = []
    for e in entries:
        blocked_at = e.blocked_at or e.created_at
        filled = sorted(
            d for d, first_seen, last_seen in domains_by_ip.get(e.ip, [])
            if (not blocked_at or first_seen is None
                or first_seen <= blocked_at)
            and (last_seen is None or last_seen >= evidence_floor))
        domain = (e.domain or "").strip() or "、".join(filled)
        # 封堵之后的新攻击不能冒充本次封堵的攻击时间：只取封堵前
        # 最近一次证据（域名精确关联优先，其次该 IP 任意证据）。
        # 精确证据全在封堵之后时必须回退 IP 级封堵前证据，
        # 不能因为精确列表非空就把攻击时间留空放大。
        def _before(times):
            return [t for t in (times or [])
                    if not blocked_at or t <= blocked_at]
        before = _before(attack_by_ip_domain.get((e.ip, e.domain))) \
            or _before(attack_by_ip.get(e.ip))
        attack_at = max(before) if before else None
        items.append({
            "ip_address": e.ip,
            "domain": domain,
            "attack_time": format_dt(attack_at) or "",
            "blocked_at": format_dt(blocked_at) or "",
            "channel": e.channel or "",
        })

    shown_domains = {d for i in items
                     for d in i["domain"].split("、") if d}
    summary = {
        # 时间范围标注（手动预览/定时 Word/导出共用，快照同存）；
        # 旧报告快照无此字段，展示端不补造。
        "window_start": format_dt(window_start) or "",
        "window_end": format_dt(window_end) or "",
        "window_hours": (
            int((window_end - window_start).total_seconds() // 3600)
            if (window_end - window_start).total_seconds() % 3600 == 0
            else round((window_end - window_start).total_seconds() / 3600, 2)),
        "total": int(total or 0),
        "shown": len(items),
        "truncated": int(total or 0) > len(items),
        # 证据查询触顶：攻击时间/域名补全可能不完整
        "evidence_truncated": evidence_truncated,
        "limit": _REPORT_BLOCKLIST_LIMIT,
        "distinct_ips": int(distinct_ips or 0),
        # 台账域名 + 补全域名均全量 distinct（SQL join，不随
        # 清单截断缩水）；shown_domains 只是已展示子集，并入
        # 兜底防证据口径边缘差异漏数
        "distinct_domains": len(
            ledger_domains | filled_domains | shown_domains),
        "active": by_status.get("active", 0),
        "pending": by_status.get("pending", 0),
        "failed": by_status.get("failed", 0),
        "expired": by_status.get("expired", 0),
        "removed": by_status.get("removed", 0),
        "rejected": by_status.get("rejected", 0),
        "by_status": by_status,
        "by_channel": by_channel,
    }
    return items, summary


# ── 生成报告（自动入库）───────────────────────────────────────────────────────
def generate_inspection_report(db, *, created_by, date="", script_ids=None,
                               endpoint_ids=None, include_addresses=True,
                               include_monitoring=True, include_blocklist=True, summary_text="",
                               section_order=None, range_days=1):
    """手动与定时共用的报告生成（同一模板/同一口径，不另写一套）。

    range_days>1 时地址与监控窗口按最近 range_days 天（截至 date 当天）统计。
    封堵 IP 清单例外：固定取生成时刻（now）前 24 小时滚动窗口，
    不随 date/range_days 走——手动（date=当天）与定时（date=昨天）
    因此同一口径，汇总与清单同窗口。返回与手动接口相同的 data
    dict，报告已入库。
    """
    ids = list(script_ids or [])
    now = now_cst()
    if date:
        try:
            day = datetime.strptime(date, "%Y-%m-%d")
        except ValueError:
            day = now
    else:
        day = now
    range_days = max(1, min(int(range_days or 1), 31))
    day_end = day.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1) - timedelta(seconds=1)
    day_start = day_end - timedelta(days=range_days) + timedelta(seconds=1)

    # Part 1: 地址列表
    if include_addresses:
        addrs = (
            db.query(Address)
            .filter(Address.created_at >= day_start, Address.created_at <= day_end)
            .order_by(Address.attack_count.desc())
            .all()
        )
        # 一次查回窗口内全部相关告警（只取需要的列），内存里按 IP 取
        # 最新一条 —— 旧写法每个地址一条查询，地址一多就是 N+1。
        suggestion_by_ip = {}
        if addrs:
            alert_rows = (
                db.query(Alert.src_ip, Alert.handle_suggestion)
                .filter(
                    Alert.src_ip.in_([a.ip_address for a in addrs]),
                    Alert.created_at >= day_start,
                    Alert.created_at <= day_end,
                )
                .order_by(Alert.created_at.desc(), Alert.id.desc())
                .all()
            )
            for src_ip, suggestion in alert_rows:
                # 已按时间倒序，首见即该 IP 最新告警（与旧逐条
                # order_by(created_at.desc()).first() 同口径，
                # 并列时以 id 大者为准，结果确定）。
                suggestion_by_ip.setdefault(src_ip, suggestion or "")
        addresses = []
        for a in addrs:
            addresses.append({
                "ip_address": a.ip_address,
                "country": a.country or "",
                "domain": a.domain or "",
                "start_time": format_dt(a.start_time),
                "end_time": format_dt(a.end_time),
                "duration": a.duration or 0,
                "attack_count": a.attack_count or 0,
                "severity": a.severity or "medium",
                "handle_suggestion": suggestion_by_ip.get(a.ip_address, ""),
            })
    else:
        addresses = None

    # Part 1.5: 封堵 IP 清单（攻击地址/攻击域名/攻击时间/封堵
    # 时间/渠道 + 汇总）。窗口锚定生成时刻 now（与 generated_at
    # 同一时刻），不用自然日 day_start/day_end。
    if include_blocklist:
        blocklist, blocklist_summary = _report_blocklist(
            db, now - timedelta(hours=_REPORT_BLOCKLIST_WINDOW_HOURS), now)
    else:
        blocklist, blocklist_summary = None, None

    # Part 2: 服务器监控（24 小时）
    if include_monitoring:
        is_today = day_end.date() == now.date()
        # day_end 是 naive 北京时间：无时区 .timestamp() 会按宿主机 TZ 解读，
        # UTC 宿主机上监控窗口整体偏 8 小时。to_utc 先按北京时区定锚。
        end_ts = int(_time.time()) if is_today else int(to_utc(day_end).timestamp())
        servers, prom_url, err = _compute_server_metrics(db, end_ts, 86400 * range_days)
    else:
        servers, err = None, None

    # Part 3: 脚本执行（仅勾选）
    # 与手动/封堵/adhoc 同一隔离执行器 _run_script，并统一落
    # ScriptRunLog 审计（trigger=report；手动为操作者用户名，
    # 定时为 scheduled）—— 报告里跑过的脚本不能是审计盲区。
    scripts_out = []
    skipped_scripts = []
    if ids:
        # 只执行 is_active=True 的脚本：勾选/模板保存之后脚本可能被
        # 停用或删除，执行时复核，停用/删除跳过并记日志（手动勾选、
        # 定时模板同一口径，不能靠旧勾选绕过停用）。
        rows = db.query(Script).filter(Script.id.in_(ids)).order_by(Script.id).all()
        by_id = {s.id: s for s in rows}
        for sid in ids:
            s = by_id.get(sid)
            if s is None:
                logger.warning("报告脚本 id=%s 已删除，跳过执行", sid)
                skipped_scripts.append({"id": sid, "name": "", "reason": "脚本已删除"})
            elif not s.is_active:
                logger.warning("报告脚本 id=%s「%s」已停用，跳过执行", sid, s.name)
                skipped_scripts.append({"id": sid, "name": s.name, "reason": "脚本已停用"})
        for s in [r for r in rows if r.is_active]:
            started = local_now()
            try:
                r = _run_script(s.content, s.script_type, timeout=20, db=db)
            except Exception as e:
                r = {"exit_code": 1, "stdout": "",
                     "stderr": "执行异常: %s" % str(e)}
            _record_script_run(
                db, r,
                script_id=s.id, script_name=s.name,
                script_type=s.script_type, code=s.content,
                run_by=created_by, trigger="report", started_at=started,
            )
            scripts_out.append({
                "id": s.id,
                "name": s.name,
                "script_type": s.script_type,
                "exit_code": r.get("exit_code"),
                "stdout": (r.get("stdout") or "")[:3000],
                "stderr": (r.get("stderr") or "")[:1000],
            })

    # Part 4: 接收端口（勾选的每个接口取最近一条）
    # 勾了就要 —— 不看 token，也不看绑定状态。绑定只用来认人/起名字，
    # 不是进日报的闸门；日报的闸门就是这个勾选。
    ingested = []
    if endpoint_ids:
        eids = [int(x) for x in endpoint_ids]
        for eid in eids:
            ep = db.query(IngestEndpoint).filter(IngestEndpoint.id == eid).first()
            if not ep:
                continue
            # 「最新一条」按源端发送时间排序，没有就退回接收顺序。
            # 早先固定 order_by(id.desc()) —— 重试送达的旧批次会顶掉新数据。
            log = (
                db.query(IngestLog)
                .filter(IngestLog.endpoint_id == eid)
                .order_by(IngestLog.sent_at.desc(), IngestLog.id.desc())
                .first()
            )
            sender_name = ""
            if log and log.sender_id:
                s = db.query(IngestSender).filter(IngestSender.id == log.sender_id).first()
                if s:
                    sender_name = s.display_name or s.src_ip or ""
            ingested.append({
                "endpoint_name": ep.name,
                "sender_name": sender_name,
                "received_at": log.received_at.strftime("%Y-%m-%d %H:%M:%S") if (log and log.received_at) else "",
                "payload": log.payload if log else "",
            })

    generated_at_str = format_dt(now)
    report_date_str = day_end.strftime("%Y-%m-%d")

    # 只存聚合值，不存 Prometheus 全量时序（每台约 864 点 × 3 条曲线）。
    # 预览只用 avg/peak，却把整段序列塞进 MEDIUMTEXT，报告一多就撑爆。
    servers_for_store = None
    if servers:
        servers_for_store = []
        for s in servers:
            slim = {k: v for k, v in s.items() if not k.endswith("_series")}
            if isinstance(slim.get("disks"), list):
                slim["disks"] = [
                    {k: v for k, v in d.items() if not k.endswith("_series")}
                    for d in slim["disks"]
                ]
            servers_for_store.append(slim)

    order_keys = [str(k).strip() for k in (section_order or []) if str(k).strip()] or None

    # 组装 content（不含 stdout 详情，仅摘要）
    content = {
        "monitoring_window": f"{range_days * 24} 小时",
        "range_days": range_days,
        "monitoring_connected": err is None,
        "monitoring_error": err,
        "addresses": addresses,
        "blocklist": blocklist,
        "blocklist_summary": blocklist_summary,
        "servers": servers_for_store,
        "ingested": ingested,
        "summary_text": summary_text,
        # 章节顺序随报告快照。导出必须读这里，不能读导出当下的 UI 状态，
        # 否则上周生成的报告会按今天点的顺序导出。
        "section_order": order_keys,
        # 跳过执行的脚本（停用/已删除）随报告快照，预览能看见为什么没跑
        "skipped_scripts": skipped_scripts,
        # scripts 预览仅含基本信息，不含 stdout
        "scripts_preview": [
            {
                "id": sc["id"],
                "name": sc["name"],
                "script_type": sc["script_type"],
                "exit_code": sc["exit_code"],
                "stderr": sc["stderr"][:200] if sc["stderr"] else "",
            }
            for sc in scripts_out
        ],
    }

    # 完整 scripts（含 stdout）存 scripts_json
    scripts_json_str = json.dumps(scripts_out, ensure_ascii=False)

    # 同一天同一个人重复点「生成」是覆盖而不是插第二行 —— 双击不该出
    # 两份报告。并发下靠唯一键 + 撞键回退更新兜底（见
    # _save_inspection_report），不能只靠先查后写。
    rec = _save_inspection_report(
        db,
        report_date=report_date_str,
        created_by=created_by,
        fields={
            "generated_at": generated_at_str,
            "address_count": len(addresses) if addresses else 0,
            "script_count": len(scripts_out),
            "content": json.dumps(content, ensure_ascii=False),
            "scripts_json": scripts_json_str,
        },
    )

    return {
            "id": rec.id,
            "report_date": report_date_str,
            "generated_at": generated_at_str,
            "address_count": len(addresses) if addresses else 0,
            "script_count": len(scripts_out),
            "addresses": addresses,
            "blocklist": blocklist,
            "blocklist_summary": blocklist_summary,
            "servers": servers,
            "monitoring_connected": err is None,
            "monitoring_error": err,
            "scripts": scripts_out,
            "skipped_scripts": skipped_scripts,
            "ingested": ingested,
            "summary_text": summary_text,
            "section_order": order_keys,
            "range_days": range_days,
    }


class ReportGenRequest(BaseModel):
    """报告生成入参（POST body）。

    id 列表与章节顺序同时接受数组与逗号分隔字符串，include_* 接受
    布尔与 "0"/"false" —— 旧 GET query 形态的调用方平移过来不用改
    参数拼法，只改方法与传参位置。
    """
    date: str = ""
    script_ids: List[int] = []
    endpoint_ids: List[int] = []
    include_addresses: bool = True
    include_monitoring: bool = True
    include_blocklist: bool = True
    summary_text: str = ""
    section_order: List[str] = []

    @field_validator("script_ids", "endpoint_ids", mode="before")
    @classmethod
    def _coerce_ids(cls, value):
        if value is None or value == "":
            return []
        if isinstance(value, (int, str)):
            value = str(value).split(",")
        ids = []
        for item in value:
            try:
                ids.append(int(str(item).strip()))
            except (TypeError, ValueError):
                continue
        return ids

    @field_validator("section_order", mode="before")
    @classmethod
    def _coerce_order(cls, value):
        if value is None or value == "":
            return []
        if isinstance(value, str):
            value = value.split(",")
        return [str(k).strip() for k in value if str(k).strip()]


@router.post("/inspection", response_model=Response)
def inspection_report(
    req: Optional[ReportGenRequest] = Body(default=None),
    db: Session = Depends(get_db),
    # 报告本身是 operate 业务；勾选脚本执行另需 execute_scripts + 执行开关
    current_user: User = Depends(require_permission("operate")),
):
    req = req or ReportGenRequest()
    if req.script_ids:
        if not has_permission(current_user, "execute_scripts", db=db):
            raise HTTPException(status_code=403, detail="Requires permission: execute_scripts")
        _require_script_execution_enabled(db)
    data = generate_inspection_report(
        db, created_by=current_user.username, date=req.date,
        script_ids=req.script_ids, endpoint_ids=req.endpoint_ids,
        include_addresses=req.include_addresses,
        include_monitoring=req.include_monitoring,
        include_blocklist=req.include_blocklist,
        summary_text=req.summary_text, section_order=req.section_order)
    return Response(data=data)


@router.get("/inspection", response_model=Response)
def inspection_report_get_rejected():
    """生成报告已改为 POST；GET 不再有任何副作用，直接 405。"""
    raise HTTPException(
        status_code=405,
        detail="报告生成请用 POST /api/reports/inspection（GET 只读）",
        headers={"Allow": "POST"},
    )


# ── 报告列表 ──────────────────────────────────────────────────────────────────
@router.get("", response_model=Response)
def list_reports(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("view_business"))
):
    total = db.query(InspectionReport).count()
    rows = (
        db.query(InspectionReport)
        .order_by(InspectionReport.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    items = [
        {
            "id": r.id,
            "report_date": r.report_date,
            "generated_at": r.generated_at,
            "address_count": r.address_count,
            "script_count": r.script_count,
            "created_by": r.created_by,
            "source": getattr(r, "source", "manual") or "manual",
            "schedule_period": getattr(r, "schedule_period", "") or "",
            "delivery_status": getattr(r, "delivery_status", "") or "",
            "delivery_detail": getattr(r, "delivery_detail", "") or "",
            "created_at": r.created_at.strftime("%Y-%m-%d %H:%M:%S") if r.created_at else "",
        }
        for r in rows
    ]
    return Response(data={"total": total, "items": items, "page": page, "page_size": page_size})


# ── 今日速览默认模板（可编辑保存，存 system_config）───────────────────
# 评审 P1-15：旧默认是含具体服务器/IP 数/流量/余额的虚构文本，
# 未配模板时定时报告会把无关数据当当日结论发出去。默认改明确
# 占位，不含任何具体数值；真实结论由用户在模板里填写，或靠
# 报告正文的当日数据段。
DEFAULT_SUMMARY_TEMPLATE = (
    "【未配置模板】今日速览尚未配置，本段不含当日结论。"
    "请在巡检报告模板中填写速览内容；以下为系统按当日数据生成的巡检内容。")

# 旧虚构默认文本的 sha256（原文已删除，只留哈希识别存量）：
# 用户曾把旧默认原样保存进 system_config 时，读取侧按哈希
# 识别并替换为占位，避免虚构数据继续进定时报告。用户自己
# 改过的文本哈希不同，不受影响。
_LEGACY_FICTIONAL_SUMMARY_SHA256 = (
    "d24e6317fc743d127de313a06b46601f29398d912e1b54e0047654ddba0ebb7a")


def effective_summary_text(cfg) -> str:
    """模板配置 → 实际速览文本：未配置/旧虚构默认 → 占位。"""
    import hashlib
    text = str((cfg or {}).get("summary_text") or "").strip()
    if not text:
        return DEFAULT_SUMMARY_TEMPLATE
    if hashlib.sha256(text.encode("utf-8")).hexdigest() == \
            _LEGACY_FICTIONAL_SUMMARY_SHA256:
        return DEFAULT_SUMMARY_TEMPLATE
    return text


def _get_report_template_cfg(db):
    cfg = db.query(SystemConfig).filter(SystemConfig.key == "report_template").first()
    if cfg and cfg.value:
        try:
            return json.loads(cfg.value)
        except Exception:
            return {}
    return {}


@router.get("/summary-template", response_model=Response)
def get_summary_template(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("view_business"))
):
    """返回报告默认模板：template=今日速览文本，config=完整页面配置（勾选/顺序）"""
    cfg = _get_report_template_cfg(db)
    template = effective_summary_text(cfg)
    return Response(data={"template": template, "config": cfg.get("config", {})})


def _config_script_ids(config) -> list:
    """模板 config 里的 script_ids 归一化为去重 int 列表。"""
    ids = []
    for raw in (config or {}).get("script_ids") or []:
        try:
            sid = int(str(raw).strip())
        except (TypeError, ValueError):
            continue
        if sid not in ids:
            ids.append(sid)
    return ids


@router.put("/summary-template", response_model=Response)
def save_summary_template(
    body: dict = Body(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("operate"))
):
    """保存报告默认模板。兼容两种入参：
    1. {template: "..."} — 仅保存今日速览文本（向后兼容）
    2. {template: "...", config: {...}} — 保存完整页面配置

    模板里的 script_ids 是「已授权清单」：定时报告会照它自动跑
    脚本，所以保存时含 script_ids 必须持 execute_scripts ——
    operate 不能靠改模板把脚本塞进定时执行（权限绕过）。脚本还
    必须存在且启用；执行时再复核停用/删除并跳过记日志。
    """
    template = str(body.get("template", "")).strip()
    if not template:
        return Response(code=400, msg="模板不能为空")
    config = body.get("config") or {}
    if not isinstance(config, dict):
        return Response(code=400, msg="config 格式不对")
    script_ids = _config_script_ids(config)
    if script_ids:
        if not has_permission(current_user, "execute_scripts", db=db):
            raise HTTPException(
                status_code=403,
                detail="模板包含执行脚本，需 execute_scripts 权限才能保存"
                       "（定时报告会按模板自动执行这些脚本）")
        rows = {s.id: s for s in
                db.query(Script).filter(Script.id.in_(script_ids)).all()}
        for sid in script_ids:
            script = rows.get(sid)
            if script is None:
                return Response(code=400, msg=f"模板脚本 id={sid} 不存在")
            if not script.is_active:
                return Response(
                    code=400,
                    msg=f"模板脚本「{script.name}」已停用，不能加入模板")
        config = {**config, "script_ids": script_ids}
    payload = {"summary_text": template, "config": config}
    cfg = db.query(SystemConfig).filter(SystemConfig.key == "report_template").first()
    if cfg:
        cfg.value = json.dumps(payload, ensure_ascii=False)
    else:
        cfg = SystemConfig(
            key="report_template",
            value=json.dumps(payload, ensure_ascii=False),
            label="巡检报告默认模板",
            description="巡检报告完整页面配置（今日速览/勾选/顺序，可在页面上编辑保存）",
            group_name="report"
        )
        db.add(cfg)
    db.commit()
    return Response(msg="默认模板已保存")


# ── 定时报告计划 ──────────────────────────────────────────────────────────────
@router.get("/schedule", response_model=Response)
def get_report_schedule(db: Session = Depends(get_db),
                        current_user: User = Depends(require_permission("operate"))):
    from app.services.scheduled_report import config_state
    return Response(data=config_state(db))


# 发送配置字段：SMTP/TG Token/收件人/发送渠道改动需 manage_system。
# operate 只能改启用/周期/时间/范围。前端保存与 run-now 都会回传
# 全量表单，所以按「与现值 diff」判定改动，未改动的回传不算越权。
_SENDING_CONFIG_FIELDS = (
    "channels", "tg_chat_id", "email_recipients",
    "smtp_host", "smtp_port", "smtp_user", "smtp_from", "smtp_use_ssl",
)


def _sending_config_changed(db, body: dict) -> bool:
    from app.services.scheduled_report import get_config
    # 新填的密钥（留空=保持原值）本身就是发送配置改动
    if str(body.get("tg_bot_token") or "").strip():
        return True
    if str(body.get("smtp_password") or "").strip():
        return True
    current = get_config(db)
    for field in _SENDING_CONFIG_FIELDS:
        if field not in body:
            continue
        incoming = body[field]
        if field == "channels":
            incoming = [c for c in (incoming or []) if c in ("telegram", "email")]
            if sorted(incoming) != sorted(current.get(field) or []):
                return True
        elif field == "email_recipients":
            incoming = [str(r).strip() for r in (incoming or []) if str(r).strip()]
            if incoming != list(current.get(field) or []):
                return True
        elif field == "smtp_port":
            try:
                if int(incoming or 465) != int(current.get(field) or 465):
                    return True
            except (TypeError, ValueError):
                return True
        elif field == "smtp_use_ssl":
            if bool(incoming) != bool(current.get(field)):
                return True
        else:
            if str(incoming or "").strip() != str(current.get(field) or "").strip():
                return True
    return False


@router.put("/schedule", response_model=Response)
def save_report_schedule(body: dict = Body(...), db: Session = Depends(get_db),
                         current_user: User = Depends(require_permission("operate"))):
    from app.services.scheduled_report import ScheduledReportError, save_config
    if _sending_config_changed(db, body or {}) and not has_permission(
            current_user, "manage_system", db=db):
        raise HTTPException(
            status_code=403,
            detail="发送配置（SMTP/TG Token/收件人/发送渠道）需 "
                   "manage_system 权限才能修改")
    try:
        state = save_config(db, body)
    except ScheduledReportError as exc:
        return Response(code=400, msg=str(exc))
    return Response(msg="定时报告计划已保存", data=state)


@router.post("/schedule/run-now", response_model=Response)
def run_report_schedule_now(db: Session = Depends(get_db),
                            current_user: User = Depends(require_permission("operate"))):
    from app.services.scheduled_report import (
        authorized_script_ids, run_scheduled_report)
    # run-now 会按模板立即执行脚本并按发送配置发报告：模板含脚本
    # 时再校验 execute_scripts + 执行总开关，不能靠 operate 借
    # 定时模板跑脚本。停用/已删除脚本执行时跳过（不算待执行）。
    tpl = _get_report_template_cfg(db)
    script_ids = authorized_script_ids(
        db, _config_script_ids(tpl.get("config") or {}))
    if script_ids:
        if not has_permission(current_user, "execute_scripts", db=db):
            raise HTTPException(
                status_code=403,
                detail="模板包含执行脚本，立即执行需 execute_scripts 权限")
        _require_script_execution_enabled(db)
    result = run_scheduled_report(db, force=True,
                                  triggered_by=current_user.username)
    if result.get("status") == "failed":
        return Response(code=400, msg=f"定时报告执行失败：{result.get('error') or result.get('detail')}", data=result)
    return Response(msg="定时报告已执行", data=result)


# ── 报告预览（含 stdout）───────────────────────────────────────────────────────
@router.get("/{report_id}", response_model=Response)
def get_report(
    report_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("view_business"))
):
    r = db.query(InspectionReport).filter(InspectionReport.id == report_id).first()
    if not r:
        return Response(code=404, msg="报告不存在")
    content = json.loads(r.content or "{}")
    scripts = json.loads(r.scripts_json or "[]")
    return Response(
        data={
            "id": r.id,
            "report_date": r.report_date,
            "generated_at": r.generated_at,
            "address_count": r.address_count,
            "script_count": r.script_count,
            "created_by": r.created_by,
            "created_at": r.created_at.strftime("%Y-%m-%d %H:%M:%S") if r.created_at else "",
            "addresses": content.get("addresses", []),
            "blocklist": content.get("blocklist", []),
            "blocklist_summary": content.get("blocklist_summary", {}),
            "servers": content.get("servers", []),
            "monitoring_connected": content.get("monitoring_connected"),
            "monitoring_error": content.get("monitoring_error"),
            "scripts_preview": content.get("scripts_preview", []),
            "skipped_scripts": content.get("skipped_scripts", []),
            "scripts": scripts,
            "ingested": content.get("ingested", []),
            "summary_text": content.get("summary_text", ""),
            "section_order": content.get("section_order"),
        }
    )


# ── 删除报告 ──────────────────────────────────────────────────────────────────
@router.delete("/{report_id}", response_model=Response)
def delete_report(
    report_id: int,
    db: Session = Depends(get_db),
    # 报告是审计产物，不能让任意登录用户销毁
    current_user: User = Depends(require_permission("operate"))
):
    r = db.query(InspectionReport).filter(InspectionReport.id == report_id).first()
    if not r:
        return Response(code=404, msg="报告不存在")
    db.delete(r)
    db.commit()
    return Response(msg="报告已删除")
