"""
首页概览聚合接口

前端 ``getDashboardStats`` 先打 ``GET /dashboard/stats``，404 才退回三个
旧端点拼装。这个路由就是那份契约：一次请求给齐地址数 / 规则数 / 告警
统计 / 7 天趋势，以及封堵台账、域名资产、白名单、关键开关状态，
省掉多次往返。全部只读，任意登录角色可看（不含任何凭据）。
"""
import threading
import time as _time
from datetime import datetime, time, timedelta

from fastapi import APIRouter, Depends
from sqlalchemy import case, func, or_
from sqlalchemy.orm import Session

from app.core.permissions import require_permission
from app.models.address import Address
from app.models.alert import Alert
from app.models.asset import DomainAsset
from app.models.base import get_db
from app.models.blocklist import BlocklistEntry
from app.models.rule import Rule
from app.models.user import User
from app.models.whitelist import WhitelistEntry
from app.schemas.common import Response
from app.services import asset_posture, whitelist_assets as wa
from app.services.auto_block import auto_block_enabled
from app.services.scheduled_report import get_config as report_schedule_config
from app.services.script_execution import script_execution_state
from app.utils.timezone import local_now

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


def _count(db, model, *conds) -> int:
    q = db.query(func.count(model.id))
    for c in conds:
        q = q.filter(c)
    return int(q.scalar() or 0)


def _asset_pending(asset) -> bool:
    """待确认判定与资产列表页同口径：只认 confirmed 字段。

    自动识别资产确认后 remark 仍带「自动识别，待确认」字样，
    按文字标记判定会让已确认资产永远算待确认（仪表盘显示 7、
    资产页实际 3 的根因）。
    """
    return not bool(getattr(asset, "confirmed", True))


def _blocklist_stats(db, now, window="today") -> dict:
    """封堵卡：window_blocked 是窗口流量（窗口内真正封过），
    active/pending/failed/verify_abnormal 是当前状态存量。

    待确认/失败/回查异常是待处理积压，生效中是当前封堵面，
    都不能被窗口藏掉：昨天落账仍待确认、两天前封的回查异常，
    今天窗口下显示 0 会误导处置。页面文案标「当前」。
    """
    start, end = asset_posture.window_bounds(now, window)
    blocked = _count(
        db, BlocklistEntry,
        BlocklistEntry.status.in_(("active", "expired", "removed")),
        BlocklistEntry.blocked_at >= start,
        BlocklistEntry.blocked_at < end)
    return {
        # 窗口内真正封过的：后来解封/到期的也算；pending 未封、
        # failed 没封成不算。today_blocked 为旧字段名兼容别名。
        "window_blocked": blocked,
        "today_blocked": blocked,
        "active": _count(db, BlocklistEntry,
                         BlocklistEntry.status == "active"),
        "pending": _count(db, BlocklistEntry,
                          BlocklistEntry.status == "pending"),
        "failed": _count(db, BlocklistEntry,
                         BlocklistEntry.status == "failed"),
        "verify_abnormal": _count(
            db, BlocklistEntry,
            BlocklistEntry.status == "active",
            BlocklistEntry.verify_status.in_(("abnormal", "error"))),
    }


def _alert_stats(db, now, window="today") -> dict:
    """告警卡：window_count/趋势是窗口流量，待处理是当前存量。

    趋势：今天/昨天每 2 小时一桶（12 桶），近7天每天一桶（7 桶），
    零值补齐。pending/critical/high 为当前全部待处理（不论
    创建日）：昨天以前仍待处理的告警不能被今天窗口藏成 0。
    """
    start, end = asset_posture.window_bounds(now, window)
    in_window = (Alert.created_at >= start, Alert.created_at < end)
    window_count_q = db.query(func.count(Alert.id)).filter(*in_window)
    pending_counts = db.query(
        func.coalesce(func.sum(case(
            (Alert.status == "pending", 1), else_=0)), 0),
        func.coalesce(func.sum(case(
            ((Alert.severity == "critical")
             & (Alert.status == "pending"), 1), else_=0)), 0),
        func.coalesce(func.sum(case(
            ((Alert.severity == "high")
             & (Alert.status == "pending"), 1), else_=0)), 0),
    ).one()
    counts = (window_count_q.scalar(),) + tuple(pending_counts)
    rows = (db.query(Alert.created_at).filter(*in_window).all())
    if window == "7d":
        buckets = [(start + timedelta(days=i)).strftime("%Y-%m-%d")
                   for i in range(7)]
        key = lambda dt: dt.strftime("%Y-%m-%d")
    else:
        buckets = [f"{h:02d}:00" for h in range(0, 24, 2)]
        key = lambda dt: f"{dt.hour // 2 * 2:02d}:00"
    by_bucket = {b: 0 for b in buckets}
    for (created,) in rows:
        if created is not None and key(created) in by_bucket:
            by_bucket[key(created)] += 1
    trend = [{"date": b, "count": by_bucket[b]} for b in buckets]
    window_count = int(counts[0] or 0)
    return {
        "window_count": window_count,
        # 旧字段兼容：today 现为所选窗口新增数（页面按 window_label 标注）
        "today": window_count,
        "total": _count(db, Alert),
        "pending": int(counts[1] or 0),
        "critical": int(counts[2] or 0),
        "high": int(counts[3] or 0),
        "trend": trend,
        "trend_label": ("近7天·每天" if window == "7d"
                        else f"{asset_posture.WINDOW_LABELS[window]}·每2小时"),
    }


def _address_stats(db, now, window="today") -> dict:
    """攻击地址卡同窗口：窗口内有攻击记录（end_time 落窗，
    缺失回退 created_at）的独立 IP 数；总数单独给作对照。"""
    start, end = asset_posture.window_bounds(now, window)
    ts = func.coalesce(Address.end_time, Address.created_at)
    window_ips = int(db.query(func.count(func.distinct(Address.ip_address)))
                     .filter(ts >= start, ts < end).scalar() or 0)
    return {"window_count": window_ips, "total": _count(db, Address)}


# Dashboard 资产评分短缓存：首页轮询不再每次全量评分
# （含逐资产成功样本解析）。5 秒 TTL，键含 bind 与资产
# 签名（增删资产/改等级/确认状态立即失效），攻击数据
# 变化最迟 5 秒反映；持有 bind 引用防 id 复用串库。
_ASSET_STATS_TTL = 5.0
_asset_stats_lock = threading.Lock()
_asset_stats_cache = {}


def _clear_asset_stats_cache():
    with _asset_stats_lock:
        _asset_stats_cache.clear()


def _asset_stats(db, now=None, window="today") -> dict:
    assets = db.query(DomainAsset).all()
    signature = tuple(sorted(
        (a.id, a.domain, a.asset_level, a.importance, bool(a.confirmed),
         bool(a.enabled), bool(a.allow_auto_block)) for a in assets))
    cache_key = (id(db.get_bind()), signature, window,
                 (now or local_now()).date().isoformat())
    with _asset_stats_lock:
        hit = _asset_stats_cache.get(cache_key)
    if hit and _time.monotonic() - hit[0] < _ASSET_STATS_TTL:
        return hit[1]
    # 与资产列表共用同一批聚合（固定数条 SQL），禁止逐资产评分查询。
    # score 是风险参考分（台账近7天聚合估算），口径见 whitelist_assets。
    threats = wa.threat_scores(db, assets, now=now)
    # 窗口攻击概览与资产域名页同聚合；风险参考分不随窗口变。
    overviews = asset_posture.asset_overviews(
        db, assets, now=now, window=window) if assets else {}
    scored = []
    for a in assets:
        threat = threats[a.id]
        scored.append({
            "domain": a.domain,
            "score": threat["score"],
            "threat_score": threat.get("threat_score", threat["score"]),
            "composite_score": threat.get("composite_score",
                                           threat["score"]),
            "score_label": threat["score_label"],
            "level": threat["level"],
            "threat_level": threat.get("threat_level", threat["level"]),
            "effective_level": threat.get(
                "effective_level", threat["level"]),
            "sort_score": threat.get("sort_score", threat["score"]),
            "allow_auto_block": bool(a.allow_auto_block),
            "enabled": bool(a.enabled),
            "pending": _asset_pending(a),
            "window_attack_count": overviews.get(a.id, {}).get(
                "attack_count", 0),
            "window_attack_ips": overviews.get(a.id, {}).get(
                "attack_ip_count", 0),
        })
    # Top 按窗口攻击次数排（同次数按双分较高者，S5 高威胁
    # 不被乘数压后），与所选窗口一致；零攻击资产不进 Top5
    # （后端过滤，不靠前端藏，API 口径本身干净）
    scored.sort(key=lambda r: (r["window_attack_count"],
                               r["sort_score"], r["threat_score"],
                               r["score"]), reverse=True)
    top_threat = [r for r in scored
                  if r["window_attack_count"] > 0][:5]
    result = {
        "total": len(assets),
        "window_attacked": sum(
            1 for r in scored if r["window_attack_count"] > 0),
        "pending": sum(1 for r in scored if r["pending"]),
        # 与资产页口径一致：已确认且启用、但未开自动封堵；
        # 待确认资产单独计数，不重复算进未开自动封堵。
        "auto_block_off": sum(
            1 for r in scored
            if not r["pending"] and r["enabled"] and not r["allow_auto_block"]),
        "top_threat": top_threat,
    }
    with _asset_stats_lock:
        _asset_stats_cache.clear()
        _asset_stats_cache[cache_key] = (
            _time.monotonic(), result, db.get_bind())
    return result


def _whitelist_stats(db, now) -> dict:
    return {
        "total": _count(db, WhitelistEntry),
        "active": _count(
            db, WhitelistEntry,
            WhitelistEntry.enabled.is_(True),
            or_(WhitelistEntry.expires_at.is_(None),
                WhitelistEntry.expires_at > now)),
    }


def _switch_stats(db) -> dict:
    schedule = report_schedule_config(db)
    script = script_execution_state(db)
    return {
        "auto_block_enabled": bool(auto_block_enabled(db)),
        "script_execution_enabled": bool(script["enabled"]),
        "script_execution_source": script["source"],
        "report_schedule": {
            "enabled": bool(schedule.get("enabled")),
            "frequency": schedule.get("frequency") or "daily",
            "weekday": schedule.get("weekday") or 1,
            "run_time": schedule.get("run_time") or "",
            "channels": schedule.get("channels") or [],
            "last_status": schedule.get("last_status") or "",
            "last_run_at": schedule.get("last_run_at") or "",
        },
    }


@router.get("/stats", response_model=Response)
def dashboard_stats(
    window: str = "today",
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("view_business")),
):
    """首页概览卡片 + 趋势图所需的一切。只读，任意登录角色可看。

    window=today|yesterday|7d（自然日，北京时间，与资产态势/
    封堵列表/资产域名同口径）：攻击地址、窗口新增告警、窗口
    封堵、资产窗口攻击、趋势是窗口流量；告警待处理/封堵
    生效中·待确认·失败·回查异常、资产总数/待确认/白名单/
    开关/风险参考分是当前状态存量，不随窗口变，页面明示。
    """
    if window not in asset_posture.WINDOW_LABELS:
        return Response(code=400, msg="window 只能是 today、yesterday 或 7d")
    now = local_now()
    alert = _alert_stats(db, now, window)
    address = _address_stats(db, now, window)
    return Response(data={
        "window": window,
        "window_label": asset_posture.WINDOW_LABELS[window],
        "address_count": address["window_count"],
        "address_total": address["total"],
        "rule_count": _count(db, Rule),
        "alert": alert,
        "trend": alert.get("trend") or [],
        "blocklist": _blocklist_stats(db, now, window),
        "assets": _asset_stats(db, now=now, window=window),
        "whitelist": _whitelist_stats(db, now),
        "switches": _switch_stats(db),
    })
