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
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.api.alerts import alert_counts_and_trend
from app.core.permissions import require_permission
from app.models.address import Address
from app.models.asset import DomainAsset
from app.models.base import get_db
from app.models.blocklist import BlocklistEntry
from app.models.rule import Rule
from app.models.user import User
from app.models.whitelist import WhitelistEntry
from app.schemas.common import Response
from app.services import whitelist_assets as wa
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


def _blocklist_stats(db, now) -> dict:
    today_start = datetime.combine(now.date(), time.min)
    return {
        # 今日真正封过的：后来解封/到期的也算今日封堵动作；
        # pending 未封、failed 没封成（blocked_at 也可能有值）不算。
        "today_blocked": _count(
            db, BlocklistEntry,
            BlocklistEntry.status.in_(("active", "expired", "removed")),
            BlocklistEntry.blocked_at >= today_start,
            BlocklistEntry.blocked_at < today_start + timedelta(days=1)),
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


def _asset_stats(db, now=None) -> dict:
    assets = db.query(DomainAsset).all()
    signature = tuple(sorted(
        (a.id, a.domain, a.asset_level, a.importance, bool(a.confirmed),
         bool(a.enabled), bool(a.allow_auto_block)) for a in assets))
    cache_key = (id(db.get_bind()), signature,
                 (now or local_now()).date().isoformat())
    with _asset_stats_lock:
        hit = _asset_stats_cache.get(cache_key)
    if hit and _time.monotonic() - hit[0] < _ASSET_STATS_TTL:
        return hit[1]
    # 与资产列表共用同一批聚合（固定数条 SQL），禁止逐资产评分查询。
    # score 是风险参考分（台账近7天聚合估算），口径见 whitelist_assets。
    threats = wa.threat_scores(db, assets, now=now)
    scored = []
    for a in assets:
        threat = threats[a.id]
        scored.append({
            "domain": a.domain,
            "score": threat["score"],
            "score_label": threat["score_label"],
            "level": threat["level"],
            "allow_auto_block": bool(a.allow_auto_block),
            "enabled": bool(a.enabled),
            "pending": _asset_pending(a),
        })
    scored.sort(key=lambda r: r["score"], reverse=True)
    result = {
        "total": len(assets),
        "pending": sum(1 for r in scored if r["pending"]),
        # 与资产页口径一致：已确认且启用、但未开自动封堵；
        # 待确认资产单独计数，不重复算进未开自动封堵。
        "auto_block_off": sum(
            1 for r in scored
            if not r["pending"] and r["enabled"] and not r["allow_auto_block"]),
        "top_threat": scored[:5],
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
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("view_business")),
):
    """首页概览卡片 + 趋势图所需的一切。只读，任意登录角色可看。"""
    now = local_now()
    alert = alert_counts_and_trend(db)
    return Response(data={
        "address_count": _count(db, Address),
        "rule_count": _count(db, Rule),
        "alert": alert,
        "trend": alert.get("trend") or [],
        "blocklist": _blocklist_stats(db, now),
        "assets": _asset_stats(db, now=now),
        "whitelist": _whitelist_stats(db, now),
        "switches": _switch_stats(db),
    })
