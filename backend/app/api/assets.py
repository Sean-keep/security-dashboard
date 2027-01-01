"""白名单 + 域名资产 API。

查看需 view_business（审计管理员只看审计、不看业务）；增删改需
block_ip（与封堵同权），全部记审计。
资产/态势接口用同步 def（FastAPI 线程池）：内部同步 DB/ES，
async def 会堵事件循环。
"""
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.permissions import require_permission
from app.models.asset import DomainAsset
from app.models.base import get_db
from app.models.operation_log import OperationLog
from app.models.user import User
from app.models.whitelist import WhitelistEntry
from app.schemas.common import Response
from app.services import asset_posture, auto_block, whitelist_assets as wa
from app.utils.timezone import local_now

router = APIRouter(tags=["WhitelistAssets"])
_FMT = "%Y-%m-%d %H:%M:%S"


def _audit(db, username, action, target, detail=""):
    db.add(OperationLog(log_type="operation", username=username or "",
                        action=action, target=str(target)[:255],
                        status="success", detail=str(detail)[:2000]))


# ── 白名单 ────────────────────────────────────────────────────────────

def _wl_row(e: WhitelistEntry) -> dict:
    expired = bool(e.expires_at and e.expires_at <= local_now())
    return {
        "id": e.id, "value": e.value, "reason": e.reason or "",
        "created_by": e.created_by or "", "source": e.source or "manual",
        "enabled": bool(e.enabled), "expired": expired,
        "expires_at": e.expires_at.strftime(_FMT) if e.expires_at else "",
        "created_at": e.created_at.strftime(_FMT) if e.created_at else "",
    }


@router.get("/whitelist", response_model=Response[dict])
async def list_whitelist(db: Session = Depends(get_db),
                         current_user: User = Depends(require_permission("view_business"))):
    rows = db.query(WhitelistEntry).order_by(
        WhitelistEntry.id.desc()).all()
    return Response(data={"list": [_wl_row(r) for r in rows],
                          "total": len(rows)})


class WhitelistCreate(BaseModel):
    value: str
    reason: str = ""
    expires_at: Optional[str] = None  # "YYYY-MM-DD HH:MM:SS"，空=永久


@router.post("/whitelist", response_model=Response[dict])
async def create_whitelist(request: WhitelistCreate,
                           db: Session = Depends(get_db),
                           current_user: User = Depends(
                               require_permission("block_ip"))):
    value = wa.normalize_whitelist_value(request.value)
    if not value:
        return Response(code=400, msg="IP/CIDR 不合法")
    if db.query(WhitelistEntry).filter(
            WhitelistEntry.value == value).first():
        return Response(code=400, msg=f"{value} 已在白名单中")
    expires = None
    if request.expires_at:
        try:
            expires = datetime.strptime(request.expires_at, _FMT)
        except ValueError:
            return Response(code=400, msg="到期时间格式应为 YYYY-MM-DD HH:MM:SS")
    entry = WhitelistEntry(value=value, reason=request.reason,
                           created_by=current_user.username,
                           expires_at=expires, source="manual")
    db.add(entry)
    _audit(db, current_user.username, "添加封堵白名单", value,
           detail=request.reason)
    db.commit()
    wa.invalidate_whitelist_cache()
    return Response(msg=f"{value} 已加入白名单（永不封堵）",
                    data=_wl_row(entry))


class WhitelistUpdate(BaseModel):
    enabled: Optional[bool] = None
    reason: Optional[str] = None
    expires_at: Optional[str] = None


@router.put("/whitelist/{entry_id}", response_model=Response[dict])
async def update_whitelist(entry_id: int, request: WhitelistUpdate,
                           db: Session = Depends(get_db),
                           current_user: User = Depends(
                               require_permission("block_ip"))):
    entry = db.query(WhitelistEntry).get(entry_id)
    if not entry:
        return Response(code=404, msg="白名单条目不存在")
    if request.enabled is not None:
        entry.enabled = request.enabled
    if request.reason is not None:
        entry.reason = request.reason
    if request.expires_at is not None:
        entry.expires_at = (datetime.strptime(request.expires_at, _FMT)
                            if request.expires_at else None)
    _audit(db, current_user.username, "修改封堵白名单", entry.value,
           detail=f"enabled={entry.enabled}")
    db.commit()
    wa.invalidate_whitelist_cache()
    return Response(msg="已保存", data=_wl_row(entry))


@router.delete("/whitelist/{entry_id}", response_model=Response[dict])
async def delete_whitelist(entry_id: int, db: Session = Depends(get_db),
                           current_user: User = Depends(
                               require_permission("block_ip"))):
    entry = db.query(WhitelistEntry).get(entry_id)
    if not entry:
        return Response(code=404, msg="白名单条目不存在")
    _audit(db, current_user.username, "删除封堵白名单", entry.value)
    db.delete(entry)
    db.commit()
    wa.invalidate_whitelist_cache()
    return Response(msg=f"{entry.value} 已移出白名单")


@router.post("/whitelist/sync-legacy", response_model=Response[dict])
async def sync_legacy(db: Session = Depends(get_db),
                      current_user: User = Depends(
                          require_permission("block_ip"))):
    result = wa.sync_legacy_whitelist(db, operator=current_user.username)
    _audit(db, current_user.username, "迁移旧白名单", "",
           detail=f"added={result['added']}")
    db.commit()
    return Response(msg=f"迁移完成，新增 {result['added']} 条，"
                        f"共 {result['total']} 条", data=result)


# ── 资产 ──────────────────────────────────────────────────────────────

def _asset_row(db, a: DomainAsset, with_score=True, threat=None) -> dict:
    row = {
        "id": a.id, "domain": a.domain,
        "business_line": a.business_line or "", "owner": a.owner or "",
        "importance": a.importance or "medium",
        "asset_level": wa.effective_asset_level(a),
        "allow_auto_block": bool(a.allow_auto_block),
        "enabled": bool(a.enabled), "remark": a.remark or "",
        "cf_zone_id": a.cf_zone_id or "",
        "cf_zone_name": a.cf_zone_name or "",
        "created_by": a.created_by or "",
        "source": a.source or "manual",
        "confirmed": bool(a.confirmed),
        "created_at": a.created_at.strftime(_FMT) if a.created_at else "",
    }
    if with_score:
        # threat.score 为风险参考分（口径见 whitelist_assets.SCORE_NOTE）
        row["threat"] = threat if threat is not None else wa.threat_score(db, a)
    return row


def _asset_row_safe(db, a: DomainAsset) -> tuple:
    """资产行 + 评分；评分失败不让已落库的创建/修改假失败。

    返回 (row, score_error)。评分异常时 threat.score=None 并
    明示原因，资产本身已保存成功，列表刷新可重试评分。
    """
    row = _asset_row(db, a, with_score=False)
    try:
        row["threat"] = wa.threat_score(db, a)
        return row, ""
    except Exception as exc:
        row["threat"] = {"score": None, "level": "未知", "factors": [],
                         "score_error": str(exc)}
        return row, str(exc)


@router.get("/assets/posture", response_model=Response[dict])
def list_asset_posture(window: str = "today",
                       db: Session = Depends(get_db),
                       current_user: User = Depends(require_permission("view_business"))):
    """资产态势：今天/昨天/近7天逐字段同窗口（评分口径除外）。"""
    if window not in ("today", "yesterday", "7d"):
        return Response(code=400, msg="window 只能是 today、yesterday 或 7d")
    return Response(data=asset_posture.asset_postures(db, window=window))


@router.get("/assets/{asset_id}/posture", response_model=Response[dict])
def get_asset_posture(asset_id: int, window: str = "today",
                      db: Session = Depends(get_db),
                      current_user: User = Depends(require_permission("view_business"))):
    """资产详情：攻击 IP 默认今天，可切昨天/近7天。"""
    if window not in ("today", "yesterday", "7d"):
        return Response(code=400, msg="window 只能是 today、yesterday 或 7d")
    asset = db.query(DomainAsset).get(asset_id)
    if not asset:
        return Response(code=404, msg="资产不存在")
    return Response(data=asset_posture.asset_posture_detail(
        db, asset, window=window))


@router.get("/assets/{asset_id}/posture/ip/{ip}",
            response_model=Response[dict])
def get_asset_posture_ip(asset_id: int, ip: str, window: str = "today",
                               db: Session = Depends(get_db),
                               current_user: User = Depends(
                                   require_permission("view_business"))):
    """点攻击 IP 图表：范围与列表选择同步（今天/昨天/近7天）。"""
    if window not in ("today", "yesterday", "7d"):
        return Response(code=400, msg="window 只能是 today、yesterday 或 7d")
    import ipaddress
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return Response(code=400, msg="IP 地址不合法")
    asset = db.query(DomainAsset).get(asset_id)
    if not asset:
        return Response(code=404, msg="资产不存在")
    return Response(data=_isolate_ip_chart(
        asset_posture.ip_chart(db, asset, ip, window=window), asset.domain))


def _isolate_ip_chart(chart: dict, asset_domain: str) -> dict:
    """攻击图按 IP 反查全部攻击域名，domain_dist 全部保留。

    path_top/time_dist/total_docs 按全部域名重算，错误原文
    （ES 内部细节）脱敏。查无记录时明示，不装空。
    """
    domain = (asset_domain or "").strip().lower().rstrip(".")
    # 攻击图按 IP 反查全部攻击域名展示（用户要求），不再只留
    # 本资产一个域名；接口仍需 view_business 权限。
    kept = list(chart.get("domain_dist") or [])
    out = dict(chart)
    out["domain_dist"] = kept
    # total_docs 是原始日志条数：关联表补全节点的次数是台账攻击
    # 次数（逐日/全时），不混进日志条数（P1-21）；ES 域名桶
    # 合计与 ES 总数取大（无 server_name 的文档不在桶里）。
    es_bucket_total = sum(
        int(r.get("count") or 0) for r in kept
        if r.get("domain_source") != "address_domains")
    out["total_docs"] = max(int(chart.get("total_docs") or 0),
                            es_bucket_total)
    paths = {}
    hours = {}
    for row in kept:
        for p in row.get("success_paths") or []:
            paths[p["path"]] = paths.get(p["path"], 0) + int(p.get("count") or 0)
        for t in row.get("trend") or []:
            hours[t["hour"]] = hours.get(t["hour"], 0) + int(t.get("count") or 0)
    out["path_top"] = [{"path": p, "count": n} for p, n in
                       sorted(paths.items(), key=lambda kv: -kv[1])[:5]]
    out["time_dist"] = [{"hour": h, "count": n}
                        for h, n in sorted(hours.items()) if n > 0] \
        or list(chart.get("time_dist") or [])
    if not out["path_top"]:
        out["path_top"] = list(chart.get("path_top") or [])
    if chart.get("error"):
        # 原文含 ES 集群/索引细节，只给通用提示（详情在服务端日志）。
        out["error"] = "原始日志 ES 查询失败，请稍后重试或联系管理员"
        out["reason"] = out["error"]
    else:
        # 服务层 reason 含放宽时间/索引、域名推断、逐日计数缺失
        # 等提示，必须原样保留（P1-21：选昨天实际看了放宽后
        # 的全时数据时不能无提示）；本层只在服务层没说明时补
        # 无记录/无成功路径，不覆盖已有提示。
        reason = str(chart.get("reason") or "")
        extra = ""
        if not kept and not reason:
            extra = ("所选范围原始日志中无该 IP 的域名记录"
                     if domain else "所选范围原始日志中无该 IP 记录")
        elif kept and not out["path_top"] and out["total_docs"] \
                and "成功路径" not in reason \
                and "无状态码200" not in reason:
            extra = (f"原始日志 {out['total_docs']} 条中无成功"
                     "访问路径（状态码200且非根目录 / 为 0），"
                     "该 IP 请求均被拦截/未命中")
        out["reason"] = "；".join(x for x in (reason, extra) if x)
    out["scope_domain"] = domain
    return out


@router.get("/assets", response_model=Response[dict])
def list_assets(window: str = "today",
                db: Session = Depends(get_db),
                current_user: User = Depends(require_permission("view_business"))):
    """资产域名列表：攻击概览随今天/昨天/近7天窗口，评分口径不变。"""
    if window not in ("today", "yesterday", "7d"):
        return Response(code=400, msg="window 只能是 today、yesterday 或 7d")
    assets = db.query(DomainAsset).all()
    # 与 Dashboard 共用同一批聚合（固定数条 SQL），禁止逐资产评分查询
    threats = wa.threat_scores(db, assets)
    overviews = asset_posture.asset_overviews(db, assets, window=window)
    rows = [_asset_row(db, a, threat=threats[a.id]) for a in assets]
    for row in rows:
        row["overview"] = overviews[row["id"]]
    # 按双分较高者排序（S5 高威胁不被重要性乘数压到后面），
    # 同分再看威胁评分、综合分
    rows.sort(key=lambda r: (r["threat"].get("sort_score")
                             or r["threat"]["score"],
                             r["threat"].get("threat_score") or 0,
                             r["threat"]["score"]), reverse=True)
    return Response(data={"list": rows, "total": len(rows),
                          "window": window,
                          "window_label": overviews[assets[0].id]["window_label"]
                          if assets else {"today": "今天", "yesterday": "昨天",
                                          "7d": "近7天"}[window]})


class AssetCreate(BaseModel):
    domain: str
    business_line: str = ""
    owner: str = ""
    importance: str = "medium"
    asset_level: str = "S3"
    allow_auto_block: bool = True
    remark: str = ""


@router.post("/assets", response_model=Response[dict])
def create_asset(request: AssetCreate, db: Session = Depends(get_db),
                       current_user: User = Depends(
                           require_permission("block_ip"))):
    domain = auto_block.normalize_domain(request.domain)
    if not domain:
        return Response(code=400, msg="域名不合法")
    if request.importance not in ("low", "medium", "high", "critical"):
        return Response(code=400, msg="重要程度只能是 low/medium/high/critical")
    if request.asset_level not in ("S1", "S2", "S3", "S4", "S5"):
        return Response(code=400, msg="资产等级只能是 S1/S2/S3/S4/S5")
    if db.query(DomainAsset).filter(DomainAsset.domain == domain).first():
        return Response(code=400, msg=f"{domain} 已登记为资产")
    # importance/asset_level 双轨同步：只传一个时另一个按映射补，
    # 避免存量 critical 资产 asset_level 默认 S3 低估重要性
    importance, asset_level = request.importance, request.asset_level
    provided = request.model_fields_set
    if "importance" in provided and "asset_level" not in provided:
        asset_level = wa._IMPORTANCE_TO_LEVEL[importance]
    elif "asset_level" in provided and "importance" not in provided:
        importance = wa._LEVEL_TO_IMPORTANCE[asset_level]
    asset = DomainAsset(
        domain=domain, business_line=request.business_line,
        owner=request.owner, importance=importance,
        asset_level=asset_level,
        allow_auto_block=request.allow_auto_block, remark=request.remark,
        created_by=current_user.username)
    # CF Zone 自动查找结果展示：映射里有就回填（不调外部 API）
    zone = auto_block.match_cf_zone(auto_block.cf_zones(db), domain)
    if zone:
        asset.cf_zone_id = zone.get("zone_id") or ""
        asset.cf_zone_name = zone.get("name") or ""
    db.add(asset)
    _audit(db, current_user.username, "登记域名资产", domain)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        return Response(code=400, msg=f"{domain} 已登记为资产")
    # 先落库后评分：评分失败只明示评分不可用，不假失败
    row, score_error = _asset_row_safe(db, asset)
    msg = f"资产 {domain} 已登记"
    if score_error:
        msg += f"（评分暂不可用：{score_error}）"
    return Response(msg=msg, data=row)


class AssetUpdate(BaseModel):
    business_line: Optional[str] = None
    owner: Optional[str] = None
    importance: Optional[str] = None
    asset_level: Optional[str] = None
    allow_auto_block: Optional[bool] = None
    enabled: Optional[bool] = None
    remark: Optional[str] = None
    confirmed: Optional[bool] = None


@router.put("/assets/{asset_id}", response_model=Response[dict])
def update_asset(asset_id: int, request: AssetUpdate,
                       db: Session = Depends(get_db),
                       current_user: User = Depends(
                           require_permission("block_ip"))):
    asset = db.query(DomainAsset).get(asset_id)
    if not asset:
        return Response(code=404, msg="资产不存在")
    if request.importance is not None and request.importance not in (
            "low", "medium", "high", "critical"):
        return Response(code=400, msg="重要程度只能是 low/medium/high/critical")
    if request.asset_level is not None and request.asset_level not in (
            "S1", "S2", "S3", "S4", "S5"):
        return Response(code=400, msg="资产等级只能是 S1/S2/S3/S4/S5")
    for field in ("business_line", "owner", "importance", "asset_level",
                  "allow_auto_block", "enabled", "remark", "confirmed"):
        value = getattr(request, field)
        if value is not None:
            setattr(asset, field, value)
    # 双轨同步：只改一个时另一个跟随映射
    if request.importance is not None and request.asset_level is None:
        asset.asset_level = wa._IMPORTANCE_TO_LEVEL[request.importance]
    elif request.asset_level is not None and request.importance is None:
        asset.importance = wa._LEVEL_TO_IMPORTANCE[request.asset_level]
    _audit(db, current_user.username, "修改域名资产", asset.domain)
    db.commit()
    row, score_error = _asset_row_safe(db, asset)
    msg = "已保存" + (f"（评分暂不可用：{score_error}）"
                      if score_error else "")
    return Response(msg=msg, data=row)


@router.delete("/assets/{asset_id}", response_model=Response[dict])
def delete_asset(asset_id: int, db: Session = Depends(get_db),
                       current_user: User = Depends(
                           require_permission("block_ip"))):
    asset = db.query(DomainAsset).get(asset_id)
    if not asset:
        return Response(code=404, msg="资产不存在")
    _audit(db, current_user.username, "删除域名资产", asset.domain)
    db.delete(asset)
    db.commit()
    return Response(msg=f"资产 {asset.domain} 已删除")
