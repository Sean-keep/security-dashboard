"""白名单 + 域名资产 API。

查看需登录；增删改需 block_ip（与封堵同权：能封的人才能管
白名单/资产自动封堵策略），全部记审计。
"""
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.security import get_current_user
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
                         current_user: User = Depends(get_current_user)):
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
        "asset_level": getattr(a, "asset_level", None) or "S3",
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


@router.get("/assets/posture", response_model=Response[dict])
async def list_asset_posture(db: Session = Depends(get_db),
                             current_user: User = Depends(get_current_user)):
    """资产态势：按资产维度攻击行为（口径同 threat_scores）。"""
    return Response(data=asset_posture.asset_postures(db))


@router.get("/assets/{asset_id}/posture", response_model=Response[dict])
async def get_asset_posture(asset_id: int, db: Session = Depends(get_db),
                            current_user: User = Depends(get_current_user)):
    asset = db.query(DomainAsset).get(asset_id)
    if not asset:
        return Response(code=404, msg="资产不存在")
    return Response(data=asset_posture.asset_posture_detail(db, asset))


@router.get("/assets/{asset_id}/posture/ip/{ip}",
            response_model=Response[dict])
async def get_asset_posture_ip(asset_id: int, ip: str,
                               db: Session = Depends(get_db),
                               current_user: User = Depends(
                                   get_current_user)):
    """点攻击 IP 图表：按 IP 直查原始日志 ES 近7天聚合。"""
    import ipaddress
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return Response(code=400, msg="IP 地址不合法")
    asset = db.query(DomainAsset).get(asset_id)
    if not asset:
        return Response(code=404, msg="资产不存在")
    return Response(data=asset_posture.ip_chart(db, asset, ip))


@router.get("/assets", response_model=Response[dict])
async def list_assets(db: Session = Depends(get_db),
                      current_user: User = Depends(get_current_user)):
    assets = db.query(DomainAsset).all()
    # 与 Dashboard 共用同一批聚合（固定数条 SQL），禁止逐资产评分查询
    threats = wa.threat_scores(db, assets)
    rows = [_asset_row(db, a, threat=threats[a.id]) for a in assets]
    rows.sort(key=lambda r: r["threat"]["score"], reverse=True)
    return Response(data={"list": rows, "total": len(rows)})


class AssetCreate(BaseModel):
    domain: str
    business_line: str = ""
    owner: str = ""
    importance: str = "medium"
    asset_level: str = "S3"
    allow_auto_block: bool = True
    remark: str = ""


@router.post("/assets", response_model=Response[dict])
async def create_asset(request: AssetCreate, db: Session = Depends(get_db),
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
    asset = DomainAsset(
        domain=domain, business_line=request.business_line,
        owner=request.owner, importance=request.importance,
        asset_level=request.asset_level,
        allow_auto_block=request.allow_auto_block, remark=request.remark,
        created_by=current_user.username)
    # CF Zone 自动查找结果展示：映射里有就回填（不调外部 API）
    zone = auto_block.match_cf_zone(auto_block.cf_zones(db), domain)
    if zone:
        asset.cf_zone_id = zone.get("zone_id") or ""
        asset.cf_zone_name = zone.get("name") or ""
    db.add(asset)
    _audit(db, current_user.username, "登记域名资产", domain)
    db.commit()
    return Response(msg=f"资产 {domain} 已登记", data=_asset_row(db, asset))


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
async def update_asset(asset_id: int, request: AssetUpdate,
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
    _audit(db, current_user.username, "修改域名资产", asset.domain)
    db.commit()
    return Response(msg="已保存", data=_asset_row(db, asset))


@router.delete("/assets/{asset_id}", response_model=Response[dict])
async def delete_asset(asset_id: int, db: Session = Depends(get_db),
                       current_user: User = Depends(
                           require_permission("block_ip"))):
    asset = db.query(DomainAsset).get(asset_id)
    if not asset:
        return Response(code=404, msg="资产不存在")
    _audit(db, current_user.username, "删除域名资产", asset.domain)
    db.delete(asset)
    db.commit()
    return Response(msg=f"资产 {asset.domain} 已删除")
