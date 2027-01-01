"""自动封堵 API：配置（系统设置）+ 封堵台账。

权限：配置读写/开关/测试连接需 manage_system；台账查看需登录，
手动封禁/解封/续期/重试需 block_ip。凭据永不回吐明文。
封堵操作/连接测试均为同步 def 走线程池：CF/GCP/脚本同步 IO
（单次可达数十秒）不再堵住事件循环让全站排队。
"""
from typing import List, Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.security import get_current_user
from app.core.permissions import require_permission
from app.models.base import get_db
from app.models.blocklist import BlocklistEntry
from app.models.user import User
from app.schemas.common import Response
from app.services import auto_block

router = APIRouter(tags=["AutoBlock"])


def _entry_row(e: BlocklistEntry) -> dict:
    fmt = "%Y-%m-%d %H:%M:%S"
    cf_zones = []
    cf_landing = ""
    script_info = {}
    if e.channel == "cloudflare":
        zones = auto_block.CloudflareChannel._parse_ref(e.external_ref or "")
        cf_zones = [z.get("name") or z.get("zone_id") for z in zones]
        cf_landing = auto_block.CloudflareChannel.landing_text(
            e.external_ref or "")
    if e.channel == "script":
        script_info = auto_block.ScriptChannel.parse_ref(e.external_ref or "")
    return {
        "cf_zones": cf_zones, "cf_landing": cf_landing,
        "script": script_info,
        "id": e.id, "ip": e.ip, "channel": e.channel,
        "domain": getattr(e, "domain", "") or "",
        "source": e.source or "",
        "reason": e.reason or "", "status": e.status, "operator": e.operator or "",
        "error": e.error or "", "external_ref": e.external_ref or "",
        "blocked_at": e.blocked_at.strftime(fmt) if e.blocked_at else "",
        "expires_at": e.expires_at.strftime(fmt) if e.expires_at else "",
        "created_at": e.created_at.strftime(fmt) if e.created_at else "",
        # 回查字段（迁移集成前 getattr 兜底为空）
        "verify_status": getattr(e, "verify_status", "") or "",
        "verify_error": getattr(e, "verify_error", "") or "",
        "last_checked_at": (e.last_checked_at.strftime(fmt)
                            if getattr(e, "last_checked_at", None) else ""),
    }


# ── 配置（系统设置 → 安全设置） ───────────────────────────────────────

@router.get("/settings/auto-block", response_model=Response[dict])
async def get_auto_block_config(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_system")),
):
    return Response(data=auto_block.config_state(db))


class AutoBlockConfigUpdate(BaseModel):
    updates: dict


@router.put("/settings/auto-block", response_model=Response[dict])
async def save_auto_block_config(
    request: AutoBlockConfigUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_system")),
):
    try:
        changed = auto_block.save_config(db, request.updates, current_user.username)
    except auto_block.BlockError as exc:
        return Response(code=400, msg=str(exc))
    return Response(msg=f"自动封堵配置已保存（{len(changed)} 项）",
                    data=auto_block.config_state(db))


class AutoBlockToggle(BaseModel):
    enabled: bool


@router.put("/settings/auto-block/enabled", response_model=Response[dict])
async def toggle_auto_block(
    request: AutoBlockToggle,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_system")),
):
    auto_block.set_enabled(db, request.enabled, current_user.username)
    return Response(
        msg="自动封堵已开启：规则命中将自动封堵" if request.enabled
            else "自动封堵已关闭：规则命中不再自动封堵（已有封堵到期仍会自动解封）",
        data=auto_block.config_state(db),
    )


@router.post("/settings/auto-block/test/{channel}", response_model=Response[dict])
def test_auto_block_channel(
    channel: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_system")),
):
    if channel not in auto_block.CHANNELS:
        return Response(code=400, msg=f"未知途径：{channel}")
    try:
        message = auto_block.get_channel(db, channel).test_connection()
    except auto_block.BlockError as exc:
        return Response(code=400, msg=str(exc))
    return Response(msg=message, data={"channel": channel, "ok": True})


# ── 封堵台账 ──────────────────────────────────────────────────────────

@router.get("/blocklist", response_model=Response[dict])
async def list_blocklist(
    channel: str = "", status: str = "", keyword: str = "", domain: str = "",
    window: str = "all",
    page: int = 1, page_size: int = 50,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("view_business")),
):
    """封堵列表窗口：all/today/yesterday/7d（自然日，北京时间）。

    窗口按记录时间 coalesce(blocked_at, created_at) 过滤
    （pending 的 blocked_at 为空，用创建时间不漏行）；
    列表与顶部统计卡同窗口，状态/渠道/域名/IP 筛选叠加。
    """
    from datetime import timedelta
    from sqlalchemy import func
    from app.utils.timezone import local_now
    if window not in ("all", "today", "yesterday", "7d"):
        return Response(code=400,
                        msg="window 只能是 all、today、yesterday 或 7d")
    now = local_now()
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    bounds = {"today": (today, today + timedelta(days=1)),
              "yesterday": (today - timedelta(days=1), today),
              "7d": (today - timedelta(days=6),
                     today + timedelta(days=1))}
    record_time = func.coalesce(BlocklistEntry.blocked_at,
                                BlocklistEntry.created_at)

    def scoped(q):
        if window in bounds:
            start, end = bounds[window]
            q = q.filter(record_time >= start, record_time < end)
        return q

    q = scoped(db.query(BlocklistEntry))
    if channel:
        q = q.filter(BlocklistEntry.channel == channel)
    if status:
        q = q.filter(BlocklistEntry.status == status)
    if keyword:
        q = q.filter(BlocklistEntry.ip.contains(keyword.strip()))
    if domain:
        q = q.filter(BlocklistEntry.domain.contains(domain.strip().lower()))
    total = q.count()
    rows = (q.order_by(BlocklistEntry.id.desc())
            .offset(max(page - 1, 0) * page_size).limit(page_size).all())

    def count_status(*statuses):
        return scoped(db.query(BlocklistEntry).filter(
            BlocklistEntry.status.in_(statuses))).count()

    if window in bounds:
        start, end = bounds[window]
        expiring = (db.query(BlocklistEntry)
                    .filter(BlocklistEntry.status == "active",
                            BlocklistEntry.expires_at.isnot(None),
                            BlocklistEntry.expires_at >= start,
                            BlocklistEntry.expires_at < end).count())
    else:
        expiring = (db.query(BlocklistEntry)
                    .filter(BlocklistEntry.status == "active",
                            BlocklistEntry.expires_at.isnot(None),
                            BlocklistEntry.expires_at
                            <= today + timedelta(days=1)).count())
    labels = {"all": "全部", "today": "今天",
              "yesterday": "昨天", "7d": "近7天"}
    return Response(data={
        "total": total, "page": page, "page_size": page_size,
        "window": window, "window_label": labels[window],
        "list": [_entry_row(e) for e in rows],
        "active_count": count_status("active"),
        "failed_count": count_status("failed"),
        "pending_count": count_status("pending"),
        "expiring_today_count": expiring,
        "released_count": count_status("expired", "removed"),
        "auto_block_enabled": auto_block.auto_block_enabled(db),
        "cf_domains": [z["name"] for z in auto_block.cf_zones(db)
                       if auto_block.normalize_domain(z.get("name"))],
    })


class ManualBlockRequest(BaseModel):
    ip: str
    channels: List[str] = ["cloudflare", "gcp"]
    duration_hours: Optional[float] = 24
    reason: str = ""
    # 攻击域名：CF 只封该域名对应 Zone 的安全规则
    domain: str = ""
    # 多域名：CF 逐域名下发每域名一条记录，GCP/脚本 IP 级一条
    domains: List[str] = []
    # 脚本渠道选的封堵脚本
    script_id: Optional[int] = None


@router.post("/blocklist/block", response_model=Response[dict])
def manual_block(
    request: ManualBlockRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("block_ip")),
):
    channels = [c for c in request.channels if c in auto_block.CHANNELS]
    if not channels:
        return Response(code=400, msg="至少选择一个封堵渠道（Cloudflare / GCP / 脚本）")
    try:
        results = auto_block.block_ip(
            db, request.ip, channels, duration_hours=request.duration_hours,
            source="manual", reason=request.reason or "页面手动封禁",
            operator=current_user.username, domain=request.domain,
            domains=request.domains or None,
            script_id=request.script_id,
        )
    except auto_block.BlockError as exc:
        # 跨进程锁等待超时等：明示未执行，不假成功也不 500
        return Response(code=409, msg=str(exc))
    # 逐渠道结果都回给前端展示（成功/失败分别显示，不假成功）；
    # 全部失败也走 200 信封带 results，界面据此逐条报错。
    return Response(msg="；".join(
        f"{r['channel']}"
        + (f"（{r['domain']}）" if r.get("domain") else "")
        + f"：{r['message']}" for r in results),
        data={"results": results})


class BatchBlockTarget(BaseModel):
    ip: str
    domain: str = ""
    domains: List[str] = []


class BatchBlockRequest(BaseModel):
    targets: List[BatchBlockTarget] = []
    channels: List[str] = ["cloudflare", "gcp"]
    duration_hours: Optional[float] = 24
    reason: str = ""
    script_id: Optional[int] = None


@router.post("/blocklist/block-batch", response_model=Response[dict])
def manual_block_batch(
    request: BatchBlockRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("block_ip")),
):
    """批量封堵多 IP（资产态势勾选）：统一渠道/时长，逐 IP 执行。

    CF 逐 IP 逐关联域名下发各记一条，GCP/脚本逐 IP 一条；
    白名单/内网 skipped 明示，部分失败逐条 results 返回，
    单 IP 失败不中断整批。同步 def 走线程池。
    """
    channels = [c for c in request.channels if c in auto_block.CHANNELS]
    if not channels:
        return Response(code=400, msg="至少选择一个封堵渠道（Cloudflare / GCP / 脚本）")
    targets = [t.model_dump() for t in request.targets
               if (t.ip or "").strip()]
    if not targets:
        return Response(code=400, msg="至少勾选一个要封堵的 IP")
    if len(targets) > auto_block.BATCH_BLOCK_LIMIT:
        return Response(
            code=400,
            msg=f"单次批量封堵最多 {auto_block.BATCH_BLOCK_LIMIT} 个 IP，"
                f"本次 {len(targets)} 个，请分批")
    results = auto_block.block_ips_batch(
        db, targets, channels, duration_hours=request.duration_hours,
        source="manual", reason=request.reason or "页面批量封禁",
        operator=current_user.username, script_id=request.script_id)
    summary = {s: sum(1 for r in results if r["status"] == s)
               for s in ("active", "pending", "failed", "skipped")}
    return Response(
        msg=(f"批量封堵 {len(targets)} 个 IP：成功 {summary['active']} 条、"
             f"待确认 {summary['pending']} 条、失败 {summary['failed']} 条、"
             f"跳过 {summary['skipped']} 条"),
        data={"results": results, "summary": summary,
              "target_count": len(targets)})


def _get_entry(db, entry_id):
    return db.query(BlocklistEntry).filter(BlocklistEntry.id == entry_id).first()


@router.post("/blocklist/{entry_id}/unblock", response_model=Response[dict])
def unblock(
    entry_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("block_ip")),
):
    entry = _get_entry(db, entry_id)
    if not entry:
        return Response(code=404, msg="台账记录不存在")
    try:
        result = auto_block.unblock_entry(
            db, entry, operator=current_user.username)
    except auto_block.BlockError as exc:
        return Response(code=409, msg=str(exc))
    if result["status"] not in ("removed", "expired"):
        return Response(code=400, msg=f"解封失败：{result['message']}", data=result)
    return Response(msg=f"{entry.ip} 已解封（{entry.channel}）", data=result)


class RenewRequest(BaseModel):
    duration_hours: float = 24


@router.post("/blocklist/{entry_id}/renew", response_model=Response[dict])
def renew(
    entry_id: int,
    request: RenewRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("block_ip")),
):
    entry = _get_entry(db, entry_id)
    if not entry:
        return Response(code=404, msg="台账记录不存在")
    try:
        result = auto_block.renew_entry(
            db, entry, duration_hours=request.duration_hours,
            operator=current_user.username)
    except auto_block.BlockError as exc:
        return Response(code=409, msg=str(exc))
    if result["status"] != "active":
        return Response(code=400, msg=result["message"], data=_entry_row(entry))
    return Response(msg=result["message"], data=_entry_row(entry))


class RetryRequest(BaseModel):
    domain: Optional[str] = None


@router.post("/blocklist/{entry_id}/retry", response_model=Response[dict])
def retry(
    entry_id: int,
    request: RetryRequest = RetryRequest(),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("block_ip")),
):
    entry = _get_entry(db, entry_id)
    if not entry:
        return Response(code=404, msg="台账记录不存在")
    try:
        result = auto_block.retry_entry(
            db, entry, operator=current_user.username, domain=request.domain)
    except auto_block.BlockError as exc:
        return Response(code=409, msg=str(exc))
    if result["status"] != "active":
        return Response(code=400, msg=f"重试失败：{result['message']}", data=result)
    return Response(msg=f"{entry.ip} {result['message']}", data=result)


class ConfirmRequest(BaseModel):
    channels: Optional[List[str]] = None
    # 改选攻击域名（CF 按此域名路由封堵）
    domain: Optional[str] = None
    # 改选封堵脚本（脚本渠道）
    script_id: Optional[int] = None


@router.post("/blocklist/{entry_id}/confirm", response_model=Response[dict])
def confirm(
    entry_id: int,
    request: ConfirmRequest = ConfirmRequest(),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("block_ip")),
):
    entry = _get_entry(db, entry_id)
    if not entry:
        return Response(code=404, msg="台账记录不存在")
    try:
        result = auto_block.confirm_entry(
            db, entry, operator=current_user.username,
            channels=request.channels, domain=request.domain,
            script_id=request.script_id)
    except auto_block.BlockError as exc:
        return Response(code=409, msg=str(exc))
    if result["status"] != "active":
        return Response(code=400, msg=result["message"], data=result)
    return Response(msg=f"{entry.ip} {result['message']}", data=result)


@router.post("/blocklist/{entry_id}/verify", response_model=Response[dict])
def verify(
    entry_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("block_ip")),
):
    """回查已封台账与外部规则是否一致：只标记异常，不自动重封/删规则。"""
    entry = _get_entry(db, entry_id)
    if not entry:
        return Response(code=404, msg="台账记录不存在")
    try:
        result = auto_block.verify_entry(
            db, entry, operator=current_user.username)
    except auto_block.BlockError as exc:
        return Response(code=409, msg=str(exc))
    if result["verify_status"] == "error":
        return Response(code=400, msg=result["message"],
                        data={**result, "entry": _entry_row(entry)})
    return Response(msg=result["message"],
                    data={**result, "entry": _entry_row(entry)})


@router.post("/blocklist/{entry_id}/reject", response_model=Response[dict])
def reject(
    entry_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("block_ip")),
):
    entry = _get_entry(db, entry_id)
    if not entry:
        return Response(code=404, msg="台账记录不存在")
    try:
        result = auto_block.reject_entry(
            db, entry, operator=current_user.username)
    except auto_block.BlockError as exc:
        return Response(code=409, msg=str(exc))
    if result["status"] != "rejected":
        return Response(code=400, msg=result["message"], data=result)
    return Response(msg=f"{entry.ip} 待确认封堵已驳回", data=result)
