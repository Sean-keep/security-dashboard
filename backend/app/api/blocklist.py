"""自动封堵 API：配置（系统设置）+ 封堵台账。

权限：配置读写/开关/测试连接需 manage_system；台账查看需登录，
手动封禁/解封/续期/重试需 block_ip。凭据永不回吐明文。
封堵操作/连接测试均为同步 def 走线程池：CF/GCP/脚本同步 IO
（单次可达数十秒）不再堵住事件循环让全站排队。
"""
import csv
import io
from datetime import timedelta
from typing import List, Optional

from fastapi import APIRouter, Depends, Header
from fastapi.responses import Response as HTTPResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session, sessionmaker

from app.api.security import get_current_user
from app.core.permissions import has_permission, require_permission
from app.models.base import get_db
from app.models.blocklist import BlocklistEntry
from app.models.user import User
from app.schemas.common import Response
from app.services import auto_block
from app.services.address_domains import all_domain_names_for_ips

router = APIRouter(tags=["AutoBlock"])


def _expand_block_domains(db, ip, domains):
    """封堵域名补全：请求域名 ∪ 按 IP 反查全部关联域名。

    攻击域名用于 CF 逐域名下发，漏一个域名就漏封一个 Zone：
    前端列表传来的域名可能不全（关联过期/逐日独有/存量台账），
    下发前在后端按 IP 反查关联表+台账+逐日计数并入，单封与
    批量同口径。超上限由 validate_domains 明示报错，不静默截断。
    """
    reverse = all_domain_names_for_ips(db, [ip]).get(
        str(ip or "").strip(), [])
    merged = list(domains)
    for domain in reverse:
        if domain not in merged:
            merged.append(domain)
    return auto_block.validate_domains("", merged or None)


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

EXPORT_MAX_ROWS = 20000


def _window_bounds():
    from app.utils.timezone import local_now
    now = local_now()
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    bounds = {"today": (today, today + timedelta(days=1)),
              "yesterday": (today - timedelta(days=1), today),
              "7d": (today - timedelta(days=6),
                     today + timedelta(days=1))}
    return now, today, bounds


def _scoped(db, window, bounds, released=False):
    from sqlalchemy import func
    q = db.query(BlocklistEntry)
    if window in bounds:
        start, end = bounds[window]
        record_time = func.coalesce(BlocklistEntry.blocked_at,
                                    BlocklistEntry.created_at)
        ts = BlocklistEntry.updated_at if released else record_time
        q = q.filter(ts >= start, ts < end)
    return q


def _filtered_query(db, channel, status, keyword, domain, window, bounds):
    """列表与导出共用筛选，保证导出的就是当前筛出来的。"""
    q = _scoped(db, window, bounds,
                released=status in ("expired", "removed"))
    if channel:
        q = q.filter(BlocklistEntry.channel == channel)
    if status:
        q = q.filter(BlocklistEntry.status == status)
    if keyword:
        q = q.filter(BlocklistEntry.ip.contains(keyword.strip()))
    if domain:
        q = q.filter(BlocklistEntry.domain.contains(domain.strip().lower()))
    return q


def _csv_safe(v):
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v


@router.get("/blocklist", response_model=Response[dict])
async def list_blocklist(
    channel: str = "", status: str = "", keyword: str = "", domain: str = "",
    window: str = "today",
    page: int = 1, page_size: int = 50,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("view_business")),
):
    """封堵列表窗口：all/today/yesterday/7d（自然日，北京时间）。

    一般窗口按记录时间 coalesce(blocked_at, created_at) 过滤
    （pending 的 blocked_at 为空，用创建时间不漏行）；已解封
    （expired/removed）按解封时间落窗——台账无 released_at
    列，以 updated_at（终态后最后更新）为解封时刻，状态筛选
    为已解封时列表同口径，不再拿封堵日冒充解封日。到期卡认
    expires_at 落窗的全部到期条目（已解封+仍生效），逾期未解
    （active 且 expires_at<now）单独计数明示，不混进到期数
    冒充将到期。状态/渠道/域名/IP 筛选叠加。
    """
    if window not in ("all", "today", "yesterday", "7d"):
        return Response(code=400,
                        msg="window 只能是 all、today、yesterday 或 7d")
    now, today, bounds = _window_bounds()

    def scoped(q, released=False):
        # q 已带状态等条件时按窗口补过滤（统计卡用）
        if window in bounds:
            from sqlalchemy import func
            start, end = bounds[window]
            record_time = func.coalesce(BlocklistEntry.blocked_at,
                                        BlocklistEntry.created_at)
            ts = BlocklistEntry.updated_at if released else record_time
            q = q.filter(ts >= start, ts < end)
        return q

    q = _filtered_query(db, channel, status, keyword, domain,
                        window, bounds)
    total = q.count()
    rows = (q.order_by(BlocklistEntry.id.desc())
            .offset(max(page - 1, 0) * page_size).limit(page_size).all())

    def count_status(*statuses):
        return scoped(db.query(BlocklistEntry).filter(
            BlocklistEntry.status.in_(statuses))).count()

    # 到期卡：expires_at 落入窗口的到期条目全量（已按时解封的
    # expired/removed + 仍生效的 active）。旧口径只数 active：
    # 昨天窗口数到的全是逾期未解、按时解封的反而不在内，
    # 「昨天到期」实为逾期数。all 窗口卡面是「今日到期」。
    exp_start, exp_end = bounds.get(
        window, (today, today + timedelta(days=1)))
    expiring = (db.query(BlocklistEntry)
                .filter(BlocklistEntry.status.in_(
                            ("active", "expired", "removed")),
                        BlocklistEntry.expires_at.isnot(None),
                        BlocklistEntry.expires_at >= exp_start,
                        BlocklistEntry.expires_at < exp_end).count())
    # 逾期未解是当前积压（不随窗口藏）：active 且已过 expires_at，
    # 等解封扫描/人工处理，与到期数分开明示。
    overdue = (db.query(BlocklistEntry)
               .filter(BlocklistEntry.status == "active",
                       BlocklistEntry.expires_at.isnot(None),
                       BlocklistEntry.expires_at < now).count())
    released = scoped(
        db.query(BlocklistEntry).filter(
            BlocklistEntry.status.in_(("expired", "removed"))),
        released=True).count()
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
        "overdue_count": overdue,
        "released_count": released,
        "auto_block_enabled": auto_block.auto_block_enabled(db),
        "cf_domains": [z["name"] for z in auto_block.cf_zones(db)
                       if auto_block.normalize_domain(z.get("name"))],
    })


@router.get("/blocklist/export")
async def export_blocklist(
    channel: str = "", status: str = "", keyword: str = "", domain: str = "",
    window: str = "today",
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("view_business")),
):
    """导出封堵列表 CSV：当前窗口+筛选全部命中（不分页）。

    与列表共用 _filtered_query，字段全量（页面展示+展开详情）；
    external_ref 原始引用不导出（落点/脚本名已单列），避免凭据面
    与脚本输出整段进表格。超上限明示报错，不静默截断。
    """
    if window not in ("all", "today", "yesterday", "7d"):
        return Response(code=400,
                        msg="window 只能是 all、today、yesterday 或 7d")
    _, _, bounds = _window_bounds()
    q = _filtered_query(db, channel, status, keyword, domain,
                        window, bounds)
    total = q.count()
    if total > EXPORT_MAX_ROWS:
        return Response(
            code=400,
            msg=f"当前筛选 {total} 条超过导出上限 {EXPORT_MAX_ROWS} 条，"
                "请缩小窗口或加筛选后重试")
    rows = q.order_by(BlocklistEntry.id.desc()).all()
    channel_cn = {"cloudflare": "Cloudflare", "gcp": "GCP",
                  "script": "脚本"}
    status_cn = {"pending": "待确认", "active": "封堵中",
                 "expired": "已到期解封", "removed": "已手动解封",
                 "rejected": "已驳回", "failed": "失败"}
    verify_cn = {"ok": "回查一致", "abnormal": "回查异常",
                 "error": "回查失败", "unsupported": "不支持回查"}
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "ID", "IP", "攻击域名", "渠道", "状态", "来源", "封堵时间",
        "到期时间", "记录时间", "更新时间", "操作者", "原因",
        "失败/提示原因", "回查状态", "回查时间", "回查异常",
        "封堵落点", "脚本名",
    ])
    for e in rows:
        r = _entry_row(e)
        writer.writerow([_csv_safe(c) for c in [
            r["id"], r["ip"], r["domain"],
            channel_cn.get(r["channel"], r["channel"]),
            status_cn.get(r["status"], r["status"]),
            "手动" if r["source"] == "manual" else r["source"],
            r["blocked_at"], r["expires_at"] or "永久",
            r["created_at"],
            e.updated_at.strftime("%Y-%m-%d %H:%M:%S")
            if getattr(e, "updated_at", None) else "",
            r["operator"],
            (r["reason"] or "").replace("\r\n", " ").replace("\n", " "),
            (r["error"] or "").replace("\r\n", " ").replace("\n", " "),
            verify_cn.get(r["verify_status"], r["verify_status"]),
            r["last_checked_at"],
            (r["verify_error"] or "").replace("\r\n", " ").replace("\n", " "),
            r["cf_landing"],
            (r["script"] or {}).get("script_name", ""),
        ]])
    from app.utils.timezone import local_now
    filename = (f"blocklist_{window}_"
                f"{local_now().strftime('%Y%m%d_%H%M%S')}.csv")
    return HTTPResponse(
        content=("\ufeff" + buf.getvalue()).encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition":
                 f'attachment; filename="{filename}"'})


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
    try:
        channels = auto_block.validate_channels(request.channels)
        duration = auto_block.validate_duration_hours(
            request.duration_hours)
        reason = auto_block.validate_reason(request.reason)
        domains = auto_block.validate_domains(
            request.domain, request.domains or None)
        domains = _expand_block_domains(db, request.ip, domains)
    except auto_block.BlockError as exc:
        return Response(code=400, msg=str(exc))
    try:
        results = auto_block.block_ip(
            db, request.ip, channels, duration_hours=duration,
            source="manual", reason=reason or "页面手动封禁",
            operator=current_user.username,
            domain=domains[0] if domains else "",
            domains=domains or None,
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
    # 幂等键：同键重复提交返回原任务不重复执行（也可走
    # Idempotency-Key 请求头，body 优先）
    idempotency_key: Optional[str] = None


def _batch_session_factory(db):
    return sessionmaker(autocommit=False, autoflush=False,
                        bind=db.get_bind())


@router.post("/blocklist/block-batch", response_model=Response[dict])
def manual_block_batch(
    request: BatchBlockRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("block_ip")),
    idempotency_key_header: Optional[str] = Header(
        default=None, alias="Idempotency-Key"),
):
    """批量封堵多 IP（异步任务）：提交即返回 job_id，前端轮询
    GET /blocklist/block-batch/{job_id} 看进度/逐条结果。

    同步逐 IP 执行必然撞 Nginx 60s 超时丢结果（评审 P1-16）；
    任务落表后台执行，超时/刷新不丢，幂等键防重试重复下发，
    单用户并发上限与取消见 auto_block.submit_batch_job。
    CF 逐 IP 逐关联域名、GCP/脚本逐 IP 语义不变。
    """
    import re
    try:
        channels = auto_block.validate_channels(request.channels)
        duration = auto_block.validate_duration_hours(
            request.duration_hours)
        reason = auto_block.validate_reason(request.reason)
    except auto_block.BlockError as exc:
        return Response(code=400, msg=str(exc))
    if request.script_id is not None and request.script_id <= 0:
        return Response(code=400, msg="script_id 不合法")
    idem = (request.idempotency_key or idempotency_key_header or "").strip()
    if idem and (len(idem) > 128
                 or not re.fullmatch(r"[A-Za-z0-9_.:-]+", idem)):
        return Response(
            code=400,
            msg="幂等键不合法（最长 128 位，字母/数字/._:-）")
    targets, domain_entries = [], 0
    # 批量同样按 IP 反查全部关联域名并入（一次查全部 IP），
    # CF 逐 IP 逐域名下发不能漏域名
    reverse_all = all_domain_names_for_ips(
        db, [t.ip for t in request.targets if (t.ip or "").strip()])
    for t in request.targets:
        if not (t.ip or "").strip():
            continue
        try:
            domains = auto_block.validate_domains(
                t.domain, t.domains or None)
            for domain in reverse_all.get(t.ip.strip(), []):
                if domain not in domains:
                    domains.append(domain)
            domains = auto_block.validate_domains("", domains or None)
        except auto_block.BlockError as exc:
            return Response(code=400, msg=f"{t.ip}：{exc}")
        domain_entries += len(domains)
        targets.append({"ip": t.ip.strip(),
                        "domain": domains[0] if domains else "",
                        "domains": domains})
    if not targets:
        return Response(code=400, msg="至少勾选一个要封堵的 IP")
    if len(targets) > auto_block.BATCH_BLOCK_LIMIT:
        return Response(
            code=400,
            msg=f"单次批量封堵最多 {auto_block.BATCH_BLOCK_LIMIT} 个 IP，"
                f"本次 {len(targets)} 个，请分批")
    if domain_entries > auto_block.MAX_BATCH_DOMAIN_ENTRIES:
        return Response(
            code=400,
            msg=f"单次批量封堵关联域名总条目最多 "
                f"{auto_block.MAX_BATCH_DOMAIN_ENTRIES}，本次 "
                f"{domain_entries}，请分批")
    payload = {
        "targets": targets, "channels": channels,
        "duration_hours": duration,
        "reason": reason or "页面批量封禁",
        "script_id": request.script_id,
        "idempotency_key": idem or None,
    }
    try:
        job, created = auto_block.submit_batch_job(
            db, payload, current_user.username,
            session_factory=_batch_session_factory(db))
    except auto_block.BlockError as exc:
        # 限流/幂等冲突明示未执行，不假成功
        code = 429 if "上限" in str(exc) else 409
        return Response(code=code, msg=str(exc))
    db.refresh(job)
    state = auto_block.batch_job_state(job)
    return Response(
        msg=(f"批量封堵任务已提交（{state['total_targets']} 个 IP），"
             "后台执行中" if created else
             "幂等键重复提交，返回原批量封堵任务（未重复执行）"),
        data={**state, "created": created})


def _batch_admin(db, user) -> bool:
    """系统管理员可看/取消全部批量任务（任务丢失恢复入口，
    晚评审 P1-7）；普通 block_ip 用户只看本人。"""
    return has_permission(user, "manage_system", db=db)


@router.get("/blocklist/block-batch", response_model=Response[dict])
def manual_block_batch_list(
    limit: int = 50,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("block_ip")),
):
    """批量封堵任务列表：本人任务（系统管理员全部）。

    关弹窗/刷新/进程重启后从这里找回任务看进度、取消；
    列表前触发恢复清扫（queued 派发、stale running 重排队）。
    """
    jobs = auto_block.list_batch_jobs(
        db, current_user.username,
        session_factory=_batch_session_factory(db),
        allow_all=_batch_admin(db, current_user), limit=limit)
    return Response(data={
        "list": [auto_block.batch_job_state(j, include_results=False)
                 for j in jobs],
        "total": len(jobs),
    })


@router.get("/blocklist/block-batch/{job_id}",
            response_model=Response[dict])
def manual_block_batch_status(
    job_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("block_ip")),
):
    """批量任务进度/逐条结果（仅提交者本人可查）。"""
    job = auto_block.get_batch_job(
        db, job_id, current_user.username,
        session_factory=_batch_session_factory(db),
        allow_all=_batch_admin(db, current_user))
    if job is None:
        return Response(code=404, msg="批量封堵任务不存在")
    return Response(data=auto_block.batch_job_state(job))


@router.post("/blocklist/block-batch/{job_id}/cancel",
             response_model=Response[dict])
def manual_block_batch_cancel(
    job_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("block_ip")),
):
    """取消批量任务：排队中直接取消不执行；运行中在 IP 之间停下。"""
    job = auto_block.cancel_batch_job(
        db, job_id, current_user.username,
        allow_all=_batch_admin(db, current_user))
    if job is None:
        return Response(code=404, msg="批量封堵任务不存在")
    state = auto_block.batch_job_state(job)
    msg = {"cancelled": "批量封堵任务已取消，未执行的 IP 不会下发",
           "running": "已请求取消，当前 IP 完成后停下",
           }.get(state["status"],
                 f"任务已{state['status']}，无需取消")
    return Response(msg=msg, data=state)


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
    if result["status"] not in ("removed", "expired", "rejected"):
        return Response(code=400, msg=f"解封失败：{result['message']}", data=result)
    # pending/failed/rejected 只改台账未调外部时 message 已明示，
    # 不用「已解封」冒充外部已解
    msg = (result["message"] if result.get("external_unblock") is False
           else f"{entry.ip} 已解封（{entry.channel}）")
    return Response(msg=msg, data=result)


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
        duration = auto_block.validate_duration_hours(
            request.duration_hours)
    except auto_block.BlockError as exc:
        return Response(code=400, msg=str(exc))
    if duration is None:
        return Response(code=400, msg="续期时长须大于 0 小时")
    try:
        result = auto_block.renew_entry(
            db, entry, duration_hours=duration,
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
    channels = request.channels
    if channels is not None:
        try:
            channels = auto_block.validate_channels(channels)
        except auto_block.BlockError as exc:
            return Response(code=400, msg=str(exc))
    try:
        result = auto_block.confirm_entry(
            db, entry, operator=current_user.username,
            channels=channels, domain=request.domain,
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
