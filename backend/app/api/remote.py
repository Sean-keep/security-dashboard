"""
自定义 API 接收接口（被动推送架构）

- 页面可定义多个接收接口，每个接口有名称（name）
- 源端 POST /api/remote/ingest/{name} 推数据，带 ``X-Ingest-Token``。
  **新建接口默认必须 token**（创建时生成、只展示一次）；不带/带错一律 401。
- 存量接口（本策略上线前已存在）由迁移标为**兼容模式**
  （``allow_anonymous=1``）：不带 token 也收，但**必须已配置至少
  一条有效源 IP/CIDR 白名单**（``allowed_ips``）——开启兼容模式时
  未配白名单保存直接拒绝；存量已开兼容却无白名单的接口，接收时
  拒绝匿名并明确提示（不静默放行），带正确 token 不受影响。
  页面显式警告，源端改好带 token 后逐个关闭兼容模式。带了错误
  token 任何模式都拒 —— 用上了就不能默默放行错误密钥。
- 收下来的数据给日报用。身份靠接收端从第一包特征里认（源 IP / User-Agent /
  Content-Type / 载荷形状），管理员可以手动绑定起名字 —— 特征是提示不是凭证。
  绑定只是标注，日报勾了接口就要它最近一条，跟绑定无关
- 接收接口管理需登录；ingest 端点有大小/频率限制（按接口+来源 IP）
"""
import hashlib
import ipaddress
import json
import re
import secrets
import time
from collections import OrderedDict, deque
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from pydantic import BaseModel, field_validator
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.base import get_db
from app.models.user import User
from app.models.ingest_endpoint import IngestEndpoint
from app.models.ingest_log import IngestLog
from app.models.ingest_sender import IngestSender
from app.api.auth import get_client_ip
from app.api.security import get_current_user
from app.core.permissions import require_permission
from app.core.secrets import verify_token
from app.models.operation_log import OperationLog
from app.schemas.common import Response
from app.utils.timezone import local_now, to_local

router = APIRouter(tags=["remote-ingest"])

NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

# In-process sliding-window rate limiter for the unauthenticated ingest path.
# Good enough for a single uvicorn worker; swap for Redis if you scale out.
#
# 有界设计（防 key 无限增长 / 单请求全表扫描）：
# - OrderedDict 按最近访问排序（每次访问 move_to_end），队首即最久
#   未访问的 key；其最新时间戳已过期 ⇒ 整窗过期，可整 key 回收。
# - 每次调用只增量回收队首至多 _INGEST_CLEANUP_BATCH 个过期 key，
#   绝不全遍历所有 key；过期 key 随后续请求逐步清完（惰性清理）。
# - key 数硬上限 _INGEST_HITS_MAX_KEYS：新 key 插入前若已满，先
#   回收过期队首，仍满则淘汰最久未访问的 key（其限流计数清零是
#   有界内存的取舍；上限足够大，正常源端不会被淘汰）。
_INGEST_HITS: "OrderedDict[str, deque]" = OrderedDict()
_INGEST_HITS_MAX_KEYS = 10000
_INGEST_CLEANUP_BATCH = 64
_INGEST_WINDOW_SECONDS = 60.0


def _ingest_rate_limited(key: str) -> bool:
    now = time.monotonic()
    cutoff = now - _INGEST_WINDOW_SECONDS
    # 惰性增量清理：只看队首一小批。队首是最久未访问的 key，
    # 它未整窗过期时先停（个别过期 key 可能排在后面，靠后续
    # 请求逐步回收 + key 数硬上限兜底，不为清干净而全表扫描）。
    for _ in range(min(_INGEST_CLEANUP_BATCH, len(_INGEST_HITS))):
        oldest_key, oldest_window = next(iter(_INGEST_HITS.items()))
        if oldest_window and oldest_window[-1] >= cutoff:
            break
        # 空窗或整窗过期：回收。当前 key 若恰在队首且已过期，
        # 一并回收后下面按新 key 重建，计数语义不变。
        _INGEST_HITS.pop(oldest_key, None)
    window = _INGEST_HITS.get(key)
    if window is None:
        while len(_INGEST_HITS) >= _INGEST_HITS_MAX_KEYS and _INGEST_HITS:
            _INGEST_HITS.popitem(last=False)  # 淘汰最久未访问
        window = deque()
        _INGEST_HITS[key] = window
    else:
        _INGEST_HITS.move_to_end(key)
    while window and window[0] < cutoff:
        window.popleft()
    limit = settings.INGEST_RATE_LIMIT_PER_MINUTE
    limited = len(window) >= limit
    if not limited:
        # 被拒的那次不占额度，但放行的这次一定要计数 —— 早先这里有个分支
        # 直接 return False 漏了 append，等于每分钟第一条免费。
        window.append(now)
    return limited


def _parse_allowed_ips(raw: Optional[str]) -> list:
    """白名单文本 → [ip_network, ...]。空文本返回 []（=不限制）。

    条目以逗号/分号/空白分隔，单个 IP 或 CIDR 均可。解析失败抛
    ValueError —— 配置写错必须在保存时就报错，不能等到推送被拒
    才发现（那时源端已经断供了）。
    """
    text = (raw or "").strip()
    if not text:
        return []
    entries = [e for e in re.split(r"[,;\s]+", text) if e]
    if len(entries) > 100:
        raise ValueError("源 IP 白名单最多 100 条")
    networks = []
    for entry in entries:
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            raise ValueError(f"源 IP 白名单条目无效：{entry}（应为 IP 或 CIDR）")
    return networks


def _normalize_allowed_ips(raw: Optional[str]) -> str:
    """校验并规范化白名单文本后落库（单 IP 保持原样，CIDR 规范化）。"""
    text = (raw or "").strip()
    if len(text) > 2000:
        raise ValueError("源 IP 白名单过长（上限 2000 字符）")
    networks = _parse_allowed_ips(text)
    parts = []
    for net in networks:
        parts.append(str(net.network_address) if net.prefixlen == net.max_prefixlen
                     else str(net))
    return ",".join(parts)


def _ip_in_allowlist(src_ip: str, allowed_ips: Optional[str]) -> bool:
    """源 IP 是否在白名单内。白名单为空 = 不限制（返回 True）。

    源 IP 解析不了（代理头给的怪值）时 fail-closed 返回 False ——
    白名单是兼容模式唯一的门，认不出来源就不放行。
    """
    try:
        networks = _parse_allowed_ips(allowed_ips)
    except ValueError:
        return False
    if not networks:
        return True
    try:
        addr = ipaddress.ip_address((src_ip or "").strip())
    except ValueError:
        return False
    return any(addr.version == net.version and addr in net for net in networks)


def _has_valid_allowlist(allowed_ips: Optional[str]) -> bool:
    """白名单是否已配置至少一条有效 IP/CIDR。

    兼容模式（匿名）开启/接收的前提。空文本、纯分隔符、存量
    脏数据（解析失败）都算未配置 —— fail-closed。
    """
    try:
        return bool(_parse_allowed_ips(allowed_ips))
    except ValueError:
        return False


class EndpointCreate(BaseModel):
    name: str
    description: str = ""
    # 可预配白名单（之后若开兼容模式即生效）；兼容模式本身不在创建
    # 时开放 —— 新接口一律先严格模式，要开兼容去编辑里显式打开。
    allowed_ips: str = ""

    @field_validator("name")
    @classmethod
    def _validate_name(cls, v: str) -> str:
        if not NAME_RE.match(v or ""):
            raise ValueError("接口名称只能包含字母、数字、下划线和横线，长度 1-64")
        return v

    @field_validator("allowed_ips")
    @classmethod
    def _validate_allowed_ips(cls, v: str) -> str:
        return _normalize_allowed_ips(v)


class EndpointUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    # 兼容模式开关与白名单。None = 不改。
    allow_anonymous: Optional[bool] = None
    allowed_ips: Optional[str] = None

    @field_validator("name")
    @classmethod
    def _validate_name(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and not NAME_RE.match(v):
            raise ValueError("接口名称只能包含字母、数字、下划线和横线，长度 1-64")
        return v

    @field_validator("allowed_ips")
    @classmethod
    def _validate_allowed_ips(cls, v: Optional[str]) -> Optional[str]:
        return None if v is None else _normalize_allowed_ips(v)


def _public_dict(ep: IngestEndpoint, count: Optional[int] = None) -> dict:
    data = {
        "id": ep.id,
        "name": ep.name,
        "description": ep.description or "",
        "created_at": ep.created_at.strftime("%Y-%m-%d %H:%M:%S") if ep.created_at else "",
        # 存活信号：没有它就分不清「agent 挂了」和「本来就没数据」
        "last_received_at": ep.last_received_at.strftime("%Y-%m-%d %H:%M:%S") if ep.last_received_at else "",
        # 只暴露「有没有 token」，永不回显 token 本身/哈希。
        "has_token": bool(ep.token),
        # 兼容模式与白名单必须在页面上显式可见（安全状态不能藏着）。
        "allow_anonymous": bool(getattr(ep, "allow_anonymous", False)),
        "allowed_ips": getattr(ep, "allowed_ips", "") or "",
    }
    if ep.last_received_at:
        data["seconds_since_last"] = int((local_now() - ep.last_received_at).total_seconds())
    else:
        data["seconds_since_last"] = None
    if count is not None:
        data["count"] = count
    return data


def _rotate_token(ep: IngestEndpoint) -> str:
    """铸新 token：明文只经返回值露一次，落库的是 SHA-256 哈希
    （模型层赋值即哈希，见 app/models/ingest_endpoint.py）。"""
    token = secrets.token_urlsafe(32)
    ep.token = token
    return token


def _audit(db, username, action, target="", status="success", detail=""):
    db.add(OperationLog(
        log_type="operation", username=username or "", action=action,
        target=str(target)[:255], status=status, detail=str(detail)[:2000],
    ))


def _payload_shape(text: str) -> str:
    """载荷顶层字段名，给管理员当识别提示。

    这不是凭证 —— 对方照抄一份就能伪造出同样的形状。存在这里只是为了绑定时
    能一眼看出「这堆和那堆不是同一个东西」。
    """
    if not text or not text.strip():
        return "empty"
    try:
        obj = json.loads(text)
    except (ValueError, TypeError):
        return "non-json"
    if isinstance(obj, dict):
        return ",".join(sorted(str(k) for k in obj.keys()))[:256]
    return type(obj).__name__


def _sender_fingerprint(src_ip: str, user_agent: str, content_type: str, shape: str) -> str:
    raw = f"{src_ip}|{user_agent}|{content_type}|{shape}"
    return hashlib.sha1(raw.encode("utf-8", errors="replace")).hexdigest()


def _sender_dict(s: IngestSender) -> dict:
    return {
        "id": s.id,
        "endpoint_id": s.endpoint_id,
        "endpoint_name": s.endpoint_name or "",
        "fingerprint": s.fingerprint,
        "src_ip": s.src_ip or "",
        "user_agent": s.user_agent or "",
        "content_type": s.content_type or "",
        "payload_shape": s.payload_shape or "",
        "display_name": s.display_name or "",
        "status": s.status or "pending",
        "sample_payload": s.sample_payload or "",
        "send_count": int(s.send_count or 0),
        "first_seen_at": s.first_seen_at.strftime("%Y-%m-%d %H:%M:%S") if s.first_seen_at else "",
        "last_seen_at": s.last_seen_at.strftime("%Y-%m-%d %H:%M:%S") if s.last_seen_at else "",
        "bound_at": s.bound_at.strftime("%Y-%m-%d %H:%M:%S") if s.bound_at else "",
    }


@router.post("/remote/endpoints", response_model=Response)
def create_endpoint(
    body: EndpointCreate,
    db: Session = Depends(get_db),
    # 铸造数据源凭据 = 授权行为，不能只要「登录了」就能做
    user: User = Depends(require_permission("manage_system")),
):
    if db.query(IngestEndpoint).filter(IngestEndpoint.name == body.name).first():
        return Response(code=409, msg="接口名称已存在")
    # 新建一律严格模式（allow_anonymous=False）：必须带 token 推送。
    ep = IngestEndpoint(name=body.name, description=body.description,
                        allow_anonymous=False, allowed_ips=body.allowed_ips)
    token = _rotate_token(ep)
    db.add(ep)
    _audit(db, user.username, "创建远程接收接口", body.name)
    db.commit()
    db.refresh(ep)
    data = _public_dict(ep)
    data["token"] = token  # shown once at creation; store it on the source side
    return Response(msg="ok", data=data)


@router.get("/remote/endpoints", response_model=Response)
def list_endpoints(db: Session = Depends(get_db), user: User = Depends(require_permission("manage_system"))):
    # 含白名单/匿名开关等接收面配置，与写接口同权（夜评 P1-3）
    eps = db.query(IngestEndpoint).order_by(IngestEndpoint.id.desc()).all()
    # Single GROUP BY instead of one COUNT per endpoint.
    counts = dict(
        db.query(IngestLog.endpoint_id, func.count(IngestLog.id))
        .group_by(IngestLog.endpoint_id)
        .all()
    )
    items = []
    for ep in eps:
        items.append(_public_dict(ep, count=counts.get(ep.id, 0)))
    return Response(msg="ok", data=items)


@router.post("/remote/endpoints/{endpoint_id}/rotate-token", response_model=Response)
def rotate_token(
    endpoint_id: int,
    db: Session = Depends(get_db),
    # 轮换会让正当源立刻断供 —— 必须 admin
    user: User = Depends(require_permission("manage_system")),
):
    ep = db.query(IngestEndpoint).filter(IngestEndpoint.id == endpoint_id).first()
    if not ep:
        return Response(code=404, msg="接口不存在")
    token = _rotate_token(ep)
    _audit(db, user.username, "轮换远程接收 token", ep.name)
    db.commit()
    return Response(msg="ok", data={"id": ep.id, "token": token})


@router.put("/remote/endpoints/{endpoint_id}", response_model=Response)
def update_endpoint(
    endpoint_id: int,
    body: EndpointUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("manage_system")),
):
    ep = db.query(IngestEndpoint).filter(IngestEndpoint.id == endpoint_id).first()
    if not ep:
        return Response(code=404, msg="接口不存在")
    # 先按「保存后的状态」校验安全前提，再动任何字段，避免拒绝时
    # 留下半改状态。兼容模式（匿名）的前提是已配置至少一条有效
    # 源 IP/CIDR 白名单：开启时未配、或兼容开着时清空白名单，
    # 都拒绝保存。仅改名称/描述不触碰存量兼容状态（存量无白名单
    # 的接口在接收侧拒绝匿名，见 ingest）。
    resulting_anonymous = (bool(body.allow_anonymous)
                           if body.allow_anonymous is not None
                           else bool(ep.allow_anonymous))
    resulting_allowed_ips = (body.allowed_ips if body.allowed_ips is not None
                             else (ep.allowed_ips or ""))
    if resulting_anonymous and (
            body.allow_anonymous is not None or body.allowed_ips is not None) \
            and not _has_valid_allowlist(resulting_allowed_ips):
        return Response(
            code=400,
            msg="开启兼容模式（匿名推送）前必须先配置至少一条有效的"
                "源 IP/CIDR 白名单，未保存：请填写来源 IP 白名单"
                "（如 203.0.113.7 或 10.0.0.0/8）后再开启")
    if body.allow_anonymous is not None and not body.allow_anonymous \
            and bool(ep.allow_anonymous) and not ep.token:
        # 关兼容但没 token = 源端怎么推都被拒，先铸 token 再关。
        return Response(code=400, msg="该接口尚无 Token，请先重置生成 Token 再关闭兼容模式")
    if body.name is not None and body.name != ep.name:
        if db.query(IngestEndpoint).filter(
            IngestEndpoint.name == body.name, IngestEndpoint.id != endpoint_id
        ).first():
            return Response(code=409, msg="接口名称已存在")
        ep.name = body.name
    if body.description is not None:
        ep.description = body.description
    changes = []
    if body.allowed_ips is not None and body.allowed_ips != (ep.allowed_ips or ""):
        ep.allowed_ips = body.allowed_ips
        changes.append(f"allowed_ips={body.allowed_ips or '(清空)'}")
    if body.allow_anonymous is not None and bool(body.allow_anonymous) != bool(ep.allow_anonymous):
        ep.allow_anonymous = bool(body.allow_anonymous)
        changes.append("allow_anonymous=" + ("1(兼容模式)" if body.allow_anonymous else "0(必须Token)"))
    if changes:
        # 放宽/收紧接收面是安全相关变更，必须留痕。
        _audit(db, user.username, "修改远程接收接口安全设置", ep.name,
               detail="; ".join(changes))
    db.commit()
    return Response(msg="ok", data=_public_dict(ep))


@router.delete("/remote/endpoints/{endpoint_id}", response_model=Response)
def delete_endpoint(
    endpoint_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("manage_system")),
):
    ep = db.query(IngestEndpoint).filter(IngestEndpoint.id == endpoint_id).first()
    if not ep:
        return Response(code=404, msg="接口不存在")
    db.query(IngestLog).filter(IngestLog.endpoint_id == endpoint_id).delete()
    db.query(IngestSender).filter(IngestSender.endpoint_id == endpoint_id).delete()
    db.delete(ep)
    db.commit()
    return Response(msg="ok")


@router.delete("/remote/endpoints/{endpoint_id}/logs", response_model=Response)
def clear_logs(
    endpoint_id: int,
    db: Session = Depends(get_db),
    # 清日志是反取证动作
    user: User = Depends(require_permission("manage_system")),
):
    ep = db.query(IngestEndpoint).filter(IngestEndpoint.id == endpoint_id).first()
    if not ep:
        return Response(code=404, msg="接口不存在")
    deleted = db.query(IngestLog).filter(IngestLog.endpoint_id == endpoint_id).delete()
    db.commit()
    return Response(msg="ok", data={"deleted": deleted})


@router.delete("/remote/logs/{log_id}", response_model=Response)
def delete_log(
    log_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("manage_system")),
):
    log = db.query(IngestLog).filter(IngestLog.id == log_id).first()
    if not log:
        return Response(code=404, msg="数据不存在")
    db.delete(log)
    db.commit()
    return Response(msg="ok")


def _parse_sent_at(raw: Optional[str]) -> Optional[datetime]:
    """X-Sent-At → naive local datetime（库内时间戳一律 naive local）。"""
    if not raw:
        return None
    text = raw.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    # 源端给了时区就换算到北京时间（库内 naive local 约定）；
    # 无参 astimezone() 跟宿主机 TZ，UTC 宿主机上 sent_at 偏 8 小时。
    # naive 输入按约定已是北京时间，to_local 原样返回。
    return to_local(dt)


@router.post("/remote/ingest/{name}")
async def ingest(
    name: str,
    request: Request,
    db: Session = Depends(get_db),
    x_ingest_token: Optional[str] = Header(default=None, alias="X-Ingest-Token"),
    x_message_id: Optional[str] = Header(default=None, alias="X-Message-Id"),
    x_sent_at: Optional[str] = Header(default=None, alias="X-Sent-At"),
):
    """源端推送入口。

    认证：严格模式（新建接口默认）必须带正确 ``X-Ingest-Token``，
    不带/带错 401。兼容模式（存量接口迁移标记，页面可见可关）允许
    不带 token，但必须已配置源 IP 白名单且来源在名单内；存量已开
    兼容却无白名单的接口拒绝匿名并明确提示，不静默放行。带了错误
    token 任何模式都拒。带正确 token 的请求不受白名单限制。

    限制：body ≤ INGEST_MAX_BODY_BYTES，每分钟每接口每来源 IP
    ≤ INGEST_RATE_LIMIT_PER_MINUTE 次（含认证失败的尝试，防爆破）。

    幂等：带 ``X-Message-Id`` 的重投会命中已有行并原样返回，不再插重复数据 ——
    推送端遇到 429/5xx 必然重试，没有这个键就是重复行 + 计数虚高。
    时序：``X-Sent-At`` 记录源端发送时间；接收端的 id/received_at 只反映到达顺序，
    重试送达的旧批次会排在新批次后面。
    """
    ep = db.query(IngestEndpoint).filter(IngestEndpoint.name == name).first()
    if not ep:
        # Do not distinguish "no such endpoint" from "bad token" beyond this —
        # the name is already in the URL, so a 404 here is not an oracle.
        raise HTTPException(status_code=404, detail="接口不存在")

    # 来源 IP：走 get_client_ip 的可信代理口径（TRUSTED_PROXY_HEADERS
    # 开时认 X-Real-IP/XFF 右most 跳），白名单与限流都以它为准 ——
    # 直接用 request.client 在 Nginx/CF 后面看到的永远是代理地址。
    src_ip = (get_client_ip(request) or "").strip()[:64]

    # 限流按「接口 + 来源 IP」且在认证前计数：单个来源爆破/刷量
    # 不拖累同接口的其它源端，认证失败也占额度防 token 猜测。
    if _ingest_rate_limited(f"{ep.id}:{src_ip}"):
        # 让重试的源端知道该等多久，否则它会立刻重投并撞出重复行
        raise HTTPException(
            status_code=429,
            detail="推送过于频繁，请稍后再试",
            headers={"Retry-After": "60"},
        )

    provided = (x_ingest_token or "").strip()
    # ep.token 是落库哈希（或迁移前旧明文）；verify_token 常量时间校验两者。
    if provided:
        # 带了就必须对 —— 任何模式下错误 token 都拒，不能默默降级
        # 成匿名放行（那等于给猜 token 的人开后门）。
        if not ep.token or not verify_token(provided, ep.token):
            raise HTTPException(status_code=401, detail="推送密钥无效")
    elif not bool(getattr(ep, "allow_anonymous", False)):
        # 严格模式无 token：拒。新接口默认走这里。
        raise HTTPException(status_code=401, detail="缺少推送密钥（X-Ingest-Token）")
    elif not _has_valid_allowlist(getattr(ep, "allowed_ips", "")):
        # 存量已开兼容却无有效白名单：匿名拒绝并明说原因，不静默
        # 放行。带正确 token 的源端不受影响；管理员配上白名单或
        # 关闭兼容模式后恢复。
        raise HTTPException(
            status_code=403,
            detail="该接口兼容模式未配置源 IP 白名单，匿名推送已拒绝："
                   "请带 X-Ingest-Token 推送，或联系管理员配置来源 "
                   "IP/CIDR 白名单")
    elif not _ip_in_allowlist(src_ip, getattr(ep, "allowed_ips", "")):
        # 兼容模式无 token：白名单是唯一的门，门外拒。
        raise HTTPException(status_code=403, detail="来源 IP 不在该接口白名单内")

    # content-length 只是快路径预检；chunked 上传没有这个头，或者值会撒谎。
    # 真正的上限必须在流式读取时执行 —— 早先 `await request.body()` 是先把整个
    # body 读进内存再判大小，等于给这条无鉴权路径开了一个内存 DoS。
    limit = settings.INGEST_MAX_BODY_BYTES
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > limit:
        raise HTTPException(status_code=413, detail="推送数据过大")

    raw = bytearray()
    async for chunk in request.stream():
        raw.extend(chunk)
        if len(raw) > limit:
            raise HTTPException(status_code=413, detail="推送数据过大")

    text = bytes(raw).decode("utf-8", errors="replace") if raw else ""

    # 第一包特征 → 发送方指纹。同一 (接口, 指纹) 归成一个发送方，管理员只认一次。
    now = local_now()
    user_agent = (request.headers.get("user-agent") or "")[:256]
    content_type = (request.headers.get("content-type") or "")[:128]
    shape = _payload_shape(text)
    fp = _sender_fingerprint(src_ip, user_agent, content_type, shape)

    sender = (
        db.query(IngestSender)
        .filter(IngestSender.endpoint_id == ep.id, IngestSender.fingerprint == fp)
        .first()
    )
    if sender is None:
        sender = IngestSender(
            endpoint_id=ep.id,
            endpoint_name=ep.name,
            fingerprint=fp,
            src_ip=src_ip,
            user_agent=user_agent,
            content_type=content_type,
            payload_shape=shape,
            status="pending",
            sample_payload=text[:2000],
            send_count=0,
            first_seen_at=now,
            last_seen_at=now,
        )
        db.add(sender)
        db.flush()

    message_id = (x_message_id or "").strip()[:128]
    if message_id:
        existing = (
            db.query(IngestLog)
            .filter(IngestLog.endpoint_id == ep.id, IngestLog.message_id == message_id)
            .first()
        )
        if existing:
            return Response(msg="duplicate", data={"id": existing.id, "duplicate": True})

    try:
        log = IngestLog(
            endpoint_id=ep.id,
            endpoint_name=ep.name,
            sender_id=sender.id if sender else None,
            payload=text,
            message_id=message_id or None,
            sent_at=_parse_sent_at(x_sent_at),
        )
        ep.last_received_at = now
        if sender:
            sender.send_count = int(sender.send_count or 0) + 1
            sender.last_seen_at = now
        db.add(log)
        db.commit()
    except Exception:
        # 幂等键撞车（并发重投）由唯一索引兜底 —— 那不是错误，是重复投递
        db.rollback()
        if message_id:
            existing = (
                db.query(IngestLog)
                .filter(IngestLog.endpoint_id == ep.id, IngestLog.message_id == message_id)
                .first()
            )
            if existing:
                return Response(msg="duplicate", data={"id": existing.id, "duplicate": True})
        raise
    db.refresh(log)
    # 始终 200：远程端脚本写死了，不能靠状态码让它改行为。
    return Response(
        msg="received",
        data={
            "id": log.id,
            "duplicate": False,
            "sender_id": sender.id if sender else None,
            "sender_status": (sender.status if sender else "pending") or "pending",
        },
    )


class SenderBindRequest(BaseModel):
    """绑定：起个名字，标记为「认了」。纯标注，不改变日报取数。"""
    display_name: str = ""


@router.get("/remote/senders", response_model=Response)
def list_senders(
    endpoint_id: int = Query(default=0),
    status: str = Query(default=""),
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("manage_system", "operate")),
):
    """发送方列表（含样本 payload）。与绑定同权，viewer/审计不看推送内容（夜评 P1-3）。"""
    q = db.query(IngestSender)
    if endpoint_id:
        q = q.filter(IngestSender.endpoint_id == endpoint_id)
    if status:
        q = q.filter(IngestSender.status == status)
    items = [_sender_dict(s) for s in q.order_by(IngestSender.last_seen_at.desc()).all()]
    return Response(msg="ok", data={"items": items, "total": len(items)})


@router.post("/remote/senders/{sender_id}/bind", response_model=Response)
def bind_sender(
    sender_id: int,
    body: SenderBindRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("manage_system", "operate")),
):
    """认人：给这个发送方起个名字。"""
    s = db.query(IngestSender).filter(IngestSender.id == sender_id).first()
    if not s:
        return Response(code=404, msg="发送方不存在")
    name = (body.display_name or "").strip()[:128]
    s.display_name = name or s.src_ip or f"sender-{s.id}"
    s.status = "bound"
    s.bound_at = local_now()
    db.commit()
    db.refresh(s)
    return Response(msg="ok", data=_sender_dict(s))


@router.post("/remote/senders/{sender_id}/reject", response_model=Response)
def reject_sender(
    sender_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("manage_system", "operate")),
):
    """拒收：标成不要的。数据照存，日报照取接口最近一条。"""
    s = db.query(IngestSender).filter(IngestSender.id == sender_id).first()
    if not s:
        return Response(code=404, msg="发送方不存在")
    s.status = "rejected"
    db.commit()
    db.refresh(s)
    return Response(msg="ok", data=_sender_dict(s))


@router.post("/remote/senders/{sender_id}/unbind", response_model=Response)
def unbind_sender(
    sender_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("manage_system", "operate")),
):
    """退回待绑定 —— 绑错了可以反悔。"""
    s = db.query(IngestSender).filter(IngestSender.id == sender_id).first()
    if not s:
        return Response(code=404, msg="发送方不存在")
    s.status = "pending"
    s.bound_at = None
    db.commit()
    db.refresh(s)
    return Response(msg="ok", data=_sender_dict(s))


@router.delete("/remote/senders/{sender_id}", response_model=Response)
def delete_sender(
    sender_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("manage_system", "operate")),
):
    """删掉这个发送方的识别记录（它推过的数据保留，sender_id 置空）。"""
    s = db.query(IngestSender).filter(IngestSender.id == sender_id).first()
    if not s:
        return Response(code=404, msg="发送方不存在")
    db.query(IngestLog).filter(IngestLog.sender_id == sender_id).update({"sender_id": None})
    db.delete(s)
    db.commit()
    return Response(msg="ok")


@router.get("/remote/endpoints/{endpoint_id}/logs", response_model=Response)
def list_logs(
    endpoint_id: int,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    db: Session = Depends(get_db),
    # 推送 payload 全文：与发送方绑定同权，viewer/审计不看（夜评 P1-3）
    user: User = Depends(require_permission("manage_system", "operate")),
):
    ep = db.query(IngestEndpoint).filter(IngestEndpoint.id == endpoint_id).first()
    if not ep:
        return Response(code=404, msg="接口不存在")
    q = db.query(IngestLog).filter(IngestLog.endpoint_id == endpoint_id)
    total = q.count()
    logs = (
        q.order_by(IngestLog.sent_at.desc(), IngestLog.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    # 一次查出这批日志归属的发送方，别一行一查
    sender_ids = {l.sender_id for l in logs if l.sender_id}
    senders = {
        s.id: s
        for s in db.query(IngestSender).filter(IngestSender.id.in_(sender_ids)).all()
    } if sender_ids else {}
    items = [{
        "id": l.id,
        "payload": l.payload,
        "message_id": l.message_id or "",
        "sent_at": l.sent_at.strftime("%Y-%m-%d %H:%M:%S") if l.sent_at else "",
        "received_at": l.received_at.strftime("%Y-%m-%d %H:%M:%S") if l.received_at else "",
        "sender_id": l.sender_id,
        "sender_name": (
            (senders[l.sender_id].display_name or senders[l.sender_id].src_ip)
            if l.sender_id in senders else ""
        ),
        "sender_status": senders[l.sender_id].status if l.sender_id in senders else "",
    } for l in logs]
    return Response(msg="ok", data={"items": items, "total": total, "page": page, "page_size": page_size})
