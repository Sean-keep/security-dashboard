"""登录 IP 白名单：系统设置可配，空 = 不限制。

口径（页面与接口同文案明示）：
- 每行/逗号一个 IP 或 CIDR（IPv4/IPv6），启用后白名单外拒绝登录并记登录日志。
- 内网/回环不自动放行：走内网访问需把内网段（如 192.168.0.0/16）
  或回环（127.0.0.1）显式加入，否则同样拒绝。
- 已登录会话不因改白名单立即失效；会话到期后重新登录时按新名单判定。
"""
import ipaddress
import re
from typing import List

from app.core.config import settings
from app.models.config import SystemConfig

LOGIN_IP_ALLOWLIST_KEY = "login_ip_allowlist"


def get_client_ip(req) -> str:
    """Resolve the client IP (moved from api.auth, shared with settings).

    Forwarded headers only honoured when TRUSTED_PROXY_HEADERS=1.
    Prefer X-Real-IP (nginx overwrites it); X-Forwarded-For take right-most.
    """
    if settings.TRUSTED_PROXY_HEADERS:
        real_ip = (req.headers.get("X-Real-IP") or "").strip()
        if real_ip:
            return real_ip
        forwarded = (req.headers.get("X-Forwarded-For") or "").strip()
        if forwarded:
            hops = [h.strip() for h in forwarded.split(",") if h.strip()]
            if hops:
                return hops[-1]
    host = (req.client.host if req.client else None) or "127.0.0.1"
    try:
        ipaddress.ip_address(host)
    except ValueError:
        # 非 IP 的 client.host（如测试客户端 testclient）按回环处理，
        # 免得白名单判定拿到不可解析值直接全拒。
        return "127.0.0.1"
    return host


def parse_allowlist(raw) -> List[str]:
    """解析并归一化白名单条目；非法条目抛 ValueError 指明哪一条。"""
    if raw is None:
        return []
    if isinstance(raw, (list, tuple)):
        parts = [str(x) for x in raw]
    else:
        parts = re.split(r"[\s,;，；]+", str(raw))
    out: List[str] = []
    for part in parts:
        item = part.strip()
        if not item:
            continue
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise ValueError(f"登录白名单条目不合法：{item}（填 IP 或 CIDR，如 203.0.113.9、192.168.0.0/16）")
        # 单 IP 归一化为裸 IP，网段保留 CIDR 形式
        normalized = str(net.network_address) if net.num_addresses == 1 else str(net)
        if normalized not in out:
            out.append(normalized)
    return out


def load_allowlist(db) -> List[str]:
    row = db.query(SystemConfig).filter(
        SystemConfig.key == LOGIN_IP_ALLOWLIST_KEY).first()
    if not row or not (row.value or "").strip():
        return []
    try:
        return parse_allowlist(row.value)
    except ValueError:
        # 存量脏数据不把登录全锁死：解析不了按未配置处理，保存接口会校验。
        return []


def ip_allowed(ip: str, entries: List[str]) -> bool:
    """空名单 = 不限制。内网/回环不自动放行，必须显式在名单内。"""
    if not entries:
        return True
    try:
        addr = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return False
    for entry in entries:
        try:
            if addr in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False
