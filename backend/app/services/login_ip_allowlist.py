"""登录 IP 白名单：系统设置可配，空 = 不限制。

口径（页面与接口同文案明示）：
- 每行/逗号一个 IP 或 CIDR（IPv4/IPv6），启用后白名单外拒绝登录并记登录日志。
- 内网/回环不自动放行：走内网访问需把内网段（如 192.168.0.0/16）
  或回环（127.0.0.1）显式加入，否则同样拒绝。
- 已登录会话不因改白名单立即失效（access token 到期前仍可用）；
  但 refresh 续期时按当前名单重新判定，名单外拒绝续期并记登录日志
  （评审 P1-2：否则持续刷新永不到期，白名单对已登录会话永不生效）。
- 判定 IP 的来源见 get_client_ip：转发头只认可信反代对端，
  内网直连伪造 X-Real-IP 不生效（评审 P1-1）。
"""
import ipaddress
import logging
import re
from functools import lru_cache
from typing import List, Optional, Tuple

from app.core.config import settings
from app.models.config import SystemConfig

logger = logging.getLogger(__name__)

LOGIN_IP_ALLOWLIST_KEY = "login_ip_allowlist"


def _normalize_ip(value) -> Optional[str]:
    """合法 IP 归一化为字符串（IPv4-mapped IPv6 还原为 IPv4），否则 None。"""
    text = str(value or "").strip()
    if not text or len(text) > 64:
        return None
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    return str(addr)


# 可信代理网段的宽度下限（评审 20270101晚 P1-2）：0.0.0.0/0、::/0
# 这类过宽网段等于无条件采信任何对端的转发头，登录白名单直接失效。
# v4 至少 /8、v6 至少 /16（compose 内置反代默认的私网段 10/8、
# 172.16/12、192.168/16 恰在界内）；更宽的条目丢弃并告警，
# fail-closed，不静默变成「谁都信」。
_MIN_TRUSTED_PREFIX = {4: 8, 6: 16}


@lru_cache(maxsize=8)
def _trusted_proxy_networks(raw: str) -> Tuple[ipaddress._BaseNetwork, ...]:
    """解析 TRUSTED_PROXY_CIDRS。非法/过宽条目丢弃并告警（fail-closed：
    写错的网段不会变成「谁都信」，只会让对应反代的转发头不被采信）。"""
    networks = []
    for part in re.split(r"[\s,;]+", raw or ""):
        item = part.strip()
        if not item:
            continue
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            logger.warning(
                "TRUSTED_PROXY_CIDRS 条目不合法已忽略：%s（填 CIDR，"
                "如 127.0.0.1/32、172.17.0.0/16）", item)
            continue
        if net.prefixlen < _MIN_TRUSTED_PREFIX[net.version]:
            logger.error(
                "TRUSTED_PROXY_CIDRS 条目过宽已忽略：%s（IPv%d 至少 /%d；"
                "0.0.0.0/0 等于无条件采信转发头，登录白名单失效。"
                "请只填反代实际来源网段）",
                item, net.version, _MIN_TRUSTED_PREFIX[net.version])
            continue
        networks.append(net)
    return tuple(networks)


def _peer_is_trusted_proxy(peer_ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(peer_ip)
    except ValueError:
        return False
    return any(addr.version == net.version and addr in net
               for net in _trusted_proxy_networks(
                   settings.TRUSTED_PROXY_CIDRS or ""))


def trusted_proxy_peer(req) -> bool:
    """对端是否可信反代（TRUSTED_PROXY_HEADERS 开且 peer 在 CIDR 内）。

    CSRF 校验采信 X-Forwarded-Host 前用同一口径，避免两处信任
    判定漂移。
    """
    if not settings.TRUSTED_PROXY_HEADERS:
        return False
    peer = _normalize_ip(req.client.host if getattr(req, "client", None) else None)
    return bool(peer) and _peer_is_trusted_proxy(peer)


def get_client_ip(req) -> str:
    """Resolve the client IP (moved from api.auth, shared with settings).

    转发头采信条件（评审 P1-1，两条都要满足）：
    1. TRUSTED_PROXY_HEADERS=1；
    2. socket 对端 client.host 落在 TRUSTED_PROXY_CIDRS 内
       （默认仅回环 = 同机 Nginx 反代）。内网直连后端的人对端不在
       网段内，伪造的 X-Real-IP/XFF 一律不认，按对端 IP 判定。
    头值还必须是合法 IP（归一化后返回），非法值忽略、回退对端 IP，
    不把攻击者塞的字符串原样落库/进白名单判定。
    Prefer X-Real-IP (nginx overwrites it); X-Forwarded-For take right-most.
    """
    peer = _normalize_ip(req.client.host if req.client else None)
    if peer is None:
        # 对端为空/非 IP（评审 20270101晚 P1-2）：绝不回退 127.0.0.1
        # ——回环在默认可信网段内，回退等于把未知对端当可信反代，
        # 其伪造的转发头会被采信。返回空串表示来源未知：转发头
        # 不采信，白名单启用时 ip_allowed("")=False 直接拒绝
        # （fail-closed），未启用时不影响登录、日志记空 IP。
        return ""
    if not settings.TRUSTED_PROXY_HEADERS:
        return peer
    if not _peer_is_trusted_proxy(peer):
        return peer
    real_ip = _normalize_ip(req.headers.get("X-Real-IP"))
    if real_ip:
        return real_ip
    forwarded = (req.headers.get("X-Forwarded-For") or "").strip()
    if forwarded:
        hops = [h.strip() for h in forwarded.split(",") if h.strip()]
        if hops:
            # 只认最右一跳（离我们最近的反代写入的）；最右跳非法
            # 说明整条链不可信，回退对端，不向左找「看起来合法」的。
            return _normalize_ip(hops[-1]) or peer
    return peer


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
