"""出站 HTTP 安全 opener：重定向不跨主机转发认证头。

urllib 默认 redirect handler 会把原请求头（含 Authorization /
X-Api-Key / Cookie）原样带到重定向目标——已保存的 Grafana/
Prometheus 密钥只要端点回一个 302 到攻击者主机就被外带
（深夜评审 P1-3）。这里自定义 handler：目标与原请求不同源
（scheme/host/有效端口任一变化，或 https→http 降级）时剥掉
全部敏感头；同源重定向保持原行为。重定向次数仍由 urllib
默认上限约束。
"""
import urllib.request
from urllib.parse import urlparse

_SENSITIVE_HEADERS = {
    "authorization", "cookie", "x-api-key", "x-apikey",
    "x-auth-token", "x-refresh-token", "x-ingest-token",
    "x-metrics-token", "proxy-authorization",
}


def _origin(url: str):
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        port = -1
    return scheme, host, port


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(
            req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        old_scheme, old_host, old_port = _origin(req.full_url)
        new_scheme, new_host, new_port = _origin(newurl)
        same_origin = (
            old_host == new_host and old_port == new_port
            and not (old_scheme == "https" and new_scheme == "http"))
        if not same_origin:
            for name in list(new_req.headers):
                if name.lower() in _SENSITIVE_HEADERS:
                    del new_req.headers[name]
            for name in list(new_req.unredirected_hdrs):
                if name.lower() in _SENSITIVE_HEADERS:
                    del new_req.unredirected_hdrs[name]
        return new_req


def safe_urlopen(req, timeout=None, context=None):
    """urllib.request.urlopen 的安全替身（签名兼容常用形态）。

    只接受 http/https：file:// 等协议不该出现在带认证头的
    出站请求里。
    """
    url = req.full_url if hasattr(req, "full_url") else str(req)
    if urlparse(url).scheme.lower() not in ("http", "https"):
        raise ValueError(f"出站请求只允许 http/https: {url[:80]}")
    handlers = [_SafeRedirectHandler()]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    opener = urllib.request.build_opener(*handlers)
    return opener.open(req, timeout=timeout)
