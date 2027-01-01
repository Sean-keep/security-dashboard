"""CSRF 校验兼容 Cloudflare/反向代理场景。

用户环境在 Cloudflare 后面：浏览器 Origin 是 https 公网域名，
回源到源站是 http，aaPanel/nginx 可能把 Host 改写成内网 host，
并带 X-Forwarded-Host / X-Forwarded-Proto: http。旧校验比对
Origin scheme 与 X-Forwarded-Proto，https != http 直接 403，
原始日志查询（POST /api/raw-logs/query）被误拦。
"""
from app.core.config import settings

PUBLIC = "https://dashboard.example.com"
_WRITE_BODY = {"include_addresses": False, "include_monitoring": False}


def _cookie_login(client):
    resp = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "AdminPass1"})
    assert resp.status_code == 200, resp.text
    assert client.cookies.get(settings.ACCESS_COOKIE_NAME)


def test_csrf_cf_tls_termination_scheme_mismatch_passes(client):
    """CF Flexible：Origin https、X-Forwarded-Proto http、Host 公网域名。"""
    _cookie_login(client)
    resp = client.post(
        "/api/reports/inspection", json=_WRITE_BODY,
        headers={"Origin": PUBLIC,
                 "Host": "dashboard.example.com",
                 "X-Forwarded-Proto": "http",
                 "Sec-Fetch-Site": "same-origin"})
    assert resp.status_code == 200, resp.text


def test_csrf_forwarded_host_matches_origin_passes(client):
    """回源 Host 被改写成内网，X-Forwarded-Host 是公网域名。"""
    _cookie_login(client)
    resp = client.post(
        "/api/reports/inspection", json=_WRITE_BODY,
        headers={"Origin": PUBLIC,
                 "Host": "127.0.0.1:5000",
                 "X-Forwarded-Host": "dashboard.example.com",
                 "X-Forwarded-Proto": "http"})
    assert resp.status_code == 200, resp.text


def test_csrf_forwarded_host_chain_and_port_passes(client):
    """多级代理 X-Forwarded-Host 逗号链 + 默认端口写法。"""
    _cookie_login(client)
    resp = client.post(
        "/api/reports/inspection", json=_WRITE_BODY,
        headers={"Origin": PUBLIC,
                 "Host": "internal:8080",
                 "X-Forwarded-Host": "dashboard.example.com:443, internal:8080",
                 "X-Forwarded-Proto": "https, http"})
    assert resp.status_code == 200, resp.text


def test_csrf_sec_fetch_same_origin_passes(client):
    _cookie_login(client)
    resp = client.post(
        "/api/reports/inspection", json=_WRITE_BODY,
        headers={"Origin": PUBLIC, "Host": "internal:8080",
                 "Sec-Fetch-Site": "same-origin"})
    assert resp.status_code == 200, resp.text


def test_csrf_cross_site_still_rejected_with_reason(client):
    _cookie_login(client)
    resp = client.post(
        "/api/reports/inspection", json=_WRITE_BODY,
        headers={"Origin": "https://evil.example.com",
                 "Host": "dashboard.example.com",
                 "X-Forwarded-Host": "dashboard.example.com",
                 "Sec-Fetch-Site": "cross-site"})
    assert resp.status_code == 403, resp.text
    assert "CSRF" in resp.json()["msg"]


def test_csrf_intranet_ip_port_origin_host_without_port_passes(client):
    """内网访问：Origin http://内网IP:端口，Nginx 转发 Host 丢端口。

    深夜 P1-9 默认严格端口后，正常浏览器同源写请求靠
    Sec-Fetch-Site: same-origin 放行（跨端口是 same-site）。
    """
    _cookie_login(client)
    resp = client.post(
        "/api/reports/inspection", json=_WRITE_BODY,
        headers={"Origin": "http://192.168.1.10:8880",
                 "Host": "192.168.1.10",
                 "Sec-Fetch-Site": "same-origin"})
    assert resp.status_code == 200, resp.text


def test_csrf_intranet_origin_host_rewritten_forwarded_passes(client):
    """内网访问且 Host 被改写，X-Forwarded-Host 带内网 IP:端口。"""
    _cookie_login(client)
    resp = client.post(
        "/api/reports/inspection", json=_WRITE_BODY,
        headers={"Origin": "http://10.0.0.5:8080",
                 "Host": "127.0.0.1:5000",
                 "X-Forwarded-Host": "10.0.0.5:8080",
                 "X-Forwarded-Proto": "http"})
    assert resp.status_code == 200, resp.text


def test_csrf_intranet_cross_site_origin_still_rejected(client):
    """内网部署下跨站 Origin（hostname 不同）仍拒绝。"""
    _cookie_login(client)
    resp = client.post(
        "/api/reports/inspection", json=_WRITE_BODY,
        headers={"Origin": "https://evil.example.com",
                 "Host": "192.168.1.10"})
    assert resp.status_code == 403, resp.text
    assert "CSRF" in resp.json()["msg"]


def test_raw_logs_query_behind_cloudflare_not_csrf_blocked(
        client, monkeypatch):
    """原始日志查询在 CF 后面不被 CSRF 误拦（ES 用假客户端）。"""
    from app.api import raw_logs as raw_logs_api

    class _FakeClient:
        def search(self, index, body, **kwargs):
            return {"hits": {"total": {"value": 0}, "hits": []}, "took": 1}

    class _FakeES:
        def __init__(self, config=None):
            self.client = _FakeClient()

        def _build_time_filter(self, window):
            return [{"range": {"@timestamp": {"gte": "now-1h"}}}]

    monkeypatch.setattr(raw_logs_api, "ESService", _FakeES)
    _cookie_login(client)
    resp = client.post(
        "/api/raw-logs/query",
        json={"dsl": "src_ip:1.2.3.4", "time_range": "1h"},
        headers={"Origin": PUBLIC,
                 "Host": "127.0.0.1:5000",
                 "X-Forwarded-Host": "dashboard.example.com",
                 "X-Forwarded-Proto": "http",
                 "Sec-Fetch-Site": "same-origin"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["code"] == 200, resp.text
