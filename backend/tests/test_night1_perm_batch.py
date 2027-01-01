"""2027-01-01 夜评批次1（权限面 P1-1~7）回归。"""
import json

import pytest

from tests.conftest import login_headers


def _cfg(db, key, value, group="general"):
    from app.models.config import SystemConfig
    row = SystemConfig(key=key, value=value, group_name=group)
    db.add(row)
    db.commit()
    return row


# ── P1-1 连接测试密钥不外带到覆盖地址 ─────────────────────────────
def test_saved_secret_only_for_saved_endpoint(db_session):
    from app.api.settings import _saved_secret
    _cfg(db_session, "es_host", "es.internal", "es")
    _cfg(db_session, "es_user", "elastic", "es")
    _cfg(db_session, "es_password", "saved-es-secret", "es")
    _cfg(db_session, "grafana_url", "http://grafana.internal:3000", "grafana")
    _cfg(db_session, "grafana_api_key", "saved-grafana-key", "grafana")
    _cfg(db_session, "mysql_host", "db.internal", "mysql")
    _cfg(db_session, "mysql_user", "root", "mysql")
    _cfg(db_session, "mysql_password", "saved-mysql-secret", "mysql")

    # 端点未改（表单回传已保存值、密钥留空）：可用已保存密钥
    assert _saved_secret(db_session, "es_password",
                         {"es_host": "es.internal", "es_password": ""}) \
        == "saved-es-secret"
    # 覆盖地址/账号：已保存密钥不发出
    assert _saved_secret(db_session, "es_password",
                         {"es_host": "evil.example", "es_password": ""}) == ""
    assert _saved_secret(db_session, "es_password",
                         {"es_user": "attacker", "es_password": ""}) == ""
    assert _saved_secret(db_session, "grafana_api_key",
                         {"grafana_url": "http://evil.example",
                          "grafana_api_key": ""}) == ""
    assert _saved_secret(db_session, "mysql_password",
                         {"mysql_host": "evil.example",
                          "mysql_password": ""}) == ""
    # 表单自己填的新密钥照常使用
    assert _saved_secret(db_session, "es_password",
                         {"es_host": "evil.example",
                          "es_password": "typed-by-operator"}) \
        == "typed-by-operator"


# ── P1-2 通用配置白名单 + 校验 + 审计 ─────────────────────────────
def test_generic_config_whitelist_and_validation(client, db_session):
    h = login_headers(client)
    _cfg(db_session, "cf_rule_name", "deny", "auto_block")
    _cfg(db_session, "report_template", "{}", "report")
    _cfg(db_session, "retention_operation_logs_days", "90", "retention")

    for updates in (
        {"cf_rule_name": "deny_gaf"},                      # 专用面板键
        {"report_template": '{"config": {"script_ids": [1]}}'},
        {"scheduled_report_config": "{}"},
        {"retention_operation_logs_days": "1"},           # 审计保留下限
        {"login_max_attempts": "999"},
        {"es_port": "not-a-port"},
        {"es_scheme": "gopher"},
        {"grafana_url": "http://user:pass@evil.example"},
        {"totally_unknown_key": "x"},
    ):
        resp = client.put("/api/settings/config", headers=h,
                          json={"updates": updates})
        assert resp.json()["code"] == 400, (updates, resp.text)

    # 合法变更落库 + 非密钥变更记审计（旧→新）
    resp = client.put("/api/settings/config", headers=h,
                      json={"updates": {"ui_theme": "dark",
                                        "retention_operation_logs_days": "60"}})
    assert resp.json()["code"] == 200, resp.text
    from app.models.operation_log import OperationLog
    rows = db_session.query(OperationLog).filter(
        OperationLog.action == "变更系统配置").all()
    assert rows and "ui_theme" in rows[-1].detail
    assert "retention_operation_logs_days" in rows[-1].detail

    # 通用列表不露专用配置行
    groups = client.get("/api/settings/config", headers=h).json()["data"]
    keys = [r["key"] for rows_ in groups.values() for r in rows_]
    assert "cf_rule_name" not in keys
    assert "report_template" not in keys


# ── P1-3 业务读接口权限 ───────────────────────────────────────────
def test_business_read_permissions(client, audit_admin_user,
                                   operator_user, viewer_user):
    h_audit = login_headers(client, "audit", "AuditPass1")
    h_op = login_headers(client, "operator", "OperPass1")
    h_view = login_headers(client, "viewer", "ViewPass1")

    for path in ("/api/reports", "/api/rules", "/api/execution-logs",
                 "/api/remote/endpoints", "/api/remote/senders",
                 "/api/scheduler/status", "/api/scheduler/health",
                 "/api/settings/es-default",
                 "/api/inspect/grafana-metrics",
                 "/api/inspect/custom-metrics",
                 "/api/inspect/server-aliases"):
        assert client.get(path, headers=h_audit).status_code == 403, path

    # viewer：业务只读保留（报告），推送 payload/规则/调度不看
    assert client.get("/api/reports", headers=h_view).status_code == 200
    for path in ("/api/remote/endpoints", "/api/remote/senders",
                 "/api/rules", "/api/execution-logs",
                 "/api/scheduler/status", "/api/settings/es-default"):
        assert client.get(path, headers=h_view).status_code == 403, path

    # operator 日常路径不受影响
    assert client.get("/api/rules", headers=h_op).status_code == 200
    assert client.get("/api/remote/senders", headers=h_op).status_code == 200
    assert client.get("/api/settings/es-default",
                      headers=h_op).status_code == 200


# ── P1-4 告警列表剔 raw、详情按权、落库白名单 ─────────────────────
def test_alert_list_and_detail_raw_gating(client, db_session, viewer_user):
    from app.models.alert import Alert
    alert = Alert(
        title="t", content="c", src_ip="1.2.3.4", severity="high",
        raw_log=json.dumps({"server_name": "www.example.com",
                            "cookie": "should-not-leak"}),
        raw_logs=json.dumps([{"src_ip": "1.2.3.4",
                              "cookie": "should-not-leak"}]),
    )
    db_session.add(alert)
    db_session.commit()

    h = login_headers(client)
    item = client.get("/api/alerts", headers=h).json()["data"]["list"][0]
    assert item["raw_log"] == "" and not item["raw_logs"]
    assert item["domain"] == "www.example.com"
    assert "should-not-leak" not in json.dumps(item)

    # viewer 无 view_raw_logs：详情也不给原文，域名派生字段在
    h_view = login_headers(client, "viewer", "ViewPass1")
    detail = client.get(f"/api/alerts/{alert.id}",
                        headers=h_view).json()["data"]
    assert detail["raw_log"] == "" and not detail["raw_logs"]
    assert detail["domain"] == "www.example.com"

    # 管理员持 view_raw_logs：详情给原文
    detail = client.get(f"/api/alerts/{alert.id}", headers=h).json()["data"]
    assert "www.example.com" in detail["raw_log"]


def test_raw_doc_whitelist_drops_sensitive_fields():
    from app.services.rule_runner import _whitelist_raw_doc
    out = _whitelist_raw_doc({
        "src_ip": "1.2.3.4", "server_name": "www.example.com",
        "request_url": "/login", "request_status": 200,
        "cookie": "secret", "authorization": "Bearer x",
        "host": {"name": "node1", "ip": "10.0.0.1"},
    })
    assert out["server_name"] == "www.example.com"
    assert "cookie" not in out and "authorization" not in out
    assert out["host"] == {"name": "node1"}


# ── P1-5 DSL 字段白名单 ───────────────────────────────────────────
def test_dsl_field_whitelist():
    from app.api.raw_logs import _validate_dsl
    for ok in ("*:*", "src_ip:1.2.3.4", "src_ip:*1.2*",
               "NOT src_ip:1.2.3.4 AND (request_status:403 OR "
               "request_status:404)",
               "_exists_:server_name", "server_name.keyword:example.com",
               'request_url:"/a b:c"', "request_status:>=400",
               "hello", "src_ip:(1.1.1.1 OR 2.2.2.2)"):
        assert _validate_dsl(ok) == ok
    for bad in ("cookie:abc*", "*:abc", "src_ip:(cookie:x)",
                "_exists_:cookie", "http.cookie:x", "src_ip:*",
                "*evil", "src_ip:/1.*/"):
        with pytest.raises(ValueError):
            _validate_dsl(bad)


def test_dsl_query_fields_restricted_and_audited(client, db_session,
                                                 monkeypatch):
    from app.api import raw_logs as raw_logs_api
    seen = {}

    class _FakeClient:
        def search(self, index, body, **kwargs):
            seen["body"] = body
            return {"hits": {"total": {"value": 0}, "hits": []}, "took": 1}

    class _FakeES:
        def __init__(self, config=None):
            self.client = _FakeClient()

        def _build_time_filter(self, window):
            return [{"range": {"@timestamp": {"gte": "now-1h"}}}]

    monkeypatch.setattr(raw_logs_api, "ESService", _FakeES)
    h = login_headers(client)
    resp = client.post("/api/raw-logs/query", headers=h,
                       json={"dsl": "src_ip:1.2.3.4", "time_range": "1h"})
    assert resp.json()["code"] == 200, resp.text
    qs = seen["body"]["query"]["bool"]["must"][0]["query_string"]
    assert "cookie" not in qs["fields"]
    assert "src_ip" in qs["fields"]

    resp = client.post("/api/raw-logs/query", headers=h,
                       json={"dsl": "cookie:abc*", "time_range": "1h"})
    assert resp.json()["code"] == 400

    from app.models.operation_log import OperationLog
    rows = db_session.query(OperationLog).filter(
        OperationLog.action == "查询原始日志").all()
    assert rows and "dsl_fields=src_ip" in rows[-1].detail
    assert "1.2.3.4" not in rows[-1].detail  # 只记字段与哈希，不记值


# ── P1-6 登录锁定双维度 ───────────────────────────────────────────
def test_low_priv_success_does_not_reset_admin_lockout(client, viewer_user):
    for _ in range(4):
        client.post("/api/auth/login",
                    json={"username": "admin", "password": "bad"})
    # 低权账号自己成功登录，不能清掉管理员的失败计数
    ok = client.post("/api/auth/login",
                     json={"username": "viewer", "password": "ViewPass1"})
    assert ok.status_code == 200
    client.post("/api/auth/login",
                json={"username": "admin", "password": "bad"})
    resp = client.post("/api/auth/login",
                       json={"username": "admin", "password": "AdminPass1"})
    assert resp.status_code == 429


def test_account_and_ip_lockout_dimensions(db_session):
    from app.api.auth import _check_login_lockout
    from app.models.user import LoginLog

    # 账号维度：不同 IP 累计 20 次（4×阈值）失败锁定
    for i in range(20):
        db_session.add(LoginLog(username="admin",
                                ip_address=f"203.0.113.{i}",
                                status="fail", reason="wrong_password"))
    db_session.commit()
    locked, _ = _check_login_lockout(db_session, "198.51.100.9", "admin")
    assert locked
    # 本人成功登录清零账号维度
    db_session.add(LoginLog(username="admin", ip_address="198.51.100.9",
                            status="success", reason=""))
    db_session.commit()
    locked, _ = _check_login_lockout(db_session, "198.51.100.9", "admin")
    assert not locked

    # IP 维度：同一 IP 喷洒多账号 30 次（6×阈值）锁定
    for i in range(30):
        db_session.add(LoginLog(username=f"user{i}",
                                ip_address="192.0.2.55",
                                status="fail", reason="user_not_found"))
    db_session.commit()
    locked, _ = _check_login_lockout(db_session, "192.0.2.55", "someone")
    assert locked


# ── P1-7 CSRF 端口/转发头收紧 ─────────────────────────────────────
def _cookie_login(client):
    resp = client.post("/api/auth/login",
                       json={"username": "admin", "password": "AdminPass1"})
    assert resp.status_code == 200, resp.text


_WRITE = {"include_addresses": False, "include_monitoring": False}


def test_csrf_same_ip_other_port_rejected(client):
    _cookie_login(client)
    # 同 IP 其他端口应用借 cookie：Origin 端口与 Host 端口不一致
    resp = client.post("/api/reports/inspection", json=_WRITE, headers={
        "Origin": "http://192.168.1.10:9999", "Host": "192.168.1.10:8880"})
    assert resp.status_code == 403, resp.text
    # 本站端口一致：放行
    resp = client.post("/api/reports/inspection", json=_WRITE, headers={
        "Origin": "http://192.168.1.10:8880", "Host": "192.168.1.10:8880"})
    assert resp.status_code == 200, resp.text
    # 反代丢端口 + 无 Sec-Fetch 佐证：深夜 P1-9 默认严格拒绝；
    # 正常浏览器同源请求带 Sec-Fetch-Site: same-origin 放行
    resp = client.post("/api/reports/inspection", json=_WRITE, headers={
        "Origin": "http://192.168.1.10:8880", "Host": "192.168.1.10"})
    assert resp.status_code == 403, resp.text
    resp = client.post("/api/reports/inspection", json=_WRITE, headers={
        "Origin": "http://192.168.1.10:8880", "Host": "192.168.1.10",
        "Sec-Fetch-Site": "same-origin"})
    assert resp.status_code == 200, resp.text


def test_csrf_strict_port_opt_in(client, monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "CSRF_STRICT_PORT", True)
    _cookie_login(client)
    resp = client.post("/api/reports/inspection", json=_WRITE, headers={
        "Origin": "http://192.168.1.10:8880", "Host": "192.168.1.10"})
    assert resp.status_code == 403, resp.text


def test_csrf_forged_forwarded_host_on_public_host_rejected(client):
    _cookie_login(client)
    # 本站公网 Host 直达时，伪造 X-Forwarded-Host 不能洗白跨站 Origin
    resp = client.post("/api/reports/inspection", json=_WRITE, headers={
        "Origin": "https://evil.example.com",
        "Host": "dashboard.example.com",
        "X-Forwarded-Host": "evil.example.com"})
    assert resp.status_code == 403, resp.text
    # 反代改写 Host 为内网时转发头仍采信（CF 拓扑兼容）
    resp = client.post("/api/reports/inspection", json=_WRITE, headers={
        "Origin": "https://dashboard.example.com",
        "Host": "127.0.0.1:5000",
        "X-Forwarded-Host": "dashboard.example.com"})
    assert resp.status_code == 200, resp.text
