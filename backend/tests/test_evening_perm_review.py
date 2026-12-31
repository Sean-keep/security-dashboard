"""2026-12-31 晚评审权限项：P1-1~P1-4 + P2 原始日志白名单/转义/logic、错误脱敏。"""
import pytest

from tests.conftest import login_headers


# ── 默认矩阵与存量补入 ──────────────────────────────────────────────
def test_business_perm_defaults():
    from app.core.permissions import ROLE_PERMISSIONS

    biz = {"view_business", "view_raw_logs", "export_alerts"}
    for role in ("sys_admin", "sec_admin", "operator"):
        assert biz <= ROLE_PERMISSIONS[role], role
    assert ROLE_PERMISSIONS["viewer"] == frozenset({"view_business"})
    assert not (biz & ROLE_PERMISSIONS["audit_admin"])


def test_legacy_matrix_gets_business_defaults(db_session):
    """存量矩阵（已有 hardening-v1、无 bizperm 标记）补业务权限，旧勾选不动。"""
    from app.core.permissions import (ensure_role_permissions,
                                      load_role_permissions,
                                      save_role_permissions)
    from app.models.role_permission import RolePermission

    legacy = {
        "sys_admin": "manage_accounts,manage_system,operate,execute_scripts,manage_scripts,block_ip",
        "sec_admin": "manage_authz,operate,execute_scripts",
        "audit_admin": "audit",
        "operator": "operate,manage_system",  # 管理员旧调整
        "viewer": "",
    }
    for role, perms in legacy.items():
        db_session.add(RolePermission(
            role=role, permissions=perms, updated_by="admin|hardening-v1"))
    db_session.commit()

    loaded = load_role_permissions(db_session)
    assert loaded["viewer"] == frozenset({"view_business"})
    assert {"view_business", "view_raw_logs", "export_alerts"} <= loaded["operator"]
    assert "manage_system" in loaded["operator"]  # 旧勾选保留
    assert not ({"view_business", "view_raw_logs", "export_alerts"}
                & loaded["audit_admin"])

    # ensure 落库打标记；管理员收回全部业务权限后不被补回。
    ensure_role_permissions(db_session)
    matrix = {r: set(ps) for r, ps in load_role_permissions(db_session).items()}
    for perms in matrix.values():
        perms -= {"view_business", "view_raw_logs", "export_alerts"}
    save_role_permissions(db_session, matrix, updated_by="admin")
    reloaded = load_role_permissions(db_session)
    assert not any({"view_business", "view_raw_logs", "export_alerts"} & ps
                   for ps in reloaded.values())


# ── P1-2 审计管理员不看业务；viewer 可看业务 ────────────────────────
@pytest.mark.parametrize("path", [
    "/api/alerts", "/api/alerts/stats", "/api/assets",
    "/api/assets/posture", "/api/whitelist",
])
def test_audit_admin_cannot_read_business(client, audit_admin_user, path):
    h = login_headers(client, "audit", "AuditPass1")
    assert client.get(path, headers=h).status_code == 403, path


def test_viewer_can_read_business_but_not_export_or_raw_logs(
        client, viewer_user):
    h = login_headers(client, "viewer", "ViewPass1")
    assert client.get("/api/alerts", headers=h).status_code == 200
    assert client.get("/api/assets", headers=h).status_code == 200
    assert client.get("/api/alerts/export", headers=h).status_code == 403
    assert client.get("/api/raw-logs/fields", headers=h).status_code == 403
    resp = client.post("/api/raw-logs/query", json={"dsl": "*:*"}, headers=h)
    assert resp.status_code == 403


def test_audit_admin_cannot_export_or_raw_logs(client, audit_admin_user):
    h = login_headers(client, "audit", "AuditPass1")
    assert client.get("/api/alerts/export", headers=h).status_code == 403
    resp = client.post("/api/raw-logs/query", json={"dsl": "*:*"}, headers=h)
    assert resp.status_code == 403


# ── P1-4 CSV 公式注入转义 ───────────────────────────────────────────
def test_csv_safe_escapes_formula_prefixes():
    from app.api.alerts import _csv_safe

    for v in ("=cmd", "+cmd", "-cmd", "@cmd", "\t=cmd", "\r=cmd"):
        assert _csv_safe(v) == "'" + v
    assert _csv_safe("正常标题") == "正常标题"
    assert _csv_safe(-3) == -3
    assert _csv_safe("") == ""


def test_export_escapes_attacker_controlled_cells(client, admin_user,
                                                  db_session):
    from app.models.alert import Alert

    db_session.add(Alert(title='=HYPERLINK("http://evil")', content="@SUM(1)",
                         severity="high", status="pending"))
    db_session.commit()
    text = client.get("/api/alerts/export",
                      headers=login_headers(client)).content.decode("utf-8")
    assert "'=HYPERLINK" in text
    assert "'@SUM(1)" in text


# ── P2 原始日志 conditions 白名单 / 转义 / logic ────────────────────
def test_condition_field_and_operator_whitelist():
    from app.api.raw_logs import QueryCondition, _build_condition_clause

    with pytest.raises(ValueError):
        _build_condition_clause(QueryCondition(
            field="cookie", operator="equals", value="x"))
    with pytest.raises(ValueError):
        _build_condition_clause(QueryCondition(
            field="src_ip", operator="regexp", value=".*"))


def test_condition_values_are_escaped():
    from app.api.raw_logs import QueryCondition, _build_condition_clause

    clause = _build_condition_clause(QueryCondition(
        field="request_url", operator="contains", value="a*b?c\\d"))
    assert clause == {"wildcard": {"request_url": "*a\\*b\\?c\\\\d*"}}
    clause = _build_condition_clause(QueryCondition(
        field="_all", operator="contains", value="a AND b:c"))
    assert clause["query_string"]["query"] == "*a AND b\\:c*"


def test_dsl_validation():
    from app.api.raw_logs import _validate_dsl

    assert _validate_dsl("*:*") == "*:*"
    assert _validate_dsl("src_ip:1.2.3.4") == "src_ip:1.2.3.4"
    for bad in ("*evil", "src_ip:*", "src_ip:/1\\.2\\..*/", "x" * 1001):
        with pytest.raises(ValueError):
            _validate_dsl(bad)


class _FakeES:
    body = None
    source = {"src_ip": "1.2.3.4", "cookie": "secret", "token": "abc"}

    def __init__(self, config=None):
        self.client = self

    def _build_time_filter(self, window):
        return [{"range": {"@timestamp": {"gte": "now-1h"}}}]

    def search(self, index=None, body=None, **kwargs):
        _FakeES.body = body
        return {"took": 1, "hits": {"total": {"value": 1},
                                    "hits": [{"_source": dict(self.source)}]}}


def test_raw_log_source_whitelist_and_audit(client, admin_user, db_session,
                                            monkeypatch):
    import app.api.raw_logs as rl
    from app.models.operation_log import OperationLog

    monkeypatch.setattr(rl, "ESService", _FakeES)
    resp = client.post("/api/raw-logs/query", json={"dsl": "*:*"},
                       headers=login_headers(client))
    body = resp.json()
    assert body["code"] == 200, body
    assert body["data"]["records"] == [{"src_ip": "1.2.3.4"}]
    assert "cookie" not in _FakeES.body["_source"]
    actions = [r.action for r in db_session.query(OperationLog).all()]
    assert "查询原始日志" in actions


def test_raw_log_bad_logic_rejected(client, admin_user, monkeypatch):
    import app.api.raw_logs as rl

    monkeypatch.setattr(rl, "ESService", _FakeES)
    resp = client.post(
        "/api/raw-logs/query",
        json={"logic": "XOR", "conditions": [
            {"field": "src_ip", "operator": "equals", "value": "1.2.3.4"}]},
        headers=login_headers(client))
    assert resp.json()["code"] == 400
    assert "logic" in resp.json()["msg"]


def test_raw_log_es_error_not_leaked(client, admin_user, monkeypatch):
    import app.api.raw_logs as rl

    class _Broken(_FakeES):
        def search(self, index=None, body=None, **kwargs):
            raise RuntimeError('root_cause reason="index [secret-idx] missing"')

    monkeypatch.setattr(rl, "ESService", _Broken)
    resp = client.post("/api/raw-logs/query", json={"dsl": "*:*"},
                       headers=login_headers(client))
    body = resp.json()
    assert body["code"] == 500
    assert "secret-idx" not in body["msg"] and "root_cause" not in body["msg"]


# ── P1-3 ip_chart 资产隔离 ──────────────────────────────────────────
def test_isolate_ip_chart_keeps_all_ip_domains():
    from app.api.assets import _isolate_ip_chart

    chart = {
        "ip": "1.2.3.4", "total_docs": 30, "error": "", "reason": "",
        "time_dist": [{"hour": 1, "count": 30}],
        "path_top": [{"path": "/other", "count": 9}],
        "domain_dist": [
            {"domain": "example.com", "count": 10,
             "success_paths": [{"path": "/login", "count": 2}],
             "trend": [{"hour": 1, "count": 10}]},
            {"domain": "www.example.com:443", "count": 5,
             "success_paths": [{"path": "/login", "count": 1}],
             "trend": [{"hour": 2, "count": 5}]},
            {"domain": "other.com", "count": 15,
             "success_paths": [{"path": "/admin", "count": 9}],
             "trend": [{"hour": 3, "count": 15}]},
            {"domain": "notexample.com", "count": 3,
             "success_paths": [], "trend": []},
        ],
    }
    out = _isolate_ip_chart(chart, "example.com")
    # 攻击图按 IP 反查全部域名，不只留本资产一个
    assert [r["domain"] for r in out["domain_dist"]] == [
        "example.com", "www.example.com:443", "other.com",
        "notexample.com"]
    assert out["total_docs"] == 33
    assert out["path_top"] == [{"path": "/admin", "count": 9},
                               {"path": "/login", "count": 3}]
    assert out["time_dist"] == [{"hour": 1, "count": 10},
                                {"hour": 2, "count": 5},
                                {"hour": 3, "count": 15}]


def test_isolate_ip_chart_sanitizes_es_error():
    from app.api.assets import _isolate_ip_chart

    chart = {"domain_dist": [], "total_docs": 0,
             "error": "原始日志 ES 查询失败：connection refused 10.0.0.9:9200",
             "reason": "原始日志 ES 查询失败：connection refused 10.0.0.9:9200"}
    out = _isolate_ip_chart(chart, "example.com")
    assert "10.0.0.9" not in out["error"] and "10.0.0.9" not in out["reason"]
