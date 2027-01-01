"""2027-01-01 代码级评审 P1 安全组（1-7）回归测试。

1. 代理头信任：对端不在 TRUSTED_PROXY_CIDRS 内不采信转发头、头值校验、
   后端默认绑 127.0.0.1。
2. refresh 查登录 IP 白名单。
3. 三权绕过：矩阵自加权/授予未持有权限、建号/重置审计·安全管理员、
   初始密码未改不得任命管理员角色。
4. inspect 流量接口需 view_raw_logs + index/字段白名单。
5. 脚本守卫闭包化 + AF_UNIX 拦截 + 降级明示。
6. SMTP TLS 默认 context 验证证书。
7. 迁移不再 SELECT 打印 token。
"""
import pathlib
import ssl
import subprocess
import sys

from tests.conftest import login_headers

BACKEND_DIR = pathlib.Path(__file__).resolve().parent.parent


# ── P1-1 代理头信任 ────────────────────────────────────────────────
class _FakeRequest:
    def __init__(self, headers=None, client_host="10.0.0.5"):
        self.headers = headers or {}
        self.client = type("C", (), {"host": client_host})()


def _client_ip(monkeypatch, req, trusted=True, cidrs=None):
    from app.core.config import settings
    from app.services.login_ip_allowlist import get_client_ip

    monkeypatch.setattr(settings, "TRUSTED_PROXY_HEADERS", trusted)
    if cidrs is not None:
        monkeypatch.setattr(settings, "TRUSTED_PROXY_CIDRS", cidrs)
    return get_client_ip(req)


def test_forwarded_headers_ignored_from_untrusted_peer(monkeypatch):
    """内网直连伪造 X-Real-IP 绕白名单：对端不在可信网段就不认。"""
    req = _FakeRequest({"X-Real-IP": "203.0.113.7",
                        "X-Forwarded-For": "203.0.113.7"},
                       client_host="192.168.1.50")
    # 默认 TRUSTED_PROXY_CIDRS 仅回环
    assert _client_ip(monkeypatch, req) == "192.168.1.50"


def test_forwarded_headers_honoured_from_loopback_proxy(monkeypatch):
    req = _FakeRequest({"X-Real-IP": "203.0.113.7"}, client_host="127.0.0.1")
    assert _client_ip(monkeypatch, req) == "203.0.113.7"
    req6 = _FakeRequest({"X-Real-IP": "203.0.113.8"}, client_host="::1")
    assert _client_ip(monkeypatch, req6) == "203.0.113.8"


def test_forwarded_headers_ignored_when_trust_disabled(monkeypatch):
    req = _FakeRequest({"X-Real-IP": "203.0.113.7"}, client_host="127.0.0.1")
    assert _client_ip(monkeypatch, req, trusted=False) == "127.0.0.1"


def test_invalid_forwarded_header_falls_back_to_peer(monkeypatch):
    for bad in ("not-an-ip", "999.1.1.1", "x" * 200, "203.0.113.7:8080"):
        req = _FakeRequest({"X-Real-IP": bad}, client_host="127.0.0.1")
        assert _client_ip(monkeypatch, req) == "127.0.0.1", bad
    # XFF 最右跳非法 = 整链不可信，不向左找合法的
    req = _FakeRequest({"X-Forwarded-For": "203.0.113.7, spoofed"},
                       client_host="127.0.0.1")
    assert _client_ip(monkeypatch, req) == "127.0.0.1"


def test_trusted_proxy_cidrs_configurable_and_empty_trusts_nobody(monkeypatch):
    req = _FakeRequest({"X-Real-IP": "203.0.113.7"}, client_host="172.17.0.2")
    assert _client_ip(monkeypatch, req, cidrs="172.17.0.0/16") == "203.0.113.7"
    assert _client_ip(monkeypatch, req, cidrs="") == "172.17.0.2"
    # 非法条目丢弃（fail-closed），不变成谁都信
    assert _client_ip(monkeypatch, req, cidrs="bogus") == "172.17.0.2"


def test_forwarded_ipv4_mapped_ipv6_normalized(monkeypatch):
    req = _FakeRequest({"X-Real-IP": "::ffff:203.0.113.7"},
                       client_host="127.0.0.1")
    assert _client_ip(monkeypatch, req) == "203.0.113.7"


def test_backend_binds_loopback_by_default():
    start_sh = (BACKEND_DIR / "start.sh").read_text()
    assert "--host 0.0.0.0" not in start_sh
    assert "BACKEND_BIND_HOST" in start_sh
    assert "127.0.0.1" in start_sh
    main_py = (BACKEND_DIR / "app" / "main.py").read_text()
    assert 'host="0.0.0.0"' not in main_py
    from app.core.config import settings
    assert settings.BACKEND_BIND_HOST == "127.0.0.1"
    assert settings.TRUSTED_PROXY_CIDRS == "127.0.0.1/32,::1/128"


# ── P1-2 refresh 查白名单 ──────────────────────────────────────────
def test_refresh_rejected_outside_allowlist_and_logged(client, db_session):
    login = client.post("/api/auth/login",
                        json={"username": "admin", "password": "AdminPass1"})
    assert login.status_code == 200, login.text
    refresh_token = login.json()["data"]["refresh_token"]
    headers = {"Authorization": f"Bearer {login.json()['data']['token']}"}

    # 名单外：当前 IP（127.0.0.1）不在名单内，二次确认保存
    r = client.put("/api/settings/login-ip-allowlist",
                   json={"entries": ["203.0.113.0/24"],
                         "confirm_lockout": True}, headers=headers)
    assert r.status_code == 200, r.text

    r = client.post("/api/auth/refresh",
                    headers={"X-Refresh-Token": refresh_token})
    assert r.status_code == 403, r.text
    assert "白名单" in r.text

    from app.models.operation_log import OperationLog
    rows = db_session.query(OperationLog).filter(
        OperationLog.log_type == "login",
        OperationLog.detail == "ip_not_allowlisted_refresh").all()
    assert rows and rows[-1].username == "admin"

    # 拒绝不消费会话：清空名单后同一 refresh 仍可续期
    r = client.put("/api/settings/login-ip-allowlist",
                   json={"entries": []}, headers=headers)
    assert r.status_code == 200, r.text
    r = client.post("/api/auth/refresh",
                    headers={"X-Refresh-Token": refresh_token})
    assert r.status_code == 200, r.text


# ── P1-3 三权绕过 ──────────────────────────────────────────────────
def _matrix_payload(client, headers):
    data = client.get("/api/settings/permissions", headers=headers).json()["data"]
    return {r["role"]: [p["name"] for p in r["permissions"] if p["granted"]]
            for r in data["roles"]}


def test_sec_admin_cannot_grant_self_system_and_scripts(client, sec_admin_user):
    h = login_headers(client, "sec", "SecPass1!")
    payload = _matrix_payload(client, h)
    payload["sec_admin"] = sorted(
        set(payload["sec_admin"]) | {"manage_system", "manage_scripts"})
    resp = client.put("/api/settings/permissions",
                      json={"roles": payload}, headers=h)
    assert resp.json()["code"] == 400
    assert "自己所在角色" in resp.json()["msg"]
    after = _matrix_payload(client, h)
    assert "manage_scripts" not in after["sec_admin"]


def test_sys_admin_cannot_grant_unheld_audit_to_operator(client, admin_user):
    """傀儡路径：建普通账号 + 把 audit 挪给 operator 必须被挡。"""
    h = login_headers(client, "admin", "AdminPass1")
    payload = _matrix_payload(client, h)
    payload["audit_admin"] = []
    payload["operator"] = sorted(set(payload["operator"]) | {"audit"})
    resp = client.put("/api/settings/permissions",
                      json={"roles": payload}, headers=h)
    assert resp.json()["code"] == 400
    assert "自己没有的权限" in resp.json()["msg"]


def test_sys_admin_can_still_grant_held_permission(client, admin_user):
    h = login_headers(client, "admin", "AdminPass1")
    payload = _matrix_payload(client, h)
    payload["viewer"] = sorted(set(payload["viewer"]) | {"operate"})
    resp = client.put("/api/settings/permissions",
                      json={"roles": payload}, headers=h)
    assert resp.json()["code"] == 200, resp.text


def test_sys_admin_cannot_create_audit_or_sec_admin(
        client, admin_user, sec_admin_user, audit_admin_user):
    # 已有在任者时直建仍被拒；缺位直建首任见
    # test_evening_batch2_authz_script.py（晚评审 P1-3 受控任命）。
    h = login_headers(client, "admin", "AdminPass1")
    for role in ("audit_admin", "sec_admin"):
        resp = client.post("/api/settings/users",
                           json={"username": f"new_{role}",
                                 "password": "GoodPass1!", "role": role},
                           headers=h)
        assert resp.json()["code"] == 403, (role, resp.text)
    # 普通账号与同级系统管理员照常可建
    for username, role in (("new_op", "operator"), ("new_sys", "sys_admin")):
        resp = client.post("/api/settings/users",
                           json={"username": username,
                                 "password": "GoodPass1!", "role": role},
                           headers=h)
        assert resp.json()["code"] == 200, (role, resp.text)


def test_sys_admin_cannot_reset_audit_or_sec_admin_password(
        client, admin_user, sec_admin_user, audit_admin_user, db_session):
    from app.models.user import User

    h = login_headers(client, "admin", "AdminPass1")
    for username in ("audit", "sec"):
        target = db_session.query(User).filter(
            User.username == username).one()
        resp = client.put(f"/api/settings/users/{target.id}",
                          json={"password": "PwnedPass1!"}, headers=h)
        assert resp.json()["code"] == 403, (username, resp.text)
    # 原密码仍可登录（没被改掉）
    assert client.post("/api/auth/login", json={
        "username": "audit", "password": "AuditPass1"}).status_code == 200
    assert client.post("/api/auth/login", json={
        "username": "audit", "password": "PwnedPass1!"}).status_code == 401


def test_sys_admin_can_reset_operator_password(
        client, admin_user, operator_user, db_session):
    from app.models.user import User

    h = login_headers(client, "admin", "AdminPass1")
    target = db_session.query(User).filter(User.username == "operator").one()
    resp = client.put(f"/api/settings/users/{target.id}",
                      json={"password": "NewOperPass1!"}, headers=h)
    assert resp.json()["code"] == 200, resp.text


def test_promotion_blocked_until_initial_password_changed(
        client, admin_user, sec_admin_user, db_session):
    from app.models.user import User

    h = login_headers(client, "admin", "AdminPass1")
    resp = client.post("/api/settings/users",
                       json={"username": "future_audit",
                             "password": "GoodPass1!", "role": "operator"},
                       headers=h)
    assert resp.json()["code"] == 200, resp.text
    target = db_session.query(User).filter(
        User.username == "future_audit").one()
    assert target.must_change_password is True

    hs = login_headers(client, "sec", "SecPass1!")
    resp = client.put(f"/api/settings/users/{target.id}/role",
                      json={"role": "audit_admin"}, headers=hs)
    assert resp.json()["code"] == 400
    assert "初始密码" in resp.json()["msg"]

    # 本人改密后（must_change 清除）任命放行
    target.must_change_password = False
    db_session.commit()
    resp = client.put(f"/api/settings/users/{target.id}/role",
                      json={"role": "audit_admin"}, headers=hs)
    assert resp.json()["code"] == 200, resp.text


# ── P1-4 流量接口权限与白名单 ──────────────────────────────────────
def test_traffic_requires_view_raw_logs(client, viewer_user, audit_admin_user):
    for username, password in (("viewer", "ViewPass1"),
                               ("audit", "AuditPass1")):
        h = login_headers(client, username, password)
        resp = client.post("/api/inspect/traffic", json={}, headers=h)
        assert resp.status_code == 403, (username, resp.text)


def test_traffic_index_and_field_whitelist(client, operator_user):
    h = login_headers(client, "operator", "OperPass1")
    # 指定任意索引被拒
    resp = client.post("/api/inspect/traffic",
                       json={"index": "other-*"}, headers=h)
    assert resp.json()["code"] == 400
    assert "默认索引" in resp.json()["msg"]
    # 分组字段不在白名单被拒
    resp = client.post("/api/inspect/traffic",
                       json={"group_by_field": "cookie"}, headers=h)
    assert resp.json()["code"] == 400
    # 过滤字段不在白名单被拒
    resp = client.post(
        "/api/inspect/traffic",
        json={"filters": [{"field": "authorization",
                           "operator": "equals", "value": "x"}]},
        headers=h)
    assert resp.json()["code"] == 400
    # 未知操作符被拒
    resp = client.post(
        "/api/inspect/traffic",
        json={"filters": [{"field": "src_ip",
                           "operator": "regexp", "value": ".*"}]},
        headers=h)
    assert resp.json()["code"] == 400


# ── P1-5 脚本守卫 ──────────────────────────────────────────────────
def test_network_guard_hides_originals_and_blocks_af_unix():
    from app.api.inspect import _network_guard_preamble

    code = _network_guard_preamble() + (
        "import socket\n"
        "leaked = [k for k in list(globals())"
        " if k.startswith('_sd') or k.startswith('_SD')]\n"
        "print('LEAKED', leaked)\n"
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "try:\n"
        "    s.connect('/tmp/whatever.sock'); print('UNIX-REACHED')\n"
        "except PermissionError:\n"
        "    print('UNIX-BLOCKED')\n"
        "s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "try:\n"
        "    s2.connect(('127.0.0.1', 9)); print('PRIVATE-REACHED')\n"
        "except PermissionError:\n"
        "    print('PRIVATE-BLOCKED')\n"
    )
    out = subprocess.run([sys.executable, "-c", code],
                         capture_output=True, text=True, timeout=15)
    assert "LEAKED []" in out.stdout, out.stdout + out.stderr
    assert "UNIX-BLOCKED" in out.stdout
    assert "PRIVATE-BLOCKED" in out.stdout
    assert "REACHED" not in out.stdout


def test_degraded_script_run_is_explicit_in_result_and_audit(db_session):
    from app.api.inspect import _isolation_plan, _record_script_run, _run_script

    result = _run_script("print('hello')", lang="python")
    assert result["exit_code"] == 0, result
    assert "isolation_degraded" in result
    assert "isolation_warning" in result
    if _isolation_plan()["mode"] == "degraded":
        # conftest 显式 STRICT=false（已确认风险）：降级执行且结果明示
        assert result["isolation"] == "degraded"
        assert result["isolation_degraded"] is True
        assert result["isolation_warning"]
        assert "[隔离告警]" in result["stderr"]

    _record_script_run(db_session, result, script_name="probe",
                       code="print('hello')", run_by="tester")
    from app.models.script_run import ScriptRunLog
    row = db_session.query(ScriptRunLog).order_by(
        ScriptRunLog.id.desc()).first()
    assert row is not None
    assert "[isolation] mode=" in (row.stderr_tail or "")


# ── P1-6 SMTP TLS 验证 ─────────────────────────────────────────────
def test_smtp_tls_uses_verifying_default_context(monkeypatch, db_session):
    import app.services.scheduled_report as sr

    captured = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout=None, context=None):
            captured["ssl_context"] = context

        def starttls(self, context=None):
            captured["starttls_context"] = context

        def login(self, user, password):
            captured["login"] = user

        def send_message(self, msg):
            captured["sent"] = True

        def quit(self):
            pass

    monkeypatch.setattr(sr.smtplib, "SMTP_SSL", FakeSMTP)
    monkeypatch.setattr(sr.smtplib, "SMTP", FakeSMTP)
    cfg = {"smtp_host": "smtp.example.com", "smtp_port": 465,
           "smtp_user": "u@example.com", "smtp_from": "",
           "smtp_use_ssl": True, "email_recipients": ["a@example.com"]}
    data = {"report_date": "2027-01-01", "title": "t", "sections": []}
    try:
        sr._send_email(db_session, cfg, data)
    except Exception:
        # 报告渲染细节不在本用例范围；只要走到建连并捕获 context 即可
        pass
    ctx = captured.get("ssl_context")
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True

    captured.clear()
    cfg["smtp_use_ssl"] = False
    cfg["smtp_port"] = 587
    try:
        sr._send_email(db_session, cfg, data)
    except Exception:
        pass
    ctx = captured.get("starttls_context")
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True


# ── P1-7 迁移不打印 token ──────────────────────────────────────────
def test_ingest_token_migration_never_selects_token():
    sql = (BACKEND_DIR / "migrations"
           / "20260922_ingest_endpoint_token.sql").read_text()
    assert "rotated_token" not in sql
    assert "SELECT id, name, token" not in sql
    # 只允许计数式 SELECT，不回 token 列本身
    for line in sql.splitlines():
        stripped = line.strip().upper()
        if stripped.startswith("SELECT") and "COUNT" not in stripped \
                and "INFORMATION_SCHEMA" not in sql.split(line)[0][-200:]:
            assert "TOKEN" not in stripped or "ALREADY PRESENT" in stripped, line
