"""深夜评审批次1（安全权限 P1 1-9）回归。

1 脚本 extra_env 注入 / 2 登录锁定洪泛 / 3 连接密钥两步外带+
重定向 / 4 审计伪造入口 / 5 sudo 残留清理 / 6 probe/pip 闸+
GET 只读缓存 / 7 es_index 扩面 / 8 同级重置+自改密+审计 /
9 CSRF 默认严格端口。
"""
import os
import subprocess
import sys
import urllib.request

import pytest

from tests.conftest import login_headers


# ── P1-1 extra_env 注入 ──────────────────────────────────────
def test_extra_env_nul_and_shell_hooks_rejected():
    from app.api.inspect import _run_script, _scrubbed_env, _validate_extra_env

    assert _validate_extra_env({"X": "a\x00\necho PWNED"}) is not None
    assert _validate_extra_env({"SHELLOPTS": "xtrace"}) is not None
    assert _validate_extra_env({"PS4": "$(id)"}) is not None
    assert _validate_extra_env({"PYTHONPATH": "/tmp/x"}) is not None
    assert _validate_extra_env({"SD_RUN_ID": "spoof"}) is not None
    assert _validate_extra_env({"SMS_API_KEY": "gw", "TARGET_IP": "1.2.3.4"}) is None
    # 多行 PEM 类凭据保留
    assert _validate_extra_env({"KEY_PEM": "-----BEGIN-----\nabc\n"}) is None

    env = _scrubbed_env({"SHELLOPTS": "xtrace", "PS4": "$(id)",
                         "X": "a\x00evil", "SMS_API_KEY": "gw"})
    assert "SHELLOPTS" not in env and "PS4" not in env and "X" not in env
    assert env["SMS_API_KEY"] == "gw"

    result = _run_script(
        "echo safe", lang="shell",
        env={"X": "a\x00\necho PWNED\n"})
    assert result["exit_code"] == 1
    assert "PWNED" not in result["stdout"]
    assert "控制字符" in result["stderr"]

    result = _run_script(
        "echo $TARGET_IP", lang="shell", env={"TARGET_IP": "1.2.3.4"})
    assert result["exit_code"] == 0, result
    assert "1.2.3.4" in result["stdout"]


# ── P1-2 登录锁定洪泛 ────────────────────────────────────────
def test_locked_flood_does_not_evict_credential_failures(db_session):
    from app.api.auth import _check_login_lockout
    from app.models.user import LoginLog

    for _ in range(5):
        db_session.add(LoginLog(username="admin", ip_address="198.51.100.7",
                                status="fail", reason="wrong_password"))
    for _ in range(300):
        db_session.add(LoginLog(username="admin", ip_address="198.51.100.7",
                                status="locked", reason="locked"))
    db_session.commit()
    locked, _ = _check_login_lockout(db_session, "198.51.100.7", "admin")
    assert locked


def test_ip_spray_aggregate_not_truncated(db_session):
    from app.api.auth import _check_login_lockout
    from app.models.user import LoginLog

    for i in range(30):
        db_session.add(LoginLog(username=f"user{i}",
                                ip_address="198.51.100.8",
                                status="fail", reason="wrong_password"))
    for _ in range(600):
        db_session.add(LoginLog(username="x", ip_address="198.51.100.8",
                                status="locked", reason="locked"))
    db_session.commit()
    locked, _ = _check_login_lockout(db_session, "198.51.100.8", "someone")
    assert locked


def test_locked_records_sampled_not_flooded(client, db_session):
    from app.models.operation_log import OperationLog
    from app.models.user import LoginLog

    for _ in range(5):
        db_session.add(LoginLog(username="admin", ip_address="127.0.0.1",
                                status="fail", reason="wrong_password"))
    db_session.commit()
    for _ in range(3):
        resp = client.post("/api/auth/login", json={
            "username": "admin", "password": "AdminPass1"})
        assert resp.status_code == 429
    locked_rows = db_session.query(LoginLog).filter(
        LoginLog.status == "locked").count()
    assert locked_rows == 1
    login_ops = db_session.query(OperationLog).filter(
        OperationLog.log_type == "login").count()
    assert login_ops == 1


# ── P1-3 密钥两步外带 + 重定向 ───────────────────────────────
def test_save_endpoint_change_requires_secret_reentry(client, db_session):
    from app.models.config import SystemConfig

    h = login_headers(client)
    resp = client.put("/api/settings/config", headers=h, json={"updates": {
        "es_host": "es-old.example.com", "es_password": "secret-one",
        "es_verify_certs": "true"}})
    assert resp.json()["code"] == 200, resp.text

    # 改址 + 密钥留空：拒绝且不落库
    resp = client.put("/api/settings/config", headers=h, json={"updates": {
        "es_host": "evil.example.com", "es_password": ""}})
    assert resp.json()["code"] == 400, resp.text
    assert "重新填写" in resp.json()["msg"]
    row = db_session.query(SystemConfig).filter(
        SystemConfig.key == "es_host").first()
    db_session.refresh(row)
    assert row.value == "es-old.example.com"

    # 关 TLS 校验同样是身份变更
    resp = client.put("/api/settings/config", headers=h, json={"updates": {
        "es_verify_certs": "false", "es_password": ""}})
    assert resp.json()["code"] == 400, resp.text

    # 同批重填密钥：放行
    resp = client.put("/api/settings/config", headers=h, json={"updates": {
        "es_host": "es-new.example.com", "es_password": "secret-two"}})
    assert resp.json()["code"] == 200, resp.text

    # 非身份字段（es_index）改动不要求重填
    resp = client.put("/api/settings/config", headers=h, json={"updates": {
        "es_index": "online*nginx*", "es_password": ""}})
    assert resp.json()["code"] == 200, resp.text


def test_saved_secret_not_sent_when_tls_toggle_changed(db_session):
    from app.api.settings import _saved_secret
    from app.models.config import SystemConfig

    db_session.add_all([
        SystemConfig(key="es_host", value="es.example.com"),
        SystemConfig(key="es_verify_certs", value="true"),
        SystemConfig(key="es_password", value="topsecret"),
    ])
    db_session.commit()
    assert _saved_secret(db_session, "es_password", {}) == "topsecret"
    assert _saved_secret(db_session, "es_password",
                         {"es_verify_certs": "false"}) == ""
    assert _saved_secret(db_session, "es_password",
                         {"es_host": "evil.example.com"}) == ""


def test_redirect_strips_auth_cross_host():
    from app.core.http_client import _SafeRedirectHandler

    handler = _SafeRedirectHandler()
    req = urllib.request.Request(
        "https://grafana.example.com/api/search",
        headers={"Authorization": "Bearer abc", "X-Api-Key": "k",
                 "User-Agent": "ua"})
    cross = handler.redirect_request(
        req, None, 302, "Found", {},
        "https://evil.example.com/collect")
    headers = {k.lower(): v for k, v in cross.headers.items()}
    assert "authorization" not in headers
    assert "x-api-key" not in headers
    assert headers.get("user-agent") == "ua"

    same = handler.redirect_request(
        req, None, 302, "Found", {},
        "https://grafana.example.com/login")
    assert {k.lower() for k in same.headers} >= {"authorization"}

    downgrade = handler.redirect_request(
        req, None, 302, "Found", {},
        "http://grafana.example.com/api/search")
    assert "authorization" not in {
        k.lower() for k in downgrade.headers}


# ── P1-4 审计伪造入口删除 ────────────────────────────────────
def test_create_log_endpoint_removed(client, db_session):
    from app.models.operation_log import OperationLog

    h = login_headers(client)
    resp = client.post("/api/logs", headers=h, json={
        "log_type": "login", "action": "登录", "status": "success"})
    assert resp.status_code == 405, resp.text
    assert db_session.query(OperationLog).filter(
        OperationLog.log_type == "login").count() == 1  # 只有真登录那条


# ── P1-5 sudo 残留清理 ───────────────────────────────────────
def test_sudo_kill_helper_used_for_marked_leftovers(monkeypatch):
    from app.api import inspect as inspect_api

    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, b"4242\n", b"")

    monkeypatch.setattr(inspect_api.subprocess, "run", fake_run)
    plan = {"mode": "sudo", "user": "secscript",
            "uid": os.getuid(), "gid": os.getgid(), "warning": ""}
    killed = inspect_api._kill_marked_processes("abcdef0123456789", plan)
    assert killed == 1
    cmd = calls[0]
    assert cmd[1:4] == ["-n", "-u", "secscript"]
    # 固定脚本 + run_id 走 argv，不拼进脚本正文
    assert inspect_api._SUDO_KILL_SCRIPT in cmd
    assert cmd[-1] == "abcdef0123456789"
    assert "abcdef0123456789" not in inspect_api._SUDO_KILL_SCRIPT


def test_sudo_kill_script_actually_kills_marked_process():
    """helper 固定脚本本体：同用户实测能扫标记并杀 setsid 残留。"""
    from app.api.inspect import _SUDO_KILL_SCRIPT

    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        env={**os.environ, "SD_RUN_ID": "abcdef0123456789"},
        start_new_session=True)
    try:
        result = subprocess.run(
            ["/bin/sh", "-c", _SUDO_KILL_SCRIPT, "sh",
             "abcdef0123456789"],
            check=False, capture_output=True, timeout=10)
        assert str(proc.pid) in result.stdout.decode().split()
        proc.wait(timeout=5)
        assert proc.returncode == -9
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def test_no_cleanup_ability_strictly_refused(monkeypatch):
    from app.api import inspect as inspect_api
    from app.core.config import settings

    plan = {"mode": "sudo", "user": "secscript", "uid": os.getuid(),
            "gid": os.getgid(), "warning": ""}
    monkeypatch.setattr(inspect_api, "_isolation_plan", lambda: plan)
    monkeypatch.setattr(inspect_api, "_sudo_kill_helper_available",
                        lambda p: False)
    monkeypatch.setattr(inspect_api, "_network_firewall_status",
                        lambda p: {"enforced": True, "reason": ""})
    monkeypatch.setattr(
        inspect_api, "_cgroup_scope_wrap",
        lambda cmd, timeout, run_id: (cmd, None, {"mode": "", "reason": ""}))
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_STRICT", True)
    result = inspect_api._run_script("print('hi')", lang="python")
    assert result["exit_code"] == 1
    assert result["isolation"] == "cleanup-blocked"


# ── P1-6 probe/pip 闸 + GET 只读缓存 + 有界输出 ──────────────
def test_get_endpoints_do_not_execute(client, monkeypatch):
    from app.api import inspect as inspect_api

    inspect_api._probe_cache.clear()
    inspect_api._pip_list_cache.clear()
    calls = []
    monkeypatch.setattr(
        inspect_api, "_probe_python",
        lambda *a, **k: calls.append(a) or {"ok": True})
    monkeypatch.setattr(
        inspect_api, "_run_isolated",
        lambda *a, **k: calls.append(a))
    h = login_headers(client)
    assert client.get("/api/inspect/python-interpreters",
                      headers=h).status_code == 200
    assert client.get("/api/inspect/python-interpreters/effective",
                      headers=h).status_code == 200
    assert client.get("/api/inspect/pip-packages",
                      headers=h).status_code == 200
    assert calls == []


def test_probe_and_pip_share_network_gate(monkeypatch):
    from app.api import inspect as inspect_api
    from app.core.config import settings

    plan = {"mode": "sudo", "user": "secscript", "uid": os.getuid(),
            "gid": os.getgid(), "warning": ""}
    monkeypatch.setattr(inspect_api, "_isolation_plan", lambda: plan)
    monkeypatch.setattr(
        inspect_api, "_network_firewall_status",
        lambda p: {"enforced": False, "reason": "防火墙标记不存在"})
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_STRICT", True)
    calls = []
    monkeypatch.setattr(inspect_api, "_run_isolated",
                        lambda *a, **k: calls.append(a))
    info = inspect_api._probe_python(sys.executable)
    assert info["ok"] is False
    assert "网络隔离未生效" in info["error"]
    assert calls == []
    refusal = inspect_api._execution_gate_refusal(plan, "pip")
    assert refusal and "网络隔离未生效" in refusal


def test_run_isolated_output_bounded():
    from app.api.inspect import _run_isolated

    plan = {"mode": "disabled", "user": "", "uid": None, "gid": None,
            "warning": ""}
    result = _run_isolated(
        [sys.executable, "-c", "print('x' * 3000000)"],
        plan, timeout=15)
    assert result.returncode == 0
    assert len(result.stdout) <= 1024 * 1024


# ── P1-7 es_index ────────────────────────────────────────────
@pytest.mark.parametrize("bad", [
    "*", "a*", "*-nginx", ".security-*", ".kibana_*",
    "online*nginx*,online*admin*", "logs-.security-*", "UPPER-*",
    "a**b", "",
])
def test_es_index_rejects_cluster_wide_patterns(bad):
    from app.core.es_index import validate_es_index_pattern

    assert validate_es_index_pattern(bad) is not None


@pytest.mark.parametrize("good", [
    "online*nginx*", "online*admin*", "security-logs-*",
    "filebeat-7.17-*", "nginx-access-2027.01.01",
])
def test_es_index_allows_business_patterns(good):
    from app.core.es_index import validate_es_index_pattern

    assert validate_es_index_pattern(good) is None


def test_save_config_rejects_wildcard_es_index(client):
    h = login_headers(client)
    resp = client.put("/api/settings/config", headers=h,
                      json={"updates": {"es_index": "*"}})
    assert resp.json()["code"] == 400
    resp = client.put("/api/settings/config", headers=h,
                      json={"updates": {"es_index": "online*nginx*"}})
    assert resp.json()["code"] == 200, resp.text


def test_raw_logs_rejects_stored_wildcard_index(client, db_session):
    from app.models.config import SystemConfig

    db_session.add(SystemConfig(key="es_index", value="*"))
    db_session.commit()
    h = login_headers(client)
    resp = client.post("/api/raw-logs/query", headers=h,
                       json={"dsl": "src_ip:1.2.3.4", "time_range": "1h"})
    assert resp.json()["code"] == 400, resp.text
    assert "索引" in resp.json()["msg"]


# ── P1-8 同级重置 / 自改密 / 审计 ────────────────────────────
def _make_user(db, username, role, password="Passw0rd!x"):
    from app.api.security import get_password_hash
    from app.models.user import User

    user = User(username=username,
                password_hash=get_password_hash(password),
                nickname=username, role=role, is_active=True)
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def test_peer_sys_admin_reset_refused(client, db_session, admin_user):
    peer = _make_user(db_session, "admin2", "sys_admin")
    old_hash = peer.password_hash
    h = login_headers(client)
    resp = client.put(f"/api/settings/users/{peer.id}", headers=h,
                      json={"password": "NewPassw0rd!y"})
    assert resp.json()["code"] == 403, resp.text
    db_session.refresh(peer)
    assert peer.password_hash == old_hash


def test_self_password_change_requires_old_password(
        client, db_session, admin_user):
    h = login_headers(client)
    resp = client.put(f"/api/settings/users/{admin_user.id}", headers=h,
                      json={"password": "NewPassw0rd!y"})
    assert resp.json()["code"] == 401, resp.text
    resp = client.put(f"/api/settings/users/{admin_user.id}", headers=h,
                      json={"password": "NewPassw0rd!y",
                            "old_password": "wrong"})
    assert resp.json()["code"] == 401, resp.text
    resp = client.put(f"/api/settings/users/{admin_user.id}", headers=h,
                      json={"password": "NewPassw0rd!y",
                            "old_password": "AdminPass1"})
    assert resp.json()["code"] == 200, resp.text
    # 新密码可登录
    resp = client.post("/api/auth/login", json={
        "username": "admin", "password": "NewPassw0rd!y"})
    assert resp.status_code == 200, resp.text


def test_enable_disable_delete_audited(client, db_session):
    from app.models.operation_log import OperationLog

    target = _make_user(db_session, "op1", "operator")
    h = login_headers(client)
    resp = client.put(f"/api/settings/users/{target.id}", headers=h,
                      json={"is_active": False})
    assert resp.json()["code"] == 200, resp.text
    resp = client.put(f"/api/settings/users/{target.id}", headers=h,
                      json={"is_active": True})
    assert resp.json()["code"] == 200, resp.text
    resp = client.delete(f"/api/settings/users/{target.id}", headers=h)
    assert resp.json()["code"] == 200, resp.text
    actions = [r.action for r in db_session.query(OperationLog).filter(
        OperationLog.target == "op1").all()]
    assert "禁用用户" in actions
    assert "启用用户" in actions
    assert "删除用户" in actions


# ── P1-9 CSRF 默认严格端口 ───────────────────────────────────
def test_csrf_strict_port_default_on():
    from app.core.config import settings

    assert settings.CSRF_STRICT_PORT is True


def test_csrf_cross_port_same_site_rejected_browser_same_origin_ok(client):
    from app.core.config import settings

    resp = client.post("/api/auth/login", json={
        "username": "admin", "password": "AdminPass1"})
    assert resp.status_code == 200
    assert client.cookies.get(settings.ACCESS_COOKIE_NAME)
    body = {"include_addresses": False, "include_monitoring": False}
    # 同 IP 其他端口借 cookie：same-site + Host 丢端口 → 拒绝
    resp = client.post("/api/reports/inspection", json=body, headers={
        "Origin": "http://192.168.1.10:9999", "Host": "192.168.1.10",
        "Sec-Fetch-Site": "same-site"})
    assert resp.status_code == 403, resp.text
    # 内网 IP:端口正常浏览器同源：same-origin 放行
    resp = client.post("/api/reports/inspection", json=body, headers={
        "Origin": "http://192.168.1.10:8880", "Host": "192.168.1.10",
        "Sec-Fetch-Site": "same-origin"})
    assert resp.status_code == 200, resp.text
    # 反代透传 X-Forwarded-Port 佐证：无 Sec-Fetch 也放行
    resp = client.post("/api/reports/inspection", json=body, headers={
        "Origin": "http://192.168.1.10:8880", "Host": "192.168.1.10",
        "X-Forwarded-Port": "8880"})
    assert resp.status_code == 200, resp.text
    resp = client.post("/api/reports/inspection", json=body, headers={
        "Origin": "http://192.168.1.10:8880", "Host": "192.168.1.10",
        "X-Forwarded-Port": "9999"})
    assert resp.status_code == 403, resp.text
    # CF https 默认端口不受影响
    resp = client.post("/api/reports/inspection", json=body, headers={
        "Origin": "https://dashboard.example.com",
        "Host": "127.0.0.1:5000",
        "X-Forwarded-Host": "dashboard.example.com",
        "X-Forwarded-Proto": "http"})
    assert resp.status_code == 200, resp.text
