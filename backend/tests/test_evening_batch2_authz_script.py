"""2027-01-01 晚评审 P1-3/P1-4 回归：三权任命死锁 + 脚本降级。

P1-3：首装只有 sys_admin 时 sec/audit 缺位可受控直建首任
（强制改密 + 审计，仅缺位时）；最后一个在任 sec/audit/sys
不能被禁用/删除/改走，sys 无法先制造缺位再直建傀儡。
P1-4：隔离降级默认拒绝（STRICT=true 与存量未设置同口径），
页面风险确认开关（二次确认 + 审计）或 .env 显式 false 才放行；
网络守卫 audit hook 兜底，AST 禁内省属性。
"""
import subprocess
import sys

import pytest

from tests.conftest import login_headers


def _create(client, h, username, role, password="GoodPass1!", **kw):
    return client.post("/api/settings/users", headers=h, json={
        "username": username, "password": password, "role": role, **kw})


# ── P1-3 缺位受控任命 ─────────────────────────────────────────────

def test_bootstrap_sec_and_audit_when_vacant(client, admin_user,
                                             db_session):
    from app.models.operation_log import OperationLog
    from app.models.user import User

    h = login_headers(client)
    for username, role in (("first_sec", "sec_admin"),
                           ("first_audit", "audit_admin")):
        resp = _create(client, h, username, role, is_active=False)
        assert resp.json()["code"] == 200, resp.text
        assert "缺位任命" in resp.json()["msg"]
        user = db_session.query(User).filter(
            User.username == username).one()
        assert user.role == role
        # 强制启用（不许建禁用占位账号让缺位判定一直开着）+ 强制改密
        assert user.is_active is True
        assert user.must_change_password is True
        audit = db_session.query(OperationLog).filter(
            OperationLog.target == username,
            OperationLog.action.like("缺位任命%")).one()
        assert audit.username == "admin" and audit.status == "success"

    # 有人在任后直建立即关闭
    for role in ("sec_admin", "audit_admin"):
        resp = _create(client, h, f"second_{role}", role)
        assert resp.json()["code"] == 403, resp.text
        assert "已有在任者" in resp.json()["msg"]


def test_bootstrap_sec_must_change_password_before_use(
        client, admin_user, db_session):
    h = login_headers(client)
    assert _create(client, h, "first_sec", "sec_admin").json()["code"] == 200

    hs = login_headers(client, "first_sec", "GoodPass1!")
    # 未改初始密码：除改密外接口一律 403（创建者知道初始密码，
    # 也借不到这把钥匙干活）
    blocked = client.get("/api/settings/users", headers=hs)
    assert blocked.status_code == 403
    assert "must_change_password" in blocked.text

    changed = client.post("/api/auth/change-password", headers=hs, json={
        "old_password": "GoodPass1!", "new_password": "MyOwnPass2!"})
    assert changed.status_code == 200, changed.text
    assert client.get("/api/settings/users", headers=hs).status_code == 200


def test_vacancy_ignores_disabled_holder(client, admin_user, db_session):
    """唯一 sec 已禁用（旧部署遗留）= 缺位，可直建接班人恢复授权。"""
    from app.api.security import get_password_hash
    from app.models.user import User

    db_session.add(User(username="old_sec",
                        password_hash=get_password_hash("OldPass1!"),
                        role="sec_admin", is_active=False))
    db_session.commit()
    h = login_headers(client)
    resp = _create(client, h, "new_sec", "sec_admin")
    assert resp.json()["code"] == 200, resp.text


# ── P1-3 护最后一个在任者 ─────────────────────────────────────────

@pytest.mark.parametrize("role,username,password", [
    ("sec_admin", "sec", "SecPass1!"),
    ("audit_admin", "audit", "AuditPass1"),
])
def test_last_sec_audit_cannot_be_disabled_or_deleted(
        client, admin_user, sec_admin_user, audit_admin_user, db_session,
        role, username, password):
    from app.models.user import User

    target = db_session.query(User).filter(
        User.username == username).one()
    h = login_headers(client)
    resp = client.put(f"/api/settings/users/{target.id}", headers=h,
                      json={"is_active": False})
    assert resp.json()["code"] == 400, resp.text
    assert "最后一个在任" in resp.json()["msg"]
    resp = client.delete(f"/api/settings/users/{target.id}", headers=h)
    assert resp.json()["code"] == 400, resp.text
    assert "最后一个在任" in resp.json()["msg"]
    db_session.expire_all()
    assert target.is_active is True and target.role == role
    # 缺位没有被制造出来：直建仍被拒
    assert _create(client, h, "puppet", role).json()["code"] == 403


def test_last_holder_can_be_removed_after_successor(
        client, admin_user, sec_admin_user, db_session):
    from app.api.security import get_password_hash
    from app.models.user import User

    db_session.add(User(username="sec2",
                        password_hash=get_password_hash("Sec2Pass1!"),
                        role="sec_admin", is_active=True))
    db_session.commit()
    h = login_headers(client)
    resp = client.put(f"/api/settings/users/{sec_admin_user.id}",
                      headers=h, json={"is_active": False})
    assert resp.json()["code"] == 200, resp.text
    # 禁用后只剩 sec2 在任，sec2 成为受护的最后一个
    sec2 = db_session.query(User).filter(User.username == "sec2").one()
    resp = client.delete(f"/api/settings/users/{sec2.id}", headers=h)
    assert resp.json()["code"] == 400


def test_last_sec_cannot_be_demoted_by_other_sec(
        client, admin_user, sec_admin_user, audit_admin_user, db_session):
    """改角色改走最后一个在任 audit 同样被护（与禁用/删除同口径）。"""
    hs = login_headers(client, "sec", "SecPass1!")
    resp = client.put(
        f"/api/settings/users/{audit_admin_user.id}/role",
        headers=hs, json={"role": "operator"})
    assert resp.json()["code"] == 400, resp.text
    assert "最后一个在任" in resp.json()["msg"]
    db_session.expire_all()
    assert audit_admin_user.role == "audit_admin"


# ── P1-4 降级默认拒绝 + 页面风险确认 ──────────────────────────────

@pytest.fixture()
def _degraded(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "SCRIPT_RUN_USER",
                        "secscript-no-such-user")
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_ENABLED", True)
    return settings


@pytest.mark.parametrize("strict", [True, None])
def test_degraded_refused_by_default(_degraded, monkeypatch,
                                     db_session, strict):
    from app.api.inspect import _run_script

    monkeypatch.setattr(_degraded, "SCRIPT_ISOLATION_STRICT", strict)
    result = _run_script("print('hi')", lang="python", db=db_session)
    assert result["exit_code"] == 1
    assert result["isolation"] == "degraded-blocked"
    assert "默认拒绝" in result["stderr"]
    assert "降级执行风险确认" in result["stderr"]


def test_page_risk_acceptance_allows_degraded(_degraded, monkeypatch,
                                              db_session):
    from app.api.inspect import _run_script
    from app.models.config import SystemConfig
    from app.services.script_execution import DEGRADED_RISK_CONFIG_KEY

    monkeypatch.setattr(_degraded, "SCRIPT_ISOLATION_STRICT", None)
    db_session.add(SystemConfig(key=DEGRADED_RISK_CONFIG_KEY,
                                value="true", group_name="security"))
    db_session.commit()
    result = _run_script("print('hi')", lang="python", db=db_session)
    assert result["exit_code"] == 0, result
    assert "hi" in result["stdout"]
    assert result["isolation"] == "degraded"
    assert result["isolation_degraded"] is True
    assert "页面确认降级风险" in result["stderr"]


def test_page_switch_off_overrides_env_false(_degraded, monkeypatch,
                                             db_session):
    """页面关掉风险确认后，即使 .env=false 也恢复默认拒绝。"""
    from app.api.inspect import _run_script
    from app.models.config import SystemConfig
    from app.services.script_execution import DEGRADED_RISK_CONFIG_KEY

    monkeypatch.setattr(_degraded, "SCRIPT_ISOLATION_STRICT", False)
    db_session.add(SystemConfig(key=DEGRADED_RISK_CONFIG_KEY,
                                value="false", group_name="security"))
    db_session.commit()
    result = _run_script("print('hi')", lang="python", db=db_session)
    assert result["exit_code"] == 1
    assert result["isolation"] == "degraded-blocked"


def test_risk_switch_endpoint_confirm_and_audit(client, admin_user,
                                                db_session):
    from app.models.operation_log import OperationLog
    from app.services.script_execution import DEGRADED_RISK_CONFIG_KEY

    h = login_headers(client)
    # 未二次确认不许开启
    resp = client.put("/api/settings/script-execution", headers=h,
                      json={"degraded_risk_accepted": True})
    assert resp.json()["code"] == 400
    assert "二次确认" in resp.json()["msg"]

    resp = client.put("/api/settings/script-execution", headers=h, json={
        "degraded_risk_accepted": True, "confirm_risk": True})
    assert resp.json()["code"] == 200, resp.text
    iso = resp.json()["data"]["isolation"]
    assert iso["degraded_risk_accepted"] is True
    assert iso["degraded_risk_source"] == "page"
    # 只拨风险开关不顺带写总开关页面值
    assert resp.json()["data"]["source"] == "env"

    audit = db_session.query(OperationLog).filter(
        OperationLog.target == DEGRADED_RISK_CONFIG_KEY).one()
    assert audit.action == "确认脚本隔离降级风险"
    assert audit.username == "admin"

    # 通用配置保存不许绕过二次确认/审计
    resp = client.put("/api/settings/config", headers=h, json={
        "updates": {DEGRADED_RISK_CONFIG_KEY: "false"}})
    assert resp.json()["code"] == 400
    keys = [row["key"] for rows in
            client.get("/api/settings/config", headers=h).json()["data"].values()
            for row in rows]
    assert DEGRADED_RISK_CONFIG_KEY not in keys

    # 关闭随时可关（无需确认），恢复默认拒绝
    resp = client.put("/api/settings/script-execution", headers=h,
                      json={"degraded_risk_accepted": False})
    assert resp.json()["code"] == 200
    assert resp.json()["data"]["isolation"]["degraded_risk_accepted"] is False


def test_network_firewall_missing_refused_by_default(monkeypatch,
                                                     db_session):
    """隔离降权可用但 uid 防火墙未生效：同样默认拒绝（存量未设置）。"""
    from app.api import inspect as insp
    from app.core.config import settings

    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_STRICT", None)
    monkeypatch.setattr(insp, "_isolation_plan", lambda: {
        "mode": "same-user", "user": "secscript", "uid": 1, "gid": 1,
        "warning": ""})
    monkeypatch.setattr(insp, "_network_firewall_status",
                        lambda plan: {"enforced": False,
                                      "reason": "防火墙标记不存在"})
    result = insp._run_script("echo hi", lang="shell", db=db_session)
    assert result["exit_code"] == 1
    assert result["isolation"] == "network-blocked"
    assert "默认拒绝" in result["stderr"]


# ── P1-4 闭包守卫收紧 ─────────────────────────────────────────────

def test_ast_screen_bans_introspection_escape():
    from app.api.inspect import _check_script_safety

    for code in (
        "x = f.__closure__",
        "x = f.__globals__",
        "x = ().__class__.__subclasses__()",
        "import operator\nx = operator.attrgetter('__closure__')",
        "x = 'cell_contents'",
    ):
        assert _check_script_safety(code) is not None, code
    # 日常 dunder 不误伤
    assert _check_script_safety(
        "import sys\nif __name__ == '__main__':\n    print(sys.version)"
    ) is None


def test_audit_hook_blocks_private_even_bypassing_wrapper():
    """绕过包装函数、直接用 C 层 socket 类型连接私网，audit hook
    仍拒绝 —— 摸回原始函数也过不了这道闸。"""
    from app.api.inspect import _network_guard_preamble

    code = _network_guard_preamble() + (
        "import _socket\n"
        "s = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)\n"
        "try:\n"
        "    s.connect(('127.0.0.1', 9)); print('PRIVATE-REACHED')\n"
        "except PermissionError:\n"
        "    print('PRIVATE-BLOCKED')\n"
        "u = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)\n"
        "try:\n"
        "    u.connect('/tmp/whatever.sock'); print('UNIX-REACHED')\n"
        "except PermissionError:\n"
        "    print('UNIX-BLOCKED')\n"
    )
    out = subprocess.run([sys.executable, "-c", code],
                         capture_output=True, text=True, timeout=15)
    assert "PRIVATE-BLOCKED" in out.stdout, out.stdout + out.stderr
    assert "UNIX-BLOCKED" in out.stdout
    assert "REACHED" not in out.stdout
