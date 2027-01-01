"""2026-12-19 安全加固 A 模块：强制改密 / 脚本权限拆分 / pip 白名单 /
TLS 默认校验 / 密钥加密与 token 哈希 / 审计。"""
import ssl

import pytest
from sqlalchemy import text

from tests.conftest import login_headers


# ── 强制改密 ────────────────────────────────────────────────────────
def test_must_change_password_gates_everything_but_me_and_change(client, db_session, admin_user):
    admin_user.must_change_password = True
    db_session.commit()

    resp = client.post("/api/auth/login", json={"username": "admin", "password": "AdminPass1"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["data"]["user"]["must_change_password"] is True
    h = {"Authorization": f"Bearer {body['data']['token']}"}

    me = client.get("/api/auth/me", headers=h)
    assert me.status_code == 200
    assert me.json()["data"]["must_change_password"] is True

    blocked = client.get("/api/settings/config", headers=h)
    assert blocked.status_code == 403
    assert "must_change_password" in blocked.text

    changed = client.post(
        "/api/auth/change-password",
        json={"old_password": "AdminPass1", "new_password": "NewAdminPass2"},
        headers=h,
    )
    assert changed.status_code == 200

    db_session.expire_all()
    assert admin_user.must_change_password is False
    assert client.get("/api/auth/me", headers=h).json()["data"]["must_change_password"] is False
    assert client.get("/api/settings/config", headers=h).status_code == 200


def test_admin_created_user_must_change_password(client, db_session):
    h = login_headers(client)
    resp = client.post(
        "/api/settings/users",
        json={"username": "newbie", "password": "TempPass1!", "role": "operator"},
        headers=h,
    )
    assert resp.json()["code"] == 200
    from app.models.user import User

    user = db_session.query(User).filter(User.username == "newbie").first()
    assert user.must_change_password is True


def test_normal_login_reports_must_change_false(client):
    resp = client.post("/api/auth/login", json={"username": "admin", "password": "AdminPass1"})
    assert resp.json()["data"]["user"]["must_change_password"] is False


# ── 新权限点与存量矩阵补入 ──────────────────────────────────────────
def test_new_permission_defaults():
    from app.core.permissions import ROLE_PERMISSIONS

    assert {"execute_scripts", "manage_scripts", "block_ip"} <= ROLE_PERMISSIONS["sys_admin"]
    assert "execute_scripts" in ROLE_PERMISSIONS["sec_admin"]
    assert "manage_scripts" not in ROLE_PERMISSIONS["sec_admin"]
    assert "block_ip" not in ROLE_PERMISSIONS["sec_admin"]
    for role in ("operator", "viewer", "audit_admin"):
        assert not ({"execute_scripts", "manage_scripts", "block_ip"} & ROLE_PERMISSIONS[role])


def test_legacy_matrix_gets_new_defaults_without_losing_customization(db_session):
    from app.core.permissions import ensure_role_permissions, load_role_permissions
    from app.models.role_permission import RolePermission

    # 上线前矩阵：管理员把 manage_system 勾给了 operator，sys_admin 反而没有。
    legacy = {
        "sys_admin": "manage_accounts,operate",
        "sec_admin": "manage_authz,operate",
        "audit_admin": "audit",
        "operator": "operate,manage_system",
        "viewer": "",
    }
    for role, perms in legacy.items():
        db_session.add(RolePermission(role=role, permissions=perms, updated_by="admin"))
    db_session.commit()

    # ensure 之前，load 就应内存补入新权限默认值，旧勾选原样。
    loaded = load_role_permissions(db_session)
    assert {"execute_scripts", "manage_scripts", "block_ip"} <= loaded["sys_admin"]
    assert "manage_system" not in loaded["sys_admin"]  # 旧调整不被覆盖
    assert "execute_scripts" in loaded["sec_admin"]
    assert "manage_system" in loaded["operator"]
    assert "execute_scripts" not in loaded["operator"]

    # ensure 落库并打标记；之后管理员收回全部新权限不会被补回来。
    ensure_role_permissions(db_session)
    from app.core.permissions import save_role_permissions

    matrix = {r: set(ps) for r, ps in load_role_permissions(db_session).items()}
    for perms in matrix.values():
        perms -= {"execute_scripts", "manage_scripts", "block_ip"}
    save_role_permissions(db_session, matrix, updated_by="admin")
    reloaded = load_role_permissions(db_session)
    assert not any(
        {"execute_scripts", "manage_scripts", "block_ip"} & ps for ps in reloaded.values()
    )
    assert "manage_system" in reloaded["operator"]


def _make_script(client, h, name="probe"):
    resp = client.post(
        "/api/inspect/scripts",
        json={"name": name, "script_type": "python", "content": "print('ok')"},
        headers=h,
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["data"]["id"]


def test_script_permission_split(client, sec_admin_user, operator_user, db_session):
    admin_h = login_headers(client)
    script_id = _make_script(client, admin_h)

    sec_h = login_headers(client, "sec", "SecPass1!")
    # sec_admin 可执行已有脚本…
    run = client.post("/api/inspect/scripts/execute", json={"script_ids": [script_id]}, headers=sec_h)
    assert run.status_code == 200
    assert run.json()["data"]["results"][0]["exit_code"] == 0
    # …但不能 adhoc、不能管脚本、不能封禁、不能 pip。
    assert client.post("/api/inspect/execute", json={"type": "python", "script": "print(1)"}, headers=sec_h).status_code == 403
    assert client.post("/api/inspect/scripts", json={"name": "x", "script_type": "python", "content": "print(1)"}, headers=sec_h).status_code == 403
    assert client.post("/api/inspect/block", json={"script_id": script_id, "targets": [{"ip": "1.2.3.4"}]}, headers=sec_h).status_code == 403
    assert client.post("/api/inspect/pip-install", json={"package": "requests==2.32.0"}, headers=sec_h).status_code == 403

    op_h = login_headers(client, "operator", "OperPass1")
    # operator 默认三者皆无：执行/封禁都被拒（旧 operate 不再够）。
    assert client.post("/api/inspect/scripts/execute", json={"script_ids": [script_id]}, headers=op_h).status_code == 403
    assert client.post("/api/inspect/block", json={"script_id": script_id, "targets": [{"ip": "1.2.3.4"}]}, headers=op_h).status_code == 403

    # sys_admin 封禁可用，且留下审计。
    block = client.post(
        "/api/inspect/block",
        json={"script_id": script_id, "targets": [{"ip": "1.2.3.4"}]},
        headers=admin_h,
    )
    assert block.status_code == 200
    from app.models.operation_log import OperationLog

    actions = {
        (r.username, r.action, r.target)
        for r in db_session.query(OperationLog).all()
    }
    assert ("sec", "执行巡检脚本", "probe") in actions
    assert ("admin", "封堵IP", "1.2.3.4") in actions  # 统一封堵台账审计


# ── pip 白名单 + 固定版本 ───────────────────────────────────────────
@pytest.mark.parametrize("pkg", [
    "requests",                       # 未固定版本
    "requests>=2.0",                  # 版本范围
    "https://evil.example/x.whl",     # URL
    "/tmp/x.whl",                     # 本地路径
    "--index-url=http://evil.example",  # 选项注入
    "requests[security]==2.32.0",     # extras
    "requests==2.32.0; rm -rf /",     # 命令拼接
])
def test_pip_install_rejects_unpinned_and_injection(client, pkg, monkeypatch):
    import app.api.inspect as inspect_api

    monkeypatch.setattr(inspect_api.settings, "PIP_ALLOWED_PACKAGES", "requests")
    h = login_headers(client)
    resp = client.post("/api/inspect/pip-install", json={"package": pkg}, headers=h)
    assert resp.json()["code"] == 400, pkg


def test_pip_install_empty_allowlist_refuses_with_clear_message(client, monkeypatch):
    import app.api.inspect as inspect_api

    monkeypatch.setattr(inspect_api.settings, "PIP_ALLOWED_PACKAGES", "")
    h = login_headers(client)
    resp = client.post("/api/inspect/pip-install", json={"package": "requests==2.32.0"}, headers=h)
    assert resp.json()["code"] == 400
    assert "PIP_ALLOWED_PACKAGES" in resp.json()["msg"]


def test_pip_install_allowlisted_pinned_package(client, monkeypatch, db_session):
    import app.api.inspect as inspect_api

    monkeypatch.setattr(inspect_api.settings, "PIP_ALLOWED_PACKAGES", "requests==2.32.0,httpx")
    calls = {}

    import io
    import subprocess as _sp

    class _FakeProc:
        pid = 424244
        stdout = io.BytesIO(b"")
        stderr = io.BytesIO(b"")
        stdin = io.BytesIO()

        def wait(self, timeout=None):
            return 0

        def kill(self):
            pass

    def _fake_popen(cmd, **kwargs):
        calls["cmd"] = cmd
        return _FakeProc()

    monkeypatch.setattr(inspect_api.subprocess, "Popen", _fake_popen)
    monkeypatch.setattr(
        inspect_api.subprocess, "run",
        lambda cmd, **k: _sp.CompletedProcess(cmd, 0, b"", b""))
    h = login_headers(client)

    # 白名单钉了版本时，别的版本不放行。
    bad = client.post("/api/inspect/pip-install", json={"package": "requests==2.31.0"}, headers=h)
    assert bad.json()["code"] == 400

    ok = client.post("/api/inspect/pip-install", json={"package": "requests==2.32.0"}, headers=h)
    assert ok.json()["code"] == 200, ok.json()
    assert "requests==2.32.0" in calls["cmd"]

    from app.models.operation_log import OperationLog

    rows = db_session.query(OperationLog).filter(OperationLog.action == "pip安装").all()
    assert any(r.status == "success" and r.target == "requests==2.32.0" for r in rows)
    assert any(r.status == "failure" for r in rows)


# ── TLS 默认校验 ────────────────────────────────────────────────────
def test_tls_defaults_are_secure():
    from app.core.config import Settings, config_bool

    assert Settings.model_fields["ES_VERIFY_CERTS"].default is True
    assert Settings.model_fields["GRAFANA_VERIFY_CERTS"].default is True
    assert Settings.model_fields["ENABLE_SCRIPT_EXECUTION"].default is False
    assert config_bool(None) is True
    assert config_bool("") is True
    assert config_bool("junk") is True
    assert config_bool("false") is False
    assert config_bool("0") is False


def test_es_and_grafana_verify_by_default(db_session):
    from app.api.inspect import _get_es_config, _grafana_ssl_context
    from app.models.config import SystemConfig

    # 无任何 SystemConfig 行 → 默认校验。
    assert _get_es_config(db_session).verify_certs is True
    ctx = _grafana_ssl_context(db_session)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True

    # 显式 false 才关。
    db_session.add(SystemConfig(key="es_verify_certs", value="false"))
    db_session.add(SystemConfig(key="grafana_verify_certs", value="false"))
    db_session.commit()
    assert _get_es_config(db_session).verify_certs is False
    ctx = _grafana_ssl_context(db_session)
    assert ctx.verify_mode == ssl.CERT_NONE
    assert ctx.check_hostname is False


# ── secrets 工具 ────────────────────────────────────────────────────
def test_encrypt_decrypt_roundtrip_and_legacy_plaintext():
    from app.core.secrets import decrypt_secret, encrypt_secret

    stored = encrypt_secret("SuperSecret!")
    assert stored.startswith("enc:v1:")
    assert "SuperSecret" not in stored
    assert decrypt_secret(stored) == "SuperSecret!"
    assert encrypt_secret(stored) == stored  # 幂等，不二次加密
    assert decrypt_secret("legacy-plaintext") == "legacy-plaintext"
    assert encrypt_secret("") == "" and decrypt_secret("") == ""


def test_decrypt_with_wrong_key_raises(monkeypatch):
    from app.core import config as config_module
    from app.core.secrets import decrypt_secret, encrypt_secret

    stored = encrypt_secret("SuperSecret!")
    monkeypatch.setattr(config_module.settings, "SECRET_ENCRYPTION_KEY", "another-key-entirely")
    with pytest.raises(ValueError):
        decrypt_secret(stored)


def test_hash_and_verify_token_including_legacy():
    from app.core.secrets import hash_token, verify_token

    stored = hash_token("tok-123")
    assert stored.startswith("sha256:") and len(stored) == 71
    assert verify_token("tok-123", stored)
    assert not verify_token("tok-124", stored)
    assert verify_token("tok-123", "tok-123")  # 旧明文存量
    assert not verify_token("", stored)
    assert not verify_token("tok-123", "")
    assert hash_token(stored) == stored


# ── SystemConfig 落库加密 / metrics 哈希 ────────────────────────────
def test_system_config_secret_encrypted_at_rest(db_session):
    from app.models.config import SystemConfig

    row = SystemConfig(key="es_password", value="SuperSecretES!")
    db_session.add(row)
    db_session.commit()
    db_session.expire_all()
    assert row.stored_value.startswith("enc:v1:")
    assert "SuperSecretES" not in row.stored_value
    assert row.value == "SuperSecretES!"  # 透明解密

    plain = SystemConfig(key="es_host", value="es.internal")
    db_session.add(plain)
    db_session.commit()
    assert plain.stored_value == "es.internal"


def test_legacy_plaintext_config_reads_and_encrypts_on_next_save(client, db_session):
    from app.models.config import SystemConfig

    db_session.add(SystemConfig(key="es_password", value="placeholder", group_name="es"))
    db_session.commit()
    # 绕过模型层写旧明文，模拟存量库。
    db_session.execute(
        text("UPDATE system_config SET value='LegacyPlain!' WHERE key='es_password'")
    )
    db_session.commit()
    db_session.expire_all()
    row = db_session.query(SystemConfig).filter(SystemConfig.key == "es_password").first()
    assert row.value == "LegacyPlain!"  # 兼容读取

    h = login_headers(client)
    resp = client.put("/api/settings/config", json={"updates": {"es_password": ""}}, headers=h)
    assert resp.json()["code"] == 200
    db_session.expire_all()
    assert row.stored_value.startswith("enc:v1:")  # 留空保存也顺手加密
    assert row.value == "LegacyPlain!"


def test_metrics_token_stored_as_hash(client, db_session):
    from app.core.secrets import verify_token
    from app.models.config import SystemConfig

    db_session.add(SystemConfig(key="metrics_token", value="", group_name="security"))
    db_session.commit()
    h = login_headers(client)
    resp = client.put(
        "/api/settings/config",
        json={"updates": {"metrics_token": "metrics-secret-1"}},
        headers=h,
    )
    assert resp.json()["code"] == 200
    db_session.expire_all()
    row = db_session.query(SystemConfig).filter(SystemConfig.key == "metrics_token").first()
    assert row.stored_value.startswith("sha256:")
    assert "metrics-secret-1" not in row.stored_value
    assert verify_token("metrics-secret-1", row.value)


def test_secret_config_change_is_audited_without_value(client, db_session):
    from app.models.config import SystemConfig
    from app.models.operation_log import OperationLog

    db_session.add(SystemConfig(key="grafana_api_key", value="", group_name="grafana"))
    db_session.commit()
    h = login_headers(client)
    client.put(
        "/api/settings/config",
        json={"updates": {"grafana_api_key": "glsa_secret_value"}},
        headers=h,
    )
    rows = db_session.query(OperationLog).filter(OperationLog.action == "变更密钥配置").all()
    assert rows and rows[-1].username == "admin"
    assert "grafana_api_key" in rows[-1].target
    assert "glsa_secret_value" not in (rows[-1].detail or "")


# ── ingest / remote token 哈希 ──────────────────────────────────────
def test_ingest_token_stored_as_hash_and_still_verifies(client, db_session):
    from app.models.ingest_endpoint import IngestEndpoint

    h = login_headers(client)
    resp = client.post("/api/remote/endpoints", json={"name": "hashsrc"}, headers=h)
    assert resp.status_code == 200
    plaintext = resp.json()["data"]["token"]

    ep = db_session.query(IngestEndpoint).filter(IngestEndpoint.name == "hashsrc").first()
    assert ep.token.startswith("sha256:")
    assert ep.token != plaintext

    client.cookies.clear()
    ok = client.post(
        "/api/remote/ingest/hashsrc", content=b"{}",
        headers={"X-Ingest-Token": plaintext},
    )
    assert ok.status_code == 200
    bad = client.post(
        "/api/remote/ingest/hashsrc", content=b"{}",
        headers={"X-Ingest-Token": ep.token},  # 哈希本身不是凭证
    )
    assert bad.status_code == 401


def test_remote_host_token_stored_as_hash(db_session):
    from app.core.secrets import verify_token
    from app.models.remote_host import RemoteHost

    host = RemoteHost(alias="island-1", token="host-plain-token", created_by="admin")
    db_session.add(host)
    db_session.commit()
    db_session.expire_all()
    assert host.token.startswith("sha256:")
    assert verify_token("host-plain-token", host.token)


# ── config: database_url 转义 ───────────────────────────────────────
def test_database_url_escapes_special_chars():
    from sqlalchemy.engine import make_url

    from app.core.config import Settings

    st = Settings(
        ALLOW_INSECURE_DEFAULTS=True, USE_SQLITE=False,
        SECRET_KEY="x" * 32, JWT_SECRET_KEY="y" * 32,
        MYSQL_USER="u@x", MYSQL_PASSWORD="p@ss:w/rd#1",
        MYSQL_HOST="db", MYSQL_DATABASE="sd",
    )
    url = make_url(st.database_url)
    assert url.username == "u@x"
    assert url.password == "p@ss:w/rd#1"
    assert url.host == "db"
    assert url.database == "sd"
    assert make_url(st.async_database_url).password == "p@ss:w/rd#1"


# ── 巡检报告脚本权限（审查修复）─────────────────────────────────────
def _saved_script(db_session):
    from app.models.script import Script

    script = Script(name="probe", script_type="python", content="print('ran')")
    db_session.add(script)
    db_session.commit()
    db_session.refresh(script)
    return script


def test_report_script_ids_requires_execute_scripts(client, db_session, operator_user):
    script = _saved_script(db_session)
    h = login_headers(client, "operator", "OperPass1")
    # operator 有 operate、无 execute_scripts：勾脚本执行必须 403。
    resp = client.post(
        "/api/reports/inspection",
        json={"script_ids": [script.id],
              "include_addresses": False, "include_monitoring": False},
        headers=h,
    )
    assert resp.status_code == 403
    assert "execute_scripts" in resp.text
    # 不勾脚本的报告照常生成。
    resp = client.post(
        "/api/reports/inspection",
        json={"include_addresses": False, "include_monitoring": False},
        headers=h,
    )
    assert resp.status_code == 200, resp.text


def test_report_without_scripts_not_blocked_when_execution_disabled(
    client, db_session, admin_user, monkeypatch
):
    from app.api import inspect as inspect_api

    monkeypatch.setattr(inspect_api.settings, "ENABLE_SCRIPT_EXECUTION", False)
    h = login_headers(client)
    # 执行关闭时，无脚本报告不再被整体阻断。
    resp = client.post(
        "/api/reports/inspection",
        json={"include_addresses": False, "include_monitoring": False},
        headers=h,
    )
    assert resp.status_code == 200, resp.text
    # 勾了脚本仍被执行开关拦住（admin 有 execute_scripts）。
    script = _saved_script(db_session)
    resp = client.post(
        "/api/reports/inspection",
        json={"script_ids": [script.id],
              "include_addresses": False, "include_monitoring": False},
        headers=h,
    )
    assert resp.status_code == 403


# ── ES TLS 解析统一（审查修复）──────────────────────────────────────
def test_es_verify_certs_parsing_consistent_across_paths(db_session, monkeypatch):
    from app.api import raw_logs as raw_logs_api
    from app.api import rules as rules_api
    from app.core import config as config_module
    from app.models.config import SystemConfig
    from app.services.rule_runner import _get_es_config_from_db

    getters = [
        lambda: rules_api._get_es_config(db_session).verify_certs,
        lambda: raw_logs_api._get_es_config(db_session).verify_certs,
        lambda: _get_es_config_from_db(db_session).verify_certs,
    ]
    # 1/yes/on 都是开（旧 == "true" 逻辑会误读成关）。
    for raw in ("1", "yes", "on", "true"):
        db_session.query(SystemConfig).filter_by(key="es_verify_certs").delete()
        db_session.add(SystemConfig(key="es_verify_certs", value=raw))
        db_session.commit()
        assert all(g() is True for g in getters), raw
    # 显式 false 才关。
    db_session.query(SystemConfig).filter_by(key="es_verify_certs").delete()
    db_session.add(SystemConfig(key="es_verify_certs", value="false"))
    db_session.commit()
    assert all(g() is False for g in getters)
    # 配置行缺失 → 回落环境变量设置。
    db_session.query(SystemConfig).filter_by(key="es_verify_certs").delete()
    db_session.commit()
    monkeypatch.setattr(config_module.settings, "ES_VERIFY_CERTS", False)
    assert all(g() is False for g in getters)
    monkeypatch.setattr(config_module.settings, "ES_VERIFY_CERTS", True)
    assert all(g() is True for g in getters)
