"""脚本执行总开关：系统设置页面开关（DB）优先，.env 为默认值。

语义见 app/services/script_execution.py。探针用 adhoc 执行接口
（admin 有 manage_scripts）：开关关 → 403，开 → 200。
conftest 把 ENABLE_SCRIPT_EXECUTION 设成 1，各用例按需 monkeypatch。
"""
from tests.conftest import login_headers


def _adhoc(client, headers):
    return client.post(
        "/api/inspect/execute",
        json={"type": "python", "script": "print(1)"},
        headers=headers,
    )


def _set_env(monkeypatch, value):
    # 闸口读的是 script_execution 服务持有的 settings 引用；
    # test_config 会 reload config 模块换掉 config.settings 对象，
    # 只 patch 那边在全量跑时会失效（单跑却正常），所以 patch 服务这份。
    from app.services import script_execution as svc

    monkeypatch.setattr(svc.settings, "ENABLE_SCRIPT_EXECUTION", value)


def test_default_off_when_env_off_and_no_db_key(client, monkeypatch):
    _set_env(monkeypatch, False)
    h = login_headers(client)
    state = client.get("/api/settings/script-execution", headers=h)
    assert state.status_code == 200, state.text
    data = state.json()["data"]
    assert data["enabled"] is False
    assert data["source"] == "env" and data["env_enabled"] is False
    # 隔离现状随状态接口下发，页面据此提示降级原因/STRICT 开法
    assert data["isolation"]["strict"] is False
    assert "mode" in data["isolation"]
    assert _adhoc(client, h).status_code == 403


def test_page_switch_on_then_off_takes_effect_immediately(client, monkeypatch):
    _set_env(monkeypatch, False)
    h = login_headers(client)
    assert _adhoc(client, h).status_code == 403

    resp = client.put(
        "/api/settings/script-execution", json={"enabled": True}, headers=h
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["data"]["enabled"] is True
    assert resp.json()["data"]["source"] == "db"
    # 不用重启：同一进程里立刻放行
    assert _adhoc(client, h).status_code == 200

    resp = client.put(
        "/api/settings/script-execution", json={"enabled": False}, headers=h
    )
    assert resp.status_code == 200, resp.text
    assert _adhoc(client, h).status_code == 403


def test_env_true_without_db_key_still_enabled(client, monkeypatch):
    """存量部署在 .env 开了、从没动过页面开关：升级后不能被关掉。"""
    _set_env(monkeypatch, True)
    h = login_headers(client)
    state = client.get("/api/settings/script-execution", headers=h).json()["data"]
    assert (state["enabled"], state["source"], state["env_enabled"]) == (True, "env", True)
    assert _adhoc(client, h).status_code == 200


def test_page_setting_overrides_env_true(client, monkeypatch):
    _set_env(monkeypatch, True)
    h = login_headers(client)
    client.put("/api/settings/script-execution", json={"enabled": False}, headers=h)
    state = client.get("/api/settings/script-execution", headers=h).json()["data"]
    assert (state["enabled"], state["source"], state["env_enabled"]) == (False, "db", True)
    assert _adhoc(client, h).status_code == 403


def test_user_without_manage_system_cannot_read_or_change(
    client, operator_user, monkeypatch
):
    _set_env(monkeypatch, False)
    h = login_headers(client, "operator", "OperPass1")
    assert client.get("/api/settings/script-execution", headers=h).status_code == 403
    resp = client.put(
        "/api/settings/script-execution", json={"enabled": True}, headers=h
    )
    assert resp.status_code == 403
    # 没被改动
    admin_h = login_headers(client)
    state = client.get(
        "/api/settings/script-execution", headers=admin_h
    ).json()["data"]
    assert state["enabled"] is False


def test_toggle_writes_audit_log(client, db_session, monkeypatch):
    from app.models.operation_log import OperationLog

    _set_env(monkeypatch, False)
    h = login_headers(client)
    client.put("/api/settings/script-execution", json={"enabled": True}, headers=h)
    client.put("/api/settings/script-execution", json={"enabled": False}, headers=h)

    rows = (
        db_session.query(OperationLog)
        .filter(OperationLog.target == "script_execution_enabled")
        .order_by(OperationLog.id)
        .all()
    )
    assert [r.action for r in rows] == ["开启脚本执行", "关闭脚本执行"]
    assert all(r.username == "admin" for r in rows)
    assert "关闭" in rows[0].detail and "开启" in rows[0].detail


def test_generic_config_save_cannot_bypass_switch_audit(client, monkeypatch):
    """通用 PUT /settings/config 不许改开关——否则审计就被绕过了。"""
    _set_env(monkeypatch, False)
    h = login_headers(client)
    client.put("/api/settings/script-execution", json={"enabled": True}, headers=h)
    resp = client.put(
        "/api/settings/config",
        json={"updates": {"script_execution_enabled": "false"}},
        headers=h,
    )
    assert resp.status_code == 200  # 信封 code 才是业务结果
    assert resp.json()["code"] == 400
    state = client.get("/api/settings/script-execution", headers=h).json()["data"]
    assert state["enabled"] is True
    # 通用配置列表也不重复露这个键
    groups = client.get("/api/settings/config", headers=h).json()["data"]
    keys = [item["key"] for arr in groups.values() for item in arr]
    assert "script_execution_enabled" not in keys


def test_switch_on_does_not_grant_execute_permission(
    client, db_session, operator_user, monkeypatch
):
    """开关开 ≠ 人人能执行：operator 无 execute_scripts 仍被权限闸拦。"""
    from app.models.script import Script

    _set_env(monkeypatch, False)
    admin_h = login_headers(client)
    client.put(
        "/api/settings/script-execution", json={"enabled": True}, headers=admin_h
    )
    script = Script(
        name="probe", script_type="python", content="print(1)", is_active=True
    )
    db_session.add(script)
    db_session.commit()

    h = login_headers(client, "operator", "OperPass1")
    resp = client.post(
        "/api/inspect/scripts/execute",
        json={"script_ids": [script.id]},
        headers=h,
    )
    assert resp.status_code == 403
