"""安全评审 P1：远程接收严格/兼容模式、refresh 会话撤销、调度器锁、Cookie/加密告警。"""
import logging
from types import SimpleNamespace

from tests.conftest import login_headers


def _create_endpoint(client, headers, name="strict1"):
    resp = client.post("/api/remote/endpoints",
                       json={"name": name, "description": "t"}, headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()["data"]


def _login(client, username="admin", password="AdminPass1"):
    resp = client.post("/api/auth/login",
                       json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["data"]


def _refresh_with(client, refresh_token):
    client.cookies.clear()
    return client.post("/api/auth/refresh",
                       headers={"X-Refresh-Token": refresh_token})


# ── P1-3 远程接收 ────────────────────────────────────────────────────
def test_new_endpoint_requires_token(client):
    headers = login_headers(client)
    ep = _create_endpoint(client, headers)
    assert ep["allow_anonymous"] is False
    assert ep["has_token"] is True

    client.cookies.clear()
    assert client.post(f"/api/remote/ingest/{ep['name']}", content=b"{}").status_code == 401
    assert client.post(f"/api/remote/ingest/{ep['name']}", content=b"{}",
                       headers={"X-Ingest-Token": "wrong"}).status_code == 401
    ok = client.post(f"/api/remote/ingest/{ep['name']}", content=b"{}",
                     headers={"X-Ingest-Token": ep["token"]})
    assert ok.status_code == 200


def test_compat_mode_and_ip_allowlist(client, monkeypatch):
    headers = login_headers(client)
    ep = _create_endpoint(client, headers, name="legacy1")

    # 管理员显式开启兼容模式（存量接口由迁移标记，效果相同）
    resp = client.put(f"/api/remote/endpoints/{ep['id']}",
                      json={"allow_anonymous": True}, headers=headers)
    assert resp.status_code == 200
    assert resp.json()["data"]["allow_anonymous"] is True

    client.cookies.clear()
    # 无 token 可推；带错 token 仍然拒
    assert client.post(f"/api/remote/ingest/{ep['name']}", content=b"{}").status_code == 200
    assert client.post(f"/api/remote/ingest/{ep['name']}", content=b"{}",
                       headers={"X-Ingest-Token": "wrong"}).status_code == 401

    # 配白名单后，无 token 只放行名单内来源（可信代理口径取源 IP）
    resp = client.put(f"/api/remote/endpoints/{ep['id']}",
                      json={"allowed_ips": "10.0.0.0/8, 203.0.113.7"},
                      headers=headers)
    assert resp.status_code == 200
    assert resp.json()["data"]["allowed_ips"] == "10.0.0.0/8,203.0.113.7"

    import app.api.remote as remote_mod
    monkeypatch.setattr(remote_mod.settings, "TRUSTED_PROXY_HEADERS", True)
    client.cookies.clear()
    denied = client.post(f"/api/remote/ingest/{ep['name']}", content=b"{}",
                         headers={"X-Real-IP": "192.168.1.9"})
    assert denied.status_code == 403
    allowed = client.post(f"/api/remote/ingest/{ep['name']}", content=b"{}",
                          headers={"X-Real-IP": "10.1.2.3"})
    assert allowed.status_code == 200
    # 带正确 token 不受白名单限制
    with_token = client.post(f"/api/remote/ingest/{ep['name']}", content=b"{}",
                             headers={"X-Real-IP": "192.168.1.9",
                                      "X-Ingest-Token": ep["token"]})
    assert with_token.status_code == 200


def test_allowlist_validation_and_close_compat_guard(client, db_session):
    headers = login_headers(client)
    ep = _create_endpoint(client, headers, name="legacy2")

    bad = client.put(f"/api/remote/endpoints/{ep['id']}",
                     json={"allowed_ips": "not-an-ip"}, headers=headers)
    assert bad.status_code == 422

    # 无 token 的兼容接口不能直接关兼容（关了源端怎么推都被拒）
    from app.models.ingest_endpoint import IngestEndpoint
    row = db_session.query(IngestEndpoint).filter_by(id=ep["id"]).first()
    row.token = None
    row.allow_anonymous = True
    db_session.commit()
    resp = client.put(f"/api/remote/endpoints/{ep['id']}",
                      json={"allow_anonymous": False}, headers=headers)
    assert resp.json()["code"] == 400


def test_ingest_rate_limit_per_endpoint_and_ip(client, monkeypatch):
    headers = login_headers(client)
    ep = _create_endpoint(client, headers, name="rl1")
    import app.api.remote as remote_mod
    monkeypatch.setattr(remote_mod.settings, "INGEST_RATE_LIMIT_PER_MINUTE", 2)
    monkeypatch.setattr(remote_mod.settings, "TRUSTED_PROXY_HEADERS", True)
    remote_mod._INGEST_HITS.clear()

    client.cookies.clear()
    hdr = {"X-Ingest-Token": ep["token"], "X-Real-IP": "10.0.0.1"}
    assert client.post(f"/api/remote/ingest/{ep['name']}", content=b"{}", headers=hdr).status_code == 200
    assert client.post(f"/api/remote/ingest/{ep['name']}", content=b"{}", headers=hdr).status_code == 200
    assert client.post(f"/api/remote/ingest/{ep['name']}", content=b"{}", headers=hdr).status_code == 429
    # 另一个来源 IP 不受影响
    hdr2 = {"X-Ingest-Token": ep["token"], "X-Real-IP": "10.0.0.2"}
    assert client.post(f"/api/remote/ingest/{ep['name']}", content=b"{}", headers=hdr2).status_code == 200
    remote_mod._INGEST_HITS.clear()


# ── P1-4 Refresh 会话撤销 ────────────────────────────────────────────
def test_refresh_rotation_is_one_time(client):
    data = _login(client)
    old_refresh = data["refresh_token"]
    resp = _refresh_with(client, old_refresh)
    assert resp.status_code == 200, resp.text
    new_refresh = resp.json()["data"]["refresh_token"]
    assert new_refresh != old_refresh
    # 旧 token 用后失效
    assert _refresh_with(client, old_refresh).status_code == 401
    # 新 token 可继续轮换
    assert _refresh_with(client, new_refresh).status_code == 200


def test_legacy_refresh_without_session_rejected(client, admin_user):
    from app.api.security import create_refresh_token
    legacy = create_refresh_token(admin_user.id)  # 无会话行（存量 token）
    assert _refresh_with(client, legacy).status_code == 401


def test_logout_revokes_current_session(client):
    data = _login(client)
    assert client.post("/api/auth/logout").status_code == 200
    assert _refresh_with(client, data["refresh_token"]).status_code == 401


def test_change_password_revokes_all_old_sessions(client):
    first = _login(client)
    second = _login(client)  # 第二条会话（cookie 现为第二条）
    resp = client.post("/api/auth/change-password", json={
        "old_password": "AdminPass1", "new_password": "NewAdmin1"})
    assert resp.status_code == 200, resp.text
    # 改密前签发的两条 refresh 全部失效
    assert _refresh_with(client, first["refresh_token"]).status_code == 401
    assert _refresh_with(client, second["refresh_token"]).status_code == 401


def test_admin_kick_user_sessions(client, operator_user):
    op = _login(client, "operator", "OperPass1")
    headers = login_headers(client)  # admin 登录（manage_accounts）
    resp = client.post(f"/api/auth/users/{operator_user.id}/revoke-sessions",
                       headers=headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["data"]["revoked"] >= 1
    assert _refresh_with(client, op["refresh_token"]).status_code == 401

    # 无 manage_accounts 的用户不能踢人
    op_headers = login_headers(client, "operator", "OperPass1")
    denied = client.post("/api/auth/users/1/revoke-sessions", headers=op_headers)
    assert denied.status_code == 403
    # 不存在的用户 404
    missing = client.post("/api/auth/users/99999/revoke-sessions", headers=headers)
    assert missing.json()["code"] == 404


# ── Cookie / 加密密钥 ────────────────────────────────────────────────
def test_cookie_secure_production_default():
    from app.core.config import Settings
    s = Settings(_env_file=None, SECRET_KEY="x" * 32, JWT_SECRET_KEY="y" * 32,
                 MYSQL_PASSWORD="pw")
    assert s.COOKIE_SECURE is True


def test_encryption_key_fallback_warns(caplog):
    from app.core.secrets import warn_if_encryption_key_fallback
    stub = SimpleNamespace(SECRET_ENCRYPTION_KEY="", ALLOW_INSECURE_DEFAULTS=False)
    # 全量跑批时存量测试可能关掉 logger 传播，显式恢复避免顺序依赖
    sec_logger = logging.getLogger("app.core.secrets")
    old_propagate = sec_logger.propagate
    sec_logger.propagate = True
    try:
        with caplog.at_level(logging.WARNING, logger="app.core.secrets"):
            assert warn_if_encryption_key_fallback(stub) is True
    finally:
        sec_logger.propagate = old_propagate
    assert "SECRET_ENCRYPTION_KEY" in caplog.text
    stub2 = SimpleNamespace(SECRET_ENCRYPTION_KEY="k" * 32,
                            ALLOW_INSECURE_DEFAULTS=False)
    assert warn_if_encryption_key_fallback(stub2) is False


# ── 调度器单实例锁 ───────────────────────────────────────────────────
def test_scheduler_single_instance_lock(tmp_path, monkeypatch):
    import app.services.scheduler_service as sched_mod
    monkeypatch.setattr(sched_mod.settings, "SCHEDULER_LOCK_FILE",
                        str(tmp_path / "scheduler.lock"))
    first = sched_mod.SchedulerService()
    second = sched_mod.SchedulerService()
    try:
        assert first.start() is True
        assert first.scheduler.running
        # 第二个实例抢不到锁，待机不跑
        assert second.start() is False
        assert not second.scheduler.running
        first.stop()
        # 主实例退出后待机实例可接管
        assert second.start() is True
        assert second.scheduler.running
    finally:
        first.stop()
        second.stop()
