"""日志中心登录记录：成功/失败/禁用都落账，账号/IP/结果/日期可筛选。"""
from tests.conftest import login_headers


def _audit_headers(client, audit_admin_user):
    return login_headers(client, "audit", "AuditPass1")


def test_login_success_and_failure_recorded_with_ip_account_time(
        client, audit_admin_user, db_session):
    ok = client.post("/api/auth/login",
                     json={"username": "admin", "password": "AdminPass1"},
                     headers={"User-Agent": "TestBrowser/1.0"})
    assert ok.status_code == 200
    bad = client.post("/api/auth/login",
                      json={"username": "admin", "password": "wrong"},
                      headers={"User-Agent": "TestBrowser/1.0"})
    assert bad.status_code == 401
    ghost = client.post("/api/auth/login",
                        json={"username": "ghost", "password": "x"})
    assert ghost.status_code == 401

    headers = _audit_headers(client, audit_admin_user)
    resp = client.get("/api/logs", params={"log_type": "login"},
                      headers=headers)
    assert resp.status_code == 200, resp.text
    rows = resp.json()["data"]["list"]
    by_status = {(r["username"], r["status"]) for r in rows}
    assert ("admin", "success") in by_status
    assert ("admin", "failure") in by_status
    assert ("ghost", "failure") in by_status
    for r in rows:
        assert r["ip_address"]
        assert r["created_at"]
    admin_rows = [r for r in rows if r["username"] == "admin"]
    assert all(r["user_agent"] == "TestBrowser/1.0" for r in admin_rows)


def test_disabled_account_login_recorded(client, audit_admin_user, db_session):
    from app.api.security import get_password_hash
    from app.models.user import User
    db_session.add(User(username="disabled1",
                        password_hash=get_password_hash("DisPass1!"),
                        role="viewer", is_active=False))
    db_session.commit()
    resp = client.post("/api/auth/login",
                       json={"username": "disabled1", "password": "DisPass1!"})
    assert resp.status_code == 403
    headers = _audit_headers(client, audit_admin_user)
    rows = client.get("/api/logs",
                      params={"log_type": "login", "keyword": "disabled1"},
                      headers=headers).json()["data"]["list"]
    assert len(rows) == 1
    assert rows[0]["status"] == "failure"
    assert rows[0]["detail"] == "account_disabled"


def test_login_log_filters_keyword_ip_status_date(
        client, audit_admin_user, db_session):
    from datetime import datetime, timedelta

    from app.models.operation_log import OperationLog
    from app.utils.timezone import local_now
    now = local_now()
    db_session.add_all([
        OperationLog(log_type="login", username="alice", action="登录",
                     ip_address="203.0.113.9", status="success",
                     created_at=now),
        OperationLog(log_type="login", username="bob", action="登录",
                     ip_address="198.51.100.7", status="failure",
                     created_at=now - timedelta(days=3)),
    ])
    db_session.commit()
    headers = _audit_headers(client, audit_admin_user)

    def q(**params):
        params.setdefault("log_type", "login")
        r = client.get("/api/logs", params=params, headers=headers)
        assert r.status_code == 200, r.text
        return r.json()["data"]["list"]

    assert [r["username"] for r in q(keyword="alice")] == ["alice"]
    assert [r["username"] for r in q(keyword="198.51")] == ["bob"]
    assert [r["username"] for r in q(status="failure", keyword="bob")] == ["bob"]
    today = now.strftime("%Y-%m-%d")
    assert "alice" in [r["username"] for r in q(date_from=today, date_to=today)]
    assert "bob" not in [r["username"] for r in q(date_from=today, date_to=today)]
    # LIKE 通配符不放大搜索
    assert q(keyword="%") == []


def test_login_logs_compat_endpoint_filters(client, audit_admin_user, db_session):
    from app.models.operation_log import OperationLog
    db_session.add(OperationLog(log_type="login", username="carol",
                                action="登录", ip_address="192.0.2.5",
                                status="failure", detail="wrong_password",
                                user_agent="UA/2"))
    db_session.commit()
    headers = _audit_headers(client, audit_admin_user)
    resp = client.get("/api/settings/login-logs",
                      params={"keyword": "192.0.2", "status": "fail"},
                      headers=headers)
    assert resp.status_code == 200, resp.text
    rows = resp.json()["data"]["list"]
    assert len(rows) == 1
    assert rows[0]["username"] == "carol"
    assert rows[0]["user_agent"] == "UA/2"
    assert rows[0]["created_at"]


def test_sys_admin_sees_login_records_only_not_operation_audit(
        client, db_session):
    """系统管理员放开登录记录；操作审计仍审计独占，三权不扩大。"""
    from app.models.operation_log import OperationLog
    db_session.add_all([
        OperationLog(log_type="login", username="alice", action="登录",
                     ip_address="203.0.113.9", status="success"),
        OperationLog(log_type="operation", username="admin",
                     action="变更密钥配置", target="cf_token",
                     status="success"),
    ])
    db_session.commit()
    headers = login_headers(client, "admin", "AdminPass1")  # sys_admin

    # 登录记录可看
    r = client.get("/api/logs", params={"log_type": "login"}, headers=headers)
    assert r.status_code == 200, r.text
    assert any(row["username"] == "alice"
               for row in r.json()["data"]["list"])

    # 未指定类型只返回 login，绝不带出 operation 行
    r = client.get("/api/logs", headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["data"]["list"]
    assert all(row["log_type"] == "login"
               for row in r.json()["data"]["list"])

    # 显式要操作日志 403
    r = client.get("/api/logs", params={"log_type": "operation"},
                   headers=headers)
    assert r.status_code == 403

    # 兼容接口同样可看登录记录
    r = client.get("/api/settings/login-logs", headers=headers)
    assert r.status_code == 200, r.text
    assert any(row["username"] == "alice"
               for row in r.json()["data"]["list"])


def test_operator_cannot_see_login_records(client, db_session):
    from app.api.security import get_password_hash
    from app.models.user import User
    db_session.add(User(username="op1",
                        password_hash=get_password_hash("OpPass1!"),
                        role="operator", is_active=True))
    db_session.commit()
    headers = login_headers(client, "op1", "OpPass1!")
    assert client.get("/api/logs", params={"log_type": "login"},
                      headers=headers).status_code == 403
    assert client.get("/api/settings/login-logs",
                      headers=headers).status_code == 403


def test_login_ip_allowlist_blocks_outside_and_records(client, db_session):
    """白名单启用后名单外拒绝登录并记日志；空名单不限制。"""
    headers = login_headers(client, "admin", "AdminPass1")
    # 测试客户端 IP 为 testclient/127.0.0.1 一类；先查当前 IP 再配名单
    cur = client.get("/api/settings/login-ip-allowlist",
                     headers=headers).json()["data"]
    assert cur["enabled"] is False
    current_ip = cur["current_ip"]

    # 防锁死：当前 IP 不在名单内且未确认 → 409 不保存
    r = client.put("/api/settings/login-ip-allowlist",
                   json={"entries": ["203.0.113.0/24"]}, headers=headers)
    assert r.status_code == 409, r.text
    assert client.get("/api/settings/login-ip-allowlist",
                      headers=headers).json()["data"]["entries"] == []

    # 二次确认后保存，随后登录被拒并记日志
    r = client.put("/api/settings/login-ip-allowlist",
                   json={"entries": ["203.0.113.0/24"],
                         "confirm_lockout": True}, headers=headers)
    assert r.status_code == 200, r.text
    r = client.post("/api/auth/login",
                    json={"username": "admin", "password": "AdminPass1"})
    assert r.status_code == 403
    assert "白名单" in r.text

    from app.models.operation_log import OperationLog
    rows = db_session.query(OperationLog).filter(
        OperationLog.log_type == "login",
        OperationLog.detail == "ip_not_allowlisted").all()
    assert rows and rows[-1].username == "admin"
    assert rows[-1].ip_address == current_ip

    # 清空 = 不限制，恢复登录
    r = client.put("/api/settings/login-ip-allowlist",
                   json={"entries": []}, headers=headers)
    assert r.status_code == 200
    assert client.post("/api/auth/login",
                       json={"username": "admin",
                             "password": "AdminPass1"}).status_code == 200


def test_login_ip_allowlist_cidr_and_validation(client, db_session):
    headers = login_headers(client, "admin", "AdminPass1")
    cur = client.get("/api/settings/login-ip-allowlist",
                     headers=headers).json()["data"]["current_ip"]
    # 当前 IP 本身在名单内，无需确认
    r = client.put("/api/settings/login-ip-allowlist",
                   json={"entries": [cur, "192.168.0.0/16", cur]},
                   headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["data"]["current_ip_allowed"] is True
    assert r.json()["data"]["entries"].count(cur) == 1  # 去重
    assert client.post("/api/auth/login",
                       json={"username": "admin",
                             "password": "AdminPass1"}).status_code == 200
    # 非法条目 400
    r = client.put("/api/settings/login-ip-allowlist",
                   json={"entries": ["not-an-ip"]}, headers=headers)
    assert r.status_code == 400
    # 通用配置接口不许绕过
    r = client.put("/api/settings/config",
                   json={"updates": {"login_ip_allowlist": "1.2.3.4"}},
                   headers=headers)
    assert r.json()["code"] == 400
