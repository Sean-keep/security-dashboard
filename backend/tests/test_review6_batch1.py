"""第六轮评审第一批（假成功）+ P0 初始口令随机化回归。

- CF 同名规则语义校验：action=block / enabled / 纯 IP 集合 /
  取反（含括号形态）拒绝，封堵/回查/测试连接都不报假成功
- GCP 经典空 sourceRanges 设防：空集封堵不窄化、解封最后 IP
  不 PATCH 空集（占位网段）
- 规则索引派生残留：阶段索引清空后顶层 es_index 同步清空
- 登录/改密凭证 401 与会话 401 区分（invalid_credentials 标记）
- 初始管理员随机口令：init SQL 不种已知口令，脚本只在空表创建
"""
import importlib.util
import json
from pathlib import Path

import pytest

from app.models.blocklist import BlocklistEntry
from app.services import auto_block as ab
from tests.conftest import login_headers
from tests.test_auto_block import (
    _cf_auto_client, _cf_client, _gcp_classic_client, _sa_json, _set,
)

REPO = Path(__file__).resolve().parents[2]


def _cf_block_with_rule(db_session, rule):
    _set(db_session, "cf_api_token", "cf-secret-token")
    client, state = _cf_auto_client(with_deny=False)
    state["rules"].append(rule)
    results = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                          domain="example.com", client=client)
    return results, state, client


@pytest.mark.parametrize("rule,keyword", [
    ({"id": "r1", "action": "allow", "enabled": True, "description": "deny",
      "expression": "(ip.src in {5.5.5.5})"}, "action=allow"),
    ({"id": "r1", "action": "skip", "enabled": True, "description": "deny",
      "expression": "(ip.src in {5.5.5.5})"}, "action=skip"),
    ({"id": "r1", "action": "log", "enabled": True, "description": "deny",
      "expression": "(ip.src in {5.5.5.5})"}, "action=log"),
    ({"id": "r1", "action": "managed_challenge", "enabled": True,
      "description": "deny",
      "expression": "(ip.src in {5.5.5.5})"}, "action=managed_challenge"),
    ({"id": "r1", "action": "block", "enabled": False, "description": "deny",
      "expression": "(ip.src in {5.5.5.5})"}, "停用"),
    ({"id": "r1", "action": "block", "enabled": True, "description": "deny",
      "expression": "not (ip.src in {5.5.5.5})"}, "取反"),
    ({"id": "r1", "action": "block", "enabled": True, "description": "deny",
      "expression": "(not (ip.src in {5.5.5.5}))"}, "取反"),
    ({"id": "r1", "action": "block", "enabled": True, "description": "deny",
      "expression": "ip.src not in {5.5.5.5}"}, "取反"),
    ({"id": "r1", "action": "block", "enabled": True, "description": "deny",
      "expression": '(http.host eq "other.com" and ip.src in {5.5.5.5})'},
     "纯 IP 集合"),
    ({"id": "r1", "action": "block", "enabled": True, "description": "deny",
      "expression": "(ip.src in {5.5.5.0/24})"}, "非 IP 条目"),
    ({"id": "r1", "action": "block", "enabled": True, "description": "deny",
      "expression": '(http.host eq "example.com")'}, "没有 ip.src"),
    # 平台旧名规则被改坏同样拒绝，不绕开另建
    ({"id": "r1", "action": "allow", "enabled": True,
      "description": "security-dashboard 自动封堵",
      "expression": "(ip.src in {5.5.5.5})"}, "action=allow"),
])
def test_cf_semantic_invalid_rule_rejected(db_session, rule, keyword):
    results, state, _client = _cf_block_with_rule(db_session, rule)
    assert results[0]["status"] == "failed", results
    assert keyword in results[0]["message"], results[0]["message"]
    assert "未封堵" in results[0]["message"]
    # 没写入、没新建同名规则绕过
    assert len(state["rules"]) == 1
    assert "1.1.1.1" not in state["rules"][0]["expression"]
    entry = db_session.query(BlocklistEntry).one()
    assert entry.status == "failed"


def test_cf_pure_set_without_parens_accepted(db_session):
    results, state, _client = _cf_block_with_rule(db_session, {
        "id": "r1", "action": "block", "enabled": True,
        "description": "deny", "expression": "ip.src in {5.5.5.5}"})
    assert results[0]["status"] == "active", results
    expr = state["rules"][0]["expression"]
    assert "1.1.1.1" in expr and "5.5.5.5" in expr  # 原有 IP 保留


@pytest.mark.parametrize("mutate", [
    {"action": "skip"},
    {"enabled": False},
    {"expression": "not (ip.src in {1.1.1.1})"},
    {"expression": '(http.host eq "other.com" and ip.src in {1.1.1.1})'},
])
def test_cf_check_not_fake_positive_when_rule_mutated(db_session, mutate):
    _set(db_session, "cf_api_token", "cf-secret-token")
    client, state = _cf_auto_client(with_deny=False)
    results = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                          domain="example.com", client=client)
    assert results[0]["status"] == "active", results
    entry = db_session.query(BlocklistEntry).one()
    ch = ab.CloudflareChannel(db_session, client=client)
    ok, _msg = ch.check("1.1.1.1", entry.external_ref, "example.com")
    assert ok is True
    state["rules"][0].update(mutate)
    ok, msg = ch.check("1.1.1.1", entry.external_ref, "example.com")
    assert ok is False, msg
    assert "实际未封堵" in msg


def test_cf_test_connection_rejects_semantic_invalid(db_session):
    _set(db_session, "cf_api_token", "cf-secret-token")
    ab.save_config(db_session, {"cf_zone_ids": [
        {"name": "example.com", "zone_id": "zone1"}]}, "admin")
    client, state = _cf_client()
    state["rules"].append({
        "id": "r1", "action": "allow", "enabled": True,
        "description": "deny", "expression": "(ip.src in {5.5.5.5})"})
    ch = ab.CloudflareChannel(db_session, client=client)
    with pytest.raises(ab.BlockError) as ei:
        ch.test_connection()
    assert "语义校验不过" in str(ei.value)


def test_cf_unblock_still_works_when_rule_disabled(db_session):
    """规则被人工停用后封堵拒绝写入，但解封按台账 rule_id 摘 IP
    不被卡住。"""
    _set(db_session, "cf_api_token", "cf-secret-token")
    client, state = _cf_auto_client(with_deny=False)
    results = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                          domain="example.com", client=client)
    assert results[0]["status"] == "active", results
    entry = db_session.query(BlocklistEntry).one()
    state["rules"][0]["enabled"] = False
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "removed", out
    assert "1.1.1.1" not in state["rules"][0]["expression"]


# ── GCP 经典空 sourceRanges ──────────────────────────────────────

def _gcp_classic(db_session):
    _set(db_session, "gcp_project_id", "proj1")
    _set(db_session, "gcp_firewall_type", "classic")
    _set(db_session, "gcp_firewall_policy_name", "deny")
    _set(db_session, "gcp_service_account_json", _sa_json())
    return _gcp_classic_client()


def test_gcp_classic_empty_ranges_block_refused_not_narrowed(db_session):
    client, state = _gcp_classic(db_session)
    state["rule"]["sourceRanges"] = []
    results = ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    assert results[0]["status"] == "failed", results
    assert "sourceRanges 为空" in results[0]["message"]
    assert "0.0.0.0/0" in results[0]["message"]
    # 没 PATCH 窄化：空集原样保留
    assert state["rule"]["sourceRanges"] == []
    ch = ab.GcpFirewallChannel(db_session, client=client)
    with pytest.raises(ab.BlockError):
        ch.test_connection()
    ok, msg = ch.check("1.1.1.1", "classic:deny:1.1.1.1:added")
    assert ok is False and "为空" in msg


def test_gcp_classic_unblock_last_ip_writes_placeholder(db_session):
    client, state = _gcp_classic(db_session)
    results = ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    assert results[0]["status"] == "active", results
    entry = db_session.query(BlocklistEntry).one()
    # 人工把其他网段清掉，只剩平台加的这一个
    state["rule"]["sourceRanges"] = ["1.1.1.1/32"]
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "removed", out
    # 绝不 PATCH 空集（可能变全网 deny），写占位网段
    assert state["rule"]["sourceRanges"] == [ab.GcpFirewallChannel.EMPTY_PLACEHOLDER]
    # 下次封堵占位被目标 IP 替换，不长期留文档网段
    results = ab.block_ip(db_session, "2.2.2.2", ["gcp"], client=client)
    assert results[0]["status"] == "active", results
    assert state["rule"]["sourceRanges"] == ["2.2.2.2/32"]


def test_gcp_classic_check_not_fake_positive_when_disabled(db_session):
    client, state = _gcp_classic(db_session)
    state["rule"]["sourceRanges"] = ["1.1.1.1/32"]
    state["rule"]["disabled"] = True
    ch = ab.GcpFirewallChannel(db_session, client=client)
    ok, msg = ch.check("1.1.1.1", "classic:deny:1.1.1.1:added")
    assert ok is False and "实际未封堵" in msg


# ── 规则索引派生残留 ─────────────────────────────────────────────

def test_rule_index_cleared_when_stages_cleared(client, admin_user):
    """阶段提交为空（转指标/无阶段）时顶层 es_index 同步清空，
    不残留旧索引冒充实际查询索引。"""
    headers = login_headers(client)
    created = client.post("/api/rules", json={
        "name": "清阶段规则",
        "es_index": "online*nginx*",
        "stages": [{"id": "s1", "index": "online*admin*"}],
    }, headers=headers).json()["data"]
    assert created["es_index"] == "online*admin*"
    resp = client.put(f"/api/rules/{created['id']}", json={
        "es_index": "online*admin*",  # 过期顶层值
        "stages": [],
    }, headers=headers)
    assert resp.status_code == 200, resp.text
    got = client.get(f"/api/rules/{created['id']}",
                     headers=headers).json()["data"]
    assert got["es_index"] == ""


def test_rule_empty_stage_index_rejected_not_stale(client, admin_user):
    """阶段索引清空被配置校验拒绝且不落库：列表显示与实际
    阶段索引保持一致，不出现显示旧索引、实际查默认的错位。"""
    headers = login_headers(client)
    created = client.post("/api/rules", json={
        "name": "空索引拒绝规则",
        "stages": [{"id": "s1", "index": "online*admin*"}],
    }, headers=headers).json()["data"]
    resp = client.put(f"/api/rules/{created['id']}", json={
        "es_index": "online*nginx*",
        "stages": [{"id": "s1", "index": ""}],
    }, headers=headers)
    assert resp.json()["code"] == 400, resp.text
    got = client.get(f"/api/rules/{created['id']}",
                     headers=headers).json()["data"]
    assert got["es_index"] == "online*admin*"
    assert got["stages"][0]["index"] == "online*admin*"
    # 新建空阶段索引同样拒绝
    resp = client.post("/api/rules", json={
        "name": "新建空索引",
        "es_index": "online*nginx*",
        "stages": [{"id": "s1", "index": ""}],
    }, headers=headers)
    assert resp.json()["code"] == 400, resp.text


def test_legacy_rule_empty_stage_index_display_not_stale(
        client, admin_user, db_session):
    from app.models.rule import Rule
    rule = Rule(name="存量空索引", es_index="online*nginx*",
                stages=json.dumps([{"id": "s1", "index": ""}]),
                source_type="logs")
    db_session.add(rule)
    db_session.commit()
    headers = login_headers(client)
    got = client.get(f"/api/rules/{rule.id}", headers=headers).json()["data"]
    assert got["es_index"] == ""


# ── 登录/改密 401 区分 ───────────────────────────────────────────

def test_login_wrong_password_is_credential_401(client, admin_user):
    resp = client.post("/api/auth/login",
                       json={"username": "admin", "password": "WrongPass1"})
    assert resp.status_code == 401
    assert resp.json()["detail"].startswith("invalid_credentials:")
    assert "用户名或密码错误" in resp.json()["detail"]


def test_change_password_wrong_old_is_credential_401_and_session_kept(
        client, admin_user):
    headers = login_headers(client)
    resp = client.post("/api/auth/change-password", json={
        "old_password": "WrongPass1", "new_password": "NewPass123",
    }, headers=headers)
    assert resp.status_code == 401
    assert resp.json()["detail"].startswith("invalid_credentials:")
    assert "原密码不正确" in resp.json()["detail"]
    # 会话没被踢：原 token 仍可用
    assert client.get("/api/auth/me", headers=headers).status_code == 200


def test_frontend_credential_401_not_redirect_or_reload():
    src = (REPO / "frontend/src/api/request.js").read_text()
    assert "isCredential401" in src
    assert "invalid_credentials" in src
    # 登录输错整页刷新的根源已移除
    assert "window.location.reload" not in src
    # 凭证分支在静默刷新之前返回，不清登录态不跳页
    assert src.index("isCredential401(data") < src.index("silentRefresh()")


# ── 初始管理员随机口令 ───────────────────────────────────────────

def _load_create_admin():
    path = REPO / "backend/scripts/create_initial_admin.py"
    spec = importlib.util.spec_from_file_location("create_initial_admin", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_create_initial_admin_random_password(db_session):
    from app.api.security import verify_password
    mod = _load_create_admin()
    user, plain = mod.create_initial_admin(db_session)
    assert user.username == "admin"
    assert user.role == "sys_admin"
    assert user.must_change_password is True
    assert len(plain) == 20
    assert verify_password(plain, user.password_hash)
    # 已有账号拒绝再创建/重置
    with pytest.raises(RuntimeError):
        mod.create_initial_admin(db_session)


def test_create_initial_admin_supplied_password_validated(db_session):
    mod = _load_create_admin()
    with pytest.raises(ValueError):
        mod.create_initial_admin(db_session, password="weak")
    from app.models.user import User
    assert db_session.query(User).first() is None
    user, plain = mod.create_initial_admin(
        db_session, password="SuppliedPass1")
    assert plain == "SuppliedPass1"
    assert user.must_change_password is True


def test_no_known_initial_password_anywhere():
    for rel in ("docs/mysql_init_dashboard.sql", "scripts/deploy-ubuntu.sh",
                "README.md"):
        text = (REPO / rel).read_text()
        assert "ChangeMe2026" not in text, rel
    init_sql = (REPO / "docs/mysql_init_dashboard.sql").read_text()
    assert "INSERT INTO users" not in init_sql
    deploy = (REPO / "scripts/deploy-ubuntu.sh").read_text()
    assert "create_initial_admin.py" in deploy
    assert "INITIAL_ADMIN_PASSWORD" in deploy
