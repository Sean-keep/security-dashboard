"""自动封堵（Cloudflare/GCP）测试：mock 外部 API，不连真实服务。"""
import json
from datetime import timedelta

import httpx
import pytest

from app.models.address import Address
from app.models.asset import DomainAsset
from app.models.blocklist import BlocklistEntry
from app.models.config import SystemConfig
from app.services import auto_block as ab
from app.utils.timezone import local_now
from tests.conftest import login_headers


def _set(db, key, value):
    row = db.query(SystemConfig).filter(SystemConfig.key == key).first()
    if row is None:
        row = SystemConfig(key=key, group_name="auto_block")
        db.add(row)
    row.value = value
    db.commit()


def _cf_client(fail=False):
    state = {"rules": []}

    def handler(request):
        path = request.url.path
        if fail:
            return httpx.Response(403, json={
                "success": False,
                "errors": [{"code": 10000, "message": "Authentication error"}]})
        if path.endswith("/zones/zone1") and request.method == "GET":
            return httpx.Response(200, json={"success": True,
                                             "result": {"name": "example.com"}})
        if "entrypoint" in path:
            return httpx.Response(200, json={"success": True, "result": {
                "id": "rs1", "rules": state["rules"]}})
        if path.endswith("/rulesets/rs1/rules") and request.method == "POST":
            body = json.loads(request.content)
            rule = {"id": f"rule{len(state['rules']) + 1}", **body}
            state["rules"].append(rule)
            return httpx.Response(200, json={"success": True, "result": rule})
        if "/rulesets/rs1/rules/" in path and request.method == "PATCH":
            rid = path.rsplit("/", 1)[-1]
            body = json.loads(request.content)
            state.setdefault("patch_bodies", []).append(body)
            for r in state["rules"]:
                if r["id"] == rid:
                    r.update(body)
            return httpx.Response(200, json={"success": True, "result": {}})
        if "/rulesets/rs1/rules/" in path and request.method == "DELETE":
            rid = path.rsplit("/", 1)[-1]
            state["rules"] = [r for r in state["rules"] if r["id"] != rid]
            return httpx.Response(200, json={"success": True, "result": {}})
        return httpx.Response(404, json={"success": False, "errors": []})

    return httpx.Client(transport=httpx.MockTransport(handler)), state


def _cf_ips(state):
    ips = []
    for r in state["rules"]:
        ips.extend(ab.CloudflareChannel._parse_ips(r["expression"]))
    return ips


def _gcp_client(fail=False):
    state = {"rules": [{"priority": 1000, "action": "allow", "direction": "INGRESS",
                        "match": {"srcIpRanges": ["10.0.0.0/8"]}}]}

    def handler(request):
        path = request.url.path
        if "oauth2" in str(request.url) or path.endswith("/token"):
            return httpx.Response(200, json={"access_token": "tok"})
        if fail:
            return httpx.Response(403, json={"error": {"message": "denied"}})
        if path.endswith("/global/firewallPolicies/pol1") and request.method == "GET":
            return httpx.Response(200, json={"name": "pol1", "rules": state["rules"]})
        if path.endswith("/addRule"):
            state["rules"].append(json.loads(request.content))
            return httpx.Response(200, json={"name": "op"})
        if path.endswith("/removeRule"):
            prio = int(request.url.params["priority"])
            state["rules"] = [r for r in state["rules"] if r["priority"] != prio]
            return httpx.Response(200, json={"name": "op"})
        return httpx.Response(404, json={"error": {"message": "not found"}})

    return httpx.Client(transport=httpx.MockTransport(handler)), state


@pytest.fixture()
def cf_config(db_session):
    _set(db_session, "cf_api_token", "cf-secret-token")
    ab.save_config(db_session, {"cf_zone_ids": [
        {"name": "example.com", "zone_id": "zone1"}]}, "admin")


def _sa_json():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()).decode()
    return json.dumps({
        "client_email": "sa@proj.iam.gserviceaccount.com",
        "private_key": pem,
        "token_uri": "https://oauth2.googleapis.com/token",
    })


@pytest.fixture()
def gcp_config(db_session):
    _set(db_session, "gcp_project_id", "proj1")
    _set(db_session, "gcp_firewall_policy_name", "pol1")
    _set(db_session, "gcp_service_account_json", _sa_json())


def test_cf_block_and_unblock(db_session, cf_config):
    client, state = _cf_client()
    results = ab.block_ip(db_session, "8.8.8.8", ["cloudflare"], domain="example.com",
                          duration_hours=24, operator="admin", client=client)
    assert results[0]["status"] == "active"
    assert _cf_ips(state) == ["8.8.8.8"]
    assert state["rules"][0]["action"] == "block"
    entry = db_session.query(BlocklistEntry).one()
    out = ab.unblock_entry(db_session, entry, operator="admin", client=client)
    assert out["status"] == "removed"
    assert _cf_ips(state) == []


def test_cf_failure_lands_failed_and_retry(db_session, cf_config):
    bad, _ = _cf_client(fail=True)
    results = ab.block_ip(db_session, "8.8.4.4", ["cloudflare"], domain="example.com", client=bad)
    assert results[0]["status"] == "failed"
    entry = db_session.query(BlocklistEntry).one()
    assert entry.status == "failed" and "Authentication" in entry.error
    good, state = _cf_client()
    out = ab.retry_entry(db_session, entry, operator="admin", client=good)
    assert out["status"] == "active"
    assert _cf_ips(state) == ["8.8.4.4"]


def test_gcp_block_priority_and_unblock(db_session, gcp_config):
    client, state = _gcp_client()
    results = ab.block_ip(db_session, "1.1.1.1", ["gcp"],
                          duration_hours=1, client=client)
    assert results[0]["status"] == "active"
    added = [r for r in state["rules"] if r["action"] == "deny"]
    assert added and added[0]["match"]["srcIpRanges"] == ["1.1.1.1/32"]
    assert added[0]["direction"] == "INGRESS"
    assert added[0]["priority"] == ab.GcpFirewallChannel.PRIORITY_MIN
    entry = db_session.query(BlocklistEntry).one()
    assert entry.external_ref == str(added[0]["priority"])
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "removed"
    assert not [r for r in state["rules"] if r["action"] == "deny"]


def test_gcp_failure_lands_failed(db_session, gcp_config):
    client, _ = _gcp_client(fail=True)
    results = ab.block_ip(db_session, "9.9.9.9", ["gcp"], client=client)
    assert results[0]["status"] == "failed"
    assert "denied" in results[0]["message"]


def test_private_and_whitelist_skipped(db_session, cf_config):
    client, state = _cf_client()
    for ip in ("192.168.1.5", "127.0.0.1", "10.0.0.1", "not-an-ip"):
        results = ab.block_ip(db_session, ip, ["cloudflare"], domain="example.com", client=client)
        assert results[0]["status"] == "skipped", ip
    _set(db_session, "auto_block_whitelist", "8.8.8.0/24\n1.2.3.4")
    assert ab.block_ip(db_session, "8.8.8.8", ["cloudflare"], domain="example.com",
                       client=client)[0]["status"] == "skipped"
    assert ab.block_ip(db_session, "1.2.3.4", ["cloudflare"], domain="example.com",
                       client=client)[0]["status"] == "skipped"
    db_session.add(Address(ip_address="5.5.5.5", status="whitelist"))
    db_session.commit()
    assert ab.block_ip(db_session, "5.5.5.5", ["cloudflare"], domain="example.com",
                       client=client)[0]["status"] == "skipped"
    assert _cf_ips(state) == []
    assert db_session.query(BlocklistEntry).count() == 0


def test_dedup_renews_instead_of_reblocking(db_session, cf_config):
    client, state = _cf_client()
    ab.block_ip(db_session, "8.8.8.8", ["cloudflare"], domain="example.com", duration_hours=1, client=client)
    first_expiry = db_session.query(BlocklistEntry).one().expires_at
    results = ab.block_ip(db_session, "8.8.8.8", ["cloudflare"], domain="example.com",
                          duration_hours=48, client=client)
    assert results[0]["status"] == "active"
    assert db_session.query(BlocklistEntry).count() == 1
    assert _cf_ips(state) == ["8.8.8.8"]
    assert db_session.query(BlocklistEntry).one().expires_at > first_expiry


def test_expire_sweep_unblocks(db_session, cf_config):
    client, state = _cf_client()
    ab.block_ip(db_session, "8.8.8.8", ["cloudflare"], domain="example.com", duration_hours=1, client=client)
    entry = db_session.query(BlocklistEntry).one()
    entry.expires_at = local_now() - timedelta(minutes=1)
    db_session.commit()
    out = ab.expire_due_blocks(db_session, client=client)
    assert out == {"expired": 1, "failed": 0}
    assert entry.status == "expired"
    assert _cf_ips(state) == []


def test_rule_action_respects_global_switch(db_session, cf_config, monkeypatch):
    from app.services.rule_executor import RuleExecutor
    # 资产已确认并允许自动封堵（自动识别待确认资产不自动封，另有专项）
    db_session.add(DomainAsset(domain="example.com", allow_auto_block=True))
    db_session.commit()
    mock_client, state = _cf_client()
    monkeypatch.setattr(ab, "get_channel",
                        lambda db, name, client=None, **kw: ab.CloudflareChannel(db, client=mock_client))
    action = {"type": "auto_block", "channels": ["cloudflare"],
              "duration_hours": 24, "severity": "high", "_rule_name": "r1"}
    executor = RuleExecutor(db_session)
    # 开关关：不封、不落台账
    assert executor.process_actions([action], [{"src_ip": "8.8.8.8", "server_name": "example.com"}]) == 0
    assert db_session.query(BlocklistEntry).count() == 0
    # 开关开：封
    ab.set_enabled(db_session, True, "admin")
    assert executor.process_actions([action], [{"src_ip": "8.8.8.8", "server_name": "example.com"}]) == 1
    assert db_session.query(BlocklistEntry).one().status == "active"
    # min_severity 高于动作 severity：跳过
    action2 = dict(action, min_severity="critical")
    assert executor.process_actions([action2], [{"src_ip": "8.8.4.4", "server_name": "example.com"}]) == 0


def test_config_secrets_not_returned(db_session, cf_config, gcp_config):
    state = ab.config_state(db_session)
    assert state["cf_api_token"] == "" and state["cf_api_token_set"] is True
    assert state["gcp_service_account_json"] == ""
    assert state["gcp_service_account_json_set"] is True
    assert state["enabled"] is False
    # 密钥加密落库
    row = db_session.query(SystemConfig).filter(
        SystemConfig.key == "gcp_service_account_json").one()
    assert row.stored_value.startswith("enc:v1:")
    row = db_session.query(SystemConfig).filter(
        SystemConfig.key == "cf_api_token").one()
    assert row.stored_value.startswith("enc:v1:")


def test_save_config_rejects_bad_sa_json(db_session):
    with pytest.raises(ab.BlockError):
        ab.save_config(db_session, {"gcp_service_account_json": "{bad"}, "admin")
    with pytest.raises(ab.BlockError):
        ab.save_config(db_session, {"gcp_service_account_json": '{"a":1}'}, "admin")


def test_api_permissions_and_manual_block(client, db_session, cf_config, monkeypatch):
    h = login_headers(client)  # sys_admin：manage_system + block_ip
    resp = client.get("/api/settings/auto-block", headers=h)
    assert resp.status_code == 200
    data = resp.json()["data"]
    assert data["cf_api_token"] == "" and data["cf_api_token_set"] is True

    cf_client, _state = _cf_client()
    monkeypatch.setattr(ab, "get_channel",
                        lambda db, name, client=None, **kw: ab.CloudflareChannel(db, client=cf_client))
    resp = client.post("/api/blocklist/block", headers=h, json={
        "ip": "8.8.8.8", "channels": ["cloudflare"], "duration_hours": 24,
        "domain": "example.com"})
    assert resp.json()["code"] == 200
    resp = client.get("/api/blocklist", headers=h)
    assert resp.json()["data"]["active_count"] == 1
    # 内网 IP 手动封也被拒
    resp = client.post("/api/blocklist/block", headers=h, json={
        "ip": "192.168.0.9", "channels": ["cloudflare"]})
    assert resp.json()["code"] == 200
    assert resp.json()["data"]["results"][0]["status"] == "skipped"


def test_api_viewer_cannot_block(client, viewer_user):
    h = login_headers(client, "viewer", "ViewPass1")
    resp = client.post("/api/blocklist/block", headers=h, json={
        "ip": "8.8.8.8", "channels": ["cloudflare"]})
    assert resp.status_code == 403
    resp = client.get("/api/settings/auto-block", headers=h)
    assert resp.status_code == 403


def test_manual_mode_pending_then_confirm(db_session, cf_config):
    client, state = _cf_client()
    results = ab.block_ip(db_session, "8.8.8.8", ["cloudflare"], domain="example.com",
                          duration_hours=24, mode="manual", client=client)
    assert results[0]["status"] == "pending"
    assert _cf_ips(state) == []  # 不调 API
    entry = db_session.query(BlocklistEntry).one()
    # 开关关时确认被拒
    out = ab.confirm_entry(db_session, entry, operator="admin", client=client)
    assert out["status"] == "pending" and "开关" in out["message"]
    assert _cf_ips(state) == []
    # 开开关后确认执行
    ab.set_enabled(db_session, True, "admin")
    out = ab.confirm_entry(db_session, entry, operator="confirmer", client=client)
    assert out["status"] == "active"
    assert _cf_ips(state) == ["8.8.8.8"]
    assert entry.operator == "confirmer"


def test_manual_mode_reject_no_api(db_session, cf_config):
    client, state = _cf_client()
    ab.block_ip(db_session, "8.8.4.4", ["cloudflare"], domain="example.com", mode="manual", client=client)
    entry = db_session.query(BlocklistEntry).one()
    out = ab.reject_entry(db_session, entry, operator="admin")
    assert out["status"] == "rejected"
    assert _cf_ips(state) == []


def test_rule_manual_mode_creates_pending_even_switch_off(db_session, cf_config, monkeypatch):
    from app.services.rule_executor import RuleExecutor
    mock_client, state = _cf_client()
    monkeypatch.setattr(ab, "get_channel",
                        lambda db, name, client=None, **kw: ab.CloudflareChannel(db, client=mock_client))
    action = {"type": "auto_block", "channels": ["cloudflare"], "mode": "manual",
              "duration_hours": 24, "severity": "high", "_rule_name": "r1"}
    executor = RuleExecutor(db_session)
    assert executor.process_actions([action], [{"src_ip": "8.8.8.8", "server_name": "example.com"}]) == 1
    assert db_session.query(BlocklistEntry).one().status == "pending"
    assert _cf_ips(state) == []


# ── CF 多域名（同账号多个特定域名） ──────────────────────────────────

def _cf_multi_client(fail_zones=None):
    state = {"zones": {}, "fail": set(fail_zones or [])}

    def handler(request):
        path = request.url.path
        parts = path.split("/")  # ['', 'client', 'v4', 'zones', zone, ...]
        zone = parts[4] if len(parts) > 4 else ""
        if zone in state["fail"]:
            return httpx.Response(403, json={
                "success": False,
                "errors": [{"code": 10000, "message": "Authentication error"}]})
        rules = state["zones"].setdefault(zone, [])
        if len(parts) == 5 and request.method == "GET":
            return httpx.Response(200, json={"success": True,
                                             "result": {"name": f"{zone}.example.com"}})
        if "entrypoint" in path:
            return httpx.Response(200, json={"success": True, "result": {
                "id": f"rs-{zone}", "rules": rules}})
        if path.endswith("/rules") and request.method == "POST":
            body = json.loads(request.content)
            rule = {"id": f"{zone}-rule{len(rules) + 1}", **body}
            rules.append(rule)
            return httpx.Response(200, json={"success": True, "result": rule})
        if "/rules/" in path and request.method == "PATCH":
            rid = path.rsplit("/", 1)[-1]
            for r in rules:
                if r["id"] == rid:
                    r.update(json.loads(request.content))
            return httpx.Response(200, json={"success": True, "result": {}})
        if "/rules/" in path and request.method == "DELETE":
            rid = path.rsplit("/", 1)[-1]
            state["zones"][zone] = [r for r in rules if r["id"] != rid]
            return httpx.Response(200, json={"success": True, "result": {}})
        return httpx.Response(404, json={"success": False, "errors": []})

    return httpx.Client(transport=httpx.MockTransport(handler)), state


def _zone_ips(state, zone):
    ips = []
    for r in state["zones"].get(zone, []):
        ips.extend(ab.CloudflareChannel._parse_ips(r["expression"]))
    return ips


@pytest.fixture()
def cf_multi_config(db_session):
    _set(db_session, "cf_api_token", "cf-secret-token")
    ab.save_config(db_session, {"cf_zone_ids": [
        {"name": "a.example.com", "zone_id": "zoneA"},
        {"name": "b.example.com", "zone_id": "zoneB"},
    ]}, "admin")


def test_cf_block_only_attack_domain_zone(db_session, cf_multi_config):
    client, state = _cf_multi_client()
    results = ab.block_ip(db_session, "8.8.8.8", ["cloudflare"],
                          domain="a.example.com",
                          duration_hours=24, client=client)
    assert results[0]["status"] == "active"
    assert _zone_ips(state, "zoneA") == ["8.8.8.8"]
    assert _zone_ips(state, "zoneB") == []  # 其他域名不下发
    entry = db_session.query(BlocklistEntry).one()
    assert entry.domain == "a.example.com"
    ref = json.loads(entry.external_ref)
    assert [z["zone_id"] for z in ref["zones"]] == ["zoneA"]
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "removed"
    assert _zone_ips(state, "zoneA") == [] and _zone_ips(state, "zoneB") == []


def test_cf_subdomain_matches_parent_zone(db_session, cf_multi_config):
    client, state = _cf_multi_client()
    # 大小写/尾点/端口归一化 + 子域名父域匹配
    results = ab.block_ip(db_session, "8.8.8.8", ["cloudflare"],
                          domain="WWW.A.Example.COM.:8443", client=client)
    assert results[0]["status"] == "active"
    assert _zone_ips(state, "zoneA") == ["8.8.8.8"]
    assert _zone_ips(state, "zoneB") == []
    entry = db_session.query(BlocklistEntry).one()
    assert entry.domain == "www.a.example.com"


def test_cf_empty_or_unconfigured_domain_not_blocked(
        db_session, cf_multi_config, gcp_config):
    cf_client, state = _cf_multi_client()
    gcp_client, gcp_state = _gcp_client()
    # 空域名：CF 不下发落 failed 写明原因（GCP 照常在下方单独验）
    results = ab.block_ip(db_session, "8.8.8.8", ["cloudflare"],
                          domain="", client=cf_client)
    assert results[0]["status"] == "failed"
    assert "攻击域名为空" in results[0]["message"]
    assert state["zones"] == {}
    entry = db_session.query(BlocklistEntry).filter(
        BlocklistEntry.channel == "cloudflare").one()
    assert entry.status == "failed" and "攻击域名为空" in entry.error
    # 未配置域名：同样不下发
    results = ab.block_ip(db_session, "8.8.4.4", ["cloudflare"],
                          domain="other.example.org", client=cf_client)
    assert results[0]["status"] == "failed"
    assert "Zone" in results[0]["message"]
    assert not any(state["zones"].values())  # 未向任何 Zone 下发规则
    # GCP 不受域名影响
    results = ab.block_ip(db_session, "1.1.1.1", ["gcp"], domain="",
                          client=gcp_client)
    assert results[0]["status"] == "active"
    assert [r for r in gcp_state["rules"] if r["action"] == "deny"]


def test_cf_manual_pending_empty_domain_confirm_with_domain(
        db_session, cf_multi_config):
    client, state = _cf_multi_client()
    results = ab.block_ip(db_session, "8.8.8.8", ["cloudflare"],
                          domain="", mode="manual", client=client)
    assert results[0]["status"] == "pending"
    assert "攻击域名为空" in results[0]["message"]
    entry = db_session.query(BlocklistEntry).one()
    assert entry.status == "pending" and "攻击域名为空" in entry.error
    assert state["zones"] == {}
    ab.set_enabled(db_session, True, "admin")
    # 确认时改选域名，只封该域名 Zone
    out = ab.confirm_entry(db_session, entry, operator="admin",
                           domain="b.example.com", client=client)
    assert out["status"] == "active"
    assert entry.domain == "b.example.com"
    assert _zone_ips(state, "zoneB") == ["8.8.8.8"]
    assert _zone_ips(state, "zoneA") == []


def test_cf_rule_empty_domain_failed_telegram_reason(
        db_session, cf_multi_config, monkeypatch):
    from app.services.rule_executor import RuleExecutor
    mock_client, state = _cf_multi_client()
    monkeypatch.setattr(ab, "get_channel",
                        lambda db, name, client=None, **kw: ab.CloudflareChannel(db, client=mock_client))
    ab.set_enabled(db_session, True, "admin")
    action = {"type": "auto_block", "channels": ["cloudflare"], "mode": "auto",
              "duration_hours": 24, "severity": "high", "_rule_name": "r1"}
    executor = RuleExecutor(db_session)
    assert executor.process_actions(
        [action], [{"src_ip": "8.8.8.8", "server_name": ""}]) == 0
    assert state["zones"] == {}  # 不误封任何域名
    outcome = executor._block_results["8.8.8.8"][0]
    assert outcome["status"] == "failed"
    assert "攻击域名为空" in outcome["message"]  # Telegram 附带此原因
    entry = db_session.query(BlocklistEntry).one()
    assert entry.status == "failed" and "攻击域名为空" in entry.error


def test_cf_old_multi_zone_entry_unblock_compat(db_session, cf_multi_config):
    client, state = _cf_multi_client()
    # 旧语义记录：external_ref 含两个 Zone、domain 为空，两边都已封
    for zone in ("zoneA", "zoneB"):
        ab.CloudflareChannel(db_session, client=client)._sync(zone, ["8.8.8.8"])
    entry = BlocklistEntry(
        ip="8.8.8.8", channel="cloudflare", domain="", status="active",
        external_ref=json.dumps({"zones": [
            {"name": "a.example.com", "zone_id": "zoneA"},
            {"name": "b.example.com", "zone_id": "zoneB"}]}))
    db_session.add(entry)
    db_session.commit()
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "removed"
    assert _zone_ips(state, "zoneA") == [] and _zone_ips(state, "zoneB") == []


def test_cf_legacy_single_zone_no_domain_not_blocked(db_session):
    _set(db_session, "cf_api_token", "cf-secret-token")
    _set(db_session, "cf_zone_id", "zone1")
    state = ab.config_state(db_session)
    assert state["cf_zones"] == [{"name": "", "zone_id": "zone1"}]
    client, cf_state = _cf_client()
    # 旧单 Zone 无域名映射：匹配不到攻击域名，不误封
    results = ab.block_ip(db_session, "8.8.8.8", ["cloudflare"],
                          domain="example.com", client=client)
    assert results[0]["status"] == "failed"
    assert "Zone" in results[0]["message"]
    assert _cf_ips(cf_state) == []


def test_cf_save_zones_syncs_legacy_and_validates(db_session):
    ab.save_config(db_session, {"cf_zone_ids": [
        {"name": "A.Example.COM.", "zone_id": "zoneA"},
        {"name": "a.example.com", "zone_id": "zoneA"},
        {"name": "", "zone_id": ""},
    ]}, "admin")
    assert ab.cf_zones(db_session) == [{"name": "a.example.com", "zone_id": "zoneA"}]
    assert ab.config_state(db_session)["cf_zone_id"] == "zoneA"
    with pytest.raises(ab.BlockError):
        ab.save_config(db_session, {"cf_zone_ids": [{"name": "x.example.com", "zone_id": ""}]}, "admin")
    with pytest.raises(ab.BlockError):
        ab.save_config(db_session, {"cf_zone_ids": [{"name": "a.example.com", "zone_id": "bad/id"}]}, "admin")
    # 域名必填且须为域名本身，备注不收
    with pytest.raises(ab.BlockError):
        ab.save_config(db_session, {"cf_zone_ids": [{"name": "", "zone_id": "zoneA"}]}, "admin")
    with pytest.raises(ab.BlockError):
        ab.save_config(db_session, {"cf_zone_ids": [{"name": "主站备注", "zone_id": "zoneA"}]}, "admin")


def test_cf_test_connection_per_zone(db_session, cf_multi_config):
    client, state = _cf_multi_client(fail_zones={"zoneB"})
    channel = ab.CloudflareChannel(db_session, client=client)
    with pytest.raises(ab.BlockError) as exc:
        channel.test_connection()
    assert "a.example.com" in str(exc.value) and "b.example.com" in str(exc.value)
    state["fail"].clear()
    message = channel.test_connection()
    assert "zoneA.example.com" in message and "zoneB.example.com" in message


def test_cf_renew_only_own_zone_and_self_heals(db_session, cf_multi_config):
    client, state = _cf_multi_client()
    ab.block_ip(db_session, "8.8.8.8", ["cloudflare"], domain="a.example.com",
                duration_hours=1, client=client)
    # 人工把 zoneA 规则表达式改空
    state["zones"]["zoneA"][0]["expression"] = "(ip.src in {})"
    assert _zone_ips(state, "zoneA") == []
    entry = db_session.query(BlocklistEntry).one()
    out = ab.renew_entry(db_session, entry, duration_hours=24, client=client)
    assert out["status"] == "active"
    assert _zone_ips(state, "zoneA") == ["8.8.8.8"]  # 自愈补回
    assert _zone_ips(state, "zoneB") == []  # 续期不串其他域名


# ── 统一封堵入口：脚本渠道 ──────────────────────────────────────────

def _make_script(db, name="封堵脚本", content="print('blocked')"):
    from app.models.script import Script
    script = Script(name=name, script_type="python", content=content,
                    is_active=True)
    db.add(script)
    db.commit()
    return script


def _enable_script_execution(db):
    _set(db, "script_execution_enabled", "true")


def test_script_channel_lands_ledger(db_session):
    _enable_script_execution(db_session)
    script = _make_script(db_session)
    results = ab.block_ip(db_session, "8.8.8.8", ["script"],
                          domain="a.example.com", duration_hours=24,
                          script_id=script.id, operator="admin")
    assert results[0]["status"] == "active"
    entry = db_session.query(BlocklistEntry).one()
    assert entry.channel == "script" and entry.domain == "a.example.com"
    ref = json.loads(entry.external_ref)
    assert ref["script_id"] == script.id
    assert ref["script_name"] == "封堵脚本"
    assert ref["exit_code"] == 0 and "blocked" in ref["output"]


def test_script_channel_failure_retry_and_gate(db_session):
    script = _make_script(db_session, content="raise SystemExit(3)")
    _set(db_session, "script_execution_enabled", "false")
    # 脚本执行开关关：落 failed 写明原因
    results = ab.block_ip(db_session, "8.8.8.8", ["script"],
                          script_id=script.id, operator="admin")
    assert results[0]["status"] == "failed"
    assert "脚本执行功能未开启" in results[0]["message"]
    entry = db_session.query(BlocklistEntry).one()
    assert entry.status == "failed"
    # 开开关后重试：脚本本身失败仍 failed，exit_code 入台账
    _enable_script_execution(db_session)
    out = ab.retry_entry(db_session, entry, operator="admin")
    assert out["status"] == "failed" and "exit_code=3" in out["message"]
    assert json.loads(entry.external_ref)["exit_code"] == 3
    # 修好脚本后重试成功
    script.content = "print('ok')"
    db_session.commit()
    out = ab.retry_entry(db_session, entry, operator="admin")
    assert out["status"] == "active"


def test_script_channel_expire_marks_needs_manual(db_session):
    _enable_script_execution(db_session)
    script = _make_script(db_session)
    ab.block_ip(db_session, "8.8.8.8", ["script"], duration_hours=1,
                script_id=script.id, operator="admin")
    entry = db_session.query(BlocklistEntry).one()
    entry.expires_at = local_now() - timedelta(minutes=1)
    db_session.commit()
    out = ab.expire_due_blocks(db_session)
    assert out == {"expired": 1, "failed": 0}
    assert entry.status == "expired"
    assert "无自动解封" in entry.error and "人工" in entry.error


def test_script_rule_action_switches(db_session):
    from app.services.rule_executor import RuleExecutor
    db_session.add(DomainAsset(domain="example.com", allow_auto_block=True))
    db_session.commit()
    _enable_script_execution(db_session)
    script = _make_script(db_session)
    action = {"type": "auto_block", "channels": ["script"], "mode": "auto",
              "script_id": script.id, "duration_hours": 24,
              "severity": "high", "_rule_name": "r1"}
    executor = RuleExecutor(db_session)
    # 封堵总开关关不影响脚本渠道（受脚本执行开关）
    assert executor.process_actions(
        [action], [{"src_ip": "8.8.8.8", "server_name": "a.example.com"}]) == 1
    entry = db_session.query(BlocklistEntry).one()
    assert entry.channel == "script" and entry.status == "active"
    # manual 模式生成 pending，确认不受封堵总开关限制
    action2 = dict(action, mode="manual")
    assert executor.process_actions(
        [action2], [{"src_ip": "8.8.4.4", "server_name": "a.example.com"}]) == 1
    pending = db_session.query(BlocklistEntry).filter(
        BlocklistEntry.status == "pending").one()
    out = ab.confirm_entry(db_session, pending, operator="admin")
    assert out["status"] == "active"


def test_legacy_execute_block_reuses_ledger(client, db_session):
    _enable_script_execution(db_session)
    script = _make_script(db_session)
    h = login_headers(client)
    resp = client.post("/api/inspect/block", headers=h, json={
        "script_id": script.id,
        "targets": [{"ip": "8.8.8.8", "env": {"TARGET_DOMAIN": "a.example.com"}}]})
    assert resp.status_code == 200, resp.text
    result = resp.json()["data"]["results"][0]
    assert result["exit_code"] == 0 and result["status"] == "active"
    entry = db_session.query(BlocklistEntry).one()
    assert entry.channel == "script" and entry.domain == "a.example.com"


def _gcp_diag_client(aggregated_items, aggregated_status=200):
    def handler(request):
        path = request.url.path
        if path.endswith("/token"):
            return httpx.Response(200, json={"access_token": "tok"})
        if path.endswith("/aggregated/firewallPolicies"):
            if aggregated_status != 200:
                return httpx.Response(aggregated_status,
                                      json={"error": {"message": "denied"}})
            return httpx.Response(200, json={"items": aggregated_items})
        return httpx.Response(404, json={"error": {"message": "not found"}})
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_gcp_test_404_policy_in_region_hint(db_session, gcp_config):
    client = _gcp_diag_client(
        {"regions/asia-east1": {"firewallPolicies": [{"name": "pol1"}]}})
    ch = ab.GcpFirewallChannel(db_session, client=client)
    with pytest.raises(ab.BlockError) as ei:
        ch.test_connection()
    assert "asia-east1" in str(ei.value) and "策略区域" in str(ei.value)


def test_gcp_test_404_lists_existing_policies(db_session, gcp_config):
    client = _gcp_diag_client(
        {"global": {"firewallPolicies": [{"name": "other-pol"}]}})
    ch = ab.GcpFirewallChannel(db_session, client=client)
    with pytest.raises(ab.BlockError) as ei:
        ch.test_connection()
    msg = str(ei.value)
    assert "other-pol" in msg and "经典 VPC 防火墙规则" in msg


def test_gcp_test_404_list_forbidden_reports_permission(db_session, gcp_config):
    client = _gcp_diag_client({}, aggregated_status=403)
    ch = ab.GcpFirewallChannel(db_session, client=client)
    with pytest.raises(ab.BlockError) as ei:
        ch.test_connection()
    assert "compute.firewallPolicies.get/list" in str(ei.value)


def test_gcp_config_trim_and_test_ok(db_session, gcp_config):
    _set(db_session, "gcp_project_id", "  proj1 ")
    _set(db_session, "gcp_firewall_policy_name", " pol1\t")
    _set(db_session, "gcp_firewall_region", "  ")
    client, _ = _gcp_client()
    ch = ab.GcpFirewallChannel(db_session, client=client)
    assert (ch.project_id, ch.policy_name, ch.region) == ("proj1", "pol1", "")
    assert "连接正常" in ch.test_connection()


def _gcp_classic_client():
    state = {"rule": {"name": "deny", "direction": "INGRESS",
                      "denied": [{"IPProtocol": "all"}],
                      "network": "https://www.googleapis.com/compute/v1/"
                                 "projects/proj1/global/networks/default",
                      "sourceRanges": ["5.5.5.5/32"]}}

    def handler(request):
        path = request.url.path
        if path.endswith("/token"):
            return httpx.Response(200, json={"access_token": "tok"})
        if path.endswith("/global/firewalls/deny"):
            if request.method == "GET":
                return httpx.Response(200, json=state["rule"])
            if request.method == "PATCH":
                state["rule"]["sourceRanges"] = \
                    json.loads(request.content)["sourceRanges"]
                return httpx.Response(200, json={"name": "op"})
        if path.endswith("/global/firewalls") and request.method == "GET":
            items = [state["rule"]] + list(state.get("extra_rules") or [])
            return httpx.Response(200, json={"items": items})
        if path.endswith("/aggregated/firewallPolicies"):
            return httpx.Response(200, json={"items": {}})
        return httpx.Response(404, json={"error": {"message": "not found"}})

    return httpx.Client(transport=httpx.MockTransport(handler)), state


@pytest.fixture()
def gcp_classic_config(db_session, gcp_config):
    _set(db_session, "gcp_firewall_type", "classic")
    _set(db_session, "gcp_firewall_policy_name", "deny")


def test_gcp_classic_block_unblock_dedupe(db_session, gcp_classic_config):
    client, state = _gcp_classic_client()
    results = ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    assert results[0]["status"] == "active"
    assert state["rule"]["sourceRanges"] == ["5.5.5.5/32", "1.1.1.1/32"]
    entry = db_session.query(BlocklistEntry).one()
    assert entry.external_ref == "classic:deny:1.1.1.1:added"
    # 去重：已在 sourceRanges 直接成功不重复加
    ch = ab.GcpFirewallChannel(db_session, client=client)
    assert ch.block("1.1.1.1") == "classic:deny:1.1.1.1:added"
    assert state["rule"]["sourceRanges"].count("1.1.1.1/32") == 1
    assert "经典防火墙规则「deny」" in ch.test_connection()
    # 改回 policy 模式后旧台账仍按 classic 记录解封
    _set(db_session, "gcp_firewall_type", "policy")
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "removed"
    assert state["rule"]["sourceRanges"] == ["5.5.5.5/32"]


def test_gcp_policy_404_hints_classic(db_session, gcp_config):
    _set(db_session, "gcp_firewall_policy_name", "deny")
    client, _ = _gcp_classic_client()
    ch = ab.GcpFirewallChannel(db_session, client=client)
    with pytest.raises(ab.BlockError) as ei:
        ch.test_connection()
    assert "经典防火墙规则」模式" in str(ei.value)


def _gcp_forbidden_client(perm, resource):
    def handler(request):
        if request.url.path.endswith("/token"):
            return httpx.Response(200, json={"access_token": "tok"})
        return httpx.Response(403, json={"error": {"message":
            f"Required '{perm}' permission for '{resource}'"}})
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_gcp_classic_403_permission_hint(db_session, gcp_classic_config):
    client = _gcp_forbidden_client(
        "compute.firewalls.get",
        "projects/proj1/global/firewalls/deny")
    ch = ab.GcpFirewallChannel(db_session, client=client)
    with pytest.raises(ab.BlockError) as ei:
        ch.test_connection()
    msg = str(ei.value)
    assert "compute.firewalls.get" in msg
    assert "roles/compute.securityAdmin" in msg
    assert "compute.firewalls.get/update" in msg
    assert "get/update/list" not in msg


def test_gcp_policy_403_permission_hint(db_session, gcp_config):
    client = _gcp_forbidden_client(
        "compute.firewallPolicies.get",
        "projects/proj1/global/firewallPolicies/pol1")
    ch = ab.GcpFirewallChannel(db_session, client=client)
    with pytest.raises(ab.BlockError) as ei:
        ch.test_connection()
    msg = str(ei.value)
    assert "roles/compute.securityAdmin" in msg
    assert "compute.firewallPolicies.get/list/update" in msg


def test_saved_sa_json_not_visible_anywhere(client, db_session, gcp_config):
    h = login_headers(client)
    for url in ("/api/settings/auto-block", "/api/settings/config"):
        resp = client.get(url, headers=h)
        assert resp.status_code == 200, resp.text
        assert "private_key" not in resp.text
        assert "BEGIN PRIVATE KEY" not in resp.text
        assert "sa@proj.iam.gserviceaccount.com" not in resp.text


def _cf_auto_client(with_deny=True):
    state = {"rules": ([{"id": "deny1", "action": "block", "enabled": True,
                         "description": "deny",
                         "expression": "(ip.src in {5.5.5.5})"}]
                       if with_deny else []),
             "zone_queries": [], "patch_bodies": []}

    def handler(request):
        path = request.url.path
        if path.endswith("/zones") and request.method == "GET":
            name = request.url.params.get("name", "")
            state["zone_queries"].append(name)
            if name == "example.com":
                return httpx.Response(200, json={"success": True, "result": [
                    {"id": "zone1", "name": "example.com"}]})
            return httpx.Response(200, json={"success": True, "result": []})
        if "entrypoint" in path:
            return httpx.Response(200, json={"success": True, "result": {
                "id": "rs1", "rules": state["rules"]}})
        if "/rulesets/rs1/rules/" in path and request.method == "PATCH":
            rid = path.rsplit("/", 1)[-1]
            body = json.loads(request.content)
            state.setdefault("patch_bodies", []).append(body)
            for r in state["rules"]:
                if r["id"] == rid:
                    r.update(body)
            return httpx.Response(200, json={"success": True, "result": {}})
        if path.endswith("/rulesets/rs1/rules") and request.method == "POST":
            body = json.loads(request.content)
            rule = {"id": f"rule{len(state['rules']) + 1}", **body}
            state["rules"].append(rule)
            return httpx.Response(200, json={"success": True, "result": rule})
        if "/rulesets/rs1/rules/" in path and request.method == "DELETE":
            rid = path.rsplit("/", 1)[-1]
            state["rules"] = [r for r in state["rules"] if r["id"] != rid]
            return httpx.Response(200, json={"success": True, "result": {}})
        return httpx.Response(404, json={"success": False, "errors": []})

    return httpx.Client(transport=httpx.MockTransport(handler)), state


def test_cf_no_mapping_auto_zone_and_deny_rule(db_session):
    _set(db_session, "cf_api_token", "cf-secret-token")
    client, state = _cf_auto_client(with_deny=True)
    results = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                          domain="a.b.example.com", client=client)
    assert results[0]["status"] == "active", results
    assert state["zone_queries"] == ["a.b.example.com", "b.example.com",
                                     "example.com"]
    expr = state["rules"][0]["expression"]
    assert "1.1.1.1" in expr and "5.5.5.5" in expr
    # CF 更新规则 body 必带 action，只带 expression 会 400
    assert state["patch_bodies"][0]["action"] == "block"
    assert state["patch_bodies"][0]["description"] == "deny"
    assert state["patch_bodies"][0]["enabled"] is True
    entry = db_session.query(BlocklistEntry).one()
    # 同名纯形态规则由平台接管同步，原有 IP 保留
    assert '"source": "platform"' in entry.external_ref
    assert '"rule_name": "deny"' in entry.external_ref
    assert "example.com Zone「deny」规则（ID deny1）" in results[0]["message"]
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "removed"
    assert "1.1.1.1" not in state["rules"][0]["expression"]
    assert "5.5.5.5" in state["rules"][0]["expression"]


def test_cf_no_deny_creates_deny_rule_and_reuses_it(db_session):
    _set(db_session, "cf_api_token", "cf-secret-token")
    client, state = _cf_auto_client(with_deny=False)
    results = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                          domain="example.com", client=client)
    assert results[0]["status"] == "active", results
    # 无 deny 时平台新建的规则就叫 deny、置顶，用户能在 CF 后台找到
    assert len(state["rules"]) == 1
    rule = state["rules"][0]
    assert rule["description"] == "deny"
    assert rule["position"] == {"index": 1}
    assert _cf_ips(state) == ["1.1.1.1"]
    assert "example.com Zone「deny」规则" in results[0]["message"]
    entry = db_session.query(BlocklistEntry).one()
    assert '"source": "platform"' in entry.external_ref
    assert '"rule_name": "deny"' in entry.external_ref
    # 后续封堵继续往这条 deny 加 IP，不再新建规则
    results = ab.block_ip(db_session, "2.2.2.2", ["cloudflare"],
                          domain="example.com", client=client)
    assert results[0]["status"] == "active", results
    assert len(state["rules"]) == 1
    assert sorted(_cf_ips(state)) == ["1.1.1.1", "2.2.2.2"]
    # 解封只摘自己，deny 规则与另一个 IP 保留
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "removed"
    assert _cf_ips(state) == ["2.2.2.2"]
    assert state["rules"][0]["description"] == "deny"


def test_cf_legacy_platform_rule_renamed_to_deny(db_session):
    _set(db_session, "cf_api_token", "cf-secret-token")
    client, state = _cf_auto_client(with_deny=False)
    state["rules"].append({
        "id": "legacy1", "action": "block", "enabled": True,
        "description": "security-dashboard 自动封堵",
        "expression": "(ip.src in {5.5.5.5})"})
    results = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                          domain="example.com", client=client)
    assert results[0]["status"] == "active", results
    # 旧规则原地改名 deny，不另建第二条，旧 IP 保留
    assert len(state["rules"]) == 1
    assert state["rules"][0]["id"] == "legacy1"
    assert state["rules"][0]["description"] == "deny"
    assert sorted(_cf_ips(state)) == ["1.1.1.1", "5.5.5.5"]
    entry = db_session.query(BlocklistEntry).one()
    assert '"rule_name": "deny"' in entry.external_ref
    assert "example.com Zone「deny」规则（ID legacy1）" in results[0]["message"]


def test_cf_zone_not_found_error(db_session):
    _set(db_session, "cf_api_token", "cf-secret-token")
    client, _state = _cf_auto_client()
    results = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                          domain="a.other.org", client=client)
    assert results[0]["status"] == "failed"
    assert "a.other.org" in results[0]["message"]
    assert "Zone Read" in results[0]["message"]


def test_epoch_ms_to_local_is_beijing():
    from datetime import datetime, timezone
    from app.utils.timezone import epoch_ms_to_local
    # 2026-12-30 19:44:24 Asia/Shanghai == 11:44:24 UTC
    epoch_ms = datetime(2026, 12, 30, 11, 44, 24,
                        tzinfo=timezone.utc).timestamp() * 1000
    assert epoch_ms_to_local(epoch_ms) == datetime(2026, 12, 30, 19, 44, 24)
    assert epoch_ms_to_local(None) is None


def _cf_zone_diag_client(visible=None, list_status=200):
    def handler(request):
        path = request.url.path
        if path.endswith("/zones") and request.method == "GET":
            if "name" in request.url.params:
                return httpx.Response(200, json={"success": True, "result": []})
            if list_status >= 400:
                return httpx.Response(list_status, json={
                    "success": False,
                    "errors": [{"message": "Authentication error"}]})
            return httpx.Response(200, json={"success": True, "result": [
                {"id": f"z{i}", "name": n}
                for i, n in enumerate(visible or [])]})
        return httpx.Response(404, json={"success": False, "errors": []})
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_cf_zone_not_found_lists_visible_zones(db_session):
    _set(db_session, "cf_api_token", "cf-secret-token")
    client = _cf_zone_diag_client(visible=["moonpaym.com", "other.com"])
    results = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                          domain="20kpaym.com", client=client)
    msg = results[0]["message"]
    assert results[0]["status"] == "failed"
    assert "Token 当前可见 Zone：moonpaym.com、other.com（共 2 个）" in msg
    assert "Zone Resources" in msg and "All zones" in msg


def test_cf_zone_not_found_empty_visible(db_session):
    _set(db_session, "cf_api_token", "cf-secret-token")
    client = _cf_zone_diag_client(visible=[])
    results = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                          domain="20kpaym.com", client=client)
    assert "可见 Zone 为空" in results[0]["message"]


def test_cf_zone_list_403_hint(db_session):
    _set(db_session, "cf_api_token", "cf-secret-token")
    client = _cf_zone_diag_client(list_status=403)
    results = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                          domain="20kpaym.com", client=client)
    msg = results[0]["message"]
    assert "403" in msg and "缺 Zone Read" in msg


def test_cf_domain_normalization_variants(db_session):
    _set(db_session, "cf_api_token", "cf-secret-token")
    for raw in ("WWW.Example.COM.", "https://www.example.com:8443/login",
                "example.com:443", "Example.COM"):
        client, state = _cf_auto_client()
        ch = ab.CloudflareChannel(db_session, client=client)
        zone = ch._resolve_zone(raw)
        assert zone == {"name": "example.com", "zone_id": "zone1"}, raw


def test_cf_deny_gaf_allow_rule_not_matched_creates_deny(db_session):
    """deny_gaf 是加白规则：近似名绝不匹配，平台另建 deny block。"""
    _set(db_session, "cf_api_token", "cf-secret-token")
    client, state = _cf_auto_client(with_deny=False)
    state["rules"].append({
        "id": "gaf1", "action": "block", "enabled": True,
        "description": "deny_gaf",
        "expression": '(http.host eq "example.com" and '
                      'not ip.src in {5.5.5.5})'})
    results = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                          domain="example.com", client=client)
    assert results[0]["status"] == "active", results
    gaf = [r for r in state["rules"] if r["description"] == "deny_gaf"][0]
    assert "1.1.1.1" not in gaf["expression"]  # 攻击 IP 没被加白
    deny = [r for r in state["rules"] if r["description"] == "deny"]
    assert len(deny) == 1 and deny[0]["action"] == "block"
    assert "1.1.1.1" in deny[0]["expression"]


def test_cf_exact_name_negated_set_rejected(db_session):
    """完全同名但表达式 not ip.src in {...} 取反/加白语义：拒绝写入。"""
    _set(db_session, "cf_api_token", "cf-secret-token")
    client, state = _cf_auto_client(with_deny=False)
    state["rules"].append({
        "id": "gaf1", "action": "block", "enabled": True,
        "description": "Deny",
        "expression": '(http.host eq "example.com" and '
                      'not ip.src in {5.5.5.5})'})
    results = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                          domain="example.com", client=client)
    assert results[0]["status"] == "failed"
    assert "取反" in results[0]["message"]
    assert "加白" in results[0]["message"]
    assert len(state["rules"]) == 1  # 没新建同名规则
    assert "1.1.1.1" not in state["rules"][0]["expression"]


def test_cf_host_condition_positive_set_rejected(db_session):
    """host 复合条件 + 正向集合：拒绝写入（可能只对其他域名
    生效，写了报成功是假成功）；改纯形态或改规则名后重试。"""
    _set(db_session, "cf_api_token", "cf-secret-token")
    client, state = _cf_auto_client(with_deny=False)
    state["rules"].append({
        "id": "deny1", "action": "block", "enabled": True,
        "description": "deny",
        "expression": '(http.host eq "example.com" and '
                      'ip.src in {5.5.5.5})'})
    results = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                          domain="example.com", client=client)
    assert results[0]["status"] == "failed", results
    assert "纯 IP 集合" in results[0]["message"]
    assert "1.1.1.1" not in state["rules"][0]["expression"]
    assert len(state["rules"]) == 1  # 没新建同名规则绕过


def test_cf_custom_rule_name_exact_match(db_session):
    """自定义规则名只认完全同名 block；大小写变体算同名。"""
    _set(db_session, "cf_api_token", "cf-secret-token")
    _set(db_session, "cf_rule_name", "block_attackers")
    client, state = _cf_auto_client(with_deny=False)
    state["rules"].extend([
        {"id": "gaf1", "action": "skip", "enabled": True,
         "description": "deny_gaf", "expression": "(ip.src in {5.5.5.5})"},
        {"id": "custom1", "action": "block", "enabled": True,
         "description": " Block_Attackers ",
         "expression": "(ip.src in {6.6.6.6})"},
    ])
    results = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                          domain="example.com", client=client)
    assert results[0]["status"] == "active", results
    custom = [r for r in state["rules"] if r["id"] == "custom1"][0]
    assert "1.1.1.1" in custom["expression"]
    assert "1.1.1.1" not in state["rules"][0]["expression"]
    # 同名纯形态规则由平台接管同步并改名为配置名，落点按配置名报
    assert "example.com Zone「block_attackers」规则" in results[0]["message"]


def test_cf_custom_rule_name_created_when_absent(db_session):
    _set(db_session, "cf_api_token", "cf-secret-token")
    _set(db_session, "cf_rule_name", "block_attackers")
    client, state = _cf_auto_client(with_deny=False)
    results = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                          domain="example.com", client=client)
    assert results[0]["status"] == "active", results
    assert state["rules"][0]["description"] == "block_attackers"
    assert state["rules"][0]["action"] == "block"
    assert "Zone「block_attackers」规则" in results[0]["message"]


def test_cf_unblock_misadded_deny_gaf_by_recorded_rule_id(db_session):
    """存量误加进 deny_gaf 的 IP：解封按台账 rule_id 精确移除。"""
    _set(db_session, "cf_api_token", "cf-secret-token")
    client, state = _cf_auto_client(with_deny=False)
    state["rules"].append({
        "id": "gaf1", "action": "skip", "enabled": True,
        "description": "deny_gaf",
        "expression": "(ip.src in {1.1.1.1 5.5.5.5})"})
    entry = BlocklistEntry(
        ip="1.1.1.1", channel="cloudflare", status="active",
        domain="example.com",
        external_ref=json.dumps({"zones": [{
            "name": "example.com", "zone_id": "zone1",
            "rule_ids": "gaf1", "rule_name": "deny_gaf",
            "source": "deny"}]}))
    db_session.add(entry)
    db_session.commit()
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "removed"
    assert "1.1.1.1" not in state["rules"][0]["expression"]
    assert "5.5.5.5" in state["rules"][0]["expression"]


# ── GCP 规则所有权（第二轮复审整改） ─────────────────────────────

def test_gcp_manual_deny_rule_not_claimed_or_deleted(db_session, gcp_config):
    """预置人工 deny 规则（含多 IP）：封堵记外部已拦截、不认领
    priority，解封全程人工规则原样保留。"""
    client, state = _gcp_client()
    manual = {"priority": 500, "action": "deny", "direction": "INGRESS",
              "description": "运维手工封堵",
              "match": {"srcIpRanges": ["1.1.1.1/32", "5.5.5.5/32",
                                        "6.6.6.6/32"]}}
    state["rules"].append(manual)
    results = ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    assert results[0]["status"] == "active"
    assert "外部规则已拦截" in results[0]["message"]
    entry = db_session.query(BlocklistEntry).one()
    # 不认领人工 priority（external_ref 不是 "500"），且没新建平台规则
    assert entry.external_ref.startswith("external:")
    assert entry.external_ref != "500"
    assert [r for r in state["rules"] if r["action"] == "deny"] == [manual]
    # 解封只结台账，人工规则（含其他 IP）全程保留
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "removed"
    assert manual in state["rules"]
    assert manual["match"]["srcIpRanges"] == ["1.1.1.1/32", "5.5.5.5/32",
                                              "6.6.6.6/32"]


def test_gcp_manual_cidr_covering_ip_is_external(db_session, gcp_config):
    """人工 deny 网段覆盖目标 IP 同样记外部已拦截，不重复建规则。"""
    client, state = _gcp_client()
    state["rules"].append(
        {"priority": 600, "action": "deny", "direction": "INGRESS",
         "description": "手工网段封堵",
         "match": {"srcIpRanges": ["1.1.0.0/16"]}})
    results = ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    assert results[0]["status"] == "active"
    entry = db_session.query(BlocklistEntry).one()
    assert entry.external_ref.startswith("external:")
    assert len([r for r in state["rules"] if r["action"] == "deny"]) == 1


def test_gcp_disabled_or_egress_manual_rule_not_external(db_session, gcp_config):
    """停用/EGRESS 的人工 deny 不构成拦截，平台照常建自己的规则。"""
    client, state = _gcp_client()
    state["rules"].append(
        {"priority": 500, "action": "deny", "direction": "INGRESS",
         "disabled": True, "description": "已停用手工规则",
         "match": {"srcIpRanges": ["1.1.1.1/32"]}})
    state["rules"].append(
        {"priority": 501, "action": "deny", "direction": "EGRESS",
         "description": "出站手工规则",
         "match": {"srcIpRanges": ["1.1.1.1/32"]}})
    results = ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    assert results[0]["status"] == "active"
    entry = db_session.query(BlocklistEntry).one()
    assert entry.external_ref.isdigit()
    platform = [r for r in state["rules"]
                if (r.get("description") or "").startswith(
                    "security-dashboard 自动封堵")]
    assert len(platform) == 1
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "removed"
    # 只删平台规则，两条人工规则保留
    assert {r["priority"] for r in state["rules"]} == {1000, 500, 501}


def test_gcp_unblock_refuses_reused_priority(db_session, gcp_config):
    """priority 被人工规则复用（标记/IP 不符）：拒绝删除、标异常。"""
    client, state = _gcp_client()
    ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    entry = db_session.query(BlocklistEntry).one()
    priority = int(entry.external_ref)
    # 人工删掉平台规则并复用同一 priority 建了自己的多 IP 规则
    state["rules"] = [r for r in state["rules"] if r["priority"] != priority]
    manual = {"priority": priority, "action": "deny", "direction": "INGRESS",
              "description": "运维手工封堵",
              "match": {"srcIpRanges": ["5.5.5.5/32", "6.6.6.6/32"]}}
    state["rules"].append(manual)
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "active"  # 不假装已解
    assert "拒绝删除" in out["message"]
    assert manual in state["rules"]  # 人工规则没被删
    db_session.refresh(entry)
    assert entry.verify_status == "abnormal"
    assert "拒绝删除" in entry.verify_error
    assert entry.last_checked_at is not None
    assert "拒绝删除" in entry.error


def test_gcp_unblock_refuses_tampered_platform_rule(db_session, gcp_config):
    """平台规则被改（加了其他 IP / 改 action）：核验不过拒绝删除。"""
    client, state = _gcp_client()
    ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    entry = db_session.query(BlocklistEntry).one()
    rule = next(r for r in state["rules"]
                if str(r["priority"]) == entry.external_ref)
    rule["match"]["srcIpRanges"].append("5.5.5.5/32")
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "active"
    assert "srcIpRanges 不符" in out["message"]
    assert rule in state["rules"]
    db_session.refresh(entry)
    assert entry.verify_status == "abnormal"


def test_gcp_unblock_already_gone_is_idempotent(db_session, gcp_config):
    """平台规则已被人工删掉：解封视为已解，不报错。"""
    client, state = _gcp_client()
    ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    entry = db_session.query(BlocklistEntry).one()
    state["rules"] = [r for r in state["rules"]
                      if str(r["priority"]) != entry.external_ref]
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "removed"


def test_gcp_classic_manual_ip_not_removed_on_unblock(
        db_session, gcp_classic_config):
    """经典模式预置人工 IP：记外部已拦截，解封不摘人工 IP。"""
    client, state = _gcp_classic_client()
    state["rule"]["sourceRanges"] = ["5.5.5.5/32", "1.1.1.1/32"]
    results = ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    assert results[0]["status"] == "active"
    assert "外部规则已拦截" in results[0]["message"]
    entry = db_session.query(BlocklistEntry).one()
    assert entry.external_ref == "classic:deny:1.1.1.1:external"
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "removed"
    assert state["rule"]["sourceRanges"] == ["5.5.5.5/32", "1.1.1.1/32"]


def test_gcp_classic_renew_keeps_added_ownership(
        db_session, gcp_classic_config):
    """经典模式续期不把平台加的 IP 误判成人工预置。"""
    client, state = _gcp_classic_client()
    ab.block_ip(db_session, "1.1.1.1", ["gcp"], duration_hours=1,
                client=client)
    entry = db_session.query(BlocklistEntry).one()
    assert entry.external_ref.endswith(":added")
    results = ab.block_ip(db_session, "1.1.1.1", ["gcp"], duration_hours=48,
                          client=client)
    assert results[0]["status"] == "active"
    db_session.refresh(entry)
    assert entry.external_ref.endswith(":added")
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "removed"
    assert state["rule"]["sourceRanges"] == ["5.5.5.5/32"]


def test_gcp_classic_unblock_refuses_changed_rule(
        db_session, gcp_classic_config):
    """经典规则被改成非 deny 后解封拒绝摘 IP 并标异常。"""
    client, state = _gcp_classic_client()
    ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    entry = db_session.query(BlocklistEntry).one()
    state["rule"]["denied"] = []
    state["rule"]["allowed"] = [{"IPProtocol": "all"}]
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "active"
    assert "拒绝摘除" in out["message"]
    assert "1.1.1.1/32" in state["rule"]["sourceRanges"]
    db_session.refresh(entry)
    assert entry.verify_status == "abnormal"


def test_host_cidr_normalizes_to_bare_ip():
    """GCP/CF 返回的 /32、/128 主机 CIDR 与裸 IP 等价，更宽网段不是。"""
    assert ab._normalized_ip_text("207.148.73.13/32") == "207.148.73.13"
    assert ab._normalized_ip_text("49.42.66.15") == "49.42.66.15"
    assert ab._normalized_ip_text("2001:db8::1/128") == "2001:db8::1"
    assert ab._host_ip("207.148.73.0/24") is None
    assert ab._host_ip("2001:db8::/64") is None


def test_gcp_classic_check_accepts_slash32_source_ranges(
        db_session, gcp_classic_config):
    """实际规则在、sourceRanges 为 IP/32 形式时回查不误报异常。"""
    client, state = _gcp_classic_client()
    state["rule"]["sourceRanges"] = ["207.148.73.13/32", "49.42.66.15/32"]
    ch = ab.GcpFirewallChannel(db_session, client=client)
    for ip in ("207.148.73.13", "49.42.66.15"):
        ok, message = ch.check(ip, f"classic:deny:{ip}:added")
        assert ok, message
    state["rule"]["sourceRanges"] = ["2001:db8::1/128"]
    ok, message = ch.check("2001:db8::1",
                           "classic:deny:2001:db8::1:added")
    assert ok, message


def test_cf_check_accepts_host_cidr_in_set(db_session, cf_config):
    """CF 集合里是 IP/32、IPv6/128 形式时回查同样认封堵。"""
    client, state = _cf_client()
    state["rules"] = [{
        "id": "rule1", "action": "block", "enabled": True,
        "description": "deny",
        "expression": "(ip.src in {207.148.73.13/32 2001:db8::1/128})",
    }]
    ch = ab.CloudflareChannel(db_session, client=client)
    ref = ab.CloudflareChannel._ref([{
        "name": "example.com", "zone_id": "zone1",
        "rule_ids": "rule1", "rule_name": "deny", "source": "deny"}])
    for ip in ("207.148.73.13", "2001:db8::1"):
        ok, message = ch.check(ip, ref, domain="example.com")
        assert ok, message
    # 更宽网段仍按非纯 IP 集合拒绝，不冒充单 IP 封堵
    state["rules"][0]["expression"] = "(ip.src in {207.148.73.0/24})"
    ok, _message = ch.check("207.148.73.13", ref, domain="example.com")
    assert not ok


def test_gcp_classic_no_list_permission_get_only(
        db_session, gcp_classic_config):
    """经典模式只要求 get/update：list 403 时回查/封堵不失败，
    allow 短路未核在回查消息里明示。"""
    state = {"rule": {"name": "deny", "direction": "INGRESS",
                      "denied": [{"IPProtocol": "all"}],
                      "sourceRanges": ["207.148.73.13/32"]}}

    def handler(request):
        path = request.url.path
        if path.endswith("/token"):
            return httpx.Response(200, json={"access_token": "tok"})
        if path.endswith("/global/firewalls/deny"):
            if request.method == "GET":
                return httpx.Response(200, json=state["rule"])
            if request.method == "PATCH":
                state["rule"]["sourceRanges"] = \
                    json.loads(request.content)["sourceRanges"]
                return httpx.Response(200, json={"name": "op"})
        if path.endswith("/global/firewalls"):
            return httpx.Response(403, json={"error": {"message":
                "Required 'compute.firewalls.list' permission "
                "for 'projects/proj1'"}})
        return httpx.Response(404, json={"error": {"message": "nf"}})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    ch = ab.GcpFirewallChannel(db_session, client=client)
    ok, message = ch.check("207.148.73.13",
                           "classic:deny:207.148.73.13:added")
    assert ok, message
    assert "allow 短路未核" in message
    assert ch.block("1.1.1.1") == "classic:deny:1.1.1.1:added"
    assert "1.1.1.1/32" in state["rule"]["sourceRanges"]


# ── 夜评批次3 封堵语义（P1-15~18） ──────────────────────────────────

def _fake_channels(monkeypatch):
    class FakeChannel:
        def __init__(self, name):
            self.name = name

        def block(self, ip, domain=""):
            return "ref-" + self.name

    monkeypatch.setattr(
        ab, "get_channel",
        lambda db, name, client=None, **kw: FakeChannel(name))


def _pending_entry(db, created_at, expires_at):
    entry = BlocklistEntry(
        ip="8.8.8.8", channel="cloudflare", domain="example.com",
        status="pending", source="manual", reason="t",
        created_at=created_at, expires_at=expires_at)
    db.add(entry)
    db.commit()
    return entry


def test_confirm_extra_channel_inherits_remaining_duration(
        db_session, monkeypatch):
    """P1-15：额外渠道继承本条剩余时长，不再一律永久。"""
    ab.set_enabled(db_session, True, "admin")
    _fake_channels(monkeypatch)
    now = local_now()
    # 原时长 24h，已待确认 12h，剩余 12h
    entry = _pending_entry(db_session, now - timedelta(hours=12),
                           now + timedelta(hours=12))
    out = ab.confirm_entry(db_session, entry, operator="admin",
                           channels=["cloudflare", "gcp"],
                           domain="example.com")
    assert out["status"] == "active"
    rows = {r.channel: r for r in db_session.query(BlocklistEntry).all()}
    assert set(rows) == {"cloudflare", "gcp"}
    for row in rows.values():
        assert row.status == "active"
        assert row.expires_at is not None  # 不是永久
    # 额外渠道与本条同刻到期（剩余 12h，不是重给 24h）
    delta = abs((rows["gcp"].expires_at
                 - rows["cloudflare"].expires_at).total_seconds())
    assert delta < 300
    assert rows["gcp"].expires_at < now + timedelta(hours=13)


def test_confirm_expired_pending_restarts_original_duration(
        db_session, monkeypatch):
    """P1-15：待确认期间已过期的主条按原时长重新计时，不变永久。"""
    ab.set_enabled(db_session, True, "admin")
    _fake_channels(monkeypatch)
    now = local_now()
    # 原时长 24h，24h 前已过期
    entry = _pending_entry(db_session, now - timedelta(hours=48),
                           now - timedelta(hours=24))
    out = ab.confirm_entry(db_session, entry, operator="admin",
                           channels=["cloudflare", "gcp"],
                           domain="example.com")
    assert out["status"] == "active"
    rows = {r.channel: r for r in db_session.query(BlocklistEntry).all()}
    for row in rows.values():
        assert row.status == "active"
        assert row.expires_at is not None  # 主条/额外渠道都不永久
        # 从确认时刻起约 24h（原时长），不是确认即到期
        assert now + timedelta(hours=23) < row.expires_at \
            < now + timedelta(hours=25)


def test_confirm_permanent_pending_stays_permanent(
        db_session, monkeypatch):
    """P1-15 守卫：本就是永久的 pending，确认后仍永久。"""
    ab.set_enabled(db_session, True, "admin")
    _fake_channels(monkeypatch)
    entry = _pending_entry(db_session, local_now(), None)
    out = ab.confirm_entry(db_session, entry, operator="admin",
                           channels=["cloudflare", "gcp"],
                           domain="example.com")
    assert out["status"] == "active"
    rows = db_session.query(BlocklistEntry).all()
    assert len(rows) == 2
    assert all(r.expires_at is None for r in rows)


def test_gcp_classic_expired_unswept_keeps_added_ownership(
        db_session, gcp_classic_config):
    """P1-16：台账过期未清扫时重复命中不改判 external，解封能摘 IP。"""
    client, state = _gcp_classic_client()
    ab.block_ip(db_session, "1.1.1.1", ["gcp"], duration_hours=1,
                client=client)
    entry = db_session.query(BlocklistEntry).one()
    assert entry.external_ref.endswith(":added")
    # 已过期但调度器还没清扫（status 仍 active）
    entry.expires_at = local_now() - timedelta(minutes=5)
    db_session.commit()
    results = ab.block_ip(db_session, "1.1.1.1", ["gcp"],
                          duration_hours=48, client=client)
    assert results[0]["status"] == "active"
    db_session.refresh(entry)
    assert entry.external_ref.endswith(":added")  # 所有权没被改判
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "removed"
    assert state["rule"]["sourceRanges"] == ["5.5.5.5/32"]  # IP 真摘掉


def _make_shell_script(db, content='echo "$TARGET_IP|$TARGET_DOMAIN|$CUSTOM"'):
    from app.models.script import Script
    script = Script(name="封堵脚本shell", script_type="shell",
                    content=content, is_active=True)
    db.add(script)
    db.commit()
    return script


def test_script_env_cannot_override_target_ip(db_session):
    """P1-17：env_extra 里的 TARGET_IP/TARGET_DOMAIN 不得覆盖台账目标。"""
    _enable_script_execution(db_session)
    script = _make_shell_script(db_session)
    results = ab.block_ip(
        db_session, "8.8.8.8", ["script"], domain="a.example.com",
        duration_hours=24, script_id=script.id, operator="admin",
        env_extra={"TARGET_IP": "1.2.3.4",
                   "TARGET_DOMAIN": "evil.example.com",
                   "CUSTOM": "keep-me"})
    assert results[0]["status"] == "active"
    entry = db_session.query(BlocklistEntry).one()
    output = json.loads(entry.external_ref)["output"]
    assert "8.8.8.8|a.example.com|keep-me" in output
    assert "1.2.3.4" not in output
    assert "evil.example.com" not in output


def test_legacy_block_env_cannot_override_target_ip(client, db_session):
    """P1-17：旧脚本封禁接口 env 覆盖 TARGET_IP 绕白名单被堵。"""
    _enable_script_execution(db_session)
    _set(db_session, "auto_block_whitelist", "1.2.3.4")
    script = _make_shell_script(db_session)
    h = login_headers(client)
    resp = client.post("/api/inspect/block", headers=h, json={
        "script_id": script.id,
        "targets": [{"ip": "8.8.8.8", "env": {
            "TARGET_IP": "1.2.3.4",  # 白名单 IP，试图借 env 实际封它
            "TARGET_DOMAIN": "a.example.com", "CUSTOM": "x"}}]})
    assert resp.status_code == 200, resp.text
    result = resp.json()["data"]["results"][0]
    assert result["status"] == "active"
    assert "8.8.8.8|a.example.com|x" in result["stdout"]
    assert "1.2.3.4" not in result["stdout"]
    entry = db_session.query(BlocklistEntry).one()
    assert entry.ip == "8.8.8.8" and entry.domain == "a.example.com"


def test_script_renew_and_repeat_hit_do_not_rerun(db_session):
    """P1-18：脚本已 active 时重复命中/续期只延到期，不重跑脚本。"""
    from app.models.script_run import ScriptRunLog
    _enable_script_execution(db_session)
    script = _make_script(db_session)
    ab.block_ip(db_session, "8.8.8.8", ["script"], duration_hours=1,
                script_id=script.id, operator="admin")
    entry = db_session.query(BlocklistEntry).one()
    first_expiry = entry.expires_at
    assert db_session.query(ScriptRunLog).count() == 1
    # 重复命中（规则再触发）：只续期
    results = ab.block_ip(db_session, "8.8.8.8", ["script"],
                          duration_hours=48, script_id=script.id,
                          operator="admin")
    assert results[0]["status"] == "active"
    assert "脚本未重跑" in results[0]["message"]
    db_session.refresh(entry)
    assert entry.expires_at > first_expiry
    assert db_session.query(ScriptRunLog).count() == 1
    # 人工续期：同样不重跑
    renewed_expiry = entry.expires_at
    out = ab.renew_entry(db_session, entry, duration_hours=24,
                         operator="admin")
    assert out["status"] == "active"
    assert "脚本未重跑" in out["message"]
    db_session.refresh(entry)
    assert entry.expires_at > renewed_expiry
    assert db_session.query(ScriptRunLog).count() == 1
    # 永久脚本封堵续期：不降级、不重跑
    ab.block_ip(db_session, "8.8.4.4", ["script"], duration_hours=None,
                script_id=script.id, operator="admin")
    permanent = db_session.query(BlocklistEntry).filter(
        BlocklistEntry.ip == "8.8.4.4").one()
    assert permanent.expires_at is None
    out = ab.renew_entry(db_session, permanent, duration_hours=24,
                         operator="admin")
    assert out["status"] == "active"
    assert "永久封堵" in out["message"] and "脚本未重跑" in out["message"]
    db_session.refresh(permanent)
    assert permanent.expires_at is None
    assert db_session.query(ScriptRunLog).count() == 2
