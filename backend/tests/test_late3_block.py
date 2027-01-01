"""深夜评审批次3封堵 P1 18-23 回归：

18 mapped IPv6 绕白名单全路径归一化（白名单永不封）
19 唯一资产停用时资产闸全开
20 GCP 经典 failed-partial 重试改判 external
21 改配置续期覆写 external_ref 旧落点孤儿
22 续期不复查白名单
23 额外渠道已有 active/pending 时长不继承

CF 语义不变：攻击域名下完全同名 deny 规则、取反拒绝、逐域名
下发；GCP 经典规则 deny。外部 API 全 mock。
"""
import json
from datetime import timedelta

import httpx
import pytest

from app.models.address import Address
from app.models.asset import DomainAsset
from app.models.blocklist import BlocklistEntry
from app.models.config import SystemConfig
from app.models.whitelist import WhitelistEntry
from app.services import auto_block as ab
from app.services import whitelist_assets as wa
from app.utils.timezone import local_now


def _set(db, key, value):
    row = db.query(SystemConfig).filter(SystemConfig.key == key).first()
    if row is None:
        row = SystemConfig(key=key, group_name="auto_block")
        db.add(row)
    row.value = value
    db.commit()


# ── mock 外部 API ────────────────────────────────────────────────────

def _cf_client():
    state = {"zones": {}}

    def handler(request):
        path = request.url.path
        parts = path.split("/")
        zone = parts[4] if len(parts) > 4 else ""
        rules = state["zones"].setdefault(zone, [])
        if len(parts) == 5 and request.method == "GET":
            return httpx.Response(200, json={
                "success": True, "result": {"name": f"{zone}.example.com"}})
        if "entrypoint" in path:
            return httpx.Response(200, json={"success": True, "result": {
                "id": f"rs-{zone}", "rules": rules}})
        if path.endswith("/rules") and request.method == "POST":
            body = json.loads(request.content)
            rule = {"id": f"{zone}-rule{len(rules) + 1}", **body}
            rules.append(rule)
            return httpx.Response(200, json={"success": True,
                                             "result": rule})
        if "/rules/" in path and request.method == "PATCH":
            rid = path.rsplit("/", 1)[-1]
            for r in rules:
                if r["id"] == rid:
                    r.update(json.loads(request.content))
            return httpx.Response(200, json={"success": True,
                                             "result": {}})
        if "/rules/" in path and request.method == "DELETE":
            rid = path.rsplit("/", 1)[-1]
            state["zones"][zone] = [r for r in rules if r["id"] != rid]
            return httpx.Response(200, json={"success": True,
                                             "result": {}})
        return httpx.Response(404, json={"success": False, "errors": []})

    return httpx.Client(transport=httpx.MockTransport(handler)), state


def _zone_rule_ips(state, zone, rule_name=None):
    ips = []
    for r in state["zones"].get(zone, []):
        if rule_name is None or r.get("description") == rule_name:
            ips.extend(ab.CloudflareChannel._parse_ips(r["expression"]))
    return ips


@pytest.fixture()
def cf_config(db_session):
    _set(db_session, "cf_api_token", "cf-secret-token")
    ab.save_config(db_session, {"cf_zone_ids": [
        {"name": "a.example.com", "zone_id": "zoneA"},
        {"name": "b.example.com", "zone_id": "zoneB"},
    ]}, "admin")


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


def _gcp_classic_client():
    """两条经典 deny 规则 deny/deny2，各预置人工 IP 5.5.5.5。"""
    def _rule(name):
        return {"name": name, "direction": "INGRESS",
                "denied": [{"IPProtocol": "all"}],
                "network": "https://www.googleapis.com/compute/v1/"
                           "projects/proj1/global/networks/default",
                "sourceRanges": ["5.5.5.5/32"]}

    state = {"rules": {"deny": _rule("deny"), "deny2": _rule("deny2")}}

    def handler(request):
        path = request.url.path
        if path.endswith("/token"):
            return httpx.Response(200, json={"access_token": "tok"})
        if "/global/firewalls/" in path:
            name = path.rsplit("/", 1)[-1]
            rule = state["rules"].get(name)
            if rule is None:
                return httpx.Response(
                    404, json={"error": {"message": "not found"}})
            if request.method == "GET":
                return httpx.Response(200, json=rule)
            if request.method == "PATCH":
                rule["sourceRanges"] = \
                    json.loads(request.content)["sourceRanges"]
                return httpx.Response(200, json={"name": "op"})
        if path.endswith("/global/firewalls") and request.method == "GET":
            return httpx.Response(
                200, json={"items": list(state["rules"].values())})
        return httpx.Response(404, json={"error": {"message": "nf"}})

    return httpx.Client(transport=httpx.MockTransport(handler)), state


@pytest.fixture()
def gcp_classic_config(db_session):
    _set(db_session, "gcp_project_id", "proj1")
    _set(db_session, "gcp_service_account_json", _sa_json())
    _set(db_session, "gcp_firewall_type", "classic")
    _set(db_session, "gcp_firewall_policy_name", "deny")


# ── P1-18 mapped IPv6 白名单全路径归一化 ─────────────────────────────

def test_mapped_ipv6_hits_ipv4_whitelist_everywhere(
        db_session, cf_config):
    db_session.add(WhitelistEntry(value="8.8.8.0/24", reason="办公网段"))
    db_session.commit()
    wa.invalidate_whitelist_cache()
    # 单查 / 批量 / 评分匹配器 / 封堵前校验同口径
    assert wa.whitelist_reason(db_session, "::ffff:8.8.8.8")
    reasons = wa.whitelist_reasons(
        db_session, ["::ffff:8.8.8.8", "8.8.8.8", "::ffff:808:808"])
    assert all(reasons.values()), reasons
    assert wa.whitelist_matcher(db_session)("::ffff:8.8.8.8")
    assert ab.blockable_reason(db_session, "::ffff:8.8.8.8")
    # 真封路径：skipped 且 CF 零下发、无台账
    client, state = _cf_client()
    out = ab.block_ip(db_session, "::ffff:8.8.8.8", ["cloudflare"],
                      domain="a.example.com", client=client)
    assert out[0]["status"] == "skipped"
    assert state["zones"] == {}
    assert db_session.query(BlocklistEntry).count() == 0


def test_mapped_whitelist_entry_hits_ipv4_query(db_session):
    # 存量 mapped 条目（裸 IP 与 mapped CIDR）按 IPv4 网段命中
    db_session.add(WhitelistEntry(value="::ffff:8.8.8.8"))
    db_session.add(WhitelistEntry(value="::ffff:9.9.9.0/120"))
    db_session.commit()
    wa.invalidate_whitelist_cache()
    assert wa.whitelist_reason(db_session, "8.8.8.8")
    assert wa.whitelist_reason(db_session, "9.9.9.9")
    assert wa.whitelist_matcher(db_session)("8.8.8.8")
    # 新写入归一化为 IPv4 文本
    assert wa.normalize_whitelist_value("::ffff:8.8.8.8") == "8.8.8.8"
    assert wa.normalize_whitelist_value(
        "::ffff:8.8.8.0/120") == "8.8.8.0/24"
    assert wa.normalize_whitelist_value("::ffff:0:0/96") == "0.0.0.0/0"


def test_mapped_legacy_and_address_ledger_whitelist(db_session):
    _set(db_session, "auto_block_whitelist", "8.8.8.8\n::ffff:9.9.9.9")
    db_session.add(Address(ip_address="1.1.1.1", status="whitelist"))
    db_session.add(Address(ip_address="::ffff:2.2.2.2",
                           status="whitelist"))
    db_session.commit()
    wa.invalidate_whitelist_cache()
    assert wa.whitelist_reason(db_session, "::ffff:8.8.8.8")  # 旧配置 v4
    assert wa.whitelist_reason(db_session, "9.9.9.9")         # 旧配置 mapped
    assert wa.whitelist_reason(db_session, "::ffff:1.1.1.1")  # 台账 v4
    assert wa.whitelist_reason(db_session, "2.2.2.2")         # 台账 mapped
    matcher = wa.whitelist_matcher(db_session)
    assert matcher("::ffff:1.1.1.1") and matcher("2.2.2.2")


def test_mapped_non_whitelist_blocks_as_ipv4(db_session, cf_config):
    client, state = _cf_client()
    out = ab.block_ip(db_session, "::ffff:8.8.4.4", ["cloudflare"],
                      domain="a.example.com", duration_hours=24,
                      client=client)
    assert out[0]["status"] == "active"
    assert _zone_rule_ips(state, "zoneA", "deny") == ["8.8.4.4"]
    entry = db_session.query(BlocklistEntry).one()
    assert entry.ip == "8.8.4.4"
    # mapped 私网同样按内网跳过
    assert ab.blockable_reason(db_session, "::ffff:10.0.0.1")


# ── P1-19 唯一资产停用资产闸不全开 ───────────────────────────────────

def test_disabled_only_asset_gate_stays_closed(db_session):
    asset = DomainAsset(domain="example.com", allow_auto_block=True,
                        enabled=False)
    db_session.add(asset)
    db_session.commit()
    reason = wa.asset_auto_block_reason(db_session, "www.example.com")
    assert reason and "停用" in reason
    # 全部停用时资产外域名同样只告警（闸仍启用）
    assert "不在资产内" in wa.asset_auto_block_reason(
        db_session, "evil.com")
    # 自动封堵路径 skipped，不下发
    out = ab.block_ip(db_session, "8.8.8.8", ["gcp"], auto_trigger=True,
                      domain="www.example.com")
    assert out[0]["status"] == "skipped" and "停用" in out[0]["message"]
    # 重新启用后恢复放行
    asset.enabled = True
    db_session.commit()
    assert wa.asset_auto_block_reason(db_session, "www.example.com") is None


def test_no_assets_at_all_gate_still_open(db_session):
    assert wa.asset_auto_block_reason(db_session, "anything.com") is None


# ── P1-20 GCP 经典 failed-partial 重试不改判 external ────────────────

def test_gcp_classic_failed_partial_retry_keeps_added(
        db_session, gcp_classic_config):
    client, state = _gcp_classic_client()
    # PATCH 已生效（IP 已在规则）但响应丢失：failed + partial :added
    state["rules"]["deny"]["sourceRanges"].append("1.1.1.1/32")
    failed = BlocklistEntry(
        ip="1.1.1.1", channel="gcp", status="failed",
        external_ref="classic:deny:1.1.1.1:added",
        error="GCP Operation 超时")
    db_session.add(failed)
    db_session.commit()
    # 重试本条：认领 added，不改判 external
    out = ab.retry_entry(db_session, failed, client=client)
    assert out["status"] == "active"
    db_session.refresh(failed)
    assert failed.external_ref == "classic:deny:1.1.1.1:added"
    # 解封真摘 IP，人工预置保留
    out = ab.unblock_entry(db_session, failed, client=client)
    assert out["status"] == "removed"
    assert state["rules"]["deny"]["sourceRanges"] == ["5.5.5.5/32"]


def test_gcp_classic_failed_partial_new_block_keeps_added(
        db_session, gcp_classic_config):
    client, state = _gcp_classic_client()
    state["rules"]["deny"]["sourceRanges"].append("1.1.1.1/32")
    db_session.add(BlocklistEntry(
        ip="1.1.1.1", channel="gcp", status="failed",
        external_ref="classic:deny:1.1.1.1:added", error="响应丢失"))
    db_session.commit()
    # 规则重复命中走新建封堵：同样认领 added
    out = ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    assert out[0]["status"] == "active"
    entry = db_session.query(BlocklistEntry).filter(
        BlocklistEntry.status == "active").one()
    assert entry.external_ref == "classic:deny:1.1.1.1:added"
    ab.unblock_entry(db_session, entry, client=client)
    assert state["rules"]["deny"]["sourceRanges"] == ["5.5.5.5/32"]


def test_gcp_classic_manual_ip_still_external(
        db_session, gcp_classic_config):
    """无 :added 证据（failed 无 partial）的人工预置仍记 external。"""
    client, state = _gcp_classic_client()
    state["rules"]["deny"]["sourceRanges"].append("1.1.1.1/32")
    db_session.add(BlocklistEntry(
        ip="1.1.1.1", channel="gcp", status="failed",
        external_ref="", error="配置错误未下发"))
    db_session.commit()
    out = ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    assert out[0]["status"] == "active"
    entry = db_session.query(BlocklistEntry).filter(
        BlocklistEntry.status == "active").one()
    assert entry.external_ref == "classic:deny:1.1.1.1:external"
    ab.unblock_entry(db_session, entry, client=client)
    assert "1.1.1.1/32" in state["rules"]["deny"]["sourceRanges"]


# ── P1-21 改配置续期迁移旧落点 ───────────────────────────────────────

def test_cf_renew_after_rule_name_change_cleans_old_rule(
        db_session, cf_config):
    client, state = _cf_client()
    ab.block_ip(db_session, "8.8.8.8", ["cloudflare"],
                domain="a.example.com", duration_hours=24, client=client)
    assert _zone_rule_ips(state, "zoneA", "deny") == ["8.8.8.8"]
    entry = db_session.query(BlocklistEntry).one()
    # 改封堵规则名后手动续期：旧 deny 摘净、新规则落 IP、ref 更新
    _set(db_session, "cf_rule_name", "blocklist")
    out = ab.renew_entry(db_session, entry, duration_hours=24,
                         client=client)
    assert out["status"] == "active", out
    assert _zone_rule_ips(state, "zoneA", "deny") == []
    assert _zone_rule_ips(state, "zoneA", "blocklist") == ["8.8.8.8"]
    db_session.refresh(entry)
    zones = json.loads(entry.external_ref)["zones"]
    assert zones[0]["rule_name"] == "blocklist"
    # 解封后两条规则都无该 IP（无孤儿假成功）
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "removed"
    assert _zone_rule_ips(state, "zoneA") == []


def test_cf_repeat_hit_after_zone_remap_cleans_old_zone(
        db_session, cf_config):
    client, state = _cf_client()
    ab.block_ip(db_session, "8.8.8.8", ["cloudflare"],
                domain="a.example.com", duration_hours=1, client=client)
    assert _zone_rule_ips(state, "zoneA", "deny") == ["8.8.8.8"]
    entry = db_session.query(BlocklistEntry).one()
    # 域名改映射到 zoneB 后规则重复命中（续期路径）：旧 Zone 摘净
    ab.save_config(db_session, {"cf_zone_ids": [
        {"name": "a.example.com", "zone_id": "zoneB"},
        {"name": "b.example.com", "zone_id": "zoneB"},
    ]}, "admin")
    out = ab.block_ip(db_session, "8.8.8.8", ["cloudflare"],
                      domain="a.example.com", duration_hours=48,
                      client=client)
    assert out[0]["status"] == "active", out
    assert _zone_rule_ips(state, "zoneA") == []
    assert _zone_rule_ips(state, "zoneB", "deny") == ["8.8.8.8"]
    db_session.refresh(entry)
    assert json.loads(entry.external_ref)["zones"][0]["zone_id"] == "zoneB"
    ab.unblock_entry(db_session, entry, client=client)
    assert _zone_rule_ips(state, "zoneA") == []
    assert _zone_rule_ips(state, "zoneB") == []


def test_gcp_classic_renew_after_rule_name_change_cleans_old(
        db_session, gcp_classic_config):
    client, state = _gcp_classic_client()
    ab.block_ip(db_session, "1.1.1.1", ["gcp"], duration_hours=24,
                client=client)
    assert "1.1.1.1/32" in state["rules"]["deny"]["sourceRanges"]
    entry = db_session.query(BlocklistEntry).one()
    _set(db_session, "gcp_firewall_policy_name", "deny2")
    out = ab.renew_entry(db_session, entry, duration_hours=24,
                         client=client)
    assert out["status"] == "active", out
    assert state["rules"]["deny"]["sourceRanges"] == ["5.5.5.5/32"]
    assert "1.1.1.1/32" in state["rules"]["deny2"]["sourceRanges"]
    db_session.refresh(entry)
    assert entry.external_ref == "classic:deny2:1.1.1.1:added"
    ab.unblock_entry(db_session, entry, client=client)
    assert state["rules"]["deny2"]["sourceRanges"] == ["5.5.5.5/32"]


# ── P1-22 续期复查白名单 ─────────────────────────────────────────────

def test_renew_refused_after_whitelisted(db_session, cf_config):
    client, state = _cf_client()
    ab.block_ip(db_session, "8.8.8.8", ["cloudflare"],
                domain="a.example.com", duration_hours=24, client=client)
    entry = db_session.query(BlocklistEntry).one()
    expiry = entry.expires_at
    # 封堵后加白；人工把规则 IP 摘掉以验证续期不重同步
    db_session.add(WhitelistEntry(value="8.8.8.8", reason="自己人"))
    db_session.commit()
    wa.invalidate_whitelist_cache()
    state["zones"]["zoneA"][0]["expression"] = "(ip.src in {})"
    out = ab.renew_entry(db_session, entry, duration_hours=24,
                         client=client)
    assert out["status"] == "failed"
    assert "白名单" in out["message"]
    db_session.refresh(entry)
    assert entry.status == "active"           # 台账保留供解封
    assert entry.expires_at == expiry          # 不延长
    assert _zone_rule_ips(state, "zoneA") == []  # 不重同步外部


def test_renew_refused_whitelisted_mapped_entry_ip(
        db_session, cf_config):
    """存量台账 IP 为 mapped 写法时续期同样被白名单拦。"""
    client, state = _cf_client()
    entry = BlocklistEntry(
        ip="::ffff:8.8.8.8", channel="cloudflare",
        domain="a.example.com", status="active",
        expires_at=local_now() + timedelta(hours=1),
        external_ref=json.dumps({"zones": [{
            "name": "a.example.com", "zone_id": "zoneA",
            "rule_ids": "zoneA-rule1", "rule_name": "deny",
            "source": "platform"}]}))
    db_session.add(entry)
    db_session.add(WhitelistEntry(value="8.8.8.8"))
    db_session.commit()
    wa.invalidate_whitelist_cache()
    out = ab.renew_entry(db_session, entry, duration_hours=24,
                         client=client)
    assert out["status"] == "failed" and "白名单" in out["message"]
    assert state["zones"] == {}


# ── P1-23 额外渠道已有 active/pending 时长继承 ───────────────────────

def _pending_cf(db, ip, expires_at):
    entry = BlocklistEntry(
        ip=ip, channel="cloudflare", domain="a.example.com",
        status="pending", expires_at=expires_at, source="manual")
    db.add(entry)
    db.commit()
    return entry


def test_confirm_extra_existing_active_inherits_expiry(
        db_session, cf_config, gcp_classic_config):
    client, state = _cf_client()
    gcp_client, gcp_state = _gcp_classic_client()
    ab.set_enabled(db_session, True, "admin")
    # 额外渠道 GCP 已有永久 active
    gcp_entry = BlocklistEntry(
        ip="8.8.8.8", channel="gcp", domain="a.example.com",
        status="active", expires_at=None,
        external_ref="classic:deny:8.8.8.8:external")
    db_session.add(gcp_entry)
    main = _pending_cf(db_session, "8.8.8.8",
                       local_now() + timedelta(hours=2))
    out = ab.confirm_entry(db_session, main, operator="admin",
                           channels=["cloudflare", "gcp"], client=client)
    assert out["status"] == "active", out
    db_session.refresh(gcp_entry)
    db_session.refresh(main)
    # 既有永久对齐本条有限期，不再永久
    assert gcp_entry.expires_at == main.expires_at
    assert gcp_entry.status == "active"


def test_confirm_extra_existing_pending_inherits_expiry(
        db_session, cf_config, gcp_classic_config, monkeypatch):
    client, state = _cf_client()
    ab.set_enabled(db_session, True, "admin")
    # 额外渠道 GCP 已有永久 pending
    gcp_entry = BlocklistEntry(
        ip="8.8.8.8", channel="gcp", domain="a.example.com",
        status="pending", expires_at=None, source="manual")
    db_session.add(gcp_entry)
    main = _pending_cf(db_session, "8.8.8.8",
                       local_now() + timedelta(hours=3))
    gcp_client, gcp_state = _gcp_classic_client()
    # 本条 CF 与额外 GCP 各用自己的 mock 客户端
    real_get_channel = ab.get_channel
    monkeypatch.setattr(
        ab, "get_channel",
        lambda db, name, client=None, **kw: real_get_channel(
            db, name,
            client=client if name == "cloudflare" else gcp_client,
            **kw))
    out = ab.confirm_entry(db_session, main, operator="admin",
                           channels=["cloudflare", "gcp"], client=client)
    assert out["status"] == "active", out
    db_session.refresh(gcp_entry)
    db_session.refresh(main)
    assert gcp_entry.status == "active"
    assert gcp_entry.expires_at == main.expires_at
    assert "8.8.8.8/32" in gcp_state["rules"]["deny"]["sourceRanges"]


def test_confirm_extra_existing_finite_inherits_permanent(
        db_session, cf_config, gcp_classic_config):
    client, state = _cf_client()
    ab.set_enabled(db_session, True, "admin")
    gcp_entry = BlocklistEntry(
        ip="8.8.8.8", channel="gcp", domain="a.example.com",
        status="active",
        expires_at=local_now() + timedelta(hours=1),
        external_ref="classic:deny:8.8.8.8:external")
    db_session.add(gcp_entry)
    main = _pending_cf(db_session, "8.8.8.8", None)  # 本条永久
    out = ab.confirm_entry(db_session, main, operator="admin",
                           channels=["cloudflare", "gcp"], client=client)
    assert out["status"] == "active", out
    db_session.refresh(gcp_entry)
    assert gcp_entry.expires_at is None
