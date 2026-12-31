"""2026-12-31 晚评审封堵批回归（P1-5~P1-9 + 封堵 P2）。

- pending 占 active_key：auto/重试/确认改选先查冲突拒绝，
  不调外部 API、不 500；落账撞键回滚如实报错
- CF/GCP 优先级：allow/skip 在封堵规则前短路检测报错，
  回查不假阳性；GCP 外部已拦截验 layer4/目标范围全量
- CF 自定义名时手工 deny 不接管；续期永久不降级；
  锁键/台账 IP 归一化
- 前端：态势真实结果提示、待确认资产不预置自动封堵、
  图表内文字深色（静态断言）
"""
import json
from pathlib import Path

from app.models.blocklist import BlocklistEntry
from app.services import auto_block as ab
from tests.test_auto_block import (
    _cf_auto_client, _cf_client, _gcp_classic_client, _gcp_client,
    _sa_json, _set,
)

REPO = Path(__file__).resolve().parents[2]


def _cf_config(db):
    _set(db, "cf_api_token", "cf-secret-token")
    ab.save_config(db, {"cf_zone_ids": [
        {"name": "example.com", "zone_id": "zone1"}]}, "admin")
    ab.set_enabled(db, True, "admin")


def _gcp_config(db):
    _set(db, "gcp_project_id", "proj1")
    _set(db, "gcp_firewall_policy_name", "pol1")
    _set(db, "gcp_service_account_json", _sa_json())


def _entry(db, ip="1.1.1.1", channel="cloudflare", status="pending",
           domain="example.com", **kw):
    row = BlocklistEntry(ip=ip, channel=channel, status=status,
                         domain=domain, **kw)
    db.add(row)
    db.commit()
    return row


# ── P1-5 pending 占键 ─────────────────────────────────────────────

def test_pending_blocks_auto_without_external_call(db_session):
    _cf_config(db_session)
    pending = _entry(db_session)
    client, state = _cf_client()
    results = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                          domain="example.com", client=client)
    assert results[0]["status"] == "pending"
    assert results[0]["entry_id"] == pending.id
    assert "待确认" in results[0]["message"]
    assert state["rules"] == []  # 外部未下发
    assert db_session.query(BlocklistEntry).count() == 1


def test_pending_blocks_retry_without_external_call(db_session):
    _cf_config(db_session)
    _entry(db_session)
    failed = _entry(db_session, status="failed")
    client, state = _cf_client()
    out = ab.retry_entry(db_session, failed, client=client)
    assert out["status"] == "failed" and "待确认" in out["message"]
    assert state["rules"] == []
    db_session.refresh(failed)
    assert failed.status == "failed"


def test_confirm_with_existing_active_rejected_unchanged(db_session):
    """pending 改选到已有 active 的渠道：确认前拒绝不下发。"""
    _cf_config(db_session)
    _entry(db_session, status="active")
    pending = _entry(db_session, channel="gcp", domain="")
    client, state = _cf_client()
    out = ab.confirm_entry(db_session, pending,
                           channels=["cloudflare"],
                           domain="example.com", client=client)
    assert out["status"] == "pending" and "active" in out["message"]
    assert state["rules"] == []
    db_session.refresh(pending)
    assert pending.status == "pending"


def test_confirm_domain_change_collision_rejected(db_session):
    _cf_config(db_session)
    _entry(db_session, domain="other.com")
    pending = _entry(db_session, domain="example.com")
    client, state = _cf_client()
    out = ab.confirm_entry(db_session, pending, domain="other.com",
                           client=client)
    assert out["status"] == "pending" and "待确认" in out["message"]
    assert state["rules"] == []
    db_session.refresh(pending)
    assert pending.domain == "example.com"  # 原记录未被改动


def test_commit_collision_rolls_back_not_500(db_session, monkeypatch):
    """预检后并发落 pending（绕锁）：外部已封但落账撞键，
    回滚如实报 failed，不抛 IntegrityError。"""
    _cf_config(db_session)

    class FakeChannel:
        def block(self, ip, domain=""):
            _entry(db_session)  # 并发 pending 占键
            return "ref"

    monkeypatch.setattr(ab, "get_channel",
                        lambda *a, **kw: FakeChannel())
    results = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                          domain="example.com")
    assert results[0]["status"] == "failed"
    assert "台账冲突" in results[0]["message"]
    rows = db_session.query(BlocklistEntry).all()
    assert {r.status for r in rows} == {"pending", "failed"}


# ── P1-6/P1-7 CF 优先级 ───────────────────────────────────────────

def test_cf_skip_before_deny_short_circuits_block(db_session):
    _set(db_session, "cf_api_token", "cf-secret-token")
    client, state = _cf_auto_client(with_deny=False)
    state["rules"].extend([
        {"id": "skip1", "action": "skip", "enabled": True,
         "description": "allowlist",
         "expression": "(ip.src in {1.1.1.1})"},
        {"id": "deny1", "action": "block", "enabled": True,
         "description": "deny", "expression": "(ip.src in {5.5.5.5})"},
    ])
    results = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                          domain="example.com", client=client)
    assert results[0]["status"] == "failed"
    assert "先放行" in results[0]["message"]
    deny = [r for r in state["rules"] if r["id"] == "deny1"][0]
    assert "1.1.1.1" not in deny["expression"]  # 未写入假成功


def test_cf_skip_non_matching_ip_does_not_block(db_session):
    _set(db_session, "cf_api_token", "cf-secret-token")
    client, state = _cf_auto_client(with_deny=False)
    state["rules"].extend([
        {"id": "skip1", "action": "skip", "enabled": True,
         "description": "allowlist",
         "expression": "(ip.src in {5.5.5.5})"},
        {"id": "deny1", "action": "block", "enabled": True,
         "description": "deny", "expression": "(ip.src in {6.6.6.6})"},
    ])
    results = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                          domain="example.com", client=client)
    assert results[0]["status"] == "active", results


def test_cf_check_short_circuit_not_fake_positive(db_session):
    _cf_config(db_session)
    client, state = _cf_client()
    state["rules"].extend([
        {"id": "skip1", "action": "skip", "enabled": True,
         "description": "allowlist",
         "expression": '(http.host eq "example.com" and '
                       'not ip.src in {5.5.5.5})'},
        {"id": "deny1", "action": "block", "enabled": True,
         "description": "deny", "expression": "(ip.src in {1.1.1.1})"},
    ])
    ch = ab.CloudflareChannel(db_session, client=client)
    ok, msg = ch.check("1.1.1.1", domain="example.com")
    assert ok is False and "先放行" in msg


def test_cf_custom_name_manual_deny_not_taken_over(db_session):
    _set(db_session, "cf_api_token", "cf-secret-token")
    _set(db_session, "cf_rule_name", "block_attackers")
    client, state = _cf_auto_client(with_deny=False)
    state["rules"].append(
        {"id": "manual-deny", "action": "block", "enabled": True,
         "description": "deny", "expression": "(ip.src in {5.5.5.5})"})
    results = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                          domain="example.com", client=client)
    assert results[0]["status"] == "active", results
    manual = [r for r in state["rules"] if r["id"] == "manual-deny"][0]
    assert manual["description"] == "deny"  # 未改名
    assert manual["expression"] == "(ip.src in {5.5.5.5})"  # 未接管
    entry = db_session.query(BlocklistEntry).one()
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "removed"
    assert manual["expression"] == "(ip.src in {5.5.5.5})"  # 未删除/改动


def test_cf_unblock_recorded_old_deny_after_custom_name(db_session):
    """改自定义名后，台账记录的旧 deny rule_id 里 IP 仍要摘掉。"""
    _set(db_session, "cf_api_token", "cf-secret-token")
    _set(db_session, "cf_rule_name", "block_attackers")
    client, state = _cf_auto_client(with_deny=False)
    state["rules"].extend([
        {"id": "old-deny", "action": "block", "enabled": True,
         "description": "deny",
         "expression": "(ip.src in {1.1.1.1 5.5.5.5})"},
        {"id": "custom1", "action": "block", "enabled": True,
         "description": "block_attackers",
         "expression": "(ip.src in {1.1.1.1})"},
    ])
    entry = _entry(db_session, status="active", external_ref=json.dumps(
        {"zones": [{"name": "example.com", "zone_id": "zone1",
                    "rule_ids": "old-deny", "rule_name": "deny",
                    "source": "platform"}]}))
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "removed", out
    old = [r for r in state["rules"] if r["id"] == "old-deny"][0]
    assert "1.1.1.1" not in old["expression"]
    assert "5.5.5.5" in old["expression"]


# ── P1-6/P1-7 GCP 优先级与 layer4 ─────────────────────────────────

def _allow_rule(priority, ranges, layer4=None):
    return {"priority": priority, "action": "allow",
            "direction": "INGRESS",
            "match": {"srcIpRanges": ranges,
                      "layer4Configs": layer4 or [{"ipProtocol": "all"}]}}


def test_gcp_allow_before_new_deny_rejected(db_session):
    _gcp_config(db_session)
    client, state = _gcp_client()
    state["rules"] = [_allow_rule(500, ["1.1.1.0/24"])]
    results = ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    assert results[0]["status"] == "failed"
    assert "allow" in results[0]["message"]
    assert not [r for r in state["rules"] if r["action"] == "deny"]


def test_gcp_allow_after_deny_priority_ok(db_session):
    _gcp_config(db_session)
    client, state = _gcp_client()
    state["rules"] = [_allow_rule(20000, ["1.1.1.0/24"])]
    results = ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    assert results[0]["status"] == "active", results


def test_gcp_narrow_allow_before_deny_rejected(db_session):
    """allow tcp/22 在前是部分放行，同样不算全封。"""
    _gcp_config(db_session)
    client, state = _gcp_client()
    state["rules"] = [_allow_rule(
        500, ["1.1.1.1/32"],
        [{"ipProtocol": "tcp", "ports": ["22"]}])]
    results = ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    assert results[0]["status"] == "failed"
    assert "tcp/22" in results[0]["message"]


def test_gcp_external_narrow_deny_not_full_block(db_session):
    """人工 deny 仅 tcp/22：不记外部已拦截，建平台全量规则。"""
    _gcp_config(db_session)
    client, state = _gcp_client()
    state["rules"] = [{
        "priority": 500, "action": "deny", "direction": "INGRESS",
        "description": "手工窄封",
        "match": {"srcIpRanges": ["1.1.1.1/32"],
                  "layer4Configs": [{"ipProtocol": "tcp",
                                     "ports": ["22"]}]}}]
    results = ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    assert results[0]["status"] == "active", results
    entry = db_session.query(BlocklistEntry).one()
    assert not entry.external_ref.startswith("external:")
    added = [r for r in state["rules"]
             if r.get("description", "").startswith("security-dashboard")]
    assert added and added[0]["match"]["layer4Configs"] == [
        {"ipProtocol": "all"}]


def test_gcp_external_target_restricted_not_full_block(db_session):
    _gcp_config(db_session)
    client, state = _gcp_client()
    state["rules"] = [{
        "priority": 500, "action": "deny", "direction": "INGRESS",
        "description": "手工封部分实例",
        "targetSecureTags": [{"name": "tag-a"}],
        "match": {"srcIpRanges": ["1.1.1.1/32"],
                  "layer4Configs": [{"ipProtocol": "all"}]}}]
    results = ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    assert results[0]["status"] == "active", results
    entry = db_session.query(BlocklistEntry).one()
    assert not entry.external_ref.startswith("external:")


def test_gcp_external_full_deny_with_allow_before_rejected(db_session):
    _gcp_config(db_session)
    client, state = _gcp_client()
    state["rules"] = [
        _allow_rule(400, ["1.1.1.1/32"]),
        {"priority": 500, "action": "deny", "direction": "INGRESS",
         "description": "手工全封",
         "match": {"srcIpRanges": ["1.1.1.1/32"],
                   "layer4Configs": [{"ipProtocol": "all"}]}}]
    results = ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    assert results[0]["status"] == "failed"
    assert "allow" in results[0]["message"]


def test_gcp_check_allow_before_platform_abnormal(db_session):
    _gcp_config(db_session)
    client, state = _gcp_client()
    state["rules"] = [_allow_rule(500, ["1.1.1.1/32"])]
    ch = ab.GcpFirewallChannel(db_session, client=client)
    # 平台规则在 allow 之后（priority 更大）
    state["rules"].append({
        "priority": 10000, "action": "deny", "direction": "INGRESS",
        "description": "security-dashboard 自动封堵 1.1.1.1",
        "match": {"srcIpRanges": ["1.1.1.1/32"],
                  "layer4Configs": [{"ipProtocol": "all"}]}})
    ok, msg = ch.check("1.1.1.1", "10000")
    assert ok is False and "allow" in msg


def test_gcp_classic_allow_before_deny_rejected(db_session):
    _gcp_config(db_session)
    _set(db_session, "gcp_firewall_type", "classic")
    _set(db_session, "gcp_firewall_policy_name", "deny")
    client, state = _gcp_classic_client()
    state["rule"]["priority"] = 1000
    state["extra_rules"] = [{
        "name": "allow-ssh", "direction": "INGRESS", "priority": 500,
        "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
        "network": state["rule"]["network"],
        "sourceRanges": ["1.1.1.1/32"]}]
    results = ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    assert results[0]["status"] == "failed"
    assert "allow" in results[0]["message"]
    assert "1.1.1.1/32" not in state["rule"]["sourceRanges"]


def test_gcp_classic_narrow_denied_rejected(db_session):
    _gcp_config(db_session)
    _set(db_session, "gcp_firewall_type", "classic")
    _set(db_session, "gcp_firewall_policy_name", "deny")
    client, state = _gcp_classic_client()
    state["rule"]["denied"] = [{"IPProtocol": "tcp", "ports": ["22"]}]
    results = ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    assert results[0]["status"] == "failed"
    assert "tcp/22" in results[0]["message"]


# ── P2 续期永久 / 锁键归一化 ──────────────────────────────────────

def test_renew_permanent_not_downgraded(db_session):
    _cf_config(db_session)
    client, _state = _cf_client()
    results = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                          domain="example.com", duration_hours=None,
                          client=client)
    assert results[0]["status"] == "active"
    entry = db_session.query(BlocklistEntry).one()
    assert entry.expires_at is None
    out = ab.renew_entry(db_session, entry, duration_hours=24,
                         client=client)
    assert out["status"] == "active" and "永久" in out["message"]
    db_session.refresh(entry)
    assert entry.expires_at is None
    # 再次封堵带有限时长也不降级
    results = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                          domain="example.com", duration_hours=24,
                          client=client)
    assert results[0]["status"] == "active"
    db_session.refresh(entry)
    assert entry.expires_at is None


def test_lock_key_ip_normalization():
    a = ab._block_lock_key(
        "2606:4700:4700:0000:0000:0000:0000:1111", "gcp")
    b = ab._block_lock_key("2606:4700:4700::1111", "gcp")
    c = ab._block_lock_key("::ffff:8.8.8.8", "gcp")
    d = ab._block_lock_key("8.8.8.8", "gcp")
    assert a == b and c == d


def test_pending_lookup_ip_variant(db_session):
    _cf_config(db_session)
    _entry(db_session, ip="2606:4700:4700:0000:0000:0000:0000:1111")
    client, state = _cf_client()
    results = ab.block_ip(db_session, "2606:4700:4700::1111",
                          ["cloudflare"], domain="example.com",
                          client=client)
    assert results[0]["status"] == "pending"
    assert state["rules"] == []


# ── 前端静态断言（P1-8/P1-9 + 图表深色字） ───────────────────────

def _read(rel):
    return (REPO / rel).read_text(encoding="utf-8")


def test_frontend_block_dialog_emits_real_results():
    src = _read("frontend/src/components/BlockDialog.vue")
    assert "emit('done', results.value)" in src
    assert "后端未返回封堵结果" in src


def test_frontend_posture_real_result_message():
    src = _read("frontend/src/views/AssetPosture/index.vue")
    assert "封堵已提交，刷新态势" not in src
    assert "封堵未返回结果" in src
    assert "部分封堵成功" in src
    assert "尚未生效" in src


def test_frontend_posture_chart_dark_text_only():
    src = _read("frontend/src/views/AssetPosture/index.vue")
    # 图表内无白色字体：中心节点浅底深字，标签/计数深色
    assert ".graph-center-ip { fill: #7f1d1d" in src
    assert ".graph-center { fill: #fee2e2" in src
    assert "fill: #fff" not in src
    assert "stroke: #ffffff" not in src


def test_frontend_pending_asset_no_preset_auto_block():
    src = _read("frontend/src/views/Assets/index.vue")
    assert ":disabled=\"!!editing && !editing.confirmed\"" in src
    assert "待确认资产不能预置自动封堵" in src
    assert "{ confirmed: true, allow_auto_block: false }" in src
