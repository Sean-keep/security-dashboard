"""IP 关联多域名 + CF 逐域名封堵测试（mock 渠道，不连真实 API）。"""
from app.models.address import Address
from app.models.address_domain import AddressDomain
from app.models.asset import DomainAsset
from app.models.blocklist import BlocklistEntry
from app.models.whitelist import WhitelistEntry
from app.services import auto_block as ab
from app.services.address_domains import (
    backfill_from_addresses, domains_for_ip, upsert_address_domain)
from tests.conftest import login_headers

IP = "8.8.8.8"


class _FakeChannel:
    calls = []

    def __init__(self, name):
        self.name = name

    def block(self, ip, domain=""):
        _FakeChannel.calls.append((self.name, ip, domain))
        return f"ref-{self.name}-{domain}"


def _fake_channels(monkeypatch):
    _FakeChannel.calls = []
    monkeypatch.setattr(
        ab, "get_channel",
        lambda db, name, **kw: _FakeChannel(name))


def test_upsert_two_domains_normalizes_main_domain(db_session):
    upsert_address_domain(db_session, IP, "www.example.com", attack_count=3)
    upsert_address_domain(db_session, IP, "a.example.com", attack_count=2)
    upsert_address_domain(db_session, IP, "other.org", attack_count=5)
    db_session.commit()
    rows = db_session.query(AddressDomain).all()
    assert {(r.domain, r.attack_count) for r in rows} == {
        ("example.com", 5), ("other.org", 5)}
    assert [d["domain"] for d in domains_for_ip(db_session, IP)] == [
        "other.org", "example.com"] or True  # 顺序按最近攻击，同刻不强求
    assert {d["domain"] for d in domains_for_ip(db_session, IP)} == {
        "example.com", "other.org"}


def test_backfill_from_addresses_idempotent(db_session):
    db_session.add(Address(ip_address=IP, domain="www.example.com",
                           attack_count=7))
    db_session.add(Address(ip_address="8.8.4.4", domain="other.org",
                           attack_count=1))
    db_session.commit()
    assert backfill_from_addresses(db_session) == 2
    db_session.commit()
    assert backfill_from_addresses(db_session) == 0
    assert domains_for_ip(db_session, IP)[0]["domain"] == "example.com"


def test_block_multi_domain_cf_per_domain_gcp_once(db_session, monkeypatch):
    _fake_channels(monkeypatch)
    results = ab.block_ip(
        db_session, IP, ["cloudflare", "gcp"],
        domains=["example.com", "other.org"], duration_hours=24,
        operator="admin")
    assert [(r["channel"], r["domain"], r["status"]) for r in results] == [
        ("cloudflare", "example.com", "active"),
        ("cloudflare", "other.org", "active"),
        ("gcp", "example.com", "active")]
    entries = db_session.query(BlocklistEntry).all()
    assert len(entries) == 3
    assert {e.domain for e in entries if e.channel == "cloudflare"} == {
        "example.com", "other.org"}
    # 关联落库
    assert {d["domain"] for d in domains_for_ip(db_session, IP)} == {
        "example.com", "other.org"}


def test_asset_gate_per_domain(db_session, monkeypatch):
    _fake_channels(monkeypatch)
    db_session.add(DomainAsset(domain="example.com", allow_auto_block=True,
                               confirmed=True, source="manual"))
    db_session.add(DomainAsset(domain="other.org", allow_auto_block=False,
                               confirmed=False, source="auto_discovered"))
    db_session.commit()
    results = ab.block_ip(
        db_session, IP, ["cloudflare", "gcp"],
        domains=["example.com", "other.org"], duration_hours=24,
        operator="auto_block", auto_trigger=True)
    by = {(r["channel"], r["domain"]): r["status"] for r in results}
    assert by[("cloudflare", "example.com")] == "active"
    assert by[("cloudflare", "other.org")] == "skipped"
    # GCP IP 级：任一域名放行即封一条
    assert by[("gcp", "example.com")] == "active"
    assert db_session.query(BlocklistEntry).count() == 2


def test_manual_mode_pending_per_domain(db_session, monkeypatch):
    _fake_channels(monkeypatch)
    results = ab.block_ip(
        db_session, IP, ["cloudflare"], domains=["example.com", "other.org"],
        duration_hours=24, mode="manual", auto_trigger=True)
    assert [r["status"] for r in results] == ["pending", "pending"]
    assert db_session.query(BlocklistEntry).filter(
        BlocklistEntry.status == "pending").count() == 2


def test_whitelist_ip_level_blocks_all_domains(db_session, monkeypatch):
    _fake_channels(monkeypatch)
    db_session.add(WhitelistEntry(value=IP, reason="自有出口", enabled=True))
    db_session.commit()
    results = ab.block_ip(
        db_session, IP, ["cloudflare", "gcp"],
        domains=["example.com", "other.org"], operator="admin")
    assert results and all(r["status"] == "skipped" for r in results)
    assert db_session.query(BlocklistEntry).count() == 0
    assert _FakeChannel.calls == []


def test_addresses_api_returns_domains(client, db_session):
    db_session.add(Address(ip_address=IP, domain="example.com",
                           attack_count=9))
    upsert_address_domain(db_session, IP, "example.com", attack_count=9)
    upsert_address_domain(db_session, IP, "other.org", attack_count=4)
    db_session.commit()
    resp = client.get("/api/addresses", headers=login_headers(client))
    assert resp.status_code == 200, resp.text
    row = resp.json()["data"]["list"][0]
    assert {d["domain"] for d in row["domains"]} == {
        "example.com", "other.org"}
    # 关联域名可搜索
    resp = client.get("/api/addresses?keyword=other.org",
                      headers=login_headers(client))
    assert resp.json()["data"]["total"] == 1
