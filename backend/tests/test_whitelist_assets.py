"""白名单 + 资产 + 威胁评分测试。"""
from datetime import timedelta

from app.models.address import Address
from app.models.asset import DomainAsset
from app.models.blocklist import BlocklistEntry
from app.models.config import SystemConfig
from app.models.whitelist import WhitelistEntry
from app.services import auto_block as ab
from app.services import whitelist_assets as wa
from app.utils.timezone import local_now

PUB = "8.8.8.8"
PUB2 = "8.8.4.4"


def test_whitelist_cidr_blocks_manual_and_auto(db_session):
    db_session.add(WhitelistEntry(value="8.8.8.0/24", reason="办公网段",
                                  created_by="admin"))
    db_session.commit()
    for auto in (False, True):
        out = ab.block_ip(db_session, PUB, ["gcp"], auto_trigger=auto,
                          domain="example.com")
        assert out[0]["status"] == "skipped"
        assert "白名单" in out[0]["message"]
    assert db_session.query(BlocklistEntry).count() == 0


def test_whitelist_expired_and_disabled_not_effective(db_session):
    db_session.add(WhitelistEntry(
        value=PUB, expires_at=local_now() - timedelta(hours=1)))
    db_session.add(WhitelistEntry(value=PUB2, enabled=False))
    db_session.commit()
    assert wa.whitelist_reason(db_session, ab.parse_ip(PUB)) is None
    assert wa.whitelist_reason(db_session, ab.parse_ip(PUB2)) is None


def test_legacy_whitelist_compat_and_sync(db_session):
    db_session.add(SystemConfig(key="auto_block_whitelist",
                                value="8.8.8.8, 9.9.9.0/24",
                                group_name="auto_block"))
    db_session.add(Address(ip_address="1.1.1.1", status="whitelist"))
    db_session.commit()
    assert wa.whitelist_reason(db_session, ab.parse_ip(PUB))
    assert wa.whitelist_reason(db_session, ab.parse_ip("9.9.9.9"))
    assert wa.whitelist_reason(db_session, ab.parse_ip("1.1.1.1"))
    r1 = wa.sync_legacy_whitelist(db_session)
    r2 = wa.sync_legacy_whitelist(db_session)
    assert r1["added"] == 3 and r2["added"] == 0


def test_asset_subdomain_match_and_outside_no_auto(db_session):
    db_session.add(DomainAsset(domain="example.com", allow_auto_block=True))
    db_session.commit()
    assert wa.match_asset(db_session, "a.b.example.com").domain == "example.com"
    assert wa.asset_auto_block_reason(db_session, "a.example.com") is None
    assert "不在资产内" in wa.asset_auto_block_reason(db_session, "evil.com")
    out = ab.block_ip(db_session, PUB, ["gcp"], auto_trigger=True,
                      domain="evil.com")
    assert out[0]["status"] == "skipped"


def test_asset_disallow_auto_but_manual_ok(db_session):
    db_session.add(DomainAsset(domain="example.com", allow_auto_block=False))
    db_session.commit()
    assert wa.asset_auto_block_reason(db_session, "example.com")
    # 手动封堵不受资产闸限制（GCP 未配置会 failed，但不是 skipped）
    out = ab.block_ip(db_session, PUB, ["gcp"], auto_trigger=False,
                      domain="example.com")
    assert out[0]["status"] != "skipped"


def test_no_assets_registered_auto_unchanged(db_session):
    assert wa.asset_auto_block_reason(db_session, "anything.com") is None


def test_threat_score_factors(db_session):
    now = local_now()
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.add(Address(ip_address=PUB, domain="www.example.com",
                           attack_count=500, severity="critical",
                           end_time=now - timedelta(minutes=10)))
    db_session.add(Address(ip_address=PUB2, domain="example.com",
                           attack_count=10, severity="high",
                           end_time=now - timedelta(days=2)))
    db_session.add(BlocklistEntry(ip=PUB, channel="gcp",
                                  domain="example.com", status="active"))
    db_session.commit()
    t = wa.threat_score(db_session, asset, now=now)
    assert 0 < t["score"] <= 100
    assert t["level"] in ("低", "中", "高", "严重")
    assert len(t["factors"]) == 6
    assert sum(f["max"] for f in t["factors"]) == 100
    assert t["attack_count_24h"] == 500
    assert t["attack_ips_7d"] == 2
    assert t["blocked_ips"] == 1


def test_threat_score_empty_asset_zero(db_session):
    asset = DomainAsset(domain="quiet.com")
    db_session.add(asset)
    db_session.commit()
    t = wa.threat_score(db_session, asset)
    assert t["score"] == 0 and t["level"] == "低"


def test_auto_discover_new_domain_pending_no_auto_block(db_session):
    out = ab.block_ip(db_session, PUB, ["gcp"], auto_trigger=True,
                      domain="www.newsite.com")
    assert out[0]["status"] == "skipped"
    assert "待确认" in out[0]["message"]
    assets = db_session.query(DomainAsset).all()
    assert len(assets) == 1
    a = assets[0]
    assert a.domain == "newsite.com"
    assert a.source == "auto_discovered" and a.confirmed is False
    assert a.allow_auto_block is False
    # 手动封堵不受影响（GCP 未配置 failed，但不是 skipped）
    out = ab.block_ip(db_session, PUB, ["gcp"], auto_trigger=False,
                      domain="www.newsite.com")
    assert out[0]["status"] != "skipped"
    # 确认并开启自动封堵后资产闸放行
    a.confirmed = True
    a.allow_auto_block = True
    db_session.commit()
    assert wa.asset_auto_block_reason(db_session, "www.newsite.com") is None


def test_auto_discover_subdomain_no_duplicate(db_session):
    wa.discover_asset(db_session, "a.example.com", commit=True)
    wa.discover_asset(db_session, "b.example.com", commit=True)
    wa.discover_asset(db_session, "example.com", commit=True)
    assert db_session.query(DomainAsset).count() == 1
    # 已有人工资产时子域不重复建、行为不变
    db_session.add(DomainAsset(domain="known.com", allow_auto_block=True))
    db_session.commit()
    wa.discover_asset(db_session, "x.known.com", commit=True)
    assert db_session.query(DomainAsset).count() == 2
    assert wa.asset_auto_block_reason(db_session, "x.known.com") is None


def test_auto_discover_invalid_domain_no_asset(db_session):
    for bad in ("", "未知域名", "not a domain", "1.2.3.4", "-"):
        assert wa.discover_asset(db_session, bad, commit=True) is None
    assert db_session.query(DomainAsset).count() == 0
    assert wa.registrable_domain("a.b.example.co.uk") == "example.co.uk"
