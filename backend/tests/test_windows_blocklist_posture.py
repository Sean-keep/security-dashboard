"""封堵列表 + 资产态势今天/昨天/近7天窗口逐字段同口径。"""
import asyncio
from datetime import datetime, timedelta

from app.api.blocklist import list_blocklist
from app.models.address import Address
from app.models.address_domain import AddressDomain
from app.models.asset import DomainAsset
from app.models.blocklist import BlocklistEntry
from app.services import asset_posture as ap

NOW = datetime(2027, 1, 1, 15, 0, 0)


def _seed_posture(db):
    asset = DomainAsset(domain="moonpaym.com", confirmed=True,
                        allow_auto_block=False)
    db.add(asset)
    db.add_all([
        # 今天：202 次、比利时、critical、已封
        Address(ip_address="1.1.1.1", domain="moonpaym.com",
                country="比利时", attack_count=202, severity="critical",
                end_time=NOW - timedelta(hours=1)),
        # 昨天：118 次、法国、high、未封
        Address(ip_address="2.2.2.2", domain="moonpaym.com",
                country="法国", attack_count=118, severity="high",
                end_time=NOW - timedelta(days=1, hours=2)),
        # 3天前：只进近7天
        Address(ip_address="3.3.3.3", domain="moonpaym.com",
                country="巴基斯坦", attack_count=1000, severity="medium",
                end_time=NOW - timedelta(days=3)),
        BlocklistEntry(ip="1.1.1.1", channel="gcp",
                       domain="moonpaym.com", status="active",
                       blocked_at=NOW - timedelta(minutes=30)),
        BlocklistEntry(ip="2.2.2.2", channel="gcp",
                       domain="moonpaym.com", status="pending",
                       blocked_at=None,
                       created_at=NOW - timedelta(days=1)),
    ])
    db.commit()
    return asset


def test_posture_windows_each_field_same_window(db_session):
    _seed_posture(db_session)
    today = ap.asset_postures(db_session, now=NOW, window="today")["list"][0]
    assert today["attack_count"] == 202 and today["attack_ip_count"] == 1
    assert today["country_top"] == [{"country": "比利时", "count": 202}]
    assert today["max_severity"] == "critical"
    assert today["coverage_rate"] == 100
    assert today["block_status"]["pending"] == 0
    assert sum(today["trend"]) == 202 and len(today["trend"]) == 12
    # 对照数仍在且标注分开
    assert today["attack_count_yesterday"] == 118
    assert today["attack_count_7d"] == 1320

    yday = ap.asset_postures(
        db_session, now=NOW, window="yesterday")["list"][0]
    assert yday["attack_count"] == 118 and yday["attack_ip_count"] == 1
    assert yday["country_top"] == [{"country": "法国", "count": 118}]
    assert yday["max_severity"] == "high"
    assert yday["coverage_rate"] == 0
    assert yday["block_status"]["pending"] == 1
    assert sum(yday["trend"]) == 118

    week = ap.asset_postures(db_session, now=NOW, window="7d")["list"][0]
    assert week["attack_count"] == 1320 and week["attack_ip_count"] == 3
    assert week["country_top"][0] == {"country": "巴基斯坦", "count": 1000}
    assert week["coverage_rate"] == 33
    assert sum(week["trend"]) == 1320 and len(week["trend"]) == 7


def test_posture_detail_yesterday_excludes_today(db_session):
    asset = _seed_posture(db_session)
    detail = ap.asset_posture_detail(
        db_session, asset, now=NOW, window="yesterday")
    assert [e["ip"] for e in detail["attack_ips"]] == ["2.2.2.2"]
    assert detail["attack_count"] == 118
    assert detail["attack_ips_window_label"] == "昨天"


def test_posture_coverage_denominator_same_window_ips(db_session):
    """覆盖率分母=同窗口实际攻击 IP 集，不混历史/关联残留。

    复现：今天实际 2 个攻击 IP（1 已封 1 未封），另有历史关联、
    关联残留、次日关联不得进今天分母；低次数多域名 IP 份额>0 进分母。
    """
    asset = DomainAsset(domain="moonpaym.com", confirmed=True,
                        allow_auto_block=False)
    db_session.add(asset)
    today = NOW.replace(hour=0, minute=0, second=0, microsecond=0)
    db_session.add_all([
        # 今天实际攻击：1 已封 + 1 未封
        Address(ip_address="1.1.1.1", domain="moonpaym.com",
                attack_count=100, severity="critical",
                end_time=NOW - timedelta(hours=1)),
        Address(ip_address="2.2.2.2", domain="moonpaym.com",
                attack_count=50, severity="high",
                end_time=NOW - timedelta(hours=2)),
        BlocklistEntry(ip="1.1.1.1", channel="gcp",
                       domain="moonpaym.com", status="active",
                       blocked_at=NOW - timedelta(minutes=30)),
        # 历史关联：昨天打过本资产，今天打别的域名
        Address(ip_address="9.9.9.9", domain="other.com",
                attack_count=80, severity="high",
                end_time=NOW - timedelta(hours=1)),
        AddressDomain(ip_address="9.9.9.9", domain="moonpaym.com",
                      attack_count=80,
                      last_attack_at=NOW - timedelta(days=1)),
        # 关联残留：关联 last 在今天但窗口内无台账行（次数 0）
        AddressDomain(ip_address="8.8.8.8", domain="moonpaym.com",
                      attack_count=10,
                      last_attack_at=NOW - timedelta(hours=1)),
        # 低次数多域名：今天 1 次摊到 10 个关联域名，份额 0.1>0 进分母
        Address(ip_address="7.7.7.7", domain="moonpaym.com",
                attack_count=1, severity="medium",
                end_time=NOW - timedelta(hours=1)),
        # 次日关联：昨天台账行是别的域名，今天才打本资产，
        # 不得混进昨天分母（近7天仍算）
        Address(ip_address="6.6.6.6", domain="other.com",
                attack_count=100, severity="high",
                end_time=today - timedelta(hours=2)),
        AddressDomain(ip_address="6.6.6.6", domain="moonpaym.com",
                      attack_count=100,
                      last_attack_at=NOW - timedelta(hours=1)),
    ])
    db_session.add(AddressDomain(
        ip_address="7.7.7.7", domain="moonpaym.com",
        attack_count=1, last_attack_at=NOW - timedelta(hours=1)))
    for i in range(9):
        db_session.add(AddressDomain(
            ip_address="7.7.7.7", domain=f"site{i}.com",
            attack_count=1, last_attack_at=NOW - timedelta(hours=1)))
    db_session.commit()

    row = ap.asset_postures(
        db_session, now=NOW, window="today")["list"][0]
    assert row["attack_ip_count"] == 3
    assert row["block_status"]["blocked_ips"] == 1
    assert row["block_status"]["unblocked_ips"] == 2
    assert row["coverage_rate"] == 33
    detail = ap.asset_posture_detail(
        db_session, asset, now=NOW, window="today")
    assert {e["ip"] for e in detail["attack_ips"]} == {
        "1.1.1.1", "2.2.2.2", "7.7.7.7"}
    assert detail["attack_ip_count"] == 3

    yday = ap.asset_postures(
        db_session, now=NOW, window="yesterday")["list"][0]
    assert yday["attack_ip_count"] == 0
    assert yday["block_status"]["unblocked_ips"] == 0
    week = ap.asset_postures(
        db_session, now=NOW, window="7d")["list"][0]
    # 近7天：今天 3 个；次日才关联的 IP 昨天份额不归本资产（未来关联不污染）
    assert week["attack_ip_count"] == 3


def _seed_blocklist(db):
    from app.utils.timezone import local_now
    now = local_now()
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    db.add_all([
        BlocklistEntry(ip="1.1.1.1", channel="gcp", status="active",
                       blocked_at=today + timedelta(hours=1),
                       expires_at=today + timedelta(hours=5)),
        # pending blocked_at 为空，靠 created_at 进昨天窗口
        BlocklistEntry(ip="2.2.2.2", channel="gcp", status="pending",
                       blocked_at=None,
                       created_at=today - timedelta(hours=2)),
        BlocklistEntry(ip="3.3.3.3", channel="cloudflare",
                       domain="moonpaym.com", status="failed",
                       blocked_at=today - timedelta(days=3)),
        # 10 天前封且 10 天前解封（updated_at=解封时刻）
        BlocklistEntry(ip="4.4.4.4", channel="gcp", status="expired",
                       blocked_at=today - timedelta(days=10),
                       created_at=today - timedelta(days=10),
                       updated_at=today - timedelta(days=10)),
    ])
    db.commit()


def _list(db, window):
    resp = asyncio.run(list_blocklist(window=window, db=db,
                                      current_user=None))
    assert resp.code == 200
    return resp.data


def test_blocklist_windows_list_and_stats_same_window(db_session):
    _seed_blocklist(db_session)
    today = _list(db_session, "today")
    assert [r["ip"] for r in today["list"]] == ["1.1.1.1"]
    assert today["active_count"] == 1 and today["pending_count"] == 0
    assert today["failed_count"] == 0 and today["released_count"] == 0
    assert today["expiring_today_count"] == 1

    yday = _list(db_session, "yesterday")
    assert [r["ip"] for r in yday["list"]] == ["2.2.2.2"]
    assert yday["pending_count"] == 1 and yday["active_count"] == 0

    week = _list(db_session, "7d")
    assert {r["ip"] for r in week["list"]} == {
        "1.1.1.1", "2.2.2.2", "3.3.3.3"}
    assert week["failed_count"] == 1 and week["released_count"] == 0

    all_rows = _list(db_session, "all")
    assert all_rows["total"] == 4 and all_rows["released_count"] == 1

    bad = asyncio.run(list_blocklist(window="30d", db=db_session,
                                     current_user=None))
    assert bad.code == 400


def test_asset_overview_windows_same_window(db_session):
    """资产域名攻击概览：今天/昨天/近7天次数、IP、已封、最近同窗口。"""
    asset = _seed_posture(db_session)
    today = ap.asset_overviews(db_session, [asset], now=NOW,
                               window="today")[asset.id]
    assert today["window_label"] == "今天"
    assert today["attack_count"] == 202 and today["attack_ip_count"] == 1
    assert today["blocked_ips"] == 1 and today["unblocked_ips"] == 0
    assert today["last_attack_at"] == "2027-01-01 14:00:00"

    yday = ap.asset_overviews(db_session, [asset], now=NOW,
                              window="yesterday")[asset.id]
    assert yday["attack_count"] == 118 and yday["attack_ip_count"] == 1
    assert yday["blocked_ips"] == 0 and yday["unblocked_ips"] == 1
    assert yday["last_attack_at"] == "2026-12-31 13:00:00"

    week = ap.asset_overviews(db_session, [asset], now=NOW,
                              window="7d")[asset.id]
    assert week["attack_count"] == 1320 and week["attack_ip_count"] == 3
    assert week["blocked_ips"] == 1 and week["unblocked_ips"] == 2
    assert week["last_attack_at"] == "2027-01-01 14:00:00"
