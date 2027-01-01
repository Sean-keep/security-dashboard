"""风险评分 v3：八维重分配/历史只看最近/严重分段/未封口径/去峰趋势。

用户示例（2027-01-01）：当日238、近7天IP35、critical、最近刚攻击、
未封94%、趋势238 vs 日均975.9、S2、未解决45条历史9.98，旧分75.98。
"""
from datetime import timedelta

from app.models.address import Address
from app.models.alert import Alert
from app.models.asset import DomainAsset
from app.models.blocklist import BlocklistEntry
from app.services import whitelist_assets as wa
from app.utils.timezone import local_now

NOW = local_now().replace(hour=14, minute=11, second=7, microsecond=0)


def _f(t):
    return {f["name"]: f for f in t["factors"]}


def test_eight_factors_weights_sum_100(db_session):
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.commit()
    t = wa.threat_score(db_session, asset, now=NOW)
    assert len(t["factors"]) == 8
    assert sum(f["max"] for f in t["factors"]) == 100
    assert t["max_score"] == 100
    assert "攻击来源威胁" not in _f(t)


def test_history_only_latest_unresolved_not_count(db_session):
    """45条未解决不顶格：只按最近一条；处理最新一条明显降分。"""
    asset = DomainAsset(domain="example.com", asset_level="S5")
    db_session.add(asset)
    for i in range(44):
        db_session.add(Alert(
            title="x", content="example.com", src_ip="1.2.3.4",
            severity="critical", status="pending",
            created_at=NOW - timedelta(hours=1),
            last_seen_at=NOW - timedelta(hours=1)))
    latest = Alert(title="x", content="example.com", src_ip="1.2.3.4",
                   severity="low", status="pending",
                   created_at=NOW, last_seen_at=NOW)
    db_session.add(latest)
    db_session.commit()
    f = _f(wa.threat_score(db_session, asset, now=NOW))["历史告警继承"]
    assert f["value"] == "未解决 45 条·最近low"
    assert f["score"] == 2  # 最近 low 初始2，不被44条 critical 顶格
    latest.status = "resolved"
    db_session.commit()
    f = _f(wa.threat_score(db_session, asset, now=NOW))["历史告警继承"]
    assert f["score"] > 9  # 最新处理后轮到次新 critical（1h衰减）


def test_severity_segmented_by_today_ip_count(db_session):
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.add(Address(ip_address="1.2.3.4", domain="example.com",
                           attack_count=10, severity="critical",
                           end_time=NOW))
    db_session.commit()
    f = _f(wa.threat_score(db_session, asset, now=NOW))["攻击严重程度"]
    assert (f["value"], f["score"]) == ("critical×1个IP", 8)
    for i in range(5, 14):  # 再加9个 critical IP -> 共10个满格
        db_session.add(Address(ip_address=f"1.2.3.{i}",
                               domain="example.com", attack_count=10,
                               severity="critical", end_time=NOW))
    db_session.commit()
    f = _f(wa.threat_score(db_session, asset, now=NOW))["攻击严重程度"]
    assert (f["value"], f["score"]) == ("critical×10个IP", 15)


def test_unblocked_excludes_pending_and_non_auto_asset(db_session):
    asset = DomainAsset(domain="example.com", allow_auto_block=True)
    db_session.add(asset)
    for ip, sev in (("1.2.3.4", "critical"), ("1.2.3.5", "high"),
                    ("1.2.3.6", "low")):
        db_session.add(Address(ip_address=ip, domain="example.com",
                               attack_count=10, severity=sev, end_time=NOW))
    # 1.2.3.5 手动待确认：不进分母；low 不算已确认恶意
    db_session.add(BlocklistEntry(ip="1.2.3.5", channel="gcp",
                                  domain="example.com", status="pending"))
    db_session.commit()
    f = _f(wa.threat_score(db_session, asset, now=NOW))["未封堵风险"]
    assert f["value"] == "100%（1/1）" and f["score"] == 15
    asset.allow_auto_block = False
    db_session.commit()
    f = _f(wa.threat_score(db_session, asset, now=NOW))["未封堵风险"]
    assert f["value"] == "资产未开启自动封堵" and f["score"] == 0


def test_trend_baseline_drops_peak_day(db_session):
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    # 过去7天：一天5000峰值 + 六天各100；去峰日均=100，今日238 -> 趋势3
    db_session.add(Address(ip_address="1.2.3.4", domain="example.com",
                           attack_count=5000, severity="high",
                           end_time=NOW - timedelta(days=3)))
    for d in (1, 2, 4, 5, 6, 7):
        db_session.add(Address(ip_address="1.2.3.5", domain="example.com",
                               attack_count=100, severity="high",
                               end_time=NOW - timedelta(days=d)))
    db_session.add(Address(ip_address="1.2.3.6", domain="example.com",
                           attack_count=238, severity="high", end_time=NOW))
    db_session.commit()
    f = _f(wa.threat_score(db_session, asset, now=NOW))[
        "攻击趋势（今日 vs 过去7天去峰日均）"]
    assert f["value"] == "238 vs 100.0" and f["score"] == 3


def test_user_example_new_vs_old(db_session):
    """按用户示例构造：238次/35IP/1个critical/未封94%/S2/45条未解决。

    假设未封 IP 均为应自动封堵（无 pending）、最近告警为刚发生的
    critical、过去7天均匀（去峰日均≈975.9）。
    旧分 14+8+0+15+10+10+1+8+9.98=75.98；
    新分 18+8+8+10+15+1+8+10=78（单 critical 降7、死权重
    重分配升9、历史按最近满格；满分100可达）。
    """
    asset = DomainAsset(domain="example.com", asset_level="S2",
                        allow_auto_block=True)
    db_session.add(asset)
    # 今日238次：1个critical IP + 33个high IP；另1个IP近7天内
    db_session.add(Address(ip_address="1.2.3.4", domain="example.com",
                           attack_count=238 - 33, severity="critical",
                           end_time=NOW))
    for i in range(5, 38):
        db_session.add(Address(ip_address=f"1.2.3.{i}",
                               domain="example.com", attack_count=1,
                               severity="high", end_time=NOW))
    db_session.add(Address(ip_address="1.2.4.4", domain="example.com",
                           attack_count=1, severity="high",
                           end_time=NOW - timedelta(days=2)))
    # 过去7天均匀 976/天（同一IP逐日台账行）
    for d in range(1, 8):
        db_session.add(Address(ip_address="1.2.4.5", domain="example.com",
                               attack_count=976, severity="high",
                               end_time=NOW - timedelta(days=d)))
    # 已封2个恶意IP -> 未封 34/36≈94%
    for ip in ("1.2.3.4", "1.2.3.5"):
        db_session.add(BlocklistEntry(ip=ip, channel="gcp",
                                      domain="example.com", status="active"))
    for _ in range(45):
        db_session.add(Alert(title="x", content="example.com",
                             src_ip="1.2.3.4", severity="critical",
                             status="pending", created_at=NOW,
                             last_seen_at=NOW))
    db_session.commit()
    t = wa.threat_score(db_session, asset, now=NOW)
    f = _f(t)
    assert f["当日攻击次数"]["score"] == 18
    assert f["攻击严重程度"]["score"] == 8
    assert f["未封堵风险"]["value"].startswith("94%")
    assert f["历史告警继承"]["value"] == "未解决 45 条·最近critical"
    assert t["score"] == 78
