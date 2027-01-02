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


def test_ten_factors_v3_weights_sum_100(db_session):
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.commit()
    t = wa.threat_score(db_session, asset, now=NOW)
    assert len(t["factors"]) == 10  # 九计分因子+情报未覆盖
    assert sum(f["max"] or 0 for f in t["factors"]) == 100
    assert t["max_score"] == 100
    assert "攻击来源威胁" not in _f(t)


def test_history_only_latest_unresolved_not_count(db_session):
    """历史未解决逐条衰减取最高：昨日 Critical 不被更新的 Low 覆盖，
    多条不累加（45条不顶格到超过单条上限）。"""
    asset = DomainAsset(domain="example.com", asset_level="S5")
    db_session.add(asset)
    for i in range(44):
        db_session.add(Alert(
            title="x", content="example.com", src_ip="1.2.3.4",
            severity="critical", status="pending",
            created_at=NOW - timedelta(days=1, hours=1),
            last_seen_at=NOW - timedelta(days=1, hours=1)))
    latest = Alert(title="x", content="example.com", src_ip="1.2.3.4",
                   severity="low", status="pending",
                   created_at=NOW - timedelta(days=1),
                   last_seen_at=NOW - timedelta(days=1))
    db_session.add(latest)
    db_session.commit()
    f = _f(wa.threat_score(db_session, asset, now=NOW))["历史告警继承"]
    assert f["value"] == "历史未解决 45 条·最高衰减critical"
    assert f["score"] > 3  # 昨日 critical 衰减最高，不被更新的 low 覆盖
    latest.status = "resolved"
    db_session.commit()
    f = _f(wa.threat_score(db_session, asset, now=NOW))["历史告警继承"]
    assert f["score"] > 3  # low 处理后仍是昨日 critical 衰减值


def test_severity_segmented_by_today_ip_count(db_session):
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.add(Address(ip_address="1.2.3.4", domain="example.com",
                           attack_count=10, severity="critical",
                           end_time=NOW))
    db_session.commit()
    f = _f(wa.threat_score(db_session, asset, now=NOW))["攻击严重程度"]
    assert (f["value"], f["score"]) == ("critical×1个IP", 9.07)
    for i in range(5, 14):  # 再加9个 critical IP -> 共10个满格
        db_session.add(Address(ip_address=f"1.2.3.{i}",
                               domain="example.com", attack_count=10,
                               severity="critical", end_time=NOW))
    db_session.commit()
    f = _f(wa.threat_score(db_session, asset, now=NOW))["攻击严重程度"]
    assert (f["value"], f["score"]) == ("critical×10个IP", 17)  # 累计封顶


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
    assert f["value"] == "100%（1/1）" and f["score"] == 11
    asset.allow_auto_block = False
    db_session.commit()
    f = _f(wa.threat_score(db_session, asset, now=NOW))["未封堵风险"]
    # v4：未开自动封堵按同一比例计，最高一半
    assert f["value"] == "100%（1/1）·未开自动封堵，最高一半"
    assert f["score"] == 5.5


def test_trend_factor_restored_depeak(db_session):
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    # 趋势恢复独立5分：今日238 vs 去峰日均100，趋势高分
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
    f = _f(wa.threat_score(db_session, asset, now=NOW))
    assert f["攻击趋势（今日 vs 过去7天去峰日均）"]["value"] == "238 vs 100.0"
    assert f["攻击趋势（今日 vs 过去7天去峰日均）"]["score"] == 4.8  # 比值2.38档
    assert f["攻击响应辅助证据"]["score"] == 0


def test_user_example_new_vs_old(db_session):
    """按用户示例构造：238次/35IP/1个critical/未封94%/S2/45条未解决。

    假设未封 IP 均为应自动封堵（无 pending）、最近告警为刚发生的
    critical、过去7天均匀（去峰日均≈975.9）。
    新口径：今日告警不进历史继承，趋势238 vs 976给1分，基础22+8+8+10+15+0+1+0=64，归一威胁=64/95×100≈67.37，再×S2乘数1.05≈70.74。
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
    assert f["当日攻击次数"]["score"] == 20.16
    assert f["攻击严重程度"]["score"] == 17  # critical+33 high累计封顶
    assert f["未封堵风险"]["value"].startswith("94%")
    assert f["历史告警继承"]["value"] == "历史未解决 0 条"  # 今日告警不重复继承
    assert f["攻击趋势（今日 vs 过去7天去峰日均）"]["score"] == 0  # 比值<0.5
    # V3单分：20.16+11+17+11+0+11+0+4(S2)+0=74.16
    assert t["score"] == t["threat_score"] == 74.16
