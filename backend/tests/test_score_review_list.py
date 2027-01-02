"""外部评审清单评分修复回归。

P1：严重程度 IP+资产+日（误报排除、已解决保留）、历史继承
衰减最高、200 辅助口径（时间未知不计今日）、今日告警不进
历史继承；P2：趋势恢复、威胁/综合双分、24h 滚动口径、
乘数因子展示字段。
"""
import json
from datetime import timedelta

from app.models.address import Address
from app.models.address_domain import AddressDomain
from app.models.alert import Alert
from app.models.asset import DomainAsset
from app.services import whitelist_assets as wa
from app.utils.timezone import local_now

NOW = local_now().replace(hour=15, minute=0, second=0, microsecond=0)
TODAY = NOW.replace(hour=0, minute=0)
IP = "1.2.3.4"


def _f(t):
    return {f["name"]: f for f in t["factors"]}


def _alert(db, domain, severity, when, status="pending", ip=IP, **kw):
    db.add(Alert(title="攻击", content=f"攻击域名 {domain}",
                 src_ip=ip, severity=severity, status=status,
                 created_at=when, last_seen_at=when, **kw))


def test_severity_per_asset_not_polluted_and_false_positive(db_session):
    """同 IP 打 api=Low、admin=Critical：api 不被污染；
    误报 critical 不计，已解决 critical 保留当日等级。"""
    api = DomainAsset(domain="api.com")
    admin = DomainAsset(domain="admin.com")
    db_session.add_all([api, admin])
    for domain in ("api.com", "admin.com"):
        db_session.add(Address(ip_address=IP, domain=domain,
                               attack_count=10, severity="low",
                               end_time=NOW - timedelta(minutes=5)))
        db_session.add(AddressDomain(
            ip_address=IP, domain=domain, attack_count=10,
            last_attack_at=NOW - timedelta(minutes=5)))
    _alert(db_session, "api.com", "low", NOW - timedelta(hours=1))
    _alert(db_session, "admin.com", "critical",
           NOW - timedelta(hours=1))
    _alert(db_session, "api.com", "critical",
           NOW - timedelta(minutes=30), status="false_positive")
    db_session.commit()
    batch = wa.threat_scores(db_session, [api, admin], now=NOW)
    assert _f(batch[api.id])["攻击严重程度"]["value"] == "low×1个IP"
    assert _f(batch[admin.id])["攻击严重程度"]["value"] == "critical×1个IP"
    # 已解决真实攻击保留当日等级（不是误报就不排除）
    _alert(db_session, "api.com", "high",
           NOW - timedelta(minutes=20), status="resolved")
    db_session.commit()
    t = wa.threat_score(db_session, api, now=NOW)
    assert _f(t)["攻击严重程度"]["value"] == "high×1个IP"


def test_history_decay_max_yesterday_critical_today_low(db_session):
    """昨日 Critical 未解决 + 今日 Low：历史仍按昨日 Critical
    衰减，今日 Low 不覆盖也不进历史继承。"""
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    _alert(db_session, "example.com", "critical",
           NOW - timedelta(days=1))
    _alert(db_session, "example.com", "low", NOW - timedelta(hours=1))
    db_session.commit()
    f = _f(wa.threat_score(db_session, asset, now=NOW))["历史告警继承"]
    assert f["value"] == "历史未解决 1 条·最高衰减critical"
    assert f["score"] == 4.24  # V3: 6 × 0.5^(24/48)


def test_history_yesterday_critical_and_later_low(db_session):
    """昨日 Critical + 昨日稍晚 Low：取衰减最高，不取最近。"""
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    _alert(db_session, "example.com", "critical",
           TODAY - timedelta(hours=20))
    _alert(db_session, "example.com", "low", TODAY - timedelta(hours=2))
    db_session.commit()
    f = _f(wa.threat_score(db_session, asset, now=NOW))["历史告警继承"]
    assert "最高衰减critical" in f["value"] and f["score"] > 3


def test_history_resolved_critical_zero_and_today_not_inherited(db_session):
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    _alert(db_session, "example.com", "critical",
           NOW - timedelta(days=1), status="resolved")
    _alert(db_session, "example.com", "critical",
           NOW - timedelta(hours=1))  # 今日告警走实时风险
    db_session.commit()
    f = _f(wa.threat_score(db_session, asset, now=NOW))["历史告警继承"]
    assert f["value"] == "历史未解决 0 条" and f["score"] == 0


def test_http200_auxiliary_unknown_time_not_counted_today(db_session):
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    docs = [
        {"src_ip": IP, "server_name": "example.com",
         "request_url": "/api/x", "request_status": 200,
         "@timestamp": NOW.strftime("%Y-%m-%dT%H:%M:%S")},
        {"src_ip": IP, "server_name": "example.com",
         "request_url": "/api/y", "request_status": 200},  # 时间未知
        {"src_ip": IP, "server_name": "example.com",
         "request_url": "/api/z", "request_status": 200,
         "@timestamp": "not-a-time"},  # 时间不可解析
    ]
    _alert(db_session, "example.com", "critical", NOW,
           raw_logs=json.dumps(docs))
    db_session.commit()
    f = _f(wa.threat_score(db_session, asset, now=NOW))[
        "攻击响应辅助证据"]
    assert f["max"] == 5
    assert f["value"].startswith("1次")
    assert "无明确利用成功证据" in f["value"] and f["score"] == 0


def test_trend_burst_flat_drop_distinguished(db_session):
    """同为今日1000：爆发（日均100）> 持平（950）> 骤降场景
    今日100 vs 日均1000。"""
    scores = {}
    for name, today_count, past in (("burst", 1000, 100),
                                    ("flat", 1000, 950),
                                    ("drop", 100, 1000)):
        asset = DomainAsset(domain=f"{name}.com")
        db_session.add(asset)
        db_session.add(Address(
            ip_address=IP, domain=f"{name}.com", attack_count=today_count,
            severity="high", end_time=NOW - timedelta(minutes=5)))
        for d in range(1, 8):
            db_session.add(Address(
                ip_address="5.6.7.8", domain=f"{name}.com",
                attack_count=past, severity="high",
                end_time=NOW - timedelta(days=d)))
        db_session.commit()
        scores[name] = _f(wa.threat_score(db_session, asset, now=NOW))[
            "攻击趋势（今日 vs 过去7天去峰日均）"]["score"]
    assert scores["burst"] == 6
    assert scores["flat"] == 2.4
    assert scores["drop"] == 0


def test_single_score_s5_importance_independent(db_session):
    """S5 测试资产 Critical 攻击：威胁评分不被乘数降低，
    综合风险分低于威胁评分；乘数因子 kind/max 供前端 +x/-x。"""
    asset = DomainAsset(domain="test.example.com", asset_level="S5")
    db_session.add(asset)
    db_session.add(Address(ip_address=IP, domain="test.example.com",
                           attack_count=1000, severity="critical",
                           end_time=NOW - timedelta(minutes=5)))
    db_session.commit()
    t = wa.threat_score(db_session, asset, now=NOW)
    assert t["threat_score"] == t["score"]
    assert "composite_score" not in t
    assert t["level"] in ("高", "严重")
    imp = _f(t)["目标资产重要性及影响"]
    assert imp["value"] == "S5" and imp["score"] == 1 and imp["max"] == 5


def test_attack_count_24h_rolling_not_calendar_day(db_session):
    """昨日20:00-21:00 的100次：今日0、滚动24h含、历史100、
    近7天含今日100。"""
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    start = TODAY - timedelta(hours=4)   # 昨日20:00
    db_session.add(Address(
        ip_address=IP, domain="example.com", attack_count=100,
        severity="high", start_time=start,
        end_time=start + timedelta(hours=1),
        created_at=start))
    db_session.commit()
    t = wa.threat_score(db_session, asset, now=NOW)
    assert t["attack_count_today"] == 0
    assert t["attack_count_24h"] == 100
    assert t["attack_count_history"] == 100
    assert t["attack_count_7d"] == 100


def test_today_zero_history_retained(db_session):
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.add(Address(ip_address=IP, domain="example.com",
                           attack_count=50, severity="high",
                           end_time=NOW - timedelta(days=3)))
    _alert(db_session, "example.com", "high", NOW - timedelta(days=2))
    db_session.commit()
    t = wa.threat_score(db_session, asset, now=NOW)
    assert t["attack_count_today"] == 0
    assert t["attack_count_history"] == 50
    assert _f(t)["历史告警继承"]["score"] == 2.4  # V3 High4.8 半衰减
