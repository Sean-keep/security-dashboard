"""风险评分 v4：未封部分分/历史5/最近衰减/重要性乘数/成功访问。

用户示例2（2027-01-01）：当日202、近7天IP7、critical×1、
最近15:03（约8分钟前）、未开自动封堵、S3、未解决7条最近critical，
v3 分 62（未封0）。v4：22+6+8+10+未封一半+成功0+历史~5，S3×1.0。
"""
import json
from datetime import timedelta

from app.models.address import Address
from app.models.alert import Alert
from app.models.asset import DomainAsset
from app.services import whitelist_assets as wa
from app.utils.timezone import local_now

NOW = local_now().replace(hour=15, minute=11, second=55, microsecond=0)


def _f(t):
    return {f["name"]: f for f in t["factors"]}


def test_recent_attack_ongoing_decay(db_session):
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.add(Address(ip_address="1.2.3.4", domain="example.com",
                           attack_count=10, severity="high", end_time=NOW))
    db_session.commit()
    for minutes, score in ((5, 10), (20, 8), (60, 5), (120, 3),
                           (300, 2), (600, 1), (800, 0)):
        f = _f(wa.threat_score(
            db_session, asset, now=NOW + timedelta(minutes=minutes)))
        assert f["最近攻击时间"]["score"] == score, minutes


def test_importance_multiplier_no_attack_near_zero(db_session):
    for level, mult in (("S1", "S1 ×1.10"), ("S5", "S5 ×0.90")):
        asset = DomainAsset(domain=f"{level.lower()}.com",
                            asset_level=level)
        db_session.add(asset)
        db_session.commit()
        t = wa.threat_score(db_session, asset, now=NOW)
        assert t["score"] == 0  # 无攻击重要性不单独占分
        assert _f(t)["目标资产重要性（乘数）"]["value"] == mult


def test_success_access_sample_counts_non_root_200(db_session):
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    docs = [
        {"src_ip": "1.2.3.4", "server_name": "example.com",
         "request_url": "/api/order/123", "request_status": 200,
         "@timestamp": "2027-01-01T15:00:00"},
        {"src_ip": "1.2.3.4", "server_name": "example.com",
         "request_url": "/", "request_status": 200,
         "@timestamp": "2027-01-01T15:00:01"},  # 根目录不计
        {"src_ip": "1.2.3.4", "server_name": "example.com",
         "request_url": "/admin", "request_status": 403,
         "@timestamp": "2027-01-01T15:00:02"},  # 非200不计
        {"src_ip": "1.2.3.5", "server_name": "other.com",
         "request_url": "/api/x", "request_status": "200",
         "@timestamp": "2027-01-01T15:00:03"},  # 别资产不串
    ] + [{"src_ip": "1.2.3.4", "server_name": "www.example.com",
          "request_uri": f"/api/item/{i}", "request_status": 200,
          "@timestamp": f"2027-01-01T15:01:{i:02d}"} for i in range(4)]
    db_session.add(Alert(title="x", content="example.com",
                         src_ip="1.2.3.4", severity="critical",
                         status="pending", created_at=NOW,
                         last_seen_at=NOW, raw_logs=json.dumps(docs)))
    db_session.commit()
    f = _f(wa.threat_score(db_session, asset, now=NOW))[
        "攻击请求获得200响应（辅助）"]
    assert f["value"] == "5次（今日样本，非确认利用成功）" and f["score"] == 2.5


def test_user_example2_unblocked_partial(db_session):
    """202次/7IP/critical×1/未开自动封堵/S3/未解决7条。

    7个IP均high以上未封：未封100%但未开自动封堵只给一半7.5；
    新口径今日告警不进历史、趋势爆发5分，基础分 22+6+8+10+7.5+0+5+0=58.5，归一威胁=58.5/95×100≈61.58，S3×1.0 综合=威胁。
    """
    asset = DomainAsset(domain="example.com", asset_level="S3",
                        allow_auto_block=False)
    db_session.add(asset)
    db_session.add(Address(ip_address="1.2.3.4", domain="example.com",
                           attack_count=196, severity="critical",
                           end_time=NOW - timedelta(minutes=8)))
    for i in range(5, 11):
        db_session.add(Address(ip_address=f"1.2.3.{i}",
                               domain="example.com", attack_count=1,
                               severity="high",
                               end_time=NOW - timedelta(minutes=8)))
    for _ in range(7):
        db_session.add(Alert(title="x", content="example.com",
                             src_ip="1.2.3.4", severity="critical",
                             status="pending", created_at=NOW,
                             last_seen_at=NOW))
    db_session.commit()
    t = wa.threat_score(db_session, asset, now=NOW)
    f = _f(t)
    assert f["当日攻击次数"]["score"] == 22
    assert f["未封堵风险"]["score"] == 7.5
    assert "未开自动封堵，最高一半" in f["未封堵风险"]["value"]
    assert f["历史告警继承"]["max"] == 5
    assert t["base_score"] == 58.5
    assert t["threat_score"] == t["score"] == 61.58
