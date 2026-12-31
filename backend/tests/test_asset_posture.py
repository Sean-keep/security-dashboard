"""资产态势：口径同 threat_scores，白名单不计，待确认单标。"""
import json
from datetime import timedelta

from app.models.address import Address
from app.models.alert import Alert
from app.models.asset import DomainAsset
from app.models.blocklist import BlocklistEntry
from app.models.whitelist import WhitelistEntry
from app.services import asset_posture as ap
from app.utils.timezone import local_now

NOW = local_now()


def _seed(db):
    asset = DomainAsset(domain="example.com", confirmed=True)
    pending = DomainAsset(domain="newpay.com", confirmed=False,
                          source="auto_discovered", allow_auto_block=False)
    db.add_all([asset, pending])
    db.add(WhitelistEntry(value="8.8.8.8", reason="办公出口"))
    db.add_all([
        Address(ip_address="1.2.3.4", domain="www.example.com",
                country="印度", attack_count=120, severity="critical",
                end_time=NOW - timedelta(hours=1)),
        Address(ip_address="5.6.7.8", domain="example.com",
                country="巴基斯坦", attack_count=30, severity="high",
                end_time=NOW - timedelta(days=2)),
        # 白名单 IP：次数/国家/趋势都不计
        Address(ip_address="8.8.8.8", domain="example.com",
                country="中国", attack_count=999, severity="critical",
                end_time=NOW - timedelta(minutes=5)),
        Address(ip_address="9.9.9.9", domain="newpay.com",
                country="孟加拉", attack_count=10, severity="medium",
                end_time=NOW - timedelta(hours=3)),
        BlocklistEntry(ip="1.2.3.4", channel="cf", domain="example.com",
                       status="active"),
        BlocklistEntry(ip="5.6.7.8", channel="gcp", domain="example.com",
                       status="pending"),
    ])
    db.commit()
    return asset, pending


def test_posture_list_whitelist_excluded_and_pending_marked(db_session):
    _seed(db_session)
    out = ap.asset_postures(db_session, now=NOW)
    assert out["total"] == 2 and out["pending_total"] == 1
    row = next(r for r in out["list"] if r["domain"] == "example.com")
    assert row["confirmed"] is True
    assert row["attack_count_24h"] == 120
    assert row["attack_count_7d"] == 150
    assert row["attack_ips_7d"] == 2
    assert row["max_severity"] == "critical"
    assert row["country_top"][0] == {"country": "印度", "count": 120}
    assert all(c["country"] != "中国" for c in row["country_top"])
    assert sum(row["trend_7d"]) == 150
    assert sum(row["trend_24h"]) == 120
    assert row["block_status"] == {"blocked_ips": 1, "unblocked_ips": 1,
                                    "pending": 1, "failed": 0}
    pend = next(r for r in out["list"] if r["domain"] == "newpay.com")
    assert pend["confirmed"] is False
    assert pend["attack_count_7d"] == 10


def test_posture_detail_ips_timeline_path_status(db_session):
    asset, _ = _seed(db_session)
    db_session.add(Alert(
        title="高频攻击IP检测", severity="high", src_ip="1.2.3.4",
        created_at=NOW - timedelta(hours=1),
        raw_logs=json.dumps([
            {"server_name": "www.example.com",
             "request_uri": "/prod-api/login?x=1", "request_status": 404},
            {"server_name": "example.com",
             "request_uri": "/prod-api/login", "request_status": "403"},
            {"server_name": "other.com", "request_uri": "/evil",
             "request_status": 200},
        ])))
    db_session.commit()
    detail = ap.asset_posture_detail(db_session, asset, now=NOW)
    ips = {e["ip"]: e for e in detail["attack_ips"]}
    assert ips["1.2.3.4"]["blocked"] is True
    assert ips["1.2.3.4"]["attack_count"] == 120
    assert ips["8.8.8.8"]["whitelisted"] is True
    assert ips["8.8.8.8"]["attack_count"] == 0  # 白名单不计次数
    assert detail["timeline"][0]["ip"] == "1.2.3.4"
    assert all(t["ip"] != "8.8.8.8" for t in detail["timeline"])
    assert detail["path_top"] == [{"path": "/prod-api/login", "count": 2}]
    assert {s["status"] for s in detail["status_dist"]} == {"403", "404"}
    assert "样本" in detail["path_note"]


def test_posture_empty(db_session):
    out = ap.asset_postures(db_session, now=NOW)
    assert out["list"] == [] and out["total"] == 0
