"""首页概览聚合接口。

前端 ``getDashboardStats`` 先打 ``GET /dashboard/stats``；它 404 时才会退回三个
旧端点。契约一断，首页三张卡就全挂 —— 所以这里把形状钉死。
"""
from tests.conftest import login_headers


def test_dashboard_stats_shape(client):
    h = login_headers(client)
    resp = client.get("/api/dashboard/stats", headers=h)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["code"] == 200
    d = body["data"]
    assert set(d) >= {"address_count", "rule_count", "alert", "trend"}
    assert isinstance(d["address_count"], int)
    assert isinstance(d["rule_count"], int)
    assert set(d["alert"]) >= {"total", "today", "critical", "high", "pending", "trend"}
    assert len(d["trend"]) == 7
    assert set(d["trend"][0]) == {"date", "count"}


def test_dashboard_stats_requires_auth(client):
    assert client.get("/api/dashboard/stats").status_code in (401, 403)


def test_dashboard_matches_alert_stats(client):
    """两处统计必须同源，否则首页卡片和告警页会对不上。"""
    h = login_headers(client)
    dash = client.get("/api/dashboard/stats", headers=h).json()["data"]
    alert = client.get("/api/alerts/stats", headers=h).json()["data"]
    assert dash["alert"]["total"] == alert["total"]
    assert dash["trend"] == alert["trend"]


def test_rule_list_accepts_page_size_1(client):
    """回退路径拼装时用 page_size=1 —— 历史下限 ge=10 会把它打回 422。"""
    h = login_headers(client)
    resp = client.get("/api/rules?page_size=1", headers=h)
    assert resp.status_code == 200, resp.text


def test_dashboard_ops_sections(client, db_session):
    """封堵/资产/白名单/开关板块：计数口径钉死。"""
    from datetime import timedelta

    from app.models.asset import DomainAsset
    from app.models.blocklist import BlocklistEntry
    from app.models.whitelist import WhitelistEntry
    from app.utils.timezone import local_now

    now = local_now()
    db_session.add_all([
        BlocklistEntry(ip="1.2.3.4", channel="gcp", status="active",
                       blocked_at=now),
        BlocklistEntry(ip="1.2.3.5", channel="gcp", status="active",
                       blocked_at=now - timedelta(days=2),
                       verify_status="abnormal"),
        BlocklistEntry(ip="1.2.3.6", channel="cloudflare",
                       status="pending"),
        BlocklistEntry(ip="1.2.3.7", channel="gcp", status="failed"),
        DomainAsset(domain="example.com", allow_auto_block=True,
                    created_by="admin"),
        DomainAsset(domain="auto.example.org", allow_auto_block=False,
                    created_by="自动识别", remark="自动识别待确认"),
        WhitelistEntry(value="10.0.0.0/8", enabled=True),
        WhitelistEntry(value="10.1.0.0/16", enabled=False),
        WhitelistEntry(value="10.2.0.0/16", enabled=True,
                       expires_at=now - timedelta(days=1)),
    ])
    db_session.commit()

    h = login_headers(client)
    d = client.get("/api/dashboard/stats", headers=h).json()["data"]
    assert d["blocklist"] == {
        "today_blocked": 1, "active": 2, "pending": 1,
        "failed": 1, "verify_abnormal": 1,
    }
    assert d["assets"]["total"] == 2
    assert d["assets"]["pending"] == 1
    assert d["assets"]["auto_block_off"] == 1
    assert len(d["assets"]["top_threat"]) == 2
    assert {"domain", "score", "level"} <= set(d["assets"]["top_threat"][0])
    # 评分口径标注为风险参考分，不是精确攻击事件统计
    assert d["assets"]["top_threat"][0]["score_label"] == "风险参考分"
    assert d["whitelist"] == {"total": 3, "active": 1}
    sw = d["switches"]
    assert sw["auto_block_enabled"] is False
    assert isinstance(sw["script_execution_enabled"], bool)
    assert sw["report_schedule"]["enabled"] is False
    assert "run_time" in sw["report_schedule"]
