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
    assert d["window"] == "today" and d["window_label"] == "今天"
    assert set(d["alert"]) >= {"total", "today", "window_count", "critical",
                               "high", "pending", "trend"}
    # 今天趋势每 2 小时一桶
    assert len(d["trend"]) == 12
    assert set(d["trend"][0]) == {"date", "count"}


def test_dashboard_stats_requires_auth(client):
    assert client.get("/api/dashboard/stats").status_code in (401, 403)


def test_dashboard_matches_alert_stats(client):
    """两处统计必须同源，否则首页卡片和告警页会对不上。"""
    h = login_headers(client)
    dash = client.get("/api/dashboard/stats?window=7d",
                      headers=h).json()["data"]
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
                    source="auto_discovered", confirmed=False,
                    created_by="system", remark="由攻击域名自动识别，待确认"),
        # 已确认的自动识别资产：remark 仍带自动识别字样，不得再算待确认
        DomainAsset(domain="confirmed.example.org", allow_auto_block=False,
                    source="auto_discovered", confirmed=True,
                    created_by="system", remark="由攻击域名自动识别，待确认"),
        # 今日封过又解封的算今日封堵；今日失败的不算
        BlocklistEntry(ip="1.2.3.8", channel="gcp", status="removed",
                       blocked_at=now),
        BlocklistEntry(ip="1.2.3.9", channel="gcp", status="failed",
                       blocked_at=now),
        WhitelistEntry(value="10.0.0.0/8", enabled=True),
        WhitelistEntry(value="10.1.0.0/16", enabled=False),
        WhitelistEntry(value="10.2.0.0/16", enabled=True,
                       expires_at=now - timedelta(days=1)),
    ])
    db_session.commit()

    h = login_headers(client)
    d = client.get("/api/dashboard/stats", headers=h).json()["data"]
    # window_blocked 是今天流量；active/pending/failed/
    # verify_abnormal 是当前存量，2 天前的回查异常不被窗口藏
    assert d["blocklist"] == {
        "window_blocked": 2, "today_blocked": 2, "active": 2,
        "pending": 1, "failed": 2, "verify_abnormal": 1,
    }
    assert d["assets"]["total"] == 3
    # 只认 confirmed：已确认的自动识别资产不算待确认（与资产页一致）
    assert d["assets"]["pending"] == 1
    # 未开自动封堵只数已确认启用的，待确认不重复计
    assert d["assets"]["auto_block_off"] == 1
    # 窗口内零攻击资产不进 Top5（后端过滤）
    assert d["assets"]["top_threat"] == []
    assert d["whitelist"] == {"total": 3, "active": 1}
    sw = d["switches"]
    assert sw["auto_block_enabled"] is False
    assert isinstance(sw["script_execution_enabled"], bool)
    assert sw["report_schedule"]["enabled"] is False
    assert "run_time" in sw["report_schedule"]


def test_alert_severity_counts_pending_only(client, db_session):
    """严重/高危只数待处理，历史已解决不虚增仪表盘。"""
    from app.models.alert import Alert

    db_session.add_all([
        Alert(title="a", content="", severity="critical", status="pending"),
        Alert(title="b", content="", severity="critical", status="resolved"),
        Alert(title="c", content="", severity="high", status="pending"),
        Alert(title="d", content="", severity="high", status="false_positive"),
    ])
    db_session.commit()
    h = login_headers(client)
    d = client.get("/api/dashboard/stats", headers=h).json()["data"]
    assert d["alert"]["pending"] == 2
    assert d["alert"]["critical"] == 1
    assert d["alert"]["high"] == 1


def test_dashboard_report_last_status_mapping():
    """巡检报告 last_status 是 sent/archived/queued/partial/failed/running，
    没有 'success'。仪表盘旧写法非 success 一律「上次失败」，已发送也误报。
    钉死前端映射覆盖全部后端取值。"""
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    dash = (root / "frontend/src/views/Dashboard/index.vue").read_text(
        encoding="utf-8")
    assert "last_status === 'success'" not in dash
    for status in ("sent", "archived", "queued", "partial", "failed",
                   "running"):
        assert f"{status}:" in dash, status
    assert "sent: '上次成功'" in dash
    assert "archived: '上次成功'" in dash
    assert "failed: '上次失败'" in dash
    # 报告页同口径：queued 不得裸显示英文、不得冒充成功绿
    sched = (root / "frontend/src/views/InspectionReport/components"
             "/ScheduledReport.vue").read_text(encoding="utf-8")
    assert "queued: '上次：已入队待送达'" in sched
    assert "queued: 'warning'" in sched


def test_dashboard_windows_same_window_per_card(client, db_session):
    """今天/昨天/近7天逐卡同窗口，不串日。"""
    from datetime import timedelta

    from app.models.address import Address
    from app.models.alert import Alert
    from app.models.blocklist import BlocklistEntry
    from app.utils.timezone import local_now

    now = local_now()
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    yesterday = today_start - timedelta(hours=12)
    db_session.add_all([
        Alert(title="t", content="", severity="critical",
              status="pending", created_at=now),
        Alert(title="y1", content="", severity="high",
              status="pending", created_at=yesterday),
        Alert(title="y2", content="", severity="high",
              status="resolved", created_at=yesterday),
        Address(ip_address="1.1.1.1", domain="a.com",
                end_time=now, attack_count=5),
        Address(ip_address="2.2.2.2", domain="a.com",
                end_time=yesterday, attack_count=3),
        Address(ip_address="2.2.2.2", domain="b.com",
                end_time=now, attack_count=1),
        BlocklistEntry(ip="1.1.1.1", channel="gcp", status="active",
                       blocked_at=now),
        BlocklistEntry(ip="2.2.2.2", channel="gcp", status="active",
                       blocked_at=yesterday),
    ])
    db_session.commit()
    h = login_headers(client)

    d = client.get("/api/dashboard/stats?window=today",
                   headers=h).json()["data"]
    assert d["window_label"] == "今天"
    assert d["alert"]["window_count"] == 1
    # 待处理是当前存量：昨天的 high 待处理今天仍显示
    assert d["alert"]["pending"] == 2
    assert d["alert"]["critical"] == 1 and d["alert"]["high"] == 1
    assert len(d["trend"]) == 12
    assert sum(t["count"] for t in d["trend"]) == 1
    assert d["address_count"] == 2 and d["address_total"] == 3
    assert d["blocklist"]["window_blocked"] == 1
    assert d["blocklist"]["active"] == 2  # 当前生效中存量

    d = client.get("/api/dashboard/stats?window=yesterday",
                   headers=h).json()["data"]
    assert d["window_label"] == "昨天"
    assert d["alert"]["window_count"] == 2
    # 待处理存量不随窗口变（今天 critical + 昨天 high）
    assert d["alert"]["pending"] == 2 and d["alert"]["high"] == 1
    assert d["alert"]["critical"] == 1
    assert sum(t["count"] for t in d["trend"]) == 2
    assert d["address_count"] == 1
    assert d["blocklist"]["window_blocked"] == 1

    d = client.get("/api/dashboard/stats?window=7d",
                   headers=h).json()["data"]
    assert d["window_label"] == "近7天"
    assert d["alert"]["window_count"] == 3
    assert len(d["trend"]) == 7
    assert sum(t["count"] for t in d["trend"]) == 3
    assert d["address_count"] == 2
    assert d["blocklist"]["window_blocked"] == 2

    bad = client.get("/api/dashboard/stats?window=tomorrow",
                     headers=h).json()
    assert bad["code"] == 400
