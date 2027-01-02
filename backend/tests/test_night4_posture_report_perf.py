"""夜评批次4 P1-21~23：IP图表放宽提示/关联窗口计数、
报告封堵清单上限与证据窗、态势样本 raw_logs 限长。"""
import json
from datetime import datetime, timedelta

from app.models.address_domain import AddressDomain, AddressDomainDaily
from app.models.alert import Alert
from app.models.asset import DomainAsset
from app.models.blocklist import BlocklistEntry
from app.services import asset_posture as ap
from app.utils.timezone import local_now

NOW = datetime(2027, 1, 1, 12, 0, 0)
IP = "1.2.3.4"


class _FakeES:
    class config:
        default_index = "online*nginx*"

    def __init__(self, results):
        self.results = list(results)
        self.calls = []

    def _field_form_indices(self, field, index=None):
        return [], []

    def _search(self, index, body):
        self.calls.append((index, body))
        return self.results.pop(0) if len(self.results) > 1 \
            else self.results[0]


def _es_result(total=20):
    return {"hits": {"total": {"value": total}},
            "aggregations": {
                "paths_url": {"vals": {"buckets": [
                    {"key": "/api/data", "doc_count": 3}]}},
                "domains": {"vals": {"buckets": [
                    {"key": "www.example.com", "doc_count": total,
                     "paths": {"vals": {"buckets": [
                         {"key": "/api/data", "doc_count": 3}]}},
                     "paths_url": {"vals": {"buckets": []}}}]}}}}


# ── P1-21 ─────────────────────────────────────────────────────────

def test_ip_chart_assoc_counts_follow_selected_window(db_session):
    """选昨天：关联补全只认昨天逐日计数，今天/历史全时不混入。"""
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.add_all([
        AddressDomainDaily(ip_address=IP, domain="other.com",
                           stat_date=datetime(2026, 12, 31).date(),
                           attack_count=7),
        AddressDomainDaily(ip_address=IP, domain="third.com",
                           stat_date=datetime(2027, 1, 1).date(),
                           attack_count=50),
        AddressDomain(ip_address=IP, domain="old.com",
                      attack_count=9999,
                      last_attack_at=datetime(2026, 12, 1, 10)),
        AddressDomain(ip_address=IP, domain="other.com",
                      attack_count=8888,
                      last_attack_at=datetime(2026, 12, 31, 10)),
    ])
    db_session.commit()
    out = ap.ip_chart(db_session, asset, IP, now=NOW,
                      es=_FakeES([_es_result()]), window="yesterday")
    assert [(r["domain"], r["count"]) for r in out["domain_dist"]] == [
        ("www.example.com", 20), ("other.com", 7)]
    assert out["domain_dist"][1]["count_source"] == "daily_window"
    assert "全时" not in out["reason"]


def test_ip_chart_assoc_legacy_fallback_is_disclosed(db_session):
    """逐日行缺失回退全时累计时 reason 必须明示。"""
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.add(AddressDomain(
        ip_address=IP, domain="other.com", attack_count=999,
        last_attack_at=datetime(2026, 12, 31, 10)))
    db_session.commit()
    out = ap.ip_chart(db_session, asset, IP, now=NOW,
                      es=_FakeES([_es_result(total=5)]),
                      window="yesterday")
    node = next(r for r in out["domain_dist"]
                if r["domain"] == "other.com")
    assert node["count"] == 999
    assert node["count_source"] == "all_time"
    assert "全时累计" in out["reason"]


def test_ip_chart_relaxed_note_survives_isolate(db_session):
    """放宽时间/索引后提示经接口层不被抹掉，关联全时计数不
    混进原始日志 total_docs。"""
    from app.api.assets import _isolate_ip_chart
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.add(AddressDomain(
        ip_address=IP, domain="hist.com", attack_count=500,
        last_attack_at=datetime(2026, 1, 1, 10)))
    db_session.commit()
    empty = {"hits": {"total": {"value": 0}}, "aggregations": {}}
    out = ap.ip_chart(db_session, asset, IP, now=NOW,
                      es=_FakeES([empty, empty, _es_result(total=10)]),
                      window="yesterday")
    assert out["time_relaxed"] and out["index_relaxed"]
    assert "放宽" in out["reason"]
    isolated = _isolate_ip_chart(out, "example.com")
    assert "放宽" in isolated["reason"]
    assert isolated["total_docs"] == 10  # 不含关联表 500
    assert {r["domain"] for r in isolated["domain_dist"]} == {
        "www.example.com", "hist.com"}


def test_isolate_ip_chart_preserves_reason_and_assoc_total():
    from app.api.assets import _isolate_ip_chart
    chart = {"total_docs": 10, "error": "",
             "reason": "昨天 @timestamp 窗口内无记录，已放宽时间过滤",
             "time_dist": [], "path_top": [{"path": "/a", "count": 1}],
             "domain_dist": [
                 {"domain": "example.com", "count": 10,
                  "success_paths": [{"path": "/a", "count": 1}],
                  "trend": []},
                 {"domain": "other.com", "count": 999,
                  "success_paths": [], "trend": [],
                  "domain_source": "address_domains"}]}
    out = _isolate_ip_chart(chart, "example.com")
    assert "已放宽" in out["reason"]
    assert out["total_docs"] == 10


# ── P1-22 ─────────────────────────────────────────────────────────

def test_report_blocklist_capped_summary_full(db_session, monkeypatch):
    from app.api import reports
    from app.services.scheduled_report import render_report_text
    monkeypatch.setattr(reports, "_REPORT_BLOCKLIST_LIMIT", 3)
    now = local_now().replace(hour=12, minute=0, second=0,
                              microsecond=0)
    # 清单窗口锚定生成时刻前 24 小时：冻结生成时刻，
    # 否则上午跑测试时 12 点埋的记录在窗口终点之后被排除
    monkeypatch.setattr(reports, "now_cst", lambda: now)
    for i in range(5):
        db_session.add(BlocklistEntry(
            ip=f"203.0.113.{i + 1}", channel="gcp", domain="",
            status="active" if i < 3 else "failed",
            blocked_at=now - timedelta(minutes=50 - i * 10),
            created_at=now - timedelta(minutes=50 - i * 10)))
    db_session.commit()
    data = reports.generate_inspection_report(
        db_session, created_by="tester",
        date=now.strftime("%Y-%m-%d"),
        include_addresses=False, include_monitoring=False)
    assert len(data["blocklist"]) == 3
    summary = data["blocklist_summary"]
    assert summary["total"] == 5 and summary["shown"] == 3
    assert summary["truncated"] is True
    assert summary["distinct_ips"] == 5
    assert summary["active"] == 3 and summary["failed"] == 2
    assert "清单已截断" in render_report_text(data)


def test_report_blocklist_evidence_window_no_cross_time(db_session):
    """历史域名/封堵后新域名不填本条，历史告警不冒充攻击时间。"""
    from app.api.reports import _report_blocklist
    day_start = datetime(2027, 1, 1)
    day_end = day_start + timedelta(days=1) - timedelta(seconds=1)
    blocked = datetime(2027, 1, 1, 12)
    db_session.add_all([
        AddressDomain(ip_address=IP, domain="recent.com",
                      attack_count=5,
                      last_attack_at=blocked - timedelta(hours=1),
                      created_at=blocked - timedelta(hours=2)),
        AddressDomain(ip_address=IP, domain="ancient.com",
                      attack_count=5,
                      last_attack_at=blocked - timedelta(days=30),
                      created_at=blocked - timedelta(days=30)),
        AddressDomain(ip_address=IP, domain="future.com",
                      attack_count=5,
                      last_attack_at=blocked + timedelta(hours=1),
                      created_at=blocked + timedelta(hours=1)),
        Alert(title="旧告警", src_ip=IP,
              created_at=blocked - timedelta(days=30),
              last_seen_at=blocked - timedelta(days=30)),
        BlocklistEntry(ip=IP, channel="gcp", domain="",
                       status="active", blocked_at=blocked,
                       created_at=blocked),
    ])
    db_session.commit()
    items, summary = _report_blocklist(db_session, day_start, day_end)
    assert items[0]["domain"] == "recent.com"
    # 攻击时间只认证据窗内最近证据（关联表 1 小时前），非 30 天前
    assert items[0]["attack_time"] == "2027-01-01 11:00:00"
    assert summary["total"] == 1 and summary["truncated"] is False


# ── P1-23 ─────────────────────────────────────────────────────────

def _doc(path, pad=0):
    doc = {"server_name": "www.example.com", "src_ip": IP,
           "request_uri": path, "request_status": 200,
           "@timestamp": "2027-01-01T10:00:00+08:00"}
    if pad:
        doc["pad"] = "x" * pad
    return doc


def test_posture_sample_oversize_raw_skipped(db_session):
    asset = DomainAsset(domain="example.com")
    db_session.add_all([
        Alert(title="超大", src_ip=IP, created_at=NOW,
              raw_logs=json.dumps([_doc("/huge", pad=1_100_000)])),
        Alert(title="正常", src_ip=IP, created_at=NOW,
              raw_logs=json.dumps([_doc("/ok")])),
    ])
    db_session.commit()
    out = ap._path_status_sample(db_session, asset, NOW,
                                 asset_ips={IP}, window="today")
    assert out["sample_truncated"] is True
    assert out["path_top"] == [{"path": "/ok", "count": 1}]
    assert out["sample_alerts_scanned"] == 1


def test_posture_sample_total_budget(db_session, monkeypatch):
    monkeypatch.setattr(ap, "_SAMPLE_RAW_TOTAL_CHARS", 2500)
    asset = DomainAsset(domain="example.com")
    db_session.add(Alert(title="旧", src_ip=IP, created_at=NOW,
                         raw_logs=json.dumps([_doc("/old", pad=1200)])))
    db_session.commit()
    db_session.add(Alert(title="新", src_ip=IP, created_at=NOW,
                         raw_logs=json.dumps([_doc("/new", pad=1200)])))
    db_session.commit()
    out = ap._path_status_sample(db_session, asset, NOW,
                                 asset_ips={IP}, window="today")
    assert out["sample_truncated"] is True
    assert out["path_top"] == [{"path": "/new", "count": 1}]
    assert out["sample_alerts_scanned"] == 1
