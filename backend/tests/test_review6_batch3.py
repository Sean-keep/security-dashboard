"""第六轮评审第三批（数据可信度 P1-12..17）回归。

- P1-12 重叠窗计数只累快照增量（台账/告警/域名关联），指标规则不变
- P1-13 每 IP 攻击时段进桶
- P1-14 聚合截断 sum_other_doc_count 告警进诊断
- P1-15 跨索引混合形态：聚合双形态分流合并、join 双路、collapse 本地去重
- P1-16 域名补查试完 variant×窗口累积、截断逐 IP 配额
- P1-17 outbox failed 可见可重发、旧记录清理、报告入队≠送达
"""
import json
from datetime import timedelta
from unittest.mock import MagicMock, patch

from app.models.address import Address
from app.models.address_domain import AddressDomain
from app.models.alert import Alert
from app.models.notification_outbox import NotificationOutbox
from app.services import notification_outbox as ob
from app.services.count_watermark import window_delta
from app.services.es_service import ESConfig, ESService
from app.services.rule_executor import RuleExecutor
from app.utils.timezone import local_now

IP = "8.8.8.8"
IP2 = "8.8.4.4"
T0 = 1_767_000_000_000  # epoch ms


def _svc():
    return ESService(config=ESConfig(default_index="online*nginx*"))


# ── P1-12 ────────────────────────────────────────────────────────

def test_window_delta_modes():
    from datetime import datetime
    t = datetime(2026, 12, 31, 10, 0)
    assert window_delta(100, 100, prev_end=t,
                        window_start=t - timedelta(minutes=9)) == \
        (0, "overlap_no_growth")
    assert window_delta(100, 130, prev_end=t,
                        window_start=t - timedelta(minutes=9)) == \
        (30, "increment")
    assert window_delta(100, 40, prev_end=t,
                        window_start=t + timedelta(minutes=1)) == \
        (40, "disjoint")
    # 存量行首轮只建基线
    assert window_delta(0, 100, prev_end=t,
                        window_start=t - timedelta(minutes=9)) == \
        (0, "baseline")


def _window_result(count, start_offset_s=0):
    return {"src_ip": IP, "server_name": "a.example.com", "count": count,
            "start_time": T0 + start_offset_s * 1000,
            "end_time": T0 + (600 + start_offset_s) * 1000,
            "duration": 600}


def test_write_mysql_overlap_window_not_double_counted(
        db_session, monkeypatch):
    monkeypatch.setattr("app.services.rule_executor._lookup_country_single",
                        lambda ip: "")
    ex = RuleExecutor(db_session)
    action = {"type": "write_mysql", "table": "addresses", "mapping": {}}
    ex.process_actions([action], [_window_result(100)])
    ex.process_actions([action], [_window_result(100, 60)])
    ex.process_actions([action], [_window_result(130, 120)])
    addr = db_session.query(Address).one()
    assert addr.attack_count == 130  # 不是 100+100+130
    assert addr.last_window_count == 130
    assoc = db_session.query(AddressDomain).one()
    assert assoc.attack_count == 130
    assert ex.count_diagnostics[-1]["delta"] == 30


def test_alert_event_count_overlap_window(db_session):
    ex = RuleExecutor(db_session)
    action = {"type": "create_alert", "severity": "medium",
              "_rule_id": 1, "_rule_name": "r"}
    ex.process_actions([action], [_window_result(100)])
    ex.process_actions([action], [_window_result(100, 60)])
    ex.process_actions([action], [_window_result(130, 120)])
    alert = db_session.query(Alert).one()
    assert alert.event_count == 130


def test_metric_rule_count_semantics_unchanged(db_session):
    ex = RuleExecutor(db_session)
    action = {"type": "create_alert", "severity": "medium",
              "_rule_id": 2, "_rule_name": "m"}
    row = {"src_ip": "host1", "count": 1, "source": "metric_rule",
           "start_time": T0, "end_time": T0 + 60000}
    ex.process_actions([action], [dict(row)])
    ex.process_actions([action], [dict(row)])
    assert db_session.query(Alert).one().event_count == 2


# ── P1-13 / P1-14 ────────────────────────────────────────────────

def test_per_bucket_time_stats():
    svc = _svc()
    result = {"aggregations": {"single_group": {"buckets": [
        {"key": IP, "count": {"value": 10},
         "_time_stats": {"min": T0, "max": T0 + 60_000}},
        {"key": IP2, "count": {"value": 5},
         "_time_stats": {"min": T0 + 300_000, "max": T0 + 360_000}},
    ]}}}
    rows = svc._parse_aggregation_result(result, ["src_ip"], "count", None)
    assert rows[0]["start_time"] == T0 and rows[0]["duration"] == 60
    assert rows[1]["start_time"] == T0 + 300_000
    assert rows[0]["start_time"] != rows[1]["start_time"]


def test_truncation_warns_not_silent():
    svc = _svc()
    result = {"aggregations": {"single_group": {
        "sum_other_doc_count": 4321,
        "buckets": [{"key": IP, "count": {"value": 10}}]}}}
    svc._parse_aggregation_result(result, ["src_ip"], "count", None)
    assert svc.last_aggregation_warnings[0]["kind"] == "terms_truncated"
    assert svc.last_aggregation_warnings[0]["sum_other_doc_count"] == 4321


# ── P1-15 ────────────────────────────────────────────────────────

def _mixed_svc():
    svc = _svc()
    svc._client = MagicMock()
    svc._client.indices.get_mapping.return_value = {
        "online-a-nginx": {"mappings": {"properties": {
            "src_ip": {"type": "keyword"},
            "server_name": {"type": "keyword"}}}},
        "online-b-nginx": {"mappings": {"properties": {
            "src_ip": {"type": "text",
                       "fields": {"keyword": {"type": "keyword"}}},
            "server_name": {"type": "keyword"}}}},
    }
    return svc


def test_mixed_aggregation_dual_form_build_and_merge():
    svc = _mixed_svc()
    field_types = svc.get_index_fields("online*nginx*")
    body = svc._build_single_group_agg(
        "online*nginx*", field_types, ["src_ip"], "count", "count", 100)
    # 双形态按 _index 分流，不单形态漏一批索引
    assert body["single_group"]["filter"]["terms"]["_index"] == \
        ["online-a-nginx"]
    assert body["single_group_alt"]["filter"]["terms"]["_index"] == \
        ["online-b-nginx"]
    alt_terms = body["single_group_alt"]["aggs"]["single_group"]["terms"]
    assert alt_terms["field"] == "src_ip.keyword"

    result = {"aggregations": {
        "single_group": {"single_group": {"buckets": [
            {"key": IP, "count": {"value": 60},
             "_time_stats": {"min": T0, "max": T0 + 60_000}}]}},
        "single_group_alt": {"single_group": {"buckets": [
            {"key": IP, "count": {"value": 50},
             "_time_stats": {"min": T0 + 30_000, "max": T0 + 90_000}}]}},
    }}
    # having 在合并后判定：单形态 60/50 都不 >100，合并 110 达标
    rows = svc._parse_aggregation_result(
        result, ["src_ip"], "count", {"operator": "gt", "value": 100})
    assert len(rows) == 1 and rows[0]["count"] == 110
    assert rows[0]["start_time"] == T0
    assert rows[0]["end_time"] == T0 + 90_000


def test_mixed_join_dual_clause_and_collapse_dedupe():
    svc = _mixed_svc()
    bodies = []

    def fake_search(index, body, **kw):
        bodies.append(body)
        if body.get("aggs"):
            return {"aggregations": {
                "single_group": {"single_group": {"buckets": [
                    {"key": IP, "count": {"value": 5}}]}},
                "single_group_alt": {"single_group": {"buckets": []}}}}
        return {"hits": {"total": {"value": 3}, "hits": [
            {"_source": {"src_ip": IP, "server_name": "a.example.com"}},
            {"_source": {"src_ip": IP, "server_name": "a.example.com"}},
            {"_source": {"src_ip": IP, "server_name": "b.example.com"}},
        ]}}

    svc._client.search.side_effect = fake_search
    stages = [
        {"id": "s1", "index": "online*nginx*",
         "aggregation": {"group_by": ["src_ip"], "alias": "count"}},
        {"id": "s2", "index": "online*nginx*",
         "join": {"from_stage": "s1", "local_field": "src_ip",
                  "remote_field": "src_ip"}},
    ]
    mapping = {"攻击地址": {"from_stage": "s1", "field": "src_ip"},
               "攻击域名": {"from_stage": "s2", "field": "server_name"},
               "攻击次数": {"from_stage": "s1", "field": "count"}}
    rows = svc.execute_multi_stage_rule(stages, mapping)
    assert rows and rows[0]["攻击域名"] == "a.example.com"
    join_body = bodies[-1]
    assert "collapse" not in join_body  # 混合形态不 collapse 排除一批
    must = join_body["query"]["bool"]["must"]
    should = [c["bool"]["should"] for c in must
              if isinstance(c, dict) and "bool" in c
              and "should" in c["bool"]][0]
    assert len(should) == 2  # keyword / text+keyword 双路


# ── P1-16 ────────────────────────────────────────────────────────

def test_backfill_partial_hit_continues_other_variants():
    svc = _svc()
    svc._client = MagicMock()

    def fake_search(index, body, **kw):
        must = body["query"]["bool"]["must"]
        variant = next(iter([c["terms"] for c in must if "terms" in c][0]))
        has_window = any("range" in c for c in must)
        docs = []
        if variant == "src_ip" and has_window:
            docs = [{"_source": {"src_ip": IP,
                                 "server_name": "a.example.com"}}]
        elif variant == "src_ip.keyword" and has_window:
            docs = [{"_source": {"src_ip": IP2,
                                 "server_name": "b.example.com"}}]
        return {"hits": {"total": {"value": len(docs)}, "hits": docs}}

    svc._client.search.side_effect = fake_search
    found = svc._query_domains_by_ip(
        "online*nginx*", [IP, IP2], {"value": 10, "unit": "minutes"})
    # 旧实现 IP 命中即 return，IP2 永远查不到被门控丢弃
    assert found[IP] == ["a.example.com"]
    assert found[IP2] == ["b.example.com"]


def test_backfill_truncated_per_ip_quota():
    svc = _svc()
    svc._client = MagicMock()

    def fake_search(index, body, **kw):
        must = body["query"]["bool"]["must"]
        terms = [c["terms"] for c in must if "terms" in c][0]
        query_ips = next(iter(terms.values()))
        if query_ips == [IP2]:  # 逐 IP 配额补查
            return {"hits": {"total": {"value": 1}, "hits": [
                {"_source": {"src_ip": IP2,
                             "server_name": "b.example.com"}}]}}
        if len(query_ips) > 1:  # 批量被吵闹 IP 挤满且截断
            docs = [{"_source": {"src_ip": IP,
                                 "server_name": "a.example.com"}}
                    for _ in range(body["size"])]
            return {"hits": {"total": {"value": 99999}, "hits": docs}}
        return {"hits": {"total": {"value": 0}, "hits": []}}

    svc._client.search.side_effect = fake_search
    found = svc._query_domains_by_ip("online*nginx*", [IP, IP2], {})
    assert found[IP2] == ["b.example.com"]


# ── P1-17 ────────────────────────────────────────────────────────

def _outbox_row(db, status="failed", days_ago=0, **kw):
    now = local_now() - timedelta(days=days_ago)
    row = NotificationOutbox(
        channel="telegram", recipient="-1001",
        payload=json.dumps({"bot_token": __import__(
            "app.core.secret_compat", fromlist=["encrypt_secret"]
        ).encrypt_secret("123:secret-token"),
                            "chat_id": "-1001", "text": "告警内容"}),
        status=status, attempts=5, last_error="tg down",
        created_at=now, updated_at=now,
        sent_at=now if status == "sent" else None, **kw)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def test_outbox_failed_visible_and_retryable(db_session, monkeypatch):
    row = _outbox_row(db_session)
    listed = ob.list_outbox(db_session, status="failed")
    assert listed["total"] == 1
    assert listed["counts"]["failed"] == 1
    assert "secret" not in str(listed)  # payload/凭据不回吐
    assert listed["list"][0]["preview"] == "告警内容"

    monkeypatch.setattr(
        "app.services.telegram_notify.send_telegram",
        lambda token, chat, text: (True, ""))
    summary = ob.retry_outbox(db_session, row.id)
    assert summary["status"] == "sent"
    # 已送达不可重发（防重复发送）
    try:
        ob.retry_outbox(db_session, row.id)
        raise AssertionError("sent 不应可重发")
    except ValueError:
        pass


def test_outbox_cleanup_keeps_pending(db_session):
    _outbox_row(db_session, status="sent", days_ago=40)
    _outbox_row(db_session, status="failed", days_ago=100)
    _outbox_row(db_session, status="pending", days_ago=100)
    _outbox_row(db_session, status="sent", days_ago=1)
    deleted = ob.cleanup_old_outbox(db_session)
    assert deleted == {"sent": 1, "failed": 1}
    statuses = sorted(r.status for r in
                      db_session.query(NotificationOutbox).all())
    assert statuses == ["pending", "sent"]


def test_scheduled_report_queued_not_sent(db_session):
    from datetime import datetime

    from app.models.inspection_report import InspectionReport
    from app.services import scheduled_report as sr

    sr.save_config(db_session, {
        "enabled": True, "frequency": "daily", "run_time": "09:00",
        "range_days": 1, "channels": ["telegram"], "tg_chat_id": "-1001",
        "tg_bot_token": "123:abc"})
    with patch("app.api.reports._compute_server_metrics",
               return_value=([], "", None)), \
         patch.object(sr, "_send_telegram_document",
                      return_value=MagicMock(status="pending",
                                             last_error="")):
        result = sr.run_scheduled_report(
            db_session, now=datetime(2026, 12, 30, 9, 5))
    assert result["status"] == "queued"  # 入队≠送达，不报 sent
    rec = db_session.query(InspectionReport).one()
    assert rec.delivery_status == "queued"
