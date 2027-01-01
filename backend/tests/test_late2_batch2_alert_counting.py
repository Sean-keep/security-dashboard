"""深夜评批次2 告警计数回归（P1 10-17）。

串联语义定版：阶段1 IP、阶段2 域名、阶段3 次数全满足才
告警；阶段2 对齐失败但补查按 IP 查到域名应恢复。
"""
import pytest

from app.models.address import Address
from app.models.address_domain import AddressDomain
from app.models.alert import Alert
from app.models.notification_outbox import NotificationOutbox
from app.schemas.rule import validate_rule_config
from app.services.es_service import ESConfig, ESService
from app.services.rule_executor import (
    RuleExecutor, parse_count, record_count, record_domains,
    reverse_output_mapping)
from app.services.rule_runner import window_fingerprint

IP = "8.8.8.8"
T0 = 1_767_000_000_000


def _svc():
    return ESService(config=ESConfig(default_index="online*nginx*"))


def _win(count, offset_s=0, **kw):
    row = {"src_ip": IP, "server_name": "a.example.com",
           "count": count, "start_time": T0 + offset_s * 1000,
           "end_time": T0 + (600 + offset_s) * 1000, "duration": 600}
    row.update(kw)
    return row


# ── P1-10 降级冻结分级 ────────────────────────────────────────
def test_display_truncation_does_not_freeze_counting():
    svc = _svc()
    svc._warn_aggregation("raw_stage_truncated", {"stage_id": "s2"})
    svc._scan_truncation({"single_group": {"buckets": [
        {"key": IP, "_domain_server_name": {
            "sum_other_doc_count": 3, "buckets": []}}]}})
    svc._degrade("domain_backfill_truncated", {"index": "idx"})
    # 状态 partial 明示，但计数/封堵不冻（长期截断不恒 0）
    assert svc.last_degraded_reasons
    assert svc.last_count_degraded is False
    assert svc.last_block_degraded is False
    svc._degrade("es_shards_failed", {"index": "idx"})
    assert svc.last_count_degraded is True
    assert svc.last_block_degraded is True


# ── P1-11 串联门控绕过 ────────────────────────────────────────
_STAGES3 = [{"id": "s1"}, {"id": "s2"},
            {"id": "s3", "aggregation": {"alias": "hits_total"}}]


def test_gate_no_mapping_still_requires_stage3():
    svc = _svc()
    row = {"src_ip": IP, "server_name": "a.example.com", "count": 50}
    assert svc._enforce_stage_conditions(
        [dict(row)], _STAGES3, {},
        stage_results={"s1": [row], "s2": [], "s3": []}) == []
    assert len(svc._enforce_stage_conditions(
        [dict(row)], _STAGES3, {},
        stage_results={"s1": [row], "s2": [],
                       "s3": [{"src_ip": IP, "hits_total": 50}]})) == 1
    # 无域名（补查也无）仍丢弃
    assert svc._enforce_stage_conditions(
        [{"src_ip": IP, "count": 50}], _STAGES3, {},
        stage_results={"s3": [{"src_ip": IP, "hits_total": 50}]}) == []


def test_gate_primary_mapping_still_requires_stage3():
    svc = _svc()
    mapping = {"攻击域名": {"from_stage": "s1", "field": "server_name"},
               "攻击总次数": {"from_stage": "s1", "field": "count"}}
    row = {"src_ip": IP, "攻击域名": "a.example.com", "攻击总次数": 50}
    assert svc._enforce_stage_conditions(
        [dict(row)], _STAGES3, mapping,
        stage_results={"s3": []}) == []
    assert len(svc._enforce_stage_conditions(
        [dict(row)], _STAGES3, mapping,
        stage_results={"s3": [{"src_ip": IP, "hits_total": 50}]})) == 1


def test_gate_renamed_fields_and_missing_from_stage():
    svc = _svc()
    mapping = {"site": {"from_stage": "s2", "field": "site_name"},
               "total": {"from_stage": "s3", "field": "hits_total"}}
    base = {"src_ip": IP, "site": "a.example.com", "total": 9}
    assert svc._enforce_stage_conditions(
        [dict(base, _gate_evidence={"site": "s2"})],
        _STAGES3, mapping) == []  # 阶段3无证据
    assert len(svc._enforce_stage_conditions(
        [dict(base, _gate_evidence={"site": "s2", "total": "s3"})],
        _STAGES3, mapping)) == 1
    # from_stage 缺失/不存在：fail-closed，None==None 不放行
    bad = {"攻击域名": {"field": "server_name"},
           "攻击总次数": {"from_stage": "nope", "field": "count"}}
    row = {"src_ip": IP, "攻击域名": "a.example.com", "攻击总次数": 9,
           "_gate_evidence": {"攻击域名": None, "攻击总次数": "nope"}}
    assert svc._enforce_stage_conditions([row], _STAGES3, bad) == []


def test_gate_stage4_enrichment_not_gated():
    svc = _svc()
    stages = _STAGES3 + [{"id": "s4",
                          "aggregation": {"alias": "ok_count"}}]
    mapping = {"攻击域名": {"from_stage": "s2", "field": "server_name"},
               "攻击总次数": {"from_stage": "s3", "field": "hits_total"},
               "200请求数": {"from_stage": "s4", "field": "ok_count"}}
    row = {"src_ip": IP, "攻击域名": "a.example.com", "攻击总次数": 9,
           "200请求数": 0,
           "_gate_evidence": {"攻击域名": "s2", "攻击总次数": "s3"}}
    assert len(svc._enforce_stage_conditions([row], stages, mapping)) == 1


# ── P1-12 补查恢复（无 mapping） ──────────────────────────────
def test_backfill_recovers_without_mapping(monkeypatch):
    svc = _svc()
    agg_calls = {"n": 0}

    class Fake:
        def search(self, index=None, body=None, **kw):
            body = body or {}
            must = (body.get("query") or {}).get("bool", {}).get("must") or []
            if any("terms" in c for c in must) and not body.get("aggs"):
                docs = [{"src_ip": IP, "server_name": "a.example.com"}]
                return {"hits": {"total": {"value": 1},
                                 "hits": [{"_source": d} for d in docs]}}
            if body.get("aggs"):
                agg_calls["n"] += 1
                return {"aggregations": {"single_group": {"buckets": [
                    {"key": IP, "count": {"value": 41}}]}}}
            return {"hits": {"total": {"value": 0}, "hits": []}}

    svc._client = Fake()
    monkeypatch.setattr(svc, "get_index_fields", lambda index=None: {})
    stages = [
        {"id": "s1", "index": "idx-*", "time_window": {"minutes": 10},
         "aggregation": {"group_by": ["src_ip"], "alias": "count"}},
        {"id": "s2", "index": "idx-*", "time_window": {"minutes": 10},
         "filters": [{"field": "log_level", "operator": "equals",
                      "value": "error"}]},
        {"id": "s3", "index": "idx-*", "time_window": {"minutes": 10},
         "aggregation": {"group_by": ["src_ip"], "alias": "count"}},
    ]
    rows = svc.execute_multi_stage_rule(stages, {})
    assert len(rows) == 1
    assert rows[0]["server_name"] == "a.example.com"
    assert rows[0]["_domain_source"] == "backfill"


# ── P1-13 水位隔离/别名/标题变量 ──────────────────────────────
def test_window_fingerprint_includes_mapping():
    stages = [{"id": "s1", "index": "idx-*"}]
    a = window_fingerprint(stages, {"攻击总次数": {"field": "count"}}, [])
    b = window_fingerprint(stages, {"攻击总次数": {"field": "hits_total"}}, [])
    c = window_fingerprint(stages, {"攻击总次数": {"field": "count"}},
                           [{"mapping": {"attack_count": "hits_total"}}])
    assert len({a, b, c}) == 3


def test_alert_alias_count_and_watermark_isolation(db_session):
    ex = RuleExecutor(db_session)
    base = {"type": "create_alert", "severity": "medium",
            "_rule_id": 1, "_rule_name": "r"}
    row = _win(0)
    del row["count"]
    row["hits_total"] = "100.0"
    ex.process_actions([dict(base, _window_fingerprint="win10")], [row])
    alert = db_session.query(Alert).one()
    assert alert.event_count == 100  # 别名计数不再恒 1
    # 改窗口：旧快照不与新窗口计数相减（基线，不虚加不倒扣）
    ex.process_actions([dict(base, _window_fingerprint="win60")],
                       [_win(40, 60)])
    assert alert.event_count == 100
    # 原窗口继续按自己的快照算增量
    ex.process_actions([dict(base, _window_fingerprint="win10")],
                       [_win(130, 120)])
    assert alert.event_count == 130


def test_title_with_count_variable_dedupes(db_session, monkeypatch):
    sent = []
    monkeypatch.setattr(
        "app.services.telegram_notify.send_telegram",
        lambda *a, **kw: (sent.append(a), (True, ""))[1])
    action = {"type": "telegram", "bot_token": "T", "chat_id": "C",
              "_rule_id": 3, "_rule_name": "r",
              "title_template": "攻击 {src_ip} {count} 次 {server_name}",
              "template": "检测到 {src_ip} 攻击 {server_name} {count} 次"}
    ex = RuleExecutor(db_session)
    ex.process_actions([action], [_win(10)])
    ex2 = RuleExecutor(db_session)
    ex2.process_actions([action], [_win(15, 60)])
    assert db_session.query(Alert).count() == 1
    assert db_session.query(Alert).one().event_count == 15
    assert len(sent) == 1  # 次数变化不再每轮新 TG


# ── P1-14 TG 待补推清扫/多动作/outbox ─────────────────────────
def _outbox_row(status, row_id=None):
    return NotificationOutbox(
        id=row_id, channel="telegram", recipient="C", payload="",
        status=status, attempts=0,
        last_error="" if status == "sent" else "boom")


def test_telegram_pending_swept_after_attack_stops(
        db_session, monkeypatch):
    calls = {"n": 0}

    def fake_enqueue(db, token, chat, text):
        calls["n"] += 1
        return _outbox_row("failed") if calls["n"] == 1 \
            else _outbox_row("sent", 99)

    monkeypatch.setattr(
        "app.services.notification_outbox.enqueue_telegram", fake_enqueue)
    action = {"type": "telegram", "bot_token": "T", "chat_id": "C",
              "_rule_id": 4, "_rule_name": "r"}
    row = {"src_ip": IP, "server_name": "a.example.com", "count": 5}
    RuleExecutor(db_session).process_actions([action], [dict(row)])
    assert db_session.query(Alert).one().telegram_pending == 1
    # 攻击停止（无结果）下一轮清扫补推
    sent = RuleExecutor(db_session).process_actions([action], [])
    assert sent == 1
    assert db_session.query(Alert).one().telegram_pending == 0


def test_telegram_multi_action_pending_independent(
        db_session, monkeypatch):
    attempts = []

    def fake_enqueue(db, token, chat, text):
        attempts.append(chat)
        if chat == "C1" and attempts.count("C1") == 1:
            return _outbox_row("failed")
        return _outbox_row("sent", 100 + len(attempts))

    monkeypatch.setattr(
        "app.services.notification_outbox.enqueue_telegram", fake_enqueue)
    a1 = {"type": "telegram", "bot_token": "T", "chat_id": "C1",
          "_rule_id": 5, "_rule_name": "r"}
    a2 = {"type": "telegram", "bot_token": "T", "chat_id": "C2",
          "_rule_id": 5, "_rule_name": "r"}
    row = {"src_ip": IP, "server_name": "a.example.com", "count": 5}
    RuleExecutor(db_session).process_actions([a1, a2], [dict(row)])
    alert = db_session.query(Alert).one()
    # C2 成功不能清掉 C1 的待补推
    assert alert.telegram_pending == 1
    assert attempts == ["C1", "C2"]
    # 下一轮无结果：只补 C1，不重推 C2
    RuleExecutor(db_session).process_actions([a1, a2], [])
    assert attempts == ["C1", "C2", "C1"]
    assert alert.telegram_pending == 0


def test_outbox_retry_window_beyond_15_minutes():
    from app.services.notification_outbox import (
        MAX_ATTEMPTS, _backoff_seconds)
    total = sum(_backoff_seconds(i) for i in range(1, MAX_ATTEMPTS))
    assert MAX_ATTEMPTS >= 10
    assert total > 15 * 60


# ── P1-15 降级封堵/唯一域名/历史域名 ──────────────────────────
def test_degraded_round_auto_block_to_manual_and_historical_excluded(
        db_session, monkeypatch):
    captured = {}

    def fake_block(db, ip, channels, **kw):
        captured.update(kw, ip=ip, channels=channels)
        return [{"status": "pending", "channel": "cloudflare",
                 "message": ""}]

    monkeypatch.setattr("app.services.auto_block.block_ip", fake_block)
    monkeypatch.setattr(
        "app.services.auto_block.auto_block_enabled", lambda db: True)
    action = {"type": "auto_block", "mode": "auto",
              "channels": ["cloudflare"], "_rule_id": 6,
              "_rule_name": "r"}
    row = {"src_ip": IP, "server_name": "old.example.com",
           "_domains": ["old.example.com"],
           "_historical_domains": ["old.example.com"], "count": 50}
    ex = RuleExecutor(db_session)
    ex.process_actions([action], [row], degraded=False,
                       block_degraded=True)
    assert captured["mode"] == "manual"
    assert captured["domains"] == []  # 历史域名不进逐域名封堵
    assert record_domains(row) == ["old.example.com"]
    assert record_domains(row, for_blocking=True) == []


def test_unique_stage_domain_not_guessed_when_truncated():
    svc = _svc()
    stages = [{"id": "s1"}, {"id": "s2"}]
    stage_results = {"s1": [{"src_ip": IP, "count": 10}],
                     "s2": [{"src_ip": "9.9.9.9",
                             "server_name": "only.example.com"}]}
    mapping = {"攻击地址": {"from_stage": "s1", "field": "src_ip"},
               "攻击域名": {"from_stage": "s2", "field": "server_name"}}
    rows = svc._merge_stage_results(
        stage_results, stages, mapping, truncated_stage_ids={"s2"})
    assert rows[0]["攻击域名"] == ""
    rows = svc._merge_stage_results(stage_results, stages, mapping)
    assert rows[0]["攻击域名"] == "only.example.com"


# ── P1-16 过滤 fail-open ──────────────────────────────────────
def test_filter_fail_closed_and_timestamp_and_contains_keyword(
        monkeypatch):
    svc = _svc()
    monkeypatch.setattr(svc, "get_index_fields", lambda index=None: {
        "server_name": "text", "server_name.keyword": "keyword",
        "@timestamp": "date"})
    with pytest.raises(ValueError):
        svc._build_filter_clause(
            {"field": "", "operator": "equals", "value": "x"},
            index="idx-*")
    clause = svc._build_filter_clause(
        {"field": "@timestamp", "operator": "gte", "value": "2027-01-01"},
        index="idx-*")
    assert "@timestamp" in clause["range"]
    clause = svc._build_filter_clause(
        {"field": "server_name", "operator": "contains", "value": "a"},
        index="idx-*")
    assert "server_name.keyword" in clause["wildcard"]
    with pytest.raises(ValueError):
        svc._build_filter_clause(
            {"field": "status", "operator": "in", "value": ""},
            index="idx-*")
    # 保存校验同步 fail-closed
    err = validate_rule_config(
        [{"id": "s1", "index": "idx-*",
          "filters": [{"field": "", "operator": "equals", "value": 1}]}],
        None, None)
    assert err and "field" in err
    assert validate_rule_config(
        [{"id": "s1", "index": "idx-*",
          "filters": [{"field": "@timestamp", "operator": "gte",
                       "value": "2027-01-01"}]}], None, None) is None


def test_filter_mapping_failure_degrades(monkeypatch):
    svc = _svc()

    def boom(index=None):
        raise RuntimeError("mapping down")

    monkeypatch.setattr(svc, "get_index_fields", boom)
    svc._build_filter_clause(
        {"field": "log_level", "operator": "equals", "value": "error"},
        index="idx-*")
    kinds = [r["kind"] for r in svc.last_degraded_reasons]
    assert "mapping_lookup_failed" in kinds
    assert svc.last_count_degraded is True


# ── P1-17 同 IP 多行/反向映射碰撞/计数解析 ────────────────────
def test_write_mysql_same_ip_multi_row_aggregated(
        db_session, monkeypatch):
    monkeypatch.setattr(
        "app.services.rule_executor._lookup_country_single",
        lambda ip: "")
    action = {"type": "write_mysql", "table": "addresses",
              "mapping": {}, "_rule_id": 7, "_rule_name": "r",
              "_window_fingerprint": "w"}
    rows = [_win("12.0", server_name="a.example.com",
                 _domains=["a.example.com"]),
            _win(8, 60, server_name="b.example.com",
                 _domains=["b.example.com"])]
    RuleExecutor(db_session).process_actions([action], rows)
    addr = db_session.query(Address).one()
    assert addr.attack_count == 20
    assoc_total = sum(a.attack_count for a in
                      db_session.query(AddressDomain).all())
    assert assoc_total == 20


def test_reverse_mapping_collision_and_count_parse():
    mapping = {"攻击总次数": {"from_stage": "s3", "field": "count"},
               "200请求数": {"from_stage": "s4", "field": "count"}}
    rows = reverse_output_mapping(
        mapping, [{"src_ip": IP, "攻击总次数": 100, "200请求数": 5}])
    assert rows[0]["攻击总次数"] == 100
    assert rows[0]["200请求数"] == 5
    assert record_count(rows[0]) == 100
    assert parse_count("12.0") == 12
    assert parse_count("bad", 1) == 1


def test_alert_same_ip_multi_row_aggregated(db_session):
    action = {"type": "create_alert", "severity": "medium",
              "_rule_id": 8, "_rule_name": "r"}
    rows = [_win(12, server_name="a.example.com",
                 _domains=["a.example.com"]),
            _win(8, 60, server_name="b.example.com",
                 _domains=["b.example.com"])]
    RuleExecutor(db_session).process_actions([action], rows)
    alert = db_session.query(Alert).one()
    assert alert.event_count == 20
