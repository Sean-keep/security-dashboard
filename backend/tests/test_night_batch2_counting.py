"""夜评批次2 计数与归属回归（P1-8~14、19、20）。

- 8 水位按规则/窗口隔离，降级轮次不推进
- 9 补查历史域名只作零命中兜底
- 10 多字段嵌套聚合 text 字段不静默空
- 11 串联门控按 stage 引用判定（别名/补查不绕过）
- 12 TG 入队失败/超上限待补推
- 13 白名单统一数据源（告警/TG/台账）
- 14 规则预览校验 + degraded/truncated/dropped
- 19 域名 token 过滤 IP/文件名，结构化兜底恢复
- 20 历史继承 SQL 先滤今日，截断标记落全部资产
"""
from datetime import timedelta
from unittest.mock import MagicMock

from app.models.address import Address
from app.models.address_domain import AddressDomain
from app.models.alert import Alert
from app.models.asset import DomainAsset
from app.models.whitelist import WhitelistEntry
from app.services import whitelist_assets as wa
from app.services.es_service import ESConfig, ESService
from app.services.rule_executor import RuleExecutor
from app.utils.timezone import local_now
from tests.conftest import login_headers

IP = "8.8.8.8"
T0 = 1_767_000_000_000
NOW = local_now().replace(hour=15, minute=0, second=0, microsecond=0)


def _svc():
    return ESService(config=ESConfig(default_index="online*nginx*"))


def _window_result(count, offset_s=0, ip=IP):
    return {"src_ip": ip, "server_name": "a.example.com",
            "count": count,
            "start_time": T0 + offset_s * 1000,
            "end_time": T0 + (600 + offset_s) * 1000,
            "duration": 600}


def _write_action(rule_id, fp):
    return {"type": "write_mysql", "table": "addresses", "mapping": {},
            "_rule_id": rule_id, "_rule_name": f"r{rule_id}",
            "_window_fingerprint": fp}


# ── P1-8 ─────────────────────────────────────────────────────────
def test_watermark_isolated_per_rule_and_degraded_holds(
        db_session, monkeypatch):
    monkeypatch.setattr(
        "app.services.rule_executor._lookup_country_single",
        lambda ip: "")
    ex = RuleExecutor(db_session)
    a, b = _write_action(1, "win10"), _write_action(2, "win60")
    ex.process_actions([a], [_window_result(100)])
    # B 首见已有行：建基线不虚加整窗（旧口径快照被 B 覆盖成 40）
    ex.process_actions([b], [_window_result(40, 60)])
    # A 下一轮增量按 A 自己的快照 100 算（旧口径按 40 虚高 +90）
    ex.process_actions([a], [_window_result(130, 120)])
    addr = db_session.query(Address).one()
    assert addr.attack_count == 130
    # B 增量按 B 快照 40 算
    ex.process_actions([b], [_window_result(55, 180)])
    assert addr.attack_count == 145
    assoc = db_session.query(AddressDomain).one()
    assert assoc.attack_count == 145
    # 降级轮次不累增量、不推进水位；健康轮次一次补齐
    ex.process_actions([a], [_window_result(200, 240)], degraded=True)
    assert addr.attack_count == 145
    ex.process_actions([a], [_window_result(210, 300)])
    assert addr.attack_count == 225  # 145 + (210-130)，不重复不漏


def test_alert_degraded_round_does_not_advance_watermark(db_session):
    ex = RuleExecutor(db_session)
    action = {"type": "create_alert", "severity": "medium",
              "_rule_id": 1, "_rule_name": "r"}
    ex.process_actions([action], [_window_result(100)])
    ex.process_actions([action], [_window_result(150, 60)],
                       degraded=True)
    alert = db_session.query(Alert).one()
    assert alert.event_count == 100
    assert alert.last_window_count == 100
    ex.process_actions([action], [_window_result(160, 120)])
    assert alert.event_count == 160


# ── P1-9 ─────────────────────────────────────────────────────────
def _backfill_svc(window_docs, history_docs):
    svc = _svc()
    svc._client = MagicMock()

    def fake_search(index, body, **kw):
        must = body["query"]["bool"]["must"]
        has_window = any("range" in c for c in must)
        docs = window_docs if has_window else history_docs
        return {"hits": {"total": {"value": len(docs)},
                         "hits": [{"_source": d} for d in docs]}}

    svc._client.search.side_effect = fake_search
    return svc


def test_backfill_history_not_merged_when_window_hit():
    svc = _backfill_svc(
        [{"src_ip": IP, "server_name": "now.example.com"}],
        [{"src_ip": IP, "server_name": "old.example.com"}])
    found = svc._query_domains_by_ip(
        "online*nginx*", [IP], {"minutes": 10})
    assert found[IP] == ["now.example.com"]  # 历史域名不进逐域名封堵


def test_backfill_history_only_zero_hit_fallback():
    svc = _backfill_svc(
        [], [{"src_ip": IP, "server_name": "old.example.com"}])
    found = svc._query_domains_by_ip(
        "online*nginx*", [IP], {"minutes": 10})
    assert found[IP] == ["old.example.com"]
    # 已有域名只补窗口内（historical 不 eligible）：零命中也不查历史
    svc2 = _backfill_svc(
        [], [{"src_ip": IP, "server_name": "old.example.com"}])
    found2 = svc2._query_domains_by_ip(
        "online*nginx*", [IP], {"minutes": 10},
        historical_fallback_ips=set())
    assert found2 == {}


# ── P1-10 ────────────────────────────────────────────────────────
def test_nested_aggregation_text_field_names():
    svc = _svc()
    body = svc._build_nested_aggregation(
        ["src_ip.keyword", "server_name.keyword"],
        ["src_ip", "server_name"], "count", "count", 100)
    # 聚合名是原字段名，terms.field 是 .keyword 形态
    assert list(body) == ["src_ip"]
    assert body["src_ip"]["terms"]["field"] == "src_ip.keyword"
    inner = body["src_ip"]["aggs"]
    assert list(inner) == ["server_name"]
    assert inner["server_name"]["terms"]["field"] == \
        "server_name.keyword"
    result = {"aggregations": {"src_ip": {"buckets": [
        {"key": IP, "server_name": {"buckets": [
            {"key": "a.example.com", "count": {"value": 7}}]}}]}}}
    rows = svc._parse_aggregation_result(
        result, ["src_ip", "server_name"], "count", None)
    assert rows == [{"src_ip": IP, "server_name": "a.example.com",
                     "count": 7}]


# ── P1-11 ────────────────────────────────────────────────────────
def test_gate_count_alias_rename_still_gated():
    svc = _svc()
    stages = [{"id": "s1"},
              {"id": "s2"},
              {"id": "s3", "aggregation": {"alias": "hits_total"}}]
    mapping = {"攻击域名": {"from_stage": "s2", "field": "server_name"},
               "total": {"from_stage": "s3", "field": "hits_total"}}
    # 别名不同、输出名无「次数」：阶段3无结果仍不告警
    assert svc._enforce_stage_conditions(
        [{"src_ip": IP, "server_name": "a.example.com", "total": 0}],
        stages, mapping) == []
    assert len(svc._enforce_stage_conditions(
        [{"src_ip": IP, "server_name": "a.example.com", "total": 9}],
        stages, mapping)) == 1


def test_gate_domain_backfill_recovers_stage2():
    svc = _svc()
    stages = [{"id": "s1"}, {"id": "s2"}, {"id": "s3"}]
    mapping = {"攻击域名": {"from_stage": "s2", "field": "server_name"},
               "攻击总次数": {"from_stage": "s3", "field": "count"}}
    base = {"src_ip": IP, "攻击域名": "a.example.com",
            "server_name": "a.example.com", "攻击总次数": 50,
            "_domain_source": "backfill"}
    # 深夜评 P1-12 用户定版：补查有域名应恢复告警（阶段3
    # 证据仍必须有）；无域名仍不满足
    assert len(svc._enforce_stage_conditions(
        [dict(base, _gate_evidence={"攻击总次数": "s3"})],
        stages, mapping)) == 1
    assert svc._enforce_stage_conditions(
        [dict(base, 攻击域名="", server_name="",
              _gate_evidence={"攻击总次数": "s3"})],
        stages, mapping) == []
    # 阶段2确有证据 → 满足
    assert len(svc._enforce_stage_conditions(
        [dict(base, _gate_evidence={"攻击域名": "s2",
                                     "攻击总次数": "s3"})],
        stages, mapping)) == 1


# ── P1-12 ────────────────────────────────────────────────────────
def test_telegram_enqueue_failure_repushed_next_run(
        db_session, monkeypatch):
    from app.models.notification_outbox import NotificationOutbox
    calls = {"n": 0}

    def fake_enqueue(db, token, chat, text):
        calls["n"] += 1
        if calls["n"] == 1:
            return NotificationOutbox(
                channel="telegram", recipient=chat, payload="",
                status="failed", attempts=0, last_error="入队失败: db down")
        return NotificationOutbox(
            id=99, channel="telegram", recipient=chat, payload="",
            status="sent", attempts=1, last_error="")

    monkeypatch.setattr(
        "app.services.notification_outbox.enqueue_telegram",
        fake_enqueue)
    action = {"type": "telegram", "bot_token": "T", "chat_id": "C",
              "_rule_id": 1, "_rule_name": "r"}
    row = {"src_ip": IP, "server_name": "a.example.com", "count": 5}
    ex = RuleExecutor(db_session)
    assert ex.process_actions([action], [dict(row)]) == 0
    alert = db_session.query(Alert).one()
    assert alert.telegram_pending == 1
    # 冷却内下一轮补推，不被去重吞掉
    ex2 = RuleExecutor(db_session)
    assert ex2.process_actions([action], [dict(row)]) == 1
    assert alert.telegram_pending == 0
    # 已入队后不再重推
    ex3 = RuleExecutor(db_session)
    assert ex3.process_actions([action], [dict(row)]) == 0
    assert calls["n"] == 2


def test_telegram_cap_overflow_repushed_next_run(
        db_session, monkeypatch):
    sent_texts = []
    monkeypatch.setattr(
        "app.services.telegram_notify.send_telegram",
        lambda token, chat, text, **kw: (sent_texts.append(text),
                                         (True, ""))[1])
    action = {"type": "telegram", "bot_token": "T", "chat_id": "C",
              "_rule_id": 2, "_rule_name": "r"}
    results = [{"src_ip": f"1.2.3.{i}", "count": 1} for i in range(25)]
    ex = RuleExecutor(db_session)
    assert ex.process_actions([action], [dict(r) for r in results]) == 20
    assert ex.last_telegram_failed == 5
    pending = db_session.query(Alert).filter(
        Alert.telegram_pending == 1).count()
    assert pending == 5
    ex2 = RuleExecutor(db_session)
    assert ex2.process_actions(
        [action], [dict(r) for r in results]) == 5
    assert len(sent_texts) == 25
    assert db_session.query(Alert).filter(
        Alert.telegram_pending == 1).count() == 0


# ── P1-13 ────────────────────────────────────────────────────────
def test_whitelist_entry_blocks_alert_tg_and_ledger(
        db_session, monkeypatch):
    db_session.add(WhitelistEntry(value="8.8.8.0/24", enabled=True))
    db_session.commit()
    monkeypatch.setattr(
        "app.services.rule_executor._lookup_country_single",
        lambda ip: "")
    sent = []
    monkeypatch.setattr(
        "app.services.telegram_notify.send_telegram",
        lambda *a, **kw: (sent.append(a), (True, ""))[1])
    ex = RuleExecutor(db_session)
    actions = [
        _write_action(1, "w"),
        {"type": "create_alert", "severity": "high",
         "_rule_id": 1, "_rule_name": "r"},
        {"type": "telegram", "bot_token": "T", "chat_id": "C",
         "_rule_id": 1, "_rule_name": "r"},
    ]
    ex.process_actions(actions, [_window_result(50)])
    assert db_session.query(Alert).count() == 0
    assert db_session.query(Address).count() == 0
    assert db_session.query(AddressDomain).count() == 0
    assert sent == []


# ── P1-14 ────────────────────────────────────────────────────────
def test_es_preview_validates_and_reports_partial(
        client, admin_user, monkeypatch):
    headers = login_headers(client)
    # 坏配置（stage 缺 index）→ 400，不假 success
    resp = client.post("/api/rules/es-preview", headers=headers, json={
        "stages": [{"id": "s1"}], "output_mapping": {}})
    assert resp.status_code == 400
    resp = client.post("/api/rules/es-preview", headers=headers,
                       json={"limit": 9999})
    assert resp.status_code == 400

    fake = MagicMock()
    fake.execute_multi_stage_rule.return_value = []
    fake.get_index_fields.return_value = {}
    fake.last_degraded_reasons = [{"kind": "terms_truncated"}]
    fake.last_truncated = True
    fake.last_aggregation_warnings = [{"kind": "terms_truncated"}]
    fake.last_stage_diagnostics = [
        {"stage_id": "_gate",
         "dropped": [{"ip": IP, "reasons": ["s2未取到域名"]}],
         "kept": 0}]
    monkeypatch.setattr("app.api.rules._get_es", lambda db: fake)
    resp = client.post("/api/rules/es-preview", headers=headers, json={
        "stages": [{"id": "s1", "index": "online*nginx*",
                    "time_window": {"minutes": 10}}],
        "output_mapping": {}})
    assert resp.status_code == 200
    data = resp.json()["data"]
    assert resp.json()["msg"] == "partial"
    assert data["partial"] is True and data["truncated"] is True
    assert data["degraded"][0]["kind"] == "terms_truncated"
    assert data["dropped"][0]["ip"] == IP


# ── P1-19 ────────────────────────────────────────────────────────
def test_domain_tokens_filter_ip_and_filename():
    assert wa._domain_tokens(
        "检测到 1.2.3.4 攻击 未知域名 /index.php app.js") == set()
    assert wa._domain_tokens(
        "检测到 1.2.3.4 攻击 a.example.com") == {"a.example.com"}
    assert wa._domain_tokens("版本 1.2.3 文件 x.tar.gz") == set()


def test_default_alert_text_falls_back_to_assoc(db_session):
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.add(Address(
        ip_address=IP, domain="example.com", attack_count=10,
        severity="low", end_time=NOW - timedelta(minutes=5)))
    db_session.add(AddressDomain(
        ip_address=IP, domain="example.com", attack_count=10,
        last_attack_at=NOW - timedelta(minutes=5),
        created_at=NOW - timedelta(days=2)))
    # 默认文案带 IP + 文件名、无域名：严重程度与历史继承
    # 都应走结构化关联兜底（旧 token 集 {IP} 阻断）
    db_session.add(Alert(
        title=f"检测到 {IP} 攻击 未知域名",
        content=f"检测到 {IP} 攻击 未知域名 /index.php",
        src_ip=IP, severity="critical", status="pending",
        created_at=NOW - timedelta(hours=1),
        last_seen_at=NOW - timedelta(hours=1)))
    db_session.add(Alert(
        title=f"检测到 {IP} 攻击 未知域名",
        content=f"检测到 {IP} 攻击 未知域名 /index.php",
        src_ip=IP, severity="critical", status="pending",
        created_at=NOW - timedelta(days=1),
        last_seen_at=NOW - timedelta(days=1)))
    db_session.commit()
    t = wa.threat_score(db_session, asset, now=NOW)
    factors = {f["name"]: f for f in t["factors"]}
    assert factors["攻击严重程度"]["value"] == "critical×1个IP"
    assert "最高衰减critical" in factors["历史告警继承"]["value"]


# ── P1-20 ────────────────────────────────────────────────────────
def test_history_scan_not_crowded_by_today_flood(db_session):
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.add(Alert(
        title="攻击", content="攻击域名 example.com", src_ip=IP,
        severity="critical", status="pending",
        created_at=NOW - timedelta(days=1),
        last_seen_at=NOW - timedelta(days=1)))
    db_session.add_all([
        Alert(title="攻击", content="攻击域名 example.com",
              src_ip=f"9.9.{i // 250}.{i % 250}", severity="low",
              status="pending", created_at=NOW,
              last_seen_at=NOW)
        for i in range(2100)])
    db_session.commit()
    t = wa.threat_score(db_session, asset, now=NOW)
    factors = {f["name"]: f for f in t["factors"]}
    assert "最高衰减critical" in factors["历史告警继承"]["value"]
    assert t["history_alerts_truncated"] is False


def test_history_truncated_flag_set(db_session):
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.add_all([
        Alert(title="攻击", content="攻击域名 example.com",
              src_ip=f"9.9.{i // 250}.{i % 250}", severity="low",
              status="pending",
              created_at=NOW - timedelta(days=1),
              last_seen_at=NOW - timedelta(days=1))
        for i in range(2100)])
    db_session.commit()
    t = wa.threat_score(db_session, asset, now=NOW)
    assert t["history_alerts_truncated"] is True
