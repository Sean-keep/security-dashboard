"""域名显示回归：日志里有域名但平台没读出/没显示的各丢失点。

根因链：
1. ES 聚合只带 group_by 字段，只按 src_ip 分组时域名不在结果行；
2. _write_mysql seen_ips 首条空域名跳过后续、existing 不回填；
3. 空串遮蔽后续来源（模板/_resolve_field），字段名变体未覆盖。
"""
from app.models.address import Address
from app.services.es_service import ESConfig, ESService
from app.services.rule_executor import (
    RuleExecutor, clean_domain, record_domain, render_alert_template,
)


def _svc():
    return ESService(config=ESConfig())


def test_aggregation_parse_carries_domain_sub_agg():
    svc = _svc()
    result = {"aggregations": {"single_group": {"buckets": [
        {"key": "8.8.8.8", "count": {"value": 10},
         "_domain_server_name": {"buckets": [
             {"key": "", "doc_count": 3},
             {"key": "Example.COM:443", "doc_count": 7}]}},
        {"key": "8.8.4.4", "count": {"value": 5},
         "_domain_host": {"buckets": [{"key": "b.example.com", "doc_count": 5}]}},
    ]}}}
    rows = svc._parse_aggregation_result(result, ["src_ip"], "count", None)
    assert rows[0]["server_name"] == "example.com"
    assert rows[1]["server_name"] == "b.example.com"
    assert rows[1]["host"] == "b.example.com"


def test_aggregation_builds_domain_sub_aggs_only_for_existing_fields():
    svc = _svc()
    aggs = svc._domain_sub_aggs(
        {"src_ip": "ip", "server_name": "keyword", "http.host": "keyword"},
        ["src_ip"], lambda f: f)
    assert set(aggs) == {"_domain_server_name", "_domain_http.host",
                         "_domain_top_hits"}
    # group_by 已含域名时不重复加
    aggs = svc._domain_sub_aggs({"server_name": "keyword"}, ["server_name"],
                                 lambda f: f)
    assert aggs == {}


def test_nested_aggregation_parse_carries_domain():
    svc = _svc()
    result = {"aggregations": {"src_ip": {"buckets": [
        {"key": "8.8.8.8", "request_status": {"buckets": [
            {"key": 404, "count": {"value": 3},
             "_domain_server_name": {"buckets": [
                 {"key": "a.example.com", "doc_count": 3}]}}]}}]}}}
    rows = svc._parse_aggregation_result(
        result, ["src_ip", "request_status"], "count", None)
    assert rows[0]["server_name"] == "a.example.com"


def test_merge_stage_results_carries_domain_without_mapping():
    svc = _svc()
    stages = [{"id": "s1"}, {"id": "s2", "join": {"local_field": "src_ip",
                                                   "remote_field": "src_ip"}}]
    stage_results = {
        "s1": [{"src_ip": "8.8.8.8", "count": 10, "server_name": "a.example.com"}],
        "s2": [{"src_ip": "8.8.8.8", "count": 2}],
    }
    mapping = {"攻击地址": {"from_stage": "s1", "field": "src_ip"},
               "攻击次数": {"from_stage": "s1", "field": "count"}}
    rows = svc._merge_stage_results(stage_results, stages, mapping)
    assert rows[0]["server_name"] == "a.example.com"


def test_record_domain_variants_and_dirty():
    assert record_domain({"server_name": "", "host": "a.example.com"}) == "a.example.com"
    assert record_domain({"server_name": 0, "domain": "b.example.com"}) == "b.example.com"
    assert record_domain({"http.host": "c.example.com"}) == "c.example.com"
    assert record_domain({"http": {"host": "d.example.com"}}) == "d.example.com"
    assert record_domain({"server_name.keyword": "e.example.com"}) == "e.example.com"
    assert record_domain({"server_name": "https://F.Example.com:8443/x"}) == "f.example.com"
    assert record_domain({"server_name": "0.example.com"}) == "0.example.com"
    assert record_domain({"server_name": "0"}) == ""
    assert clean_domain(None) == "" and clean_domain("0") == ""


def test_record_domain_from_later_stage():
    record = {"src_ip": "8.8.8.8", "server_name": "",
              "_stages": {"s1": [{"src_ip": "8.8.8.8", "count": 3}],
                          "s2": [{"src_ip": "8.8.8.8", "host": "a.example.com"}]}}
    assert record_domain(record) == "a.example.com"


def test_template_domain_empty_not_masking():
    record = {"src_ip": "8.8.8.8", "server_name": "", "host": "a.example.com"}
    assert render_alert_template("攻击 {server_name}", record) == "攻击 a.example.com"
    record2 = {"src_ip": "8.8.8.8", "server_name": 0}
    assert render_alert_template("攻击 {server_name}", record2) == "攻击 未知域名"
    record3 = {"src_ip": "8.8.8.8",
               "_stages": {"s1": [{"src_ip": "8.8.8.8", "server_name": ""},
                                  {"src_ip": "8.8.8.8", "server_name": "a.example.com"}]}}
    assert render_alert_template("攻击 {s1.server_name}", record3) == "攻击 a.example.com"


def test_resolve_field_empty_not_masking(db_session):
    ex = RuleExecutor(db_session)
    record = {"src_ip": "8.8.8.8", "server_name": "",
              "_output_mapping": {"server_name": {"from_stage": "s2",
                                                  "field": "server_name"}},
              "_stages": {"s2": [{"src_ip": "8.8.8.8", "server_name": "a.example.com"}]}}
    assert ex._resolve_field("server_name", record) == "a.example.com"
    assert ex._resolve_field("http.host", {"http.host": "b.example.com"}) == "b.example.com"
    assert ex._resolve_field("http.host", {"http": {"host": "c.example.com"}}) == "c.example.com"


def test_write_mysql_first_empty_domain_takes_later(db_session, monkeypatch):
    monkeypatch.setattr(
        "app.services.rule_executor._lookup_country_single", lambda ip: "")
    ex = RuleExecutor(db_session)
    action = {"table": "addresses", "mapping": {
        "ip_address": "src_ip", "domain": "server_name",
        "attack_count": "count", "severity": "high"}}
    results = [
        {"src_ip": "8.8.8.8", "server_name": "", "count": 3},
        {"src_ip": "8.8.8.8", "server_name": "a.example.com", "count": 5},
    ]
    assert ex._write_mysql(action, results) == 1
    addr = db_session.query(Address).one()
    assert addr.domain == "a.example.com"


def test_write_mysql_existing_domain_backfilled(db_session, monkeypatch):
    monkeypatch.setattr(
        "app.services.rule_executor._lookup_country_single", lambda ip: "")
    db_session.add(Address(ip_address="8.8.8.8", domain="", status="active",
                           attack_count=1))
    db_session.commit()
    ex = RuleExecutor(db_session)
    action = {"table": "addresses", "mapping": {
        "ip_address": "src_ip", "domain": "server_name",
        "attack_count": "count", "severity": "high"}}
    ex._write_mysql(action, [{"src_ip": "8.8.8.8",
                              "server_name": "a.example.com", "count": 2}])
    addr = db_session.query(Address).one()
    assert addr.domain == "a.example.com"
    # 本次没采到域名不清空旧值
    ex._write_mysql(action, [{"src_ip": "8.8.8.8", "server_name": "", "count": 1}])
    assert db_session.query(Address).one().domain == "a.example.com"


def test_alert_content_contains_domain(db_session):
    ex = RuleExecutor(db_session)
    action = {"severity": "high", "_rule_name": "r1"}
    results = [{"src_ip": "8.8.8.8", "server_name": "", "host": "a.example.com",
                "count": 3}]
    assert ex._create_alert(action, results) == 1
    from app.models.alert import Alert
    alert = db_session.query(Alert).one()
    assert "a.example.com" in alert.content
    assert "未知域名" not in alert.content


def test_sample_multistage_raw_domain_doc_same_ip():
    """样例结构回归：域名 stage 为原始文档、顶层 server_name 空串。

    同 IP 文档的域名必须带到顶层（攻击域名 + server_name）。
    """
    svc = _svc()
    stages = [{"id": "stage1"}, {"id": "stage_dom"}, {"id": "stage_cnt"}]
    stage_results = {
        "stage1": [{"src_ip": "8.8.8.8", "count": 48,
                    "server_name": "a.example.com"}],
        "stage_dom": [{"src_ip": "8.8.8.8", "server_name": "a.example.com",
                       "request_uri": "/x"}],
        "stage_cnt": [{"src_ip": "8.8.8.8", "count": 104}],
    }
    mapping = {
        "攻击地址": {"from_stage": "stage1", "field": "src_ip"},
        "攻击域名": {"from_stage": "stage_dom", "field": "server_name"},
        "攻击次数": {"from_stage": "stage_cnt", "field": "count"},
    }
    rows = svc._merge_stage_results(stage_results, stages, mapping)
    assert rows[0]["攻击域名"] == "a.example.com"
    assert rows[0]["server_name"] == "a.example.com"
    assert rows[0]["攻击次数"] == 104


def test_sample_multistage_raw_domain_doc_other_ip_not_stolen():
    """域名 stage 文档 IP 与攻击 IP 不同。

    主 stage 同 IP 域名优先；主 stage 没有时，阶段2 全部文档只有
    一个域名（单站点显式映射）采用它；多个不同域名不猜。
    """
    svc = _svc()
    stages = [{"id": "stage1"}, {"id": "stage_dom"}]
    mapping = {
        "攻击地址": {"from_stage": "stage1", "field": "src_ip"},
        "攻击域名": {"from_stage": "stage_dom", "field": "server_name"},
    }
    # 主 stage 有同 IP 域名（子聚合）→ 显示它，不显示无关文档的
    rows = svc._merge_stage_results(
        {"stage1": [{"src_ip": "8.8.8.8", "count": 48,
                     "server_name": "a.example.com"}],
         "stage_dom": [{"src_ip": "9.9.9.9", "server_name": "other.example.com"}]},
        stages, mapping)
    assert rows[0]["攻击域名"] == "a.example.com"
    assert rows[0]["server_name"] == "a.example.com"
    # 主 stage 也没有、阶段2 唯一域名 → 采用（用户正常情况）
    rows = svc._merge_stage_results(
        {"stage1": [{"src_ip": "8.8.8.8", "count": 48}],
         "stage_dom": [{"src_ip": "9.9.9.9", "server_name": "other.example.com"}]},
        stages, mapping)
    assert rows[0]["攻击域名"] == "other.example.com"
    assert rows[0]["_domain_source"] == "stage:stage_dom"
    # 阶段2 多个不同域名 → 不猜
    rows = svc._merge_stage_results(
        {"stage1": [{"src_ip": "8.8.8.8", "count": 48}],
         "stage_dom": [{"src_ip": "9.9.9.9", "server_name": "a.example.com"},
                       {"src_ip": "9.9.9.8", "server_name": "b.example.com"}]},
        stages, mapping)
    assert rows[0]["攻击域名"] == ""
    # record_domain 同理：唯一域名采用，多域名空
    record = {"src_ip": "8.8.8.8", "server_name": "",
              "_stages": {"stage_dom": [{"src_ip": "9.9.9.9",
                                         "server_name": "other.example.com"}]}}
    assert record_domain(record) == "other.example.com"


def test_reverse_mapping_empty_domain_not_masking():
    from app.services.rule_executor import reverse_output_mapping
    mapping = {"攻击域名": {"from_stage": "stage_dom", "field": "server_name"}}
    rows = reverse_output_mapping(
        mapping, [{"攻击地址": "8.8.8.8", "攻击域名": "a.example.com",
                   "server_name": ""}])
    assert rows[0]["server_name"] == "a.example.com"


def test_domain_sub_aggs_relaxed_when_field_types_missing():
    """field_types 漏掉 server_name 时仍尝试 .keyword + top_hits，不静默放弃。"""
    svc = _svc()
    aggs = svc._domain_sub_aggs({}, ["src_ip"], lambda f: f)
    assert aggs["_domain_server_name"]["terms"]["field"] == "server_name.keyword"
    assert "_domain_top_hits" in aggs
    # text 无 keyword：terms 会报 fielddata，只留 top_hits
    aggs = svc._domain_sub_aggs({"server_name": "text"}, ["src_ip"], lambda f: f)
    assert "_domain_server_name" not in aggs
    assert "_domain_top_hits" in aggs


def test_extract_domain_from_top_hits():
    svc = _svc()
    bucket = {"_domain_top_hits": {"hits": {"hits": [
        {"_source": {"server_name": "", "host": {"name": "x"}}},
        {"_source": {"server_name": "A.Example.com:443"}},
    ]}}}
    row = {}
    svc._extract_domain(bucket, row)
    assert row["server_name"] == "a.example.com"


class _FakeESClient:
    """按请求形状分发：主聚合无域名、域名 stage 空/有样本、补查原始文档。

    backfill_docs: {(variant, has_window): [_source, ...]}
    """

    def __init__(self, backfill_docs=None, backfill_exc=None,
                 domain_stage_docs=None):
        self.calls = []
        self.backfill_docs = backfill_docs or {}
        self.backfill_exc = backfill_exc
        self.domain_stage_docs = domain_stage_docs
        self.agg_calls = 0

    def search(self, index=None, body=None, **kwargs):
        self.calls.append((index, body))
        body = body or {}
        aggs = body.get("aggs") or {}
        must = (body.get("query") or {}).get("bool", {}).get("must") or []
        terms = [c["terms"] for c in must if "terms" in c]
        # 补查：原始文档直查，must 含 terms src_ip/src_ip.keyword 且无 aggs
        if terms and not aggs:
            if self.backfill_exc:
                raise self.backfill_exc
            variant = next(iter(terms[0]))
            has_window = any("range" in c for c in must)
            docs = self.backfill_docs.get((variant, has_window), [])
            return {"hits": {"total": {"value": len(docs)},
                             "hits": [{"_source": d} for d in docs]}}
        if "single_group" in aggs:
            self.agg_calls += 1
            count = 41 if self.agg_calls == 1 else 45
            return {"aggregations": {"single_group": {"buckets": [
                {"key": "8.8.8.8", "count": {"value": count}}]}}}
        # 域名 stage 原始文档
        docs = self.domain_stage_docs
        if docs is None:
            docs = [{"src_ip": "9.9.9.9", "server_name": "other.example.com",
                     "log_level": "error"}]
        return {"hits": {"total": {"value": len(docs)},
                         "hits": [{"_source": d} for d in docs]}}


def _sample_stages():
    return [
        {"id": "stage1", "index": "access-*", "time_window": {"minutes": 10},
         "aggregation": {"group_by": ["src_ip"], "alias": "count"}},
        {"id": "stage_dom", "index": "error-*", "time_window": {"minutes": 10},
         "filters": [{"field": "log_level", "operator": "equals",
                      "value": "error"}]},
        {"id": "stage_cnt", "index": "access-*", "time_window": {"minutes": 10},
         "aggregation": {"group_by": ["src_ip"], "alias": "count"}},
    ]


_SAMPLE_MAPPING = {
    "攻击地址": {"from_stage": "stage1", "field": "src_ip"},
    "攻击域名": {"from_stage": "stage_dom", "field": "server_name"},
    "攻击次数": {"from_stage": "stage_cnt", "field": "count"},
}


def _backfill_calls(fake):
    return [b for _, b in fake.calls
            if any("terms" in c for c in
                   (b.get("query") or {}).get("bool", {}).get("must") or [])
            and not b.get("aggs")]


def test_empty_domain_stage_backfilled_by_ip(monkeypatch):
    """深夜评 P1-12 定版：域名 stage [] 时补查按 IP 查到
    域名应恢复告警（阶段3次数已满足）。"""
    svc = _svc()
    fake = _FakeESClient(
        domain_stage_docs=[],
        backfill_docs={("src_ip", True): [
            {"src_ip": "8.8.8.8", "server_name": "a.example.com"}]})
    svc._client = fake
    monkeypatch.setattr(svc, "get_index_fields", lambda index=None: {})
    rows = svc.execute_multi_stage_rule(_sample_stages(), _SAMPLE_MAPPING)
    assert len(rows) == 1
    assert rows[0]["攻击域名"] == "a.example.com"
    assert rows[0]["_domain_source"] == "backfill"
    # 诊断：每 stage 返回数可见，阶段2 为 0
    diag = {d["stage_id"]: d.get("returned")
            for d in svc.last_stage_diagnostics}
    assert diag["stage_dom"] == 0 and diag["stage1"] == 1
    # 补查原始文档直查：size>0、_source 含域名、不带 stage 业务 filters
    backfill = _backfill_calls(fake)
    # 窗口内已命中：只试 variant×主窗 2 轮，不再无窗历史补查
    assert len(backfill) == 2
    assert backfill[0]["size"] > 0
    assert "server_name" in backfill[0]["_source"]
    must = backfill[0]["query"]["bool"]["must"]
    assert {"terms": {"src_ip": ["8.8.8.8"]}} in must
    assert "error" not in str(must)


def test_domain_stage_unique_domain_used_normal_case(monkeypatch):
    """用户正常情况：阶段2 有域名文档（IP 不同、唯一域名）→ 直接取。"""
    svc = _svc()
    fake = _FakeESClient()  # 阶段2 样本 other.example.com
    svc._client = fake
    monkeypatch.setattr(svc, "get_index_fields", lambda index=None: {})
    rows = svc.execute_multi_stage_rule(_sample_stages(), _SAMPLE_MAPPING)
    assert rows[0]["攻击域名"] == "other.example.com"
    assert rows[0]["_domain_source"] == "stage:stage_dom"
    # 唯一域名兜底后仍补查同 IP 全部域名（多平台扫描补齐）
    assert _backfill_calls(fake)


def test_backfill_first_variant_empty_falls_to_keyword(monkeypatch):
    """首 variant 空命中不能提前 return，继续试 src_ip.keyword。"""
    svc = _svc()
    fake = _FakeESClient(
        domain_stage_docs=[],
        backfill_docs={("src_ip.keyword", True): [
            {"src_ip": "8.8.8.8", "host": "kw.example.com"}]})
    svc._client = fake
    monkeypatch.setattr(svc, "get_index_fields", lambda index=None: {})
    rows = svc.execute_multi_stage_rule(_sample_stages(), _SAMPLE_MAPPING)
    # 补查命中恢复告警（深夜评 P1-12），variant 试完
    assert len(rows) == 1 and rows[0]["攻击域名"] == "kw.example.com"
    variants = [next(iter(c["terms"])) for b in _backfill_calls(fake)
                for c in b["query"]["bool"]["must"] if "terms" in c]
    assert variants[:2] == ["src_ip", "src_ip.keyword"]


def test_backfill_time_window_miss_widens(monkeypatch):
    """主时间窗零命中 → 无窗历史兜底重试（P1-9 零命中才查）；
    历史域名恢复告警但标记 historical，不进逐域名封堵。"""
    svc = _svc()
    fake = _FakeESClient(
        domain_stage_docs=[],
        backfill_docs={("src_ip", False): [
            {"src_ip": "8.8.8.8", "server_name": "old.example.com"}]})
    svc._client = fake
    monkeypatch.setattr(svc, "get_index_fields", lambda index=None: {})
    rows = svc.execute_multi_stage_rule(_sample_stages(), _SAMPLE_MAPPING)
    assert len(rows) == 1
    assert rows[0]["攻击域名"] == "old.example.com"
    assert rows[0]["_historical_domains"] == ["old.example.com"]
    windows = [any("range" in c for c in b["query"]["bool"]["must"])
               for b in _backfill_calls(fake)]
    assert True in windows and False in windows


def test_backfill_no_domain_stays_empty_no_error(monkeypatch):
    svc = _svc()
    svc._client = _FakeESClient(domain_stage_docs=[])
    monkeypatch.setattr(svc, "get_index_fields", lambda index=None: {})
    rows = svc.execute_multi_stage_rule(_sample_stages(), _SAMPLE_MAPPING)
    # 串联语义：阶段2无域名且补查不到 → 不满足，不告警（行被门控丢弃）
    assert rows == []
    gate = [d for d in svc.last_stage_diagnostics
            if d.get("stage_id") == "_gate"]
    assert gate and "未取到域名" in str(gate[0]["dropped"])


def test_backfill_failure_does_not_break_rule(monkeypatch):
    svc = _svc()
    svc._client = _FakeESClient(domain_stage_docs=[],
                                backfill_exc=RuntimeError("es down"))
    monkeypatch.setattr(svc, "get_index_fields", lambda index=None: {})
    rows = svc.execute_multi_stage_rule(_sample_stages(), _SAMPLE_MAPPING)
    # 补查失败且阶段2无域名 → 条件未满足不告警，但不抛错拖死规则
    assert rows == []


def test_backfill_multi_ip_alignment(monkeypatch):
    svc = _svc()
    fake = _FakeESClient(backfill_docs={("src_ip", True): [
        {"src_ip": "8.8.4.4", "server_name": "b.example.com"},
        {"src_ip": "8.8.8.8", "http": {"host": "a.example.com"}},
    ]})
    svc._client = fake
    monkeypatch.setattr(svc, "get_index_fields", lambda index=None: {})
    rows = [
        {"src_ip": "8.8.8.8", "攻击地址": "8.8.8.8", "攻击域名": ""},
        {"src_ip": "8.8.4.4", "攻击地址": "8.8.4.4", "攻击域名": ""},
        {"src_ip": "1.1.1.1", "攻击地址": "1.1.1.1", "攻击域名": "c.example.com"},
    ]
    svc._backfill_domains(rows, _sample_stages(), _SAMPLE_MAPPING)
    assert rows[0]["攻击域名"] == "a.example.com"
    assert rows[1]["攻击域名"] == "b.example.com"
    assert rows[2]["攻击域名"] == "c.example.com"
    # 窗口内全部命中：variant×主窗 2 轮，不做无窗历史补查
    # （P1-9，历史域名不并入本轮逐域名封堵）
    assert len(_backfill_calls(fake)) == 2


def test_filter_keyword_uses_stage_index(monkeypatch):
    """阶段2 索引里 log_level 是 text+keyword、默认索引不是时，
    equals 过滤必须按阶段2 索引加 .keyword，否则 term 静默查空。"""
    svc = _svc()
    monkeypatch.setattr(
        svc, "get_index_fields",
        lambda index=None: ({"log_level": "text",
                             "log_level.keyword": "keyword"}
                            if index == "error-*" else {}))
    svc._text_field_cache.clear()
    clause = svc._build_filters_clause(
        [{"field": "log_level", "operator": "equals", "value": "error"}],
        index="error-*")
    assert clause == {"term": {"log_level.keyword": "error"}}
    # eq 别名同样处理
    clause = svc._build_filters_clause(
        {"logic": "and", "filters": [
            {"field": "log_level", "operator": "eq", "value": "error"}]},
        index="error-*")
    assert clause == {"term": {"log_level.keyword": "error"}}


def test_stage3_count_missing_no_alert(monkeypatch):
    """阶段3无结果（次数未达标）→ 不告警，诊断写明卡在阶段3。"""
    svc = _svc()
    fake = _FakeESClient()
    orig = fake.search
    def search(index=None, body=None, **kwargs):
        # 第二个聚合（阶段3）返回空桶
        if "single_group" in ((body or {}).get("aggs") or {}):
            fake.agg_calls += 1
            if fake.agg_calls == 2:
                fake.calls.append((index, body))
                return {"aggregations": {"single_group": {"buckets": []}}}
            fake.agg_calls -= 1
        return orig(index=index, body=body)
    fake.search = search
    svc._client = fake
    monkeypatch.setattr(svc, "get_index_fields", lambda index=None: {})
    rows = svc.execute_multi_stage_rule(_sample_stages(), _SAMPLE_MAPPING)
    assert rows == []
    gate = [d for d in svc.last_stage_diagnostics
            if d.get("stage_id") == "_gate"]
    assert gate and "次数未达标" in str(gate[0]["dropped"])


def test_all_stages_satisfied_alerts_with_domain(monkeypatch, db_session):
    """三阶段全满足 → 告警生成且域名正确。"""
    svc = _svc()
    svc._client = _FakeESClient()
    monkeypatch.setattr(svc, "get_index_fields", lambda index=None: {})
    rows = svc.execute_multi_stage_rule(_sample_stages(), _SAMPLE_MAPPING)
    assert len(rows) == 1 and rows[0]["攻击域名"] == "other.example.com"
    from app.services.rule_executor import reverse_output_mapping
    rows = reverse_output_mapping(_SAMPLE_MAPPING, rows)
    ex = RuleExecutor(db_session)
    action = {"type": "create_alert", "severity": "high",
              "_rule_id": 9, "_rule_name": "r-all-stages",
              "template": "检测到 {src_ip} 攻击 {server_name} {count} 次"}
    assert ex.process_actions([action], rows) == 1
    from app.models.alert import Alert
    alert = db_session.query(Alert).one()
    assert "other.example.com" in alert.content


def test_alert_created_when_domain_empty(db_session):
    """域名为空照常告警（显示未知域名），不能静默不告警。"""
    ex = RuleExecutor(db_session)
    action = {"type": "create_alert", "severity": "high",
              "_rule_id": 7, "_rule_name": "r-empty-domain",
              "title_template": "攻击 {server_name}",
              "template": "检测到 {src_ip} 攻击 {server_name}"}
    results = [{"src_ip": "8.8.8.8", "server_name": "", "攻击域名": "",
                "count": 45}]
    assert ex.process_actions([action], results) == 1
    from app.models.alert import Alert
    alert = db_session.query(Alert).one()
    assert "未知域名" in alert.title
    assert "未知域名" in alert.content
    assert alert.src_ip == "8.8.8.8"
