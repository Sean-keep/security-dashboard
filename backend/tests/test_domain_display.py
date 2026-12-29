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
    assert set(aggs) == {"_domain_server_name", "_domain_http.host"}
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
    """域名 stage 文档 IP 与攻击 IP 不同：不拿无关域名冒充。

    主 stage 聚合子聚合带出的同 IP 域名兜底显示；没有时宁可空。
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
    # 主 stage 也没有 → 空，不张冠李戴
    rows = svc._merge_stage_results(
        {"stage1": [{"src_ip": "8.8.8.8", "count": 48}],
         "stage_dom": [{"src_ip": "9.9.9.9", "server_name": "other.example.com"}]},
        stages, mapping)
    assert rows[0]["攻击域名"] == ""
    assert not rows[0].get("server_name")
    # record_domain 同理：顶层空串 + stage 无关文档 → 空
    record = {"src_ip": "8.8.8.8", "server_name": "",
              "_stages": {"stage_dom": [{"src_ip": "9.9.9.9",
                                         "server_name": "other.example.com"}]}}
    assert record_domain(record) == ""


def test_reverse_mapping_empty_domain_not_masking():
    from app.services.rule_executor import reverse_output_mapping
    mapping = {"攻击域名": {"from_stage": "stage_dom", "field": "server_name"}}
    rows = reverse_output_mapping(
        mapping, [{"攻击地址": "8.8.8.8", "攻击域名": "a.example.com",
                   "server_name": ""}])
    assert rows[0]["server_name"] == "a.example.com"
