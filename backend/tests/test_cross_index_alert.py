"""跨索引通配 + 同 IP 多域名扫描告警回归。

场景：规则索引 online*nginx*，93.152.221.66 扫 20kpay 101 次、
另试 ospay/FIS/MOON/skypay。旧逻辑只留单域名、唯一域名兜底
多域名返回空、mapping 合并 last-wins，告警可能被门控丢弃。
"""
from unittest.mock import MagicMock

from app.services.es_service import ESConfig, ESService
from app.services.rule_executor import record_domains

IP = "93.152.221.66"
DOMAINS = ["20kpaym.com", "ospay.example.com", "fis.example.com",
           "moon.example.com", "skypay.example.com"]


def _svc():
    return ESService(config=ESConfig(default_index="online*nginx*"))


def test_aggregation_carries_all_domains():
    svc = _svc()
    result = {"aggregations": {"single_group": {"buckets": [
        {"key": IP, "count": {"value": 163},
         "_domain_server_name": {"buckets": [
             {"key": d, "doc_count": 10} for d in DOMAINS]}}]}}}
    rows = svc._parse_aggregation_result(result, ["src_ip"], "count", None)
    assert rows[0]["_domains"] == DOMAINS
    assert rows[0]["server_name"] == DOMAINS[0]


def test_multi_domain_row_passes_serial_gate():
    svc = _svc()
    stages = [{"id": "s1"}, {"id": "s2"}, {"id": "s3"}]
    mapping = {"攻击域名": {"from_stage": "s2", "field": "server_name"},
               "攻击总次数": {"from_stage": "s3", "field": "count"}}
    rows = [{"src_ip": IP, "_domains": DOMAINS, "攻击总次数": 163}]
    kept = svc._enforce_stage_conditions(rows, stages, mapping)
    assert len(kept) == 1
    # 串联语义保持：无域名或次数 0 仍丢弃
    assert svc._enforce_stage_conditions(
        [{"src_ip": IP, "攻击总次数": 163}], stages, mapping) == []
    assert svc._enforce_stage_conditions(
        [{"src_ip": IP, "_domains": DOMAINS, "攻击总次数": 0}],
        stages, mapping) == []


def test_merge_collects_stage_domains_same_ip():
    svc = _svc()
    stages = [{"id": "s1"},
              {"id": "s2", "join": {"local_field": "src_ip",
                                    "remote_field": "src_ip"}}]
    stage_results = {
        "s1": [{"src_ip": IP, "count": 163, "_domains": [DOMAINS[0]]}],
        "s2": [{"src_ip": IP, "server_name": d} for d in DOMAINS[1:]],
    }
    mapping = {"攻击地址": {"from_stage": "s1", "field": "src_ip"},
               "攻击域名": {"from_stage": "s2", "field": "server_name"}}
    rows = svc._merge_stage_results(stage_results, stages, mapping)
    assert rows[0]["_domains"] == DOMAINS
    assert record_domains(rows[0]) == DOMAINS


def test_search_wildcard_expand_and_ignore_unavailable():
    svc = _svc()
    svc._client = MagicMock()
    svc._client.search.return_value = {"hits": {"hits": []}}
    svc._search("online*nginx*", {"size": 0})
    kwargs = svc._client.search.call_args.kwargs
    assert kwargs["index"] == "online*nginx*"
    assert kwargs["expand_wildcards"] == "open"
    assert kwargs["ignore_unavailable"] is True
    assert kwargs["allow_no_indices"] is True


def test_mixed_mapping_filter_matches_both_forms():
    svc = _svc()
    svc._client = MagicMock()
    svc._client.indices.get_mapping.return_value = {
        "online-a-nginx": {"mappings": {"properties": {
            "log_level": {"type": "keyword"}}}},
        "online-b-nginx": {"mappings": {"properties": {
            "log_level": {"type": "text",
                          "fields": {"keyword": {"type": "keyword"}}}}}},
    }
    clause = svc._build_filter_clause(
        {"field": "log_level", "operator": "equals", "value": "error"},
        index="online*nginx*")
    should = clause["bool"]["should"]
    assert {"term": {"log_level": "error"}} in should
    assert {"term": {"log_level.keyword": "error"}} in should


def test_backfill_collects_all_domains_per_ip():
    svc = _svc()
    svc._client = MagicMock()
    svc._client.search.return_value = {"hits": {"total": {"value": 5},
        "hits": [{"_source": {"src_ip": IP, "server_name": d}}
                 for d in DOMAINS]}}
    found = svc._query_domains_by_ip("online*nginx*", [IP], {})
    assert found[IP] == DOMAINS
