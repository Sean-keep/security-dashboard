"""评审 2027-01-01 P1 假成功组回归（P1-8/9/10/11/12/15）。

- 8 ES 部分失败（timed_out/_shards.failed）标记 degraded，
  索引无命中抛错，不当「无攻击」报 success
- 9 聚合桶/join 键截断带 truncated，规则状态 partial；
  流量 total 口径取 hits.total 不冒充桶合计
- 10 join 无值短路不查全索引；schema 校验 join 引用/重名/
  operator/窗口
- 11 Telegram/自动封堵失败计数进执行详情，状态 partial
- 12 fingerprint 未关闭唯一键、规则级互斥跳过、重试不重复计数
- 15 报告默认速览去除虚构数据，未配置/旧默认都是明确占位
"""
import json
import time

import pytest
from sqlalchemy.exc import IntegrityError

from app.models.alert import Alert
from app.models.execution_log import RuleExecutionLog
from app.models.rule import Rule
from app.services.es_service import ESConfig, ESService
from app.services.rule_executor import RuleExecutor


# ── ES fake ──────────────────────────────────────────────────────
class _FakeIndices:
    def get_mapping(self, index=None, **kw):
        return {index or "idx": {"mappings": {"properties": {
            "src_ip": {"type": "keyword"},
            "server_name": {"type": "keyword"},
        }}}}


class _FakeESClient:
    def __init__(self, responses):
        self.responses = list(responses)
        self.search_calls = []
        self.indices = _FakeIndices()

    def search(self, index=None, body=None, **kw):
        self.search_calls.append((index, body))
        if not self.responses:
            raise AssertionError("unexpected ES search")
        resp = self.responses.pop(0)
        if isinstance(resp, Exception):
            raise resp
        return resp


def _svc(responses):
    svc = ESService(config=ESConfig(default_index="idx-*"))
    svc._client = _FakeESClient(responses)
    return svc


def _agg_resp(buckets, sum_other=0, shards=None, timed_out=False):
    return {
        "timed_out": timed_out,
        "_shards": shards or {"total": 2, "successful": 2, "failed": 0},
        "hits": {"total": {"value": sum(b["doc_count"] for b in buckets)},
                 "hits": []},
        "aggregations": {"single_group": {
            "sum_other_doc_count": sum_other,
            "buckets": buckets}},
    }


def _bucket(ip, count):
    return {"key": ip, "doc_count": count, "count": {"value": count},
            "_time_stats": {"min": 1700000000000, "max": 1700000060000}}


_STAGE1 = {
    "id": "s1", "index": "idx-*",
    "time_window": {"value": 10, "unit": "minutes"},
    "filters": [],
    "aggregation": {"group_by": ["src_ip"], "metric": "count",
                    "alias": "count"},
}
_MAPPING = {"src_ip": {"from_stage": "s1", "field": "src_ip"},
            "count": {"from_stage": "s1", "field": "count"}}


# ── P1-8 ES 部分失败 ─────────────────────────────────────────────
def test_es_shards_failed_marks_degraded_not_silent():
    svc = _svc([_agg_resp(
        [_bucket("1.2.3.4", 5)],
        shards={"total": 3, "successful": 2, "failed": 1})])
    rows = svc.execute_multi_stage_rule([_STAGE1], _MAPPING)
    assert len(rows) == 1  # 查到的真实命中不丢
    kinds = [r["kind"] for r in svc.last_degraded_reasons]
    assert "es_shards_failed" in kinds


def test_es_timed_out_marks_degraded():
    svc = _svc([_agg_resp([], timed_out=True)])
    svc.execute_multi_stage_rule([_STAGE1], _MAPPING)
    assert "es_timed_out" in [r["kind"] for r in svc.last_degraded_reasons]


def test_es_no_index_matched_raises_not_no_attack():
    svc = _svc([_agg_resp(
        [], shards={"total": 0, "successful": 0, "failed": 0})])
    with pytest.raises(RuntimeError, match="无命中"):
        svc.execute_multi_stage_rule([_STAGE1], _MAPPING)


# ── P1-9 截断 ────────────────────────────────────────────────────
def test_aggregation_truncation_marks_truncated():
    svc = _svc([_agg_resp([_bucket("1.2.3.4", 5)], sum_other=4321)])
    svc.execute_multi_stage_rule([_STAGE1], _MAPPING)
    assert svc.last_truncated is True
    assert "terms_truncated" in [r["kind"] for r in svc.last_degraded_reasons]


def test_terms_bucket_summary_real_total():
    result = {
        "hits": {"total": {"value": 1000}},
        "aggregations": {"by_field": {
            "sum_other_doc_count": 700,
            "buckets": [{"key": "a.com", "doc_count": 200},
                        {"key": "b.com", "doc_count": 100}]}},
    }
    summary = ESService.terms_bucket_summary(result)
    assert summary["total"] == 1000
    assert summary["buckets_total"] == 300
    assert summary["truncated"] is True


# ── P1-10 join 短路 ──────────────────────────────────────────────
def _join_stage(from_stage="s1", remote="src_ip"):
    return {
        "id": "s2", "index": "idx2-*",
        "time_window": {"value": 10, "unit": "minutes"},
        "filters": [],
        "join": {"from_stage": from_stage, "remote_field": remote,
                 "local_field": "src_ip"},
    }


def test_join_empty_prior_short_circuits_no_search():
    svc = _svc([_agg_resp([])])  # 只有 stage1 一次查询
    rows = svc.execute_multi_stage_rule(
        [_STAGE1, _join_stage()], _MAPPING)
    assert rows == []
    assert len(svc._client.search_calls) == 1
    diag = svc.last_stage_diagnostics[-1]
    assert diag["join_short_circuit"]


def test_join_unknown_stage_short_circuits_and_degrades():
    svc = _svc([_agg_resp([_bucket("1.2.3.4", 5)])])
    svc.execute_multi_stage_rule(
        [_STAGE1, _join_stage(from_stage="ghost")], _MAPPING)
    assert len(svc._client.search_calls) == 1  # s2 没查全索引
    assert "join_unknown_stage" in [
        r["kind"] for r in svc.last_degraded_reasons]


def test_join_values_empty_with_prior_rows_degrades():
    svc = _svc([_agg_resp([_bucket("1.2.3.4", 5)])])
    svc.execute_multi_stage_rule(
        [_STAGE1, _join_stage(remote="no_such_field")], _MAPPING)
    assert len(svc._client.search_calls) == 1
    assert "join_values_empty" in [
        r["kind"] for r in svc.last_degraded_reasons]


# ── P1-10 schema 校验 ────────────────────────────────────────────
def test_schema_validation_join_dup_operator_window():
    from app.schemas.rule import validate_rule_config
    base = [dict(_STAGE1)]
    assert validate_rule_config(base, None, _MAPPING) is None
    # stage 重名
    assert validate_rule_config([dict(_STAGE1), dict(_STAGE1)], None, {})
    # join 引用不存在 / 自己
    assert validate_rule_config(
        [dict(_STAGE1), _join_stage(from_stage="ghost")], None, {})
    assert validate_rule_config(
        [dict(_STAGE1), _join_stage(from_stage="s2")], None, {})
    # join 缺字段
    bad_join = _join_stage()
    bad_join["join"] = {"from_stage": "s1", "remote_field": "src_ip"}
    assert validate_rule_config([dict(_STAGE1), bad_join], None, {})
    # 未知 operator（过滤树叶子）
    bad_op = dict(_STAGE1, filters={"logic": "and", "filters": [
        {"field": "status", "operator": "regex", "value": "40."}]})
    assert validate_rule_config([bad_op], None, {})
    # 窗口非正 / 超限 / 单位未知
    for window in ({"value": 0, "unit": "minutes"},
                   {"value": -5, "unit": "minutes"},
                   {"value": 90, "unit": "days"},
                   {"value": 5, "unit": "fortnights"},
                   {"minutes": -1}):
        assert validate_rule_config(
            [dict(_STAGE1, time_window=window)], None, {}), window
    # having operator 非法
    bad_having = dict(_STAGE1, aggregation={
        "group_by": ["src_ip"], "metric": "count",
        "having": {"operator": "neq", "value": 3}})
    assert validate_rule_config([bad_having], None, {})
    # output_mapping 引用不存在的 stage
    assert validate_rule_config(base, None, {
        "x": {"from_stage": "ghost", "field": "src_ip"}})


# ── P1-11 动作失败计数 ───────────────────────────────────────────
def _result(ip="1.2.3.4", count=3):
    return {"src_ip": ip, "server_name": "a.example", "count": count}


def test_telegram_missing_config_counts_failure(db_session):
    ex = RuleExecutor(db_session)
    ex.process_actions(
        [{"type": "telegram", "bot_token": "", "chat_id": "",
          "_rule_id": 1, "_rule_name": "r"}], [_result()])
    assert ex.last_telegram_failed == 1
    assert ex.action_failure_count == 1
    assert ex.action_failures[0]["action"] == "telegram"


def test_telegram_deferred_counts_failure(db_session, monkeypatch):
    import app.services.notification_outbox as outbox

    class _Row:
        status = "pending"
        id = 9
        last_error = "connect timeout"

    monkeypatch.setattr(outbox, "enqueue_telegram",
                        lambda *a, **k: _Row())
    ex = RuleExecutor(db_session)
    ex.process_actions(
        [{"type": "telegram", "bot_token": "t", "chat_id": "c",
          "_rule_id": 1, "_rule_name": "r"}], [_result()])
    assert ex.last_telegram_sent == 0
    assert ex.last_telegram_deferred == 1
    assert ex.action_failure_count == 1


def test_auto_block_failure_counts(db_session, monkeypatch):
    import app.services.auto_block as ab
    monkeypatch.setattr(ab, "auto_block_enabled", lambda db: True)
    monkeypatch.setattr(ab, "block_ip", lambda *a, **k: [
        {"channel": "cloudflare", "status": "failed",
         "message": "CF API 500"},
        {"channel": "gcp", "status": "skipped", "message": "白名单"},
    ])
    ex = RuleExecutor(db_session)
    ex.process_actions(
        [{"type": "auto_block", "channels": ["cloudflare", "gcp"],
          "_rule_id": 1, "_rule_name": "r"}], [_result()])
    assert ex.last_blocked == 0
    assert ex.last_block_failed == 1
    assert ex.last_block_skipped == 1
    assert ex.action_failure_count == 1


def test_action_isolation_other_actions_still_run(db_session, monkeypatch):
    ex = RuleExecutor(db_session)

    def _boom(action, results):
        raise RuntimeError("mysql down")
    monkeypatch.setattr(ex, "_write_mysql", _boom)
    ex.process_actions(
        [{"type": "write_mysql", "table": "addresses"},
         {"type": "create_alert", "severity": "medium",
          "_rule_id": 1, "_rule_name": "r"}],
        [_result()])
    assert db_session.query(Alert).count() == 1
    assert ex.action_failure_count == 1
    assert ex.action_failures[0]["action"] == "write_mysql"


# ── P1-12 fingerprint 唯一 / 重试不重复计数 ──────────────────────
def test_active_fingerprint_unique_open_only(db_session):
    db_session.add(Alert(title="t", fingerprint="fp1", status="pending"))
    db_session.commit()
    db_session.add(Alert(title="t", fingerprint="fp1", status="confirmed"))
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()
    # 已关闭行不受约束
    db_session.add(Alert(title="t", fingerprint="fp2", status="resolved"))
    db_session.add(Alert(title="t", fingerprint="fp2", status="pending"))
    db_session.commit()
    assert db_session.query(Alert).count() == 3


def test_closed_alert_reopens_as_new_row(db_session):
    action = {"type": "create_alert", "severity": "medium",
              "_rule_id": 1, "_rule_name": "r"}
    RuleExecutor(db_session).process_actions([action], [_result()])
    row = db_session.query(Alert).one()
    row.status = "resolved"
    db_session.commit()
    ex = RuleExecutor(db_session)
    ex.process_actions([action], [_result()])
    assert db_session.query(Alert).count() == 2
    assert ex.last_alert_count == 1


def test_retry_same_window_not_double_counted(db_session):
    start_ms = int(time.time() * 1000) - 600_000
    row = {**_result(count=10), "start_time": start_ms,
           "end_time": start_ms + 60_000}
    action = {"type": "create_alert", "severity": "medium",
              "_rule_id": 1, "_rule_name": "r"}
    RuleExecutor(db_session).process_actions([action], [dict(row)])
    # 部分提交后重试：同一窗口总数再跑一遍，增量为 0
    RuleExecutor(db_session).process_actions([action], [dict(row)])
    alert = db_session.query(Alert).one()
    assert alert.event_count == 10


# ── P1-12 规则互斥 + P1-11/8 partial 状态 ────────────────────────
def _make_rule(db_session, actions):
    rule = Rule(
        name="r", schedule_type="once", schedule_value="",
        is_enabled=True, stages=json.dumps([_STAGE1]),
        output_mapping=json.dumps(_MAPPING),
        actions=json.dumps(actions), nodes="[]",
        es_index="idx-*", source_type="logs")
    db_session.add(rule)
    db_session.commit()
    return rule


def test_run_rule_concurrent_skipped(db_session):
    from app.services.rule_runner import _acquire_rule_lock, run_rule
    rule = _make_rule(db_session, [])
    acquired, release = _acquire_rule_lock(db_session, rule.id)
    assert acquired
    try:
        result = run_rule(db_session, rule.id, triggered_by="manual")
    finally:
        release()
    assert result.status == "skipped"
    log = db_session.query(RuleExecutionLog).filter_by(
        rule_id=rule.id).one()
    assert log.status == "skipped"


class _FakeRunnerES:
    degraded = []
    truncated = False

    def __init__(self, config=None):
        self.last_degraded_reasons = list(self.degraded)
        self.last_truncated = self.truncated
        self.last_aggregation_warnings = []
        self.last_stage_diagnostics = []

    def execute_multi_stage_rule(self, stages, mapping):
        return [_result()]


def test_run_rule_es_degraded_is_partial(db_session, monkeypatch):
    import app.services.es_service as es_mod
    from app.services.rule_runner import run_rule

    class DegradedES(_FakeRunnerES):
        degraded = [{"kind": "es_shards_failed", "index": "idx-*"}]
        truncated = True
    monkeypatch.setattr(es_mod, "ESService", DegradedES)
    rule = _make_rule(db_session, [
        {"type": "create_alert", "severity": "medium"}])
    result = run_rule(db_session, rule.id, triggered_by="manual")
    assert result.status == "partial"
    assert result.truncated is True
    log = db_session.query(RuleExecutionLog).filter_by(
        rule_id=rule.id).one()
    assert log.status == "partial"
    detail = json.loads(log.detail)
    assert detail["es_degraded"][0]["kind"] == "es_shards_failed"
    assert detail["truncated"] is True


def test_run_rule_action_failure_is_partial(db_session, monkeypatch):
    import app.services.es_service as es_mod
    from app.services.rule_runner import run_rule
    monkeypatch.setattr(es_mod, "ESService", _FakeRunnerES)
    rule = _make_rule(db_session, [
        {"type": "telegram", "bot_token": "", "chat_id": ""}])
    result = run_rule(db_session, rule.id, triggered_by="manual")
    assert result.status == "partial"
    log = db_session.query(RuleExecutionLog).filter_by(
        rule_id=rule.id).one()
    detail = json.loads(log.detail)
    assert detail["telegram_failed"] == 1
    assert detail["action_failure_count"] == 1


# ── P1-15 报告默认速览 ───────────────────────────────────────────
_LEGACY_FICTIONAL = (
    "1、无可用性问题，ospay线上服务器内存使用率峰值超过80%\n"
    "2、nginx日志发现7个ip攻击行为，无入侵成功迹象\n"
    "3、代理IP剩余流量:1116.17GB，预计还可使用111天（预计每天消耗10G）\n"
    "4、短信网关余额:304.72372元，预计还可使用30天（预计每天消耗10）")


def test_report_default_summary_is_placeholder():
    from app.api.reports import (
        DEFAULT_SUMMARY_TEMPLATE, effective_summary_text)
    assert "未配置模板" in DEFAULT_SUMMARY_TEMPLATE
    for fictional in ("ospay", "1116", "304.72", "余额:"):
        assert fictional not in DEFAULT_SUMMARY_TEMPLATE
    assert effective_summary_text({}) == DEFAULT_SUMMARY_TEMPLATE
    assert effective_summary_text(None) == DEFAULT_SUMMARY_TEMPLATE
    # 存量已保存的旧虚构默认按哈希识别替换
    assert effective_summary_text(
        {"summary_text": _LEGACY_FICTIONAL}) == DEFAULT_SUMMARY_TEMPLATE
    # 用户自己写的不受影响
    assert effective_summary_text(
        {"summary_text": "今日无异常"}) == "今日无异常"


def test_scheduled_report_default_summary_placeholder(db_session):
    from app.services.scheduled_report import _template_options
    opts = _template_options(db_session)
    assert "未配置模板" in opts["summary_text"]
    assert "ospay" not in opts["summary_text"]
