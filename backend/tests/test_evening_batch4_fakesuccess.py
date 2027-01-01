"""晚间评审（2027-01-01）批次4 假成功残留回归。

- P1-13 域名补查异常/截断进 degraded：补查抖动→域名空→串联
  门控整批丢弃时不再静默 success
- P1-14 无 join 原始文档 stage 截断进 degraded
- P1-15 封堵续期同步失败 outcome 报 failed（台账保持 active）
- P2 重开已关闭告警撞 active_fingerprint 唯一键转 409 不 500
"""
from app.models.alert import Alert
from app.models.blocklist import BlocklistEntry
from app.services import auto_block as ab
from app.services.es_service import ESConfig, ESService
from tests.conftest import login_headers


# ── ES fake ──────────────────────────────────────────────────────
class _FakeClient:
    """handler(index, body) -> ES 响应 dict 或抛异常。"""

    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def search(self, index=None, body=None, **kw):
        self.calls.append((index, body))
        return self.handler(index, body or {})


def _svc(handler):
    svc = ESService(config=ESConfig(default_index="idx-*"))
    svc._client = _FakeClient(handler)
    return svc


def _hits_resp(docs, total=None):
    return {"hits": {"total": {"value": len(docs) if total is None else total},
                     "hits": [{"_source": d} for d in docs]}}


_MAPPING = {
    "攻击地址": {"from_stage": "s1", "field": "src_ip"},
    "攻击域名": {"from_stage": "s2", "field": "server_name"},
}
_STAGES = [
    {"id": "s1", "index": "idx-*", "time_window": {"minutes": 10},
     "aggregation": {"group_by": ["src_ip"], "alias": "count"}},
    {"id": "s2", "index": "idx-*", "time_window": {"minutes": 10},
     "filters": [{"field": "log_level", "operator": "equals",
                  "value": "error"}]},
]


def _agg_empty_domain(body):
    return {"aggregations": {"single_group": {
        "sum_other_doc_count": 0,
        "buckets": [{"key": "8.8.8.8", "count": {"value": 41}}]}}}


def _is_backfill(body):
    must = (body.get("query") or {}).get("bool", {}).get("must") or []
    return any("terms" in c for c in must) and not body.get("aggs")


# ── P1-13 补查异常 ───────────────────────────────────────────────
def test_backfill_exception_marks_degraded(monkeypatch):
    def handler(index, body):
        if body.get("aggs"):
            return _agg_empty_domain(body)
        if _is_backfill(body):
            raise RuntimeError("es down")
        return _hits_resp([])  # 域名 stage 空

    svc = _svc(handler)
    monkeypatch.setattr(svc, "get_index_fields", lambda index=None: {})
    rows = svc.execute_multi_stage_rule(_STAGES, _MAPPING)
    # 门控语义不变：无域名不告警；但降级明示，不再静默 success
    assert rows == []
    kinds = [r["kind"] for r in svc.last_degraded_reasons]
    assert "domain_backfill_failed" in kinds


def test_backfill_partial_failure_still_degraded(monkeypatch):
    """一轮 variant 失败、另一轮命中：仍记 degraded；
    补查域名恢复告警（深夜评 P1-12），状态 partial 明示。"""
    def handler(index, body):
        if body.get("aggs"):
            return _agg_empty_domain(body)
        if _is_backfill(body):
            must = body["query"]["bool"]["must"]
            variant = next(iter(next(c["terms"] for c in must
                                     if "terms" in c)))
            if variant == "src_ip":
                raise RuntimeError("shard boom")
            return _hits_resp([{"src_ip": "8.8.8.8",
                                "server_name": "a.example.com"}])
        return _hits_resp([])

    svc = _svc(handler)
    monkeypatch.setattr(svc, "get_index_fields", lambda index=None: {})
    rows = svc.execute_multi_stage_rule(_STAGES, _MAPPING)
    assert len(rows) == 1
    assert rows[0]["攻击域名"] == "a.example.com"
    assert "domain_backfill_failed" in [
        r["kind"] for r in svc.last_degraded_reasons]


# ── P1-13 补查截断 ───────────────────────────────────────────────
def test_backfill_truncated_missing_ip_marks_degraded():
    """批量补查截断 + 逐 IP 配额后仍无域名 → degraded/truncated。"""
    svc = _svc(lambda index, body: _hits_resp([], total=99999))
    rows = [{"src_ip": "8.8.8.8", "攻击地址": "8.8.8.8", "攻击域名": ""}]
    svc._backfill_domains(rows, _STAGES, _MAPPING)
    kinds = [r["kind"] for r in svc.last_degraded_reasons]
    assert "domain_backfill_truncated" in kinds
    assert svc.last_truncated is True


def test_backfill_truncated_but_all_found_not_degraded():
    """截断但全部 IP 已找到域名且配额全覆盖 → 不降级（攻击 IP
    文档数恒超 size，全降级会让 partial 失去信号）。"""
    doc = {"src_ip": "8.8.8.8", "server_name": "a.example.com"}
    svc = _svc(lambda index, body: _hits_resp([doc], total=99999))
    rows = [{"src_ip": "8.8.8.8", "攻击地址": "8.8.8.8", "攻击域名": ""}]
    svc._backfill_domains(rows, _STAGES, _MAPPING)
    assert rows[0]["攻击域名"] == "a.example.com"
    assert "domain_backfill_truncated" not in [
        r["kind"] for r in svc.last_degraded_reasons]


# ── P1-14 无 join raw stage 截断 ─────────────────────────────────
def test_raw_stage_without_join_truncation_marks_degraded(monkeypatch):
    docs = [{"src_ip": "8.8.8.8", "server_name": "a.example.com"},
            {"src_ip": "8.8.4.4", "server_name": "b.example.com"}]
    svc = _svc(lambda index, body: _hits_resp(docs, total=5000))
    monkeypatch.setattr(svc, "get_index_fields", lambda index=None: {})
    stages = [{"id": "s1", "index": "idx-*",
               "time_window": {"minutes": 10}, "filters": []}]
    mapping = {"src_ip": {"from_stage": "s1", "field": "src_ip"}}
    svc.execute_multi_stage_rule(stages, mapping, limit=2)
    kinds = [r["kind"] for r in svc.last_degraded_reasons]
    assert "raw_stage_truncated" in kinds
    assert svc.last_truncated is True


def test_raw_stage_not_truncated_no_degrade(monkeypatch):
    docs = [{"src_ip": "8.8.8.8", "server_name": "a.example.com"}]
    svc = _svc(lambda index, body: _hits_resp(docs))
    monkeypatch.setattr(svc, "get_index_fields", lambda index=None: {})
    stages = [{"id": "s1", "index": "idx-*",
               "time_window": {"minutes": 10}, "filters": []}]
    mapping = {"src_ip": {"from_stage": "s1", "field": "src_ip"}}
    rows = svc.execute_multi_stage_rule(stages, mapping, limit=100)
    assert len(rows) == 1
    assert svc.last_degraded_reasons == []


# ── P1-15 续期同步失败报 failed ──────────────────────────────────
class _FlakyChannel:
    def __init__(self):
        self.calls = 0

    def block(self, ip, domain=""):
        self.calls += 1
        if self.calls > 1:
            raise ab.BlockError("CF 规则重建失败")
        return "ref-1"


def test_renew_sync_failure_outcome_failed(db_session, monkeypatch):
    channel = _FlakyChannel()
    monkeypatch.setattr(ab, "get_channel",
                        lambda db, name, **kw: channel)
    first = ab.block_ip(db_session, "8.8.8.8", ["cloudflare"],
                        domain="example.com", duration_hours=1)
    assert first[0]["status"] == "active"
    expiry_before = db_session.query(BlocklistEntry).one().expires_at

    renewed = ab.block_ip(db_session, "8.8.8.8", ["cloudflare"],
                          domain="example.com", duration_hours=48)
    # outcome 如实报 failed（规则 partial / TG 封堵失败），
    # 台账保持 active 且到期照常延长、错误落台账
    assert renewed[0]["status"] == "failed"
    assert "同步封堵部分失败" in renewed[0]["message"]
    entry = db_session.query(BlocklistEntry).one()
    assert entry.status == "active"
    assert entry.expires_at > expiry_before
    assert "CF 规则重建失败" in entry.error


def test_renew_sync_success_still_active(db_session, monkeypatch):
    channel = _FlakyChannel()
    channel.calls = -10  # 永不失败
    monkeypatch.setattr(ab, "get_channel",
                        lambda db, name, **kw: channel)
    ab.block_ip(db_session, "8.8.8.8", ["cloudflare"],
                domain="example.com", duration_hours=1)
    renewed = ab.block_ip(db_session, "8.8.8.8", ["cloudflare"],
                          domain="example.com", duration_hours=48)
    assert renewed[0]["status"] == "active"


# ── P2 重开告警撞唯一键 409 ──────────────────────────────────────
def _seed_closed_and_active(db_session):
    closed = Alert(title="t", fingerprint="fp-reopen", status="resolved",
                   src_ip="8.8.8.8")
    active = Alert(title="t", fingerprint="fp-reopen", status="pending",
                   src_ip="8.8.8.8")
    db_session.add_all([closed, active])
    db_session.commit()
    return closed, active


def test_reopen_closed_alert_conflict_409(client, admin_user, db_session):
    closed, active = _seed_closed_and_active(db_session)
    headers = login_headers(client)
    resp = client.put(f"/api/alerts/{closed.id}",
                      json={"status": "pending"}, headers=headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["code"] == 409
    assert f"#{active.id}" in body["msg"]
    db_session.expire_all()
    assert db_session.get(Alert, closed.id).status == "resolved"


def test_batch_reopen_conflict_409(client, admin_user, db_session):
    closed, _active = _seed_closed_and_active(db_session)
    headers = login_headers(client)
    resp = client.post("/api/alerts/batch-update",
                       json={"ids": [closed.id], "status": "pending"},
                       headers=headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["code"] == 409
    db_session.expire_all()
    assert db_session.get(Alert, closed.id).status == "resolved"


def test_reopen_without_conflict_still_works(client, admin_user,
                                             db_session):
    closed = Alert(title="t", fingerprint="fp-solo", status="resolved",
                   src_ip="8.8.8.8")
    db_session.add(closed)
    db_session.commit()
    headers = login_headers(client)
    resp = client.put(f"/api/alerts/{closed.id}",
                      json={"status": "pending"}, headers=headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["code"] == 200
    db_session.expire_all()
    assert db_session.get(Alert, closed.id).status == "pending"
