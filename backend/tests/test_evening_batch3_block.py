"""2027-01-01 晚评审批次3（P1-7~12）回归。

批量任务恢复清扫+列表、取消/进度/收尾 CAS+fencing、前端幂等
持久化、CF/GCP partial_ref、多域名部分结果、锁内 refresh、
CF 同 Zone 合并读+全局限流、429 退避。外部 API 全 mock。
"""
import json
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from app.models.blocklist import BlockBatchJob, BlocklistEntry
from app.models.config import SystemConfig
from app.services import auto_block as ab
from app.utils.timezone import local_now
from tests.conftest import login_headers


def _factory(db):
    return sessionmaker(autocommit=False, autoflush=False,
                        bind=db.get_bind())


def _job(db, key="job1", operator="admin", status="queued", **kw):
    job = BlockBatchJob(
        job_key=key, operator=operator, status=status,
        total_targets=kw.pop("total_targets", 2),
        completed_targets=kw.pop("completed_targets", 0),
        payload=json.dumps(kw.pop("payload", {
            "targets": [{"ip": "8.8.8.8"}, {"ip": "8.8.4.4"}],
            "channels": ["gcp"], "duration_hours": 24,
            "reason": "t", "script_id": None,
            "idempotency_key": None})),
        results=kw.pop("results", "[]"),
        worker_token=kw.pop("worker_token", ""),
        generation=kw.pop("generation", 0),
        lease_expires_at=kw.pop("lease_expires_at", None),
        cancel_requested=kw.pop("cancel_requested", False),
        **kw)
    db.add(job)
    db.commit()
    db.refresh(job)
    return job


def _set(db, key, value):
    row = db.query(SystemConfig).filter(SystemConfig.key == key).first()
    if row is None:
        row = SystemConfig(key=key, group_name="auto_block")
        db.add(row)
    row.value = value
    db.commit()


def _cf_config(db):
    _set(db, "cf_api_token", "tok")
    ab.save_config(db, {"cf_zone_ids": [
        {"name": "example.com", "zone_id": "zone1"}]}, "admin")


# ── P1-7 恢复清扫 + 列表 ─────────────────────────────────────────────

def test_recovery_sweep_dispatches_queued_and_resumes_stale(
        db_session, monkeypatch):
    queued = _job(db_session, "queued1")
    stale = _job(
        db_session, "stale1", status="running", completed_targets=1,
        results=json.dumps([{"ip": "8.8.8.8", "channel": "gcp",
                             "status": "active", "message": "ok"}]),
        worker_token="old-token", generation=3,
        lease_expires_at=local_now() - timedelta(seconds=10))
    dispatched = []
    monkeypatch.setattr(
        ab, "_dispatch_batch_job",
        lambda k, f: dispatched.append(k) or True)
    out = ab.recover_batch_jobs(db_session, _factory(db_session))
    assert out["recovered"] == 1
    assert set(dispatched) == {"queued1", "stale1"}
    db_session.refresh(stale)
    assert stale.status == "queued"
    assert stale.generation == 4  # 旧 worker fencing 失效
    assert stale.worker_token == ""

    # 续跑只执行剩余 IP，已完成结果保留不整批重跑
    monkeypatch.setattr(ab, "_dispatch_batch_job", lambda k, f: True)
    executed = []
    monkeypatch.setattr(
        ab, "block_ip",
        lambda db, ip, channels, **kw: executed.append(ip) or [{
            "ip": ip, "channel": "gcp", "status": "active",
            "domain": "", "message": "ok"}])
    ab.run_batch_job("stale1", _factory(db_session))
    assert executed == ["8.8.4.4"]
    db_session.expire_all()
    stale = db_session.query(BlockBatchJob).filter_by(
        job_key="stale1").one()
    assert stale.status == "succeeded"
    assert stale.completed_targets == 2
    assert len(json.loads(stale.results)) == 2
    assert queued.job_key == "queued1"


def test_dispatch_thread_failure_does_not_poison_local_set(monkeypatch):
    class BadThread:
        def __init__(self, *a, **kw):
            pass

        def start(self):
            raise RuntimeError("no threads")

    monkeypatch.setattr(ab.threading, "Thread", BadThread)
    assert ab._dispatch_batch_job("poison1", lambda: None) is False
    assert "poison1" not in ab._BATCH_JOB_LOCAL


def test_batch_job_list_api_admin_sees_all(client, db_session,
                                          monkeypatch):
    monkeypatch.setattr(ab, "_dispatch_batch_job", lambda k, f: True)
    _job(db_session, "mine1", operator="admin")
    _job(db_session, "other1", operator="someone")
    h = login_headers(client)
    resp = client.get("/api/blocklist/block-batch", headers=h)
    assert resp.json()["code"] == 200
    keys = {j["job_id"] for j in resp.json()["data"]["list"]}
    assert {"mine1", "other1"} <= keys  # sys_admin 管理员看全部


# ── P1-8 取消/进度/收尾 CAS + fencing ────────────────────────────────

def test_cancel_running_cas_never_overwrites_to_cancelled(db_session):
    job = _job(db_session, "run1", status="running",
               worker_token="tok1", generation=2,
               lease_expires_at=local_now() + timedelta(seconds=90))
    out = ab.cancel_batch_job(db_session, "run1", "admin")
    assert out.status == "running"  # 不谎报未执行
    assert out.cancel_requested is True
    assert job.job_key == "run1"


def test_old_worker_writes_fenced_after_recovery(db_session):
    job = _job(db_session, "fence1", status="running",
               worker_token="old", generation=5,
               lease_expires_at=local_now() - timedelta(seconds=1))
    assert ab._recover_stale_running(db_session, job) is True
    # 旧 worker 进度/收尾 CAS 全部失效，不能改回 succeeded
    assert ab._batch_cas_update(
        db_session, "fence1", "old", 5,
        {"status": "succeeded", "completed_targets": 2}) is False
    db_session.expire_all()
    job = db_session.query(BlockBatchJob).filter_by(
        job_key="fence1").one()
    assert job.status == "queued"
    assert job.completed_targets == 0


def test_claim_global_running_limit_leaves_queued(db_session, monkeypatch):
    for i in range(ab.MAX_RUNNING_BATCH_JOBS_GLOBAL):
        _job(db_session, f"running{i}", status="running",
             worker_token=f"t{i}", generation=1,
             lease_expires_at=local_now() + timedelta(seconds=90))
    _job(db_session, "waiting1")
    executed = []
    monkeypatch.setattr(
        ab, "block_ip",
        lambda *a, **kw: executed.append(1) or [])
    ab.run_batch_job("waiting1", _factory(db_session))
    assert executed == []
    db_session.expire_all()
    job = db_session.query(BlockBatchJob).filter_by(
        job_key="waiting1").one()
    assert job.status == "queued"


def test_submit_global_active_limit(db_session, monkeypatch):
    monkeypatch.setattr(ab, "_dispatch_batch_job", lambda k, f: True)
    for i in range(ab.MAX_ACTIVE_BATCH_JOBS_GLOBAL):
        _job(db_session, f"active{i}", operator=f"user{i}")
    with pytest.raises(ab.BlockError, match="全局上限"):
        ab.submit_batch_job(db_session, {
            "targets": [{"ip": "8.8.8.8"}], "channels": ["gcp"],
            "idempotency_key": "over-global"}, "admin",
            session_factory=_factory(db_session))


# ── P1-10 partial_ref / 多域名部分结果 ───────────────────────────────

def test_cf_sync_partial_failure_lands_partial_ref_and_unblocks(
        db_session, monkeypatch):
    _cf_config(db_session)
    monkeypatch.setattr(ab.CloudflareChannel, "IPS_PER_RULE", 1)
    # 台账已有同 Zone active IP，同步 desired 含 2 IP -> 2 分片
    db_session.add(BlocklistEntry(
        ip="9.9.9.9", channel="cloudflare", domain="example.com",
        status="active",
        external_ref=json.dumps({"zones": [{
            "name": "example.com", "zone_id": "zone1",
            "rule_ids": "r0", "rule_name": "deny",
            "source": "platform"}]})))
    db_session.commit()
    rules = []
    posts = {"n": 0}

    def handler(request):
        path = request.url.path
        if "entrypoint" in path:
            return httpx.Response(200, json={"success": True, "result": {
                "id": "rs1", "rules": rules}})
        if request.method == "POST" and path.endswith("/rules"):
            posts["n"] += 1
            if posts["n"] == 2:
                return httpx.Response(500, json={
                    "success": False,
                    "errors": [{"message": "cf boom"}]})
            body = json.loads(request.content)
            rule = {"id": "r2", **body}
            rules.append(rule)
            return httpx.Response(200, json={
                "success": True, "result": rule})
        if request.method == "PATCH":
            body = json.loads(request.content)
            for r in rules:
                if r["id"] == path.rsplit("/", 1)[-1]:
                    r.update(body)
            return httpx.Response(200, json={
                "success": True, "result": {}})
        return httpx.Response(404, json={"success": False, "errors": []})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    results = ab.block_ip(db_session, "8.8.8.8", ["cloudflare"],
                          domain="example.com", client=client)
    assert results[0]["status"] == "failed"
    entry = db_session.query(BlocklistEntry).filter_by(
        ip="8.8.8.8").one()
    assert entry.status == "failed"
    assert "zone1" in entry.external_ref
    assert "r2" in entry.external_ref  # partial_ref 不丢已落分片
    # failed+partial_ref 解封真正摘外部（r2 只剩台账 live 的 9.9.9.9）
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "removed"
    assert out["external_unblock"] is True
    assert rules and "9.9.9.9" in rules[0]["expression"]
    assert "8.8.8.8" not in rules[0]["expression"]


def test_gcp_operation_timeout_carries_partial_ref(monkeypatch):
    channel = object.__new__(ab.GcpFirewallChannel)
    monkeypatch.setattr(
        ab.GcpFirewallChannel, "OPERATION_TIMEOUT_SECONDS", 0)
    with pytest.raises(ab.BlockError) as excinfo:
        channel._wait_operation(
            {"kind": "compute#operation", "name": "op1",
             "status": "RUNNING",
             "selfLink": "https://compute.googleapis.com/compute/v1"
                         "/projects/p/global/operations/op1"},
            action="GCP 封堵（addRule）", partial_ref="10000")
    assert excinfo.value.partial_ref == "10000"
    assert excinfo.value.write_attempted is True


def test_multi_domain_partial_results_preserved(db_session, monkeypatch):
    class FakeChannel:
        def __init__(self, name):
            self.name = name

        def block(self, ip, domain=""):
            if self.name == "cloudflare" and domain == "b.com":
                raise ab.BlockError("b zone denied")
            return f"ref-{self.name}-{domain}"

    monkeypatch.setattr(
        ab, "get_channel",
        lambda db, name, client=None, **kw: FakeChannel(name))
    results = ab.block_ip(
        db_session, "8.8.8.8", ["cloudflare", "gcp"],
        domains=["a.com", "b.com"])
    assert [(r["channel"], r["domain"], r["status"]) for r in results] == [
        ("cloudflare", "a.com", "active"),
        ("cloudflare", "b.com", "failed"),
        ("gcp", "a.com", "active"),
    ]


# ── P1-11 锁内 refresh ───────────────────────────────────────────────

def test_unblock_refreshes_stale_snapshot_inside_lock(
        db_session, monkeypatch):
    entry = BlocklistEntry(ip="8.8.8.8", channel="gcp",
                           status="active", external_ref="10000")
    db_session.add(entry)
    db_session.commit()
    entry_id = entry.id
    # 另一进程已解封本条并重新封堵（新台账）：绕过 identity map 改库
    db_session.execute(text(
        "UPDATE blocklist SET status='removed' WHERE id=:id"),
        {"id": entry_id})
    db_session.commit()
    entry.status = "active"  # 模拟进锁前旧快照（未提交的本地旧值）
    called = []

    class FakeChannel:
        def unblock(self, *a, **kw):
            called.append(a)

    monkeypatch.setattr(
        ab, "get_channel",
        lambda db, name, client=None, **kw: FakeChannel())
    out = ab.unblock_entry(db_session, entry)
    assert out["status"] == "removed"
    assert called == []  # 不拿旧 ref 摘新封堵


def test_expire_sweep_skips_renewed_entry(db_session, monkeypatch):
    entry = BlocklistEntry(
        ip="8.8.8.8", channel="gcp", status="active",
        external_ref="10000",
        expires_at=local_now() - timedelta(hours=1))
    db_session.add(entry)
    db_session.commit()
    # 预加载后被续期（库内到期时间已推未来，快照仍过期）
    db_session.execute(text(
        "UPDATE blocklist SET expires_at=:exp WHERE id=:id"),
        {"exp": local_now() + timedelta(hours=24), "id": entry.id})
    db_session.commit()
    entry.expires_at = local_now() - timedelta(hours=1)  # 旧快照
    called = []
    monkeypatch.setattr(
        ab, "get_channel",
        lambda db, name, client=None, **kw: type("C", (), {
            "unblock": lambda self, *a, **k: called.append(a)})())
    out = ab.unblock_entry(db_session, entry, final_status="expired",
                           only_if_expired=True)
    assert out.get("skipped") is True
    assert called == []


# ── P1-12 CF 合并读 / 全局限流 / 429 退避 ────────────────────────────

def test_cf_batch_same_zone_merged_read(db_session):
    _cf_config(db_session)
    rules = []
    gets = {"entrypoint": 0}

    def handler(request):
        path = request.url.path
        if "entrypoint" in path:
            gets["entrypoint"] += 1
            return httpx.Response(200, json={"success": True, "result": {
                "id": "rs1", "rules": rules}})
        if request.method == "POST" and path.endswith("/rules"):
            body = json.loads(request.content)
            rule = {"id": f"r{len(rules) + 1}", **body}
            rules.append(rule)
            return httpx.Response(200, json={
                "success": True, "result": rule})
        if request.method == "PATCH":
            body = json.loads(request.content)
            for r in rules:
                if r["id"] == path.rsplit("/", 1)[-1]:
                    r.update(body)
            return httpx.Response(200, json={
                "success": True, "result": {}})
        return httpx.Response(404, json={"success": False, "errors": []})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    results = ab.block_ips_batch(db_session, [
        {"ip": "8.8.8.8", "domain": "example.com"},
        {"ip": "8.8.4.4", "domain": "example.com"},
        {"ip": "9.9.9.9", "domain": "example.com"},
    ], ["cloudflare"], client=client)
    assert [r["status"] for r in results] == ["active"] * 3
    # 同 Zone 批量合并读：3 IP 只全量 GET ruleset 一次
    assert gets["entrypoint"] == 1


def test_cf_429_backoff_retry(db_session, monkeypatch):
    _cf_config(db_session)
    calls = {"n": 0}
    sleeps = []
    monkeypatch.setattr(ab.time, "sleep", lambda s: sleeps.append(s))

    def handler(request):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(
                429, headers={"Retry-After": "1"},
                json={"success": False,
                      "errors": [{"message": "rate limited"}]})
        return httpx.Response(200, json={
            "success": True, "result": [{"name": "example.com"}]})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    channel = ab.CloudflareChannel(db_session, client=client)
    result = channel._request("GET", "/zones")
    assert result == [{"name": "example.com"}]
    assert calls["n"] == 2
    assert sleeps == [1.0]


def test_gcp_429_backoff_retry(monkeypatch):
    channel = object.__new__(ab.GcpFirewallChannel)
    channel._token = lambda: "tok"
    calls = {"n": 0}
    sleeps = []
    monkeypatch.setattr(ab.time, "sleep", lambda s: sleeps.append(s))

    def handler(request):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, headers={"Retry-After": "2"},
                                  json={"error": {"message": "quota"}})
        return httpx.Response(200, json={"name": "pol1", "rules": []})

    channel._client = httpx.Client(
        transport=httpx.MockTransport(handler))
    assert channel._request("GET", "/projects/p/global/firewallPolicies/pol1")["name"] == "pol1"
    assert calls["n"] == 2
    assert sleeps == [2.0]


def test_external_operation_slot_global_limit(db_session, monkeypatch):
    monkeypatch.setattr(ab, "_EXTERNAL_SLOT_WAIT_SECONDS", 0.1)
    acquired = [ab._EXTERNAL_SEMAPHORE.acquire(blocking=False)
                for _ in range(ab.MAX_CONCURRENT_EXTERNAL_OPS)]
    assert all(acquired)
    try:
        with pytest.raises(ab.BlockError, match="全局并发"):
            with ab._external_operation_slot(db_session):
                pass
    finally:
        for _ in acquired:
            ab._EXTERNAL_SEMAPHORE.release()
    # 同线程嵌套重入不自锁
    with ab._external_operation_slot(db_session):
        with ab._external_operation_slot(db_session):
            pass


# ── P1-9 前端幂等持久化（静态契约） ──────────────────────────────────

def test_frontend_batch_recovery_contract():
    root = Path(__file__).resolve().parents[2]
    dialog = (root / "frontend/src/components/BlockDialog.vue").read_text()
    assert "pending-block-batch" in dialog
    assert "savePending" in dialog and "loadPending" in dialog
    assert "recoverSubmit" in dialog
    assert "submitUnknown" in dialog
    # 轮询失败退避继续，不 5 次放弃
    assert "Math.min(30000, delay * 2)" in dialog
    assert "failures >= 5" not in dialog
    blocklist = (root / "frontend/src/views/Blocklist/index.vue").read_text()
    assert "批量封堵任务" in blocklist
    assert "blockBatchJobs" in blocklist
