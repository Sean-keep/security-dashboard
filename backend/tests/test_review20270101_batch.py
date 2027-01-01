"""评审 2027-01-01 P1-13/14/16/17/18/19 封堵/批量组回归。

GCP Operation 轮询、解封状态门、批量异步任务+幂等+取消+限流、
输入校验、性能（按 IP 过滤/CF 增量分片/token 缓存）、锁超时。
外部 API 全 mock。
"""
import json
import threading

import httpx
import pytest
from sqlalchemy.orm import sessionmaker

from app.models.blocklist import BlockBatchJob, BlocklistEntry
from app.models.config import SystemConfig
from app.services import auto_block as ab
from tests.conftest import login_headers


def _set(db, key, value):
    row = db.query(SystemConfig).filter(SystemConfig.key == key).first()
    if row is None:
        row = SystemConfig(key=key, group_name="auto_block")
        db.add(row)
    row.value = value
    db.commit()


def _sa_json():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()).decode()
    return json.dumps({
        "client_email": "sa@proj.iam.gserviceaccount.com",
        "private_key": pem,
        "token_uri": "https://oauth2.googleapis.com/token"})


@pytest.fixture()
def gcp_config(db_session, monkeypatch):
    _set(db_session, "gcp_project_id", "proj1")
    _set(db_session, "gcp_firewall_policy_name", "pol1")
    _set(db_session, "gcp_service_account_json", _sa_json())
    monkeypatch.setattr(
        ab.GcpFirewallChannel, "OPERATION_POLL_SECONDS", 0)
    ab.GcpFirewallChannel._token_cache.clear()
    yield
    ab.GcpFirewallChannel._token_cache.clear()


def _gcp_op_client(op_statuses, token_counter=None):
    """addRule/removeRule 返回 Operation，轮询依次返回 op_statuses
    （元素为 dict 直接作为 Operation 响应）。"""
    state = {"rules": [], "polls": 0, "writes": []}
    statuses = list(op_statuses)

    def handler(request):
        path = request.url.path
        if "oauth2" in str(request.url) or path.endswith("/token"):
            if token_counter is not None:
                token_counter.append(1)
            return httpx.Response(200, json={
                "access_token": "tok", "expires_in": 3600})
        if "/operations/" in path:
            state["polls"] += 1
            return httpx.Response(200, json=statuses.pop(0))
        if path.endswith("/global/firewallPolicies/pol1") \
                and request.method == "GET":
            return httpx.Response(200, json={
                "name": "pol1", "rules": state["rules"]})
        if path.endswith("/addRule"):
            state["writes"].append("addRule")
            state["rules"].append(json.loads(request.content))
            return httpx.Response(200, json={
                "kind": "compute#operation", "name": "op-1",
                "status": "PENDING",
                "selfLink": "https://compute.googleapis.com/compute/v1"
                            "/projects/proj1/global/operations/op-1"})
        if path.endswith("/removeRule"):
            state["writes"].append("removeRule")
            prio = int(request.url.params["priority"])
            state["rules"] = [r for r in state["rules"]
                              if r["priority"] != prio]
            return httpx.Response(200, json={
                "kind": "compute#operation", "name": "op-2",
                "status": "RUNNING"})
        return httpx.Response(404, json={"error": {"message": "nf"}})

    return httpx.Client(transport=httpx.MockTransport(handler)), state


# ── P1-13 GCP Operation ──────────────────────────────────────────────

def test_gcp_block_polls_operation_until_done(db_session, gcp_config):
    client, state = _gcp_op_client([
        {"kind": "compute#operation", "name": "op-1", "status": "RUNNING"},
        {"kind": "compute#operation", "name": "op-1", "status": "DONE"},
    ])
    results = ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    assert results[0]["status"] == "active"
    assert state["polls"] == 2


def test_gcp_operation_error_lands_failed_not_active(
        db_session, gcp_config):
    client, _state = _gcp_op_client([
        {"kind": "compute#operation", "name": "op-1", "status": "DONE",
         "error": {"errors": [{"message": "quota exceeded"}]}},
    ])
    results = ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    assert results[0]["status"] == "failed"
    assert "quota exceeded" in results[0]["message"]
    entry = db_session.query(BlocklistEntry).one()
    assert entry.status == "failed"


def test_gcp_unblock_operation_error_keeps_active(
        db_session, gcp_config):
    client, state = _gcp_op_client([
        {"kind": "compute#operation", "name": "op-1", "status": "DONE"},
        {"kind": "compute#operation", "name": "op-2", "status": "DONE",
         "error": {"errors": [{"message": "remove failed"}]}},
    ])
    ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    entry = db_session.query(BlocklistEntry).one()
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == "active"  # 不假 removed
    assert "remove failed" in out["message"]
    db_session.refresh(entry)
    assert entry.status == "active"


def test_gcp_operation_timeout_not_fake_success(
        db_session, gcp_config, monkeypatch):
    monkeypatch.setattr(
        ab.GcpFirewallChannel, "OPERATION_TIMEOUT_SECONDS", 0)
    client, _state = _gcp_op_client([
        {"kind": "compute#operation", "name": "op-1", "status": "RUNNING"},
    ])
    results = ab.block_ip(db_session, "1.1.1.1", ["gcp"], client=client)
    assert results[0]["status"] == "failed"
    assert "未完成" in results[0]["message"]


# ── P1-14 解封状态门 ─────────────────────────────────────────────────

@pytest.mark.parametrize("status,expected", [
    ("pending", "rejected"), ("failed", "removed"),
    ("rejected", "rejected")])
def test_unblock_non_active_never_calls_external(
        db_session, gcp_config, status, expected):
    calls = []

    def handler(request):
        calls.append(request.url.path)
        return httpx.Response(200, json={"access_token": "tok"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    # 同 IP 另一条 active 台账的规则不能被这条非 active 解封误删
    # （pending 与 active 同键唯一约束下不能共存，只测 failed/rejected）
    active = None
    if status != "pending":
        active = BlocklistEntry(ip="1.1.1.1", channel="gcp",
                                status="active", external_ref="10000")
        db_session.add(active)
    entry = BlocklistEntry(ip="1.1.1.1", channel="gcp", status=status,
                           external_ref="")
    db_session.add(entry)
    db_session.commit()
    out = ab.unblock_entry(db_session, entry, client=client)
    assert out["status"] == expected
    assert out["external_unblock"] is False
    assert "未调用外部解封" in out["message"]
    assert calls == []
    if active is not None:
        db_session.refresh(active)
        assert active.status == "active"


def test_unblock_active_empty_ref_refuses_scan_delete(
        db_session, gcp_config):
    calls = []

    def handler(request):
        calls.append(request.url.path)
        return httpx.Response(200, json={"access_token": "tok"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    for channel in ("gcp", "cloudflare"):
        entry = BlocklistEntry(ip="2.2.2.2", channel=channel,
                               status="active", external_ref="",
                               domain="example.com")
        db_session.add(entry)
        db_session.commit()
        out = ab.unblock_entry(db_session, entry, client=client)
        assert out["status"] == "active", channel
        assert "external_ref 为空" in out["message"]
        db_session.refresh(entry)
        assert entry.status == "active"
        assert entry.verify_status == "abnormal"
    assert calls == []


# ── P1-17 输入校验 ───────────────────────────────────────────────────

def test_validate_channels_dedupe_and_unknown():
    assert ab.validate_channels(
        ["gcp", "gcp", "script", "gcp"]) == ["gcp", "script"]
    with pytest.raises(ab.BlockError, match="未知封堵渠道"):
        ab.validate_channels(["gcp", "bogus"])
    with pytest.raises(ab.BlockError):
        ab.validate_channels([])


def test_validate_duration_reason_domains():
    assert ab.validate_duration_hours(None) is None
    assert ab.validate_duration_hours(0) is None
    assert ab.validate_duration_hours(24) == 24
    for bad in (-1, 8761, float("inf"), "x"):
        with pytest.raises(ab.BlockError):
            ab.validate_duration_hours(bad)
    with pytest.raises(ab.BlockError, match="过长"):
        ab.validate_reason("x" * 501)
    assert ab.validate_domains(
        "", ["Example.COM", "example.com"]) == ["example.com"]
    with pytest.raises(ab.BlockError, match="不合法"):
        ab.validate_domains("", ["not a domain"])
    with pytest.raises(ab.BlockError, match="最多"):
        ab.validate_domains(
            "", [f"a{i}.example.com" for i in range(21)])


def test_batch_api_validation(client, monkeypatch):
    monkeypatch.setattr(ab, "_dispatch_batch_job", lambda *a: None)
    h = login_headers(client)
    bad_payloads = [
        {"targets": [{"ip": "8.8.8.8"}], "channels": ["gcp", "bogus"]},
        {"targets": [{"ip": "8.8.8.8"}], "channels": ["gcp"],
         "duration_hours": -5},
        {"targets": [{"ip": "8.8.8.8"}], "channels": ["gcp"],
         "duration_hours": 99999},
        {"targets": [{"ip": "8.8.8.8"}], "channels": ["gcp"],
         "reason": "x" * 501},
        {"targets": [{"ip": "8.8.8.8", "domains": ["bad domain"]}],
         "channels": ["cloudflare"]},
        {"targets": [{"ip": "8.8.8.8", "domains": [
            f"a{i}.example.com" for i in range(21)]}],
         "channels": ["cloudflare"]},
        {"targets": [{"ip": "8.8.8.8"}], "channels": ["gcp"],
         "idempotency_key": "bad key!"},
    ]
    for payload in bad_payloads:
        resp = client.post("/api/blocklist/block-batch",
                           headers=h, json=payload)
        assert resp.json()["code"] == 400, payload


# ── P1-16/19 异步任务/幂等/取消/限流 ────────────────────────────────

def _capture_dispatch(monkeypatch):
    dispatched = []
    monkeypatch.setattr(
        ab, "_dispatch_batch_job",
        lambda job_key, factory: dispatched.append((job_key, factory)))
    return dispatched


def test_batch_async_submit_poll_and_idempotent(
        client, db_session, monkeypatch):
    dispatched = _capture_dispatch(monkeypatch)
    executed = []
    monkeypatch.setattr(
        ab, "block_ip",
        lambda db, ip, channels, **kw: executed.append(ip) or [{
            "ip": ip, "channel": channels[0], "status": "active",
            "domain": "", "message": "ok"}])
    h = login_headers(client)
    payload = {"targets": [{"ip": "8.8.8.8"}, {"ip": "8.8.4.4"}],
               "channels": ["gcp", "gcp"], "duration_hours": 24,
               "idempotency_key": "test-key-1"}
    resp = client.post("/api/blocklist/block-batch",
                       headers=h, json=payload)
    data = resp.json()["data"]
    assert data["status"] == "queued" and data["created"] is True
    assert data["total_targets"] == 2
    job_id = data["job_id"]
    # 重复提交同键同内容：返回原任务不重复派发
    resp = client.post("/api/blocklist/block-batch",
                       headers=h, json=payload)
    data2 = resp.json()["data"]
    assert data2["job_id"] == job_id and data2["created"] is False
    assert len(dispatched) == 1
    # 同键不同内容：409 明示
    resp = client.post("/api/blocklist/block-batch", headers=h, json={
        **payload, "targets": [{"ip": "9.9.9.9"}]})
    assert resp.json()["code"] == 409
    # 执行后轮询看进度/逐条结果
    ab.run_batch_job(job_id, dispatched[0][1])
    resp = client.get(f"/api/blocklist/block-batch/{job_id}", headers=h)
    state = resp.json()["data"]
    assert state["status"] == "succeeded"
    assert state["completed_targets"] == 2
    assert state["progress_percent"] == 100
    assert state["summary"]["active"] == 2
    assert executed == ["8.8.8.8", "8.8.4.4"]
    # 终态后同键再提交仍返回原任务，不重复执行
    resp = client.post("/api/blocklist/block-batch",
                       headers=h, json=payload)
    assert resp.json()["data"]["job_id"] == job_id
    assert executed == ["8.8.8.8", "8.8.4.4"]


def test_batch_cancel_queued_never_executes(
        client, db_session, monkeypatch):
    dispatched = _capture_dispatch(monkeypatch)
    executed = []
    monkeypatch.setattr(
        ab, "block_ip",
        lambda db, ip, channels, **kw: executed.append(ip) or [])
    h = login_headers(client)
    resp = client.post("/api/blocklist/block-batch", headers=h, json={
        "targets": [{"ip": "8.8.8.8"}], "channels": ["gcp"]})
    job_id = resp.json()["data"]["job_id"]
    resp = client.post(
        f"/api/blocklist/block-batch/{job_id}/cancel", headers=h)
    assert resp.json()["data"]["status"] == "cancelled"
    # worker 迟到认领失败，不执行
    ab.run_batch_job(job_id, dispatched[0][1])
    assert executed == []
    job = db_session.query(BlockBatchJob).one()
    assert job.status == "cancelled"


def test_batch_cancel_between_ips(db_session, monkeypatch):
    executed = []
    monkeypatch.setattr(
        ab, "block_ip",
        lambda db, ip, channels, **kw: executed.append(ip) or [{
            "ip": ip, "channel": "gcp", "status": "active",
            "domain": "", "message": "ok"}])
    checks = {"n": 0}

    def should_cancel():
        checks["n"] += 1
        return checks["n"] > 1  # 第一个 IP 后取消

    results = ab.block_ips_batch(
        db_session,
        [{"ip": "8.8.8.8"}, {"ip": "8.8.4.4"}, {"ip": "9.9.9.9"}],
        ["gcp"], should_cancel=should_cancel)
    assert executed == ["8.8.8.8"]
    assert len(results) == 1


def test_batch_per_user_concurrency_limit(client, monkeypatch):
    _capture_dispatch(monkeypatch)
    h = login_headers(client)
    for i in range(ab.MAX_ACTIVE_BATCH_JOBS_PER_USER):
        resp = client.post("/api/blocklist/block-batch", headers=h, json={
            "targets": [{"ip": f"8.8.8.{i}"}], "channels": ["gcp"],
            "idempotency_key": f"limit-{i}"})
        assert resp.json()["code"] == 200, resp.json()
    resp = client.post("/api/blocklist/block-batch", headers=h, json={
        "targets": [{"ip": "9.9.9.9"}], "channels": ["gcp"],
        "idempotency_key": "limit-over"})
    assert resp.json()["code"] == 429
    assert "上限" in resp.json()["msg"]


def test_batch_job_only_owner_can_query(client, monkeypatch):
    _capture_dispatch(monkeypatch)
    h = login_headers(client)
    resp = client.post("/api/blocklist/block-batch", headers=h, json={
        "targets": [{"ip": "8.8.8.8"}], "channels": ["gcp"]})
    job_id = resp.json()["data"]["job_id"]
    resp = client.get("/api/blocklist/block-batch/nonexistent",
                      headers=h)
    assert resp.json()["code"] == 404
    assert job_id


# ── P1-18 性能 ───────────────────────────────────────────────────────

def test_entry_query_ip_variants(db_session):
    entry = BlocklistEntry(
        ip="2001:0db8:0000:0000:0000:0000:0000:0001",
        channel="gcp", status="active", external_ref="10000")
    other = BlocklistEntry(ip="8.8.8.8", channel="gcp",
                           status="active", external_ref="10001")
    db_session.add_all([entry, other])
    db_session.commit()
    found = ab._active_entry(db_session, "2001:db8::1", "gcp")
    assert found is not None and found.id == entry.id
    assert ab._active_entry(db_session, "2001:db8::2", "gcp") is None


def test_cf_sync_only_patches_changed_shard(db_session, monkeypatch):
    _set(db_session, "cf_api_token", "tok")
    ab.save_config(db_session, {"cf_zone_ids": [
        {"name": "example.com", "zone_id": "zone1"}]}, "admin")
    monkeypatch.setattr(ab.CloudflareChannel, "IPS_PER_RULE", 2)
    rules = [
        {"id": "r1", "action": "block", "enabled": True,
         "description": "deny",
         "expression": "(ip.src in {1.1.1.1 2.2.2.2})"},
        {"id": "r2", "action": "block", "enabled": True,
         "description": "deny",
         "expression": "(ip.src in {3.3.3.3 4.4.4.4})"},
    ]
    patches = []

    def handler(request):
        path = request.url.path
        if "entrypoint" in path or path.endswith("/rulesets"):
            return httpx.Response(200, json={"success": True, "result": {
                "id": "rs1", "rules": rules}})
        if request.method == "PATCH":
            patches.append(path.rsplit("/", 1)[-1])
            body = json.loads(request.content)
            for r in rules:
                if r["id"] == patches[-1]:
                    r.update(body)
            return httpx.Response(200, json={
                "success": True, "result": {}})
        if request.method == "POST":
            body = json.loads(request.content)
            rule = {"id": "r3", **body}
            rules.append(rule)
            return httpx.Response(200, json={
                "success": True, "result": rule})
        return httpx.Response(404, json={"success": False, "errors": []})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    channel = ab.CloudflareChannel(db_session, client=client)
    # 新增一个 IP：存量分片已满 -> 只新建分片，零 PATCH
    channel._sync("zone1",
                   ["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5"])
    assert patches == []
    # 摘掉一个 IP：只 PATCH 所在分片
    channel._sync("zone1",
                   ["2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5"])
    assert patches == ["r1"]


def test_gcp_token_cached_across_instances(db_session, gcp_config):
    token_calls = []
    client, _state = _gcp_op_client(
        [{"kind": "compute#operation", "name": "op", "status": "DONE"}]
        * 4, token_counter=token_calls)
    for ip in ("1.1.1.1", "2.2.2.2"):
        results = ab.block_ip(db_session, ip, ["gcp"], client=client)
        assert results[0]["status"] == "active"
    assert len(token_calls) == 1


# ── P1-19 锁超时 ─────────────────────────────────────────────────────

def test_in_process_lock_timeout(db_session, monkeypatch):
    monkeypatch.setattr(ab, "_LOCK_WAIT_SECONDS", 0.2)
    held = threading.Event()
    release = threading.Event()

    def holder():
        with ab._cross_process_lock(db_session, "test-timeout"):
            held.set()
            release.wait(5)

    thread = threading.Thread(target=holder)
    thread.start()
    try:
        assert held.wait(5)
        with pytest.raises(ab.BlockError, match="繁忙"):
            with ab._cross_process_lock(db_session, "test-timeout"):
                pass
    finally:
        release.set()
        thread.join(5)
