"""资产态势批量封堵多 IP：CF 逐 IP 逐域名、GCP 逐 IP、
白名单跳过明示、部分失败逐条不中断整批。mock 外部 API。"""
import json

import httpx

from app.models.blocklist import BlocklistEntry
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


def _multi_client(fail_ips=()):
    """CF 两 Zone（example.com/other.com）+ GCP policy 同一 mock。"""
    state = {"cf_rules": {}, "gcp_rules": [
        {"priority": 1000, "action": "allow", "direction": "INGRESS",
         "match": {"srcIpRanges": ["10.0.0.0/8"]}}]}

    def handler(request):
        path = request.url.path
        body = {}
        if request.content:
            try:
                body = json.loads(request.content)
            except ValueError:
                body = {}
        # GCP
        if "oauth2" in str(request.url) or path.endswith("/token"):
            return httpx.Response(200, json={"access_token": "tok"})
        if path.endswith("/global/firewallPolicies/pol1") \
                and request.method == "GET":
            return httpx.Response(200, json={
                "name": "pol1", "rules": state["gcp_rules"]})
        if path.endswith("/addRule"):
            ranges = body.get("match", {}).get("srcIpRanges", [])
            if any(r.split("/")[0] in fail_ips for r in ranges):
                return httpx.Response(403, json={
                    "error": {"message": "gcp denied for ip"}})
            state["gcp_rules"].append(body)
            return httpx.Response(200, json={"name": "op"})
        # CF：zone1=example.com zone2=other.com，各自 ruleset
        for zone in ("zone1", "zone2"):
            if path.endswith(f"/zones/{zone}") and request.method == "GET":
                name = "example.com" if zone == "zone1" else "other.com"
                return httpx.Response(200, json={
                    "success": True, "result": {"name": name}})
            rs = f"rs-{zone}"
            if f"/zones/{zone}/rulesets/phases/" in path:
                return httpx.Response(200, json={"success": True, "result": {
                    "id": rs, "rules": state["cf_rules"].setdefault(zone, [])}})
            if path.endswith(f"/zones/{zone}/rulesets/{rs}/rules") \
                    and request.method == "POST":
                if any(ip in body.get("expression", "") for ip in fail_ips):
                    return httpx.Response(403, json={"success": False,
                        "errors": [{"code": 10000,
                                    "message": "cf denied for ip"}]})
                rule = {"id": f"{zone}-rule1", **body}
                state["cf_rules"].setdefault(zone, []).append(rule)
                return httpx.Response(200, json={
                    "success": True, "result": rule})
            if f"/zones/{zone}/rulesets/{rs}/rules/" in path \
                    and request.method == "PATCH":
                if any(ip in body.get("expression", "") for ip in fail_ips):
                    return httpx.Response(403, json={"success": False,
                        "errors": [{"code": 10000,
                                    "message": "cf denied for ip"}]})
                for r in state["cf_rules"].get(zone, []):
                    if r["id"] == path.rsplit("/", 1)[-1]:
                        r.update(body)
                return httpx.Response(200, json={
                    "success": True, "result": {}})
        return httpx.Response(404, json={"success": False, "errors": []})

    return httpx.Client(transport=httpx.MockTransport(handler)), state


def _config(db):
    _set(db, "cf_api_token", "cf-secret-token")
    ab.save_config(db, {"cf_zone_ids": [
        {"name": "example.com", "zone_id": "zone1"},
        {"name": "other.com", "zone_id": "zone2"}]}, "admin")
    _set(db, "gcp_project_id", "proj1")
    _set(db, "gcp_firewall_policy_name", "pol1")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()).decode()
    _set(db, "gcp_service_account_json", json.dumps({
        "client_email": "sa@proj.iam.gserviceaccount.com",
        "private_key": pem,
        "token_uri": "https://oauth2.googleapis.com/token"}))


def test_batch_cf_per_ip_per_domain_gcp_per_ip(db_session):
    _config(db_session)
    client, state = _multi_client()
    results = ab.block_ips_batch(db_session, [
        {"ip": "8.8.8.8", "domains": ["example.com", "other.com"]},
        {"ip": "8.8.4.4", "domains": ["example.com"]},
        # 同 IP 重复勾选合并域名只封一次
        {"ip": "8.8.4.4", "domains": ["other.com"]},
    ], ["cloudflare", "gcp"], duration_hours=24, operator="admin",
        client=client)
    cf = [(r["ip"], r["domain"], r["status"]) for r in results
          if r["channel"] == "cloudflare"]
    gcp = [(r["ip"], r["status"]) for r in results
           if r["channel"] == "gcp"]
    assert sorted(cf) == sorted([
        ("8.8.8.8", "example.com", "active"),
        ("8.8.8.8", "other.com", "active"),
        ("8.8.4.4", "example.com", "active"),
        ("8.8.4.4", "other.com", "active")])
    assert sorted(gcp) == [("8.8.4.4", "active"), ("8.8.8.8", "active")]
    # 台账：CF 每域名一条（4）+ GCP 每 IP 一条（2）
    entries = db_session.query(BlocklistEntry).all()
    assert len(entries) == 6
    assert all(e.status == "active" for e in entries)
    # 两 Zone 规则里都有对应 IP
    for zone in ("zone1", "zone2"):
        expr = " ".join(r["expression"] for r in state["cf_rules"][zone])
        assert "8.8.8.8" in expr and "8.8.4.4" in expr


def test_batch_whitelist_skipped_and_partial_failure(db_session):
    _config(db_session)
    _set(db_session, "auto_block_whitelist", "1.2.3.4")
    client, _state = _multi_client(fail_ips=("9.9.9.9",))
    results = ab.block_ips_batch(db_session, [
        {"ip": "1.2.3.4", "domains": ["example.com"]},
        {"ip": "9.9.9.9", "domains": ["example.com", "other.com"]},
        {"ip": "8.8.8.8", "domains": ["example.com"]},
    ], ["cloudflare", "gcp"], duration_hours=24, operator="admin",
        client=client)
    by_ip = {}
    for r in results:
        by_ip.setdefault(r["ip"], []).append(r)
    # 白名单逐渠道 skipped 明示原因，不落台账
    assert by_ip["1.2.3.4"] and all(
        r["status"] == "skipped" for r in by_ip["1.2.3.4"])
    assert any("白名单" in r["message"] for r in by_ip["1.2.3.4"])
    # 失败 IP：CF 两域名 + GCP 逐条 failed
    assert len(by_ip["9.9.9.9"]) == 3
    assert all(r["status"] == "failed" for r in by_ip["9.9.9.9"])
    # 后面的 IP 不受影响照常成功
    assert all(r["status"] == "active" for r in by_ip["8.8.8.8"])
    assert not db_session.query(BlocklistEntry).filter(
        BlocklistEntry.ip == "1.2.3.4").count()


def test_batch_api_summary_limit_and_permission(
        client, db_session, monkeypatch):
    _config(db_session)
    mock_client, _state = _multi_client()
    monkeypatch.setattr(
        ab, "get_channel",
        lambda db, name, client=None, **kw: (
            ab.CloudflareChannel(db, client=mock_client)
            if name == "cloudflare"
            else ab.GcpFirewallChannel(db, client=mock_client)))
    # 异步任务：派发改为同步执行，提交后轮询任务状态看结果
    monkeypatch.setattr(
        ab, "_dispatch_batch_job",
        lambda job_key, factory: ab.run_batch_job(job_key, factory))
    h = login_headers(client)
    resp = client.post("/api/blocklist/block-batch", headers=h, json={
        "targets": [
            {"ip": "8.8.8.8", "domains": ["example.com", "other.com"]},
            {"ip": "192.168.1.9", "domains": ["example.com"]}],
        "channels": ["cloudflare", "gcp"], "duration_hours": 24,
        "reason": "资产态势批量封堵"})
    data = resp.json()
    assert data["code"] == 200, data
    job_id = data["data"]["job_id"]
    resp = client.get(f"/api/blocklist/block-batch/{job_id}", headers=h)
    data = resp.json()
    assert data["data"]["status"] == "succeeded", data
    assert data["data"]["summary"] == {
        "active": 3, "pending": 0, "failed": 0, "skipped": 2}
    assert data["data"]["target_count"] == 2
    assert data["data"]["completed_targets"] == 2
    # 空 targets / 超上限 / 无渠道明确 400
    for payload in (
            {"targets": [], "channels": ["gcp"]},
            {"targets": [{"ip": "8.8.8.8"}], "channels": []},
            {"targets": [{"ip": f"8.8.8.{i}"} for i in range(101)],
             "channels": ["gcp"]}):
        resp = client.post("/api/blocklist/block-batch",
                           headers=h, json=payload)
        assert resp.json()["code"] == 400, payload


def test_batch_api_viewer_forbidden(client, viewer_user):
    h = login_headers(client, "viewer", "ViewPass1")
    resp = client.post("/api/blocklist/block-batch", headers=h, json={
        "targets": [{"ip": "8.8.8.8"}], "channels": ["gcp"]})
    assert resp.status_code == 403
