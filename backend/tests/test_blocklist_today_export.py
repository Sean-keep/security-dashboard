"""封堵列表默认今天 + 导出当前窗口/筛选。"""
import asyncio
import csv
import inspect
import io
from datetime import timedelta

from app.api.blocklist import export_blocklist, list_blocklist
from app.models.blocklist import BlocklistEntry
from app.utils.timezone import local_now


def _seed(db):
    today = local_now().replace(hour=0, minute=0, second=0, microsecond=0)
    db.add_all([
        BlocklistEntry(ip="1.1.1.1", channel="cloudflare",
                       domain="moonpaym.com", status="active",
                       source="manual", operator="ray",
                       reason="=cmd", blocked_at=today + timedelta(hours=1),
                       expires_at=today + timedelta(hours=5),
                       created_at=today + timedelta(hours=1)),
        BlocklistEntry(ip="2.2.2.2", channel="gcp", status="active",
                       blocked_at=today - timedelta(hours=2),
                       created_at=today - timedelta(hours=2)),
        BlocklistEntry(ip="3.3.3.3", channel="cloudflare",
                       domain="other.com", status="failed",
                       error="boom", blocked_at=today + timedelta(hours=2),
                       created_at=today + timedelta(hours=2)),
    ])
    db.commit()


def test_blocklist_default_window_today(db_session):
    assert inspect.signature(list_blocklist).parameters["window"].default == "today"
    assert inspect.signature(export_blocklist).parameters["window"].default == "today"
    _seed(db_session)
    resp = asyncio.run(list_blocklist(db=db_session, current_user=None))
    assert resp.data["window"] == "today"
    assert {r["ip"] for r in resp.data["list"]} == {"1.1.1.1", "3.3.3.3"}


def test_export_current_window_and_filters(db_session):
    _seed(db_session)
    resp = asyncio.run(export_blocklist(
        window="today", channel="cloudflare", domain="moonpaym",
        db=db_session, current_user=None))
    text = resp.body.decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(text)))
    # 导出只要八个字段
    assert rows[0] == ["IP", "攻击域名", "渠道", "状态", "来源",
                       "封堵时间", "到期时间", "记录时间"]
    assert len(rows) == 2
    assert rows[1][0] == "1.1.1.1" and rows[1][1] == "moonpaym.com"
    assert rows[1][2] == "Cloudflare" and rows[1][3] == "封堵中"
    assert rows[1][4] == "手动"
    assert all(len(r) == 8 for r in rows)
    assert "2.2.2.2" not in text and "3.3.3.3" not in text

    bad = asyncio.run(export_blocklist(window="30d", db=db_session,
                                       current_user=None))
    assert bad.code == 400


def test_batch_job_state_ips_visible_before_results(db_session):
    """批量封堵记录外层 IP：排队中 results 为空也要能看到全部
    目标 IP（从 payload 取，同 IP 合并去重保序）。"""
    import json as _json

    from app.models.blocklist import BlockBatchJob
    from app.services.auto_block import batch_job_state

    job = BlockBatchJob(
        job_key="jobips1", operator="ray", status="queued",
        total_targets=2, completed_targets=0,
        payload=_json.dumps({"targets": [
            {"ip": "1.2.3.4", "domains": ["a.com"]},
            {"ip": "5.6.7.8", "domains": ["b.com"]},
            {"ip": "1.2.3.4", "domains": ["c.com"]},
        ]}),
        results="[]")
    db_session.add(job)
    db_session.commit()
    state = batch_job_state(job, include_results=False)
    assert state["ips"] == ["1.2.3.4", "5.6.7.8"]
    assert state["results"] == []

    # payload 损坏/缺失时退到 results 里的 IP
    job.payload = ""
    job.results = _json.dumps([
        {"ip": "9.9.9.9", "status": "active"},
        {"ip": "9.9.9.9", "status": "failed"},
        {"ip": "8.8.8.8", "status": "active"},
    ])
    assert batch_job_state(job)["ips"] == ["9.9.9.9", "8.8.8.8"]
