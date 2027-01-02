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
    assert rows[0] == ["ID", "IP", "攻击域名", "渠道", "状态", "来源",
                       "封堵时间", "到期时间", "记录时间", "更新时间",
                       "操作者", "原因", "失败/提示原因", "回查状态",
                       "回查时间", "回查异常", "封堵落点", "脚本名"]
    assert len(rows) == 2
    assert rows[1][1] == "1.1.1.1" and rows[1][2] == "moonpaym.com"
    assert rows[1][3] == "Cloudflare" and rows[1][4] == "封堵中"
    assert rows[1][11] == "'=cmd"  # 公式注入转义
    assert "2.2.2.2" not in text and "3.3.3.3" not in text

    bad = asyncio.run(export_blocklist(window="30d", db=db_session,
                                       current_user=None))
    assert bad.code == 400
