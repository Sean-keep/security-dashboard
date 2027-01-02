"""巡检报告封堵 IP 清单：生成前 24 小时滚动窗口、五字段、汇总、Word 同步。

清单窗口锚定生成时刻（now_cst），不随报告日期/自然日/range_days
漂移；手动（date=当天）与定时（date=昨天）同一口径。清单行只含
攻击地址/攻击域名/攻击时间/封堵时间/渠道，状态等只进汇总。
"""
import io
import json
import zipfile
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from app.utils.timezone import local_now

FIELDS = {"ip_address", "domain", "attack_time", "blocked_at", "channel"}


def _freeze(monkeypatch, now):
    """把报告生成时刻固定为 now（窗口锚点 + generated_at）。"""
    from app.api import reports
    monkeypatch.setattr(reports, "now_cst", lambda: now)


def _seed(db):
    from app.models.address import Address
    from app.models.address_domain import AddressDomain
    from app.models.blocklist import BlocklistEntry

    now = local_now().replace(hour=12, minute=0, second=0, microsecond=0)
    # CF 逐域名一条：攻击时间取 IP↔域名关联
    db.add(AddressDomain(ip_address="203.0.113.7", domain="a.example.com",
                         attack_count=10,
                         last_attack_at=now - timedelta(hours=2)))
    db.add(AddressDomain(ip_address="203.0.113.7", domain="b.example.com",
                         attack_count=5,
                         last_attack_at=now - timedelta(hours=1)))
    db.add(BlocklistEntry(ip="203.0.113.7", channel="cloudflare",
                          domain="a.example.com", status="active",
                          blocked_at=now - timedelta(minutes=30),
                          created_at=now - timedelta(minutes=30)))
    db.add(BlocklistEntry(ip="203.0.113.7", channel="cloudflare",
                          domain="b.example.com", status="failed",
                          blocked_at=now - timedelta(minutes=20),
                          created_at=now - timedelta(minutes=20)))
    # GCP 台账域名为空：用关联域名补全，攻击时间取地址台账
    db.add(Address(ip_address="198.51.100.9", domain="c.example.com",
                   start_time=now - timedelta(hours=3),
                   end_time=now - timedelta(hours=3),
                   created_at=now, updated_at=now))
    db.add(BlocklistEntry(ip="198.51.100.9", channel="gcp", domain="",
                          status="active",
                          blocked_at=now - timedelta(minutes=10),
                          created_at=now - timedelta(minutes=10)))
    # pending 无 blocked_at：按落账时间进窗口
    db.add(BlocklistEntry(ip="192.0.2.5", channel="cloudflare",
                          domain="a.example.com", status="pending",
                          blocked_at=None, created_at=now))
    # 窗口外（生成前 24 小时再往前 1 分钟）不进报告
    db.add(BlocklistEntry(ip="192.0.2.99", channel="gcp",
                          domain="old.example.com", status="active",
                          blocked_at=now - timedelta(hours=24, minutes=1),
                          created_at=now - timedelta(hours=24, minutes=1)))
    db.commit()
    return now


def test_report_blocklist_items_and_summary(db_session, monkeypatch):
    from app.api.reports import generate_inspection_report

    now = _seed(db_session)
    _freeze(monkeypatch, now)
    data = generate_inspection_report(
        db_session, created_by="tester",
        date=now.strftime("%Y-%m-%d"),
        include_addresses=False, include_monitoring=False)

    items = data["blocklist"]
    assert [i["ip_address"] for i in items] == [
        "203.0.113.7", "203.0.113.7", "198.51.100.9", "192.0.2.5"]
    # 清单只保留五字段，状态/来源/到期不进清单行
    assert all(set(i) == FIELDS for i in items)
    assert items[0]["domain"] == "a.example.com"
    assert items[0]["attack_time"] == (
        now - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
    assert items[0]["blocked_at"] == (
        now - timedelta(minutes=30)).strftime("%Y-%m-%d %H:%M:%S")
    # GCP 域名补全 + 地址台账攻击时间
    assert items[2]["domain"] == "c.example.com"
    assert items[2]["attack_time"] == (
        now - timedelta(hours=3)).strftime("%Y-%m-%d %H:%M:%S")

    summary = data["blocklist_summary"]
    # 时间范围标注随汇总走，窗口终点即生成时刻
    assert summary["window_start"] == (
        now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    assert summary["window_end"] == now.strftime("%Y-%m-%d %H:%M:%S")
    assert summary["window_end"] == data["generated_at"]
    assert summary["window_hours"] == 24
    # 汇总保留（含状态/渠道分布），与清单同一窗口
    assert summary["total"] == 4
    assert summary["distinct_ips"] == 3
    assert summary["distinct_domains"] == 3
    assert summary["active"] == 2
    assert summary["pending"] == 1
    assert summary["failed"] == 1
    assert summary["by_channel"] == {"cloudflare": 3, "gcp": 1}


def _seed_rolling(db, gen):
    """生成时刻 gen 前后各埋一条，验滚动窗口边界（含两端）。"""
    from app.models.blocklist import BlocklistEntry

    rows = [
        # 窗口前 1 秒：排除（汇总也不计）
        ("192.0.2.1", "gcp", "before.example.com", "active",
         gen - timedelta(hours=24, seconds=1)),
        # 恰在窗口起点：包含
        ("192.0.2.2", "gcp", "start.example.com", "active",
         gen - timedelta(hours=24)),
        # 昨天下午：手动自然日口径会漏，滚动窗口包含
        ("192.0.2.3", "cloudflare", "yesterday.example.com", "failed",
         gen - timedelta(hours=18)),
        # 今天清晨：定时自然日（昨天）口径会漏，滚动窗口包含
        ("192.0.2.4", "cloudflare", "today.example.com", "active",
         gen - timedelta(minutes=30)),
        # 生成时刻之后：排除，不提前进报告
        ("192.0.2.5", "gcp", "future.example.com", "active",
         gen + timedelta(seconds=1)),
    ]
    for ip, channel, domain, status, at in rows:
        db.add(BlocklistEntry(ip=ip, channel=channel, domain=domain,
                              status=status, blocked_at=at, created_at=at))
    # pending 无 blocked_at、落账恰在生成时刻：包含
    db.add(BlocklistEntry(ip="192.0.2.6", channel="script",
                          domain="pending.example.com", status="pending",
                          blocked_at=None, created_at=gen))
    db.commit()


def test_report_blocklist_rolling_24h_manual_and_range(
        db_session, monkeypatch):
    """早上 9 点生成：含昨天 9 点后至生成时刻，date/range 不影响。"""
    from app.api.reports import generate_inspection_report

    gen = datetime(2027, 1, 2, 9, 0, 0)
    _seed_rolling(db_session, gen)
    _freeze(monkeypatch, gen)

    manual = generate_inspection_report(
        db_session, created_by="tester", date="2027-01-02",
        include_addresses=False, include_monitoring=False)
    assert [i["ip_address"] for i in manual["blocklist"]] == [
        "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.6"]
    assert all(set(i) == FIELDS for i in manual["blocklist"])
    summary = manual["blocklist_summary"]
    assert summary["window_start"] == "2027-01-01 09:00:00"
    assert summary["window_end"] == "2027-01-02 09:00:00"
    assert summary["total"] == 4
    assert summary["distinct_ips"] == 4
    assert summary["distinct_domains"] == 4
    assert summary["active"] == 2
    assert summary["failed"] == 1
    assert summary["pending"] == 1
    assert summary["by_channel"] == {
        "gcp": 1, "cloudflare": 2, "script": 1}

    # 定时口径（date=昨天、range_days=7）清单与汇总完全一致
    scheduled_shape = generate_inspection_report(
        db_session, created_by="scheduled", date="2027-01-01",
        range_days=7, include_addresses=False, include_monitoring=False)
    assert scheduled_shape["blocklist"] == manual["blocklist"]
    assert scheduled_shape["blocklist_summary"] == summary


def test_report_blocklist_scheduled_entry_same_window(
        db_session, monkeypatch):
    """走定时入口：报告日期仍是昨天，封堵清单是生成前 24 小时。"""
    from app.models.inspection_report import InspectionReport
    from app.services import scheduled_report as sr

    gen = datetime(2027, 1, 2, 9, 0, 0)
    _seed_rolling(db_session, gen)
    _freeze(monkeypatch, gen)
    sr.save_config(db_session, {
        "enabled": True, "frequency": "daily", "run_time": "09:00",
        "range_days": 1, "channels": []})
    with patch("app.api.reports._compute_server_metrics",
               return_value=([], "", "未连接")):
        result = sr.run_scheduled_report(db_session, now=gen)
    assert result["status"] == "archived"

    rec = db_session.query(InspectionReport).one()
    assert rec.report_date == "2027-01-01"  # 报告日期口径不变
    content = json.loads(rec.content)
    assert [i["ip_address"] for i in content["blocklist"]] == [
        "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.6"]
    assert all(set(i) == FIELDS for i in content["blocklist"])
    assert content["blocklist_summary"]["window_start"] == \
        "2027-01-01 09:00:00"
    assert content["blocklist_summary"]["window_end"] == \
        "2027-01-02 09:00:00"
    assert content["blocklist_summary"]["total"] == 4

    # Word（文本来源）同窗口标注、五字段、汇总保留
    data = {"report_date": rec.report_date,
            "generated_at": rec.generated_at,
            "blocklist": content["blocklist"],
            "blocklist_summary": content["blocklist_summary"]}
    text = sr.render_report_text(data)
    assert "时间范围: 2027-01-01 09:00:00 ~ 2027-01-02 09:00:00" \
        "（生成报告前24小时）" in text
    assert "汇总: 共 4 条" in text
    assert "192.0.2.3 | yesterday.example.com" in text and "| Cloudflare" in text
    assert "状态:" not in text
    with zipfile.ZipFile(io.BytesIO(sr.render_report_docx(data))) as zf:
        document = zf.read("word/document.xml").decode("utf-8")
    assert "时间范围: 2027-01-01 09:00:00 ~ 2027-01-02 09:00:00" in document
    assert "状态:" not in document


def test_report_blocklist_snapshot_and_word(db_session, monkeypatch):
    from app.api.reports import generate_inspection_report
    from app.models.inspection_report import InspectionReport
    from app.services import scheduled_report as sr

    now = _seed(db_session)
    _freeze(monkeypatch, now)
    data = generate_inspection_report(
        db_session, created_by="tester",
        date=now.strftime("%Y-%m-%d"),
        include_addresses=False, include_monitoring=False)

    rec = db_session.query(InspectionReport).one()
    content = json.loads(rec.content)
    assert len(content["blocklist"]) == 4
    assert all(set(i) == FIELDS for i in content["blocklist"])
    assert content["blocklist_summary"]["total"] == 4
    assert content["blocklist_summary"]["window_end"] == \
        data["generated_at"]

    text = sr.render_report_text(data)
    assert "【封堵IP清单】" in text
    assert "时间范围: %s ~ %s（生成报告前24小时）" % (
        (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S"),
        now.strftime("%Y-%m-%d %H:%M:%S")) in text
    assert "汇总: 共 4 条" in text
    assert "攻击地址 | 攻击域名 | 攻击时间 | 封堵时间 | 渠道" in text
    assert "203.0.113.7 | a.example.com" in text
    assert "状态:" not in text

    blob = sr.render_report_docx(data)
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        document = zf.read("word/document.xml").decode("utf-8")
    assert "封堵IP清单" in document
    assert "时间范围:" in document
    assert "203.0.113.7" in document
    assert "状态:" not in document


def test_report_blocklist_empty_window(db_session, monkeypatch):
    from app.api.reports import generate_inspection_report
    from app.services import scheduled_report as sr

    gen = datetime(2027, 1, 2, 9, 0, 0)
    _freeze(monkeypatch, gen)
    data = generate_inspection_report(
        db_session, created_by="tester",
        include_addresses=False, include_monitoring=False)
    assert data["blocklist"] == []
    assert data["blocklist_summary"]["total"] == 0
    assert data["blocklist_summary"]["window_start"] == \
        "2027-01-01 09:00:00"
    assert data["blocklist_summary"]["window_end"] == "2027-01-02 09:00:00"
    # 空清单 Word 仍出板块+时间范围+汇总，不像没生成
    text = sr.render_report_text(data)
    assert "【封堵IP清单】" in text
    assert "时间范围: 2027-01-01 09:00:00 ~ 2027-01-02 09:00:00" in text
    assert "汇总: 共 0 条" in text
    # 未勾选（None）则不出板块
    assert "封堵IP清单" not in sr.render_report_text(
        {"blocklist": None, "blocklist_summary": None})


def test_report_blocklist_option_toggle_and_old_template(
        db_session, monkeypatch):
    from app.api.reports import generate_inspection_report
    from app.services.scheduled_report import _template_options

    now = _seed(db_session)
    _freeze(monkeypatch, now)
    # 旧模板无 include_blocklist 键：自动补为包含
    assert _template_options(db_session)["include_blocklist"] is True
    # 取消勾选：清单与汇总均为 None（前端据此不展示板块）
    data = generate_inspection_report(
        db_session, created_by="tester", date=now.strftime("%Y-%m-%d"),
        include_addresses=False, include_monitoring=False,
        include_blocklist=False)
    assert data["blocklist"] is None
    assert data["blocklist_summary"] is None


def test_report_blocklist_frontend_columns_and_window_label():
    """手动预览/导出：五列 + 时间范围标注，无状态列。"""
    root = Path(__file__).resolve().parents[2]
    base = root / "frontend/src/views/InspectionReport"
    for rel in ("components/PreviewDialog.vue",
                "components/ReportPreview.vue"):
        vue = (base / rel).read_text(encoding="utf-8")
        for prop in ("ip_address", "domain", "attack_time",
                     "blocked_at", "channel"):
            assert f'prop="{prop}"' in vue
        assert 'prop="status"' not in vue
    js = (base / "composables/useInspectionReport.js").read_text(
        encoding="utf-8")
    assert "window_start" in js and "生成报告前24小时" in js
    assert "b.status" not in js


def test_report_blocklist_merges_channels_into_table():
    """同 IP+域名+攻击时间多渠道合并一行，Word 出真表格。

    用户样例：同一 IP 同域名同攻击时间，cloudflare 与 gcp 两条
    台账逐行平铺太难看。合并后一行、渠道 Cloudflare、GCP、
    封堵时间取最早；不同域名仍逐行；汇总条数不变。
    """
    from app.services import scheduled_report as sr

    data = {
        "report_date": "2027-01-02",
        "generated_at": "2027-01-03 09:00:00",
        "blocklist": [
            {"ip_address": "34.128.83.112", "domain": "moonpaypk.com",
             "attack_time": "2027-01-02 12:34:05",
             "blocked_at": "2027-01-02 12:34:05", "channel": "cloudflare"},
            {"ip_address": "34.128.83.112", "domain": "moonpaypk.com",
             "attack_time": "2027-01-02 12:34:05",
             "blocked_at": "2027-01-02 12:34:07", "channel": "gcp"},
            {"ip_address": "34.128.83.112", "domain": "other.example.com",
             "attack_time": "2027-01-02 12:34:05",
             "blocked_at": "2027-01-02 12:34:06", "channel": "cloudflare"},
        ],
        "blocklist_summary": {
            "window_start": "2027-01-02 09:00:00",
            "window_end": "2027-01-03 09:00:00", "total": 3,
            "distinct_ips": 1, "distinct_domains": 2, "active": 3,
            "pending": 0, "failed": 0, "expired": 0, "removed": 0},
    }
    rows = sr.merge_blocklist_rows(data["blocklist"])
    assert len(rows) == 2
    assert rows[0]["channel"] == "Cloudflare、GCP"
    assert rows[0]["blocked_at"] == "2027-01-02 12:34:05"
    assert rows[1]["domain"] == "other.example.com"

    text = sr.render_report_text(data)
    assert text.count("moonpaypk.com") == 1
    assert ("34.128.83.112 | moonpaypk.com | 2027-01-02 12:34:05 | "
            "2027-01-02 12:34:05 | Cloudflare、GCP") in text
    assert "汇总: 共 3 条" in text and "合并显示，共 2 行" in text

    with zipfile.ZipFile(io.BytesIO(sr.render_report_docx(data))) as zf:
        document = zf.read("word/document.xml").decode("utf-8")
    assert document.count("<w:tbl>") == 1
    assert document.count("moonpaypk.com") == 1
    assert "Cloudflare、GCP" in document
    assert "<w:tblHeader/>" in document
