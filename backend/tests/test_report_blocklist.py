"""巡检报告封堵 IP 清单：窗口口径、域名补全、攻击时间、汇总、Word 同步。"""
import io
import zipfile
from datetime import timedelta

from app.utils.timezone import local_now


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
    # 窗口外（昨天）不进今天报告
    db.add(BlocklistEntry(ip="192.0.2.99", channel="gcp",
                          domain="old.example.com", status="active",
                          blocked_at=now - timedelta(days=1),
                          created_at=now - timedelta(days=1)))
    db.commit()
    return now


def test_report_blocklist_items_and_summary(db_session):
    from app.api.reports import generate_inspection_report

    now = _seed(db_session)
    data = generate_inspection_report(
        db_session, created_by="tester",
        date=now.strftime("%Y-%m-%d"),
        include_addresses=False, include_monitoring=False)

    items = data["blocklist"]
    assert [i["ip_address"] for i in items] == [
        "203.0.113.7", "203.0.113.7", "198.51.100.9", "192.0.2.5"]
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
    assert summary["total"] == 4
    assert summary["distinct_ips"] == 3
    assert summary["distinct_domains"] == 3
    assert summary["active"] == 2
    assert summary["pending"] == 1
    assert summary["failed"] == 1
    assert summary["by_channel"] == {"cloudflare": 3, "gcp": 1}


def test_report_blocklist_snapshot_and_word(db_session):
    from app.api.reports import generate_inspection_report
    from app.models.inspection_report import InspectionReport
    from app.services import scheduled_report as sr
    import json

    now = _seed(db_session)
    data = generate_inspection_report(
        db_session, created_by="tester",
        date=now.strftime("%Y-%m-%d"),
        include_addresses=False, include_monitoring=False)

    rec = db_session.query(InspectionReport).one()
    content = json.loads(rec.content)
    assert len(content["blocklist"]) == 4
    assert content["blocklist_summary"]["total"] == 4

    text = sr.render_report_text(data)
    assert "【封堵IP清单】" in text
    assert "汇总: 共 4 条" in text
    assert "攻击地址: 203.0.113.7" in text
    assert "攻击域名: a.example.com" in text
    assert "攻击时间:" in text and "封堵时间:" in text

    blob = sr.render_report_docx(data)
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        document = zf.read("word/document.xml").decode("utf-8")
    assert "封堵IP清单" in document
    assert "203.0.113.7" in document


def test_report_blocklist_empty_window(db_session):
    from app.api.reports import generate_inspection_report

    data = generate_inspection_report(
        db_session, created_by="tester",
        include_addresses=False, include_monitoring=False)
    assert data["blocklist"] == []
    assert data["blocklist_summary"]["total"] == 0


def test_report_blocklist_option_toggle_and_old_template(db_session):
    from app.api.reports import generate_inspection_report
    from app.services.scheduled_report import _template_options

    now = _seed(db_session)
    # 旧模板无 include_blocklist 键：自动补为包含
    assert _template_options(db_session)["include_blocklist"] is True
    # 取消勾选：清单与汇总均为 None（前端据此不展示板块）
    data = generate_inspection_report(
        db_session, created_by="tester", date=now.strftime("%Y-%m-%d"),
        include_addresses=False, include_monitoring=False,
        include_blocklist=False)
    assert data["blocklist"] is None
    assert data["blocklist_summary"] is None
