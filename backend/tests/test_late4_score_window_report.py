"""深夜评审批次4 P1 24-31：双分公式/仪表盘待处理/Top5/
态势窗口与样本/报告汇总与攻击时间/封堵到期已解封窗口。

窗口一律自然日北京时间（今天/昨天/近7天）。
"""
import asyncio
import json
from datetime import datetime, timedelta

from app.api.blocklist import list_blocklist
from app.api.dashboard import _alert_stats, _asset_stats, _blocklist_stats
from app.api.reports import _report_blocklist
from app.models.address import Address
from app.models.address_domain import AddressDomain
from app.models.alert import Alert
from app.models.asset import DomainAsset
from app.models.blocklist import BlocklistEntry
from app.services import asset_posture as ap
from app.services import whitelist_assets as wa
from app.services.scheduled_report import render_report_text
from app.utils.timezone import local_now

NOW = datetime(2027, 1, 1, 15, 0, 0)


def _factors(t):
    return {f["name"]: f for f in t["factors"]}


# ── 24 双分公式与展示一致 / S5 威胁不掩盖 ─────────────────────

def test_24_s3_composite_equals_threat_multiplier_zero(db_session):
    asset = DomainAsset(domain="s3site.com", asset_level="S3")
    db_session.add(asset)
    db_session.add(Address(
        ip_address="1.2.3.4", domain="s3site.com", attack_count=500,
        severity="critical", end_time=NOW - timedelta(minutes=5)))
    db_session.commit()
    t = wa.threat_score(db_session, asset, now=NOW)
    # 归一后乘乘数：S3 综合=威胁，因子 delta=0，展示自洽
    assert t["composite_score"] == t["threat_score"] == t["score"]
    assert t["base_score"] < t["threat_score"]  # 基础满分95归一100
    mult = _factors(t)["目标资产重要性（乘数）"]
    assert mult["score"] == 0
    assert t["sort_score"] == t["threat_score"]
    assert t["effective_level"] == t["threat_level"]


def test_24_s5_sort_and_effective_level_not_masked(db_session):
    s5 = DomainAsset(domain="s5site.com", asset_level="S5")
    s3 = DomainAsset(domain="s3site.com", asset_level="S3")
    db_session.add_all([s5, s3])
    db_session.add_all([
        Address(ip_address="1.2.3.4", domain="s5site.com",
                attack_count=1000, severity="critical",
                end_time=NOW - timedelta(minutes=5)),
        Address(ip_address="5.6.7.8", domain="s3site.com",
                attack_count=500, severity="critical",
                end_time=NOW - timedelta(minutes=5)),
    ])
    db_session.commit()
    threats = wa.threat_scores(db_session, [s5, s3], now=NOW)
    t5, t3 = threats[s5.id], threats[s3.id]
    # S5 威胁更高但综合被 0.90 压到 S3 之下
    assert t5["threat_score"] > t3["threat_score"]
    assert t5["composite_score"] < t3["composite_score"]
    assert t5["sort_score"] == t5["threat_score"]
    assert t5["effective_level"] == t5["threat_level"]
    mult = _factors(t5)["目标资产重要性（乘数）"]
    assert mult["score"] == round(
        t5["composite_score"] - t5["threat_score"], 2) < 0
    # 态势列表按 sort_score 排，S5 不被压到后面
    rows = ap.asset_postures(db_session, now=NOW)["list"]
    assert [r["domain"] for r in rows] == [
        "s5site.com", "s3site.com"]


# ── 25 仪表盘待处理不被窗口藏 ─────────────────────────────────

def test_25_dashboard_pending_is_current_stock(db_session):
    today = NOW.replace(hour=0, minute=0, second=0, microsecond=0)
    db_session.add_all([
        Alert(title="old-crit", severity="critical", status="pending",
              created_at=today - timedelta(days=3)),
        Alert(title="old-high", severity="high", status="pending",
              created_at=today - timedelta(days=1, hours=1)),
        Alert(title="done", severity="critical", status="resolved",
              created_at=today - timedelta(days=3)),
        BlocklistEntry(ip="1.1.1.1", channel="gcp", status="pending",
                       created_at=today - timedelta(days=2)),
        BlocklistEntry(ip="2.2.2.2", channel="gcp", status="failed",
                       blocked_at=today - timedelta(days=2),
                       created_at=today - timedelta(days=2)),
        BlocklistEntry(ip="3.3.3.3", channel="gcp", status="active",
                       blocked_at=today - timedelta(days=2),
                       created_at=today - timedelta(days=2),
                       verify_status="abnormal"),
    ])
    db_session.commit()
    alert = _alert_stats(db_session, NOW, "today")
    assert alert["window_count"] == 0  # 窗口流量仍是今天
    assert alert["pending"] == 2
    assert alert["critical"] == 1 and alert["high"] == 1
    block = _blocklist_stats(db_session, NOW, "today")
    assert block["window_blocked"] == 0
    assert block["pending"] == 1 and block["failed"] == 1
    assert block["active"] == 1 and block["verify_abnormal"] == 1
    # 换昨天窗口，存量不变
    assert _alert_stats(db_session, NOW, "yesterday")["pending"] == 2
    assert _blocklist_stats(
        db_session, NOW, "yesterday")["verify_abnormal"] == 1


# ── 26 Top5 零攻击过滤 ────────────────────────────────────────

def test_26_top_threat_excludes_zero_attack(db_session):
    db_session.add_all([
        DomainAsset(domain="hitsite.com"),
        DomainAsset(domain="quietsite.com"),
    ])
    db_session.add(Address(
        ip_address="1.2.3.4", domain="hitsite.com", attack_count=10,
        severity="high", end_time=NOW - timedelta(hours=1)))
    db_session.commit()
    stats = _asset_stats(db_session, now=NOW, window="today")
    assert [r["domain"] for r in stats["top_threat"]] == ["hitsite.com"]
    assert all(r["window_attack_count"] > 0 for r in stats["top_threat"])
    # 昨天窗口无攻击：Top5 为空，不拿零攻击资产凑数
    stats_y = _asset_stats(db_session, now=NOW, window="yesterday")
    assert stats_y["top_threat"] == []


# ── 27 态势最近攻击窗口口径 ───────────────────────────────────

def test_27_posture_last_attack_follows_window(db_session):
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.add_all([
        Address(ip_address="1.1.1.1", domain="example.com",
                attack_count=10, severity="high",
                end_time=NOW - timedelta(hours=1)),          # 今天14:00
        Address(ip_address="2.2.2.2", domain="example.com",
                attack_count=10, severity="high",
                end_time=NOW - timedelta(days=1, hours=2)),  # 昨天13:00
    ])
    db_session.commit()
    rows = {w: ap.asset_postures(db_session, now=NOW, window=w)["list"][0]
            for w in ("today", "yesterday", "7d")}
    assert rows["today"]["last_attack_at"] == "2027-01-01 14:00:00"
    assert rows["yesterday"]["last_attack_at"] == "2026-12-31 13:00:00"
    assert rows["7d"]["last_attack_at"] == "2027-01-01 14:00:00"
    detail = ap.asset_posture_detail(
        db_session, asset, now=NOW, window="yesterday")
    assert detail["last_attack_at"] == "2026-12-31 13:00:00"


def test_27_posture_last_attack_empty_when_window_quiet(db_session):
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.add(Address(
        ip_address="1.1.1.1", domain="example.com", attack_count=10,
        severity="high", end_time=NOW - timedelta(hours=1)))
    db_session.commit()
    row = ap.asset_postures(
        db_session, now=NOW, window="yesterday")["list"][0]
    assert row["attack_count"] == 0
    assert row["last_attack_at"] == ""  # 不拿今天时间冒充昨天


# ── 28 态势样本误报 + 文档时间 ────────────────────────────────

def _doc(path, stamp):
    doc = {"server_name": "www.example.com", "src_ip": "1.2.3.4",
           "request_uri": path, "request_status": 200}
    if stamp is not None:
        doc["@timestamp"] = stamp
    return doc


def test_28_sample_excludes_false_positive_and_out_of_window_docs(
        db_session):
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.add_all([
        # 正常：今天文档
        Alert(title="ok", src_ip="1.2.3.4", status="pending",
              created_at=NOW - timedelta(hours=1),
              raw_logs=json.dumps([
                  _doc("/ok", "2027-01-01T10:00:00+08:00"),
                  # 告警今天创建但文档是昨天：不进今天样本
                  _doc("/yesterday-doc", "2026-12-31T10:00:00+08:00"),
                  # 文档时间未知：不默认计入
                  _doc("/no-time", None),
              ])),
        # 误报告警：整条样本不计
        Alert(title="fp", src_ip="1.2.3.4", status="false_positive",
              created_at=NOW - timedelta(hours=1),
              raw_logs=json.dumps([
                  _doc("/false-positive", "2027-01-01T11:00:00+08:00")])),
    ])
    db_session.commit()
    out = ap._path_status_sample(
        db_session, asset, NOW, asset_ips={"1.2.3.4"}, window="today")
    assert out["path_top"] == [{"path": "/ok", "count": 1}]
    assert out["sample_docs"] == 1
    types = {t["type"]: t["count"] for t in out["attack_types"]}
    assert types["200成功"] == 1
    blob = json.dumps(out)
    assert "yesterday-doc" not in blob
    assert "false-positive" not in blob and "no-time" not in blob


# ── 29 报告域名汇总全量 + 证据截断展示 ────────────────────────

def test_29_distinct_domains_full_despite_list_truncation(
        db_session, monkeypatch):
    from app.api import reports
    monkeypatch.setattr(reports, "_REPORT_BLOCKLIST_LIMIT", 1)
    day_start = NOW.replace(hour=0, minute=0, second=0, microsecond=0)
    day_end = day_start + timedelta(days=1) - timedelta(seconds=1)
    # 两条 GCP 台账域名为空，靠关联补全不同域名；清单只展示 1 条
    for ip, domain in (("1.1.1.1", "a.example.com"),
                       ("2.2.2.2", "b.example.com")):
        db_session.add(AddressDomain(
            ip_address=ip, domain=domain, attack_count=5,
            last_attack_at=NOW - timedelta(hours=2),
            created_at=NOW - timedelta(hours=3)))
        db_session.add(BlocklistEntry(
            ip=ip, channel="gcp", domain="", status="active",
            blocked_at=NOW - timedelta(hours=1),
            created_at=NOW - timedelta(hours=1)))
    db_session.commit()
    items, summary = _report_blocklist(db_session, day_start, day_end)
    assert len(items) == 1 and summary["truncated"] is True
    assert summary["total"] == 2
    # 域名汇总全量：未展示条目的补全域名也计入
    assert summary["distinct_domains"] == 2


def test_29_evidence_truncated_shown_in_report_text():
    text = render_report_text({
        "report_date": "2027-01-01", "generated_at": "2027-01-01 15:00:00",
        "blocklist": [{"ip_address": "1.1.1.1", "domain": "a.example.com",
                       "attack_time": "", "blocked_at": "2027-01-01 14:00:00",
                       "channel": "gcp", "status": "active"}],
        "blocklist_summary": {
            "total": 1, "shown": 1, "truncated": False,
            "evidence_truncated": True, "distinct_ips": 1,
            "distinct_domains": 1, "active": 1, "pending": 0,
            "failed": 0, "expired": 0, "removed": 0},
    })
    assert "证据查询已截断" in text


# ── 30 报告攻击时间精确证据封堵后回退 ─────────────────────────

def test_30_attack_time_falls_back_when_exact_evidence_after_block(
        db_session):
    day_start = NOW.replace(hour=0, minute=0, second=0, microsecond=0)
    day_end = day_start + timedelta(days=1) - timedelta(seconds=1)
    blocked = NOW - timedelta(hours=1)  # 14:00
    # 精确域名关联证据在封堵之后（15:00 前的 14:30 新攻击）
    db_session.add(AddressDomain(
        ip_address="1.1.1.1", domain="a.example.com", attack_count=5,
        last_attack_at=blocked + timedelta(minutes=30),
        created_at=blocked + timedelta(minutes=30)))
    # IP 级证据在封堵之前（台账 12:00）
    db_session.add(Address(
        ip_address="1.1.1.1", domain="other.example.com",
        start_time=NOW - timedelta(hours=3),
        end_time=NOW - timedelta(hours=3),
        created_at=NOW - timedelta(hours=3),
        updated_at=NOW - timedelta(hours=3)))
    db_session.add(BlocklistEntry(
        ip="1.1.1.1", channel="cloudflare", domain="a.example.com",
        status="active", blocked_at=blocked, created_at=blocked))
    db_session.commit()
    items, _summary = _report_blocklist(db_session, day_start, day_end)
    # 不留空：回退封堵前 IP 级证据 12:00
    assert items[0]["attack_time"] == "2027-01-01 12:00:00"


# ── 31 封堵列表到期/已解封窗口语义 ────────────────────────────

def _list(db, window, status=""):
    resp = asyncio.run(list_blocklist(
        window=window, status=status, db=db, current_user=None))
    assert resp.code == 200
    return resp.data


def test_31_released_by_release_time_not_block_time(db_session):
    now = local_now()
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    db_session.add_all([
        # 10 天前封、今天解封：进今天已解封
        BlocklistEntry(ip="1.1.1.1", channel="gcp", status="removed",
                       blocked_at=today - timedelta(days=10),
                       created_at=today - timedelta(days=10),
                       updated_at=today + timedelta(hours=1)),
        # 今天封、昨天解封（存量时间倒挂）：不进今天已解封，
        # 进昨天已解封
        BlocklistEntry(ip="2.2.2.2", channel="gcp", status="expired",
                       blocked_at=today + timedelta(hours=1),
                       created_at=today + timedelta(hours=1),
                       updated_at=today - timedelta(hours=2)),
    ])
    db_session.commit()
    assert _list(db_session, "today")["released_count"] == 1
    assert _list(db_session, "yesterday")["released_count"] == 1
    assert _list(db_session, "all")["released_count"] == 2
    # 状态筛选列表同口径：今天已解封只列今天解封的那条
    rows = _list(db_session, "today", status="removed")["list"]
    assert [r["ip"] for r in rows] == ["1.1.1.1"]


def test_31_expiring_counts_due_in_window_and_overdue_separate(db_session):
    now = local_now()
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    db_session.add_all([
        # 昨天到期且已按时解封：算昨天到期（旧口径只数 active 漏掉）
        BlocklistEntry(ip="1.1.1.1", channel="gcp", status="expired",
                       blocked_at=today - timedelta(days=2),
                       created_at=today - timedelta(days=2),
                       expires_at=today - timedelta(hours=2),
                       updated_at=today - timedelta(hours=2)),
        # 昨天到期仍 active：昨天到期 + 当前逾期未解
        BlocklistEntry(ip="2.2.2.2", channel="gcp", status="active",
                       blocked_at=today - timedelta(days=2),
                       created_at=today - timedelta(days=2),
                       expires_at=today - timedelta(hours=3)),
        # 明天到期仍 active：不进今天/昨天到期，不算逾期
        BlocklistEntry(ip="3.3.3.3", channel="gcp", status="active",
                       blocked_at=today,
                       created_at=today,
                       expires_at=today + timedelta(days=1, hours=1)),
    ])
    db_session.commit()
    yday = _list(db_session, "yesterday")
    assert yday["expiring_today_count"] == 2
    assert yday["overdue_count"] == 1
    today_out = _list(db_session, "today")
    assert today_out["expiring_today_count"] == 0
    assert today_out["overdue_count"] == 1  # 逾期是当前积压，不被窗口藏
    all_out = _list(db_session, "all")
    assert all_out["expiring_today_count"] == 0  # all 卡面=今日到期
    assert all_out["overdue_count"] == 1
