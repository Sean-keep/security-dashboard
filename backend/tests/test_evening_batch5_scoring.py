"""晚间评审 P1-16~19 评分批次回归（真实写入形态）。

- P1-16 逐日计数替代全时累计权重 + 多域名记账均分拆分
- P1-17 跨零点拆日与台账写入语义对齐（昨日行+今日增量行）
- P1-18 成功样本文档域名证据 + @timestamp 验窗 + 标题份额化
- P1-19 成功样本去 LIKE 全扫/先限长/跨资产单遍复用
"""
import json
from datetime import datetime, timedelta
from pathlib import Path

from app.models.address import Address
from app.models.address_domain import AddressDomain, AddressDomainDaily
from app.models.alert import Alert
from app.models.asset import DomainAsset
from app.services import asset_posture as ap
from app.services import whitelist_assets as wa
from app.services.address_domains import split_count
from app.services.rule_executor import RuleExecutor

NOW = datetime(2027, 1, 6, 12, 0, 0)
TODAY = NOW.replace(hour=0, minute=0, second=0, microsecond=0)
YESTERDAY = TODAY - timedelta(days=1)
IP = "1.2.3.4"


def _asset(db, domain):
    asset = DomainAsset(domain=domain, confirmed=True,
                        allow_auto_block=True)
    db.add(asset)
    db.flush()
    return asset


def _assoc(db, ip, domain, count, first, last):
    db.add(AddressDomain(ip_address=ip, domain=domain,
                         attack_count=count, created_at=first,
                         updated_at=last, last_attack_at=last))


def _daily(db, ip, domain, day, count):
    db.add(AddressDomainDaily(ip_address=ip, domain=domain,
                              stat_date=day.date(), attack_count=count))


def _success(db, asset):
    t = wa.threat_score(db, asset, now=NOW)
    return {f["name"]: f for f in t["factors"]}[
        "攻击请求获得200响应（辅助）"]


# ── P1-16 逐日权重 / 多域名拆分 ──────────────────────────────

def test_history_cumulative_does_not_steal_today_share(db_session):
    """历史打 A 10 万、今日只打 B 1000：A 今日 0、B 1000。

    A 关联 last_attack_at 被手动封堵刷新到今日（合格），旧
    累计权重会给 A 约 990 幻影份额；逐日行只有 B。
    """
    a = _asset(db_session, "a.com")
    b = _asset(db_session, "b.com")
    _assoc(db_session, IP, "a.com", 100000, TODAY - timedelta(days=30), NOW)
    _assoc(db_session, IP, "b.com", 1000, TODAY, NOW)
    _daily(db_session, IP, "b.com", TODAY, 1000)
    db_session.add(Address(
        ip_address=IP, domain="b.com", attack_count=1000,
        severity="high", start_time=TODAY + timedelta(hours=1),
        end_time=NOW, created_at=TODAY + timedelta(hours=1)))
    db_session.commit()
    batch = wa.threat_scores(db_session, [a, b], now=NOW)
    assert batch[a.id]["attack_count_today"] == 0
    assert batch[b.id]["attack_count_today"] == 1000
    rows = {r["domain"]: r for r in ap.asset_postures(
        db_session, now=NOW, window="today")["list"]}
    assert rows["a.com"]["attack_count"] == 0
    assert rows["b.com"]["attack_count"] == 1000


def test_split_count_conserves():
    assert [split_count(100, 3, i) for i in range(3)] == [34, 33, 33]
    assert [split_count(1, 2, i) for i in range(2)] == [1, 0]
    assert sum(split_count(1000, 7, i) for i in range(7)) == 1000


def test_write_mysql_multi_domain_split_not_first_full(
        db_session, monkeypatch):
    """一条多域名记录总数 100：三域名 34/33/33，逐日行同拆。"""
    monkeypatch.setattr(
        "app.services.rule_executor._lookup_country_single", lambda ip: "")
    ex = RuleExecutor(db_session)
    action = {"table": "addresses", "mapping": {}}
    from app.utils.timezone import LOCAL_TZ
    start = int((NOW - timedelta(minutes=10)).replace(
        tzinfo=LOCAL_TZ).timestamp() * 1000)
    end = int(NOW.replace(tzinfo=LOCAL_TZ).timestamp() * 1000)
    ex._write_mysql(action, [{
        "src_ip": IP, "server_name": "a.com",
        "_domains": ["a.com", "b.com", "c.com"], "count": 100,
        "start_time": start, "end_time": end, "duration": 600}])
    assoc = {r.domain: r.attack_count for r in
             db_session.query(AddressDomain).all()}
    assert assoc == {"a.com": 34, "b.com": 33, "c.com": 33}
    daily = {r.domain: r.attack_count for r in
             db_session.query(AddressDomainDaily).all()}
    assert daily == assoc
    assert sum(daily.values()) == 100


def test_daily_partial_coverage_residual_equal_split(db_session):
    """升级当日：逐日只覆盖 100/1000，残差合格关联均分守恒。"""
    shares = wa._attribution_shares(
        [("a.com", NOW, TODAY, 100000), ("b.com", NOW, TODAY, 100)],
        "b.com", TODAY, 1000, daily_weights={"b.com": 100})
    assert shares == {"b.com": 550.0, "a.com": 450.0}
    assert sum(shares.values()) == 1000


# ── P1-17 跨零点真实形态 ─────────────────────────────────────

def test_cross_midnight_writer_rows_not_double_counted(db_session):
    """昨日行 100 + 今日增量行 10（start 在零点前）：昨日100/今日10。"""
    a = _asset(db_session, "a.com")
    _assoc(db_session, IP, "a.com", 110, YESTERDAY, TODAY + timedelta(minutes=1))
    _daily(db_session, IP, "a.com", YESTERDAY, 100)
    _daily(db_session, IP, "a.com", TODAY, 10)
    db_session.add_all([
        Address(ip_address=IP, domain="a.com", attack_count=100,
                last_window_count=100, severity="high",
                start_time=YESTERDAY + timedelta(hours=23, minutes=40),
                end_time=YESTERDAY + timedelta(hours=23, minutes=59),
                created_at=YESTERDAY + timedelta(hours=23, minutes=50)),
        # 跨零点首窗新行：窗口 23:51~00:01 总数 110，写入只记增量 10
        Address(ip_address=IP, domain="a.com", attack_count=10,
                last_window_count=110, severity="high",
                start_time=YESTERDAY + timedelta(hours=23, minutes=51),
                end_time=TODAY + timedelta(minutes=1),
                created_at=TODAY + timedelta(minutes=1)),
    ])
    db_session.commit()
    t = wa.threat_score(db_session, a, now=NOW)
    assert t["attack_count_today"] == 10
    assert t["attack_count_history"] == 100
    yday = ap.asset_postures(db_session, now=NOW, window="yesterday")["list"][0]
    today = ap.asset_postures(db_session, now=NOW, window="today")["list"][0]
    assert yday["attack_count"] == 100  # 不与今日行昨日份额重复
    assert today["attack_count"] == 10


def test_write_mysql_cross_midnight_first_window_delta_only(
        db_session, monkeypatch):
    """00:01 首窗总数 110、昨日行快照 100：今日行只记增量 10。"""
    from app.utils.timezone import LOCAL_TZ
    monkeypatch.setattr(
        "app.services.rule_executor._lookup_country_single", lambda ip: "")
    monkeypatch.setattr(
        "app.services.rule_executor.local_now",
        lambda: TODAY + timedelta(minutes=1))
    db_session.add(Address(
        ip_address=IP, domain="a.com", attack_count=100,
        last_window_count=100, severity="high",
        start_time=YESTERDAY + timedelta(hours=23, minutes=40),
        end_time=YESTERDAY + timedelta(hours=23, minutes=59),
        created_at=YESTERDAY + timedelta(hours=23, minutes=50)))
    db_session.commit()
    ex = RuleExecutor(db_session)
    start = int((YESTERDAY + timedelta(hours=23, minutes=51)).replace(
        tzinfo=LOCAL_TZ).timestamp() * 1000)
    end = int((TODAY + timedelta(minutes=1)).replace(
        tzinfo=LOCAL_TZ).timestamp() * 1000)
    ex._write_mysql({"table": "addresses", "mapping": {}}, [{
        "src_ip": IP, "server_name": "a.com", "count": 110,
        "start_time": start, "end_time": end, "duration": 600}])
    rows = db_session.query(Address).order_by(Address.id).all()
    assert [r.attack_count for r in rows] == [100, 10]
    assert rows[1].last_window_count == 110


def test_row_segments_clamped_to_created_day():
    """今日建行、区间跨零点：份额全归今日；昨日建行照常拆。"""
    segs = wa._row_day_segments(
        YESTERDAY + timedelta(hours=23, minutes=51),
        TODAY + timedelta(minutes=1),
        TODAY + timedelta(minutes=1), NOW)
    assert [(d, f) for d, f, _lo, _hi in segs] == [(TODAY, 1.0)]
    segs = wa._row_day_segments(
        YESTERDAY + timedelta(hours=23), TODAY + timedelta(hours=1),
        YESTERDAY + timedelta(hours=23), NOW)
    assert [(d, f) for d, f, _lo, _hi in segs] == [
        (YESTERDAY, 0.5), (TODAY, 0.5)]


# ── P1-18 成功样本证据/验窗/份额 ─────────────────────────────

def _alert(db, src_ip, title, docs, created=None):
    db.add(Alert(title=title, content=title, src_ip=src_ip,
                 severity="high", status="pending",
                 created_at=created or NOW - timedelta(hours=1),
                 last_seen_at=created or NOW - timedelta(hours=1),
                 raw_logs=json.dumps(docs)))


def _doc(host, stamp, ip=IP, uri="/api/x"):
    doc = {"src_ip": ip, "request_status": 200, "request_url": uri,
           "@timestamp": stamp}
    if host:
        doc["server_name"] = host
    return doc


def test_success_doc_domain_evidence_other_asset(db_session):
    """告警归属 A、文档域名明确 B：计 B 不消失、不串 A。"""
    a = _asset(db_session, "a.com")
    b = _asset(db_session, "b.com")
    _assoc(db_session, IP, "a.com", 10, TODAY, NOW)
    _alert(db_session, IP, "攻击 a.com", [
        _doc("b.com", f"2027-01-06T10:0{i}:00", uri=f"/api/{i}")
        for i in range(3)])
    db_session.commit()
    batch = wa.threat_scores(db_session, [a, b], now=NOW)
    fa = {f["name"]: f for f in batch[a.id]["factors"]}[
        "攻击请求获得200响应（辅助）"]
    fb = {f["name"]: f for f in batch[b.id]["factors"]}[
        "攻击请求获得200响应（辅助）"]
    assert fa["value"].startswith("0次")
    assert fb["value"].startswith("3次")


def test_success_doc_timestamp_window_verified(db_session):
    """昨日 200 不计今日；UTC 时间戳按北京时间验窗。"""
    a = _asset(db_session, "a.com")
    _assoc(db_session, IP, "a.com", 10, TODAY, NOW)
    _alert(db_session, IP, "攻击 a.com", [
        _doc("a.com", "2027-01-05T23:30:00", uri="/api/yesterday"),
        # UTC 2027-01-05 15:30 = 北京时间 23:30 昨日，不计
        _doc("a.com", "2027-01-05T15:30:00Z", uri="/api/utc-yesterday"),
        # UTC 2027-01-05 16:30 = 北京时间今日 00:30，计
        _doc("a.com", "2027-01-05T16:30:00Z", uri="/api/utc-today"),
        _doc("a.com", "2027-01-06T10:00:00", uri="/api/today"),
    ])
    db_session.commit()
    assert _success(db_session, a)["value"].startswith("2次")


def test_success_title_double_domain_share_conserved(db_session):
    """标题双域名无文档域名：4 条各资产 2，总和守恒不双计。"""
    a = _asset(db_session, "a.com")
    b = _asset(db_session, "b.com")
    _alert(db_session, "9.9.9.9", "攻击 a.com 与 b.com", [
        _doc("", f"2027-01-06T10:0{i}:00", ip="9.9.9.9",
             uri=f"/api/{i}") for i in range(4)])
    db_session.commit()
    batch = wa.threat_scores(db_session, [a, b], now=NOW)
    vals = []
    for asset in (a, b):
        f = {x["name"]: x for x in batch[asset.id]["factors"]}[
            "攻击请求获得200响应（辅助）"]
        vals.append(f["value"])
    assert vals[0].startswith("2次") and vals[1].startswith("2次")


def test_success_unrelated_flood_does_not_squeeze_relevant(db_session):
    """600 条无关新告警不挤掉较旧的 B 相关成功样本。"""
    b = _asset(db_session, "b.com")
    _assoc(db_session, "2.2.2.2", "b.com", 10, TODAY, NOW)
    _alert(db_session, "2.2.2.2", "攻击 b.com",
           [_doc("b.com", "2027-01-06T09:00:00", ip="2.2.2.2")],
           created=TODAY + timedelta(hours=9))
    for i in range(600):
        _alert(db_session, "3.3.3.3", "高频攻击IP检测",
               [_doc("other.com", "2027-01-06T10:00:00",
                     ip="3.3.3.3", uri=f"/api/{i}")],
               created=TODAY + timedelta(hours=10))
    db_session.commit()
    f = _success(db_session, b)
    assert f["value"].startswith("1次")
    assert "已截断" not in f["value"]


# ── P1-19 性能：去 LIKE / 先限长 / 跨资产复用 ────────────────

def test_success_scan_no_like_and_bounded_queries(db_session):
    """8 资产成功样本：alerts 查询无 LIKE、raw 查询条数有界。"""
    from sqlalchemy import event
    assets = [_asset(db_session, f"site{i}.com") for i in range(8)]
    for i, asset in enumerate(assets):
        ip = f"1.1.1.{i + 1}"
        _assoc(db_session, ip, asset.domain, 10, TODAY, NOW)
        _alert(db_session, ip, f"攻击 {asset.domain}",
               [_doc(asset.domain, "2027-01-06T10:00:00", ip=ip)])
    db_session.commit()
    statements = []
    engine = db_session.get_bind()

    def count(conn, cursor, statement, parameters, context, executemany):
        if statement.lstrip().upper().startswith("SELECT"):
            statements.append(statement)

    event.listen(engine, "before_cursor_execute", count)
    try:
        batch = wa.threat_scores(db_session, assets, now=NOW)
    finally:
        event.remove(engine, "before_cursor_execute", count)
    assert len(batch) == 8
    alert_sql = [s for s in statements if "alerts" in s.lower()]
    assert alert_sql
    assert not any("like" in s.lower() for s in alert_sql), alert_sql
    raw_sql = [s for s in statements if "raw_logs" in s.lower()]
    # 元数据 1 条 + 原文分片 1 条，不随资产数增长；原文先限长
    assert len(raw_sql) <= 2, raw_sql
    assert any("substr" in s.lower() for s in raw_sql)


def test_success_oversized_raw_truncates_only_relevant(
        db_session, monkeypatch):
    monkeypatch.setattr(wa, "_SUCCESS_RAW_MAX_CHARS", 1000)
    a = _asset(db_session, "a.com")
    b = _asset(db_session, "b.com")
    _assoc(db_session, IP, "a.com", 10, TODAY, NOW)
    _assoc(db_session, "2.2.2.2", "b.com", 10, TODAY, NOW)
    big = [_doc("a.com", "2027-01-06T10:00:00", uri="/api/" + "x" * 2000)]
    _alert(db_session, IP, "攻击 a.com", big)
    _alert(db_session, "2.2.2.2", "攻击 b.com",
           [_doc("b.com", "2027-01-06T10:00:00", ip="2.2.2.2")])
    db_session.commit()
    batch = wa.threat_scores(db_session, [a, b], now=NOW)
    fa = {f["name"]: f for f in batch[a.id]["factors"]}[
        "攻击请求获得200响应（辅助）"]
    fb = {f["name"]: f for f in batch[b.id]["factors"]}[
        "攻击请求获得200响应（辅助）"]
    assert "已截断" in fa["value"]
    assert fb["value"].startswith("1次") and "已截断" not in fb["value"]


# ── 迁移/init/体检同步 + 保留期 ──────────────────────────────

def test_daily_table_migration_init_check_synced():
    root = Path(__file__).resolve().parents[2]
    migration = (root / "backend/migrations"
                 / "20270101_address_domain_daily.sql").read_text()
    init_sql = (root / "docs/mysql_init_dashboard.sql").read_text()
    check_sql = (root / "scripts/check_mysql_schema.sql").read_text()
    for text in (migration, init_sql):
        assert "CREATE TABLE IF NOT EXISTS address_domain_daily" in text
        assert "uq_address_domain_daily_ip_domain_date" in text
        assert "stat_date" in text
    assert "('address_domain_daily','stat_date','DATE','date',1,0)" \
        in check_sql
    assert "uq_address_domain_daily_ip_domain_date" in check_sql
    assert "29 张表" in init_sql


def test_daily_retention_prunes_old(db_session):
    from app.services.retention import run_retention
    from app.utils.timezone import local_now
    today = local_now().date()
    db_session.add_all([
        AddressDomainDaily(ip_address=IP, domain="a.com",
                           stat_date=today - timedelta(days=100),
                           attack_count=5),
        AddressDomainDaily(ip_address=IP, domain="a.com",
                           stat_date=today, attack_count=5)])
    db_session.commit()
    deleted = run_retention(db_session)
    assert deleted.get("address_domain_daily") == 1
    rows = db_session.query(AddressDomainDaily).all()
    assert [r.stat_date for r in rows] == [today]
