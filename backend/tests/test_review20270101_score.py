"""2027-01-01 评审 P1-20~24：评分归属/成功样本/覆盖率/跨零点/性能。

口径变化（分数可能变化）：次数由均分改逐域名累计比例，
未来关联不污染过去窗口，跨零点台账拆日，成功样本逐资产
过滤且无域名按比例分份额，覆盖率分母认原始份额 >0。
"""
import json
from datetime import datetime, timedelta

from app.models.address import Address
from app.models.address_domain import AddressDomain, AddressDomainDaily
from app.models.alert import Alert
from app.models.asset import DomainAsset
from app.services import asset_posture as ap
from app.services import whitelist_assets as wa

NOW = datetime(2027, 1, 6, 12, 0, 0)  # 周三正午
TODAY = NOW.replace(hour=0, minute=0, second=0, microsecond=0)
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


def _factors(t):
    return {f["name"]: f for f in t["factors"]}


# ── P1-20 比例归属 + 未来关联 + 份额守恒 ─────────────────────

def test_attribution_proportional_not_equal_split(db_session):
    """当日逐日 A1000/B1：今日 1001 次按当日结构分，非均分。

    （晚间 P1-16 后权重只认逐日行，全时累计不再当权重；
    累计故意与当日反置，证明累计不参与。）"""
    a = _asset(db_session, "a.com")
    b = _asset(db_session, "b.com")
    first = TODAY - timedelta(days=2)
    _assoc(db_session, IP, "a.com", 1, first, NOW)
    _assoc(db_session, IP, "b.com", 100000, first, NOW)
    db_session.add_all([
        AddressDomainDaily(ip_address=IP, domain="a.com",
                           stat_date=TODAY.date(), attack_count=1000),
        AddressDomainDaily(ip_address=IP, domain="b.com",
                           stat_date=TODAY.date(), attack_count=1)])
    db_session.add(Address(
        ip_address=IP, domain="a.com", attack_count=1001,
        severity="high", start_time=TODAY + timedelta(hours=1),
        end_time=NOW, created_at=TODAY + timedelta(hours=1)))
    db_session.commit()
    batch = wa.threat_scores(db_session, [a, b], now=NOW)
    assert batch[a.id]["attack_count_today"] == 1000
    assert batch[b.id]["attack_count_today"] == 1
    # 份额守恒：两资产之和 = 台账次数
    assert (batch[a.id]["attack_count_today"]
            + batch[b.id]["attack_count_today"]) == 1001
    # 单资产与批量一致（分母含全部关联域名）
    assert wa.threat_score(db_session, b, now=NOW) == batch[b.id]


def test_future_association_does_not_pollute_past_window(db_session):
    """周一打 A、周三首打 B/C：周一（昨天窗口）次数全归 A。"""
    a = _asset(db_session, "a.com")
    b = _asset(db_session, "b.com")
    c = _asset(db_session, "c.com")
    monday = TODAY - timedelta(days=2)
    tuesday = TODAY - timedelta(days=1)
    # 昨天（周二）台账行，域名已被最新攻击更新成 b.com
    _assoc(db_session, IP, "a.com", 90, monday, tuesday + timedelta(hours=10))
    _assoc(db_session, IP, "b.com", 500, TODAY + timedelta(hours=1), NOW)
    _assoc(db_session, IP, "c.com", 500, TODAY + timedelta(hours=1), NOW)
    db_session.add(Address(
        ip_address=IP, domain="b.com", attack_count=90,
        severity="high", start_time=tuesday + timedelta(hours=9),
        end_time=tuesday + timedelta(hours=10),
        created_at=tuesday + timedelta(hours=9)))
    db_session.commit()
    rows = {r["domain"]: r for r in ap.asset_postures(
        db_session, now=NOW, window="yesterday")["list"]}
    assert rows["a.com"]["attack_count"] == 90
    assert rows["a.com"]["attack_ip_count"] == 1
    # 未来关联无幻影归属，份额不丢失（90 全在 A）
    assert rows["b.com"]["attack_count"] == 0
    assert rows["b.com"]["attack_ip_count"] == 0
    assert rows["c.com"]["attack_count"] == 0
    batch = wa.threat_scores(db_session, [a, b, c], now=NOW)
    assert batch[a.id]["attack_count_history"] == 90
    assert batch[b.id]["attack_count_history"] == 0


def test_attribution_shares_helper_conservation():
    day = datetime(2027, 1, 4)
    rows = [("a.com", day, day, 1000), ("b.com", day, day, 1),
            ("future.com", day + timedelta(days=2),
             day + timedelta(days=2), 9999)]
    shares = wa._attribution_shares(
        rows, "future.com", day, 1001,
        daily_weights={"a.com": 1000, "b.com": 1})
    assert shares == {"a.com": 1000.0, "b.com": 1.0}
    # 无逐日行：合格关联均分，全时累计 1000:1 不再当权重
    legacy = wa._attribution_shares(rows, "future.com", day, 1001)
    assert legacy == {"a.com": 500.5, "b.com": 500.5}
    assert sum(shares.values()) == 1001


# ── P1-21 成功样本逐资产过滤 / 截断只打受影响资产 ────────────

def _success_alert(db, src_ip, host, n_docs=1, title="攻击"):
    docs = [{"src_ip": src_ip, "server_name": host,
             "request_status": 200, "request_url": f"/api/x/{i}",
             "@timestamp": f"2027-01-06T10:{i % 60:02d}:00"}
            for i in range(n_docs)]
    db.add(Alert(title=title, content=title, src_ip=src_ip,
                 severity="high", status="pending",
                 created_at=NOW - timedelta(hours=1),
                 last_seen_at=NOW - timedelta(hours=1),
                 raw_logs=json.dumps(docs)))


def test_success_sample_per_asset_truncation_isolated(db_session):
    """A 告警超 500 条只截断 A，B 样本不被全局截断挤掉。"""
    a = _asset(db_session, "a.com")
    b = _asset(db_session, "b.com")
    _assoc(db_session, "1.1.1.1", "a.com", 10, TODAY, NOW)
    _assoc(db_session, "2.2.2.2", "b.com", 10, TODAY, NOW)
    for _ in range(wa._SUCCESS_SAMPLE_ALERTS + 5):
        _success_alert(db_session, "1.1.1.1", "a.com")
    _success_alert(db_session, "2.2.2.2", "b.com", n_docs=3)
    db_session.commit()
    batch = wa.threat_scores(db_session, [a, b], now=NOW)
    fa = _factors(batch[a.id])["攻击请求获得200响应（辅助）"]
    fb = _factors(batch[b.id])["攻击请求获得200响应（辅助）"]
    assert "已截断" in fa["value"]
    assert "已截断" not in fb["value"]
    assert fb["value"].startswith("3次")


def test_success_sample_single_raw_logs_doc_cap(db_session):
    """单条 raw_logs 文档超上限截断并标记，不撑爆样本。"""
    a = _asset(db_session, "a.com")
    _assoc(db_session, IP, "a.com", 10, TODAY, NOW)
    _success_alert(db_session, IP, "a.com",
                   n_docs=wa._SUCCESS_DOCS_PER_ALERT + 100)
    db_session.commit()
    t = wa.threat_score(db_session, a, now=NOW)
    f = _factors(t)["攻击请求获得200响应（辅助）"]
    assert "已截断" in f["value"]
    assert f["value"].startswith(f"{wa._SUCCESS_DOCS_PER_ALERT}次")


def test_success_no_domain_split_by_proportion(db_session):
    """无域名成功文档按当日逐日结构分份额，不全额归全部资产。"""
    a = _asset(db_session, "a.com")
    b = _asset(db_session, "b.com")
    _assoc(db_session, IP, "a.com", 300, TODAY, NOW)
    _assoc(db_session, IP, "b.com", 100, TODAY, NOW)
    db_session.add_all([
        AddressDomainDaily(ip_address=IP, domain="a.com",
                           stat_date=TODAY.date(), attack_count=3),
        AddressDomainDaily(ip_address=IP, domain="b.com",
                           stat_date=TODAY.date(), attack_count=1)])
    docs = [{"src_ip": IP, "request_status": "200",
             "request_url": f"/api/order/{i}",
             "@timestamp": f"2027-01-06T10:0{i}:00"} for i in range(4)]
    db_session.add(Alert(
        title="高频攻击IP检测", content="次数 4", src_ip=IP,
        severity="high", status="pending",
        created_at=NOW - timedelta(hours=1),
        last_seen_at=NOW - timedelta(hours=1),
        raw_logs=json.dumps(docs)))
    db_session.commit()
    batch = wa.threat_scores(db_session, [a, b], now=NOW)
    assert _factors(batch[a.id])["攻击请求获得200响应（辅助）"][
        "value"].startswith("3次")
    assert _factors(batch[b.id])["攻击请求获得200响应（辅助）"][
        "value"].startswith("1次")


# ── P1-22 覆盖率分母低次数多域名 IP ──────────────────────────

def test_coverage_denominator_low_count_multi_domain(db_session):
    """1 次关联 2 域名：每边份额 0.5 都进分母，不显示 IP 0 个。"""
    a = _asset(db_session, "a.com")
    b = _asset(db_session, "b.com")
    _assoc(db_session, IP, "a.com", 1, TODAY, NOW)
    _assoc(db_session, IP, "b.com", 1, TODAY, NOW)
    db_session.add(Address(
        ip_address=IP, domain="a.com", attack_count=1,
        severity="medium", start_time=TODAY + timedelta(hours=1),
        end_time=NOW, created_at=TODAY + timedelta(hours=1)))
    db_session.commit()
    rows = {r["domain"]: r for r in ap.asset_postures(
        db_session, now=NOW, window="today")["list"]}
    for domain in ("a.com", "b.com"):
        assert rows[domain]["attack_ip_count"] == 1
        assert rows[domain]["attack_count"] >= 1
        assert rows[domain]["coverage_rate"] == 0  # 未封，不是虚高/—
        assert rows[domain]["block_status"]["unblocked_ips"] == 1
    overviews = ap.asset_overviews(db_session, [a, b], now=NOW)
    for asset in (a, b):
        assert overviews[asset.id]["attack_ip_count"] == 1
        assert overviews[asset.id]["attack_count"] >= 1
    detail = ap.asset_posture_detail(db_session, b, now=NOW)
    assert [e["ip"] for e in detail["attack_ips"]] == [IP]
    assert detail["attack_ips"][0]["attack_count"] >= 1


# ── P1-23 台账跨零点拆日 + 严重程度保留最高 ──────────────────

def test_ledger_cross_midnight_split_not_moved(db_session):
    """昨天 23:00~今天 01:00 共 100 次：昨天/今天各 50。"""
    a = _asset(db_session, "a.com")
    yesterday = TODAY - timedelta(days=1)
    _assoc(db_session, IP, "a.com", 100, yesterday, NOW)
    db_session.add(Address(
        ip_address=IP, domain="a.com", attack_count=100,
        severity="low",  # 跨日后一次低等级覆盖了台账等级
        start_time=yesterday + timedelta(hours=23),
        end_time=TODAY + timedelta(hours=1),
        created_at=yesterday + timedelta(hours=23)))
    # 昨天告警 critical、今天告警 low：昨天严重程度保留最高
    db_session.add_all([
        Alert(title="攻击 a.com", content="a.com", src_ip=IP,
              severity="critical", status="pending",
              created_at=yesterday + timedelta(hours=23, minutes=30),
              last_seen_at=yesterday + timedelta(hours=23, minutes=30)),
        Alert(title="攻击 a.com", content="a.com", src_ip=IP,
              severity="low", status="pending",
              created_at=TODAY + timedelta(minutes=30),
              last_seen_at=TODAY + timedelta(minutes=30)),
    ])
    db_session.commit()
    yday = ap.asset_postures(
        db_session, now=NOW, window="yesterday")["list"][0]
    assert yday["attack_count"] == 50  # 昨天不被今天整行覆盖归零
    assert yday["attack_ip_count"] == 1
    assert yday["max_severity"] == "critical"
    today = ap.asset_postures(
        db_session, now=NOW, window="today")["list"][0]
    assert today["attack_count"] == 50  # 今天不虚增整行 100
    assert today["max_severity"] == "low"
    t = wa.threat_score(db_session, a, now=NOW)
    assert t["attack_count_today"] == 50
    assert t["attack_count_history"] == 50
    detail = ap.asset_posture_detail(
        db_session, a, now=NOW, window="yesterday")
    assert detail["attack_ips"][0]["attack_count"] == 50
    assert detail["attack_ips"][0]["severity"] == "critical"


def test_row_day_segments_boundaries():
    yesterday = TODAY - timedelta(days=1)
    segs = wa._row_day_segments(
        yesterday + timedelta(hours=23), TODAY + timedelta(hours=1),
        yesterday, NOW)
    assert [(d, f) for d, f, _lo, _hi in segs] == [
        (yesterday, 0.5), (TODAY, 0.5)]
    # 无 start/end 退回 created 当日全额
    segs = wa._row_day_segments(None, None, yesterday, NOW)
    assert segs[0][0] == yesterday and segs[0][1] == 1.0
    # 未来行不进当前窗口
    assert wa._row_day_segments(
        NOW + timedelta(days=1), NOW + timedelta(days=1, hours=1),
        NOW, NOW) == []


# ── P1-24 性能：时间下限 / 快照合并 / Dashboard 短缓存 ───────

def test_association_query_time_floor(db_session):
    a = _asset(db_session, "a.com")
    _assoc(db_session, "1.1.1.1", "a.com", 5,
           TODAY - timedelta(days=100), TODAY - timedelta(days=100))
    _assoc(db_session, "2.2.2.2", "a.com", 5, TODAY, NOW)
    db_session.commit()
    recent = wa.asset_ip_associations(
        db_session, [a], since=TODAY - timedelta(days=7))
    assert set(recent) == {"2.2.2.2"}


def test_postures_share_one_snapshot(db_session, monkeypatch):
    """态势评分+extras 只查一遍关联（合并重复聚合）。"""
    a = _asset(db_session, "a.com")
    _assoc(db_session, IP, "a.com", 10, TODAY, NOW)
    db_session.add(Address(
        ip_address=IP, domain="a.com", attack_count=10,
        severity="high", end_time=NOW, created_at=TODAY))
    db_session.commit()
    calls = []
    orig = wa.asset_ip_associations

    def counting(db, assets, since=None):
        calls.append(1)
        return orig(db, assets, since=since)

    monkeypatch.setattr(wa, "asset_ip_associations", counting)
    ap.asset_postures(db_session, now=NOW)
    assert len(calls) == 1


def test_dashboard_asset_stats_short_cache(db_session, monkeypatch):
    from app.api import dashboard
    a = _asset(db_session, "a.com")
    _assoc(db_session, IP, "a.com", 10, TODAY, NOW)
    db_session.add(Address(
        ip_address=IP, domain="a.com", attack_count=10,
        severity="high", end_time=NOW, created_at=TODAY))
    db_session.commit()
    dashboard._clear_asset_stats_cache()
    calls = []
    orig = wa.threat_scores

    def counting(db, assets, now=None, _snapshot=None):
        calls.append(1)
        return orig(db, assets, now=now, _snapshot=_snapshot)

    monkeypatch.setattr(wa, "threat_scores", counting)
    first = dashboard._asset_stats(db_session, now=NOW)
    second = dashboard._asset_stats(db_session, now=NOW)
    assert first == second
    assert len(calls) == 1  # 第二次命中短缓存，不全量评分
    dashboard._clear_asset_stats_cache()
