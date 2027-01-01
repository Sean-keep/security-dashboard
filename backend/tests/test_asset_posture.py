"""资产态势：口径同 threat_scores，白名单不计，待确认单标。"""
import json
from datetime import timedelta

from app.models.address import Address
from app.models.alert import Alert
from app.models.asset import DomainAsset
from app.models.blocklist import BlocklistEntry
from app.models.whitelist import WhitelistEntry
from app.services import asset_posture as ap
from app.utils.timezone import local_now

NOW = local_now()


def _seed(db):
    asset = DomainAsset(domain="example.com", confirmed=True)
    pending = DomainAsset(domain="newpay.com", confirmed=False,
                          source="auto_discovered", allow_auto_block=False)
    db.add_all([asset, pending])
    db.add(WhitelistEntry(value="8.8.8.8", reason="办公出口"))
    db.add_all([
        Address(ip_address="1.2.3.4", domain="www.example.com",
                country="印度", attack_count=120, severity="critical",
                end_time=NOW - timedelta(hours=1)),
        Address(ip_address="5.6.7.8", domain="example.com",
                country="巴基斯坦", attack_count=30, severity="high",
                end_time=NOW - timedelta(days=2)),
        # 白名单 IP：次数/国家/趋势都不计
        Address(ip_address="8.8.8.8", domain="example.com",
                country="中国", attack_count=999, severity="critical",
                end_time=NOW - timedelta(minutes=5)),
        Address(ip_address="9.9.9.9", domain="newpay.com",
                country="孟加拉", attack_count=10, severity="medium",
                end_time=NOW - timedelta(hours=3)),
        BlocklistEntry(ip="1.2.3.4", channel="cf", domain="example.com",
                       status="active"),
        BlocklistEntry(ip="5.6.7.8", channel="gcp", domain="example.com",
                       status="pending"),
    ])
    db.commit()
    return asset, pending


def test_posture_list_whitelist_excluded_and_pending_marked(db_session):
    _seed(db_session)
    out = ap.asset_postures(db_session, now=NOW)
    assert out["total"] == 2 and out["pending_total"] == 1
    row = next(r for r in out["list"] if r["domain"] == "example.com")
    assert row["confirmed"] is True
    assert row["attack_count_24h"] == 120
    assert row["attack_count_7d"] == 150
    assert row["attack_ips_7d"] == 2
    assert row["max_severity"] == "critical"
    assert row["country_top"][0] == {"country": "印度", "count": 120}
    assert all(c["country"] != "中国" for c in row["country_top"])
    assert sum(row["trend_24h"]) == 120
    # 默认今天窗口逐字段同口径：2天前的 IP/国家/待确认不混进来
    assert row["window"] == "today"
    assert row["attack_count"] == row["attack_count_today"] >= 120
    assert row["attack_ip_count"] == 1
    assert row["coverage_rate"] == 100
    assert row["block_status"] == {"blocked_ips": 1, "unblocked_ips": 0,
                                    "pending": 0, "failed": 0}
    row7 = next(r for r in ap.asset_postures(
        db_session, now=NOW, window="7d")["list"]
        if r["domain"] == "example.com")
    assert row7["attack_count"] == 150 and row7["attack_ip_count"] == 2
    assert row7["coverage_rate"] == 50
    assert row7["block_status"]["pending"] == 1
    pend = next(r for r in out["list"] if r["domain"] == "newpay.com")
    assert pend["confirmed"] is False
    assert pend["attack_count_7d"] == 10


def test_posture_detail_ips_types_path_status(db_session):
    asset, _ = _seed(db_session)
    db_session.add(Alert(
        title="高频攻击IP检测", severity="high", src_ip="1.2.3.4",
        created_at=NOW - timedelta(hours=1),
        raw_logs=json.dumps([
            {"server_name": "www.example.com", "src_ip": "1.2.3.4",
             "@timestamp": "2026-12-31T02:00:00Z",
             "request_uri": "/prod-api/login?x=1", "request_status": 404},
            {"server_name": "example.com", "src_ip": "1.2.3.4",
             "@timestamp": "2026-12-31T02:30:00Z",
             "request_uri": "/prod-api/login", "request_status": "403"},
            {"server_name": "other.com", "request_uri": "/evil",
             "request_status": 200},
            {"server_name": "www.example.com", "src_ip": "1.2.3.4",
             "@timestamp": "2026-12-31T03:00:00Z",
             "request_uri": "/api/data", "request_status": 200},
            {"server_name": "www.example.com", "src_ip": "1.2.3.4",
             "@timestamp": "2026-12-31T03:05:00Z",
             "request_uri": "/", "request_status": 200},
        ])))
    db_session.commit()
    detail = ap.asset_posture_detail(db_session, asset, now=NOW, window="7d")
    ips = {e["ip"]: e for e in detail["attack_ips"]}
    assert ips["1.2.3.4"]["blocked"] is True
    assert ips["1.2.3.4"]["attack_count"] == 120
    # 次数为 0 的 IP 不展示（白名单不计次数=0，列表不出现）
    assert "8.8.8.8" not in ips
    assert all(e["attack_count"] > 0 for e in detail["attack_ips"])
    assert "timeline" not in detail
    assert "unblocked_ips_list" not in detail  # 单一攻击IP列表，不再双清单
    assert [e["ip"] for e in detail["attack_ips"] if not e["blocked"] and not e["whitelisted"]] == ["5.6.7.8"]
    types = {t["type"]: t["count"] for t in detail["attack_types"]}
    assert types["登录爆破"] == 2
    # 攻击类型可点击明细：样本 IP 与归一化路径
    login = next(t for t in detail["attack_types"] if t["type"] == "登录爆破")
    assert login["ips"][0]["ip"] == "1.2.3.4"
    assert login["paths"] == [{"path": "/prod-api/login", "count": 2}]
    ok = next(t for t in detail["attack_types"] if t["type"] == "200成功")
    assert ok["paths"] == [{"path": "/api/data", "count": 1}]
    assert detail["path_top"] == [{"path": "/api/data", "count": 1}]  # 只200且不含根目录
    assert {s["status"] for s in detail["status_dist"]} == {"403", "404", "200"}
    assert "样本" in detail["path_note"]
    prof = detail["ip_profiles"]["1.2.3.4"]
    assert prof["path_top"] == [{"path": "/api/data", "count": 1}]  # 404路径与根目录200都不进成功路径图
    assert prof["domain_dist"][0]["domain"] == "www.example.com"
    # 只回有数据的小时（无零柱）：02Z/02:30Z/03Z = 北京时间10/11时
    assert prof["time_dist"] == [{"hour": 10, "count": 2},
                                 {"hour": 11, "count": 2}]
    assert "5.6.7.8" not in detail["ip_profiles"]  # 无样本不编造


def test_posture_empty(db_session):
    out = ap.asset_postures(db_session, now=NOW)
    assert out["list"] == [] and out["total"] == 0


def test_posture_new_repeat_and_vs_yesterday(db_session):
    asset, _ = _seed(db_session)
    # 5.6.7.8 曾封堵到期、近7d 又来 = 复犯；1.2.3.4 首次今天 = 新IP
    db_session.add(BlocklistEntry(ip="5.6.7.8", channel="cf",
                                  domain="example.com", status="expired"))
    db_session.commit()
    row = next(r for r in ap.asset_postures(db_session, now=NOW)["list"]
               if r["domain"] == "example.com")
    # 复犯 IP 是2天前攻击：今天窗口不计，近7天计
    assert row["repeat_ips"] == 0
    assert row["new_ips"] >= 1 and row["new_ips_today"] >= 1
    row7 = next(r for r in ap.asset_postures(
        db_session, now=NOW, window="7d")["list"]
        if r["domain"] == "example.com")
    assert row7["repeat_ips"] == 1
    assert row["vs_yesterday_pct"] is None or isinstance(
        row["vs_yesterday_pct"], int)
    detail = ap.asset_posture_detail(db_session, asset, now=NOW, window="7d")
    flags = {e["ip"]: e for e in detail["attack_ips"]}
    assert flags["5.6.7.8"]["is_repeat"] is True


class _FakeES:
    """记录查询体并返回聚合的假 ES（字段形态未知→.keyword 路径）。"""
    class config:
        default_index = "online*nginx*"

    def __init__(self, result=None, exc=None):
        self.result, self.exc, self.calls = result, exc, []

    def _field_form_indices(self, field, index=None):
        return [], []

    def _search(self, index, body):
        self.calls.append((index, body))
        if self.exc:
            raise self.exc
        return self.result


def test_ip_chart_direct_es_success_paths_and_nonzero_hours(db_session):
    asset, _ = _seed(db_session)
    from app.models.rule import Rule
    # admin 索引只供规则告警，态势查询不得带上
    db_session.add(Rule(name="高频", source_type="logs",
                        stages=json.dumps([{"index": "online*admin*"}]),
                        es_index="online*admin*"))
    db_session.commit()
    fake = _FakeES(result={
        "hits": {"total": {"value": 500}},
        "aggregations": {
            "hours": {"buckets": [
                {"key_as_string": "2026-12-31T10:00:00.000+08:00",
                 "doc_count": 300},
                {"key_as_string": "2026-12-31T11:00:00.000+08:00",
                 "doc_count": 0},
                {"key_as_string": "2026-12-31T15:00:00.000+08:00",
                 "doc_count": 200},
                {"key_as_string": "2027-01-01T10:00:00.000+08:00",
                 "doc_count": 50}]},
            "paths": {"vals": {"buckets": [
                {"key": "/prod-api/login", "doc_count": 42},
                {"key": "/", "doc_count": 9}]}},
            "paths_url": {"vals": {"buckets": [
                {"key": "https://www.example.com/prod-api/login?x=1",
                 "doc_count": 8},
                {"key": "/api/data", "doc_count": 7}]}},
            "domains": {"vals": {"buckets": [
                {"key": "www.example.com", "doc_count": 400,
                 "paths": {"vals": {"buckets": [
                     {"key": "/prod-api/login", "doc_count": 42},
                     {"key": "/", "doc_count": 9}]}},
                 "paths_url": {"vals": {"buckets": [
                     {"key": "/api/data", "doc_count": 7},
                     {"key": "/", "doc_count": 3}]}},
                 "hours": {"buckets": [
                     {"key_as_string": "2026-12-31T10:00:00.000+08:00",
                      "doc_count": 300},
                     {"key_as_string": "2026-12-31T15:00:00.000+08:00",
                      "doc_count": 100},
                     {"key_as_string": "2027-01-01T10:00:00.000+08:00",
                      "doc_count": 50}]}},
                {"key": "api.example.com", "doc_count": 100,
                 "paths": {"vals": {"buckets": []}}}]}},
        }})
    out = ap.ip_chart(db_session, asset, "1.2.3.4", now=NOW, es=fake)
    index, body = fake.calls[0]
    assert index == "online*nginx*"  # 只查 nginx，不查 admin/默认索引
    text = json.dumps(body)
    assert "src_ip.keyword" in text and "request_status" in text
    # 根目录在合并时过滤，不用 must_not 空串误杀双字段文档
    assert '"must_not"' not in text.split('"aggs"')[0]
    assert out["total_docs"] == 500
    # 趋势时间含年月日（北京时间）；不同日期同小时不合并；无零柱
    assert out["time_dist"] == [
        {"time": "2026-12-31 10:00", "hour": 10, "count": 300},
        {"time": "2026-12-31 15:00", "hour": 15, "count": 200},
        {"time": "2027-01-01 10:00", "hour": 10, "count": 50}]
    # request_url 与 request_uri 双字段同路径取 max 不翻倍
    # （完整URL剥成路径），Top5
    assert out["path_top"] == [{"path": "/prod-api/login", "count": 42},
                               {"path": "/api/data", "count": 7}]
    assert out["domain_dist"][0]["domain"] == "www.example.com"
    assert out["domain_dist"][0]["count"] == 400
    # 攻击图 hover：每域名成功路径（根目录排除）
    assert out["domain_dist"][0]["success_paths"] == [
        {"path": "/prod-api/login", "count": 42},
        {"path": "/api/data", "count": 7}]
    assert out["domain_dist"][1]["success_paths"] == []
    # 攻击趋势多线数据：按域名分小时，无数据域名 trend 为空不画线
    assert out["domain_dist"][0]["trend"] == [
        {"time": "2026-12-31 10:00", "hour": 10, "count": 300},
        {"time": "2026-12-31 15:00", "hour": 15, "count": 100},
        {"time": "2027-01-01 10:00", "hour": 10, "count": 50}]
    assert out["domain_dist"][1]["trend"] == []
    assert out["error"] == "" and out["reason"] == ""


def test_ip_chart_no_hits_and_es_error_are_explicit(db_session):
    asset, _ = _seed(db_session)
    empty = _FakeES(result={"hits": {"total": {"value": 0}},
                            "aggregations": {}})
    out = ap.ip_chart(db_session, asset, "1.2.3.4", now=NOW, es=empty)
    assert out["path_top"] == [] and "无 1.2.3.4 记录" in out["reason"]
    broken = _FakeES(exc=RuntimeError("connection refused"))
    out = ap.ip_chart(db_session, asset, "1.2.3.4", now=NOW, es=broken)
    assert "查询失败" in out["error"] and "connection refused" in out["error"]


def test_ip_chart_single_domain_paths_from_global(db_session):
    """单域名节点子聚合查空时，hover 路径用全局 Top5 承接。"""
    asset, _ = _seed(db_session)
    fake = _FakeES(result={
        "hits": {"total": {"value": 10}},
        "aggregations": {
            "paths_url": {"vals": {"buckets": [
                {"key": "/api/order/123456", "doc_count": 3}]}},
            "domains": {"vals": {"buckets": [
                {"key": "www.example.com", "doc_count": 10,
                 "paths": {"vals": {"buckets": []}},
                 "paths_url": {"vals": {"buckets": []}}}]}},
        }})
    out = ap.ip_chart(db_session, asset, "1.2.3.4", now=NOW, es=fake)
    assert out["domain_dist"][0]["success_paths"] == [
        {"path": "/api/order/{id}", "count": 3}]


def test_ip_chart_domains_completed_from_address_domains(db_session):
    """无 server_name 时用关联表补全 IP 攻击域名，计数认逐日窗口
    合计、不混全时累计（夜评 P1-21）。"""
    from app.models.address_domain import (
        AddressDomain, AddressDomainDaily)
    asset, _ = _seed(db_session)
    for dom, n in [("example.com", 100), ("other.com", 50),
                   ("third.com", 10)]:
        # 全时累计故意远大于逐日计数：图上只能出现逐日数
        db_session.add(AddressDomain(ip_address="1.2.3.4", domain=dom,
                                     attack_count=n * 100,
                                     last_attack_at=NOW))
        db_session.add(AddressDomainDaily(
            ip_address="1.2.3.4", domain=dom,
            stat_date=NOW.date(), attack_count=n,
            last_attack_at=NOW))
    db_session.commit()
    fake = _FakeES(result={
        "hits": {"total": {"value": 20}},
        "aggregations": {
            "hours": {"buckets": [
                {"key_as_string": "2026-12-31T10:00:00.000+08:00",
                 "doc_count": 20}]},
            "fb_log_topics": {"vals": {"buckets": [
                {"key": "online_pkpay_nginx", "doc_count": 20}]}},
        }})
    out = ap.ip_chart(db_session, asset, "1.2.3.4", now=NOW, es=fake)
    assert [r["domain"] for r in out["domain_dist"]] == [
        "example.com", "other.com", "third.com"]
    assert [r["count"] for r in out["domain_dist"]] == [100, 50, 10]
    assert all(r["count_source"] == "daily_window"
               for r in out["domain_dist"])
