"""2026-12-31 晚评审评分/态势批次回归：P1-10~16、P1-18、P2 评分态势。

含真实样本：request_url=/api/order/...、request_status=200、src_ip、
@timestamp、log_time、log.file.path=/var/log/20k_api.log、host.name、
log_topics=online_pkpay_nginx、tags 含 _dateparsefailure、无 server_name。
攻击 IP 列表默认今天、可切近7天，图表范围同步。
"""
import inspect
import json
from datetime import timedelta
from pathlib import Path
from unittest.mock import MagicMock

from app.models.address import Address
from app.models.address_domain import AddressDomain, AddressDomainDaily
from app.models.alert import Alert
from app.models.asset import DomainAsset
from app.models.blocklist import BlocklistEntry
from app.models.whitelist import WhitelistEntry
from app.services import asset_posture as ap
from app.services import whitelist_assets as wa
from app.utils.timezone import local_now

NOW = local_now().replace(hour=12, minute=0, second=0, microsecond=0)
IP = "1.2.3.4"
IP2 = "5.6.7.8"


def _factors(t):
    return {f["name"]: f for f in t["factors"]}


def test_multi_domain_ip_counts_for_each_asset(db_session):
    """同一 IP 打两资产，按当日逐日计数归属（99:1，守恒）。"""
    a = DomainAsset(domain="a.com")
    b = DomainAsset(domain="b.com")
    db_session.add_all([a, b])
    db_session.add(Address(ip_address=IP, domain="a.com", attack_count=100,
                           severity="critical",
                           end_time=NOW - timedelta(minutes=5)))
    db_session.add_all([
        AddressDomain(ip_address=IP, domain="a.com", attack_count=100,
                      last_attack_at=NOW - timedelta(minutes=5)),
        AddressDomain(ip_address=IP, domain="b.com", attack_count=0,
                      last_attack_at=NOW - timedelta(minutes=5)),
        AddressDomainDaily(ip_address=IP, domain="a.com",
                           stat_date=NOW.date(), attack_count=99),
        AddressDomainDaily(ip_address=IP, domain="b.com",
                           stat_date=NOW.date(), attack_count=1),
    ])
    db_session.commit()
    batch = wa.threat_scores(db_session, [a, b], now=NOW)
    for asset, expect in ((a, 99), (b, 1)):
        t = batch[asset.id]
        assert t["attack_ips_7d"] == 1
        assert t["attack_count_today"] == expect  # 按当日逐日计数 99:1
        # 严重程度逐资产：台账域名 a.com 的 critical 不传播到 b.com
        assert _factors(t)["攻击严重程度"]["value"] == (
            "critical×1个IP" if asset is a else "无")
        assert _factors(t)["未封堵风险"]["score"] == (
            11 if asset is a else 0)
        assert t["last_attack_at"]
        # 单资产与批量口径一致
        assert wa.threat_score(db_session, asset, now=NOW) == t
    # 态势列表同样逐资产归属
    rows = {r["domain"]: r
            for r in ap.asset_postures(db_session, now=NOW)["list"]}
    assert rows["b.com"]["attack_ips_7d"] == 1
    assert rows["b.com"]["attack_count_today"] == 1
    detail = ap.asset_posture_detail(db_session, b, now=NOW)
    assert [e["ip"] for e in detail["attack_ips"]] == [IP]
    assert detail["attack_ips"][0]["domains"] == ["a.com", "b.com"]


def test_seven_day_window_is_seven_natural_days(db_session):
    """P1-12：近7天含今日共7日，第8天不进 IP/严重，趋势历史含过去7天。"""
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.add_all([
        Address(ip_address=IP, domain="example.com", attack_count=10,
                severity="low", end_time=NOW - timedelta(days=6)),
        Address(ip_address=IP2, domain="example.com", attack_count=70,
                severity="critical", end_time=NOW - timedelta(days=7)),
    ])
    db_session.commit()
    t = wa.threat_score(db_session, asset, now=NOW)
    assert t["attack_ips_7d"] == 1
    assert _factors(t)["攻击严重程度"]["value"] == "无"  # 今日无攻击清零
    assert t["max_severity_7d"] == "low"  # 态势近7天口径保留
    assert t["attack_count_history"] == 80  # 过去7天不含今日：6天前+7天前


def test_unblocked_checks_expires_verify_and_channel_scope(db_session):
    """P1-13：到期/回查异常不算已封；CF子域不算整资产；GCP IP级全覆盖。"""
    asset = DomainAsset(domain="example.com")
    other = DomainAsset(domain="other.com")
    db_session.add_all([asset, other])
    ips = [f"1.2.3.{i}" for i in range(1, 7)]
    for ip in ips:
        db_session.add(Address(ip_address=ip, domain="example.com",
                               attack_count=10, severity="high",
                               end_time=NOW - timedelta(hours=1)))
    db_session.add_all([
        # CF 子域封堵：不覆盖整资产
        BlocklistEntry(ip=ips[0], channel="cloudflare",
                       domain="www.example.com", status="active"),
        # CF 本域名：覆盖
        BlocklistEntry(ip=ips[1], channel="cloudflare",
                       domain="example.com", status="active"),
        # GCP 台账记别的域名：IP 级覆盖
        BlocklistEntry(ip=ips[2], channel="gcp", domain="other.com",
                       status="active"),
        # active 但已到期：不算已封
        BlocklistEntry(ip=ips[3], channel="gcp", domain="example.com",
                       status="active",
                       expires_at=NOW - timedelta(hours=1)),
        # 回查异常：不算已封
        BlocklistEntry(ip=ips[4], channel="gcp", domain="example.com",
                       status="active", verify_status="abnormal"),
        # 脚本 IP 级：覆盖
        BlocklistEntry(ip=ips[5], channel="script", domain="",
                       status="active", verify_status="unsupported"),
    ])
    db_session.commit()
    t = wa.threat_score(db_session, asset, now=NOW)
    assert t["attack_ips_7d"] == 6
    assert t["blocked_ips"] == 3


def test_history_alert_exact_domain_multi_asset_last_seen(db_session):
    """P1-11/P2：精确域名不误命中、多资产归属、按 last_seen 衰减。"""
    a = DomainAsset(domain="example.com")
    b = DomainAsset(domain="other.com")
    db_session.add_all([a, b])
    db_session.add(WhitelistEntry(value="9.9.9.9", created_by="admin"))
    db_session.add_all([
        # notexample.com 子串误命中旧逻辑；正文引用 example.com.evil.com 也不算
        Alert(title="x", content="notexample.com example.com.evil.com",
              src_ip=IP, severity="critical", status="pending",
              created_at=NOW - timedelta(hours=1),
              last_seen_at=NOW - timedelta(hours=1)),
        # 同时归两个资产；created 72h 前、last_seen 昨日 -> 按 last_seen 衰减
        Alert(title="攻击", content="www.example.com 与 other.com",
              src_ip=IP2, severity="critical", status="pending",
              created_at=NOW - timedelta(hours=72),
              last_seen_at=NOW - timedelta(hours=24)),
        # 白名单源不计
        Alert(title="攻击", content="example.com", src_ip="9.9.9.9",
              severity="critical", status="pending",
              created_at=NOW, last_seen_at=NOW),
        # 未来时间不拿满分
        Alert(title="攻击", content="other.com", src_ip=IP,
              severity="critical", status="pending",
              created_at=NOW + timedelta(days=1),
              last_seen_at=NOW + timedelta(days=1)),
    ])
    db_session.commit()
    wa.invalidate_whitelist_cache()
    batch = wa.threat_scores(db_session, [a, b], now=NOW)
    for asset in (a, b):
        f = _factors(batch[asset.id])["历史告警继承"]
        assert f["value"] == "历史未解决 1 条·最高衰减critical"
        assert f["score"] == 4.24  # V3 last_seen 24h前，Critical 6 半衰期48h衰减


def test_history_alert_structured_assoc_fallback(db_session):
    """无域名 token 时用 src_ip 的 address_domains 结构化关联归属。"""
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.add(AddressDomain(ip_address=IP, domain="example.com",
                                 created_at=NOW - timedelta(hours=49),
                                 last_attack_at=NOW))
    db_session.add(Alert(title="高频攻击IP检测", content="次数 100",
                         src_ip=IP, severity="high", status="pending",
                         created_at=NOW - timedelta(hours=48),
                         last_seen_at=NOW - timedelta(hours=48)))
    db_session.commit()
    t = wa.threat_score(db_session, asset, now=NOW)
    assert _factors(t)["历史告警继承"]["score"] == 2.4  # V3 High 4.8 半衰减


def test_importance_mapping_and_score_note_100(db_session):
    """P2：存量 critical 未映射不默认 S3；八维总分100可达。"""
    asset = DomainAsset(domain="example.com", importance="critical",
                        asset_level="S3")
    db_session.add(asset)
    db_session.commit()
    t = wa.threat_score(db_session, asset, now=NOW)
    assert t["asset_level"] == "S1"
    assert _factors(t)["目标资产重要性及影响"]["value"] == "S1·无攻击活动"
    assert t["max_score"] == 100 and "封顶100" in t["score_note"]
    assert "每日清零重算" not in t["score_note"]


def test_trend_factor_no_history_full(db_session):
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.add(Address(ip_address=IP, domain="example.com",
                           attack_count=1, severity="low",
                           end_time=NOW - timedelta(minutes=5)))
    db_session.commit()
    t = wa.threat_score(db_session, asset, now=NOW)
    assert _factors(t)["攻击趋势（今日 vs 过去7天去峰日均）"]["score"] == 6  # V3 历史均值0今日有攻击满分


def test_detail_window_today_default_and_7d_switch(db_session):
    """攻击IP列表默认今天，切近7天才含旧 IP；标题字段同步。"""
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.add_all([
        Address(ip_address=IP, domain="example.com", attack_count=10,
                severity="high", end_time=NOW - timedelta(hours=1)),
        Address(ip_address=IP2, domain="example.com", attack_count=10,
                severity="high", end_time=NOW - timedelta(days=2)),
    ])
    db_session.commit()
    today = ap.asset_posture_detail(db_session, asset, now=NOW)
    assert today["attack_ips_window"] == "today"
    assert today["attack_ips_window_label"] == "今天"
    assert [e["ip"] for e in today["attack_ips"]] == [IP]
    week = ap.asset_posture_detail(db_session, asset, now=NOW, window="7d")
    assert week["attack_ips_window_label"] == "近7天"
    assert {e["ip"] for e in week["attack_ips"]} == {IP, IP2}


def test_detail_attack_ips_truncated_flag(db_session):
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    for i in range(105):
        db_session.add(Address(
            ip_address=f"10.0.{i // 250}.{i % 250 + 1}",
            domain="example.com", attack_count=1, severity="low",
            end_time=NOW - timedelta(minutes=i)))
    db_session.commit()
    detail = ap.asset_posture_detail(db_session, asset, now=NOW)
    assert detail["attack_ips_total"] == 105
    assert len(detail["attack_ips"]) == 100
    assert detail["attack_ips_truncated"] is True


SAMPLE_DOC = {
    "request_url": "/api/order/list?page=1",
    "request_status": 200,
    "src_ip": IP,
    # 文档时间须落在详情默认的今天窗口内（样本验文档时间后，
    # 昨日文档不再进今天样本）
    "@timestamp": (NOW - timedelta(hours=1)).strftime(
        "%Y-%m-%dT%H:%M:%S+08:00"),
    "log_time": (NOW - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S"),
    "log": {"file": {"path": "/var/log/20k_api.log"}},
    "host": {"name": "web-01"},
    "log_topics": "online_pkpay_nginx",
    "tags": ["_dateparsefailure"],
    # 无 server_name
}


def test_sample_no_server_name_whitelist_and_dedupe(db_session):
    """真实样本进样本统计：无域名靠 IP 归属；白名单/重复文档不计。"""
    asset = DomainAsset(domain="pkpay.example.com")
    db_session.add(asset)
    db_session.add(Address(ip_address=IP, domain="pkpay.example.com",
                           attack_count=10, severity="high",
                           end_time=NOW - timedelta(hours=1)))
    db_session.add(WhitelistEntry(value=IP2, created_by="admin"))
    wl_doc = dict(SAMPLE_DOC, src_ip=IP2,
                  request_url="/api/order/secret")
    db_session.add(Alert(
        title="高频", src_ip=IP, severity="high", status="pending",
        created_at=NOW - timedelta(hours=1),
        raw_logs=json.dumps([SAMPLE_DOC, SAMPLE_DOC, wl_doc])))
    db_session.commit()
    wa.invalidate_whitelist_cache()
    detail = ap.asset_posture_detail(db_session, asset, now=NOW)
    assert detail["path_top"] == [{"path": "/api/order/list", "count": 1}]
    assert detail["sample_truncated"] is False
    prof = detail["ip_profiles"][IP]
    assert prof["path_top"] == [{"path": "/api/order/list", "count": 1}]
    assert prof["domain_dist"][0]["domain"] == \
        "未知域名（online_pkpay_nginx）"
    assert IP2 not in detail["ip_profiles"]


class _SampleES:
    """按真实样本形态返回聚合的假 ES。"""

    class config:
        default_index = "online*nginx*"

    def __init__(self, result=None):
        self.result = result
        self.calls = []

    def _field_form_indices(self, field, index=None):
        return [], []

    def _search(self, index, body):
        self.calls.append((index, body))
        return self.result


def _sample_agg_result():
    return {
        "hits": {"total": {"value": 120}},
        "aggregations": {
            "hours": {"buckets": [
                {"key_as_string": "2026-12-31T12:00:00.000+08:00",
                 "doc_count": 120}]},
            "paths_url": {"vals": {"buckets": [
                {"key": "/api/order/list?page=1", "doc_count": 30},
                {"key": "/", "doc_count": 50}]}},
            "paths": {"vals": {"buckets": [
                {"key": "/api/order/list", "doc_count": 30}]}},
            "success_total": {"doc_count": 80},
            "dateparse_fail": {"doc_count": 120},
            "domains": {"vals": {"buckets": []}},  # 无 server_name
            "fb_host_name": {"vals": {"buckets": [
                {"key": "web-01", "doc_count": 120}]}},
            "fb_log_topics": {"vals": {"buckets": [
                {"key": "online_pkpay_nginx", "doc_count": 120}]}},
            "fb_log_file_path": {"vals": {"buckets": [
                {"key": "/var/log/20k_api.log", "doc_count": 120}]}},
        }}


def test_ip_chart_real_sample_no_server_name_path_not_lost(db_session):
    asset = DomainAsset(domain="pkpay.example.com")
    db_session.add(asset)
    db_session.commit()
    fake = _SampleES(_sample_agg_result())
    out = ap.ip_chart(db_session, asset, IP, now=NOW, es=fake,
                      window="today")
    index, body = fake.calls[0]
    assert index == "online*nginx*"
    text = json.dumps(body)
    # 按 src_ip + 200 查 request_url；不按域名过滤；不用 must_not 空串
    assert "src_ip.keyword" in text and "request_url" in text
    assert '"must_not"' not in text.split('"aggs"')[0]
    assert "log_topics" in text and "log.file.path" in text
    # 双字段同路径不翻倍，根目录排除
    assert out["path_top"] == [{"path": "/api/order/list", "count": 30}]
    # 无 server_name 合成推断节点承接成功路径/趋势，攻击图不空
    assert len(out["domain_dist"]) == 1
    node = out["domain_dist"][0]
    assert node["domain"] == "未知域名（online_pkpay_nginx）"
    assert node["success_paths"] == out["path_top"]
    assert node["trend"][0]["hour"] == 12 and node["trend"][0]["count"] == 120 and "time" in node["trend"][0]
    assert out["window"] == "today" and out["window_label"] == "今天"
    assert "_dateparsefailure" in out["reason"]
    assert "无 server_name" in out["reason"]


def test_ip_chart_window_range_sync(db_session):
    """图表查询范围随选择：today 从今日零点、7d 从6天前零点。"""
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.commit()
    for window, expect_gte in (("today", "2026-12-30T16:00:00Z")
                               if NOW.date().isoformat() == "2026-12-31"
                               else (None, None),
                               ("7d", None)):
        if window is None:
            continue
        fake = _SampleES(_sample_agg_result())
        out = ap.ip_chart(db_session, asset, IP, now=NOW, es=fake,
                          window=window)
        body = fake.calls[0][1]
        gte = body["query"]["bool"]["must"][0]["range"]["@timestamp"]["gte"]
        if expect_gte:
            assert gte == expect_gte  # 北京时间今日零点 = UTC 前日16点
        assert out["window"] == window


def test_ip_chart_relaxes_time_then_index(db_session):
    """时间字段异常/索引名不匹配时放宽重试并明示，路径能出。"""
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.commit()

    class RelaxES(_SampleES):
        def _search(self, index, body):
            self.calls.append((index, body))
            if len(self.calls) < 3:
                return {"hits": {"total": {"value": 0}},
                        "aggregations": {}}
            return _sample_agg_result()

    fake = RelaxES()
    out = ap.ip_chart(db_session, asset, IP, now=NOW, es=fake,
                      window="7d")
    assert [c[0] for c in fake.calls] == [
        "online*nginx*", "online*nginx*", "*nginx*,-*admin*"]
    assert out["path_top"] and out["index_relaxed"] is True
    assert "放宽" in out["reason"]


def test_es_mapping_cache_ttl_and_timeout():
    """P1-15/P1-14：mapping TTL 到期重拉新索引；请求带超时。"""
    from app.services.es_service import ESConfig, ESService
    svc = ESService(ESConfig(request_timeout=3.5))
    svc._client = MagicMock()
    svc._client.indices.get_mapping.side_effect = [
        {"online-a-nginx-2026.12.30": {"mappings": {"properties": {
            "src_ip": {"type": "keyword"}}}}},
        {"online-a-nginx-2026.12.30": {"mappings": {"properties": {
            "src_ip": {"type": "keyword"}}}},
         "online-a-nginx-2026.12.31": {"mappings": {"properties": {
            "src_ip": {"type": "text",
                       "fields": {"keyword": {"type": "keyword"}}}}}}},
    ]
    svc.get_index_fields("online*nginx*")
    svc.get_index_fields("online*nginx*")  # TTL 内不重拉
    assert svc._client.indices.get_mapping.call_count == 1
    assert svc._field_form_indices("src_ip", "online*nginx*") == (
        ["online-a-nginx-2026.12.30"], [])
    # 模拟 TTL 到期（跨天新索引出现）
    svc._mapping_cached_at["online*nginx*"] -= svc._mapping_cache_ttl + 1
    svc.get_index_fields("online*nginx*")
    assert svc._client.indices.get_mapping.call_count == 2
    keyword_idx, text_idx = svc._field_form_indices(
        "src_ip", "online*nginx*")
    assert keyword_idx == ["online-a-nginx-2026.12.30"]
    assert text_idx == ["online-a-nginx-2026.12.31"]
    # _search 带 request_timeout
    svc._client.search.return_value = {"hits": {"hits": []}}
    svc._search("online*nginx*", {"size": 0})
    assert svc._client.search.call_args.kwargs["request_timeout"] == 3.5
    assert svc._client.indices.get_mapping.call_args.kwargs[
        "request_timeout"] == 3.5


def test_asset_endpoints_are_sync_def():
    """P1-14：资产/态势接口同步 def 走线程池，不堵事件循环。"""
    from app.api import assets as assets_api
    for fn in (assets_api.list_asset_posture, assets_api.get_asset_posture,
               assets_api.get_asset_posture_ip, assets_api.list_assets,
               assets_api.create_asset, assets_api.update_asset):
        assert not inspect.iscoroutinefunction(fn), fn.__name__


def test_create_asset_scoring_failure_not_fake_failure(db_session,
                                                       monkeypatch):
    """P2：资产已落库后评分失败，返回成功并明示评分不可用。"""
    from types import SimpleNamespace

    from app.api import assets as assets_api
    monkeypatch.setattr(
        wa, "threat_score",
        MagicMock(side_effect=RuntimeError("score boom")))
    resp = assets_api.create_asset(
        assets_api.AssetCreate(domain="new.example.com",
                              importance="critical"),
        db=db_session,
        current_user=SimpleNamespace(username="admin"))
    assert resp.code == 200
    assert "已登记" in resp.msg and "评分暂不可用" in resp.msg
    asset = db_session.query(DomainAsset).filter_by(
        domain="new.example.com").one()
    # 只传 importance 时 asset_level 同步映射
    assert asset.asset_level == "S1"
    assert resp.data["threat"]["score"] is None


def test_frontend_window_toggle_and_inspection_charts():
    """前端：IP列表默认今天可切换、标题随选择；监控图表 reg 修复。"""
    root = Path(__file__).resolve().parents[2]
    posture = (root / "frontend/src/views/AssetPosture/index.vue").read_text()
    assert "const ipWindow = ref('today')" in posture
    assert 'value="today">今天' in posture
    assert 'value="7d">近7天' in posture
    assert "攻击 IP（{{ ipWindowLabel }}" in posture
    assert "postureIp(detail.value.id, row.ip, reqWindow)" in posture
    assert "postureDetail(row.id, reqWindow)" in posture
    metrics = (root / "frontend/src/views/InspectionMetrics"
               "/index.vue").read_text()
    assert "reg(el," not in metrics  # 模板不再用未定义的 reg
    assert "reg(el, key, series)" not in metrics  # 不再自递归
    assert "usedKeys.add(key)" in metrics
    assert "registerChartRef(el, key, series)" in metrics


def test_normalize_path_id_segments_and_query_stripped():
    """路径归一化：纯数字/UUID/长高熵混合段 -> {id}，去查询串。"""
    n = ap.normalize_path
    assert n("/api/order/123456?page=1&token=secret") == "/api/order/{id}"
    assert n("/api/order/123456#frag") == "/api/order/{id}"
    assert n("https://a.example.com/api/order/42?x=1") == "/api/order/{id}"
    assert n("/api/user/550e8400-e29b-41d4-a716-446655440000/profile") == \
        "/api/user/{id}/profile"
    # 长高熵混合段：hex 哈希 / 字母数字 token / 带分隔符 token
    assert n("/file/d41d8cd98f00b204e9800998ecf8427e") == "/file/{id}"
    assert n("/s/k7x9p2m8q4w6z3n5") == "/s/{id}"
    assert n("/s/a1B2c3D4e5F6g7H8i9J0") == "/s/{id}"
    assert n("/s/usr_8f3ka9x2m7q4w6z3n5") == "/s/{id}"
    # 扩展名保留、矩阵参数不展示
    assert n("/api/order/12345.json") == "/api/order/{id}.json"
    assert n("/api/data;jsessionid=ABC123DEF456") == "/api/data"
    # 可读段原样保留，不误伤
    assert n("/api/order/list") == "/api/order/list"
    assert n("/prod-api/login") == "/prod-api/login"
    assert n("/api/v2/user-profile") == "/api/v2/user-profile"
    assert n("/reset-password-confirm") == "/reset-password-confirm"
    assert n("/api-user-list-page-2026") == "/api-user-list-page-2026"
    assert n("/administrator2026") == "/administrator2026"
    assert n("/") == "/" and n("") == ""


def test_ip_chart_path_top_aggregated_by_normalized(db_session):
    """成功路径 Top5 按归一化聚合；原始路径/查询串不进任何展示字段。"""
    asset = DomainAsset(domain="pkpay.example.com")
    db_session.add(asset)
    db_session.commit()
    uuid_path = "/api/user/550e8400-e29b-41d4-a716-446655440000"
    result = _sample_agg_result()
    result["aggregations"]["paths_url"] = {"vals": {"buckets": [
        {"key": "/api/order/123456?token=secret", "doc_count": 10},
        {"key": "/api/order/789012", "doc_count": 7},
        {"key": "/api/order/list", "doc_count": 12},
        {"key": uuid_path, "doc_count": 5},
    ]}}
    result["aggregations"]["paths"] = {"vals": {"buckets": [
        {"key": "/api/order/123456", "doc_count": 10},
        {"key": "/api/order/789012", "doc_count": 7},
        {"key": "/api/order/list", "doc_count": 12},
        {"key": uuid_path, "doc_count": 5},
    ]}}
    result["aggregations"]["domains"] = {"vals": {"buckets": [
        {"key": "pkpay.example.com", "doc_count": 34,
         "paths": result["aggregations"]["paths"],
         "paths_url": result["aggregations"]["paths_url"],
         "hours": {"buckets": []}}]}}
    fake = _SampleES(result)
    out = ap.ip_chart(db_session, asset, IP, now=NOW, es=fake,
                      window="today")
    # 同归一化路径原始桶相加（10+7），双字段不翻倍；按归一化计数排序
    assert out["path_top"] == [
        {"path": "/api/order/{id}", "count": 17},
        {"path": "/api/order/list", "count": 12},
        {"path": "/api/user/{id}", "count": 5},
    ]
    # 攻击图 tooltip 的 success_paths 同样归一化
    assert out["domain_dist"][0]["success_paths"] == out["path_top"]
    blob = json.dumps(out)
    for raw in ("123456", "789012", "secret", "550e8400"):
        assert raw not in blob
    assert "{id}" in out["path_note"]
    # 路径聚合桶放大，避免归一化前被原始桶截断
    assert '"size": 200' in json.dumps(fake.calls[0][1])


def test_sample_paths_normalized_but_dedupe_on_raw(db_session):
    """样本路径归一化聚合；同秒不同 ID 文档不被误去重。"""
    asset = DomainAsset(domain="pkpay.example.com")
    db_session.add(asset)
    db_session.add(Address(ip_address=IP, domain="pkpay.example.com",
                           attack_count=10, severity="high",
                           end_time=NOW - timedelta(hours=1)))
    docs = [dict(SAMPLE_DOC, request_url="/api/order/111?token=secret"),
            dict(SAMPLE_DOC, request_url="/api/order/222")]
    db_session.add(Alert(
        title="高频", src_ip=IP, severity="high", status="pending",
        created_at=NOW - timedelta(hours=1),
        raw_logs=json.dumps(docs)))
    db_session.commit()
    detail = ap.asset_posture_detail(db_session, asset, now=NOW)
    assert detail["path_top"] == [{"path": "/api/order/{id}", "count": 2}]
    assert detail["ip_profiles"][IP]["path_top"] == detail["path_top"]
    blob = json.dumps(detail)
    assert "secret" not in blob and "/api/order/111" not in blob
