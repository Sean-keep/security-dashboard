"""资产态势攻击 IP 攻击域名必须全：列表与攻击图同口径，
单封/批量封堵 CF 逐域名不漏。"""
from datetime import timedelta

from app.api.blocklist import _expand_block_domains
from app.models.address import Address
from app.models.address_domain import AddressDomain, AddressDomainDaily
from app.models.asset import DomainAsset
from app.services import asset_posture as ap
from app.services.address_domains import all_domain_names_for_ips
from app.utils.timezone import local_now

NOW = local_now()
IP = "1.2.3.4"


class _FakeES:
    def _field_form_indices(self, field, index=None):
        raise RuntimeError("unknown mapping")

    def _search(self, index, body):
        assert index == "online*nginx*"
        return {"aggregations": {"domains": {"vals": {"buckets": [
            {"key": "www.third.com", "doc_count": 9,
             "ips": {"vals": {"buckets": [
                 {"key": IP, "doc_count": 9}]}}},
            {"key": "other.com", "doc_count": 3,
             "ips_alt": {"vals": {"buckets": [
                 {"key": IP, "doc_count": 3}]}}},
        ]}}}}


def _seed(db):
    asset = DomainAsset(domain="example.com", confirmed=True)
    db.add(asset)
    db.add(Address(ip_address=IP, domain="example.com", country="印度",
                   attack_count=50, severity="high",
                   end_time=NOW - timedelta(hours=1)))
    # 关联表只有 example.com 且最近攻击已超快照回望（旧关联）
    db.add(AddressDomain(ip_address=IP, domain="example.com",
                         attack_count=50,
                         last_attack_at=NOW - timedelta(days=200)))
    # 逐日独有域名：关联表缺行，攻击图能查到
    db.add(AddressDomainDaily(ip_address=IP, domain="daily-only.com",
                              stat_date=NOW.date(), attack_count=5))
    # 台账存量独有域名
    db.add(Address(ip_address=IP, domain="www.legacy.com",
                   attack_count=7, severity="medium",
                   end_time=NOW - timedelta(hours=2)))
    db.commit()
    return asset


def test_detail_domains_reverse_all_sources(db_session):
    asset = _seed(db_session)
    detail = ap.asset_posture_detail(
        db_session, asset, now=NOW, window="today", es=_FakeES())
    row = next(e for e in detail["attack_ips"] if e["ip"] == IP)
    assert row["domains"] == [
        "daily-only.com", "example.com", "legacy.com",
        "other.com", "third.com"]
    assert detail["attack_ip_domains_note"] == ""


def test_detail_domains_es_failure_degrades_with_note(db_session):
    asset = _seed(db_session)

    class _BadES:
        def _field_form_indices(self, field, index=None):
            raise RuntimeError("x")

        def _search(self, index, body):
            raise RuntimeError("es down")

    detail = ap.asset_posture_detail(
        db_session, asset, now=NOW, window="today", es=_BadES())
    row = next(e for e in detail["attack_ips"] if e["ip"] == IP)
    assert row["domains"] == [
        "daily-only.com", "example.com", "legacy.com"]
    assert "可能不全" in detail["attack_ip_domains_note"]


def test_attack_types_by_ip_only_that_ip(db_session):
    import json
    from app.models.alert import Alert
    asset = _seed(db_session)
    stamp = NOW.strftime("%Y-%m-%dT%H:%M:%S+08:00")
    docs = [
        {"server_name": "example.com", "src_ip": IP,
         "@timestamp": stamp, "request_uri": "/prod-api/login",
         "request_status": 404},
        {"server_name": "example.com", "src_ip": IP,
         "@timestamp": stamp, "request_uri": "/prod-api/login",
         "request_status": 403},
        {"server_name": "example.com", "src_ip": "5.6.7.8",
         "@timestamp": stamp, "request_uri": "/admin/config",
         "request_status": 404},
    ]
    db_session.add(Alert(title="t", severity="high", src_ip=IP,
                         created_at=NOW, raw_logs=json.dumps(docs)))
    db_session.commit()
    detail = ap.asset_posture_detail(
        db_session, asset, now=NOW, window="today", es=_FakeES())
    by_ip = detail["attack_types_by_ip"][IP]
    assert sum(t["count"] for t in by_ip) == 2
    assert all(e["ip"] == IP for t in by_ip for e in t["ips"])
    paths = [p["path"] for t in by_ip for p in t["paths"]]
    assert paths and all("admin" not in p for p in paths)
    # 资产整体仍含两个 IP 的样本
    assert sum(t["count"] for t in detail["attack_types"]) == 3


def test_block_domains_expand_reverse_lookup(db_session):
    _seed(db_session)
    # 前端只传一个域名时，后端补全全部关联域名，CF 逐域名不漏
    assert _expand_block_domains(db_session, IP, ["example.com"]) == [
        "example.com", "daily-only.com", "legacy.com"]
    assert all_domain_names_for_ips(db_session, [IP])[IP] == [
        "daily-only.com", "example.com", "legacy.com"]
