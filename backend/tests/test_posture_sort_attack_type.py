"""资产态势：攻击 IP 默认最近攻击倒序；样本外 IP 攻击类型
按 IP 直查原始日志 ES 补全，查不到明示原因。"""
from datetime import timedelta

from app.models.address import Address
from app.models.asset import DomainAsset
from app.services import asset_posture as ap
from app.utils.timezone import local_now

NOW = local_now()
RECENT = "1.1.1.1"   # 最近攻击、次数少
OLD_BIG = "2.2.2.2"  # 次数多、攻击较早


def _seed(db):
    asset = DomainAsset(domain="example.com", confirmed=True)
    db.add(asset)
    db.add(Address(ip_address=OLD_BIG, domain="example.com",
                   attack_count=500, severity="critical",
                   end_time=NOW - timedelta(hours=5)))
    db.add(Address(ip_address=RECENT, domain="example.com",
                   attack_count=3, severity="high",
                   end_time=NOW - timedelta(minutes=5)))
    db.commit()
    return asset


class _ESWithDocs:
    """域名聚合返回空；类型补查返回 RECENT 的原始日志。"""

    def _field_form_indices(self, field, index=None):
        raise RuntimeError("unknown mapping")

    def _search(self, index, body):
        assert index == "online*nginx*"
        if body.get("aggs"):
            return {"aggregations": {"domains": {"vals": {"buckets": []}}}}
        stamp = NOW.strftime("%Y-%m-%dT%H:%M:%S+08:00")
        docs = [
            {"server_name": "www.example.com", "src_ip": RECENT,
             "@timestamp": stamp, "request_url": "/prod-api/login",
             "request_status": 404},
            {"server_name": "example.com", "src_ip": RECENT,
             "@timestamp": stamp, "request_url": "/.env",
             "request_status": 403},
            # 别的域名不串资产
            {"server_name": "other.com", "src_ip": RECENT,
             "@timestamp": stamp, "request_url": "/admin",
             "request_status": 404},
        ]
        return {"hits": {"total": {"value": len(docs)},
                         "hits": [{"_source": d} for d in docs]}}


def test_attack_ips_sorted_by_recent_attack(db_session):
    asset = _seed(db_session)
    detail = ap.asset_posture_detail(
        db_session, asset, now=NOW, window="today", es=_ESWithDocs())
    ips = [e["ip"] for e in detail["attack_ips"]]
    assert ips.index(RECENT) < ips.index(OLD_BIG)


def test_attack_type_enriched_from_es_for_sampleless_ip(db_session):
    asset = _seed(db_session)
    detail = ap.asset_posture_detail(
        db_session, asset, now=NOW, window="today", es=_ESWithDocs())
    by_ip = detail["attack_types_by_ip"][RECENT]
    assert sum(t["count"] for t in by_ip) == 2
    assert all(e["ip"] == RECENT for t in by_ip for e in t["ips"])
    paths = [p["path"] for t in by_ip for p in t["paths"]]
    assert paths and all("admin" not in p for p in paths)
    # 资产整体同步包含补全计数；OLD_BIG 仍无记录，原因明示
    assert sum(t["count"] for t in detail["attack_types"]) == 2
    assert "补全 1 个" in detail["attack_types_note"]
    assert "仍有 1 个 IP" in detail["attack_types_note"]


def test_attack_type_note_when_es_fails(db_session):
    asset = _seed(db_session)

    class _BadES:
        def _field_form_indices(self, field, index=None):
            raise RuntimeError("x")

        def _search(self, index, body):
            raise RuntimeError("es down")

    detail = ap.asset_posture_detail(
        db_session, asset, now=NOW, window="today", es=_BadES())
    assert detail["attack_types_by_ip"] == {}
    assert "ES 查询失败" in detail["attack_types_note"]
    assert "无攻击类型数据" in detail["attack_types_note"]
