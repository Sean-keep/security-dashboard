"""封堵后评分不得上涨：同数据仅新增封堵记录（+封堵建关联）时，
未封堵因子下降或不变，其他因子不变，总分不涨。

根因回归：block_ip 封堵时 upsert_address_domain(db, ip, domain)
不带攻击次数/时间，此前默认把 AddressDomain.last_attack_at
刷成封堵时刻，评分把封堵当成刚发生攻击（最近攻击满分、
近7天独立IP纳入、今日归属分流），单 IP 封堵后总分反而变高。
另：已封 IP 再加 pending 此前会缩小未封分母、抬高未封比例。
"""
from datetime import timedelta

from app.models.address import Address
from app.models.address_domain import AddressDomain
from app.models.asset import DomainAsset
from app.models.blocklist import BlocklistEntry
from app.services import whitelist_assets as wa
from app.services.address_domains import upsert_address_domain
from app.utils.timezone import local_now

NOW = local_now().replace(microsecond=0)
IP = "1.2.3.4"


def _factors(t):
    return {f["name"]: f for f in t["factors"]}


def _assert_block_no_rise(before, after):
    fb, fa = _factors(before), _factors(after)
    assert fa["未封堵风险"]["score"] <= fb["未封堵风险"]["score"]
    for name, factor in fb.items():
        if name == "未封堵风险":
            continue
        assert fa[name]["score"] == factor["score"], name
    assert after["score"] <= before["score"]
    assert after["threat_score"] <= before["threat_score"]


def _block(db, ip, domain, channel="gcp", status="active"):
    """复刻 block_ip 的落库副作用：封堵建关联 + 封堵台账记录。"""
    upsert_address_domain(db, ip, domain)
    db.add(BlocklistEntry(ip=ip, channel=channel, domain=domain,
                          status=status))
    db.commit()


def test_block_single_low_ip_days_ago_no_rise(db_session):
    """单 IP 低危、2 天前攻击：未封因子本为 0，封堵不得靠
    刷新最近攻击时间把总分抬高。"""
    asset = DomainAsset(domain="example.com", allow_auto_block=True)
    db_session.add(asset)
    at = NOW - timedelta(days=2)
    db_session.add(Address(ip_address=IP, domain="example.com",
                           attack_count=10, severity="low", end_time=at))
    db_session.add(AddressDomain(ip_address=IP, domain="example.com",
                                 attack_count=10, last_attack_at=at))
    db_session.commit()
    before = wa.threat_score(db_session, asset, now=NOW)
    assert _factors(before)["最近攻击时间"]["score"] == 0
    assert _factors(before)["未封堵风险"]["score"] == 0

    _block(db_session, IP, "example.com")
    after = wa.threat_score(db_session, asset, now=NOW)
    _assert_block_no_rise(before, after)
    assert after["score"] == before["score"]
    assoc = db_session.query(AddressDomain).one()
    assert assoc.last_attack_at == at  # 封堵不刷新最近攻击时间


def test_block_ip_outside_week_window_no_rise(db_session):
    """攻击在近7天窗口外：封堵不得把 IP 拉回近7天独立IP/
    最近攻击窗口（窗口同口径）。"""
    asset = DomainAsset(domain="example.com", allow_auto_block=True)
    db_session.add(asset)
    at = NOW - timedelta(days=10)
    db_session.add(Address(ip_address=IP, domain="example.com",
                           attack_count=10, severity="high", end_time=at))
    db_session.add(AddressDomain(ip_address=IP, domain="example.com",
                                 attack_count=10, last_attack_at=at))
    db_session.commit()
    before = wa.threat_score(db_session, asset, now=NOW)
    assert before["attack_ips_7d"] == 0

    _block(db_session, IP, "example.com")
    after = wa.threat_score(db_session, asset, now=NOW)
    _assert_block_no_rise(before, after)
    assert after["attack_ips_7d"] == 0
    assert after["score"] == before["score"]


def test_block_new_assoc_other_asset_no_rise(db_session):
    """封堵新建的 IP↔域名关联不是攻击证据：不得把今日攻击
    次数/独立IP/最近攻击分流到被封域名资产，也不得改变
    原攻击资产的其他因子。"""
    a = DomainAsset(domain="a.com", allow_auto_block=True)
    b = DomainAsset(domain="b.com", allow_auto_block=True)
    db_session.add_all([a, b])
    db_session.add(Address(ip_address=IP, domain="a.com",
                           attack_count=100, severity="high",
                           end_time=NOW - timedelta(hours=2)))
    db_session.add(AddressDomain(
        ip_address=IP, domain="a.com", attack_count=100,
        last_attack_at=NOW - timedelta(hours=2)))
    db_session.commit()
    before = wa.threat_scores(db_session, [a, b], now=NOW)
    assert before[b.id]["score"] == 0

    _block(db_session, IP, "b.com", channel="cloudflare")
    after = wa.threat_scores(db_session, [a, b], now=NOW)
    _assert_block_no_rise(before[a.id], after[a.id])
    _assert_block_no_rise(before[b.id], after[b.id])
    assert after[b.id]["score"] == 0
    assert after[a.id]["attack_count_today"] == 100
    assoc_b = (db_session.query(AddressDomain)
               .filter(AddressDomain.domain == "b.com").one())
    assert assoc_b.last_attack_at is None  # 封堵建关联无攻击时间
    assert assoc_b.attack_count == 0


def test_pending_for_already_blocked_ip_no_rise(db_session):
    """已封 IP 再加 pending 不得缩小未封分母抬高比例；
    随后封掉最后一个未封 IP，未封因子应下降、其他不变。"""
    asset = DomainAsset(domain="example.com", allow_auto_block=True)
    db_session.add(asset)
    ips = [f"1.2.3.{i}" for i in range(1, 5)]
    for ip in ips:
        db_session.add(Address(ip_address=ip, domain="example.com",
                               attack_count=10, severity="high",
                               end_time=NOW - timedelta(hours=1)))
    for ip in ips[:3]:
        db_session.add(BlocklistEntry(ip=ip, channel="gcp",
                                      domain="example.com",
                                      status="active"))
    db_session.commit()
    before = wa.threat_score(db_session, asset, now=NOW)
    assert _factors(before)["未封堵风险"]["value"] == "25%（1/4）"
    assert _factors(before)["未封堵风险"]["score"] == 4.4  # V3: 25%档

    db_session.add(BlocklistEntry(ip=ips[0], channel="cloudflare",
                                  domain="example.com",
                                  status="pending"))
    db_session.commit()
    after_pending = wa.threat_score(db_session, asset, now=NOW)
    _assert_block_no_rise(before, after_pending)
    assert _factors(after_pending)["未封堵风险"]["value"] == "25%（1/4）"

    _block(db_session, ips[3], "example.com")
    after_block = wa.threat_score(db_session, asset, now=NOW)
    _assert_block_no_rise(after_pending, after_block)
    assert _factors(after_block)["未封堵风险"]["score"] == 0
    assert after_block["score"] < after_pending["score"]


def test_pending_confirm_to_active_no_rise(db_session):
    """手动待确认（不计分母）确认封堵后 IP 进入分母但已封，
    未封比例 0/1，总分不涨。"""
    asset = DomainAsset(domain="example.com", allow_auto_block=True)
    db_session.add(asset)
    db_session.add(Address(ip_address=IP, domain="example.com",
                           attack_count=10, severity="critical",
                           end_time=NOW - timedelta(hours=1)))
    entry = BlocklistEntry(ip=IP, channel="gcp", domain="example.com",
                           status="pending")
    db_session.add(entry)
    db_session.commit()
    before = wa.threat_score(db_session, asset, now=NOW)
    assert _factors(before)["未封堵风险"]["score"] == 0

    entry.status = "active"
    db_session.commit()
    after = wa.threat_score(db_session, asset, now=NOW)
    _assert_block_no_rise(before, after)
    assert _factors(after)["未封堵风险"]["value"] == "0%（0/1）"
    assert after["score"] == before["score"]
