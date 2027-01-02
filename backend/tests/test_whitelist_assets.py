"""白名单 + 资产 + 威胁评分测试。"""
from datetime import timedelta

from app.models.address import Address
from app.models.alert import Alert
from app.models.asset import DomainAsset
from app.models.blocklist import BlocklistEntry
from app.models.config import SystemConfig
from app.models.whitelist import WhitelistEntry
from app.services import auto_block as ab
from app.services import whitelist_assets as wa
from app.utils.timezone import local_now

PUB = "8.8.8.8"
PUB2 = "8.8.4.4"


def test_whitelist_cidr_blocks_manual_and_auto(db_session):
    db_session.add(WhitelistEntry(value="8.8.8.0/24", reason="办公网段",
                                  created_by="admin"))
    db_session.commit()
    for auto in (False, True):
        out = ab.block_ip(db_session, PUB, ["gcp"], auto_trigger=auto,
                          domain="example.com")
        assert out[0]["status"] == "skipped"
        assert "白名单" in out[0]["message"]
    assert db_session.query(BlocklistEntry).count() == 0


def test_whitelist_expired_and_disabled_not_effective(db_session):
    db_session.add(WhitelistEntry(
        value=PUB, expires_at=local_now() - timedelta(hours=1)))
    db_session.add(WhitelistEntry(value=PUB2, enabled=False))
    db_session.commit()
    assert wa.whitelist_reason(db_session, ab.parse_ip(PUB)) is None
    assert wa.whitelist_reason(db_session, ab.parse_ip(PUB2)) is None


def test_legacy_whitelist_compat_and_sync(db_session):
    db_session.add(SystemConfig(key="auto_block_whitelist",
                                value="8.8.8.8, 9.9.9.0/24",
                                group_name="auto_block"))
    db_session.add(Address(ip_address="1.1.1.1", status="whitelist"))
    db_session.commit()
    assert wa.whitelist_reason(db_session, ab.parse_ip(PUB))
    assert wa.whitelist_reason(db_session, ab.parse_ip("9.9.9.9"))
    assert wa.whitelist_reason(db_session, ab.parse_ip("1.1.1.1"))
    r1 = wa.sync_legacy_whitelist(db_session)
    r2 = wa.sync_legacy_whitelist(db_session)
    assert r1["added"] == 3 and r2["added"] == 0


def test_asset_subdomain_match_and_outside_no_auto(db_session):
    db_session.add(DomainAsset(domain="example.com", allow_auto_block=True))
    db_session.commit()
    assert wa.match_asset(db_session, "a.b.example.com").domain == "example.com"
    assert wa.asset_auto_block_reason(db_session, "a.example.com") is None
    assert "不在资产内" in wa.asset_auto_block_reason(db_session, "evil.com")
    out = ab.block_ip(db_session, PUB, ["gcp"], auto_trigger=True,
                      domain="evil.com")
    assert out[0]["status"] == "skipped"


def test_asset_disallow_auto_but_manual_ok(db_session):
    db_session.add(DomainAsset(domain="example.com", allow_auto_block=False))
    db_session.commit()
    assert wa.asset_auto_block_reason(db_session, "example.com")
    # 手动封堵不受资产闸限制（GCP 未配置会 failed，但不是 skipped）
    out = ab.block_ip(db_session, PUB, ["gcp"], auto_trigger=False,
                      domain="example.com")
    assert out[0]["status"] != "skipped"


def test_no_assets_registered_auto_unchanged(db_session):
    assert wa.asset_auto_block_reason(db_session, "anything.com") is None


def test_threat_score_factors(db_session):
    now = local_now()
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.add(Address(ip_address=PUB, domain="www.example.com",
                           attack_count=500, severity="critical",
                           end_time=now - timedelta(minutes=10)))
    db_session.add(Address(ip_address=PUB2, domain="example.com",
                           attack_count=10, severity="high",
                           end_time=now - timedelta(days=2)))
    db_session.add(BlocklistEntry(ip=PUB, channel="gcp",
                                  domain="example.com", status="active"))
    db_session.commit()
    t = wa.threat_score(db_session, asset, now=now)
    assert 0 < t["score"] <= 100
    assert t["level"] in ("低", "中", "高", "严重")
    assert len(t["factors"]) == 10
    assert sum(f["max"] or 0 for f in t["factors"]) == 100  # V3单分
    assert t["attack_count_24h"] == 500
    assert t["attack_ips_7d"] == 2
    assert t["blocked_ips"] == 1


def test_threat_score_empty_asset_zero(db_session):
    asset = DomainAsset(domain="quiet.com")
    db_session.add(asset)
    db_session.commit()
    t = wa.threat_score(db_session, asset)
    assert t["score"] == 0 and t["level"] == "低"  # 重要性是乘数，无攻击接近0


def test_threat_score_excludes_whitelist_ips(db_session):
    """白名单 IP 的攻击次数与分值不计入资产评分（自己人/误报源）。"""
    now = local_now()
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    # 白名单单 IP + CIDR 命中 + 地址台账标记，三种来源都不计
    db_session.add(WhitelistEntry(value=PUB, reason="自己人",
                                  created_by="admin"))
    db_session.add(WhitelistEntry(value="9.9.9.0/24", reason="办公网段",
                                  created_by="admin"))
    db_session.add(Address(ip_address=PUB, domain="example.com",
                           attack_count=1000, severity="critical",
                           end_time=now - timedelta(minutes=5)))
    db_session.add(Address(ip_address="9.9.9.9", domain="www.example.com",
                           attack_count=1000, severity="critical",
                           end_time=now - timedelta(minutes=5)))
    db_session.add(Address(ip_address="1.1.1.1", domain="example.com",
                           attack_count=1000, severity="critical",
                           status="whitelist",
                           end_time=now - timedelta(minutes=5)))
    # 真攻击者照常计
    db_session.add(Address(ip_address=PUB2, domain="example.com",
                           attack_count=10, severity="low",
                           end_time=now - timedelta(days=2)))
    db_session.commit()
    wa.invalidate_whitelist_cache()
    t = wa.threat_score(db_session, asset, now=now)
    assert t["attack_count_24h"] == 0
    assert t["attack_ips_7d"] == 1
    factors = {f["name"]: f for f in t["factors"]}
    assert factors["当日攻击次数"]["value"] == 0
    assert factors["攻击严重程度"]["value"] == "无"  # 今日无攻击，每日清零
    # 最近攻击只剩真攻击者的 2 天前，白名单的 5 分钟前不算新鲜度
    assert factors["最近攻击时间"]["score"] == 0  # 2天前 >24h


def test_threat_score_whitelist_only_asset_zero(db_session):
    now = local_now()
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.add(WhitelistEntry(value=PUB, created_by="admin"))
    db_session.add(Address(ip_address=PUB, domain="example.com",
                           attack_count=9999, severity="critical",
                           end_time=now))
    db_session.commit()
    wa.invalidate_whitelist_cache()
    t = wa.threat_score(db_session, asset, now=now)
    assert t["score"] == 0 and t["attack_count_24h"] == 0  # 乘数无静态分
    assert t["last_attack_at"] == ""


def test_threat_score_expired_whitelist_still_counts(db_session):
    now = local_now()
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.add(WhitelistEntry(
        value=PUB, expires_at=now - timedelta(hours=1)))
    db_session.add(Address(ip_address=PUB, domain="example.com",
                           attack_count=100, severity="high",
                           end_time=now - timedelta(minutes=5)))
    db_session.commit()
    wa.invalidate_whitelist_cache()
    t = wa.threat_score(db_session, asset, now=now)
    assert t["attack_count_24h"] == 100


def test_auto_discover_new_domain_pending_no_auto_block(db_session):
    out = ab.block_ip(db_session, PUB, ["gcp"], auto_trigger=True,
                      domain="www.newsite.com")
    assert out[0]["status"] == "skipped"
    assert "待确认" in out[0]["message"]
    assets = db_session.query(DomainAsset).all()
    assert len(assets) == 1
    a = assets[0]
    assert a.domain == "newsite.com"
    assert a.source == "auto_discovered" and a.confirmed is False
    assert a.allow_auto_block is False
    # 手动封堵不受影响（GCP 未配置 failed，但不是 skipped）
    out = ab.block_ip(db_session, PUB, ["gcp"], auto_trigger=False,
                      domain="www.newsite.com")
    assert out[0]["status"] != "skipped"
    # 确认并开启自动封堵后资产闸放行
    a.confirmed = True
    a.allow_auto_block = True
    db_session.commit()
    assert wa.asset_auto_block_reason(db_session, "www.newsite.com") is None


def test_auto_discover_subdomain_no_duplicate(db_session):
    wa.discover_asset(db_session, "a.example.com", commit=True)
    wa.discover_asset(db_session, "b.example.com", commit=True)
    wa.discover_asset(db_session, "example.com", commit=True)
    assert db_session.query(DomainAsset).count() == 1
    # 已有人工资产时子域不重复建、行为不变
    db_session.add(DomainAsset(domain="known.com", allow_auto_block=True))
    db_session.commit()
    wa.discover_asset(db_session, "x.known.com", commit=True)
    assert db_session.query(DomainAsset).count() == 2
    assert wa.asset_auto_block_reason(db_session, "x.known.com") is None


def test_auto_discover_invalid_domain_no_asset(db_session):
    for bad in ("", "未知域名", "not a domain", "1.2.3.4", "-"):
        assert wa.discover_asset(db_session, bad, commit=True) is None
    assert db_session.query(DomainAsset).count() == 0
    assert wa.registrable_domain("a.b.example.co.uk") == "example.co.uk"


# ── 主域名 PSL / 批量评分（第二轮复审 B） ─────────────────────────────

def test_registrable_domain_public_suffixes():
    r = wa.registrable_domain
    # 多段公共后缀：主域名必须带上后缀左侧一段，不能识别成后缀本身
    assert r("example.co.nz") == "example.co.nz"
    assert r("www.example.co.nz") == "example.co.nz"
    assert r("a.b.example.co.uk") == "example.co.uk"
    assert r("www.example.com.cn") == "example.com.cn"
    assert r("shop.example.com.au") == "example.com.au"
    assert r("user.github.io") == "user.github.io"
    # 普通域名
    assert r("example.com") == "example.com"
    assert r("www.a.example.com") == "example.com"
    assert r("EXAMPLE.COM.") == "example.com"
    assert r("https://www.Example.co.nz:8443/x") == "example.co.nz"
    # 纯公共后缀 / IP / 非法：无主域名
    for bad in ("co.nz", "com.cn", "github.io", "1.2.3.4", "::1",
                "[::1]", "localhost", "", "not a domain", "-bad.com",
                "a..com", "未知域名"):
        assert r(bad) == "", bad


def test_auto_discover_co_nz_asset(db_session):
    asset = wa.discover_asset(db_session, "www.shop.example.co.nz",
                              commit=True)
    assert asset.domain == "example.co.nz"
    # 同主域名子域不重复建、资产闸按 example.co.nz 归属
    wa.discover_asset(db_session, "api.example.co.nz", commit=True)
    assert db_session.query(DomainAsset).count() == 1
    assert wa.match_asset(db_session, "api.example.co.nz").domain \
        == "example.co.nz"
    assert wa.match_asset(db_session, "other.co.nz") is None


def test_threat_scores_batch_matches_single_and_labels(db_session):
    now = local_now()
    a1 = DomainAsset(domain="example.co.nz")
    a2 = DomainAsset(domain="quiet.com")
    db_session.add_all([a1, a2])
    db_session.add(Address(ip_address=PUB, domain="www.example.co.nz",
                           attack_count=300, severity="critical",
                           end_time=now - timedelta(minutes=5)))
    db_session.add(Address(ip_address=PUB2, domain="example.co.nz",
                           attack_count=40, severity="high",
                           end_time=now - timedelta(days=3)))
    # 其它域名与超7天记录不进 7d 口径，但最近攻击时间保留
    db_session.add(Address(ip_address="9.9.9.9", domain="evil.com",
                           attack_count=9999, severity="critical",
                           end_time=now))
    db_session.add(Address(ip_address="9.9.9.8", domain="quiet.com",
                           attack_count=5, severity="low",
                           end_time=now - timedelta(days=30)))
    db_session.add(BlocklistEntry(ip=PUB, channel="gcp",
                                  domain="www.example.co.nz",
                                  status="active"))
    # GCP 是 IP 级封堵：台账 domain 记的是 evil.com 也覆盖本资产
    db_session.add(BlocklistEntry(ip=PUB2, channel="gcp",
                                  domain="evil.com", status="active"))
    db_session.commit()

    batch = wa.threat_scores(db_session, [a1, a2], now=now)
    assert batch[a1.id] == wa.threat_score(db_session, a1, now=now)
    t = batch[a1.id]
    assert t["attack_count_24h"] == 300 and t["attack_ips_7d"] == 2
    assert t["blocked_ips"] == 2
    assert t["score_label"] == "风险参考分" and "非逐事件" in t["score_note"]
    q = batch[a2.id]
    assert q["attack_count_24h"] == 0 and q["attack_ips_7d"] == 0
    assert q["last_attack_at"]  # 30 天前记录仍展示最近攻击时间
    assert wa.threat_scores(db_session, [], now=now) == {}


def test_threat_scores_query_count_bounded(db_session):
    """资产再多也固定少量聚合 SQL，禁止逐资产全表扫描。"""
    from sqlalchemy import event

    now = local_now()
    assets = [DomainAsset(domain=f"site{i}.com") for i in range(8)]
    db_session.add_all(assets)
    for i in range(8):
        db_session.add(Address(ip_address=PUB, domain=f"www.site{i}.com",
                               attack_count=10, severity="high",
                               end_time=now))
    db_session.commit()
    assets = db_session.query(DomainAsset).all()  # 与 API 现查路径一致

    statements = []
    engine = db_session.get_bind()

    def count(conn, cursor, statement, parameters, context, executemany):
        if statement.lstrip().upper().startswith("SELECT"):
            statements.append(statement)

    event.listen(engine, "before_cursor_execute", count)
    try:
        out = wa.threat_scores(db_session, assets, now=now)
    finally:
        event.remove(engine, "before_cursor_execute", count)
    assert len(out) == 8
    # 评分聚合/关联/封堵/告警 + 白名单版本戳/快照/台账标记，
    # 固定条数 + 成功访问逐资产各 1 条（不再全局截断串资产）
    assert len(statements) <= 11 + len(assets), statements  # 成功样本逐资产过滤
    # 域名筛选与聚合必须下推 SQL，而不是拉全表回 Python 过滤
    joined = " ".join(statements).upper()
    assert "GROUP BY" in joined and "LIKE" in joined


def test_whitelist_cache_invalidation_realtime(db_session):
    """缓存命中后增删白名单经失效立即生效，不等 TTL。"""
    wa.invalidate_whitelist_cache()
    assert wa.whitelist_reason(db_session, ab.parse_ip(PUB)) is None
    db_session.add(WhitelistEntry(value=PUB, reason="临时放行",
                                  created_by="admin"))
    db_session.commit()
    wa.invalidate_whitelist_cache()  # API 层 commit 后同款调用
    assert "白名单" in wa.whitelist_reason(db_session, ab.parse_ip(PUB))
    db_session.query(WhitelistEntry).delete()
    db_session.commit()
    wa.invalidate_whitelist_cache()
    assert wa.whitelist_reason(db_session, ab.parse_ip(PUB)) is None
    # IPv6 分开匹配，不与 v4 串
    db_session.add(WhitelistEntry(value="2001:db8::/32", created_by="admin"))
    db_session.commit()
    wa.invalidate_whitelist_cache()
    assert wa.whitelist_reason(db_session, ab.parse_ip("2001:db8::1"))
    assert wa.whitelist_reason(db_session, ab.parse_ip(PUB)) is None
    reasons = wa.whitelist_reasons(db_session, ["2001:db8::2", PUB])
    assert reasons["2001:db8::2"] and reasons[PUB] is None


def test_discover_asset_savepoint_preserves_caller_txn(db_session):
    """资产发现不 commit/rollback 调用方未提交数据。"""
    pending = Address(ip_address="9.9.9.9", status="active",
                      domain="new-attack.com")
    db_session.add(pending)
    db_session.flush()
    asset = wa.discover_asset(db_session, "www.new-attack.com")
    assert asset.domain == "new-attack.com"
    # 调用方回滚：资产与 pending 一起回滚，证明 discover 没偷 commit
    db_session.rollback()
    assert db_session.query(DomainAsset).count() == 0
    assert db_session.query(Address).count() == 0
    # 正常路径：外层 commit 后两者都在
    db_session.add(Address(ip_address="9.9.9.9", status="active",
                           domain="new-attack.com"))
    wa.discover_asset(db_session, "new-attack.com")
    db_session.commit()
    assert db_session.query(DomainAsset).count() == 1
    assert db_session.query(Address).count() == 1


# ── 第四轮 P3：批量 IN 查询 + 缓存跨进程版本戳 ─────────────────────

def test_whitelist_reasons_batch_100_ips_one_address_query(db_session):
    """100 个 IP 批量检查：台账只查一次 IN，禁止逐 IP 查 Address。"""
    from sqlalchemy import event

    db_session.add(WhitelistEntry(value="203.0.113.60", reason="办公出口",
                                  created_by="admin"))
    db_session.add(SystemConfig(key="auto_block_whitelist",
                                value="203.0.113.50",
                                group_name="auto_block"))
    db_session.add(Address(ip_address="203.0.113.1", status="whitelist"))
    db_session.add(Address(ip_address="203.0.113.2", status="whitelist"))
    db_session.add(Address(ip_address="203.0.113.3", status="active"))
    db_session.commit()
    wa.invalidate_whitelist_cache()

    ips = [f"203.0.113.{i}" for i in range(1, 101)]
    # 重复 + 非法 IP 不增加查询，结果按原文回填
    batch = ips + ["203.0.113.1", "not-an-ip"]
    wa.whitelist_reasons(db_session, batch)  # 预热快照缓存

    statements = []
    engine = db_session.get_bind()

    def count(conn, cursor, statement, parameters, context, executemany):
        if statement.lstrip().upper().startswith("SELECT"):
            statements.append(statement)

    event.listen(engine, "before_cursor_execute", count)
    try:
        out = wa.whitelist_reasons(db_session, batch)
    finally:
        event.remove(engine, "before_cursor_execute", count)

    addr_qs = [s for s in statements if "addresses" in s]
    assert len(addr_qs) == 1, statements
    assert " IN " in addr_qs[0].upper()
    # 总查询与 IP 数无关：版本戳 1 条 + 台账 IN 1 条
    assert len(statements) <= 2, statements
    assert "台账" in out["203.0.113.1"] and "台账" in out["203.0.113.2"]
    assert out["203.0.113.3"] is None  # active 不算白名单
    assert "旧配置" in out["203.0.113.50"]
    assert "办公出口" in out["203.0.113.60"]
    assert out["203.0.113.99"] is None
    assert out["not-an-ip"] is None
    assert len(out) == 101  # 100 个 IP + 非法原文，重复已去重


def test_whitelist_cache_cross_process_version_stamp(tmp_path):
    """跨进程模拟：另一 engine/session 改库（不调失效函数），
    本进程下一次检查靠版本戳感知，不等 TTL。"""
    from sqlalchemy import create_engine, text
    from sqlalchemy.orm import sessionmaker

    from app.models.base import Base

    url = f"sqlite:///{tmp_path}/wl.db"
    eng_a = create_engine(url)   # 本进程
    eng_b = create_engine(url)   # 另一进程（独立连接池）
    Base.metadata.create_all(bind=eng_a, tables=[
        WhitelistEntry.__table__, SystemConfig.__table__,
        Address.__table__])
    a = sessionmaker(bind=eng_a)()
    b = sessionmaker(bind=eng_b)()
    wa.invalidate_whitelist_cache()
    try:
        def check(ip=PUB):
            # 新请求 = 新事务：结束上一读事务才能看到对方提交
            # （长事务内受隔离级别限制，见 README 一致性边界）
            a.rollback()
            return wa.whitelist_reason(a, ip)

        assert check() is None  # 预热缓存
        # 对方新增条目 -> 本进程立即感知
        b.add(WhitelistEntry(value=PUB, reason="对方添加",
                             created_by="other"))
        b.commit()
        assert "对方添加" in check()
        # 对方停用 -> 感知（启用数/updated_at 变化）
        entry = b.query(WhitelistEntry).first()
        entry.enabled = False
        b.commit()
        assert check() is None
        # 对方重新启用后删除 -> 感知（条数变化）
        entry.enabled = True
        b.commit()
        assert check()
        b.delete(entry)
        b.commit()
        assert check() is None
        # 对方改旧配置文本 -> 感知（旧配置行进版本戳）
        b.add(SystemConfig(key="auto_block_whitelist", value=PUB2,
                           group_name="auto_block"))
        b.commit()
        assert "旧配置" in check(PUB2)
        cfg = b.query(SystemConfig).filter(
            SystemConfig.key == "auto_block_whitelist").first()
        cfg.value = "9.9.9.9, 1.2.3.4"
        b.commit()
        assert check(PUB2) is None
        # 一致性边界：裸 SQL 改 value 且不动 updated_at/条数/
        # 启用数/值长度，版本戳看不见，TTL 内仍用旧快照；
        # TTL 到期（回拨缓存时间戳模拟）后重查感知。
        b.add(WhitelistEntry(value=PUB, created_by="other"))
        b.commit()
        assert check()
        b.execute(text(
            "UPDATE whitelist_entries SET value = '8.8.4.4'"))
        b.commit()
        assert check()  # 旧快照：仍以为 PUB 在白名单（TTL 边界内）
        assert check(PUB2) is None
        with wa._wl_cache_lock:
            for key, (ts, snap, bind, ver) in list(wa._wl_cache.items()):
                wa._wl_cache[key] = (
                    ts - wa._WL_CACHE_TTL - 1, snap, bind, ver)
        assert check() is None
        assert check(PUB2)
    finally:
        a.close()
        b.close()
        eng_a.dispose()
        eng_b.dispose()
        wa.invalidate_whitelist_cache()



def test_threat_score_v3_today_zero_not_zero_risk(db_session):
    """今日无攻击但未封+历史未处理告警：不是零风险。"""
    now = local_now().replace(hour=12, minute=0, second=0, microsecond=0)
    asset = DomainAsset(domain="example.com", asset_level="S1")
    db_session.add(asset)
    db_session.add(Address(ip_address=PUB, domain="example.com",
                           attack_count=100, severity="high",
                           end_time=now - timedelta(days=2)))
    db_session.add(Alert(title="高频攻击IP检测", content="攻击域名 example.com 100 次",
                         src_ip=PUB, severity="critical", status="pending",
                         created_at=now - timedelta(hours=48)))
    db_session.commit()
    t = wa.threat_score(db_session, asset, now=now)
    factors = {f["name"]: f for f in t["factors"]}
    assert len(t["factors"]) == 10
    assert sum(f["max"] or 0 for f in t["factors"]) == 100
    assert factors["当日攻击次数"]["score"] == 0
    assert factors["威胁情报可信度"]["value"] == "未覆盖"  # 未覆盖不计分
    assert t["max_score"] == 100
    assert factors["目标资产重要性及影响"]["value"] == "S1"
    assert factors["目标资产重要性及影响"]["score"] == 5
    assert factors["未封堵风险"]["score"] == 11  # high IP 应自动封堵未封
    # Critical 初始5，48h 半衰期 -> 2.5
    assert factors["历史告警继承"]["score"] == 3  # V3 Critical6 半衰减
    assert t["score"] > 20  # 未封11+IP2.2+历史3+重要性5


def test_threat_score_alert_inherit_resolved_and_old_zero(db_session):
    now = local_now().replace(hour=12, minute=0, second=0, microsecond=0)
    asset = DomainAsset(domain="example.com", asset_level="S5")
    db_session.add(asset)
    db_session.add(Alert(title="x", content="example.com", src_ip=PUB,
                         severity="critical", status="resolved",
                         created_at=now - timedelta(hours=1)))
    db_session.add(Alert(title="x", content="example.com", src_ip=PUB2,
                         severity="critical", status="pending",
                         created_at=now - timedelta(days=8)))
    db_session.commit()
    t = wa.threat_score(db_session, asset, now=now)
    factors = {f["name"]: f for f in t["factors"]}
    assert factors["历史告警继承"]["score"] == 0
    assert factors["目标资产重要性及影响"]["value"] == "S5·无攻击活动"
    assert t["score"] == 0


def test_threat_score_today_segments(db_session):
    now = local_now().replace(hour=12, minute=0, second=0, microsecond=0)
    asset = DomainAsset(domain="example.com")
    db_session.add(asset)
    db_session.add(Address(ip_address=PUB, domain="example.com",
                           attack_count=70, severity="medium",
                           end_time=now - timedelta(days=1)))
    db_session.add(Address(ip_address=PUB2, domain="www.example.com",
                           attack_count=500, severity="critical",
                           end_time=now - timedelta(minutes=30)))
    db_session.commit()
    t = wa.threat_score(db_session, asset, now=now)
    factors = {f["name"]: f for f in t["factors"]}
    assert factors["当日攻击次数"]["score"] == 23.52  # 500 分段（V3 28分制）
    assert factors["攻击严重程度"]["score"] == 9.07  # 单个 critical IP 不满格
    assert factors["最近攻击时间"]["score"] == 8.8  # 30分钟前
    assert factors["攻击趋势（今日 vs 过去7天去峰日均）"]["max"] == 6
