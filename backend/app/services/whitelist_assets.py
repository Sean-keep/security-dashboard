"""白名单 + 域名资产 + 资产威胁评分。

白名单统一数据源 = whitelist_entries 表；旧设置页文本白名单
（system_config.auto_block_whitelist）与地址台账 status=whitelist
在读取时兼容合并，并可一键迁移进新表（sync_legacy_whitelist，
幂等）。封堵前检查只走 whitelist_reason() 一处。

资产匹配：攻击域名后缀匹配资产主域名（子域名自动归属），
最长匹配优先。资产外域名/资产禁用自动封堵时，自动封堵跳过
（只告警），手动封堵不受资产限制（界面提示非资产域名）。

主域名识别（registrable_domain）：内置 Public Suffix List 子集
（_PUBLIC_SUFFIXES，含 co.nz/com.cn/co.uk 等多段公共后缀与常见
私有后缀如 github.io），资产自动发现、子域名匹配、威胁评分归属
统一走它。为什么不引 publicsuffix2/tldextract：离线/裸机部署下
新依赖要进 requirements+pyproject 双处锁定、镜像重装，且
tldextract 默认会联网刷新后缀表；内置子集零依赖、行为可测。
代价：不是完整 PSL，未收录的多段公共后缀会退回「取最后两段」。
更新方式：对照 https://publicsuffix.org/list/ 的 ICANN 段，
把业务实际出现的 ccTLD 二级后缀补进 _PUBLIC_SUFFIXES 并加
test_whitelist_assets.py 用例；不要联网自动拉取。

威胁评分 0-100 九维（北京时间自然日，每日清零重算）：
  当日攻击次数    20 分（分段 0/3/6/10/14/17/19/20）
  近7天独立 IP    10 分（分段 0/2/4/6/8/10）
  攻击来源威胁    10 分（无威胁情报源时 0 分并明示）
  攻击严重程度    15 分（Critical15/High11/Medium7/Low3 封顶）
  最近攻击时间    10 分（1h10/3h8/6h6/12h4/24h2/>24h0）
  未封堵风险      10 分（未封比例分段）
  攻击趋势         5 分（今日 vs 过去7天日均，不含今日）
  目标资产重要性  10 分（S1=10/S2=8/S3=6/S4=3/S5=1，固定不随攻击变）
  历史告警继承    10 分（未解决告警初始 Critical10/High8/Medium5/Low2，
                          48h 半衰期衰减，已解决归零，超7天 0）
历史只占 10 分不长期主导；今日无攻击但未封+历史未处理不是零风险。
口径定性：**风险参考分**，不是精确攻击事件统计。数据来自
addresses 台账（attack_count/severity/end_time）与 blocklist
台账；台账按「IP+日」累加 attack_count、域名只留最新一次、
end_time 只留最近一次，跨域名/跨时段归属本身是近似的，
API 以 score_label/score_note 明示。无数据 = 0 分低威胁。
**白名单 IP（自己人/误报源）的攻击次数与分值一律不计**：
次数、独立 IP、最高严重程度、最近攻击、未封比例全部排除
白名单命中（含 CIDR、旧配置、地址台账标记，过期条目不排除），
资产列表/详情/Dashboard 共用同一聚合入口，口径天然一致。
性能：threat_scores() 批量版固定数条聚合 SQL（域名筛选与
24h/7d 聚合下推数据库），资产列表与 Dashboard 共用；
threat_score() 单资产版是它的薄封装，禁止再全表扫描。
"""
from __future__ import annotations

import ipaddress
import math
import re
import threading
import time
from datetime import timedelta
from typing import Optional

from sqlalchemy import case, func, literal, or_, select, union_all
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.models.address import Address
from app.models.alert import Alert
from app.models.asset import DomainAsset
from app.models.blocklist import BlocklistEntry
from app.models.config import SystemConfig
from app.models.whitelist import WhitelistEntry
from app.utils.timezone import local_now

logger = get_logger(__name__)

LEGACY_WHITELIST_KEY = "auto_block_whitelist"
_SEVERITY_SCORE = {"critical": 15, "high": 11, "medium": 7, "low": 3}
_ASSET_LEVEL_SCORE = {"S1": 10, "S2": 8, "S3": 6, "S4": 3, "S5": 1}
_ALERT_INHERIT_BASE = {"critical": 10, "high": 8, "medium": 5, "low": 2}
_SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


# ── 白名单 ────────────────────────────────────────────────────────────

def normalize_whitelist_value(raw) -> Optional[str]:
    """IP/CIDR 归一化；不合法返回 None。"""
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        if "/" in text:
            return str(ipaddress.ip_network(text, strict=False))
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _value_matches(value: str, ip) -> bool:
    try:
        if "/" in value:
            return ip in ipaddress.ip_network(value, strict=False)
        return ip == ipaddress.ip_address(value)
    except ValueError:
        return False


# 进程级白名单缓存：封堵检查高频，逐 IP 全表查+逐条解析 CIDR
# 是浪费。缓存只存解析后的网段（v4/v6 分开）。一致性三层：
# 1) 本进程增删改经 invalidate_whitelist_cache() 主动失效
#    （API 层 commit 后调用），立即生效；
# 2) 跨进程（多 worker/另一实例改库）：每次命中缓存前先查一次
#    DB 版本戳（_whitelist_version，一条 UNION 聚合轻查询：
#    白名单表 count/max(updated_at)/max(id)/启用数 + 旧配置行
#    id/updated_at/值长度），版本变了即失效重查——正常经
#    ORM/API 的增删改/启停都会动这些量，下一次检查即感知，
#    不等 TTL。代价：每次检查多一条轻查询（白名单表小、
#    旧配置走 key 唯一索引），换跨进程即时一致；
# 3) 短 TTL 兜底版本戳看不见的变更：绕过 ORM 的裸 SQL 改
#    value/expires_at 且不动 updated_at、条数/启用数/值长度
#    也不变时，最迟 TTL 后重查。白名单是安全边界：失效宁可
#    多查一次库，绝不长期用旧数据。地址台账 status=whitelist
#    不进缓存（单查/批量 IN 实时查），天然跨进程一致。
# 按 engine id 分桶，测试多库不串。
_WL_CACHE_TTL = 5.0
_wl_cache_lock = threading.Lock()
_wl_cache = {}


def invalidate_whitelist_cache():
    """白名单增删改后调用：下一次检查立即重查库，实时生效。"""
    with _wl_cache_lock:
        _wl_cache.clear()


def _parse_entry(value):
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None
    return net


def _whitelist_version(db: Session):
    """DB 版本戳：一条 UNION 轻查询覆盖快照的两个数据源。

    白名单表取 count/max(updated_at)/max(id)/启用数（增、删、
    改、启停至少动其一；max(id) 兜同秒删+增条数不变），旧配置
    行取 id/updated_at/值长度（行不存在则无此行，本身即版本
    差异）。看不见的变更（裸 SQL 改 value 且不动 updated_at
    等）由 TTL 兜底，边界见缓存注释与 README。
    """
    wl = select(
        literal("wl"),
        func.count(WhitelistEntry.id),
        func.max(WhitelistEntry.updated_at),
        func.max(WhitelistEntry.id),
        func.coalesce(func.sum(case(
            (WhitelistEntry.enabled.is_(True), 1), else_=0)), 0),
    )
    cfg = select(
        literal("cfg"),
        SystemConfig.id,
        SystemConfig.updated_at,
        func.coalesce(func.length(SystemConfig.__table__.c.value), 0),
        literal(0),
    ).where(SystemConfig.key == LEGACY_WHITELIST_KEY)
    rows = db.execute(union_all(wl, cfg)).all()
    # updated_at 转 str：MySQL/SQLite 返回类型不一，统一可比
    return tuple(sorted(
        (src, cnt, str(upd), extra, enabled)
        for src, cnt, upd, extra, enabled in rows))


def _whitelist_snapshot(db: Session):
    """(v4条目, v6条目, 旧配置条目)；条目=(网段, 原文, 原因, 到期)。"""
    key = id(db.get_bind())
    now_mono = time.monotonic()
    with _wl_cache_lock:
        hit = _wl_cache.get(key)
    if hit and now_mono - hit[0] < _WL_CACHE_TTL:
        # 跨进程校验：版本戳没变才用缓存，变了落到下面重查
        if _whitelist_version(db) == hit[3]:
            return hit[1]
    # 版本戳在装载前取：装载期间的并发变更只会让下一次校验
    # 发现版本不同而多重查一次，不会把新版本戳配上旧快照
    version = _whitelist_version(db)
    v4, v6, legacy = [], [], []
    rows = (db.query(WhitelistEntry.value, WhitelistEntry.reason,
                     WhitelistEntry.expires_at)
            .filter(WhitelistEntry.enabled.is_(True)).all())
    for value, reason, expires_at in rows:
        net = _parse_entry(value)
        if net is None:
            continue
        (v4 if net.version == 4 else v6).append(
            (net, value, reason, expires_at))
    cfg = db.query(SystemConfig).filter(
        SystemConfig.key == LEGACY_WHITELIST_KEY).first()
    if cfg and cfg.value:
        for item in str(cfg.value).replace(",", "\n").splitlines():
            item = item.strip()
            net = _parse_entry(item) if item else None
            if net is not None:
                legacy.append((net, item))
    snap = (v4, v6, legacy)
    with _wl_cache_lock:
        # 持有 bind 引用防 id 复用串到别的库
        _wl_cache[key] = (now_mono, snap, db.get_bind(), version)
    return snap


def _parse_ip(ip):
    try:
        return ip if isinstance(ip, (ipaddress.IPv4Address,
                                     ipaddress.IPv6Address)) \
            else ipaddress.ip_address(str(ip))
    except ValueError:
        return None


def _snapshot_reason(snap, ip, addr, now) -> Optional[str]:
    """独立白名单表 + 旧配置文本匹配（内存，不查库）。"""
    v4, v6, legacy = snap
    for net, value, reason, expires_at in (v4 if addr.version == 4 else v6):
        if expires_at and expires_at <= now:
            continue  # 过期自动失效（到期判断不进缓存，每次现算）
        if addr in net:
            return (f"{ip} 在封堵白名单（{value}"
                    + (f"，{reason}" if reason else "")
                    + "）内，永不封堵")
    # 兼容旧设置页文本白名单（未迁移前同样生效）
    for net, item in legacy:
        if net.version == addr.version and addr in net:
            return f"{ip} 在封堵白名单（{item}，旧配置）内，永不封堵"
    return None


# 台账 IN 查询分片：单片占位符数封顶，避免超大批量撞参数上限；
# 常规批量（地址列表一页/100 个）一片即一次查询。
_ADDRESS_IN_CHUNK = 500


def _address_whitelist_hits(db: Session, ip_texts) -> set:
    """地址台账 status=whitelist 批量查：一次 IN（分片）转集合。

    不缓存、实时查，天然跨进程一致。只取 ip_address 一列。
    """
    texts = sorted(set(ip_texts))
    hits = set()
    for i in range(0, len(texts), _ADDRESS_IN_CHUNK):
        chunk = texts[i:i + _ADDRESS_IN_CHUNK]
        hits.update(
            row[0] for row in db.query(Address.ip_address)
            .filter(Address.ip_address.in_(chunk),
                    Address.status == "whitelist").distinct().all())
    return hits


def whitelist_reason(db: Session, ip) -> Optional[str]:
    """IP 在白名单内返回原因文案，否则 None。统一检查入口。"""
    return whitelist_reasons(db, [ip])[str(ip)]


def whitelist_reasons(db: Session, ips) -> dict:
    """批量白名单检查：{ip原文: 原因或None}。

    IP 先按归一化地址去重（同一 IP 的不同写法只查一次，
    结果仍按每个原文回填）；独立白名单/旧配置共用一份缓存
    快照内存匹配；未命中的再对地址台账做一次 IN 查询转集合
    内存匹配，禁止逐 IP 查 Address。查询数与 IP 数无关：
    版本戳 1 条 + 台账 IN 1 条（快照冷装载另加 2 条）。
    """
    # 原文 -> 解析后地址（非法 IP 直接 None，不查库）
    parsed = {}
    for ip in ips:
        text = str(ip)
        if text not in parsed:
            parsed[text] = _parse_ip(ip)
    result = {text: None for text in parsed}
    # 归一化地址 -> 原文列表（去重主体）
    by_addr = {}
    for text, addr in parsed.items():
        if addr is not None:
            by_addr.setdefault(addr, []).append(text)
    if not by_addr:
        return result
    now = local_now()
    snap = _whitelist_snapshot(db)
    pending = {}  # addr -> 原文列表（快照未命中，待查台账）
    for addr, texts in by_addr.items():
        reason = _snapshot_reason(snap, texts[0], addr, now)
        if reason is None:
            pending[addr] = texts
        else:
            result[texts[0]] = reason
            # 原因文案带 IP 原文，其余写法分别生成（纯内存）
            for text in texts[1:]:
                result[text] = _snapshot_reason(snap, text, addr, now)
    if pending:
        # 台账里存的可能是原文写法也可能是归一化写法，两种都查
        forms = [form for addr, texts in pending.items()
                 for form in (*texts, str(addr))]
        hits = _address_whitelist_hits(db, forms)
        for addr, texts in pending.items():
            for text in texts:
                if text in hits or str(addr) in hits:
                    result[text] = (f"{text} 在攻击地址台账中标记为"
                                    "白名单，永不封堵")
    return result


def whitelist_matcher(db: Session, now=None):
    """批量布尔匹配器：ip -> 是否白名单命中（含 CIDR/旧配置/台账标记）。

    与 whitelist_reason 同口径（过期条目不命中），但只回布尔、
    共用一份缓存快照，台账标记一次查齐，供评分聚合逐行过滤，
    避免逐 IP 查库。结果按 IP 原文缓存，同一 IP 只解析一次。
    """
    now = now or local_now()
    v4, v6, legacy = _whitelist_snapshot(db)
    marked = {r[0] for r in db.query(Address.ip_address)
              .filter(Address.status == "whitelist").distinct().all()}
    cache = {}

    def matches(ip) -> bool:
        text = str(ip or "")
        if text in cache:
            return cache[text]
        hit = text in marked
        if not hit:
            try:
                addr = ipaddress.ip_address(text)
            except ValueError:
                addr = None
            if addr is not None:
                for net, _value, _reason, expires_at in (
                        v4 if addr.version == 4 else v6):
                    if expires_at and expires_at <= now:
                        continue
                    if addr in net:
                        hit = True
                        break
                if not hit:
                    hit = any(net.version == addr.version and addr in net
                              for net, _item in legacy)
        cache[text] = hit
        return hit

    return matches


def sync_legacy_whitelist(db: Session, operator="") -> dict:
    """把旧文本白名单 + 地址台账白名单迁移进新表（幂等，按 value 去重）。"""
    existing = {r.value for r in db.query(WhitelistEntry).all()}
    added = 0
    cfg = db.query(SystemConfig).filter(
        SystemConfig.key == LEGACY_WHITELIST_KEY).first()
    if cfg and cfg.value:
        for item in str(cfg.value).replace(",", "\n").splitlines():
            value = normalize_whitelist_value(item)
            if value and value not in existing:
                db.add(WhitelistEntry(
                    value=value, reason="由旧设置页白名单迁移",
                    created_by=operator or "system",
                    source="legacy_config"))
                existing.add(value)
                added += 1
    for addr in (db.query(Address)
                 .filter(Address.status == "whitelist").all()):
        value = normalize_whitelist_value(addr.ip_address)
        if value and value not in existing:
            db.add(WhitelistEntry(
                value=value, reason="由地址台账白名单标记迁移",
                created_by=operator or "system", source="legacy_address"))
            existing.add(value)
            added += 1
    db.commit()
    invalidate_whitelist_cache()
    return {"added": added, "total": len(existing)}


# ── 资产 ──────────────────────────────────────────────────────────────

# 内置 Public Suffix List 子集（更新方式见模块 docstring）。
# 只收「多段公共后缀」：单段 TLD（com/net/org/…）默认即公共后缀，
# registrable domain 取其左侧一段。example.co.nz 的公共后缀是
# co.nz，主域名是 example.co.nz，绝不能识别成 co.nz。
_PUBLIC_SUFFIXES = frozenset("""
ac.ae co.ae com.ae gov.ae mil.ae net.ae org.ae sch.ae
com.af edu.af gov.af net.af org.af
com.ag net.ag org.ag
com.ai net.ai off.ai org.ai
com.al edu.al gov.al net.al org.al
com.am co.am net.am org.am
com.ar edu.ar gob.ar int.ar mil.ar net.ar org.ar tur.ar
ac.at co.at gv.at or.at
asn.au com.au edu.au gov.au id.au net.au org.au
ac.az com.az edu.az gov.az info.az int.az mil.az name.az net.az org.az pp.az pro.az
com.bb edu.bb gov.bb net.bb org.bb
ac.bd com.bd edu.bd gov.bd info.bd mil.bd net.bd org.bd tv.bd
ac.be
com.bh biz.bh cc.bh edu.bh gov.bh info.bh me.bh net.bh org.bh
com.bn edu.bn gov.bn net.bn org.bn
com.bo edu.bo gob.bo int.bo mil.bo net.bo org.bo tv.bo
com.br art.br edu.br gov.br mil.br net.br org.br
com.bs edu.bs gov.bs net.bs org.bs
com.bt edu.bt gov.bt net.bt org.bt
ac.bw co.bw gov.bw org.bw
com.by gov.by mil.by
com.bz edu.bz gov.bz net.bz org.bz
ab.ca bc.ca gc.ca mb.ca nb.ca nf.ca nl.ca ns.ca nt.ca nu.ca on.ca pe.ca qc.ca sk.ca yt.ca
ac.cd com.cd edu.cd gov.cd net.cd org.cd
co.ck edu.ck gov.ck net.ck org.ck
gob.cl gov.cl mil.cl
ac.cn com.cn edu.cn gov.cn mil.cn net.cn org.cn
ah.cn bj.cn cq.cn fj.cn gd.cn gs.cn gx.cn gz.cn ha.cn hb.cn he.cn hi.cn
hl.cn hn.cn jl.cn js.cn jx.cn ln.cn nm.cn nx.cn qh.cn sc.cn sd.cn sh.cn
sn.cn sx.cn tj.cn xj.cn xz.cn yn.cn zj.cn hk.cn mo.cn tw.cn
com.co edu.co gov.co mil.co net.co nom.co org.co
ac.cr co.cr ed.cr fi.cr go.cr or.cr sa.cr
com.cu edu.cu gov.cu inf.cu net.cu org.cu
ac.cy biz.cy com.cy ekloges.cy gov.cy ltd.cy name.cy net.cy org.cy parliament.cy press.cy pro.cy
com.do edu.do gob.do gov.do mil.do net.do org.do web.do
com.dz art.dz asso.dz com.dz edu.dz gov.dz net.dz org.dz pol.dz soc.dz
com.ec edu.ec fin.ec gob.ec gov.ec info.ec med.ec mil.ec net.ec org.ec pro.ec
com.eg edu.eg eun.eg gov.eg mil.eg net.eg org.eg sci.eg
com.et biz.et com.et edu.et gov.et info.et mil.et name.et net.et org.et
com.fj ac.fj edu.fj gov.fj net.fj org.fj school.fj
asso.fr com.fr gouv.fr nom.fr prd.fr presse.fr
com.ge edu.ge gov.ge mil.ge net.ge org.ge pvt.ge
com.gh com.gh edu.gh gov.gh mil.gh net.gh org.gh
com.gi edu.gi gov.gi ltd.gi mod.gi net.gi org.gi
com.gr edu.gr gov.gr net.gr org.gr
com.gt edu.gt gob.gt ind.gt mil.gt net.gt org.gt
com.hk edu.hk gov.hk idv.hk net.hk org.hk
com.hn edu.hn gob.hn net.hn org.hn
com.hr from.hr iz.hr name.hr
co.hu info.hu org.hu priv.hu sport.hu tm.hu
ac.id biz.id co.id desa.id go.id mil.id my.id net.id or.id sch.id web.id
ac.ie gov.ie
ac.il co.il gov.il idf.il k12.il muni.il net.il org.il
ac.in co.in com.in edu.in firm.in gen.in gov.in ind.in net.in org.in res.in
ac.ir co.ir gov.ir id.ir net.ir org.ir sch.ir
com.iq edu.iq gov.iq mil.iq net.iq org.iq
com.jm edu.jm gov.jm net.jm org.jm
com.jo edu.jo gov.jo mil.jo net.jo org.jo sch.jo
ac.jp ad.jp co.jp ed.jp go.jp gr.jp lg.jp ne.jp or.jp
ac.ke co.ke go.ke info.ke me.ke mobi.ke ne.ke or.ke sc.ke
com.kh edu.kh gov.kh mil.kh net.kh org.kh per.kh
com.kw edu.kw gov.kw net.kw org.kw
com.kz edu.kz gov.kz mil.kz net.kz org.kz
com.la c.la edu.la gov.la net.la org.la per.la
com.lb edu.lb gov.lb net.lb org.lb
com.lk ac.lk edu.lk gov.lk int.lk net.lk org.lk sch.lk soc.lk web.lk
com.lr edu.lr gov.lr net.lr org.lr
com.ly edu.ly gov.ly id.ly med.ly net.ly org.ly plc.ly sch.ly
com.ma ac.ma gov.ma net.ma org.ma press.ma
com.md info.md
com.mm edu.mm gov.mm net.mm org.mm per.mm
com.mt edu.mt gov.mt net.mt org.mt
com.mx edu.mx gob.mx net.mx org.mx
com.my edu.my gov.my mil.my name.my net.my org.my
com.ng edu.ng gov.ng mobi.ng name.ng net.ng org.ng sch.ng
com.ni ac.ni co.ni com.ni edu.ni gob.ni mil.ni net.ni nom.ni org.ni
ac.nz co.nz geek.nz gen.nz govt.nz health.nz kiwi.nz maori.nz mil.nz net.nz org.nz parliament.nz school.nz
com.om ac.om co.om com.om edu.om gov.om med.om museum.om net.om org.om pro.om sch.om
com.pa ac.pa com.pa edu.pa gob.pa net.pa org.pa sld.pa
com.pe edu.pe gob.pe mil.pe net.pe nom.pe org.pe
com.pg edu.pg gov.pg mil.pg net.pg org.pg
com.ph edu.ph gov.ph i.ph mil.ph net.ph org.ph
com.pk biz.pk edu.pk fam.pk gov.pk net.pk org.pk web.pk
biz.pl com.pl edu.pl gov.pl info.pl net.pl org.pl
com.pt edu.pt gov.pt int.pt net.pt nome.pt org.pt publ.pt
com.py edu.py gov.py mil.py net.py org.py
com.qa edu.qa gov.qa mil.qa net.qa org.qa sch.qa
arts.ro com.ro firm.ro info.ro nom.ro nt.ro org.ro store.ro tm.ro www.ro
ac.ru com.ru net.org.ru net.ru org.ru pp.ru
com.sa edu.sa gov.sa med.sa net.sa org.sa pub.sa sch.sa
com.sg edu.sg gov.sg net.sg org.sg per.sg
ac.th co.th go.th in.th mi.th net.th or.th
com.tr bel.tr biz.tr com.tr edu.tr gov.tr info.tr k12.tr mil.tr name.tr net.tr org.tr
com.tt biz.tt co.tt com.tt edu.tt gov.tt info.tt name.tt net.tt org.tt pro.tt
com.tw club.tw ebiz.tw edu.tw game.tw gov.tw idv.tw net.tw org.tw
ac.tz co.tz go.tz hotel.tz info.tz me.tz mil.tz mobi.tz ne.tz or.tz tv.tz
com.ua edu.ua gov.ua in.ua net.ua org.ua
ac.ug co.ug go.ug ne.ug or.ug org.ug sc.ug
ac.uk co.uk gov.uk ltd.uk me.uk net.uk nhs.uk org.uk plc.uk police.uk sch.uk
com.uy edu.uy gub.uy mil.uy net.uy org.uy
com.uz co.uz com.uz edu.uz gov.uz net.uz org.uz
com.ve co.ve com.ve edu.ve gob.ve info.ve mil.ve net.ve org.ve web.ve
biz.vn com.vn edu.vn gov.vn health.vn info.vn name.vn net.vn org.vn pro.vn
co.za ac.za edu.za gov.za mil.za net.za org.za web.za
ac.zm co.zm com.zm edu.zm gov.zm net.zm org.zm sch.zm
ac.zw co.zw gov.zw org.zw
github.io gitlab.io herokuapp.com appspot.com blogspot.com wordpress.com
s3.amazonaws.com cloudfront.net azurewebsites.net netlify.app vercel.app
pages.dev workers.dev r2.dev firebaseapp.com web.app fly.dev deno.dev
""".split())

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")


def registrable_domain(host: str) -> str:
    """攻击域名 -> 主域名（www.a.example.co.nz -> example.co.nz）。

    统一入口：资产自动发现、子域名匹配、威胁评分归属都以它为准。
    IP、纯公共后缀（co.nz 本身）、单段、非法标签一律返回 ""，
    调用方据此判定「无主域名」，不拿 IP/备注当资产。
    """
    text = str(host or "").strip().lower()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/")[0].split("?")[0].split("#")[0]
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    if text.startswith("["):
        return ""  # IPv6 字面量
    if ":" in text:
        text = text.split(":", 1)[0]
    text = text.rstrip(".")
    try:
        ipaddress.ip_address(text)
        return ""
    except ValueError:
        pass
    parts = text.split(".")
    if len(parts) < 2 or any(not _LABEL_RE.match(p) for p in parts):
        return ""
    if parts[-1].isdigit():
        return ""  # 形如 1.2.3.999 的残缺 IP，不是域名
    # 最长公共后缀匹配（子集里最长 3 段，如 net.org.ru）
    for n in (3, 2):
        if len(parts) > n and ".".join(parts[-n:]) in _PUBLIC_SUFFIXES:
            return ".".join(parts[-(n + 1):])
    if ".".join(parts[-2:]) in _PUBLIC_SUFFIXES or len(parts) == 2:
        # host 本身就是公共后缀（co.nz）或只有两段：
        # 前者无主域名，后者本身即主域名（example.com）
        return "" if ".".join(parts) in _PUBLIC_SUFFIXES else text
    return ".".join(parts[-2:])


def _host_matches(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def _asset_for_host(host: str, assets):
    """host -> 资产（后缀匹配，最长主域名优先）；assets 预排序。"""
    for asset in assets:
        if _host_matches(host, asset.domain.lower()):
            return asset
    return None


def _sorted_assets(assets):
    return sorted(assets, key=lambda a: len(a.domain or ""), reverse=True)


def discover_asset(db: Session, domain: str, commit: bool = False):
    """新攻击域名自动识别进资产：待确认、自动封堵关。

    子域名归属已有主域名（含停用资产）不重复建；空/非法域名不建；
    并发同域名靠 domain 唯一键兜底，只建一条。返回资产或 None。
    """
    from app.services.auto_block import normalize_domain
    host = normalize_domain(domain)
    main = registrable_domain(host)
    if not main:
        return None
    existing = _asset_for_host(host, _sorted_assets(
        db.query(DomainAsset).all()))
    if existing is not None:
        return existing
    asset = DomainAsset(
        domain=main, allow_auto_block=False, enabled=True,
        source="auto_discovered", confirmed=False,
        created_by="system", remark="由攻击域名自动识别，待确认")
    # SAVEPOINT 隔离插入：并发唯一键冲突只回滚这一条，
    # 不动调用方 Session 里其他未提交业务数据；提交由最外层
    # 业务统一控制（commit 参数仅兼容旧调用，True 时才提交）。
    try:
        with db.begin_nested():
            db.add(asset)
            db.flush()
    except IntegrityError:
        return db.query(DomainAsset).filter(
            DomainAsset.domain == main).first()
    logger.info("auto-discovered domain asset %s (pending confirm)", main)
    if commit:
        db.commit()
    return asset


def match_asset(db: Session, domain: str) -> Optional[DomainAsset]:
    """攻击域名 → 资产（后缀匹配，最长主域名优先）。"""
    host = str(domain or "").strip().lower().rstrip(".")
    if not host or not registrable_domain(host):
        return None
    return _asset_for_host(host, _sorted_assets(
        db.query(DomainAsset).filter(DomainAsset.enabled.is_(True)).all()))


def asset_auto_block_reason(db: Session, domain: str) -> Optional[str]:
    """自动封堵的资产闸：None=可自动封，否则跳过原因。

    兼容存量：一个资产都没登记时不启用资产闸（行为与旧版一致）；
    登记了资产后，资产外域名只告警不自动封。
    域名为空不走资产闸（CF 本就不下发，GCP/脚本按旧行为）。
    """
    host = str(domain or "").strip().lower()
    if not host:
        return None
    if db.query(DomainAsset).filter(
            DomainAsset.enabled.is_(True)).count() == 0:
        return None
    asset = match_asset(db, host)
    if asset is None:
        return f"攻击域名 {host} 不在资产内，只告警不自动封堵"
    if not asset.confirmed:
        return (f"资产 {asset.domain} 为自动识别待确认，"
                "只告警不自动封堵（资产页确认后可开启）")
    if not asset.allow_auto_block:
        return f"资产 {asset.domain} 未开启自动封堵，只告警"
    return None


# ── 威胁评分（风险参考分，批量聚合） ──────────────────────────────────

SCORE_LABEL = "风险参考分"
SCORE_NOTE = ("九维评分：当日攻击20+近7天独立IP10+攻击来源威胁10+严重程度15+"
              "最近攻击10+未封堵风险10+攻击趋势5+资产重要性10+历史告警继承10。"
              "每日清零重算，历史只占10分；攻击来源威胁暂无情报源记0分。"
              "白名单IP不计，非逐事件精确统计，仅供风险排序参考")


def _like_escape(text: str) -> str:
    return (text.replace("\\", "\\\\").replace("%", "\\%")
            .replace("_", "\\_"))


def _domain_filter(column, domains):
    """域名 = 资产主域名 或其子域名，下推 SQL（不拉全表回 Python）。

    MySQL utf8mb4_unicode_ci 下 =/LIKE 本就大小写不敏感且等值分支
    可走 (domain, end_time) 索引；台账域名入库时已归一化小写。
    """
    conds = [column.in_(domains)]
    conds += [column.like("%." + _like_escape(d), escape="\\")
              for d in domains]
    return or_(*conds)


def _asset_key(asset):
    return asset.id if getattr(asset, "id", None) is not None else asset.domain


def threat_scores(db: Session, assets, now=None) -> dict:
    """批量威胁评分：任意资产数固定数条聚合 SQL（白名单快照共用）。

    返回 {asset.id（未落库时 domain）: 评分 dict}，与 threat_score
    同形状。资产列表与 Dashboard 共用这一批聚合，禁止逐资产查表。
    """
    assets = list(assets)
    if not assets:
        return {}
    now = now or local_now()
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    history_start = today_start - timedelta(days=7)
    ordered = _sorted_assets(assets)
    domains = sorted({a.domain.lower() for a in assets if a.domain})
    # 每资产原始量：24h/前6天次数、7d IP 集、最高严重度、最近攻击、
    # 已封 IP 集。域名->资产归属在 Python 做（行数已被 SQL 聚合压到
    # 「域名×IP」粒度），归属规则与 match_asset 同一后缀最长匹配。
    raw = {_asset_key(a): {"count_today": 0, "count_history": 0, "ips": set(),
                            "sev_rank": -1, "last": None, "blocked": set(),
                            "asset_level": getattr(a, "asset_level", None) or "S3",
                            "alert_inherit": 0.0, "alert_count": 0}
           for a in assets}
    if not domains:
        return {k: _score_from_raw(v, now, today_start, history_start)
                for k, v in raw.items()}
    # 白名单 IP 的攻击不计次数与分值（自己人/误报源）
    is_whitelisted = whitelist_matcher(db, now=now)
    owner_cache = {}

    def owner(host):
        host = (host or "").lower()
        if host not in owner_cache:
            asset = _asset_for_host(host, ordered) if host else None
            owner_cache[host] = _asset_key(asset) if asset else None
        return owner_cache[host]

    sev_rank = case(
        (Address.severity == "critical", 3),
        (Address.severity == "high", 2),
        (Address.severity == "medium", 1),
        (Address.severity == "low", 0),
        else_=-1)  # 未知严重度不计分，与旧口径一致
    # 1) 今日+前7d 按 (域名, IP) 聚合：今日/历史次数与最高严重度下推数据库
    rows = (db.query(
                Address.domain, Address.ip_address,
                func.coalesce(func.sum(case(
                    (Address.end_time >= today_start, Address.attack_count),
                    else_=0)), 0),
                func.coalesce(func.sum(case(
                    (Address.end_time < today_start, Address.attack_count),
                    else_=0)), 0),
                func.max(sev_rank))
            .filter(Address.end_time >= history_start,
                    _domain_filter(Address.domain, domains))
            .group_by(Address.domain, Address.ip_address)
            .all())
    for domain, ip, c24, cprev, rank in rows:
        if ip and is_whitelisted(ip):
            continue
        key = owner(domain)
        if key is None:
            continue
        r = raw[key]
        r["count_today"] += int(c24 or 0)
        r["count_history"] += int(cprev or 0)
        if ip:
            r["ips"].add(ip)
        r["sev_rank"] = max(r["sev_rank"], int(rank or 0))
    # 2) 最近攻击时间（不限时段，保住「最近攻击」展示口径；
    #    按 IP 分组才能把白名单 IP 的最近攻击一并排除）
    for domain, ip, last in (
            db.query(Address.domain, Address.ip_address,
                     func.max(Address.end_time))
            .filter(_domain_filter(Address.domain, domains))
            .group_by(Address.domain, Address.ip_address).all()):
        if ip and is_whitelisted(ip):
            continue
        key = owner(domain)
        if (key is not None and last is not None
                and (raw[key]["last"] is None or last > raw[key]["last"])):
            raw[key]["last"] = last
    # 3) 活跃封堵 IP 批量查（只取 ip/domain 两列、去重）
    for ip, domain in (db.query(BlocklistEntry.ip, BlocklistEntry.domain)
                       .filter(BlocklistEntry.status == "active",
                               _domain_filter(BlocklistEntry.domain, domains))
                       .distinct().all()):
        if ip and is_whitelisted(ip):
            continue
        key = owner(domain)
        if key is not None and ip:
            raw[key]["blocked"].add(ip)
    # 4) 历史告警继承：未解决告警（pending/confirmed）48h 半衰期衰减，
    #    已解决归零、超7天0；按标题/内容含资产域名归属，白名单源不计。
    #    多条取衰减后最高一条封顶 10，不叠加刷分。
    for alert in (db.query(Alert)
                  .filter(Alert.status.in_(("pending", "confirmed")),
                          Alert.created_at >= now - timedelta(days=7))
                  .all()):
        if alert.src_ip and is_whitelisted(alert.src_ip):
            continue
        text = f"{alert.title or ''} {alert.content or ''}".lower()
        key = None
        for a in ordered:  # 最长域名优先
            if a.domain and a.domain.lower() in text:
                key = _asset_key(a)
                break
        if key is None:
            continue
        base = _ALERT_INHERIT_BASE.get((alert.severity or "").lower(), 0)
        if not base or not alert.created_at:
            continue
        age_h = max(0.0, (now - alert.created_at).total_seconds() / 3600)
        decayed = base * (0.5 ** (age_h / 48.0))
        raw[key]["alert_count"] += 1
        raw[key]["alert_inherit"] = max(raw[key]["alert_inherit"], decayed)
    return {k: _score_from_raw(v, now, today_start, history_start)
            for k, v in raw.items()}


def _segment(value, cuts):
    """分段计分：cuts=[(下限, 分), ...] 升序，取满足的最高档。"""
    score = 0
    for low, pts in cuts:
        if value >= low:
            score = pts
    return score


def _score_from_raw(r, now, today_start, history_start) -> dict:
    count_today = r["count_today"]
    count_history = r["count_history"]
    history_daily = count_history / 7.0
    ips_week = r["ips"]
    max_sev = next((s for s, rank in _SEVERITY_RANK.items()
                    if rank == r["sev_rank"]), None)
    last_attack = r["last"]
    blocked_ips = r["blocked"]
    unblocked_ratio = (
        len(ips_week - blocked_ips) / len(ips_week)) if ips_week else 0.0
    asset_level = r.get("asset_level") or "S3"
    alert_inherit = round(min(10.0, r.get("alert_inherit") or 0.0), 2)

    factors = []
    # 1. 当日攻击次数 20 分（分段，每日清零）
    s = _segment(count_today, [(1, 3), (10, 6), (50, 10), (200, 14),
                               (500, 17), (1000, 19), (5000, 20)])
    factors.append({"name": "当日攻击次数", "value": count_today,
                    "score": s, "max": 20})
    # 2. 近7天独立 IP 10 分（分段）
    s = _segment(len(ips_week), [(1, 2), (2, 4), (5, 6), (10, 8), (50, 10)])
    factors.append({"name": "近7天独立IP", "value": len(ips_week),
                    "score": s, "max": 10})
    # 3. 攻击来源威胁 10 分（暂无威胁情报源，0 分明示不编造）
    factors.append({"name": "攻击来源威胁", "value": "无威胁情报源",
                    "score": 0, "max": 10})
    # 4. 攻击严重程度 15 分（封顶）
    s = _SEVERITY_SCORE.get(max_sev, 0) if max_sev else 0
    factors.append({"name": "攻击严重程度", "value": max_sev or "无",
                    "score": s, "max": 15})
    # 5. 最近攻击时间 10 分
    if last_attack is None:
        s = 0
    else:
        age_h = (now - last_attack).total_seconds() / 3600
        s = (10 if age_h <= 1 else 8 if age_h <= 3 else 6 if age_h <= 6
             else 4 if age_h <= 12 else 2 if age_h <= 24 else 0)
    factors.append({
        "name": "最近攻击时间",
        "value": last_attack.strftime("%Y-%m-%d %H:%M:%S") if last_attack else "无",
        "score": s, "max": 10})
    # 6. 未封堵风险 10 分（未封比例分段）
    if not ips_week or unblocked_ratio == 0:
        s = 0
    elif unblocked_ratio <= 0.25:
        s = 2
    elif unblocked_ratio <= 0.5:
        s = 5
    elif unblocked_ratio <= 0.75:
        s = 8
    else:
        s = 10
    factors.append({"name": "未封堵风险",
                    "value": f"{unblocked_ratio:.0%}",
                    "score": s, "max": 10})
    # 7. 攻击趋势 5 分（今日 vs 过去7天日均，不含今日）
    if count_today == 0:
        s = 0
    elif history_daily <= 0:
        s = 5
    else:
        ratio = count_today / history_daily
        s = 5 if ratio >= 5 else 4 if ratio >= 3 else 3 if ratio >= 1.5 else 2 if ratio >= 1 else 1
    factors.append({"name": "攻击趋势（今日 vs 过去7天日均）",
                    "value": f"{count_today} vs {history_daily:.1f}",
                    "score": s, "max": 5})
    # 8. 目标资产重要性 10 分（固定，不随攻击变）
    s = _ASSET_LEVEL_SCORE.get(asset_level, 6)
    factors.append({"name": "目标资产重要性", "value": asset_level,
                    "score": s, "max": 10})
    # 9. 历史告警继承 10 分（未解决衰减，已解决归零，超7天0）
    factors.append({"name": "历史告警继承",
                    "value": f"未解决 {r.get('alert_count', 0)} 条",
                    "score": alert_inherit, "max": 10})

    total = round(min(100.0, sum(f["score"] for f in factors)), 2)
    level = ("严重" if total >= 75 else "高" if total >= 50
             else "中" if total >= 25 else "低")
    return {
        "score": total, "level": level, "factors": factors,
        "score_label": SCORE_LABEL, "score_note": SCORE_NOTE,
        "attack_count_today": count_today,
        "attack_count_history": count_history,
        "attack_count_24h": count_today,
        "attack_ips_7d": len(ips_week),
        "blocked_ips": len(blocked_ips & ips_week),
        "asset_level": asset_level,
        "last_attack_at": (last_attack.strftime("%Y-%m-%d %H:%M:%S")
                           if last_attack else ""),
    }

def threat_score(db: Session, asset: DomainAsset, now=None) -> dict:
    """单资产评分 = 批量版特例（同一聚合口径，不再全表扫描）。"""
    return threat_scores(db, [asset], now=now)[_asset_key(asset)]
