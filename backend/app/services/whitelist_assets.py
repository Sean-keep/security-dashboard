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

威胁评分 0-100（北京时间自然日；当日次数每日清零，
近7天=含今日共7个自然日滚动）：
  当日攻击次数    30 分（分段 0/5/10/16/22/25/28/30，
                          含历史继承降权匀出的 +5）
  近7天独立 IP    10 分（分段 0/2/4/6/8/10）
  攻击严重程度    15 分（按今日最高等级的独立 IP 数分段，
                          单条 Critical 只给 8 分，不满格）
  最近攻击时间    10 分（正在进行口径：≤10分钟10/≤30分钟8/
                          ≤1小时5/≤3小时3/≤6小时2/≤12小时1/>12小时0）
  未封堵风险      15 分（已确认恶意 IP 未封比例，手动待确认
                          pending 不计分母；资产未开启自动封堵时
                          按同一比例计分但最高一半 7.5 分——
                          没开自动封堵不等于没风险，但处置方式
                          是人工的，不按自动没跟上全额计）
  攻击请求获得200  5 分（辅助证据：今日告警原始日志样本中攻击
                          请求获得 200 且非根目录响应计数分段；
                          200 只说明获得成功响应，不等于确认
                          利用成功，无 WAF/应用证据不称攻击成功；
                          文档时间未知不计今日，样本上限见
                          _SUCCESS_SAMPLE_*，超限标截断）
  攻击趋势         5 分（今日次数 vs 过去7天去峰日均，
                          突然爆发才高分，持续高位与骤降区分）
  历史告警继承     5 分（今日之前未解决告警逐条按初始
                          Critical5/High4/Medium2.5/Low1 与
                          48h 半衰期衰减后取最高，不按条数累加，
                          昨日 Critical 不被今日 Low 覆盖；今日
                          告警进今日实时风险不重复继承，已解决/
                          误报归零，超7天 0）
  目标资产重要性  乘数（S1×1.10/S2×1.05/S3×1.00/S4×0.95/S5×0.90，
                          只影响综合风险分；威胁评分单独保留，
                          低等级资产的高危威胁不被乘数掩盖；
                          无攻击时基础分接近 0，不单独占分）
基础分满分 95，威胁评分按基础分归一到 100，综合风险分
= 威胁评分（归一后）×重要性乘数封顶 100（score 字段为综合风险分，
threat_score 字段为威胁评分）。历史只占 5 分
不长期主导；今日无攻击但未封+历史未处理不是零风险。
口径定性：**风险参考分**，不是精确攻击事件统计。数据来自
addresses 台账（attack_count/severity/start_time/end_time/created_at）、
address_domains IP↔多域名关联与 blocklist 台账；台账域名只留最新
一次，同一 IP 攻击多域名时独立 IP/严重程度/最近攻击/未封按关联
逐资产归属，攻击次数按 address_domain_daily 当日逐域名计数
归属（全时累计不再当权重，历史量级不偷今日份额；当日逐日行
只覆盖台账次数一部分时，未覆盖残差按当日合格关联均分；无
逐日行的存量日同样均分，不用累计比例。关联首次出现晚于该日
或最近攻击早于该日的域名不参与该日归属，未来关联不污染过去
窗口；各域名份额之和等于台账次数，份额守恒，单资产与批量
口径一致）。台账行跨零点拆日与写入语义对齐：按创建日建行、
跨零点首窗只记增量，拆段不早于创建日（昨日份额不与昨日行
重复计）；创建日前已结束的历史行按其区间拆。严重程度按
IP+资产+日归属：台账等级只归台账域名对应资产，告警等级优先
按告警明确域名归属（无明确域名且关联资产唯一才兜底，多资产
不凭 IP 传播），误报（false_positive）不计，已解决真实攻击
保留当日等级。attack_count_today 为自然日今日，
attack_count_24h 为滚动 24 小时，attack_count_history 为
过去7天不含今日，attack_count_7d 为含今日共7个自然日。
API 以 score_label/score_note
明示。无数据 = 0 分低威胁。
未封判定看封堵渠道作用域：GCP/脚本为 IP 级覆盖全部资产，
Cloudflare 只覆盖其域名本身及下级资产，子域封堵不算整资产已封；
active 但已到期或回查 abnormal/error 的不算已封。
封堵不涨分不变量：同数据仅新增封堵记录（含封堵建的
IP↔域名关联）时未封因子下降或不变、其他因子不变、总分
不涨——封堵建关联无攻击证据（次数0/无最近攻击时间），
不刷新最近攻击、不拉回近7天窗口、不分流攻击归属；
pending 只排除未封 IP，已封 IP 的 pending 不缩小分母。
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
import json
import math
import re
import threading
import time
from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy import and_, case, func, literal, or_, select, union_all
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.models.address import Address
from app.models.address_domain import AddressDomain, AddressDomainDaily
from app.models.alert import Alert
from app.models.asset import DomainAsset
from app.models.blocklist import BlocklistEntry
from app.models.config import SystemConfig
from app.models.whitelist import WhitelistEntry
from app.utils.timezone import local_now

logger = get_logger(__name__)

LEGACY_WHITELIST_KEY = "auto_block_whitelist"
# 严重程度按「今日该等级独立 IP 数」分段：单条不满格，
# 同等级 IP 越多越接近该等级上限（critical 8/11/13/15）。
_SEVERITY_SCORE = {
    "critical": [(1, 8), (2, 11), (5, 13), (10, 15)],
    "high": [(1, 6), (2, 8), (5, 10), (10, 11)],
    "medium": [(1, 4), (2, 5), (5, 6), (10, 7)],
    "low": [(1, 2), (2, 3)],
}
_ASSET_LEVEL_MULTIPLIER = {"S1": 1.10, "S2": 1.05, "S3": 1.00,
                           "S4": 0.95, "S5": 0.90}
_ALERT_INHERIT_BASE = {"critical": 5, "high": 4, "medium": 2.5, "low": 1}
_SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
_IMPORTANCE_TO_LEVEL = {"critical": "S1", "high": "S2",
                        "medium": "S3", "low": "S5"}
_LEVEL_TO_IMPORTANCE = {"S1": "critical", "S2": "high", "S3": "medium",
                        "S4": "low", "S5": "low"}


def effective_asset_level(asset=None, asset_level=None,
                          importance=None) -> str:
    """资产等级有效值：存量 importance 未映射到 asset_level 时补映射。

    asset_level 列后加且默认 S3，存量 critical/high/low 资产若只看
    默认 S3 会低估/高估重要性。非 S3 等级视为已明确设置优先；
    S3 与非 medium importance 并存时按 importance 映射（双轨以
    更具体的旧字段为准），新建/修改时 API 会把两字段同步落库。
    """
    if asset is not None:
        asset_level = getattr(asset, "asset_level", None)
        importance = getattr(asset, "importance", None)
    level = str(asset_level or "").upper()
    imp = str(importance or "").lower()
    if level in _ASSET_LEVEL_MULTIPLIER and level != "S3":
        return level
    if imp in _IMPORTANCE_TO_LEVEL:
        return _IMPORTANCE_TO_LEVEL[imp]
    return level if level in _ASSET_LEVEL_MULTIPLIER else "S3"


# ── 白名单 ────────────────────────────────────────────────────────────

def _unwrap_mapped_addr(addr):
    """IPv4-mapped IPv6（::ffff:a.b.c.d）还原为 IPv4，其余原样。

    深夜评审 P1-18：mapped 写法与裸 IPv4 是同一地址，白名单
    「永不封」必须全路径归一化——查白名单、存白名单、台账标记、
    评分排除任一处漏掉，攻击源换个写法就能绕过白名单被真封
    （封堵侧归一化后封的正是白名单里的 IPv4）。
    """
    mapped = getattr(addr, "ipv4_mapped", None)
    return mapped if mapped is not None else addr


def _unwrap_mapped_net(net):
    """完全落在 mapped 空间（::ffff:0:0/96）内的网段还原为 IPv4 网段。

    ::ffff:8.8.8.0/120 → 8.8.8.0/24、/128 → /32、/96 → 0.0.0.0/0。
    更宽的 v6 网段（::/0 等）含非 mapped 地址，不还原，匹配时
    靠 mapped 原形候选命中（见 _addr_candidates）。
    """
    if net.version != 6 or net.prefixlen < 96:
        return net
    mapped = getattr(net.network_address, "ipv4_mapped", None)
    if mapped is None:
        return net
    return ipaddress.ip_network(
        f"{mapped}/{net.prefixlen - 96}", strict=False)


def _addr_candidates(addr) -> list:
    """同一地址的匹配候选：mapped 原形 + 还原的 IPv4（去重保序）。

    还原形命中 v4 白名单条目；原形命中 ::/0 这类宽 v6 条目。
    """
    unwrapped = _unwrap_mapped_addr(addr)
    return [addr] if unwrapped == addr else [unwrapped, addr]


def _ip_text_forms(addr, texts=()) -> set:
    """同一 IP 在台账里可能的写法集合（原文/归一化/mapped/展开）。"""
    forms = {str(t) for t in texts if str(t)}
    for cand in _addr_candidates(addr):
        forms.add(str(cand))
        forms.add(cand.exploded)
        forms.add(cand.compressed)
    unwrapped = _unwrap_mapped_addr(addr)
    if unwrapped.version == 4:
        mapped = ipaddress.IPv6Address(f"::ffff:{unwrapped}")
        forms.add(f"::ffff:{unwrapped}")
        forms.add(str(mapped))
        forms.add(mapped.exploded)
    return forms


def normalize_whitelist_value(raw) -> Optional[str]:
    """IP/CIDR 归一化；不合法返回 None。mapped 写法存为 IPv4。"""
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        if "/" in text:
            return str(_unwrap_mapped_net(
                ipaddress.ip_network(text, strict=False)))
        return str(_unwrap_mapped_addr(ipaddress.ip_address(text)))
    except ValueError:
        return None


def _value_matches(value: str, ip) -> bool:
    addr = _parse_ip(ip)
    if addr is None:
        return False
    try:
        net = _unwrap_mapped_net(
            ipaddress.ip_network(value, strict=False))
    except ValueError:
        return False
    return any(cand.version == net.version and cand in net
               for cand in _addr_candidates(addr))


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
    # 存量 mapped 条目（::ffff:8.8.8.8 / ::ffff:8.8.8.0/120）
    # 按 IPv4 网段入桶，裸 IPv4 查询同样命中（P1-18）
    return _unwrap_mapped_net(net)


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
    """独立白名单表 + 旧配置文本匹配（内存，不查库）。

    mapped 地址双候选匹配（P1-18）：还原 IPv4 查 v4 桶、
    原形查 v6 桶，任一命中即白名单。
    """
    v4, v6, legacy = snap
    candidates = _addr_candidates(addr)
    for cand in candidates:
        for net, value, reason, expires_at in (
                v4 if cand.version == 4 else v6):
            if expires_at and expires_at <= now:
                continue  # 过期自动失效（到期判断不进缓存，每次现算）
            if cand in net:
                return (f"{ip} 在封堵白名单（{value}"
                        + (f"，{reason}" if reason else "")
                        + "）内，永不封堵")
    # 兼容旧设置页文本白名单（未迁移前同样生效）
    for cand in candidates:
        for net, item in legacy:
            if net.version == cand.version and cand in net:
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
        # 台账里存的可能是原文/归一化/mapped 任一写法，全查（P1-18：
        # 台账标 8.8.8.8、查询 ::ffff:8.8.8.8 必须命中，反之亦然）
        forms_by_addr = {addr: _ip_text_forms(addr, texts)
                         for addr, texts in pending.items()}
        hits = _address_whitelist_hits(
            db, [f for forms in forms_by_addr.values() for f in forms])
        for addr, texts in pending.items():
            if forms_by_addr[addr] & hits:
                for text in texts:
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
    snap = _whitelist_snapshot(db)
    # 台账标记按归一化文本入集（P1-18）：标 mapped、查裸 IPv4
    # （及反之）都命中，与 whitelist_reasons 同口径
    marked = set()
    for (raw,) in (db.query(Address.ip_address)
                   .filter(Address.status == "whitelist")
                   .distinct().all()):
        marked.add(str(raw))
        addr = _parse_ip(raw)
        if addr is not None:
            marked.update(_ip_text_forms(addr))
    cache = {}

    def matches(ip) -> bool:
        text = str(ip or "")
        if text in cache:
            return cache[text]
        addr = _parse_ip(text)
        hit = text in marked or (
            addr is not None
            and bool(_ip_text_forms(addr) & marked))
        if not hit and addr is not None:
            hit = _snapshot_reason(snap, text, addr, now) is not None
        cache[text] = hit
        return hit

    return matches


def sync_legacy_whitelist(db: Session, operator="") -> dict:
    """把旧文本白名单 + 地址台账白名单迁移进新表（幂等，按 value 去重）。"""
    # 存量 mapped 条目按归一化值去重，不重复迁入 IPv4 副本（P1-18）
    existing = {normalize_whitelist_value(r.value) or r.value
                for r in db.query(WhitelistEntry).all()}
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

    深夜评审 P1-19：闸的启用以「登记过资产」为准（含停用），
    不能以 enabled 计数为准——停用唯一资产后 enabled=0，此前
    闸全开，该资产反而被自动封。停用资产命中时明示停用跳过；
    全部资产停用时资产外域名同样只告警（闸仍启用）。
    """
    host = str(domain or "").strip().lower()
    if not host:
        return None
    assets = db.query(DomainAsset).all()
    if not assets:
        return None
    asset = (_asset_for_host(host, _sorted_assets(assets))
             if registrable_domain(host) else None)
    if asset is None:
        return f"攻击域名 {host} 不在资产内，只告警不自动封堵"
    if not asset.enabled:
        return f"资产 {asset.domain} 已停用，只告警不自动封堵"
    if not asset.confirmed:
        return (f"资产 {asset.domain} 为自动识别待确认，"
                "只告警不自动封堵（资产页确认后可开启）")
    if not asset.allow_auto_block:
        return f"资产 {asset.domain} 未开启自动封堵，只告警"
    return None


# ── 威胁评分（风险参考分，批量聚合） ──────────────────────────────────

SCORE_LABEL = "风险参考分"
SCORE_NOTE = ("评分：当日攻击30+近7天独立IP10+严重程度15+"
              "最近攻击10（≤10分钟满分、1小时一半）+未封堵风险15"
              "（未开自动封堵最高一半）+攻击请求获得200响应5"
              "（辅助证据，200不等于确认利用成功，时间未知不计今日）"
              "+攻击趋势5（今日 vs 过去7天去峰日均）"
              "+历史告警继承5（今日之前未解决逐条衰减取最高，"
              "今日告警不重复继承），基础分95归一为威胁评分，"
              "再乘资产重要性乘数得综合风险分"
              "（S1×1.10/S2×1.05/S3×1.00/S4×0.95/S5×0.90），封顶100。"
              "当日次数每日清零，近7天含今日共7个自然日滚动，"
              "24h为滚动24小时；"
              "严重程度按IP+资产+日归属、今日该等级独立IP数分段，"
              "单条Critical不满格，误报不计；"
              "未封堵只统计已确认恶意IP，手动待确认不计分母；"
              "同一IP攻击多域名时次数按当日逐域名计数归属"
              "（首次出现晚于该日的关联不参与，份额守恒），"
              "台账跨零点拆日与写入语义对齐（不与昨日行重复计），"
              "独立IP/严重/未封逐资产归属；白名单IP不计，"
              "非逐事件精确统计，仅供风险排序参考")
# 历史告警继承最多扫最近这么多条未解决告警（只取归属所需列，
# 不加载 raw_logs 大字段）；超出时 score 里标 truncated。
_ALERT_SCAN_LIMIT = 2000
# 200 响应辅助样本上限：只扫今日告警原始日志（与态势样本同源），
# 告警/文档数封顶防列表评分被大字段拖慢，超限在因子值标截断。
# 200 只说明攻击请求获得成功响应，不等于确认利用成功。
_SUCCESS_SAMPLE_ALERTS = 500
_SUCCESS_SAMPLE_DOCS = 10000
# 成功样本全局扫描上限（跨资产只扫一遍复用，P1-19）：先查
# 轻量元数据（不带 raw_logs）定相关性，再按 id 分片取限长
# 原文；不再逐资产 title/content LIKE 全扫。
_SUCCESS_METADATA_LIMIT = 10000
_SUCCESS_GLOBAL_ALERTS = 5000
_SUCCESS_GLOBAL_DOCS = 50000
# 单条告警 raw_logs 文档上限 + 原文字节上限：一条超大 raw_logs
# 不能撑爆内存/拖慢全部资产，只截断并标记受影响资产。
_SUCCESS_DOCS_PER_ALERT = 500
_SUCCESS_RAW_MAX_CHARS = 2_000_000
# 台账快照会话内短缓存：态势=评分+extras、资产列表=评分+概览
# 共用一份关联/台账行聚合，不再各查两遍；跨请求不缓存，
# 同一 Session 内超过 TTL 或资产集合变化即重查。
_SNAPSHOT_TTL = 5.0
# 最近攻击展示回看上限：address_domains 关联的 last_attack_at
# 不受此限（精确域名索引查），台账子域兼容查询只看近90天，
# 不再全历史分组扫描。
_LAST_ATTACK_LOOKBACK_DAYS = 90


def _like_escape(text: str) -> str:
    return (text.replace("\\", "\\\\").replace("%", "\\%")
            .replace("_", "\\_"))


def _domain_filter(column, domains):
    """域名 = 资产主域名 或其子域名，下推 SQL（不拉全表回 Python）。

    前导 % 的子域 LIKE 走不了索引，只作存量 addresses 台账
    （域名存子域、address_domains 未回填）兼容，且调用方必须
    同时带时间下限（评分近8天/最近攻击近90天）把扫描行数
    bound 住；address_domains.domain 是主域名，一律精确 IN
    （见 asset_ip_associations），不再 LIKE 全扫。
    """
    conds = [column.in_(domains)]
    conds += [column.like("%." + _like_escape(d), escape="\\")
              for d in domains]
    return or_(*conds)


def _asset_key(asset):
    return asset.id if getattr(asset, "id", None) is not None else asset.domain


def _chunks(values, size=500):
    values = sorted(values)
    for i in range(0, len(values), size):
        yield values[i:i + size]


def asset_ip_associations(db: Session, assets, since=None):
    """资产域名下的 IP↔域名关联。

    返回 {ip: [(asset_key, domain, last, created, attack_count)]}。
    address_domains.domain 是主域名，精确 IN 命中（走域名索引），
    不再前导 % LIKE；资产本身是子域时其主域名关联也归属
    （parents 补查 + owner 后缀匹配兜底）。since 给出时只取
    last_attack_at >= since（或为空）的关联，关联查询带时间
    下限，不全历史加载；调用方按窗口传（评分近90天、态势
    近7天），窗口外关联本就不参与该窗口归属。
    """
    assets = list(assets)
    domains = sorted({a.domain.lower() for a in assets if a.domain})
    if not domains:
        return {}
    ordered = _sorted_assets(assets)
    out = {}
    parents = sorted({registrable_domain(d) for d in domains} - set(domains))
    lookup = sorted(set(domains) | {p for p in parents if p})
    query = db.query(AddressDomain.ip_address, AddressDomain.domain,
                     AddressDomain.last_attack_at,
                     AddressDomain.created_at,
                     AddressDomain.attack_count).filter(
                         AddressDomain.domain.in_(lookup))
    if since is not None:
        query = query.filter(or_(
            AddressDomain.last_attack_at >= since,
            AddressDomain.last_attack_at.is_(None)))
    for ip, domain, last, created, count in query.all():
        if not ip or not domain:
            continue
        host = domain.lower()
        asset = _asset_for_host(host, ordered)
        if asset is None:
            # 关联主域名是子域资产的父域名时也归属该资产
            for a in ordered:
                if a.domain and _host_matches(a.domain.lower(), host):
                    asset = a
                    break
        if asset is None:
            continue
        out.setdefault(ip, []).append(
            (_asset_key(asset), host, last, created, int(count or 0)))
    return out


def _all_associations_for_ips(db: Session, ips):
    """这些 IP 的全部关联域名。

    返回 {ip: [(domain, last_attack_at, created_at, attack_count)]}。
    按 ip_address 索引 IN 查询（IP 集有界、每 IP 域名数小），
    不做域名全扫；归属分母按全部关联域名算（不只本次评分的
    资产），单资产评分与批量评分结果一致。时间资格（首次/
    最近）在 _attribution_shares 按日判定，这里保留全量供
    详情域名列表展示。
    """
    out = {}
    for chunk in _chunks(set(ips)):
        for ip, domain, last, created, count in (
                db.query(AddressDomain.ip_address, AddressDomain.domain,
                         AddressDomain.last_attack_at,
                         AddressDomain.created_at,
                         AddressDomain.attack_count)
                .filter(AddressDomain.ip_address.in_(chunk)).all()):
            if ip and domain:
                out.setdefault(ip, []).append(
                    (domain.lower(), last, created, int(count or 0)))
    return out


def _assoc_first(created, last):
    """关联首次出现时间：created_at 与 last_attack_at 取早者。

    存量回填的 created_at 是回填时刻、晚于真实首次攻击，
    但不可能晚于 last_attack_at；取 min 避免回填把历史
    关联误判为未来关联。两者皆空返回 None（时间未知）。
    """
    vals = [v for v in (created, last) if v is not None]
    return min(vals) if vals else None


def _parse_assoc_row(row):
    """关联行统一成 (domain, last, created, count)，兼容旧二元组。"""
    domain = str(row[0] or "").lower()
    last = row[1] if len(row) > 1 else None
    created = row[2] if len(row) > 2 else None
    count = row[3] if len(row) > 3 else 0
    return domain, last, created, int(count or 0)


def _is_block_only_assoc(last, count) -> bool:
    """封堵建关联（无攻击证据）：次数 0 且无最近攻击时间。

    block_ip 只记 IP↔域名关联、不累加攻击次数，upsert 无
    攻击证据时不写 last_attack_at（address_domains）。此类
    关联不是攻击证据：不参与次数归属/严重程度/历史继承/
    成功样本的资产归属，否则仅新增封堵记录就会把攻击分流
    到被封域名资产、抬高评分。多域名拆分出的 0 次关联带
    真实 last_attack_at，不受影响；存量回填次数>0 时间未知
    的关联同样保留原口径。
    """
    return last is None and not int(count or 0)


def _attribution_shares(assoc_rows, primary_domain, day_start, amount,
                        daily_weights=None, daily_is_proportion=False):
    """某 IP 某日次数 amount 的逐域名归属：{domain: 份额}，和=amount。

    权重只认当日逐日计数 daily_weights（address_domain_daily
    当日行，{domain: 当日次数}），全时累计 attack_count 不再
    当权重——历史打 A 10 万、今日只打 B 时 A 不再幻影得份额
    （P1-16）。逐日行覆盖量 known=min(逐日合计, amount) 按
    逐日结构分；未覆盖残差（升级当日上午无逐日行、存量日）
    按当日合格关联均分，合格资格：关联首次出现 < 次日零点
    且最近攻击 >= 当日零点（或时间未知），未来关联不污染
    过去窗口。daily_is_proportion=True 时逐日结构按比例分
    全额（成功样本 1 条文档不与逐日总量比大小）。
    台账域名（primary）处理：残差均分时已在合格关联中则参与；
    不在关联表（存量未回填）按合格域名同权参与；有关联但
    该日不合格且另有合格域名时不参与；无合格域名时残差退回
    primary 全额（台账行本身是该日证据）。
    """
    amount = float(amount or 0)
    if amount <= 0:
        return {}
    shares = {}
    daily = {}
    for domain, weight in (daily_weights or {}).items():
        main = registrable_domain(str(domain or "").lower())
        w = float(weight or 0)
        if main and w > 0:
            daily[main] = daily.get(main, 0.0) + w
    residual = amount
    if daily:
        total_daily = sum(daily.values())
        known = amount if daily_is_proportion else min(total_daily, amount)
        for domain, w in daily.items():
            shares[domain] = shares.get(domain, 0.0) + known * w / total_daily
        residual = amount - known
    if residual <= 1e-9:
        return shares
    day_end = day_start + timedelta(days=1)
    eligible = set()
    known_domains = set()
    for row in assoc_rows or []:
        domain, last, created, count = _parse_assoc_row(row)
        if not domain:
            continue
        known_domains.add(domain)
        if _is_block_only_assoc(last, count):
            continue  # 封堵建关联不是攻击证据，不分流攻击次数
        first = _assoc_first(created, last)
        if first is not None and first >= day_end:
            continue  # 未来关联不污染过去窗口
        if last is not None and last < day_start:
            continue  # 该日之后没再打过，该日攻击不归它
        eligible.add(domain)
    primary_main = registrable_domain(primary_domain or "")
    if primary_main and primary_main not in eligible:
        if not eligible or primary_main not in known_domains:
            eligible.add(primary_main)
    if not eligible:
        return shares
    # 残差均分时不重复奖励已有逐日证据的域名结构之外的部分：
    # 合格域名同权（含已有逐日份额者，其残差份额是未覆盖量估算）
    for domain in eligible:
        shares[domain] = shares.get(domain, 0.0) + residual / len(eligible)
    return shares


def _assoc_domains_on(assoc_rows, day_start):
    """某日合格关联域名集合（首次/最近资格同 _attribution_shares）。"""
    day_end = day_start + timedelta(days=1)
    domains = set()
    for row in assoc_rows or []:
        domain, last, created, count = _parse_assoc_row(row)
        if not domain or _is_block_only_assoc(last, count):
            continue
        first = _assoc_first(created, last)
        if first is not None and first >= day_end:
            continue
        if last is not None and last < day_start:
            continue
        domains.add(domain)
    return domains


def _key_for_domain(domain, ordered):
    """关联主域名 -> 资产 key（后缀匹配 + 子域资产父域名兜底）。"""
    host = (domain or "").lower()
    if not host:
        return None
    asset = _asset_for_host(host, ordered)
    if asset is None:
        for a in ordered:
            if a.domain and _host_matches(a.domain.lower(), host):
                asset = a
                break
    return _asset_key(asset) if asset is not None else None


def _shares_by_asset_key(shares, ordered, cache=None):
    """{domain: 份额} -> {asset_key: 份额}（非资产域名份额丢弃）。"""
    out = {}
    for domain, share in (shares or {}).items():
        if cache is not None and domain in cache:
            key = cache[domain]
        else:
            key = _key_for_domain(domain, ordered)
            if cache is not None:
                cache[domain] = key
        if key is not None:
            out[key] = out.get(key, 0.0) + share
    return out


def _display_count(raw) -> int:
    """展示次数：四舍五入，但原始份额 >0 时至少显示 1。

    低次数多域名 IP 份额 0.5/0.1 时 round 为 0 会出现
    「攻击 0 次/IP 1 个」或反之；归属存在即至少 1 次展示，
    评分分段仍按原始份额判定，不因展示取整虚增分。
    """
    raw = float(raw or 0)
    return max(1, int(round(raw))) if raw > 0 else 0


def _row_day_segments(start_time, end_time, created_at, now, floor=None):
    """台账行跨零点拆分：[(day_start, 份额比例, seg_start, seg_end)]。

    按事件日期归属而非 end_time 整行搬家：区间取
    [start_time or created_at, end_time]，与各自然日重叠
    时长比例拆分 attack_count，比例之和为 1（未来部分
    截到 now 不计入当前窗口）。
    与台账写入语义对齐（P1-17）：台账按创建日建行，跨零点
    首窗新行只记增量（rule_executor），其 start_time 仍在
    零点前——拆段钳到创建日零点，不再把份额分回昨日与
    昨日行重复计、今日少计。区间在创建日前已结束的历史
    回填行不钳，按区间本身拆；创建日当天开始的跨日行
    （昨日建行、end 在今日的手工/存量行）照常按时长拆。
    边界：时长比例是均匀分布估算；start/end 都缺失时退回
    created_at 当日全额；区间长于窗口时只生成 floor 之后
    的段，比例仍按全区间算（窗口外份额不挪进窗口）。
    """
    seg_lo = start_time or created_at or end_time
    seg_hi = end_time or created_at or start_time
    if seg_lo is None or seg_hi is None:
        return []
    if created_at is not None:
        created_day = created_at.replace(
            hour=0, minute=0, second=0, microsecond=0)
        if seg_lo < created_day <= seg_hi:
            seg_lo = created_day
    if seg_hi < seg_lo:
        # created_at 晚于 end_time（存量/手工行、事件后补录）：
        # 以事件结束日为准，不把整行搬到创建日或丢弃
        seg_lo = seg_hi
    if seg_lo > now:
        return []
    if seg_hi > now:
        seg_hi = now
    if seg_hi <= seg_lo:
        day = seg_lo.replace(hour=0, minute=0, second=0, microsecond=0)
        if floor is not None and day < floor:
            return []
        return [(day, 1.0, seg_lo, seg_hi)]
    total = (seg_hi - seg_lo).total_seconds()
    cursor = seg_lo.replace(hour=0, minute=0, second=0, microsecond=0)
    if floor is not None and cursor < floor:
        cursor = floor.replace(hour=0, minute=0, second=0, microsecond=0)
    out = []
    while cursor < seg_hi:
        day_end = cursor + timedelta(days=1)
        part_lo, part_hi = max(seg_lo, cursor), min(seg_hi, day_end)
        if part_hi > part_lo:
            out.append((cursor, (part_hi - part_lo).total_seconds() / total,
                        part_lo, part_hi))
        cursor = day_end
    return out


def _alert_severity_by_ip_day(db: Session, ips, floor, ceil,
                              ordered=None, assoc_by_ip=None,
                              all_assoc=None):
    """{(ip, asset_key, 'YYYY-MM-DD'): 最高等级 rank}。

    严重程度按 IP+资产+日归属，不按 IP+日传播：同 IP 打
    A 资产 Low、B 资产 Critical 时 A 不被 B 污染。告警优先
    按标题/内容明确域名 token 归属；无域名 token 时仅当该
    IP 合格关联资产唯一才兜底，多资产不凭 IP 猜。误报
    （false_positive）排除；已解决真实攻击保留当日等级。
    查询带时间下限 + src_ip IN（索引）。
    """
    out = {}
    ordered = list(ordered or [])
    assoc_by_ip = assoc_by_ip or {}
    for chunk in _chunks(set(ips)):
        rows = (db.query(Alert.src_ip, Alert.severity, Alert.title,
                         Alert.content, Alert.created_at,
                         Alert.last_seen_at)
                .filter(Alert.src_ip.in_(chunk),
                        Alert.status != "false_positive",
                        or_(Alert.last_seen_at >= floor,
                            Alert.created_at >= floor),
                        Alert.created_at < ceil).all())
        for ip, severity, title, content, created, last_seen in rows:
            rank = _SEVERITY_RANK.get(str(severity or "").lower(), -1)
            if not ip or rank < 0:
                continue
            lo = created or last_seen
            hi = last_seen or created
            if lo is None or hi is None:
                continue
            text = f"{title or ''} {content or ''}".lower()
            tokens = _domain_tokens(text)
            keys = set()
            for token in tokens:
                if registrable_domain(token):
                    asset = _asset_for_host(token, ordered)
                    if asset is not None:
                        keys.add(_asset_key(asset))
            if not keys and not tokens:
                # 单资产评分时也要看 IP 全部关联域名：多域名
                # 无明确归属不猜，避免串到本次评分的资产
                all_domains = {
                    d for d, last, _created, count in
                    (all_assoc or {}).get(ip) or []
                    if not _is_block_only_assoc(last, count)}
                if len(all_domains) > 1:
                    continue
                qualified = set()
                for key, _d, assoc_last, assoc_created, assoc_count in (
                        assoc_by_ip.get(ip) or []):
                    if _is_block_only_assoc(assoc_last, assoc_count):
                        continue  # 封堵建关联不作严重程度归属证据
                    first = _assoc_first(assoc_created, assoc_last)
                    if first is not None and first > hi:
                        continue
                    qualified.add(key)
                if len(qualified) == 1:
                    keys = qualified
            if not keys:
                continue
            day = max(lo, floor).replace(
                hour=0, minute=0, second=0, microsecond=0)
            last_day = min(hi, ceil - timedelta(seconds=1)).replace(
                hour=0, minute=0, second=0, microsecond=0)
            while day <= last_day:
                for asset_key in keys:
                    key = (ip, asset_key, day.date().isoformat())
                    out[key] = max(out.get(key, -1), rank)
                day += timedelta(days=1)
    return out


def _severity_rank_for(snap, row, ip, asset_key, day_start, ordered):
    """某 IP 对某资产某日的严重 rank：告警逐资产 + 台账域名归属。

    台账 severity 只归台账域名对应资产（域名为空且份额只落
    一个资产时由调用方传入该资产才成立的场景不在此猜测，
    空域名不传播）；告警等级取 (ip, asset, day) 映射。
    """
    rank = snap.get("alert_sev", {}).get(
        (ip, asset_key, day_start.date().isoformat()), -1)
    domain = (row.get("domain") or "").lower()
    if domain:
        owner = _asset_for_host(domain, ordered)
        if owner is not None and _asset_key(owner) == asset_key:
            rank = max(rank, _SEVERITY_RANK.get(
                str(row.get("severity") or "").lower(), -1))
    return rank


def _daily_by_ip_day(db: Session, ips, floor_day, ceil_day):
    """{(ip, 'YYYY-MM-DD'): {主域名: 当日次数}} 逐日计数。

    按 (ip_address, stat_date) 索引 IN 分片 + 日期范围，
    不全表扫；域名归一主域名合并（存量回填子域名行兼容）。
    """
    out = {}
    for chunk in _chunks({i for i in ips if i}):
        rows = (db.query(AddressDomainDaily.ip_address,
                         AddressDomainDaily.domain,
                         AddressDomainDaily.stat_date,
                         AddressDomainDaily.attack_count)
                .filter(AddressDomainDaily.ip_address.in_(chunk),
                        AddressDomainDaily.stat_date >= floor_day,
                        AddressDomainDaily.stat_date < ceil_day).all())
        for ip, domain, stat_date, count in rows:
            main = registrable_domain(str(domain or "").lower())
            if not ip or not main or not count:
                continue
            day_key = stat_date.isoformat() \
                if hasattr(stat_date, "isoformat") else str(stat_date)
            bucket = out.setdefault((ip, day_key), {})
            bucket[main] = bucket.get(main, 0) + int(count)
    return out


def _snapshot_signature(assets):
    return frozenset((_asset_key(a), (a.domain or "").lower())
                     for a in assets)


def _ledger_snapshot(db: Session, assets, now, floor, assoc_since=None):
    """一份台账聚合快照：关联 + 台账行 + 白名单 + 告警等级。

    态势（评分+extras）、资产列表（评分+概览）、详情共用
    同一份，不再重复查关联/台账/白名单。台账行只取
    end_time >= floor（或 end 为空且 created >= floor）的
    资产域名行 + 关联 IP 行，按 id 去重；关联带时间下限。
    快照存入 Session.info 供同请求后续聚合短时复用
    （_SNAPSHOT_TTL 秒、资产集合一致、floor 不晚于需求）。
    """
    assets = list(assets)
    domains = sorted({a.domain.lower() for a in assets if a.domain})
    is_whitelisted = whitelist_matcher(db, now=now)
    assoc_by_ip = asset_ip_associations(
        db, assets, since=assoc_since if assoc_since is not None else floor)
    assoc_ips = {ip for ip in assoc_by_ip if not is_whitelisted(ip)}
    all_assoc = _all_associations_for_ips(db, assoc_ips) if assoc_ips else {}
    rows, seen_ids = [], set()
    if domains:
        base_q = db.query(
            Address.id, Address.domain, Address.ip_address,
            Address.country, Address.attack_count, Address.start_time,
            Address.end_time, Address.created_at, Address.severity)
        time_cond = or_(
            Address.end_time >= floor,
            and_(Address.end_time.is_(None), Address.created_at >= floor))
        queries = [base_q.filter(time_cond,
                                 _domain_filter(Address.domain, domains))]
        for chunk in _chunks(assoc_ips):
            queries.append(base_q.filter(
                time_cond, Address.ip_address.in_(chunk)))
        for query in queries:
            for row in query.all():
                if row[0] in seen_ids:
                    continue
                seen_ids.add(row[0])
                rows.append({
                    "id": row[0], "domain": row[1] or "", "ip": row[2],
                    "country": row[3] or "", "count": int(row[4] or 0),
                    "start": row[5], "end": row[6], "created": row[7],
                    "severity": row[8] or ""})
    tomorrow = now.replace(hour=0, minute=0, second=0,
                           microsecond=0) + timedelta(days=1)
    row_ips = {r["ip"] for r in rows if r["ip"]
               and not is_whitelisted(r["ip"])}
    alert_sev = _alert_severity_by_ip_day(
        db, row_ips, floor, tomorrow,
        ordered=_sorted_assets(assets), assoc_by_ip=assoc_by_ip,
        all_assoc=all_assoc)
    daily = _daily_by_ip_day(
        db, row_ips | assoc_ips, floor.date(), tomorrow.date())
    snap = {"assoc_by_ip": assoc_by_ip, "all_assoc": all_assoc,
            "rows": rows, "is_whitelisted": is_whitelisted,
            "alert_sev": alert_sev, "daily": daily, "floor": floor,
            "assoc_since": assoc_since if assoc_since is not None else floor,
            "signature": _snapshot_signature(assets),
            "created_mono": time.monotonic()}
    try:
        db.info["_wa_ledger_snapshot"] = snap
    except Exception:
        pass
    return snap


def _cached_snapshot(db: Session, assets, floor, assoc_since=None):
    """同 Session 内可复用的快照（资产一致、范围覆盖、未过期）。"""
    try:
        snap = db.info.get("_wa_ledger_snapshot")
    except Exception:
        return None
    if not snap or snap["signature"] != _snapshot_signature(assets):
        return None
    if time.monotonic() - snap["created_mono"] > _SNAPSHOT_TTL:
        return None
    if snap["floor"] > floor:
        return None
    if assoc_since is not None and snap["assoc_since"] > assoc_since:
        return None
    # Session 有未提交变更时不复用，避免读到变更前快照
    if db.new or db.dirty or db.deleted:
        return None
    # 单次复用：评分建快照 -> 概览/extras 复用一次即失效，
    # 同 Session 后续调用（可能已变更数据）重新查，不读旧快照
    db.info.pop("_wa_ledger_snapshot", None)
    return snap


def block_covers_asset(channel, block_domain, asset_domain) -> bool:
    """封堵渠道作用域是否覆盖整个资产。

    GCP/脚本 IP 级覆盖全部资产（台账 domain 只是记录时的单个
    攻击域名）；Cloudflare 域名级只覆盖封堵域名本身及其下级
    资产，子域封堵（www.example.com）不算整资产 example.com 已封。
    """
    ch = str(channel or "").lower()
    if ch not in ("cloudflare", "cf"):
        return True
    host = str(block_domain or "").strip().lower().rstrip(".")
    asset = str(asset_domain or "").strip().lower().rstrip(".")
    if not host or not asset:
        return False
    return asset == host or asset.endswith("." + host)


def block_is_effective(channel, block_domain, asset_domain,
                       expires_at, verify_status, now) -> bool:
    """active 台账行对该资产是否真已封：未到期、回查无异常、作用域覆盖。"""
    if expires_at is not None and expires_at <= now:
        return False
    if str(verify_status or "").lower() in ("abnormal", "error"):
        return False
    return block_covers_asset(channel, block_domain, asset_domain)


def effective_blocked_ips(db: Session, asset_domains_by_key,
                          ips_by_key, now):
    """{asset_key: 已封IP集}：按 IP 查 active 台账再逐资产判作用域。

    不再按台账 domain 筛选（GCP IP 级只记单域名会漏其他资产，
    CF 子域又会误算整资产）；IP IN 分片有界。
    """
    out = {key: set() for key in asset_domains_by_key}
    all_ips = set()
    for ips in ips_by_key.values():
        all_ips.update(ips)
    if not all_ips:
        return out
    rows = []
    for chunk in _chunks(all_ips):
        rows += (db.query(BlocklistEntry.ip, BlocklistEntry.channel,
                          BlocklistEntry.domain, BlocklistEntry.expires_at,
                          BlocklistEntry.verify_status)
                 .filter(BlocklistEntry.status == "active",
                         BlocklistEntry.ip.in_(chunk)).all())
    for ip, channel, domain, expires_at, verify_status in rows:
        for key, asset_domain in asset_domains_by_key.items():
            if ip in ips_by_key.get(key, ()) and block_is_effective(
                    channel, domain, asset_domain, expires_at,
                    verify_status, now):
                out[key].add(ip)
    return out


def effective_blocked_ips_for_asset(db: Session, asset, ips, now):
    key = _asset_key(asset)
    return effective_blocked_ips(
        db, {key: asset.domain}, {key: set(ips)}, now)[key]


def pending_block_ips(db: Session, asset_domains_by_key, ips_by_key):
    """{asset_key: 待确认封堵IP集}：手动模式 pending 按渠道作用域归属。

    未封堵风险分母要排除这些 IP：手动待确认是等人工决策，
    不是自动封堵没跟上，计入会让手动模式资产未封比例必然虚高。
    """
    out = {key: set() for key in asset_domains_by_key}
    all_ips = set()
    for ips in ips_by_key.values():
        all_ips.update(ips)
    if not all_ips:
        return out
    rows = []
    for chunk in _chunks(all_ips):
        rows += (db.query(BlocklistEntry.ip, BlocklistEntry.channel,
                          BlocklistEntry.domain)
                 .filter(BlocklistEntry.status == "pending",
                         BlocklistEntry.ip.in_(chunk)).all())
    for ip, channel, domain in rows:
        for key, asset_domain in asset_domains_by_key.items():
            if ip in ips_by_key.get(key, ()) and block_covers_asset(
                    channel, domain, asset_domain):
                out[key].add(ip)
    return out


# 告警标题/内容里的域名 token：左右必须是标签边界，
# notexample.com / example.com.evil.com 都不会误命中 example.com。
_DOMAIN_TOKEN_RE = re.compile(
    r"(?<![a-z0-9.-])([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?![a-z0-9.-])")

# 文件名后缀不是域名 TLD：默认告警文案带 IP（1.2.3.4）或路径
# 文件名（index.php / app.js）时，旧 token 集非空会阻断结构化
# 关联兜底，严重程度/历史继承/200 三处丢归属（夜评 P1-19）。
_FILE_SUFFIXES = frozenset(
    "php js css html htm jsp asp aspx json xml txt png jpg jpeg gif "
    "svg ico pdf zip gz tar log conf ini yml yaml py sh sql bak "
    "woff woff2 ttf map".split())


def _domain_tokens(text) -> set:
    """文本里的真域名 token 集：过滤 IP、残缺 IP、文件名。

    registrable_domain 已拒 IP/数字 TLD/单段；再拒文件后缀
    结尾与纯数字标签组合（版本号 1.2.3 之类）。真域名
    （含不属任何资产的）保留——明确是别的域名时不兜底。
    """
    out = set()
    for token in _DOMAIN_TOKEN_RE.findall(str(text or "").lower()):
        if not registrable_domain(token):
            continue
        tld = token.rsplit(".", 1)[-1]
        if tld in _FILE_SUFFIXES or not tld.isalpha() or len(tld) < 2:
            continue
        if all(part.isdigit() for part in token.split(".")):
            continue
        out.add(token)
    return out


def _alert_asset_keys(title, content, src_ip, ordered, assoc_keys_by_ip,
                      when=None):
    """历史告警归属：精确域名 token 多资产归属，结构化关联兜底。

    标题/内容出现域名 token 时只认 token 精确/子域归属（可同时
    归多个资产）；一个 token 都没有时才用 src_ip 的
    address_domains 结构化关联；token 存在但不属任何资产时
    不兜底（告警明确是别的域名）。结构化兜底带时间资格：
    关联首次出现晚于告警时间的不归属（未来关联不污染
    过去告警），assoc 值可为 key 集或 (key, first, last) 列表。
    """
    text = f"{title or ''} {content or ''}".lower()
    tokens = _domain_tokens(text)
    keys = set()
    for token in tokens:
        if not registrable_domain(token):
            continue
        asset = _asset_for_host(token, ordered)
        if asset is not None:
            keys.add(_asset_key(asset))
    if keys or tokens:
        return keys
    entries = assoc_keys_by_ip.get(src_ip) or ()
    out = set()
    for entry in entries:
        if isinstance(entry, (tuple, list)):
            key = entry[0]
            first = entry[1] if len(entry) > 1 else None
            if when is not None and first is not None and first > when:
                continue
            out.add(key)
        else:
            out.add(entry)
    return out


def _doc_host(doc) -> str:
    """成功样本文档主机名：server_name/host.name/http_host/domain 兼容。"""
    for name in ("server_name", "http_host", "domain", "hostname"):
        val = doc.get(name)
        if val:
            return str(val).strip().lower().split(":")[0].rstrip(".")
    host = doc.get("host")
    if isinstance(host, dict):
        val = host.get("name") or ""
        return str(val).strip().lower().split(":")[0].rstrip(".")
    if isinstance(host, str) and host:
        return host.strip().lower().split(":")[0].rstrip(".")
    val = doc.get("host.name")
    return str(val or "").strip().lower().split(":")[0].rstrip(".")


def _doc_path(doc) -> str:
    """成功样本路径：完整 URL 取 path，去查询串/片段。"""
    uri = str(doc.get("request_url") or doc.get("request_uri")
              or doc.get("uri") or doc.get("path") or "")
    if "://" in uri:
        from urllib.parse import urlparse
        uri = urlparse(uri).path or "/"
    return uri.split("?")[0].split("#")[0]


def _parse_doc_time(value):
    """文档时间 -> naive 北京时间；解析不了返回 None。"""
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        ts = float(value)
        if ts > 1e12:  # epoch ms
            ts /= 1000.0
        try:
            from datetime import timezone as _tz
            dt = datetime.fromtimestamp(ts, tz=_tz.utc)
        except (OverflowError, OSError, ValueError):
            return None
        from app.utils.timezone import to_local
        return to_local(dt)
    text = str(value).strip()
    if not text:
        return None
    dt = None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S",
                    "%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
            try:
                dt = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
    if dt is None:
        return None
    if dt.tzinfo is not None:
        from app.utils.timezone import to_local
        dt = to_local(dt)
    return dt


def _doc_time(doc):
    """成功样本文档时间：@timestamp 优先，逐字段取首个可解析值。"""
    for name in ("@timestamp", "log_time", "timestamp", "time"):
        dt = _parse_doc_time(doc.get(name))
        if dt is not None:
            return dt
    return None


def threat_scores(db: Session, assets, now=None, _snapshot=None) -> dict:
    """批量威胁评分：固定数条聚合 SQL（白名单/台账快照共用）。

    返回 {asset.id（未落库时 domain）: 评分 dict}，与 threat_score
    同形状。资产列表、Dashboard、资产态势共用同一批聚合
    （态势经 _snapshot 传入同一份台账快照，评分与 extras
    不再各查两遍），禁止逐资产查表（成功样本逐资产过滤
    查询除外，见第 7 步）。窗口：近7天 = 含今日共7个自然日
    [today-6d, 明日)；历史 = 过去7天不含今日 [today-7d, today)。
    次数归属按当日逐日计数 + 首次出现资格（份额守恒），
    台账跨零点拆日与写入语义对齐，口径见模块 docstring。
    """
    assets = list(assets)
    if not assets:
        return {}
    now = now or local_now()
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    tomorrow = today_start + timedelta(days=1)
    week_start = today_start - timedelta(days=6)
    trend_start = today_start - timedelta(days=7)
    ordered = _sorted_assets(assets)
    domains = sorted({a.domain.lower() for a in assets if a.domain})
    asset_domain_by_key = {_asset_key(a): (a.domain or "").lower()
                           for a in assets}
    raw = {_asset_key(a): {"count_today": 0.0, "count_history": 0.0,
                            "count_24h": 0.0,
                            "history_daily": {}, "ips": set(),
                            "sev_rank": -1, "sev_ips_today": {},
                            "malicious_ips": set(), "last": None,
                            "blocked": set(), "pending": set(),
                            # 应自动封堵 = 已确认 + 启用 + 开启自动封堵；
                            # 待确认/未开启资产未封不算处置风险
                            "auto_eligible": bool(
                                getattr(a, "confirmed", True)
                                and getattr(a, "enabled", True)
                                and getattr(a, "allow_auto_block", True)),
                            "asset_level": effective_asset_level(a),
                            "alert_inherit": 0.0, "alert_count": 0,
                            "alert_peak_at": None,
                            "alert_peak_severity": "",
                            "alert_truncated": False, "success_count": 0.0,
                            "success_truncated": False}
           for a in assets}
    if not domains:
        return {k: _score_from_raw(v, now) for k, v in raw.items()}
    assoc_since = now - timedelta(days=_LAST_ATTACK_LOOKBACK_DAYS)
    # 评分不复用旧快照（同 Session 变更后必须看到新数据）；
    # 快照存入 Session 供紧随其后的概览/extras 单次复用
    snap = _snapshot or _ledger_snapshot(
        db, assets, now, trend_start, assoc_since=assoc_since)
    is_whitelisted = snap["is_whitelisted"]
    assoc_by_ip = snap["assoc_by_ip"]
    all_assoc = snap["all_assoc"]
    key_cache = {}

    # 1) 台账行按事件日期拆段 + 当日逐日计数归属：跨零点
    #    拆段与写入对齐，未来关联不参与过去日归属，
    #    严重程度按 IP+资产+日归属（台账等级只归其域名资产，
    #    告警等级按明确域名归属），不跨资产传播。
    ip_sev_week = {}  # (ip, asset_key) -> 近7天最高 rank
    rolling_start = now - timedelta(hours=24)
    for row in snap["rows"]:
        ip = row["ip"]
        if not ip or is_whitelisted(ip):
            continue
        segments = _row_day_segments(
            row["start"], row["end"], row["created"], now,
            floor=trend_start)
        for day_start, fraction, seg_lo, seg_hi in segments:
            if day_start < trend_start or day_start > today_start:
                continue
            amount = row["count"] * fraction
            shares = _attribution_shares(
                all_assoc.get(ip), row["domain"], day_start, amount,
                daily_weights=snap.get("daily", {}).get(
                    (ip, day_start.date().isoformat())))
            key_shares = _shares_by_asset_key(shares, ordered, key_cache)
            if not key_shares:
                continue
            in_week = day_start >= week_start
            # 滚动24h份额：段与 [now-24h, now] 重叠时长占段时长
            # 比例 × 当日份额（均匀分布估算，与拆日口径一致）；
            # 段为瞬时点时落在窗内全额计
            seg_seconds = (seg_hi - seg_lo).total_seconds()
            if seg_seconds > 0:
                overlap = (min(seg_hi, now)
                           - max(seg_lo, rolling_start)).total_seconds()
                rolling_ratio = max(0.0, overlap) / seg_seconds
            else:
                rolling_ratio = 1.0 if rolling_start <= seg_hi <= now else 0.0
            for key, share in key_shares.items():
                if key not in raw:
                    continue
                r = raw[key]
                rank_val = _severity_rank_for(
                    snap, row, ip, key, day_start, ordered)
                if in_week and share > 0:
                    ip_sev_week[(ip, key)] = max(
                        ip_sev_week.get((ip, key), -1), rank_val)
                r["count_24h"] += share * rolling_ratio
                if day_start >= today_start:
                    r["count_today"] += share
                    if share > 0 and rank_val >= 0:
                        r["sev_ips_today"].setdefault(
                            rank_val, set()).add(ip)
                else:
                    r["count_history"] += share
                    day_key = day_start.date().isoformat()
                    r["history_daily"][day_key] = (
                        r["history_daily"].get(day_key, 0.0) + share)
                if in_week and share > 0:
                    # 原始份额 >0 即归属（低次数多域名 IP 不被
                    # round 排除，覆盖率/独立 IP 分母同口径）
                    r["ips"].add(ip)
                    r["sev_rank"] = max(r["sev_rank"], rank_val)
                    if rank_val >= _SEVERITY_RANK["high"]:
                        r["malicious_ips"].add(ip)
                if share > 0 and (r["last"] is None or seg_hi > r["last"]):
                    r["last"] = seg_hi
    # 2) 关联本身的事实：近7天攻击过该资产的 IP/最近时间/严重程度
    #    （台账行域名已切到别的资产时也不能丢；未来时间不计）
    for ip, entries in assoc_by_ip.items():
        if is_whitelisted(ip):
            continue
        for key, _domain, assoc_last, _created, _cnt in entries:
            if key not in raw or assoc_last is None:
                continue
            if assoc_last > now + timedelta(minutes=5):
                continue  # 未来关联时间不拿最近攻击满分
            r = raw[key]
            last = min(assoc_last, now)
            if r["last"] is None or last > r["last"]:
                r["last"] = last
            if assoc_last >= week_start:
                r["ips"].add(ip)
                rank_val = ip_sev_week.get((ip, key), -1)
                if rank_val >= 0:
                    r["sev_rank"] = max(r["sev_rank"], rank_val)
                    if rank_val >= _SEVERITY_RANK["high"]:
                        r["malicious_ips"].add(ip)
    # 3) 最近攻击（存量台账子域兼容）：只回看90天分组带时间
    #    下限，更早的由关联 last_attack_at 覆盖，不全历史扫描
    last_floor = now - timedelta(days=_LAST_ATTACK_LOOKBACK_DAYS)
    for domain, ip, last in (
            db.query(Address.domain, Address.ip_address,
                     func.max(Address.end_time))
            .filter(Address.end_time >= last_floor,
                    Address.end_time < trend_start,
                    _domain_filter(Address.domain, domains))
            .group_by(Address.domain, Address.ip_address).all()):
        if not ip or is_whitelisted(ip) or last is None:
            continue
        key = _key_for_domain(domain, ordered)
        if key in raw and (raw[key]["last"] is None
                           or last > raw[key]["last"]):
            raw[key]["last"] = last
    # 4) 已封：按 IP 查 active 台账，逐资产判到期/回查/渠道作用域
    blocked = effective_blocked_ips(
        db, asset_domain_by_key,
        {key: r["ips"] for key, r in raw.items()}, now)
    for key, ips in blocked.items():
        raw[key]["blocked"] = ips
    pending = pending_block_ips(
        db, asset_domain_by_key,
        {key: r["malicious_ips"] for key, r in raw.items()})
    for key, ips in pending.items():
        raw[key]["pending"] = ips
    # 5) 历史告警继承：今日之前未解决、48h 半衰期逐条衰减取
    #    最高（昨日 Critical 不被今日 Low 覆盖，多条不累加）；
    #    今日产生/今日再次发生的告警进今日实时风险，不进历史
    #    继承重复计。精确域名 token 多资产归属 + src_ip 结构化
    #    关联兜底（关联首次出现晚于告警的不兜底），白名单源
    #    不计；只取归属列并限行，不加载 raw_logs。
    # SQL 层先过滤今日告警（夜评 P1-20）：旧实现先取最近
    # 2001 条再跳今日，今日洪水把昨日 Critical 挤出扫描上限。
    # 有效时间口径与下方一致：last_seen 优先，未来 last_seen
    # 退回 created_at，故未来行按 created 判定保留。
    alert_rows = (db.query(Alert.title, Alert.content, Alert.src_ip,
                           Alert.severity, Alert.created_at,
                           Alert.last_seen_at)
                  .filter(Alert.status.in_(("pending", "confirmed")),
                          or_(Alert.last_seen_at >= now - timedelta(days=7),
                              Alert.created_at >= now - timedelta(days=7)),
                          or_(Alert.last_seen_at < today_start,
                              and_(Alert.last_seen_at.is_(None),
                                   Alert.created_at < today_start),
                              and_(Alert.last_seen_at
                                   > now + timedelta(minutes=5),
                                   Alert.created_at < today_start)))
                  .order_by(Alert.last_seen_at.desc(), Alert.id.desc())
                  .limit(_ALERT_SCAN_LIMIT + 1).all())
    truncated = len(alert_rows) > _ALERT_SCAN_LIMIT
    alert_rows = alert_rows[:_ALERT_SCAN_LIMIT]
    if truncated:
        # 截断影响范围不可知：全部资产标截断，不等有归属行
        # 才落标记（旧实现被挤出的资产标记恒 False）
        for _r in raw.values():
            _r["alert_truncated"] = True
    assoc_entries_by_ip = {}
    for ip, entries in assoc_by_ip.items():
        assoc_entries_by_ip[ip] = [
            (key, _assoc_first(created, last), last)
            for key, _d, last, created, count in entries
            if not _is_block_only_assoc(last, count)]
    for title, content, src_ip, severity, created_at, last_seen_at in alert_rows:
        if src_ip and is_whitelisted(src_ip):
            continue
        base = _ALERT_INHERIT_BASE.get((severity or "").lower(), 0)
        if not base:
            continue
        # 衰减按 last_seen_at（重复命中刷新），不用 created_at；
        # 未来时间不拿满分：last_seen 在未来时退回 created_at，
        # 两者都在未来视为数据异常不计。
        effective = last_seen_at or created_at
        if effective is not None and effective > now + timedelta(minutes=5):
            effective = created_at if (
                created_at is not None and created_at <= now) else None
        if effective is None or effective < now - timedelta(days=7):
            continue
        if effective >= today_start:
            continue  # 今日告警走今日实时风险，不重复继承
        keys = _alert_asset_keys(title, content, src_ip, ordered,
                                 assoc_entries_by_ip, when=effective)
        if not keys:
            continue
        age_h = max(0.0, (now - effective).total_seconds() / 3600)
        decayed = base * (0.5 ** (age_h / 48.0))
        for key in keys:
            if key not in raw:
                continue
            r = raw[key]
            r["alert_count"] += 1
            r["alert_truncated"] = truncated
            # 逐条衰减取最高，不按条数累加、不被更新的低等级覆盖
            if decayed > r["alert_inherit"]:
                r["alert_peak_at"] = effective
                r["alert_peak_severity"] = (severity or "").lower()
                r["alert_inherit"] = decayed
    # 6) 攻击请求获得200响应（辅助）：今日告警原始日志样本中
    #    200 且非根目录计数，不称确认利用成功；文档时间未知
    #    不默认计今日。跨资产只扫一遍复用（P1-18/19）。
    #    候选发现不再逐资产 title/content LIKE 全扫：先查轻量
    #    元数据（id/src_ip/标题限长/raw 长度，不带大字段），
    #    按 src_ip 关联与标题域名 token 定相关性并逐资产轮转
    #    选取（单资产告警洪水不挤掉其他资产），其余告警也
    #    纳入扫描——文档域名明确属某资产时即使告警 src_ip/
    #    标题归属他资产也计入该资产，不整段消失。原文按 id
    #    分片、SQL 先限长再取（substr 上限+1），不全量加载。
    #    文档 @timestamp 验窗（昨日 200 不计今日）；归属证据
    #    优先级 文档域名 > 标题域名 token（多资产均分份额，
    #    和恒为 1，不双计）> 文档 IP 当日逐日计数结构；
    #    标题只有非资产域名时不靠 IP 关联串计。白名单 IP
    #    不计，同文档跨告警去重，截断只标受影响资产（全局
    #    上限命中时无法判定受影响范围，标全部）。
    ips_by_key = {}
    for ip, entries in assoc_by_ip.items():
        if is_whitelisted(ip):
            continue
        for key, _d, assoc_last, _c, assoc_count in entries:
            if _is_block_only_assoc(assoc_last, assoc_count):
                continue  # 封堵建关联不作 200 样本相关性证据
            if assoc_last is None or assoc_last >= week_start:
                ips_by_key.setdefault(key, set()).add(ip)
    keys_by_ip = {}
    for key, ips in ips_by_key.items():
        for ip in ips:
            keys_by_ip.setdefault(ip, set()).add(key)
    all_keys = [_asset_key(a) for a in assets]
    success_trunc = {key: False for key in all_keys}
    meta_rows = (db.query(
        Alert.id, Alert.src_ip,
        func.substr(Alert.title, 1, 2000),
        func.substr(Alert.content, 1, 2000),
        func.length(Alert.raw_logs))
        .filter(Alert.created_at >= today_start,
                Alert.created_at < tomorrow,
                Alert.status != "false_positive",
                Alert.raw_logs.isnot(None), Alert.raw_logs != "")
        .order_by(Alert.id.desc())
        .limit(_SUCCESS_METADATA_LIMIT + 1).all())
    if len(meta_rows) > _SUCCESS_METADATA_LIMIT:
        for key in all_keys:
            success_trunc[key] = True
        meta_rows = meta_rows[:_SUCCESS_METADATA_LIMIT]
    metas = []
    relevant_count = {key: 0 for key in all_keys}
    for alert_id, src_ip, title, content, raw_len in meta_rows:
        tokens = _domain_tokens(f"{title or ''} {content or ''}")
        title_keys = set()
        for token in tokens:
            if registrable_domain(token):
                owner = _key_for_domain(token, ordered)
                if owner is not None:
                    title_keys.add(owner)
        relevant = set(keys_by_ip.get(src_ip) or ()) | title_keys
        for key in relevant:
            if key in relevant_count:
                relevant_count[key] += 1
        metas.append({"id": alert_id, "src_ip": src_ip,
                      "tokens": tokens, "title_keys": title_keys,
                      "relevant": relevant,
                      "raw_len": int(raw_len or 0)})
    for key, n in relevant_count.items():
        if n > _SUCCESS_SAMPLE_ALERTS:
            success_trunc[key] = True
    # 逐资产轮转选取相关告警（每资产至多样本上限+1 条确认
    # 截断），再以其余告警填满全局上限找文档域名证据
    selected = {}
    queues = {key: [m for m in metas if key in m["relevant"]]
              for key in all_keys}
    pointers = {key: 0 for key in all_keys}
    selected_relevant = {key: 0 for key in all_keys}
    per_asset_cap = _SUCCESS_SAMPLE_ALERTS + 1
    while len(selected) < _SUCCESS_GLOBAL_ALERTS:
        progressed = False
        for key in all_keys:
            if len(selected) >= _SUCCESS_GLOBAL_ALERTS:
                break
            if selected_relevant[key] >= per_asset_cap:
                continue
            queue = queues[key]
            picked = 0
            while pointers[key] < len(queue) and picked < per_asset_cap:
                meta = queue[pointers[key]]
                pointers[key] += 1
                if meta["id"] not in selected:
                    selected[meta["id"]] = meta
                    for rk in meta["relevant"]:
                        if rk in selected_relevant:
                            selected_relevant[rk] += 1
                    picked += 1
                    progressed = True
                    break
        if not progressed:
            break
    for key in all_keys:
        if any(m["id"] not in selected for m in queues[key]):
            success_trunc[key] = True
    unselected_other = False
    for meta in metas:
        if meta["id"] in selected or meta["relevant"]:
            continue  # 相关告警超每资产上限不靠填满逻辑绕回
        if len(selected) < _SUCCESS_GLOBAL_ALERTS:
            selected[meta["id"]] = meta
        else:
            unselected_other = True
    if unselected_other:
        for key in all_keys:
            success_trunc[key] = True
    raw_by_id = {}
    for chunk in _chunks(list(selected)):
        for alert_id, raw_logs in (
                db.query(Alert.id, func.substr(
                    Alert.raw_logs, 1, _SUCCESS_RAW_MAX_CHARS + 1))
                .filter(Alert.id.in_(chunk)).all()):
            raw_by_id[alert_id] = raw_logs
    candidates = []
    seen_docs = set()
    scanned_docs = 0
    global_doc_cap_hit = False
    for meta in metas:  # id desc，与选取顺序无关的确定序
        if meta["id"] not in selected or global_doc_cap_hit:
            continue
        if meta["raw_len"] > _SUCCESS_RAW_MAX_CHARS:
            for key in (meta["relevant"] or all_keys):
                if key in success_trunc:
                    success_trunc[key] = True
            continue
        try:
            docs = json.loads(raw_by_id.get(meta["id"]) or "")
        except (TypeError, ValueError):
            continue
        if isinstance(docs, dict):
            docs = [docs]
        if not isinstance(docs, list):
            continue
        if len(docs) > _SUCCESS_DOCS_PER_ALERT:
            for key in (meta["relevant"] or all_keys):
                if key in success_trunc:
                    success_trunc[key] = True
            docs = docs[:_SUCCESS_DOCS_PER_ALERT]
        for doc in docs:
            if scanned_docs >= _SUCCESS_GLOBAL_DOCS:
                global_doc_cap_hit = True
                for key in all_keys:
                    success_trunc[key] = True
                break
            scanned_docs += 1
            if not isinstance(doc, dict):
                continue
            status = doc.get("request_status", doc.get(
                "status", doc.get("status_code")))
            if str(status) != "200":
                continue
            uri = _doc_path(doc)
            if uri in ("", "/"):
                continue
            ip = str(doc.get("src_ip") or doc.get("ip_address")
                     or doc.get("ip") or meta["src_ip"] or "")
            if ip and is_whitelisted(ip):
                continue
            doc_at = _doc_time(doc)
            if doc_at is None or not (
                    today_start <= doc_at < tomorrow):
                continue  # 时间未知/不在今日窗不计今日 200 辅助分
            host = _doc_host(doc)
            stamp = str(doc.get("@timestamp") or doc.get("log_time")
                        or doc.get("timestamp") or doc.get("time")
                        or "")
            if stamp:
                dedupe = (ip, host, uri, stamp)
                if dedupe in seen_docs:
                    continue
                seen_docs.add(dedupe)
            candidates.append((ip, host, meta))
    daily_today = _daily_by_ip_day(
        db, {ip for ip, _h, _m in candidates if ip},
        today_start.date(), tomorrow.date())
    today_iso = today_start.date().isoformat()
    success_docs = {key: 0 for key in all_keys}
    for ip, host, meta in candidates:
        if host and registrable_domain(host):
            owner = _key_for_domain(host, ordered)
            shares = {owner: 1.0} if owner in raw else {}
        elif meta["title_keys"]:
            # 标题多域名均分份额，总和恒为 1（不各计 1.0 双计）
            share = 1.0 / len(meta["title_keys"])
            shares = {key: share for key in meta["title_keys"]
                      if key in raw}
        elif meta["tokens"]:
            shares = {}  # 标题明确是别的域名，不靠 IP 关联串计
        else:
            domain_shares = _attribution_shares(
                all_assoc.get(ip), None, today_start, 1.0,
                daily_weights=daily_today.get((ip, today_iso)),
                daily_is_proportion=True)
            shares = _shares_by_asset_key(
                domain_shares, ordered, key_cache)
        for key, share in shares.items():
            if share <= 0 or key not in raw:
                continue
            if success_docs[key] >= _SUCCESS_SAMPLE_DOCS:
                success_trunc[key] = True
                continue  # 只停该资产，其他资产继续计
            success_docs[key] += 1
            raw[key]["success_count"] += share
    for key in all_keys:
        raw[key]["success_truncated"] = success_trunc[key]
    return {k: _score_from_raw(v, now) for k, v in raw.items()}


def _segment(value, cuts):
    """分段计分：cuts=[(下限, 分), ...] 升序，取满足的最高档。"""
    score = 0
    for low, pts in cuts:
        if value >= low:
            score = pts
    return score


def _score_from_raw(r, now) -> dict:
    count_today_raw = float(r["count_today"] or 0)
    count_history_raw = float(r["count_history"] or 0)
    count_today = _display_count(count_today_raw)
    count_history = _display_count(count_history_raw)
    ips_week = r["ips"]
    # 严重程度只看今日：最高等级 + 该等级今日独立 IP 数分段
    sev_today = r.get("sev_ips_today") or {}
    max_rank_today = max(sev_today) if sev_today else -1
    max_sev = next((s for s, rank in _SEVERITY_RANK.items()
                    if rank == max_rank_today), None)
    sev_ip_count = len(sev_today.get(max_rank_today, ()))
    last_attack = r["last"]
    blocked_ips = r["blocked"]
    # 未封分母 = 已确认恶意（近7天 high/critical）且应自动封堵的 IP，
    # 排除手动待确认 pending；资产未开启自动封堵时不计处置风险。
    # pending 只排除尚未封堵的 IP：已封 IP 再加一条 pending
    # （另一渠道待确认）若也排除，分母缩小、未封比例被抬高，
    # 新增封堵记录反而涨分；已封 IP 本就以已封身份计分母。
    malicious = r.get("malicious_ips") or set()
    pending_ips = r.get("pending") or set()
    auto_eligible = r.get("auto_eligible", True)
    unblock_denom = malicious - (pending_ips - blocked_ips)
    unblocked = unblock_denom - blocked_ips
    unblocked_ratio = (
        len(unblocked) / len(unblock_denom)) if unblock_denom else 0.0
    asset_level = r.get("asset_level") or "S3"
    alert_inherit = round(min(5.0, r.get("alert_inherit") or 0.0), 2)

    factors = []
    # 1. 当日攻击次数 30 分（分段，每日清零；含历史降权匀出的 +5）
    s = _segment(count_today_raw, [(1, 5), (10, 10), (50, 16), (200, 22),
                               (500, 25), (1000, 28), (5000, 30)])
    factors.append({"name": "当日攻击次数", "value": count_today,
                    "score": s, "max": 30})
    # 2. 近7天独立 IP 10 分（分段，含今日共7个自然日）
    s = _segment(len(ips_week), [(1, 2), (2, 4), (5, 6), (10, 8), (50, 10)])
    factors.append({"name": "近7天独立IP", "value": len(ips_week),
                    "score": s, "max": 10})
    # 3. 攻击严重程度 15 分（今日最高等级按该等级独立 IP 数分段，
    #    单条 critical 只给 8 分；今日无攻击为 0，每日清零）
    s = _segment(sev_ip_count, _SEVERITY_SCORE[max_sev]) if max_sev else 0
    factors.append({
        "name": "攻击严重程度",
        "value": f"{max_sev}×{sev_ip_count}个IP" if max_sev else "无",
        "score": s, "max": 15})
    # 4. 最近攻击时间 10 分（正在进行口径：近10分钟满分、
    #    1小时一半、阶梯衰减；未来时间按现在封顶）
    if last_attack is None:
        s = 0
    else:
        age_min = max(0.0, (now - last_attack).total_seconds() / 60)
        s = (10 if age_min <= 10 else 8 if age_min <= 30
             else 5 if age_min <= 60 else 3 if age_min <= 180
             else 2 if age_min <= 360 else 1 if age_min <= 720 else 0)
    factors.append({
        "name": "最近攻击时间",
        "value": last_attack.strftime("%Y-%m-%d %H:%M:%S") if last_attack else "无",
        "score": s, "max": 10})
    # 5. 未封堵风险 15 分（已确认恶意 IP 未封比例，手动待确认
    #    不计分母；资产未开启自动封堵按同一比例计但最高一半
    #    7.5 分；已封按渠道作用域/到期/回查判定）
    if not unblock_denom or unblocked_ratio == 0:
        s = 0
    elif unblocked_ratio <= 0.25:
        s = 4
    elif unblocked_ratio <= 0.5:
        s = 8
    elif unblocked_ratio <= 0.75:
        s = 12
    else:
        s = 15
    if not auto_eligible:
        s = round(s / 2, 2)
    if not unblock_denom:
        unblock_value = "无已确认恶意IP"
    else:
        unblock_value = (f"{unblocked_ratio:.0%}"
                         f"（{len(unblocked)}/{len(unblock_denom)}）"
                         + ("" if auto_eligible
                            else "·未开自动封堵，最高一半"))
    factors.append({"name": "未封堵风险", "value": unblock_value,
                    "score": s, "max": 15})
    # 6. 攻击请求获得200响应 5 分（辅助证据：今日样本 200
    #    非根目录计数分段；200 不等于确认利用成功）
    success_raw = float(r.get("success_count") or 0)
    success_count = _display_count(success_raw)
    s = _segment(success_raw, [(1, 1.5), (5, 2.5), (20, 3.5),
                                 (50, 4.5), (100, 5)])
    factors.append({
        "name": "攻击请求获得200响应（辅助）",
        "value": (f"{success_count}次（今日样本，非确认利用成功"
                  + ("，已截断" if r.get("success_truncated") else "")
                  + "）"),
        "score": s, "max": 5})
    # 7. 攻击趋势 5 分（今日 vs 过去7天去峰日均：去掉最高
    #    一天后其余6天均值；突然爆发高分，骤降低分）
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    history_daily = r.get("history_daily") or {}
    past_daily = [float(history_daily.get(
        (today_start - timedelta(days=d)).date().isoformat(), 0.0))
        for d in range(1, 8)]
    depeak = (sum(past_daily) - max(past_daily)) / 6 if past_daily else 0.0
    if count_today_raw <= 0:
        trend_score = 0
    elif depeak <= 0:
        trend_score = 5 if count_today_raw >= 50 else 3 \
            if count_today_raw >= 10 else 1
    else:
        ratio = count_today_raw / depeak
        trend_score = (5 if ratio >= 2 else 4 if ratio >= 1.5
                       else 3 if ratio >= 1 else 2 if ratio >= 0.5
                       else 1)
        if count_today_raw < 10:
            trend_score = min(trend_score, 2)
    factors.append({
        "name": "攻击趋势（今日 vs 过去7天去峰日均）",
        "value": f"{count_today} vs {depeak:.1f}",
        "score": trend_score, "max": 5})
    # 8. 历史告警继承 5 分（今日之前未解决逐条衰减取最高，
    #    不按条数累加；已解决/误报归零，超7天0）
    peak_sev = r.get("alert_peak_severity") or ""
    factors.append({
        "name": "历史告警继承",
        "value": (f"历史未解决 {r.get('alert_count', 0)} 条"
                  + (f"·最高衰减{peak_sev}" if peak_sev else "")),
        "score": alert_inherit, "max": 5})
    # 9. 目标资产重要性乘数：只影响综合风险分，威胁评分单独
    #    保留（低等级资产高危威胁不被掩盖）；因子行 kind=
    #    multiplier，前端展示 +x/-x 分而非 score/max
    multiplier = _ASSET_LEVEL_MULTIPLIER.get(asset_level, 1.0)
    base_total = round(sum(f["score"] for f in factors), 2)
    threat = round(min(100.0, base_total / 95 * 100), 2)
    # 综合分必须在归一后的威胁评分上乘乘数：旧公式拿未归一的
    # 基础分（满分95）直接乘，S3 显示乘数 +0 分却比威胁评分
    # 低约 5%，因子展示与双分对不上。因子行 delta = 综合-威胁，
    # S3 恒为 0 且综合=威胁，展示自洽。
    total = round(min(100.0, threat * multiplier), 2)
    factors.append({
        "name": "目标资产重要性（乘数）",
        "value": f"{asset_level} ×{multiplier:.2f}",
        "score": round(total - threat, 2), "max": None,
        "kind": "multiplier"})

    def _level(v):
        return ("严重" if v >= 75 else "高" if v >= 50
                else "中" if v >= 25 else "低")
    level = _level(total)
    threat_level = _level(threat)
    # 排序/高威胁判定认双分较高者：S5 乘数 0.90 把综合分压到
    # 威胁评分以下时，列表排序与「高威胁」计数不得把真实威胁
    # 掩盖（sort_score/effective_level 供列表与前端共用）。
    sort_score = max(total, threat)
    count_24h = _display_count(float(r.get("count_24h") or 0))
    # 近7天含今日 = 今日 + 过去6天（history_daily 含过去7天）
    count_7d_raw = count_today_raw + sum(past_daily[:6])
    return {
        # score = 综合风险分（兼容既有排序/展示），threat_score
        # = 威胁评分（不乘重要性，S5 高危不被降低）
        "score": total, "level": level, "factors": factors,
        "threat_score": threat, "threat_level": threat_level,
        "sort_score": sort_score,
        "effective_level": _level(sort_score),
        "composite_score": total, "base_score": base_total,
        "importance_multiplier": multiplier,
        # 基础分满分95，威胁归一100，综合 S1 乘数后封顶100
        "max_score": 100,
        "score_label": SCORE_LABEL, "score_note": SCORE_NOTE,
        "attack_count_today": count_today,
        "attack_count_history": count_history,
        "attack_count_24h": count_24h,
        "attack_count_7d": _display_count(count_7d_raw),
        "attack_ips_7d": len(ips_week),
        "blocked_ips": len(blocked_ips & ips_week),
        # 态势列表「最高」仍是近7天口径，与评分今日严重因子分开
        "max_severity_7d": next(
            (sev for sev, rank in _SEVERITY_RANK.items()
             if rank == r.get("sev_rank", -1)), "无"),
        "asset_level": asset_level,
        "history_alerts_truncated": bool(r.get("alert_truncated")),
        "last_attack_at": (last_attack.strftime("%Y-%m-%d %H:%M:%S")
                           if last_attack else ""),
    }


def threat_score(db: Session, asset: DomainAsset, now=None) -> dict:
    """单资产评分 = 批量版特例（同一聚合口径，不再全表扫描）。"""
    return threat_scores(db, [asset], now=now)[_asset_key(asset)]
