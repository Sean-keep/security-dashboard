"""白名单 + 域名资产 + 资产威胁评分。

白名单统一数据源 = whitelist_entries 表；旧设置页文本白名单
（system_config.auto_block_whitelist）与地址台账 status=whitelist
在读取时兼容合并，并可一键迁移进新表（sync_legacy_whitelist，
幂等）。封堵前检查只走 whitelist_reason() 一处。

资产匹配：攻击域名后缀匹配资产主域名（子域名自动归属），
最长匹配优先。资产外域名/资产禁用自动封堵时，自动封堵跳过
（只告警），手动封堵不受资产限制（界面提示非资产域名）。

威胁评分 0-100，权重（透明口径，页面同表展示）：
  近24h 攻击次数      30 分（对数缩放，>=1000 次满分）
  近7d 独立攻击 IP 数 20 分（对数缩放，>=100 个满分）
  最高严重程度        20 分（critical 20 / high 15 / medium 8 / low 3）
  最近攻击新鲜度      15 分（1h 内 15，24h 内 10，7d 内 5，更早 0）
  未封比例            10 分（攻击 IP 中未在封堵台账 active 的比例）
  趋势                5 分（近24h 次数 vs 前6天日均，涨得越快越高）
数据来自 addresses 台账（attack_count/severity/end_time）与
blocklist 台账，不编造；无数据 = 0 分低威胁。
"""
from __future__ import annotations

import ipaddress
import math
from datetime import timedelta
from typing import Optional

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.models.address import Address
from app.models.asset import DomainAsset
from app.models.blocklist import BlocklistEntry
from app.models.config import SystemConfig
from app.models.whitelist import WhitelistEntry
from app.utils.timezone import local_now

logger = get_logger(__name__)

LEGACY_WHITELIST_KEY = "auto_block_whitelist"
_SEVERITY_SCORE = {"critical": 20, "high": 15, "medium": 8, "low": 3}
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


def whitelist_reason(db: Session, ip) -> Optional[str]:
    """IP 在白名单内返回原因文案，否则 None。统一检查入口。"""
    now = local_now()
    rows = (db.query(WhitelistEntry)
            .filter(WhitelistEntry.enabled.is_(True)).all())
    for row in rows:
        if row.expires_at and row.expires_at <= now:
            continue  # 过期自动失效
        if _value_matches(row.value, ip):
            return (f"{ip} 在封堵白名单（{row.value}"
                    + (f"，{row.reason}" if row.reason else "")
                    + "）内，永不封堵")
    # 兼容旧设置页文本白名单（未迁移前同样生效）
    cfg = db.query(SystemConfig).filter(
        SystemConfig.key == LEGACY_WHITELIST_KEY).first()
    if cfg and cfg.value:
        for item in str(cfg.value).replace(",", "\n").splitlines():
            item = item.strip()
            if item and _value_matches(item, ip):
                return f"{ip} 在封堵白名单（{item}，旧配置）内，永不封堵"
    # 兼容地址台账白名单标记
    hit = (db.query(Address)
           .filter(Address.ip_address == str(ip),
                   Address.status == "whitelist").first())
    if hit:
        return f"{ip} 在攻击地址台账中标记为白名单，永不封堵"
    return None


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
    return {"added": added, "total": len(existing)}


# ── 资产 ──────────────────────────────────────────────────────────────

# 常见二级公共后缀：主域名取三段（a.example.co.uk -> example.co.uk）
_SECOND_LEVEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.hk", "com.tw", "com.sg", "com.au", "co.jp", "co.kr", "com.br",
    "co.in", "com.mx", "co.za", "com.tr", "com.pl",
}


def registrable_domain(host: str) -> str:
    """攻击域名 -> 主域名（www.a.example.com -> example.com）。"""
    parts = [p for p in str(host or "").strip().lower().rstrip(".").split(".") if p]
    if len(parts) < 2:
        return ""
    if len(parts) >= 3 and ".".join(parts[-2:]) in _SECOND_LEVEL_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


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
    for asset in db.query(DomainAsset).all():
        d = asset.domain.lower()
        if host == d or host.endswith("." + d):
            return asset
    asset = DomainAsset(
        domain=main, allow_auto_block=False, enabled=True,
        source="auto_discovered", confirmed=False,
        created_by="system", remark="由攻击域名自动识别，待确认")
    db.add(asset)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        return db.query(DomainAsset).filter(
            DomainAsset.domain == main).first()
    logger.info("auto-discovered domain asset %s (pending confirm)", main)
    if commit:
        db.commit()
    return asset

def match_asset(db: Session, domain: str) -> Optional[DomainAsset]:
    """攻击域名 → 资产（后缀匹配，最长主域名优先）。"""
    host = str(domain or "").strip().lower().rstrip(".")
    if not host:
        return None
    best = None
    for asset in (db.query(DomainAsset)
                  .filter(DomainAsset.enabled.is_(True)).all()):
        d = asset.domain.lower()
        if host == d or host.endswith("." + d):
            if best is None or len(d) > len(best.domain):
                best = asset
    return best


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


# ── 威胁评分 ──────────────────────────────────────────────────────────

def _domain_addresses(db: Session, asset: DomainAsset):
    rows = db.query(Address).all()
    d = asset.domain.lower()
    return [r for r in rows
            if (r.domain or "").lower() == d
            or (r.domain or "").lower().endswith("." + d)]


def threat_score(db: Session, asset: DomainAsset, now=None) -> dict:
    now = now or local_now()
    rows = _domain_addresses(db, asset)
    day_ago = now - timedelta(hours=24)
    week_ago = now - timedelta(days=7)

    def _count(subset):
        return sum(int(r.attack_count or 0) for r in subset)

    recent = [r for r in rows if r.end_time and r.end_time >= day_ago]
    week = [r for r in rows if r.end_time and r.end_time >= week_ago]
    prev = [r for r in week if r.end_time and r.end_time < day_ago]
    count_24h = _count(recent)
    count_prev_daily = _count(prev) / 6.0
    ips_week = {r.ip_address for r in week if r.ip_address}
    max_sev = max((r.severity or "low" for r in week),
                  key=lambda s: _SEVERITY_RANK.get(s, 0), default=None)
    last_attack = max((r.end_time for r in rows if r.end_time), default=None)

    blocked_ips = {
        e.ip for e in db.query(BlocklistEntry)
        .filter(BlocklistEntry.status == "active").all()
        if (e.domain or "").lower() == asset.domain.lower()
        or (e.domain or "").lower().endswith("." + asset.domain.lower())
    }
    unblocked_ratio = (
        len(ips_week - blocked_ips) / len(ips_week)) if ips_week else 0.0

    factors = []
    # 1. 近24h 攻击次数 30 分（对数）
    s = 30 * min(1.0, math.log10(count_24h + 1) / 3) if count_24h else 0
    factors.append({"name": "近24h攻击次数", "value": count_24h,
                    "score": round(s, 1), "max": 30})
    # 2. 近7d 独立攻击 IP 20 分（对数）
    s = 20 * min(1.0, math.log10(len(ips_week) + 1) / 2) if ips_week else 0
    factors.append({"name": "近7d独立攻击IP数", "value": len(ips_week),
                    "score": round(s, 1), "max": 20})
    # 3. 最高严重程度 20 分
    s = _SEVERITY_SCORE.get(max_sev, 0) if max_sev else 0
    factors.append({"name": "最高严重程度", "value": max_sev or "无",
                    "score": s, "max": 20})
    # 4. 最近攻击新鲜度 15 分
    if last_attack is None:
        s = 0
    elif last_attack >= now - timedelta(hours=1):
        s = 15
    elif last_attack >= day_ago:
        s = 10
    elif last_attack >= week_ago:
        s = 5
    else:
        s = 0
    factors.append({
        "name": "最近攻击时间",
        "value": last_attack.strftime("%Y-%m-%d %H:%M:%S") if last_attack else "无",
        "score": s, "max": 15})
    # 5. 未封比例 10 分
    s = round(10 * unblocked_ratio, 1)
    factors.append({"name": "攻击IP未封比例",
                    "value": f"{unblocked_ratio:.0%}",
                    "score": s, "max": 10})
    # 6. 趋势 5 分
    if count_24h == 0:
        s = 0
    elif count_prev_daily <= 0:
        s = 5
    else:
        ratio = count_24h / count_prev_daily
        s = 5 if ratio >= 3 else 3 if ratio >= 1.5 else 1 if ratio >= 1 else 0
    factors.append({"name": "趋势（24h vs 前6天日均）",
                    "value": f"{count_24h} vs {count_prev_daily:.1f}",
                    "score": s, "max": 5})

    total = round(min(100.0, sum(f["score"] for f in factors)), 1)
    level = ("严重" if total >= 75 else "高" if total >= 50
             else "中" if total >= 25 else "低")
    return {
        "score": total, "level": level, "factors": factors,
        "attack_count_24h": count_24h,
        "attack_ips_7d": len(ips_week),
        "blocked_ips": len(blocked_ips & ips_week),
        "last_attack_at": (last_attack.strftime("%Y-%m-%d %H:%M:%S")
                           if last_attack else ""),
    }
