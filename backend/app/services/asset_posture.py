"""资产态势：按资产维度看攻击行为。

口径与资产列表/Dashboard 完全一致：攻击次数、独立 IP、最高
严重程度、最近攻击、已封 IP 复用 whitelist_assets.threat_scores
同一聚合（白名单 IP 不计次数与分值）；本模块只补趋势、国家、
封堵状态/覆盖率/昨日对比/新IP/复犯与详情（未封清单/攻击类型）。

数据边界（如实标注，不假装精确）：
- 趋势/国家来自 addresses 台账：台账按 IP+日累加 attack_count、
  end_time 只留最近一次，按 end_time 分桶是近似分布。
- 路径/状态码台账没有字段，只能从近7d 告警 raw_logs 原始日志
  样本里提取（上限扫描 200 条告警），是样本分布不是全量统计，
  API 以 path_note 明示；无样本时返回空，不编造。
"""
from __future__ import annotations

import json
from collections import Counter
from datetime import timedelta

from sqlalchemy.orm import Session

from app.models.address import Address
from app.models.alert import Alert
from app.models.asset import DomainAsset
from app.models.blocklist import BlocklistEntry
from app.services import whitelist_assets as wa
from app.utils.timezone import local_now

_FMT = "%Y-%m-%d %H:%M:%S"
_SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
PATH_NOTE = "成功访问路径只统计状态码200且不含根目录 /，来自近7天告警原始日志样本，非全量统计"
_ALERT_SCAN_LIMIT = 200


def _owner_map(assets):
    ordered = wa._sorted_assets(assets)
    cache = {}

    def owner(host):
        host = (host or "").lower()
        if host not in cache:
            asset = wa._asset_for_host(host, ordered) if host else None
            cache[host] = asset.id if asset else None
        return cache[host]

    return owner


def _empty_extra(now):
    return {
        "attack_count_7d": 0,
        "attack_count_today": 0,
        "attack_count_yesterday": 0,
        "trend_24h": [0] * 12,   # 每 2 小时一桶
        "countries": Counter(),
        "pending_blocks": 0,
        "failed_blocks": 0,
        "ips_7d": set(),
        "new_ips": set(),
        "repeat_ips": set(),
    }


def _extras(db: Session, assets, now):
    """每资产趋势/国家/封堵待处理数（白名单排除，固定数条查询）。"""
    extras = {a.id: _empty_extra(now) for a in assets}
    if not assets:
        return extras
    domains = sorted({a.domain.lower() for a in assets if a.domain})
    if not domains:
        return extras
    owner = _owner_map(assets)
    is_wl = wa.whitelist_matcher(db, now=now)
    day_ago = now - timedelta(hours=24)
    week_ago = now - timedelta(days=7)
    rows = (db.query(Address.domain, Address.ip_address, Address.country,
                     Address.attack_count, Address.end_time)
            .filter(Address.end_time >= week_ago,
                    wa._domain_filter(Address.domain, domains)).all())
    for domain, ip, country, count, end_time in rows:
        if ip and is_wl(ip):
            continue
        key = owner(domain)
        if key is None or end_time is None:
            continue
        e = extras[key]
        n = int(count or 0)
        e["attack_count_7d"] += n
        if country:
            e["countries"][country] += n
        days_back = (now.date() - end_time.date()).days
        if days_back == 0:
            e["attack_count_today"] += n
        elif days_back == 1:
            e["attack_count_yesterday"] += n
        if ip:
            e["ips_7d"].add(ip)
        if end_time >= day_ago:
            hours_back = (now - end_time).total_seconds() / 3600
            idx = 11 - int(hours_back // 2)
            if 0 <= idx < 12:
                e["trend_24h"][idx] += n
    # 新 IP：台账首次出现就在今天（全量 min(end_time)，非仅 7d 窗口）
    from sqlalchemy import func
    for domain, ip, first_seen in (
            db.query(Address.domain, Address.ip_address,
                     func.min(Address.end_time))
            .filter(wa._domain_filter(Address.domain, domains))
            .group_by(Address.domain, Address.ip_address).all()):
        if not ip or is_wl(ip) or first_seen is None:
            continue
        key = owner(domain)
        if key is not None and ip in extras[key]["ips_7d"] \
                and first_seen.date() == now.date():
            extras[key]["new_ips"].add(ip)
    # 复犯：曾封堵后到期/解封，近7d 又来攻击（当前未 active 的在详情标）
    for domain, ip in (
            db.query(BlocklistEntry.domain, BlocklistEntry.ip)
            .filter(BlocklistEntry.status.in_(("expired", "removed")),
                    wa._domain_filter(BlocklistEntry.domain, domains))
            .distinct().all()):
        if not ip or is_wl(ip):
            continue
        key = owner(domain)
        if key is not None and ip in extras[key]["ips_7d"]:
            extras[key]["repeat_ips"].add(ip)
    for domain, status, ip in (
            db.query(BlocklistEntry.domain, BlocklistEntry.status,
                     BlocklistEntry.ip)
            .filter(BlocklistEntry.status.in_(("pending", "failed")),
                    wa._domain_filter(BlocklistEntry.domain, domains))
            .distinct().all()):
        if ip and is_wl(ip):
            continue
        key = owner(domain)
        if key is None:
            continue
        if status == "pending":
            extras[key]["pending_blocks"] += 1
        else:
            extras[key]["failed_blocks"] += 1
    return extras


def _posture_row(asset, threat, extra):
    ips = threat["attack_ips_7d"]
    blocked = threat["blocked_ips"]
    return {
        "id": asset.id, "domain": asset.domain,
        "business_line": asset.business_line or "",
        "owner": asset.owner or "",
        "importance": asset.importance or "medium",
        "enabled": bool(asset.enabled),
        "confirmed": bool(asset.confirmed),
        "source": asset.source or "manual",
        "allow_auto_block": bool(asset.allow_auto_block),
        "threat": threat,
        "attack_count_24h": threat["attack_count_24h"],
        "attack_count_7d": extra["attack_count_7d"],
        "attack_ips_7d": ips,
        "max_severity": next(
            (f["value"] for f in threat["factors"]
             if f["name"] == "最高严重程度"), "无"),
        "last_attack_at": threat["last_attack_at"],
        "trend_24h": extra["trend_24h"],
        "attack_count_today": extra["attack_count_today"],
        "attack_count_yesterday": extra["attack_count_yesterday"],
        "vs_yesterday_pct": (
            round((extra["attack_count_today"]
                   - extra["attack_count_yesterday"]) * 100
                  / extra["attack_count_yesterday"])
            if extra["attack_count_yesterday"] else None),
        "new_ips_today": len(extra["new_ips"]),
        "repeat_ips": len(extra["repeat_ips"]),
        "coverage_rate": (round(blocked * 100 / ips) if ips else None),
        "country_top": [{"country": c, "count": n} for c, n in
                        extra["countries"].most_common(5)],
        "block_status": {
            "blocked_ips": blocked,
            "unblocked_ips": max(ips - blocked, 0),
            "pending": extra["pending_blocks"],
            "failed": extra["failed_blocks"],
        },
    }


def asset_postures(db: Session, now=None) -> dict:
    """全部资产态势列表（按风险参考分降序，待确认单独标记）。"""
    now = now or local_now()
    assets = db.query(DomainAsset).all()
    threats = wa.threat_scores(db, assets, now=now)
    extras = _extras(db, assets, now)
    rows = [_posture_row(a, threats[a.id], extras[a.id]) for a in assets]
    rows.sort(key=lambda r: r["threat"]["score"], reverse=True)
    return {
        "list": rows, "total": len(rows),
        "pending_total": sum(1 for r in rows if not r["confirmed"]),
        "score_label": wa.SCORE_LABEL, "score_note": wa.SCORE_NOTE,
        "path_note": PATH_NOTE,
    }


_ATTACK_TYPES = ("扫描探测", "敏感路径", "登录爆破", "200成功", "其他")
_LOGIN_HINTS = ("login", "signin", "sign-in", "auth", "password", "passwd")
_SENSITIVE_HINTS = (".env", ".git", "wp-admin", "wp-login", "phpmyadmin",
                    "/admin", "actuator", "swagger", "config", "backup",
                    ".sql", ".bak", "prod-api", "debug", "console")


def _attack_type(uri: str, status) -> str:
    """样本单条分类（优先级：登录>敏感>200>扫描）。根目录 200 不算成功。"""
    u = (uri or "").lower()
    if any(h in u for h in _LOGIN_HINTS):
        return "登录爆破"
    if any(h in u for h in _SENSITIVE_HINTS):
        return "敏感路径"
    if str(status) == "200" and u not in ("", "/"):
        return "200成功"
    if str(status) in ("403", "404"):
        return "扫描探测"
    return "其他"


def _sample_hour(stamp: str):
    """样本时间戳取小时（北京时间口径：带时区转上海，裸时间按上海）。"""
    if not stamp:
        return None
    try:
        from datetime import datetime, timezone
        text = stamp.replace("Z", "+00:00")
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is not None:
            from app.utils.timezone import to_local
            dt = to_local(dt)
        return dt.hour
    except (ValueError, TypeError):
        return None


def _path_status_sample(db: Session, asset, now):
    """近7d 告警原始日志样本：路径/状态码分布（只认本资产域名）。"""
    week_ago = now - timedelta(days=7)
    alerts = (db.query(Alert.raw_logs)
              .filter(Alert.created_at >= week_ago,
                      Alert.raw_logs.isnot(None), Alert.raw_logs != "")
              .order_by(Alert.id.desc())
              .limit(_ALERT_SCAN_LIMIT).all())
    paths, statuses, types = Counter(), Counter(), Counter()
    per_ip = {}  # ip -> {hours:Counter, paths:Counter, domains:Counter}
    domain = asset.domain.lower()
    for (raw,) in alerts:
        try:
            docs = json.loads(raw)
        except (TypeError, ValueError):
            continue
        if isinstance(docs, dict):
            docs = [docs]
        if not isinstance(docs, list):
            continue
        for doc in docs:
            if not isinstance(doc, dict):
                continue
            host = str(doc.get("server_name") or doc.get("host")
                       or doc.get("domain") or "").lower()
            if not wa._host_matches(host, domain):
                continue
            uri = str(doc.get("request_uri") or doc.get("uri")
                      or doc.get("path") or "").split("?")[0]
            status = doc.get("request_status", doc.get("status"))
            if uri and uri != "/" and str(status) == "200":
                paths[uri] += 1
            if status not in (None, ""):
                statuses[str(status)] += 1
            types[_attack_type(uri, status)] += 1
            ip = str(doc.get("src_ip") or doc.get("ip") or "")
            if ip:
                prof = per_ip.setdefault(ip, {"hours": Counter(),
                    "paths": Counter(), "domains": Counter()})
                prof["domains"][host] += 1
                # 成功访问路径：只记 200，根目录 / 排除（与200成功分类同口径）
                if uri and uri != "/" and str(status) == "200":
                    prof["paths"][uri] += 1
                stamp = str(doc.get("@timestamp") or doc.get("timestamp")
                            or doc.get("time") or "")
                hour = _sample_hour(stamp)
                if hour is not None:
                    prof["hours"][hour] += 1
    return {
        "path_top": [{"path": p, "count": n}
                     for p, n in paths.most_common(10)],
        "status_dist": [{"status": s, "count": n} for s, n in
                        sorted(statuses.items(),
                               key=lambda kv: -kv[1])],
        "ip_profiles": {ip: {
            "time_dist": [{"hour": h, "count": prof["hours"].get(h, 0)}
                          for h in range(24)],
            "path_top": [{"path": pth, "count": n} for pth, n in
                         prof["paths"].most_common(10)],
            "domain_dist": [{"domain": d, "count": n} for d, n in
                            prof["domains"].most_common(10)],
            "sample_docs": sum(prof["domains"].values()),
        } for ip, prof in per_ip.items()},
        "attack_types": [{"type": t, "count": types.get(t, 0)}
                         for t in _ATTACK_TYPES],
        "sample_docs": sum(statuses.values()) or sum(paths.values()),
        "path_note": PATH_NOTE,
    }


def asset_posture_detail(db: Session, asset: DomainAsset, now=None) -> dict:
    """单资产详情：态势 + 攻击 IP（带封堵/白名单/复犯标签）+ 攻击类型样本。"""
    now = now or local_now()
    threat = wa.threat_scores(db, [asset], now=now)[asset.id]
    extra = _extras(db, [asset], now)[asset.id]
    row = _posture_row(asset, threat, extra)
    is_wl = wa.whitelist_matcher(db, now=now)
    week_ago = now - timedelta(days=7)
    addr_rows = (db.query(Address)
                 .filter(Address.end_time >= week_ago,
                         wa._domain_filter(Address.domain,
                                           [asset.domain.lower()]))
                 .order_by(Address.end_time.desc()).all())
    blocked_ips = {r[0] for r in db.query(BlocklistEntry.ip)
                   .filter(BlocklistEntry.status == "active",
                           wa._domain_filter(BlocklistEntry.domain,
                                             [asset.domain.lower()]))
                   .distinct().all()}
    by_ip = {}
    for r in addr_rows:
        if wa._asset_for_host((r.domain or "").lower(), [asset]) is None:
            continue
        wl = bool(r.ip_address and is_wl(r.ip_address))
        entry = by_ip.setdefault(r.ip_address, {
            "ip": r.ip_address, "country": r.country or "",
            "domain": r.domain or "", "attack_count": 0,
            "severity": r.severity or "medium", "last_attack_at": "",
            "blocked": r.ip_address in blocked_ips,
            "whitelisted": wl,
            "is_new": r.ip_address in extra["new_ips"],
            "is_repeat": r.ip_address in extra["repeat_ips"],
        })
        if not wl:  # 白名单不计次数（与评分同口径），但单独可见
            entry["attack_count"] += int(r.attack_count or 0)
        if _SEV_RANK.get(r.severity, -1) > _SEV_RANK.get(
                entry["severity"], -1):
            entry["severity"] = r.severity
        stamp = r.end_time.strftime(_FMT) if r.end_time else ""
        if stamp > entry["last_attack_at"]:
            entry["last_attack_at"] = stamp
            entry["domain"] = r.domain or entry["domain"]
            entry["country"] = r.country or entry["country"]
    ips = sorted(by_ip.values(),
                 key=lambda e: (e["whitelisted"], -e["attack_count"]))
    row.update({
        # 单一攻击 IP 列表：已封/未封/白名单/复犯/新IP 标签都在行内
        "attack_ips": ips[:100],
        "asn_note": "台账无 ASN 字段，来源只到国家",
        **_path_status_sample(db, asset, now),
    })
    return row
