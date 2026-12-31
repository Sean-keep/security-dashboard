"""资产态势：按资产维度看攻击行为。

口径与资产列表/Dashboard 完全一致：攻击次数、独立 IP、最高
严重程度、最近攻击、已封 IP 复用 whitelist_assets.threat_scores
同一聚合（白名单 IP 不计次数与分值）；本模块只补趋势、国家、
封堵状态/覆盖率/昨日对比/新IP/复犯与详情（未封清单/攻击类型）。

数据边界（如实标注，不假装精确）：
- 趋势/国家来自 addresses 台账：台账按 IP+日累加 attack_count、
  end_time 只留最近一次，按 end_time 分桶是近似分布。
- 攻击类型台账没有字段，只能从近7d 告警 raw_logs 原始日志
  样本里提取（上限扫描 200 条告警），是样本分布不是全量统计。
- 点攻击 IP 的图表（时间/成功路径/域名）不再靠告警样本：
  ip_chart 按 IP 直查原始日志 ES 近7天聚合（索引只用
  online*nginx*，online*admin* 只供规则告警不进态势；字段形态
  双查，路径 request_url/request_uri 双字段），严重 IP 的成功
  路径查不到时明确报原因，
  不静默返回空。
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
PATH_NOTE = ("成功访问路径（request_url）只统计状态码200且不含根目录 /，"
             "显示 Top5；点攻击 IP 时按 IP 直查近7天原始日志 ES"
             "（索引 online*nginx*，非告警样本）；"
             "攻击类型仍为告警原始日志样本分布")
# 资产态势原始日志只查 nginx 索引：online*admin* 只在规则里作告警用，
# 态势/攻击图/趋势/成功路径都不查 admin，也不叠加规则/默认索引。
POSTURE_INDEX = "online*nginx*"
_PATH_FIELDS = ("request_url", "request_uri")
_ALERT_SCAN_LIMIT = 200


def _clean_path(raw: str) -> str:
    """request_url 可能是完整 URL 或带查询串，统一成纯路径。"""
    from urllib.parse import urlparse
    text = (raw or "").strip()
    if text.startswith(("http://", "https://")):
        text = urlparse(text).path or "/"
    return text.split("?")[0].split("#")[0]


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
             if f["name"] == "攻击严重程度"), "无"),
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
            uri = _clean_path(str(doc.get("request_url")
                                  or doc.get("request_uri")
                                  or doc.get("uri")
                                  or doc.get("path") or ""))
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
                     for p, n in paths.most_common(5)],
        "status_dist": [{"status": s, "count": n} for s, n in
                        sorted(statuses.items(),
                               key=lambda kv: -kv[1])],
        "ip_profiles": {ip: {
            # 只回有数据的小时：空小时画零柱是噪音，前端不显示
            "time_dist": [{"hour": h, "count": n} for h, n in
                          sorted(prof["hours"].items()) if n > 0],
            "path_top": [{"path": pth, "count": n} for pth, n in
                         prof["paths"].most_common(5)],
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


# ── 点攻击 IP 图表：直查原始日志 ES ─────────────────────────────
# 告警样本上限扫 200 条，严重 IP 的成功路径很容易不在样本里而
# 显示为空。图表改按 IP 直查 ES 近7天聚合：索引只用
# online*nginx*（online*admin* 只供规则告警）；src_ip /
# request_url / request_uri / server_name 字段形态（keyword 与
# text+keyword 混合）双查，request_status 数值/字符串双查。
# 路径字段日志里是 request_url，只查 request_uri 会全空，故双字段
# 聚合合并后取 Top5。

def _es_from_config(db: Session):
    from app.core.config import (effective_config_value,
                                 es_verify_certs_from_config)
    from app.models.config import SystemConfig
    from app.services.es_service import ESConfig, get_es_service
    keys = ["es_host", "es_port", "es_scheme", "es_verify_certs",
            "es_user", "es_password", "es_index"]
    vals = {}
    for key in keys:
        cfg = db.query(SystemConfig).filter(
            SystemConfig.key == key).first()
        vals[key] = effective_config_value(
            key, cfg.value if cfg else "")[0]
    return get_es_service(ESConfig(
        host=vals.get("es_host") or "localhost",
        port=int(vals.get("es_port") or "9200"),
        scheme=vals.get("es_scheme") or "https",
        verify_certs=es_verify_certs_from_config(
            vals.get("es_verify_certs")),
        user=vals.get("es_user") or "",
        password=vals.get("es_password") or "",
        default_index=vals.get("es_index") or "security-logs-*"))


def _dual_term(field, value):
    """keyword / text+keyword 双形态 term（should 任一命中）。"""
    return {"bool": {"should": [{"term": {field: value}},
                                {"term": {f"{field}.keyword": value}}],
                     "minimum_should_match": 1}}


def _terms_agg(es, index, field, size=10, extra_filter=None, sub_aggs=None):
    """形态安全的 terms 聚合：混合 mapping 按 _index 分流双形态，
    未知形态用 .keyword（字段不存在返回空桶不报错）。"""
    keyword_idx, text_idx = [], []
    try:
        keyword_idx, text_idx = es._field_form_indices(field, index=index)
    except Exception:
        pass
    parts = []
    if keyword_idx:
        parts.append((keyword_idx, field))
    if text_idx:
        parts.append((text_idx, f"{field}.keyword"))
    if not parts:
        agg = {"terms": {"field": f"{field}.keyword", "size": size}}
        if sub_aggs:
            agg = {**agg, "aggs": sub_aggs}
        if extra_filter:
            return {"filter": extra_filter, "aggs": {"vals": agg}}
        return {"filter": {"match_all": {}}, "aggs": {"vals": agg}}
    aggs = {}
    for i, (idxs, agg_field) in enumerate(parts):
        filt = {"bool": {"must": [{"terms": {"_index": idxs}}]}}
        if extra_filter:
            filt["bool"]["must"].append(extra_filter)
        vals = {"terms": {"field": agg_field, "size": size}}
        if sub_aggs:
            vals = {**vals, "aggs": sub_aggs}
        aggs[f"form{i}"] = {"filter": filt, "aggs": {"vals": vals}}
    return {"filter": {"match_all": {}}, "aggs": aggs}


def _merge_buckets(agg) -> Counter:
    """合并 _terms_agg 各形态桶（兼容 filter 包裹与裸 terms）。"""
    out = Counter()
    if not isinstance(agg, dict):
        return out
    if "buckets" in agg:
        for b in agg["buckets"]:
            out[str(b["key"])] += int(b.get("doc_count") or 0)
        return out
    for sub in agg.values():
        if isinstance(sub, dict):
            out.update(_merge_buckets(sub))
    return out


def _merge_domain_buckets(agg) -> dict:
    """域名桶合并（含每域名成功路径子聚合），跨字段形态累加。"""
    out = {}
    if not isinstance(agg, dict):
        return out
    if "buckets" in agg:
        for b in agg["buckets"]:
            entry = out.setdefault(str(b["key"]),
                                   {"count": 0, "paths": Counter(),
                                    "hours": Counter()})
            entry["count"] += int(b.get("doc_count") or 0)
            for hb in (b.get("hours") or {}).get("buckets") or []:
                hour = _sample_hour(str(hb.get("key_as_string") or ""))
                if hour is not None and hb.get("doc_count"):
                    entry["hours"][hour] += int(hb["doc_count"])
            for key in ("paths", "paths_url"):
                for path, n in _merge_buckets(b.get(key)).items():
                    clean = _clean_path(path)
                    if clean and clean != "/":
                        entry["paths"][clean] += n
        return out
    for sub in agg.values():
        if isinstance(sub, dict):
            for domain, v in _merge_domain_buckets(sub).items():
                entry = out.setdefault(domain,
                                       {"count": 0, "paths": Counter(),
                                        "hours": Counter()})
                entry["count"] += v["count"]
                entry["paths"].update(v["paths"])
                entry["hours"].update(v["hours"])
    return out


def ip_chart(db: Session, asset: DomainAsset, ip: str, now=None,
             es=None) -> dict:
    """单 IP 近7天攻击图表：时间分布/成功路径/域名，直查原始日志 ES。

    查不到/查失败都明确给 reason，不静默空（严重 IP 成功路径为空
    必须能区分是真没有还是没查到）。
    """
    now = now or local_now()
    es = es or _es_from_config(db)
    index = POSTURE_INDEX
    from datetime import timezone as _tz
    from app.utils.timezone import to_utc
    gte = to_utc(now - timedelta(days=7)).astimezone(
        _tz.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    ip_filter = {"bool": {"should": [
        _dual_term("src_ip", ip), _dual_term("ip_address", ip)],
        "minimum_should_match": 1}}
    success_filter = {"bool": {
        "should": [{"term": {"request_status": 200}},
                   {"term": {"request_status": "200"}},
                   {"term": {"request_status.keyword": "200"}}],
        "minimum_should_match": 1,
        "must_not": [_dual_term(f, v) for f in _PATH_FIELDS
                     for v in ("/", "")]}}
    body = {
        "size": 0, "track_total_hits": True,
        "query": {"bool": {"must": [
            {"range": {"@timestamp": {"gte": gte}}}, ip_filter]}},
        "aggs": {
            "hours": {"date_histogram": {
                "field": "@timestamp", "fixed_interval": "1h",
                "time_zone": "Asia/Shanghai", "min_doc_count": 1}},
            "paths": _terms_agg(es, index, "request_uri", size=20,
                                extra_filter=success_filter),
            "paths_url": _terms_agg(es, index, "request_url", size=20,
                                    extra_filter=success_filter),
            "domains": _terms_agg(
                es, index, "server_name", size=20,
                sub_aggs={
                    "paths": _terms_agg(
                        es, index, "request_uri", size=20,
                        extra_filter=success_filter),
                    "paths_url": _terms_agg(
                        es, index, "request_url", size=20,
                        extra_filter=success_filter),
                    "hours": {"date_histogram": {
                        "field": "@timestamp", "fixed_interval": "1h",
                        "time_zone": "Asia/Shanghai",
                        "min_doc_count": 1}}}),
        },
    }
    base = {"ip": ip, "source": "es", "index": index,
            "time_dist": [], "path_top": [], "domain_dist": [],
            "total_docs": 0, "error": "", "reason": "",
            "path_note": PATH_NOTE}
    try:
        result = es._search(index, body)
    except Exception as exc:  # ES 不通/索引不存在：明示，不装空
        base["error"] = f"原始日志 ES 查询失败：{exc}"
        base["reason"] = base["error"]
        return base
    total = ((result.get("hits") or {}).get("total") or {})
    total = total.get("value", 0) if isinstance(total, dict) else total
    base["total_docs"] = int(total or 0)
    aggs = result.get("aggregations") or {}
    hours = Counter()
    for b in (aggs.get("hours") or {}).get("buckets") or []:
        stamp = str(b.get("key_as_string") or "")
        hour = _sample_hour(stamp)
        # date_histogram 已按 Asia/Shanghai 分桶，key_as_string 带
        # +08:00；_sample_hour 转上海后取小时不重复偏移
        if hour is not None and b.get("doc_count"):
            hours[hour] += int(b["doc_count"])
    base["time_dist"] = [{"hour": h, "count": n}
                         for h, n in sorted(hours.items()) if n > 0]
    paths = Counter()
    for key in ("paths", "paths_url"):
        for raw, n in _merge_buckets(aggs.get(key)).items():
            clean = _clean_path(raw)
            if clean and clean != "/":
                paths[clean] += n
    base["path_top"] = [{"path": p, "count": n}
                        for p, n in paths.most_common(5)]
    domain_map = _merge_domain_buckets(aggs.get("domains"))
    base["domain_dist"] = [
        {"domain": d, "count": v["count"],
         "success_paths": [{"path": p, "count": n} for p, n in
                           v["paths"].most_common(5)],
         # 攻击趋势多线：只回有数据小时，无攻击域名前端不画线
         "trend": [{"hour": h, "count": n} for h, n in
                   sorted(v["hours"].items()) if n > 0]}
        for d, v in sorted(domain_map.items(),
                           key=lambda kv: -kv[1]["count"])[:20]]
    if not base["total_docs"]:
        base["reason"] = (f"近7天原始日志（索引 {index}）无 {ip} 记录："
                          "可能日志已过期清理，或该 IP 只在台账/告警里")
    elif not base["path_top"]:
        base["reason"] = (f"近7天原始日志 {base['total_docs']} 条中无成功"
                          "访问路径（状态码200且非根目录 / 为 0），"
                          "该 IP 请求均被拦截/未命中")
    return base
