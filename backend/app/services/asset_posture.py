"""资产态势：按资产维度看攻击行为。

口径与资产列表/Dashboard 完全一致：攻击次数、独立 IP、最高
严重程度、最近攻击、已封 IP 复用 whitelist_assets.threat_scores
同一聚合（白名单 IP 不计次数与分值）；本模块只补趋势、国家、
封堵状态/覆盖率/昨日对比/新IP/复犯与详情（未封清单/攻击类型）。

数据边界（如实标注，不假装精确）：
- 趋势/国家来自 addresses 台账：次数按当日逐日计数归属
  （首次出现晚于该日的关联不参与，份额守恒），台账行跨
  零点拆日与写入语义对齐（创建日建行、首窗只记增量，
  不与昨日行重复计），严重程度取台账与同 IP 当日告警
  最高值；覆盖率分母认原始份额 >0 的 IP，低次数多域名
  IP 不被 round 排除。
- 攻击类型台账没有字段，先从所选窗口告警 raw_logs 样本提取
  （上限扫描 200 条告警/5000 条文档，超限标 truncated，
  白名单 IP 文档不计），是样本分布不是全量统计；展示 IP 在
  样本里没有类型时（未达告警阈值/告警无 raw_logs/样本截断
  都会这样，严重 IP 也会），再按 IP 直查原始日志 ES
  online*nginx* 同窗口补全，仍查不到在 attack_types_note
  明示原因，不留空白。无 server_name 的文档不直接丢：
  主机名/log_topics/日志文件推断归属，推断不出时靠攻击 IP
  归属本资产样本。
- 点攻击 IP 的图表（时间/成功路径/域名）不再靠告警样本：
  ip_chart 按 src_ip 直查原始日志 ES 近7天聚合（索引优先
  online*nginx*，无结果时放宽时间过滤、再放宽到 *nginx*
  且排除 *admin*，online*admin* 只供规则告警不进态势；
  成功路径按 request_status=200 + request_url 非根目录查，
  request_uri 兜底且双字段同文档不重复计数）。日志无
  server_name 时域名节点用 host.name/log_topics/log.file.path
  推断或标未知，成功路径不因无域名被丢弃；带
  _dateparsefailure 时 @timestamp 可能是入库时间，明示。
"""
from __future__ import annotations

import json
from collections import Counter
from datetime import timedelta

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.address import Address
from app.models.address_domain import AddressDomain, AddressDomainDaily
from app.models.alert import Alert
from app.models.asset import DomainAsset
from app.models.blocklist import BlocklistEntry
from app.services import whitelist_assets as wa
from app.utils.timezone import local_now

_FMT = "%Y-%m-%d %H:%M:%S"
_SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
PATH_NOTE = ("成功访问路径（request_url，request_uri 兜底）只统计"
             "状态码200且不含根目录 /，按归一化路径显示 Top5"
             "（去查询串，纯数字/UUID/长随机段显示为 {id}，原始路径不展示）；"
             "点攻击 IP 时按 "
             "src_ip 直查所选范围（今天/昨天/近7天）原始日志 ES（索引优先 online*nginx*，"
             "非告警样本），无 server_name 时域名推断/标未知但不丢路径；"
             "攻击类型为告警原始日志样本分布（误报告警不计，"
             "文档时间须落在所选窗口内，时间未知不计），样本里"
             "没有类型的展示 IP 再按 IP 直查原始日志 ES "
             "online*nginx* 同窗口补全，查不到明示原因")
# 资产态势原始日志只查 nginx 索引：online*admin* 只在规则里作告警用，
# 态势/攻击图/趋势/成功路径都不查 admin，也不叠加规则/默认索引。
POSTURE_INDEX = "online*nginx*"
_PATH_FIELDS = ("request_url", "request_uri")
# 路径 terms 桶数：归一化在后端做，原始桶先截断会把同 {id} 路径
# 的计数截没，故取 200 而非 Top5 的 5/50；原始路径种类超 200 时
# 归一化计数仍是下界（不假高）。
_PATH_AGG_SIZE = 200
_ALERT_SCAN_LIMIT = 200
_SAMPLE_DOC_LIMIT = 5000
_SAMPLE_DOCS_PER_ALERT = 500
# 样本 raw_logs 限长（P1-23，复用评分侧做法）：先查长度元数据，
# 单条超限跳过、累计超预算不再取，原文 SQL substr 限长后才加载，
# 200 条大字段全文进内存可 OOM。超限一律标 sample_truncated。
_SAMPLE_RAW_MAX_CHARS = 1_000_000
_SAMPLE_RAW_TOTAL_CHARS = 16_000_000
_ATTACK_IP_LIMIT = 100
_DETAIL_ROW_LIMIT = 5000
# 无 server_name 时的域名推断字段（优先级从高到低）
_DOMAIN_FALLBACK_FIELDS = ("host.name", "host", "http_host", "domain",
                           "log_topics", "log.file.path")


def _strip_path(raw: str) -> str:
    """request_url 可能是完整 URL 或带查询串，统一成纯路径（不归一化）。

    只供样本去重/攻击分类等内部判断；对外展示一律走 normalize_path，
    原始路径（含查询串、真实 ID）不进态势图/tooltip/导出。
    """
    from urllib.parse import urlparse
    text = (raw or "").strip()
    if text.startswith(("http://", "https://")):
        text = urlparse(text).path or "/"
    return text.split("?")[0].split("#")[0]


def _is_id_core(seg: str) -> bool:
    """单段是否 ID 型：纯数字 / UUID / 长高熵混合段。

    长高熵混合段口径（避免误伤可读 slug）：去 -_ 后 ≥16 位、
    字母数字混合、数字 ≥2、不同字符 ≥8，且最长连续字母串 ≤7
    或大小写混合（administrator2026、password12345678 这类
    可读词+数字不替换）；分隔符 >2 的多词 slug 不替换。
    16 位以上纯 hex（md5/sha 等）与 24 位以上高熵纯字母串
    （base32 类 token）同样算 ID 型。
    """
    import re
    if not seg:
        return False
    if seg.isdigit():
        return True
    if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", seg):
        return True  # UUID
    if re.fullmatch(r"\d+(?:-\d+)+", seg) and len(seg) >= 8:
        return True  # 日期/连号型纯数字段，如 2026-12-31
    if re.fullmatch(r"[0-9a-fA-F]{16,}", seg) and \
            any(c.isdigit() for c in seg) and \
            any(c.isalpha() for c in seg):
        return True  # 长 hex 哈希
    if seg.isalpha():
        return len(seg) >= 24 and len(set(seg)) >= 15
    if not re.fullmatch(r"[A-Za-z0-9_-]+", seg):
        return False
    if seg.count("-") + seg.count("_") > 2:
        return False  # 多词 slug，如 api-user-list-page-2026
    core = seg.replace("-", "").replace("_", "")
    digits = sum(c.isdigit() for c in core)
    if len(core) < 16 or not digits or digits == len(core):
        return False
    if digits < 2 or len(set(core)) < 8:
        return False
    longest_alpha = max((len(m) for m in re.findall(r"[A-Za-z]+", seg)),
                        default=0)
    mixed_case = any(c.islower() for c in seg) and \
        any(c.isupper() for c in seg)
    return longest_alpha <= 7 or mixed_case


def _normalize_segment(seg: str) -> str:
    from urllib.parse import unquote
    # ;jsessionid=... 等矩阵参数不展示
    seg = seg.split(";")[0]
    if not seg or seg == "{id}":
        return seg
    plain = unquote(seg)
    if _is_id_core(plain):
        return "{id}"
    if "." in plain:  # 12345.json / <hash>.png：保留扩展名
        stem, ext = plain.rsplit(".", 1)
        if stem and ext.isalpha() and len(ext) <= 6 and \
                _is_id_core(stem):
            return "{id}." + ext
    return seg


def normalize_path(raw: str) -> str:
    """成功路径归一化：去查询串/片段，ID 型段替换 {id} 后聚合展示。

    /api/order/123?x=1、/api/order/456 -> /api/order/{id} 同桶计数；
    可读段（login/list/v2 等）原样保留。
    """
    text = _strip_path(raw)
    if not text:
        return ""
    return "/".join(_normalize_segment(s) for s in text.split("/"))


def _week_start(now):
    """近7天窗口：含今日共7个自然日（与评分同口径）。"""
    return now.replace(hour=0, minute=0, second=0,
                       microsecond=0) - timedelta(days=6)


WINDOW_LABELS = {"today": "今天", "yesterday": "昨天", "7d": "近7天"}


def normalize_window(window) -> str:
    """态势查询范围：today（默认）/ yesterday / 7d（自然日，北京时间）。"""
    return window if window in WINDOW_LABELS else "today"


def window_bounds(now, window):
    """窗口 [start, end)（自然日）：今天/昨天各一天，近7天含今天共7天。"""
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    window = normalize_window(window)
    if window == "yesterday":
        return today - timedelta(days=1), today
    if window == "7d":
        return _week_start(now), today + timedelta(days=1)
    return today, today + timedelta(days=1)


def _window_start(now, window):
    return window_bounds(now, window)[0]


def _doc_value(doc, *names):
    """原始文档取值：兼容扁平点号键与嵌套 dict（host.name/log.file.path）。"""
    for name in names:
        if name in doc and doc[name] not in (None, ""):
            return doc[name]
        cur = doc
        ok = True
        for part in name.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                ok = False
                break
        if ok and cur not in (None, "") and not isinstance(cur, dict):
            return cur
    return ""


def _doc_host(doc) -> str:
    """文档主机/域名：server_name 优先，兼容 host.name 等形态。"""
    host = _doc_value(doc, "server_name", "host.name", "http_host",
                      "hostname", "domain")
    if not host:
        raw_host = doc.get("host")
        host = raw_host if isinstance(raw_host, str) else ""
    return str(host or "").strip().lower().rstrip(".")


def _inferred_domain_label(doc) -> str:
    """无 server_name 时的推断标签：log_topics/日志文件名，明示未知。

    例：log_topics=online_pkpay_nginx -> 未知域名（online_pkpay_nginx）；
    log.file.path=/var/log/20k_api.log -> 未知域名（20k_api.log）。
    """
    topic = str(_doc_value(doc, "log_topics", "log_topic") or "").strip()
    if topic:
        return f"未知域名（{topic}）"
    path = str(_doc_value(doc, "log.file.path", "log_file_path",
                           "source") or "").strip()
    if path:
        name = path.rstrip("/").rsplit("/", 1)[-1]
        if name:
            return f"未知域名（{name}）"
    return "未知域名"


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


def _empty_window():
    return {"count": 0.0, "countries": Counter(), "ips": set(),
            "ip_counts": Counter(),
            "trend": [0.0] * 12, "sev_rank": -1,
            "new_ips": set(), "repeat_ips": set(),
            "pending_blocks": 0, "failed_blocks": 0,
            "last_attack_at": None}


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
        # 今天/昨天/近7天逐字段同窗口聚合，列表切换只认这一份
        "windows": {w: _empty_window() for w in WINDOW_LABELS},
    }


def _extras(db: Session, assets, now, snapshot=None):
    """每资产趋势/国家/封堵待处理数（白名单排除，固定数条查询）。

    与评分共用同一份台账快照（snapshot 由态势/详情传入，
    或复用同 Session 内评分刚建的快照），关联/台账行/
    白名单不再重复查。次数按当日逐日计数归属、跨零点
    拆日与台账写入语义对齐，与评分同口径；窗口近7天含今日共7个
    自然日，今天/昨天单日只认拆段落入该日的份额——未来
    关联（首次出现晚于该日）不进过去窗口分母，份额守恒。
    覆盖率分母 = 原始份额 >0 的窗口 IP 集，1 次关联多
    域名每边份额 0.5 也进分母，概览不出现攻击 N 次/IP 0 个。
    """
    extras = {a.id: _empty_extra(now) for a in assets}
    if not assets:
        return extras
    domains = sorted({a.domain.lower() for a in assets if a.domain})
    if not domains:
        return extras
    ordered = wa._sorted_assets(assets)
    week_start = _week_start(now)
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    snap = snapshot or wa._cached_snapshot(
        db, assets, week_start, assoc_since=week_start) or \
        wa._ledger_snapshot(db, assets, now, week_start,
                            assoc_since=week_start)
    is_wl = snap["is_whitelisted"]
    assoc_by_ip = snap["assoc_by_ip"]
    all_assoc = snap["all_assoc"]
    key_cache = {}
    # IP 在哪些自然日有台账段（新 IP 判定用，含跨零点段）
    ip_segment_days = {}
    for row in snap["rows"]:
        ip = row["ip"]
        if not ip or is_wl(ip):
            continue
        segments = wa._row_day_segments(
            row["start"], row["end"], row["created"], now,
            floor=week_start)
        for day_start, fraction, _seg_lo, seg_hi in segments:
            if day_start < week_start or day_start > today_start:
                continue
            ip_segment_days.setdefault(ip, set()).add(day_start)
            amount = row["count"] * fraction
            if amount <= 0:
                continue
            shares = wa._attribution_shares(
                all_assoc.get(ip), row["domain"], day_start, amount,
                daily_weights=snap.get("daily", {}).get(
                    (ip, day_start.date().isoformat())))
            key_shares = wa._shares_by_asset_key(
                shares, ordered, key_cache)
            if not key_shares:
                continue
            days_back = (today_start - day_start).days
            member = ["7d"]
            if days_back == 0:
                member.append("today")
            elif days_back == 1:
                member.append("yesterday")
            # 段结束时刻所属 2 小时桶（段止于零点归前一日末桶）
            bucket_end = seg_hi
            if bucket_end.hour == 0 and bucket_end.minute == 0 \
                    and bucket_end.second == 0 and bucket_end > day_start:
                bucket_end = bucket_end - timedelta(seconds=1)
            for key, share in key_shares.items():
                if key not in extras or share <= 0:
                    continue
                # 严重程度逐资产归属，不跨资产传播
                rank = wa._severity_rank_for(
                    snap, row, ip, key, day_start, ordered)
                e = extras[key]
                e["attack_count_7d"] += share
                if row["country"]:
                    e["countries"][row["country"]] += share
                if days_back == 0:
                    e["attack_count_today"] += share
                elif days_back == 1:
                    e["attack_count_yesterday"] += share
                e["ips_7d"].add(ip)
                for w in member:
                    win = e["windows"][w]
                    win["count"] += share
                    if row["country"]:
                        win["countries"][row["country"]] += share
                    win["ips"].add(ip)  # 原始份额 >0 即进分母
                    win["ip_counts"][ip] += share
                    win["sev_rank"] = max(win["sev_rank"], rank)
                    if win["last_attack_at"] is None or \
                            seg_hi > win["last_attack_at"]:
                        win["last_attack_at"] = seg_hi
                    if w == "7d":
                        idx = 6 - days_back
                        if 0 <= idx < 7:
                            win["trend"][idx] += share
                    else:
                        win["trend"][min(bucket_end.hour // 2, 11)] += share
                if seg_hi >= now - timedelta(hours=24):
                    hours_back = (now - seg_hi).total_seconds() / 3600
                    idx = 11 - int(hours_back // 2)
                    if 0 <= idx < 12:
                        e["trend_24h"][idx] += share
    # 关联本身只进 ips_7d 扫描集，不进窗口 IP 集：窗口内无台账
    # 段的关联残留攻击次数为 0，详情列表不展示，进分母会让
    # 覆盖率已封+未封大于窗口实际攻击 IP 数。
    for ip, entries in assoc_by_ip.items():
        if is_wl(ip):
            continue
        for key, _d, assoc_last, _c, _cnt in entries:
            if key in extras and assoc_last is not None \
                    and week_start <= assoc_last <= now:
                extras[key]["ips_7d"].add(ip)
    for e in extras.values():
        e["attack_count_7d"] = wa._display_count(e["attack_count_7d"])
        e["attack_count_today"] = wa._display_count(
            e["attack_count_today"])
        e["attack_count_yesterday"] = wa._display_count(
            e["attack_count_yesterday"])
        e["trend_24h"] = [wa._display_count(v) for v in e["trend_24h"]]
        e["countries"] = Counter(
            {c: wa._display_count(n) for c, n in e["countries"].items()
             if n > 0})
        for w, win in e["windows"].items():
            win["count"] = wa._display_count(win["count"])
            buckets = 7 if w == "7d" else 12
            win["trend"] = [wa._display_count(v)
                            for v in win["trend"][:buckets]]
            win["countries"] = Counter(
                {c: wa._display_count(n)
                 for c, n in win["countries"].items() if n > 0})
    # 新 IP（逐窗口）：窗口内出现且窗口开始前 90 天台账无此 IP
    # （回看下限 bound 查询；更早出现过的按新 IP 计，口径明示）。
    # 窗口内出现认台账段日期（含跨零点段），不再按 end_time 查。
    all_window_ips = {ip for e in extras.values() for ip in e["ips_7d"]}
    for w in WINDOW_LABELS:
        start, _end = window_bounds(now, w)
        seen_before = {
            ip for ip, days in ip_segment_days.items()
            if any(d < start for d in days)}
        lookback = start - timedelta(days=90)
        for chunk in wa._chunks(all_window_ips):
            seen_before.update(
                r[0] for r in db.query(Address.ip_address)
                .filter(Address.end_time >= lookback,
                        Address.end_time < start,
                        Address.ip_address.in_(chunk)).distinct().all())
        for e in extras.values():
            e["windows"][w]["new_ips"] = {
                ip for ip in e["windows"][w]["ips"]
                if ip not in seen_before}
    for e in extras.values():
        e["new_ips"] = e["windows"]["today"]["new_ips"]
    # 复犯/待处理/失败：按 IP 查台账，渠道作用域逐资产归属
    # （GCP/脚本 IP 级覆盖全部资产，CF 只认其域名相关资产），
    # 同一 IP 多行只计一次。
    asset_domain_by_id = {a.id: (a.domain or "").lower() for a in assets}
    all_ips = {ip for e in extras.values() for ip in e["ips_7d"]}
    counted = set()
    for chunk in wa._chunks(all_ips):
        for domain, status, ip, channel in (
                db.query(BlocklistEntry.domain, BlocklistEntry.status,
                         BlocklistEntry.ip, BlocklistEntry.channel)
                .filter(BlocklistEntry.status.in_(
                            ("expired", "removed", "pending", "failed")),
                        BlocklistEntry.ip.in_(chunk)).all()):
            if not ip or is_wl(ip):
                continue
            for key, asset_domain in asset_domain_by_id.items():
                if ip not in extras[key]["ips_7d"]:
                    continue
                if str(channel or "").lower() in ("cloudflare", "cf"):
                    host = (domain or "").lower()
                    relevant = bool(host) and (
                        wa._host_matches(host, asset_domain)
                        or wa._host_matches(asset_domain, host))
                    if not relevant:
                        continue
                marker = (key, status, ip)
                if marker in counted:
                    continue
                counted.add(marker)
                if status in ("expired", "removed"):
                    extras[key]["repeat_ips"].add(ip)
                elif status == "pending":
                    extras[key]["pending_blocks"] += 1
                else:
                    extras[key]["failed_blocks"] += 1
                # 逐窗口：只算该窗口内攻击过的 IP（当前封堵状态）
                for w in WINDOW_LABELS:
                    if ip not in extras[key]["windows"][w]["ips"]:
                        continue
                    win = extras[key]["windows"][w]
                    if status in ("expired", "removed"):
                        win["repeat_ips"].add(ip)
                    elif status == "pending":
                        win["pending_blocks"] += 1
                    else:
                        win["failed_blocks"] += 1
    return extras


def _window_last_attack(win, window, now=None):
    last = win.get("last_attack_at")
    if last is None:
        return ""
    if now is not None:
        start, end = window_bounds(now, window)
        # 跨零点段在窗口日的段止于次日零点：钳到窗口末秒，
        # 「昨天最近攻击」不显示今天 00:00:00；恰在窗口起点
        # 的攻击保留起点时刻，不钳到窗口外。
        last = min(max(last, start), end - timedelta(seconds=1))
    return last.strftime(_FMT)


def _posture_row(asset, threat, extra, window="today", blocked_ips=None,
                 now=None):
    """一行态势：攻击/国家/新IP/复犯/覆盖率/趋势全部同窗口。

    风险参考分是标准评分口径（当日+近7天因子）不随窗口变，
    前端标注；attack_count_today/yesterday/7d 三个对照数保留。
    blocked_ips 为该窗口攻击 IP 中当前已封集合（调用方算）。
    """
    window = normalize_window(window)
    win = extra["windows"][window]
    ips = len(win["ips"])
    blocked = len(blocked_ips or ())
    sev = next((name for name, rank in _SEV_RANK.items()
                if rank == win["sev_rank"]), "无")
    return {
        "id": asset.id, "domain": asset.domain,
        "business_line": asset.business_line or "",
        "owner": asset.owner or "",
        "importance": asset.importance or "medium",
        "asset_level": wa.effective_asset_level(asset),
        "enabled": bool(asset.enabled),
        "confirmed": bool(asset.confirmed),
        "source": asset.source or "manual",
        "allow_auto_block": bool(asset.allow_auto_block),
        "threat": threat,
        "window": window, "window_label": WINDOW_LABELS[window],
        "attack_count": win["count"],
        "attack_ip_count": ips,
        "attack_count_24h": threat["attack_count_24h"],
        "attack_count_7d": extra["attack_count_7d"],
        "attack_ips_7d": threat["attack_ips_7d"],
        "max_severity": sev,
        # 最近攻击认所选窗口内最后一段，不拿全局最近时间冒充
        # 窗口口径（选昨天却显示今天时间）；窗口内无攻击为空。
        # seg_hi 是段结束时刻，跨零点段在窗口日的段止于次日
        # 零点，钳到窗口末秒内展示。
        "last_attack_at": _window_last_attack(win, window, now),
        "trend": win["trend"],
        "trend_label": ("近7天·每天" if window == "7d"
                        else f"{WINDOW_LABELS[window]}·每2小时"),
        "trend_24h": extra["trend_24h"],
        "attack_count_today": extra["attack_count_today"],
        "attack_count_yesterday": extra["attack_count_yesterday"],
        "vs_yesterday_pct": (
            round((extra["attack_count_today"]
                   - extra["attack_count_yesterday"]) * 100
                  / extra["attack_count_yesterday"])
            if extra["attack_count_yesterday"] else None),
        "new_ips": len(win["new_ips"]),
        "new_ips_today": len(extra["new_ips"]),
        "repeat_ips": len(win["repeat_ips"]),
        "coverage_rate": (round(blocked * 100 / ips) if ips else None),
        "country_top": [{"country": c, "count": n} for c, n in
                        win["countries"].most_common(5)],
        "block_status": {
            "blocked_ips": blocked,
            "unblocked_ips": max(ips - blocked, 0),
            "pending": win["pending_blocks"],
            "failed": win["failed_blocks"],
        },
    }


def _blocked_by_asset(db, assets, extras, window, now):
    return wa.effective_blocked_ips(
        db, {a.id: a.domain for a in assets},
        {a.id: extras[a.id]["windows"][window]["ips"] for a in assets},
        now)


def asset_postures(db: Session, now=None, window="today") -> dict:
    """全部资产态势列表（按风险参考分降序，窗口逐字段一致）。"""
    now = now or local_now()
    window = normalize_window(window)
    assets = db.query(DomainAsset).all()
    # 评分与 extras 共用一份台账快照，不再各查关联/台账两遍
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    snap = wa._ledger_snapshot(
        db, assets, now, today_start - timedelta(days=7),
        assoc_since=now - timedelta(days=wa._LAST_ATTACK_LOOKBACK_DAYS))
    threats = wa.threat_scores(db, assets, now=now, _snapshot=snap)
    extras = _extras(db, assets, now, snapshot=snap)
    blocked = _blocked_by_asset(db, assets, extras, window, now)
    rows = [_posture_row(a, threats[a.id], extras[a.id], window,
                         blocked.get(a.id, ()), now=now)
            for a in assets]
    rows.sort(key=lambda r: (r["threat"].get("sort_score")
                             or r["threat"]["score"],
                             r["threat"].get("threat_score") or 0,
                             r["threat"]["score"]), reverse=True)
    return {
        "list": rows, "total": len(rows),
        "window": window, "window_label": WINDOW_LABELS[window],
        "pending_total": sum(1 for r in rows if not r["confirmed"]),
        "score_label": wa.SCORE_LABEL, "score_note": wa.SCORE_NOTE,
        "path_note": PATH_NOTE,
    }


def asset_overviews(db: Session, assets, now=None, window="today") -> dict:
    """资产域名「攻击概览」逐资产同窗口数（今天/昨天/近7天）。

    与资产态势同一聚合：次数/IP/已封 IP 全部只认所选窗口内
    攻击过的 IP（白名单不计），不把今日次数、历史次数、7天 IP
    混在一行。风险参考分不在此列，仍是标准评分口径。
    """
    now = now or local_now()
    window = normalize_window(window)
    extras = _extras(db, assets, now)
    blocked = _blocked_by_asset(db, assets, extras, window, now)
    out = {}
    for a in assets:
        win = extras[a.id]["windows"][window]
        ips = len(win["ips"])
        blocked_n = len(blocked.get(a.id, ()))
        last = win.get("last_attack_at")
        out[a.id] = {
            "window": window, "window_label": WINDOW_LABELS[window],
            "attack_count": win["count"], "attack_ip_count": ips,
            "blocked_ips": blocked_n,
            "unblocked_ips": max(ips - blocked_n, 0),
            "last_attack_at": last.strftime(_FMT) if last else "",
        }
    return out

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


def _sample_time(stamp: str):
    """样本时间戳转北京时间 datetime（带时区转上海，裸时间按上海）。"""
    if not stamp:
        return None
    try:
        from datetime import datetime
        text = stamp.strip().replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            dt = None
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
    except (ValueError, TypeError):
        return None


def _sample_hour(stamp: str):
    dt = _sample_time(stamp)
    return dt.hour if dt is not None else None


def _trend_bucket(stamp: str):
    """趋势时间桶键：北京时间整点 "YYYY-MM-DD HH:00"（含年月日）。

    只按小时数聚合会把近7天不同日期的同小时合并，横轴也无日期。
    """
    dt = _sample_time(stamp)
    if dt is None:
        return None
    return dt.replace(minute=0, second=0, microsecond=0).strftime(
        "%Y-%m-%d %H:00")


def _trend_entries(counter) -> list:
    """趋势桶 Counter -> [{time, hour, count}]，按时间升序、无零值。"""
    return [{"time": t, "hour": int(t[11:13]), "count": n}
            for t, n in sorted(counter.items()) if n > 0]


def _path_status_sample(db: Session, asset, now, asset_ips=None,
                        is_wl=None, window="today"):
    """所选范围告警原始日志样本：路径/状态码分布（只认本资产相关文档）。

    相关性：文档域名精确/子域归属本资产；无 server_name 等域名
    字段时不直接丢——攻击 IP 属本资产近7天 IP 集、或
    log_topics/日志文件推断含资产标识时纳入，域名标推断/未知。
    白名单 IP 文档不计；同文档跨告警重复出现只计一次；
    扫描告警/文档数有上限，超限标 sample_truncated。
    raw_logs 不全量加载（P1-23）：先查 id/src_ip/长度元数据，
    单条超 _SAMPLE_RAW_MAX_CHARS 跳过、累计超
    _SAMPLE_RAW_TOTAL_CHARS 不再取（跳过标 truncated，后面
    较小的告警仍可纳入），原文按 id 分片 substr 限长后取。
    """
    window_start, window_end = window_bounds(now, window)
    asset_ips = set(asset_ips or ())
    query = (db.query(Alert.id, Alert.src_ip,
                      func.length(Alert.raw_logs))
             .filter(Alert.created_at >= window_start,
                     Alert.created_at < window_end,
                     # 误报告警样本不进态势（与评分侧同口径，
                     # PR91 只修了评分侧，态势漏同步）
                     Alert.status != "false_positive",
                     Alert.raw_logs.isnot(None), Alert.raw_logs != ""))
    if asset_ips:
        # 只扫本资产攻击 IP 的告警，不再全局最新200条碰运气；
        # IP 集分片 IN，查询数有界
        from sqlalchemy import or_ as _or
        conds = [Alert.src_ip.in_(chunk)
                 for chunk in wa._chunks(asset_ips)]
        query = query.filter(_or(*conds))
    metas = (query.order_by(Alert.id.desc())
             .limit(_ALERT_SCAN_LIMIT + 1).all())
    truncated = len(metas) > _ALERT_SCAN_LIMIT
    metas = metas[:_ALERT_SCAN_LIMIT]
    picked = []  # (id, src_ip)，保持 id desc
    raw_budget = _SAMPLE_RAW_TOTAL_CHARS
    for alert_id, src_ip, raw_len in metas:
        raw_len = int(raw_len or 0)
        if raw_len > _SAMPLE_RAW_MAX_CHARS or raw_len > raw_budget:
            truncated = True
            continue
        raw_budget -= raw_len
        picked.append((alert_id, src_ip))
    raw_by_id = {}
    for chunk in wa._chunks([a for a, _ in picked]):
        for alert_id, raw in (
                db.query(Alert.id, func.substr(
                    Alert.raw_logs, 1, _SAMPLE_RAW_MAX_CHARS + 1))
                .filter(Alert.id.in_(chunk)).all()):
            raw_by_id[alert_id] = raw
    alerts = [(raw_by_id.get(alert_id), src_ip)
              for alert_id, src_ip in picked]
    paths, statuses, types = Counter(), Counter(), Counter()
    type_ips = {t: Counter() for t in _ATTACK_TYPES}
    type_paths = {t: Counter() for t in _ATTACK_TYPES}
    type_ip_paths = {}  # (type, ip) -> Counter(归一化路径)
    per_ip = {}  # ip -> {hours:Counter, paths:Counter, domains:Counter}
    domain = asset.domain.lower()
    asset_stem = domain.split(".")[0]
    seen_docs = set()
    scanned = 0
    for raw, alert_src_ip in alerts:
        try:
            docs = json.loads(raw)
        except (TypeError, ValueError):
            continue
        if isinstance(docs, dict):
            docs = [docs]
        if not isinstance(docs, list):
            continue
        if len(docs) > _SAMPLE_DOCS_PER_ALERT:
            truncated = True
            docs = docs[:_SAMPLE_DOCS_PER_ALERT]
        for doc in docs:
            if scanned >= _SAMPLE_DOC_LIMIT:
                truncated = True
                break
            scanned += 1
            if not isinstance(doc, dict):
                continue
            # 文档时间必须落在所选窗口（北京时间自然日）：
            # 告警在窗口内创建不等于样本属于该窗口，昨日文档
            # 不得进今天样本；时间未知/不可解析不默认计入
            # （与评分侧 200 样本同口径）。
            doc_at = wa._doc_time(doc)
            if doc_at is None or not (window_start <= doc_at < window_end):
                continue
            ip = str(_doc_value(doc, "src_ip", "ip_address", "ip")
                     or alert_src_ip or "")
            if ip and is_wl is not None and is_wl(ip):
                continue  # 白名单 IP 样本不计（与评分同口径）
            host = _doc_host(doc)
            if host and wa.registrable_domain(host):
                if not wa._host_matches(host, domain):
                    continue  # 明确是别的域名，不串资产
                label = host
            else:
                # 无 server_name：靠攻击 IP / 推断标识归属，不丢路径
                inferred = _inferred_domain_label(doc)
                host_label = inferred if inferred != "未知域名" \
                    else (host or inferred)
                if ip in asset_ips or asset_stem in inferred.lower() \
                        or (host and asset_stem in host):
                    label = host_label
                else:
                    continue
            raw_uri = _strip_path(str(_doc_value(
                doc, "request_url", "request_uri", "uri", "path") or ""))
            # 展示/聚合用归一化路径；去重与攻击分类仍认原始路径，
            # 否则同秒不同 ID 的文档会被误去重、login 等提示词被抹掉
            uri = normalize_path(raw_uri)
            status = _doc_value(doc, "request_status", "status",
                                "status_code")
            stamp = str(_doc_value(doc, "@timestamp", "log_time",
                                   "timestamp", "time") or "")
            if stamp:
                dedupe_key = (ip, label, raw_uri, str(status), stamp)
                if dedupe_key in seen_docs:
                    continue  # 同文档跨告警重复，样本只计一次
                seen_docs.add(dedupe_key)
            if uri and uri != "/" and str(status) == "200":
                paths[uri] += 1
            if status not in (None, ""):
                statuses[str(status)] += 1
            atype = _attack_type(raw_uri, status)
            types[atype] += 1
            if ip:
                type_ips[atype][ip] += 1
            if uri and uri != "/":
                type_paths[atype][uri] += 1
                if ip:
                    type_ip_paths.setdefault(
                        (atype, ip), Counter())[uri] += 1
            if ip:
                prof = per_ip.setdefault(ip, {"hours": Counter(),
                    "paths": Counter(), "domains": Counter()})
                prof["domains"][label] += 1
                if uri and uri != "/" and str(status) == "200":
                    prof["paths"][uri] += 1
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
            "time_dist": [{"hour": h, "count": n} for h, n in
                          sorted(prof["hours"].items()) if n > 0],
            "path_top": [{"path": pth, "count": n} for pth, n in
                         prof["paths"].most_common(5)],
            "domain_dist": [{"domain": d, "count": n} for d, n in
                            prof["domains"].most_common(10)],
            "sample_docs": sum(prof["domains"].values()),
        } for ip, prof in per_ip.items()},
        # 攻击类型可点击：每类带样本 IP 与归一化路径明细，
        # 前端点类型筛选攻击 IP 列表并展示路径（样本口径同上）
        "attack_types": [{
            "type": t, "count": types.get(t, 0),
            "ips": [{"ip": ip, "count": n,
                     "paths": [{"path": pth, "count": c} for pth, c in
                               type_ip_paths.get((t, ip), Counter())
                               .most_common(5)]}
                    for ip, n in type_ips[t].most_common(20)],
            # 接口 Top10（归一化路径）：攻击图表去掉 URL，
            # 攻击类型明细里保留接口排行
            "paths": [{"path": pth, "count": n}
                      for pth, n in type_paths[t].most_common(10)],
        } for t in _ATTACK_TYPES],
        # 按 IP 的攻击类型：前端选中 IP 时只展示该 IP 的类型与
        # 接口 Top10，未选展示资产整体 attack_types（同一样本口径）
        "attack_types_by_ip": {
            ip: [{
                "type": t, "count": type_ips[t][ip],
                "ips": [{"ip": ip, "count": type_ips[t][ip]}],
                "paths": [{"path": pth, "count": c} for pth, c in
                          type_ip_paths.get((t, ip), Counter())
                          .most_common(10)],
            } for t in _ATTACK_TYPES if type_ips[t].get(ip)]
            for ip in {ip for t in _ATTACK_TYPES
                       for ip in type_ips[t]}},
        "sample_docs": sum(statuses.values()) or sum(paths.values()),
        "sample_alerts_scanned": len(alerts),
        "sample_docs_scanned": scanned,
        "sample_truncated": truncated,
        "path_note": PATH_NOTE,
    }


def _es_domains_for_ips(db, ips, window_start, window_end, es=None):
    """按 IP 批量反查原始日志 server_name 全部域名：{ip: {主域名}}。

    与攻击图 ip_chart 同源（online*nginx*、所选窗口、src_ip/
    ip_address 双字段）：IP 打过但未达告警阈值、从未进关联表
    的域名，攻击图里有，列表/封堵也必须有。一次聚合查全部
    展示 IP，不逐 IP 查。ES 未配置（设置与环境均无 es_host）
    返回 None 表示未查；查失败抛给调用方降级明示，不假装全。
    """
    ips = [ip for ip in ips if ip]
    if not ips:
        return {}
    if es is None:
        import os
        from app.models.config import SystemConfig
        cfg = db.query(SystemConfig).filter(
            SystemConfig.key == "es_host").first()
        if not ((cfg.value if cfg else "") or "").strip() \
                and not (os.environ.get("ES_HOST") or "").strip():
            return None
        es = _es_from_config(db)
    from datetime import timezone as _tz
    from app.utils.timezone import to_utc
    gte = to_utc(window_start).astimezone(
        _tz.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lt = to_utc(window_end).astimezone(
        _tz.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    ip_terms = [{"terms": {field: ips}}
                for field in ("src_ip", "src_ip.keyword",
                              "ip_address", "ip_address.keyword")]
    body = {
        "size": 0,
        "query": {"bool": {"must": [
            {"range": {"@timestamp": {"gte": gte, "lt": lt}}},
            {"bool": {"should": ip_terms, "minimum_should_match": 1}},
        ]}},
        "aggs": {"domains": _terms_agg(
            es, POSTURE_INDEX, "server_name", size=100,
            sub_aggs={
                "ips": _terms_agg(es, POSTURE_INDEX, "src_ip", size=100),
                "ips_alt": _terms_agg(
                    es, POSTURE_INDEX, "ip_address", size=100),
            })},
    }
    result = es._search(POSTURE_INDEX, body)
    wanted = set(ips)
    out = {ip: set() for ip in ips}

    def walk(node):
        if not isinstance(node, dict):
            return
        if "buckets" in node:
            for bucket in node.get("buckets") or []:
                main = wa.registrable_domain(
                    str(bucket.get("key") or "").split(":")[0].strip())
                if not main:
                    continue
                found = set()
                for key in ("ips", "ips_alt"):
                    found.update(_merge_buckets(bucket.get(key)))
                for ip in found & wanted:
                    out[ip].add(main)
            return
        for sub in node.values():
            walk(sub)

    walk((result.get("aggregations") or {}).get("domains"))
    return out

_ES_TYPE_DOC_LIMIT = 5000
_ES_TYPE_PER_IP_LIMIT = 500
_ES_TYPE_TARGETED_LIMIT = 20


def _es_configured(db):
    import os
    from app.models.config import SystemConfig
    cfg = db.query(SystemConfig).filter(
        SystemConfig.key == "es_host").first()
    return bool(((cfg.value if cfg else "") or "").strip()
                or (os.environ.get("ES_HOST") or "").strip())


def _es_attack_types_for_ips(db, asset, ips, window_start, window_end,
                             es=None):
    """样本里没有攻击类型的 IP，按 IP 直查原始日志 ES 补全。

    只查 online*nginx*（admin 只供规则告警）、所选窗口、本资产
    域名（含子域）或无 server_name 的文档；分类口径与告警样本
    一致。先批量取最近 _ES_TYPE_DOC_LIMIT 条，截断时对仍缺的
    IP（调用方已按严重程度/次数排好）逐个定向补查，上限
    _ES_TYPE_TARGETED_LIMIT 个。返回 (by_ip, note)：by_ip 结构
    同 attack_types_by_ip；ES 未配置返回 (None, 原因)，查询
    失败抛给调用方降级明示。查不到的 IP 不进 by_ip，原因写
    进 note，不留空白。
    """
    ips = [ip for ip in ips if ip]
    if not ips:
        return {}, ""
    if es is None:
        if not _es_configured(db):
            return None, ("ES 未配置，攻击类型只有告警样本，"
                          "样本外 IP 无攻击类型数据")
        es = _es_from_config(db)
    from datetime import timezone as _tz
    from app.utils.timezone import to_utc
    gte = to_utc(window_start).astimezone(
        _tz.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lt = to_utc(window_end).astimezone(
        _tz.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    domain = asset.domain.lower()

    def body_for(targets, size):
        ip_terms = [{"terms": {field: targets}}
                    for field in ("src_ip", "src_ip.keyword",
                                  "ip_address", "ip_address.keyword")]
        host_should = [
            {"term": {"server_name": domain}},
            {"term": {"server_name.keyword": domain}},
            {"wildcard": {"server_name": f"*.{domain}"}},
            {"wildcard": {"server_name.keyword": f"*.{domain}"}},
            {"bool": {"must_not": [
                {"exists": {"field": "server_name"}},
                {"exists": {"field": "server_name.keyword"}}]}},
        ]
        return {
            "size": size, "track_total_hits": True,
            "sort": [{"@timestamp": {"order": "desc",
                                     "unmapped_type": "date"}}],
            "_source": ["src_ip", "ip_address", "server_name",
                        "request_url", "request_uri", "uri", "path",
                        "request_status", "status", "status_code",
                        "@timestamp"],
            "query": {"bool": {"must": [
                {"range": {"@timestamp": {"gte": gte, "lt": lt}}},
                {"bool": {"should": ip_terms,
                          "minimum_should_match": 1}},
                {"bool": {"should": host_should,
                          "minimum_should_match": 1}},
            ]}},
        }

    wanted = set(ips)
    type_ips = {t: Counter() for t in _ATTACK_TYPES}
    type_ip_paths = {}

    def absorb(result):
        hits = ((result.get("hits") or {}).get("hits")) or []
        for hit in hits:
            doc = hit.get("_source") if isinstance(hit, dict) else None
            if not isinstance(doc, dict):
                continue
            ip = str(_doc_value(doc, "src_ip", "ip_address") or "")
            if ip not in wanted:
                continue
            host = _doc_host(doc)
            if host and wa.registrable_domain(host) \
                    and not wa._host_matches(host, domain):
                continue  # 明确是别的域名，不串资产
            raw_uri = _strip_path(str(_doc_value(
                doc, "request_url", "request_uri", "uri", "path") or ""))
            status = _doc_value(doc, "request_status", "status",
                                "status_code")
            atype = _attack_type(raw_uri, status)
            type_ips[atype][ip] += 1
            uri = normalize_path(raw_uri)
            if uri and uri != "/":
                type_ip_paths.setdefault((atype, ip), Counter())[uri] += 1
        total = ((result.get("hits") or {}).get("total") or {})
        return int(total.get("value", 0) if isinstance(total, dict)
                   else total or 0)

    total = absorb(es._search(POSTURE_INDEX,
                              body_for(ips, _ES_TYPE_DOC_LIMIT)))
    truncated = total > _ES_TYPE_DOC_LIMIT
    still = [ip for ip in ips
             if not any(type_ips[t].get(ip) for t in _ATTACK_TYPES)]
    targeted = 0
    if truncated and still:
        for ip in still[:_ES_TYPE_TARGETED_LIMIT]:
            targeted += 1
            absorb(es._search(
                POSTURE_INDEX, body_for([ip], _ES_TYPE_PER_IP_LIMIT)))
        still = [ip for ip in ips
                 if not any(type_ips[t].get(ip) for t in _ATTACK_TYPES)]
    by_ip = {
        ip: [{
            "type": t, "count": type_ips[t][ip],
            "ips": [{"ip": ip, "count": type_ips[t][ip]}],
            "paths": [{"path": pth, "count": c} for pth, c in
                      type_ip_paths.get((t, ip), Counter())
                      .most_common(10)],
        } for t in _ATTACK_TYPES if type_ips[t].get(ip)]
        for ip in ips if any(type_ips[t].get(ip) for t in _ATTACK_TYPES)}
    notes = []
    if by_ip:
        notes.append(
            f"攻击类型已按 IP 直查原始日志 ES（{POSTURE_INDEX}）"
            f"补全 {len(by_ip)} 个样本外 IP")
    if still:
        reason = (f"仍有 {len(still)} 个 IP 在所选窗口原始日志"
                  f"（{POSTURE_INDEX}）无本资产记录，无攻击类型"
                  "数据（可能日志已过期清理、域名字段与本资产"
                  "不一致，或该 IP 只在台账/告警里）")
        if truncated and targeted < len(still) + targeted:
            reason += (f"；原始日志命中超 {_ES_TYPE_DOC_LIMIT} 条"
                       "已截断，定向补查上限 "
                       f"{_ES_TYPE_TARGETED_LIMIT} 个 IP")
        notes.append(reason)
    return by_ip, "；".join(notes)



def asset_posture_detail(db: Session, asset: DomainAsset, now=None,
                         window="today", es=None) -> dict:
    """单资产详情：态势 + 攻击 IP（带封堵/白名单/复犯标签）+ 攻击类型样本。

    攻击 IP 列表默认今天，可切昨天/近7天，样本/覆盖率/国家
    等逐字段同窗口；只有风险参考分是标准评分口径不随切换。
    攻击 IP 集与次数归属同评分/extras：当日逐日计数、
    首次出现资格、跨零点拆段与写入对齐，原始份额 >0 的 IP 都展示
    （低次数多域名不被 round 排除，与覆盖率分母一致）；
    已封按渠道作用域/到期/回查判定；列表截 100 标 truncated。
    评分/extras/详情共用一份台账快照，不重复聚合。
    """
    now = now or local_now()
    window = normalize_window(window)
    window_start, window_end = window_bounds(now, window)
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    snap = wa._ledger_snapshot(
        db, [asset], now, today_start - timedelta(days=7),
        assoc_since=now - timedelta(days=wa._LAST_ATTACK_LOOKBACK_DAYS))
    threat = wa.threat_scores(
        db, [asset], now=now, _snapshot=snap)[asset.id]
    extra = _extras(db, [asset], now, snapshot=snap)[asset.id]
    blocked_win = _blocked_by_asset(
        db, [asset], {asset.id: extra}, window, now).get(asset.id, ())
    row = _posture_row(asset, threat, extra, window, blocked_win, now=now)
    is_wl = snap["is_whitelisted"]
    assoc_by_ip = snap["assoc_by_ip"]
    all_assoc = snap["all_assoc"]
    ordered = [asset]
    key_cache = {}
    # 台账行取自快照（近8天资产域名行 + 关联 IP 行），按段
    # 落入窗口判定，不再按 end_time 整行归日单独查一遍。
    # 先按窗口段过滤 + 最近优先排序再截行数，避免快照里
    # 窗口外行挤掉窗口内行（截断标记只认窗口内行超限）
    candidates = []
    for r in snap["rows"]:
        if not r["ip"]:
            continue
        segments = wa._row_day_segments(
            r["start"], r["end"], r["created"], now,
            floor=window_start)
        if any(window_start <= d < window_end for d, *_ in segments):
            candidates.append((r, segments))
    candidates.sort(
        key=lambda item: item[0]["end"] or item[0]["created"] or now,
        reverse=True)
    rows_truncated = len(candidates) > _DETAIL_ROW_LIMIT
    by_ip = {}
    for r, segments in candidates[:_DETAIL_ROW_LIMIT]:
        ip = r["ip"]
        for day_start, fraction, _seg_lo, seg_hi in segments:
            if not (window_start <= day_start < window_end):
                continue
            amount = r["count"] * fraction
            shares = wa._attribution_shares(
                all_assoc.get(ip), r["domain"], day_start, amount,
                daily_weights=snap.get("daily", {}).get(
                    (ip, day_start.date().isoformat())))
            share = wa._shares_by_asset_key(
                shares, ordered, key_cache).get(asset.id, 0.0)
            primary = wa._asset_for_host(
                (r["domain"] or "").lower(), ordered)
            if share <= 0 and primary is None:
                continue
            wl = bool(is_wl(ip))
            entry = by_ip.setdefault(ip, {
                "ip": ip, "country": r["country"] or "",
                "domain": r["domain"] or "", "domains": set(),
                "attack_count": 0.0,
                "severity": "low", "_sev_rank": -1,
                "last_attack_at": "",
                "blocked": False,
                "whitelisted": wl,
                "is_new": ip in extra["windows"][window]["new_ips"],
                "is_repeat": ip in extra["windows"][window]["repeat_ips"],
            })
            for dom, _last, _created, _cnt in all_assoc.get(ip, []):
                entry["domains"].add(dom)
            if r["domain"]:
                entry["domains"].add(r["domain"].lower())
            if not wl:
                entry["attack_count"] += share
            # 窗口内严重程度保留最高（逐资产归属：台账域名 +
            # 当日明确域名告警取 max，不跨资产传播）
            rank = wa._severity_rank_for(
                snap, r, ip, asset.id, day_start, ordered)
            if rank > entry["_sev_rank"]:
                entry["_sev_rank"] = rank
                entry["severity"] = next(
                    (name for name, rk in _SEV_RANK.items()
                     if rk == rank), "medium")
            stamp = seg_hi.strftime(_FMT)
            if stamp > entry["last_attack_at"]:
                entry["last_attack_at"] = stamp
                entry["domain"] = r["domain"] or entry["domain"]
                entry["country"] = r["country"] or entry["country"]
    # 关联有、台账窗口段没有的 IP 只进样本归属集，不展示
    # （次数份额为 0，与覆盖率分母口径一致）
    for ip, entries in assoc_by_ip.items():
        if ip in by_ip or is_wl(ip):
            continue
        lasts = [last for _k, _d, last, _c, _cnt in entries
                 if last is not None
                 and window_start <= last < window_end]
        if not lasts:
            continue
        by_ip[ip] = {
            "ip": ip, "country": "", "domain": asset.domain,
            "domains": {d for d, _l, _c, _cnt in all_assoc.get(ip, [])},
            "attack_count": 0.0, "severity": "medium", "_sev_rank": 1,
            "last_attack_at": max(lasts).strftime(_FMT),
            "blocked": False, "whitelisted": False,
            "is_new": ip in extra["windows"][window]["new_ips"],
            "is_repeat": ip in extra["windows"][window]["repeat_ips"],
        }
    blocked_ips = wa.effective_blocked_ips_for_asset(
        db, asset, set(by_ip), now)
    ips = []
    for entry in by_ip.values():
        if entry["attack_count"] <= 0:
            continue  # 原始份额为 0 不展示；>0 即使 round 为 0 也展示
        entry = dict(entry)
        entry.pop("_sev_rank", None)
        entry["blocked"] = entry["ip"] in blocked_ips
        entry["_raw_count"] = entry["attack_count"]
        entry["attack_count"] = wa._display_count(entry["attack_count"])
        entry["domains"] = sorted(entry["domains"])
        ips.append(entry)
    # 默认按最近攻击倒序（所选窗口内 last_attack_at，最近在前），
    # 同一时刻次数多的在前；不再按次数排，最近的攻击不能沉底
    ips.sort(key=lambda e: (e["last_attack_at"] or "",
                            e["_raw_count"]), reverse=True)
    # 攻击域名必须全（用于封堵 CF 逐域名下发）：展示 IP 按 IP
    # 反查全部关联域名，与攻击图同口径——关联表+台账存量+
    # 窗口内逐日计数，再并原始日志 ES server_name（未进关联表
    # 的域名攻击图有、列表不能只剩一个）。快照 all_assoc 只含
    # 本资产关联 IP，白名单/关联过期/逐日独有都会漏，故不认它
    # 为全集。ES 未配置/查失败降级为库内反查并明示，不假装全。
    displayed = ips[:_ATTACK_IP_LIMIT]
    domains_note = ""
    if displayed:
        from app.services.address_domains import (
            all_domain_names_for_ips)
        shown_ips = [e["ip"] for e in displayed]
        reverse = all_domain_names_for_ips(
            db, shown_ips, daily_since=window_start.date(),
            daily_until=window_end.date())
        try:
            es_domains = _es_domains_for_ips(
                db, shown_ips, window_start, window_end, es=es)
        except Exception:
            es_domains = None
            domains_note = ("原始日志 ES 反查域名失败，攻击域名为"
                            "关联表/台账/逐日计数反查结果，可能不全")
        if es_domains is None and not domains_note:
            domains_note = ("ES 未配置，攻击域名为关联表/台账/"
                            "逐日计数反查结果")
        for entry in displayed:
            merged = {wa.registrable_domain(d) or d
                      for d in entry["domains"]}
            merged.update(reverse.get(entry["ip"], []))
            if es_domains:
                merged.update(es_domains.get(entry["ip"], set()))
            entry["domains"] = sorted(d for d in merged if d)
    sample = _path_status_sample(db, asset, now, asset_ips=set(by_ip),
                                 is_wl=is_wl, window=window)
    # 攻击类型不能只靠告警样本：未达阈值/告警无 raw_logs/样本
    # 截断的 IP（含严重级别）样本里没有类型，按 IP 直查原始
    # 日志 ES 同窗口补全；补不上的明示原因，不留空白。
    types_note = ""
    missing = [e for e in displayed if not e["whitelisted"]
               and e["ip"] not in sample["attack_types_by_ip"]]
    if missing:
        # 定向补查优先严重程度高、次数多的 IP
        missing.sort(key=lambda e: (_SEV_RANK.get(e["severity"], 0),
                                    e.get("_raw_count") or 0),
                     reverse=True)
        try:
            enriched, types_note = _es_attack_types_for_ips(
                db, asset, [e["ip"] for e in missing],
                window_start, window_end, es=es)
        except Exception:
            enriched = None
            types_note = (f"原始日志 ES 查询失败，{len(missing)} 个"
                          "样本外 IP 无攻击类型数据（攻击类型只有"
                          "告警样本）")
        if enriched:
            sample["attack_types_by_ip"].update(enriched)
            for entry in sample["attack_types"]:
                add_ips, add_paths = [], Counter()
                for ip, type_list in enriched.items():
                    for item in type_list:
                        if item["type"] != entry["type"]:
                            continue
                        entry["count"] += item["count"]
                        add_ips.append({"ip": ip,
                                        "count": item["count"],
                                        "paths": item["paths"][:5]})
                        for p in item["paths"]:
                            add_paths[p["path"]] += p["count"]
                if add_ips:
                    entry["ips"] = sorted(
                        entry["ips"] + add_ips,
                        key=lambda e: -e["count"])[:20]
                    merged_paths = Counter(
                        {p["path"]: p["count"] for p in entry["paths"]})
                    merged_paths.update(add_paths)
                    entry["paths"] = [
                        {"path": p, "count": n}
                        for p, n in merged_paths.most_common(10)]
    for entry in ips:
        entry.pop("_raw_count", None)
    row.update({
        "attack_ip_domains_note": domains_note,
        "attack_types_note": types_note,
        "attack_ips_window": window,
        "attack_ips_window_label": WINDOW_LABELS[window],
        "attack_ips": ips[:_ATTACK_IP_LIMIT],
        "attack_ips_total": len(ips),
        "attack_ips_truncated": len(ips) > _ATTACK_IP_LIMIT
        or rows_truncated,
        "asn_note": "台账无 ASN 字段，来源只到国家",
        **sample,
    })
    return row


# ── 点攻击 IP 图表：直查原始日志 ES ─────────────────────────────
# 告警样本上限扫 200 条，严重 IP 的成功路径很容易不在样本里而
# 显示为空。图表改按 src_ip 直查 ES 近7天聚合：索引优先
# online*nginx*（online*admin* 只供规则告警，放宽也排除 admin）；
# request_url 主查、request_uri 兜底且双字段不重复计数；
# 无 server_name 时域名推断/标未知，成功路径不丢。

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


def _normalized_path_counter(counter) -> Counter:
    """原始路径桶 -> 归一化路径桶：同归一化路径的原始桶计数相加。

    /api/order/123 与 /api/order/456 在此并成 /api/order/{id}，
    Top5 按归一化后计数排；原始路径不进任何展示字段。
    """
    out = Counter()
    for raw, n in (counter or Counter()).items():
        clean = normalize_path(str(raw))
        if clean and clean != "/":
            out[clean] += int(n)
    return out


def _merge_path_fields(*counters) -> Counter:
    """多路径字段合并：同归一化路径取各字段计数最大值，不相加。

    同一文档常同时有 request_url 与 request_uri，相加会翻倍；
    先各自归一化聚合再取 max，仍是下界估计（字段各覆盖不同
    文档时少计，但不假高）。
    """
    out = Counter()
    for counter in counters:
        for path, n in _normalized_path_counter(counter).items():
            out[path] = max(out[path], int(n))
    return out


def _merge_domain_buckets(agg) -> dict:
    """域名桶合并（含每域名成功路径子聚合），跨字段形态累加。

    成功路径 request_url/request_uri 双字段同路径取 max 不翻倍。
    """
    out = {}
    if not isinstance(agg, dict):
        return out
    if "buckets" in agg:
        for b in agg["buckets"]:
            entry = out.setdefault(str(b["key"]),
                                   {"count": 0, "paths": Counter(),
                                    "hours": Counter(),
                                    "_path_fields": []})
            entry["count"] += int(b.get("doc_count") or 0)
            for hb in (b.get("hours") or {}).get("buckets") or []:
                bucket = _trend_bucket(str(hb.get("key_as_string") or ""))
                if bucket is not None and hb.get("doc_count"):
                    entry["hours"][bucket] += int(hb["doc_count"])
            for key in ("paths", "paths_url"):
                entry["_path_fields"].append(_merge_buckets(b.get(key)))
            entry["paths"] = _merge_path_fields(*entry["_path_fields"])
        return out
    for sub in agg.values():
        if isinstance(sub, dict):
            for domain, v in _merge_domain_buckets(sub).items():
                entry = out.setdefault(domain,
                                       {"count": 0, "paths": Counter(),
                                        "hours": Counter(),
                                        "_path_fields": []})
                entry["count"] += v["count"]
                entry["_path_fields"].extend(v.get("_path_fields") or [])
                entry["paths"] = _merge_path_fields(
                    *entry["_path_fields"])
                entry["hours"].update(v["hours"])
    return out


def _fallback_domain_label(aggs) -> str:
    """无 server_name 时从聚合推断域名标签（明示推断/未知）。

    优先级：host.name/host/http_host/domain 若是真域名直接用；
    否则 log_topics、log.file.path 文件名标未知域名（来源）。
    """
    for key in ("fb_host_name", "fb_host", "fb_http_host", "fb_domain"):
        buckets = _merge_buckets(aggs.get(key))
        for value, _n in buckets.most_common(5):
            host = str(value).strip().lower().rstrip(".")
            if host and wa.registrable_domain(host):
                return host
    for key in ("fb_log_topics", "fb_log_file_path"):
        buckets = _merge_buckets(aggs.get(key))
        for value, _n in buckets.most_common(5):
            text = str(value).strip()
            if not text:
                continue
            if key == "fb_log_file_path":
                text = text.rstrip("/").rsplit("/", 1)[-1]
            if text:
                return f"未知域名（{text}）"
    # host.name 是机器名（非域名）也展示，比纯未知更有线索
    for key in ("fb_host_name", "fb_host"):
        buckets = _merge_buckets(aggs.get(key))
        for value, _n in buckets.most_common(5):
            text = str(value).strip()
            if text:
                return f"未知域名（{text}）"
    return "未知域名"


def ip_chart(db: Session, asset: DomainAsset, ip: str, now=None,
             es=None, window="today") -> dict:
    """单 IP 攻击图表（范围随列表选择：今天/近7天），直查原始日志 ES。

    按 src_ip + request_status=200 + request_url 非根目录查
    Top5；不按域名过滤（无 server_name 的日志靠 host.name/
    log_topics/log.file.path 推断域名节点，路径不丢）。
    @timestamp 带 _dateparsefailure 时可能是入库时间：所选范围
    查不到时放宽时间过滤重试并明示，索引 online*nginx* 查不到时
    放宽到 *nginx*（排除 *admin*）重试，放宽都在 reason 明示；
    关联表补全域名未放宽时认逐日计数窗口合计，不混全时累计。
    查不到/查失败都明确给 reason，不静默空。
    """
    now = now or local_now()
    window = normalize_window(window)
    window_label = WINDOW_LABELS[window]
    es = es or _es_from_config(db)
    from datetime import timezone as _tz
    from app.utils.timezone import to_utc
    _start, _end = window_bounds(now, window)
    gte = to_utc(_start).astimezone(
        _tz.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lt = to_utc(_end).astimezone(
        _tz.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    ip_filter = {"bool": {"should": [
        _dual_term("src_ip", ip), _dual_term("ip_address", ip)],
        "minimum_should_match": 1}}
    # 状态码数值/字符串/keyword 多形态；不加路径 must_not：
    # 双字段一空一有值时 must_not 空串会误杀整条文档，
    # 根目录/空路径在合并时过滤。
    success_filter = {"bool": {
        "should": [{"term": {field: value}}
                   for field in ("request_status", "status",
                                 "status_code")
                   for value in (200, "200")]
        + [{"term": {f"{field}.keyword": "200"}}
           for field in ("request_status", "status", "status_code")],
        "minimum_should_match": 1}}

    def build_body(with_time=True):
        must = [ip_filter]
        if with_time:
            must.insert(0, {"range": {"@timestamp":
                                      {"gte": gte, "lt": lt}}})
        query = {"bool": {"must": must}}
        return {
            "size": 0, "track_total_hits": True,
            "query": query,
            "aggs": {
                "hours": {"date_histogram": {
                    "field": "@timestamp", "fixed_interval": "1h",
                    "time_zone": "Asia/Shanghai", "min_doc_count": 1}},
                "paths_url": _terms_agg(
                    es, POSTURE_INDEX, "request_url", size=_PATH_AGG_SIZE,
                    extra_filter=success_filter),
                "paths": _terms_agg(
                    es, POSTURE_INDEX, "request_uri", size=_PATH_AGG_SIZE,
                    extra_filter=success_filter),
                "paths_uri_fallback": _terms_agg(
                    es, POSTURE_INDEX, "uri", size=_PATH_AGG_SIZE,
                    extra_filter=success_filter),
                "success_total": {"filter": success_filter},
                "dateparse_fail": {"filter": {"bool": {
                    "should": [{"term": {"tags": "_dateparsefailure"}},
                               {"term": {"tags.keyword":
                                         "_dateparsefailure"}}],
                    "minimum_should_match": 1}}},
                "domains": _terms_agg(
                    es, POSTURE_INDEX, "server_name", size=20,
                    sub_aggs={
                        "paths": _terms_agg(
                            es, POSTURE_INDEX, "request_uri", size=_PATH_AGG_SIZE,
                            extra_filter=success_filter),
                        "paths_url": _terms_agg(
                            es, POSTURE_INDEX, "request_url", size=_PATH_AGG_SIZE,
                            extra_filter=success_filter),
                        "hours": {"date_histogram": {
                            "field": "@timestamp",
                            "fixed_interval": "1h",
                            "time_zone": "Asia/Shanghai",
                            "min_doc_count": 1}}}),
                # 无 server_name 时的推断字段聚合
                "fb_host_name": _terms_agg(
                    es, POSTURE_INDEX, "host.name", size=5),
                "fb_host": _terms_agg(es, POSTURE_INDEX, "host", size=5),
                "fb_http_host": _terms_agg(
                    es, POSTURE_INDEX, "http_host", size=5),
                "fb_domain": _terms_agg(
                    es, POSTURE_INDEX, "domain", size=5),
                "fb_log_topics": _terms_agg(
                    es, POSTURE_INDEX, "log_topics", size=5),
                "fb_log_file_path": _terms_agg(
                    es, POSTURE_INDEX, "log.file.path", size=5),
            },
        }

    base = {"ip": ip, "source": "es", "index": POSTURE_INDEX,
            "window": window, "window_label": window_label,
            "time_dist": [], "path_top": [], "domain_dist": [],
            "total_docs": 0, "success_docs": 0, "error": "",
            "reason": "", "time_relaxed": False,
            "index_relaxed": False, "dateparse_failure_docs": 0,
            "path_note": PATH_NOTE}
    attempts = [
        (POSTURE_INDEX, build_body(with_time=True), False, False),
        (POSTURE_INDEX, build_body(with_time=False), True, False),
        # 索引排除语法排除 admin（不用 _index wildcard，兼容性差）
        ("*nginx*,-*admin*", build_body(with_time=False), True, True),
    ]
    result = None
    last_exc = None
    for index, body, time_relaxed, index_relaxed in attempts:
        try:
            candidate = es._search(index, body)
        except Exception as exc:
            last_exc = exc
            continue
        total = ((candidate.get("hits") or {}).get("total") or {})
        total = total.get("value", 0) if isinstance(total, dict) else total
        result = candidate
        base["index"] = index
        base["time_relaxed"] = time_relaxed
        base["index_relaxed"] = index_relaxed
        base["total_docs"] = int(total or 0)
        if base["total_docs"]:
            break
    if result is None:
        base["error"] = f"原始日志 ES 查询失败：{last_exc}"
        base["reason"] = base["error"]
        return base
    aggs = result.get("aggregations") or {}
    base["success_docs"] = int(
        (aggs.get("success_total") or {}).get("doc_count") or 0)
    base["dateparse_failure_docs"] = int(
        (aggs.get("dateparse_fail") or {}).get("doc_count") or 0)
    hours = Counter()
    for b in (aggs.get("hours") or {}).get("buckets") or []:
        bucket = _trend_bucket(str(b.get("key_as_string") or ""))
        if bucket is not None and b.get("doc_count"):
            hours[bucket] += int(b["doc_count"])
    base["time_dist"] = _trend_entries(hours)
    paths = _merge_path_fields(
        _merge_buckets(aggs.get("paths_url")),
        _merge_buckets(aggs.get("paths")))
    if not paths:
        paths = _normalized_path_counter(
            _merge_buckets(aggs.get("paths_uri_fallback")))
    base["path_top"] = [{"path": p, "count": n}
                        for p, n in paths.most_common(5)]
    domain_map = _merge_domain_buckets(aggs.get("domains"))
    base["domain_dist"] = [
        {"domain": d, "count": v["count"],
         "success_paths": [{"path": p, "count": n} for p, n in
                           v["paths"].most_common(5)],
         "trend": _trend_entries(v["hours"])}
        for d, v in sorted(domain_map.items(),
                           key=lambda kv: -kv[1]["count"])[:20]]
    if len(base["domain_dist"]) == 1 and \
            not base["domain_dist"][0]["success_paths"] and \
            base["path_top"]:
        # 只有一个域名节点时全局成功路径必然属它：子聚合因字段
        # 形态查空时用全局 Top5 承接，hover 不再无路径
        base["domain_dist"][0]["success_paths"] = base["path_top"]
    # IP 反查全部域名：ES server_name 聚合之外，用关联表补全该 IP
    # 攻击域名（日志无 server_name 时只有推断节点、图上只剩一个
    # 域名，靠关联表把全部域名补出来）。计数必须与所选窗口同
    # 口径（P1-21）：未放宽时认 address_domain_daily 逐日计数
    # 在窗口内的合计，不再拿 address_domains 全时累计混进
    # 昨天/今天窗口；逐日行缺失（存量未回填）且关联最近攻击
    # 落在窗口内时才回退全时累计，并在 reason 明示。已放宽
    # 时间过滤时 ES 本身是全时范围，关联同样按全时补全，
    # 放宽提示在 reason 明示，不冒充所选窗口。
    notes = []
    assoc_counts = {}
    assoc_legacy = False
    if base["time_relaxed"]:
        for dom, cnt in (db.query(AddressDomain.domain,
                                  AddressDomain.attack_count)
                         .filter(AddressDomain.ip_address == ip).all()):
            dom = (dom or "").strip().lower()
            if dom:
                assoc_counts[dom] = int(cnt or 0)
    else:
        for dom, cnt in (
                db.query(AddressDomainDaily.domain,
                         func.sum(AddressDomainDaily.attack_count))
                .filter(AddressDomainDaily.ip_address == ip,
                        AddressDomainDaily.stat_date >= _start.date(),
                        AddressDomainDaily.stat_date < _end.date())
                .group_by(AddressDomainDaily.domain).all()):
            dom = (dom or "").strip().lower()
            if dom and int(cnt or 0) > 0:
                assoc_counts[dom] = int(cnt)
        if not assoc_counts:
            for dom, cnt in (
                    db.query(AddressDomain.domain,
                             AddressDomain.attack_count)
                    .filter(AddressDomain.ip_address == ip,
                            AddressDomain.last_attack_at >= _start,
                            AddressDomain.last_attack_at < _end).all()):
                dom = (dom or "").strip().lower()
                if dom:
                    assoc_counts[dom] = int(cnt or 0)
                    assoc_legacy = True
    if assoc_counts:
        known = {wa.registrable_domain(
            str(r["domain"]).split(":")[0]) or str(r["domain"]).lower()
            for r in base["domain_dist"]}
        added = []
        for dom, cnt in sorted(assoc_counts.items(),
                               key=lambda kv: -kv[1]):
            if dom not in known:
                added.append({"domain": dom, "count": cnt,
                              "success_paths": [], "trend": [],
                              "domain_source": "address_domains",
                              "count_source": (
                                  "all_time" if base["time_relaxed"]
                                  or assoc_legacy else "daily_window")})
                known.add(dom)
        if added:
            base["domain_dist"] = sorted(
                base["domain_dist"] + added,
                key=lambda r: -int(r.get("count") or 0))[:20]
            if assoc_legacy:
                notes.append(
                    f"{window_label}逐日计数缺失，关联表补全的域名"
                    "次数为全时累计，非所选范围计数")
    if base["total_docs"] and not base["domain_dist"]:
        # 无 server_name：合成推断/未知域名节点承接成功路径与趋势，
        # 攻击图不因无域名整图为空、路径不丢
        label = _fallback_domain_label(aggs)
        base["domain_dist"] = [{
            "domain": label, "count": base["total_docs"],
            "success_paths": base["path_top"],
            "trend": base["time_dist"],
            "domain_inferred": True,
        }]
        notes.append(
            f"原始日志无 server_name，域名节点为推断/未知（{label}），"
            "成功路径按 src_ip+200+非根目录统计未丢弃")
    if base["dateparse_failure_docs"]:
        notes.append(
            f"{base['dateparse_failure_docs']} 条日志带 "
            "_dateparsefailure，@timestamp 可能为入库时间而非 "
            "log_time，时间分布仅供参考")
    if base["time_relaxed"] and base["total_docs"]:
        notes.append(f"{window_label} @timestamp 窗口内无记录，已放宽"
                     "时间过滤（日志时间字段可能异常或已超窗口，"
                     "结果可能含所选范围外记录）")
    if base["index_relaxed"] and base["total_docs"]:
        notes.append(f"索引 {POSTURE_INDEX} 无记录，已放宽到 *nginx*"
                     "（排除 *admin*）查询")
    if not base["total_docs"]:
        notes.insert(0,
            f"原始日志（索引 {POSTURE_INDEX} 及 *nginx* 排除 admin）"
            f"无 {ip} 记录：可能日志已过期清理、索引名不含 nginx，"
            "或该 IP 只在台账/告警里")
        if base["domain_dist"]:
            notes.append("图中域名由关联表补全，非原始日志记录")
    elif not base["path_top"]:
        if base["success_docs"]:
            notes.append(
                f"原始日志 {base['total_docs']} 条中状态码200共 "
                f"{base['success_docs']} 条，但成功路径均为根目录 / "
                "或路径字段为空")
        else:
            notes.append(
                f"原始日志 {base['total_docs']} 条中无状态码200记录，"
                "该 IP 请求均被拦截/未命中")
    # 放宽/推断/截断等提示在所有分支都保留，不被无记录/无路径
    # 分支抹掉（P1-21）
    base["reason"] = "；".join(notes)
    return base
