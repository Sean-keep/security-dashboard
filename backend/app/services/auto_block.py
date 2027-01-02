"""自动封堵服务：Cloudflare（域名安全规则）/ GCP（VPC 防火墙策略）两途径。

设计要点（防误封优先）：
- 全局开关 ``auto_block_enabled`` 默认关，页面开启才生效；规则动作
  auto_block 在开关关时直接跳过（不落台账、不调 API）。页面手动封禁是
  操作者当场决定，不受开关限制，但仍走白名单/内网校验。
- 封堵前校验：IP 必须合法且为公网地址（内网/保留/回环/组播一律跳过）；
  addresses 表 status=whitelist 与配置白名单（IP/CIDR）永不封。
- 先落台账（blocklist 表）再调外部 API：成功 status=active，失败
  status=failed + error 留痕，可在台账页重试；同一 IP+途径已 active
  只续期不重复调 API。
- 到期解封由调度器周期扫 expires_at；解封失败保留 active + error，
  下一轮重试，不假装已解。
- 凭据存 SystemConfig：cf_api_token（含 token）与
  gcp_service_account_json（含 service_account 标记）经模型层 AES-GCM
  加密落库；本模块不打印凭据，错误信息不带请求头。
- Cloudflare 按攻击域名路由：配置是域名 → Zone ID 映射表
  （cf_zone_ids，兼容旧单 cf_zone_id 读取），攻击打哪个域名就只在
  那个域名 Zone 的安全规则里封（精确匹配优先，其次父域名匹配）；
  攻击域名为空或未配置对应域名时 CF 不下发、台账写明原因，绝不
  误封其他域名。实际封堵 Zone 记进台账 external_ref，解封/到期/
  重试只动那个 Zone（旧多 Zone 记录解封仍覆盖其记录的全部 Zone）。

统一封堵入口三渠道：cloudflare（按攻击域名）/ gcp / script（封堵
脚本）。脚本渠道也进同一台账（channel=script，external_ref 记脚本
id/名/exit_code/输出摘要）；脚本无自动解封语义，到期/手动解封只
标记状态并提示需人工/脚本解封，不假装已解。脚本执行受脚本执行
开关闸（页面入口另有 block_ip 权限闸），CF/GCP 受封堵总开关闸。

GCP 规则所有权：平台规则以 description 平台标记
（``security-dashboard 自动封堵 <IP>``）认领。封堵时人工 deny 规则
已含目标 IP 的，记「外部已拦截」（external_ref=external:…）、不认领
其 priority、也不重复建规则；解封前重查策略核对 priority/IP/方向/
action/平台标记，任一不符（包括 priority 被其他规则复用）拒绝删除
并把台账标异常留痕，绝不误删人工规则。经典模式同理：只摘平台
自己加进 sourceRanges 的 IP，预置人工 IP 记外部已拦截、解封不摘。
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import math
import threading
import uuid
from contextlib import contextmanager
import re
import time
from datetime import timedelta
from typing import Optional

import httpx
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.models.address import Address
from app.models.blocklist import BlockBatchJob, BlocklistEntry
from app.models.config import SystemConfig
from app.models.operation_log import OperationLog
from app.utils.timezone import local_now

logger = get_logger(__name__)

AUTO_BLOCK_ENABLED_KEY = "auto_block_enabled"
AUTO_BLOCK_WHITELIST_KEY = "auto_block_whitelist"

# 配置键清单：(key, label, group)。密钥类由模型层按 key 名判定加密。
CONFIG_KEYS = (
    ("cf_api_token", "Cloudflare API Token", "auto_block"),
    ("cf_zone_id", "Cloudflare Zone ID（旧单域名，兼容）", "auto_block"),
    ("cf_zone_ids", "Cloudflare 域名→Zone ID 映射（JSON）", "auto_block"),
    ("cf_rule_name", "Cloudflare 封堵规则名（完全同名匹配，默认 deny）", "auto_block"),
    ("gcp_project_id", "GCP Project ID", "auto_block"),
    ("gcp_firewall_type", "GCP 防火墙类型（policy/classic）", "auto_block"),
    ("gcp_firewall_policy_name", "GCP 防火墙策略名/经典规则名", "auto_block"),
    ("gcp_firewall_region", "GCP 防火墙策略区域（空=全局）", "auto_block"),
    ("gcp_target_tags", "GCP 目标网络标签（可选，逗号分隔）", "auto_block"),
    ("gcp_target_service_accounts", "GCP 目标服务账号（可选，逗号分隔）", "auto_block"),
    ("gcp_service_account_json", "GCP 服务账号 JSON", "auto_block"),
    (AUTO_BLOCK_WHITELIST_KEY, "封堵白名单（IP/CIDR，逗号或换行分隔）", "auto_block"),
)
SECRET_CONFIG_KEYS = ("cf_api_token", "gcp_service_account_json")

CHANNELS = ("cloudflare", "gcp", "script")
_HTTP_TIMEOUT = 15.0

# 输入校验上限（评审 P1-17）：批量工作量 = IP 数 × 域名数 × 渠道数，
# 只限 IP 数不够。时长上限与前端弹窗一致（8760h=1 年，0/None=永久）。
MAX_DURATION_HOURS = 8760.0
MAX_REASON_LENGTH = 500
MAX_DOMAINS_PER_TARGET = 20
MAX_BATCH_DOMAIN_ENTRIES = 500


def validate_channels(channels) -> list:
    """渠道校验+去重保序：未知渠道明示报错（不再静默过滤后
    界面以为选了），重复渠道只执行一次（防脚本重复跑）。"""
    out, unknown = [], []
    for c in channels or []:
        name = str(c or "").strip()
        if name not in CHANNELS:
            unknown.append(name or "空")
        elif name not in out:
            out.append(name)
    if unknown:
        raise BlockError(
            f"未知封堵渠道：{'、'.join(unknown)}"
            f"（可用：{' / '.join(CHANNELS)}）")
    if not out:
        raise BlockError(
            "至少选择一个封堵渠道（Cloudflare / GCP / 脚本）")
    return out


def validate_duration_hours(duration_hours):
    """封禁时长校验：None/0=永久（兼容旧口径），其余须在
    (0, 8760] 小时；负数落已过期、超大溢出/误填一律拒绝。"""
    if duration_hours is None:
        return None
    try:
        value = float(duration_hours)
    except (TypeError, ValueError):
        raise BlockError("封禁时长必须是数字（小时，0=永久）")
    if not math.isfinite(value) or value < 0 \
            or value > MAX_DURATION_HOURS:
        raise BlockError(
            f"封禁时长须在 0（永久）到 {int(MAX_DURATION_HOURS)} "
            "小时之间")
    return value or None


def validate_reason(reason) -> str:
    text = str(reason or "")
    if len(text) > MAX_REASON_LENGTH:
        raise BlockError(
            f"封堵原因过长（{len(text)} 字，上限 {MAX_REASON_LENGTH} 字）")
    return text


def validate_domains(domain="", domains=None) -> list:
    """域名清单校验：数量上限 + 每条须为合法域名形态。
    返回归一化去重清单（空域名条目忽略，非法条目报错明示，
    不再静默丢弃让操作者以为封了）。"""
    raw_list = list(domains) if domains else ([domain] if domain else [])
    if len(raw_list) > MAX_DOMAINS_PER_TARGET:
        raise BlockError(
            f"单个 IP 关联域名最多 {MAX_DOMAINS_PER_TARGET} 个，"
            f"本次 {len(raw_list)} 个，请精简后重试")
    out = []
    for raw in raw_list:
        if not str(raw or "").strip():
            continue
        host = normalize_domain(raw)
        if not host:
            raise BlockError(f"域名格式不合法：{str(raw)[:80]}")
        if host not in out:
            out.append(host)
    return out


class BlockError(Exception):
    """封堵/解封失败，message 可直接给用户看（不含凭据）。

    partial_ref：多域名部分成功时，已成功（封堵）或仍未解（解封）
    的 Zone 引用，调用方落进台账 external_ref，重试/解封据此覆盖。
    ownership_conflict：外部规则所有权核验不过（疑似人工规则/
    priority 被复用），调用方据此把台账标异常（verify_status=
    abnormal）留痕，而不是当普通失败静默重试。
    """

    def __init__(self, message, partial_ref="", status_code=None,
                 ownership_conflict=False, partial_rule_ids=None,
                 write_attempted=False):
        super().__init__(message)
        self.partial_ref = partial_ref
        self.status_code = status_code
        self.ownership_conflict = ownership_conflict
        # CF 分片同步中途失败时已知的平台规则 id（供调用方拼
        # partial_ref 落台账）；write_attempted 表示外部写已发出、
        # 结果未知，台账必须留 partial_ref 可解封/重试（P1-10）。
        self.partial_rule_ids = list(partial_rule_ids or [])
        self.write_attempted = write_attempted


# ── 配置读取 ──────────────────────────────────────────────────────────

def _cfg(db: Session, key: str, default: str = "") -> str:
    row = db.query(SystemConfig).filter(SystemConfig.key == key).first()
    if row is None:
        return default
    return (row.value or "").strip() if isinstance(row.value, str) else default


def auto_block_enabled(db: Session) -> bool:
    return _cfg(db, AUTO_BLOCK_ENABLED_KEY).lower() in ("true", "1", "yes", "on")


_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z]{2,63}$")


def normalize_domain(raw) -> str:
    """攻击域名/配置域名归一化：去 scheme/路径/端口/尾点，转小写。

    非域名形态（空、0、纯 IP、备注文字）返回空串，调用方据此判定
    未配置/无域名，不拿备注当域名匹配。
    """
    text = str(raw or "").strip().lower()
    if not text or text in ("0", "-", "未知域名"):
        return ""
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/")[0].split("?")[0].split("#")[0]
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    if ":" in text and not text.startswith("["):
        text = text.split(":", 1)[0]
    text = text.rstrip(".")
    return text if _DOMAIN_RE.match(text) else ""


# ── 并发防护 ──────────────────────────────────────────────────────────
# 两层锁，封/解/续/重试/到期/回查统一走：
# 1) 操作锁（_block_lock）：同 IP+渠道（CF 再按域名、脚本再按脚本）
#    串行化台账的查-改-写，防 web/scheduler 两进程并发重复建台账、
#    重复调外部 API；
# 2) 资源锁（_resource_lock）：CF 按 Zone、GCP 按项目+防火墙规则，
#    串行化外部规则的读-改-写全集——并发封不同 IP 时后写覆盖先写、
#    先封 IP 从规则消失而台账仍 active，是本层要防的。
# MySQL 用 GET_LOCK 跨进程互斥（锁绑专用连接，进程崩溃连接断开
# 自动释放）；非 MySQL（SQLite 开发/测试）退化为进程内锁。同一
# 线程嵌套获取同名锁（确认→新建渠道→递归确认）按引用计数重入，
# 不重复向 MySQL 要锁（新连接要同名锁会把自己等到超时）。
# 拿不到锁（超时）抛 BlockError 明示繁忙，绝不无锁裸跑假成功。
_BLOCK_LOCKS = {}
_BLOCK_LOCKS_GUARD = threading.Lock()
_LOCK_LOCAL = threading.local()
# 等锁上限：单次封堵含多次外部 API（每次 15s 超时），排队方等
# 60s 仍拿不到说明对方卡死，报错让操作者/下一轮调度重试。
_LOCK_WAIT_SECONDS = 60


def _lock_name(db, raw_key: str) -> str:
    """MySQL 锁名上限 64 字符：原始键哈希后拼前缀，并带库名避免
    同一 MySQL 实例上多个平台库互相误锁。"""
    database = ""
    try:
        bind = db.get_bind() if db is not None else None
        database = (bind.url.database or "") if bind is not None else ""
    except Exception:
        database = ""
    digest = hashlib.sha256(
        f"{database}|{raw_key}".encode("utf-8")).hexdigest()[:40]
    return f"secdb-block-{digest}"


@contextmanager
def _cross_process_lock(db, raw_key: str):
    name = _lock_name(db, raw_key)
    held = getattr(_LOCK_LOCAL, "held", None)
    if held is None:
        held = _LOCK_LOCAL.held = {}
    if held.get(name):
        held[name] += 1
        try:
            yield
        finally:
            held[name] -= 1
        return
    with _BLOCK_LOCKS_GUARD:
        lock = _BLOCK_LOCKS.setdefault(name, threading.RLock())
    # 进程内锁也带超时（评审 P1-19）：此前 `with lock` 无限排队，
    # 批量占满线程池后排队请求在客户端放弃后仍会被执行。
    # 总等待预算 _LOCK_WAIT_SECONDS，进程内+MySQL 两段共享。
    deadline = time.monotonic() + _LOCK_WAIT_SECONDS
    if not lock.acquire(timeout=_LOCK_WAIT_SECONDS):
        raise BlockError(
            "封堵操作繁忙：同一封堵规则正被其他操作占用，"
            "请稍后重试（未执行本次操作）")
    try:
        conn = None
        try:
            bind = db.get_bind() if db is not None else None
            if bind is not None and bind.dialect.name == "mysql":
                # 专用连接持锁：业务 session 中途 commit 会把连接
                # 还回连接池，锁若绑在 session 连接上会串到别人手里。
                try:
                    conn = bind.connect()
                    remaining = max(
                        1, int(deadline - time.monotonic()))
                    got = conn.execute(
                        text("SELECT GET_LOCK(:name, :timeout)"),
                        {"name": name, "timeout": remaining},
                    ).scalar()
                except BlockError:
                    raise
                except Exception as exc:
                    # 连接池耗尽/连接断开等：明示未执行，不无锁裸跑
                    if conn is not None:
                        conn.close()
                        conn = None
                    raise BlockError(
                        "封堵锁获取失败（数据库连接异常），"
                        f"未执行本次操作，请稍后重试：{exc.__class__.__name__}")
                if got != 1:
                    conn.close()
                    conn = None
                    raise BlockError(
                        "封堵操作繁忙：另一进程正在操作同一封堵规则，"
                        "请稍后重试（未执行本次操作）")
            held[name] = 1
            try:
                yield
            finally:
                held.pop(name, None)
        finally:
            if conn is not None:
                try:
                    conn.execute(text("SELECT RELEASE_LOCK(:name)"),
                                 {"name": name})
                except Exception:
                    logger.warning("release block lock failed",
                                   exc_info=True)
                finally:
                    conn.close()
    finally:
        lock.release()


def _host_ip(raw):
    """裸 IP 或主机 CIDR（IPv4 /32、IPv6 /128）→ IP 对象，否则 None。

    GCP 控制台/API 会把 sourceRanges 里的单 IP 显示/返回成
    ``207.148.73.13/32`` 形式，CF 集合里也可能出现同形态条目；
    与裸 IP 是同一个地址，回查/比对必须等价，否则规则明明在
    却误报回查异常。更宽的 CIDR 不是单 IP，返回 None 不冒充。
    """
    text = str(raw or "").strip()
    ip = parse_ip(text)
    if ip is not None:
        return ip
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    if net.num_addresses != 1:
        return None
    return _unwrap_mapped(net.network_address)


def _unwrap_mapped(addr):
    """IPv4-mapped IPv6 还原为 IPv4（深夜评审 P1-18 全路径归一化）。

    ::ffff:8.8.8.8 与 8.8.8.8 同一地址：白名单检查、台账、锁键、
    CF/GCP 落点、脚本 TARGET_IP 必须同形，否则 mapped 写法绕
    白名单后归一化真封白名单 IP。
    """
    mapped = getattr(addr, "ipv4_mapped", None)
    return mapped if mapped is not None else addr


def _unwrap_mapped_net(net):
    """完全落在 mapped 空间内的网段还原为 IPv4 网段，其余原样。"""
    if net.version != 6 or net.prefixlen < 96:
        return net
    mapped = getattr(net.network_address, "ipv4_mapped", None)
    if mapped is None:
        return net
    return ipaddress.ip_network(
        f"{mapped}/{net.prefixlen - 96}", strict=False)


def _normalized_ip_text(raw) -> str:
    """IP 归一化文本：锁键/台账查找共用，同一 IP 的不同写法
    （IPv6 展开/压缩/大小写、IPv4 映射地址、主机 CIDR /32 /128）
    必须落到同一把锁、同一条台账，否则并发与 pending 唯一键
    都绕得过去，回查也会把 /32 形式误判成已无该 IP。"""
    ip = _host_ip(raw)
    if ip is None:
        return str(raw or "").strip().lower()
    mapped = getattr(ip, "ipv4_mapped", None)
    return str(mapped) if mapped is not None else str(ip)


def _ip_text_variants(raw) -> list:
    """同一 IP 在台账里可能的写法集合，供 SQL `IN` 走 ip 索引
    过滤（评审 P1-18：不再全表加载 Python 比对）。覆盖归一化、
    IPv6 展开/压缩/大小写、IPv4 映射、主机 CIDR /32 /128；
    调用方仍用归一化文本做最终比对，变体只做粗筛。"""
    variants = {str(raw or "").strip(), _normalized_ip_text(raw)}
    ip = _host_ip(raw)
    if ip is not None:
        forms = {str(ip), ip.exploded, ip.compressed}
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None:
            forms.add(str(mapped))
        elif isinstance(ip, ipaddress.IPv4Address):
            forms.add(f"::ffff:{ip}")
            forms.add(ipaddress.IPv6Address(
                f"::ffff:{ip}").exploded)
        suffix = "/32" if ip.version == 4 else "/128"
        for form in list(forms):
            variants.add(form)
            variants.add(form.upper())
            variants.add(form + suffix)
            variants.add((form + suffix).upper())
    return sorted(v for v in variants if v)


def _block_lock_key(ip, channel, domain="", script_id=None) -> str:
    return (f"op:{channel}:{_normalized_ip_text(ip)}:"
            f"{normalize_domain(domain) if channel == 'cloudflare' else ''}:"
            f"{script_id if channel == 'script' else ''}")


@contextmanager
def _block_lock(db, ip, channel, domain="", script_id=None):
    """操作锁：同 IP+渠道（CF 按域名、脚本按脚本）跨进程串行。"""
    with _cross_process_lock(
            db, _block_lock_key(ip, channel, domain, script_id)):
        yield


@contextmanager
def _resource_lock(db, raw_key: str):
    """资源锁：外部规则读-改-写全集的跨进程串行（Zone/规则粒度）。"""
    with _cross_process_lock(db, f"resource:{raw_key}"):
        yield


# ── 全局限流（晚评审 P1-12） ────────────────────────────────────────
# 此前只有单用户 2 个批量任务：多用户批量 + 单封接口可无限并发，
# 每条操作嵌套占操作锁/资源锁两条 MySQL 连接，连接池 5+10 约
# 4-5 并发即耗尽，GCP Operation 轮询持锁 180s 时其余操作批量
# 超时。外部渠道操作（CF/GCP/脚本封/解/回查）统一过全局槽位：
# MySQL 用 N 把 GET_LOCK 跨进程计数（槽位连接即上限连接数），
# 非 MySQL 用进程内信号量。拿不到槽位在上限时间内明示繁忙未
# 执行，不无界排队占线程/连接。同一线程嵌套（确认递归等）重入。
MAX_CONCURRENT_EXTERNAL_OPS = 3
_EXTERNAL_SLOT_WAIT_SECONDS = 15
_EXTERNAL_SEMAPHORE = threading.BoundedSemaphore(
    MAX_CONCURRENT_EXTERNAL_OPS)
_EXTERNAL_LOCAL = threading.local()


@contextmanager
def _external_operation_slot(db):
    depth = getattr(_EXTERNAL_LOCAL, "depth", 0)
    if depth:
        _EXTERNAL_LOCAL.depth = depth + 1
        try:
            yield
        finally:
            _EXTERNAL_LOCAL.depth = depth
        return
    bind = None
    try:
        bind = db.get_bind() if db is not None else None
    except Exception:
        bind = None
    if bind is None or bind.dialect.name != "mysql":
        if not _EXTERNAL_SEMAPHORE.acquire(
                timeout=_EXTERNAL_SLOT_WAIT_SECONDS):
            raise BlockError(
                "封堵操作繁忙：全局并发封堵/解封已达上限"
                f"（{MAX_CONCURRENT_EXTERNAL_OPS}），请稍后重试"
                "（未执行本次操作）")
        _EXTERNAL_LOCAL.depth = 1
        try:
            yield
        finally:
            _EXTERNAL_LOCAL.depth = 0
            _EXTERNAL_SEMAPHORE.release()
        return
    deadline = time.monotonic() + _EXTERNAL_SLOT_WAIT_SECONDS
    conn = None
    slot_name = ""
    while conn is None:
        for idx in range(MAX_CONCURRENT_EXTERNAL_OPS):
            name = _lock_name(db, f"external-slot:{idx}")
            candidate = None
            try:
                candidate = bind.connect()
                got = candidate.execute(
                    text("SELECT GET_LOCK(:name, 0)"),
                    {"name": name}).scalar()
            except Exception as exc:
                if candidate is not None:
                    candidate.close()
                raise BlockError(
                    "封堵限流槽位获取失败（数据库连接异常），"
                    f"未执行本次操作，请稍后重试：{exc.__class__.__name__}")
            if got == 1:
                conn, slot_name = candidate, name
                break
            candidate.close()
        if conn is None:
            if time.monotonic() >= deadline:
                raise BlockError(
                    "封堵操作繁忙：全局并发封堵/解封已达上限"
                    f"（{MAX_CONCURRENT_EXTERNAL_OPS}），请稍后重试"
                    "（未执行本次操作）")
            time.sleep(0.2)
    _EXTERNAL_LOCAL.depth = 1
    try:
        yield
    finally:
        _EXTERNAL_LOCAL.depth = 0
        try:
            conn.execute(text("SELECT RELEASE_LOCK(:name)"),
                         {"name": slot_name})
        except Exception:
            logger.warning("release external slot failed", exc_info=True)
        finally:
            conn.close()


# 供应商 API 令牌桶（进程内）：CF 官方限额约 1200 次/5 分钟，
# 桶容量允许批量突发、补充速率压平均；429 另有退避重试兜底。
class _TokenBucket:
    def __init__(self, capacity, refill_per_second):
        self.capacity = float(capacity)
        self.refill = float(refill_per_second)
        self.tokens = float(capacity)
        self.updated = time.monotonic()
        self.lock = threading.Lock()

    def acquire(self):
        while True:
            with self.lock:
                now = time.monotonic()
                self.tokens = min(
                    self.capacity,
                    self.tokens + (now - self.updated) * self.refill)
                self.updated = now
                if self.tokens >= 1:
                    self.tokens -= 1
                    return
                wait = (1 - self.tokens) / self.refill
            time.sleep(min(wait, 1.0))


_CF_RATE_LIMITER = _TokenBucket(capacity=100, refill_per_second=4)
_GCP_RATE_LIMITER = _TokenBucket(capacity=60, refill_per_second=5)
_RATE_LIMIT_MAX_RETRIES = 3


def _retry_after_seconds(resp, attempt):
    """429/503 退避：优先 Retry-After（秒），否则指数退避，
    上限 30s 防单 IP 把批量任务拖死。"""
    raw = ""
    try:
        raw = resp.headers.get("Retry-After") or ""
    except Exception:
        raw = ""
    try:
        delay = float(raw)
    except (TypeError, ValueError):
        delay = min(0.5 * (2 ** attempt), 8.0)
    return max(0.0, min(delay, 30.0))


def _normalize_cf_zones(raw, require_domain=False) -> list:
    """把 cf_zone_ids 配置值归一化为 [{name, zone_id}]，去重保序。

    name 是域名本身（映射键），不是备注。接受列表（前端多行编辑）
    或 JSON 字符串（落库形态）；条目可以是 dict 或纯 Zone ID 字符串。
    require_domain=True（页面保存时）域名必填且须为合法域名；
    读取旧配置时不强制，旧备注/空域名只是匹配不到、不会误封。
    非法条目抛 BlockError（保存时拦截，读取时由 cf_zones 兜底忽略）。
    """
    if raw is None or raw == "":
        return []
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            raise BlockError("Cloudflare 域名列表不是合法 JSON，未保存")
    if not isinstance(raw, list):
        raise BlockError("Cloudflare 域名列表格式不对（应为列表），未保存")
    zones, seen = [], set()
    for item in raw:
        if isinstance(item, dict):
            zone_id = str(item.get("zone_id") or "").strip()
            raw_name = str(item.get("name") or "").strip()[:255]
        else:
            zone_id, raw_name = str(item or "").strip(), ""
        if not zone_id and not raw_name:
            continue  # 空行忽略（前端预留行）
        if not zone_id:
            raise BlockError(f"Cloudflare 域名「{raw_name}」缺 Zone ID，未保存")
        if not re.fullmatch(r"[A-Za-z0-9_-]+", zone_id):
            raise BlockError(f"Cloudflare Zone ID 不合法：{zone_id}，未保存")
        name = normalize_domain(raw_name)
        if require_domain and not name:
            raise BlockError(
                "Cloudflare 映射的域名必填且须为域名本身"
                f"（如 example.com），「{raw_name or '空'}」不合法，未保存")
        if zone_id in seen or (name and name in seen):
            continue
        seen.add(zone_id)
        if name:
            seen.add(name)
        zones.append({"name": name or raw_name, "zone_id": zone_id})
    return zones


def match_cf_zone(zones, domain):
    """按攻击域名匹配配置 Zone：精确优先，其次最长父域名匹配。

    a.b.example.com 可匹配 example.com 的 Zone；example.com 不匹配
    a.example.com（父域不进子域 Zone）。无匹配返回 None。
    """
    host = normalize_domain(domain)
    if not host:
        return None
    best = None
    for zone in zones or []:
        name = normalize_domain(zone.get("name"))
        if not name:
            continue
        if host == name:
            return zone
        if host.endswith("." + name) and (
                best is None or len(name) > len(normalize_domain(best.get("name")))):
            best = zone
    return best


def cf_route_error(zones, domain) -> str:
    """CF 路由不到 Zone 时的原因文案（台账/通知/界面共用）。"""
    host = normalize_domain(domain)
    if not host:
        return ("攻击域名为空，Cloudflare 未封堵："
                "确认时请填写攻击域名，平台按主域名自动查找 Zone")
    return (f"攻击域名 {host} 未找到对应 Zone，Cloudflare 未封堵："
            "请确认 Token 有该 Zone 的 Zone Read + WAF 编辑权限")


def cf_zones(db: Session) -> list:
    """域名→Zone 映射列表；新 cf_zone_ids 为空时回退旧单 cf_zone_id。

    旧单配置没有域名，name 为空：只作读取兼容，按攻击域名匹配不到
    时不会误封，需在系统设置补上域名。
    """
    raw = _cfg(db, "cf_zone_ids")
    if raw:
        try:
            zones = _normalize_cf_zones(raw)
        except BlockError:
            zones = []
        if zones:
            return zones
    legacy = _cfg(db, "cf_zone_id")
    return [{"name": "", "zone_id": legacy}] if legacy else []


def config_state(db: Session) -> dict:
    """给设置页的状态：开关 + 各配置是否已填（密钥只报是否已配置）。"""
    state = {"enabled": auto_block_enabled(db)}
    for key, _label, _group in CONFIG_KEYS:
        row = db.query(SystemConfig).filter(SystemConfig.key == key).first()
        if key in SECRET_CONFIG_KEYS:
            state[key] = ""
            state[f"{key}_set"] = bool(row and row.stored_value.strip())
        else:
            state[key] = (row.value or "") if row else ""
    # 域名→Zone 映射（旧单 cf_zone_id 无域名、只读兼容）；Zone ID 非密钥可回吐
    state["cf_zones"] = cf_zones(db)
    return state


def save_config(db: Session, updates: dict, username: str) -> list:
    """保存配置；密钥留空 = 保持原值。返回实际变更的 key 名（不含值）。"""
    changed = []
    allowed = {k for k, _l, _g in CONFIG_KEYS}
    labels = {k: label for k, label, _g in CONFIG_KEYS}
    updates = dict(updates or {})
    # CF 域名映射：cf_zone_ids 列表落 JSON，并同步旧 cf_zone_id=第一项
    # （降级旧版本仍能封第一个域名）；只传旧 cf_zone_id 时反向同步列表。
    if "cf_zone_ids" in updates:
        zones = _normalize_cf_zones(updates["cf_zone_ids"], require_domain=True)
        updates["cf_zone_ids"] = json.dumps(zones, ensure_ascii=False)
        updates["cf_zone_id"] = zones[0]["zone_id"] if zones else ""
    elif "cf_zone_id" in updates:
        legacy = str(updates["cf_zone_id"] or "").strip()
        zones = _normalize_cf_zones([legacy]) if legacy else []
        updates["cf_zone_ids"] = json.dumps(zones, ensure_ascii=False)
    for key, value in updates.items():
        if key not in allowed:
            continue
        text = "" if value is None else str(value).strip()
        row = db.query(SystemConfig).filter(SystemConfig.key == key).first()
        if key in SECRET_CONFIG_KEYS and not text:
            continue  # 留空保持
        if row is None:
            row = SystemConfig(key=key, label=labels[key], group_name="auto_block")
            db.add(row)
        if key == "gcp_firewall_type" and text not in ("", "policy", "classic"):
            raise BlockError("GCP 防火墙类型只能是 policy 或 classic，未保存")
        if key == "gcp_service_account_json" and text:
            try:
                parsed = json.loads(text)
            except ValueError:
                raise BlockError("GCP 服务账号 JSON 不是合法 JSON，未保存")
            if not parsed.get("client_email") or not parsed.get("private_key"):
                raise BlockError("GCP 服务账号 JSON 缺 client_email/private_key，未保存")
        row.value = text
        row.updated_at = local_now()
        changed.append(key)
    if changed:
        _audit(db, username, "变更自动封堵配置", ",".join(sorted(changed)))
    db.commit()
    return changed


def set_enabled(db: Session, enabled: bool, username: str) -> None:
    row = db.query(SystemConfig).filter(SystemConfig.key == AUTO_BLOCK_ENABLED_KEY).first()
    if row is None:
        row = SystemConfig(
            key=AUTO_BLOCK_ENABLED_KEY, label="自动封堵开关",
            description="true=规则命中自动封堵（Cloudflare/GCP）；默认关闭",
            group_name="auto_block",
        )
        db.add(row)
    row.value = "true" if enabled else "false"
    row.updated_at = local_now()
    _audit(db, username, "开启自动封堵" if enabled else "关闭自动封堵",
           AUTO_BLOCK_ENABLED_KEY)
    db.commit()


def _audit(db, username, action, target="", status="success", detail=""):
    db.add(OperationLog(
        log_type="operation", username=username or "", action=action,
        target=str(target)[:255], status=status, detail=str(detail)[:2000],
    ))


# ── 防误封校验 ────────────────────────────────────────────────────────

def parse_ip(raw) -> Optional[ipaddress._BaseAddress]:
    """解析 IP 并归一化：mapped IPv6 还原 IPv4（P1-18）。

    调用方拿到的恒为归一化地址，is_global/白名单/落点比对
    不再因写法不同分叉。
    """
    if isinstance(raw, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return _unwrap_mapped(raw)
    try:
        return _unwrap_mapped(
            ipaddress.ip_address(str(raw or "").strip()))
    except ValueError:
        return None


def blockable_reason(db: Session, raw_ip) -> Optional[str]:
    """None = 可封；否则返回跳过原因（给日志/台账/界面看）。"""
    ip = parse_ip(raw_ip)
    if ip is None:
        return f"IP 不合法：{raw_ip}"
    if not ip.is_global:
        return f"{ip} 不是公网地址（内网/保留/回环），跳过"
    # 白名单统一检查（新表 + 旧文本配置 + 地址台账标记，见
    # services/whitelist_assets.whitelist_reason）
    from app.services.whitelist_assets import whitelist_reason
    reason = whitelist_reason(db, ip)
    if reason:
        return reason
    return None


# ── Cloudflare 通道（域名安全规则） ───────────────────────────────────

# 批量同 Zone 合并读（晚评审 P1-12）：block_ips_batch 期间线程内
# 缓存各 Zone 的 entrypoint rules，写成功后 write-through 更新
# 缓存（_sync/_patch_deny_ips），同 Zone 后续 IP 不再逐个全量
# GET ruleset。此前每 IP×域名 3 次全量 GET（_deny_rule/
# _current_ips/_sync 各一次）+ 2 次全表扫 active 台账；现单次
# 操作合并为 1 次 GET + 1 次台账扫，批量同 Zone 再共享这 1 次。
# 缓存只活在一次批量调用内、只在本线程；写失败即失效该 Zone
# 缓存（外部状态未知，下次重读）。台账 live/expired 每 IP 仍
# 新查（1 次扫），并发解封/续期的台账变化不会被缓存掩盖。
_CF_CACHE_LOCAL = threading.local()


@contextmanager
def _cf_batch_read_cache():
    if getattr(_CF_CACHE_LOCAL, "cache", None) is not None:
        yield
        return
    _CF_CACHE_LOCAL.cache = {}
    try:
        yield
    finally:
        _CF_CACHE_LOCAL.cache = None


def _cf_cache():
    return getattr(_CF_CACHE_LOCAL, "cache", None)

class CloudflareChannel:
    """Zone 级 WAF 自定义规则（域名 → 安全性 → 安全规则）。

    封堵落点统一是 Zone 里的封堵规则（默认名 deny，可在系统设置
    自定义）：只认 description 完全同名（trim 后大小写不敏感全等，
    deny_gaf 这类近似名绝不匹配）的规则。写入前做语义校验：
    action 必须为 block、规则必须启用、表达式必须是纯 IP 集合
    ``(ip.src in {ip ...})``（集合里只能是 IP，不能带 host 等
    复合条件、CIDR 网段或 not 取反——含 ``not (ip.src in {...})``
    括号形态；取反集合里的 IP 是被放行的，加进去等于加白）。
    任一不满足拒绝写入并报错，绝不报假成功；同名纯形态规则由
    平台接管同步，原有 IP 集合读入保留。没有完全同名规则时新建一条同名
    block 规则置顶，后续封堵继续往这条加。平台维护的规则表达式
    恒为 ``(ip.src in {ip1 ip2 ...})``、action=block，封/解 = 读
    现有 IP 集合 → 增删 → 重写；单条 IP 数设上限分片多条（同名），
    避免表达式过长；新建规则排在最前防被 skip/allow 绕过。
    存量旧名平台规则（LEGACY_RULE_DESC）在下次同步时改名为当前
    规则名，不另建新规则，避免同一 Zone 两条封堵规则并存。
    """

    name = "cloudflare"
    API = "https://api.cloudflare.com/client/v4"
    RULE_DESC = "deny"
    LEGACY_RULE_DESC = "security-dashboard 自动封堵"
    IPS_PER_RULE = 100

    def __init__(self, db: Session, client: Optional[httpx.Client] = None):
        self.db = db
        self.token = _cfg(db, "cf_api_token")
        # 封堵规则名：完全同名匹配，空=默认 deny
        self.rule_name = _cfg(db, "cf_rule_name") or self.RULE_DESC
        # 域名→Zone 映射；封堵按攻击域名只下发匹配到的单个 Zone
        self.zones = cf_zones(db)
        self.zone_id = self.zones[0]["zone_id"] if self.zones else ""
        self._client = client or httpx.Client(timeout=_HTTP_TIMEOUT, trust_env=False)
        self._zone_cache = {}

    @staticmethod
    def _label(zone) -> str:
        return zone.get("name") or zone.get("zone_id") or "?"

    def _require_config(self):
        missing = [n for n, v in (("API Token", self.token),) if not v]
        if missing:
            raise BlockError(f"Cloudflare 未配置：缺 {'、'.join(missing)}（系统设置 → 安全设置）")

    def _request(self, method, path, **kwargs):
        self._require_config()
        # 429/503 退避重试（晚评审 P1-12）：此前 429 直接失败、
        # 批量逐 IP 继续撞限流整批 failed。429/503 表示请求被
        # 拒绝未执行，重试写操作安全；其余错误不重试。
        for attempt in range(_RATE_LIMIT_MAX_RETRIES + 1):
            _CF_RATE_LIMITER.acquire()
            try:
                resp = self._client.request(
                    method, f"{self.API}{path}",
                    headers={"Authorization": f"Bearer {self.token}",
                             "Content-Type": "application/json"},
                    **kwargs,
                )
            except httpx.HTTPError as exc:
                raise BlockError(
                    f"Cloudflare API 请求失败：{exc.__class__.__name__}",
                    write_attempted=method.upper() != "GET")
            if resp.status_code in (429, 503) and \
                    attempt < _RATE_LIMIT_MAX_RETRIES:
                time.sleep(_retry_after_seconds(resp, attempt))
                continue
            break
        try:
            body = resp.json()
        except ValueError:
            raise BlockError(
                f"Cloudflare API 返回非 JSON（HTTP {resp.status_code}）",
                status_code=resp.status_code,
                write_attempted=method.upper() != "GET"
                and resp.status_code >= 500)
        if resp.status_code >= 400 or not body.get("success", False):
            errors = body.get("errors") or []
            detail = "; ".join(
                str(e.get("message") or e.get("code") or e) for e in errors[:3]
            ) or f"HTTP {resp.status_code}"
            raise BlockError(
                f"Cloudflare API 错误（HTTP {resp.status_code}）：{detail}",
                status_code=resp.status_code,
                write_attempted=method.upper() != "GET"
                and resp.status_code >= 500)
        return body.get("result")

    def _resolve_zone(self, domain):
        """映射优先（可选覆盖）；未配时按攻击域名逐级剥子域查主域名 Zone。"""
        zone = match_cf_zone(self.zones, domain)
        if zone is not None:
            return zone
        host = normalize_domain(domain)
        if not host:
            raise BlockError(cf_route_error(self.zones, domain))
        if host in self._zone_cache:
            return self._zone_cache[host]
        parts = host.split(".")
        tried = []
        for i in range(len(parts) - 1):
            candidate = ".".join(parts[i:])
            tried.append(candidate)
            try:
                result = self._request("GET", "/zones",
                                       params={"name": candidate}) or []
            except BlockError as exc:
                raise BlockError(
                    f"按主域名 {candidate} 查找 Zone 失败：{exc}。"
                    "请确认 Token 有 Zone Read + WAF 编辑权限") from exc
            for item in result:
                if normalize_domain(item.get("name")) == candidate and item.get("id"):
                    zone = {"name": candidate, "zone_id": item["id"]}
                    self._zone_cache[host] = zone
                    return zone
        raise BlockError(
            f"攻击域名 {host} 未找到对应 Zone（已试主域名："
            f"{'、'.join(tried)}），Cloudflare 未封堵。{self._zone_diagnostics(tried)}")

    def _zone_diagnostics(self, tried) -> str:
        """Zone 查不到时列 Token 可见 Zone，区分范围/权限/账号问题。"""
        try:
            result = self._request("GET", "/zones",
                                   params={"per_page": 50}) or []
        except BlockError as exc:
            if "403" in str(exc):
                return ("列 Token 可见 Zone 被拒（HTTP 403）：Token 缺 "
                        "Zone Read 权限，请在 CF 后台给 Token 加 "
                        "Zone Read + Zone WAF Edit，并确认 Zone Resources "
                        "包含要封的域名（或选 All zones）")
            return f"列 Token 可见 Zone 失败：{exc}"
        names = [normalize_domain(z.get("name")) for z in result
                 if normalize_domain(z.get("name"))]
        if not names:
            return ("Token 当前可见 Zone 为空：多半是 Token 的 Zone "
                    "Resources 没选任何 Zone 或缺 Zone Read 权限，请在 "
                    "CF 后台改 Token，Zone Resources 选 All zones 或"
                    "包含要封的域名，并给 Zone Read + Zone WAF Edit 权限")
        shown = "、".join(names[:20])
        suffix = "…" if len(names) > 20 else ""
        return (f"Token 当前可见 Zone：{shown}{suffix}（共 {len(names)} 个），"
                f"其中没有 {'/'.join(tried)}：请在 CF 后台改 Token 的 "
                "Zone Resources，包含该域名或选 All zones，并确认 "
                "Zone Read + Zone WAF Edit 权限；若域名在另一个 CF "
                "账号下，需换该账号的 Token，或在系统设置手动添加"
                "域名→Zone 映射")

    def _all_rules(self, zone_id):
        cache = _cf_cache()
        key = (zone_id, self.rule_name)
        if cache is not None and key in cache:
            ruleset_id, rules = cache[key]
            return ruleset_id, copy.deepcopy(rules)
        try:
            ruleset = self._request(
                "GET",
                f"/zones/{zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint",
            ) or {}
        except BlockError as exc:
            if exc.status_code == 404 or "404" in str(exc):
                if cache is not None:
                    cache[key] = (None, [])
                return None, []
            raise
        rules = list(ruleset.get("rules") or [])
        if cache is not None:
            cache[key] = (ruleset.get("id"), copy.deepcopy(rules))
        return ruleset.get("id"), rules

    def _cache_store_rules(self, zone_id, ruleset_id, rules):
        cache = _cf_cache()
        if cache is not None:
            cache[(zone_id, self.rule_name)] = (
                ruleset_id, copy.deepcopy(rules))

    def _cache_invalidate(self, zone_id):
        cache = _cf_cache()
        if cache is not None:
            cache.pop((zone_id, self.rule_name), None)

    _DENY_SET_RE = re.compile(r"(ip\.src\s+in\s*\{)([^}]*)(\})")
    # 纯 IP 集合形态：整个表达式只能是 (ip.src in {...}) 或
    # ip.src in {...}，不带 host 等复合条件、不带 not 取反。
    _PURE_IP_SET_RE = re.compile(
        r"^(?:\(\s*ip\.src\s+in\s*\{([^}]*)\}\s*\)"
        r"|ip\.src\s+in\s*\{([^}]*)\})$")

    def _exact_name(self, rule) -> bool:
        """description 与配置规则名完全同名（trim 后大小写不敏感全等）。
        deny_gaf、deny-xxx 等近似名不算——那类规则可能是加白规则，
        把攻击 IP 写进去等于给攻击者加白。"""
        return (rule.get("description") or "").strip().lower() == \
            self.rule_name.strip().lower()

    @classmethod
    def _has_negated_ip_set(cls, expression: str) -> bool:
        """表达式里有取反的 ip.src 集合。

        含 ``not ip.src in {...}``、``not (ip.src in {...})``（括号
        形态）与 ``ip.src not in {...}``：集合里的 IP 是被放行/
        加白的，往里加攻击 IP 等于给攻击者加白，绝不能直接加。
        纯形态校验本身也会拒绝这些形态，这里负责把报错说准。
        """
        expr = (expression or "").lower()
        return bool(
            re.search(r"\bnot\s*\(?\s*\(?\s*ip\.src\s+in\s*\{", expr)
            or re.search(r"\bip\.src\s+not\s+in\s*\{", expr))

    @classmethod
    def _semantic_error(cls, rule) -> Optional[str]:
        """同名封堵规则语义校验：None=可安全写入，否则返回原因。

        action 必须 block（allow/skip/log/challenge 都不封堵）、
        规则必须启用、表达式必须是纯 IP 集合且集合里只能是 IP
        （复合条件可能只对其他 host 生效，CIDR 等非 IP 条目在
        平台同步重写时会被丢弃）。任一不满足都不能写入——写了
        也没封，台账却报成功，就是假成功。
        """
        action = rule.get("action")
        if action != "block":
            return (f"action={action or '空'}（应为 block，"
                    f"{action or '空'} 不会封堵 IP）")
        if rule.get("enabled", True) is False:
            return "规则已停用（enabled=false），写入也不会生效"
        expr = (rule.get("expression") or "").strip()
        if cls._has_negated_ip_set(expr):
            return ("表达式是 not ip.src in {...} 取反形态，集合里的 "
                    "IP 是被放行/加白的")
        m = cls._PURE_IP_SET_RE.match(expr)
        if not m:
            if not cls._DENY_SET_RE.search(expr):
                return "表达式里没有 ip.src in {...} 集合"
            return ("表达式不是纯 IP 集合形态（含 host 等复合条件，"
                    "可能只对其他域名生效或被其他条件短路）")
        tokens = (m.group(1) if m.group(1) is not None
                  else m.group(2) or "").split()
        bad = [t for t in tokens if _host_ip(t) is None]
        if bad:
            shown = "、".join(bad[:3]) + ("…" if len(bad) > 3 else "")
            return (f"IP 集合里含非 IP 条目（{shown}，如 CIDR 网段），"
                    "平台同步重写会丢弃这些条目")
        return None

    @classmethod
    def _skip_bypasses_custom(cls, rule) -> bool:
        """skip 规则是否可能跳过本 Zone 的自定义规则（封堵规则）。

        action_parameters 明确只跳其他 phase/product 时不短路；
        空参数/含 http_request_firewall_custom/形态不明一律按
        可能短路处理——宁可报错让人工核对，不报假成功。"""
        if rule.get("action") != "skip":
            return rule.get("action") == "allow"
        params = rule.get("action_parameters") or {}
        if not isinstance(params, dict) or not params:
            return True
        phases = params.get("phases")
        if isinstance(phases, list) and phases:
            return "http_request_firewall_custom" in phases
        if params.get("products") and not params.get("rulesets") \
                and not params.get("ruleset"):
            return False  # 只跳产品（如 zoneLockdown），自定义规则照常评估
        return True

    @classmethod
    def _expression_may_match_ip(cls, expression, ip) -> bool:
        """表达式是否可能命中该 IP（短路检测用，保守口径）。

        只有能证明不命中才返回 False：纯正向 IP 集合不含该 IP、
        无 or 的合取里正向集合不含/取反集合含该 IP、ip.src eq
        其他 IP。host/路径/国家等条件、取反集合不含该 IP、
        列表引用等一律按可能命中——这类 skip/allow 排在封堵
        规则前时，攻击请求可能先被放行，封堵等于没封。"""
        expr = (expression or "").strip().lower()
        target = _normalized_ip_text(ip)
        if not expr:
            return True
        m = cls._PURE_IP_SET_RE.match(expr)
        if m:
            tokens = {_normalized_ip_text(t) for t in
                      (m.group(1) if m.group(1) is not None
                       else m.group(2) or "").split()}
            return target in tokens
        if re.search(r"\bor\b", expr):
            return True
        for m in re.finditer(r"(not\s*\(?\s*\(?\s*)?ip\.src\s+in\s*\{([^}]*)\}",
                             expr):
            tokens = {_normalized_ip_text(t) for t in m.group(2).split()}
            if m.group(1):  # 取反集合含该 IP → 合取恒假
                if target in tokens:
                    return False
            elif target not in tokens:  # 正向集合不含 → 合取恒假
                return False
        m = re.search(r"ip\.src\s+not\s+in\s*\{([^}]*)\}", expr)
        if m and target in {_normalized_ip_text(t)
                            for t in m.group(1).split()}:
            return False
        m = re.search(r"ip\.src\s+eq\s+([0-9a-f.:]+)", expr)
        if m and _normalized_ip_text(m.group(1)) != target:
            return False
        m = re.search(r"ip\.src\s+ne\s+([0-9a-f.:]+)", expr)
        if m and _normalized_ip_text(m.group(1)) == target:
            return False
        return True

    def _short_circuit_before(self, rules, ip, landing_ids):
        """landing 规则之前是否有启用的 allow/skip 可能先放行该 IP。

        返回短路规则或 None。规则顺序即评估顺序：allow/skip 在
        封堵规则之前命中，封堵规则根本不会被评估。"""
        landing = {str(i) for i in landing_ids or [] if i}
        for rule in rules or []:
            if str(rule.get("id") or "") in landing:
                return None
            if rule.get("enabled", True) is False:
                continue
            if rule.get("action") not in ("allow", "skip"):
                continue
            if not self._skip_bypasses_custom(rule):
                continue
            if self._expression_may_match_ip(rule.get("expression"), ip):
                return rule
        return None

    def _is_platform_rule(self, rule) -> bool:
        """平台维护的封堵规则：旧名存量规则，或与配置规则名完全
        同名的规则，且语义校验全过（block/启用/纯 IP 集合）。
        配置了自定义名时，手工 ``deny`` 规则绝不接管/改名/删除
        ——它可能是运维自建规则，平台只动自己配置名下的规则；
        存量台账记录的旧 deny rule_id 在解封时按 id 精确摘 IP
        （见 _unblock_locked），不靠名称认领。用户自建规则若
        恰好与配置名同名同形态会被当作平台规则接管同步，其
        原有 IP 集合会被读入保留，不丢 IP。语义不过的同名/
        旧名规则不算平台规则，_deny_rule 会显式报错拒绝写入，
        而不是绕开它另建同名规则假装封上。"""
        desc = (rule.get("description") or "").strip()
        named = desc.startswith(self.LEGACY_RULE_DESC) or \
            self._exact_name(rule)
        return named and self._semantic_error(rule) is None

    def _deny_rule(self, zone_id, prefetched=None):
        """校验 Zone 里完全同名/平台旧名规则的语义，返回
        (ruleset_id, None) 走平台同步路径。

        近似名（deny_gaf 等）绝不匹配。同名或旧名规则只要有一条
        语义不过（action 非 block、停用、复合/取反表达式、集合
        含非 IP 条目），抛错拒绝写入、也不新建同名规则，请用户
        把该规则改成 block+启用+纯 (ip.src in {...})，或在系统
        设置改封堵规则名。没有同名规则时同样返回 None，由平台
        新建同名规则。"""
        ruleset_id, rules = prefetched or self._all_rules(zone_id)
        for rule in rules:
            desc = (rule.get("description") or "").strip()
            if not (self._exact_name(rule)
                    or desc.startswith(self.LEGACY_RULE_DESC)):
                continue
            err = self._semantic_error(rule)
            if err:
                raise BlockError(
                    f"Cloudflare Zone 里同名规则「{desc or self.rule_name}」"
                    f"语义校验不过：{err}，拒绝写入以防假成功/加白，"
                    "Cloudflare 未封堵。请把该规则改成 action=block、"
                    "启用、表达式为纯 (ip.src in {...}) 形态，或在"
                    "系统设置把封堵规则名改成其他名称",
                    ownership_conflict=True)
        return ruleset_id, None

    def _patch_deny_ips(self, zone_id, ruleset_id, rule, ips):
        # 只增删 IP 条目：集合里原有的非 IP 条目（CIDR 网段等，
        # 存量复合规则解封摘 IP 时）原样保留，不静默丢弃。
        def _rewrite(m):
            kept = [t for t in m.group(2).split() if _host_ip(t) is None]
            return m.group(1) + " ".join(sorted(ips) + kept) + m.group(3)
        expr = self._DENY_SET_RE.sub(
            _rewrite, rule.get("expression") or "", count=1)
        # CF 更新规则要求 body 必带 action（只带 expression 报
        # "'' is not a valid value for action"）；带回原规则
        # action/description/enabled，只改 expression。
        body = {"action": rule.get("action") or "block",
                "description": rule.get("description") or self.rule_name,
                "enabled": rule.get("enabled", True),
                "expression": expr}
        try:
            self._request(
                "PATCH",
                f"/zones/{zone_id}/rulesets/{ruleset_id}/rules/{rule['id']}",
                json=body)
        except BlockError:
            self._cache_invalidate(zone_id)
            raise
        cache = _cf_cache()
        if cache is not None:
            key = (zone_id, self.rule_name)
            if key in cache:
                cached_id, cached_rules = cache[key]
                for cached in cached_rules:
                    if cached.get("id") == rule.get("id"):
                        cached.update(body)
                cache[key] = (cached_id, cached_rules)

    def _remove_ip_from_recorded(self, zone_id, recorded_ids, ip):
        """按台账记录的 rule_id 精确摘 IP，不按名称重找、不做语义
        校验：存量误加进近似名/取反/复合规则的 IP 也能靠解封摘
        掉。移除是安全方向（只会减少集合成员），其余条目与规则
        action/enabled/复合条件原样保留。"""
        ruleset_id, rules = self._all_rules(zone_id)
        for rule in rules:
            if rule.get("id") not in recorded_ids:
                continue
            ips = {_normalized_ip_text(t) for t in
                   self._parse_ips(rule.get("expression") or "")}
            if _normalized_ip_text(ip) in ips:
                ips.discard(_normalized_ip_text(ip))
                self._patch_deny_ips(zone_id, ruleset_id, rule, ips)

    def _entrypoint(self, zone_id):
        """(ruleset_id, 平台规则列表)；入口不存在返回 (None, [])。"""
        ruleset_id, rules = self._all_rules(zone_id)
        ours = [r for r in rules if self._is_platform_rule(r)]
        return ruleset_id, ours

    def _platform_ips(self, rules) -> set:
        ips = set()
        for rule in rules or []:
            if self._is_platform_rule(rule):
                ips.update(_normalized_ip_text(t) for t in
                           self._parse_ips(rule.get("expression") or ""))
        return ips

    @staticmethod
    def _parse_ips(expression: str) -> list:
        m = re.search(r"\{([^}]*)\}", expression or "")
        if not m:
            return []
        return [_normalized_ip_text(t) for t in m.group(1).split()
                if _host_ip(t) is not None]

    @classmethod
    def _expression(cls, ips) -> str:
        return "(ip.src in {" + " ".join(ips) + "})"

    def _sync(self, zone_id, ips, guard_ip=None, prefetched=None) -> str:
        """把平台 deny 规则同步为给定 IP 集合（分片，增量 PATCH）。

        保留存量分片内容与顺序：只摘已失效 IP、把新增 IP 填进
        有空位的分片（或新建分片），未变分片不 PATCH。prefetched
        为调用方已读的 (ruleset_id, all_rules)，与 _deny_rule/
        当前 IP 集合共用一次 GET（P1-12 合并读）。
        分片顺序写中途失败（P1-10）：抛错带 partial_rule_ids
        （已知平台规则 id）+ write_attempted，调用方拼
        partial_ref 落台账，failed 行可据此解封/重试，不出现
        外部已封、台账 ref 空、解封判未生效转 removed 的孤儿。
        guard_ip 给定时先查 allow/skip 短路，拒绝假成功。
        """
        desired = []
        for ip in ips or []:
            text_ip = _normalized_ip_text(ip)
            if text_ip and text_ip not in desired:
                desired.append(text_ip)
        desired_set = set(desired)
        ruleset_id, all_rules = prefetched or self._all_rules(zone_id)
        ours = [r for r in all_rules if self._is_platform_rule(r)]
        known_rule_ids = [str(r.get("id")) for r in ours if r.get("id")]
        shards, kept = [], set()
        for rule in ours:
            current = [_normalized_ip_text(t) for t in
                       self._parse_ips(rule.get("expression") or "")]
            final = [t for t in current
                     if t in desired_set and t not in kept]
            kept.update(final)
            shards.append([rule, current, final])
        missing = [t for t in desired if t not in kept]
        for shard in shards:
            while missing and len(shard[2]) < self.IPS_PER_RULE:
                shard[2].append(missing.pop(0))
        new_chunks = [missing[i:i + self.IPS_PER_RULE]
                      for i in range(0, len(missing), self.IPS_PER_RULE)]
        if guard_ip and ruleset_id is not None:
            guard = _normalized_ip_text(guard_ip)
            host = next((sh[0] for sh in shards if guard in sh[2]), None)
            if host is not None:
                short = self._short_circuit_before(
                    all_rules, guard, [host.get("id")])
                if short is not None:
                    raise BlockError(
                        f"Cloudflare 封堵规则「{self.rule_name}」之前有"
                        f" {short.get('action')} 规则"
                        f"「{(short.get('description') or '').strip() or short.get('id')}」"
                        f"可能先放行 {guard}，封堵规则不会被评估，"
                        "Cloudflare 未封堵。请在 CF 后台把封堵规则移到"
                        "安全规则最前，或调整该 allow/skip 规则后重试",
                        ownership_conflict=True)
        rule_ids = []
        final_platform_rules = []
        write_attempted = False
        try:
            if ruleset_id is None:
                if not desired:
                    return ""
                chunks = [desired[i:i + self.IPS_PER_RULE]
                          for i in range(0, len(desired),
                                         self.IPS_PER_RULE)]
                write_attempted = True
                created = self._request(
                    "POST", f"/zones/{zone_id}/rulesets",
                    json={"name": "zone", "kind": "zone",
                          "phase": "http_request_firewall_custom",
                          "description": "Zone-level phase entry point",
                          "rules": [{"action": "block", "enabled": True,
                                     "description": self.rule_name,
                                     "expression":
                                         self._expression(chunks[0])}]},
                ) or {}
                ruleset_id = created.get("id")
                created_rules = [r for r in (created.get("rules") or [])
                                 if self._is_platform_rule(r)]
                if created_rules:
                    for r in created_rules:
                        rule_ids.append(str(r.get("id") or ""))
                        final_platform_rules.append({
                            "id": r.get("id", ""), "action": "block",
                            "enabled": True,
                            "description": self.rule_name,
                            "expression": r.get("expression")
                            or self._expression(chunks[0])})
                else:
                    rule_ids.append("")
                    final_platform_rules.append({
                        "id": "", "action": "block", "enabled": True,
                        "description": self.rule_name,
                        "expression": self._expression(chunks[0])})
                known_rule_ids.extend(r for r in rule_ids if r)
                new_chunks = chunks[1:]
                shards = []
            for rule, current, final in shards:
                if not final:
                    write_attempted = True
                    self._request(
                        "DELETE",
                        f"/zones/{zone_id}/rulesets/{ruleset_id}"
                        f"/rules/{rule['id']}")
                    continue
                unchanged = (
                    set(current) == set(final)
                    and (rule.get("description") or "") == self.rule_name
                    and rule.get("action") == "block"
                    and rule.get("enabled", True))
                if not unchanged:
                    write_attempted = True
                    self._request(
                        "PATCH",
                        f"/zones/{zone_id}/rulesets/{ruleset_id}"
                        f"/rules/{rule['id']}",
                        json={"action": "block", "enabled": True,
                              "description": self.rule_name,
                              "expression": self._expression(final)})
                rule_ids.append(str(rule.get("id") or ""))
                final_platform_rules.append({
                    "id": rule.get("id", ""), "action": "block",
                    "enabled": True, "description": self.rule_name,
                    "expression": self._expression(final)})
            for chunk in new_chunks:
                write_attempted = True
                created = self._request(
                    "POST",
                    f"/zones/{zone_id}/rulesets/{ruleset_id}/rules",
                    json={"action": "block", "enabled": True,
                          "description": self.rule_name,
                          "expression": self._expression(chunk),
                          "position": {"index": 1}}) or {}
                created_id = str(created.get("id") or "")
                rule_ids.append(created_id)
                if created_id:
                    known_rule_ids.append(created_id)
                final_platform_rules.append({
                    "id": created_id, "action": "block",
                    "enabled": True, "description": self.rule_name,
                    "expression": self._expression(chunk)})
        except BlockError as exc:
            # 写已发出但结果未知/部分分片已落：失效批量缓存，
            # 带已知 rule id 上抛，调用方落 partial_ref。
            self._cache_invalidate(zone_id)
            if write_attempted or exc.write_attempted:
                exc.write_attempted = True
                merged = list(dict.fromkeys(
                    known_rule_ids + [r for r in rule_ids if r]
                    + exc.partial_rule_ids))
                exc.partial_rule_ids = merged
            raise
        # write-through 批量缓存：非平台规则保序，平台规则以
        # 同步后形态替换（首个平台槽位放全部，其余槽位移除）。
        if _cf_cache() is not None:
            merged_rules, inserted = [], False
            for rule in all_rules:
                if self._is_platform_rule(rule):
                    if not inserted:
                        merged_rules.extend(
                            copy.deepcopy(final_platform_rules))
                        inserted = True
                    continue
                merged_rules.append(copy.deepcopy(rule))
            if not inserted:
                merged_rules = (copy.deepcopy(final_platform_rules)
                                + merged_rules)
            self._cache_store_rules(zone_id, ruleset_id, merged_rules)
        return ",".join(r for r in rule_ids if r)

    def _current_ips(self, zone_id):
        _rid, ours = self._entrypoint(zone_id)
        ips = []
        for rule in ours:
            ips.extend(_normalized_ip_text(t) for t in
                       self._parse_ips(rule.get("expression") or ""))
        return ips

    def _zone_rows(self, zone, ip=None):
        """台账里归属该 Zone 的 active 行（external_ref 记了该 Zone，
        或无 ref 时攻击域名匹配该 Zone）。返回 (ip, expires_at) 列表。"""
        q = (
            self.db.query(BlocklistEntry.id, BlocklistEntry.ip,
                          BlocklistEntry.domain,
                          BlocklistEntry.external_ref,
                          BlocklistEntry.expires_at)
            .filter(BlocklistEntry.channel == "cloudflare",
                    BlocklistEntry.status == "active")
        )
        if ip:
            # 按 IP 走索引过滤，不全表加载再 Python 比对（P1-18）
            q = q.filter(BlocklistEntry.ip.in_(_ip_text_variants(ip)))
        rows = []
        for entry_id, row_ip, domain, ref, expires_at in q.all():
            if not parse_ip(row_ip):
                continue
            row_ip = _normalized_ip_text(row_ip)
            if ip and row_ip != _normalized_ip_text(ip):
                continue
            ref_zones = self._parse_ref(ref or "")
            if any(z["zone_id"] == zone["zone_id"] for z in ref_zones):
                rows.append((entry_id, row_ip, expires_at))
            elif not ref_zones:
                matched = match_cf_zone(self.zones, domain)
                if matched and matched["zone_id"] == zone["zone_id"]:
                    rows.append((entry_id, row_ip, expires_at))
        return rows

    def _zone_ledger_state(self, zone):
        """一次台账扫同时得 (live, expired) IP 集合（P1-12：
        此前 _ledger_ips+_expired_ledger_ips 各全表扫一次）。"""
        now = local_now()
        rows = self._zone_rows(zone)
        live = {ip for _id, ip, exp in rows
                if exp is None or exp > now}
        expired = {ip for _id, ip, exp in rows
                   if exp is not None and exp <= now} - live
        return live, expired

    def _ledger_ips(self, zone) -> set:
        """台账里在该 Zone 生效中的 IP：规则被人工改动后自愈补回。

        只认 external_ref 记录了该 Zone、或攻击域名匹配该 Zone 的行，
        其他域名的 IP 不串进这个 Zone 的规则。已到期但还没被调度器
        清扫的行不算生效——自愈不能把到期 IP 又加回规则。
        """
        now = local_now()
        return {ip for _id, ip, expires_at in self._zone_rows(zone)
                if expires_at is None or expires_at > now}

    def _expired_ledger_ips(self, zone) -> set:
        """该 Zone 已到期未清扫的 IP（且无其他未到期行引用同一 IP）：
        同步重写规则时顺带摘掉，不等清扫轮次。"""
        now = local_now()
        rows = self._zone_rows(zone)
        live = {ip for _id, ip, exp in rows if exp is None or exp > now}
        return {ip for _id, ip, exp in rows
                if exp is not None and exp <= now} - live

    def _zone_refcount(self, ip, zone, exclude_entry_id=None) -> int:
        """同 IP 在该 Zone 还有几条未到期 active 台账引用（不含
        exclude_entry_id 本条）。同 Zone 多域名共用规则里同一个 IP
        条目：解其中一条时引用计数 >0 就不能摘 IP，否则另一域名
        的封堵被连带解掉而台账仍 active（假封堵）。"""
        now = local_now()
        return sum(
            1 for entry_id, _ip, expires_at
            in self._zone_rows(zone, ip=ip)
            if entry_id != exclude_entry_id
            and (expires_at is None or expires_at > now))

    @staticmethod
    def _ref(zones) -> str:
        return json.dumps({"zones": zones}, ensure_ascii=False)

    @staticmethod
    def _parse_ref(external_ref: str) -> list:
        try:
            data = json.loads(external_ref or "")
        except ValueError:
            return []
        zones = data.get("zones") if isinstance(data, dict) else None
        return [z for z in zones if isinstance(z, dict) and z.get("zone_id")] \
            if isinstance(zones, list) else []

    @classmethod
    def landing_text(cls, external_ref: str) -> str:
        """封堵落点文案：Zone 域名 + 规则名 + 规则 ID，供成功提示与
        台账详情展示，用户可照着去 CF 后台核对。旧记录无 rule_name
        时按 source 推断（platform 旧名为平台专属规则名）。"""
        parts = []
        for zone in cls._parse_ref(external_ref):
            name = zone.get("name") or zone.get("zone_id") or "?"
            rule_name = zone.get("rule_name") or (
                cls.LEGACY_RULE_DESC if zone.get("source") == "platform"
                else "deny")
            text = f"{name} Zone「{rule_name}」规则"
            if zone.get("rule_ids"):
                text += f"（ID {zone['rule_ids']}）"
            parts.append(text)
        return "、".join(parts)

    def _zone_locks(self, zones):
        """按 Zone ID 排序依次拿资源锁（多 Zone 统一顺序防死锁）。"""
        from contextlib import ExitStack
        stack = ExitStack()
        for zone_id in sorted({z["zone_id"] for z in zones}):
            stack.enter_context(
                _resource_lock(self.db, f"cloudflare-zone:{zone_id}"))
        return stack

    def check(self, ip: str, external_ref: str = "",
              domain: str = ""):
        """回查：台账 Zone 规则是否仍真正封堵该 IP（只读不改）。

        IP 还在集合里不够：规则被改成 allow/skip、停用、复合或
        取反形态时实际已不封堵，回查必须报异常，不能假阳性。
        与封/解同一把 Zone 资源锁：不读同步重写到一半的规则。
        """
        self._require_config()
        ip = _normalized_ip_text(ip)
        targets = self._parse_ref(external_ref)
        if not targets:
            targets = [self._resolve_zone(domain)]
        with _external_operation_slot(self.db), \
                self._zone_locks(targets):
            return self._check_locked(ip, targets)

    def _check_locked(self, ip, targets):
        missing = []
        for zone in targets:
            _ruleset_id, rules = self._all_rules(zone["zone_id"])
            recorded = {r.strip() for r in
                        str(zone.get("rule_ids") or "").split(",")
                        if r.strip()}
            present = False
            reason = "规则中已无该 IP，可能被人工移除"
            for rule in rules:
                # 台账记录的 rule_id 与当前平台规则都算落点（改过
                # 自定义名后旧 deny 记录与新规则并存，任一真正
                # 封住即可）；手工 deny 不在平台规则之列。
                if rule.get("id") not in recorded and not (
                        self._is_platform_rule(rule)
                        or self._exact_name(rule)):
                    continue
                if _normalized_ip_text(ip) not in {
                        _normalized_ip_text(t) for t in
                        self._parse_ips(rule.get("expression") or "")}:
                    continue
                err = self._semantic_error(rule)
                if err is not None:
                    reason = (f"IP 还在集合里但规则语义已变（{err}），"
                              "实际未封堵")
                    continue
                short = self._short_circuit_before(
                    rules, ip, [rule.get("id")])
                if short is not None:
                    reason = (
                        f"封堵规则之前有 {short.get('action')} 规则"
                        f"「{(short.get('description') or '').strip() or short.get('id')}」"
                        "可能先放行该 IP，封堵规则不会被评估，"
                        "实际未封堵，请把封堵规则移到最前")
                    continue
                present = True
                break
            if not present:
                missing.append(f"{self._label(zone)}：{reason}")
        if missing:
            return False, ("Cloudflare 回查异常（" + "；".join(missing)
                           + "），未自动重封")
        return True, "Cloudflare 规则仍含该 IP 且语义正常（block/启用/纯 IP 集合）"

    def test_connection(self) -> str:
        self._require_config()
        if not self.zones:
            result = self._request("GET", "/zones",
                                   params={"per_page": 50}) or []
            names = [z.get("name") for z in result if z.get("name")]
            return ("Cloudflare Token 正常（未配映射，封堵时按攻击域名"
                    f"自动查找主域名 Zone）；Token 可见 {len(names)} 个 Zone"
                    + (f"：{'、'.join(names[:10])}" if names else
                       "，请确认 Token 有 Zone Read 权限"))
        lines, failures = [], 0
        for zone in self.zones:
            label = self._label(zone)
            try:
                info = self._request("GET", f"/zones/{zone['zone_id']}") or {}
                # 同名规则语义不过（allow/停用/复合/取反）时测试
                # 连接就报错，不等封堵时才发现假成功。
                prefetched = self._all_rules(zone["zone_id"])
                self._deny_rule(zone["zone_id"], prefetched=prefetched)
                _rid, all_rules = prefetched
                ours = [r for r in all_rules if self._is_platform_rule(r)]
                # 封堵规则排在 allow/skip 之后时连接测试就报错，
                # 不等封堵报成功才发现实际放行。
                for rule in ours:
                    for blocked_ip in self._parse_ips(
                            rule.get("expression") or ""):
                        short = self._short_circuit_before(
                            all_rules, blocked_ip, [rule.get("id")])
                        if short is not None:
                            raise BlockError(
                                f"封堵规则「{self.rule_name}」之前有"
                                f" {short.get('action')} 规则可能先放行"
                                f"已封 IP {blocked_ip}，请把封堵规则"
                                "移到安全规则最前")
                count = sum(len(self._parse_ips(r.get("expression") or ""))
                            for r in ours)
                lines.append(
                    f"{label}（{info.get('name') or zone['zone_id']}）正常"
                    f"（「{self.rule_name}」规则 {len(ours)} 条、"
                    f"已封 {count} 个 IP）")
            except BlockError as exc:
                failures += 1
                lines.append(f"{label} 失败：{exc}")
        message = "Cloudflare 逐域名测试：" + "；".join(lines)
        if failures:
            raise BlockError(message)
        return message

    def block(self, ip: str, domain: str = "") -> str:
        """只在攻击域名对应 Zone 的安全规则里封 IP。

        域名为空/未配置对应域名时抛 BlockError 且不调用任何 Zone，
        绝不误封其他域名。返回 external_ref（实际封堵 Zone）。
        """
        self._require_config()
        ip = _normalized_ip_text(ip)
        zone = self._resolve_zone(domain)
        # 全局槽位 + Zone 资源锁内做读-改-写：并发封不同 IP
        # 不互相覆盖，全局并发有上限不耗尽连接池（P1-12）。
        with _external_operation_slot(self.db), _resource_lock(
                self.db, f"cloudflare-zone:{zone['zone_id']}"):
            return self._block_in_zone(ip, zone)

    def _zone_ref(self, zone, rule_ids, source="platform"):
        return self._ref([{
            "name": normalize_domain(zone.get("name")),
            "zone_id": zone["zone_id"], "rule_ids": rule_ids,
            "rule_name": self.rule_name, "source": source}])

    def _block_in_zone(self, ip, zone) -> str:
        # 一次 GET 共用：语义校验 + 当前 IP 集合 + _sync（P1-12，
        # 此前同一 Zone 连读 3 次全量 ruleset）；台账 live/expired
        # 一次扫（此前 2 次）。
        prefetched = self._all_rules(zone["zone_id"])
        ruleset_id, deny = self._deny_rule(
            zone["zone_id"], prefetched=prefetched)
        if deny is not None:
            ips = set(self._parse_ips(deny.get("expression") or ""))
            if ip not in ips:
                ips.add(ip)
                try:
                    self._patch_deny_ips(
                        zone["zone_id"], ruleset_id, deny, ips)
                except BlockError as exc:
                    if exc.write_attempted and not exc.partial_ref:
                        exc.partial_ref = self._zone_ref(
                            zone, deny.get("id", ""), source="deny")
                    raise
            return self._ref([{"name": normalize_domain(zone.get("name")),
                               "zone_id": zone["zone_id"],
                               "rule_ids": deny.get("id", ""),
                               "rule_name": deny.get("description")
                               or self.rule_name,
                               "source": "deny"}])
        ips = self._platform_ips(prefetched[1])
        live, expired = self._zone_ledger_state(zone)
        ips |= live
        ips -= expired
        ips.add(ip)
        try:
            rule_ids = self._sync(
                zone["zone_id"], sorted(ips), guard_ip=ip,
                prefetched=prefetched)
        except BlockError as exc:
            # 分片部分落/写结果未知：partial_ref 记 Zone+已知
            # rule id，failed 台账可据此解封/重试（P1-10）。
            if exc.write_attempted and not exc.partial_ref:
                exc.partial_ref = self._zone_ref(
                    zone, ",".join(exc.partial_rule_ids))
            raise
        # source=platform 表示平台维护的同名规则（解封走同步重写）；
        # rule_name 为实际规则名，用户在 CF 后台按此名找规则核对。
        return self._ref([{"name": normalize_domain(zone.get("name")),
                           "zone_id": zone["zone_id"],
                           "rule_ids": rule_ids, "rule_name": self.rule_name,
                           "source": "platform"}])

    def unblock(self, ip: str, external_ref: str = "",
                domain: str = "", entry_id=None) -> None:
        """只解台账记录的 Zone；旧多 Zone 记录覆盖其记录的全部 Zone。

        external_ref 空时拒绝解封（评审 P1-14）：按域名猜 Zone
        摘 IP 可能摘掉另一条 active 台账共用的封堵，不扫描、
        不猜落点。同 Zone 多域名共用同一 IP 条目：本条之外还有
        未到期 active 台账引用该 Zone 时只结本条台账、不摘 IP
        （引用计数），最后一条解封才真正摘除。
        """
        self._require_config()
        ip = _normalized_ip_text(ip)
        targets = self._parse_ref(external_ref)
        if not targets:
            raise BlockError(
                "Cloudflare 台账 external_ref 为空，无法确认封堵"
                "落点 Zone，未扫描删除任何规则（防误删其他台账"
                "的封堵）；请人工核对后处理该台账",
                ownership_conflict=True)
        with _external_operation_slot(self.db), \
                self._zone_locks(targets):
            self._unblock_locked(ip, targets, entry_id)

    def _unblock_locked(self, ip, targets, entry_id) -> None:
        remaining, errors = [], []
        for zone in targets:
            if self._zone_refcount(ip, zone, entry_id) > 0:
                logger.info(
                    "cf unblock %s: zone %s still referenced by other "
                    "active entries, keep IP in rule", ip, zone["zone_id"])
                continue
            try:
                if zone.get("source") == "deny" and zone.get("rule_ids"):
                    recorded = {r.strip() for r in
                                str(zone["rule_ids"]).split(",") if r.strip()}
                    self._remove_ip_from_recorded(zone["zone_id"], recorded, ip)
                    continue
                prefetched = self._all_rules(zone["zone_id"])
                ruleset_id, deny = self._deny_rule(
                    zone["zone_id"], prefetched=prefetched)
                deny_ips = set(self._parse_ips(
                    (deny or {}).get("expression") or ""))
                if zone.get("source") == "deny" or (
                        not zone.get("source") and ip in deny_ips):
                    if deny is not None and ip in deny_ips:
                        deny_ips.discard(ip)
                        self._patch_deny_ips(
                            zone["zone_id"], ruleset_id, deny, deny_ips)
                    continue
                ips = self._platform_ips(prefetched[1])
                live, expired = self._zone_ledger_state(zone)
                ips |= live
                ips -= expired
                ips.discard(_normalized_ip_text(ip))
                self._sync(zone["zone_id"], sorted(ips),
                           prefetched=prefetched)
                # 台账记录的旧 rule_id（如改自定义名前的 deny）
                # 里若还留着该 IP，一并按 id 精确摘掉，否则解封
                # 报成功但旧规则仍在封。手工 deny 未被台账记录
                # 的不在此列，平台不碰。
                recorded = {r.strip() for r in
                            str(zone.get("rule_ids") or "").split(",")
                            if r.strip()}
                if recorded:
                    self._remove_ip_from_recorded(
                        zone["zone_id"], recorded, ip)
            except BlockError as exc:
                # 同名规则语义已被人工改坏时，封堵拒绝写入是对的，
                # 但解封不该被卡住：按台账 rule_id 把 IP 摘掉即可
                # （移除只会减少集合成员，不会加白/误封）。
                recorded = {r.strip() for r in
                            str(zone.get("rule_ids") or "").split(",")
                            if r.strip()}
                if exc.ownership_conflict and recorded:
                    try:
                        self._remove_ip_from_recorded(
                            zone["zone_id"], recorded, ip)
                        continue
                    except BlockError:
                        pass
                # 同步中途失败已知的新 rule id 写回 remaining，
                # partial_ref 不指向已被删/改的分片（P1-10）。
                if exc.partial_rule_ids:
                    zone = {**zone, "rule_ids":
                            ",".join(exc.partial_rule_ids)}
                remaining.append(zone)
                errors.append(f"{self._label(zone)}：{exc}")
        if errors:
            raise BlockError(
                "Cloudflare 解封失败（" + "；".join(errors) + "）",
                partial_ref=self._ref(remaining))

    def remove_recorded_landing(self, ip, external_ref,
                                entry_id=None) -> None:
        """按台账记录的 Zone+rule_id 精确摘 IP（续期迁移旧落点用）。

        深夜评审 P1-21：改 Zone 映射/规则名后直接同步新落点并
        覆写 external_ref，旧规则里的 IP 成孤儿、解封假成功。
        迁移时先按记录精确摘旧落点再同步新落点。引用计数按
        rule_id 而非 Zone：同 Zone 其他域名台账若仍引用同一批
        旧 rule_id 才保留（它们续期/解封时再摘），只引用同
        Zone 新规则的台账不挡旧规则清理——否则多域名共用时
        旧规则永远摘不掉。无 rule_id 的存量 ref 退回整条
        unblock（Zone 引用计数口径）。
        """
        ip = _normalized_ip_text(ip)
        targets = self._parse_ref(external_ref)
        if not targets:
            return
        if any(not str(z.get("rule_ids") or "").strip()
               for z in targets):
            self.unblock(ip, external_ref, entry_id=entry_id)
            return
        # 其他未到期 active 台账引用的 (zone_id, rule_id) 集合
        now = local_now()
        rows = (
            self.db.query(BlocklistEntry.id,
                          BlocklistEntry.external_ref,
                          BlocklistEntry.expires_at)
            .filter(BlocklistEntry.channel == "cloudflare",
                    BlocklistEntry.status == "active",
                    BlocklistEntry.ip.in_(_ip_text_variants(ip)))
            .all()
        )
        referenced = set()
        for row_id, row_ref, expires_at in rows:
            if row_id == entry_id:
                continue
            if expires_at is not None and expires_at <= now:
                continue
            for zone in self._parse_ref(row_ref or ""):
                for rid in str(zone.get("rule_ids") or "").split(","):
                    if rid.strip():
                        referenced.add((zone["zone_id"], rid.strip()))
        with _external_operation_slot(self.db), \
                self._zone_locks(targets):
            for zone in targets:
                recorded = {r.strip() for r in
                            str(zone.get("rule_ids") or "").split(",")
                            if r.strip()}
                if any((zone["zone_id"], rid) in referenced
                       for rid in recorded):
                    logger.info(
                        "cf landing migration %s: zone %s old rules "
                        "still referenced by other active entries, "
                        "keep IP in old rule", ip, zone["zone_id"])
                    continue
                self._remove_ip_from_recorded(
                    zone["zone_id"], recorded, ip)

# ── GCP VPC 防火墙策略通道 ──────────────────────────────────────────────

class GcpFirewallChannel:
    """往 VPC 防火墙策略（Network Firewall Policy）加 deny ingress 规则。"""

    name = "gcp"
    COMPUTE = "https://compute.googleapis.com/compute/v1"
    SCOPE = "https://www.googleapis.com/auth/compute"
    # 自动封堵规则优先级区间：避开人工规则常用的低位段
    PRIORITY_MIN = 10000
    PRIORITY_MAX = 2000000000
    # 平台规则标记：description 恒为「security-dashboard 自动封堵 <IP>」，
    # 认领/删除前必须与目标 IP 精确对应，含糊的包含匹配不算所有权。
    MARKER_PREFIX = "security-dashboard 自动封堵 "
    # 外部已拦截的 external_ref 前缀：人工规则已封该 IP，平台未认领
    # 其 priority，解封时不删除人工规则。
    EXTERNAL_REF_PREFIX = "external:"
    # 经典规则 sourceRanges 空集占位：空列表在 GCP 的语义不确定
    # （可能被解释为默认 0.0.0.0/0 全网来源），解封摘掉最后一个
    # IP 时绝不 PATCH 空集，改写这个 TEST-NET-1 文档网段单 IP
    # （192.0.2.0/24 为 RFC 5737 文档保留段，公网不会有真实
    # 来源）占位；下次封堵时它作为唯一条目会被目标 IP 替换。
    EMPTY_PLACEHOLDER = "192.0.2.1/32"
    # Operation 轮询（评审 P1-13）：addRule/removeRule/PATCH 返回
    # 异步 Operation，此前丢弃返回值直接落 active/removed，
    # Operation 后续失败台账与外部不一致。轮询至 DONE，error
    # 或超时抛 BlockError，调用方落 failed/保持 active 不假成功。
    OPERATION_POLL_SECONDS = 2.0
    OPERATION_TIMEOUT_SECONDS = 180.0
    # access token 跨实例缓存（评审 P1-18）：批量逐 IP 新建
    # channel，此前逐 IP 重新换 token。按服务账号 JSON 哈希
    # 分键（不存明文键），提前 60s 过期刷新；401 时清缓存重试一次。
    _token_cache = {}
    _token_cache_lock = threading.Lock()

    def __init__(self, db: Session, client: Optional[httpx.Client] = None):
        self.db = db
        self.project_id = _cfg(db, "gcp_project_id").strip()
        self.firewall_type = _cfg(db, "gcp_firewall_type").strip() or "policy"
        self.policy_name = _cfg(db, "gcp_firewall_policy_name").strip()
        self.region = _cfg(db, "gcp_firewall_region").strip()
        self.target_tags = [t.strip() for t in _cfg(db, "gcp_target_tags").split(",") if t.strip()]
        self.target_sas = [t.strip() for t in _cfg(db, "gcp_target_service_accounts").split(",") if t.strip()]
        self.sa_json = _cfg(db, "gcp_service_account_json")
        self._client = client or httpx.Client(timeout=_HTTP_TIMEOUT, trust_env=False)
        self._access_token = None

    def _require_config(self):
        missing = [n for n, v in (("Project ID", self.project_id),
                                  ("防火墙策略名/经典规则名", self.policy_name),
                                  ("服务账号 JSON", self.sa_json)) if not v]
        if missing:
            raise BlockError(f"GCP 未配置：缺 {'、'.join(missing)}（系统设置 → 安全设置）")

    def _lock_key(self) -> str:
        """资源锁粒度：项目 + 防火墙类型/区域/规则（策略）名。
        经典模式读-改-写 sourceRanges 全集、策略模式挑 priority
        建规则，都必须与同规则的其他封/解/回查串行。"""
        return (f"gcp:{self.project_id}:{self.firewall_type}:"
                f"{self.region}:{self.policy_name}")

    def _token_cache_key(self) -> str:
        return hashlib.sha256(
            (self.sa_json or "").encode("utf-8")).hexdigest()

    def _token(self) -> str:
        if self._access_token:
            return self._access_token
        self._require_config()
        cache_key = self._token_cache_key()
        with self._token_cache_lock:
            cached = self._token_cache.get(cache_key)
            if cached and cached[1] > time.time() + 60:
                self._access_token = cached[0]
                return self._access_token
        try:
            sa = json.loads(self.sa_json)
        except ValueError:
            raise BlockError("GCP 服务账号 JSON 不是合法 JSON")
        # 服务账号 JWT（RS256）换 access token，用现有 cryptography 依赖手签，
        # 不引入 google-auth。
        import base64

        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding

        def b64url(data: bytes) -> str:
            return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

        now = int(time.time())
        header = {"alg": "RS256", "typ": "JWT"}
        if sa.get("private_key_id"):
            header["kid"] = sa["private_key_id"]
        claims = {
            "iss": sa["client_email"], "scope": self.SCOPE,
            "aud": "https://oauth2.googleapis.com/token",
            "iat": now, "exp": now + 3600,
        }
        signing_input = (
            f"{b64url(json.dumps(header).encode())}."
            f"{b64url(json.dumps(claims).encode())}"
        )
        try:
            key = serialization.load_pem_private_key(
                sa["private_key"].encode(), password=None)
            signature = key.sign(signing_input.encode(),
                                 padding.PKCS1v15(), hashes.SHA256())
        except Exception:
            raise BlockError("GCP 服务账号私钥无法解析，请检查 JSON 完整性")
        assertion = f"{signing_input}.{b64url(signature)}"
        resp = None
        for attempt in range(_RATE_LIMIT_MAX_RETRIES + 1):
            _GCP_RATE_LIMITER.acquire()
            try:
                resp = self._client.post(
                    sa.get("token_uri",
                           "https://oauth2.googleapis.com/token"),
                    data={"grant_type":
                          "urn:ietf:params:oauth:grant-type:jwt-bearer",
                          "assertion": assertion},
                )
            except httpx.HTTPError as exc:
                raise BlockError(
                    f"GCP 换取 access token 失败：{exc.__class__.__name__}")
            if resp.status_code in (429, 503) and \
                    attempt < _RATE_LIMIT_MAX_RETRIES:
                time.sleep(_retry_after_seconds(resp, attempt))
                continue
            break
        if resp.status_code >= 400:
            raise BlockError(f"GCP 换取 access token 失败（HTTP {resp.status_code}），"
                             "检查服务账号与系统时间")
        payload = resp.json()
        self._access_token = payload.get("access_token")
        if not self._access_token:
            raise BlockError("GCP 未返回 access token")
        try:
            expires_in = float(payload.get("expires_in") or 3600)
        except (TypeError, ValueError):
            expires_in = 3600
        with self._token_cache_lock:
            self._token_cache[cache_key] = (
                self._access_token, time.time() + expires_in)
        return self._access_token

    def _invalidate_token(self):
        self._access_token = None
        with self._token_cache_lock:
            self._token_cache.pop(self._token_cache_key(), None)

    @staticmethod
    def _permission_hint(detail: str) -> str:
        """403 时把 GCP 英文权限报错翻成可操作的处理提示。"""
        m = re.search(r"'(compute\.[\w.]+)'", detail or "")
        perm = m.group(1) if m else ""
        if perm.startswith("compute.firewalls."):
            return ("处理：给服务账号授予 Compute Security Admin"
                    "（roles/compute.securityAdmin），或含 "
                    "compute.firewalls.get/update 的自定义角色"
                    "（经典规则封堵需 get 读规则、update 改 sourceRanges）")
        if perm.startswith(("compute.firewallPolicies.",
                            "compute.regionFirewallPolicies.")):
            family = perm.rsplit(".", 1)[0]
            return ("处理：给服务账号授予 Compute Security Admin"
                    "（roles/compute.securityAdmin），或含 "
                    f"{family}.get/list/update 的自定义角色"
                    "（防火墙策略封堵需 get/list 读策略、update 改规则）")
        if perm:
            return (f"处理：服务账号缺 {perm} 权限，请授予 Compute "
                    "Security Admin（roles/compute.securityAdmin）"
                    "或含该权限的自定义角色")
        return ("处理：服务账号权限不足，请授予 Compute Security Admin"
                "（roles/compute.securityAdmin）或含防火墙 get/update "
                "权限的自定义角色")

    def _request(self, method, path, _retried=False, _attempt=0,
                 **kwargs):
        _GCP_RATE_LIMITER.acquire()
        try:
            resp = self._client.request(
                method, f"{self.COMPUTE}{path}",
                headers={"Authorization": f"Bearer {self._token()}"},
                **kwargs,
            )
        except httpx.HTTPError as exc:
            raise BlockError(
                f"GCP API 请求失败：{exc.__class__.__name__}",
                write_attempted=method.upper() != "GET")
        if resp.status_code in (429, 503) and \
                _attempt < _RATE_LIMIT_MAX_RETRIES:
            # 429/503 请求被拒绝未执行，退避重试安全（P1-12）
            time.sleep(_retry_after_seconds(resp, _attempt))
            return self._request(
                method, path, _retried=_retried,
                _attempt=_attempt + 1, **kwargs)
        if resp.status_code == 401 and not _retried:
            # 缓存 token 被撤销/提前失效：清缓存换新重试一次，
            # 不让批量后续每个 IP 都撞同一个死 token
            self._invalidate_token()
            return self._request(method, path, _retried=True, **kwargs)
        if resp.status_code >= 400:
            detail = ""
            try:
                detail = (resp.json().get("error") or {}).get("message", "")
            except ValueError:
                pass
            hint = (f"。{self._permission_hint(detail)}"
                    if resp.status_code == 403 else "")
            raise BlockError(
                f"GCP API 错误（HTTP {resp.status_code}）："
                f"{detail or '无详情'}{hint}",
                status_code=resp.status_code,
                write_attempted=method.upper() != "GET"
                and resp.status_code >= 500)
        return resp.json() if resp.content else {}

    def _operation_path(self, operation, scope=None) -> str:
        """Operation 查询路径：优先 selfLink（须为 Compute 域），
        否则按区域/全局拼 operations/{name}。"""
        link = str(operation.get("selfLink") or "")
        prefix = self.COMPUTE + "/"
        if link.startswith(prefix):
            return "/" + link[len(prefix):]
        name = str(operation.get("name") or "").strip()
        if not name:
            return ""
        if "/" in name:  # 已是 projects/... 相对路径形态
            return "/" + name.lstrip("/")
        scope = scope or (
            f"regions/{self.region}" if self.region else "global")
        return f"/projects/{self.project_id}/{scope}/operations/{name}"

    def _wait_operation(self, operation, action="GCP 写操作",
                        scope=None, partial_ref=""):
        """轮询异步 Operation 至 DONE（评审 P1-13）。

        响应不是 Operation（无 kind/status，如经典模式某些
        响应或 mock 空 dict）时直接返回保持原语义；DONE 带
        error、轮询超时、查不到 Operation 一律抛 BlockError，
        调用方据此落 failed/保持 active，绝不假 active/removed。
        超时时外部可能稍后成功：文案明示状态未知、需回查，
        重试封堵会复用已建平台规则、重试解封幂等。"""
        if not isinstance(operation, dict):
            return operation
        kind = str(operation.get("kind") or "")
        status = str(operation.get("status") or "").upper()
        if not kind.endswith("#operation") and status not in (
                "PENDING", "RUNNING", "DONE"):
            return operation
        path = self._operation_path(operation, scope=scope)
        deadline = time.monotonic() + self.OPERATION_TIMEOUT_SECONDS
        current = operation
        while True:
            status = str(current.get("status") or "").upper()
            if status == "DONE":
                error = current.get("error") or {}
                if error:
                    errors = error.get("errors") or [{}]
                    detail = (errors[0].get("message")
                              or error.get("message") or "无详情")
                    raise BlockError(
                        f"{action}失败：GCP Operation 返回错误：{detail}")
                return current
            if not path:
                raise BlockError(
                    f"{action}状态未知：GCP 返回 Operation 但无"
                    " name/selfLink 无法轮询，请到控制台核对后回查",
                    partial_ref=partial_ref, write_attempted=True)
            if time.monotonic() >= deadline:
                # 超时迟到生效（P1-10）：partial_ref 记拟落点
                # （priority/经典 added），failed 台账据此可解封/
                # 重试复用，不成外部已封、台账无 ref 的孤儿。
                raise BlockError(
                    f"{action}状态未知：GCP Operation "
                    f"{operation.get('name') or ''} 在 "
                    f"{int(self.OPERATION_TIMEOUT_SECONDS)}s 内未完成，"
                    "外部可能稍后生效，请稍后回查台账/重试",
                    partial_ref=partial_ref, write_attempted=True)
            if self.OPERATION_POLL_SECONDS:
                time.sleep(self.OPERATION_POLL_SECONDS)
            current = self._request("GET", path) or {}

    def _write_with_partial(self, partial_ref, fn):
        """GCP 写请求结果未知（网络/5xx/Operation 超时）时把
        拟落点 partial_ref 带出落台账（P1-10）。"""
        try:
            return fn()
        except BlockError as exc:
            if not exc.partial_ref and (
                    exc.write_attempted
                    or (exc.status_code or 0) >= 500):
                exc.partial_ref = partial_ref
            raise

    def _policy_path(self):
        scope = f"regions/{self.region}" if self.region else "global"
        return (f"/projects/{self.project_id}/{scope}"
                f"/firewallPolicies/{self.policy_name}")

    def _get_policy(self):
        return self._request("GET", self._policy_path())

    # ── 经典 VPC 防火墙规则模式 ──
    def _classic_path(self, name=None):
        return (f"/projects/{self.project_id}/global/firewalls/"
                f"{name or self.policy_name}")

    def _get_classic(self, name=None):
        return self._request("GET", self._classic_path(name))

    def _classic_full_coverage_error(self, rule) -> Optional[str]:
        """经典 deny 规则是否全量拦截：layer4 窄（denied 仅
        tcp/22）、destinationRanges 窄、targetTags/服务账号
        限制都只是部分拦截。"""
        if not self._layer4_full(rule.get("denied")):
            return (f"denied 仅 {self._layer4_desc(rule.get('denied'))}"
                    "，不是全协议")
        if not self._dest_full(rule.get("destinationRanges")):
            return (f"destinationRanges 仅 "
                    f"{rule.get('destinationRanges')}，目标范围窄")
        rule_tags = {str(t) for t in rule.get("targetTags") or []}
        rule_sas = {str(s) for s in
                    rule.get("targetServiceAccounts") or []}
        if rule_tags or rule_sas:
            if self.target_tags and set(self.target_tags) <= rule_tags:
                pass
            elif self.target_sas and set(self.target_sas) <= rule_sas:
                pass
            else:
                return "带 targetTags/目标服务账号限制，只覆盖部分实例"
        return None

    def _validate_classic(self, rule, name, require_full=True):
        if (rule.get("direction") or "INGRESS") != "INGRESS":
            raise BlockError(f"经典防火墙规则「{name}」不是 INGRESS 方向，"
                             "不能用于封堵入站 IP")
        if not rule.get("denied"):
            raise BlockError(f"经典防火墙规则「{name}」不是 deny 规则"
                             "（无 denied 动作），把 IP 加进去不会封堵")
        if rule.get("disabled"):
            raise BlockError(f"经典防火墙规则「{name}」已停用（disabled），"
                             "请先在控制台启用")
        if require_full:
            narrow = self._classic_full_coverage_error(rule)
            if narrow:
                raise BlockError(
                    f"经典防火墙规则「{name}」不是全量 deny（{narrow}），"
                    "把 IP 加进去也只是部分拦截，GCP 未全量封堵。"
                    "请在控制台把 denied 改为 all 协议并去掉目标"
                    "范围限制后重试")
        if not (rule.get("sourceRanges") or []):
            # 空集语义不确定：GCP 可能把未指定/空 sourceRanges
            # 解释为默认 0.0.0.0/0（deny 全网），往里 PATCH
            # [目标IP/32] 会把全网 deny 窄化成只封一个 IP；
            # 若规则靠 sourceTags/服务账号限定来源，往里加
            # IP 段又会扩大封堵面。两种情况都不写，报错让
            # 人工先在控制台把来源写明确（想表达「暂无封堵」
            # 可填占位网段 EMPTY_PLACEHOLDER）。
            tags = rule.get("sourceTags") or rule.get(
                "sourceServiceAccounts") or []
            extra = ("该规则靠 sourceTags/源服务账号限定来源，"
                     "加 IP 段会扩大封堵面；" if tags else "")
            raise BlockError(
                f"经典防火墙规则「{name}」sourceRanges 为空，语义"
                "不确定（可能被 GCP 解释为默认 0.0.0.0/0 全网 "
                f"deny）。{extra}平台拒绝往空集写入以免窄化/扩大"
                "封堵范围，GCP 未封堵。请在控制台确认该规则来源："
                "若本意是暂无封堵 IP，请把 sourceRanges 填为占位"
                f"网段 {self.EMPTY_PLACEHOLDER} 后重试")

    def _classic_allow_short_circuit(self, deny_rule, ip):
        """经典模式：priority 更小的 allow 规则是否先放行该 IP。

        经典规则同网络按 priority 小者先评估。返回
        (短路 allow 规则或 None, 是否已核)。经典模式封堵/回查
        只要求 get/update：无 list 权限（403）时降级为未核，
        调用方明示，不把回查打成失败；其他列表错误仍报错。
        网络不同的 allow 不影响本规则所在网络。"""
        deny_prio = deny_rule.get("priority")
        if not isinstance(deny_prio, int):
            deny_prio = 1000  # GCP 经典规则默认 priority
        try:
            data = self._request(
                "GET", f"/projects/{self.project_id}/global/firewalls")
        except BlockError as exc:
            if exc.status_code == 403:
                logger.warning(
                    "GCP classic allow short-circuit unchecked "
                    "(no compute.firewalls.list): %s", exc)
                return None, False
            raise
        for rule in data.get("items") or []:
            if rule.get("disabled") or not rule.get("allowed"):
                continue
            if (rule.get("direction") or "INGRESS") != "INGRESS":
                continue
            prio = rule.get("priority")
            if not isinstance(prio, int):
                prio = 1000
            if prio >= deny_prio:
                continue
            if deny_rule.get("network") and rule.get("network") \
                    and rule["network"] != deny_rule["network"]:
                continue
            if not self._range_covers(rule.get("sourceRanges") or [], ip):
                continue
            # target 不重叠不短路（双方都无 target = 全部实例）
            deny_tags = {str(t) for t in deny_rule.get("targetTags") or []}
            allow_tags = {str(t) for t in rule.get("targetTags") or []}
            deny_sas = {str(s) for s in
                        deny_rule.get("targetServiceAccounts") or []}
            allow_sas = {str(s) for s in
                         rule.get("targetServiceAccounts") or []}
            if (deny_tags or deny_sas) and (allow_tags or allow_sas) \
                    and not (deny_tags & allow_tags
                             or deny_sas & allow_sas):
                continue
            return rule, True
        return None, True

    def _classic_allow_error(self, ip, allow_rule, deny_rule) -> str:
        return (f"GCP 经典 allow 规则「{allow_rule.get('name')}」"
                f"（priority={allow_rule.get('priority', 1000)}，"
                f"allowed {self._layer4_desc(allow_rule.get('allowed'))}）"
                f"排在封堵规则「{deny_rule.get('name') or self.policy_name}」"
                f"（priority={deny_rule.get('priority', 1000)}）之前且"
                f"源范围覆盖 {ip}，会先放行，GCP 未全量封堵。"
                "请在控制台调整该 allow 规则后重试")

    def check(self, ip: str, external_ref: str = "",
              domain: str = ""):
        """回查：外部 GCP 规则是否仍拦截该 IP（只读不改）。

        人工规则含 IP 视为一致（外部拦截），回查永不删改人工规则。
        与封/解同一把规则资源锁，不读改到一半的规则。
        """
        ip = _normalized_ip_text(ip)
        with _external_operation_slot(self.db), _resource_lock(
                self.db, self._lock_key()):
            return self._check_locked(ip, external_ref)

    def _check_locked(self, ip, external_ref=""):
        ref = str(external_ref or "").strip()
        if ref.startswith("classic:") or \
                (self.firewall_type == "classic"
                 and not ref.isdigit()
                 and not ref.startswith(self.EXTERNAL_REF_PREFIX)):
            name = self.policy_name
            if ref.startswith("classic:"):
                name = ref.split(":", 2)[1] or name
            try:
                rule = self._get_classic(name)
            except BlockError as exc:
                if exc.status_code == 404:
                    return False, (f"GCP 经典规则「{name}」已不存在，"
                                   "外部已无拦截，未自动重封")
                raise
            ranges = rule.get("sourceRanges") or []
            if not ranges:
                return False, (f"GCP 经典规则「{name}」sourceRanges "
                               "为空，语义不确定（可能被 GCP 解释为"
                               "默认 0.0.0.0/0 全网 deny），无法确认"
                               "该 IP 拦截状态，请人工核对控制台，"
                               "未自动重封")
            if (rule.get("direction") or "INGRESS") != "INGRESS" \
                    or not rule.get("denied") or rule.get("disabled"):
                return False, (f"GCP 经典规则「{name}」已不是启用中的"
                               " INGRESS deny 规则（方向/动作/停用状态"
                               "已变），实际未封堵，未自动重封")
            if self._range_covers(ranges, ip):
                narrow = self._classic_full_coverage_error(rule)
                if narrow:
                    return False, (f"GCP 经典规则「{name}」含该 IP 但"
                                   f"不是全量 deny（{narrow}），实际"
                                   "未全量封堵，未自动重封")
                allow, checked = self._classic_allow_short_circuit(rule, ip)
                if allow is not None:
                    return False, (self._classic_allow_error(ip, allow, rule)
                                   + "，未自动重封")
                owner = "人工" if ref.endswith(":external") else "平台"
                note = ("" if checked else
                        "；allow 短路未核（服务账号无 "
                        "compute.firewalls.list，仅 get 确认 deny 含该 IP）")
                return True, (f"GCP 经典规则「{name}」sourceRanges "
                              f"仍含该 IP（{owner}项）{note}")
            return False, (f"GCP 经典规则「{name}」sourceRanges 已无该 IP，"
                           "可能被人工移除，未自动重封")
        policy = self._get_policy()
        rules = policy.get("rules") or []
        raw = ref
        external = False
        if raw.startswith(self.EXTERNAL_REF_PREFIX):
            external = True
            raw = raw[len(self.EXTERNAL_REF_PREFIX):]
            raw = raw.removeprefix("gcp-policy:")
        if raw.isdigit():
            priority = int(raw)
            rule = next((r for r in rules
                         if r.get("priority") == priority), None)
            if rule is None:
                return False, (f"GCP 策略 priority={priority} 规则已不存在，"
                               "外部已无拦截，未自动重封")
            ranges = (rule.get("match") or {}).get("srcIpRanges") or []
            covers = (rule.get("action") == "deny"
                      and (rule.get("direction") or "") == "INGRESS"
                      and not rule.get("disabled")
                      and self._range_covers(ranges, ip))
            if not covers:
                return False, (f"GCP 策略 priority={priority} 规则已不含该 IP"
                               "（或已停用/改向），未自动重封")
            narrow = self._policy_full_coverage_error(rule)
            if narrow:
                return False, (f"GCP 策略 priority={priority} 规则含该 IP "
                               f"但不是全量 deny（{narrow}），实际未"
                               "全量封堵，未自动重封")
            allow = self._allow_short_circuit(rules, ip, priority)
            if allow is not None:
                return False, (self._allow_error(ip, allow, priority)
                               + "，未自动重封")
            if external:
                return True, (f"人工 GCP 规则 priority={priority} "
                              "仍拦截该 IP（外部拦截）")
            if not self._is_platform_rule(ip, rule):
                return False, (f"GCP 策略 priority={priority} 规则平台标记"
                               "不符（可能被管理员改过或 priority 被复用），"
                               "未自动处理")
            return True, f"GCP 平台规则 priority={priority} 仍拦截该 IP"
        for rule in sorted(
                rules, key=lambda r: r.get("priority")
                if isinstance(r.get("priority"), int) else 1 << 30):
            ranges = (rule.get("match") or {}).get("srcIpRanges") or []
            if (rule.get("action") == "deny"
                    and (rule.get("direction") or "") == "INGRESS"
                    and not rule.get("disabled")
                    and self._range_covers(ranges, ip)
                    and self._policy_full_coverage_error(rule) is None
                    and self._allow_short_circuit(
                        rules, ip, rule.get("priority")) is None):
                return True, "GCP 策略中仍有 deny 规则拦截该 IP"
        return False, ("GCP 策略中已无全量拦截该 IP 的 deny 规则"
                       "（或被更优先的 allow 短路），未自动重封")

    def test_connection(self) -> str:
        if self.firewall_type == "classic":
            try:
                rule = self._get_classic()
            except BlockError as exc:
                if exc.status_code == 404:
                    raise BlockError(self._diagnose_classic_404()) from exc
                raise
            self._validate_classic(rule, self.policy_name)
            ranges = rule.get("sourceRanges") or []
            return (f"GCP 连接正常，经典防火墙规则「{self.policy_name}」"
                    f"sourceRanges 现有 {len(ranges)} 个网段")
        try:
            policy = self._get_policy()
        except BlockError as exc:
            if exc.status_code == 404:
                raise BlockError(self._diagnose_404()) from exc
            raise
        rules = policy.get("rules") or []
        return (f"GCP 连接正常，防火墙策略「{self.policy_name}」"
                f"现有 {len(rules)} 条规则")

    def _diagnose_classic_404(self) -> str:
        head = f"GCP 经典防火墙规则「{self.policy_name}」未找到（HTTP 404）"
        # 同名防火墙策略存在 → 提示切回 policy 模式
        try:
            data = self._request(
                "GET",
                f"/projects/{self.project_id}/aggregated/firewallPolicies",
                params={"returnPartialSuccess": "true"})
            for scope_key, scoped in (data.get("items") or {}).items():
                for pol in (scoped or {}).get("firewallPolicies") or []:
                    if pol.get("name") == self.policy_name:
                        return (f"{head}；但同名防火墙策略存在"
                                f"（{scope_key}），请把防火墙类型切到"
                                "「防火墙策略」模式")
        except BlockError:
            pass
        try:
            data = self._request(
                "GET", f"/projects/{self.project_id}/global/firewalls")
            names = [r["name"] for r in data.get("items") or [] if r.get("name")]
        except BlockError as exc:
            return (f"{head}；自动排查列规则也失败：{exc}。请确认 Project ID "
                    "填的是项目 ID（不是项目名/项目编号），且服务账号有 "
                    "compute.firewalls.get/update 权限（list 仅用于此诊断，"
                    "非必需）")
        if names:
            return (f"{head}。该项目实际存在的经典防火墙规则："
                    f"{'、'.join(names[:30])}。请对照填写规则名")
        return (f"{head}。该项目下未列到经典防火墙规则：请确认 Project ID "
                "填的是项目 ID（不是项目名/项目编号）")

    def _diagnose_404(self) -> str:
        """策略 GET 404 时用 aggregatedList 列全部 scope 策略，给可操作诊断。"""
        scope_desc = f"区域 {self.region}" if self.region else "全局"
        head = (f"GCP 防火墙策略「{self.policy_name}」在{scope_desc}未找到（HTTP 404）")
        try:
            rule = self._get_classic()
            network = (rule.get("network") or "").rsplit("/", 1)[-1]
            return (f"{head}；但同名经典 VPC 防火墙规则存在"
                    f"（网络 {network or 'default'}），你用的应是经典规则，"
                    "请把防火墙类型切到「经典防火墙规则」模式，"
                    f"规则名填 {self.policy_name}")
        except BlockError:
            pass
        try:
            data = self._request(
                "GET",
                f"/projects/{self.project_id}/aggregated/firewallPolicies",
                params={"returnPartialSuccess": "true"})
        except BlockError as exc:
            return (f"{head}；自动排查列策略也失败：{exc}。"
                    "请确认 Project ID 填的是项目 ID（不是项目名/项目编号），"
                    "且服务账号有 compute.firewallPolicies.get/list"
                    "（区域策略为 compute.regionFirewallPolicies.get/list）权限")
        found = []  # (scope_key, name)
        for scope_key, scoped in (data.get("items") or {}).items():
            for pol in (scoped or {}).get("firewallPolicies") or []:
                if pol.get("name"):
                    found.append((scope_key, pol["name"]))
        same = [k for k, n in found if n == self.policy_name]
        if same:
            hints = []
            for k in same:
                if k == "global":
                    hints.append("该策略是全局策略，请把「策略区域」留空")
                elif k.startswith("regions/"):
                    hints.append(f"该策略在区域 {k.split('/', 1)[1]}，"
                                 f"请把「策略区域」填成 {k.split('/', 1)[1]}")
            return head + "；" + "；".join(hints)
        if found:
            listing = "、".join(
                f"{n}（{'全局' if k == 'global' else k}）" for k, n in found[:20])
            return (f"{head}。该项目实际存在的防火墙策略：{listing}。"
                    "请对照填写策略名与区域；注意经典 VPC 防火墙规则"
                    "不是防火墙策略，需在控制台「VPC 网络→防火墙→"
                    "防火墙策略」里建策略并关联网络")
        return (f"{head}。该项目下未列到任何防火墙策略：请确认 Project ID "
                "填的是项目 ID（不是项目名/项目编号），且已在控制台"
                "「VPC 网络→防火墙→防火墙策略」建策略（经典 VPC 防火墙"
                "规则不是防火墙策略）并关联网络")

    # ── 规则所有权核验 ──
    @classmethod
    def _marker(cls, ip: str) -> str:
        return f"{cls.MARKER_PREFIX}{ip}"

    @staticmethod
    def _cidr(ip: str) -> str:
        return f"{ip}/32" if ":" not in ip else f"{ip}/128"

    @staticmethod
    def _range_covers(ranges, ip: str) -> bool:
        """ranges 里是否有网段覆盖 ip（精确 /32 或更宽 CIDR 都算）。"""
        addr = parse_ip(ip)
        if addr is None:
            return False
        for raw in ranges or []:
            try:
                net = _unwrap_mapped_net(ipaddress.ip_network(
                    str(raw).strip(), strict=False))
            except ValueError:
                continue
            if addr.version == net.version and addr in net:
                return True
            # 宽 v6 网段（::/0 等）覆盖 mapped 原形同样算覆盖
            if net.version == 6 and addr.version == 4 and \
                    ipaddress.IPv6Address(f"::ffff:{addr}") in net:
                return True
        return False

    @staticmethod
    def _layer4_full(configs) -> bool:
        """layer4 是否全协议覆盖：无配置按 GCP 默认全协议；
        有配置必须含 ipProtocol=all，tcp/22 这类窄规则只是
        部分拦截，不能当全封。"""
        if not configs:
            return True
        return any(str(c.get("ipProtocol") or c.get("IPProtocol")
                       or "").lower() == "all"
                   for c in configs if isinstance(c, dict))

    @staticmethod
    def _layer4_desc(configs) -> str:
        parts = []
        for c in configs or []:
            if not isinstance(c, dict):
                continue
            proto = str(c.get("ipProtocol") or c.get("IPProtocol") or "?")
            ports = c.get("ports") or []
            parts.append(proto + ("/" + ",".join(str(p) for p in ports)
                                  if ports else ""))
        return "、".join(parts) or "all"

    def _targets_cover_config(self, rule) -> bool:
        """规则目标范围是否覆盖平台配置的目标（无配置=全部实例，
        规则带 target 限制就只是部分覆盖）。"""
        rule_tags = {str(t.get("name") or t) if isinstance(t, dict)
                     else str(t)
                     for t in rule.get("targetSecureTags") or []}
        rule_sas = {str(s) for s in
                    rule.get("targetServiceAccounts") or []}
        if not rule_tags and not rule_sas:
            return True
        if self.target_tags:
            return set(self.target_tags) <= rule_tags
        if self.target_sas:
            return set(self.target_sas) <= rule_sas
        return False

    @staticmethod
    def _dest_full(ranges) -> bool:
        if not ranges:
            return True
        return any(str(r).strip() in ("0.0.0.0/0", "::/0")
                   for r in ranges)

    def _policy_full_coverage_error(self, rule) -> Optional[str]:
        """策略 deny 规则是否全量拦截：None=全量，否则窄化原因。

        layer4 窄（tcp/22）、destIpRanges 窄、带 target 限制、
        附加 src 条件（FQDN/区域/威胁情报等）都只是部分拦截，
        记「外部已拦截」就是假成功。"""
        match = rule.get("match") or {}
        if not self._layer4_full(match.get("layer4Configs")):
            return (f"layer4 仅 {self._layer4_desc(match.get('layer4Configs'))}"
                    "，不是全协议")
        if not self._dest_full(match.get("destIpRanges")):
            return f"destIpRanges 仅 {match.get('destIpRanges')}，目标范围窄"
        extra = [k for k in ("srcFqdns", "srcRegionCodes",
                             "srcThreatIntelligence", "srcAddressGroups")
                 if match.get(k)]
        if extra:
            return f"附加源条件 {','.join(extra)}，不是无条件拦截"
        if not self._targets_cover_config(rule):
            return "带 target 标签/服务账号限制，只覆盖部分实例"
        return None

    def _allow_short_circuit(self, rules, ip, deny_priority):
        """priority 更小（更优先）的 allow 是否会先放行该 IP。

        GCP 按 priority 小者先评估：allow 在 deny 之前且源范围
        覆盖该 IP（layer4 任意协议都算部分放行），deny 就不
        是全封。target 与平台配置不重叠的 allow 不短路。"""
        if deny_priority is None:
            return None
        for rule in rules or []:
            if rule.get("disabled"):
                continue
            if (rule.get("direction") or "") != "INGRESS" \
                    or rule.get("action") != "allow":
                continue
            prio = rule.get("priority")
            if not isinstance(prio, int) or prio >= deny_priority:
                continue
            match = rule.get("match") or {}
            if not self._range_covers(match.get("srcIpRanges") or [], ip):
                continue
            if not self._targets_overlap(rule):
                continue
            return rule
        return None

    def _targets_overlap(self, rule) -> bool:
        """allow 规则目标与平台封堵目标是否可能重叠。"""
        rule_tags = {str(t.get("name") or t) if isinstance(t, dict)
                     else str(t)
                     for t in rule.get("targetSecureTags") or []}
        rule_sas = {str(s) for s in
                    rule.get("targetServiceAccounts") or []}
        if not rule_tags and not rule_sas:
            return True
        if not self.target_tags and not self.target_sas:
            return True  # 平台封全部实例，与任何 target 都重叠
        return bool(set(self.target_tags) & rule_tags
                    or set(self.target_sas) & rule_sas)

    def _allow_error(self, ip, allow_rule, deny_priority) -> str:
        match = allow_rule.get("match") or {}
        return (f"GCP 策略 priority={allow_rule.get('priority')} 的 allow "
                f"规则（layer4 {self._layer4_desc(match.get('layer4Configs'))}）"
                f"排在封堵规则 priority={deny_priority} 之前且源范围"
                f"覆盖 {ip}，会先放行，GCP 未全量封堵。请在控制台"
                "调整该 allow 规则的 priority/源范围后重试")

    def _ownership_error(self, ip, rule, priority=None) -> Optional[str]:
        """None = 确认是平台为该 IP 建的规则；否则返回不符原因。

        核对：平台标记与 IP 精确对应、direction=INGRESS、
        action=deny、srcIpRanges 恰为该 IP 的单地址网段；
        priority 给定时一并核对。disabled 不算不符——自己的规则
        被停用也应能删掉清理。
        """
        if priority is not None and rule.get("priority") != priority:
            return f"priority 不符（台账 {priority}，规则 {rule.get('priority')}）"
        if (rule.get("description") or "").strip() != self._marker(ip):
            return "平台标记不符（description 不是平台为该 IP 建的规则）"
        if (rule.get("direction") or "") != "INGRESS":
            return f"方向不符（{rule.get('direction') or '空'}，应为 INGRESS）"
        if rule.get("action") != "deny":
            return f"action 不符（{rule.get('action') or '空'}，应为 deny）"
        ranges = (rule.get("match") or {}).get("srcIpRanges") or []
        if sorted(_normalized_ip_text(r) for r in ranges) != \
                [_normalized_ip_text(ip)]:
            return f"srcIpRanges 不符（{ranges}，应恰为 [{self._cidr(ip)}]）"
        return None

    def _is_platform_rule(self, ip, rule) -> bool:
        return self._ownership_error(ip, rule) is None

    def _classic_ledger_added(self, ip) -> bool:
        """台账里是否有生效中的经典封堵证明该 IP 是平台加的。

        续期时 IP 已在 sourceRanges 里，光看规则分不清是平台加的
        还是人工预置的；有 active 台账且 ref 记 :added 才认领，
        否则按人工预置处理（外部已拦截），防止续期把所有权丢掉
        或反过来认领人工 IP。

        所有权不以未到期为条件（夜评 P1-16）：active 台账已过期
        但调度器还没清扫时，重复命中/续期若改判 external 并覆写
        ref，之后解封只结台账不摘 IP，平台加的 IP 永久留在规则
        里。过期只影响何时解封，不改变是谁加的。

        failed-partial 同样是所有权证据（深夜评审 P1-20）：PATCH
        已生效但响应丢失/Operation 超时时台账落 failed +
        partial_ref=classic:<规则>:<IP>:added；重试时 IP 已在
        sourceRanges，只认 active 会改判 external 并覆写 ref，
        平台加的 IP 从此永摘不掉。failed 行的 :added 只在外部写
        已发出（write_attempted）时才落，是平台动过手的证明；
        pending（从未下发）/removed/expired（已解封）不算。
        """
        rows = (
            self.db.query(BlocklistEntry.ip,
                          BlocklistEntry.external_ref)
            .filter(BlocklistEntry.channel == "gcp",
                    BlocklistEntry.status.in_(("active", "failed")),
                    BlocklistEntry.ip.in_(_ip_text_variants(ip)))
            .all()
        )
        prefix = f"classic:{self.policy_name}:"
        target = _normalized_ip_text(ip)
        for row_ip, ref in rows:
            ref = str(ref or "")
            if _normalized_ip_text(row_ip) != target:
                continue
            if not (ref.startswith(prefix)
                    and ref.endswith(":added")):
                continue
            # ref 内嵌 IP 须与目标同为一个地址（防串行认领）
            embedded = ref[len(prefix):-len(":added")]
            if _normalized_ip_text(embedded) == target:
                return True
        return False

    def block(self, ip: str, domain: str = "") -> str:
        ip = _normalized_ip_text(ip)
        with _external_operation_slot(self.db), _resource_lock(
                self.db, self._lock_key()):
            return self._block_locked(ip)

    def _block_locked(self, ip: str) -> str:
        if self.firewall_type == "classic":
            return self._block_classic(ip)
        policy = self._get_policy()
        rules = policy.get("rules") or []
        # 1) 平台自己建的规则（标记/IP/方向/action 全符且启用中）才复用，
        #    续期/台账残留自愈都走这里。layer4 被改窄或被更优先
        #    allow 短路时复用等于假成功，报错让人工处理。
        for rule in rules:
            if not rule.get("disabled") and self._is_platform_rule(ip, rule):
                narrow = self._policy_full_coverage_error(rule)
                if narrow:
                    raise BlockError(
                        f"GCP 平台规则 priority={rule.get('priority')} "
                        f"已不是全量 deny（{narrow}），GCP 未全量封堵，"
                        "请在控制台恢复 layer4=all 并去掉目标范围限制",
                        ownership_conflict=True)
                allow = self._allow_short_circuit(
                    rules, ip, rule.get("priority"))
                if allow is not None:
                    raise BlockError(
                        self._allow_error(ip, allow, rule.get("priority")),
                        ownership_conflict=True)
                return str(rule["priority"])
        # 2) 人工 deny 规则已全量含目标 IP（精确或更宽网段覆盖，
        #    且 layer4/目标范围全量、无更优先 allow 短路）：外部
        #    已拦截，不认领其 priority、不重复建规则。解封时据
        #    external: 前缀跳过删除，人工规则全程保留。窄规则
        #    （tcp/22 等）不算已拦截，落到第 3 步建平台全量规则。
        for rule in sorted(
                rules, key=lambda r: r.get("priority")
                if isinstance(r.get("priority"), int) else 1 << 30):
            if rule.get("disabled"):
                continue
            if rule.get("direction") != "INGRESS" or rule.get("action") != "deny":
                continue
            ranges = (rule.get("match") or {}).get("srcIpRanges") or []
            if not self._range_covers(ranges, ip):
                continue
            if self._policy_full_coverage_error(rule) is not None:
                continue
            allow = self._allow_short_circuit(
                rules, ip, rule.get("priority"))
            if allow is not None:
                raise BlockError(
                    self._allow_error(ip, allow, rule.get("priority")),
                    ownership_conflict=True)
            logger.info(
                "gcp block %s: manual deny rule priority=%s already "
                "covers it, recorded as external", ip, rule.get("priority"))
            return (f"{self.EXTERNAL_REF_PREFIX}gcp-policy:"
                    f"{rule.get('priority')}")
        # 3) 新建平台规则。更优先的 allow 覆盖该 IP 时建了也
        #    会被先放行，拒绝并报错，不覆盖人工 allow 规则。
        used = {r.get("priority") for r in rules}
        priority = self.PRIORITY_MIN
        while priority in used and priority < self.PRIORITY_MAX:
            priority += 1
        if priority >= self.PRIORITY_MAX:
            raise BlockError("GCP 防火墙策略规则优先级已耗尽")
        allow = self._allow_short_circuit(rules, ip, priority)
        if allow is not None:
            raise BlockError(self._allow_error(ip, allow, priority),
                             ownership_conflict=True)
        body = {
            "priority": priority,
            "direction": "INGRESS",
            "action": "deny",
            "description": self._marker(ip),
            "disabled": False,
            "match": {
                "srcIpRanges": [self._cidr(ip)],
                "layer4Configs": [{"ipProtocol": "all"}],
            },
        }
        if self.target_tags:
            body["targetSecureTags"] = [{"name": t} for t in self.target_tags]
        if self.target_sas:
            body["targetServiceAccounts"] = self.target_sas
        self._write_with_partial(str(priority), lambda:
            self._wait_operation(
                self._request("POST", f"{self._policy_path()}/addRule",
                              json=body),
                action="GCP 封堵（addRule）",
                partial_ref=str(priority)))
        return str(priority)

    def _block_classic(self, ip: str) -> str:
        rule = self._get_classic()
        self._validate_classic(rule, self.policy_name)
        allow, _checked = self._classic_allow_short_circuit(rule, ip)
        if allow is not None:
            raise BlockError(self._classic_allow_error(ip, allow, rule),
                             ownership_conflict=True)
        cidr = self._cidr(ip)
        ranges = list(rule.get("sourceRanges") or [])
        if self._range_covers(ranges, ip):
            if _normalized_ip_text(ip) in {_normalized_ip_text(r)
                                           for r in ranges} and \
                    self._classic_ledger_added(ip):
                # 续期：台账证明是平台加的，所有权不变。
                return f"classic:{self.policy_name}:{ip}:added"
            # 人工预置（精确 IP 或更宽网段）：外部已拦截，不动
            # 人工规则、解封不摘。
            logger.info(
                "gcp classic block %s: already in rule %s sourceRanges, "
                "recorded as external", ip, self.policy_name)
            return f"classic:{self.policy_name}:{ip}:external"
        # 占位网段作为唯一条目 = 平台的「空集」标记，替换掉它，
        # 不在规则里长期留一个看不懂的文档网段。
        base = [] if ranges == [self.EMPTY_PLACEHOLDER] else ranges
        partial = f"classic:{self.policy_name}:{ip}:added"
        self._write_with_partial(partial, lambda:
            self._wait_operation(
                self._request("PATCH", self._classic_path(),
                              json={"sourceRanges": base + [cidr]}),
                action="GCP 经典规则封堵（PATCH）", scope="global",
                partial_ref=partial))
        return partial

    def unblock(self, ip: str, external_ref: str = "",
                domain: str = "", entry_id=None) -> None:
        # GCP 是 IP 级一条台账，无同 Zone 多域名引用计数问题；
        # entry_id 仅为与 CF 统一签名。
        ip = _normalized_ip_text(ip)
        with _external_operation_slot(self.db), _resource_lock(
                self.db, self._lock_key()):
            self._unblock_locked(ip, external_ref)

    def _unblock_locked(self, ip: str, external_ref: str = "") -> None:
        ref = str(external_ref or "")
        if ref.startswith(self.EXTERNAL_REF_PREFIX):
            # 外部已拦截：封堵的是人工规则，平台从未认领，解封
            # 只结台账，绝不删人工规则。
            return
        if ref.startswith("classic:") or \
                (self.firewall_type == "classic" and not ref.isdigit()):
            self._unblock_classic(ip, ref)
            return
        self._unblock_policy(ip, ref)

    def _unblock_classic(self, ip: str, ref: str) -> None:
        if ref.startswith("classic:"):
            name = ref.split(":", 2)[1]
            ownership = ("external" if ref.endswith(":external")
                         else "added" if ref.endswith(":added")
                         else "legacy")
        else:
            name, ownership = self.policy_name, "legacy"
        if ownership == "external":
            return  # 人工预置 IP，只结台账不摘
        try:
            rule = self._get_classic(name)
        except BlockError as exc:
            if exc.status_code == 404:
                return  # 规则已删，视为已解封
            raise
        # 摘 IP 前重查规则形态：规则已被改成 allow/EGRESS/停用时，
        # 摘掉 sourceRanges 里的 IP 语义完全不同（可能是在给人工
        # 放行规则删白名单），拒绝并标异常。
        try:
            # 解封只摘 IP（安全方向），layer4 被改窄不卡解封
            self._validate_classic(rule, name, require_full=False)
        except BlockError as exc:
            raise BlockError(
                f"GCP 经典规则「{name}」解封核验不过，拒绝摘除 {ip}：{exc}",
                ownership_conflict=True) from exc
        # 只摘平台加的精确条目，人工的其他 IP/网段原样保留；
        # legacy ref（旧版无所有权后缀）按平台加的兼容处理，
        # 同样只摘这一个 IP。
        ranges = [r for r in rule.get("sourceRanges") or []
                  if _normalized_ip_text(r) != _normalized_ip_text(ip)]
        if len(ranges) != len(rule.get("sourceRanges") or []):
            # 摘掉最后一个 IP 时绝不 PATCH 空集：空 sourceRanges
            # 可能被 GCP 解释为默认 0.0.0.0/0，解封一个 IP 反而
            # 变成全网 deny。写占位网段保持「无封堵」语义明确。
            if not ranges:
                ranges = [self.EMPTY_PLACEHOLDER]
            partial = ref if ref.startswith("classic:") else \
                f"classic:{name}:{ip}:added"
            self._write_with_partial(partial, lambda:
                self._wait_operation(
                    self._request("PATCH", self._classic_path(name),
                                  json={"sourceRanges": ranges}),
                    action="GCP 经典规则解封（PATCH）", scope="global",
                    partial_ref=partial))

    def _unblock_policy(self, ip: str, ref: str) -> None:
        # 解封前重查策略，逐项核对后再删——绝不凭台账 priority
        # 盲删：priority 可能已被人工复用成别的规则。
        policy = self._get_policy()
        rules = policy.get("rules") or []
        if ref.isdigit():
            priority = int(ref)
            rule = next((r for r in rules
                         if r.get("priority") == priority), None)
            if rule is None:
                return  # 平台规则已不存在，视为已解封（幂等）
            error = self._ownership_error(ip, rule, priority=priority)
            if error:
                raise BlockError(
                    f"GCP 解封核验不过，拒绝删除 priority={priority} "
                    f"的规则（{error}）：该 priority 可能已被人工规则"
                    f"复用，平台不删非自有规则，请人工核对策略"
                    f"「{self.policy_name}」",
                    ownership_conflict=True)
            self._write_with_partial(str(priority), lambda:
                self._wait_operation(
                    self._request(
                        "POST", f"{self._policy_path()}/removeRule",
                        params={"priority": priority}),
                    action="GCP 解封（removeRule）",
                    partial_ref=str(priority)))
            return
        # 无台账 priority（旧记录/台账丢失）：评审 P1-14——
        # external_ref 空时不扫描策略删同 IP 的平台规则，那条
        # 规则可能属于另一条 active 台账，删了就是假封堵。
        # 明示拒绝、台账保持 active，人工核对落点后处理。
        raise BlockError(
            "GCP 台账 external_ref 为空，无法确认平台规则 "
            "priority，未扫描删除任何规则（防误删其他台账的"
            "封堵）；请人工核对策略后处理该台账",
            ownership_conflict=True)

class ScriptChannel:
    """封堵脚本渠道：复用 inspect 的脚本执行（安全筛查/env 脱敏/审计）。

    env 注入 TARGET_IP / TARGET_DOMAIN。exit_code=0 才算封堵成功；
    输出摘要截断记进 external_ref。无解封语义（见 unblock_entry）。
    """

    name = "script"

    def __init__(self, db: Session, script_id=None, operator="",
                 env_extra=None):
        self.db = db
        self.script_id = script_id
        self.operator = operator
        self.env_extra = env_extra or {}

    @staticmethod
    def _ref(script, result) -> str:
        output = ((result.get("stdout") or "") + (result.get("stderr") or ""))
        return json.dumps({
            "script_id": script.id if script else None,
            "script_name": script.name if script else "",
            "exit_code": result.get("exit_code"),
            "output": output.strip()[:500],
        }, ensure_ascii=False)

    @staticmethod
    def parse_ref(external_ref: str) -> dict:
        try:
            data = json.loads(external_ref or "")
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}

    def _script(self):
        from app.models.script import Script
        if not self.script_id:
            raise BlockError("脚本渠道未选择封堵脚本")
        script = self.db.query(Script).filter(
            Script.id == self.script_id, Script.is_active.is_(True)).first()
        if not script:
            raise BlockError("封堵脚本不存在或已停用")
        return script

    def check(self, ip: str, external_ref: str = "", domain: str = ""):
        return None, "脚本渠道无外部规则可回查，需人工确认封堵是否仍生效"

    def test_connection(self) -> str:
        script = self._script()
        return f"封堵脚本「{script.name}」可用"

    def block(self, ip: str, domain: str = "") -> str:
        from app.api.inspect import _record_script_run, _run_script
        from app.services.script_execution import script_execution_enabled
        if not script_execution_enabled(self.db):
            raise BlockError(
                "脚本执行功能未开启（系统设置 → 安全设置），脚本渠道未封堵")
        script = self._script()
        with _external_operation_slot(self.db):
            return self._block_locked(ip, domain, script)

    def _block_locked(self, ip, domain, script) -> str:
        from app.api.inspect import _record_script_run, _run_script
        env = dict(self.env_extra)
        # TARGET_IP/TARGET_DOMAIN 是保留键，强制以台账目标为准
        # （夜评 P1-17）：调用方 env_extra 里同名键不得覆盖，
        # 否则白名单校验查的是台账 IP、脚本实际封的是另一个
        # IP（可绕白名单封白名单 IP），台账与实际封堵不一致。
        env["TARGET_IP"] = _normalized_ip_text(ip)
        env["TARGET_DOMAIN"] = domain or ""
        started = local_now()
        result = _run_script(script.content, script.script_type,
                             env=env, db=self.db)
        _record_script_run(
            self.db, result, script_id=script.id,
            script_name=f"{script.name}@{ip}",
            script_type=script.script_type, code=script.content,
            run_by=self.operator, trigger="block", started_at=started)
        ref = self._ref(script, result)
        if result.get("exit_code") != 0:
            detail = (result.get("stderr") or result.get("stdout") or "").strip()
            raise BlockError(
                f"封堵脚本「{script.name}」执行失败"
                f"（exit_code={result.get('exit_code')}）"
                + (f"：{detail[:200]}" if detail else ""),
                partial_ref=ref)
        return ref

    def unblock(self, ip: str, external_ref: str = "",
                domain: str = "", entry_id=None) -> None:
        # 无解封语义：由 unblock_entry 标记状态并提示人工解封
        raise BlockError("脚本渠道无自动解封语义，需人工/脚本解封")


def get_channel(db: Session, name: str, client: Optional[httpx.Client] = None,
                script_id=None, operator="", env_extra=None):
    if name == "cloudflare":
        return CloudflareChannel(db, client=client)
    if name == "gcp":
        return GcpFirewallChannel(db, client=client)
    if name == "script":
        return ScriptChannel(db, script_id=script_id, operator=operator,
                             env_extra=env_extra)
    raise BlockError(f"未知封堵途径：{name}（可用：{' / '.join(CHANNELS)}）")


# ── 台账操作 ──────────────────────────────────────────────────────────

def _entry_query(db, ip, channel, status, domain="", script_id=None):
    """同 IP+渠道+状态的台账行（CF 再按域名、脚本再按脚本）。

    IP 按归一化文本比较：存量行写法不同（IPv6 展开/压缩）
    也认同一 IP，否则 pending 占键时查不到、外部封完落账
    撞唯一键。"""
    # 按 IP 变体走索引过滤（P1-18），不再全表加载 Python 比对；
    # 归一化文本仍做最终判定，脚本再按 script_id 分行。
    q = db.query(BlocklistEntry).filter(
        BlocklistEntry.channel == channel,
        BlocklistEntry.status == status,
        BlocklistEntry.ip.in_(_ip_text_variants(ip)))
    if channel == "cloudflare":
        # CF 按攻击域名分行：同 IP 打两个域名是两条封堵，互不续期串扰
        q = q.filter(BlocklistEntry.domain == normalize_domain(domain))
    target = _normalized_ip_text(ip)
    # populate_existing：锁内查询不能拿 identity map 里的过期
    # 快照（排队等锁期间另一进程已解封/重封，P1-11）。
    for row in q.populate_existing().order_by(
            BlocklistEntry.id.desc()).all():
        if _normalized_ip_text(row.ip) != target:
            continue
        if channel == "script" and script_id and \
                ScriptChannel.parse_ref(row.external_ref).get(
                    "script_id") != script_id:
            continue  # 脚本按脚本分行，互不串扰
        return _SingleRowQuery(row)
    return _SingleRowQuery(None)


class _SingleRowQuery:
    def __init__(self, row):
        self._row = row

    def first(self):
        return self._row


def _active_entry(db, ip, channel, domain="", script_id=None):
    return _entry_query(db, ip, channel, "active", domain, script_id).first()


def _pending_entry(db, ip, channel, domain="", script_id=None):
    return _entry_query(db, ip, channel, "pending", domain, script_id).first()


def _conflicting_entry(db, ip, channel, domain="", script_id=None,
                       exclude_id=None):
    """占 active_key 的冲突行（pending 或 active，排除自身）。

    pending/active 共用唯一键：新封堵/重试/改渠道确认前必须
    先查，外部 API 调完再撞键就是「外部已封、台账 500」。
    脚本渠道无唯一键，但同脚本 pending 同样不重复执行。"""
    for status in ("pending", "active"):
        row = _entry_query(db, ip, channel, status, domain, script_id).first()
        if row is not None and row.id != exclude_id:
            return row
    return None


def _pending_conflict_message(row) -> str:
    return (f"已有待确认封堵记录（#{row.id}）占位，未重复下发："
            "请在封堵列表确认或驳回该记录后再封堵")


def _safe_commit(db) -> bool:
    """commit 并兜底唯一键冲突：False=已 rollback，调用方按
    台账冲突如实报错，绝不把 IntegrityError 抛成 500。"""
    try:
        db.commit()
        return True
    except IntegrityError:
        db.rollback()
        logger.warning("blocklist commit integrity conflict",
                       exc_info=True)
        return False


def _block_success_message(channel_name: str, ref: str) -> str:
    """封堵成功文案；CF 附落点（Zone+规则名+规则 ID）便于后台核对。

    GCP 外部已拦截要明说：封的是人工规则、平台未认领，解封不会
    删它——否则操作者会以为平台规则在生效。
    """
    if channel_name == "cloudflare":
        landing = CloudflareChannel.landing_text(ref or "")
        if landing:
            return f"封堵成功，落点：{landing}"
    if channel_name == "gcp" and (
            str(ref or "").startswith(GcpFirewallChannel.EXTERNAL_REF_PREFIX)
            or str(ref or "").endswith(":external")):
        return ("外部规则已拦截（人工 deny 规则已含该 IP），平台未认领"
                "该规则，解封只结台账、不会删除人工规则")
    return "封堵成功"


def _cf_landing_identities(channel, ref) -> set:
    """CF ref 的落点身份 {(zone_id, 规则名小写)}。

    旧名平台规则（LEGACY）同步时会被改名为当前规则名，与
    当前名同落点，不算迁移；自定义名与旧 deny 是不同规则。
    """
    identities = set()
    for zone in CloudflareChannel._parse_ref(ref or ""):
        name = zone.get("rule_name") or (
            CloudflareChannel.LEGACY_RULE_DESC
            if zone.get("source") == "platform" else "deny")
        if name == CloudflareChannel.LEGACY_RULE_DESC:
            name = channel.rule_name
        identities.add((zone["zone_id"], str(name).strip().lower()))
    return identities


def _gcp_landing_identity(ref) -> str:
    """GCP ref 的落点身份：经典按规则名、策略按 priority。

    同一经典规则 added/external 只是所有权口径，落点相同，
    迁移清理绝不能摘同一规则（会把新落点一起解掉）。
    """
    ref = str(ref or "").strip()
    if ref.startswith("classic:"):
        return f"classic:{ref.split(':', 2)[1]}"
    return ref


def _renew_sync_channel(db, entry, channel_name, client=None,
                        operator="", env_extra=None, domain="") -> str:
    """续期同步外部规则，改配置时迁移旧落点（深夜评审 P1-21）。

    此前续期直接按新配置 block 并覆写 external_ref：改 CF
    Zone 映射/规则名、GCP 经典规则名后，旧规则里的 IP 成
    孤儿，之后解封只摘新落点却报成功。现按当前配置预测新
    落点与台账旧落点比对，不同则先精确摘旧落点（CF 按记录
    rule_id、GCP 经典按 ref 规则名）再同步新落点；摘旧失败
    抛错且不下发新落点、旧 ref 保留可重试。摘旧成功而新
    同步失败时台账保持 active + 旧 ref，下次续期/重复命中
    会重新同步新落点（短暂未封如实报 failed，不假成功）。
    预测不到的落点变化（同步后比对）兜底摘旧，失败时 CF
    台账保留新旧双落点 ref 供解封一并清理并明示报错。
    """
    channel = get_channel(
        db, channel_name, client=client,
        script_id=ScriptChannel.parse_ref(
            entry.external_ref).get("script_id"),
        operator=operator, env_extra=env_extra)
    ip = _normalized_ip_text(entry.ip)
    old_ref = entry.external_ref or ""
    migrated = False
    if channel_name == "cloudflare" and old_ref:
        old_identities = _cf_landing_identities(channel, old_ref)
        if old_identities:
            try:
                zone = channel._resolve_zone(
                    domain or entry.domain or "")
            except BlockError:
                zone = None  # 路由错误交给 block() 如实抛，不先摘旧
            if zone is not None and old_identities != {
                    (zone["zone_id"],
                     channel.rule_name.strip().lower())}:
                channel.remove_recorded_landing(
                    ip, old_ref, entry_id=entry.id)
                migrated = True
    elif channel_name == "gcp" and old_ref:
        if old_ref.startswith("classic:"):
            old_name = old_ref.split(":", 2)[1]
            if old_ref.endswith(":added") and (
                    channel.firewall_type != "classic"
                    or old_name != channel.policy_name):
                channel.unblock(ip, old_ref, entry_id=entry.id)
                migrated = True
        elif old_ref.isdigit() and \
                channel.firewall_type == "classic":
            # 策略 priority 在经典配置下定位不到旧策略规则，
            # 直接同步新落点必然留孤儿；拒绝并明示迁移路径。
            raise BlockError(
                "GCP 配置已从防火墙策略切到经典规则，台账旧落点"
                f"是策略规则 priority={old_ref}，经典配置下无法"
                "定位旧规则，未续期同步以防旧规则孤儿；请切回"
                "策略模式解封该台账，或在控制台人工删除旧策略"
                "规则后再续期", ownership_conflict=True)
    new_ref = channel.block(ip, domain=domain or entry.domain or "")
    if old_ref and new_ref and not migrated:
        changed = False
        if channel_name == "cloudflare":
            changed = bool(_cf_landing_identities(channel, old_ref)) \
                and _cf_landing_identities(channel, new_ref) \
                != _cf_landing_identities(channel, old_ref)
        elif channel_name == "gcp":
            changed = _gcp_landing_identity(old_ref) \
                != _gcp_landing_identity(new_ref)
        if changed:
            try:
                if channel_name == "cloudflare":
                    channel.remove_recorded_landing(
                        ip, old_ref, entry_id=entry.id)
                else:
                    channel.unblock(ip, old_ref, entry_id=entry.id)
            except BlockError as exc:
                if channel_name == "cloudflare":
                    zones = CloudflareChannel._parse_ref(old_ref) \
                        + CloudflareChannel._parse_ref(new_ref)
                    seen, merged = set(), []
                    for zone in zones:
                        key = (zone.get("zone_id"),
                               zone.get("rule_ids"),
                               zone.get("rule_name"))
                        if key not in seen:
                            seen.add(key)
                            merged.append(zone)
                    partial = CloudflareChannel._ref(merged)
                else:
                    partial = new_ref
                raise BlockError(
                    f"已同步新封堵落点，但旧落点清理失败：{exc}；"
                    "台账已保留落点引用，请人工核对旧规则后解封"
                    "清理", partial_ref=partial) from exc
    return new_ref


def _block_ip_impl(db: Session, raw_ip, channels, duration_hours=None, source="manual",
             reason="", operator="", client: Optional[httpx.Client] = None,
             mode: str = "auto", domain: str = "", script_id=None,
             env_extra=None, auto_trigger: bool = False) -> list:
    """封一个 IP 到指定途径。返回每途径结果 dict 列表。

    domain 是攻击域名：CF 只封该域名对应 Zone 的安全规则，域名
    为空/未配置时 CF 落 pending/failed 并写明原因、不下发；GCP
    不受域名影响。mode=auto 立即调 API；mode=manual 只落 pending
    待确认记录，不调 API，台账页确认（可改选域名）后才执行。
    已 active 只续期（expires_at 取更晚者）；失败落 failed 行不抛
    异常，调用方据结果决定通知文案。白名单/内网直接 skipped。
    """
    ip = parse_ip(raw_ip)
    domain = normalize_domain(domain)
    skip = blockable_reason(db, raw_ip)
    if skip:
        logger.info("block skipped: %s", skip)
        return [{"ip": str(raw_ip), "channel": c, "status": "skipped",
                 "domain": domain, "message": skip} for c in channels]
    if auto_trigger:
        # 资产闸：资产外域名/资产未开自动封堵只告警不自动封；
        # 手动封堵（auto_trigger=False）不受资产限制。
        from app.services.whitelist_assets import (
            asset_auto_block_reason, discover_asset)
        # 新攻击域名自动识别进资产（待确认、自动封堵关），
        # 随后资产闸对它只告警不自动封
        discover_asset(db, domain)  # 事务由本层统一控制，不在此 commit
        # manual 模式只生成待确认记录、人工确认才封，不受资产闸限制
        asset_skip = (asset_auto_block_reason(db, domain)
                      if mode == "auto" else None)
        if asset_skip:
            db.commit()  # 只落自动识别的资产，不带其他业务数据
            logger.info("auto block skipped: %s", asset_skip)
            return [{"ip": str(raw_ip), "channel": c, "status": "skipped",
                     "domain": domain, "message": asset_skip}
                    for c in channels]
    ip_text = _normalized_ip_text(raw_ip)
    now = local_now()
    expires = now + timedelta(hours=float(duration_hours)) if duration_hours else None
    results = []
    for channel_name in channels:
        existing = _active_entry(db, ip_text, channel_name, domain, script_id)
        if existing and mode == "manual":
            results.append({"ip": ip_text, "channel": channel_name,
                            "domain": domain,
                            "status": "active", "message": "已在封堵中",
                            "entry_id": existing.id})
            continue
        if existing:
            # 永久封堵（expires_at=None）续期绝不降级为有限期；
            # 有限期可升级永久或取更晚者。
            if existing.expires_at is not None and (
                    expires is None or expires > existing.expires_at):
                existing.expires_at = expires
            existing.reason = reason or existing.reason
            if domain and not existing.domain:
                # 补域名会改 active_key，先查 pending 占位
                conflict = _pending_entry(
                    db, ip_text, channel_name, domain, script_id)
                if conflict is None:
                    existing.domain = domain
            # 续期只同步攻击域名对应 Zone（人工改动的规则自愈）
            message = ("已在封堵中（永久封堵，未降级为有限期）"
                       if existing.expires_at is None
                       else "已在封堵中，已续期")
            sync_failed = False
            try:
                if channel_name == "script":
                    # 脚本已 active 只续期不重跑（夜评 P1-18）：
                    # 封堵脚本未必幂等（加规则/发通知/计数类
                    # 副作用），重复命中无条件重跑会累积副作用；
                    # CF/GCP 同步是幂等自愈，脚本没有可同步的
                    # 外部规则状态，保留原 external_ref 即可。
                    message += "（脚本未重跑）"
                else:
                    # 改配置续期先迁移旧落点再同步新落点（P1-21），
                    # 不覆写 ref 留旧规则孤儿
                    ref = _renew_sync_channel(
                        db, existing, channel_name, client=client,
                        operator=operator, env_extra=env_extra,
                        domain=existing.domain or domain)
                    existing.external_ref = ref or existing.external_ref
                existing.error = ""
            except BlockError as exc:
                if getattr(exc, "partial_ref", ""):
                    existing.external_ref = exc.partial_ref
                existing.error = str(exc)
                sync_failed = True
                message = f"已续期，但同步封堵部分失败：{exc}"
                _audit(db, operator, "续期封堵", ip_text,
                       status="failure",
                       detail=f"channel={channel_name} error={exc}")
            existing_id = existing.id
            if not _safe_commit(db):
                message = ("台账冲突（同 IP+渠道已有 pending/active "
                           "记录占位），续期未落账，请到封堵列表核对")
                results.append({"ip": ip_text, "channel": channel_name,
                                "domain": domain, "status": "failed",
                                "message": message,
                                "entry_id": existing_id})
                continue
            # 同步失败 outcome 报 failed（晚间评审 P1-15，与
            # _renew_entry_impl 一致）：台账保持 active、到期照常
            # 延长，但外部规则可能已被人工删且重建失败，实际未封
            # 时不能让规则 success/TG 报「已封堵」。failed 进动作
            # 失败计数，规则状态降 partial。
            results.append({"ip": ip_text, "channel": channel_name,
                            "domain": domain,
                            "status": "failed" if sync_failed else "active",
                            "message": message,
                            "entry_id": existing_id})
            continue
        if mode == "manual":
            pending = _entry_query(
                db, ip_text, channel_name, "pending", domain, script_id).first()
            if pending:
                results.append({"ip": ip_text, "channel": channel_name,
                                "domain": domain,
                                "status": "pending", "message": "已有待确认记录",
                                "entry_id": pending.id})
                continue
            route_error = ""
            if channel_name == "cloudflare" and \
                    not normalize_domain(domain):
                route_error = cf_route_error(cf_zones(db), domain)
            entry = BlocklistEntry(
                ip=ip_text, channel=channel_name, domain=domain,
                source=source, reason=reason,
                blocked_at=None, expires_at=expires, status="pending",
                operator=operator, error=route_error,
                external_ref=(json.dumps({"script_id": script_id},
                                         ensure_ascii=False)
                              if channel_name == "script" else ""),
            )
            db.add(entry)
            _audit(db, operator, "待确认封堵", ip_text,
                   detail=f"channel={channel_name} source={source}")
            if not _safe_commit(db):
                # 并发已落 pending/active：复用已有记录，不 500
                conflict = _conflicting_entry(
                    db, ip_text, channel_name, domain, script_id)
                if conflict is not None:
                    results.append({
                        "ip": ip_text, "channel": channel_name,
                        "domain": domain, "status": conflict.status,
                        "message": (_pending_conflict_message(conflict)
                                    if conflict.status == "pending"
                                    else "已在封堵中"),
                        "entry_id": conflict.id})
                else:
                    results.append({
                        "ip": ip_text, "channel": channel_name,
                        "domain": domain, "status": "failed",
                        "message": "台账冲突，待确认记录未落账，请重试"})
                continue
            results.append({"ip": ip_text, "channel": channel_name,
                            "domain": domain, "status": "pending",
                            "message": route_error or "待人工确认封堵",
                            "entry_id": entry.id})
            continue
        pending = _pending_entry(
            db, ip_text, channel_name, domain, script_id)
        if pending is not None:
            # pending 占 active_key：先调外部再落 active 必撞
            # 唯一键（外部已封、台账 500）。不绕过人工确认、
            # 不重复下发，如实返回待确认状态。
            results.append({"ip": ip_text, "channel": channel_name,
                            "domain": domain, "status": "pending",
                            "message": _pending_conflict_message(pending),
                            "entry_id": pending.id})
            continue
        entry = BlocklistEntry(
            ip=ip_text, channel=channel_name, domain=domain,
            source=source, reason=reason,
            blocked_at=now, expires_at=expires, status="failed",
            operator=operator, error="",
            external_ref=(json.dumps({"script_id": script_id},
                                     ensure_ascii=False)
                          if channel_name == "script" else ""),
        )
        db.add(entry)
        db.commit()
        try:
            ref = get_channel(db, channel_name, client=client, script_id=script_id,
                            operator=operator, env_extra=env_extra).block(
                ip_text, domain=domain)
            entry.status = "active"
            entry.external_ref = ref or ""
            entry.error = ""
            _audit(db, operator, "封堵IP", ip_text,
                   detail=f"channel={channel_name} source={source}")
            entry_id = entry.id
            if not _safe_commit(db):
                # 预检后仍撞键（并发绕锁落 pending/active）：
                # 外部可能已封，台账冲突如实报错不 500；pending
                # 确认后可接管该外部封堵并解封。
                conflict = _conflicting_entry(
                    db, ip_text, channel_name, domain, script_id,
                    exclude_id=entry_id)
                hint = (f"已有{conflict.status}记录 #{conflict.id}，"
                        "请在封堵列表确认/核对该记录接管外部封堵"
                        if conflict is not None else "请到封堵列表核对")
                message = f"外部封堵可能已生效但台账冲突未落 active：{hint}"
                row = db.query(BlocklistEntry).get(entry_id)
                if row is not None:
                    row.error = message
                    _safe_commit(db)
                results.append({"ip": ip_text, "channel": channel_name,
                                "domain": domain, "status": "failed",
                                "message": message,
                                "entry_id": entry_id})
                continue
            results.append({"ip": ip_text, "channel": channel_name,
                            "domain": domain,
                            "status": "active",
                            "message": _block_success_message(channel_name, ref),
                            "entry_id": entry_id})
        except BlockError as exc:
            entry.error = str(exc)
            if getattr(exc, "partial_ref", ""):
                entry.external_ref = exc.partial_ref
            _audit(db, operator, "封堵IP", ip_text, status="failure",
                   detail=f"channel={channel_name} error={exc}")
            db.commit()
            results.append({"ip": ip_text, "channel": channel_name,
                            "domain": domain,
                            "status": "failed", "message": str(exc),
                            "entry_id": entry.id})
    return results


def _canonical_domains(domain="", domains=None) -> list:
    """封堵域名清单归一化：按主域名去重保序（www.a.com 与 a.com
    同一 Zone 只封一条），保留首个原始形态作台账 domain。"""
    from app.services.whitelist_assets import registrable_domain
    raw_list = list(domains) if domains else ([domain] if domain else [])
    out, seen = [], set()
    for raw in raw_list:
        host = normalize_domain(raw)
        if not host:
            continue
        key = registrable_domain(host) or host
        if key in seen:
            continue
        seen.add(key)
        out.append(host)
    return out


def block_ip(db: Session, raw_ip, channels, duration_hours=None, source="manual",
             reason="", operator="", client: Optional[httpx.Client] = None,
             mode: str = "auto", domain: str = "", domains=None,
             script_id=None, env_extra=None,
             auto_trigger: bool = False) -> list:
    """封堵入口：同 IP+渠道并发串行化后执行。

    多域名（domains）：CF 逐域名下发、封堵列表每域名一条记录
    分别成败，资产闸逐域名判断；GCP/脚本 IP 级只一条（任一域名
    资产放行即封，全部待确认/资产外才跳过）。白名单 IP 级优先。
    """
    from contextlib import ExitStack
    domain_list = _canonical_domains(domain, domains)
    # 渠道去重保序：重复渠道（尤其 script）不重复执行（P1-17）
    channels = list(dict.fromkeys(channels or []))
    # 关联落库：封堵涉及的域名都记进 IP↔域名关联（次数不累加，
    # 攻击次数以地址写入为准）
    if domain_list:
        try:
            from app.services.address_domains import upsert_address_domain
            with db.begin_nested():
                for d in domain_list:
                    upsert_address_domain(
                        db, _normalized_ip_text(raw_ip), d)
            # 不抢调用方事务，随封堵落账一并提交
        except Exception:
            logger.warning("address-domain assoc on block failed",
                           exc_info=True)
    def _one(channel_name, domain_value):
        """单渠道单域名执行，异常只落该条 failed（P1-10：
        多域名/多渠道中途异常不丢已成功结果、不合成全 failed
        与台账 active 不一致）。锁等待超时等 BlockError 同样
        逐条明示，其余域名/渠道继续。"""
        try:
            with _block_lock(db, str(raw_ip), channel_name,
                             domain_value, script_id):
                return _block_ip_impl(
                    db, raw_ip, [channel_name],
                    duration_hours=duration_hours, source=source,
                    reason=reason, operator=operator, client=client,
                    mode=mode, domain=domain_value,
                    script_id=script_id, env_extra=env_extra,
                    auto_trigger=auto_trigger)
        except Exception as exc:
            logger.warning(
                "block %s channel=%s domain=%s failed", raw_ip,
                channel_name, domain_value, exc_info=True)
            try:
                db.rollback()
            except Exception:
                pass
            return [{"ip": _normalized_ip_text(raw_ip),
                     "channel": channel_name, "domain": domain_value,
                     "status": "failed",
                     "message": f"封堵失败：{exc}"}]

    if len(domain_list) <= 1:
        single = domain_list[0] if domain_list else normalize_domain(domain)
        results = []
        for channel_name in channels:
            results.extend(_one(channel_name, single))
        return results
    results = []
    cf_channels = [c for c in channels if c == "cloudflare"]
    ip_channels = [c for c in channels if c != "cloudflare"]
    for d in domain_list:
        if not cf_channels:
            break
        results.extend(_one("cloudflare", d))
    if ip_channels:
        # IP 级渠道选资产放行的域名作代表；全不放行时用第一个，
        # 由 _block_ip_impl 的资产闸统一跳过并写明原因
        representative = domain_list[0]
        if auto_trigger and mode == "auto":
            from app.services.whitelist_assets import (
                asset_auto_block_reason, discover_asset)
            for d in domain_list:
                discover_asset(db, d)
            db.commit()
            for d in domain_list:
                if asset_auto_block_reason(db, d) is None:
                    representative = d
                    break
        for channel_name in ip_channels:
            results.extend(_one(channel_name, representative))
    return results

BATCH_BLOCK_LIMIT = 100


def _merge_batch_targets(targets):
    """批量目标合并：同 IP（归一化）重复出现合并域名只封一次，
    返回 [(ip, [domains])] 保序。进度总数以合并后为准。"""
    merged, order = {}, []
    for t in targets or []:
        ip = str((t or {}).get("ip") or "").strip()
        if not ip:
            continue
        key = _normalized_ip_text(ip)
        domains = _canonical_domains(
            (t or {}).get("domain") or "", (t or {}).get("domains") or None)
        if key not in merged:
            merged[key] = (ip, [])
            order.append(key)
        for d in domains:
            if d not in merged[key][1]:
                merged[key][1].append(d)
    return [merged[k] for k in order]


def block_ips_batch(db: Session, targets, channels, duration_hours=None,
                    source="manual", reason="", operator="",
                    client: Optional[httpx.Client] = None,
                    script_id=None, progress_callback=None,
                    should_cancel=None, resume_from=0,
                    prior_results=None) -> list:
    """批量封堵多个 IP：逐 IP 复用 block_ip 语义。

    targets=[{ip, domain, domains}]；同 IP 重复出现合并其域名后
    只封一次。CF 逐 IP 逐关联域名下发、每域名一条结果/台账；
    GCP/脚本逐 IP 一条。白名单/内网由 block_ip 返回 skipped
    明示原因；单个 IP 抛错只落该 IP 的 failed 行，不中断其余
    IP（部分失败逐条可见，不假成功）。progress_callback
    (completed, total, results) 每 IP 回报；should_cancel()
    为真时剩余 IP 不下发直接返回已完成部分。
    """
    channels = list(dict.fromkeys(
        c for c in (channels or []) if c in CHANNELS))
    merged = _merge_batch_targets(targets)
    # 恢复续跑（P1-7）：已完成 IP 的逐条结果保留，只执行剩余
    # 目标，不整批重跑重复下发脚本/续期。
    resume_from = max(0, min(int(resume_from or 0), len(merged)))
    results = list(prior_results or [])
    with _cf_batch_read_cache():
        return _block_ips_batch_loop(
            db, merged, channels, duration_hours=duration_hours,
            source=source, reason=reason, operator=operator,
            client=client, script_id=script_id,
            progress_callback=progress_callback,
            should_cancel=should_cancel, resume_from=resume_from,
            results=results)


def _block_ips_batch_loop(db, merged, channels, duration_hours=None,
                          source="manual", reason="", operator="",
                          client=None, script_id=None,
                          progress_callback=None, should_cancel=None,
                          resume_from=0, results=None) -> list:
    results = list(results or [])
    for index in range(resume_from, len(merged)):
        ip, domains = merged[index]
        # 取消检查在每个 IP 之间（P1-19）：已取消则剩余 IP
        # 不再下发，当前 IP 不中断（防外部已下发台账未落）。
        if should_cancel is not None and should_cancel():
            break
        try:
            results.extend(block_ip(
                db, ip, channels, duration_hours=duration_hours,
                source=source, reason=reason, operator=operator,
                client=client, domain=domains[0] if domains else "",
                domains=domains or None, script_id=script_id))
        except Exception as exc:  # 单 IP 异常不拖垮整批
            logger.warning("batch block failed for %s", ip, exc_info=True)
            try:
                db.rollback()
            except Exception:
                pass
            for channel_name in channels:
                if channel_name == "cloudflare" and domains:
                    for d in domains:
                        results.append({
                            "ip": ip, "channel": channel_name,
                            "domain": d, "status": "failed",
                            "message": f"批量封堵该 IP 失败：{exc}"})
                else:
                    results.append({
                        "ip": ip, "channel": channel_name,
                        "domain": domains[0] if domains else "",
                        "status": "failed",
                        "message": f"批量封堵该 IP 失败：{exc}"})
        if progress_callback is not None:
            try:
                progress_callback(index + 1, len(merged), list(results))
            except Exception:
                # 进度回写失败（fencing 失效/DB 抖动）不中断
                # 已在执行的封堵语义：should_cancel 下一轮会
                # 因 fencing 失效停下，收尾 CAS 不覆盖新 worker。
                logger.warning("batch progress callback failed",
                               exc_info=True)
    return results


# ── 批量封堵异步任务（评审 P1-16/19 + 晚评审 P1-7/8/12） ──────────
# 提交落 block_batch_jobs + 后台线程执行，前端轮询进度/逐条结果；
# 幂等键同键返回原任务；取消在 IP 之间检查。
# 恢复：调度器每分钟 + web 启动 + 列表/查询时清扫——queued 重新
# 派发（关浏览器/进程重启不再永不执行），running lease 过期原子
# 重排队续跑剩余 IP（已完成结果保留，不整批重跑）。
# Fencing：认领写 worker_token 并递增 generation，进度/心跳/收尾
# 全部 CAS (status=running, worker_token, generation)；取消走
# CAS queued→cancelled / running 置 cancel_requested。旧 worker
# （lease 过期被接管、已取消、已收尾）写入一律失效。
# 全局限流：单用户 2 + 全局 queued/running 上限 + 全局同时
# running 上限（认领闸），防多用户批量占满线程/连接池。

MAX_ACTIVE_BATCH_JOBS_PER_USER = 2
MAX_ACTIVE_BATCH_JOBS_GLOBAL = 8
MAX_RUNNING_BATCH_JOBS_GLOBAL = 2
_BATCH_JOB_LOCAL = set()          # 本进程已派发（排队/运行）的 job_key
_BATCH_JOB_LOCAL_LOCK = threading.Lock()
# lease：worker 心跳线程每 lease/3 刷新；过期判定 worker 已死
# （进程重启/线程丢失），清扫重排队。单 IP 长耗时（GCP 轮询
# 180s、脚本）靠心跳续租，不误杀。存量行 lease 为空时按
# updated_at + BATCH_JOB_STALE_SECONDS 兜底判过期。
BATCH_JOB_LEASE_SECONDS = 90
BATCH_JOB_STALE_SECONDS = 300


def _batch_payload_hash(payload) -> str:
    return hashlib.sha256(json.dumps(
        payload, ensure_ascii=False, sort_keys=True).encode()).hexdigest()


def batch_job_state(job: BlockBatchJob, include_results=True) -> dict:
    """任务对外状态：进度 + 逐条结果 + 汇总（列表可省略 results）。"""
    try:
        results = json.loads(job.results or "[]")
    except ValueError:
        results = []
    if not isinstance(results, list):
        results = []
    summary = {s: sum(1 for r in results
                       if isinstance(r, dict) and r.get("status") == s)
               for s in ("active", "pending", "failed", "skipped")}
    # 目标 IP 列表外层直接展示：从 payload 取全部目标（排队/
    # 运行中 results 还没逐条落时也能看到 IP），payload 损坏
    # 或存量无 payload 时退到 results 里的 IP 保序去重。
    try:
        payload = json.loads(job.payload or "{}")
    except ValueError:
        payload = {}
    ips = [ip for ip, _domains in _merge_batch_targets(
        payload.get("targets") if isinstance(payload, dict) else None)]
    if not ips:
        seen = set()
        for r in results:
            ip = str(r.get("ip") or "").strip() if isinstance(r, dict) else ""
            if ip and ip not in seen:
                seen.add(ip)
                ips.append(ip)
    total = job.total_targets or 0
    completed = job.completed_targets or 0
    return {
        "job_id": job.job_key,
        "status": job.status,
        "total_targets": total,
        "target_count": total,
        "completed_targets": completed,
        "progress_percent": (round(completed * 100 / total)
                             if total else 100),
        "cancel_requested": bool(job.cancel_requested),
        "ips": ips,
        "results": results if include_results else [],
        "summary": summary,
        "error": job.error or "",
        "operator": job.operator or "",
        "generation": getattr(job, "generation", 0) or 0,
        "created_at": _fmt_dt(job.created_at),
        "started_at": _fmt_dt(job.started_at),
        "finished_at": _fmt_dt(job.finished_at),
        "updated_at": _fmt_dt(job.updated_at),
    }


def _dispatch_batch_job(job_key, session_factory) -> bool:
    """后台线程派发（测试可 monkeypatch 为同步/捕获）。

    线程启动抛错不毒化本进程集合（P1-7）：移除登记并返回
    False，任务保持 queued 由恢复清扫再派发。"""
    with _BATCH_JOB_LOCAL_LOCK:
        if job_key in _BATCH_JOB_LOCAL:
            return False
        _BATCH_JOB_LOCAL.add(job_key)
    try:
        thread = threading.Thread(
            target=_run_batch_job_guarded,
            args=(job_key, session_factory),
            name=f"block-batch-{job_key[:8]}", daemon=True)
        thread.start()
    except Exception:
        with _BATCH_JOB_LOCAL_LOCK:
            _BATCH_JOB_LOCAL.discard(job_key)
        logger.exception(
            "dispatch block batch job %s failed; stays queued "
            "for recovery sweep", job_key)
        return False
    return True


def _run_batch_job_guarded(job_key, session_factory):
    try:
        run_batch_job(job_key, session_factory)
    except Exception:
        logger.exception("block batch job %s crashed", job_key)
    finally:
        with _BATCH_JOB_LOCAL_LOCK:
            _BATCH_JOB_LOCAL.discard(job_key)


def _job_lease_expired(job, now=None) -> bool:
    now = now or local_now()
    lease = getattr(job, "lease_expires_at", None)
    if lease is not None:
        return lease <= now
    # 存量行无 lease：updated_at 长时间未刷新判过期
    return bool(job.updated_at) and (
        now - job.updated_at).total_seconds() > BATCH_JOB_STALE_SECONDS


def _recover_stale_running(db, job) -> bool:
    """lease 过期的 running 原子重排队（或已请求取消则 cancelled）。

    CAS 条件带旧 generation+worker_token：两个清扫并发只有一个
    成功；generation 递增使旧 worker 后续写入全部 fencing 失效。
    返回是否已恢复（状态已变）。"""
    now = local_now()
    if job.status != "running" or not _job_lease_expired(job, now):
        return False
    generation = getattr(job, "generation", 0) or 0
    token = getattr(job, "worker_token", "") or ""
    if job.cancel_requested:
        values = {
            "status": "cancelled", "worker_token": "",
            "generation": generation + 1, "lease_expires_at": None,
            "finished_at": now, "updated_at": now,
            "error": (f"已取消：完成 {job.completed_targets or 0}/"
                      f"{job.total_targets or 0} 个 IP，剩余未下发"
                      "（worker 中断后清扫确认取消）"),
        }
    else:
        values = {
            "status": "queued", "worker_token": "",
            "generation": generation + 1, "lease_expires_at": None,
            "updated_at": now,
            "error": ("任务中断（进程重启或 worker 丢失），已由"
                      "恢复清扫重排队续跑剩余 IP；已完成部分以"
                      "封堵列表台账为准"),
        }
    updated = db.query(BlockBatchJob).filter(
        BlockBatchJob.job_key == job.job_key,
        BlockBatchJob.status == "running",
        BlockBatchJob.generation == generation,
        BlockBatchJob.worker_token == token,
    ).update(values, synchronize_session=False)
    db.commit()
    if updated:
        db.expire_all()
    return bool(updated)


def recover_batch_jobs(db, session_factory=None, limit=20) -> dict:
    """恢复清扫（P1-7）：stale running 重排队 + queued 派发。

    调度器每分钟、web 启动、任务列表/查询时调用；不依赖属主
    轮询，关浏览器后任务照常执行/回收，不永久占限流名额。
    派发数有上限，认领闸再限全局 running，防清扫瞬间线程风暴。
    """
    if session_factory is None:
        from sqlalchemy.orm import sessionmaker
        session_factory = sessionmaker(
            autocommit=False, autoflush=False, bind=db.get_bind())
    now = local_now()
    recovered = dispatched = 0
    stale = db.query(BlockBatchJob).filter(
        BlockBatchJob.status == "running").order_by(
        BlockBatchJob.id.asc()).limit(limit).all()
    for job in stale:
        if _job_lease_expired(job, now) and _recover_stale_running(db, job):
            recovered += 1
    queued = db.query(BlockBatchJob).filter(
        BlockBatchJob.status == "queued",
        BlockBatchJob.cancel_requested.is_(False)).order_by(
        BlockBatchJob.id.asc()).limit(limit).all()
    # cancel_requested 的 queued（竞态残留）直接收尾 cancelled
    cancelled_queued = db.query(BlockBatchJob).filter(
        BlockBatchJob.status == "queued",
        BlockBatchJob.cancel_requested.is_(True)).all()
    for job in cancelled_queued:
        updated = db.query(BlockBatchJob).filter(
            BlockBatchJob.job_key == job.job_key,
            BlockBatchJob.status == "queued",
            BlockBatchJob.cancel_requested.is_(True),
        ).update({"status": "cancelled", "finished_at": now,
                  "updated_at": now,
                  "error": "排队中已取消，未执行任何封堵"},
                 synchronize_session=False)
        db.commit()
        recovered += int(bool(updated))
    for job in queued:
        if dispatched >= MAX_ACTIVE_BATCH_JOBS_GLOBAL:
            break
        if _dispatch_batch_job(job.job_key, session_factory):
            dispatched += 1
    if recovered or dispatched:
        logger.info(
            "batch job recovery sweep: recovered=%s dispatched=%s",
            recovered, dispatched)
    return {"recovered": recovered, "dispatched": dispatched}


def _reap_stale_batch_jobs(db, operator=None):
    """兼容旧调用：恢复 stale running（不再标 failed 丢任务）。"""
    q = db.query(BlockBatchJob).filter(
        BlockBatchJob.status == "running")
    if operator:
        q = q.filter(BlockBatchJob.operator == operator)
    for job in q.all():
        if _job_lease_expired(job):
            _recover_stale_running(db, job)


def submit_batch_job(db, payload, operator, session_factory=None):
    """提交批量任务。返回 (job, created)。

    幂等：同 operator+idempotency_key 已存在则返回原任务不
    重复执行（queued 原任务顺带重新派发，响应丢失后同键
    重提即可恢复轮询）；同键但 payload 不同抛 BlockError。
    限流：单用户 + 全局 queued/running 上限（API 429）。
    检查+落表在全局提交锁内，防并发绕过限流/幂等。
    """
    from sqlalchemy.orm import sessionmaker
    if session_factory is None:
        session_factory = sessionmaker(
            autocommit=False, autoflush=False, bind=db.get_bind())
    idem = (payload.get("idempotency_key") or "").strip() or None
    payload_hash = _batch_payload_hash(
        {k: v for k, v in payload.items() if k != "idempotency_key"})
    total = len(_merge_batch_targets(payload.get("targets")))
    with _cross_process_lock(db, "batch-submit:global"):
        job, created = None, False
        if idem:
            existing = db.query(BlockBatchJob).filter(
                BlockBatchJob.operator == operator,
                BlockBatchJob.idempotency_key == idem).populate_existing(
                ).first()
            if existing is not None:
                if existing.payload_hash != payload_hash:
                    raise BlockError(
                        "幂等键已被另一批量封堵请求使用且内容不同，"
                        "未重复执行；请换幂等键重新提交")
                job, created = existing, False
        if job is None:
            _reap_stale_batch_jobs(db)
            active_user = db.query(BlockBatchJob).filter(
                BlockBatchJob.operator == operator,
                BlockBatchJob.status.in_(("queued", "running"))).count()
            if active_user >= MAX_ACTIVE_BATCH_JOBS_PER_USER:
                raise BlockError(
                    f"已有 {active_user} 个批量封堵任务排队/运行中"
                    f"（单用户上限 {MAX_ACTIVE_BATCH_JOBS_PER_USER}），"
                    "请等其完成或取消后再提交（未执行本次提交）")
            active_global = db.query(BlockBatchJob).filter(
                BlockBatchJob.status.in_(("queued", "running"))).count()
            if active_global >= MAX_ACTIVE_BATCH_JOBS_GLOBAL:
                raise BlockError(
                    f"全局已有 {active_global} 个批量封堵任务排队/"
                    f"运行中（全局上限 {MAX_ACTIVE_BATCH_JOBS_GLOBAL}），"
                    "请等其完成或取消后再提交（未执行本次提交）")
            job = BlockBatchJob(
                job_key=uuid.uuid4().hex,
                idempotency_key=idem,
                payload_hash=payload_hash,
                operator=operator,
                status="queued",
                total_targets=total,
                completed_targets=0,
                payload=json.dumps(payload, ensure_ascii=False),
                results="[]",
                worker_token="", generation=0,
            )
            db.add(job)
            try:
                db.commit()
            except IntegrityError:
                db.rollback()
                existing = db.query(BlockBatchJob).filter(
                    BlockBatchJob.operator == operator,
                    BlockBatchJob.idempotency_key == idem).first() \
                    if idem else None
                if existing is None:
                    raise
                job, created = existing, False
            else:
                created = True
    # 新任务派发；幂等重提的 queued 原任务也重新派发（原派发
    # 可能随进程重启丢失），认领 CAS 防重复执行。
    with _BATCH_JOB_LOCAL_LOCK:
        locally_dispatched = job.job_key in _BATCH_JOB_LOCAL
    # 幂等重提的原任务若刚提交（派发大概率在途）不重复派发；
    # 超过 30s 仍 queued 说明原派发已随进程丢失，重新派发。
    stale_queued = job.updated_at is None or (
        local_now() - job.updated_at).total_seconds() > 30
    if job.status == "queued" and not job.cancel_requested \
            and (created or (not locally_dispatched and stale_queued)):
        _dispatch_batch_job(job.job_key, session_factory)
    elif job.status == "running" and _job_lease_expired(job):
        if _recover_stale_running(db, job):
            db.refresh(job)
            if job.status == "queued":
                _dispatch_batch_job(job.job_key, session_factory)
    return job, created


def _claim_batch_job(db, job_key):
    """原子认领 queued→running（全局 running 上限闸内）。

    返回 (job, worker_token, generation)；认领失败/全局 running
    已满返回 (None, "", 0)，任务保持 queued 等清扫再派发。
    认领锁只罩计数+更新短事务，不罩执行。"""
    token = uuid.uuid4().hex
    now = local_now()
    with _cross_process_lock(db, "batch-claim:global"):
        running = db.query(BlockBatchJob).filter(
            BlockBatchJob.status == "running",
            BlockBatchJob.lease_expires_at.isnot(None),
            BlockBatchJob.lease_expires_at > now).count()
        # 存量无 lease 的 running 按 updated_at 新鲜度计数
        legacy = db.query(BlockBatchJob).filter(
            BlockBatchJob.status == "running",
            BlockBatchJob.lease_expires_at.is_(None)).all()
        running += sum(1 for j in legacy if not _job_lease_expired(j, now))
        if running >= MAX_RUNNING_BATCH_JOBS_GLOBAL:
            return None, "", 0
        job = db.query(BlockBatchJob).filter(
            BlockBatchJob.job_key == job_key).populate_existing().first()
        if job is None or job.status != "queued" or job.cancel_requested:
            return None, "", 0
        generation = (getattr(job, "generation", 0) or 0) + 1
        claimed = db.query(BlockBatchJob).filter(
            BlockBatchJob.job_key == job_key,
            BlockBatchJob.status == "queued",
            BlockBatchJob.cancel_requested.is_(False),
            BlockBatchJob.generation == generation - 1,
        ).update({
            "status": "running", "worker_token": token,
            "generation": generation,
            "lease_expires_at": now + timedelta(
                seconds=BATCH_JOB_LEASE_SECONDS),
            "started_at": job.started_at or now,
            "updated_at": now,
        }, synchronize_session=False)
        db.commit()
        if not claimed:
            return None, "", 0
        db.expire_all()
        job = db.query(BlockBatchJob).filter(
            BlockBatchJob.job_key == job_key).first()
        return job, token, generation


def _batch_cas_update(db, job_key, token, generation, values) -> bool:
    """worker 写入 fencing：仅当前代际 running 可写（P1-8）。"""
    values = {**values, "updated_at": local_now()}
    updated = db.query(BlockBatchJob).filter(
        BlockBatchJob.job_key == job_key,
        BlockBatchJob.status == "running",
        BlockBatchJob.worker_token == token,
        BlockBatchJob.generation == generation,
    ).update(values, synchronize_session=False)
    db.commit()
    return bool(updated)


def run_batch_job(job_key, session_factory):
    """worker：认领后逐 IP 执行，进度/收尾 CAS+fencing。

    续跑：completed_targets/results 已落库的 IP 不重跑。
    心跳线程续 lease；lease 被清扫接管后本 worker 进度/收尾
    CAS 全部失效，should_cancel 亦停下剩余 IP。"""
    db = session_factory()
    heartbeat_stop = threading.Event()
    heartbeat_thread = None
    claimed_job = False
    try:
        job, token, generation = _claim_batch_job(db, job_key)
        if job is None:
            return
        claimed_job = True
        try:
            payload = json.loads(job.payload or "{}")
        except ValueError:
            payload = {}
        try:
            prior_results = json.loads(job.results or "[]")
        except ValueError:
            prior_results = []
        if not isinstance(prior_results, list):
            prior_results = []
        resume_from = job.completed_targets or 0
        total_targets = job.total_targets or 0
        operator = job.operator
        fenced = {"lost": False}

        def _heartbeat():
            interval = max(5.0, BATCH_JOB_LEASE_SECONDS / 3)
            while not heartbeat_stop.wait(interval):
                hb_db = session_factory()
                try:
                    ok = _batch_cas_update(
                        hb_db, job_key, token, generation, {
                            "lease_expires_at": local_now() + timedelta(
                                seconds=BATCH_JOB_LEASE_SECONDS)})
                    if not ok:
                        fenced["lost"] = True
                        return
                except Exception:
                    logger.warning(
                        "batch job %s heartbeat failed", job_key,
                        exc_info=True)
                finally:
                    hb_db.close()

        heartbeat_thread = threading.Thread(
            target=_heartbeat, name=f"block-batch-hb-{job_key[:8]}",
            daemon=True)
        heartbeat_thread.start()

        def _progress(completed, total, results):
            ok = _batch_cas_update(db, job_key, token, generation, {
                "completed_targets": completed,
                "total_targets": total,
                "results": json.dumps(results, ensure_ascii=False),
                "lease_expires_at": local_now() + timedelta(
                    seconds=BATCH_JOB_LEASE_SECONDS),
            })
            if not ok:
                fenced["lost"] = True
                raise BlockError("批量任务已被恢复接管，本 worker 停止写入")

        def _should_cancel():
            if fenced["lost"]:
                return True
            row = db.query(
                BlockBatchJob.status, BlockBatchJob.cancel_requested,
                BlockBatchJob.worker_token, BlockBatchJob.generation,
            ).filter(BlockBatchJob.job_key == job_key).first()
            if row is None or row[0] != "running" or row[2] != token \
                    or row[3] != generation:
                fenced["lost"] = True
                return True
            return bool(row[1])

        try:
            results = block_ips_batch(
                db, payload.get("targets") or [],
                payload.get("channels") or [],
                duration_hours=payload.get("duration_hours"),
                source="manual",
                reason=payload.get("reason") or "页面批量封禁",
                operator=operator,
                script_id=payload.get("script_id"),
                progress_callback=_progress,
                should_cancel=_should_cancel,
                resume_from=resume_from,
                prior_results=prior_results)
        except Exception as exc:
            db.rollback()
            _batch_cas_update(db, job_key, token, generation, {
                "status": "failed", "worker_token": "",
                "lease_expires_at": None,
                "error": f"批量封堵任务执行失败：{exc}",
                "finished_at": local_now(),
            })
            logger.exception("block batch job %s failed", job_key)
            return
        if fenced["lost"]:
            logger.warning(
                "batch job %s worker fenced out; final write skipped",
                job_key)
            return
        # 收尾前以库内 completed 为准（进度 CAS 已落），取消且
        # 未完成才 cancelled；全部完成即使 cancel_requested
        # 迟到也 succeeded（已全部下发不能谎报取消）。
        row = db.query(
            BlockBatchJob.completed_targets, BlockBatchJob.total_targets,
            BlockBatchJob.cancel_requested,
        ).filter(BlockBatchJob.job_key == job_key).first()
        completed = row[0] if row else resume_from
        total = row[1] if row else total_targets
        cancelled = bool(row and row[2]) and completed < total
        _batch_cas_update(db, job_key, token, generation, {
            "status": "cancelled" if cancelled else "succeeded",
            "worker_token": "", "lease_expires_at": None,
            "results": json.dumps(results, ensure_ascii=False),
            "error": (f"已取消：完成 {completed}/{total} 个 IP，"
                      "剩余未下发" if cancelled else ""),
            "finished_at": local_now(),
        })
    finally:
        heartbeat_stop.set()
        if heartbeat_thread is not None:
            heartbeat_thread.join(timeout=2)
        if claimed_job:
            # 本任务释放全局 running 名额后立即清扫派发下一批
            # queued，不等调度器下一分钟（P1-7）。
            try:
                recover_batch_jobs(db, session_factory)
            except Exception:
                logger.warning(
                    "batch recovery after job %s failed", job_key,
                    exc_info=True)
        db.close()


def _batch_job_query(db, job_key, operator, allow_all=False):
    q = db.query(BlockBatchJob).filter(
        BlockBatchJob.job_key == job_key)
    if not allow_all:
        q = q.filter(BlockBatchJob.operator == operator)
    return q.populate_existing().first()


def get_batch_job(db, job_key, operator, session_factory=None,
                  allow_all=False):
    """查任务（本人或管理员）。queued 重新派发、stale running
    恢复重排队——查询即触发恢复，不假装执行中（P1-7）。"""
    job = _batch_job_query(db, job_key, operator, allow_all)
    if job is None:
        return None
    if session_factory is not None:
        if job.status == "running" and _job_lease_expired(job):
            _recover_stale_running(db, job)
            job = _batch_job_query(db, job_key, operator, allow_all)
        if job is not None and job.status == "queued" \
                and not job.cancel_requested:
            _dispatch_batch_job(job.job_key, session_factory)
    return job


def list_batch_jobs(db, operator, session_factory=None,
                    allow_all=False, limit=50):
    """任务列表（P1-7 入口）：本人任务，管理员看全部。

    列表前先清扫恢复，关浏览器丢的任务在这里可见可取消。"""
    if session_factory is not None:
        try:
            recover_batch_jobs(db, session_factory)
        except Exception:
            logger.warning("batch recovery sweep on list failed",
                           exc_info=True)
            db.rollback()
    q = db.query(BlockBatchJob)
    if not allow_all:
        q = q.filter(BlockBatchJob.operator == operator)
    return (q.populate_existing().order_by(BlockBatchJob.id.desc())
            .limit(max(1, min(int(limit or 50), 100))).all())


def cancel_batch_job(db, job_key, operator, allow_all=False):
    """取消任务（CAS，P1-8）：queued 原子 cancelled 不执行；
    running 只置 cancel_requested，worker 在 IP 之间停下，
    绝不把已认领 running 覆写 cancelled 谎报未执行。
    已终态原样返回。"""
    job = _batch_job_query(db, job_key, operator, allow_all)
    if job is None:
        return None
    now = local_now()
    updated = db.query(BlockBatchJob).filter(
        BlockBatchJob.job_key == job_key,
        BlockBatchJob.status == "queued",
    ).update({
        "status": "cancelled", "cancel_requested": True,
        "worker_token": "", "lease_expires_at": None,
        "error": "排队中已取消，未执行任何封堵",
        "finished_at": now, "updated_at": now,
    }, synchronize_session=False)
    db.commit()
    if not updated:
        db.query(BlockBatchJob).filter(
            BlockBatchJob.job_key == job_key,
            BlockBatchJob.status == "running",
        ).update({"cancel_requested": True, "updated_at": now},
                 synchronize_session=False)
        db.commit()
    db.expire_all()
    return _batch_job_query(db, job_key, operator, allow_all)


def _unblock_entry_impl(db: Session, entry: BlocklistEntry, operator="",
                  client: Optional[httpx.Client] = None,
                  final_status="removed") -> dict:
    """解封一条台账。失败保留原状态 + error，不假成功。

    状态门（评审 P1-14）：只有 active 才调外部解封。pending/
    failed/rejected 从未（完整）生效，外部解封会扫描删掉同 IP
    另一条 active 台账的规则造成假封堵——只改台账状态并明示
    未调用外部。active 但 external_ref 空同样不扫描删除，
    保持 active 标异常待人工核对落点。"""
    if entry.status in ("removed", "expired"):
        return {"entry_id": entry.id, "status": entry.status, "message": "已解封"}
    if entry.status == "failed" and entry.channel in (
            "cloudflare", "gcp") and (entry.external_ref or "").strip():
        # partial_ref 台账（P1-10）：CF 分片部分落/GCP Operation
        # 超时迟到生效时外部可能已封。解封必须按 partial_ref
        # 真正摘外部，不能判「未生效」转 removed 让外部 IP
        # 无人摘除失去 retry。摘除失败保持 failed 可重试解封。
        try:
            get_channel(db, entry.channel, client=client).unblock(
                entry.ip, entry.external_ref or "",
                domain=entry.domain or "", entry_id=entry.id)
        except BlockError as exc:
            if getattr(exc, "partial_ref", ""):
                entry.external_ref = exc.partial_ref
            entry.error = f"部分封堵解封失败：{exc}"
            if getattr(exc, "ownership_conflict", False):
                entry.verify_status = "abnormal"
                entry.verify_error = str(exc)
                entry.last_checked_at = local_now()
            _audit(db, operator, "解封IP", entry.ip, status="failure",
                   detail=f"channel={entry.channel} failed-partial "
                          f"error={exc}")
            db.commit()
            return {"entry_id": entry.id, "status": "failed",
                    "message": entry.error, "external_unblock": False}
        entry.status = "removed"
        entry.error = ""
        _audit(db, operator, "解封IP", entry.ip,
               detail=f"channel={entry.channel} failed-partial 已摘外部")
        db.commit()
        return {"entry_id": entry.id, "status": "removed",
                "message": "部分封堵已按台账引用摘除外部规则，台账已解封",
                "external_unblock": True}
    if entry.status in ("pending", "failed", "rejected"):
        original = entry.status
        entry.status = "rejected" if original in (
            "pending", "rejected") else "removed"
        partial = bool((entry.external_ref or "").strip()) and (
            entry.channel != "script" or original == "failed")
        message = (
            f"该记录原状态为 {original}、未生效，未调用外部解封，"
            f"仅将台账标记为 {entry.status}"
            + ("；台账留有部分外部引用/脚本可能已部分执行，"
               "如外部可能已部分下发请人工核对" if partial else ""))
        entry.error = message
        _audit(db, operator, "解封IP", entry.ip,
               detail=f"channel={entry.channel} status={original}"
                      f"->{entry.status} 未调用外部解封")
        db.commit()
        return {"entry_id": entry.id, "status": entry.status,
                "message": message, "external_unblock": False}
    if entry.status != "active":
        return {"entry_id": entry.id, "status": entry.status,
                "message": f"未知台账状态 {entry.status}，拒绝解封",
                "external_unblock": False}
    if entry.channel in ("cloudflare", "gcp") and \
            not (entry.external_ref or "").strip():
        message = ("台账 external_ref 为空，无法确认外部封堵落点，"
                   "未扫描删除任何规则（防误删其他台账的封堵），"
                   "台账保持封堵中，请人工核对外部规则后处理")
        entry.error = message
        entry.verify_status = "abnormal"
        entry.verify_error = message
        entry.last_checked_at = local_now()
        _audit(db, operator, "解封IP", entry.ip, status="failure",
               detail=f"channel={entry.channel} external_ref 为空拒绝解封")
        db.commit()
        return {"entry_id": entry.id, "status": entry.status,
                "message": message, "external_unblock": False}
    if entry.channel == "script":
        # 脚本无自动解封语义：只标记状态，明确提示需人工/脚本解封
        entry.status = final_status
        entry.error = "脚本渠道无自动解封语义，已标记到期/解封，需人工或解封脚本处理"
        _audit(db, operator, "解封IP", entry.ip,
               detail=f"channel=script status={final_status} 需人工解封")
        db.commit()
        return {"entry_id": entry.id, "status": final_status,
                "message": entry.error}
    try:
        get_channel(db, entry.channel, client=client).unblock(
            entry.ip, entry.external_ref or "", domain=entry.domain or "",
            entry_id=entry.id)
    except BlockError as exc:
        entry.error = str(exc)
        if getattr(exc, "partial_ref", ""):
            entry.external_ref = exc.partial_ref
        if getattr(exc, "ownership_conflict", False):
            # 所有权核验不过：台账标异常留痕（页面 verify_status
            # 可见），保持 active 待人工核对，不假装已解、也不
            # 靠调度器反复盲删。
            entry.verify_status = "abnormal"
            entry.verify_error = str(exc)
            entry.last_checked_at = local_now()
        _audit(db, operator, "解封IP", entry.ip, status="failure",
               detail=f"channel={entry.channel} error={exc}")
        db.commit()
        return {"entry_id": entry.id, "status": entry.status, "message": str(exc)}
    entry.status = final_status
    entry.error = ""
    if entry.verify_status == "abnormal":
        entry.verify_status = ""
        entry.verify_error = ""
    _audit(db, operator, "解封IP", entry.ip,
           detail=f"channel={entry.channel} status={final_status}")
    db.commit()
    return {"entry_id": entry.id, "status": final_status, "message": "解封成功"}


def _retry_entry_impl(db: Session, entry: BlocklistEntry, operator="",
                client: Optional[httpx.Client] = None,
                domain: Optional[str] = None) -> dict:
    """重试 failed 行：重新调 API，成功转 active。domain 可改选攻击域名。"""
    if entry.status != "failed":
        return {"entry_id": entry.id, "status": entry.status,
                "message": "只有失败记录可重试"}
    skip = blockable_reason(db, entry.ip)
    if skip:
        return {"entry_id": entry.id, "status": "failed", "message": skip}
    entry.ip = _normalized_ip_text(entry.ip)
    if domain is not None:
        entry.domain = normalize_domain(domain)
    # pending/active 占 active_key：重试转 active 必撞键，
    # 外部调用前拒绝，不出现外部已封、台账 500。
    conflict = _conflicting_entry(
        db, entry.ip, entry.channel, entry.domain or "",
        ScriptChannel.parse_ref(entry.external_ref).get("script_id"),
        exclude_id=entry.id)
    if conflict is not None:
        db.rollback()  # 撤销上面的 ip/domain 归一化改动
        message = (_pending_conflict_message(conflict)
                   if conflict.status == "pending"
                   else f"已有 active 封堵记录（#{conflict.id}），"
                        "本条失败记录无需重试")
        return {"entry_id": entry.id, "status": "failed",
                "channel": entry.channel, "ip": entry.ip,
                "domain": entry.domain or "", "message": message}
    try:
        ref = get_channel(db, entry.channel, client=client,
                        script_id=ScriptChannel.parse_ref(entry.external_ref).get('script_id'),
                        operator=operator).block(
            entry.ip, domain=entry.domain or "")
    except BlockError as exc:
        entry.error = str(exc)
        if getattr(exc, "partial_ref", ""):
            entry.external_ref = exc.partial_ref
        db.commit()
        return {"entry_id": entry.id, "status": "failed", "message": str(exc)}
    entry.status = "active"
    entry.external_ref = ref or ""
    entry.error = ""
    entry.blocked_at = local_now()
    _audit(db, operator, "封堵IP重试", entry.ip, detail=f"channel={entry.channel}")
    entry_id, channel_name = entry.id, entry.channel
    ip_text, domain_text = entry.ip, entry.domain or ""
    if not _safe_commit(db):
        message = ("外部封堵可能已生效但台账冲突未落 active，"
                   "请在封堵列表确认/核对同 IP 的 pending/active "
                   "记录接管外部封堵")
        row = db.query(BlocklistEntry).get(entry_id)
        if row is not None:
            row.error = message
            _safe_commit(db)
        return {"entry_id": entry_id, "status": "failed",
                "channel": channel_name, "ip": ip_text,
                "domain": domain_text, "message": message}
    return {"entry_id": entry_id, "status": "active",
            "channel": channel_name, "ip": ip_text,
            "domain": domain_text,
            "message": _block_success_message(channel_name, ref)}


def _confirm_entry_impl(db: Session, entry: BlocklistEntry, operator="",
                  channels=None, client: Optional[httpx.Client] = None,
                  domain: Optional[str] = None, script_id=None) -> dict:
    """确认 pending 记录并真正执行封堵。

    全局开关关时拒绝确认（先开开关）——开关是自动封堵的总闸，
    待确认执行也走它。channels 可改选途径：本条改到第一个途径，
    其余途径新建 pending 并一并确认。domain 可改选攻击域名
    （CF 按改选域名路由封堵）。操作者记确认人。
    """
    if entry.status != "pending":
        return {"entry_id": entry.id, "status": entry.status,
                "message": "只有待确认记录可确认"}
    chosen_pre = [c for c in (channels or [entry.channel]) if c in CHANNELS]
    if any(c in ("cloudflare", "gcp") for c in chosen_pre) and \
            not auto_block_enabled(db):
        return {"entry_id": entry.id, "status": "pending",
                "message": "自动封堵开关未开启，请先在系统设置 → 安全设置开启后再确认"
                           "（脚本渠道受脚本执行开关控制）"}
    chosen = [c for c in (channels or [entry.channel]) if c in CHANNELS]
    if not chosen:
        return {"entry_id": entry.id, "status": "pending",
                "message": "至少选择一个封堵途径"}
    skip = blockable_reason(db, entry.ip)
    if skip:
        return {"entry_id": entry.id, "status": "pending", "message": skip}
    # 改选渠道/域名后与另一条 pending/active 撞 active_key 时
    # 在改动与外部调用之前拒绝，原 pending 原样保留可驳回。
    new_domain = (normalize_domain(domain) if domain is not None
                  else (entry.domain or ""))
    new_script_id = script_id or ScriptChannel.parse_ref(
        entry.external_ref).get("script_id")
    conflict = _conflicting_entry(
        db, entry.ip, chosen[0], new_domain, new_script_id,
        exclude_id=entry.id)
    if conflict is not None:
        message = (_pending_conflict_message(conflict)
                   if conflict.status == "pending"
                   else f"已有 active 封堵记录（#{conflict.id}），"
                        "本条待确认记录无需确认，可驳回")
        return {"entry_id": entry.id, "status": "pending",
                "channel": entry.channel, "ip": entry.ip,
                "domain": entry.domain or "", "message": message,
                "results": [{"entry_id": entry.id,
                             "channel": entry.channel, "ip": entry.ip,
                             "domain": entry.domain or "",
                             "status": "pending", "message": message}]}
    # 时长继承（夜评 P1-15）：pending 待确认期间已过期时，
    # 按原时长（expires_at - created_at）从确认时刻重新计时，
    # 不再改永久——操作者当初选的是有限期，确认动作不应把
    # 封堵升级成永久。原时长算不出（存量数据异常）时兜底
    # 24 小时，同样不落永久、也不确认即到期被清扫解封。
    confirm_now = local_now()
    if entry.expires_at is not None and entry.expires_at <= confirm_now:
        original = (entry.expires_at - entry.created_at
                    if entry.created_at else None)
        if original is None or original.total_seconds() <= 0:
            original = timedelta(hours=24)
        original = min(original, timedelta(hours=MAX_DURATION_HOURS))
        entry.expires_at = confirm_now + original
    entry.ip = _normalized_ip_text(entry.ip)
    entry.channel = chosen[0]
    entry.domain = new_domain
    if script_id:
        ref = ScriptChannel.parse_ref(entry.external_ref)
        ref["script_id"] = script_id
        entry.external_ref = json.dumps(ref, ensure_ascii=False)
    entry.operator = operator
    if not _safe_commit(db):
        row = db.query(BlocklistEntry).get(entry.id)
        message = "台账冲突，确认未执行，请刷新封堵列表后核对"
        return {"entry_id": entry.id,
                "status": row.status if row else "pending",
                "message": message}
    results = []
    extra_entry_ids = []
    # 额外渠道继承本条剩余时长（夜评 P1-15）：此前传
    # duration_hours=None，额外渠道一律永久，与本条有限期
    # 不一致。永久（expires_at=None）才传 None；有限期传
    # 剩余小时数，额外渠道与本条同刻到期。
    extra_duration = None
    if entry.expires_at is not None:
        extra_duration = max(
            (entry.expires_at - local_now()).total_seconds() / 3600.0,
            1.0 / 3600.0)
    for extra_channel in chosen[1:]:
        extra_results = block_ip(
            db, entry.ip, [extra_channel],
            duration_hours=extra_duration, source=entry.source,
            reason=entry.reason,
            operator=operator, client=client, mode="manual",
            domain=entry.domain or "",
            script_id=script_id or ScriptChannel.parse_ref(
                entry.external_ref).get("script_id"))
        results.extend(extra_results)
        # 新建/既有的 pending 立即确认（递归一层，channels 已定）
        for r in extra_results:
            if not r.get("entry_id") or r["entry_id"] == entry.id:
                continue
            extra_entry_ids.append(r["entry_id"])
            sub = db.query(BlocklistEntry).get(r["entry_id"])
            if sub is None:
                continue
            # 既有 active/pending 同样继承本条到期（深夜评审
            # P1-23）：此前只新建 pending 继承剩余时长，既有
            # 永久仍永久、既有有限期不与本条对齐。确认动作的
            # 时长口径以本条为准精确对齐（含永久→有限、
            # 有限→永久），pending 在递归确认前对齐免得过期
            # pending 按原时长重计时。active 只改到期不重下发。
            if sub.status in ("active", "pending") and \
                    sub.expires_at != entry.expires_at:
                sub.expires_at = entry.expires_at
                _audit(db, operator, "额外渠道继承封堵时长",
                       entry.ip,
                       detail=f"channel={extra_channel} "
                              f"entry_id={sub.id} "
                              f"expires_at={entry.expires_at}")
                db.commit()
            if r["status"] == "pending" and sub.status == "pending":
                confirm_entry(db, sub, operator=operator, client=client)
    def _all_results(main_status, main_message):
        # 逐渠道真实明细：额外渠道以台账落库状态为准（递归确认后
        # results 里的 pending 是旧快照，不能拿来报成功/失败）。
        rows = [{"entry_id": entry.id, "channel": entry.channel,
                 "ip": entry.ip, "domain": entry.domain or "",
                 "status": main_status, "message": main_message}]
        for eid in dict.fromkeys(extra_entry_ids):
            sub = db.query(BlocklistEntry).get(eid)
            if sub is None:
                continue
            rows.append({
                "entry_id": sub.id, "channel": sub.channel, "ip": sub.ip,
                "domain": sub.domain or "", "status": sub.status,
                "message": sub.error or (
                    _block_success_message(sub.channel, sub.external_ref)
                    if sub.status == "active" else f"状态 {sub.status}"),
            })
        return rows

    # 本条执行（到期已在上方按原时长归一化，不再改永久）
    now = local_now()
    try:
        ref = get_channel(db, entry.channel, client=client,
                        script_id=ScriptChannel.parse_ref(entry.external_ref).get('script_id'),
                        operator=operator).block(
            entry.ip, domain=entry.domain or "")
    except BlockError as exc:
        entry.status = "failed"
        entry.error = str(exc)
        if getattr(exc, "partial_ref", ""):
            entry.external_ref = exc.partial_ref
        entry.blocked_at = now
        _audit(db, operator, "确认封堵", entry.ip, status="failure",
               detail=f"channel={entry.channel} error={exc}")
        db.commit()
        return {"entry_id": entry.id, "status": "failed", "message": str(exc),
                "channel": entry.channel, "ip": entry.ip,
                "domain": entry.domain or "",
                "results": _all_results("failed", str(exc))}
    entry.status = "active"
    entry.external_ref = ref or ""
    entry.error = ""
    entry.blocked_at = now
    _audit(db, operator, "确认封堵", entry.ip, detail=f"channel={entry.channel}")
    if not _safe_commit(db):
        message = ("外部封堵可能已生效但台账冲突未落 active，"
                   "请在封堵列表核对同 IP 的 pending/active 记录")
        row = db.query(BlocklistEntry).get(entry.id)
        return {"entry_id": entry.id,
                "status": row.status if row else "pending",
                "message": message,
                "results": _all_results(
                    row.status if row else "pending", message)}
    msg = _block_success_message(entry.channel, ref)
    return {"entry_id": entry.id, "status": "active", "message": msg,
            "channel": entry.channel, "ip": entry.ip,
            "domain": entry.domain or "",
            "results": _all_results("active", msg)}


def _reject_entry_impl(db: Session, entry: BlocklistEntry, operator="") -> dict:
    """驳回 pending 记录，留痕不调 API。"""
    if entry.status != "pending":
        return {"entry_id": entry.id, "status": entry.status,
                "message": "只有待确认记录可驳回"}
    entry.status = "rejected"
    entry.operator = operator
    _audit(db, operator, "驳回封堵", entry.ip, detail=f"channel={entry.channel}")
    db.commit()
    return {"entry_id": entry.id, "status": "rejected", "message": "已驳回"}


def _renew_entry_impl(db: Session, entry: BlocklistEntry, duration_hours=24,
                operator="", client: Optional[httpx.Client] = None) -> dict:
    """续期并同步攻击域名对应 Zone（人工改动自愈）。

    同步失败时到期时间照常延长（已封域名不因续期失败提前解封），
    错误落台账并返回 failed 供界面报错，不假成功。
    """
    if entry.status != "active":
        return {"entry_id": entry.id, "status": entry.status,
                "message": "只有生效中的封堵可续期"}
    # 续期复查白名单（深夜评审 P1-22）：封堵后加白的 IP 点续期
    # 此前仍延长到期并重同步外部规则，与「白名单永不封」冲突。
    # 拒绝续期：不延长、不下发，台账保持 active 供操作者解封。
    entry.ip = _normalized_ip_text(entry.ip)
    skip = blockable_reason(db, entry.ip)
    if skip:
        message = (f"续期拒绝：{skip}；白名单 IP 不再续期/同步"
                   "外部规则，请解封该台账")
        entry.error = message
        _audit(db, operator, "续期封堵", entry.ip, status="failure",
               detail=f"channel={entry.channel} error={message}")
        db.commit()
        return {"entry_id": entry.id, "status": "failed",
                "message": message}
    # 永久封堵（expires_at=None）续期不降级为有限期，只同步
    # 外部规则自愈；有限期才延长。
    permanent = entry.expires_at is None
    if not permanent:
        base = max(entry.expires_at, local_now())
        entry.expires_at = base + timedelta(hours=float(duration_hours))
    try:
        if entry.channel == "script":
            # 脚本续期只延到期、不重跑（夜评 P1-18）：脚本未必
            # 幂等，重跑累积副作用；也没有外部规则可同步自愈。
            pass
        else:
            # 改配置续期先迁移旧落点再同步新落点（P1-21）
            ref = _renew_sync_channel(
                db, entry, entry.channel, client=client,
                operator=operator, domain=entry.domain or "")
            entry.external_ref = ref or entry.external_ref
        entry.error = ""
    except BlockError as exc:
        if getattr(exc, "partial_ref", ""):
            entry.external_ref = exc.partial_ref
        entry.error = str(exc)
        _audit(db, operator, "续期封堵", entry.ip, status="failure",
               detail=f"channel={entry.channel} error={exc}")
        db.commit()
        return {"entry_id": entry.id, "status": "failed",
                "message": (f"{entry.ip} 为永久封堵（未降级为有限期），"
                            f"但同步封堵部分失败：{exc}" if permanent else
                            f"已续期至 {entry.expires_at:%Y-%m-%d %H:%M}，"
                            f"但同步封堵部分失败：{exc}")}
    _audit(db, operator, "续期封堵", entry.ip, detail=f"channel={entry.channel}")
    db.commit()
    if entry.channel == "script":
        message = (f"{entry.ip} 为永久封堵（未降级为有限期，脚本未重跑）"
                   if permanent else
                   f"{entry.ip} 已续期至 "
                   f"{entry.expires_at:%Y-%m-%d %H:%M}（脚本未重跑）")
    else:
        message = (f"{entry.ip} 为永久封堵，已同步外部规则"
                   "（未降级为有限期）" if permanent else
                   f"{entry.ip} 已续期至 "
                   f"{entry.expires_at:%Y-%m-%d %H:%M}")
    return {"entry_id": entry.id, "status": "active", "message": message}


# ── 台账操作入口：统一进操作锁（跨进程） ─────────────────────────────
# 封堵 block_ip 已在内部按渠道/域名拿锁；解封/续期/重试/确认/驳回
# 在此统一拿同一把操作锁，与封堵、到期清扫（经 unblock_entry）、
# 回查（verify_entry 内）互斥，web 与 scheduler 两进程不再并发
# 改同一条台账/同一外部规则。确认可改选多渠道：按渠道名排序一次
# 拿齐，递归确认新建渠道时同名锁引用计数重入，不自锁。

def _entry_script_id(entry):
    return ScriptChannel.parse_ref(entry.external_ref).get("script_id")


def _with_entry_locks(db, entry, lock_specs_fn, fn):
    """操作锁内 refresh（晚评审 P1-11）。

    此前 unblock/renew/retry/confirm 用进锁前快照：排队等锁
    期间台账已被解封并重新封堵时，旧 unblock 拿旧 ref 摘掉
    新封堵外部规则、新台账保持 active 假封堵。现进锁后
    expire+重读，以库内最新状态/落点执行；锁键字段（ip/
    channel/domain/script）在等锁期间变了则释放按新键重拿，
    不在错误锁下操作。到期清扫批量预加载同样经此刷新。
    """
    from contextlib import ExitStack
    entry_id = entry.id
    for _attempt in range(3):
        specs = tuple(sorted(lock_specs_fn(entry)))
        with ExitStack() as stack:
            for ip, channel_name, domain_value, script_id in specs:
                stack.enter_context(_block_lock(
                    db, ip, channel_name, domain_value, script_id))
            db.expire(entry)
            fresh = db.query(BlocklistEntry).populate_existing().filter(
                BlocklistEntry.id == entry_id).first()
            if fresh is None:
                return {"entry_id": entry_id, "status": "missing",
                        "message": "台账记录不存在或已被删除，未执行操作"}
            if tuple(sorted(lock_specs_fn(fresh))) != specs:
                entry = fresh
                continue
            return fn(fresh)
    raise BlockError("台账记录并发变更频繁，请刷新封堵列表后重试（未执行本次操作）")


def _entry_lock_specs(entry):
    return [(entry.ip, entry.channel, entry.domain or "",
             _entry_script_id(entry))]


def unblock_entry(db: Session, entry: BlocklistEntry, operator="",
                  client: Optional[httpx.Client] = None,
                  final_status="removed", only_if_expired=False) -> dict:
    def _fn(fresh):
        if only_if_expired:
            # 清扫预加载后可能已被续期/解封：锁内刷新后复核
            # 到期条件，未到期绝不解（P1-11）。
            if fresh.status != "active" or fresh.expires_at is None \
                    or fresh.expires_at > local_now():
                return {"entry_id": fresh.id, "status": fresh.status,
                        "message": "未到期或已非封堵中，清扫跳过",
                        "skipped": True}
        return _unblock_entry_impl(
            db, fresh, operator=operator, client=client,
            final_status=final_status)
    return _with_entry_locks(db, entry, _entry_lock_specs, _fn)


def retry_entry(db: Session, entry: BlocklistEntry, operator="",
                client: Optional[httpx.Client] = None,
                domain: Optional[str] = None) -> dict:
    def _specs(e):
        return [(e.ip, e.channel,
                 domain if domain is not None else (e.domain or ""),
                 _entry_script_id(e))]
    return _with_entry_locks(
        db, entry, _specs,
        lambda fresh: _retry_entry_impl(
            db, fresh, operator=operator, client=client, domain=domain))


def confirm_entry(db: Session, entry: BlocklistEntry, operator="",
                  channels=None, client: Optional[httpx.Client] = None,
                  domain: Optional[str] = None, script_id=None) -> dict:
    def _specs(e):
        chosen = [c for c in (channels or [e.channel]) if c in CHANNELS] \
            or [e.channel]
        lock_domain = domain if domain is not None else (e.domain or "")
        lock_script = script_id or _entry_script_id(e)
        return [(e.ip, c, lock_domain, lock_script)
                for c in sorted(set(chosen))]
    return _with_entry_locks(
        db, entry, _specs,
        lambda fresh: _confirm_entry_impl(
            db, fresh, operator=operator, channels=channels,
            client=client, domain=domain, script_id=script_id))


def reject_entry(db: Session, entry: BlocklistEntry, operator="") -> dict:
    return _with_entry_locks(
        db, entry, _entry_lock_specs,
        lambda fresh: _reject_entry_impl(db, fresh, operator=operator))


def renew_entry(db: Session, entry: BlocklistEntry, duration_hours=24,
                operator="", client: Optional[httpx.Client] = None) -> dict:
    return _with_entry_locks(
        db, entry, _entry_lock_specs,
        lambda fresh: _renew_entry_impl(
            db, fresh, duration_hours=duration_hours, operator=operator,
            client=client))


def expire_due_blocks(db: Session, client: Optional[httpx.Client] = None) -> dict:
    """调度器周期调用：到期 active 行逐个解封。失败保留 active 下轮再试。

    预加载清单只是候选：每条进锁后 refresh 复核到期条件，
    排队期间被续期的不解（P1-11）。"""
    now = local_now()
    due = (
        db.query(BlocklistEntry)
        .filter(BlocklistEntry.status == "active",
                BlocklistEntry.expires_at.isnot(None),
                BlocklistEntry.expires_at <= now)
        .all()
    )
    done = failed = skipped = 0
    for entry in due:
        result = unblock_entry(db, entry, operator="scheduler",
                               client=client, final_status="expired",
                               only_if_expired=True)
        if result["status"] == "expired":
            done += 1
        elif result.get("skipped"):
            skipped += 1
        else:
            failed += 1
    if due:
        logger.info(
            "auto_block expiry sweep: %s expired, %s failed, %s skipped",
            done, failed, skipped)
    return {"expired": done, "failed": failed}

# ── 封堵状态回查 ──────────────────────────────────────────────────────
# 只标记异常，不自动重封、不删人工规则；状态保持 active。

def _set_verify(entry, status, message):
    entry.verify_status = status
    entry.verify_error = "" if status == "ok" else message
    entry.last_checked_at = local_now()
    if status == "abnormal":
        entry.error = f"回查异常：{message}"
    elif status == "ok" and str(entry.error or "").startswith("回查异常"):
        entry.error = ""


def _fmt_dt(value) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S") if value else ""


def verify_entry(db: Session, entry: BlocklistEntry, operator="",
                 client: Optional[httpx.Client] = None) -> dict:
    """手动/定期回查一条已封台账与外部规则是否一致（只读外部）。

    锁内 refresh 后再判状态/落点（P1-11），预加载快照过期
    不回查已解封台账、不写回旧 verify 状态。"""
    return _with_entry_locks(
        db, entry, _entry_lock_specs,
        lambda fresh: _verify_entry_locked(db, fresh, operator, client))


def _verify_entry_locked(db, entry, operator="", client=None) -> dict:
    if entry.status not in ("active", "blocked"):
        return {"entry_id": entry.id, "status": entry.status,
                "verify_status": getattr(entry, "verify_status", "") or "",
                "message": "只有封堵中的记录可回查"}
    if True:
        try:
            ok, message = get_channel(
                db, entry.channel, client=client,
                script_id=ScriptChannel.parse_ref(
                    entry.external_ref).get("script_id"),
                operator=operator).check(
                entry.ip, entry.external_ref or "",
                domain=entry.domain or "")
        except BlockError as exc:
            _set_verify(entry, "error", f"回查失败：{exc}")
            _audit(db, operator, "回查封堵", entry.ip, status="failure",
                   detail=f"channel={entry.channel} error={exc}")
            db.commit()
            return {"entry_id": entry.id, "status": entry.status,
                    "verify_status": "error",
                    "message": f"回查失败：{exc}",
                    "last_checked_at": _fmt_dt(entry.last_checked_at)}
        status = "unsupported" if ok is None else ("ok" if ok else "abnormal")
        _set_verify(entry, status, message)
        _audit(db, operator, "回查封堵", entry.ip,
               status="success" if status in ("ok", "unsupported")
               else "failure",
               detail=f"channel={entry.channel} verify={status} {message}")
        db.commit()
        return {"entry_id": entry.id, "status": entry.status,
                "verify_status": status, "message": message,
                "last_checked_at": _fmt_dt(entry.last_checked_at)}


def verify_active_blocks(db: Session, operator="scheduler",
                         client: Optional[httpx.Client] = None,
                         limit=200) -> dict:
    """定期回查入口（调度器周期调用）：逐条回查 active 台账。"""
    rows = (db.query(BlocklistEntry)
            .filter(BlocklistEntry.status == "active",
                    BlocklistEntry.channel.in_(("cloudflare", "gcp")))
            .order_by(BlocklistEntry.id.asc()).limit(limit).all())
    counts = {"checked": 0, "ok": 0, "abnormal": 0, "error": 0}
    for entry in rows:
        result = verify_entry(db, entry, operator=operator, client=client)
        counts["checked"] += 1
        vs = result.get("verify_status")
        if vs in counts:
            counts[vs] += 1
    return counts
