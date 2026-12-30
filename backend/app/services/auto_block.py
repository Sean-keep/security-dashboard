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

GCP 规则所有权（防误删人工规则）：只认 description 带平台标记
（security-dashboard）的 deny 规则为平台规则，external_ref 记
``platform:<priority>``（经典模式 ``platform:classic:<规则名>:<ip>``）；
人工 deny 规则已含目标 IP 时不认领、不新建，external_ref 记
``external:<priority>``（经典 ``external:classic:<规则名>:<ip>``），
表示外部已拦截，解封时跳过删除并说明，人工规则永不被平台删改。
解封平台规则前重读策略核验标记，标记不符（管理员改过描述）拒绝
删除并报错留痕。旧台账纯数字 priority / ``classic:<名>:<ip>``
仍兼容：数字引用同样重读核验标记后才删。

封堵状态回查（verify_entry）：只读外部规则核对 IP 是否仍在，
一致更新 last_checked_at，不一致标 verify_status=abnormal +
原因，不自动删人工规则、不自动重封。
"""
from __future__ import annotations

import ipaddress
import json
import re
import threading
import time
from contextlib import contextmanager
from datetime import timedelta
from typing import Optional

import httpx
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.models.address import Address
from app.models.blocklist import BlocklistEntry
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


class BlockError(Exception):
    """封堵/解封失败，message 可直接给用户看（不含凭据）。

    partial_ref：多域名部分成功时，已成功（封堵）或仍未解（解封）
    的 Zone 引用，调用方落进台账 external_ref，重试/解封据此覆盖。
    """

    def __init__(self, message, partial_ref="", status_code=None):
        super().__init__(message)
        self.partial_ref = partial_ref
        self.status_code = status_code


# ── 并发防护 ──────────────────────────────────────────────────────────
# 同 IP+渠道（CF 再按域名、脚本再按脚本）的封/解/续/重试在进程内
# 串行化，避免并发重复建台账、重复调外部 API。跨进程仍需 DB 唯一
# 约束兜底（见迁移：blocklist active/pending 生成列唯一索引），
# block_ip 对 IntegrityError 做了回收重复行的处理。
_BLOCK_LOCKS = {}
_BLOCK_LOCKS_GUARD = threading.Lock()


@contextmanager
def _block_lock(ip, channel, domain="", script_id=None):
    key = (str(ip), channel,
           normalize_domain(domain) if channel == "cloudflare" else "",
           script_id if channel == "script" else None)
    with _BLOCK_LOCKS_GUARD:
        lock = _BLOCK_LOCKS.setdefault(key, threading.RLock())
    with lock:
        yield


_CONFLICT_HINTS = ("conflict", "version", "concurrent", "etag",
                   "modified", "stale", "already exists", "already_exists")


def _is_write_conflict(exc: BlockError) -> bool:
    """外部规则读改写冲突（他人刚改过）：可重读后重试的失败。

    409/412 版本冲突、429/5xx 瞬时失败、以及报错文案带冲突语义
    时重试；403/400 等确定性失败不重试，避免无意义重复调用。
    """
    if exc.status_code in (409, 412, 429) or \
            (exc.status_code is not None and exc.status_code >= 500):
        return True
    text = str(exc).lower()
    return any(hint in text for hint in _CONFLICT_HINTS)


_WRITE_RETRIES = 3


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
    try:
        return ipaddress.ip_address(str(raw or "").strip())
    except ValueError:
        return None


def blockable_reason(db: Session, raw_ip) -> Optional[str]:
    """None = 可封；否则返回跳过原因（给日志/台账/界面看）。"""
    ip = parse_ip(raw_ip)
    if ip is None:
        return f"IP 不合法：{raw_ip}"
    if not ip.is_global:
        return f"{ip} 不是公网地址（内网/保留/回环），跳过"
    # 配置白名单（IP 或 CIDR）
    for item in _cfg(db, AUTO_BLOCK_WHITELIST_KEY).replace(",", "\n").splitlines():
        item = item.strip()
        if not item:
            continue
        try:
            if "/" in item:
                if ip in ipaddress.ip_network(item, strict=False):
                    return f"{ip} 在封堵白名单（{item}）内，跳过"
            elif ip == ipaddress.ip_address(item):
                return f"{ip} 在封堵白名单内，跳过"
        except ValueError:
            logger.warning("auto_block whitelist entry invalid, ignored: %s", item)
    # addresses 台账白名单
    hit = (
        db.query(Address)
        .filter(Address.ip_address == str(ip), Address.status == "whitelist")
        .first()
    )
    if hit:
        return f"{ip} 在攻击地址台账中标记为白名单，跳过"
    return None


# ── Cloudflare 通道（域名安全规则） ───────────────────────────────────

class CloudflareChannel:
    """Zone 级 WAF 自定义规则（域名 → 安全性 → 安全规则）。

    封堵落点统一是 Zone 里的封堵规则（默认名 deny，可在系统设置
    自定义）：只认 description 完全同名（trim 后大小写不敏感全等，
    deny_gaf 这类近似名绝不匹配）的规则，不看 action。写入前查
    表达式极性：只有正向 ip.src in {...} 集合可追加 IP，
    not ip.src in {...} 是取反/加白语义（集合里的 IP 是被放行
    的），一律拒绝写入并报错。没有完全同名规则时新建一条同名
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
        try:
            resp = self._client.request(
                method, f"{self.API}{path}",
                headers={"Authorization": f"Bearer {self.token}",
                         "Content-Type": "application/json"},
                **kwargs,
            )
        except httpx.HTTPError as exc:
            raise BlockError(f"Cloudflare API 请求失败：{exc.__class__.__name__}")
        try:
            body = resp.json()
        except ValueError:
            raise BlockError(f"Cloudflare API 返回非 JSON（HTTP {resp.status_code}）",
                             status_code=resp.status_code)
        if resp.status_code >= 400 or not body.get("success", False):
            errors = body.get("errors") or []
            detail = "; ".join(
                str(e.get("message") or e.get("code") or e) for e in errors[:3]
            ) or f"HTTP {resp.status_code}"
            raise BlockError(
                f"Cloudflare API 错误（HTTP {resp.status_code}）：{detail}",
                status_code=resp.status_code)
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
        try:
            ruleset = self._request(
                "GET",
                f"/zones/{zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint",
            ) or {}
        except BlockError as exc:
            if "404" in str(exc):
                return None, []
            raise
        return ruleset.get("id"), list(ruleset.get("rules") or [])

    _DENY_SET_RE = re.compile(r"(ip\.src\s+in\s*\{)([^}]*)(\})")
    # 平台维护的 deny 规则表达式恒为纯 IP 集合；用户 deny 只要带
    # 其他条件就不是这个形态，走原地改集合、保留其余条件的路径。
    _PLATFORM_EXPR_RE = re.compile(r"^\(ip\.src\s+in\s*\{[^}]*\}\)$")

    def _exact_name(self, rule) -> bool:
        """description 与配置规则名完全同名（trim 后大小写不敏感全等）。
        deny_gaf、deny-xxx 等近似名不算——那类规则可能是加白规则，
        把攻击 IP 写进去等于给攻击者加白。"""
        return (rule.get("description") or "").strip().lower() == \
            self.rule_name.strip().lower()

    def _is_platform_rule(self, rule) -> bool:
        """平台维护的封堵规则：旧名存量规则，或平台新建的同名规则
        （description 完全同名、action=block、表达式为纯 IP 集合、
        启用中；改过自定义名时旧默认名 deny 的平台规则也认，同步
        时改名为当前名）。用户自建规则若恰好同名同形态会被当作
        平台规则接管同步，其原有 IP 集合会被读入保留，不丢 IP。"""
        desc = (rule.get("description") or "").strip()
        if desc.startswith(self.LEGACY_RULE_DESC):
            return True
        return (self._exact_name(rule) or desc.lower() == self.RULE_DESC) and \
            rule.get("action") == "block" and \
            rule.get("enabled", True) is not False and \
            bool(self._PLATFORM_EXPR_RE.match(
                (rule.get("expression") or "").strip()))

    @classmethod
    def _has_negated_ip_set(cls, expression: str) -> bool:
        """表达式里有 not ip.src in {...} 取反集合。

        如 (http.host eq "x" and not ip.src in {1.2.3.4})：集合里
        的 IP 是被放行/加白的，往里加攻击 IP 等于给攻击者加白，
        绝不能直接加。"""
        for m in cls._DENY_SET_RE.finditer(expression or ""):
            before = (expression or "")[:m.start()].rstrip().lower()
            if before.endswith("not"):
                return True
        return False

    def _deny_rule(self, zone_id):
        """用户已有封堵规则：description 与配置规则名完全同名、
        表达式含正向 ip.src in {...} 集合，且非平台维护的规则。
        不看 action。近似名（deny_gaf 等）绝不匹配。

        完全同名但表达式是 not ip.src in {...} 取反/加白语义时
        抛错拒绝写入（集合里的 IP 是放行的，加进去等于加白）；
        也不新建同名规则，请用户改自定义规则名或改表达式。
        同名但表达式无 ip.src 集合时同样报错。
        没有完全同名规则返回 None，由平台新建/维护同名规则。"""
        ruleset_id, rules = self._all_rules(zone_id)
        exact = [r for r in rules if self._exact_name(r)]
        for rule in exact:
            if not self._is_platform_rule(rule) and \
                    self._DENY_SET_RE.search(rule.get("expression") or "") and \
                    not self._has_negated_ip_set(rule.get("expression") or ""):
                return ruleset_id, rule
        # 平台维护的同名规则存在时走平台同步路径，不算冲突
        if any(self._is_platform_rule(r) for r in exact):
            return ruleset_id, None
        for rule in exact:
            if self._has_negated_ip_set(rule.get("expression") or ""):
                raise BlockError(
                    f"Cloudflare Zone 里完全同名规则「{self.rule_name}」的"
                    "表达式是 not ip.src in {...} 取反形态，集合里的 IP "
                    "是被放行/加白的，拒绝写入以防把攻击 IP 加白，"
                    "Cloudflare 未封堵。请在系统设置把封堵规则名改成"
                    "其他名称，或把该规则表达式改成正向 ip.src in {...}")
            raise BlockError(
                f"Cloudflare Zone 里已有完全同名规则「{self.rule_name}」，"
                "但表达式里没有 ip.src in {...} 集合，无法安全追加 IP，"
                "Cloudflare 未封堵。请把该规则表达式改成含 "
                "ip.src in {...} 的形态，或在系统设置改封堵规则名")
        return ruleset_id, None

    def _patch_deny_ips(self, zone_id, ruleset_id, rule, ips):
        expr = self._DENY_SET_RE.sub(
            lambda m: m.group(1) + " ".join(sorted(ips)) + m.group(3),
            rule.get("expression") or "", count=1)
        # CF 更新规则要求 body 必带 action（只带 expression 报
        # "'' is not a valid value for action"）；带回原规则
        # action/description/enabled，只改 expression。
        body = {"action": rule.get("action") or "block",
                "description": rule.get("description") or self.rule_name,
                "enabled": rule.get("enabled", True),
                "expression": expr}
        self._request(
            "PATCH", f"/zones/{zone_id}/rulesets/{ruleset_id}/rules/{rule['id']}",
            json=body)

    def _entrypoint(self, zone_id):
        """(ruleset_id, 平台规则列表)；入口不存在返回 (None, [])。"""
        try:
            ruleset = self._request(
                "GET",
                f"/zones/{zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint",
            ) or {}
        except BlockError as exc:
            if "404" in str(exc):
                return None, []
            raise
        ours = [r for r in (ruleset.get("rules") or [])
                if self._is_platform_rule(r)]
        return ruleset.get("id"), ours

    @staticmethod
    def _parse_ips(expression: str) -> list:
        m = re.search(r"\{([^}]*)\}", expression or "")
        if not m:
            return []
        return [t for t in m.group(1).split() if parse_ip(t)]

    @classmethod
    def _expression(cls, ips) -> str:
        return "(ip.src in {" + " ".join(ips) + "})"

    def _sync(self, zone_id, ips) -> str:
        """把平台 deny 规则重写为给定 IP 集合（分片）。返回规则 id 串。

        新建规则 description=配置规则名、action 固定 block 并置顶；
        存量旧名规则在重写时一并改名为当前规则名（同一条规则，
        不另建）。IP 集合清空时删掉规则，下次封堵再新建。"""
        ruleset_id, ours = self._entrypoint(zone_id)
        chunks = [ips[i:i + self.IPS_PER_RULE]
                  for i in range(0, len(ips), self.IPS_PER_RULE)] or []
        if ruleset_id is None:
            if not chunks:
                return ""
            created = self._request(
                "POST", f"/zones/{zone_id}/rulesets",
                json={"name": "zone", "kind": "zone",
                      "phase": "http_request_firewall_custom",
                      "description": "Zone-level phase entry point",
                      "rules": [{"action": "block", "enabled": True,
                                 "description": self.rule_name,
                                 "expression": self._expression(chunks[0])}]},
            ) or {}
            ruleset_id = created.get("id")
            ours = [r for r in (created.get("rules") or [])
                    if self._is_platform_rule(r)]
            chunks = chunks[1:]
            # 已建的第一条占一个分片，下面只补剩余分片
            base = 1
        else:
            base = 0
        rule_ids = []
        for idx, chunk in enumerate(chunks):
            body = {"action": "block", "enabled": True,
                    "description": self.rule_name,
                    "expression": self._expression(chunk)}
            pos = base + idx
            if pos < len(ours):
                rid = ours[pos]["id"]
                self._request(
                    "PATCH",
                    f"/zones/{zone_id}/rulesets/{ruleset_id}/rules/{rid}",
                    json=body)
                rule_ids.append(rid)
            else:
                created = self._request(
                    "POST", f"/zones/{zone_id}/rulesets/{ruleset_id}/rules",
                    json={**body, "position": {"index": 1}}) or {}
                rule_ids.append(str(created.get("id") or ""))
        # 多余的旧分片删掉（IP 集合缩小后）
        for extra in ours[base + len(chunks):]:
            self._request(
                "DELETE",
                f"/zones/{zone_id}/rulesets/{ruleset_id}/rules/{extra['id']}")
        if base and ours:
            rule_ids.insert(0, ours[0].get("id", ""))
        return ",".join(r for r in rule_ids if r)

    def _current_ips(self, zone_id):
        _rid, ours = self._entrypoint(zone_id)
        ips = []
        for rule in ours:
            ips.extend(self._parse_ips(rule.get("expression") or ""))
        return ips

    def _ledger_ips(self, zone) -> set:
        """台账里在该 Zone 生效中的 IP：规则被人工改动后自愈补回。

        只认 external_ref 记录了该 Zone、或攻击域名匹配该 Zone 的行，
        其他域名的 IP 不串进这个 Zone 的规则。
        """
        rows = (
            self.db.query(BlocklistEntry.ip, BlocklistEntry.domain,
                          BlocklistEntry.external_ref)
            .filter(BlocklistEntry.channel == "cloudflare",
                    BlocklistEntry.status == "active")
            .all()
        )
        ips = set()
        for ip, domain, ref in rows:
            if not parse_ip(ip):
                continue
            ref_zones = self._parse_ref(ref or "")
            if any(z["zone_id"] == zone["zone_id"] for z in ref_zones):
                ips.add(ip)
            elif not ref_zones:
                matched = match_cf_zone(self.zones, domain)
                if matched and matched["zone_id"] == zone["zone_id"]:
                    ips.add(ip)
        return ips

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
                _rid, ours = self._entrypoint(zone["zone_id"])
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
        zone = self._resolve_zone(domain)
        # 读改写冲突（他人刚往同一规则加了 IP）时重读现有集合、
        # 重新计算增量再写，避免用旧快照覆盖掉他人的 IP。
        for attempt in range(_WRITE_RETRIES):
            try:
                return self._block_zone(ip, zone)
            except BlockError as exc:
                if attempt == _WRITE_RETRIES - 1 or \
                        not _is_write_conflict(exc):
                    raise
        raise BlockError("Cloudflare 封堵重试耗尽")  # pragma: no cover

    def _block_zone(self, ip, zone) -> str:
        ruleset_id, deny = self._deny_rule(zone["zone_id"])
        if deny is not None:
            ips = set(self._parse_ips(deny.get("expression") or ""))
            if ip not in ips:
                ips.add(ip)
                self._patch_deny_ips(zone["zone_id"], ruleset_id, deny, ips)
            return self._ref([{"name": normalize_domain(zone.get("name")),
                               "zone_id": zone["zone_id"],
                               "rule_ids": deny.get("id", ""),
                               "rule_name": deny.get("description")
                               or self.rule_name,
                               "source": "deny"}])
        ips = set(self._current_ips(zone["zone_id"]))
        ips |= self._ledger_ips(zone)
        ips.add(ip)
        rule_ids = self._sync(zone["zone_id"], sorted(ips))
        # source=platform 表示平台维护的同名规则（解封走同步重写）；
        # rule_name 为实际规则名，用户在 CF 后台按此名找规则核对。
        return self._ref([{"name": normalize_domain(zone.get("name")),
                           "zone_id": zone["zone_id"],
                           "rule_ids": rule_ids, "rule_name": self.rule_name,
                           "source": "platform"}])

    def unblock(self, ip: str, external_ref: str = "",
                domain: str = "") -> None:
        """只解台账记录的 Zone；旧多 Zone 记录覆盖其记录的全部 Zone。

        无 external_ref 时按攻击域名匹配单个 Zone；两者都没有则
        报错留痕，不扫全部配置域名乱解。
        """
        self._require_config()
        targets = self._parse_ref(external_ref)
        if not targets:
            targets = [self._resolve_zone(domain)]
        remaining, errors = [], []
        for zone in targets:
            # 同 block：写冲突时重读现有集合重算增量再重试，
            # 不用旧快照覆盖他人刚加的 IP。
            for attempt in range(_WRITE_RETRIES):
                try:
                    self._unblock_zone(ip, zone)
                    break
                except BlockError as exc:
                    if attempt < _WRITE_RETRIES - 1 and \
                            _is_write_conflict(exc):
                        continue
                    remaining.append(zone)
                    errors.append(f"{self._label(zone)}：{exc}")
                    break
        if errors:
            raise BlockError(
                "Cloudflare 解封失败（" + "；".join(errors) + "）",
                partial_ref=self._ref(remaining))

    def _unblock_zone(self, ip, zone) -> None:
        if zone.get("source") == "deny" and zone.get("rule_ids"):
            # 按台账记录的 rule_id 精确移除，不按名称重找：
            # 存量误加进近似名规则（如 deny_gaf 加白规则）的
            # IP 也能靠解封摘掉，不受现行完全同名匹配影响。
            ruleset_id, rules = self._all_rules(zone["zone_id"])
            recorded = {r.strip() for r in
                        str(zone["rule_ids"]).split(",") if r.strip()}
            for rule in rules:
                if rule.get("id") in recorded:
                    ips = set(self._parse_ips(rule.get("expression") or ""))
                    if ip in ips:
                        ips.discard(ip)
                        self._patch_deny_ips(
                            zone["zone_id"], ruleset_id, rule, ips)
            return
        ruleset_id, deny = self._deny_rule(zone["zone_id"])
        deny_ips = set(self._parse_ips((deny or {}).get("expression") or ""))
        if zone.get("source") == "deny" or (
                not zone.get("source") and ip in deny_ips):
            if deny is not None and ip in deny_ips:
                deny_ips.discard(ip)
                self._patch_deny_ips(
                    zone["zone_id"], ruleset_id, deny, deny_ips)
            return
        ips = set(self._current_ips(zone["zone_id"]))
        ips |= self._ledger_ips(zone)
        ips.discard(ip)
        self._sync(zone["zone_id"], sorted(ips))

    def check(self, ip: str, external_ref: str = "",
              domain: str = ""):
        """回查：台账记录的 Zone 规则里是否仍含该 IP（只读不改）。

        返回 (一致?, 说明)。按台账 rule_ids 精确核对落点规则；
        无记录时按攻击域名 Zone 的平台/同名 deny 规则核对。
        API 失败抛 BlockError（回查失败 ≠ 外部缺失）。
        """
        self._require_config()
        targets = self._parse_ref(external_ref)
        if not targets:
            targets = [self._resolve_zone(domain)]
        missing = []
        for zone in targets:
            _ruleset_id, rules = self._all_rules(zone["zone_id"])
            recorded = {r.strip() for r in
                        str(zone.get("rule_ids") or "").split(",")
                        if r.strip()}
            present = False
            for rule in rules:
                if recorded:
                    if rule.get("id") not in recorded:
                        continue
                elif not (self._is_platform_rule(rule) or
                          self._exact_name(rule)):
                    continue
                expr = rule.get("expression") or ""
                if ip in self._parse_ips(expr) and \
                        not self._has_negated_ip_set(expr):
                    present = True
                    break
            if not present:
                missing.append(self._label(zone))
        if missing:
            return False, ("Cloudflare 规则中已无该 IP（Zone："
                           + "、".join(missing)
                           + "），可能被人工移除，未自动重封")
        return True, "Cloudflare 规则仍含该 IP"

# ── GCP VPC 防火墙策略通道 ──────────────────────────────────────────────

class GcpFirewallChannel:
    """往 VPC 防火墙策略（Network Firewall Policy）加 deny ingress 规则。

    所有权：只认 description 带平台标记（PLATFORM_MARKER）的规则
    为平台规则，可复用/删除；人工 deny 规则已含目标 IP 时返回
    external 引用（外部已拦截），不认领、不新建、解封不删。
    """

    name = "gcp"
    COMPUTE = "https://compute.googleapis.com/compute/v1"
    SCOPE = "https://www.googleapis.com/auth/compute"
    # 自动封堵规则优先级区间：避开人工规则常用的低位段
    PRIORITY_MIN = 10000
    PRIORITY_MAX = 2000000000
    # 平台规则 description 标记：新建规则带标记+IP，识别/删除前核验
    PLATFORM_MARKER = "security-dashboard"

    def __init__(self, db: Session, client: Optional[httpx.Client] = None):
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

    def _token(self) -> str:
        if self._access_token:
            return self._access_token
        self._require_config()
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
        try:
            resp = self._client.post(
                sa.get("token_uri", "https://oauth2.googleapis.com/token"),
                data={"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                      "assertion": assertion},
            )
        except httpx.HTTPError as exc:
            raise BlockError(f"GCP 换取 access token 失败：{exc.__class__.__name__}")
        if resp.status_code >= 400:
            raise BlockError(f"GCP 换取 access token 失败（HTTP {resp.status_code}），"
                             "检查服务账号与系统时间")
        self._access_token = resp.json().get("access_token")
        if not self._access_token:
            raise BlockError("GCP 未返回 access token")
        return self._access_token

    @staticmethod
    def _permission_hint(detail: str) -> str:
        """403 时把 GCP 英文权限报错翻成可操作的处理提示。"""
        m = re.search(r"'(compute\.[\w.]+)'", detail or "")
        perm = m.group(1) if m else ""
        if perm.startswith("compute.firewalls."):
            return ("处理：给服务账号授予 Compute Security Admin"
                    "（roles/compute.securityAdmin），或含 "
                    "compute.firewalls.get/update/list 的自定义角色"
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

    def _request(self, method, path, **kwargs):
        try:
            resp = self._client.request(
                method, f"{self.COMPUTE}{path}",
                headers={"Authorization": f"Bearer {self._token()}"},
                **kwargs,
            )
        except httpx.HTTPError as exc:
            raise BlockError(f"GCP API 请求失败：{exc.__class__.__name__}")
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
                status_code=resp.status_code)
        return resp.json() if resp.content else {}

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

    @staticmethod
    def _validate_classic(rule, name):
        if (rule.get("direction") or "INGRESS") != "INGRESS":
            raise BlockError(f"经典防火墙规则「{name}」不是 INGRESS 方向，"
                             "不能用于封堵入站 IP")
        if not rule.get("denied"):
            raise BlockError(f"经典防火墙规则「{name}」不是 deny 规则"
                             "（无 denied 动作），把 IP 加进去不会封堵")
        if rule.get("disabled"):
            raise BlockError(f"经典防火墙规则「{name}」已停用（disabled），"
                             "请先在控制台启用")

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
                    "compute.firewalls.get/list/update 权限")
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

    # ── 所有权判定 ──
    @classmethod
    def _is_platform_rule(cls, rule) -> bool:
        return cls.PLATFORM_MARKER in (rule.get("description") or "")

    @staticmethod
    def _ranges_cover(ranges, ip: str) -> bool:
        """sourceRanges/srcIpRanges 是否覆盖目标 IP（精确或网段包含）。"""
        addr = parse_ip(ip)
        if addr is None:
            return False
        for item in ranges or []:
            try:
                if addr in ipaddress.ip_network(str(item), strict=False):
                    return True
            except ValueError:
                continue
        return False

    @classmethod
    def _rule_covers(cls, rule, ip: str) -> bool:
        """生效中的 ingress deny 规则是否覆盖目标 IP。"""
        if rule.get("action") != "deny" or rule.get("disabled"):
            return False
        if (rule.get("direction") or "INGRESS") != "INGRESS":
            return False
        ranges = (rule.get("match") or {}).get("srcIpRanges") or []
        return cls._ranges_cover(ranges, ip)

    @staticmethod
    def _cidr(ip: str) -> str:
        return f"{ip}/32" if ":" not in ip else f"{ip}/128"

    def block(self, ip: str, domain: str = "") -> str:
        if self.firewall_type == "classic":
            return self._block_classic(ip)
        # addRule 撞 priority（并发他人刚建）时重读策略重试，
        # 重读后先复查所有权（平台规则可复用、人工规则转 external）。
        for attempt in range(_WRITE_RETRIES):
            try:
                return self._block_policy(ip)
            except BlockError as exc:
                if attempt == _WRITE_RETRIES - 1 or \
                        not _is_write_conflict(exc):
                    raise
        raise BlockError("GCP 封堵重试耗尽")  # pragma: no cover

    def _block_policy(self, ip: str) -> str:
        policy = self._get_policy()
        rules = policy.get("rules") or []
        # 平台规则已含该 IP（台账丢失后的残留）：识别恢复，复用其
        # priority 并以 platform: 引用落台账，解封可删。
        for rule in rules:
            if self._rule_covers(rule, ip) and self._is_platform_rule(rule):
                return f"platform:{rule['priority']}"
        # 人工 deny 规则已含该 IP：外部已拦截，不认领、不新建，
        # external: 引用使台账能区分且解封跳过删除。
        for rule in rules:
            if self._rule_covers(rule, ip):
                return f"external:{rule['priority']}"
        used = {r.get("priority") for r in rules}
        priority = self.PRIORITY_MIN
        while priority in used and priority < self.PRIORITY_MAX:
            priority += 1
        if priority >= self.PRIORITY_MAX:
            raise BlockError("GCP 防火墙策略规则优先级已耗尽")
        body = {
            "priority": priority,
            "direction": "INGRESS",
            "action": "deny",
            "description": f"{self.PLATFORM_MARKER} 自动封堵 {ip}",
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
        self._request("POST", f"{self._policy_path()}/addRule", json=body)
        return f"platform:{priority}"

    def _block_classic(self, ip: str) -> str:
        # 读改写 sourceRanges：写冲突时重读重试，不覆盖他人刚加的项。
        for attempt in range(_WRITE_RETRIES):
            try:
                rule = self._get_classic()
                self._validate_classic(rule, self.policy_name)
                ranges = list(rule.get("sourceRanges") or [])
                if self._ranges_cover(ranges, ip):
                    # 原本就在人工规则里（精确项或覆盖网段）：外部
                    # 已拦截，解封不得移除人工项。
                    return f"external:classic:{self.policy_name}:{ip}"
                self._request(
                    "PATCH", self._classic_path(),
                    json={"sourceRanges": ranges + [self._cidr(ip)]})
                return f"platform:classic:{self.policy_name}:{ip}"
            except BlockError as exc:
                if attempt == _WRITE_RETRIES - 1 or \
                        not _is_write_conflict(exc):
                    raise
        raise BlockError("GCP 经典规则封堵重试耗尽")  # pragma: no cover

    def unblock(self, ip: str, external_ref: str = "",
                domain: str = "") -> Optional[str]:
        """解封。返回说明文案（如外部规则跳过删除）或 None。

        external 引用直接跳过删除；平台引用删除前重读核验标记，
        标记不符拒绝删除并抛 BlockError（台账保留 active+error，
        不假装已解，也不误删管理员改过的规则）。
        """
        ref = str(external_ref or "").strip()
        if ref.startswith("external:"):
            return ("该 IP 由外部（人工）GCP 规则拦截，平台未认领，"
                    "解封跳过删除，人工规则保留；如需放行请在 GCP "
                    "控制台改人工规则")
        if ref.startswith(("platform:classic:", "classic:")) or \
                (self.firewall_type == "classic" and not ref
                 .removeprefix("platform:").isdigit()):
            return self._unblock_classic(ip, ref)
        return self._unblock_policy(ip, ref)

    def _unblock_classic(self, ip: str, ref: str) -> Optional[str]:
        # platform:classic:<名>:<ip> 为平台加的项；旧 classic:<名>:<ip>
        # 无法区分平台/原本就有，按旧语义只移除该 IP 精确项。
        name = self.policy_name
        for prefix in ("platform:classic:", "classic:"):
            if ref.startswith(prefix):
                name = ref[len(prefix):].rsplit(":", 1)[0] or name
                break
        for attempt in range(_WRITE_RETRIES):
            try:
                try:
                    rule = self._get_classic(name)
                except BlockError as exc:
                    if exc.status_code == 404:
                        return None  # 规则已删，视为已解封
                    raise
                cidr = self._cidr(ip)
                ranges = list(rule.get("sourceRanges") or [])
                kept = [r for r in ranges if r not in (cidr, ip)]
                if len(kept) != len(ranges):
                    # 只移除平台加的该 IP 一项，人工其他项原样保留
                    self._request("PATCH", self._classic_path(name),
                                  json={"sourceRanges": kept})
                return None
            except BlockError as exc:
                if attempt == _WRITE_RETRIES - 1 or \
                        not _is_write_conflict(exc):
                    raise
        return None  # pragma: no cover

    def _unblock_policy(self, ip: str, ref: str) -> Optional[str]:
        priority = None
        raw = ref.removeprefix("platform:")
        if raw.isdigit():
            priority = int(raw)  # platform:<p> 或旧台账纯数字
        policy = self._get_policy()
        rules = policy.get("rules") or []
        if priority is None:
            # 无引用（台账丢失等）：只找平台标记规则，人工规则不删
            for rule in rules:
                if self._rule_covers(rule, ip) and \
                        self._is_platform_rule(rule):
                    priority = rule.get("priority")
                    break
            if priority is None:
                if any(self._rule_covers(r, ip) for r in rules):
                    return ("该 IP 由外部（人工）GCP 规则拦截，平台"
                            "未认领，解封跳过删除，人工规则保留")
                return None  # 策略里已没有该 IP，视为已解封
        rule = next((r for r in rules
                     if r.get("priority") == priority), None)
        if rule is None:
            return None  # 规则已不存在，视为已解封
        if not self._is_platform_rule(rule):
            raise BlockError(
                f"GCP 策略 priority={priority} 规则 description "
                "无平台标记（可能被管理员改过或为人工规则），"
                "拒绝删除以防误删，请人工核对后再处理")
        ranges = (rule.get("match") or {}).get("srcIpRanges") or []
        if not self._ranges_cover(ranges, ip):
            raise BlockError(
                f"GCP 平台规则 priority={priority} 已不含 {ip}"
                "（可能被人工改作他用），拒绝删除，请人工核对")
        others = [r for r in ranges
                  if r not in (self._cidr(ip), ip)]
        if others:
            raise BlockError(
                f"GCP 平台规则 priority={priority} 还含其他网段"
                f"（{'、'.join(str(o) for o in others[:5])}），"
                "整条删除会误伤，拒绝删除，请人工拆分后再解封")
        self._request("POST", f"{self._policy_path()}/removeRule",
                      params={"priority": priority})
        return None

    def check(self, ip: str, external_ref: str = "",
              domain: str = ""):
        """回查：外部 GCP 规则是否仍拦截该 IP（只读不改）。

        返回 (一致?, 说明)；人工规则含 IP 视为一致（外部拦截），
        回查永不删改人工规则。API 失败抛 BlockError。
        """
        ref = str(external_ref or "").strip()
        classic_ref = ref.removeprefix("external:") \
            .removeprefix("platform:")
        if classic_ref.startswith("classic:") or \
                (self.firewall_type == "classic" and not classic_ref.isdigit()):
            name = self.policy_name
            if classic_ref.startswith("classic:"):
                name = classic_ref[len("classic:"):].rsplit(":", 1)[0] or name
            try:
                rule = self._get_classic(name)
            except BlockError as exc:
                if exc.status_code == 404:
                    return False, (f"GCP 经典规则「{name}」已不存在，"
                                   "外部已无拦截，未自动重封")
                raise
            if self._ranges_cover(rule.get("sourceRanges") or [], ip):
                owner = "人工" if ref.startswith("external:") else "平台"
                return True, f"GCP 经典规则「{name}」sourceRanges 仍含该 IP（{owner}项）"
            return False, (f"GCP 经典规则「{name}」sourceRanges 已无该 IP，"
                           "可能被人工移除，未自动重封")
        policy = self._get_policy()
        rules = policy.get("rules") or []
        raw = ref.removeprefix("external:").removeprefix("platform:")
        if raw.isdigit():
            priority = int(raw)
            rule = next((r for r in rules
                         if r.get("priority") == priority), None)
            if rule is None:
                return False, (f"GCP 策略 priority={priority} 规则已不存在，"
                               "外部已无拦截，未自动重封")
            if not self._rule_covers(rule, ip):
                return False, (f"GCP 策略 priority={priority} 规则已不含该 IP"
                               "（或已停用/改向），未自动重封")
            if ref.startswith("external:"):
                return True, f"人工 GCP 规则 priority={priority} 仍拦截该 IP（外部拦截）"
            if not self._is_platform_rule(rule):
                return False, (f"GCP 策略 priority={priority} 规则 description "
                               "平台标记已消失（可能被管理员改过），未自动处理")
            return True, f"GCP 平台规则 priority={priority} 仍拦截该 IP"
        if any(self._rule_covers(r, ip) for r in rules):
            return True, "GCP 策略中仍有 deny 规则拦截该 IP"
        return False, "GCP 策略中已无拦截该 IP 的 deny 规则，未自动重封"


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
        env = dict(self.env_extra)
        env.setdefault("TARGET_IP", ip)
        env.setdefault("TARGET_DOMAIN", domain or "")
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
                domain: str = "") -> None:
        # 无解封语义：由 unblock_entry 标记状态并提示人工解封
        raise BlockError("脚本渠道无自动解封语义，需人工/脚本解封")

    def check(self, ip: str, external_ref: str = "", domain: str = ""):
        return None, "脚本渠道无外部规则可回查，需人工确认封堵是否仍生效"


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
    q = db.query(BlocklistEntry).filter(
        BlocklistEntry.ip == ip, BlocklistEntry.channel == channel,
        BlocklistEntry.status == status)
    if channel == "cloudflare":
        # CF 按攻击域名分行：同 IP 打两个域名是两条封堵，互不续期串扰
        q = q.filter(BlocklistEntry.domain == normalize_domain(domain))
    rows = q.order_by(BlocklistEntry.id.desc())
    if channel == "script" and script_id:
        # 脚本按脚本分行：同 IP 不同封堵脚本互不串扰
        for row in rows.all():
            if ScriptChannel.parse_ref(row.external_ref).get("script_id") == script_id:
                return _SingleRowQuery(row)
        return _SingleRowQuery(None)
    return rows


class _SingleRowQuery:
    def __init__(self, row):
        self._row = row

    def first(self):
        return self._row


def _active_entry(db, ip, channel, domain="", script_id=None):
    return _entry_query(db, ip, channel, "active", domain, script_id).first()


def _merge_ref(old: str, new: str) -> str:
    """续期/同步时合并 external_ref：平台引用不被 external 降级。

    经典模式平台加的 IP 再次 block 时只看到「已在 sourceRanges」，
    会返回 external 引用；若覆盖台账的 platform 引用，解封将跳过
    移除、平台项残留。故已有 platform 引用时保留。
    """
    if str(old or "").startswith("platform:") and \
            str(new or "").startswith("external:"):
        return old
    return new or old or ""


def _block_success_message(channel_name: str, ref: str) -> str:
    """封堵成功文案；CF 附落点（Zone+规则名+规则 ID）便于后台核对。"""
    if channel_name == "cloudflare":
        landing = CloudflareChannel.landing_text(ref or "")
        if landing:
            return f"封堵成功，落点：{landing}"
    if channel_name == "gcp" and str(ref or "").startswith("external:"):
        return ("外部已拦截：人工 GCP 规则已含该 IP，平台未认领、"
                "未新建规则，解封时不会删除人工规则")
    return "封堵成功"


def block_ip(db: Session, raw_ip, channels, duration_hours=None, source="manual",
             reason="", operator="", client: Optional[httpx.Client] = None,
             mode: str = "auto", domain: str = "", script_id=None,
             env_extra=None) -> list:
    """封一个 IP 到指定途径。返回每途径结果 dict 列表。

    domain 是攻击域名：CF 只封该域名对应 Zone 的安全规则，域名
    为空/未配置时 CF 落 pending/failed 并写明原因、不下发；GCP
    不受域名影响。mode=auto 立即调 API；mode=manual 只落 pending
    待确认记录，不调 API，台账页确认（可改选域名）后才执行。
    已 active 只续期（expires_at 取更晚者）；失败落 failed 行不抛
    异常，调用方据结果决定通知文案。白名单/内网直接 skipped。
    同 IP+渠道并发封堵在进程内串行化（_block_lock），跨进程由
    DB 唯一约束兜底、冲突时回收重复行（见 _block_one_channel）。
    """
    ip = parse_ip(raw_ip)
    domain = normalize_domain(domain)
    skip = blockable_reason(db, raw_ip)
    if skip:
        return [{"ip": str(raw_ip), "channel": c, "status": "skipped",
                 "domain": domain, "message": skip} for c in channels]
    ip_text = str(ip)
    now = local_now()
    expires = now + timedelta(hours=float(duration_hours)) if duration_hours else None
    results = []
    for channel_name in channels:
        with _block_lock(ip_text, channel_name, domain, script_id):
            results.append(_block_one_channel(
                db, ip_text, channel_name, domain=domain, mode=mode,
                source=source, reason=reason, operator=operator,
                client=client, script_id=script_id, env_extra=env_extra,
                now=now, expires=expires))
    return results


def _duplicate_result(db, ip_text, channel_name, domain, script_id):
    """唯一约束冲突后回收：找已存在的 active/pending 行返回其结果。"""
    db.rollback()
    for status in ("active", "pending"):
        existing = _entry_query(
            db, ip_text, channel_name, status, domain, script_id).first()
        if existing:
            return {"ip": ip_text, "channel": channel_name,
                    "domain": domain, "status": status,
                    "message": "已在封堵中" if status == "active"
                    else "已有待确认记录",
                    "entry_id": existing.id}
    return None


def _block_one_channel(db, ip_text, channel_name, *, domain, mode,
                       source, reason, operator, client, script_id,
                       env_extra, now, expires) -> dict:
    existing = _active_entry(db, ip_text, channel_name, domain, script_id)
    if existing and mode == "manual":
        return {"ip": ip_text, "channel": channel_name, "domain": domain,
                "status": "active", "message": "已在封堵中",
                "entry_id": existing.id}
    if existing:
        if expires and (existing.expires_at is None or expires > existing.expires_at):
            existing.expires_at = expires
        existing.reason = reason or existing.reason
        if domain and not existing.domain:
            existing.domain = domain
        # 续期只同步攻击域名对应 Zone（人工改动的规则自愈）
        message = "已在封堵中，已续期"
        try:
            ref = get_channel(db, channel_name, client=client, script_id=script_id,
                        operator=operator, env_extra=env_extra).block(
                ip_text, domain=existing.domain or domain)
            existing.external_ref = _merge_ref(existing.external_ref, ref)
            existing.error = ""
            if existing.external_ref.startswith("external:"):
                message = _block_success_message(channel_name, ref)
        except BlockError as exc:
            if getattr(exc, "partial_ref", ""):
                existing.external_ref = exc.partial_ref
            existing.error = str(exc)
            message = f"已续期，但同步封堵部分失败：{exc}"
        db.commit()
        return {"ip": ip_text, "channel": channel_name, "domain": domain,
                "status": "active", "message": message,
                "entry_id": existing.id}
    if mode == "manual":
        pending = _entry_query(
            db, ip_text, channel_name, "pending", domain, script_id).first()
        if pending:
            return {"ip": ip_text, "channel": channel_name, "domain": domain,
                    "status": "pending", "message": "已有待确认记录",
                    "entry_id": pending.id}
        route_error = ""
        if channel_name == "cloudflare" and not normalize_domain(domain):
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
        try:
            db.commit()
        except IntegrityError:
            dup = _duplicate_result(db, ip_text, channel_name, domain,
                                    script_id)
            if dup:
                return dup
            raise
        return {"ip": ip_text, "channel": channel_name, "domain": domain,
                "status": "pending",
                "message": route_error or "待人工确认封堵",
                "entry_id": entry.id}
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
    except BlockError as exc:
        entry.error = str(exc)
        if getattr(exc, "partial_ref", ""):
            entry.external_ref = exc.partial_ref
        _audit(db, operator, "封堵IP", ip_text, status="failure",
               detail=f"channel={channel_name} error={exc}")
        db.commit()
        return {"ip": ip_text, "channel": channel_name, "domain": domain,
                "status": "failed", "message": str(exc),
                "entry_id": entry.id}
    entry.status = "active"
    entry.external_ref = ref or ""
    entry.error = ""
    _audit(db, operator, "封堵IP", ip_text,
           detail=f"channel={channel_name} source={source}")
    dup_id = entry.id
    try:
        db.commit()
    except IntegrityError:
        # 跨进程并发：另一进程已建 active 行，本行回收删除，
        # 外部规则由对方台账持有（同 IP 规则本身幂等）。
        dup = _duplicate_result(db, ip_text, channel_name, domain,
                                script_id)
        if dup and dup["entry_id"] != dup_id:
            own = db.query(BlocklistEntry).filter(
                BlocklistEntry.id == dup_id).first()
            if own:
                db.delete(own)
                db.commit()
            return dup
        raise
    return {"ip": ip_text, "channel": channel_name, "domain": domain,
            "status": "active",
            "message": _block_success_message(channel_name, ref),
            "entry_id": entry.id}


def unblock_entry(db: Session, entry: BlocklistEntry, operator="",
                  client: Optional[httpx.Client] = None,
                  final_status="removed") -> dict:
    """解封一条台账。失败保留原状态 + error，不假成功。"""
    with _block_lock(entry.ip, entry.channel, entry.domain or ""):
        return _unblock_entry_locked(db, entry, operator, client,
                                     final_status)


def _unblock_entry_locked(db, entry, operator, client, final_status):

    if entry.status in ("removed", "expired"):
        return {"entry_id": entry.id, "status": entry.status, "message": "已解封"}
    if entry.channel == "script":
        # 脚本无自动解封语义：只标记状态，明确提示需人工/脚本解封
        entry.status = final_status
        entry.error = "脚本渠道无自动解封语义，已标记到期/解封，需人工或解封脚本处理"
        _audit(db, operator, "解封IP", entry.ip,
               detail=f"channel=script status={final_status} 需人工解封")
        db.commit()
        return {"entry_id": entry.id, "status": final_status,
                "message": entry.error}
    note = None
    try:
        note = get_channel(db, entry.channel, client=client).unblock(
            entry.ip, entry.external_ref or "", domain=entry.domain or "")
    except BlockError as exc:
        entry.error = str(exc)
        if getattr(exc, "partial_ref", ""):
            entry.external_ref = exc.partial_ref
        _audit(db, operator, "解封IP", entry.ip, status="failure",
               detail=f"channel={entry.channel} error={exc}")
        db.commit()
        return {"entry_id": entry.id, "status": entry.status, "message": str(exc)}
    entry.status = final_status
    # 外部人工规则跳过删除等说明留在 error 供台账页展示，不假装已放行
    entry.error = note or ""
    _audit(db, operator, "解封IP", entry.ip,
           detail=f"channel={entry.channel} status={final_status}"
                  + (f" note={note}" if note else ""))
    db.commit()
    return {"entry_id": entry.id, "status": final_status,
            "message": note or "解封成功"}


def retry_entry(db: Session, entry: BlocklistEntry, operator="",
                client: Optional[httpx.Client] = None,
                domain: Optional[str] = None) -> dict:
    """重试 failed 行：重新调 API，成功转 active。domain 可改选攻击域名。"""
    with _block_lock(entry.ip, entry.channel, entry.domain or ""):
        return _retry_entry_locked(db, entry, operator, client, domain)


def _retry_entry_locked(db, entry, operator, client, domain):
    if entry.status != "failed":
        return {"entry_id": entry.id, "status": entry.status,
                "message": "只有失败记录可重试"}
    skip = blockable_reason(db, entry.ip)
    if skip:
        return {"entry_id": entry.id, "status": "failed", "message": skip}
    if domain is not None:
        entry.domain = normalize_domain(domain)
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
    db.commit()
    return {"entry_id": entry.id, "status": "active",
            "message": _block_success_message(entry.channel, ref)}


def confirm_entry(db: Session, entry: BlocklistEntry, operator="",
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
    entry.channel = chosen[0]
    if domain is not None:
        entry.domain = normalize_domain(domain)
    if script_id:
        ref = ScriptChannel.parse_ref(entry.external_ref)
        ref["script_id"] = script_id
        entry.external_ref = json.dumps(ref, ensure_ascii=False)
    entry.operator = operator
    db.commit()
    results = []
    for extra_channel in chosen[1:]:
        results.extend(block_ip(
            db, entry.ip, [extra_channel],
            duration_hours=None, source=entry.source, reason=entry.reason,
            operator=operator, client=client, mode="manual",
            domain=entry.domain or "",
            script_id=script_id or ScriptChannel.parse_ref(
                entry.external_ref).get("script_id")))
        # 新建的 pending 立即确认（递归一层，channels 已定）
        for r in results:
            if r["status"] == "pending" and r.get("entry_id"):
                sub = db.query(BlocklistEntry).get(r["entry_id"])
                if sub and sub.id != entry.id:
                    confirm_entry(db, sub, operator=operator, client=client)
    # 本条执行
    now = local_now()
    if entry.expires_at and entry.expires_at <= now:
        entry.expires_at = None  # 待确认期间已过期则改为永久，避免确认即解封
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
        return {"entry_id": entry.id, "status": "failed", "message": str(exc)}
    entry.status = "active"
    entry.external_ref = ref or ""
    entry.error = ""
    entry.blocked_at = now
    _audit(db, operator, "确认封堵", entry.ip, detail=f"channel={entry.channel}")
    db.commit()
    return {"entry_id": entry.id, "status": "active",
            "message": _block_success_message(entry.channel, ref)}


def reject_entry(db: Session, entry: BlocklistEntry, operator="") -> dict:
    """驳回 pending 记录，留痕不调 API。"""
    if entry.status != "pending":
        return {"entry_id": entry.id, "status": entry.status,
                "message": "只有待确认记录可驳回"}
    entry.status = "rejected"
    entry.operator = operator
    _audit(db, operator, "驳回封堵", entry.ip, detail=f"channel={entry.channel}")
    db.commit()
    return {"entry_id": entry.id, "status": "rejected", "message": "已驳回"}


def renew_entry(db: Session, entry: BlocklistEntry, duration_hours=24,
                operator="", client: Optional[httpx.Client] = None) -> dict:
    with _block_lock(entry.ip, entry.channel, entry.domain or ""):
        return _renew_entry_locked(db, entry, duration_hours, operator,
                                   client)


def _renew_entry_locked(db, entry, duration_hours, operator, client):
    """续期并同步攻击域名对应 Zone（人工改动自愈）。

    同步失败时到期时间照常延长（已封域名不因续期失败提前解封），
    错误落台账并返回 failed 供界面报错，不假成功。
    """
    if entry.status != "active":
        return {"entry_id": entry.id, "status": entry.status,
                "message": "只有生效中的封堵可续期"}
    base = max(entry.expires_at or local_now(), local_now())
    entry.expires_at = base + timedelta(hours=float(duration_hours))
    try:
        ref = get_channel(db, entry.channel, client=client,
                        script_id=ScriptChannel.parse_ref(entry.external_ref).get('script_id'),
                        operator=operator).block(
            entry.ip, domain=entry.domain or "")
        entry.external_ref = _merge_ref(entry.external_ref, ref)
        entry.error = ""
    except BlockError as exc:
        if getattr(exc, "partial_ref", ""):
            entry.external_ref = exc.partial_ref
        entry.error = str(exc)
        _audit(db, operator, "续期封堵", entry.ip, status="failure",
               detail=f"channel={entry.channel} error={exc}")
        db.commit()
        return {"entry_id": entry.id, "status": "failed",
                "message": f"已续期至 {entry.expires_at:%Y-%m-%d %H:%M}，"
                           f"但同步封堵部分失败：{exc}"}
    _audit(db, operator, "续期封堵", entry.ip, detail=f"channel={entry.channel}")
    db.commit()
    return {"entry_id": entry.id, "status": "active",
            "message": f"{entry.ip} 已续期至 {entry.expires_at:%Y-%m-%d %H:%M}"}


# ── 封堵状态回查 ──────────────────────────────────────────────────────
# 模型字段（迁移集成）：blocklist.last_checked_at DATETIME NULL、
# verify_status VARCHAR(32) DEFAULT ''（''/ok/abnormal/error/
# unsupported）、verify_error TEXT。字段未迁移时用 getattr 兜底，
# 异常原因同时镜像进 error 供现有台账页展示；状态保持 active
# 不变（到期解封/手动解封语义不受影响），不自动重封、不删人工规则。

def _set_verify(entry, status, message):
    entry.verify_status = status
    entry.verify_error = "" if status == "ok" else message
    entry.last_checked_at = local_now()
    if status == "abnormal":
        entry.error = f"回查异常：{message}"
    elif status == "ok" and str(entry.error or "").startswith("回查异常"):
        entry.error = ""


def verify_entry(db: Session, entry: BlocklistEntry, operator="",
                 client: Optional[httpx.Client] = None) -> dict:
    """手动/定期回查一条已封台账与外部规则是否一致（只读外部）。

    一致：verify_status=ok 并更新 last_checked_at；外部已无该 IP/
    规则不存在：verify_status=abnormal + 原因，状态保持 active，
    不自动重封、不删人工规则；API 失败：verify_status=error
    （与外部缺失区分）。脚本渠道无外部规则可查：unsupported。
    """
    if entry.status not in ("active", "blocked"):
        return {"entry_id": entry.id, "status": entry.status,
                "verify_status": getattr(entry, "verify_status", "") or "",
                "message": "只有封堵中的记录可回查"}
    with _block_lock(entry.ip, entry.channel, entry.domain or ""):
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


def _fmt_dt(value) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S") if value else ""


def verify_active_blocks(db: Session, operator="scheduler",
                         client: Optional[httpx.Client] = None,
                         limit=200) -> dict:
    """定期回查入口（调度器周期调用）：逐条回查 active 台账。

    只标记异常，不自动重封/解封/删人工规则。返回计数汇总。
    """
    rows = (db.query(BlocklistEntry)
            .filter(BlocklistEntry.status == "active",
                    BlocklistEntry.channel.in_(("cloudflare", "gcp")))
            .order_by(BlocklistEntry.id.asc()).limit(limit).all())
    counts = {"checked": 0, "ok": 0, "abnormal": 0, "error": 0}
    for entry in rows:
        result = verify_entry(db, entry, operator=operator, client=client)
        counts["checked"] += 1
        if result["verify_status"] in counts:
            counts[result["verify_status"]] += 1
    if rows:
        logger.info("auto_block verify sweep: %s", counts)
    return counts


def expire_due_blocks(db: Session, client: Optional[httpx.Client] = None) -> dict:
    """调度器周期调用：到期 active 行逐个解封。失败保留 active 下轮再试。"""
    now = local_now()
    due = (
        db.query(BlocklistEntry)
        .filter(BlocklistEntry.status == "active",
                BlocklistEntry.expires_at.isnot(None),
                BlocklistEntry.expires_at <= now)
        .all()
    )
    done = failed = 0
    for entry in due:
        result = unblock_entry(db, entry, operator="scheduler",
                               client=client, final_status="expired")
        if result["status"] == "expired":
            done += 1
        else:
            failed += 1
    if due:
        logger.info("auto_block expiry sweep: %s expired, %s failed", done, failed)
    return {"expired": done, "failed": failed}
