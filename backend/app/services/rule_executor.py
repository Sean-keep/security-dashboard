import hashlib
import json
from datetime import datetime, timedelta

from app.utils.timezone import epoch_ms_to_local, local_now
from sqlalchemy import text as sa_text
from app.models.address import Address
from app.models.alert import Alert
from app.models.rule import Rule
from app.models.execution_log import RuleExecutionLog
from app.api.addresses import _lookup_country_single
from app.core.logging import get_logger
from app.core.secret_compat import decrypt_bot_token
from app.services.count_watermark import (
    get_watermark, get_watermark_or_legacy, set_watermark,
    window_delta)

logger = get_logger(__name__)

# 同一 (rule, src_ip, title) 在这个窗口里只产生一条告警；窗口过后再命中算
# 「又一次事件」，开新行并重新推送。规则可用 action.dedup_cooldown 覆盖。
DEFAULT_DEDUP_COOLDOWN_SECONDS = 900

_SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

# 域名类字段（与 es_service 约定一致，含常见变体；纯数字子域如
# 0.example.com 是合法域名，只有恰好为 0/"0" 才是脏值）
DOMAIN_FIELDS = (
    "server_name", "domain", "host", "hostname", "攻击域名",
    "http.host", "http_host", "request_host", "vhost",
    "serverName", "domain_name", "Host",
)


def clean_domain(value) -> str:
    """域名归一化：脏值（空/0/"0"）→空串；URL/端口/尾点/大小写统一。"""
    if value in (None, "", 0, "0"):
        return ""
    text = str(value).strip()
    if text in ("", "0"):
        return ""
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0].split("?", 1)[0]
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    if ":" in text and not text.startswith("["):
        text = text.split(":", 1)[0]
    return text.rstrip(".").lower()


def _domain_from_row(row: dict) -> str:
    for field in DOMAIN_FIELDS:
        value = clean_domain(row.get(field))
        if value:
            return value
        value = clean_domain(row.get(f"{field}.keyword"))
        if value:
            return value
    # nested 形态：{"http": {"host": "..."}}
    http = row.get("http")
    if isinstance(http, dict):
        return clean_domain(http.get("host") or http.get("hostname"))
    return ""


def record_domain(record: dict) -> str:
    """域名统一解析入口：多来源按优先级取第一个非空合法值。

    空串/null/0 不遮蔽后续来源；本行没有再看 _stages 各 stage 行
    （域名可能只在非第一 stage），同 IP 行优先。
    """
    if not isinstance(record, dict):
        return ""
    value = _domain_from_row(record)
    if value:
        return value
    ip = record.get("src_ip") or record.get("ip_address") or record.get("攻击地址")
    stage_rows = []
    for rows in (record.get("_stages") or {}).values():
        stage_rows.extend(rows if isinstance(rows, list) else [rows])
    stage_rows = [r for r in stage_rows if isinstance(r, dict)]
    if ip:
        # 同 IP 行优先；对不上时若全部 stage 行只有一个域名（单站点
        # 规则显式把攻击域名映射到阶段2，正常靠它取域名），采用唯一
        # 域名；多个不同域名不猜。
        for row in stage_rows:
            if str(row.get("src_ip") or row.get("ip_address") or "") == str(ip):
                value = _domain_from_row(row)
                if value:
                    return value
        domains = {v for v in (_domain_from_row(r) for r in stage_rows) if v}
        if len(domains) != 1:
            return ""
        # 截断子集唯一域名是猜测（深夜评 P1-15）：任一 stage
        # 诊断 truncated 时不采用，留给同 IP 补查/主行域名。
        diags = record.get("_stage_diagnostics") or []
        if any(isinstance(d, dict) and d.get("truncated")
               for d in diags):
            return ""
        return next(iter(domains))
    for row in stage_rows:
        value = _domain_from_row(row)
        if value:
            return value
    return ""


def record_domains(record: dict, for_blocking: bool = False) -> list:
    """全部攻击域名：_domains 优先，其次单域名解析。

    for_blocking=True 时排除历史补查域名（深夜评 P1-15）：
    无时间窗兜底查到的域名本轮未必被攻击，不进逐域名封堵/
    关联计数；告警展示仍可用它恢复。
    """
    domains = []
    historical = set()
    if for_blocking and isinstance(record, dict):
        historical = {clean_domain(d) for d in
                      record.get("_historical_domains") or []}
    for d in (record.get("_domains") or []) if isinstance(record, dict) else []:
        v = clean_domain(d)
        if v and v not in domains and v not in historical:
            domains.append(v)
    single = record_domain(record)
    if single and single not in domains and single not in historical:
        domains.append(single)
    return domains


def parse_count(value, default=0) -> int:
    """计数解析容错（深夜评 P1-17）："12.0"/12.0 不再抛错
    拖垮整个动作；非法值退 default，负数钳 0。"""
    if isinstance(value, bool) or value in (None, ""):
        return default
    try:
        return max(0, int(round(float(value))))
    except (TypeError, ValueError):
        return default


# 总次数类字段（别名改名后仍认，深夜评 P1-13）：200 次数等
# 富化字段不在内，不能冒充总次数。
_COUNT_KEYS = ("count", "attack_count", "doc_count", "total_count",
               "hits_total", "attack_total", "total", "hits",
               "攻击总次数", "攻击次数")


def record_count(record: dict, action: dict = None,
                 resolve=None) -> int:
    """一条结果的总次数：动作映射 > output_mapping 次数类
    输出/字段 > 常见计数字段。别名改名（如 hits_total）时
    旧逻辑只认 count，次数恒 1（深夜评 P1-13）。"""
    if not isinstance(record, dict):
        return 1
    if action and resolve is not None:
        mapped = resolve(
            (action.get("mapping") or {}).get("attack_count", ""),
            record)
        if mapped not in (None, ""):
            return parse_count(mapped, 1)
    om = record.get("_output_mapping") or {}
    # 次数类输出优先（攻击总次数 > 攻击次数），值可能在输出名
    # 或反向映射后的字段名下；200请求数等富化输出不算。
    candidates = []
    for out, info in om.items():
        field = info.get("field", "") if isinstance(info, dict) \
            else str(info or "")
        # 200请求数等富化输出即使 field 同名 count 也不算总次数
        if "请求数" in str(out):
            continue
        if "总次数" in str(out) or field in (
                "count", "attack_count", "total_count", "hits_total",
                "attack_total"):
            candidates.insert(0, (out, field))
        elif "次数" in str(out) or field in _COUNT_KEYS:
            candidates.append((out, field))
    for out, field in candidates:
        for key in (out, field):
            if key and record.get(key) not in (None, ""):
                return parse_count(record.get(key), 1)
    for key in _COUNT_KEYS:
        if record.get(key) not in (None, ""):
            return parse_count(record.get(key), 1)
    return 1


def record_execution_log(db, rule_id, rule_name="", alert_count=0, detail=None,
                         status="success", error_message=None,
                         duration_ms=0, triggered_by="scheduler"):
    """创建一条规则执行记录。
    使用 raw SQL 写入，避免 ORM 表缓存导致 detail 列不可用。
    detail 可传 dict（自动序列化为 JSON 字符串）或字符串。

    ``status`` 除了 success / error 还有 ``missed`` —— 错过触发窗口或被
    ``max_instances=1`` 丢弃的那一轮。以前这类漏跑一点痕迹都不留。
    """
    try:
        if isinstance(detail, (dict, list)):
            detail_str = json.dumps(detail, ensure_ascii=False, default=str)
        else:
            detail_str = detail or ""
        db.execute(
            sa_text(
                """INSERT INTO rule_execution_logs
                   (rule_id, rule_name, executed_at, alert_count, detail, status, error_message,
                    duration_ms, triggered_by)
                   VALUES (:rule_id, :rule_name, :executed_at, :alert_count, :detail, :status, :error_message,
                           :duration_ms, :triggered_by)"""
            ),
            {
                "rule_id": rule_id,
                "rule_name": rule_name or "",
                "executed_at": local_now(),
                "alert_count": alert_count or 0,
                "detail": detail_str,
                "status": status,
                "error_message": error_message,
                "duration_ms": int(duration_ms or 0),
                "triggered_by": triggered_by or "scheduler",
            }
        )
        db.commit()
        return True
    except Exception as e:
        try:
            db.rollback()
        except Exception:
            pass
        logger.warning("failed to record execution log: %s", e, extra={"event": "execution_log.write_failed"})
        return None


def render_alert_template(template: str, result: dict, output_mapping: dict = None) -> str:
    """Render alert template by replacing {field} placeholders.
    
    Supports:
    - Simple field: {field_name}  →  result.get(field_name) or fallback
    - Stage field: {stage.field}  →  result._stages[stage][0].field
    
    Fallback: if {field_name} not found but output_mapping maps it to an English
    field name, use the English key value (handles reverse_output_mapping side-effect).
    """
    if not template:
        return ""
    import re as _re

    # Grafana / Alertmanager 的 Go 模板语法：`{{$labels.route}}`、`{{ $labels.job }}`。
    # 写 PromQL 规则时从 Grafana 把模板一起抄过来是很自然的事，原样留着标题里
    # 就是一堆花括号。先归一化成平台的 `{labels.xxx}`，后面统一按 dict 取值。
    # `$value` 同理映射到 `{value}`。
    template = _re.sub(r"\{\{\s*\$?labels\.([A-Za-z0-9_]+)\s*\}\}", r"{labels.\1}", template)
    template = _re.sub(r"\{\{\s*\$value\s*\}\}", "{value}", template)

    # Build reverse map: Chinese key → English key
    # Also support _output_mapping injected by reverse_output_mapping()
    _om = output_mapping or result.get("_output_mapping")
    reverse_map = {}
    _om_info = {}
    if _om:
        for out_name, mapping_info in _om.items():
            if isinstance(mapping_info, dict):
                f = mapping_info.get("field", "")
                _om_info[out_name] = mapping_info
            else:
                f = str(mapping_info)
                _om_info[out_name] = {"field": f}
            if f:
                reverse_map[out_name] = f

    def replacer(match):
        path = match.group(1)
        parts = path.split(".")
        if len(parts) == 2:
            stage_name, field = parts
            if stage_name in result.get("_stages", {}):
                stage_results = result["_stages"][stage_name]
                if isinstance(stage_results, list) and stage_results:
                    val = stage_results[0].get(field, match.group(0))
                elif isinstance(stage_results, dict):
                    val = stage_results.get(field, match.group(0))
                else:
                    val = match.group(0)
            else:
                # `{labels.route}` 这类：第一段不是阶段名，而是结果行里的 dict
                # （指标行的 labels 就是这么带的）。以前这种情况一律原样留下
                # 占位符，标题里就是一串 `{labels.route}`。只在「本来就要留字面量」
                # 的地方生效，不影响任何已有的阶段路径。
                holder = result.get(stage_name)
                if isinstance(holder, dict) and field in holder:
                    val = holder[field]
                else:
                    val = match.group(0)
        else:
            # Simple field: try original key first
            val = result.get(path)
            # If not found, and output_mapping maps this placeholder to a stage
            # field, resolve it from _stages (avoids flat-key collision where
            # multiple outputs map to the same English key like "count")
            if val is None and path in _om_info:
                info = _om_info[path]
                src = info.get("from_stage")
                field = info.get("field", "")
                if src and field and src in result.get("_stages", {}):
                    stage_rows = result["_stages"][src]
                    if isinstance(stage_rows, list) and stage_rows:
                        # Try to match by src_ip to get the right row
                        matched = None
                        current_ip = result.get("src_ip", result.get("remote_addr"))
                        if current_ip:
                            for sr in stage_rows:
                                if sr.get("src_ip") == current_ip:
                                    matched = sr
                                    break
                        # Only use value if we found an exact match;
                        # don't fall back to stage_rows[0] which may be a different IP
                        if matched:
                            v2 = matched.get(field)
                            if v2 is not None:
                                val = v2
                    elif isinstance(stage_rows, dict):
                        v2 = stage_rows.get(field)
                        if v2 is not None:
                            val = v2
            # Fallback: reverse-mapped English key
            if val is None and path in reverse_map:
                val = result.get(reverse_map[path])
            if val is None:
                val = match.group(0)
        # 域名占位符：本行值为空串/null/0 时不遮蔽其他来源，
        # 统一走 record_domain（变体字段/_stages），实在没有显示未知域名
        leaf = path.rsplit(".", 1)[-1]
        if leaf in DOMAIN_FIELDS or path in DOMAIN_FIELDS:
            domain = clean_domain(val) if val != match.group(0) else ""
            return domain or record_domain(result) or "未知域名"
        if not isinstance(val, (str, int, float)):
            val = str(val)
        # 字段值为 0/"0" 时：数字类字段（次数/count）保留，
        # 其他字段（如域名/地址）归一化为空串，避免「攻击域名:0」脏值
        if val in (0, "0") and not ("count" in path or "次数" in path):
            return ""
        return str(val)
    return _re.sub(r"\{([^}]+)\}", replacer, template)

# 全局 reverse_map，由 scheduler_service.py 在 reverse_output_mapping 时注入
_global_output_mapping: dict = {}


def reverse_output_mapping(output_mapping: dict, results: list) -> list:
    """Reverse map output field names back to original field names."""
    if not output_mapping or not results:
        return results
    reverse_map = {}
    for out_name, mapping_info in output_mapping.items():
        if isinstance(mapping_info, dict):
            field = mapping_info.get("field", "")
            if field:
                reverse_map[out_name] = field
        else:
            reverse_map[out_name] = str(mapping_info)
    if not reverse_map:
        return results
    processed = []
    for record in results:
        if not isinstance(record, dict):
            processed.append(record)
            continue
        new_record = {}
        for k, v in record.items():
            new_k = reverse_map.get(k, k)
            # 原输出名始终保留（深夜评 P1-17 反向映射碰撞）：
            # 攻击总次数与 200请求数都映射到 count 时，改名后
            # 只剩一个值，计数/模板取错。反向键非空优先、
            # 空串不遮蔽，原始键各存各的。
            new_record[k] = v
            if new_k != k and (
                    new_k not in new_record
                    or new_record[new_k] in (None, "", 0, "0")):
                new_record[new_k] = v
        domain = record_domain(new_record)
        if domain:
            if not clean_domain(new_record.get("server_name")):
                new_record["server_name"] = domain
            if "攻击域名" in new_record and not clean_domain(new_record["攻击域名"]):
                new_record["攻击域名"] = domain
        processed.append(new_record)
    # Inject output_mapping into results so render_alert_template can use it
    if processed:
        for r in processed:
            if isinstance(r, dict):
                r["_output_mapping"] = output_mapping
    return processed

def _auto_detect_mapping(record: dict) -> dict:
    """Auto-detect field mapping from a record."""
    AUTO_FIELD_MAP = {
        "ip_address": ["src_ip", "source_ip", "client_ip", "ip", "attack_ip", "remote_addr"],
        "domain": ["server_name", "domain", "host", "hostname"],
        "attack_count": ["count", "attack_count", "total_count",
                          "hits_total", "total", "value"],
        "country": ["country", "geo_country"],
        "source": ["source", "rule_source", "log_source"],
        "duration": ["duration", "time_span"],
    }
    mapping = {}
    record_keys_lower = {k.lower(): k for k in record.keys()}
    for model_field, candidates in AUTO_FIELD_MAP.items():
        for candidate in candidates:
            if candidate in record:
                mapping[model_field] = candidate
                break
            if candidate.lower() in record_keys_lower:
                mapping[model_field] = record_keys_lower[candidate.lower()]
                break
    return mapping

class RuleExecutor:
    """规则动作执行器"""
    def __init__(self, db_session):
        self.db_session = db_session
        # 最近一次 process_actions 的分类计数
        self.last_mysql_written = 0
        self.last_alert_count = 0
        self.last_telegram_sent = 0
        self.last_blocked = 0
        # 本轮 auto_block 结果（ip -> [结果]），Telegram 通知附带封堵结论
        self._block_results = {}
        # 一次 process_actions 内共享的去重裁决：fingerprint -> (alert, is_transition)。
        # create_alert 与 telegram 必须看到同一份裁决，否则「同一命中先建告警再推 TG」
        # 会被当成重复而静音。
        self._claims = {}
        # 本执行器新建的告警 id，给 _store_raw_logs_for_alerts 精确用 —— 早先那个
        # 函数靠「最近 1 分钟 + 同 src_ip」猜，一份 500 条的 ES JSON 会写进同 IP 的
        # 所有告警。刻意不在 process_actions 里清零：一个执行器可能跑多个 action。
        self.created_alert_ids = []
        # 本轮计数水位诊断（窗口总数/增量/模式），进执行日志 detail，
        # 让「次数为什么没涨/涨了多少」可查而不是靠猜（P1-12）。
        self.count_diagnostics = []
        # 评审 P1-11/12：动作失败计数进执行详情，规则状态降
        # partial。以前 Telegram/封堵失败只写日志，执行日志仍
        # success，用户以为通知/封堵都成了。
        self.action_failures = []       # [{action, count, reason}]
        self.last_telegram_failed = 0   # 入队失败/配置缺失/超上限未推
        self.last_telegram_deferred = 0  # 已入 outbox 待重试（未送达）
        self.last_block_failed = 0
        self.last_block_skipped = 0     # 白名单/内网/开关关等有意跳过
        self._counted_alert_ids = set()
        # 本轮计数是否降级（夜评 P1-8/深夜评 P1-10）：计数
        # 降级轮次不推进水位、不累增量，健康轮次一次补齐；
        # 展示截断不进此标记。
        self.degraded = False
        # 本轮封堵是否降级（深夜评 P1-15）：自动封堵降待确认。
        self.block_degraded = False
        # 本轮全部 telegram 动作键（深夜评 P1-14 per-action
        # 待补推）；孤儿键由首个 telegram 动作认领。
        self._telegram_action_keys = []
        # 本轮动作含 telegram 时，跃迁先落 telegram_pending，
        # 入队成功才清（夜评 P1-12），崩溃/超上限/入队失败
        # 都能在下一轮补推，不被冷却吞掉。
        self._telegram_expected = False
        self._whitelist_cache = {}

    @staticmethod
    def _rule_key(action) -> str:
        """水位隔离键：规则 id + 窗口指纹（rule_runner 注入
        stages/nodes 哈希；直调时退回规则名/动作配置哈希）。
        规则改窗口或过滤条件即新键，首轮建基线不虚加。"""
        rid = action.get("_rule_id") or action.get("_rule_name") or "manual"
        fp = action.get("_window_fingerprint") or ""
        if not fp:
            basis = {k: v for k, v in action.items()
                     if not k.startswith("_") and k != "bot_token"}
            fp = hashlib.sha1(json.dumps(
                basis, sort_keys=True, ensure_ascii=False,
                default=str).encode("utf-8", "replace")).hexdigest()[:16]
        return f"{rid}:{fp}"[:128]

    @staticmethod
    def _telegram_action_key(action) -> str:
        """telegram 动作身份键：收件人+模板（不存 bot_token）。
        同规则多动作各记各的待补推，互不清标记（P1-14）。"""
        basis = "|".join(str(action.get(k) or "") for k in
                         ("chat_id", "title_template", "template"))
        return hashlib.sha1(
            basis.encode("utf-8", "replace")).hexdigest()[:16]

    @staticmethod
    def _pending_keys(alert) -> list:
        try:
            keys = json.loads(
                getattr(alert, "telegram_pending_actions", "") or "[]")
        except Exception:
            keys = []
        return [str(k) for k in keys] if isinstance(keys, list) else []

    def _set_pending_keys(self, alert, keys) -> None:
        keys = list(dict.fromkeys(keys))
        alert.telegram_pending_actions = json.dumps(keys)
        alert.telegram_pending = 1 if keys else 0

    def _add_pending(self, alert, key) -> None:
        keys = self._pending_keys(alert)
        if key not in keys:
            keys.append(key)
        self._set_pending_keys(alert, keys)

    def _clear_pending(self, alert, key) -> None:
        # 只清本动作键；legacy（pending=1 无键）一并清掉，
        # 它已被本动作认领补推。
        self._set_pending_keys(
            alert, [k for k in self._pending_keys(alert) if k != key])

    def _is_pending_for(self, alert, key) -> bool:
        keys = self._pending_keys(alert)
        if key in keys:
            return True
        if not keys and alert.telegram_pending:
            return True  # legacy 待补推，首个动作认领
        # 孤儿键（动作已改模板/删除）：首个 telegram 动作认领，
        # 否则永远补推不了；其余动作不重复推。
        return bool(keys) and not (
            set(keys) & set(self._telegram_action_keys)) and (
            self._telegram_action_keys
            and key == self._telegram_action_keys[0])

    def _record_action_failure(self, action_type, count, reason):
        if count <= 0:
            return
        self.action_failures.append({
            "action": action_type, "count": int(count),
            "reason": str(reason)[:500]})
        logger.warning("rule action %s failed x%s: %s",
                       action_type, count, reason)

    @property
    def action_failure_count(self) -> int:
        return sum(f["count"] for f in self.action_failures)

    def process_actions(self, actions, es_results, degraded=False,
                        block_degraded=None):
        written = 0
        self.last_mysql_written = 0
        self.last_alert_count = 0
        self.last_telegram_sent = 0
        self.last_blocked = 0
        self._block_results = {}
        self._claims = {}
        self.count_diagnostics = []
        self.action_failures = []
        self.last_telegram_failed = 0
        self.last_telegram_deferred = 0
        self.last_block_failed = 0
        self.last_block_skipped = 0
        self._counted_alert_ids = set()
        self.degraded = bool(degraded)
        # 直调只传 degraded 时封堵同降级（保守）；runner 分开传
        self.block_degraded = bool(degraded) if block_degraded is None \
            else bool(block_degraded)
        self._telegram_expected = any(
            a.get("type") == "telegram" for a in actions or [])
        self._telegram_action_keys = [
            self._telegram_action_key(a) for a in actions or []
            if a.get("type") == "telegram"]
        self._whitelist_cache = {}
        # auto_block 先跑：Telegram 通知要附带封堵结果，顺序不该由
        # 规则编辑器里动作的排列决定。其余动作保持原序。
        ordered = [a for a in actions if a.get("type") == "auto_block"] + \
            [a for a in actions if a.get("type") != "auto_block"]
        for action in ordered:
            action_type = action.get("type", "")
            # 单动作隔离（P1-12）：各动作独立提交是既成事实，失败
            # 时回滚本动作、记失败计数、继续其余动作，规则状态
            # partial 明示；重试靠 fingerprint 唯一键+计数水位
            # 去重，不重复计数/通知。以前一个动作抛错整轮 error，
            # 已提交的动作却已生效，状态与实际不一致。
            try:
                if action_type == "write_mysql":
                    n = self._write_mysql(action, es_results)
                    self.last_mysql_written += n
                elif action_type == "create_alert":
                    n = self._create_alert(action, es_results)
                    self.last_alert_count += n
                elif action_type == "telegram":
                    n = self._push_telegram(action, es_results)
                    self.last_telegram_sent += n
                elif action_type == "auto_block":
                    n = self._auto_block(action, es_results)
                    self.last_blocked += n
                else:
                    self._record_action_failure(
                        action_type or "unknown", 1,
                        f"未知动作类型「{action_type}」，未执行")
                    continue
            except Exception as exc:
                try:
                    self.db_session.rollback()
                except Exception:
                    pass
                # 回滚后 claims 可能指向已撤销的行，清掉让后续
                # 动作按 DB 实际状态重新裁决
                self._claims = {}
                self._record_action_failure(
                    action_type, max(1, len(es_results or [])),
                    f"{exc.__class__.__name__}: {exc}")
                logger.warning("rule action %s raised: %s",
                               action_type, exc, exc_info=True)
                continue
            written += n
        return written

    def _auto_block(self, action, results):
        """规则命中封堵（Cloudflare/GCP/脚本三渠道）。

        CF/GCP 受封堵总开关、脚本受脚本执行开关；auto 模式总开关关
        时只跳过 CF/GCP，脚本渠道照常（服务层查脚本开关）。
        白名单/内网/去重续期/失败落台账都在 auto_block 服务里，
        这里只提取 IP 并收集结果给 Telegram 附带。失败不抛：
        封堵失败不该把整条规则判失败，台账 failed 行可重试；
        但失败必须计数进执行详情、规则状态 partial（P1-11），
        不能只写日志报 success。开关关/白名单等有意跳过记
        skipped 明示，不算失败。
        """
        from app.services import auto_block as ab

        if not results:
            return 0
        mode = action.get("mode") or "auto"
        # mode=manual：开关关也只生成 pending 待确认，不调 API；
        # 确认执行时再查对应开关（见 auto_block.confirm_entry）。
        severity = action.get("severity", "medium")
        min_severity = action.get("min_severity") or "low"
        if _SEVERITY_RANK.get(severity, 1) < _SEVERITY_RANK.get(min_severity, 0):
            return 0
        channels = [c for c in (action.get("channels") or ["cloudflare", "gcp"])
                    if c in ab.CHANNELS]
        if mode == "auto" and not ab.auto_block_enabled(self.db_session):
            channels = [c for c in channels if c == "script"]
            if channels:
                logger.info("auto_block CF/GCP skipped: global switch off, "
                            "script channel only (rule=%s)",
                            action.get("_rule_name", ""))
        if mode == "auto" and self.block_degraded and channels:
            # 深夜评 P1-15：降级轮次结果子集来源不明，自动封堵
            # 降为待确认（台账 pending 人工核），不直接下发；
            # 展示截断不进 block_degraded，不会长期冻住自动封。
            # 总开关关时 channels 已只剩脚本，不生成 CF/GCP 待确认。
            mode = "manual"
            self.last_block_skipped += len(results)
            self.count_diagnostics.append(
                {"auto_block_degraded_to_manual": len(results)})
            logger.warning(
                "auto_block degraded round: downgraded to manual "
                "pending (rule=%s)", action.get("_rule_name", ""))
        if not channels:
            # 规则配了封堵却一个渠道都没下发（总开关关/渠道非法）：
            # 记 skipped 进详情明示，不再静默 success
            self.last_block_skipped += len(results)
            logger.info("auto_block skipped: no enabled channels (rule=%s)",
                        action.get("_rule_name", ""))
            return 0
        duration = action.get("duration_hours", 24)
        rule_name = action.get("_rule_name", "")
        blocked = 0
        # 同 IP 多域名分组：CF 逐域名下发、GCP/脚本 IP 级一条，
        # 资产闸逐域名判断（block_ip domains 参数统一处理）
        grouped = {}
        for result in results:
            ip = result.get("src_ip", result.get("ip_address", result.get("攻击地址", "")))
            ip = str(ip or "").strip()
            if not ip:
                continue
            domains = grouped.setdefault(ip, [])
            for domain in record_domains(result, for_blocking=True):
                if domain not in domains:
                    domains.append(domain)
        for ip, domains in grouped.items():
            try:
                outcomes = ab.block_ip(
                    self.db_session, ip, channels, duration_hours=duration,
                    source=f"规则：{rule_name}" if rule_name else "规则命中",
                    reason=f"规则「{rule_name}」命中自动封堵（{severity}）",
                    operator="auto_block", mode=mode,
                    domain=domains[0] if domains else "",
                    domains=domains,
                    script_id=action.get("script_id"), auto_trigger=True,
                )
            except Exception as exc:  # 服务层已兜底，这里防整条规则被拖死
                logger.warning("auto_block failed for %s: %s", ip, exc, exc_info=True)
                self.last_block_failed += 1
                self._record_action_failure(
                    "auto_block", 1, f"{ip}: {exc.__class__.__name__}: {exc}")
                continue
            self._block_results.setdefault(ip, []).extend(outcomes)
            blocked += sum(1 for o in outcomes
                           if o["status"] in ("active", "pending"))
            for o in outcomes:
                if o["status"] == "failed":
                    self.last_block_failed += 1
                    self._record_action_failure(
                        "auto_block", 1,
                        f"{ip} {o.get('channel', '')}: "
                        f"{o.get('message') or '封堵失败'}")
                elif o["status"] == "skipped":
                    self.last_block_skipped += 1
        return blocked

    def _mark_telegram_pending(self, action, results) -> int:
        """配置缺失/模块不可用时把本轮跃迁落待补推标记并提交，
        返回待补推条数（白名单/冷却内重复不计）。标记按动作
        记键（深夜评 P1-14），不覆盖其他动作的待补推。"""
        key = self._telegram_action_key(action)
        n = 0
        for result in self._aggregate_results(action, results or []):
            alert, is_transition = self._claim(
                result, action, create_row=True)
            if alert is not None and (is_transition
                                      or self._is_pending_for(alert, key)):
                self._add_pending(alert, key)
                n += 1
        if n:
            self.db_session.commit()
        return n

    def _pending_alerts_for(self, action, exclude_ids=()):
        """本规则下待本动作补推的未关闭告警（攻击已停止、
        本轮无同指纹结果时靠清扫补推，深夜评 P1-14）。"""
        rule_id = action.get("_rule_id")
        if rule_id is None:
            return []
        key = self._telegram_action_key(action)
        rows = (self.db_session.query(Alert)
                .filter(Alert.rule_id == rule_id,
                        Alert.telegram_pending == 1,
                        Alert.status.in_(("pending", "confirmed")))
                .order_by(Alert.id.asc()).limit(200).all())
        return [a for a in rows
                if a.id not in set(exclude_ids)
                and self._is_pending_for(a, key)
                and not self._is_whitelisted(a.src_ip)]

    def _push_telegram(self, action, results):
        """把命中结果推送到 Telegram。

        文案与 create_alert 共用 render_alert_template，所以 TG 里收到的和
        告警列表里的内容一致。失败不抛出，但必须计数进执行详情、
        规则状态 partial（P1-11）：配置缺失/入队失败/超上限未推
        记 failed，已入 outbox 待重试记 deferred（未送达同样不
        报 success，outbox 重试成功是下一轮的事）。
        跃迁先落待补推标记（夜评 P1-12、深夜评 P1-14 按动作
        记键）：入队失败/超上限/配置缺失时标记保留；下一轮
        无论攻击是否还在、同指纹是否再命中，清扫都会补推；
        入队成功只清本动作键（outbox 自带退避重试）。
        """
        results = results or []
        try:
            from app.services.telegram_notify import (
                TELEGRAM_MAX_MESSAGES_PER_RUN,
                build_alert_message,
            )
            from app.services.notification_outbox import enqueue_telegram
        except ImportError as exc:
            logger.warning("telegram push unavailable: %s", exc)
            n = self._mark_telegram_pending(action, results)
            n += len(self._pending_alerts_for(action))
            self.last_telegram_failed += n
            self._record_action_failure(
                "telegram", n, f"推送模块不可用：{exc}，已标记待补推")
            return 0

        bot_token = decrypt_bot_token(action)
        chat_id = action.get("chat_id", "")
        severity = action.get("severity", "medium")
        rule_name = action.get("_rule_name", "")
        key = self._telegram_action_key(action)

        if not bot_token or not str(chat_id or "").strip():
            logger.warning("telegram action missing bot_token/chat_id; skipping push")
            n = self._mark_telegram_pending(action, results)
            # 攻击已停止留下的待补推同样计失败明示，不静默
            handled = {a.id for a, _ in self._claims.values()
                       if a is not None}
            n += len(self._pending_alerts_for(action, handled))
            self.last_telegram_failed += n
            self._record_action_failure(
                "telegram", n,
                "bot_token/chat_id 未配置，未推送，已标记待补推")
            return 0
        sent = 0
        attempted = 0
        capped = 0
        handled_ids = set()

        def _enqueue(alert, text):
            """入队一条并记账；返回是否已发送。只清本动作键。"""
            nonlocal sent, attempted
            self.db_session.commit()
            attempted += 1
            row = enqueue_telegram(self.db_session, bot_token, chat_id, text)
            if row.id is not None:
                self._clear_pending(alert, key)
                self.db_session.commit()
            if row.status == "sent":
                sent += 1
            elif row.status == "failed":
                self.last_telegram_failed += 1
                self._record_action_failure(
                    "telegram", 1,
                    f"入队/发送失败：{row.last_error or '未知错误'}"
                    + ("" if row.id is not None
                       else "，已标记待补推"))
                logger.warning(
                    "telegram push failed: %s", row.last_error,
                    extra={"event": "telegram.failed", "outbox_id": row.id},
                )
            else:
                self.last_telegram_deferred += 1
                self._record_action_failure(
                    "telegram", 1,
                    f"未送达，已入 outbox 待重试："
                    f"{row.last_error or row.status}")
                logger.warning(
                    "telegram push deferred to outbox id=%s: %s",
                    row.id, row.last_error,
                    extra={"event": "telegram.deferred",
                           "outbox_id": row.id},
                )

        for result in self._aggregate_results(action, results):
            ip = result.get("src_ip", result.get("ip_address", result.get("攻击地址", "")))
            # 只在「状态跃迁」时推；待补推例外，冷却内也补推。
            alert, is_transition = self._claim(
                result, action, create_row=True)
            if alert is None or not (is_transition
                                     or self._is_pending_for(alert, key)):
                continue
            handled_ids.add(alert.id)
            self._add_pending(alert, key)
            if attempted >= TELEGRAM_MAX_MESSAGES_PER_RUN:
                capped += 1
                continue
            content_text = self._render_content(action, result, ip)
            title = self._render_title(action, result, ip, rule_name)
            block_note = ""
            outcomes = self._block_results.get(str(ip or "").strip())
            if outcomes:
                parts = []
                for o in outcomes:
                    label = {"cloudflare": "Cloudflare", "gcp": "GCP",
                             "script": "脚本"}.get(
                        o["channel"], o["channel"])
                    mark = {"active": "已封堵", "failed": "封堵失败",
                            "pending": "待确认封堵（台账页确认）",
                            "skipped": "已跳过"}.get(o["status"], o["status"])
                    note = f"{label} {mark}"
                    if o["status"] in ("failed", "pending") and o.get("message"):
                        note += f"（{o['message']}）"
                    parts.append(note)
                block_note = "\n封堵：" + "，".join(parts)
            text = build_alert_message(
                title=title,
                content=content_text,
                severity=severity,
                src_ip=str(ip or ""),
                rule_name=rule_name,
                created_at=local_now().strftime("%Y-%m-%d %H:%M:%S"),
            ) + block_note
            _enqueue(alert, text)

        # 清扫补推（深夜评 P1-14）：攻击停止、本轮无同指纹
        # 结果时，待补推告警仍在本轮规则执行时补推，不再
        # 永不送达。文案用告警落库的标题/内容。
        for alert in self._pending_alerts_for(action, handled_ids):
            if attempted >= TELEGRAM_MAX_MESSAGES_PER_RUN:
                capped += 1
                continue
            created = alert.created_at.strftime("%Y-%m-%d %H:%M:%S") \
                if alert.created_at else local_now().strftime(
                    "%Y-%m-%d %H:%M:%S")
            text = build_alert_message(
                title=alert.title or f"告警: {rule_name}",
                content=alert.content or "",
                severity=alert.severity or severity,
                src_ip=str(alert.src_ip or ""),
                rule_name=alert.rule_name or rule_name,
                created_at=created,
            ) + "\n（待补推：此前推送未送达）"
            _enqueue(alert, text)

        if capped:
            self.db_session.commit()
            self.last_telegram_failed += capped
            self._record_action_failure(
                "telegram", capped,
                f"单轮推送上限 {TELEGRAM_MAX_MESSAGES_PER_RUN}，"
                "剩余已标记待补推，下一轮补推")
            logger.warning(
                "telegram push capped at %s, %s marked pending",
                TELEGRAM_MAX_MESSAGES_PER_RUN, capped)
        return sent

    def _write_mysql(self, action, results):
        table = action.get("table", "")
        if not table:
            return 0
        mapping = action.get("mapping", {})
        if not mapping and results:
            for record in results:
                auto = _auto_detect_mapping(record)
                if auto:
                    mapping = auto
                    break
        # Support severity_conditions for write_mysql action
        severity_conditions = action.get("severity_conditions", [])
        default_severity = mapping.get("severity", "medium")
        # 白名单统一数据源（夜评 P1-13）：命中 IP 不写台账/
        # 不建域名关联/不自动发现资产，与告警/TG/封堵同口径。
        _wl_ips = []
        for _r in results or []:
            _ip = self._resolve_field(mapping.get("ip_address", ""), _r) \
                or _r.get("src_ip") or _r.get("ip_address") \
                or _r.get("攻击地址")
            if _ip:
                _wl_ips.append(str(_ip))
        if _wl_ips:
            from app.services.whitelist_assets import whitelist_reasons
            _reasons = whitelist_reasons(self.db_session, _wl_ips)
            _before = len(results)
            results = [
                _r for _r in results
                if not _reasons.get(str(
                    self._resolve_field(
                        mapping.get("ip_address", ""), _r)
                    or _r.get("src_ip") or _r.get("ip_address")
                    or _r.get("攻击地址") or ""))]
            if len(results) < _before:
                self.count_diagnostics.append({
                    "whitelist_skipped": _before - len(results)})
        written = 0
        _discover_domains = set()

        # Collect all IPs and lookup country concurrently to avoid N x ~0.6s serial latency
        _all_ips = []
        _ip_seen = set()
        for record in results:
            _ip = self._resolve_field(mapping.get("ip_address", ""), record)
            if _ip and _ip not in _ip_seen:
                _ip_seen.add(_ip)
                _all_ips.append(_ip)
        _country_cache = {}
        if _all_ips:
            # 先查台账：同一攻击 IP 历史行已有国家就直接用，不再
            # 每轮全量外呼 ipinfo（慢且攻击 IP 反复外泄第三方）。
            try:
                _known = (
                    self.db_session.query(Address.ip_address,
                                          Address.country)
                    .filter(Address.ip_address.in_(_all_ips),
                            Address.country.isnot(None),
                            Address.country != "")
                    .order_by(Address.id.desc())
                    .all()
                )
                for _ip, _country in _known:
                    _country_cache.setdefault(_ip, _country)
            except Exception:
                logger.warning("country ledger lookup failed",
                               exc_info=True)
            _missing = [i for i in _all_ips if i not in _country_cache]
            if _missing:
                # 缺失的才外呼（_lookup_country_single 内有 IP 校验
                # 与进程 TTL 缓存，非法/内网 IP 不外呼）
                from concurrent.futures import ThreadPoolExecutor
                _mw = min(10, len(_missing))
                with ThreadPoolExecutor(max_workers=_mw) as _ex:
                    _futs = {_ex.submit(_lookup_country_single, i): i
                             for i in _missing}
                    for _f in _futs:
                        try:
                            _country_cache[_futs[_f]] = _f.result()
                        except Exception:
                            _country_cache[_futs[_f]] = ""

        # 同 IP 多条结果：域名优先取非空（第一条空、后续有域名不能丢）
        _domain_by_ip = {}
        for record in results:
            _ip = self._resolve_field(mapping.get("ip_address", ""), record)
            if _ip and _ip not in _domain_by_ip:
                _domain_by_ip[_ip] = record_domain(record)
            elif _ip and not _domain_by_ip.get(_ip):
                _domain_by_ip[_ip] = record_domain(record)

        # IP↔域名一对多关联：全部记录逐条收集（同 IP 多域名不因
        # 地址行去重丢失），按 (ip, 域名) 聚合次数后 upsert。
        # 多域名记录的总数均分拆到各域名（整数守恒），不再首
        # 域名全额、其余 0（P1-16 权重源头偏置）。
        from app.services.address_domains import (
            main_domain as _main_domain, split_count as _split)
        _assoc = {}
        for record in results:
            _ip = self._resolve_field(mapping.get("ip_address", ""), record)
            # 历史补查域名不进关联计数（深夜评 P1-15）
            _doms = record_domains(record, for_blocking=True)
            _mapped = clean_domain(
                self._resolve_field(mapping.get("domain", ""), record))
            _hist = {clean_domain(d) for d in
                     record.get("_historical_domains") or []}
            if _mapped and _mapped not in _doms \
                    and _mapped not in _hist:
                _doms.append(_mapped)
            if not _ip or not _doms:
                continue
            _cnt = record_count(record, action, self._resolve_field)
            for _di, _dom in enumerate(_doms):
                # 子域名归一主域名后同键聚合再 upsert，否则
                # a/b.example.com 两条快照先后 upsert 同一关联
                # 行，第二条被水位当重叠窗增量 0 丢弃
                _key = (_ip, _main_domain(_dom) or _dom)
                _agg = _assoc.setdefault(
                    _key, {"count": 0, "end": None, "start": None,
                           "window": False})
                _agg["count"] += _split(_cnt, len(_doms), _di)
                _end = epoch_ms_to_local(record.get("end_time"))
                if _end and (_agg["end"] is None or _end > _agg["end"]):
                    _agg["end"] = _end
                _start = epoch_ms_to_local(record.get("start_time"))
                if _start and (_agg["start"] is None
                               or _start < _agg["start"]):
                    _agg["start"] = _start
                if _start and record.get("source") != "metric_rule":
                    _agg["window"] = True

        # 同 IP 多行聚合（深夜评 P1-17）：旧逻辑只记首行，
        # 其余行的次数/时段/等级全丢，台账与关联口径不一致。
        # 按 IP 求和次数（分域名行是分区，求和才与关联总和
        # 对齐）、时段取并集、等级取最高、域名/国家取首个
        # 非空（非历史域名优先）。
        _agg_records = []
        _agg_by_ip = {}
        for record in results:
            _ip = self._resolve_field(mapping.get("ip_address", ""), record)
            if not _ip:
                continue
            _cnt = record_count(record, action, self._resolve_field)
            _sev = default_severity
            if severity_conditions:
                _sev = self._evaluate_severity(
                    record, default_severity, severity_conditions)
            _hist = {clean_domain(d) for d in
                     record.get("_historical_domains") or []}
            _dom = clean_domain(self._resolve_field(
                mapping.get("domain", ""), record)) \
                or record_domain(record)
            entry = _agg_by_ip.get(_ip)
            if entry is None:
                entry = dict(record)
                entry["_agg_count"] = 0
                entry["_agg_severity"] = _sev
                entry["_agg_domain"] = ""
                entry["_agg_historical_only"] = True
                _agg_by_ip[_ip] = entry
                _agg_records.append(entry)
            entry["_agg_count"] += _cnt
            if _SEVERITY_RANK.get(_sev, 0) > _SEVERITY_RANK.get(
                    entry["_agg_severity"], 0):
                entry["_agg_severity"] = _sev
            if _dom and (not entry["_agg_domain"]
                         or (entry["_agg_historical_only"]
                             and _dom not in _hist)):
                entry["_agg_domain"] = _dom
                entry["_agg_historical_only"] = _dom in _hist
            for _tk, _fn in (("start_time", min), ("end_time", max)):
                _tv = record.get(_tk)
                if _tv not in (None, ""):
                    _cur = entry.get(_tk)
                    if _cur in (None, ""):
                        entry[_tk] = _tv
                    else:
                        try:
                            entry[_tk] = _fn(
                                _cur, _tv, key=lambda v: float(v))
                        except (TypeError, ValueError):
                            pass
            if record.get("source") != "metric_rule":
                entry["source"] = record.get("source", entry.get("source"))
            if not entry.get("country") and record.get("country"):
                entry["country"] = record.get("country")
        for entry in _agg_records:
            entry["count"] = entry["_agg_count"]
            entry["攻击次数"] = entry["_agg_count"]
            entry["攻击总次数"] = entry["_agg_count"]
            _mapped_count_key = mapping.get("attack_count", "")
            if _mapped_count_key and "." not in str(_mapped_count_key):
                entry[_mapped_count_key] = entry["_agg_count"]
            if entry.get("start_time") not in (None, "") \
                    and entry.get("end_time") not in (None, ""):
                try:
                    entry["duration"] = max(0, int(round(
                        (float(entry["end_time"])
                         - float(entry["start_time"])) / 1000)))
                except (TypeError, ValueError):
                    pass


        seen_ips = set()
        for record in _agg_records:
            ip = self._resolve_field(mapping.get("ip_address", ""), record)
            if not ip or ip in seen_ips:
                continue
            seen_ips.add(ip)
            # Extract time fields from ES aggregation result (epoch ms float from _time_stats)
            _raw_start = record.get("start_time")
            _raw_end = record.get("end_time")
            _raw_dur = record.get("duration")
            _start_dt = epoch_ms_to_local(_raw_start)
            _end_dt = epoch_ms_to_local(_raw_end)
            _dur_int = parse_count(_raw_dur) if _raw_dur else parse_count(
                self._resolve_field(mapping.get("duration", "0"), record))

            # Resolve domain: use mapping hint first; if empty, try original ES field names directly.
            # Note: reverse_output_mapping may rename server_name -> 攻击域名, so auto-detect
            # mapping {"domain": "server_name"} won't find the key after transformation.
            domain_val = record.get("_agg_domain") or clean_domain(
                self._resolve_field(mapping.get("domain", ""), record))
            if not domain_val:
                domain_val = record_domain(record) or _domain_by_ip.get(ip, "")
            count_val = parse_count(
                record.get("_agg_count"), 1) if "_agg_count" in record \
                else record_count(record, action, self._resolve_field)

            country = self._resolve_field(mapping.get("country", ""), record)
            if not country and ip:
                country = _country_cache.get(ip, "")

            # Upsert: 同一天内存在则累加 attack_count + 更新时间，不存在则插入
            today_start = local_now().replace(hour=0, minute=0, second=0, microsecond=0)
            today_end = today_start + timedelta(days=1)
            existing = self.db_session.query(Address).filter(
                Address.ip_address == ip,
                Address.created_at >= today_start,
                Address.created_at < today_end
            ).first()

            # Evaluate severity based on conditions if available
            record_severity = record.get("_agg_severity") \
                or default_severity

            # 计数口径（P1-12）：ES 聚合 count 是窗口总数，重叠窗
            # 只累快照增量；无窗口证据（原始文档/指标规则）保持
            # 原累加。串联门控在 es_service 已判定，这里只改记账。
            _is_window = _start_dt is not None \
                and record.get("source") != "metric_rule"
            _rule_key = self._rule_key(action)
            if existing:
                if _is_window:
                    if self.degraded:
                        # 降级轮次不累增量、不推进水位（P1-8）
                        _delta, _mode = 0, "degraded_hold"
                    else:
                        _snap, _prev_end = get_watermark_or_legacy(
                            self.db_session, "address", ip, _rule_key,
                            existing.last_window_count,
                            existing.end_time)
                        if _snap is None:
                            # 该规则首见：行已有历史，只建基线
                            _delta, _mode = window_delta(
                                0, count_val,
                                prev_end=existing.end_time
                                or _end_dt or local_now(),
                                window_start=_start_dt)
                        else:
                            _delta, _mode = window_delta(
                                _snap, count_val,
                                prev_end=_prev_end or existing.end_time,
                                window_start=_start_dt)
                        set_watermark(
                            self.db_session, "address", ip, _rule_key,
                            count_val, prev_end=_end_dt)
                        existing.attack_count = \
                            (existing.attack_count or 0) + _delta
                        existing.last_window_count = count_val
                    self.count_diagnostics.append({
                        "ip": ip, "window_count": count_val,
                        "delta": _delta, "mode": _mode,
                        "rule_key": _rule_key})
                else:
                    existing.attack_count = \
                        (existing.attack_count or 0) + count_val
                # 域名回填/更新：空域名补上，非空按最新非空更新（攻击域名
                # 可能变化，台账显示最新）；本次没采到域名不清空旧值
                if domain_val:
                    existing.domain = domain_val
                # 首次/最近攻击时间只向外扩，不被本轮窗口回退覆盖
                if _start_dt and (existing.start_time is None
                                  or _start_dt < existing.start_time):
                    existing.start_time = _start_dt
                if _end_dt and (existing.end_time is None
                                or _end_dt > existing.end_time):
                    existing.end_time = _end_dt
                existing.duration = _dur_int
                existing.severity = record_severity
                existing.updated_at = local_now()
                # 国家回填：查中结果补空 country 行（P1-23）
                if country and not existing.country:
                    existing.country = country
            else:
                # 跨零点首窗（P1-17）：新行按创建日建行，但窗口
                # 总数含零点前事件、昨日行已记过那部分。窗口与
                # 昨日行重叠时只记快照增量，不把整窗再记一遍；
                # 评分拆日再把本行份额钳在创建日，两边语义对齐，
                # 昨日不重复、今日不虚增整窗。
                _initial = count_val
                if _is_window and self.degraded:
                    _initial, _mode = count_val, "degraded_first_seen"
                    self.count_diagnostics.append({
                        "ip": ip, "window_count": count_val,
                        "delta": _initial, "mode": _mode,
                        "rule_key": _rule_key})
                elif _is_window:
                    # 本规则水位在场（昨日已跑过）：跨零点只记
                    # 增量；水位不在场但窗口跨零点且昨日有行：
                    # 昨日行可能是别的规则记的，只建基线不虚加
                    _snap, _prev_end = get_watermark(
                        self.db_session, "address", ip, _rule_key)
                    if _snap is not None:
                        _initial, _mode = window_delta(
                            _snap, count_val, prev_end=_prev_end,
                            window_start=_start_dt)
                        self.count_diagnostics.append({
                            "ip": ip, "window_count": count_val,
                            "delta": _initial, "mode": _mode,
                            "rule_key": _rule_key})
                    elif _start_dt is not None \
                            and _start_dt < today_start:
                        _prev = (self.db_session.query(Address)
                                 .filter(
                                     Address.ip_address == ip,
                                     Address.created_at
                                     >= today_start - timedelta(days=2),
                                     Address.created_at < today_start)
                                 .order_by(Address.id.desc()).first())
                        if _prev is not None:
                            # 升级种子：无任何水位时认昨日行旧
                            # 快照，首窗只记增量；已有其他规则
                            # 水位则基线 0 不串扰
                            _lsnap, _lprev = get_watermark_or_legacy(
                                self.db_session, "address", ip,
                                _rule_key, _prev.last_window_count,
                                _prev.end_time)
                            _initial, _mode = window_delta(
                                _lsnap or 0, count_val,
                                prev_end=_lprev or _prev.end_time
                                or _end_dt,
                                window_start=_start_dt)
                            self.count_diagnostics.append({
                                "ip": ip, "window_count": count_val,
                                "delta": _initial, "mode": _mode,
                                "rule_key": _rule_key})
                    set_watermark(
                        self.db_session, "address", ip, _rule_key,
                        count_val, prev_end=_end_dt)
                addr = Address(
                    ip_address=ip,
                    country=country,
                    domain=domain_val,
                    source=self._resolve_field(mapping.get("source", ""), record) or "es_rule",
                    attack_count=_initial,
                    last_window_count=count_val if _is_window else 0,
                    start_time=_start_dt,
                    end_time=_end_dt,
                    duration=_dur_int,
                    severity=record_severity,
                    status="active"
                )
                self.db_session.add(addr)
            written += 1
            if domain_val and not record.get("_agg_historical_only"):
                _discover_domains.add(domain_val)
        # IP↔域名关联落库（主域名归一化在 upsert 内）。savepoint
        # 隔离：次级落库失败只回滚自己，不冲掉上面地址行 upsert，
        # 失败计数进详情（P1-11），不再吞掉报 success。
        try:
            from app.services.address_domains import upsert_address_domain
            with self.db_session.begin_nested():
                for (_ip, _dom), _agg in _assoc.items():
                    upsert_address_domain(
                        self.db_session, _ip, _dom,
                        attack_count=_agg["count"],
                        last_attack_at=_agg["end"],
                        count_is_window_snapshot=_agg["window"],
                        window_start=_agg["start"],
                        rule_key=self._rule_key(action),
                        degraded=self.degraded)
        except Exception as exc:
            logger.warning("address-domain assoc failed", exc_info=True)
            self._record_action_failure(
                "write_mysql", 1,
                f"IP↔域名关联落库失败：{exc.__class__.__name__}: {exc}")
        # 新攻击域名自动识别进资产（待确认、只告警不自动封）
        try:
            from app.services.whitelist_assets import discover_asset
            with self.db_session.begin_nested():
                for _d in _discover_domains | {d for _i, d in _assoc}:
                    discover_asset(self.db_session, _d)
        except Exception as exc:
            logger.warning("asset auto-discover failed", exc_info=True)
            self._record_action_failure(
                "write_mysql", 1,
                f"资产自动识别失败：{exc.__class__.__name__}: {exc}")
        self.db_session.commit()
        return written

    def _evaluate_severity(self, result: dict, default: str, conditions: list) -> str:
        """根据条件判断实际危险等级，默认中等，满足条件则升为指定等级
        
        注意：只使用 result 中的扁平字段值，不从 _stages 中查找，
        避免其他 stage 的值影响当前结果的危险等级判断。
        """
        # 等级优先级：critical > high > medium > low
        priority = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        effective = priority.get(default, 1)
        # 构建中英文字段反向映射（中文->英文），用于 severity 条件匹配
        # _output_mapping 格式: {"200请求数": {"from_stage": "...", "field": "200_count"}}
        reverse_map = {}
        om = result.get("_output_mapping") or {}
        for cn_key, mapping_info in om.items():
            if isinstance(mapping_info, dict):
                eng_field = mapping_info.get("field", "")
            else:
                eng_field = str(mapping_info)
            if eng_field:
                reverse_map[cn_key] = eng_field
        for cond in conditions:
            field = cond.get("field", "")
            op = cond.get("operator", "==")
            target = cond.get("value")
            up_severity = cond.get("severity", "high")
            # 只从扁平 result 中取值，不使用 _resolve_field（会 fallback 到 _stages）
            actual_val = result.get(field)
            # 如果直接取不到，尝试通过反向映射找英文 key
            if actual_val is None and field in reverse_map:
                actual_val = result.get(reverse_map[field])
            matched = self._compare(actual_val, op, target)
            if matched:
                up = priority.get(up_severity, 2)
                if up > effective:
                    effective = up
        # 转回等级名
        for name, p in priority.items():
            if p == effective:
                return name
        return default

    def _compare(self, actual, op, target):
        if actual is None:
            return False
        if op == "==":
            return str(actual) == str(target)
        if op == "!=":
            return str(actual) != str(target)
        if op == ">":
            try:
                return float(actual) > float(target)
            except (TypeError, ValueError):
                return False
        if op == ">=":
            try:
                return float(actual) >= float(target)
            except (TypeError, ValueError):
                return False
        if op == "<":
            try:
                return float(actual) < float(target)
            except (TypeError, ValueError):
                return False
        if op == "<=":
            try:
                return float(actual) <= float(target)
            except (TypeError, ValueError):
                return False
        if op == "contains":
            return str(target) in str(actual)
        return False

    # ── 去重 / 白名单 ──────────────────────────────────────────────

    @staticmethod
    def _alert_fingerprint(rule_id, ip, title) -> str:
        raw = f"{rule_id or 0}|{ip or ''}|{title or ''}"
        return hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()

    @classmethod
    def _identity_title(cls, action, result, ip, rule_name, title):
        """去重身份标题（深夜评 P1-13）：标题模板含次数/时间
        等易变变量时，渲染标题每轮都变，fingerprint 随之每轮
        新告警新 TG。身份标题把易变占位符抹掉，域名/IP 等
        身份占位符保留实际值；展示标题仍用完整渲染。"""
        template = action.get("title_template", "") or ""
        if not template:
            return title
        import re as _re
        om = result.get("_output_mapping") or {}
        volatile = set(_COUNT_KEYS) | {
            "start_time", "end_time", "duration", "time",
            "timestamp", "@timestamp", "value", "200请求数"}
        for out, info in om.items():
            field = info.get("field", "") if isinstance(info, dict) \
                else str(info or "")
            if "次数" in str(out) or "请求数" in str(out) \
                    or field in _COUNT_KEYS:
                volatile.add(str(out))
                volatile.add(field)

        def _sub(match):
            leaf = match.group(1).rsplit(".", 1)[-1]
            return "" if leaf in volatile \
                or match.group(1) in volatile else match.group(0)

        identity_template = _re.sub(r"\{([^}]+)\}", _sub, template)
        return render_alert_template(identity_template, result)

    def _aggregate_results(self, action, results):
        """同 IP 同身份多行聚合（深夜评 P1-17）：次数求和、
        域名合并、时段取并集，告警/TG 只认一行，不再只记
        首行或同身份重复推。"""
        grouped = {}
        order = []
        for result in results or []:
            if not isinstance(result, dict):
                continue
            ip = result.get("src_ip", result.get(
                "ip_address", result.get("攻击地址", "")))
            title = self._render_title(
                action, result, ip, action.get("_rule_name", ""))
            identity = self._identity_title(
                action, result, ip, action.get("_rule_name", ""), title)
            key = (str(ip or ""), identity)
            entry = grouped.get(key)
            if entry is None:
                entry = dict(result)
                entry["_agg_count"] = 0
                grouped[key] = entry
                order.append(entry)
            entry["_agg_count"] += record_count(result, action)
            domains = list(entry.get("_domains") or [])
            for d in record_domains(result):
                if d not in domains:
                    domains.append(d)
            if domains:
                entry["_domains"] = domains
            hist = list(entry.get("_historical_domains") or [])
            for d in result.get("_historical_domains") or []:
                if d not in hist:
                    hist.append(d)
            if hist:
                entry["_historical_domains"] = hist
            for tk, fn in (("start_time", min), ("end_time", max)):
                tv = result.get(tk)
                if tv not in (None, ""):
                    cur = entry.get(tk)
                    if cur in (None, ""):
                        entry[tk] = tv
                    else:
                        try:
                            entry[tk] = fn(cur, tv,
                                           key=lambda v: float(v))
                        except (TypeError, ValueError):
                            pass
        for entry in order:
            entry["count"] = entry["_agg_count"]
            entry["攻击次数"] = entry["_agg_count"]
            entry["攻击总次数"] = entry["_agg_count"]
        return order

    def _apply_alert_window(self, alert, fp, action, hits, win_start,
                            win_end=None):
        """告警窗口计数增量（深夜评 P1-13 水位隔离）：快照按
        (alert fingerprint, rule_key) 存 count_watermarks，
        改窗口/映射后旧快照不与新计数相减；行上
        last_window_count 只作镜像/升级种子。"""
        if self.degraded:
            return 0, "degraded_hold"
        rule_key = self._rule_key(action)
        snap, prev_end = get_watermark_or_legacy(
            self.db_session, "alert", fp, rule_key,
            alert.last_window_count, alert.last_seen_at)
        if snap is None:
            delta, mode = window_delta(
                0, hits, prev_end=alert.last_seen_at or local_now(),
                window_start=win_start)
        else:
            delta, mode = window_delta(
                snap, hits, prev_end=prev_end or alert.last_seen_at,
                window_start=win_start)
        set_watermark(self.db_session, "alert", fp, rule_key,
                      hits, prev_end=win_end or local_now())
        alert.event_count = (alert.event_count or 0) + delta
        alert.last_window_count = hits
        return delta, mode

    def _is_whitelisted(self, ip) -> bool:
        """白名单统一数据源（夜评 P1-13）：whitelist_entries
        （含 CIDR/过期）+ 旧配置 + 台账 status=whitelist，
        与封堵路径同一 whitelist_reason 入口。旧实现只查台账
        标记，新白名单 IP 仍建告警/推 TG/写台账。"""
        if not ip:
            return False
        key = str(ip)
        if key not in self._whitelist_cache:
            from app.services.whitelist_assets import whitelist_reason
            self._whitelist_cache[key] = \
                whitelist_reason(self.db_session, ip) is not None
        return self._whitelist_cache[key]

    def _open_duplicate(self, fingerprint):
        """同 fingerprint 的未关闭告警（至多一条，DB 唯一键保证）。

        不再按冷却窗口过滤（P1-12）：冷却过期也复用未关闭行
        （重新通知），不再开重复 pending 行。是否跃迁由调用方
        按 last_seen_at 与冷却比较判定。
        """
        if not fingerprint:
            return None
        return (
            self.db_session.query(Alert)
            .filter(
                Alert.fingerprint == fingerprint,
                Alert.status.in_(("pending", "confirmed")),
            )
            .order_by(Alert.id.desc())
            .first()
        )

    def _claim(self, result, action, create_row: bool):
        """一次命中的去重裁决，create_alert 与 telegram 共用。

        返回 ``(alert, is_transition)``。
          * ``is_transition=True``  → 新事件（建行）或冷却过期后
            未关闭行的再次发生（复用该行）：推送
          * ``is_transition=False`` → 冷却窗口内的重复：只抬计数，不推送
        白名单命中返回 ``(None, False)``。
        同 fingerprint 未关闭行由 DB 生成列唯一键保证至多一条
        （P1-12）；并发撞键时回退复用赢家行，不重复计数/通知。
        """
        rule_id = action.get("_rule_id")
        rule_name = action.get("_rule_name", "")
        rule_severity = action.get("severity", "medium")
        conditions = action.get("severity_conditions", [])
        ip = result.get("src_ip", result.get("ip_address", result.get("攻击地址", "")))
        title = self._render_title(action, result, ip, rule_name)
        identity = self._identity_title(
            action, result, ip, rule_name, title)
        fp = self._alert_fingerprint(rule_id, ip, identity)
        if fp in self._claims:
            return self._claims[fp]

        if self._is_whitelisted(ip):
            self._claims[fp] = (None, False)
            return None, False

        cooldown = parse_count(
            action.get("dedup_cooldown"),
            DEFAULT_DEDUP_COOLDOWN_SECONDS) \
            or DEFAULT_DEDUP_COOLDOWN_SECONDS
        existing = self._open_duplicate(fp)
        now = local_now()
        hits = parse_count(result.get("_agg_count"), 0) \
            if "_agg_count" in result else record_count(result, action)
        final_severity = self._evaluate_severity(result, rule_severity, conditions)

        _win_start = epoch_ms_to_local(result.get("start_time"))
        _is_window = _win_start is not None \
            and result.get("source") != "metric_rule"
        if existing is not None:
            # 跃迁判定：距上次出现超过冷却 → 重新通知（复用行）；
            # last_seen_at 缺失按 created_at，迁移已回填
            last_seen = existing.last_seen_at or existing.created_at
            is_transition = last_seen is None or \
                last_seen < now - timedelta(seconds=cooldown)
            if _is_window:
                # 窗口总数只累增量（P1-12）；指标规则 count=1/轮
                # 是事件语义，不走快照（见 count_watermark）。
                # 降级轮次不累增量、不推进水位（夜评 P1-8）。
                _delta, _mode = self._apply_alert_window(
                    existing, fp, action, hits, _win_start,
                    epoch_ms_to_local(result.get("end_time")))
                self.count_diagnostics.append({
                    "ip": ip, "window_count": hits,
                    "delta": _delta, "mode": _mode, "alert": True})
            else:
                existing.event_count = (existing.event_count or 0) + hits
            if is_transition and self._telegram_expected:
                self._set_pending_keys(existing, list(dict.fromkeys(
                    self._pending_keys(existing)
                    + self._telegram_action_keys)))
            existing.last_seen_at = now
            # 重复命中里的更高危等级要往上抬，否则一条 critical 会被后续 medium 淹掉
            if _SEVERITY_RANK.get(final_severity, 0) > _SEVERITY_RANK.get(existing.severity, 0):
                existing.severity = final_severity
            self._claims[fp] = (existing, is_transition)
            return existing, is_transition

        alert = None
        if create_row:
            alert = Alert(
                rule_id=rule_id,
                rule_name=rule_name,
                title=title,
                content=self._render_content(action, result, ip),
                event_count=hits,
                # 快照镜像留本轮窗口数：降级首见不写水位表，
                # 下一轮健康时作升级种子算增量不虚加不漏
                last_window_count=hits if _is_window else 0,
                telegram_pending=1 if self._telegram_expected else 0,
                telegram_pending_actions=json.dumps(
                    self._telegram_action_keys)
                if self._telegram_expected else "[]",
                severity=final_severity,
                src_ip=ip,
                status="pending",
                fingerprint=fp,
                last_seen_at=now,
                created_at=now,
                raw_log=json.dumps(result, ensure_ascii=False, indent=2),
            )
            try:
                # savepoint：并发同 fingerprint 撞唯一键只回滚
                # 本次插入，不冲掉同事务其他动作的暂存
                with self.db_session.begin_nested():
                    self.db_session.add(alert)
                    self.db_session.flush()
            except Exception:
                # 撞 uq_alerts_active_fingerprint：另一进程刚建了
                # 同 fingerprint 未关闭行。复用赢家行、按重复命中
                # 记账（水位增量），不重复建行/通知。
                from sqlalchemy.exc import IntegrityError
                winner = self._open_duplicate(fp)
                if winner is None:
                    raise
                logger.info(
                    "alert fingerprint race, reusing winner id=%s fp=%s",
                    winner.id, fp)
                if _is_window:
                    self._apply_alert_window(
                        winner, fp, action, hits, _win_start,
                        epoch_ms_to_local(result.get("end_time")))
                # 非窗口语义下赢家已记过本次命中量，不再叠加，
                # 避免并发重试双计
                winner.last_seen_at = now
                if _SEVERITY_RANK.get(final_severity, 0) > _SEVERITY_RANK.get(winner.severity, 0):
                    winner.severity = final_severity
                self._claims[fp] = (winner, False)
                return winner, False
            if _is_window and not self.degraded:
                set_watermark(
                    self.db_session, "alert", fp,
                    self._rule_key(action), hits,
                    prev_end=epoch_ms_to_local(
                        result.get("end_time")) or now)
            if alert.id and alert.id not in self.created_alert_ids:
                self.created_alert_ids.append(alert.id)
        self._claims[fp] = (alert, True)
        return alert, True

    @staticmethod
    def _render_title(action, result, ip, rule_name) -> str:
        title_template = action.get("title_template", "")
        if title_template:
            return render_alert_template(title_template, result)
        if rule_name:
            return f"告警: {rule_name}"
        return f"规则告警: {ip}"

    @staticmethod
    def _render_content(action, result, ip) -> str:
        template = action.get("template", "")
        if template:
            return render_alert_template(template, result)
        return f"检测到 {ip} 攻击 {record_domain(result) or '未知域名'}"

    def _sync_address_severity(self, ip, final_severity):
        """地址簿的威胁等级取更高优先级（low < medium < high < critical）。"""
        if not ip or not final_severity:
            return
        addr = (
            self.db_session.query(Address)
            .filter(Address.ip_address == ip)
            .order_by(Address.created_at.desc())
            .first()
        )
        if not addr:
            return
        if _SEVERITY_RANK.get(final_severity, 0) > _SEVERITY_RANK.get(addr.severity, 0):
            addr.severity = final_severity

    def _create_alert(self, action, results):
        if not results:
            return 0
        count = 0
        for result in self._aggregate_results(action, results):
            alert, is_transition = self._claim(result, action, create_row=True)
            # 只数本轮新建行（telegram 先建的也算）：冷却过期
            # 复用未关闭行的跃迁是重新通知，不是新告警，
            # alert_created 不能冒充（P1-12）
            if alert is not None \
                    and alert.id in self.created_alert_ids \
                    and alert.id not in self._counted_alert_ids:
                self._counted_alert_ids.add(alert.id)
                count += 1
            if alert is not None and is_transition:
                self._sync_address_severity(alert.src_ip, alert.severity)
        self.db_session.commit()
        return count

    def _resolve_field(self, path, record):
        if not path:
            return None
        if path.isdigit():
            return path
        if not isinstance(record, dict):
            return None
        # 扁平 key 精确命中优先（含 http.host 这类带点字段名），
        # 空串/null 视为没取到，不遮蔽后续来源
        val = record.get(path)
        if val not in (None, ""):
            return str(val)
        # nested dict：http.host -> record["http"]["host"]
        if "." in path:
            head, rest = path.split(".", 1)
            holder = record.get(head)
            if isinstance(holder, dict):
                v = holder.get(rest)
                if v not in (None, ""):
                    return str(v)
        # {stage.field} 语法
        if "." in path:
            stage_name, field = path.split(".", 1)
            stages = record.get("_stages", {})
            if stage_name in stages:
                rows = stages[stage_name]
                rows = rows if isinstance(rows, list) else [rows]
                rows = [r for r in rows if isinstance(r, dict)]
                # 域名类字段扫全部行取第一个非空（同 IP 行优先），
                # 首行空域名不遮蔽后续行；其他字段只看首行防串数据
                if field in DOMAIN_FIELDS:
                    ip = record.get("src_ip") or record.get("ip_address")
                    if ip:
                        rows = [r for r in rows if str(
                            r.get("src_ip") or r.get("ip_address") or "") == str(ip)]
                    ordered = rows
                    for row in ordered:
                        v = clean_domain(row.get(field)) or record_domain(row)
                        if v:
                            return v
                    return None
                if rows:
                    v = rows[0].get(field)
                    return str(v) if v not in (None, "") else None
                return None
        # output_mapping 的 stage 路径回退（空串同样不遮蔽）
        om = record.get("_output_mapping") or {}
        info = om.get(path)
        if isinstance(info, dict):
            src = info.get("from_stage")
            f = info.get("field", "")
            if src and f:
                rows = (record.get("_stages") or {}).get(src)
                rows = rows if isinstance(rows, list) else [rows]
                for row in rows:
                    if isinstance(row, dict):
                        v = row.get(f)
                        if v not in (None, ""):
                            return str(v)
        return None
