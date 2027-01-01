"""
Rule Schemas
"""
from typing import Optional, List, Dict, Any
from datetime import datetime
from pydantic import BaseModel, ConfigDict, Field


class FilterNode(BaseModel):
    """Filter node for legacy rule format"""
    model_config = ConfigDict(extra="allow")
    type: str = "filter"
    field: str
    # 与 KNOWN_FILTER_OPERATORS 对齐（P1-10）：未知 operator
    # 不再保存后在 ES 层降级 term 静默查错
    operator: str = Field(
        default="equals",
        pattern="^(equals|not_equals|contains|not_contains|starts_with|"
                "ends_with|gt|gte|lt|lte|range|exists|not_exists|in|eq|ne)$")
    value: Any = ""
    value_from: Optional[str] = None
    value_to: Optional[str] = None


class AggregationConfig(BaseModel):
    """Aggregation configuration for stage"""
    group_by: List[str] = Field(default_factory=list)
    metric: str = "count"  # count / sum / avg
    alias: str = "count"
    having: Optional[Dict[str, Any]] = None  # {"operator": "gt", "value": 50}


class JoinConfig(BaseModel):
    """Join configuration for stage 2+"""
    from_stage: str
    remote_field: str
    local_field: str


class FilterTree(BaseModel):
    """Filter tree node supporting AND/OR/NOT logic"""
    logic: str = Field(default="and", pattern="^(and|or|not)$")
    filters: List[Any] = Field(default_factory=list)


class StageConfig(BaseModel):
    """Stage configuration"""
    model_config = ConfigDict(extra="allow")
    id: str
    index: str
    time_window: Optional[Dict[str, Any]] = None  # {"value": 30, "unit": "minutes"} 或兼容旧的 {"minutes": 3}
    filters: Any = Field(default_factory=list)  # 支持旧格式 List[FilterNode] 或新格式 FilterTree
    aggregation: Optional[AggregationConfig] = None
    join: Optional[JoinConfig] = None


class OutputMapping(BaseModel):
    """Output field mapping"""
    from_stage: str
    field: str


class SeverityCondition(BaseModel):
    """条件判断：满足条件时提升危险等级"""
    field: str = Field(..., description="ES 字段名，如 status, http_status_code")
    operator: str = Field(default="==", pattern="^(==|!=|>|>=|<|<=|contains)$")
    value: Any = Field(..., description="比较值，如 200, 500, 404")
    severity: str = Field(default="high", pattern="^(low|medium|high|critical)$")


class MetricConfig(BaseModel):
    """指标阈值规则配置（PromQL + 比较符 + 阈值 + 持续时长）

    ``sustain_minutes`` 是用户填的口径，服务端转成 ``duration_seconds`` 存库。
    """
    promql: str = Field(..., min_length=1, max_length=4000)
    operator: str = Field(default=">", pattern="^(>=|<=|==|>|<)$")
    threshold: float
    sustain_minutes: int = Field(default=5, ge=1, le=1440)


class RuleCreate(BaseModel):
    """Create rule request"""
    name: str = Field(..., min_length=1, max_length=128)
    description: str = ""

    # logs = 查 ES 日志（默认）；metric = 查 Grafana/Prometheus 指标
    source_type: str = Field(default="logs", pattern="^(logs|metric)$")
    # 指标规则的配置，source_type=metric 时必填
    metric: Optional[MetricConfig] = None

    # New format (multi-stage)
    stages: List[StageConfig] = Field(default_factory=list)
    output_mapping: Dict[str, OutputMapping] = Field(default_factory=dict)

    # Legacy format (simple filters)
    nodes: List[FilterNode] = Field(default_factory=list)

    # ES index (for legacy format)
    es_index: str = "security-logs-*"

    # Schedule
    schedule_type: str = Field(default="once", pattern="^(once|interval|cron)$")
    schedule_value: str = ""
    is_enabled: bool = True

    # Actions
    actions: List[Dict[str, Any]] = Field(default_factory=list)

    # 危险等级（快捷配置，等效于 actions[0].severity）
    severity: str = Field(default="medium", pattern="^(low|medium|high|critical)$")


class RuleUpdate(BaseModel):
    """Update rule request"""
    name: Optional[str] = None
    description: Optional[str] = None
    source_type: Optional[str] = Field(default=None, pattern="^(logs|metric)$")
    metric: Optional[MetricConfig] = None
    stages: Optional[List[StageConfig]] = None
    output_mapping: Optional[Dict[str, OutputMapping]] = None
    nodes: Optional[List[FilterNode]] = None
    es_index: Optional[str] = None
    schedule_type: Optional[str] = None
    schedule_value: Optional[str] = None
    is_enabled: Optional[bool] = None
    actions: Optional[List[Dict[str, Any]]] = None
    severity: Optional[str] = None


class RuleResponse(BaseModel):
    """Rule response"""
    id: int
    name: str
    description: str
    source_type: str = "logs"
    metric: Optional[Dict[str, Any]] = None
    es_index: str
    schedule_type: str
    schedule_value: str
    is_enabled: bool
    last_run: Optional[datetime] = None
    next_run: Optional[datetime] = None
    run_count: int = 0
    created_at: Optional[datetime] = None
    
    # New format
    stages: List[Dict[str, Any]] = Field(default_factory=list)
    output_mapping: Dict[str, Any] = Field(default_factory=dict)
    
    # Legacy format
    nodes: List[Dict[str, Any]] = Field(default_factory=list)
    
    # Actions
    actions: List[Dict[str, Any]] = Field(default_factory=list)

    # 危险等级
    severity: str = "medium"

    model_config = ConfigDict(from_attributes=True)


# ── 规则 JSON 结构校验（保存时 + 执行前共用）────────────────────────
# stages/actions/output_mapping 以 JSON 文本存库。历史上坏 JSON 会被静默
# 降级成空 stages、悄悄走旧 nodes 路径，问题极难发现。这里做「宽松但
# 结构化」的校验：容器类型必须对、stage/action 必须带已知关键字段且
# 类型正确；未知附加字段一律放行（前端字段演进不应被后端卡死）。

KNOWN_ACTION_TYPES = ("write_mysql", "create_alert", "telegram", "auto_block")
_SEVERITIES = ("low", "medium", "high", "critical")
# 与 es_service._build_filter_clause / 前端 FilterTree 对齐；未知
# operator 以前在 ES 层降级成 term 静默查错（评审 P1-10）
KNOWN_FILTER_OPERATORS = (
    "equals", "not_equals", "contains", "not_contains",
    "starts_with", "ends_with", "gt", "gte", "lt", "lte",
    "range", "exists", "not_exists", "in", "eq", "ne",
)
KNOWN_AGG_METRICS = ("count", "sum", "avg", "max", "min")
KNOWN_HAVING_OPERATORS = ("gt", "gte", "lt", "lte", "eq")
KNOWN_SEVERITY_OPERATORS = ("==", "!=", ">", ">=", "<", "<=", "contains")
_TIME_WINDOW_UNITS = {
    "seconds": 1, "second": 1, "s": 1,
    "minutes": 60, "minute": 60, "min": 60,
    "hours": 3600, "hour": 3600, "h": 3600,
    "days": 86400, "day": 86400, "d": 86400,
}
_MAX_TIME_WINDOW_SECONDS = 31 * 86400


def _validate_time_window(window, where: str) -> Optional[str]:
    if window is None:
        return None
    if not isinstance(window, dict):
        return f"规则配置损坏：{where} 必须是对象"
    if not window:
        return None
    if "value" in window or "unit" in window:
        unit = window.get("unit")
        if unit not in _TIME_WINDOW_UNITS:
            return f"规则配置损坏：{where}.unit「{unit}」不合法"
        try:
            value = float(window.get("value"))
        except (TypeError, ValueError):
            return f"规则配置损坏：{where}.value 必须是数字"
        seconds = value * _TIME_WINDOW_UNITS[unit]
    else:
        seconds = 0.0
        for key, raw in window.items():
            factor = {"seconds": 1, "minutes": 60, "hours": 3600,
                      "days": 86400, "weeks": 604800}.get(key)
            if factor is None:
                return f"规则配置损坏：{where} 字段「{key}」不合法"
            try:
                seconds += float(raw) * factor
            except (TypeError, ValueError):
                return f"规则配置损坏：{where}.{key} 必须是数字"
    if seconds <= 0:
        return f"规则配置损坏：{where} 必须大于 0（非正窗口永远查不到数据）"
    if seconds > _MAX_TIME_WINDOW_SECONDS:
        return f"规则配置损坏：{where} 超过 31 天上限"
    return None


def _validate_filters(filters, where: str) -> Optional[str]:
    """递归校验过滤树叶子 operator / logic（P1-10）。"""
    if filters is None:
        return None
    if isinstance(filters, list):
        for i, node in enumerate(filters):
            err = _validate_filters(node, f"{where}[{i}]")
            if err:
                return err
        return None
    if not isinstance(filters, dict):
        return f"规则配置损坏：{where} 必须是对象或数组"
    if "logic" in filters or "filters" in filters:
        logic = str(filters.get("logic") or "and").lower()
        if logic not in ("and", "or", "not"):
            return f"规则配置损坏：{where}.logic「{logic}」不合法"
        children = filters.get("filters") or []
        if not isinstance(children, list):
            return f"规则配置损坏：{where}.filters 必须是数组"
        for i, node in enumerate(children):
            err = _validate_filters(node, f"{where}.filters[{i}]")
            if err:
                return err
        return None
    operator = filters.get("operator", "equals")
    if operator not in KNOWN_FILTER_OPERATORS:
        return (
            f"规则配置损坏：{where}.operator「{operator}」未知，"
            f"可用：{' / '.join(KNOWN_FILTER_OPERATORS)}")
    # 空/非法 field 以前在 ES 层被丢弃查宽（深夜评 P1-16
    # fail-open）；@timestamp 的 @ 合法，其余特殊字符不合法。
    import re as _re
    field = filters.get("field", "")
    if not isinstance(field, str) or not field.strip():
        return f"规则配置损坏：{where}.field 不能为空（丢弃条件会查宽）"
    if not _re.match(r"^@?[\w][\w.\-]*$", field.strip()) \
            or ".." in field or field.strip().endswith("."):
        return f"规则配置损坏：{where}.field「{field}」不合法"
    if operator == "range" and filters.get("value_from") in (None, "") \
            and filters.get("value_to") in (None, ""):
        return f"规则配置损坏：{where} range 上下界不能都为空"
    if operator == "in":
        value = filters.get("value")
        if value in (None, "", []):
            return f"规则配置损坏：{where} in 值不能为空"
    return None


class ActionConfig(BaseModel):
    """One rule action. Extra keys (templates, mapping, ...) pass through."""
    model_config = ConfigDict(extra="allow")
    type: str = Field(..., pattern="^(write_mysql|create_alert|telegram|auto_block)$")
    severity: Optional[str] = Field(default=None, pattern="^(low|medium|high|critical)$")
    bot_token: Optional[str] = None
    chat_id: Optional[Any] = None
    template: Optional[str] = None
    title_template: Optional[str] = None
    table: Optional[str] = None
    mapping: Optional[Dict[str, Any]] = None
    severity_conditions: Optional[List[Dict[str, Any]]] = None
    dedup_cooldown: Optional[float] = None


class RuleConfigPayload(BaseModel):
    """The JSON-in-Text trio, validated as one unit."""
    model_config = ConfigDict(extra="allow")
    stages: List[StageConfig] = Field(default_factory=list)
    actions: List[ActionConfig] = Field(default_factory=list)
    output_mapping: Dict[str, Any] = Field(default_factory=dict)


def validate_rule_config(stages=None, actions=None, output_mapping=None) -> Optional[str]:
    """Validate parsed stages/actions/output_mapping.

    Returns an error message (Chinese, user-facing) or ``None`` when valid.
    ``None`` inputs mean "absent" and are treated as empty; anything else
    must have the right container type — a dict where a list belongs is a
    corrupt rule, not an empty one.
    """
    if stages is not None and not isinstance(stages, list):
        return "规则配置损坏：stages 必须是数组"
    if actions is not None and not isinstance(actions, list):
        return "规则配置损坏：actions 必须是数组"
    if output_mapping is not None and not isinstance(output_mapping, dict):
        return "规则配置损坏：output_mapping 必须是对象"

    seen_stage_ids = set()
    for i, stage in enumerate(stages or []):
        if not isinstance(stage, dict):
            return f"规则配置损坏：stages[{i}] 必须是对象"
        for key in ("id", "index"):
            if not isinstance(stage.get(key), str) or not stage[key].strip():
                return f"规则配置损坏：stages[{i}].{key} 必须是非空字符串"
        # stage 名重复会让 stage_results 后写覆盖先写、join/output
        # 映射串到错误 stage（P1-10）
        if stage["id"] in seen_stage_ids:
            return f"规则配置损坏：stage id「{stage['id']}」重复"
        filters = stage.get("filters")
        if filters is not None and not isinstance(filters, (list, dict)):
            return f"规则配置损坏：stages[{i}].filters 必须是数组或过滤树对象"
        err = _validate_filters(filters, f"stages[{i}].filters")
        if err:
            return err
        for key in ("time_window", "aggregation", "join"):
            if stage.get(key) is not None and not isinstance(stage[key], dict):
                return f"规则配置损坏：stages[{i}].{key} 必须是对象"
        err = _validate_time_window(
            stage.get("time_window"), f"stages[{i}].time_window")
        if err:
            return err
        agg = stage.get("aggregation")
        if agg:
            metric = agg.get("metric", "count")
            if metric not in KNOWN_AGG_METRICS:
                return f"规则配置损坏：stages[{i}].aggregation.metric「{metric}」不合法"
            group_by = agg.get("group_by")
            if group_by is not None and (
                    not isinstance(group_by, list)
                    or any(not isinstance(g, str) or not g.strip()
                           for g in group_by)):
                return f"规则配置损坏：stages[{i}].aggregation.group_by 必须是字段名数组"
            having = agg.get("having")
            if having is not None:
                if not isinstance(having, dict):
                    return f"规则配置损坏：stages[{i}].aggregation.having 必须是对象"
                hop = having.get("operator", "gt")
                if hop not in KNOWN_HAVING_OPERATORS:
                    return f"规则配置损坏：stages[{i}].aggregation.having.operator「{hop}」不合法"
                try:
                    float(having.get("value"))
                except (TypeError, ValueError):
                    return f"规则配置损坏：stages[{i}].aggregation.having.value 必须是数字"
        join = stage.get("join")
        if join:
            # join 只能引用先执行的 stage；引用不存在/自己/后置
            # 以前在 ES 层退化成全索引无过滤查询（P1-10）
            from_stage = join.get("from_stage")
            if from_stage not in seen_stage_ids:
                return (
                    f"规则配置损坏：stages[{i}].join.from_stage"
                    f"「{from_stage}」不是先执行的 stage")
            for key in ("remote_field", "local_field"):
                if not isinstance(join.get(key), str) \
                        or not join[key].strip():
                    return f"规则配置损坏：stages[{i}].join.{key} 必须是非空字符串"
        seen_stage_ids.add(stage["id"])

    for i, action in enumerate(actions or []):
        if not isinstance(action, dict):
            return f"规则配置损坏：actions[{i}] 必须是对象"
        atype = action.get("type")
        if atype not in KNOWN_ACTION_TYPES:
            return (
                f"规则配置损坏：actions[{i}].type「{atype}」未知，"
                f"可用：{' / '.join(KNOWN_ACTION_TYPES)}"
            )
        if action.get("severity") is not None and action["severity"] not in _SEVERITIES:
            return f"规则配置损坏：actions[{i}].severity 不合法"
        for key in ("bot_token", "template", "title_template", "table"):
            if action.get(key) is not None and not isinstance(action[key], str):
                return f"规则配置损坏：actions[{i}].{key} 必须是字符串"
        if action.get("mapping") is not None and not isinstance(action["mapping"], dict):
            return f"规则配置损坏：actions[{i}].mapping 必须是对象"
        if action.get("severity_conditions") is not None and not isinstance(
            action["severity_conditions"], list
        ):
            return f"规则配置损坏：actions[{i}].severity_conditions 必须是数组"
        for j, cond in enumerate(action.get("severity_conditions") or []):
            if not isinstance(cond, dict):
                return f"规则配置损坏：actions[{i}].severity_conditions[{j}] 必须是对象"
            cop = cond.get("operator", "==")
            if cop not in KNOWN_SEVERITY_OPERATORS:
                return f"规则配置损坏：actions[{i}].severity_conditions[{j}].operator「{cop}」不合法"
            if cond.get("severity") is not None \
                    and cond["severity"] not in _SEVERITIES:
                return f"规则配置损坏：actions[{i}].severity_conditions[{j}].severity 不合法"
        if atype == "auto_block":
            channels = action.get("channels")
            if channels is not None and (
                not isinstance(channels, list)
                or any(c not in ("cloudflare", "gcp", "script") for c in channels)
            ):
                return f"规则配置损坏：actions[{i}].channels 只能含 cloudflare/gcp/script"
            dur = action.get("duration_hours")
            if dur is not None and (not isinstance(dur, (int, float)) or dur < 0):
                return f"规则配置损坏：actions[{i}].duration_hours 必须是非负数字"
            mode = action.get("mode")
            if mode is not None and mode not in ("auto", "manual"):
                return f"规则配置损坏：actions[{i}].mode 只能是 auto/manual"
            sid = action.get("script_id")
            if sid is not None and not isinstance(sid, int):
                return f"规则配置损坏：actions[{i}].script_id 必须是整数"
            ms = action.get("min_severity")
            if ms is not None and ms not in _SEVERITIES:
                return f"规则配置损坏：actions[{i}].min_severity 不合法"
        cooldown = action.get("dedup_cooldown")
        if cooldown is not None and not isinstance(cooldown, (int, float)):
            return f"规则配置损坏：actions[{i}].dedup_cooldown 必须是数字"

    for key, mapping in (output_mapping or {}).items():
        if isinstance(mapping, str):
            continue  # legacy flat form
        if not isinstance(mapping, dict):
            return f"规则配置损坏：output_mapping.{key} 必须是对象"
        for field in ("from_stage", "field"):
            if mapping.get(field) is not None and not isinstance(mapping[field], str):
                return f"规则配置损坏：output_mapping.{key}.{field} 必须是字符串"
        # 映射引用不存在的 stage 时该字段永远为空，串联门控会把
        # 告警全丢还报 success；stages 在场时必须能对上（P1-10）。
        # stages 为 None/空（局部更新/旧格式）不臆测。
        from_stage = mapping.get("from_stage")
        if stages and from_stage and from_stage not in seen_stage_ids:
            return (
                f"规则配置损坏：output_mapping.{key}.from_stage"
                f"「{from_stage}」不是已定义的 stage")
    return None
