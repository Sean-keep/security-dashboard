"""
Raw Log Query API - ES原始日志查询
"""
import json
import logging
import re
from datetime import datetime
from typing import List, Optional
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.config import effective_config_value, es_verify_certs_from_config
from app.models.base import get_db
from app.models.user import User
from app.models.config import SystemConfig
from app.schemas.common import Response
from app.core.permissions import require_permission
from app.models.operation_log import OperationLog
from app.services.es_service import ESService, ESConfig

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/raw-logs", tags=["RawLogs"])


class QueryCondition(BaseModel):
    field: str
    operator: str
    value: Optional[str] = None


# 一次页面加载拉多少条。排查日志是翻着看的，50 条一页够用。
DEFAULT_PAGE_SIZE = 50
# 单页硬上限：一次最多显示 1000 条。再大响应体就以 MB 计了，浏览器渲染表格也跟不上。
MAX_PAGE_SIZE = 1000
# **最多显示**多少条 —— 与「命中数」是两码事：命中数照实报 ES 的总数（可能几十万），
# 但只允许翻看最近这么多条。翻到底就提示用户缩小范围，而不是让他无限深翻 ——
# 深翻既慢又没意义，真正要看的永远是最近的量。
MAX_DISPLAY = 1000

# ── 查询面收紧（2026-12-31 晚评审 P1-1 / P2）────────────────────────
# conditions 只许查下面这些字段（与 /fields 下发、前端列一致）+ _all 全文；
# 任意字段组合直查会把 Cookie/token 之类敏感字段整批带出。
ALLOWED_FIELDS = frozenset({
    "_all", "src_ip", "request_method", "request_url", "request_status",
    "request_leng", "server_name", "log_level", "pid", "error_msg",
    "request", "log_time", "@timestamp",
})
ALLOWED_OPERATORS = frozenset({
    "equals", "not_equals", "in", "contains", "not_contains",
    "gt", "gte", "lt", "lte", "exists", "not_exists",
})
# _source 只回白名单字段：完整 _source 可能含 Cookie/token 等敏感内容，
# 前端只展示这些列，多回的就是多泄露的。
SOURCE_FIELDS = (
    "@timestamp", "src_ip", "server_name", "request_method", "request_url",
    "request_status", "request_leng", "log_level", "error_msg", "request",
    "pid", "log_time",
)
MAX_CONDITIONS = 20
MAX_VALUE_LEN = 500
MAX_DSL_LEN = 1000

_LUCENE_SPECIALS = '+-=&|><!(){}[]^"~*?:\\/'


def _escape_lucene(value: str) -> str:
    """转义 Lucene query_string 特殊字符，值按字面匹配。"""
    return "".join(("\\" + ch) if ch in _LUCENE_SPECIALS else ch
                   for ch in str(value))


def _escape_wildcard(value: str) -> str:
    """转义 wildcard 查询的通配符，contains 按字面子串匹配。"""
    return (str(value).replace("\\", "\\\\")
            .replace("*", "\\*").replace("?", "\\?"))


def _validate_dsl(dsl: str) -> str:
    """Lucene DSL 限长 + 禁前导通配/正则（全索引扫描式查询）。不合法抛 ValueError。"""
    dsl = (dsl or "").strip()
    if len(dsl) > MAX_DSL_LEN:
        raise ValueError(f"查询语句过长（上限 {MAX_DSL_LEN} 字符），请缩小范围")
    # 前导通配（*:* 除外——那是前端「查全部」的固定写法）与正则 /.../
    if dsl != "*:*" and re.search(r"(^|[\s(])[*?/]|:\s*[*?]|:/[^/\s]+/", dsl):
        raise ValueError("不支持前导通配或正则查询，请指定字段与具体值")
    return dsl


class RawLogQuery(BaseModel):
    conditions: Optional[List[QueryCondition]] = None
    logic: str = "AND"
    dsl: Optional[str] = None  # Lucene 语法查询
    time_range: str = "1h"
    page: int = 1
    page_size: int = DEFAULT_PAGE_SIZE


def _clamp_window(page: int, page_size: int):
    """把 ``(page, page_size)`` 夹进 :data:`MAX_DISPLAY`，返回 ``(size, from_)``。

    窗口装不下就缩 ``size``（末页只剩半页的情况）；连起点都在窗口外就返回
    ``(None, None)``，调用方报「请缩小范围」—— 这时候强行翻下去只是空页。
    """
    try:
        page = int(page)
    except (TypeError, ValueError):
        page = 1
    try:
        page_size = int(page_size)
    except (TypeError, ValueError):
        page_size = DEFAULT_PAGE_SIZE
    if page < 1:
        page = 1
    # 非法条数一律回落到默认值，不夹成 1 —— 传 0/-3 进来的多半是没填，
    # 退回 50 比硬塞 1 条更接近调用方的本意。
    if page_size < 1:
        page_size = DEFAULT_PAGE_SIZE
    page_size = min(page_size, MAX_PAGE_SIZE)

    from_ = (page - 1) * page_size
    if from_ >= MAX_DISPLAY:
        return None, None
    return min(page_size, MAX_DISPLAY - from_), from_


def _get_es_config(db: Session) -> ESConfig:
    cfg_keys = ["es_host", "es_port", "es_scheme", "es_verify_certs", "es_user", "es_password", "es_index"]
    cfg_values = {}
    for key in cfg_keys:
        cfg = db.query(SystemConfig).filter(SystemConfig.key == key).first()
        cfg_values[key] = cfg.value if cfg else ""
    cfg_values = {k: effective_config_value(k, v)[0] for k, v in cfg_values.items()}
    return ESConfig(
        host=cfg_values.get("es_host", "localhost"),
        port=int(cfg_values.get("es_port", "9200") or "9200"),
        scheme=cfg_values.get("es_scheme", "https"),
        verify_certs=es_verify_certs_from_config(cfg_values.get("es_verify_certs")),
        user=cfg_values.get("es_user", ""),
        password=cfg_values.get("es_password", ""),
        default_index=cfg_values.get("es_index", "security-logs-*")
    )


def _build_time_range(time_range: str):
    """返回 ES 查询用的时间范围，支持 today 和相对时间"""
    if time_range == "today":
        from datetime import datetime, timezone
        # ES indexes UTC. "today" here means the UTC day boundary.
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        return {"gte": today_start.isoformat() + "Z"}
    mapping = {
        "1h": {"hours": 1},
        "6h": {"hours": 6},
        "24h": {"hours": 24},
        "7d": {"days": 7},
        "30d": {"days": 30},
    }
    return mapping.get(time_range, {"hours": 24})


def _build_condition_clause(cond: QueryCondition) -> dict:
    field = cond.field
    op = cond.operator
    value = cond.value
    if field not in ALLOWED_FIELDS:
        raise ValueError(f"不支持的查询字段：{field}")
    if op not in ALLOWED_OPERATORS:
        raise ValueError(f"不支持的运算符：{op}")
    if value is not None and len(str(value)) > MAX_VALUE_LEN:
        raise ValueError(f"查询值过长（上限 {MAX_VALUE_LEN} 字符）")

    # 全字段泛查询
    if field == "_all":
        if op in ("equals", "contains"):
            return {"query_string": {"query": f"*{_escape_lucene(value or '')}*"}}
        elif op in ("not_equals", "not_contains"):
            return {"bool": {"must_not": [{"query_string": {"query": f"*{_escape_lucene(value or '')}*"}}]}}

    if op == "equals":
        return {"term": {field: value}}
    elif op == "not_equals":
        return {"bool": {"must_not": [{"term": {field: value}}]}}
    elif op == "in":
        values = value if isinstance(value, list) else [v.strip() for v in str(value).split(",") if v.strip()]
        return {"terms": {field: values}}
    elif op == "contains":
        return {"wildcard": {field: f"*{_escape_wildcard(value or '')}*"}}
    elif op == "not_contains":
        return {"bool": {"must_not": [{"wildcard": {field: f"*{_escape_wildcard(value or '')}*"}}]}}
    elif op == "gt":
        return {"range": {field: {"gt": value}}}
    elif op == "gte":
        return {"range": {field: {"gte": value}}}
    elif op == "lt":
        return {"range": {field: {"lt": value}}}
    elif op == "lte":
        return {"range": {field: {"lte": value}}}
    elif op == "exists":
        return {"exists": {"field": field}}
    elif op == "not_exists":
        return {"bool": {"must_not": [{"exists": {"field": field}}]}}
    raise ValueError(f"不支持的运算符：{op}")  # 白名单已拦，防御性兜底


@router.post("/query", response_model=Response)
async def query_raw_logs(
    request: RawLogQuery,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("view_raw_logs"))
):
    """查询ES原始日志 - 支持可视化条件和Lucene语法（需 view_raw_logs）"""
    try:
        config = _get_es_config(db)
        es = ESService(config=config)

        size, from_ = _clamp_window(request.page, request.page_size)
        if size is None:
            return Response(
                code=400,
                msg=f"最多显示前 {MAX_DISPLAY} 条，请缩小时间范围或加筛选条件",
            )

        # 时间过滤
        time_window = _build_time_range(request.time_range)
        if isinstance(time_window, dict) and "gte" in time_window:
            time_clauses = [{"range": {"@timestamp": time_window}}]
        else:
            time_clauses = es._build_time_filter(time_window)

        # 构建查询
        if request.dsl:
            request.dsl = _validate_dsl(request.dsl)
            # Lucene 语法查询
            body = {
                "size": size,
                "from": from_,
                "query": {
                    "bool": {
                        "must": [
                            {"query_string": {"query": request.dsl}},
                            *time_clauses
                        ]
                    }
                },
                "sort": [{"@timestamp": {"order": "desc"}}],
                "track_total_hits": True
            }
        elif request.conditions:
            if len(request.conditions) > MAX_CONDITIONS:
                return Response(
                    code=400,
                    msg=f"查询条件过多（上限 {MAX_CONDITIONS} 条）")
            logic = (request.logic or "AND").strip().upper()
            if logic not in ("AND", "OR"):
                return Response(code=400, msg="logic 只能是 AND 或 OR")
            # 可视化条件查询
            must_clauses = list(time_clauses)

            if logic == "AND":
                for cond in request.conditions:
                    # _build_condition_clause 对否定操作符已经返回自带
                    # bool.must_not 的子句。这里必须放进 must —— 早先把
                    # _all 的否定再塞进 must_not 会双重否定，变成匹配命中集。
                    must_clauses.append(_build_condition_clause(cond))
            else:
                should_clauses = [_build_condition_clause(c) for c in request.conditions]
                must_clauses.append({"bool": {"should": should_clauses, "minimum_should_match": 1}})

            body = {
                "size": size,
                "from": from_,
                "query": {"bool": {"must": must_clauses}},
                "sort": [{"@timestamp": {"order": "desc"}}],
                "track_total_hits": True
            }
        else:
            return Response(code=400, msg="请提供查询条件")

        body["_source"] = list(SOURCE_FIELDS)
        result = es.client.search(index=config.default_index, body=body)

        hits = result.get("hits", {})
        total = hits.get("total", {}).get("value", 0)
        # _source 白名单过滤：只回前端展示字段，Cookie/token 等不外泄。
        records = [
            {k: hit["_source"][k] for k in SOURCE_FIELDS
             if k in (hit.get("_source") or {})}
            for hit in hits.get("hits", [])
        ]

        # 查询审计：谁在何时查了什么（只记形态与命中数，不记完整查询值，
        # 避免把被查的敏感值再抄进审计日志）。
        try:
            db.add(OperationLog(
                log_type="operation", username=current_user.username or "",
                action="查询原始日志", target=config.default_index,
                status="success",
                detail=(f"mode={'dsl' if request.dsl else 'conditions'} "
                        f"conditions={len(request.conditions or [])} "
                        f"time_range={request.time_range} total={total}")))
            db.commit()
        except Exception:
            db.rollback()
            logger.exception("raw-log query audit write failed")

        return Response(data={
            # 命中数照实回 ES 的总数 —— 显示上限（MAX_DISPLAY）只管能翻到哪，
            # 不改这个数，否则用户会以为命中就只有 1000 条。
            "total": total,
            "records": records,
            "page": max(int(request.page or 1), 1),
            # 回的是**实际**用的条数：末页可能被夹小，前端要按它对齐分页，
            # 否则 el-pagination 还按请求值算，翻页就跳错位置。
            "page_size": size,
            "max_display": MAX_DISPLAY,
            # ES 自己的查询耗时（毫秒）。前端不再用 Date.now() 差值冒充服务端耗时。
            "took": result.get("took"),
        })

    except ValueError as e:
        # 白名单/DSL 校验失败：是我们自己的提示，可原样回。
        return Response(code=400, msg=str(e))
    except Exception:
        # ES 原始错误含索引/集群内部细节，只进服务端日志，不透出前端。
        logger.exception("raw-log query failed")
        return Response(code=500, msg="查询失败，请稍后重试或联系管理员查看服务端日志")


@router.get("/fields", response_model=Response)
async def get_available_fields(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("view_raw_logs"))
):
    """获取可用的查询字段（需 view_raw_logs）"""
    fields = [
        # 访问日志字段
        {"field": "src_ip", "label": "源IP", "type": "string"},
        {"field": "request_method", "label": "请求方法", "type": "string"},
        {"field": "request_url", "label": "请求URL", "type": "string"},
        {"field": "request_status", "label": "状态码", "type": "number"},
        {"field": "request_leng", "label": "请求长度", "type": "number"},
        # 错误日志字段
        {"field": "server_name", "label": "域名", "type": "string"},
        {"field": "log_level", "label": "日志级别", "type": "string"},
        {"field": "pid", "label": "进程ID", "type": "string"},
        {"field": "error_msg", "label": "错误信息", "type": "string"},
        {"field": "request", "label": "完整请求", "type": "string"},
        # 通用字段
        {"field": "log_time", "label": "日志时间", "type": "string"},
        {"field": "@timestamp", "label": "时间戳", "type": "string"},
    ]
    return Response(data=fields)
