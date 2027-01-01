"""
Elasticsearch Service - Health Check + Error Transparency

同步客户端：调用方应在同步 def 接口（线程池）或调度线程里用，
不要在 async 接口里直接调（会堵事件循环）。所有请求带
request_timeout，mapping 缓存带 TTL（新日索引跨天自动纳入）。
"""
import re
import logging
import time
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta, timezone
from threading import Lock, RLock
from elasticsearch import Elasticsearch, NotFoundError, ConnectionError, AuthenticationException
from pydantic import BaseModel


from app.core.logging import get_logger

logger = get_logger(__name__)


class ESConfig(BaseModel):
    """ES connection configuration"""
    host: str = "localhost"
    port: int = 9200
    scheme: str = "https"
    user: str = ""
    password: str = ""
    verify_certs: bool = True  # secure default; explicit false only for self-signed internal ES
    default_index: str = "security-logs-*"
    # 单请求超时（秒）：ES 慢/挂时不无限堵住接口线程
    request_timeout: float = 10.0


class ESHealthStatus(BaseModel):
    """ES health check result"""
    connected: bool
    authenticated: bool
    latency_ms: Optional[float] = None
    cluster_name: Optional[str] = None
    version: Optional[str] = None
    error: Optional[str] = None


class ESService:
    """
    Elasticsearch Service

    Features:
    - Support HTTPS and SSL certificate verification control
    - Health check with detailed status
    - Multi-stage rule execution
    - Error transparency (no silent swallowing)
    """

    def __init__(self, config: ESConfig = None, **kwargs):
        """Initialize ES service with configuration"""
        self.config = config or ESConfig(**kwargs)
        self._client: Optional[Elasticsearch] = None
        self._field_type_cache: Dict[str, str] = {}
        self._field_variants_cache: Dict[str, Dict[str, set]] = {}
        # pattern -> {具体索引: {字段: 类型}}：混合 mapping 时聚合/join
        # 按索引形态分流，只知道「混合」不够分流。
        self._field_index_types_cache: Dict[str, Dict[str, Dict[str, str]]] = {}
        # mapping 缓存 TTL：通配 pattern 跨天出现新日索引时，
        # 永不过期的缓存会把新索引静默排除在形态分流外（少算还报
        # 无数据）。到期重拉 mapping；文本字段判定缓存同步失效。
        self._mapping_cache_ttl = 300.0
        self._mapping_cached_at: Dict[str, float] = {}
        self._mapping_lock = RLock()
        self._text_field_cache: Dict[str, tuple] = {}
        # 最近一次聚合的截断/混合形态告警（sum_other_doc_count 等），
        # 进 stage 诊断与执行日志，不再静默漏报（P1-14/15）。
        self.last_aggregation_warnings: List[Dict[str, Any]] = []
        # 最近一次多 stage 执行的诊断（每 stage 查询摘要/返回数/域名来源），
        # 供执行日志与预览定位「阶段2为何空」，不含凭据。
        self.last_stage_diagnostics: List[Dict[str, Any]] = []
        # 评审 2027-01-01 P1-8/9：ES 部分失败（timed_out / 分片失败）
        # 与结果截断的降级原因。查到的结果照常返回（真实命中不丢），
        # 但调用方必须把规则状态降为 partial，不能报 success 假装
        # 「查全了、无攻击」。入口方法（multi_stage/aggregation/query）
        # 开始时重置；_search 只追加。
        self.last_degraded_reasons: List[Dict[str, Any]] = []
        # 补查域名来源（深夜评 P1-15）：{ip: {domain: window|historical}}，
        # 历史域名只作告警恢复/展示，不进逐域名封堵与关联计数。
        self.last_backfill_domain_sources: Dict[str, Dict[str, str]] = {}

    # 深夜评 P1-10：降级分级。计数降级 = 本轮返回行的 count 本身
    # 可能少算（超时/分片失败/混合 mapping 只查一种形态/mapping
    # 查不到形态不明），这类才冻结水位；展示/完整性截断（域名
    # 子聚合截断、原始 stage 顶满、join 键截断、补查截断、terms
    # 桶截断）下已返回行的桶计数是精确的，冻结只会让计数永久
    # 恒 0（截断是长期状态时每轮都冻）。状态仍降 partial 明示。
    _COUNT_DEGRADED_KINDS = frozenset({
        "es_timed_out", "es_shards_failed",
        "mixed_mapping_unresolved", "mixed_mapping_nested",
        "mixed_mapping_join_unresolved", "mapping_lookup_failed",
        "filter_text_no_keyword", "result_truncated",
    })
    # 封堵降级（深夜评 P1-15）：结果子集来源不明/阶段缺失时自动
    # 封堵降为待确认；已验证同 IP 的域名子集截断不算（封已知的
    # 真攻击域名只是不全，不是封错）。
    _BLOCK_DEGRADED_KINDS = frozenset({
        "es_timed_out", "es_shards_failed",
        "mixed_mapping_unresolved", "mixed_mapping_nested",
        "mixed_mapping_join_unresolved", "mapping_lookup_failed",
        "join_unknown_stage", "join_config_incomplete",
        "domain_backfill_failed",
    })

    @property
    def last_truncated(self) -> bool:
        """最近一次查询结果是否被截断（聚合桶/join 键/原始文档）。"""
        if any(str(w.get("kind", "")).endswith("truncated")
               for w in self.last_aggregation_warnings):
            return True
        return any(r.get("kind") == "result_truncated"
                   for r in self.last_degraded_reasons)

    @property
    def counting_degraded_reasons(self) -> List[Dict[str, Any]]:
        return [r for r in self.last_degraded_reasons
                if r.get("affects_count")]

    @property
    def last_count_degraded(self) -> bool:
        """本轮计数本身不可信（应冻结水位），区别于展示截断。"""
        return bool(self.counting_degraded_reasons)

    @property
    def block_degraded_reasons(self) -> List[Dict[str, Any]]:
        return [r for r in self.last_degraded_reasons
                if r.get("affects_block")]

    @property
    def last_block_degraded(self) -> bool:
        return bool(self.block_degraded_reasons)

    def _degrade(self, kind: str, detail: Dict,
                 affects_count: bool = None,
                 affects_block: bool = None) -> None:
        if affects_count is None:
            affects_count = kind in self._COUNT_DEGRADED_KINDS
        if affects_block is None:
            affects_block = kind in self._BLOCK_DEGRADED_KINDS
        entry = {"kind": kind, "affects_count": bool(affects_count),
                 "affects_block": bool(affects_block), **detail}
        if entry not in self.last_degraded_reasons:
            self.last_degraded_reasons.append(entry)
        logger.warning("ES 查询降级 %s %s", kind, detail)

    @property
    def client(self) -> Elasticsearch:
        """Get or create ES client"""
        if self._client is None:
            url = f"{self.config.scheme}://{self.config.host}:{self.config.port}"

            kwargs = {
                "request_timeout": self.config.request_timeout,
                "max_retries": 1,
                "retry_on_timeout": False,
            }

            # SSL settings
            if not self.config.verify_certs:
                kwargs["verify_certs"] = False
            else:
                kwargs["verify_certs"] = True

            # Auth
            if self.config.user and self.config.password:
                kwargs["basic_auth"] = (self.config.user, self.config.password)

            try:
                self._client = Elasticsearch(
                    [url],
                    **kwargs
                )
            except Exception as e:
                logger.error(f"Failed to create ES client: {e}")
                raise

        return self._client

    def check_health(self) -> ESHealthStatus:
        """
        Check ES connection health

        Returns detailed status including:
        - Connection status
        - Authentication status
        - Latency
        - Cluster info
        - Error message if failed
        """
        try:
            start = time.time()
            info = self.client.info(
                request_timeout=self.config.request_timeout)
            latency = (time.time() - start) * 1000

            return ESHealthStatus(
                connected=True,
                authenticated=True,
                latency_ms=round(latency, 2),
                cluster_name=info.get("cluster_name"),
                version=info.get("version", {}).get("number"),
            )
        except AuthenticationException as e:
            return ESHealthStatus(
                connected=True,
                authenticated=False,
                error=f"Authentication failed: {str(e)}"
            )
        except ConnectionError as e:
            return ESHealthStatus(
                connected=False,
                authenticated=False,
                error=f"Connection failed: {str(e)}"
            )
        except Exception as e:
            return ESHealthStatus(
                connected=False,
                authenticated=False,
                error=f"Unexpected error: {str(e)}"
            )

    def list_indices(self, pattern: str = "*") -> List[Dict[str, Any]]:
        """
        List indices matching pattern

        Args:
            pattern: Index pattern to match

        Returns:
            List of {name, docs, size} dicts

        Raises:
            RuntimeError: If ES query fails
        """
        try:
            result = self.client.cat.indices(
                format="json", h="index,docs.count,store.size",
                request_timeout=self.config.request_timeout)

            indices = []
            for r in result:
                name = r.get("index", "")
                if pattern == "*" or re.match(pattern.replace("*", ".*"), name):
                    indices.append({
                        "name": name,
                        "docs": r.get("docs.count", "0"),
                        "size": r.get("store.size", "0b")
                    })

            return sorted(indices, key=lambda x: x["name"])

        except Exception as e:
            logger.error(f"Failed to list indices: {e}")
            raise RuntimeError(f"ES query failed: {str(e)}")


    def _search(self, index, body):
        """通配索引跨索引查询：显式 expand_wildcards=open 打全部匹配
        的 open 索引；ignore_unavailable/allow_no_indices 保证 pattern
        里个别索引关闭/不存在时其余索引照常返回，不整查失败。

        但「不整查失败」不等于「当无事发生」（评审 P1-8）：响应必须
        过健康检查——timed_out / _shards.failed>0 记降级原因（结果
        可能少查，调用方降 partial）；_shards.total==0 说明 pattern
        一个 open 索引都没命中（索引改名/全关闭/写错），这不是
        「无攻击」而是查错了地方，直接抛错让规则落 error。
        响应缺 _shards（旧 mock/代理改写）时不臆测，放行。
        """
        result = self.client.search(
            index=index, body=body, expand_wildcards="open",
            ignore_unavailable=True, allow_no_indices=True,
            request_timeout=self.config.request_timeout)
        self._check_search_health(index, result)
        return result

    def _check_search_health(self, index, result) -> None:
        if not isinstance(result, dict):
            return
        shards = result.get("_shards") or {}
        total = shards.get("total")
        failed = shards.get("failed") or 0
        if isinstance(total, (int, float)) and total == 0:
            raise RuntimeError(
                f"ES 索引无命中：pattern「{index}」没有匹配的 open 索引"
                "（索引改名/已关闭/配置写错），本次结果不可信，"
                "不当作无攻击")
        if result.get("timed_out"):
            self._degrade("es_timed_out", {
                "index": index,
                "note": "ES 查询超时，结果可能不完整"})
        if failed:
            self._degrade("es_shards_failed", {
                "index": index,
                "shards_total": total,
                "shards_successful": shards.get("successful"),
                "shards_failed": failed,
                "note": "部分分片查询失败，结果可能少查"})
        elif shards.get("failures"):
            self._degrade("es_shards_failed", {
                "index": index,
                "shards_total": total,
                "failures": len(shards.get("failures") or []),
                "note": "ES 返回分片失败明细，结果可能少查"})

    @staticmethod
    def terms_bucket_summary(result: Dict, agg_name: str = "by_field") -> Dict:
        """terms 聚合的真实总量口径（评审 P1-9 流量统计 total 冒充）。

        前 N 个桶的 doc_count 合计不是 total：桶外还有
        sum_other_doc_count。真实总量取 hits.total.value；截断时
        truncated=True 明示。inspect 流量接口改权限时应改用本口径：
        ``{**ESService.terms_bucket_summary(res), "domains": [...]}``
        （本组不改 inspect.py，避免与权限组同文件冲突）。
        """
        result = result or {}
        node = ((result.get("aggregations") or {}).get(agg_name) or {})
        buckets = node.get("buckets") or []
        buckets_total = sum(b.get("doc_count", 0) or 0 for b in buckets)
        other = node.get("sum_other_doc_count") or 0
        hits_total = ((result.get("hits") or {}).get("total") or {})
        total = hits_total.get("value") if isinstance(hits_total, dict) \
            else hits_total
        return {
            "total": int(total) if isinstance(total, (int, float))
                     else buckets_total + int(other),
            "buckets_total": buckets_total,
            "sum_other_doc_count": int(other),
            "truncated": bool(other),
        }

    def _mapping_fresh(self, index: str) -> bool:
        cached_at = self._mapping_cached_at.get(index)
        return (index in self._field_type_cache and cached_at is not None
                and time.monotonic() - cached_at < self._mapping_cache_ttl)

    def _invalidate_mapping(self, index: str) -> None:
        self._field_type_cache.pop(index, None)
        self._field_variants_cache.pop(index, None)
        self._field_index_types_cache.pop(index, None)
        self._mapping_cached_at.pop(index, None)
        prefix = f"{index}|"
        for key in [k for k in self._text_field_cache
                    if k.startswith(prefix)]:
            del self._text_field_cache[key]

    def get_index_fields(self, index_pattern: str = None) -> Dict[str, str]:
        """字段类型（mapping 缓存带 TTL，跨天新索引到期自动纳入）。"""
        index = index_pattern or self.config.default_index
        if self._mapping_fresh(index):
            return self._field_type_cache[index]
        with self._mapping_lock:
            if self._mapping_fresh(index):
                return self._field_type_cache[index]
            try:
                result = self.client.indices.get_mapping(
                    index=index,
                    request_timeout=self.config.request_timeout)
            except NotFoundError:
                logger.warning(f"Index pattern not found: {index}")
                self._invalidate_mapping(index)
                return {}
            except Exception as e:
                logger.error(f"Failed to get index fields: {e}")
                raise RuntimeError(f"ES query failed: {str(e)}")
            mappings = {}
            variants = {}
            per_index_types = {}
            for idx, info in result.items():
                props = info.get("mappings", {}).get("properties", {})
                per_index = {}
                self._extract_field_types(props, "", per_index)
                per_index_types[idx] = per_index
                for fname, ftype in per_index.items():
                    variants.setdefault(fname, set()).add(ftype)
                    if fname not in mappings or (
                            ftype == "text" and mappings[fname] != "text"):
                        mappings[fname] = ftype
            self._field_variants_cache[index] = variants
            self._field_index_types_cache[index] = per_index_types
            self._field_type_cache[index] = mappings
            self._mapping_cached_at[index] = time.monotonic()
            # mapping 已刷新，旧的文本字段判定同步失效
            prefix = f"{index}|"
            for key in [k for k in self._text_field_cache
                        if k.startswith(prefix)]:
                del self._text_field_cache[key]
            return mappings

    def _extract_field_types(self, props: Dict, prefix: str, result: Dict):
        """Recursively extract field types from mapping"""
        for field, meta in props.items():
            full_name = f"{prefix}{field}" if prefix else field
            field_type = meta.get("type", "unknown")

            # Store main type
            result[full_name] = field_type

            # Check for .keyword sub-field
            if field_type == "text":
                keyword_field = meta.get("fields", {}).get("keyword", {})
                if keyword_field:
                    result[f"{full_name}.keyword"] = "keyword"

            # Recurse into nested/object fields
            if "properties" in meta:
                self._extract_field_types(meta["properties"], f"{full_name}.", result)

    def execute_query(
        self,
        index_pattern: str = None,
        filters: List[Dict] = None,
        time_window: Dict = None,
        limit: int = 100
    ) -> List[Dict[str, Any]]:
        """
        Execute a simple query

        Args:
            index_pattern: ES index pattern
            filters: List of filter nodes
            time_window: Time window dict (e.g., {"minutes": 3})
            limit: Max results

        Returns:
            List of documents
        """
        index = index_pattern or self.config.default_index
        self.last_degraded_reasons = []
        self.last_aggregation_warnings = []

        must_clauses = []

        # Add time filter
        if time_window:
            must_clauses.extend(self._build_time_filter(time_window))

        # Add other filters
        filters_clause = self._build_filters_clause(filters, index=index)
        if filters_clause:
            must_clauses.append(filters_clause)

        body = {
            "size": limit,
            "query": {
                "bool": {
                    "must": must_clauses if must_clauses else [{"match_all": {}}]
                }
            },
            "sort": [{"@timestamp": {"order": "desc"}}]
        }

        try:
            result = self._search(index, body)
            hits = result.get("hits", {}).get("hits", [])
            total = ((result.get("hits", {}).get("total") or {})
                     .get("value", len(hits)))
            if isinstance(total, (int, float)) and total > len(hits):
                # 原始文档只取前 limit 条：命中更多时明示截断，
                # 后续文档未处理不能报 success（P1-9）
                self._degrade("result_truncated", {
                    "index": index, "hits_total": int(total),
                    "returned": len(hits),
                    "note": "原始文档超过 limit，只处理了前一部分"})
            return [hit["_source"] for hit in hits]
        except Exception as e:
            logger.error(f"ES query failed: {e}")
            raise RuntimeError(f"ES query failed: {str(e)}")

    def execute_aggregation(
        self,
        index_pattern: str,
        filters: List[Dict],
        time_window: Dict,
        aggregation: Dict,
        limit: int = 1000
    ) -> List[Dict[str, Any]]:
        """
        Execute an aggregation query

        Args:
            index_pattern: ES index pattern
            filters: List of filter nodes
            time_window: Time window dict
            aggregation: Aggregation config (group_by, metric, having, alias)
            limit: Max buckets

        Returns:
            List of aggregation results
        """
        index = index_pattern or self.config.default_index
        group_by = aggregation.get("group_by", [])
        metric = aggregation.get("metric", "count")
        having = aggregation.get("having")
        alias = aggregation.get("alias", "count")

        # Build query
        must_clauses = []
        if time_window:
            must_clauses.extend(self._build_time_filter(time_window))
        filters_clause = self._build_filters_clause(filters, index=index)
        if filters_clause:
            must_clauses.append(filters_clause)

        field_types = self.get_index_fields(index)
        get_agg_field = lambda n: self._get_agg_field(field_types, n)  # noqa: E731
        self.last_aggregation_warnings = []
        self.last_degraded_reasons = []

        if len(group_by) > 1:
            self._warn_nested_mixed(index, group_by)
            agg_body = self._build_nested_aggregation(
                [get_agg_field(f) for f in group_by],
                group_by,
                metric,
                alias,
                limit,
                leaf_aggs={
                    **self._domain_sub_aggs(field_types, group_by,
                                            get_agg_field, index=index),
                    "_time_stats": {"stats": {"field": "@timestamp"}},
                }
            )
        elif len(group_by) == 1:
            agg_body = self._build_single_group_agg(
                index, field_types, group_by, metric, alias, limit)
        else:
            # No group: just count
            body = {
                "size": 0,
                "query": {"bool": {"must": must_clauses if must_clauses else [{"match_all": {}}]}}
            }
            try:
                result = self._search(index, body)
                total = result.get("hits", {}).get("total", {}).get("value", 0)
                return [{alias: total}]
            except Exception as e:
                raise RuntimeError(f"ES query failed: {str(e)}")

        body = {
            "size": 0,
            "query": {"bool": {"must": must_clauses if must_clauses else [{"match_all": {}}]}},
            "aggs": agg_body
        }

        try:
            result = self._search(index, body)
            return self._parse_aggregation_result(result, group_by, alias, having,
                                                 metric=metric)
        except Exception as e:
            logger.error(f"ES aggregation failed: {e}")
            raise RuntimeError(f"ES aggregation failed: {str(e)}")

    def execute_multi_stage_rule(
        self,
        stages: List[Dict],
        output_mapping: Dict = None,
        limit: int = 100
    ) -> List[Dict[str, Any]]:
        """
        Execute multi-stage rule with aggregation and cross-index join

        Args:
            stages: List of stage configs
            output_mapping: Output field mapping
            limit: Max results per stage

        Returns:
            List of merged results
        """
        stage_results = {}
        self.last_stage_diagnostics = []
        self.last_aggregation_warnings = []
        self.last_degraded_reasons = []
        self.last_backfill_domain_sources = {}
        # 本轮被截断/部分失败的 stage（深夜评 P1-15）：其子集上
        # 的「唯一域名」是猜测，不得作域名归属/封堵依据。
        truncated_stage_ids = set()

        for stage in stages:
            _warn_before = len(self.last_aggregation_warnings)
            _degraded_before = len(self.last_degraded_reasons)
            stage_id = stage.get("id", "default")
            # index 为空串时 stage.get 返回 ""，search(index="") 行为不可靠
            # （可能查全部索引或直接报错）；统一回退默认索引。
            index = stage.get("index") or self.config.default_index
            time_window = stage.get("time_window", {})
            filters = stage.get("filters", [])
            aggregation = stage.get("aggregation")
            join = stage.get("join")

            # Extract join values from prior stage
            join_values = None
            if join:
                from_stage = join.get("from_stage")
                remote_field = join.get("remote_field")
                if from_stage in stage_results:
                    join_values = list(set(
                        row.get(remote_field)
                        for row in stage_results[from_stage]
                        if isinstance(row, dict) and row.get(remote_field)
                    ))
                # join 无值短路（评审 P1-10）：引用不存在 / 上阶段空 /
                # remote_field 全空 / local_field 缺失时，本 stage 直接
                # 返回空，绝不退化成无过滤全索引查询——旧逻辑会把无关
                # 域名归到攻击 IP 上误封 CF。无 join 的 stage 不受影响
                # （域名 stage 原查询语义，见下方 PR #8 注释）。
                short_circuit = None
                if from_stage not in stage_results:
                    short_circuit = f"join 引用的 stage「{from_stage}」不存在或未先执行"
                    self._degrade("join_unknown_stage", {
                        "stage_id": stage_id, "from_stage": from_stage,
                        "note": short_circuit})
                elif not join.get("local_field") or not remote_field:
                    short_circuit = "join 缺 local_field/remote_field"
                    self._degrade("join_config_incomplete", {
                        "stage_id": stage_id, "note": short_circuit})
                elif not join_values:
                    short_circuit = "上阶段无 join 值"
                    if stage_results.get(from_stage):
                        # 上阶段有行却取不到 remote_field：配置/字段
                        # 对不上，不是真无数据，降级明示
                        self._degrade("join_values_empty", {
                            "stage_id": stage_id,
                            "from_stage": from_stage,
                            "remote_field": remote_field,
                            "prior_rows": len(stage_results[from_stage]),
                            "note": "上阶段有结果但 join 字段全空，"
                                    "本 stage 未查询"})
                if short_circuit:
                    stage_results[stage_id] = []
                    self.last_stage_diagnostics.append({
                        "stage_id": stage_id, "index": index,
                        "time_window": time_window or {},
                        "filters": filters,
                        "aggregation": bool(aggregation),
                        "join": True, "returned": 0,
                        "join_short_circuit": short_circuit,
                        "aggregation_warnings": list(
                            self.last_aggregation_warnings),
                    })
                    logger.info(
                        "rule stage %s join 短路（%s），不查索引 %s",
                        stage_id, short_circuit, index)
                    continue

            # Build query
            must_clauses = []
            if time_window:
                must_clauses.extend(self._build_time_filter(time_window))
            filters_clause = self._build_filters_clause(filters, index=index)
            if filters_clause:
                must_clauses.append(filters_clause)
            # 注意：不要给无 join 的原始文档 stage 自动加 src_ip 过滤
            # （PR #8 的「源头对齐」已撤回）。域名 stage 常带自身业务
            # filters（如 error 日志条件），其文档 IP 本就不是攻击 IP；
            # 硬加攻击 IP 过滤会把整层查空、数据不显示。域名改走合并后
            # _backfill_domains 独立补查，stage 恢复原查询语义。
            if join_values and join.get("local_field"):
                join_field = join["local_field"]
                field_types = self.get_index_fields(index)
                if self._mixed_field_forms(join_field, index=index):
                    # 混合形态 join（P1-15）：按索引形态分流双路，
                    # 单形态 terms 会漏掉另一批索引的文档整批缺席。
                    keyword_idx, text_idx = self._field_form_indices(
                        join_field, index=index)
                    if keyword_idx and text_idx:
                        must_clauses.append({"bool": {"should": [
                            {"bool": {"must": [
                                {"terms": {"_index": keyword_idx}},
                                {"terms": {join_field: join_values}}]}},
                            {"bool": {"must": [
                                {"terms": {"_index": text_idx}},
                                {"terms": {f"{join_field}.keyword":
                                           join_values}}]}},
                        ], "minimum_should_match": 1}})
                    else:
                        self._warn_aggregation(
                            "mixed_mapping_join_unresolved", {
                                "field": join_field, "index": index,
                                "note": "join 字段形态混合但无法分流，"
                                        "部分索引文档可能缺席"})
                        must_clauses.append(
                            {"terms": {join_field: join_values}})
                else:
                    if field_types.get(join_field) == "text" and field_types.get(f"{join_field}.keyword"):
                        join_field = f"{join_field}.keyword"
                    must_clauses.append({"terms": {join_field: join_values}})

            # Execute
            if aggregation:
                results = self._execute_stage_aggregation(
                    index, must_clauses, aggregation, join, stage_results, limit
                )
            else:
                # No aggregation: raw doc search
                # If stage has a join, use collapse on join field to deduplicate
                # (ensures every matched join key gets a unique doc, not just the last one)
                body = {
                    "size": limit,
                    "query": {"bool": {"must": must_clauses if must_clauses else [{"match_all": {}}]}}
                }
                _dedupe_field = None
                if join and join.get("local_field"):
                    collapse_field = join["local_field"]
                    field_types = self.get_index_fields(index)
                    if self._mixed_field_forms(collapse_field,
                                               index=index):
                        # 混合形态 collapse 只能选一种形态，另一批
                        # 索引文档会被排除（P1-15）；改多取后本地
                        # 按 join 键去重，截断时告警进诊断。
                        _dedupe_field = collapse_field
                        body["size"] = min(max(limit * 5, limit), 1000)
                    else:
                        if field_types.get(collapse_field) == "text" and field_types.get(f"{collapse_field}.keyword"):
                            collapse_field = f"{collapse_field}.keyword"
                        body["collapse"] = {"field": collapse_field}
                try:
                    result = self._search(index, body)
                    results = [hit["_source"] for hit in result.get("hits", {}).get("hits", [])]
                except Exception as e:
                    raise RuntimeError(f"Stage {stage_id} query failed: {str(e)}")
                if _dedupe_field:
                    _seen, _deduped = set(), []
                    for _row in results:
                        _key = _row.get(_dedupe_field) if isinstance(
                            _row, dict) else None
                        if _key in (None, "") or _key not in _seen:
                            if _key not in (None, ""):
                                _seen.add(_key)
                            _deduped.append(_row)
                    _total = ((result.get("hits", {}).get("total") or {})
                              .get("value", len(results)))
                    if _total > len(results) and len(_deduped) < limit:
                        self._warn_aggregation("collapse_dedupe_truncated", {
                            "field": _dedupe_field, "index": index,
                            "hits_total": _total,
                            "returned": len(results),
                            "unique": len(_deduped),
                            "note": "混合形态本地去重取样不足，"
                                    "部分 join 键可能缺席"})
                    results = _deduped[:limit]
                _hits_total = ((result.get("hits", {}).get("total")
                                or {}).get("value", len(results)))
                if join:
                    # join 键截断（P1-9）：collapse/去重后仍顶满 limit
                    # 且命中总数更多，后续 join 键的文档没进来，
                    # 对应 IP 可能缺域名/次数，必须降级明示。
                    if len(results) >= limit and _hits_total > len(results):
                        self._warn_aggregation("join_keys_truncated", {
                            "stage_id": stage_id, "index": index,
                            "hits_total": _hits_total,
                            "returned": len(results), "limit": limit,
                            "note": "join stage 返回顶满 limit，"
                                    "部分 join 键可能缺席"})
                elif limit > 0 and len(results) >= limit \
                        and _hits_total > len(results):
                    # 无 join 原始文档 stage 截断（晚间评审 P1-14）：
                    # 域名 stage 顶满 size 时只有子集参与合并，
                    # 唯一域名兜底/门控都建立在子集上，必须降级
                    # 明示，不能报 success 假装查全。
                    self._warn_aggregation("raw_stage_truncated", {
                        "stage_id": stage_id, "index": index,
                        "hits_total": _hits_total,
                        "returned": len(results), "limit": limit,
                        "note": "无 join 原始文档 stage 返回顶满 limit，"
                                "只有子集参与合并"})

            stage_results[stage_id] = results
            _new_kinds = [w.get("kind") for w in
                          self.last_aggregation_warnings[_warn_before:]]
            _new_kinds += [r.get("kind") for r in
                           self.last_degraded_reasons[_degraded_before:]]
            if any(str(k).endswith("truncated") or k in (
                    "es_timed_out", "es_shards_failed")
                   for k in _new_kinds):
                truncated_stage_ids.add(stage_id)
            diag = {
                "stage_id": stage_id,
                "index": index,
                "time_window": time_window or {},
                "filters": filters,
                "aggregation": bool(aggregation),
                "join": bool(join),
                "returned": len(results),
                "query_must": must_clauses,
                "aggregation_warnings": list(
                    self.last_aggregation_warnings),
                "degraded_reasons": list(self.last_degraded_reasons),
                # 本 stage 是否截断（此前是累计值，后续 stage 会
                # 继承前面的截断标记，唯一域名判定无从分辨）
                "truncated": stage_id in truncated_stage_ids,
            }
            self.last_stage_diagnostics.append(diag)
            logger.info(
                "rule stage %s index=%s time_window=%s filters=%s "
                "aggregation=%s returned=%s",
                stage_id, index, time_window or {}, filters,
                bool(aggregation), len(results))

        # Merge results
        results = self._merge_stage_results(
            stage_results, stages, output_mapping or {},
            truncated_stage_ids=truncated_stage_ids)

        # 域名补查兜底：域名 stage 可能被自身 filters+IP 过滤筛成 []
        # （如 error 日志 stage 里攻击 IP 无 error 文档），主 stage 子聚合
        # 也可能带不出域名。合并后仍空时按 src_ip 批量补查一次。
        self._backfill_domains(results, stages, output_mapping or {})

        # 串联条件语义：阶段1出IP、阶段2取到域名、阶段3次数达标，
        # 全部满足才告警。阶段2对齐失败但补查按 IP 查到域名时
        # 恢复告警（深夜评 P1-12，用户定版）；补查后域名仍空、
        # 或阶段3次数缺失/为0 的行不进告警（丢弃并记诊断）。
        results = self._enforce_stage_conditions(
            results, stages, output_mapping or {},
            stage_results=stage_results)
        for _r in results:
            if isinstance(_r, dict):
                _r.pop("_gate_evidence", None)

        # Attach stage data per result for template rendering ({stage.field} syntax)
        # Each result only gets its own matching row from each stage, not all rows.
        # This prevents template rendering from always picking the first row's values.
        for r in results:
            r["_stage_diagnostics"] = self.last_stage_diagnostics
            r["_stages"] = {}
            for stage in stages:
                sid = stage.get("id")
                if sid in stage_results:
                    # Find the row in this stage that matches the current result
                    # Match by comparing the primary output field values
                    matched_row = None
                    for row in stage_results[sid]:
                        row_copy = {k: v for k, v in row.items() if k != "_stages"}
                        # Check if this row's values overlap with the result's values
                        is_match = True
                        for out_field, mapping in (output_mapping or {}).items():
                            if isinstance(mapping, dict):
                                src_stage = mapping.get("from_stage")
                                src_field = mapping.get("field", "")
                            else:
                                src_stage = None
                                src_field = str(mapping)
                            if src_stage == sid and src_field and src_field in row_copy:
                                # This stage field maps to an output field
                                # Check if the result has this output field with the same value
                                if out_field in r and r[out_field] != row_copy.get(src_field):
                                    is_match = False
                                    break
                        if is_match:
                            matched_row = row_copy
                            break
                    if matched_row:
                        r["_stages"][sid] = [matched_row]
                    else:
                        # Fallback: attach all rows (shouldn't normally happen)
                        r["_stages"][sid] = [{k: v for k, v in row.items() if k != "_stages"} for row in stage_results[sid]]

        return results

    # 门控识别的域名/次数字段（深夜评 P1-11）：比子聚合
    # DOMAIN_FIELDS 宽，字段改名（domain_name/site_name 等）
    # 不能绕过串联门控。子聚合仍只用 DOMAIN_FIELDS，不因
    # 识别放宽去对未知字段建 terms 聚合。
    GATE_DOMAIN_FIELDS = (
        "server_name", "domain", "host", "hostname", "http.host",
        "http_host", "request_host", "vhost", "domain_name",
        "domainName", "serverName", "Host", "host_name", "site",
        "site_name", "攻击域名")
    GATE_COUNT_FIELDS = frozenset({
        "count", "attack_count", "doc_count", "total", "total_count",
        "hits", "hits_total", "attack_total", "request_count",
        "total_requests", "攻击次数", "攻击总次数"})

    @classmethod
    def _is_domain_mapping(cls, out, field) -> bool:
        field = str(field or "")
        return (field in cls.GATE_DOMAIN_FIELDS
                or "domain" in field.lower()
                or "host" in field.lower()
                or any(k in str(out) for k in ("域名", "站点", "主机")))

    @classmethod
    def _is_count_mapping(cls, out, field, alias=None,
                          position=None) -> bool:
        field = str(field or "")
        if "次数" in str(out) or field in cls.GATE_COUNT_FIELDS:
            return True
        # alias 改名只认阶段3（position=2）：阶段4+ 的 200 次数
        # 等富化 stage 是可选证据（0 只影响等级），不能变门控。
        return bool(alias and field == alias and position == 2)

    @staticmethod
    def _positive_number(value) -> bool:
        if isinstance(value, bool) or value in (None, ""):
            return False
        try:
            return float(value) > 0
        except (TypeError, ValueError):
            return False

    @classmethod
    def _row_domain_value(cls, row, out=None) -> str:
        for key in (out, "攻击域名", "server_name", *cls.GATE_DOMAIN_FIELDS):
            if key:
                value = cls._clean_domain_value(row.get(key))
                if value:
                    return value
        for domain in row.get("_domains") or []:
            value = cls._clean_domain_value(domain)
            if value:
                return value
        return ""

    @classmethod
    def _stage_count_satisfied(cls, stage, rows, ip, row=None) -> bool:
        """阶段3是否有该 IP 的次数证据（无 mapping/映射主
        stage 时按位置核 stage 结果本身，深夜评 P1-11）。"""
        if not rows:
            return False
        agg = (stage or {}).get("aggregation") or {}
        alias = agg.get("alias", "count") if agg else None
        ip_keys = ("src_ip", "ip_address", "remote_addr", "攻击地址")
        for srow in rows:
            if not isinstance(srow, dict):
                continue
            row_ip = next((srow.get(k) for k in ip_keys
                           if row.get(k) not in (None, "")), None)
            if row_ip is not None and ip is not None \
                    and str(row_ip) != str(ip):
                continue
            if row_ip is None and ip is not None and not agg:
                continue  # 原始文档无 IP 字段，不能归到该 IP
            if row_ip is None and agg and row is not None:
                # 按域名分组的次数只能满足该域名行，不能串 IP
                stage_domains = {
                    cls._clean_domain_value(srow.get(df))
                    for df in cls.GATE_DOMAIN_FIELDS
                    if cls._clean_domain_value(srow.get(df))}
                if stage_domains:
                    row_domains = {
                        cls._clean_domain_value(d)
                        for d in (row.get("_domains") or [])}
                    row_domains.add(cls._row_domain_value(row))
                    if not (stage_domains & row_domains):
                        continue
            values = [srow.get(alias)] if alias else []
            values += [srow.get(k) for k in cls.GATE_COUNT_FIELDS]
            if any(cls._positive_number(v) for v in values):
                return True
            if row_ip is not None and not agg:
                return True  # 原始文档同 IP 命中即次数证据
        return False

    def _enforce_stage_conditions(self, results, stages, output_mapping,
                                  stage_results=None):
        """多 stage 串联门控（深夜评 P1-11/12，用户定版语义）。

        阶段1出IP、阶段2取到域名、阶段3次数达标，全部满足才
        告警：
        - 域名：同 IP 已验证域名即可满足——阶段2同键/唯一域名、
          主 stage 桶子聚合、或阶段2对齐失败后按 IP 补查到的
          域名（补查有域名应恢复告警，多域名原始 stage 不再
          整批消失）。域名仍空才丢弃。
        - 次数：必须有阶段3证据。映射到阶段3时看
          _gate_evidence 且数值>0（"0.0" 不算）；无 mapping、
          映射主 stage、字段改名时按位置核阶段3结果本身，
          不能绕过。from_stage 缺失/指向不存在 stage 是坏
          配置，fail-closed（旧 None==None 证据判定会放行）。
        - 阶段4+ 富化输出（如 200 请求数）不作门控。
        不满足的行丢弃，原因写诊断与日志。单 stage 规则不门控。
        """
        stages = [st for st in (stages or []) if isinstance(st, dict)]
        if len(stages) < 2:
            return results
        primary_id = stages[0].get("id")
        stage_ids = [st.get("id") for st in stages]
        position = {sid: i for i, sid in enumerate(stage_ids)}
        # req: {kind, out, from_stage, positional(bool), invalid(bool)}
        reqs = []
        for out, m in (output_mapping or {}).items():
            if isinstance(m, dict):
                from_stage = m.get("from_stage")
                field = m.get("field") or ""
            else:
                from_stage, field = primary_id, str(m or "")
            pos = position.get(from_stage)
            agg = (stages[pos].get("aggregation") or {}) \
                if pos is not None else {}
            alias = agg.get("alias", "count") if agg else None
            if self._is_domain_mapping(out, field):
                kind = "domain"
            elif self._is_count_mapping(out, field, alias, pos):
                kind = "count"
            else:
                continue
            if from_stage == primary_id:
                if len(stages) >= 3:
                    # 映射主 stage 不能绕过阶段2/3：转位置核查
                    reqs.append({"kind": kind, "out": out,
                                 "from_stage": stage_ids[
                                     1 if kind == "domain" else 2],
                                 "positional": True})
                else:
                    reqs.append({"kind": kind, "out": out,
                                 "from_stage": from_stage,
                                 "positional": False})
            elif pos is None:
                reqs.append({"kind": kind, "out": out,
                             "from_stage": from_stage, "invalid": True})
            elif pos > 2:
                continue  # 富化 stage 可选，不门控
            else:
                reqs.append({"kind": kind, "out": out,
                             "from_stage": from_stage,
                             "positional": False})
        # 位置串联补齐：无 mapping / 只映射了一类时，阶段2域名
        # 与阶段3次数仍须满足（坏映射已 fail-closed，不补救）。
        kinds = {r["kind"] for r in reqs}
        if len(stages) >= 3:
            if "domain" not in kinds:
                reqs.append({"kind": "domain", "out": None,
                             "from_stage": stage_ids[1],
                             "positional": True})
            if "count" not in kinds:
                reqs.append({"kind": "count", "out": None,
                             "from_stage": stage_ids[2],
                             "positional": True})
        elif not reqs:
            reqs.append({"kind": "domain", "out": None,
                         "from_stage": stage_ids[1],
                         "positional": True})
        kept, dropped = [], []
        for row in results:
            if not isinstance(row, dict):
                continue
            reasons = []
            evidence = row.get("_gate_evidence")
            ip = (row.get("src_ip") or row.get("攻击地址")
                  or row.get("ip_address") or row.get("remote_addr"))
            for req in reqs:
                kind, out = req["kind"], req["out"]
                from_stage = req["from_stage"]
                if req.get("invalid"):
                    satisfied = False
                    reasons.append(
                        f"{out}映射的stage「{from_stage}」不存在，"
                        "串联条件无法满足")
                    continue
                if kind == "domain":
                    satisfied = bool(self._row_domain_value(row, out))
                elif req.get("positional"):
                    if stage_results is not None:
                        pos = position.get(from_stage, 2)
                        satisfied = self._stage_count_satisfied(
                            stages[pos],
                            stage_results.get(from_stage) or [], ip,
                            row=row)
                    else:
                        satisfied = self._positive_number(
                            row.get(out)) or any(
                            self._positive_number(row.get(k))
                            for k in self.GATE_COUNT_FIELDS)
                elif from_stage == primary_id:
                    # 两 stage 规则次数在主 stage：值本身即证据
                    satisfied = self._positive_number(row.get(out))
                elif isinstance(evidence, dict):
                    satisfied = (
                        evidence.get(out) == from_stage
                        and from_stage is not None
                        and self._positive_number(row.get(out)))
                else:
                    # 无证据字段的手工构造行退回值判定（兼容直调）
                    satisfied = self._positive_number(row.get(out))
                if not satisfied:
                    reasons.append(
                        f"{from_stage}未取到域名" if kind == "domain"
                        else f"{from_stage}次数未达标/无结果")
            if reasons:
                dropped.append({
                    "ip": ip,
                    "reasons": reasons,
                    "domain_source": row.get("_domain_source", "none"),
                })
            else:
                kept.append(row)
        if dropped:
            logger.info("多阶段条件未满足不告警 dropped=%s", dropped)
            self.last_stage_diagnostics.append(
                {"stage_id": "_gate", "dropped": dropped,
                 "kept": len(kept)})
        return kept

    def _backfill_domains(self, results, stages, output_mapping) -> None:
        """合并后域名仍空的行，按 src_ip 原始文档补查回填。

        不依赖域名子聚合/field_types：直接查 _source 读域名变体字段。
        依次试各 stage 索引；每索引先主时间窗、查不到再去掉时间窗
        取最近文档。补查失败/截断记 degraded（晚间评审 P1-13）：
        域名空会被串联门控丢弃，补查抖动不能静默报 success
        0 告警；已查到的域名照常回填。未引用域名时不查。
        """
        wants_domain = any(
            self._is_domain_mapping(
                out, m.get("field") if isinstance(m, dict) else m)
            for out, m in (output_mapping or {}).items())
        # 无 mapping 的多 stage 串联规则同样要补查：阶段2域名
        # 是门控条件，补查有域名应恢复（深夜评 P1-11/12），
        # 不能因没映射域名输出就跳过补查整批丢弃。
        if len(stages or []) >= 2:
            wants_domain = True
        if not wants_domain or not results:
            return
        if any(r.get("kind") in ("join_unknown_stage",
                                 "join_config_incomplete",
                                 "join_values_empty")
               for r in self.last_degraded_reasons):
            # join 配置坏是配置错误，补查不能绕过它恢复告警
            return
        # 补空域名；域名来自阶段2唯一域名兜底时也要补齐同 IP 全部
        # 域名（多平台扫描时唯一兜底本会返回空）。主 stage 子聚合
        # 已枚举窗口内全部域名，不重复查。
        missing = {}
        # 历史域名兜底资格（夜评 P1-9）：只有完全无域名的行
        # 才允许无时间窗补查；已有域名（阶段2唯一域名）只补
        # 窗口内全部域名，历史域名不并入本轮逐域名封堵。
        historical_eligible = set()
        for row in results:
            if not isinstance(row, dict):
                continue
            has_domain = bool(row.get("server_name") or row.get("攻击域名")
                              or row.get("_domains"))
            from_unique = str(row.get("_domain_source", "")).startswith("stage:")
            if has_domain and not from_unique:
                continue
            ip = row.get("src_ip") or row.get("攻击地址") or row.get("ip_address")
            if ip:
                missing.setdefault(str(ip), []).append(row)
                if not has_domain:
                    historical_eligible.add(str(ip))
        if not missing:
            return
        indexes = []
        for stage in stages or []:
            idx = stage.get("index") or self.config.default_index
            if idx not in indexes:
                indexes.append(idx)
        if not indexes:
            indexes = [self.config.default_index]
        time_window = (stages[0].get("time_window") if stages else None) or {}
        logger.info("域名补查开始 indexes=%s time_window=%s ips=%s",
                    indexes, time_window, list(missing))
        for index in indexes:
            if not missing:
                break
            ips = list(missing)
            try:
                found = self._query_domains_by_ip(
                    index, ips, time_window,
                    historical_fallback_ips=historical_eligible)
            except Exception as e:
                logger.warning("域名补查失败 index=%s ips=%s: %s",
                               index, len(ips), e)
                self._degrade("domain_backfill_failed", {
                    "index": index, "ips": ips[:20],
                    "error": str(e)[:300],
                    "note": "域名补查异常，部分 IP 可能因域名为空"
                            "被串联门控丢弃"})
                continue
            for ip, domains in found.items():
                if isinstance(domains, str):
                    domains = [domains]
                sources = self.last_backfill_domain_sources.get(ip, {})
                historical = [d for d in domains
                              if sources.get(d) == "historical"]
                for row in missing.get(ip, []):
                    merged = list(row.get("_domains") or [])
                    for d in domains:
                        if d not in merged:
                            merged.append(d)
                    row["_domains"] = merged
                    if historical:
                        # 历史域名（无时间窗兜底）只恢复告警/
                        # 展示，不进逐域名封堵与关联计数
                        # （深夜评 P1-15），执行器按此标记排除。
                        row["_historical_domains"] = list(dict.fromkeys(
                            list(row.get("_historical_domains") or [])
                            + historical))
                    if not row.get("server_name") and merged:
                        row["server_name"] = merged[0]
                        row["_domain_source"] = (
                            "backfill_historical"
                            if merged[0] in historical else "backfill")
                    if "攻击域名" in row and not row["攻击域名"] and merged:
                        row["攻击域名"] = merged[0]
                # 已有域名的行补齐后移出；仍无域名的留待下一索引
                if domains:
                    missing.pop(ip, None)
            if found:
                logger.info("域名补查命中 index=%s found=%s", index, found)
        if missing:
            logger.info(
                "域名补查未找到域名 ips=%s indexes=%s time_window=%s"
                "（已试主时间窗+无时间窗、src_ip 与 src_ip.keyword）",
                list(missing), indexes, time_window)

    def _query_domains_by_ip(self, index, ips, time_window,
                             historical_fallback_ips=None
                             ) -> Dict[str, list]:
        """单索引原始文档直查 IP→域名（P1-16）。

        旧实现任一 IP 命中即 return：其余 IP 不再试其他形态/窗口，
        被串联门控丢弃不告警不封堵；size 上限还被吵闹 IP 挤满。
        现在：
        - variant（src_ip/src_ip.keyword）× 主时间窗全部试完
          并累积（已找到的 IP 也继续查：另一形态索引里可能
          还有它攻击的其他域名，只查未命中会漏多域名）；
        - 无时间窗历史补查只作零命中兜底（夜评 P1-9）：仅
          historical_fallback_ips 中窗口内零命中的 IP 才查，
          历史域名不并入已有窗口域名的 IP，避免逐域名误封
          本轮没攻击的域名。historical_fallback_ips=None 时
          全部 IP 有资格（直调兼容），仍只查零命中者；
        - 某轮返回被 size 截断时逐 IP 配额补查（每 IP 独享 size，
          未找到的优先、已找到的补完整性），总查询数有上限防风暴；
        - 每 IP 域名上限 20 个。
        - 任一轮查询异常、或截断后逐 IP 配额仍补不齐（仍有 IP
          无域名 / 配额上限外未查）记 degraded（晚间评审
          P1-13）：补查抖动→域名空→门控整批丢弃时规则降
          partial，不再静默 success。截断但全部 IP 已找到域名
          且配额全覆盖时不降级——门控不受影响，多域名完整性
          已尽力补查（攻击 IP 文档数恒超 size，全降级只会
          让 partial 失去信号）。
        """
        variants = ["src_ip", "src_ip.keyword"]
        windows = [time_window, None] if time_window else [None]
        found: Dict[str, list] = {}
        remaining = [str(ip) for ip in ips]
        truncated = False
        failures: List[Exception] = []

        def _collect(hits, wanted, source_kind="window"):
            for hit in hits:
                source = hit.get("_source") or {}
                ip = str(source.get("src_ip") or source.get("ip_address")
                         or source.get("remote_addr") or "")
                if ip not in wanted:
                    continue
                for field in self.DOMAIN_FIELDS:
                    raw = source.get(field)
                    if raw is None and "." in field:
                        node = source
                        for part in field.split("."):
                            node = (node.get(part)
                                    if isinstance(node, dict) else None)
                        raw = node
                    value = self._clean_domain_value(raw)
                    if value:
                        bucket = found.setdefault(ip, [])
                        if value not in bucket and len(bucket) < 20:
                            bucket.append(value)
                        # 来源标记：窗口命中覆盖历史（同一域名
                        # 窗口内确有攻击时可进逐域名封堵）
                        _src = self.last_backfill_domain_sources \
                            .setdefault(ip, {})
                        if _src.get(value) != "window":
                            _src[value] = source_kind
                        break

        def _search_once(query_ips, variant, window, size):
            must = []
            if window:
                must.extend(self._build_time_filter(window))
            must.append({"terms": {variant: query_ips}})
            body = {
                "size": size,
                "query": {"bool": {"must": must}},
                "sort": [{"@timestamp": {"order": "desc",
                                         "unmapped_type": "date"}}],
                "_source": ["src_ip", "ip_address", "remote_addr",
                            *self.DOMAIN_FIELDS],
            }
            return self._search(index, body)

        all_ips = list(remaining)
        eligible = (set(all_ips) if historical_fallback_ips is None
                    else {str(i) for i in historical_fallback_ips})
        for window in windows:
            if window is None and time_window:
                # 历史兜底轮：只查窗口内零命中且有资格的 IP
                query_ips = [ip for ip in all_ips
                             if ip in eligible and ip not in found]
                if not query_ips:
                    continue
            else:
                query_ips = all_ips
            for variant in variants:
                try:
                    result = _search_once(
                        query_ips, variant, window,
                        min(max(len(query_ips) * 20, 100), 1000))
                except Exception as e:
                    failures.append(e)
                    logger.info("域名补查查询失败 index=%s variant=%s "
                                "window=%s: %s", index, variant, window, e)
                    continue
                hits = (result.get("hits", {}).get("hits") or [])
                total = ((result.get("hits", {}).get("total") or {})
                         .get("value", len(hits)))
                if total > len(hits):
                    truncated = True
                _collect(hits, set(query_ips),
                         "historical" if window is None and time_window
                         else "window")
                logger.info(
                    "域名补查 index=%s variant=%s window=%s "
                    "hits_total=%s hits_returned=%s domains_found=%s "
                    "remaining=%s",
                    index, variant, window or "none", total, len(hits),
                    len(found), [ip for ip in remaining if ip not in found])
                remaining = [ip for ip in remaining if ip not in found]

        if truncated:
            # 批量查询被吵闹 IP 挤满：逐 IP 配额补查，未找到的优先，
            # 已找到的补多域名完整性；总查询数封顶防查询风暴。
            quota_ips = remaining + [ip for ip in all_ips
                                     if ip not in remaining]
            budget = 40
            quota_checked = set()
            for ip in quota_ips[:20]:
                for window in windows:
                    if window is None and time_window and (
                            ip not in eligible or ip in found):
                        continue  # 历史域名不并入已有窗口域名
                    for variant in variants:
                        if budget <= 0:
                            break
                        budget -= 1
                        quota_checked.add(ip)
                        try:
                            result = _search_once([ip], variant, window, 20)
                        except Exception as e:
                            failures.append(e)
                            continue
                        hits = (result.get("hits", {}).get("hits") or [])
                        _collect(
                            hits, {ip},
                            "historical" if window is None
                            and time_window else "window")
            remaining = [ip for ip in remaining if ip not in found]
            if remaining:
                logger.warning(
                    "域名补查逐IP配额后仍未找到 index=%s ips=%s",
                    index, remaining)
            uncovered = [ip for ip in quota_ips
                         if ip not in quota_checked]
            if remaining or uncovered:
                # 截断且补不齐：无域名 IP 会被门控丢弃、配额外
                # IP 的多域名未核，降级明示（P1-13）
                self._warn_aggregation("domain_backfill_truncated", {
                    "index": index,
                    "missing_ips": remaining[:20],
                    "uncovered_ips": uncovered[:20],
                    "note": "域名补查被 size 截断且逐 IP 配额未补齐，"
                            "部分 IP 域名可能缺失"})
        if failures:
            self._degrade("domain_backfill_failed", {
                "index": index, "ips": all_ips[:20],
                "failures": len(failures),
                "error": str(failures[-1])[:300],
                "note": "域名补查查询异常，部分 IP 可能因域名为空"
                        "被串联门控丢弃"})
        return found

    def _build_time_filter(self, time_window: Dict) -> List[Dict]:
        """Build time range filter. Supports both:
        - {"minutes": 3}  (old format)
        - {"value": 30, "unit": "minutes"}  (new frontend format)
        """
        if not time_window:
            return []

        # ES stores UTC — build the window in naive UTC so isoformat()+'Z' is correct.
        now = datetime.now(timezone.utc).replace(tzinfo=None)

        # New frontend format: {"value": 30, "unit": "minutes"}
        if "value" in time_window and "unit" in time_window:
            unit_map = {
                "minutes": "minutes", "minute": "minutes", "min": "minutes",
                "hours": "hours", "hour": "hours", "h": "hours",
                "days": "days", "day": "days", "d": "days",
                "seconds": "seconds", "second": "seconds", "s": "seconds"
            }
            unit_key = unit_map.get(time_window["unit"])
            if unit_key is None:
                raise ValueError(
                    f"时间窗口单位不合法：{time_window['unit']!r}")
            delta = timedelta(**{unit_key: int(time_window["value"])})
        else:
            # Old format: {"minutes": 3}；未知键不透传 timedelta
            # （拼写错误以前会 TypeError 或被当成别的窗口）
            allowed = {"seconds", "minutes", "hours", "days", "weeks"}
            unknown = set(time_window) - allowed
            if unknown:
                raise ValueError(
                    f"时间窗口字段不合法：{sorted(unknown)}")
            delta = timedelta(**{k: float(v)
                                 for k, v in time_window.items()})
        # 窗口范围守卫（P1-10）：非正窗口查的是未来，永远 0 结果
        # 却报 success；超大窗口等于全表扫。保存校验在 schemas，
        # 这里兜存量坏配置，抛错落 error 明示。
        if delta.total_seconds() <= 0:
            raise ValueError(f"时间窗口必须大于 0：{time_window!r}")
        if delta > timedelta(days=31):
            raise ValueError(
                f"时间窗口超过 31 天上限：{time_window!r}")

        gte_time = (now - delta).isoformat() + "Z"

        return [{"range": {"@timestamp": {"gte": gte_time}}}]

    def _build_filters_clause(self, filters: Any, index: str = None) -> Optional[Dict]:
        """Compile a stage's ``filters`` payload into a single ES clause.

        ``filters`` comes in two shapes and both must keep working:

        * legacy ``List[FilterNode]`` — a flat list of ``{field, operator, value}``
        * FilterTree — ``{logic: "and|or|not", filters: [...]}`` where children may
          themselves be FilterTree nodes. This is what ``useRules.js``
          ``buildStageParams`` / ``cleanFilterTree`` emit.

        The old code did ``for f in filters`` and handed each item to
        ``_build_filter_clause``. On a FilterTree that iterates the **dict keys**,
        so ``f`` is the string ``"logic"`` and the query blew up with
        ``AttributeError: 'str' object has no attribute 'get'`` — every rule that
        used a logic group failed on every run.
        """
        if not filters:
            return None
        # New format: the payload is one FilterTree node.
        if isinstance(filters, dict):
            return self._build_filter_node(filters, index=index)
        # Legacy format: a list of nodes (each a leaf or a nested FilterTree).
        clauses = []
        for f in filters:
            clause = self._build_filter_node(f, index=index)
            if clause:
                clauses.append(clause)
        return self._combine_must(clauses)

    def _build_filter_node(self, node: Any, index: str = None) -> Optional[Dict]:
        """Dispatch one entry: a FilterTree group or a flat leaf condition."""
        if not isinstance(node, dict):
            # 坏节点不再丢弃查宽（深夜评 P1-16 fail-open）
            raise ValueError(f"过滤条件不合法：{node!r} 不是对象")
        if "logic" in node and "filters" in node:
            return self._build_filter_tree(node, index=index)
        return self._build_filter_clause(node, index=index)

    def _build_filter_tree(self, tree: Dict, index: str = None) -> Optional[Dict]:
        """Compile an AND/OR/NOT group. Children may be leaves or nested groups."""
        logic = str(tree.get("logic") or "and").lower()
        clauses = []
        for child in tree.get("filters") or []:
            clause = self._build_filter_node(child, index=index)
            if clause:
                clauses.append(clause)
        if not clauses:
            return None
        if logic == "not":
            # Negate the conjunction of the children. A leaf that already carries
            # its own must_not (not_equals / not_contains) is fine here — one
            # must_not wrapper is not a double negation, it is exactly NOT(x).
            inner = self._combine_must(clauses)
            return {"bool": {"must_not": [inner]}}
        if logic == "or":
            return {"bool": {"should": clauses, "minimum_should_match": 1}}
        return self._combine_must(clauses)

    @staticmethod
    def _combine_must(clauses: List[Dict]) -> Optional[Dict]:
        if not clauses:
            return None
        if len(clauses) == 1:
            return clauses[0]
        return {"bool": {"must": clauses}}

    # 合法字段名：@timestamp 的 @ 必须保留（旧 sanitize 剥掉 @
    # 查不存在的 timestamp 字段静默 0 条）；其余特殊字符一律
    # 报错 fail-closed，不再删字符后查别的字段/丢条件查宽。
    _FIELD_RE = re.compile(r"^@?[\w][\w.\-]*$")

    def _build_filter_clause(self, f: Dict, index: str = None) -> Optional[Dict]:
        """Build a single filter clause（坏配置抛错，不 fail-open）。"""
        field = f.get("field", "")
        if not isinstance(field, str) or not field.strip():
            raise ValueError(
                "过滤条件 field 为空：丢弃该条件会查宽误报，"
                "请补全字段或删除该条件")
        field = field.strip()
        if not self._FIELD_RE.match(field) or ".." in field \
                or field.endswith("."):
            raise ValueError(f"过滤字段名不合法：{field!r}")
        safe_field = field

        operator = {"eq": "equals", "ne": "not_equals"}.get(f.get("operator", "equals"), f.get("operator", "equals"))
        value = f.get("value", "")
        value_from = f.get("value_from", "")
        value_to = f.get("value_to", "")

        # Auto-append .keyword for text fields in term-level queries
        safe_field_keyword = self._is_text_field(safe_field, index=index) and (safe_field + ".keyword") or safe_field
        # 通配多索引 mapping 不一致：有的索引字段是 keyword、有的
        # text+keyword 时，只查一种形态会静默漏掉另一批索引的文档。
        mixed = self._mixed_field_forms(safe_field, index=index)

        def _both_forms(make):
            """混合形态双路；单形态用 keyword 形态（text 字段
            wildcard/prefix 打分词字段会静默查错，深夜评 P1-16）。"""
            if mixed:
                return [make(safe_field), make(safe_field + ".keyword")]
            return [make(safe_field_keyword)]

        if operator in ("contains", "not_contains",
                        "starts_with", "ends_with"):
            # text 无 .keyword 子字段：wildcard 只能打分词字段，
            # 结果可能少查，记计数降级明示，不静默报 success
            field_types = self._field_types_safe(index)
            if field_types.get(safe_field) == "text" \
                    and not field_types.get(f"{safe_field}.keyword"):
                self._degrade("filter_text_no_keyword", {
                    "index": index or self.config.default_index,
                    "field": safe_field,
                    "note": "text 字段无 .keyword 子字段，"
                            "contains 类过滤可能少查"})

        if operator == "equals":
            clauses = _both_forms(lambda fld: {"term": {fld: value}})
            return clauses[0] if len(clauses) == 1 else {
                "bool": {"should": clauses, "minimum_should_match": 1}}
        elif operator == "not_equals":
            return {"bool": {"must_not": _both_forms(
                lambda fld: {"term": {fld: value}})}}
        elif operator == "contains":
            clauses = _both_forms(lambda fld: {
                "wildcard": {fld: f"*{self._escape_wildcard(value)}*"}})
            return clauses[0] if len(clauses) == 1 else {
                "bool": {"should": clauses, "minimum_should_match": 1}}
        elif operator == "not_contains":
            return {"bool": {"must_not": _both_forms(lambda fld: {
                "wildcard": {fld: f"*{self._escape_wildcard(value)}*"}})}}
        elif operator == "starts_with":
            clauses = _both_forms(
                lambda fld: {"prefix": {fld: value}})
            return clauses[0] if len(clauses) == 1 else {
                "bool": {"should": clauses, "minimum_should_match": 1}}
        elif operator == "ends_with":
            clauses = _both_forms(lambda fld: {
                "wildcard": {fld: f"*{self._escape_wildcard(value)}"}})
            return clauses[0] if len(clauses) == 1 else {
                "bool": {"should": clauses, "minimum_should_match": 1}}
        elif operator in ("gt", "gte", "lt", "lte"):
            try:
                num_val = float(value)
                return {"range": {safe_field: {operator: num_val}}}
            except (ValueError, TypeError):
                return {"range": {safe_field: {operator: value}}}
        elif operator == "range":
            clause = {"range": {safe_field: {}}}
            if value_from not in (None, ""):
                clause["range"][safe_field]["gte"] = value_from
            if value_to not in (None, ""):
                clause["range"][safe_field]["lte"] = value_to
            if not clause["range"][safe_field]:
                raise ValueError(
                    f"过滤 range 条件上下界都为空（field={field}），"
                    "丢弃会查宽")
            return clause
        elif operator == "exists":
            return {"exists": {"field": safe_field}}
        elif operator == "not_exists":
            return {"bool": {"must_not": [{"exists": {"field": safe_field}}]}}
        elif operator == "in":
            if isinstance(value, list):
                values = value
            elif isinstance(value, str):
                values = [v.strip() for v in value.split(",") if v.strip()]
            elif value in (None, ""):
                values = []
            else:
                values = [value]
            if not values:
                raise ValueError(
                    f"过滤 in 条件值为空（field={field}）")
            clauses = _both_forms(
                lambda fld: {"terms": {fld: values}})
            return clauses[0] if len(clauses) == 1 else {
                "bool": {"should": clauses, "minimum_should_match": 1}}
        else:
            # 未知 operator 不再降级 term 静默查错（P1-10）；
            # 保存校验在 schemas.rule，这里兜存量坏配置
            raise ValueError(f"过滤 operator 不合法：{operator!r}")

    @staticmethod
    def _escape_wildcard(value: Any) -> str:
        """转义用户输入里的 ``*`` / ``?`` / ``\\``。

        contains / ends_with 拼的是 ES ``wildcard`` 查询，用户输入里的 ``*``
        会变成「匹配一切」——一条 `contains: "*"` 就能把整库捞回来。
        """
        text = "" if value is None else str(value)
        out = []
        for ch in text:
            if ch in ("*", "?", "\\"):
                out.append("\\" + ch)
            else:
                out.append(ch)
        return "".join(out)

    # field -> is_text? 一次规则里几十个 term 都要问一次，实例内
    # 缓存（见 __init__），与 mapping 同 TTL 失效，不再永不过期。

    def _field_types_safe(self, index: str = None) -> Dict[str, str]:
        """mapping 查询失败记降级（深夜评 P1-16）：形态不明时
        按原字段查可能静默 0 条，不能吞掉报 success。"""
        idx = index or self.config.default_index
        try:
            return self.get_index_fields(idx)
        except Exception as e:
            self._degrade("mapping_lookup_failed", {
                "index": idx, "error": str(e)[:300],
                "note": "mapping 查询失败，字段形态不明，"
                        "过滤/聚合可能少查"})
            return {}

    def _mixed_field_forms(self, field_name: str, index: str = None) -> bool:
        idx = index or self.config.default_index
        self._field_types_safe(idx)
        variants = self._field_variants_cache.get(idx, {})
        types = variants.get(field_name, set())
        return "keyword" in types and "text" in types and bool(
            variants.get(f"{field_name}.keyword"))

    def _field_form_indices(self, field_name: str, index: str = None):
        """混合 mapping 时按形态分索引：(keyword索引, text+keyword索引)。

        聚合不能像 filter 那样 should 双形态：terms 打在 text 字段上
        会 fielddata 报错、打 .keyword 又漏掉纯 keyword 索引的文档。
        按 _index 分流、每形态一个 filter 聚合再合并桶，才不漏不炸。
        """
        idx = index or self.config.default_index
        self._field_types_safe(idx)
        keyword_idx, text_idx = [], []
        for name, types in (self._field_index_types_cache.get(idx)
                            or {}).items():
            if types.get(field_name) == "keyword":
                keyword_idx.append(name)
            elif types.get(field_name) == "text" \
                    and types.get(f"{field_name}.keyword"):
                text_idx.append(name)
        return keyword_idx, text_idx

    @staticmethod
    def _get_agg_field(field_types, name: str) -> str:
        if field_types.get(name) == "text" \
                and field_types.get(f"{name}.keyword"):
            return f"{name}.keyword"
        return name

    def _warn_aggregation(self, kind: str, detail: Dict,
                          affects_count: bool = None,
                          affects_block: bool = None) -> None:
        entry = {"kind": kind, **detail}
        if entry not in self.last_aggregation_warnings:
            self.last_aggregation_warnings.append(entry)
        # 截断/混合形态未分流都意味着结果不完整：同步记降级原因，
        # 规则状态降 partial，不再只记诊断却报 success（P1-9）。
        # 是否冻结计数/封堵按 kind 分级（深夜评 P1-10/15）：
        # 截断类默认两者都不冻，已返回行计数精确、域名已验证。
        if kind.endswith("truncated") or kind.startswith("mixed_mapping"):
            self._degrade(kind, detail, affects_count=affects_count,
                          affects_block=affects_block)
        logger.warning("聚合数据不完整 %s %s", kind, detail)

    def _build_single_group_agg(self, index, field_types, group_by,
                                metric, alias, limit) -> Dict:
        """单字段分组聚合体：每桶带域名子聚合 + 本桶时间 stats。

        混合形态（P1-15）拆双 filter 聚合（single_group /
        single_group_alt），解析时按 key 合并；单形态与旧结构一致。
        时间 stats 进桶（P1-13），不再挂顶层让每行共用全局时段。
        """
        field = group_by[0]

        def bucket_aggs(agg_field):
            return {
                alias: self._build_metric_agg(metric, agg_field),
                **self._domain_sub_aggs(
                    field_types, group_by,
                    lambda n: self._get_agg_field(field_types, n),
                    index=index),
                "_time_stats": {"stats": {"field": "@timestamp"}},
            }

        if self._mixed_field_forms(field, index=index):
            keyword_idx, text_idx = self._field_form_indices(
                field, index=index)
            if keyword_idx and text_idx:
                return {
                    "single_group": {
                        "filter": {"terms": {"_index": keyword_idx}},
                        "aggs": {"single_group": {
                            "terms": {"field": field, "size": limit},
                            "aggs": bucket_aggs(field)}}},
                    "single_group_alt": {
                        "filter": {"terms": {"_index": text_idx}},
                        "aggs": {"single_group": {
                            "terms": {"field": f"{field}.keyword",
                                      "size": limit},
                            "aggs": bucket_aggs(f"{field}.keyword")}}},
                }
            self._warn_aggregation("mixed_mapping_unresolved", {
                "field": field, "index": index,
                "note": "字段跨索引形态混合但无法按索引分流，"
                        "部分索引文档可能缺席聚合"})
        agg_field = self._get_agg_field(field_types, field)
        return {"single_group": {
            "terms": {"field": agg_field, "size": limit},
            "aggs": bucket_aggs(agg_field)}}

    def _is_text_field(self, field_name: str, index: str = None) -> bool:
        """字段在**该 stage 索引**里是否为 text（term 查询需 .keyword）。

        以前只查默认索引：阶段2 索引与默认索引 mapping 不同时，
        log_level 等 text 字段不加 .keyword，term 查询静默返回 0 条，
        整层为空且不报错。缓存键带索引，避免跨索引串味。
        """
        if not field_name:
            return False
        idx = index or self.config.default_index
        cache_key = f"{idx}|{field_name}"
        cached = self._text_field_cache.get(cache_key)
        if cached is not None:
            cached_at, cached_value = cached
            if time.monotonic() - cached_at < self._mapping_cache_ttl:
                return cached_value
        try:
            fields = self.get_index_fields(idx)
        except Exception as e:
            # mapping 失败不缓存 False（旧逻辑缓存 5 分钟静默
            # 0 条），记降级让规则 partial（深夜评 P1-16）
            self._degrade("mapping_lookup_failed", {
                "index": idx, "error": str(e)[:300],
                "note": "mapping 查询失败，字段形态不明，"
                        "过滤/聚合可能少查"})
            return False
        result = bool(fields.get(field_name) == "text"
                      and fields.get(f"{field_name}.keyword"))
        self._text_field_cache[cache_key] = (time.monotonic(), result)
        return result

    # 域名类字段（与 rule_executor 字段约定一致，优先级从高到低）。
    # 聚合只按 src_ip 分组时结果行原本不带域名，告警/台账域名必然为空；
    # 给每桶加域名 terms 子聚合取最常见域名带入结果行，不改 group_by
    # （改分组会改变计数语义）。
    DOMAIN_FIELDS = ("server_name", "domain", "host", "hostname",
                     "http.host", "http_host", "request_host", "vhost")

    def _domain_sub_aggs(self, field_types, group_by, get_agg_field,
                         index=None) -> Dict:
        """域名类字段子聚合：terms（安全时）+ top_hits 兜底。

        field_types 可能漏掉 server_name（索引 pattern 无 mapping、多索引
        合并覆盖、缓存），旧逻辑直接不加子聚合，域名静默为空。放宽：
        - 已知 keyword / text+keyword：terms 聚合；
        - 已知 text 无 keyword / object 等：terms 会报 fielddata 错误，
          跳过 terms，靠 top_hits 读原始文档；
        - 未知 server_name：尝试 server_name.keyword（字段不存在时
          ES 返回空桶不报错），再加 top_hits 双保险。
        top_hits 不依赖 mapping/fielddata，读 _source 里的域名变体字段。
        """
        aggs = {}
        group_by = group_by or []
        for field in self.DOMAIN_FIELDS:
            if field in group_by:
                continue
            if index and self._mixed_field_forms(field, index=index):
                # 混合形态：terms 只覆盖一种形态的索引，另一批域名
                # 静默缺席；跳过 terms，靠 top_hits 读 _source 双形态。
                continue
            ftype = field_types.get(field)
            if ftype is None:
                if field == "server_name":
                    aggs[f"_domain_{field}"] = {
                        "terms": {"field": "server_name.keyword", "size": 20}}
                continue
            if ftype == "keyword" or (
                    ftype == "text" and field_types.get(f"{field}.keyword")):
                aggs[f"_domain_{field}"] = {
                    "terms": {"field": get_agg_field(field), "size": 20}}
        if not any(f in group_by for f in self.DOMAIN_FIELDS):
            aggs["_domain_top_hits"] = {
                "top_hits": {"size": 20,
                             "_source": list(self.DOMAIN_FIELDS)}}
        return aggs

    @classmethod
    def _clean_domain_value(cls, key) -> str:
        if key in (None, "", 0, "0") or isinstance(key, (dict, list)):
            return ""
        value = str(key).strip()
        if "://" in value:
            value = value.split("://", 1)[1]
        value = value.split("/", 1)[0]
        if ":" in value and not value.startswith("["):
            value = value.split(":", 1)[0]
        value = value.rstrip(".").lower()
        return "" if value in ("", "0") else value

    @classmethod
    def _extract_domain(cls, bucket: Dict, row: Dict) -> None:
        """从桶子聚合收集全部域名写入 row["_domains"]，首个作 server_name。

        同 IP 扫多平台时旧逻辑只留最常见一个，其余域名丢失，阶段2
        唯一域名兜底又因多域名返回空，告警可能被串联门控丢弃。
        现在全部域名随行携带，与多域名封堵衔接。
        """
        domains = list(row.get("_domains") or [])
        _before = len(domains)
        for field in cls.DOMAIN_FIELDS:
            sub = bucket.get(f"_domain_{field}") or {}
            for b in sub.get("buckets") or []:
                value = cls._clean_domain_value(b.get("key"))
                if value and value not in domains:
                    domains.append(value)
            if len(domains) > _before:
                break
        if len(domains) == _before:
            hits = ((bucket.get("_domain_top_hits") or {}).get("hits") or {}
                    ).get("hits") or []
            for hit in hits:
                source = hit.get("_source") or {}
                for field in cls.DOMAIN_FIELDS:
                    raw = source.get(field)
                    if raw is None and "." in field:
                        node = source
                        for part in field.split("."):
                            node = node.get(part) if isinstance(node, dict) else None
                        raw = node
                    value = cls._clean_domain_value(raw)
                    if value and value not in domains:
                        domains.append(value)
                    break
        if domains:
            row["_domains"] = domains
            row.setdefault("server_name", domains[0])
            for field in cls.DOMAIN_FIELDS:
                if bucket.get(f"_domain_{field}"):
                    row.setdefault(field, domains[0])
                    break

    def _warn_nested_mixed(self, index, group_by) -> None:
        """多字段嵌套聚合暂不做双形态分流（组合爆炸），但混合
        形态必须显式告警进诊断，不能静默漏掉一批索引（P1-15）。"""
        for field in group_by or []:
            if self._mixed_field_forms(field, index=index):
                self._warn_aggregation("mixed_mapping_nested", {
                    "field": field, "index": index,
                    "note": "多字段分组字段跨索引形态混合，"
                            "部分索引文档可能缺席聚合"})

    def _build_nested_aggregation(
        self,
        agg_fields: List[str],
        result_fields: List[str],
        metric: str,
        alias: str,
        limit: int,
        leaf_aggs: Dict = None
    ) -> Dict:
        """Build nested terms aggregation for multi-field grouping.

        聚合名用 result_fields（原字段名）、terms.field 用
        agg_fields（text 字段的 .keyword 形态）。旧实现聚合名
        也用 .keyword 形态，解析端按原字段名取桶恒空，整
        stage 静默 0 结果报 success（夜评 P1-10）。
        """
        agg = {}

        for i in range(len(agg_fields) - 1, -1, -1):
            field = agg_fields[i]
            name = result_fields[i] if i < len(result_fields) else field
            if i == len(agg_fields) - 1:
                agg = {
                    name: {
                        "terms": {"field": field, "size": limit},
                        "aggs": {
                            alias: self._build_metric_agg(metric, field),
                            **(leaf_aggs or {}),
                        }
                    }
                }
            else:
                agg = {
                    name: {
                        "terms": {"field": field, "size": limit},
                        "aggs": agg
                    }
                }

        return agg

    def _build_metric_agg(self, metric: str, field: str) -> Dict:
        """Build metric aggregation"""
        if metric == "count":
            return {"value_count": {"field": field}}
        else:
            return {metric: {"field": field}}

    def _execute_stage_aggregation(
        self,
        index: str,
        must_clauses: List[Dict],
        aggregation: Dict,
        join: Optional[Dict],
        stage_results: Dict,
        limit: int
    ) -> List[Dict]:
        """Execute aggregation for a stage"""
        group_by = aggregation.get("group_by", [])
        metric = aggregation.get("metric", "count")
        having = aggregation.get("having")
        alias = aggregation.get("alias", "count")

        field_types = self.get_index_fields(index)
        get_agg_field = lambda n: self._get_agg_field(field_types, n)  # noqa: E731

        if len(group_by) > 1:
            self._warn_nested_mixed(index, group_by)
            agg_body = self._build_nested_aggregation(
                [get_agg_field(f) for f in group_by],
                group_by,
                metric,
                alias,
                limit,
                leaf_aggs={
                    **self._domain_sub_aggs(field_types, group_by,
                                            get_agg_field, index=index),
                    # 时间 stats 进叶桶：每行是本组时段，不是全窗口
                    "_time_stats": {"stats": {"field": "@timestamp"}},
                }
            )
        elif len(group_by) == 1:
            agg_body = self._build_single_group_agg(
                index, field_types, group_by, metric, alias, limit)
        else:
            # No grouping - still include time stats
            agg_body = {"_time_stats": {"stats": {"field": "@timestamp"}}}
            body = {
                "size": 0,
                "query": {"bool": {"must": must_clauses if must_clauses else [{"match_all": {}}]}},
                "aggs": agg_body
            }
            try:
                result = self._search(index, body)
                total = result.get("hits", {}).get("total", {}).get("value", 0)
                ts = result.get("aggregations", {}).get("_time_stats", {})
                start_time = ts.get("min")
                end_time = ts.get("max")
                # ES @timestamp is in milliseconds; store duration in seconds
                duration_sec = round((end_time - start_time) / 1000, 2) if start_time and end_time else 0
                row = {alias: total}
                if start_time:
                    row["start_time"] = start_time
                    row["end_time"] = end_time
                    row["duration"] = duration_sec
                return [row]
            except Exception as e:
                raise RuntimeError(f"ES query failed: {str(e)}")

        body = {
            "size": 0,
            "query": {"bool": {"must": must_clauses if must_clauses else [{"match_all": {}}]}},
            "aggs": agg_body
        }

        try:
            result = self._search(index, body)
            return self._parse_aggregation_result(result, group_by, alias, having,
                                                 metric=metric)
        except Exception as e:
            raise RuntimeError(f"ES aggregation failed: {str(e)}")

    def _scan_truncation(self, node, path="aggregations") -> None:
        """terms 桶截断检测（P1-14）：sum_other_doc_count>0 说明
        超过 size 的分组被丢弃，旧逻辑无声消失还报 success。"""
        if isinstance(node, dict):
            other = node.get("sum_other_doc_count")
            if isinstance(other, (int, float)) and other > 0:
                self._warn_aggregation("terms_truncated", {
                    "agg": path, "sum_other_doc_count": int(other),
                    "note": "分组数超过聚合 size，部分分组未返回"})
            for key, value in node.items():
                if key != "buckets":
                    self._scan_truncation(value, f"{path}.{key}")
                elif isinstance(value, list):
                    for i, bucket in enumerate(value[:200]):
                        self._scan_truncation(bucket, f"{path}.buckets[{i}]")

    @staticmethod
    def _attach_bucket_time(row: Dict, bucket: Dict) -> None:
        """本桶 stats → start/end/duration；双形态合并时取并集时段。"""
        stats = (bucket or {}).get("_time_stats") or {}
        ts_min, ts_max = stats.get("min"), stats.get("max")
        if ts_min is None or ts_max is None:
            return
        if row.get("start_time") is None or ts_min < row["start_time"]:
            row["start_time"] = ts_min
        if row.get("end_time") is None or ts_max > row["end_time"]:
            row["end_time"] = ts_max
        row["duration"] = round(
            (row["end_time"] - row["start_time"]) / 1000, 2)

    def _parse_aggregation_result(
        self,
        result: Dict,
        group_by: List[str],
        alias: str,
        having: Optional[Dict],
        metric: str = "count"
    ) -> List[Dict]:
        """Parse aggregation results（每桶时间、截断告警、双形态合并）。"""
        results = []
        aggregations = result.get("aggregations", {}) or {}
        self._scan_truncation(aggregations)
        # 旧响应顶层 stats 仅作无桶 stats 时的兜底，不再覆盖每桶时段
        top_stats = aggregations.get("_time_stats", {})

        if len(group_by) > 1:
            def parse_nested(aggs: Dict, depth: int, row: Dict):
                if depth >= len(group_by):
                    row[alias] = aggs.get(alias, {}).get("value", 0)
                    if having and not self._check_having(row[alias], having):
                        return
                    out = row.copy()
                    self._extract_domain(aggs, out)
                    self._attach_bucket_time(out, aggs)
                    if "start_time" not in out and top_stats.get("min"):
                        self._attach_bucket_time(
                            out, {"_time_stats": top_stats})
                    results.append(out)
                    return
                field = group_by[depth]
                node = aggs.get(field) or aggs.get(f"{field}.keyword") or {}
                for bucket in (node or {}).get("buckets", []):
                    row[field] = bucket["key"]
                    parse_nested(bucket, depth + 1, row)
                    del row[field]

            parse_nested(aggregations, 0, {})

        elif len(group_by) == 1:
            # 单形态：single_group.buckets；混合双形态：两组 filter
            # 聚合各自 single_group.buckets，按 key 合并计数/域名/时段，
            # having 在合并后判定（单形态未达标、合并达标不能漏）。
            merged: Dict[Any, Dict] = {}
            order: List[Any] = []
            for agg_name in ("single_group", "single_group_alt"):
                node = aggregations.get(agg_name) or {}
                inner = node.get("single_group") if isinstance(
                    node.get("single_group"), dict) else node
                for bucket in (inner or {}).get("buckets", []) or []:
                    key = bucket.get("key")
                    row = merged.get(key)
                    if row is None:
                        row = {group_by[0]: key, alias: 0}
                        merged[key] = row
                        order.append(key)
                    _val = bucket.get(alias, {}).get("value", 0) or 0
                    if metric == "max":
                        row[alias] = max(row[alias], _val) \
                            if row.get("_merged") else _val
                    elif metric == "min":
                        row[alias] = min(row[alias], _val) \
                            if row.get("_merged") else _val
                    elif metric == "avg":
                        # 按桶 doc_count 加权，不能直接相加/平均
                        _docs = bucket.get("doc_count") or 0
                        _prev_docs = row.get("_doc_count") or 0
                        row[alias] = (
                            ((row.get(alias) or 0) * _prev_docs
                             + _val * _docs) / (_prev_docs + _docs)
                            if (_prev_docs + _docs) else _val)
                        row["_doc_count"] = _prev_docs + _docs
                    else:  # count / sum
                        row[alias] = (row.get(alias) or 0) + _val
                    row["_merged"] = True
                    self._extract_domain(bucket, row)
                    self._attach_bucket_time(row, bucket)
            for key in order:
                row = merged[key]
                row.pop("_merged", None)
                row.pop("_doc_count", None)
                if having and not self._check_having(row[alias], having):
                    continue
                if "start_time" not in row and top_stats.get("min"):
                    self._attach_bucket_time(row, {"_time_stats": top_stats})
                results.append(row)

        return results

    def _check_having(self, value: Any, having: Dict) -> bool:
        """Check if value satisfies having condition"""
        op = having.get("operator", "gt")
        threshold = having.get("value", 0)

        try:
            val = float(value)
            thresh = float(threshold)

            if op == "gt":
                return val > thresh
            elif op == "gte":
                return val >= thresh
            elif op == "lt":
                return val < thresh
            elif op == "lte":
                return val <= thresh
            elif op == "eq":
                return val == thresh

            return True
        except (ValueError, TypeError):
            return False

    @classmethod
    def _unique_stage_domain(cls, rows) -> str:
        """stage 全部文档只有一个域名时返回它，否则空（不猜多站点）。"""
        domains = set()
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            for df in cls.GATE_DOMAIN_FIELDS:
                v = cls._clean_domain_value(row.get(df))
                if v:
                    domains.add(v)
                    break
        return next(iter(domains)) if len(domains) == 1 else ""

    def _merge_stage_results(
        self,
        stage_results: Dict[str, List[Dict]],
        stages: List[Dict],
        output_mapping: Dict,
        truncated_stage_ids=None
    ) -> List[Dict[str, Any]]:
        """Merge multi-stage results into final output.

        对齐原则：后续 stage（聚合或原始文档）都按 join 键（默认
        src_ip）与主 stage 行对齐取值；同键多行取第一个非空值。
        原始文档 stage 以前不在 lookup 表里，映射字段（如攻击域名）
        直接变空——这是「日志有域名、界面不显示」的一个丢失点。
        键对不上的行（文档 IP 与攻击 IP 不同）：域名类字段若该 stage
        全部文档只有一个域名（单站点规则把攻击域名显式映射到阶段2，
        正常就靠它取域名），采用该唯一域名；多个不同域名时不猜。
        """
        if not stages:
            return []

        primary_stage_id = stages[0].get("id")
        primary_results = stage_results.get(primary_stage_id, [])

        if not primary_results:
            return []

        if not output_mapping:
            return primary_results

        stage_lookup_tables = {}
        for stage in stages[1:]:
            stage_id = stage.get("id")
            join = stage.get("join") or {}
            agg = stage.get("aggregation") or {}
            group_by = agg.get("group_by", [])
            local_field = join.get("local_field") or (group_by[0] if group_by else None)
            rows = [r for r in stage_results.get(stage_id, []) if isinstance(r, dict)]
            if not local_field:
                # 原始文档 stage：按 src_ip 类字段对齐
                for candidate in ("src_ip", "ip_address", "remote_addr"):
                    if any(candidate in r for r in rows):
                        local_field = candidate
                        break
            if not local_field:
                continue
            remote_field = join.get("remote_field") or local_field
            lookup = {}
            for row in rows:
                key = row.get(local_field)
                if key not in (None, ""):
                    lookup.setdefault(key, []).append(row)
            stage_lookup_tables[stage_id] = {
                "lookup": lookup,
                "join": {"local_field": local_field, "remote_field": remote_field},
            }

        time_fields = ("start_time", "end_time", "duration")
        final_output = []
        for primary_row in primary_results:
            # 串联门控证据：哪些输出字段的值确实来自其映射的
            # 非主 stage（同键行/未截断唯一域名）。域名条件另
            # 认主 stage 子聚合与补查域名（深夜评 P1-12 恢复），
            # 次数条件只认阶段3证据。
            output_row = {"_gate_evidence": {}}
            for tf in time_fields:
                if tf in primary_row:
                    output_row[tf] = primary_row[tf]
            for out_field, mapping in output_mapping.items():
                if isinstance(mapping, dict):
                    from_stage = mapping.get("from_stage")
                    source_field = mapping.get("field")
                else:
                    from_stage, source_field = primary_stage_id, str(mapping)

                if from_stage == primary_stage_id:
                    value = primary_row.get(source_field)
                elif from_stage in stage_lookup_tables:
                    info = stage_lookup_tables[from_stage]
                    join_key = primary_row.get(info["join"]["remote_field"])
                    matched = info["lookup"].get(join_key, [])
                    value = ""
                    for row in matched:
                        v = row.get(source_field)
                        if v not in (None, "", 0, "0"):
                            value = v
                            break
                    # 域名类字段：同键行里变体字段也算（host/http.host 等）
                    if not value and self._is_domain_mapping(
                            out_field, source_field):
                        for row in matched:
                            for df in self.GATE_DOMAIN_FIELDS:
                                v = row.get(df)
                                if v not in (None, "", 0, "0"):
                                    value = v
                                    break
                            if value:
                                break
                    # 用户把攻击域名显式映射到阶段2：阶段2 文档 IP 常与
                    # 攻击 IP 不同（error 日志样本），同键对不上。若该
                    # stage 全部文档只有一个域名，就是本站点域名，采用；
                    # 多个不同域名说明多站点混杂，不猜，留给补查/未知。
                    if not value and self._is_domain_mapping(
                            out_field, source_field) \
                            and from_stage not in (
                                truncated_stage_ids or set()):
                        # 截断子集唯一域名是猜测（深夜评 P1-15）：
                        # 子集外可能还有别的站点，猜错会封错域名；
                        # 留给同 IP 补查验证。
                        value = self._unique_stage_domain(
                            stage_results.get(from_stage, []))
                        if value:
                            output_row["_domain_source"] = f"stage:{from_stage}"
                else:
                    value = ""
                    # stage 不在 lookup 表（空/无 src_ip 字段）时，域名
                    # 映射仍按唯一域名兜底；from_stage 不存在/缺失
                    # 时不兜底也不给证据（深夜评 P1-11 None==None）。
                    if from_stage in stage_results \
                            and from_stage not in (
                                truncated_stage_ids or set()) \
                            and self._is_domain_mapping(
                                out_field, source_field):
                        value = self._unique_stage_domain(
                            stage_results.get(from_stage, []))
                        if value:
                            output_row["_domain_source"] = f"stage:{from_stage}"
                output_row[out_field] = value if value is not None else ""
                if from_stage != primary_stage_id \
                        and from_stage in stage_results \
                        and value not in (None, "", 0, "0", "0.0"):
                    output_row["_gate_evidence"][out_field] = from_stage

            # 域名兜底：映射取到空时用主 stage 聚合子聚合带出的域名
            # （按 src_ip 分桶，天然对齐）；空串不遮蔽有值来源
            primary_domain = ""
            for df in self.DOMAIN_FIELDS:
                v = primary_row.get(df)
                if v not in (None, "", 0, "0"):
                    primary_domain = v
                    break
            for df in self.DOMAIN_FIELDS:
                if not output_row.get(df) and primary_row.get(df) not in (None, "", 0, "0"):
                    output_row[df] = primary_row[df]
            if primary_domain:
                # 主 stage 同 IP 域名优先于阶段2唯一域名兜底
                if str(output_row.get("_domain_source", "")).startswith("stage:"):
                    output_row["server_name"] = primary_domain
                    if "攻击域名" in output_row:
                        output_row["攻击域名"] = primary_domain
                    output_row["_domain_source"] = "primary"
                if not output_row.get("server_name"):
                    output_row["server_name"] = primary_domain
                if "攻击域名" in output_row and not output_row["攻击域名"]:
                    output_row["攻击域名"] = primary_domain
            if not output_row.get("server_name") and output_row.get("攻击域名"):
                output_row["server_name"] = output_row["攻击域名"]
            # 全部域名随行：主 stage 子聚合 + 同 IP 阶段行域名合并去重
            all_domains = list(primary_row.get("_domains") or [])
            for _sid, _info in stage_lookup_tables.items():
                _key = primary_row.get(_info["join"]["remote_field"])
                for _row in _info["lookup"].get(_key, []):
                    for _df in self.DOMAIN_FIELDS:
                        _v = self._clean_domain_value(_row.get(_df))
                        if _v and _v not in all_domains:
                            all_domains.append(_v)
                        break
            for _v in (output_row.get("server_name"),
                       output_row.get("攻击域名")):
                _v = self._clean_domain_value(_v)
                if _v and _v not in all_domains:
                    all_domains.append(_v)
            if all_domains:
                output_row["_domains"] = all_domains
                if not output_row.get("server_name"):
                    output_row["server_name"] = all_domains[0]
            if output_row.get("server_name") or output_row.get("攻击域名"):
                output_row.setdefault(
                    "_domain_source",
                    "primary" if primary_domain else "stage")
            else:
                output_row["_domain_source"] = "none"

            final_output.append(output_row)

        return final_output

    def close(self):
        """Close ES client connection"""
        if self._client:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None


# ---------------------------------------------------------------------------
# Process-level client cache.
#
# Building an Elasticsearch() per request throws away the connection pool and
# makes _field_type_cache useless (a fresh instance never hits it). Keyed by
# the connection settings so a config change gets a new client.
# ---------------------------------------------------------------------------
_SERVICE_CACHE: Dict[tuple, ESService] = {}
_SERVICE_CACHE_LOCK = Lock()
_SERVICE_CACHE_MAX = 8


def get_es_service(config: ESConfig) -> ESService:
    """Return a shared ESService for ``config`` (cached per process)."""
    key = (
        config.host, config.port, config.scheme,
        config.user, config.password, config.verify_certs, config.default_index,
        config.request_timeout,
    )
    with _SERVICE_CACHE_LOCK:
        svc = _SERVICE_CACHE.get(key)
        if svc is not None:
            return svc
        # Bound the cache: config churn (or probing many hosts) must not leak
        # clients forever. Evict the oldest insertion.
        while len(_SERVICE_CACHE) >= _SERVICE_CACHE_MAX:
            _SERVICE_CACHE.pop(next(iter(_SERVICE_CACHE)))
        svc = ESService(config=config)
        _SERVICE_CACHE[key] = svc
        return svc


def clear_es_service_cache() -> None:
    """Drop every cached client (used by tests and config reloads)."""
    with _SERVICE_CACHE_LOCK:
        for svc in list(_SERVICE_CACHE.values()):
            svc.close()
        _SERVICE_CACHE.clear()
