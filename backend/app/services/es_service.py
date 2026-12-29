"""
Elasticsearch Service - Async + Health Check + Error Transparency
"""
import re
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta, timezone
from threading import Lock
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

    @property
    def client(self) -> Elasticsearch:
        """Get or create ES client"""
        if self._client is None:
            url = f"{self.config.scheme}://{self.config.host}:{self.config.port}"

            kwargs = {}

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
        import time

        try:
            start = time.time()
            info = self.client.info()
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
            result = self.client.cat.indices(format="json", h="index,docs.count,store.size")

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

    def get_index_fields(self, index_pattern: str = None) -> Dict[str, str]:
        """
        Get field types for an index pattern

        Args:
            index_pattern: Index pattern (default: configured default_index)

        Returns:
            Dict of {field_name: field_type}
        """
        index = index_pattern or self.config.default_index

        if index in self._field_type_cache:
            return self._field_type_cache[index]

        try:
            result = self.client.indices.get_mapping(index=index)

            mappings = {}
            for idx, info in result.items():
                props = info.get("mappings", {}).get("properties", {})
                self._extract_field_types(props, "", mappings)

            self._field_type_cache[index] = mappings
            return mappings

        except NotFoundError:
            logger.warning(f"Index pattern not found: {index}")
            return {}
        except Exception as e:
            logger.error(f"Failed to get index fields: {e}")
            raise RuntimeError(f"ES query failed: {str(e)}")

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

        must_clauses = []

        # Add time filter
        if time_window:
            must_clauses.extend(self._build_time_filter(time_window))

        # Add other filters
        filters_clause = self._build_filters_clause(filters)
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
            result = self.client.search(index=index, body=body)
            return [hit["_source"] for hit in result.get("hits", {}).get("hits", [])]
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
        filters_clause = self._build_filters_clause(filters)
        if filters_clause:
            must_clauses.append(filters_clause)

        # Get field types to handle text fields
        field_types = self.get_index_fields(index)

        def get_agg_field(name: str) -> str:
            """Get aggregation-safe field name (append .keyword for text fields)"""
            if field_types.get(name) == "text" and field_types.get(f"{name}.keyword"):
                return f"{name}.keyword"
            return name

        # Build aggregation
        if len(group_by) > 1:
            # Multi-field group: nested terms
            agg_body = self._build_nested_aggregation(
                [get_agg_field(f) for f in group_by],
                group_by,  # Keep original names for results
                metric,
                alias,
                limit,
                leaf_aggs=self._domain_sub_aggs(field_types, group_by, get_agg_field)
            )
        elif len(group_by) == 1:
            # Single field group
            agg_field = get_agg_field(group_by[0])
            agg_body = {
                "single_group": {
                    "terms": {"field": agg_field, "size": limit},
                    "aggs": {
                        alias: self._build_metric_agg(metric, agg_field),
                        **self._domain_sub_aggs(field_types, group_by, get_agg_field),
                    }
                }
            }
        else:
            # No group: just count
            body = {
                "size": 0,
                "query": {"bool": {"must": must_clauses if must_clauses else [{"match_all": {}}]}}
            }
            try:
                result = self.client.search(index=index, body=body)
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
            result = self.client.search(index=index, body=body)
            return self._parse_aggregation_result(result, group_by, alias, having)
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

        for stage in stages:
            stage_id = stage.get("id", "default")
            index = stage.get("index", self.config.default_index)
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
                        if row.get(remote_field)
                    ))

            # Build query
            must_clauses = []
            if time_window:
                must_clauses.extend(self._build_time_filter(time_window))
            filters_clause = self._build_filters_clause(filters)
            if filters_clause:
                must_clauses.append(filters_clause)
            # 注意：不要给无 join 的原始文档 stage 自动加 src_ip 过滤
            # （PR #8 的「源头对齐」已撤回）。域名 stage 常带自身业务
            # filters（如 error 日志条件），其文档 IP 本就不是攻击 IP；
            # 硬加攻击 IP 过滤会把整层查空、数据不显示。域名改走合并后
            # _backfill_domains 独立补查，stage 恢复原查询语义。
            if join_values and join.get("local_field"):
                # Use .keyword suffix for text fields in terms query
                join_field = join["local_field"]
                field_types = self.get_index_fields(index)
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
                if join and join.get("local_field"):
                    # Determine correct field name for collapse
                    # (text fields need .keyword suffix for collapse/doc_values)
                    collapse_field = join["local_field"]
                    field_types = self.get_index_fields(index)
                    if field_types.get(collapse_field) == "text" and field_types.get(f"{collapse_field}.keyword"):
                        collapse_field = f"{collapse_field}.keyword"
                    body["collapse"] = {"field": collapse_field}
                try:
                    result = self.client.search(index=index, body=body)
                    results = [hit["_source"] for hit in result.get("hits", {}).get("hits", [])]
                except Exception as e:
                    raise RuntimeError(f"Stage {stage_id} query failed: {str(e)}")

            stage_results[stage_id] = results

        # Merge results
        results = self._merge_stage_results(stage_results, stages, output_mapping or {})

        # 域名补查兜底：域名 stage 可能被自身 filters+IP 过滤筛成 []
        # （如 error 日志 stage 里攻击 IP 无 error 文档），主 stage 子聚合
        # 也可能带不出域名。合并后仍空时按 src_ip 批量补查一次。
        self._backfill_domains(results, stages, output_mapping or {})

        # Attach stage data per result for template rendering ({stage.field} syntax)
        # Each result only gets its own matching row from each stage, not all rows.
        # This prevents template rendering from always picking the first row's values.
        for r in results:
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

    def _backfill_domains(self, results, stages, output_mapping) -> None:
        """合并后域名仍空的行，按 src_ip 批量补查域名回填。

        一次查询覆盖全部缺域名 IP（terms src_ip 分桶），不带任何
        stage 业务 filters，只带主 stage 时间窗+src_ip；依次试各
        stage 的索引（主 stage 优先），补齐即停。失败只记日志，
        不影响告警主流程。规则未引用域名时不查，避免无谓请求。
        """
        wants_domain = any(
            "域名" in str(out) or (isinstance(m, dict)
                                   and m.get("field") in self.DOMAIN_FIELDS)
            for out, m in (output_mapping or {}).items())
        if not wants_domain or not results:
            return
        missing = {}
        for row in results:
            if not isinstance(row, dict):
                continue
            if row.get("server_name") or row.get("攻击域名"):
                continue
            ip = row.get("src_ip") or row.get("攻击地址") or row.get("ip_address")
            if ip:
                missing.setdefault(str(ip), []).append(row)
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
        for index in indexes:
            if not missing:
                break
            ips = list(missing)
            try:
                found = self._query_domains_by_ip(index, ips, time_window)
            except Exception as e:
                logger.warning(
                    f"域名补查失败 index={index} ips={len(ips)}: {e}")
                continue
            for ip, domain in found.items():
                for row in missing.pop(ip, []):
                    row["server_name"] = domain
                    if "攻击域名" in row and not row["攻击域名"]:
                        row["攻击域名"] = domain
        if missing:
            logger.info(
                f"域名补查未找到域名 ips={list(missing)}（索引/时间窗内无域名文档）")

    def _query_domains_by_ip(self, index, ips, time_window) -> Dict[str, str]:
        """单索引批量查 IP→最常见域名。src_ip 字段形态未知时降级重试。"""
        try:
            field_types = self.get_index_fields(index)
        except Exception:
            field_types = {}
        def get_agg_field(name):
            if field_types.get(name) == "text" and field_types.get(f"{name}.keyword"):
                return f"{name}.keyword"
            return name
        ip_field = get_agg_field("src_ip")
        variants = [ip_field]
        if ip_field == "src_ip":
            variants.append("src_ip.keyword")
        last_exc = None
        for variant in variants:
            must = []
            if time_window:
                must.extend(self._build_time_filter(time_window))
            must.append({"terms": {variant: ips}})
            body = {
                "size": 0,
                "query": {"bool": {"must": must}},
                "aggs": {"by_ip": {
                    "terms": {"field": variant, "size": max(len(ips), 1)},
                    "aggs": self._domain_sub_aggs(
                        field_types, ["src_ip"], get_agg_field),
                }},
            }
            try:
                result = self.client.search(index=index, body=body)
            except Exception as e:
                last_exc = e
                continue
            found = {}
            buckets = (result.get("aggregations", {}).get("by_ip", {})
                       .get("buckets") or [])
            for bucket in buckets:
                row = {}
                self._extract_domain(bucket, row)
                if row.get("server_name"):
                    found[str(bucket.get("key"))] = row["server_name"]
            return found
        raise RuntimeError(str(last_exc) if last_exc else "domain backfill failed")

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
            unit_key = unit_map.get(time_window["unit"], time_window["unit"])
            delta = timedelta(**{unit_key: int(time_window["value"])})
        else:
            # Old format: {"minutes": 3}
            delta = timedelta(**time_window)

        gte_time = (now - delta).isoformat() + "Z"

        return [{"range": {"@timestamp": {"gte": gte_time}}}]

    def _build_filters_clause(self, filters: Any) -> Optional[Dict]:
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
            return self._build_filter_node(filters)
        # Legacy format: a list of nodes (each a leaf or a nested FilterTree).
        clauses = []
        for f in filters:
            clause = self._build_filter_node(f)
            if clause:
                clauses.append(clause)
        return self._combine_must(clauses)

    def _build_filter_node(self, node: Any) -> Optional[Dict]:
        """Dispatch one entry: a FilterTree group or a flat leaf condition."""
        if not isinstance(node, dict):
            return None
        if "logic" in node and "filters" in node:
            return self._build_filter_tree(node)
        return self._build_filter_clause(node)

    def _build_filter_tree(self, tree: Dict) -> Optional[Dict]:
        """Compile an AND/OR/NOT group. Children may be leaves or nested groups."""
        logic = str(tree.get("logic") or "and").lower()
        clauses = []
        for child in tree.get("filters") or []:
            clause = self._build_filter_node(child)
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

    def _build_filter_clause(self, f: Dict) -> Optional[Dict]:
        """Build a single filter clause"""
        field = f.get("field", "")
        if not field:
            return None

        operator = f.get("operator", "equals")
        value = f.get("value", "")
        value_from = f.get("value_from", "")
        value_to = f.get("value_to", "")

        # Sanitize field name
        safe_field = re.sub(r'[^\w.\-]', '', field)

        # Auto-append .keyword for text fields in term-level queries
        safe_field_keyword = self._is_text_field(safe_field) and (safe_field + ".keyword") or safe_field

        if operator == "equals":
            return {"term": {safe_field_keyword: value}}
        elif operator == "not_equals":
            return {"bool": {"must_not": [{"term": {safe_field_keyword: value}}]}}
        elif operator == "contains":
            return {"wildcard": {safe_field: f"*{self._escape_wildcard(value)}*"}}
        elif operator == "not_contains":
            return {"bool": {"must_not": [{"wildcard": {safe_field: f"*{self._escape_wildcard(value)}*"}}]}}
        elif operator == "starts_with":
            return {"prefix": {safe_field: value}}
        elif operator == "ends_with":
            return {"wildcard": {safe_field: f"*{self._escape_wildcard(value)}"}}
        elif operator in ("gt", "gte", "lt", "lte"):
            try:
                num_val = float(value)
                return {"range": {safe_field: {operator: num_val}}}
            except (ValueError, TypeError):
                return {"range": {safe_field: {operator: value}}}
        elif operator == "range":
            clause = {"range": {safe_field: {}}}
            if value_from:
                clause["range"][safe_field]["gte"] = value_from
            if value_to:
                clause["range"][safe_field]["lte"] = value_to
            return clause if clause["range"][safe_field] else None
        elif operator == "exists":
            return {"exists": {"field": safe_field}}
        elif operator == "not_exists":
            return {"bool": {"must_not": [{"exists": {"field": safe_field}}]}}
        elif operator == "in":
            if isinstance(value, list):
                values = value
            elif isinstance(value, str):
                values = [v.strip() for v in value.split(",") if v.strip()]
            else:
                values = [value]
            return {"terms": {safe_field_keyword: values}}
        else:
            return {"term": {safe_field: value}}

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

    # field -> is_text?  一次规则里几十个 term 都要问一次，每次都打 ES 拿 mapping
    # 会把规则执行拖死。进程内缓存，索引 mapping 变了重启即失效。
    _text_field_cache: Dict[str, bool] = {}

    def _is_text_field(self, field_name: str) -> bool:
        """Check if a field is 'text' type (needs .keyword for term queries)"""
        if not field_name:
            return False
        cached = self._text_field_cache.get(field_name)
        if cached is not None:
            return cached
        result = False
        try:
            fields = self.get_index_fields(self.config.default_index)
            if fields.get(field_name) == "text" and fields.get(f"{field_name}.keyword"):
                result = True
        except Exception:
            pass
        self._text_field_cache[field_name] = result
        return result

    # 域名类字段（与 rule_executor 字段约定一致，优先级从高到低）。
    # 聚合只按 src_ip 分组时结果行原本不带域名，告警/台账域名必然为空；
    # 给每桶加域名 terms 子聚合取最常见域名带入结果行，不改 group_by
    # （改分组会改变计数语义）。
    DOMAIN_FIELDS = ("server_name", "domain", "host", "hostname",
                     "http.host", "http_host", "request_host", "vhost")

    def _domain_sub_aggs(self, field_types, group_by, get_agg_field) -> Dict:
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
            ftype = field_types.get(field)
            if ftype is None:
                if field == "server_name":
                    aggs[f"_domain_{field}"] = {
                        "terms": {"field": "server_name.keyword", "size": 5}}
                continue
            if ftype == "keyword" or (
                    ftype == "text" and field_types.get(f"{field}.keyword")):
                aggs[f"_domain_{field}"] = {
                    "terms": {"field": get_agg_field(field), "size": 5}}
        if not any(f in group_by for f in self.DOMAIN_FIELDS):
            aggs["_domain_top_hits"] = {
                "top_hits": {"size": 3,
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
        """从桶的域名子聚合取最常见非脏域名写入结果行。

        先 terms 子聚合，再 top_hits 原始文档（text 无 keyword /
        field_types 漏字段时 terms 不可用，top_hits 是唯一路径）。
        脏值（空/0/"0"）跳过；写入实际字段名并统一补 server_name。
        """
        for field in cls.DOMAIN_FIELDS:
            sub = bucket.get(f"_domain_{field}") or {}
            for b in sub.get("buckets") or []:
                value = cls._clean_domain_value(b.get("key"))
                if not value:
                    continue
                if not row.get(field):
                    row[field] = value
                if not row.get("server_name"):
                    row["server_name"] = value
                return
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
                if not value:
                    continue
                if not row.get(field):
                    row[field] = value
                if not row.get("server_name"):
                    row["server_name"] = value
                return

    def _build_nested_aggregation(
        self,
        agg_fields: List[str],
        result_fields: List[str],
        metric: str,
        alias: str,
        limit: int,
        leaf_aggs: Dict = None
    ) -> Dict:
        """Build nested terms aggregation for multi-field grouping"""
        agg = {}

        for i in range(len(agg_fields) - 1, -1, -1):
            field = agg_fields[i]
            if i == len(agg_fields) - 1:
                agg = {
                    field: {
                        "terms": {"field": field, "size": limit},
                        "aggs": {
                            alias: self._build_metric_agg(metric, field),
                            **(leaf_aggs or {}),
                        }
                    }
                }
            else:
                agg = {
                    field: {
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

        # Get field types
        field_types = self.get_index_fields(index)

        def get_agg_field(name: str) -> str:
            if field_types.get(name) == "text" and field_types.get(f"{name}.keyword"):
                return f"{name}.keyword"
            return name

        # Build aggregation
        if len(group_by) > 1:
            agg_body = self._build_nested_aggregation(
                [get_agg_field(f) for f in group_by],
                group_by,
                metric,
                alias,
                limit,
                leaf_aggs=self._domain_sub_aggs(field_types, group_by, get_agg_field)
            )
            # Add time stats for nested aggregation (at top level)
            agg_body["_time_stats"] = {"stats": {"field": "@timestamp"}}
        elif len(group_by) == 1:
            agg_field = get_agg_field(group_by[0])
            agg_body = {
                "single_group": {
                    "terms": {"field": agg_field, "size": limit},
                    "aggs": {alias: self._build_metric_agg(metric, agg_field),
                             **self._domain_sub_aggs(field_types, group_by, get_agg_field)}
                }
            }
            # Inject time stats (min/max on @timestamp) so each result row gets start_time/end_time/duration
            agg_body["_time_stats"] = {"stats": {"field": "@timestamp"}}
        else:
            # No grouping - still include time stats
            agg_body = {"_time_stats": {"stats": {"field": "@timestamp"}}}
            body = {
                "size": 0,
                "query": {"bool": {"must": must_clauses if must_clauses else [{"match_all": {}}]}},
                "aggs": agg_body
            }
            try:
                result = self.client.search(index=index, body=body)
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
            result = self.client.search(index=index, body=body)
            return self._parse_aggregation_result(result, group_by, alias, having)
        except Exception as e:
            raise RuntimeError(f"ES aggregation failed: {str(e)}")

    def _parse_aggregation_result(
        self,
        result: Dict,
        group_by: List[str],
        alias: str,
        having: Optional[Dict]
    ) -> List[Dict]:
        """Parse aggregation results"""
        results = []

        # Extract time stats (min/max of @timestamp) once
        ts_stats = result.get("aggregations", {}).get("_time_stats", {})
        ts_min = ts_stats.get("min")
        ts_max = ts_stats.get("max")
        # ES @timestamp is in milliseconds; store duration in seconds
        ts_duration = round((ts_max - ts_min) / 1000, 2) if (ts_min and ts_max) else None

        if len(group_by) > 1:
            # Nested aggregation
            def parse_nested(aggs: Dict, depth: int, row: Dict):
                if depth >= len(group_by):
                    row[alias] = aggs.get(alias, {}).get("value", 0)
                    if having and not self._check_having(row[alias], having):
                        return
                    out = row.copy()
                    self._extract_domain(aggs, out)
                    results.append(out)
                    return

                field = group_by[depth]
                agg_field = aggs.get(field, {})
                buckets = agg_field.get("buckets", [])

                for bucket in buckets:
                    row[field] = bucket["key"]
                    parse_nested(bucket, depth + 1, row)
                    del row[field]

            parse_nested(result.get("aggregations", {}), 0, {})

        elif len(group_by) == 1:
            # Single field aggregation
            buckets = result.get("aggregations", {}).get("single_group", {}).get("buckets", [])
            for bucket in buckets:
                row = {group_by[0]: bucket["key"]}
                row[alias] = bucket.get(alias, {}).get("value", 0)
                self._extract_domain(bucket, row)
                if having and not self._check_having(row[alias], having):
                    continue
                # Attach time stats
                if ts_min is not None:
                    row["start_time"] = ts_min
                    row["end_time"] = ts_max
                    row["duration"] = ts_duration
                results.append(row)

        # Attach time stats to any existing results (nested aggs already appended)
        if ts_min is not None:
            for r in results:
                if "start_time" not in r:
                    r["start_time"] = ts_min
                    r["end_time"] = ts_max
                    r["duration"] = ts_duration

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

    def _merge_stage_results(
        self,
        stage_results: Dict[str, List[Dict]],
        stages: List[Dict],
        output_mapping: Dict
    ) -> List[Dict[str, Any]]:
        """Merge multi-stage results into final output.

        对齐原则：后续 stage（聚合或原始文档）都按 join 键（默认
        src_ip）与主 stage 行对齐取值；同键多行取第一个非空值。
        原始文档 stage 以前不在 lookup 表里，映射字段（如攻击域名）
        直接变空——这是「日志有域名、界面不显示」的一个丢失点。
        键对不上的行（文档 IP 与攻击 IP 不同）不拿来冒充，宁可空。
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
            output_row = {}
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
                    if not value and (source_field in self.DOMAIN_FIELDS
                                      or "域名" in str(out_field)):
                        for row in matched:
                            for df in self.DOMAIN_FIELDS:
                                v = row.get(df)
                                if v not in (None, "", 0, "0"):
                                    value = v
                                    break
                            if value:
                                break
                else:
                    value = ""
                output_row[out_field] = value if value is not None else ""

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
                if not output_row.get("server_name"):
                    output_row["server_name"] = primary_domain
                if "攻击域名" in output_row and not output_row["攻击域名"]:
                    output_row["攻击域名"] = primary_domain
            if not output_row.get("server_name") and output_row.get("攻击域名"):
                output_row["server_name"] = output_row["攻击域名"]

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
