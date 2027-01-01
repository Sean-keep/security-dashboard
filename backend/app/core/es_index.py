"""业务 ES 索引模式校验（深夜评审 P1-7）。

通用配置 es_index 此前只限字符集：``*``、``.security-*``、
``a-*,b-*`` 多索引都能存，view_raw_logs 随即能查全集群/
系统索引。现只允许单个业务索引模式：

- 小写字母/数字开头（ES 索引名本就小写；点开头是系统索引）；
- 只含 ``a-z0-9._-*``，无逗号（单模式）、无 ``**``；
- 第一个通配符前至少 3 个字母/数字字面量（``online*nginx*``、
  ``security-logs-*`` 合法；``*``、``a*``、``*-nginx`` 不合法，
  扩面过大）；
- 不以 ``.``/``-``/``_``/``+`` 开头，不含系统索引段
  （``.security``/``.kibana`` 等点段一律拒绝）。
"""
import re

_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._\-*]*$")


def validate_es_index_pattern(value: str) -> str | None:
    """返回拒绝原因，None = 合法业务索引模式。"""
    text = (value or "").strip()
    if not text:
        return "es_index 不能为空"
    if len(text) > 256:
        return "es_index 过长"
    if "," in text:
        return "es_index 只允许单个索引模式（不许逗号多索引）"
    if not _PATTERN.fullmatch(text):
        return ("es_index 只能是小写业务索引模式"
                "（字母/数字/._-*，不以 ./-/_ 开头）")
    if "**" in text:
        return "es_index 不允许连续通配符 **"
    if any(seg.startswith(".") for seg in text.split("-")) \
            or ".." in text or text.startswith("."):
        return "es_index 不允许系统索引（点开头段）"
    if "*" in text:
        prefix = text.split("*", 1)[0]
        literal = sum(ch.isalnum() for ch in prefix)
        if literal < 3:
            return ("es_index 通配符前至少要有 3 个字母/数字"
                    "（如 online*nginx*、security-logs-*），"
                    "不许 * / a* 这类全集群模式")
    return None
