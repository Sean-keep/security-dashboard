"""重叠时间窗计数水位（代码级评审 P1-12）。

规则每分钟跑、查询窗 5~10 分钟时，每轮拿到的 count 是**窗口总数**，
不是本轮新增。旧口径把窗口总数直接累加，同一批日志被计约
「窗口/间隔」次，台账/告警/威胁评分系统性虚高。

新口径（快照增量）：每行存上一轮窗口计数 ``last_window_count``，
本轮只累 ``max(0, count - 上轮快照)``。三种例外：

- ``disjoint``：本轮窗口内最早文档（start）晚于上轮最晚文档
  （prev_end），窗口内全是新文档，整窗计数都是增量；
- ``baseline``：存量行快照为 0 但已有历史（prev_end 非空），
  首轮只建基线不累加，避免升级后再虚加一整窗；
- ``full``：无窗口证据（原始文档/指标规则 count 语义不同），
  调用方不走本函数，保持原累加。

已知低估：攻击稳态持续、窗口滑动进出相抵时 count 不变，
增量算 0，真实新增被漏计。宁可低估不虚高，界面注明口径；
要精确需 ES 按水位时间二次查询，属大改不在本批。
"""
from __future__ import annotations


def window_delta(prev_snapshot, count, prev_end=None, window_start=None):
    """返回 (本轮增量, 模式)。count 为本轮窗口总数。"""
    count = max(0, int(count or 0))
    prev = int(prev_snapshot or 0)
    if prev <= 0 and prev_end is not None:
        return 0, "baseline"
    if window_start is not None and prev_end is not None \
            and window_start > prev_end:
        return count, "disjoint"
    delta = count - prev
    if delta > 0:
        return delta, "increment"
    return 0, "overlap_no_growth"
