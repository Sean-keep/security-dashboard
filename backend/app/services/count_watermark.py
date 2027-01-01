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


def get_watermark(db, scope, entity_key, rule_key):
    """取 (snapshot, prev_end)；无记录返回 (None, None)。

    None 与 0 区分：从未见过该规则（首轮可全额/建基线由调用方
    按实体行是否存在判定）vs 见过且快照为 0。
    """
    if not rule_key:
        return None, None
    from app.models.count_watermark import CountWatermark
    row = (db.query(CountWatermark)
           .filter(CountWatermark.scope == scope,
                   CountWatermark.entity_key == entity_key,
                   CountWatermark.rule_key == rule_key).first())
    if row is None:
        return None, None
    return int(row.snapshot or 0), row.prev_end


def set_watermark(db, scope, entity_key, rule_key, snapshot,
                  prev_end=None):
    """推进水位（upsert）。降级轮次调用方不要调本函数（P1-8）：
    部分计数推进快照后，下一轮健康计数与之相减会漏计/虚高。"""
    if not rule_key:
        return
    from sqlalchemy.exc import IntegrityError

    from app.models.count_watermark import CountWatermark
    row = (db.query(CountWatermark)
           .filter(CountWatermark.scope == scope,
                   CountWatermark.entity_key == entity_key,
                   CountWatermark.rule_key == rule_key).first())
    if row is None:
        row = CountWatermark(
            scope=scope, entity_key=entity_key, rule_key=rule_key,
            snapshot=max(int(snapshot or 0), 0), prev_end=prev_end)
        try:
            with db.begin_nested():
                db.add(row)
                db.flush()
            return
        except IntegrityError:
            row = (db.query(CountWatermark)
                   .filter(CountWatermark.scope == scope,
                           CountWatermark.entity_key == entity_key,
                           CountWatermark.rule_key == rule_key).first())
            if row is None:
                return
    row.snapshot = max(int(snapshot or 0), 0)
    if prev_end is not None and (row.prev_end is None
                                 or prev_end > row.prev_end):
        row.prev_end = prev_end


def get_watermark_or_legacy(db, scope, entity_key, rule_key,
                            legacy_snapshot, legacy_prev_end=None):
    """取本规则水位；升级种子：实体尚无任何规则水位且旧行
    last_window_count 有值时，把旧快照作本规则首轮基线
    （跨零点首窗只记增量不丢）。已有其他规则水位时不认
    旧快照——那是别的规则的，认了就串扰（夜评 P1-8）。"""
    snap, prev_end = get_watermark(db, scope, entity_key, rule_key)
    if snap is not None:
        return snap, prev_end
    if legacy_snapshot and int(legacy_snapshot) > 0:
        from app.models.count_watermark import CountWatermark
        any_row = (db.query(CountWatermark.id)
                   .filter(CountWatermark.scope == scope,
                           CountWatermark.entity_key == entity_key)
                   .first())
        if any_row is None:
            return int(legacy_snapshot), legacy_prev_end
    return None, None
