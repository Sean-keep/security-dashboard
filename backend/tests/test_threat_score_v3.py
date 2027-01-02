"""Threat Score V3.0 单分：权重/未覆盖/重要性/普通200/等级阈值。"""
from datetime import timedelta

from app.services import whitelist_assets as wa
from app.utils.timezone import local_now

NOW = local_now().replace(hour=12, minute=0, second=0, microsecond=0)


def _raw(**over):
    r = {
        "count_today": 0, "count_history": 0, "count_24h": 0,
        "ips": set(), "sev_ips_today": {}, "sev_rank": -1,
        "last": None, "blocked": set(), "malicious_ips": set(),
        "pending": set(), "auto_eligible": True,
        "asset_level": "S3", "alert_inherit": 0.0, "alert_count": 0,
        "alert_peak_severity": "", "alert_truncated": False,
        "success_count": 0, "success_truncated": False,
        "history_daily": {},
    }
    r.update(over)
    return r


def _factors(t):
    return {f["name"]: f for f in t["factors"]}


def test_v3_weights_sum_100_and_intel_uncovered():
    t = wa._score_from_raw(_raw(count_today=2000), NOW)
    f = _factors(t)
    assert sum(x["max"] or 0 for x in t["factors"]) == 100
    assert f["当日攻击次数"]["max"] == 28
    assert f["近7天独立IP"]["max"] == 11
    assert f["攻击严重程度"]["max"] == 17
    assert f["最近攻击时间"]["max"] == 11
    assert f["攻击趋势（今日 vs 过去7天去峰日均）"]["max"] == 6
    assert f["未封堵风险"]["max"] == 11
    assert f["历史告警继承"]["max"] == 6
    assert f["目标资产重要性及影响"]["max"] == 5
    assert f["攻击响应辅助证据"]["max"] == 5
    intel = f["威胁情报可信度"]
    assert intel["value"] == "未覆盖"
    assert intel["score"] is None and intel["max"] is None
    assert t["score_version"] == "V3.0"
    assert t["intel_coverage"] == "未覆盖"
    # 单分：无综合分/乘数字段，score 与 threat_score 同值
    assert t["score"] == t["threat_score"] == t["sort_score"]
    assert "composite_score" not in t
    assert "importance_multiplier" not in t


def test_v3_segments_scaled():
    t = wa._score_from_raw(_raw(
        count_today=1278, ips={f"1.1.1.{i}" for i in range(7)},
        sev_ips_today={3: {"1.1.1.1"}, 2: {"1.1.1.2", "1.1.1.3"}},
        last=NOW - timedelta(minutes=5),
        malicious_ips={"1.1.1.1", "1.1.1.2"},
        blocked={"1.1.1.1"}, auto_eligible=False,
        alert_inherit=3.81, asset_level="S2",
        success_count=50), NOW)
    f = _factors(t)
    assert f["当日攻击次数"]["score"] == 28
    assert f["近7天独立IP"]["score"] == 8.8
    # critical×1 + high×2 = (8+4+4)*17/15=18.13，封顶17
    assert f["攻击严重程度"]["score"] == 17
    assert f["最近攻击时间"]["score"] == 11
    # 未封 50% -> 6.6，未开自动封堵最高一半 5.5
    assert f["未封堵风险"]["score"] == 5.5
    assert f["历史告警继承"]["score"] == 3.81
    assert f["目标资产重要性及影响"]["score"] == 4
    # 普通 200 本身 0 分
    assert f["攻击响应辅助证据"]["score"] == 0
    assert t["score"] == round(sum(
        x["score"] for x in t["factors"] if x["score"] is not None), 2)


def test_importance_no_attack_zero_and_levels_unchanged():
    t = wa._score_from_raw(_raw(asset_level="S1"), NOW)
    assert _factors(t)["目标资产重要性及影响"]["score"] == 0
    assert t["score"] == 0 and t["level"] == "低"
    # 等级阈值沿用既有：>=75 严重 / >=50 高 / >=25 中
    for inherit, level in [(6, "低")]:
        t = wa._score_from_raw(_raw(alert_inherit=inherit), NOW)
        assert t["level"] == level
    t = wa._score_from_raw(_raw(count_today=2000, last=NOW,
                                ips={f"2.2.2.{i}" for i in range(11)}), NOW)
    assert t["score"] >= 50 and t["level"] in ("高", "严重")


def test_severity_per_ip_highest_only():
    # 同一 IP 同时 critical+high 只计 critical
    t = wa._score_from_raw(_raw(
        count_today=10, sev_ips_today={3: {"1.1.1.1"}, 2: {"1.1.1.1"}}), NOW)
    assert _factors(t)["攻击严重程度"]["score"] == round(8 * 17 / 15, 2)
