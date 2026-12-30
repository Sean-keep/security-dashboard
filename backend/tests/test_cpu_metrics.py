"""系统监控 CPU% 口径回归。

旧表达式 avg by (instance) (rate(node_cpu_seconds_total{mode!="idle"}[5m]))
分母是「核数 × 非 idle mode 数」：2 核、每核 busy 70%（idle rate 0.3，
7 个非 idle mode 合计 rate 0.7）时，avg = 0.7/7 = 0.1，显示 10%。
正确口径 100*(1-avg(rate{mode="idle"})) = 70%。
"""
import io
import json
import urllib.parse

import app.api.inspect as insp
from tests.conftest import login_headers


def test_cpu_expr_uses_idle_only():
    assert 'mode="idle"' in insp.CPU_PERCENT_EXPR
    assert 'mode!="idle"' not in insp.CPU_PERCENT_EXPR
    assert "avg by (instance)" in insp.CPU_PERCENT_EXPR
    # 数学核对：2 核 idle rate 均为 0.3 -> 70%；旧口径 10%
    assert 100 * (1 - (0.3 + 0.3) / 2) == 70.0
    assert round((0.7 / 7) * 100) == 10


def test_clamp_percent():
    assert insp._clamp_percent(104.5) == 100.0
    assert insp._clamp_percent(-1.2) == 0.0
    assert insp._clamp_percent(0) == 0.0
    assert insp._clamp_percent(None) is None


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _fake_urlopen_factory(captured, responder):
    def _urlopen(req, timeout=5, context=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        query = qs.get("query", [""])[0]
        if not query and req.data:
            query = urllib.parse.parse_qs(req.data.decode()).get("query", [""])[0]
        captured.append(query)
        return _Resp(json.dumps(responder(query)).encode())
    return _urlopen


def test_compute_server_metrics_cpu_70_not_10(db_session, monkeypatch):
    monkeypatch.setattr(insp, "_discover_prometheus",
                        lambda db: ("http://prom:9090", "uid-1", None))
    captured = []

    def responder(query):
        # Prometheus 已按表达式聚合：cpu 一台一条，值为正确口径 70
        if "node_cpu" in query:
            values = [[1000, "70"], [1060, "104.5"]]
        elif "node_memory" in query:
            values = [[1000, "50"], [1060, "52"]]
        else:
            values = [[1000, "60"], [1060, "60"]]
        metric = {"instance": "web-01"}
        if "node_filesystem" in query:
            metric["mountpoint"] = "/"
        result = [{"metric": metric, "values": values}]
        return {"data": {"result": result}}

    monkeypatch.setattr(insp.urllib.request, "urlopen",
                        _fake_urlopen_factory(captured, responder))
    servers, _url, err = insp._compute_server_metrics(db_session, 2000, 3600)
    assert err is None
    assert len(servers) == 1
    # 104.5 钳到 100，avg=(70+100)/2
    assert servers[0]["cpu"] == {"avg": 85.0, "peak": 100.0}
    assert servers[0]["cpu_series"][0]["value"] == 70.0
    assert servers[0]["memory"] == {"avg": 51.0, "peak": 52.0}
    cpu_queries = [q for q in captured if "node_cpu" in q]
    assert cpu_queries == [insp.CPU_PERCENT_EXPR]
    # memory/disk 也按 instance 聚合，避免重复 series 叠点
    assert any("avg by (instance)" in q for q in captured if "node_memory" in q)
    assert any("max by (instance, mountpoint, device)" in q for q in captured if "node_filesystem" in q)


def test_prometheus_metrics_instant_aggregates(client, admin_user, monkeypatch):
    captured = []

    def responder(query):
        # 聚合后全局一条：cpu 70 / mem 50 / disk 60
        val = "70" if "node_cpu" in query else "50" if "node_memory" in query else "60"
        return {"data": {"result": [{"metric": {}, "value": [1000, val]}]}}

    monkeypatch.setattr(insp.urllib.request, "urlopen",
                        _fake_urlopen_factory(captured, responder))
    h = login_headers(client, "admin", "AdminPass1")
    resp = client.get("/api/inspect/prometheus-metrics", headers=h)
    data = resp.json()["data"]
    assert data["cpu"] == {"avg": 70.0, "peak": 70.0}
    assert data["memory"] == {"avg": 50.0, "peak": 50.0}
    assert data["disk"] == {"avg": 60.0, "peak": 60.0}
    # cpu/mem 先按 instance 聚合再 avg 全局；磁盘一条查询出全部挂载点取最满
    assert len(captured) == 3
    assert all("by (instance" in q for q in captured)
    assert not any('mode!="idle"' in q for q in captured)


def test_memory_disk_expr_caliber():
    # 内存：(Total-Available)/Total，与 free/Grafana 常用口径一致
    assert "node_memory_MemAvailable_bytes" in insp.MEM_PERCENT_EXPR
    assert "avg by (instance)" in insp.MEM_PERCENT_EXPR
    # 磁盘：avail 口径对齐 df Use%，max by (instance) 去重多 device series
    disk = insp.DISK_PERCENT_EXPR
    assert "node_filesystem_avail_bytes" in disk
    assert "node_filesystem_free_bytes" not in disk
    assert disk.startswith("max by (instance, mountpoint, device)")


def test_prometheus_metrics_multi_instance_not_misaligned(client, admin_user, monkeypatch):
    """多 instance 时分子分母不能各取 vals[0] 错位：查询本身聚合。"""
    captured = []

    def responder(query):
        # Prometheus 侧 avg 两台：cpu (70+30)/2=50，mem (80+40)/2=60，disk (90+30)/2=60
        val = "50" if "node_cpu" in query else "60"
        return {"data": {"result": [{"metric": {}, "value": [1000, val]}]}}

    monkeypatch.setattr(insp.urllib.request, "urlopen",
                        _fake_urlopen_factory(captured, responder))
    h = login_headers(client, "admin", "AdminPass1")
    data = client.get("/api/inspect/prometheus-metrics", headers=h).json()["data"]
    assert data["cpu"]["avg"] == 50.0
    assert data["memory"]["avg"] == 60.0
    assert data["disk"]["avg"] == 60.0
    # 每条查询都是完整百分比表达式（分子分母同 series 内算完再聚合），
    # 不存在 mem_used/mem_total 分开取第一条的错位路径
    assert all("by (instance" in q for q in captured)


def test_grafana_metrics_30m_range(client, admin_user, monkeypatch):
    insp._METRICS_CACHE.clear()
    seen = {}
    monkeypatch.setattr(insp, "_discover_prometheus",
                        lambda db: ("http://prom:9090", "uid-1", None))

    def _compute(db, now, seconds):
        seen["seconds"] = seconds
        return [{"instance": "web-01", "cpu": {"avg": 70.0, "peak": 80.0},
                 "memory": {"avg": 50.0, "peak": 55.0}, "disks": [],
                 "cpu_series": [], "memory_series": []}], "http://prom:9090", None

    monkeypatch.setattr(insp, "_compute_server_metrics", _compute)
    h = login_headers(client, "admin", "AdminPass1")
    resp = client.get("/api/inspect/grafana-metrics?time_range=30m", headers=h)
    assert resp.status_code == 200
    assert seen["seconds"] == 1800
    assert resp.json()["data"]["time_range"] == "最近 30 分钟"
    insp._METRICS_CACHE.clear()
