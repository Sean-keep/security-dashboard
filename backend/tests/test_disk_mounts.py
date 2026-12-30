"""系统监控磁盘：全部真实挂载点，不再写死 / 与 /data/logs。"""
import io
import json
import re
import urllib.parse

import app.api.inspect as insp
from tests.conftest import login_headers


def test_disk_expr_all_mounts_filtered():
    expr = insp.DISK_PERCENT_EXPR
    # 一条查询按 instance+mountpoint 聚合全部挂载点
    assert expr.startswith("max by (instance, mountpoint, device)")
    assert 'mountpoint="/"' not in expr
    assert "/data/logs" not in expr
    # 伪文件系统与系统路径过滤
    for fstype in ("tmpfs", "overlay", "squashfs", "devtmpfs", "proc", "sysfs"):
        assert fstype in insp.DISK_FSTYPE_EXCLUDE
    assert 'fstype!~"' in expr
    assert 'mountpoint!~"' in expr
    for path in ("proc", "sys", "dev", "run", "/var/lib/docker", "/snap"):
        assert path in insp.DISK_MOUNTPOINT_EXCLUDE
    # /boot 引导分区不监控（含 /boot/efi）；PromQL 正则全锚定，
    # 用 fullmatch 复现：/boot、/boot/efi 被排除，/data、/ 保留
    pat = insp.DISK_MOUNTPOINT_EXCLUDE
    assert re.fullmatch(pat, "/boot")
    assert re.fullmatch(pat, "/boot/efi")
    assert not re.fullmatch(pat, "/data")
    assert not re.fullmatch(pat, "/")
    assert not re.fullmatch(pat, "/bootx")
    # avail 口径对齐 df
    assert "node_filesystem_avail_bytes" in expr
    assert "node_filesystem_free_bytes" not in expr


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _factory(captured, responder):
    def _urlopen(req, timeout=5, context=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        query = qs.get("query", [""])[0]
        if not query and req.data:
            query = urllib.parse.parse_qs(req.data.decode()).get("query", [""])[0]
        captured.append(query)
        return _Resp(json.dumps(responder(query)).encode())
    return _urlopen


def test_compute_server_metrics_all_mounts(db_session, monkeypatch):
    monkeypatch.setattr(insp, "_discover_prometheus",
                        lambda db: ("http://prom:9090", "uid-1", None))
    captured = []

    def responder(query):
        if "node_cpu" in query:
            result = [{"metric": {"instance": "web-01"},
                       "values": [[1000, "70"], [1060, "70"]]}]
        elif "node_memory" in query:
            result = [{"metric": {"instance": "web-01"},
                       "values": [[1000, "50"], [1060, "50"]]}]
        else:
            # Prometheus 已按表达式过滤伪 fs 并 max 去重：三块真实盘
            result = [
                {"metric": {"instance": "web-01", "mountpoint": "/data", "device": "/dev/sdb1"},
                 "values": [[1000, "90"], [1060, "92"]]},
                {"metric": {"instance": "web-01", "mountpoint": "/", "device": "/dev/root"},
                 "values": [[1000, "60"], [1060, "60"]]},
                {"metric": {"instance": "web-01", "mountpoint": "/home", "device": "/dev/sdc1"},
                 "values": [[1000, "30"], [1060, "34"]]},
            ]
        return {"data": {"result": result}}

    monkeypatch.setattr(insp.urllib.request, "urlopen",
                        _factory(captured, responder))
    servers, _url, err = insp._compute_server_metrics(db_session, 2000, 3600)
    assert err is None
    disks = servers[0]["disks"]
    # / 第一，其余按用量降序；/data 数据盘不再缺失
    assert [d["mountpoint"] for d in disks] == ["/", "/data", "/home"]
    assert disks[1]["avg"] == 91.0 and disks[1]["peak"] == 92.0
    assert len(disks[1]["series"]) == 2
    # 磁盘只发一条查询
    assert len([q for q in captured if "node_filesystem" in q]) == 1


def test_prometheus_metrics_disk_fullest_mount(client, admin_user, monkeypatch):
    captured = []

    def responder(query):
        if "node_cpu" in query:
            result = [{"metric": {}, "value": [1000, "70"]}]
        elif "node_memory" in query:
            result = [{"metric": {}, "value": [1000, "50"]}]
        else:
            result = [
                {"metric": {"instance": "web-01", "mountpoint": "/"},
                 "value": [1000, "60"]},
                {"metric": {"instance": "web-01", "mountpoint": "/data", "device": "/dev/sdb1"},
                 "value": [1000, "93"]},
            ]
        return {"data": {"result": result}}

    monkeypatch.setattr(insp.urllib.request, "urlopen",
                        _factory(captured, responder))
    h = login_headers(client, "admin", "AdminPass1")
    data = client.get("/api/inspect/prometheus-metrics", headers=h).json()["data"]
    # 瞬时口径取最满挂载，不被 / 的 60 稀释
    assert data["disk"] == {"avg": 93.0, "peak": 93.0}
    assert [d["mountpoint"] for d in data["disks"]] == ["/data", "/"]


def test_compute_server_metrics_dedupes_bind_mount_by_device(db_session, monkeypatch):
    """用户机器口径：/ 与 /www/python 同 /dev/root，/data/logs 独立盘。

    /www/python 是 bind mount/容器卷挂载，node_exporter 能看到但
    df -h 折叠；去重后只剩 / 与 /data/logs 两块。/boot 由表达式
    过滤（见 test_disk_expr_all_mounts_filtered 的正则断言）。
    """
    monkeypatch.setattr(insp, "_discover_prometheus",
                        lambda db: ("http://prom:9090", "uid-1", None))

    def responder(query):
        if "node_cpu" in query or "node_memory" in query:
            result = [{"metric": {"instance": "aaPanel"},
                       "values": [[1000, "50"], [1060, "50"]]}]
        else:
            result = [
                {"metric": {"instance": "aaPanel", "mountpoint": "/www/python",
                            "device": "/dev/root"},
                 "values": [[1000, "74"], [1060, "74"]]},
                {"metric": {"instance": "aaPanel", "mountpoint": "/",
                            "device": "/dev/root"},
                 "values": [[1000, "74"], [1060, "74"]]},
                {"metric": {"instance": "aaPanel", "mountpoint": "/data/logs",
                            "device": "/dev/sdb1"},
                 "values": [[1000, "3"], [1060, "3"]]},
            ]
        return {"data": {"result": result}}

    monkeypatch.setattr(insp.urllib.request, "urlopen",
                        _factory([], responder))
    servers, _url, err = insp._compute_server_metrics(db_session, 2000, 3600)
    assert err is None
    disks = servers[0]["disks"]
    assert [d["mountpoint"] for d in disks] == ["/", "/data/logs"]
    assert [d["device"] for d in disks] == ["/dev/root", "/dev/sdb1"]
    assert disks[0]["avg"] == 74.0 and len(disks[0]["series"]) == 2
