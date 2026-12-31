"""第五轮评审：Python OS 网络隔离/CSRF same-site/资产校验/进程清理。"""
import os
import time

import pytest

from app.api import inspect as inspect_api
from app.api.inspect import _network_firewall_status, _run_script
from app.core.config import settings


@pytest.fixture(autouse=True)
def _cfg(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "SCRIPT_RUN_USER", "secscript-no-such-user")
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_ENABLED", True)
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_STRICT", False)
    monkeypatch.setattr(settings, "SCRIPT_BLOCK_PRIVATE_NETWORK", True)
    monkeypatch.setattr(settings, "SCRIPT_NETWORK_FIREWALL_MARKER",
                        str(tmp_path / "script-firewall.ok"))


def _fake_plan(monkeypatch, uid=59999):
    plan = {"mode": "sudo", "user": "secscript", "uid": uid, "gid": uid,
            "warning": ""}
    monkeypatch.setattr(inspect_api, "_isolation_plan", lambda: plan)
    monkeypatch.setattr(inspect_api.shutil, "which", lambda name: None)
    return plan


def test_python_strict_refused_without_firewall_marker(monkeypatch):
    _fake_plan(monkeypatch)
    monkeypatch.setattr(inspect_api, "_path_executable_by",
                        lambda *a: True)
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_STRICT", True)
    result = _run_script("print('hi')", lang="python")
    assert result["exit_code"] == 1
    assert "网络隔离未生效" in result["stderr"]


def test_marker_old_or_no_v6_not_enforced(monkeypatch, tmp_path):
    plan = _fake_plan(monkeypatch)
    monkeypatch.setattr(inspect_api, "_current_boot_id", lambda: "boot-1")
    monkeypatch.setattr(inspect_api, "_current_netns_inode", lambda: 4242)
    marker = tmp_path / "script-firewall.ok"
    marker.write_text("uid=59999 user=secscript\n")
    assert _network_firewall_status(plan)["enforced"] is False
    marker.write_text("uid=59999 chain=SECSCRIPT_OUT v4=ok\n")
    assert _network_firewall_status(plan)["enforced"] is False
    # 无 boot_id/netns/摘要的旧标记不再算生效（新鲜度绑定）
    marker.write_text("uid=59999 chain=SECSCRIPT_OUT v4=ok v6=disabled\n")
    assert _network_firewall_status(plan)["enforced"] is False
    marker.write_text(
        "uid=59999 chain=SECSCRIPT_OUT v4=ok v6=disabled "
        f"boot_id=boot-1 netns=4242 rules_digest={'b' * 64}\n")
    assert _network_firewall_status(plan)["enforced"] is True


def test_python_udp_sendto_private_blocked():
    # 安全筛查会拒 import socket 的用户脚本，这里直接执行守卫前言验证
    code = inspect_api._network_guard_preamble() + (
        "import socket\n"
        "s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        "try:\n"
        "    s.sendto(b'x', ('127.0.0.1', 9)); print('REACHED')\n"
        "except Exception as e:\n"
        "    print('BLOCKED', e)\n")
    import subprocess, sys
    out = subprocess.run([sys.executable, "-c", code],
                         capture_output=True, text=True, timeout=10)
    assert "BLOCKED" in out.stdout and "REACHED" not in out.stdout


def test_setsid_grandchild_cleaned_by_marker(tmp_path):
    import subprocess, sys
    marker = tmp_path / "alive.txt"
    env = dict(os.environ, SD_RUN_ID="testrun123")
    code = (
        "import os, time\n"
        "os.setsid()\n"
        "time.sleep(1)\n"
        f"open({str(marker)!r}, 'w').write('alive')\n")
    proc = subprocess.Popen([sys.executable, "-c", code], env=env)
    time.sleep(0.3)
    killed = inspect_api._kill_marked_processes("testrun123")
    proc.wait(timeout=5)
    time.sleep(1.2)
    assert killed >= 1
    assert not marker.exists()


def test_firewall_script_chain_and_ipv6():
    root = os.path.join(os.path.dirname(__file__), "..", "..")
    text = open(os.path.join(root, "scripts", "script-firewall.sh"),
                encoding="utf-8").read()
    for needle in ("SECSCRIPT_OUT", "-I OUTPUT 1", "v6=", "rm -f \"$MARKER\"",
                   "disable_ipv6"):
        assert needle in text


def _login(client):
    resp = client.post("/api/auth/login",
                       json={"username": "admin", "password": "AdminPass1"})
    assert resp.status_code == 200, resp.text


def test_csrf_same_site_subdomain_rejected(client):
    _login(client)
    resp = client.post(
        "/api/reports/inspection",
        json={"include_addresses": False, "include_monitoring": False},
        headers={"Origin": "https://evil.example.com",
                 "Host": "dashboard.example.com",
                 "Sec-Fetch-Site": "same-site"})
    assert resp.status_code == 403, resp.text


def test_asset_importance_update_validated(client, db_session):
    from app.models.asset import DomainAsset
    asset = DomainAsset(domain="example.com", importance="medium")
    db_session.add(asset); db_session.commit(); db_session.refresh(asset)
    _login(client)
    resp = client.put(f"/api/assets/{asset.id}",
                      json={"importance": "unknown"})
    assert resp.json()["code"] == 400, resp.text
    resp = client.put(f"/api/assets/{asset.id}",
                      json={"importance": "high"})
    assert resp.json()["code"] in (0, 200), resp.text
