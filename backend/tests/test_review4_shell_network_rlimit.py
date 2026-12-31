"""第四轮评审 P1 Shell 私网 + P2 rlimit 独立异常。"""
import os
import resource

import pytest

from app.api import inspect as inspect_api
from app.api.inspect import _apply_rlimits, _run_script, _shell_network_status
from app.core.config import settings


@pytest.fixture(autouse=True)
def _cfg(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "SCRIPT_RUN_USER", "secscript-no-such-user")
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_ENABLED", True)
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_STRICT", False)
    monkeypatch.setattr(settings, "SCRIPT_BLOCK_PRIVATE_NETWORK", True)
    monkeypatch.setattr(settings, "SCRIPT_NETWORK_FIREWALL_MARKER",
                        str(tmp_path / "script-firewall.ok"))


def _fake_plan(monkeypatch, mode="sudo", uid=59999):
    plan = {"mode": mode, "user": "secscript", "uid": uid, "gid": uid,
            "warning": ""}
    monkeypatch.setattr(inspect_api, "_isolation_plan", lambda: plan)
    # sudo 执行路径在单测里不存在，降为同用户真跑 echo
    monkeypatch.setattr(inspect_api.shutil, "which", lambda name: None)
    return plan


def test_shell_strict_refused_without_firewall_marker(monkeypatch):
    _fake_plan(monkeypatch)
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_STRICT", True)
    result = _run_script("echo hi", lang="shell")
    assert result["exit_code"] == 1
    assert "hi" not in result["stdout"]
    assert "网络隔离未生效" in result["stderr"]
    assert result["isolation"] == "network-blocked"


def test_shell_degraded_warns_network_not_isolated(monkeypatch):
    result = _run_script("echo hi", lang="shell")
    assert result["exit_code"] == 0
    assert "hi" in result["stdout"]
    assert "[网络隔离告警]" in result["stderr"]
    assert result["network_isolation"] is False


def test_shell_status_enforced_with_marker(monkeypatch, tmp_path):
    plan = _fake_plan(monkeypatch)
    monkeypatch.setattr(inspect_api, "_current_boot_id", lambda: "boot-1")
    monkeypatch.setattr(inspect_api, "_current_netns_inode", lambda: 4242)
    marker = tmp_path / "script-firewall.ok"
    marker.write_text(
        "uid=59999 user=secscript chain=SECSCRIPT_OUT v4=ok v6=ok "
        f"boot_id=boot-1 netns=4242 rules_digest={'a' * 64}\n")
    assert _shell_network_status(plan)["enforced"] is True
    marker.write_text("uid=12345 user=other\n")
    assert _shell_network_status(plan)["enforced"] is False


def test_python_loopback_and_metadata_blocked():
    for url in ("http://127.0.0.1:9/", "http://169.254.169.254/latest/"):
        code = (
            "import urllib.request\n"
            "try:\n"
            f"    urllib.request.urlopen({url!r}, timeout=3)\n"
            "    print('REACHED')\n"
            "except Exception as exc:\n"
            "    print('BLOCKED', exc)\n")
        result = _run_script(code, lang="python")
        assert "REACHED" not in result["stdout"]
        assert "BLOCKED" in result["stdout"]


def test_rlimit_single_failure_others_still_applied(monkeypatch, tmp_path):
    applied = []
    real = resource.setrlimit

    def flaky(res, limits):
        if res == resource.RLIMIT_AS:
            raise OSError("simulated")
        applied.append(res)
        return real(res, limits)

    monkeypatch.setattr(inspect_api.resource, "setrlimit", flaky)
    status_path = str(tmp_path / "status.json")
    # 子进程里跑：rlimit 真应用会限住 pytest 本身（CPU 5s 杀全量）
    pid = os.fork()
    if pid == 0:
        _apply_rlimits([
        ("RLIMIT_AS", resource.RLIMIT_AS, 1 << 30, 1 << 30),
        ("RLIMIT_CPU", resource.RLIMIT_CPU, 5, 7),
        ("RLIMIT_NOFILE", resource.RLIMIT_NOFILE, 128, 128),
        ("RLIMIT_CORE", resource.RLIMIT_CORE, 0, 0),
        ], status_path=status_path, strict=False)
        os._exit(0)
    os.waitpid(pid, 0)
    import json as _json
    status = _json.load(open(status_path))
    assert status["RLIMIT_AS"].startswith("failed")
    assert status["RLIMIT_CPU"] == "ok"
    assert status["RLIMIT_NOFILE"] == "ok"
    assert os.path.exists(status_path)


def test_run_script_reports_resource_limits():
    result = _run_script("print('hi')", lang="python")
    assert result["exit_code"] == 0
    assert result["resource_limits"]["RLIMIT_CPU"] == "ok"
    assert result["resource_limits"]["RLIMIT_AS"] == "ok"


def test_firewall_script_covers_private_and_metadata():
    root = os.path.join(os.path.dirname(__file__), "..", "..")
    text = open(os.path.join(root, "scripts", "script-firewall.sh"),
                encoding="utf-8").read()
    for needle in ("--uid-owner", "127.0.0.0/8", "169.254.0.0/16",
                   "10.0.0.0/8", "192.168.0.0/16", "fe80::/10",
                   "script-firewall.ok"):
        assert needle in text
