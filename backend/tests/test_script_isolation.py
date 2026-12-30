"""脚本隔离：专用用户降权、限额、超时杀进程组、最小 env、网络拦截。"""
import os

import pytest

from app.api import inspect as inspect_api
from app.api.inspect import _isolation_plan, _run_script, _scrubbed_env
from app.core.config import settings


@pytest.fixture(autouse=True)
def _no_isolation_user(monkeypatch):
    # 默认让隔离降级（用户不存在），单测不依赖宿主机建了 secscript；
    # 需要真降权的用例单独 mock。
    monkeypatch.setattr(settings, "SCRIPT_RUN_USER", "secscript-no-such-user")
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_ENABLED", True)


def test_degraded_isolation_warns_loudly():
    plan = _isolation_plan()
    assert plan["mode"] == "degraded"
    assert "不存在" in plan["warning"]
    result = _run_script("print('hi')", lang="python")
    assert result["exit_code"] == 0
    assert "hi" in result["stdout"]
    assert "[隔离告警]" in result["stderr"]
    assert result["isolation"] == "degraded"


def test_isolation_disabled_no_warning(monkeypatch):
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_ENABLED", False)
    assert _isolation_plan()["mode"] == "disabled"
    result = _run_script("print('hi')", lang="python")
    assert result["exit_code"] == 0
    assert "隔离告警" not in result["stderr"]


def test_env_has_no_platform_secrets(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "super-secret")
    monkeypatch.setenv("MYSQL_PASSWORD", "super-db")
    monkeypatch.setenv("DATABASE_URL", "mysql://x")
    code = (
        "import json\n"
        # environ 经 pathlib/os 读不到（os 被筛查拦），用 print 探针：
        # 这里直接验证 _scrubbed_env 本身
        "print('ok')\n"
    )
    env = _scrubbed_env({"SMS_API_KEY": "gw"}, workdir="/tmp/wd")
    assert "SECRET_KEY" not in env
    assert "MYSQL_PASSWORD" not in env
    assert "DATABASE_URL" not in env
    assert env["HOME"] == "/tmp/wd"
    assert env["TMPDIR"] == "/tmp/wd"
    assert env["SMS_API_KEY"] == "gw"
    result = _run_script(code, lang="python", env={"SMS_API_KEY": "gw"})
    assert result["exit_code"] == 0
    assert "super-secret" not in result["stdout"]


def test_timeout_kills_process_group():
    result = _run_script(
        "import time\ntime.sleep(30)\n", lang="python", timeout=1)
    assert result["exit_code"] == 124
    assert "超时" in result["stderr"]


def test_output_capped(monkeypatch):
    monkeypatch.setattr(settings, "SCRIPT_MAX_OUTPUT_BYTES", 1024)
    result = _run_script("print('x' * 100000)", lang="python")
    assert len(result["stdout"]) < 3000
    assert "已截断" in result["stdout"]


def test_memory_limit_enforced(monkeypatch):
    monkeypatch.setattr(settings, "SCRIPT_MEMORY_LIMIT_MB", 128)
    result = _run_script(
        "data = bytearray(600 * 1024 * 1024)\nprint(len(data))",
        lang="python")
    assert result["exit_code"] != 0


def test_file_size_limit_enforced(monkeypatch):
    monkeypatch.setattr(settings, "SCRIPT_FILE_SIZE_LIMIT_MB", 1)
    result = _run_script(
        "from pathlib import Path\n"
        "Path('big.bin').write_bytes(b'x' * (8 * 1024 * 1024))\n"
        "print('done')",
        lang="python")
    assert result["exit_code"] != 0 or "done" not in result["stdout"]


def test_workdir_is_throwaway_home():
    result = _run_script(
        "from pathlib import Path\n"
        "print(Path.cwd())\n"
        "Path('marker.txt').write_text('x')\n"
        "print(Path('marker.txt').exists())",
        lang="python")
    assert result["exit_code"] == 0
    lines = result["stdout"].strip().splitlines()
    assert "sdrun-" in lines[0]
    assert lines[1] == "True"
    # 临时目录已清理
    assert not os.path.exists(lines[0])


def test_private_network_blocked():
    # requests/urllib 连元数据地址应被守卫拒绝（不真发包）
    code = (
        "import urllib.request\n"
        "try:\n"
        "    urllib.request.urlopen('http://169.254.169.254/latest/', timeout=3)\n"
        "    print('REACHED')\n"
        "except Exception as exc:\n"
        "    print('BLOCKED', exc)\n"
    )
    result = _run_script(code, lang="python")
    assert "REACHED" not in result["stdout"]
    assert "BLOCKED" in result["stdout"]


def test_private_network_allowlist(monkeypatch):
    monkeypatch.setattr(settings, "SCRIPT_NETWORK_ALLOWLIST", "127.0.0.1")
    preamble = inspect_api._network_guard_preamble()
    assert "127.0.0.1" in preamble


def test_setuid_plan_when_root_and_user_exists(monkeypatch):
    import pwd as pwd_mod

    class _Pw:
        pw_uid = 99991
        pw_gid = 99991

    monkeypatch.setattr(settings, "SCRIPT_RUN_USER", "secscript")
    monkeypatch.setattr(pwd_mod, "getpwnam", lambda name: _Pw())
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    plan = _isolation_plan()
    assert plan["mode"] == "setuid"
    assert plan["uid"] == 99991


def test_sudo_plan_when_non_root(monkeypatch):
    import pwd as pwd_mod

    class _Pw:
        pw_uid = 99991
        pw_gid = 99991

    monkeypatch.setattr(settings, "SCRIPT_RUN_USER", "secscript")
    monkeypatch.setattr(pwd_mod, "getpwnam", lambda name: _Pw())
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(inspect_api, "_sudo_can_drop", lambda user: True)
    assert _isolation_plan()["mode"] == "sudo"
    monkeypatch.setattr(inspect_api, "_sudo_can_drop", lambda user: False)
    plan = _isolation_plan()
    assert plan["mode"] == "degraded"
    assert "sudo" in plan["warning"]
