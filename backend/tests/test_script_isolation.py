"""脚本隔离：专用用户降权、限额、超时杀进程组、最小 env、网络拦截。"""
import os

import pytest

from app.api import inspect as inspect_api
from app.api.inspect import _isolation_plan, _run_script, _scrubbed_env
from app.core.config import settings


@pytest.fixture(autouse=True)
def _no_isolation_user(monkeypatch):
    # 默认让隔离降级（用户不存在），单测不依赖宿主机建了 secscript；
    # 需要真降权的用例单独 mock。显式 false = 已确认降级风险
    # （生产默认拒绝，晚评审 P1-4）；拒绝路径单独打开测。
    monkeypatch.setattr(settings, "SCRIPT_RUN_USER", "secscript-no-such-user")
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_ENABLED", True)
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_STRICT", False)


def test_degraded_isolation_warns_loudly():
    plan = _isolation_plan()
    assert plan["mode"] == "degraded"
    assert "不存在" in plan["warning"]
    result = _run_script("print('hi')", lang="python")
    assert result["exit_code"] == 0
    assert "hi" in result["stdout"]
    assert "[隔离告警]" in result["stderr"]
    assert "未隔离" in result["stderr"]
    # 降级原因、风险确认来源与修法页面可见，不只留日志
    assert "secscript" in result["stderr"]
    assert "SCRIPT_ISOLATION_STRICT=false" in result["stderr"]
    assert "降级执行风险确认" in result["stderr"]
    assert result["isolation"] == "degraded"


def test_isolation_strict_refuses_when_enabled(monkeypatch):
    """隔离用户不存在 + STRICT 开启：拒绝执行，不降级同用户。"""
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_STRICT", True)
    result = _run_script("print('hi')", lang="python")
    assert result["exit_code"] == 1
    assert "hi" not in result["stdout"]
    assert "拒绝执行" in result["stderr"]
    assert "默认拒绝" in result["stderr"]
    assert "降级执行风险确认" in result["stderr"]
    assert "不存在" in result["stderr"]
    assert result["isolation"] == "degraded-blocked"
    # shell 同样拒绝
    result = _run_script("echo hi", lang="shell")
    assert result["exit_code"] == 1
    assert "hi" not in result["stdout"]


def test_isolation_strict_sudo_failure_refuses(monkeypatch):
    """用户存在但 sudo 降权失败（用户实报场景）：STRICT 开启时拒绝。"""
    import pwd as pwd_mod

    fake_pw = pwd_mod.struct_passwd(
        ("secscript", "x", 59999, 59999, "", "/nonexistent", "/usr/sbin/nologin"))
    monkeypatch.setattr(settings, "SCRIPT_RUN_USER", "secscript")
    monkeypatch.setattr(inspect_api.pwd, "getpwnam", lambda user: fake_pw)
    monkeypatch.setattr(inspect_api.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(inspect_api, "_sudo_can_drop", lambda user: False)
    plan = _isolation_plan()
    assert plan["mode"] == "degraded"
    assert "sudo" in plan["warning"]
    # 显式 false 已确认风险：降级照常执行，告警明说原因
    result = _run_script("print('hi')", lang="python")
    assert result["exit_code"] == 0
    assert "hi" in result["stdout"]
    assert "[隔离告警]" in result["stderr"]
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_STRICT", True)
    result = _run_script("print('hi')", lang="python")
    assert result["exit_code"] == 1
    assert "hi" not in result["stdout"]
    assert "拒绝执行" in result["stderr"]


def test_isolation_strict_empty_user_refuses(monkeypatch):
    monkeypatch.setattr(settings, "SCRIPT_RUN_USER", "")
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_STRICT", True)
    result = _run_script("print('hi')", lang="python")
    assert result["exit_code"] == 1
    assert "SCRIPT_RUN_USER 为空" in result["stderr"]


def test_isolation_disabled_warns_explicitly(monkeypatch):
    # 隔离显式关闭也是未隔离以平台用户执行，结果必须明示（晚评审
    # P1-4：降级不许静默），结构化字段同样标 degraded。
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_ENABLED", False)
    assert _isolation_plan()["mode"] == "disabled"
    result = _run_script("print('hi')", lang="python")
    assert result["exit_code"] == 0
    assert "[隔离告警]" in result["stderr"]
    assert "未隔离" in result["stderr"]
    assert result["isolation_degraded"] is True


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
