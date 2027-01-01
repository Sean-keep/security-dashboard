"""代码级评审第二批：隔离与权限旁路（P1-7..11）。

- probe/pip 走隔离降权（secscript），pip 装脚本专用 venv
- operate 标白名单需 block_ip + 审计
- 脚本源码/凭据不经 argv（stdin bootstrap）
- 防火墙标记新鲜度（boot_id/netns/摘要）
- cgroup scope 不可用自动回退并明示
"""
import io
import json
import subprocess
import sys

import pytest

from app.api import inspect as inspect_api
from app.api.inspect import _network_firewall_status, _probe_python, _run_script
from app.core.config import settings
from tests.conftest import login_headers


@pytest.fixture(autouse=True)
def _cfg(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "SCRIPT_RUN_USER", "secscript-no-such-user")
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_ENABLED", True)
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_STRICT", False)
    monkeypatch.setattr(settings, "SCRIPT_BLOCK_PRIVATE_NETWORK", True)
    monkeypatch.setattr(settings, "SCRIPT_NETWORK_FIREWALL_MARKER",
                        str(tmp_path / "script-firewall.ok"))
    monkeypatch.setattr(settings, "SCRIPT_PIP_VENV_DIR",
                        str(tmp_path / "script-venv"))
    inspect_api._cgroup_probe_cache.clear()
    yield
    inspect_api._cgroup_probe_cache.clear()


def _sudo_plan(monkeypatch, uid=59999):
    plan = {"mode": "sudo", "user": "secscript", "uid": uid, "gid": uid,
            "warning": ""}
    monkeypatch.setattr(inspect_api, "_isolation_plan", lambda: plan)
    monkeypatch.setattr(inspect_api, "_path_executable_by",
                        lambda *a: True)
    return plan


class _Result:
    def __init__(self, returncode=0, stdout=b"", stderr=b""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class _FakeProc:
    """_run_isolated 改 Popen 有界捕获后的管道替身。"""
    pid = 424243

    def __init__(self, stdout=b"", stderr=b""):
        self.stdout = io.BytesIO(stdout)
        self.stderr = io.BytesIO(stderr)
        self.stdin = io.BytesIO()

    def wait(self, timeout=None):
        return 0

    def kill(self):
        pass


# ── P1-7 probe 隔离 ──────────────────────────────────────────────────

def test_probe_runs_as_isolation_user(monkeypatch):
    _sudo_plan(monkeypatch)
    calls = {}

    def fake_popen(cmd, **kwargs):
        calls["cmd"] = cmd
        payload = json.dumps({"version": "3.12.0", "is_venv": False,
                              "has_pip": True})
        return _FakeProc(stdout=f"SDPROBE {payload}\n".encode())

    monkeypatch.setattr(inspect_api.subprocess, "Popen", fake_popen)
    # 残留清理 helper 走 subprocess.run，不覆盖主命令捕获
    monkeypatch.setattr(
        inspect_api.subprocess, "run",
        lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, b"", b""))
    info = _probe_python(sys.executable)
    assert info["ok"] is True
    assert info["isolation"] == "sudo"
    cmd = calls["cmd"]
    # sudo -n -u secscript -- env -i <基础环境> <path> -I -B -c ...
    assert cmd[1:5] == ["-n", "-u", "secscript", "--"]
    assert "env" in cmd[5]
    assert cmd[6] == "-i"
    assert sys.executable in cmd


def test_probe_strict_degraded_refused_without_exec(monkeypatch):
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_STRICT", True)
    called = []
    monkeypatch.setattr(inspect_api.subprocess, "run",
                        lambda *a, **k: called.append(a))
    info = _probe_python(sys.executable)
    assert info["ok"] is False
    assert "拒绝" in info["error"]
    assert called == []


# ── P1-7 pip 隔离 + 脚本 venv ────────────────────────────────────────

def test_pip_install_as_isolation_user_into_script_venv(
        client, monkeypatch, db_session):
    _sudo_plan(monkeypatch)
    monkeypatch.setattr(settings, "PIP_ALLOWED_PACKAGES", "requests")
    monkeypatch.setattr(
        inspect_api, "_ensure_script_venv",
        lambda plan, db=None: ("/data/script-venv/bin/python", ""))
    calls = {}

    def fake_popen(cmd, **kwargs):
        calls["cmd"] = cmd
        calls["env"] = kwargs.get("env") or {}
        return _FakeProc()

    monkeypatch.setattr(inspect_api.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(
        inspect_api.subprocess, "run",
        lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, b"", b""))
    h = login_headers(client)
    resp = client.post("/api/inspect/pip-install",
                       json={"package": "requests==2.32.0"}, headers=h)
    assert resp.json()["code"] == 200, resp.json()
    assert resp.json()["data"]["target"] == "script-venv"
    assert resp.json()["data"]["isolation"] == "sudo"
    cmd = calls["cmd"]
    assert cmd[1:5] == ["-n", "-u", "secscript", "--"]
    assert "/data/script-venv/bin/python" in cmd
    assert "requests==2.32.0" in cmd
    # pip 的 HOME/TMPDIR 落脚本 venv，不写平台 HOME
    assert calls["env"]["HOME"].endswith("script-venv")

    from app.models.operation_log import OperationLog
    rows = db_session.query(OperationLog).filter(
        OperationLog.action == "pip安装").all()
    assert any("target=script-venv" in (r.detail or "") for r in rows)


def test_pip_list_isolated_without_venv_is_explicit(client, monkeypatch):
    _sudo_plan(monkeypatch)
    monkeypatch.setattr(inspect_api, "_script_venv_ready", lambda: False)
    called = []
    monkeypatch.setattr(inspect_api.subprocess, "run",
                        lambda *a, **k: called.append(a))
    h = login_headers(client)
    resp = client.get("/api/inspect/pip-packages", headers=h)
    assert resp.json()["code"] == 200
    assert resp.json()["data"] == []
    assert "尚未创建" in resp.json()["msg"]
    assert called == []


def test_pip_strict_degraded_refused(client, monkeypatch):
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_STRICT", True)
    monkeypatch.setattr(settings, "PIP_ALLOWED_PACKAGES", "requests")
    called = []
    monkeypatch.setattr(inspect_api.subprocess, "run",
                        lambda *a, **k: called.append(a))
    h = login_headers(client)
    resp = client.post("/api/inspect/pip-install",
                       json={"package": "requests==2.32.0"}, headers=h)
    assert resp.json()["code"] == 400
    assert "拒绝" in resp.json()["msg"]
    assert called == []


def test_ensure_script_venv_unwritable_dir_explicit(monkeypatch, tmp_path):
    plan = {"mode": "sudo", "user": "secscript", "uid": 59999,
            "gid": 59999, "warning": ""}
    monkeypatch.setattr(settings, "SCRIPT_PIP_VENV_DIR",
                        str(tmp_path / "script-venv"))
    python, error = inspect_api._ensure_script_venv(plan)
    assert python == ""
    assert "不可写" in error
    assert "重跑部署脚本" in error


def test_script_imports_from_script_venv(monkeypatch, tmp_path):
    site = (tmp_path / "script-venv" / "lib"
            / f"python{sys.version_info.major}.{sys.version_info.minor}"
            / "site-packages")
    pkg = site / "sdtestpkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("VALUE = 'from-script-venv'\n")
    (tmp_path / "script-venv" / "pyvenv.cfg").write_text("home = /usr\n")
    result = _run_script(
        "import sdtestpkg\nprint(sdtestpkg.VALUE)", lang="python")
    assert result["exit_code"] == 0, result
    assert "from-script-venv" in result["stdout"]


# ── P1-8 operate 标白名单需 block_ip + 审计 ─────────────────────────

def _create_addr(client, h, ip, status="active"):
    return client.post(
        "/api/addresses",
        json={"ip_address": ip, "country": "中国", "status": status},
        headers=h)


def test_operate_cannot_mark_whitelist(client, operator_user, db_session):
    op_h = login_headers(client, "operator", "OperPass1")
    # operate 建普通地址照常
    assert _create_addr(client, op_h, "1.2.3.4").status_code == 200
    # 标白名单被拒
    resp = _create_addr(client, op_h, "5.6.7.8", status="whitelist")
    assert resp.status_code == 403

    from app.models.address import Address
    addr = db_session.query(Address).filter(
        Address.ip_address == "1.2.3.4").first()
    # operate 改成白名单被拒
    resp = client.put(f"/api/addresses/{addr.id}",
                      json={"status": "whitelist"}, headers=op_h)
    assert resp.status_code == 403
    db_session.refresh(addr)
    assert addr.status == "active"


def test_block_ip_marks_whitelist_with_audit(client, operator_user,
                                             db_session):
    admin_h = login_headers(client)  # sys_admin 持 block_ip
    op_h = login_headers(client, "operator", "OperPass1")
    resp = _create_addr(client, admin_h, "9.9.9.9", status="whitelist")
    assert resp.status_code == 200, resp.text
    addr_id = resp.json()["data"]["id"]

    from app.models.operation_log import OperationLog
    rows = db_session.query(OperationLog).filter(
        OperationLog.action == "地址标记白名单").all()
    assert any(r.target == "9.9.9.9" and r.username == "admin"
               for r in rows)

    # operate 改备注（不进出白名单）照常；移出/删除白名单被拒
    resp = client.put(f"/api/addresses/{addr_id}",
                      json={"remark": "办公出口"}, headers=op_h)
    assert resp.status_code == 200, resp.text
    resp = client.put(f"/api/addresses/{addr_id}",
                      json={"status": "active"}, headers=op_h)
    assert resp.status_code == 403
    resp = client.delete(f"/api/addresses/{addr_id}", headers=op_h)
    assert resp.status_code == 403
    resp = client.post("/api/addresses/batch-delete",
                       json={"ids": [addr_id]}, headers=op_h)
    assert resp.status_code == 403

    # block_ip 移出白名单 + 审计
    resp = client.put(f"/api/addresses/{addr_id}",
                      json={"status": "active"}, headers=admin_h)
    assert resp.status_code == 200, resp.text
    rows = db_session.query(OperationLog).filter(
        OperationLog.action == "地址移出白名单").all()
    assert any(r.target == "9.9.9.9" for r in rows)


def test_address_update_status_enum(client, operator_user):
    op_h = login_headers(client, "operator", "OperPass1")
    resp = _create_addr(client, op_h, "3.3.3.3")
    addr_id = resp.json()["data"]["id"]
    resp = client.put(f"/api/addresses/{addr_id}",
                      json={"status": "Whitelist"}, headers=op_h)
    assert resp.status_code == 422


# ── P1-9 源码/凭据不经 argv ──────────────────────────────────────────

def test_shell_source_and_secret_not_in_argv():
    code = (
        "printf 'CMD:'; tr '\\0' ' ' < /proc/self/cmdline; echo\n"
        "echo \"SECRET=$MY_SECRET MARKER_XYZ_123\"\n"
    )
    result = _run_script(code, lang="shell",
                         env={"MY_SECRET": "s3cr3t-value"})
    assert result["exit_code"] == 0, result
    cmdline = result["stdout"].splitlines()[0]
    assert "s3cr3t-value" not in cmdline
    assert "MARKER_XYZ_123" not in cmdline
    # 凭据经 stdin 到达脚本环境
    assert "SECRET=s3cr3t-value MARKER_XYZ_123" in result["stdout"]


def test_python_source_not_in_argv_and_stdin_eof():
    code = (
        "import sys\n"
        "print('ARGV', sys.argv)\n"
        "print('STDIN', repr(sys.stdin.read()))\n"
        "print('MARKER_PY_456')\n"
    )
    result = _run_script(code, lang="python",
                         env={"MY_SECRET": "s3cr3t-value"})
    assert result["exit_code"] == 0, result
    assert "ARGV ['-c']" in result["stdout"]
    assert "STDIN ''" in result["stdout"]
    assert "MARKER_PY_456" in result["stdout"]


def test_sudo_argv_has_no_secret_or_source(monkeypatch):
    # 直接验包装层：sudo argv 只有基础环境 + 固定 bootstrap
    plan = {"mode": "sudo", "user": "secscript", "uid": 59999,
            "gid": 59999, "warning": ""}
    basic = inspect_api._basic_env({
        "PATH": "/usr/bin", "HOME": "/tmp/wd", "TMPDIR": "/tmp/wd",
        "MY_SECRET": "s3cr3t-value", "SD_RUN_ID": "abc123"})
    assert "MY_SECRET" not in basic
    cmd, _ = inspect_api._wrap_isolation(
        ["/usr/bin/python3", "-I", "-B", "-c", inspect_api._PY_BOOTSTRAP],
        plan, basic)
    joined = " ".join(cmd)
    assert "s3cr3t-value" not in joined
    assert "SD_RUN_ID=abc123" in joined


# ── P1-11 防火墙标记新鲜度 ───────────────────────────────────────────

def _marker(tmp_path, **overrides):
    fields = {
        "uid": "59999", "user": "secscript", "chain": "SECSCRIPT_OUT",
        "v4": "ok", "v6": "ok", "boot_id": "boot-1", "netns": "4242",
        "rules_digest": "c" * 64,
    }
    fields.update(overrides)
    marker = tmp_path / "script-firewall.ok"
    marker.write_text(" ".join(f"{k}={v}" for k, v in fields.items()
                               if v is not None) + "\n")
    return marker


def test_firewall_marker_freshness(monkeypatch, tmp_path):
    plan = _sudo_plan(monkeypatch)
    monkeypatch.setattr(inspect_api, "_current_boot_id", lambda: "boot-1")
    monkeypatch.setattr(inspect_api, "_current_netns_inode", lambda: 4242)

    _marker(tmp_path)
    assert _network_firewall_status(plan)["enforced"] is True

    # 重启后 boot_id 变了：旧标记过期
    _marker(tmp_path, boot_id="boot-0")
    status = _network_firewall_status(plan)
    assert status["enforced"] is False
    assert "过期" in status["reason"]

    # 容器重建 netns 变了（boot_id 不变）：同样过期
    _marker(tmp_path, netns="9999")
    status = _network_firewall_status(plan)
    assert status["enforced"] is False
    assert "过期" in status["reason"]

    # 无摘要/无 boot_id 的旧标记不算生效
    _marker(tmp_path, rules_digest=None)
    assert _network_firewall_status(plan)["enforced"] is False
    _marker(tmp_path, boot_id=None)
    assert _network_firewall_status(plan)["enforced"] is False
    _marker(tmp_path, rules_digest="not-a-digest")
    assert _network_firewall_status(plan)["enforced"] is False


def test_firewall_installer_freshness_and_delete_on_failure():
    import os
    root = os.path.join(os.path.dirname(__file__), "..", "..")
    text = open(os.path.join(root, "scripts", "script-firewall.sh"),
                encoding="utf-8").read()
    for needle in ("boot_id=", "netns=", "rules_digest=",
                   "/proc/sys/kernel/random/boot_id",
                   "/proc/self/ns/net", "sha256sum",
                   'rm -f "$MARKER"'):
        assert needle in text, needle
    # 动手前先删旧标记（在装规则之前）
    assert text.index('rm -f "$MARKER"') < text.index("build_chain iptables")


# ── P1-10 cgroup scope 回退 ──────────────────────────────────────────

def test_cgroup_probe_unavailable_reason(monkeypatch):
    monkeypatch.setattr(inspect_api.shutil, "which",
                        lambda name: "/usr/bin/systemd-run")
    monkeypatch.setattr(inspect_api.os.path, "isdir", lambda p: True)

    def fake_run(cmd, **kwargs):
        return _Result(returncode=1,
                       stderr=b"Failed to start transient scope unit: "
                              b"Interactive authentication required.")

    monkeypatch.setattr(inspect_api.subprocess, "run", fake_run)
    probe = inspect_api._probe_cgroup_scope()
    assert probe["mode"] == ""
    assert "systemd scope 不可用" in probe["reason"]
    assert "回退" in probe["reason"]


def test_cgroup_unavailable_falls_back_and_is_explicit(monkeypatch):
    monkeypatch.setattr(
        inspect_api, "_probe_cgroup_scope",
        lambda: {"mode": "",
                 "reason": "systemd scope 不可用（system: polkit 拒绝），"
                           "已回退进程组清理"})
    result = _run_script("echo hi", lang="shell")
    assert result["exit_code"] == 0, result
    assert "hi" in result["stdout"]
    assert result["cgroup_scope"] is False
    assert "polkit" in result["cgroup_scope_reason"]
    assert "[cgroup 告警]" in result["stderr"]
