"""Inspection API - Scripts + Traffic + Metrics + VirusTotal

Security model for script execution
-----------------------------------
``_run_script`` is **not** a sandbox. The AST/regex screen is defence-in-depth
only — a determined author can defeat any static filter. Real controls are:

1. Every endpoint in this module requires authentication.
2. Anything that runs code is split into three permissions (see
   app/core/permissions.py): ``execute_scripts`` runs saved scripts,
   ``manage_scripts`` covers script CRUD, adhoc execution, pip and
   interpreter management, ``block_ip`` covers the blocking endpoint.
   ``operate`` alone no longer implies any of them.
3. Script execution defaults to **off**. The master switch lives in
   SystemConfig (系统设置 → 安全设置, manage_system only, audited,
   effective immediately); when the page has never set it, the
   ``ENABLE_SCRIPT_EXECUTION`` env var is the default. See
   app/services/script_execution.py.
4. Child processes get a **minimal** environment (PATH/HOME/TMPDIR plus
   caller-injected script variables only — no platform secrets, no DB
   connection strings) so a script cannot exfiltrate secrets even if it
   escapes the filter. Caller-injected variables are the supported way to
   hand a script its own credential (e.g. an SMS gateway key).
5. Isolation (``SCRIPT_ISOLATION_ENABLED``, default on): scripts run as a
   dedicated low-privilege user (``SCRIPT_RUN_USER``, default
   ``secscript``) — via setuid when the backend is root (container
   deploys) or ``sudo -n -u`` when it is not (bare-metal ``secapp``).
   If privilege drop is unavailable the run is **refused by default**
   (fail-closed), naming the cause and how to fix it — running as
   the app user can read ``.env`` and the uid firewall does not
   apply. Degraded execution needs an explicit risk acceptance:
   the page switch （系统设置 → 安全设置， manage_system + confirm +
   audit, effective immediately) or ``SCRIPT_ISOLATION_STRICT=false``
   in ``.env`` (legacy rollback; deploy never overwrites it). New
   deploys get ``STRICT=true`` written by deploy-ubuntu.sh after the
   drop is verified, and unset (legacy ``.env`` without the key) now
   also refuses until the admin either fixes isolation (rerun the
   deploy script) or confirms the risk on the page — existing
   scripts are one explicit click from running again, never
   silently unisolated. See app/services/script_execution.py.
6. Resource limits (address space, CPU, file size, process count, file
   handles), a throwaway working directory as HOME/TMPDIR, process-group
   kill on timeout and capped output bound blast radius.
7. Python scripts may reach the public internet (balance checks etc.)
   but socket connects to private/loopback/link-local addresses —
   including cloud metadata 169.254.169.254 — are refused in-process
   (``SCRIPT_BLOCK_PRIVATE_NETWORK``; allowlist specific hosts with
   ``SCRIPT_NETWORK_ALLOWLIST``). Enforcement is a ``sys.addaudithook``
   hook on socket.connect/sendto/sendmsg/getaddrinfo — hooks cannot
   be listed or removed from Python, so recovering the original
   functions via a wrapper's ``__closure__`` still hits the hook
   (the AST screen also bans ``__closure__``/``__globals__``-style
   introspection attributes). Non-IP families (AF_UNIX etc.) are
   refused outright.
   Shell scripts have no in-process
   guard, so the same policy is enforced at OS level: deploy installs
   iptables/ip6tables owner-uid DROP rules for the isolation user
   (private/loopback/link-local/metadata) and writes a marker file
   bound to the current boot_id + network-namespace inode + a digest
   of the installed rules; a stale/legacy marker counts as not
   enforced. Marker missing/stale + STRICT refuses scripts, degraded
   mode warns loudly. The installer deletes the marker before and on
   any failure, so a failed (re)install never leaves a success marker.
8. Interpreter probing and pip run through the same isolation drop
   as scripts (never as the app user when isolation is available):
   probing an arbitrary absolute path or running pip build hooks as
   the app user would read ``.env`` and defeat the isolation above.
   pip installs into a dedicated script venv owned by the isolation
   user (``SCRIPT_PIP_VENV_DIR``, default ``backend/data/script-venv``)
   whose site-packages script runs add to ``sys.path`` — never into
   the app venv, which the isolation user must not be able to write.
9. Script source and caller-injected credentials never travel in
   argv (``/proc/<pid>/cmdline`` is world-readable): they are fed to
   a fixed bootstrap over stdin, which installs the environment and
   then executes the source. Only non-secret basics (PATH/HOME/
   TMPDIR/LANG/TZ and the run id) stay in the initial environment.
10. The cgroup scope (``systemd-run --scope``) is probed before use:
    a non-root backend is usually refused a system scope by polkit,
    so an unavailable scope falls back to process-group kill +
    env-marker sweep and the result says so (``cgroup_scope`` /
    ``cgroup_scope_reason``) instead of failing every script.

This is still not a container-grade sandbox: a script running as
``secscript`` can read world-readable files and use the network within
the rules above. If you need untrusted code execution, run it in a
separate locked-down container/VM and call it over the network.
"""
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta
import glob
import logging
import hashlib
import json
import os
import pwd
import re
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import uuid
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.security import get_current_user
from app.core.permissions import has_permission, require_permission
from app.core.http_client import safe_urlopen
from app.core.config import config_bool, effective_config_value, es_verify_certs_from_config, settings
from app.models.operation_log import OperationLog
from app.models.base import get_db
from app.models.config import SystemConfig
from app.models.custom_metric import CustomMetric
from app.models.script import Script
from app.models.user import User
from app.schemas.common import Response
from app.utils.timezone import local_now
from app.services.es_service import ESConfig, get_es_service
from app.services.script_execution import (
    degraded_risk_state,
    script_execution_enabled,
)
from app.utils.timezone import utc_iso, utc_naive

router = APIRouter(prefix="/api/inspect", tags=["Inspection"])
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Never hand these to a child process.
_SECRET_ENV_KEYS = {
    "SECRET_KEY", "JWT_SECRET_KEY", "MYSQL_PASSWORD", "MYSQL_ROOT_PASSWORD",
    "ES_PASSWORD", "MYSQL_USER", "DATABASE_URL", "AWS_SECRET_ACCESS_KEY",
    "AWS_ACCESS_KEY_ID", "GITHUB_TOKEN", "GH_TOKEN", "TOKEN", "PASSWORD",
    "API_KEY", "APIKEY", "PRIVATE_KEY", "SECRET_ENCRYPTION_KEY", "ENCRYPTION",
}

# Names a script must not reference at all (coarse screen).
# ``sys`` is allowed: argv/stdout/stderr/exit/version are routine in
# inspection scripts. Its module-registry escape hatches stay blocked
# via _DANGEROUS_ATTRS below (sys.modules['os'] etc.).
_DANGEROUS_NAMES = {
    "os", "subprocess", "shutil", "importlib", "ctypes", "socket",
    "pty", "multiprocessing", "resource", "gc", "inspect", "builtins",
    "eval", "exec", "compile", "open", "input", "reload", "__import__",
    "globals", "locals", "vars", "getattr", "setattr", "delattr", "breakpoint",
}


# Attribute names that are escape hatches regardless of the object:
# process spawning (os.system & friends) and the sys module registry.
_DANGEROUS_ATTRS = {
    "system", "popen", "spawnl", "spawnv", "fork", "execv", "execve",
    "modules", "meta_path", "path_hooks",
    # 内省逃逸（晚评审 P1-4）：经守卫包装函数的 __closure__ 摸回原始
    # socket 函数、经 __globals__/__code__ 摸模块命名空间、经
    # __subclasses__ 摸任意类、经帧对象摸调用方。正常巡检脚本用不到
    # 这些；__name__/__file__/__version__ 等日常 dunder 不在列。
    # attrgetter/methodcaller 是 getattr 的替身（getattr 本身已禁名）。
    "__closure__", "__globals__", "__code__", "__subclasses__",
    "__getattribute__", "__builtins__", "cell_contents",
    "gi_frame", "gi_code", "cr_frame", "cr_code",
    "f_globals", "f_locals", "func_globals", "func_closure",
    "attrgetter", "methodcaller",
}


def _check_script_safety(code: str, lang: str = "python") -> Optional[str]:
    """Coarse static screen. Returns an error message, or None to allow.

    This is a speed bump for accidental damage, **not** a security boundary —
    see the module docstring. The real controls are authz + scrubbed env.
    """
    if lang == "python":
        return _check_python_safety(code)
    return _check_shell_safety(code)


def _check_python_safety(code: str) -> Optional[str]:
    import ast

    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return f"脚本语法错误: {exc.msg}（第 {exc.lineno} 行）"

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in _DANGEROUS_NAMES:
                    return f"禁止导入 {root}，已拒绝执行"
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            if root in _DANGEROUS_NAMES:
                return f"禁止导入 {root}，已拒绝执行"
            if root == "sys":
                for alias in node.names:
                    if alias.name in _DANGEROUS_ATTRS:
                        return f"禁止导入 sys.{alias.name}，已拒绝执行"
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if node.id in _DANGEROUS_NAMES:
                return f"禁止访问 {node.id}，已拒绝执行"
        elif isinstance(node, ast.Attribute):
            if isinstance(node.attr, str) and node.attr in _DANGEROUS_ATTRS:
                return f"禁止调用 {node.attr}，已拒绝执行"
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            # 字符串形式的内省属性名（operator.attrgetter('__closure__')
            # 之类替身路径）：与属性写法同等对待。拼接绕过靠 audit
            # hook 兜底（见 _network_guard_preamble），筛查只收紧直写。
            if node.value in _DANGEROUS_ATTRS:
                return f"禁止访问 {node.value}，已拒绝执行"
    return None


def _check_shell_safety(code: str) -> Optional[str]:
    banned = [
        r"\brm\s+(-[a-zA-Z]*\s+)*-\s*rf?\b",
        r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f",
        r"\bcurl\b[^|]*\|\s*(ba)?sh",
        r"\bwget\b[^|]*\|\s*(ba)?sh",
        r"\bmkfs\b", r"\bdd\s+if=", r":\(\)\s*\{", r"\bchmod\s+777\b",
        r"/etc/passwd", r"/etc/shadow", r"\.ssh/", r"\bcrontab\b",
        r"\bsudo\b", r"\bsu\s+-",
    ]
    for pattern in banned:
        if re.search(pattern, code):
            return "脚本包含高危 shell 操作，已拒绝执行"
    return None


# Loader/interpreter hooks a caller must never inject, and keys the
# isolation layer owns (HOME/TMPDIR point at the throwaway workdir).
# 深夜评审 P1-1：SHELLOPTS=xtrace + PS4='$(cmd)' 能让 shell bootstrap
# 在 eval 已审脚本前先执行注入命令；同类 shell 特殊变量、解释器/
# 工具链配置变量一律禁注入。脚本自己的凭据（SMS_API_KEY、
# TARGET_IP 等普通名）不受影响。
_FORBIDDEN_EXTRA_ENV = {
    "BASH_ENV", "ENV", "IFS", "HOME", "TMPDIR", "PATH", "LANG", "TZ",
    "SHELLOPTS", "BASHOPTS", "PS0", "PS1", "PS2", "PS3", "PS4",
    "PROMPT_COMMAND", "CDPATH", "GLOBIGNORE", "HISTFILE", "INPUTRC",
    "MAIL", "MAILPATH", "TMOUT", "RANDOM", "SECONDS", "LINENO",
    "FUNCNAME", "GROUPS", "DIRSTACK", "PIPESTATUS", "HOSTNAME",
    "OLDPWD", "PWD", "REPLY", "OPTARG", "OPTIND", "OPTERR", "_",
    "SD_RUN_ID", "SD_SCRIPT_VENV", "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS", "GLIBC_TUNABLES", "OPENSSL_CONF",
    "SSLKEYLOGFILE", "KRB5_CONFIG", "CURL_HOME", "WGETRC",
    "NODE_OPTIONS", "RUBYOPT", "PERL5OPT", "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH", "GOFLAGS",
    "GOPROXY", "CARGO_HOME", "RUSTFLAGS",
}
_FORBIDDEN_EXTRA_ENV_PREFIXES = (
    "PYTHON", "LD_", "DYLD_", "BASH_", "PIP_", "GIT_", "NODE_",
    "NPM_", "YARN_", "PERL", "RUBY", "OPENSSL_", "KRB5", "CURL_",
    "WGET", "MALLOC_", "SD_",
)
_EXTRA_ENV_MAX_ITEMS = 64
_EXTRA_ENV_MAX_VALUE_BYTES = 8192
_EXTRA_ENV_MAX_TOTAL_BYTES = 65536


def _extra_env_key_forbidden(key: str) -> bool:
    upper = key.upper()
    return (upper in _FORBIDDEN_EXTRA_ENV
            or upper.startswith(_FORBIDDEN_EXTRA_ENV_PREFIXES))


def _validate_extra_env(extra: Optional[Dict[str, str]]) -> Optional[str]:
    """校验调用方注入 env；返回拒绝原因，None = 放行。

    值含 NUL 会截断 stdin 的 NUL 分隔协议：空条目提前终止后，
    NUL 之后的内容被 bootstrap 当源码 eval —— execute/block 权限
    借此越过已审脚本执行任意代码（深夜 P1-1）。NUL 与除
    \\t\\n\\r 外的控制字符一律拒绝整次执行（不静默丢弃，让调用方
    知道凭据没送进去）；多行 PEM 类凭据的 \\n 保留。
    """
    if not extra:
        return None
    if len(extra) > _EXTRA_ENV_MAX_ITEMS:
        return f"注入环境变量过多（上限 {_EXTRA_ENV_MAX_ITEMS} 个），已拒绝执行"
    total = 0
    for key, value in extra.items():
        key = str(key)
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", key):
            return f"注入环境变量名不合法：{key[:64]!r}，已拒绝执行"
        if _extra_env_key_forbidden(key):
            return (f"注入环境变量 {key} 是解释器/shell 钩子或隔离层"
                    f"保留名，禁止注入，已拒绝执行")
        text = str(value)
        if any(ord(ch) < 32 and ch not in "\t\n\r" for ch in text) \
                or "\x7f" in text:
            return (f"注入环境变量 {key} 的值含 NUL/控制字符，"
                    f"已拒绝执行")
        total += len(text.encode("utf-8", "surrogateescape"))
        if len(text.encode("utf-8", "surrogateescape")) \
                > _EXTRA_ENV_MAX_VALUE_BYTES:
            return (f"注入环境变量 {key} 的值过长"
                    f"（上限 {_EXTRA_ENV_MAX_VALUE_BYTES} 字节），已拒绝执行")
    if total > _EXTRA_ENV_MAX_TOTAL_BYTES:
        return "注入环境变量总值过长，已拒绝执行"
    return None


def _scrubbed_env(extra: Optional[Dict[str, str]] = None,
                  workdir: Optional[str] = None) -> Dict[str, str]:
    """Minimal child environment: no inherited platform variables at all.

    Only PATH/LANG/TZ basics, HOME/TMPDIR pinned to the throwaway workdir,
    and caller-injected script variables. Injected variables are how a
    script receives *its own* credential (SMS gateway key etc.) — names
    like ``SMS_API_KEY`` are allowed because the value comes from the
    caller, not from the platform environment; platform secrets are
    simply never present to leak.
    """
    home = workdir or tempfile.gettempdir()
    run_env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": home,
        "TMPDIR": home,
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if os.environ.get("TZ"):
        run_env["TZ"] = os.environ["TZ"]
    # systemd --user scope 需要会话总线坐标（非密钥）；缺了它
    # cgroup 探测的用户实例路径永远失败。
    for session_key in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):
        if os.environ.get(session_key):
            run_env[session_key] = os.environ[session_key]
    if extra:
        for key, value in extra.items():
            key = str(key)
            # 防御层：_run_script 已整批校验拒绝，这里再逐项丢弃
            # 钩子名/畸形名/含 NUL 控制字符的值，任何其他调用方
            # 直接拼 env 也注入不进协议。
            if _validate_extra_env({key: value}) is not None:
                continue
            run_env[key] = str(value)
    return run_env


# 必需限制：任一失败且 STRICT 时子进程在执行用户代码前自终止；
# 可选限制失败只记录告警（NPROC 对 root/部分容器本就不可靠，
# CORE 失败不影响隔离强度）。
_RLIMIT_REQUIRED = {"RLIMIT_AS", "RLIMIT_CPU", "RLIMIT_NOFILE", "RLIMIT_FSIZE"}


def _apply_rlimits(specs, status_path=None, strict=False):
    """逐项独立应用 rlimit，一项失败不跳过其余项。

    返回 ``{name: "ok"|"failed: ..."}`` 并写 status_path（JSON）供
    父进程审计。必需项失败且 strict 时 os._exit(126)——在 preexec
    阶段、用户代码运行前终止，绝不在不受控状态执行。
    """
    status = {}
    for name, res, soft, hard in specs:
        try:
            # 不能抬高 hard limit（非 root 必失败）：按当前 hard 钳制，
            # 否则一项失败曾连带跳过全部限制。
            _, cur_hard = resource.getrlimit(res)
            if cur_hard != resource.RLIM_INFINITY:
                hard = min(hard, cur_hard)
                soft = min(soft, hard)
            resource.setrlimit(res, (soft, hard))
            status[name] = "ok"
        except (ValueError, OSError) as exc:
            status[name] = f"failed: {exc}"
    try:
        os.umask(0o077)
    except OSError:
        pass
    if status_path:
        try:
            with open(status_path, "w", encoding="utf-8") as fh:
                json.dump(status, fh)
        except OSError:
            pass
    if strict and any(status.get(n, "").startswith("failed")
                      for n in _RLIMIT_REQUIRED):
        os._exit(126)
    return status


def _limit_resources(mem_mb: int, cpu_seconds: int,
                     file_mb: Optional[int] = None,
                     max_processes: Optional[int] = None,
                     status_path: Optional[str] = None,
                     strict: bool = False,
                     drop_supplementary_groups: bool = False):
    """preexec_fn: bound the child before it runs any user code.

    ``drop_supplementary_groups``：隔离降级以平台用户执行时，至少把
    平台用户的补充组（如 docker 组）丢掉 —— 同 uid 已是降级，
    不该再连带组权限一起给脚本。非 root setgroups 可能被拒，
    失败只记录不阻断（降级口径：明示 + 收紧能收紧的，不打死存量）。
    """
    def _apply() -> None:
        if drop_supplementary_groups:
            try:
                os.setgroups([])
            except OSError:
                pass
        addr = mem_mb * 1024 * 1024
        nproc = max_processes or settings.SCRIPT_MAX_PROCESSES
        fsize = (file_mb or settings.SCRIPT_FILE_SIZE_LIMIT_MB) * 1024 * 1024
        _apply_rlimits([
            ("RLIMIT_AS", resource.RLIMIT_AS, addr, addr),
            ("RLIMIT_CPU", resource.RLIMIT_CPU, cpu_seconds, cpu_seconds + 2),
            ("RLIMIT_NOFILE", resource.RLIMIT_NOFILE, 128, 128),
            ("RLIMIT_NPROC", resource.RLIMIT_NPROC, nproc, nproc),
            ("RLIMIT_FSIZE", resource.RLIMIT_FSIZE, fsize, fsize),
            ("RLIMIT_CORE", resource.RLIMIT_CORE, 0, 0),
        ], status_path=status_path, strict=strict)
    return _apply


def _current_boot_id() -> str:
    """当前开机标识（/proc/sys/kernel/random/boot_id），读不到回空。"""
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def _current_netns_inode() -> Optional[int]:
    """当前网络命名空间 inode。容器重建换 netns、iptables 规则随之
    消失，但宿主机 boot_id 不变——只绑 boot_id 抓不住容器重建，
    故标记同时绑 netns。后端重启（同 netns）inode 不变，不误报。"""
    try:
        return os.stat("/proc/self/ns/net").st_ino
    except OSError:
        return None


def _parse_firewall_marker(content: str) -> Dict[str, str]:
    """标记是空格分隔的 key=value（值不含空格）。"""
    pairs = {}
    for token in content.split():
        key, sep, value = token.partition("=")
        if sep and key:
            pairs[key] = value
    return pairs


def _network_firewall_status(plan: Dict[str, Any]) -> Dict[str, Any]:
    """Python/Shell 出站私网策略是否 OS 级生效（统一 uid 防火墙）。

    生效条件：私网拦截开启 + 真降权到隔离用户（setuid/sudo/same-user）
    + 防火墙标记新鲜。标记由安装脚本在 iptables owner 规则装好并
    校验后原子写入，含 uid/独立链/v4/v6 + boot_id + netns inode +
    已装规则摘要（sha256）。后端无 NET_ADMIN 读不了 iptables 本身，
    新鲜度靠 boot_id/netns 绑定：重启或容器重建后旧标记与当前
    boot_id/netns 对不上即判过期（规则大概率已随之消失），STRICT
    拒绝、降级明示，绝不拿过期标记冒充生效。摘要把标记绑到安装时
    的规则集供审计核对。安装脚本在动手前与任一失败时都删除标记。
    """
    if not settings.SCRIPT_BLOCK_PRIVATE_NETWORK:
        return {"enforced": False, "reason": "SCRIPT_BLOCK_PRIVATE_NETWORK=false"}
    if plan["mode"] not in ("setuid", "sudo", "same-user"):
        return {"enforced": False,
                "reason": f"未降权到隔离用户（mode={plan['mode']}），"
                          "uid 防火墙规则不作用于平台用户"}
    marker = settings.SCRIPT_NETWORK_FIREWALL_MARKER
    try:
        content = open(marker, encoding="utf-8").read()
    except OSError:
        return {"enforced": False,
                "reason": f"防火墙标记 {marker} 不存在（部署脚本未装 "
                          "secscript uid 私网 DROP 规则）"}
    fields = _parse_firewall_marker(content)
    if plan.get("uid") is not None and fields.get("uid") != str(plan["uid"]):
        return {"enforced": False,
                "reason": f"防火墙标记 uid 与隔离用户 {plan['user']} 不一致"}
    # 第五轮：标记必须证明独立链 + IPv4/IPv6 都就绪（或 IPv6 已禁用）。
    if fields.get("chain") != "SECSCRIPT_OUT" or fields.get("v4") != "ok":
        return {"enforced": False,
                "reason": "防火墙标记为旧版（无独立链校验），请重跑部署脚本"}
    if fields.get("v6") not in ("ok", "disabled"):
        return {"enforced": False,
                "reason": "IPv6 防火墙未就绪（标记无 v6=ok/disabled）"}
    # 第二批：新鲜度。无 boot_id/netns/摘要的旧标记不再算生效。
    digest = fields.get("rules_digest", "")
    if not fields.get("boot_id") or not fields.get("netns") \
            or not re.fullmatch(r"[0-9a-f]{64}", digest):
        return {"enforced": False,
                "reason": "防火墙标记为旧版（无 boot_id/netns/规则摘要"
                          "新鲜度绑定），请重跑部署脚本重装防火墙规则"}
    boot_id = _current_boot_id()
    if not boot_id or fields["boot_id"] != boot_id:
        return {"enforced": False,
                "reason": "防火墙标记已过期（boot_id 与当前开机不一致，"
                          "规则可能已随重启失效），请重跑部署脚本重装"}
    netns = _current_netns_inode()
    if netns is None or fields["netns"] != str(netns):
        return {"enforced": False,
                "reason": "防火墙标记已过期（网络命名空间与安装时不一致，"
                          "容器可能已重建、规则已失效），请重跑部署脚本重装"}
    return {"enforced": True, "reason": ""}


# 兼容旧名（测试/外部引用）
_shell_network_status = _network_firewall_status


# sudo 残留清理 helper 的固定脚本（深夜 P1-5）：以隔离用户身份
# 扫描 /proc/*/environ 找 SD_RUN_ID 标记并 kill。必须以
# secscript 身份扫——/proc/<pid>/environ 只有属主可读，secapp
# 扫不到 secscript 进程的标记，旧实现因此既扫不到也杀不掉。
# 脚本是固定串，run_id 经 argv 传入且先校验 hex 形态，不拼
# 进脚本正文；helper 只能杀隔离用户自己的进程。
_SUDO_KILL_SCRIPT = (
    "for d in /proc/[0-9]*; do "
    "pid=${d#/proc/}; "
    "[ \"$pid\" = \"$$\" ] && continue; "
    "if tr '\\0' '\\n' < \"$d/environ\" 2>/dev/null "
    "| grep -qx \"SD_RUN_ID=$1\"; then "
    "kill -9 \"$pid\" 2>/dev/null && echo \"$pid\"; "
    "fi; done"
)


def _sudo_kill_helper_available(plan) -> bool:
    """sudo 模式下能否以隔离用户身份扫+杀残留进程。

    sudoers 只放行 ``env``/``true``，但 ``sudo -u secscript env -i
    /bin/sh -c <固定脚本>`` 本就在放行面内（env 是任意命令的
    载体，降权执行本身靠它），不扩大权限面。
    """
    if not plan or plan.get("mode") != "sudo":
        return True
    sudo = shutil.which("sudo")
    sh_bin = _resolve_bin("sh", "/bin/sh", "/usr/bin/sh")
    return bool(sudo and os.access(sh_bin, os.X_OK))


def _kill_marked_processes(run_id: str, plan=None) -> int:
    """Kill leftover processes carrying this run's env marker.

    Catches grandchildren that setsid() out of the process group
    (killpg misses them) as long as they kept the injected
    SD_RUN_ID env var. Best-effort second layer behind the cgroup
    scope; a script that scrubs its env can evade this scan, which
    is why the scope (when systemd is present) is the real boundary.

    深夜 P1-5：sudo 模式下残留进程属 secscript，后端 secapp 既
    读不了其 /proc/environ 标记、也 kill 不了（EPERM），setsid
    驻留。此前只靠 cgroup scope，无 systemd 容器里 scope 不
    可用即无清理。现在 sudo 模式走受限 helper：以隔离用户
    身份执行固定扫描+kill 脚本；setuid/root/同用户/降级仍由
    父进程直接扫+kill。
    """
    if plan and plan.get("mode") == "sudo":
        if not re.fullmatch(r"[0-9a-f]{8,64}", run_id or ""):
            return 0
        if not _sudo_kill_helper_available(plan):
            logger.error(
                "sudo kill helper unavailable, marked leftover "
                "processes of run %s may survive", run_id)
            return 0
        try:
            result = subprocess.run(
                [shutil.which("sudo"), "-n", "-u", plan["user"], "--",
                 _resolve_bin("env", "/usr/bin/env", "/bin/env"), "-i",
                 "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                 _resolve_bin("sh", "/bin/sh", "/usr/bin/sh"),
                 "-c", _SUDO_KILL_SCRIPT, "sh", run_id],
                capture_output=True, timeout=10)
            if result.returncode != 0:
                logger.error(
                    "sudo kill helper failed for run %s: %s", run_id,
                    result.stderr.decode("utf-8", "replace")[:200])
                return 0
            return len([ln for ln in result.stdout.decode(
                "utf-8", "replace").splitlines() if ln.strip().isdigit()])
        except Exception:
            logger.exception("sudo kill helper error for run %s", run_id)
            return 0
    needle = f"SD_RUN_ID={run_id}".encode()
    killed = 0
    for pid_dir in glob.glob("/proc/[0-9]*"):
        try:
            pid = int(pid_dir.rsplit("/", 1)[1])
            if pid == os.getpid():
                continue
            with open(os.path.join(pid_dir, "environ"), "rb") as fh:
                if needle not in fh.read().split(b"\0"):
                    continue
            os.kill(pid, signal.SIGKILL)
            killed += 1
        except (OSError, ValueError):
            continue
    return killed


# cgroup scope 可用性探测缓存（带 TTL：修好 polkit/linger 后不用
# 重启后端即可恢复；探测本身起一个真 scope 跑 true）。
_CGROUP_PROBE_TTL = 300.0
_cgroup_probe_cache: Dict[str, Any] = {}


def _probe_cgroup_scope() -> Dict[str, Any]:
    """systemd transient scope 到底能不能建。返回 {mode, reason}。

    mode: "system"（系统实例）| "user"（用户实例）| ""（不可用）。
    后端以 secapp 非 root 运行时，系统实例建 scope 通常被 polkit
    拒绝——旧实现无条件 wrap，裸机部署脚本会全挂在 systemd-run 上。
    先实测再 wrap：系统 scope 不行再试用户 scope（需 linger/用户
    总线），都不行就回退进程组 kill + env 标记扫描并明示原因。
    """
    now = time.monotonic()
    hit = _cgroup_probe_cache.get("result")
    if hit and now - hit[0] < _CGROUP_PROBE_TTL:
        return hit[1]
    result: Dict[str, Any] = {"mode": "", "reason": ""}
    systemd_run = shutil.which("systemd-run")
    if not systemd_run:
        result["reason"] = "systemd-run 不存在"
    elif not os.path.isdir("/run/systemd/system"):
        result["reason"] = "无 systemd（容器环境）"
    else:
        errors = []
        for mode, extra in (("system", []), ("user", ["--user"])):
            unit = f"sd-probe-{uuid.uuid4().hex[:12]}.scope"
            try:
                proc = subprocess.run(
                    [systemd_run, *extra, "--scope", "--collect", "--quiet",
                     f"--unit={unit}", "--",
                     _resolve_bin("true", "/usr/bin/true", "/bin/true")],
                    capture_output=True, timeout=10,
                    env=_scrubbed_env(), close_fds=True)
            except Exception as exc:
                errors.append(f"{mode}: {exc}")
                continue
            if proc.returncode == 0:
                result = {"mode": mode, "reason": ""}
                break
            detail = proc.stderr.decode("utf-8", errors="replace").strip()
            errors.append(f"{mode}: {detail[:160] or 'exit ' + str(proc.returncode)}")
        if not result["mode"]:
            result["reason"] = ("systemd scope 不可用（" + "；".join(errors)
                                + "），已回退进程组清理")
    _cgroup_probe_cache["result"] = (now, result)
    return result


def _cgroup_scope_wrap(exec_cmd, timeout, run_id):
    """Wrap in a systemd transient scope when one can really be created.

    The scope is a cgroup: setsid() cannot escape it, and killing
    the unit cleans the whole tree. Returns (cmd, unit_or_None, info)
    where info = {mode, reason} 明示是否回退及原因。不可用（无
    systemd / polkit 拒绝 / 显式禁用）时原样返回 exec_cmd，调用方
    靠进程组 kill + env 标记扫描清理，结果里 cgroup_scope=False。
    """
    if os.environ.get("SCRIPT_CGROUP_SCOPE", "").strip().lower() in (
            "0", "false", "no"):
        return exec_cmd, None, {"mode": "", "reason": "SCRIPT_CGROUP_SCOPE 已禁用"}
    probe = _probe_cgroup_scope()
    if not probe["mode"]:
        return exec_cmd, None, probe
    systemd_run = shutil.which("systemd-run")
    unit = f"sd-script-{run_id}.scope"
    wrapped = [
        systemd_run,
        *(["--user"] if probe["mode"] == "user" else []),
        "--scope", "--collect", "--quiet",
        f"--unit={unit}",
        f"-p", f"MemoryMax={settings.SCRIPT_MEMORY_LIMIT_MB}M",
        "-p", f"TasksMax={settings.SCRIPT_MAX_PROCESSES}",
        "-p", f"RuntimeMaxSec={max(1, int(timeout)) + 5}",
        "--", *exec_cmd,
    ]
    return wrapped, unit, probe


def _kill_cgroup_scope(unit, mode: str = "system") -> None:
    if not unit:
        return
    systemctl = shutil.which("systemctl")
    if systemctl:
        try:
            subprocess.run(
                [systemctl, *(["--user"] if mode == "user" else []),
                 "kill", "--signal=SIGKILL", unit],
                capture_output=True, timeout=5)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Script isolation: dedicated low-privilege user
# ---------------------------------------------------------------------------

_sudo_probe_cache: Dict[str, bool] = {}


def _resolve_bin(name: str, *candidates: str) -> str:
    """Absolute path of an external command, for sudoers matching.

    sudoers only allows fully-qualified paths, and the deploy script
    writes the path it resolved on the host (``/usr/bin/true`` vs
    ``/bin/true`` differs by distro layout). The backend must invoke
    the same absolute path or sudo refuses the command. Never return
    a bare name: ``command -v true`` style lookups yield the shell
    builtin name, which visudo rejects outright.
    """
    found = shutil.which(name)
    if found and os.path.isabs(found) and os.access(found, os.X_OK):
        return found
    for cand in candidates:
        if os.access(cand, os.X_OK):
            return cand
    return candidates[0] if candidates else name


def _sudo_can_drop(user: str) -> bool:
    """True if ``sudo -n -u <user> true`` works (bare-metal secapp path)."""
    if user not in _sudo_probe_cache:
        ok = False
        sudo = shutil.which("sudo")
        if sudo:
            try:
                ok = subprocess.run(
                    [sudo, "-n", "-u", user, "--",
                     _resolve_bin("true", "/usr/bin/true", "/bin/true")],
                    capture_output=True, timeout=3,
                ).returncode == 0
            except Exception:
                ok = False
        _sudo_probe_cache[user] = ok
    return _sudo_probe_cache[user]


def _isolation_plan() -> Dict[str, Any]:
    """How the next script run will be isolated.

    Returns ``{mode, user, uid, gid, warning}`` where mode is one of
    ``setuid`` (backend root), ``sudo`` (backend non-root + sudoers rule),
    ``same-user`` (already the run user), ``disabled`` (isolation off)
    or ``degraded`` (wanted isolation, cannot drop — warning explains).
    """
    if not settings.SCRIPT_ISOLATION_ENABLED:
        return {"mode": "disabled", "user": "", "uid": None, "gid": None,
                "warning": ""}
    user = (settings.SCRIPT_RUN_USER or "").strip()
    if not user:
        return {"mode": "degraded", "user": "", "uid": None, "gid": None,
                "warning": "脚本隔离已开启但 SCRIPT_RUN_USER 为空"}
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        return {"mode": "degraded", "user": user, "uid": None, "gid": None,
                "warning": f"脚本隔离用户 {user} 不存在；"
                           f"请重跑部署脚本创建该用户"}
    if os.geteuid() == pw.pw_uid:
        return {"mode": "same-user", "user": user,
                "uid": pw.pw_uid, "gid": pw.pw_gid, "warning": ""}
    if os.geteuid() == 0:
        return {"mode": "setuid", "user": user,
                "uid": pw.pw_uid, "gid": pw.pw_gid, "warning": ""}
    if _sudo_can_drop(user):
        return {"mode": "sudo", "user": user,
                "uid": pw.pw_uid, "gid": pw.pw_gid, "warning": ""}
    return {"mode": "degraded", "user": user,
            "uid": pw.pw_uid, "gid": pw.pw_gid,
            "warning": f"无法降权到脚本隔离用户 {user}（后端非 root 且无 "
                       f"sudo 规则或 sudo 探测失败）；"
                       f"请重跑部署脚本补 sudoers 配置"}


def _path_executable_by(path: str, uid: Optional[int],
                        gid: Optional[int]) -> bool:
    """Can uid/gid traverse to and execute ``path``? (permission bits)"""
    if uid is None:
        return True
    parts = os.path.abspath(path).split(os.sep)
    cur = os.sep
    for part in parts[1:]:
        cur = os.path.join(cur, part)
        try:
            st = os.stat(cur)
        except OSError:
            return False
        if st.st_uid == uid:
            need = 0o100
        elif gid is not None and st.st_gid == gid:
            need = 0o010
        else:
            need = 0o001
        if not (st.st_mode & need):
            return False
    return True


# ---------------------------------------------------------------------------
# 统一隔离执行包装：脚本 / 解释器探测 / pip 共用同一条降权路径。
# 旧实现只有 _run_script 降权，probe 任意绝对路径与 pip 以平台用户
# 执行——manage_scripts 借此读 .env、跑构建钩子，隔离形同虚设。
# ---------------------------------------------------------------------------

# 可留在初始环境（进而 sudo 的 env argv）里的非密钥基础变量。
# 调用方注入变量（脚本凭据）与源码一律走 stdin，见 _stdin_payload。
_BASIC_ENV_KEYS = ("PATH", "HOME", "TMPDIR", "LANG", "TZ",
                   "PYTHONDONTWRITEBYTECODE", "SD_RUN_ID", "SD_SCRIPT_VENV",
                   "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")


def _basic_env(run_env: Dict[str, str]) -> Dict[str, str]:
    return {k: run_env[k] for k in _BASIC_ENV_KEYS if k in run_env}


def _wrap_isolation(cmd, plan, basic_env, limits=None):
    """把 cmd 包成以隔离用户执行的命令。返回 (exec_cmd, preexec_fn)。

    sudo 路径经 ``env -i`` 重注入基础环境（sudoers 只放行 env/true）；
    基础环境无密钥，进 argv 无妨。setuid 路径在 preexec 里先限额
    再 setgroups/setgid/setuid。same-user/disabled/degraded 直接执行
    （degraded 的告警/拒绝由调用方按 STRICT 三态处理）。
    """
    if plan["mode"] == "sudo":
        env_args = [f"{k}={v}" for k, v in basic_env.items()]
        exec_cmd = [shutil.which("sudo") or "sudo", "-n", "-u",
                    plan["user"], "--",
                    _resolve_bin("env", "/usr/bin/env", "/bin/env"),
                    "-i", *env_args, *cmd]
        return exec_cmd, limits
    if plan["mode"] == "setuid":
        uid, gid = plan["uid"], plan["gid"]

        def preexec():  # runs in child before exec
            if limits is not None:
                limits()
            os.setgroups([])
            os.setgid(gid)
            os.setuid(uid)

        return cmd, preexec
    return cmd, limits


def _degraded_refusal_text(what: str, warning: str) -> str:
    return (f"{what}隔离不可用，已拒绝执行（默认拒绝降级，"
            f"无人确认风险）：{warning}。"
            "请重跑部署脚本建 secscript 用户与 sudoers 恢复隔离；"
            "隔离暂时修不好、确需以平台用户降级执行时，由系统管理员"
            "在系统设置 → 安全设置开启「降级执行风险确认」（即时生效，"
            "记录审计），或在 backend/.env 显式设 "
            "SCRIPT_ISOLATION_STRICT=false 并重启后端。")


def _isolation_refusal(plan, what: str,
                       db: Optional[Session] = None) -> Optional[str]:
    """降权不可用且无人确认降级风险时的拒绝原因；否则 None。

    默认拒绝（晚评审 P1-4）：STRICT=true 与存量未设置都拒绝，
    只有页面风险确认开关或 .env 显式 false 才放行降级。
    """
    if plan["mode"] == "degraded" \
            and not degraded_risk_state(db)["accepted"]:
        return _degraded_refusal_text(what, plan["warning"])
    return None


def _execution_gate_refusal(plan, what: str,
                            db: Optional[Session] = None) -> Optional[str]:
    """跑代码类动作的统一闸：降权 + OS 级私网防火墙（深夜 P1-6）。

    脚本、解释器探测、pip 此前只有脚本查网络防火墙，探测任意
    二进制/pip 构建钩子可绕过私网隔离。现共用同一判定：防火墙
    未生效且无人确认降级风险时一律拒绝，与 _run_script 同口径。
    """
    refusal = _isolation_refusal(plan, what, db)
    if refusal:
        return refusal
    if settings.SCRIPT_BLOCK_PRIVATE_NETWORK \
            and not degraded_risk_state(db)["accepted"]:
        net = _network_firewall_status(plan)
        if not net["enforced"]:
            return (f"{what}网络隔离未生效，已拒绝执行"
                    f"（默认拒绝降级，无人确认风险）：{net['reason']}。"
                    "请重跑部署脚本装 secscript uid 防火墙规则；"
                    "确需临时放行，由系统管理员在系统设置 → 安全设置"
                    "开启「降级执行风险确认」（即时生效，记录审计），"
                    "或在 backend/.env 显式设 "
                    "SCRIPT_ISOLATION_STRICT=false 并重启后端。")
    return None


def _plan_for_binary(plan, path: str, what: str) -> Dict[str, Any]:
    """二进制对隔离用户不可执行时把 plan 降为 degraded 并明示。"""
    if plan["mode"] in ("setuid", "sudo") and path \
            and not _path_executable_by(path, plan["uid"], plan["gid"]):
        warning = (f"{what} {path} 对隔离用户 {plan['user']} 不可执行；"
                   "请放宽路径权限或换一个可执行路径")
        logger.warning("script isolation degraded: %s", warning)
        return {**plan, "mode": "degraded", "warning": warning}
    return plan


# 源码 + 注入凭据经 stdin 传递的固定 bootstrap（argv 里只有这段
# 固定代码，无源码无密钥；/proc/<pid>/cmdline 全局可读而 stdin
# 管道与 environ 不是）。协议：NUL 分隔的 KEY=VALUE 环境条目，
# 空条目终止，其后全部字节是源码。脚本读 stdin 得到 EOF——与旧
# 实现 stdin=DEVNULL 语义一致。
_PY_BOOTSTRAP = (
    "import os,sys\n"
    "_buf=sys.stdin.buffer.read()\n"
    "_parts=_buf.split(b'\\x00')\n"
    "_i=0\n"
    "while _i<len(_parts) and _parts[_i]:\n"
    "    _k,_,_v=_parts[_i].partition(b'=')\n"
    "    os.environ[os.fsdecode(_k)]=os.fsdecode(_v)\n"
    "    _i+=1\n"
    "_code=b'\\x00'.join(_parts[_i+1:]).decode('utf-8','surrogateescape')\n"
    "sys.argv=['-c']\n"
    "exec(compile(_code,'<script>','exec'),"
    "{'__name__':'__main__','__file__':'<script>'})\n"
)

_SH_BOOTSTRAP = (
    "while IFS= read -r -d '' _sd_entry; do\n"
    "  [ -z \"$_sd_entry\" ] && break\n"
    "  export \"$_sd_entry\"\n"
    "done\n"
    "IFS= read -r -d '' _sd_code || true\n"
    "eval \"$_sd_code\"\n"
)


def _stdin_payload(env_items, code: str) -> bytes:
    """环境条目（NUL 分隔、空条目终止）+ 源码，喂给 bootstrap。

    条目含 NUL 会提前终止协议、把后续字节变源码（深夜 P1-1），
    这里硬拒绝而不是拼出可注入的 payload；调用方已先校验，
    到这里仍出现说明内部拼装出错，宁可失败不可注入。
    """
    parts = []
    for k, v in env_items:
        entry = f"{k}={v}"
        if "\x00" in entry or not re.fullmatch(
                r"[A-Za-z_][A-Za-z0-9_]*", str(k)):
            raise ValueError(f"非法环境条目，拒绝拼装执行 payload: {k!r}")
        parts.append(entry.encode("utf-8", "surrogateescape") + b"\x00")
    return b"".join(parts) + b"\x00" + code.encode(
        "utf-8", "surrogateescape")


def _network_guard_preamble() -> str:
    """Python preamble refusing connects to non-public addresses.

    Outbound internet stays available (SMS gateway balance checks);
    private/loopback/link-local/reserved targets — cloud metadata
    included — are refused at connect time, so DNS rebinding to an
    internal address is caught too. Allowlisted hosts/IPs pass.

    主 enforcement 是 ``sys.addaudithook``（晚评审 P1-4）：audit
    hook 无法从 Python 列举或移除，脚本就算经包装函数
    ``__closure__`` 摸回原始 connect/sendto/sendmsg，C 层发起
    连接时仍触发 socket.connect/sendto/sendmsg 事件被 hook 拒绝；
    getaddrinfo 事件只拦私网 IP 字面量（主机名放行解析，解析到
    私网在 connect 时拦）。包装函数保留作第二层：getaddrinfo
    结果过滤（解析阶段就剔除私网地址）+ 与旧行为一致的报错。
    AF_UNIX/其它非 IP 协议族一律拒绝：unix socket 能连
    docker.sock / 数据库 socket 等本机服务，与私网同级。
    子进程不继承 hook —— 真正的边界仍是降权用户 + uid 防火墙，
    本守卫是进程内第二层（AST 筛查另禁 __closure__ 等内省属性）。
    """
    allow = [h.strip().lower() for h in
             (settings.SCRIPT_NETWORK_ALLOWLIST or "").split(",") if h.strip()]
    template = (
        "def _sd_install_network_guard():\n"
        "    import socket as _sock, ipaddress as _ip, sys as _sys\n"
        "    _allow = __SD_ALLOW__\n"
        "    def _blocked(host, ip):\n"
        "        if host and str(host).lower() in _allow:\n"
        "            return False\n"
        "        if str(ip).lower() in _allow:\n"
        "            return False\n"
        "        try:\n"
        "            addr = _ip.ip_address(str(ip).split('%')[0])\n"
        "        except ValueError:\n"
        "            return True\n"
        "        if getattr(addr, 'ipv4_mapped', None):\n"
        "            addr = addr.ipv4_mapped\n"
        "        return not addr.is_global\n"
        "    def _check_addr(family, address):\n"
        "        if family not in (_sock.AF_INET, _sock.AF_INET6):\n"
        "            raise PermissionError("
        "'脚本网络隔离：禁止非 IP 协议族连接（AF_UNIX 等本机 socket）')\n"
        "        if isinstance(address, tuple) and address:\n"
        "            host = address[0]\n"
        "            if _blocked(host, host):\n"
        "                raise PermissionError("
        "'脚本网络隔离：禁止连接内网/元数据地址 ' + str(host))\n"
        "    def _audit_hook(event, args):\n"
        "        if event in ('socket.connect', 'socket.sendto',\n"
        "                     'socket.sendmsg'):\n"
        "            sock, address = args[0], args[1]\n"
        "            if address is not None:\n"
        "                _check_addr(getattr(sock, 'family', None), address)\n"
        "        elif event == 'socket.getaddrinfo':\n"
        "            host = args[0]\n"
        "            if isinstance(host, (str, bytes)) and host:\n"
        "                text = host.decode('utf-8', 'ignore') \\\n"
        "                    if isinstance(host, bytes) else host\n"
        "                try:\n"
        "                    _ip.ip_address(text.split('%')[0])\n"
        "                except ValueError:\n"
        "                    return  # 主机名：放行解析，connect 时按 IP 拦\n"
        "                if _blocked(text, text):\n"
        "                    raise PermissionError("
        "'脚本网络隔离：禁止连接内网/元数据地址 ' + text)\n"
        "    _sys.addaudithook(_audit_hook)\n"
        "    _orig_connect = _sock.socket.connect\n"
        "    _orig_connect_ex = _sock.socket.connect_ex\n"
        "    _orig_sendto = _sock.socket.sendto\n"
        "    _orig_sendmsg = _sock.socket.sendmsg\n"
        "    _orig_gai = _sock.getaddrinfo\n"
        "    def _check(sock, address):\n"
        "        _check_addr(getattr(sock, 'family', None), address)\n"
        "    def _connect(self, address):\n"
        "        _check(self, address)\n"
        "        return _orig_connect(self, address)\n"
        "    def _connect_ex(self, address):\n"
        "        _check(self, address)\n"
        "        return _orig_connect_ex(self, address)\n"
        "    def _sendto(self, data, *a, **kw):\n"
        "        addr = a[-1] if a else kw.get('address')\n"
        "        if addr:\n"
        "            _check(self, addr)\n"
        "        return _orig_sendto(self, data, *a, **kw)\n"
        "    def _sendmsg(self, buffers, *a, **kw):\n"
        "        addr = a[1] if len(a) > 1 else kw.get('address')\n"
        "        if addr:\n"
        "            _check(self, addr)\n"
        "        return _orig_sendmsg(self, buffers, *a, **kw)\n"
        "    def _gai(host, *a, **kw):\n"
        "        results = _orig_gai(host, *a, **kw)\n"
        "        kept = [r for r in results if not _blocked(host, r[4][0])]\n"
        "        if results and not kept:\n"
        "            raise PermissionError("
        "'脚本网络隔离：' + str(host) + ' 解析到内网/元数据地址，已拒绝')\n"
        "        return kept\n"
        "    _sock.socket.connect = _connect\n"
        "    _sock.socket.connect_ex = _connect_ex\n"
        "    _sock.socket.sendto = _sendto\n"
        "    _sock.socket.sendmsg = _sendmsg\n"
        "    _sock.getaddrinfo = _gai\n"
        "_sd_install_network_guard()\n"
        "del _sd_install_network_guard\n"
    )
    return template.replace("__SD_ALLOW__", repr(allow))


def _require_script_execution_enabled(db: Optional[Session] = None) -> None:
    """脚本执行总开关闸口。所有跑代码的入口都走这里（手动执行、adhoc、
    封禁、报告勾选脚本、解释器测试、pip 安装/卸载、脚本增删改）。

    开关状态：页面设置（SystemConfig）优先，缺键回退 .env 的
    ENABLE_SCRIPT_EXECUTION —— 见 app/services/script_execution.py。
    这道闸与 execute_scripts/manage_scripts/block_ip 权限闸相互独立：
    开关开不等于人人能执行。
    """
    if not script_execution_enabled(db):
        raise HTTPException(
            status_code=403,
            detail="脚本执行功能未开启（可在系统设置 → 安全设置中开启；"
                   ".env 的 ENABLE_SCRIPT_EXECUTION 为未设置时的默认值）",
        )


def _audit(db, username, action, target="", status="success", detail=""):
    """高风险动作审计并立即落库（脚本执行/封禁/pip）。
    审计写失败不该把已执行动作的响应打成 500，但要留痕到日志。"""
    try:
        db.add(OperationLog(
            log_type="operation", username=username or "", action=action,
            target=str(target)[:255], status=status, detail=str(detail)[:2000],
        ))
        db.commit()
    except Exception as exc:  # pragma: no cover - 审计兜底
        try:
            db.rollback()
        except Exception:
            pass
        logger.warning("failed to write audit log: %s", exc)


def _resolve_python_bin(db: Optional[Session] = None) -> str:
    """Interpreter for user scripts and for ``-m pip``.

    Precedence — first hit wins:

    1. ``SCRIPT_PYTHON_BIN`` env — deploy-time pin (Docker/compose). When set the
       UI is read-only; a page must not silently override an ops pin.
    2. ``script_python_bin`` in SystemConfig — what the settings page edits.
    3. ``sys.executable`` — the app's own interpreter, so a script can import
       whatever the app can.

    A bare ``python3`` is only ever a last-resort fallback (frozen builds that
    leave ``sys.executable`` empty). It resolves through the app process's PATH,
    which is exactly the drift this function exists to avoid.
    """
    if settings.SCRIPT_PYTHON_BIN:
        return settings.SCRIPT_PYTHON_BIN
    if db is not None:
        row = db.query(SystemConfig).filter(SystemConfig.key == "script_python_bin").first()
        configured = (row.value or "").strip() if row else ""
        if configured:
            return configured
    return sys.executable or "python3"


def _python_source(db: Optional[Session] = None) -> str:
    """Where the effective interpreter came from: ``env`` | ``db`` | ``default``."""
    if settings.SCRIPT_PYTHON_BIN:
        return "env"
    if db is not None:
        row = db.query(SystemConfig).filter(SystemConfig.key == "script_python_bin").first()
        if row and (row.value or "").strip():
            return "db"
    return "default"


def _python_bin(db: Optional[Session] = None) -> str:
    """See :func:`_resolve_python_bin`. Kept as the short call-site name."""
    return _resolve_python_bin(db)


def _pip_cmd(*args: str, db: Optional[Session] = None) -> List[str]:
    """``<python> -m pip ...`` — never a bare ``pip``.

    Bare ``pip`` can belong to a different interpreter than the app's, so a
    package installs somewhere the app cannot import from while the UI reports
    success. Going through ``-m pip`` pins it to the resolved interpreter.
    """
    return [_resolve_python_bin(db), "-m", "pip", *args]


# ---------------------------------------------------------------------------
# 脚本专用 venv：pip 以隔离用户运行并装到这里，脚本 import 得到，
# 平台进程不 import、隔离用户也写不了应用 venv。
# ---------------------------------------------------------------------------

def _script_venv_dir() -> str:
    configured = (settings.SCRIPT_PIP_VENV_DIR or "").strip()
    if configured:
        return os.path.abspath(configured)
    backend_dir = os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__))))
    return os.path.join(backend_dir, "data", "script-venv")


def _script_venv_python() -> str:
    return os.path.join(_script_venv_dir(), "bin", "python")


def _script_venv_ready() -> bool:
    return os.path.isfile(os.path.join(_script_venv_dir(), "pyvenv.cfg")) \
        and os.path.isfile(_script_venv_python())


def _script_venv_site_packages() -> Optional[str]:
    """脚本 venv 的 site-packages（优先与当前解释器同版本目录）。"""
    pattern = os.path.join(_script_venv_dir(), "lib", "python*",
                           "site-packages")
    candidates = sorted(glob.glob(pattern))
    if not candidates:
        return None
    current = f"python{sys.version_info.major}.{sys.version_info.minor}"
    for cand in candidates:
        if f"{os.sep}{current}{os.sep}" in cand:
            return cand
    return candidates[-1]


def _script_venv_preamble() -> str:
    """把脚本 venv 的 site-packages 插进 sys.path（stdlib 之后、
    应用 site-packages 之前：脚本依赖可覆盖应用版本，但不能
    影子标准库）。venv 不存在时为空串。"""
    site = _script_venv_site_packages()
    if not site:
        return ""
    return (
        "import sys as _sd_sys\n"
        f"_sd_site = {site!r}\n"
        "if _sd_site not in _sd_sys.path:\n"
        "    _sd_pos = len(_sd_sys.path)\n"
        "    for _sd_i, _sd_p in enumerate(_sd_sys.path):\n"
        "        if 'site-packages' in _sd_p or 'dist-packages' in _sd_p:\n"
        "            _sd_pos = _sd_i\n"
        "            break\n"
        "    _sd_sys.path.insert(_sd_pos, _sd_site)\n"
    )


def _path_writable_by(path: str, uid: Optional[int],
                      gid: Optional[int]) -> bool:
    """uid/gid 能否遍历到 path 并在其中写（权限位判断）。"""
    if uid is None:
        return True
    if not _path_executable_by(path, uid, gid):
        return False
    try:
        st = os.stat(path)
    except OSError:
        return False
    if st.st_uid == uid:
        need = 0o200
    elif gid is not None and st.st_gid == gid:
        need = 0o020
    else:
        need = 0o002
    return bool(st.st_mode & need)


def _run_isolated(cmd, plan, *, timeout, env=None, limits=None,
                  stdin_data=None):
    """以隔离计划跑一条命令（probe/pip/建 venv 共用）。

    env 只放基础变量（sudo 时进 env argv，无密钥）；stdin_data
    可选。返回 subprocess.CompletedProcess（stdout/stderr 为
    bytes，与旧 subprocess.run 形态一致）。

    深夜 P1-5/6：输出有界捕获（旧 capture_output 无上限，恶意
    解释器/pip 钩子狂写 stdout 能撑爆后端内存）；注入 SD_RUN_ID
    标记，超时杀进程组后、正常结束后都清 setsid 残留（sudo
    模式走受限 kill helper，见 _kill_marked_processes）。
    """
    run_env = dict(env) if env is not None else _scrubbed_env()
    run_id = uuid.uuid4().hex[:16]
    run_env["SD_RUN_ID"] = run_id
    exec_cmd, preexec = _wrap_isolation(
        cmd, plan, _basic_env(run_env), limits=limits)
    cap = max(65536, settings.SCRIPT_MAX_OUTPUT_BYTES, 1024 * 1024)
    out_sink = _BoundedOutput(cap)
    err_sink = _BoundedOutput(cap)
    proc = subprocess.Popen(
        exec_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, env=run_env, preexec_fn=preexec,
        start_new_session=True, close_fds=True)
    readers = [
        threading.Thread(target=_drain_output,
                         args=(proc.stdout, out_sink), daemon=True),
        threading.Thread(target=_drain_output,
                         args=(proc.stderr, err_sink), daemon=True),
    ]
    for reader in readers:
        reader.start()

    def _feed():
        try:
            if proc.stdin is not None:
                if stdin_data:
                    proc.stdin.write(stdin_data)
                proc.stdin.close()
        except (BrokenPipeError, OSError, ValueError, AttributeError):
            pass

    threading.Thread(target=_feed, daemon=True).start()
    timed_out = False
    try:
        returncode = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
        returncode = proc.wait()
    _kill_marked_processes(run_id, plan)
    deadline = time.monotonic() + 2
    for reader in readers:
        reader.join(timeout=max(0.0, deadline - time.monotonic()))
    for stream in (proc.stdout, proc.stderr):
        try:
            stream.close()
        except Exception:
            pass
    if timed_out:
        raise subprocess.TimeoutExpired(
            exec_cmd, timeout,
            output=bytes(out_sink.buf), stderr=bytes(err_sink.buf))
    return subprocess.CompletedProcess(
        exec_cmd, returncode,
        stdout=bytes(out_sink.buf), stderr=bytes(err_sink.buf))


def _ensure_script_venv(plan, db: Optional[Session] = None):
    """确保脚本 venv 存在（以隔离用户创建）。返回 (python, error)。

    目录须预先存在且隔离用户可写（部署脚本预建并 chown），或父
    目录隔离用户可写；否则明示重跑部署脚本，绝不退回应用 venv。
    """
    if _script_venv_ready():
        return _script_venv_python(), ""
    # 建 venv 要执行解释器：与脚本/probe/pip 同一执行闸（P1-6），
    # 不能在调用方拒绝前先把代码跑了。
    refusal = _execution_gate_refusal(plan, "创建脚本 venv", db)
    if refusal:
        return "", refusal
    venv_dir = _script_venv_dir()
    if plan["mode"] == "setuid" and os.geteuid() == 0:
        # 后端 root（容器）：直接预建并 chown 给隔离用户。
        try:
            os.makedirs(venv_dir, exist_ok=True)
            os.chown(venv_dir, plan["uid"], plan["gid"])
            os.chmod(venv_dir, 0o755)
        except OSError:
            pass
    anchor = venv_dir if os.path.isdir(venv_dir) \
        else os.path.dirname(venv_dir)
    if plan["mode"] in ("setuid", "sudo") and not _path_writable_by(
            anchor, plan["uid"], plan["gid"]):
        return "", (f"脚本依赖目录 {venv_dir} 对隔离用户 {plan['user']} "
                    "不可写，无法创建脚本 venv；请重跑部署脚本预建并 "
                    "chown 给隔离用户（或设 SCRIPT_PIP_VENV_DIR 指向"
                    "隔离用户可写目录）后重试")
    py_bin = _resolve_python_bin(db)
    env = _scrubbed_env()
    env["HOME"] = anchor
    env["TMPDIR"] = anchor
    try:
        result = _run_isolated(
            [py_bin, "-m", "venv", venv_dir], plan,
            timeout=120, env=env)
    except subprocess.TimeoutExpired:
        return "", "创建脚本 venv 超时（120 秒）"
    except Exception as exc:
        return "", f"创建脚本 venv 失败: {exc}"
    if result.returncode != 0 or not _script_venv_ready():
        detail = (result.stderr or result.stdout).decode(
            "utf-8", errors="replace").strip()[-500:]
        return "", f"创建脚本 venv 失败（以隔离用户 {plan['user']} 执行）: {detail}"
    return _script_venv_python(), ""


# Probe prints one line starting with this so stray sitecustomize output cannot
# poison the parse. The payload is JSON after the sentinel.
_PROBE_SENTINEL = "SDPROBE "
_PROBE_CODE = (
    "import json,sys,importlib.util;"
    "print(%r+json.dumps({"
    "\"version\":\"%%d.%%d.%%d\"%%sys.version_info[:3],"
    "\"is_venv\":sys.prefix!=sys.base_prefix,"
    "\"executable\":sys.executable,"
    "\"base_prefix\":sys.base_prefix,"
    "\"has_pip\":importlib.util.find_spec(\"pip\")is not None"
    "}))" % _PROBE_SENTINEL
)


# 探测结果缓存（深夜 P1-6）：GET 接口只读缓存、绝不触发执行；
# 只有显式 POST（发现/测试）才真跑探测并回填。缓存键带文件
# 指纹（inode/mtime/size），解释器被替换后自动失效；TTL 兜底。
_PROBE_CACHE_TTL = 600.0
_probe_cache: Dict[str, Any] = {}


def _probe_cache_key(path: str):
    try:
        st = os.stat(path)
        return (os.path.normpath(path), st.st_ino, st.st_mtime_ns,
                st.st_size)
    except OSError:
        return None


def _probe_python_cached(path: str) -> Dict[str, Any]:
    """只读缓存版探测：未探测过返回占位，绝不执行二进制。"""
    out: Dict[str, Any] = {
        "path": path, "ok": False, "version": "", "is_venv": False,
        "has_pip": False, "realpath": "", "error": "",
        "isolation": "", "warning": "", "cached": False,
    }
    if not isinstance(path, str) or not path.strip() \
            or not os.path.isabs(path.strip()):
        out["error"] = "非绝对路径"
        return out
    path = os.path.normpath(path.strip())
    out["path"] = path
    out["realpath"] = os.path.realpath(path)
    key = _probe_cache_key(path)
    hit = _probe_cache.get(key) if key else None
    if hit and time.monotonic() - hit[0] < _PROBE_CACHE_TTL:
        return {**hit[1], "cached": True}
    out["error"] = "尚未探测（只读缓存；请在系统设置刷新解释器列表或测试该路径）"
    return out


def _cache_probe_result(out: Dict[str, Any]) -> Dict[str, Any]:
    key = _probe_cache_key(out.get("path") or "")
    if key:
        _probe_cache[key] = (time.monotonic(), dict(out))
    return out


def _probe_python(path: str, db: Optional[Session] = None) -> Dict[str, Any]:
    """Ask a binary whether it is a usable Python. Never routes through _run_script.

    ``_check_python_safety`` bans ``sys``/``importlib``, so a probe sent through
    the normal script path would be rejected and every candidate would look
    broken. Probe with raw subprocess instead, mirroring the ``-I -B`` argv shape
    that real runs use so what we probe is what we execute.

    探测执行的是调用方给的任意绝对路径（shebang 脚本即可），必须与
    脚本同一条隔离降权路径以 secscript 执行，绝不能以平台用户跑——
    否则 manage_scripts 借探测读 .env 就击穿隔离。降权不可用且
    无人确认降级风险时拒绝探测；已确认时结果带 isolation/warning 明示。
    探测代码是固定串、无密钥，留在 argv 无妨。
    """
    out: Dict[str, Any] = {
        "path": path, "ok": False, "version": "", "is_venv": False,
        "has_pip": False, "realpath": "", "error": "",
        "isolation": "", "warning": "",
    }
    if not isinstance(path, str) or not path.strip():
        out["error"] = "路径为空"
        return out
    path = path.strip()
    if "\x00" in path:
        out["error"] = "路径包含非法字符"
        return out
    if not os.path.isabs(path):
        # A relative name would be looked up on PATH at run time — the drift we
        # are here to prevent. Only absolute paths are acceptable.
        out["error"] = "必须是绝对路径（相对路径会按 PATH 解析，结果不可预期）"
        return out
    path = os.path.normpath(path)
    if not os.path.isfile(path):
        out["error"] = "文件不存在"
        return out
    if not os.access(path, os.X_OK):
        out["error"] = "文件不可执行"
        return out

    out["realpath"] = os.path.realpath(path)
    plan = _plan_for_binary(_isolation_plan(), path, "解释器")
    out["isolation"] = plan["mode"]
    if plan["warning"]:
        out["warning"] = (f"[隔离告警] {plan['warning']}；本次探测以平台"
                          "用户执行（未隔离）")
        logger.warning("interpreter probe isolation degraded: %s",
                       plan["warning"])
    refusal = _execution_gate_refusal(plan, "解释器探测", db)
    if refusal:
        out["error"] = refusal
        return out
    try:
        result = _run_isolated(
            [path, "-I", "-B", "-c", _PROBE_CODE], plan,
            timeout=3,
            limits=_limit_resources(settings.SCRIPT_MEMORY_LIMIT_MB, 3),
        )
    except subprocess.TimeoutExpired:
        out["error"] = "探测超时（3 秒）"
        return _cache_probe_result(out)
    except Exception as exc:
        out["error"] = f"无法执行: {exc}"
        return _cache_probe_result(out)

    stdout = result.stdout.decode("utf-8", errors="replace")
    payload = next(
        (ln[len(_PROBE_SENTINEL):] for ln in stdout.splitlines() if ln.startswith(_PROBE_SENTINEL)),
        "",
    )
    if not payload:
        detail = result.stderr.decode("utf-8", errors="replace").strip()[:200]
        out["error"] = f"不是可用的 Python 解释器{('：' + detail) if detail else ''}"
        return _cache_probe_result(out)
    try:
        info = json.loads(payload)
    except Exception:
        out["error"] = "探测输出无法解析"
        return _cache_probe_result(out)

    out.update(
        ok=True,
        version=str(info.get("version", "")),
        is_venv=bool(info.get("is_venv")),
        has_pip=bool(info.get("has_pip")),
    )
    return _cache_probe_result(out)


class _BoundedOutput:
    """边读边截断的输出汇：只保留前 ``cap`` 字节，其余读到即丢。

    脚本往 stdout 狂写时父进程内存恒定（≤cap+一块读缓冲），子进程也不会
    因管道写满而阻塞到超时。``total`` 记实际产出字节数，用于截断提示。
    """

    def __init__(self, cap: int):
        self.cap = cap
        self.buf = bytearray()
        self.total = 0

    def feed(self, chunk: bytes) -> None:
        self.total += len(chunk)
        room = self.cap - len(self.buf)
        if room > 0:
            self.buf += chunk[:room]

    def text(self) -> str:
        text = bytes(self.buf).decode("utf-8", errors="replace")
        if self.total > self.cap:
            text += f"\n[输出超过 {self.cap} 字节，已截断]"
        return text


def _drain_output(stream, sink: _BoundedOutput) -> None:
    """Reader thread: drain one pipe into ``sink`` until EOF."""
    read = getattr(stream, "read1", None) or stream.read
    try:
        while True:
            chunk = read(65536)
            if not chunk:
                break
            sink.feed(chunk)
    except (OSError, ValueError):
        # Pipe closed under us (timeout kill / parent giving up on a
        # grandchild that inherited the fd) — keep what we have.
        pass


def _run_script(
    code: str,
    lang: str,
    timeout: Optional[int] = None,
    env: Optional[Dict[str, str]] = None,
    db: Optional[Session] = None,
) -> Dict[str, Any]:
    """Execute a script isolated: dedicated user, rlimits, minimal env.

    Returns ``{stdout, stderr, exit_code, duration_ms, isolation}``.
    ``env`` carries script-specific variables (its own credentials);
    platform secrets are never inherited. See the module docstring.
    """
    err = _check_script_safety(code, lang=lang)
    if err:
        return {"stdout": "", "stderr": err, "exit_code": 1}
    # 注入 env 先整批校验（深夜 P1-1）：NUL 截断协议/SHELLOPTS
    # 钩子等一律拒绝整次执行，不静默丢弃后照常跑。
    env_err = _validate_extra_env(env)
    if env_err:
        return {"stdout": "", "stderr": env_err, "exit_code": 1}

    timeout = timeout or settings.SCRIPT_TIMEOUT_SECONDS
    plan = _isolation_plan()
    # 降级风险确认状态只查一次：降权闸、网络闸、rlimit 严格口径共用。
    risk = degraded_risk_state(db)
    degraded_allowed = risk["accepted"]
    if plan["warning"]:
        logger.warning(
            "script isolation degraded: %s；%s。"
            "重跑部署脚本建 secscript+sudoers 恢复隔离",
            plan["warning"],
            "已确认降级风险（来源 %s），本次以平台用户执行（未隔离）"
            % risk["source"] if degraded_allowed
            else "无人确认降级风险，将拒绝执行（系统设置 → 安全设置"
                 "可开启风险确认）")
    started = time.monotonic()

    cmd: List[str]
    if lang == "python":
        py_bin = _resolve_python_bin(db)
        if os.path.isabs(py_bin) and not os.path.isfile(py_bin):
            return {
                "stdout": "",
                "stderr": f"配置的脚本解释器不可用：{py_bin}（文件不存在）。"
                          f"请在系统设置 → Python 环境中修正。",
                "exit_code": 1,
            }
        if plan["mode"] in ("setuid", "sudo") and not _path_executable_by(
                py_bin, plan["uid"], plan["gid"]):
            plan = {**plan, "mode": "degraded",
                    "warning": f"脚本解释器 {py_bin} 对隔离用户 "
                               f"{plan['user']} 不可执行；请放宽解释器"
                               f"路径权限或在系统设置换解释器"}
            logger.warning("script isolation degraded: %s", plan["warning"])
        run_code = _script_venv_preamble() + code
        if settings.SCRIPT_BLOCK_PRIVATE_NETWORK:
            run_code = _network_guard_preamble() + "\n" + run_code
        # 源码不进 argv（cmdline 全局可读）：固定 bootstrap + stdin。
        cmd = [py_bin, "-I", "-B", "-c", _PY_BOOTSTRAP]
    else:
        run_code = code
        cmd = ["/bin/bash", "-c", _SH_BOOTSTRAP, "bash"]

    # 隔离降级策略（晚评审 P1-4）：默认拒绝。STRICT=true 与存量
    # 未设置都拒绝以平台用户执行；只有页面风险确认开关或 .env
    # 显式 false 才放行降级（结果仍大声告警）。存量脚本不打死：
    # 管理员在页面确认一次风险即可恢复，不用改 .env/重启。
    if plan["mode"] == "degraded" and not degraded_allowed:
        logger.error("script isolation unavailable, refusing to run "
                     "(no degraded-risk acceptance): %s", plan["warning"])
        return {
            "stdout": "",
            "stderr": _degraded_refusal_text("脚本", plan["warning"]),
            "exit_code": 1,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "isolation": "degraded-blocked",
            "isolation_degraded": True,
            "isolation_warning": plan["warning"],
        }

    # Python/Shell 统一 OS 级私网策略：uid 防火墙是边界，Python
    # audit hook 守卫只是第二层（子进程不继承 hook）。防火墙未
    # 生效同样默认拒绝，风险确认后放行并在结果明示未隔离。
    shell_net = _network_firewall_status(plan)
    if (not shell_net["enforced"]
            and settings.SCRIPT_BLOCK_PRIVATE_NETWORK
            and not degraded_allowed):
        return {
            "stdout": "",
            "stderr": f"脚本网络隔离未生效，已拒绝执行"
                      f"（默认拒绝降级，无人确认风险）：{shell_net['reason']}。"
                      "请重跑部署脚本装 secscript uid 防火墙规则；"
                      "确需临时放行，由系统管理员在系统设置 → 安全设置"
                      "开启「降级执行风险确认」（即时生效，记录审计），"
                      "或在 backend/.env 显式设 "
                      "SCRIPT_ISOLATION_STRICT=false 并重启后端。",
            "exit_code": 1,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "isolation": "network-blocked",
            "isolation_degraded": plan["mode"] in ("degraded", "disabled"),
            "isolation_warning": shell_net["reason"],
            "network_isolation": False,
        }

    max_out = max(1024, settings.SCRIPT_MAX_OUTPUT_BYTES)
    run_id = uuid.uuid4().hex[:16]
    scope_unit = None
    scope_info: Dict[str, Any] = {"mode": "", "reason": ""}
    with tempfile.TemporaryDirectory(prefix="sdrun-") as workdir:
        run_env = _scrubbed_env(env, workdir=workdir)
        run_env["SD_RUN_ID"] = run_id
        if _script_venv_ready():
            run_env["SD_SCRIPT_VENV"] = _script_venv_dir()
        # 初始环境只放非密钥基础变量（sudo 时进 env argv；SD_RUN_ID
        # 须在初始环境里，/proc/<pid>/environ 才有标记供残留扫描）。
        # 调用方注入变量（凭据）与源码经 stdin payload 交 bootstrap。
        basic_env = _basic_env(run_env)
        try:
            payload = _stdin_payload(
                [(k, v) for k, v in run_env.items()
                 if k not in _BASIC_ENV_KEYS],
                run_code)
        except ValueError as exc:
            return {"stdout": "", "stderr": str(exc), "exit_code": 1,
                    "isolation": plan["mode"]}
        # Workdir ownership/permissions for the isolation user.
        try:
            if plan["mode"] == "setuid":
                os.chown(workdir, plan["uid"], plan["gid"])
                os.chmod(workdir, 0o700)
            elif plan["mode"] == "sudo":
                os.chmod(workdir, 0o777)
            else:
                os.chmod(workdir, 0o700)
        except OSError:
            pass

        rlimit_status_path = os.path.join(workdir, ".rlimit-status.json")
        degraded = plan["mode"] in ("degraded", "disabled")
        limits = _limit_resources(
            settings.SCRIPT_MEMORY_LIMIT_MB, timeout,
            status_path=rlimit_status_path,
            # 无人确认降级风险时 rlimit 必需项失败也拒绝（默认严格）；
            # 已确认风险才容忍限额降级，与降权/网络闸同一口径。
            strict=not degraded_allowed,
            # 降级以平台用户执行时丢补充组（docker 组之类不连带给脚本）
            drop_supplementary_groups=degraded)
        exec_cmd, preexec = _wrap_isolation(cmd, plan, basic_env,
                                            limits=limits)

        exec_cmd, scope_unit, scope_info = _cgroup_scope_wrap(
            exec_cmd, timeout, run_id)
        # 清理能力预检（深夜 P1-5）：sudo 模式无 cgroup scope 时
        # 靠受限 kill helper 清 setsid 残留；helper 也不可用且
        # 无人确认降级风险时严格拒绝，不跑一个杀不掉的脚本。
        if plan["mode"] == "sudo" and not scope_unit \
                and not _sudo_kill_helper_available(plan) \
                and not degraded_allowed:
            return {
                "stdout": "",
                "stderr": "脚本残留进程清理能力不可用，已拒绝执行："
                          "sudo 降权模式下无 cgroup scope，且受限 "
                          "kill helper（sudo/env/sh）不可用，"
                          "setsid 残留进程将杀不掉。请重跑部署脚本"
                          "修复 sudoers/隔离配置；确需临时放行，由"
                          "系统管理员在系统设置 → 安全设置开启"
                          "「降级执行风险确认」。",
                "exit_code": 1,
                "duration_ms": int((time.monotonic() - started) * 1000),
                "isolation": "cleanup-blocked",
                "isolation_degraded": True,
                "isolation_warning": "sudo kill helper 不可用且无 cgroup scope",
            }
        if degraded and scope_info.get("mode") != "user":
            # 降级时 env 更最小：会话总线坐标（XDG_RUNTIME_DIR/
            # DBUS_SESSION_BUS_ADDRESS）只为 systemd --user scope
            # 保留，本次没走 user scope 就不给脚本（同 uid 下它本来
            # 也能摸到 /run/user/<uid>，少给一条现成坐标是一条）。
            basic_env.pop("XDG_RUNTIME_DIR", None)
            basic_env.pop("DBUS_SESSION_BUS_ADDRESS", None)
        if not scope_unit and scope_info.get("reason", "").startswith(
                "systemd scope 不可用"):
            # 有 systemd 却建不了 scope（裸机非 root 常见）：回退
            # 已生效，但必须明示，不能假装 cgroup 清理还在。
            logger.warning("cgroup scope fallback: %s",
                           scope_info["reason"])

        # 流式有界捕获：双管道 + 双读线程边读边截断。旧实现先落临时
        # 文件再读前 cap 字节 —— 父进程内存虽有界，磁盘却能被脚本在
        # 超时窗口内写满（RLIMIT_FSIZE 只限单文件大小）；管道方案
        # 内存与磁盘都恒定，超出部分读到即丢，子进程不阻塞。
        timed_out = False
        returncode = 1
        out_sink = _BoundedOutput(max_out)
        err_sink = _BoundedOutput(max_out)
        try:
            proc = subprocess.Popen(
                exec_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.PIPE,
                env=basic_env,
                cwd=workdir,
                preexec_fn=preexec,
                start_new_session=True,
                close_fds=True,
            )
        except Exception as exc:
            return {"stdout": "", "stderr": f"脚本启动失败: {exc}",
                    "exit_code": 1, "isolation": plan["mode"]}

        def _feed_payload() -> None:
            try:
                if proc.stdin is not None:
                    proc.stdin.write(payload)
                    proc.stdin.close()
            except (BrokenPipeError, OSError, ValueError, AttributeError):
                pass

        threading.Thread(target=_feed_payload, daemon=True).start()
        readers = [
            threading.Thread(target=_drain_output, args=(proc.stdout, out_sink),
                             daemon=True),
            threading.Thread(target=_drain_output, args=(proc.stderr, err_sink),
                             daemon=True),
        ]
        for reader in readers:
            reader.start()
        try:
            returncode = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            # Kill the whole process group: grandchildren the
            # script spawned must not outlive the timeout.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                proc.kill()
            returncode = proc.wait()
            _kill_cgroup_scope(scope_unit, scope_info.get("mode") or "system")
        # 主进程退出后清理逃逸残留：setsid 脱离进程组的孙进程靠
        # cgroup scope（systemd 环境）+ env 标记扫描（容器兜底）。
        _kill_cgroup_scope(scope_unit, scope_info.get("mode") or "system")
        _kill_marked_processes(run_id, plan)
        # 进程已退出后管道应很快 EOF；给读线程一个短宽限把尾巴读完。
        # 若脚本留了继承管道 fd 的后台孙进程，EOF 不会来 —— 不等它，
        # 已捕获部分照常返回，daemon 读线程随孙进程退出自行结束。
        deadline = time.monotonic() + 2
        for reader in readers:
            reader.join(timeout=max(0.0, deadline - time.monotonic()))
        for stream in (proc.stdout, proc.stderr):
            try:
                stream.close()
            except Exception:
                pass
        stdout = out_sink.text()
        stderr = err_sink.text()
        resource_limits = {}
        try:
            with open(rlimit_status_path, encoding="utf-8") as fh:
                resource_limits = json.load(fh)
        except (OSError, ValueError):
            resource_limits = {}

    if timed_out:
        stderr = (stderr + f"\n脚本执行超时（{timeout} 秒），已终止进程组").strip()
        returncode = 124
    if plan["warning"] or plan["mode"] == "disabled":
        # 降级同用户执行必须在结果（页面可见）里明说原因与修法，
        # 不能只留日志；风险确认来源一并写明（谁放行的降级）。
        warning = plan["warning"] or (
            "脚本隔离已关闭（SCRIPT_ISOLATION_ENABLED=false）")
        source_hint = {
            "page": "已由系统管理员在页面确认降级风险",
            "env": "backend/.env 显式 SCRIPT_ISOLATION_STRICT=false",
            "none": "隔离已显式关闭",
        }[risk["source"]]
        stderr = (f"[隔离告警] {warning}；本次以平台用户执行"
                  f"（未隔离，{source_hint}）。请重跑部署脚本建 "
                  f"secscript 用户与 sudoers 恢复隔离，恢复后关闭"
                  f"页面「降级执行风险确认」即恢复默认拒绝。\n"
                  + stderr).strip()
    failed_limits = {k: v for k, v in resource_limits.items()
                     if str(v).startswith("failed")}
    if failed_limits:
        stderr = (f"[资源限制告警] 未生效: "
                  f"{', '.join(sorted(failed_limits))}（详见审计记录）\n"
                  + stderr).strip()
        if returncode == 126 and not degraded_allowed:
            stderr = ("必需资源限制设置失败，严格模式已拒绝执行。\n"
                      + stderr).strip()
    if (not shell_net["enforced"]
            and settings.SCRIPT_BLOCK_PRIVATE_NETWORK):
        stderr = (f"[网络隔离告警] 脚本私网访问未受 OS 级限制："
                  f"{shell_net['reason']}；重跑部署脚本装防火墙规则，"
                  f"恢复后关闭页面「降级执行风险确认」即恢复默认拒绝。\n"
                  + stderr).strip()
    if not scope_unit and scope_info.get("reason", "").startswith(
            "systemd scope 不可用"):
        stderr = (f"[cgroup 告警] {scope_info['reason']}；本次靠进程组 "
                  "kill + 环境标记扫描清理残留进程。\n" + stderr).strip()
    return {
        "stdout": stdout,
        "stderr": stderr,
        "exit_code": returncode,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "isolation": plan["mode"],
        # 降级明示（评审 P1-5）：不只靠 stderr 文案，结构化字段让
        # 页面/审计能直接标「本次未隔离以平台用户执行」。
        "isolation_degraded": plan["mode"] in ("degraded", "disabled"),
        "isolation_warning": plan.get("warning") or "",
        "resource_limits": resource_limits,
        "network_isolation": shell_net.get("enforced"),
        "cgroup_scope": bool(scope_unit),
        "cgroup_scope_mode": scope_info.get("mode", ""),
        "cgroup_scope_reason": scope_info.get("reason", ""),
    }


def _version_hash(code: str) -> str:
    return hashlib.sha256((code or "").encode("utf-8", "replace")).hexdigest()[:16]


def _record_script_run(
    db: Session,
    result: Dict[str, Any],
    *,
    script_id=None,
    script_name="",
    script_type="python",
    code="",
    run_by="",
    trigger="manual",
    started_at=None,
) -> None:
    """落一条审计记录。失败不该影响调用方返回，所以只打日志。"""
    try:
        from app.models.script_run import ScriptRunLog

        stdout = (result.get("stdout") or "")
        stderr = (result.get("stderr") or "")
        db.add(ScriptRunLog(
            script_id=script_id,
            script_name=script_name or "",
            script_version_hash=_version_hash(code),
            script_type=script_type or "python",
            run_by=run_by or "",
            trigger=trigger,
            exit_code=result.get("exit_code"),
            duration_ms=result.get("duration_ms"),
            stdout_tail=stdout[-8000:],
            # isolation 行拼在尾部：stderr_tail 取最后 8000 字，开头的
            # [隔离告警] 可能被截掉，审计记录里必须留得住降级事实。
            stderr_tail=(stderr + (
                "\n[resource_limits] " + json.dumps(
                    result.get("resource_limits") or {}, ensure_ascii=False)
                if result.get("resource_limits") else "") + (
                "\n[isolation] mode=%s degraded=%s warning=%s" % (
                    result.get("isolation") or "",
                    bool(result.get("isolation_degraded")),
                    result.get("isolation_warning") or "")
                if result.get("isolation") else ""))[-8000:],
            error="" if result.get("exit_code") == 0 else (stderr or stdout)[:500],
            started_at=started_at or local_now(),
            finished_at=local_now(),
        ))
        db.commit()
    except Exception as exc:
        try:
            db.rollback()
        except Exception:
            pass
        logger.warning("failed to record script run: %s", exc)


def _es_verify_certs(raw) -> bool:
    return es_verify_certs_from_config(raw)


def _get_es_config(db: Session) -> ESConfig:
    cfg_keys = ["es_host", "es_port", "es_scheme", "es_verify_certs", "es_user", "es_password", "es_index"]
    cfg = {}
    for k in cfg_keys:
        row = db.query(SystemConfig).filter(SystemConfig.key == k).first()
        cfg[k] = row.value if row else ""
    cfg = {k: effective_config_value(k, v)[0] for k, v in cfg.items()}
    try:
        port = int(cfg.get("es_port") or 9200)
    except ValueError:
        port = 9200
    return ESConfig(
        host=cfg.get("es_host") or settings.ES_HOST,
        port=port,
        scheme=cfg.get("es_scheme") or settings.ES_SCHEME,
        # 缺失/空 = 默认校验；只有显式 false 才关（并警告）。
        verify_certs=_es_verify_certs(cfg.get("es_verify_certs")),
        user=cfg.get("es_user") or "",
        password=cfg.get("es_password") or "",
        default_index=cfg.get("es_index") or settings.ES_INDEX,
    )


def _get_es_service(db: Session):
    """Cached ES service — rebuilding the client per request throws away the
    connection pool and makes the field-type cache useless."""
    return get_es_service(_get_es_config(db))


def _get_ipinfo_country(ip: str) -> Optional[str]:
    """Query ipinfo.io for a 2-letter country code. No API key needed."""
    try:
        req = urllib.request.Request(
            f"https://ipinfo.io/{ip}/json",
            headers={"User-Agent": "Mozilla/5.0 SecurityDashboard/1.0", "Accept": "application/json"},
        )
        with safe_urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read())
            return data.get("country", "") or None
    except Exception:
        return None


def _get_virustotal_info(ip: str, db: Session) -> Optional[Dict]:
    """Query VirusTotal for country info (fallback when ipinfo fails)."""
    api_key_row = db.query(SystemConfig).filter(SystemConfig.key == "virustotal_api_key").first()
    api_key = api_key_row.value if api_key_row else ""
    if not api_key:
        return None
    try:
        req = urllib.request.Request(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": api_key, "User-Agent": "SecurityDashboard/1.0"},
        )
        with safe_urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read())
            country = data.get("data", {}).get("attributes", {}).get("country", "")
            return {"country": country}
    except Exception:
        return None


COUNTRY_MAP = {
    "CN": "中国", "US": "美国", "JP": "日本", "KR": "韩国", "SG": "新加坡",
    "HK": "中国香港", "TW": "中国台湾", "DE": "德国", "FR": "法国", "GB": "英国",
    "AU": "澳大利亚", "CA": "加拿大", "IN": "印度", "RU": "俄罗斯", "BR": "巴西",
    "NL": "荷兰", "SE": "瑞典", "CH": "瑞士", "IT": "意大利", "ES": "西班牙",
    "MX": "墨西哥", "AR": "阿根廷", "ZA": "南非", "AE": "阿联酋", "SA": "沙特阿拉伯",
    "TH": "泰国", "VN": "越南", "MY": "马来西亚", "ID": "印度尼西亚", "PH": "菲律宾",
    "NG": "尼日利亚", "EG": "埃及", "TR": "土耳其", "PL": "波兰", "CZ": "捷克",
    "NO": "挪威", "DK": "丹麦", "FI": "芬兰", "PT": "葡萄牙", "UA": "乌克兰",
    "IE": "爱尔兰", "AT": "奥地利", "BE": "比利时", "CL": "智利", "CO": "哥伦比亚",
    "PE": "秘鲁", "NZ": "新西兰", "RO": "罗马尼亚", "HU": "匈牙利", "BG": "保加利亚",
    "IL": "以色列", "GR": "希腊", "PK": "巴基斯坦", "BD": "孟加拉国", "NP": "尼泊尔",
    "MM": "缅甸", "KH": "柬埔寨", "LA": "老挝", "BN": "文莱", "MN": "蒙古",
}


def _to_chinese_country(code: str) -> str:
    return COUNTRY_MAP.get((code or "").upper(), code)


def _cfg_get(db, key, default=""):
    row = db.query(SystemConfig).filter(SystemConfig.key == key).first()
    return row.value if row else default


def _insecure_ssl_context():
    """Explicitly insecure SSL context (no certificate verification).

    Kept as a named builder for the one legitimate case — Grafana/
    Prometheus on a private network with a self-signed cert — but it is
    no longer the default path: callers go through
    :func:`_grafana_ssl_context`, which only lands here when
    ``grafana_verify_certs`` is explicitly set to false.
    """
    import ssl
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _grafana_ssl_context(db):
    """Grafana/Prometheus 出站 TLS：默认校验证书。

    仅当 SystemConfig ``grafana_verify_certs`` 显式为 false（或环境
    ``GRAFANA_VERIFY_CERTS=false`` 且无 SystemConfig 行）时才不校验，
    并打警告日志。缺失/写错的值一律按校验处理。
    """
    import ssl
    raw = _cfg_get(db, "grafana_verify_certs", "")
    if config_bool(raw, default=settings.GRAFANA_VERIFY_CERTS):
        return ssl.create_default_context()
    import logging
    logging.getLogger(__name__).warning(
        "Grafana TLS 证书校验已显式关闭（grafana_verify_certs=false），存在中间人风险"
    )
    return _insecure_ssl_context()


def _grafana_headers(db):
    import base64
    auth_mode = _cfg_get(db, "grafana_auth_mode", "apikey")
    base_headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
    if auth_mode == "basic":
        user = _cfg_get(db, "grafana_user", "")
        pwd = _cfg_get(db, "grafana_password", "")
        if user and pwd:
            token = base64.b64encode(f"{user}:{pwd}".encode()).decode()
            return {**base_headers, "Authorization": f"Basic {token}"}
    else:
        api_key = _cfg_get(db, "grafana_api_key", "")
        if api_key:
            return {**base_headers, "Authorization": f"Bearer {api_key}"}
    return base_headers


# ---------------------------------------------------------------------------
# Pydantic schemas
# ---------------------------------------------------------------------------

class ScriptCreate(BaseModel):
    name: str = Field(..., max_length=128)
    script_type: str = Field("python", pattern="^(python|shell)$")
    description: str = ""
    content: str


class ScriptUpdate(BaseModel):
    name: Optional[str] = Field(default=None, max_length=128)
    script_type: Optional[str] = Field(default=None, pattern="^(python|shell)$")
    description: Optional[str] = None
    content: Optional[str] = None
    is_active: Optional[bool] = None


class ScriptExecRequest(BaseModel):
    script_ids: List[int]
    extra_env: Optional[Dict[str, str]] = {}


class AdhocExecRequest(BaseModel):
    type: str = Field("python", pattern="^(python|shell)$")
    script: str


class BlockTarget(BaseModel):
    ip: str
    env: Optional[Dict[str, str]] = None


class BlockExecRequest(BaseModel):
    script_id: int
    targets: List[BlockTarget] = Field(..., max_length=200)


class TrafficQuery(BaseModel):
    index: Optional[str] = None
    window_minutes: int = Field(30, ge=1, le=60 * 24 * 30)
    group_by_field: str = "domain"
    metric_field: str = "request_uri"
    filters: Optional[List[Dict]] = None


class PipInstallReq(BaseModel):
    package: str


class PipUninstallReq(BaseModel):
    package: str


class CustomMetricCreate(BaseModel):
    name: str = Field(..., max_length=128)
    description: str = Field(default="")
    promql: str = Field(...)
    unit: str = Field(default="")


class CustomMetricUpdate(BaseModel):
    name: Optional[str] = Field(default=None, max_length=128)
    description: Optional[str] = None
    promql: Optional[str] = None
    unit: Optional[str] = Field(default=None, max_length=32)


# ---------------------------------------------------------------------------
# Script CRUD + execution (execute/manage/block split — these run arbitrary code)
# ---------------------------------------------------------------------------

@router.get("/scripts", response_model=Response[List[dict]])
def list_scripts(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("operate", "execute_scripts", "manage_scripts")),
):
    """脚本列表。源码 ``content`` 只给 manage_scripts。

    operate（报告页勾选）与 execute_scripts（按 id 执行已保存脚本）
    都只需要名称/描述/状态 —— 执行在服务端按 id 取源码，前端从不
    需要源码。脚本里常内嵌网关密钥之类凭据，能跑不等于能看：
    execute_scripts 的语义是「跑管理者审过的脚本」，不是读源码。
    编辑入口本就要求 manage_scripts，故前端无兼容问题（content 缺失
    时编辑框按空串兜底）。
    """
    can_see_content = has_permission(current_user, "manage_scripts", db=db)
    rows = db.query(Script).order_by(Script.id.desc()).all()
    items = []
    for s in rows:
        item = {
            "id": s.id, "name": s.name, "script_type": s.script_type,
            "description": s.description,
            "is_active": s.is_active,
            "created_at": s.created_at.strftime("%Y-%m-%d %H:%M:%S") if s.created_at else None,
        }
        if can_see_content:
            item["content"] = s.content
        items.append(item)
    return Response(data=items)


@router.post("/scripts", response_model=Response)
def create_script(
    req: ScriptCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_scripts")),
):
    _require_script_execution_enabled(db)
    if _check_script_safety(req.content, req.script_type):
        return Response(code=400, msg=_check_script_safety(req.content, req.script_type))
    s = Script(
        name=req.name, script_type=req.script_type,
        description=req.description, content=req.content,
    )
    db.add(s)
    db.commit()
    db.refresh(s)
    _audit(db, current_user.username, "创建巡检脚本", s.name, detail=f"script_id={s.id}")
    return Response(msg="脚本创建成功", data={"id": s.id, "name": s.name})


@router.put("/scripts/{script_id}", response_model=Response)
def update_script(
    script_id: int,
    req: ScriptUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_scripts")),
):
    _require_script_execution_enabled(db)
    s = db.query(Script).filter(Script.id == script_id).first()
    if not s:
        return Response(code=404, msg="脚本不存在")
    if req.content is not None:
        err = _check_script_safety(req.content, req.script_type or s.script_type)
        if err:
            return Response(code=400, msg=err)
    for field in ["name", "script_type", "description", "content", "is_active"]:
        val = getattr(req, field, None)
        if val is not None:
            setattr(s, field, val)
    db.commit()
    _audit(db, current_user.username, "修改巡检脚本", s.name, detail=f"script_id={s.id}")
    return Response(msg="脚本更新成功")


@router.delete("/scripts/{script_id}", response_model=Response)
def delete_script(
    script_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_scripts")),
):
    s = db.query(Script).filter(Script.id == script_id).first()
    if not s:
        return Response(code=404, msg="脚本不存在")
    name = s.name
    db.delete(s)
    db.commit()
    _audit(db, current_user.username, "删除巡检脚本", name, detail=f"script_id={script_id}")
    return Response(msg="脚本删除成功")


@router.post("/scripts/execute", response_model=Response)
def execute_scripts(
    req: ScriptExecRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("execute_scripts")),
):
    _require_script_execution_enabled(db)
    scripts = db.query(Script).filter(
        Script.id.in_(req.script_ids), Script.is_active.is_(True)
    ).all()
    results = []
    for s in scripts:
        started = local_now()
        r = _run_script(s.content, s.script_type, env=req.extra_env or None, db=db)
        _record_script_run(
            db, r,
            script_id=s.id, script_name=s.name, script_type=s.script_type,
            code=s.content, run_by=current_user.username,
            trigger="manual", started_at=started,
        )
        results.append({"id": s.id, "name": s.name, **r})
        _audit(db, current_user.username, "执行巡检脚本", s.name,
               status="success" if r.get("exit_code") == 0 else "failure",
               detail=f"script_id={s.id} exit_code={r.get('exit_code')}")
    return Response(data={"results": results, "total": len(results)})


@router.post("/block", response_model=Response)
def execute_block(
    req: BlockExecRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("block_ip")),
):
    """旧脚本封禁接口（兼容保留）：内部复用统一封堵服务 script 渠道，
    同样落 blocklist 台账，不再是第二套执行逻辑。"""
    _require_script_execution_enabled(db)
    from app.services import auto_block as ab
    script = db.query(Script).filter(
        Script.id == req.script_id, Script.is_active.is_(True)
    ).first()
    if not script:
        return Response(code=404, msg="封堵脚本不存在或已停用")
    results = []
    for t in req.targets:
        env = dict(t.env or {})
        domain = env.get("TARGET_DOMAIN", "")
        # TARGET_IP/TARGET_DOMAIN 是保留键（夜评 P1-17）：不透传
        # 调用方 env 里的值，脚本实际收到的由封堵服务按台账
        # 目标（t.ip / domain）强制注入，防止 env 覆盖 TARGET_IP
        # 绕白名单、台账与实际封堵不一致。
        env.pop("TARGET_IP", None)
        env.pop("TARGET_DOMAIN", None)
        outcomes = ab.block_ip(
            db, t.ip, ["script"], source="旧脚本封禁接口",
            reason=f"封堵脚本「{script.name}」", operator=current_user.username,
            domain=domain, script_id=script.id, env_extra=env)
        outcome = outcomes[0] if outcomes else {}
        ref = ab.ScriptChannel.parse_ref(
            (db.query(ab.BlocklistEntry)
             .filter(ab.BlocklistEntry.id == outcome.get("entry_id")).first()
             .external_ref if outcome.get("entry_id") else "") or "")
        results.append({
            "ip": t.ip, "name": script.name,
            "exit_code": ref.get("exit_code",
                                  0 if outcome.get("status") == "active" else 1),
            "stdout": ref.get("output", ""),
            "stderr": "" if outcome.get("status") == "active"
                      else outcome.get("message", ""),
            "status": outcome.get("status"), "entry_id": outcome.get("entry_id"),
        })
    return Response(data={"results": results, "total": len(results)})


@router.post("/execute", response_model=Response)
def execute_adhoc(
    req: AdhocExecRequest,
    db: Session = Depends(get_db),
    # adhoc = 现写任意代码立刻跑，归 manage_scripts；只有
    # execute_scripts 的人只能跑已保存（经管理者审过）的脚本。
    current_user: User = Depends(require_permission("manage_scripts")),
):
    _require_script_execution_enabled(db)
    started = local_now()
    result = _run_script(req.script, req.type, db=db)
    _record_script_run(
        db, result,
        script_id=None, script_name="(adhoc)", script_type=req.type,
        code=req.script, run_by=current_user.username,
        trigger="adhoc", started_at=started,
    )
    _audit(db, current_user.username, "执行adhoc脚本", req.type,
           status="success" if result.get("exit_code") == 0 else "failure",
           detail=f"exit_code={result.get('exit_code')}")
    return Response(data=result)


@router.get("/scripts/{script_id}/runs", response_model=Response)
def list_script_runs(
    script_id: int,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_scripts", "execute_scripts")),
):
    """审计：某个脚本的历史执行记录（谁跑的、哪一版、结果、耗时）。"""
    from app.models.script_run import ScriptRunLog

    q = db.query(ScriptRunLog).filter(ScriptRunLog.script_id == script_id)
    total = q.count()
    rows = (
        q.order_by(ScriptRunLog.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return Response(data={
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [{
            "id": r.id,
            "script_id": r.script_id,
            "script_name": r.script_name,
            "script_version_hash": r.script_version_hash,
            "script_type": r.script_type,
            "run_by": r.run_by,
            "trigger": r.trigger,
            "exit_code": r.exit_code,
            "duration_ms": r.duration_ms,
            "stdout_tail": r.stdout_tail,
            "stderr_tail": r.stderr_tail,
            "error": r.error,
            "started_at": r.started_at.isoformat() if r.started_at else None,
            "finished_at": r.finished_at.isoformat() if r.finished_at else None,
        } for r in rows],
    })


# ---------------------------------------------------------------------------
# Traffic inspection
# ---------------------------------------------------------------------------

# 流量聚合的字段白名单（评审 P1-4）：与原始日志同一口径收紧——只能
# 聚合页面上有的 nginx 流量字段（前端分组选项 domain/src_ip/
# request_uri/user_agent + 常用状态/方法），任意字段聚合等于绕过
# 原始日志字段白名单去摸 Cookie/token 之类敏感字段的分布。
_TRAFFIC_FIELDS = frozenset({
    "domain", "server_name", "src_ip", "request_uri", "request_url",
    "user_agent", "request_method", "request_status", "status",
})
_TRAFFIC_OPERATORS = frozenset({"equals", "contains", "gt", "lt", "gte", "lte"})
_TRAFFIC_MAX_FILTERS = 20
_TRAFFIC_MAX_VALUE_LEN = 500


def _traffic_field_allowed(field: str) -> bool:
    base = field[:-len(".keyword")] if field.endswith(".keyword") else field
    return base in _TRAFFIC_FIELDS


@router.post("/traffic", response_model=Response)
def inspect_traffic(
    req: TrafficQuery,
    db: Session = Depends(get_db),
    # 与原始日志一致：流量聚合也是 ES 直查，需 view_raw_logs。
    # 此前只要求登录，任意登录用户可聚合任意索引/字段（评审 P1-4）。
    current_user: User = Depends(require_permission("view_raw_logs")),
):
    es = _get_es_service(db)
    # index 只认系统配置的默认索引（与原始日志同一口径），不接受
    # 请求指定任意索引；传了不一致的明确报错，不静默改查别的索引。
    index = es.config.default_index
    if req.index and req.index != index:
        return Response(
            code=400,
            msg=f"流量巡检只查配置的默认索引（{index}），不支持指定其它索引")
    if not _traffic_field_allowed(req.group_by_field or ""):
        return Response(
            code=400,
            msg=f"分组字段不在允许范围：{req.group_by_field}"
                f"（允许：{'/'.join(sorted(_TRAFFIC_FIELDS))}，可带 .keyword）")
    if req.filters and len(req.filters) > _TRAFFIC_MAX_FILTERS:
        return Response(code=400, msg=f"过滤条件过多（上限 {_TRAFFIC_MAX_FILTERS} 条）")
    # 过滤条件先全量校验再碰 ES：非法请求不该先去查字段类型。
    for filt in req.filters or []:
        field = str(filt.get("field", "") or "")
        if not field:
            continue
        if not _traffic_field_allowed(field):
            return Response(code=400, msg=f"过滤字段不在允许范围：{field}")
        if filt.get("operator", "equals") not in _TRAFFIC_OPERATORS:
            return Response(
                code=400, msg=f"不支持的过滤操作符：{filt.get('operator')}")
        if len(str(filt.get("value", ""))) > _TRAFFIC_MAX_VALUE_LEN:
            return Response(
                code=400,
                msg=f"过滤值过长（上限 {_TRAFFIC_MAX_VALUE_LEN} 字符）")
    gte = utc_iso(utc_naive() - timedelta(minutes=req.window_minutes))
    try:
        field_types = es.get_index_fields(index) if es.client else {}
    except Exception:
        # ES 不可达时字段类型未知，按原字段名查，下面的 search 会
        # 给出明确的「ES查询失败」，不在这里先抛 500。
        field_types = {}
    must_clauses = [{"range": {"@timestamp": {"gte": gte}}}]
    if req.filters:
        for filt in req.filters:
            field = str(filt.get("field", "") or "")
            op = filt.get("operator", "equals")
            val = filt.get("value", "")
            if not field:
                continue
            ft = field_types.get(field)
            if ft == "text" and field_types.get(f"{field}.keyword"):
                field = f"{field}.keyword"
            if op == "equals":
                must_clauses.append({"term": {field: val}})
            elif op == "contains":
                # contains 按字面子串匹配，转义通配符（与原始日志一致）
                escaped = (str(val).replace("\\", "\\\\")
                           .replace("*", "\\*").replace("?", "\\?"))
                must_clauses.append({"wildcard": {field: f"*{escaped}*"}})
            elif op == "gt":
                must_clauses.append({"range": {field: {"gt": val}}})
            elif op == "lt":
                must_clauses.append({"range": {field: {"lt": val}}})
            elif op == "gte":
                must_clauses.append({"range": {field: {"gte": val}}})
            elif op == "lte":
                must_clauses.append({"range": {field: {"lte": val}}})
    group_field = req.group_by_field
    if field_types.get(group_field) == "text" and field_types.get(f"{group_field}.keyword"):
        group_field = f"{group_field}.keyword"
    body = {
        "size": 0,
        "query": {"bool": {"must": must_clauses}},
        "aggs": {
            "by_field": {
                "terms": {"field": group_field, "size": 100},
                "aggs": {"unique_docs": {"cardinality": {"field": "request_uri.keyword"}}},
            }
        },
    }
    try:
        res = es.client.search(index=index, body=body)
        buckets = res.get("aggregations", {}).get("by_field", {}).get("buckets", [])
        summary = es.terms_bucket_summary(res)
        domains = [
            {"key": b["key"], "count": b["doc_count"], "unique_uris": b.get("unique_docs", {}).get("value", 0)}
            for b in buckets
        ]
        return Response(data={
            "domains": domains, **summary,
            "window_minutes": req.window_minutes,
            "group_by_field": req.group_by_field,
            "index": index,
        })
    except Exception as e:
        return Response(code=500, msg=f"ES查询失败: {str(e)}")


# ---------------------------------------------------------------------------
# Prometheus direct metrics
# ---------------------------------------------------------------------------

# CPU% 统一口径：100 * (1 - 每核 idle 占比的平均)。
# node_cpu_seconds_total 是每核每 mode 一条 series（user/system/iowait/
# irq/softirq/steal/nice/idle 约 8 个 mode）。旧写法
# avg by (instance) (rate(...{mode!="idle"}[5m])) * 100 的分母是
# 「核数 × 非 idle mode 数」而不是核数，真实 70% 只显示约 10%，
# 低估约 7 倍。只取 idle 一条 mode/核，avg 的分母才是核数。
CPU_PERCENT_EXPR = '100 * (1 - avg by (instance) (rate(node_cpu_seconds_total{mode="idle"}[5m])))'
# 内存/磁盘每 instance 本来就一条 series，但同 instance 被多个 job 采集、
# 或同一 mountpoint 有多条 device series 时，不聚合会把重复 series 的点
# 全塞进同一时间轴。avg/max by (instance) 收敛到一台机器一条。
MEM_PERCENT_EXPR = (
    "avg by (instance) ((node_memory_MemTotal_bytes"
    " - node_memory_MemAvailable_bytes) / node_memory_MemTotal_bytes * 100)"
)


# 磁盘监控全部真实挂载点，不再写死 "/" 与 "/data/logs"——数据盘挂在
# /data、/mnt、/home 等处时旧口径根本不显示。过滤口径按 node_exporter
# 常规排除：伪文件系统 fstype（tmpfs/overlay/squashfs 等不是真实磁盘，
# 容量是内存/镜像层）与系统路径（/proc、/sys、/dev、/run 及 docker/
# kubelet/snap 内部挂载，数量多且与宿主机磁盘重复）；/boot（含
# /boot/efi）是引导分区，不纳入磁盘用量监控。
DISK_FSTYPE_EXCLUDE = (
    "tmpfs|ramfs|overlay|squashfs|devtmpfs|proc|sysfs|cgroup|cgroup2|"
    "devpts|mqueue|debugfs|tracefs|securityfs|pstore|bpf|configfs|"
    "fusectl|hugetlbfs|autofs|binfmt_misc|nsfs|efivarfs"
)
DISK_MOUNTPOINT_EXCLUDE = (
    "/(proc|sys|dev|run|boot)(/.*)?|/var/lib/docker(/.*)?|"
    "/var/lib/kubelet(/.*)?|/snap(/.*)?"
)
_DISK_SELECTOR = (
    f'{{fstype!~"{DISK_FSTYPE_EXCLUDE}",'
    f'mountpoint!~"{DISK_MOUNTPOINT_EXCLUDE}"}}'
)
# 一条查询带 mountpoint/device 标签聚合出全部挂载点，不逐挂载点发请求。
# 用 avail 而非 free 对齐 df Use%（free 含 reserved blocks 会偏低）。
# 必须保留 device：bind mount/容器卷会把同一块盘再挂到 /www/python
# 这类路径，node_exporter 能看到该 mountpoint，但 df -h 默认折叠
# bind mount，用户看到的真实盘只有 / 与 /data/logs。Python 层再按
# (instance, device) 去重选主挂载点，口径与 df -h 一致。
DISK_PERCENT_EXPR = (
    "max by (instance, mountpoint, device) ("
    f"(node_filesystem_size_bytes{_DISK_SELECTOR}"
    f" - node_filesystem_avail_bytes{_DISK_SELECTOR})"
    f" / node_filesystem_size_bytes{_DISK_SELECTOR} * 100)"
)


def _clamp_percent(value):
    """百分比钳到 0-100：rate 外推可让 CPU% 略超 100 或为负。"""
    if value is None:
        return None
    return round(min(100.0, max(0.0, float(value))), 2)


def _dedupe_disk_rows(rows, value_key="avg"):
    """同一 instance+device 多个 mountpoint 只保留主挂载点。

    bind mount（如 /www/python 与 / 同为 /dev/root）不是一块新盘，
    df -h 默认也不显示。主挂载点选择：/ 最优先，其次路径最短，
    再按路径字典序稳定排序。device 缺失时不猜测同盘，按 mountpoint
    独立保留，避免把不同盘误合并。同 mountpoint 多 device（叠加
    挂载）先保留用量最高的一条，延续此前 max 口径。
    """
    by_mount = {}
    for row in rows:
        key = (row.get("instance", ""), row.get("mountpoint", ""))
        current = by_mount.get(key)
        if current is None or (row.get(value_key) or 0) > (current.get(value_key) or 0):
            by_mount[key] = row

    def primary_rank(row):
        mountpoint = row.get("mountpoint", "")
        return (mountpoint != "/", len(mountpoint), mountpoint)

    by_device = {}
    for row in sorted(by_mount.values(), key=primary_rank):
        device = row.get("device") or ""
        # 无 device 标签时以 mountpoint 作唯一键，不跨挂载点合并。
        key = (row.get("instance", ""), device or f"mount:{row.get('mountpoint', '')}")
        by_device.setdefault(key, row)
    return list(by_device.values())


@router.get("/prometheus-metrics", response_model=Response)
def prometheus_metrics(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("view_business")),
):
    prom_url = _cfg_get(db, "prometheus_url", "http://localhost:9090")
    prom_user = _cfg_get(db, "prometheus_user", "")
    prom_pwd = _cfg_get(db, "prometheus_password", "")

    def _query(q: str) -> Optional[float]:
        try:
            req = urllib.request.Request(
                f"{prom_url}/api/v1/query",
                data=urllib.parse.urlencode({"query": q}).encode(),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            if prom_user:
                import base64
                req.add_header(
                    "Authorization",
                    "Basic " + base64.b64encode(f"{prom_user}:{prom_pwd}".encode()).decode(),
                )
            with safe_urlopen(req, timeout=5) as resp:
                result = json.loads(resp.read())
                vals = result.get("data", {}).get("result", [])
                if vals:
                    return float(vals[0]["value"][1])
        except Exception:
            return None
        return None

    def _query_vector(q: str):
        try:
            req = urllib.request.Request(
                f"{prom_url}/api/v1/query",
                data=urllib.parse.urlencode({"query": q}).encode(),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            if prom_user:
                import base64
                req.add_header(
                    "Authorization",
                    "Basic " + base64.b64encode(f"{prom_user}:{prom_pwd}".encode()).decode(),
                )
            with safe_urlopen(req, timeout=5) as resp:
                result = json.loads(resp.read())
                return [
                    {"instance": item.get("metric", {}).get("instance", "unknown"),
                     "mountpoint": item.get("metric", {}).get("mountpoint", ""),
                     "device": item.get("metric", {}).get("device", ""),
                     "value": float(item["value"][1])}
                    for item in result.get("data", {}).get("result", [])
                ]
        except Exception:
            return []

    try:
        # 先按 instance 聚合（与系统监控 range 查询同一口径），再 avg 到
        # 全局一条。旧写法除以全部 series 数（核×mode）且 _query 只取
        # vals[0] 任意一条 cpu/mode series，数值完全不对。
        cpu = _query(f"avg({CPU_PERCENT_EXPR})")
        mem = _query(f"avg({MEM_PERCENT_EXPR})")
        # 磁盘瞬时口径：全部真实挂载点里最满的一个（max），不是只看 "/"
        # 也不是各挂载均值——均值会把一块快满的数据盘稀释掉。disks 明细
        # 逐 instance+mountpoint 一并返回。
        disk_rows = _dedupe_disk_rows(_query_vector(DISK_PERCENT_EXPR), "value")
        disk = max((r["value"] for r in disk_rows), default=None)
        # 瞬时查询只有一个采样点，不存在「峰值」。早先这里写 `peak = cpu * 1.2`
        # —— 那是编的数字，报告里会当成事实。瞬时路径一律 peak = avg。
        cpu_avg = _clamp_percent(cpu)
        mem_avg = _clamp_percent(mem)
        disk_avg = _clamp_percent(disk)
        return Response(data={
            "connected": True,
            "cpu": {"avg": cpu_avg, "peak": cpu_avg},
            "memory": {"avg": mem_avg, "peak": mem_avg} if mem_avg is not None else None,
            "disk": {"avg": disk_avg, "peak": disk_avg} if disk_avg is not None else None,
            "disks": [
                {"instance": r["instance"], "mountpoint": r["mountpoint"],
                 "device": r.get("device", ""),
                 "avg": _clamp_percent(r["value"]), "peak": _clamp_percent(r["value"])}
                for r in sorted(disk_rows, key=lambda r: -r["value"])
            ],
        })
    except Exception as e:
        return Response(data={"connected": False, "error": str(e)})


# ---------------------------------------------------------------------------
# Grafana / Prometheus metrics
# ---------------------------------------------------------------------------

# 数据源发现的结果缓存。每次打开系统监控都要走 /api/datasources，而这一趟往返
# 实测 810ms 起步（Grafana 在远端，地板价就是网络 RTT），uid 又几乎不变。
# 原先 grafana_metrics 和 _compute_server_metrics 各查一次，一次页面加载白付
# 两趟。缓存 5 分钟：数据源增删是极低频操作，改完最多等 5 分钟。
_DISCO_CACHE: dict = {}
_DISCO_TTL_SECONDS = 300


def _discover_prometheus(db: Session):
    """返回 ``(prom_url, prom_uid, err)``，结果缓存 :data:`_DISCO_TTL_SECONDS` 秒。"""
    grafana_url = (_cfg_get(db, "grafana_url", "") or "").rstrip("/")
    if not grafana_url:
        return "", "", "grafana_url 未配置"

    now = time.time()
    hit = _DISCO_CACHE.get(grafana_url)
    if hit and hit[0] > now:
        return hit[1], hit[2], None

    headers = _grafana_headers(db)
    headers["Content-Type"] = "application/json"
    ctx = _grafana_ssl_context(db)
    try:
        req = urllib.request.Request(f"{grafana_url}/api/datasources", headers=headers)
        with safe_urlopen(req, timeout=5, context=ctx) as resp:
            for ds in json.loads(resp.read()):
                if ds.get("type") == "prometheus":
                    prom_url = ds.get("url", "").rstrip("/")
                    prom_uid = str(ds.get("uid", ""))
                    _DISCO_CACHE[grafana_url] = (now + _DISCO_TTL_SECONDS, prom_url, prom_uid)
                    return prom_url, prom_uid, None
    except Exception as exc:
        return "", "", f"无法从 Grafana 获取 Prometheus 数据源（{exc}）"
    return "", "", "无法从 Grafana 获取 Prometheus 数据源"


def _compute_server_metrics(db: Session, end_ts: int, seconds: int):
    """CPU / memory / disk avg+peak per server over [end_ts - seconds, end_ts].

    Returns ``(servers, prom_url, error)`` where each server is
    ``{instance, alias, cpu:{avg,peak}, memory:{avg,peak}, disks:[...]}``.
    """
    grafana_url = _cfg_get(db, "grafana_url", "http://localhost:3000").rstrip("/")
    if not grafana_url:
        return [], "", "grafana_url 未配置"
    prom_url, prom_uid, disco_err = _discover_prometheus(db)
    if not prom_uid:
        return [], prom_url, disco_err or "无法从 Grafana 获取 Prometheus 数据源"
    headers = _grafana_headers(db)
    headers["Content-Type"] = "application/json"
    ctx = _grafana_ssl_context(db)

    _step = 30 if seconds <= 1800 else (60 if seconds <= 7200 else (300 if seconds <= 86400 else 900))
    start = end_ts - seconds

    def _query_range(expr: str, key_fields=("instance",)):
        try:
            proxy_url = f"{grafana_url}/api/datasources/proxy/uid/{prom_uid}"
            params = urllib.parse.urlencode({"query": expr, "start": start, "end": end_ts, "step": _step})
            req = urllib.request.Request(f"{proxy_url}/api/v1/query_range?{params}", headers=headers)
            with safe_urlopen(req, timeout=5, context=ctx) as resp:
                result = json.loads(resp.read())
            out = {}
            for item in result.get("data", {}).get("result", []):
                metric = item.get("metric", {})
                key = tuple(metric.get(f, "unknown") for f in key_fields)
                if len(key_fields) == 1:
                    key = key[0]
                out.setdefault(key, [])
                for ts_str, val_str in item.get("values", []):
                    # 均为百分比指标，钳到 0-100（rate 外推可略超界）
                    out[key].append({
                        "timestamp": int(float(ts_str)),
                        "value": min(100.0, max(0.0, float(val_str))),
                    })
            return out
        except Exception:
            return {}

    def _stats(series):
        if not series:
            return None, None
        vals = [min(100.0, max(0.0, item["value"])) for item in series]
        return round(sum(vals) / len(vals), 2), round(max(vals), 2)

    # 必须按 instance 聚合：不聚合时 node_cpu_seconds_total 是每核每 mode
    # 一条，实测 3 台机器 448 条 series。口径见 CPU_PERCENT_EXPR 注释——
    # 旧 avg(mode!="idle") 分母是核数×mode 数，CPU% 低估约 7 倍。
    cpu_expr = CPU_PERCENT_EXPR
    mem_expr = MEM_PERCENT_EXPR
    # 磁盘一条查询出全部真实挂载点（instance+mountpoint 聚合），
    # 不再写死 "/" 与 "/data/logs" 两个挂载点逐个查。
    disk_expr = DISK_PERCENT_EXPR

    cpu_series, mem_series, disk_series = {}, {}, {}
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = {
            pool.submit(_query_range, cpu_expr): "cpu",
            pool.submit(_query_range, mem_expr): "mem",
            pool.submit(_query_range, disk_expr, ("instance", "mountpoint", "device")): "disk",
        }
        for fut in as_completed(futures):
            key = futures[fut]
            try:
                result = fut.result()
            except Exception as exc:
                result = {}
                logger.warning("_query_range %s failed: %s", key, exc)
            if key == "cpu":
                cpu_series = result
            elif key == "mem":
                mem_series = result
            elif key == "disk":
                disk_series = result

    try:
        aliases = json.loads(_cfg_get(db, "server_aliases", "{}"))
    except Exception:
        aliases = {}

    disk_instances = {inst for (inst, _mp, _dev) in disk_series}
    all_instances = set(cpu_series) | set(mem_series) | disk_instances
    servers = []
    for inst in sorted(all_instances):
        cpu_avg, cpu_peak = _stats(cpu_series.get(inst, []))
        mem_avg, mem_peak = _stats(mem_series.get(inst, []))
        disks = []
        for (d_inst, mountpoint, device), vals in disk_series.items():
            if d_inst != inst or not vals:
                continue
            d_avg, d_peak = _stats(vals)
            disks.append({"instance": inst, "mountpoint": mountpoint,
                          "device": device, "avg": d_avg,
                          "peak": d_peak, "series": vals})
        # bind mount 同 device 只留主挂载点（如 /www/python 与 / 同盘
        # 只显示 /），巡检报告复用本结果，口径自动同步。
        disks = _dedupe_disk_rows(disks)
        # "/" 排第一，其余按均值用量降序，快满的盘先被看到。
        disks.sort(key=lambda d: (d["mountpoint"] != "/",
                                  -(d["avg"] or 0), d["mountpoint"]))
        servers.append({
            "instance": inst,
            "alias": aliases.get(inst, ""),
            "cpu": {"avg": cpu_avg, "peak": cpu_peak},
            "memory": {"avg": mem_avg, "peak": mem_peak},
            "disks": disks,
            "cpu_series": cpu_series.get(inst, []),
            "memory_series": mem_series.get(inst, []),
        })
    return servers, prom_url, None


# /grafana-metrics 的响应缓存。Grafana 在远端，单趟往返地板价 ~810ms，
# 一次页面加载要 4~5 趟，实测 3.4 秒。指标本身是分钟级粒度，30 秒内的
# 重复查询拿到的是同一批数据，没必要再跑一遍 —— 切时间范围/回到本页都秒开。
# 「刷新」按钮传 refresh=1 强制穿透，避免用户点刷新却看到旧数据。
_METRICS_CACHE: dict = {}
_METRICS_TTL_SECONDS = 30


@router.get("/grafana-metrics", response_model=Response)
def grafana_metrics(
    time_range: str = Query(default="1h", pattern="^(30m|1h|6h|today|1d|7d)$"),
    refresh: int = Query(default=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("view_business")),
):
    """Grafana system metrics.

    Pulls the Prometheus data source from Grafana, then uses
    ``/api/v1/query_range`` for history. ``time_range``: 30m | 1h | 6h | today | 1d | 7d.
    """
    cached = _METRICS_CACHE.get(time_range)
    if not refresh and cached and cached[0] > time.time():
        return Response(data=cached[1])

    def _finish(payload: dict) -> Response:
        _METRICS_CACHE[time_range] = (time.time() + _METRICS_TTL_SECONDS, payload)
        return Response(data=payload)

    grafana_url = _cfg_get(db, "grafana_url", "http://localhost:3000").rstrip("/")
    if not grafana_url:
        return _finish({"connected": False, "error": "grafana_url 未配置"})

    prom_url, prom_uid, disco_err = _discover_prometheus(db)
    headers = _grafana_headers(db)
    headers["Content-Type"] = "application/json"
    ctx = _grafana_ssl_context(db)

    if not prom_uid:
        return _finish({
            "connected": False,
            "error": disco_err or "无法从 Grafana 获取 Prometheus 数据源，请检查 Grafana 数据源配置",
        })

    _range_map = {"30m": 1800, "1h": 3600, "6h": 21600, "today": 86400, "1d": 86400, "7d": 604800}
    _seconds = _range_map.get(time_range, 3600)
    _time_label_map = {
        "30m": "最近 30 分钟", "1h": "最近 1 小时", "6h": "最近 6 小时", "today": "今日",
        "1d": "最近 1 天", "7d": "最近 7 天",
    }
    _time_label = _time_label_map.get(time_range, "最近 1 小时")
    _step = 30 if _seconds <= 1800 else (60 if _seconds <= 7200 else (300 if _seconds <= 86400 else 900))

    now = int(time.time())
    servers, prom_url, _err = _compute_server_metrics(db, now, _seconds)
    if not servers:
        return _finish({
            "connected": _err is None,
            "source": "grafana",
            "prom_url": prom_url,
            "time_range": _time_label,
            "servers": [],
            "custom": [],
            "error": _err or "未查询到任何服务器指标，请确认 Prometheus 已采集 node_exporter 数据",
        })

    # Custom metrics: instant value + trend series.
    def _query_range(expr: str, key_fields=("instance",)):
        try:
            proxy_url = f"{grafana_url}/api/datasources/proxy/uid/{prom_uid}"
            params = urllib.parse.urlencode({"query": expr, "start": now - _seconds, "end": now, "step": _step})
            req = urllib.request.Request(f"{proxy_url}/api/v1/query_range?{params}", headers=headers)
            with safe_urlopen(req, timeout=5, context=ctx) as resp:
                result = json.loads(resp.read())
            out = {}
            for item in result.get("data", {}).get("result", []):
                inst = item.get("metric", {}).get("instance", "unknown")
                out.setdefault(inst, [])
                for ts_str, val_str in item.get("values", []):
                    out[inst].append({"timestamp": int(float(ts_str)), "value": float(val_str)})
            return out
        except Exception:
            return {}

    def _query_instant(expr: str):
        try:
            proxy_url = f"{grafana_url}/api/datasources/proxy/uid/{prom_uid}"
            params = urllib.parse.urlencode({"query": expr})
            req = urllib.request.Request(f"{proxy_url}/api/v1/query?{params}", headers=headers)
            with safe_urlopen(req, timeout=5, context=ctx) as resp:
                result = json.loads(resp.read())
            out = {}
            for item in result.get("data", {}).get("result", []):
                inst = item.get("metric", {}).get("instance", "unknown")
                out[inst] = float(item.get("value", ["", 0])[1])
            return out
        except Exception:
            return {}

    custom_metrics = db.query(CustomMetric).all()
    custom_results = []
    if custom_metrics:
        instant_map = {}
        range_map = {}
        # 一个池子同时发 instant 和 range。原来是两批串行 —— 等全部 instant
        # 回来才发 range，自定义指标一多就得等两倍时间。反正都是发出去等结果，
        # 合成一批墙钟时间取 max 而不是 sum。
        jobs = []
        with ThreadPoolExecutor(max_workers=8) as pool:
            for m in custom_metrics:
                jobs.append((pool.submit(_query_instant, m.promql), "instant", m))
                jobs.append((pool.submit(_query_range, m.promql), "range", m))
            for fut, kind, m in jobs:
                try:
                    res = fut.result()
                except Exception:
                    res = {}
                (instant_map if kind == "instant" else range_map)[m.id] = res

        # 拼结果放到池子外面，并按 custom_metrics 的顺序走 —— 原先挂在
        # as_completed 上，返回顺序看谁先回来，刷新两次列表顺序都不一样。
        for m in custom_metrics:
            series_data = []
            for _inst, pts in range_map.get(m.id, {}).items():
                series_data.extend(pts)
            seen_ts = set()
            series_data_dedup = []
            for p in sorted(series_data, key=lambda x: x["timestamp"]):
                if p["timestamp"] not in seen_ts:
                    seen_ts.add(p["timestamp"])
                    series_data_dedup.append(p)
            custom_results.append({
                "id": m.id, "name": m.name, "description": m.description,
                "promql": m.promql, "unit": m.unit,
                "values": [{"instance": inst, "value": round(v, 4)} for inst, v in instant_map.get(m.id, {}).items()],
                "series_data": series_data_dedup,
            })

    return _finish({
        "connected": True,
        "source": "grafana",
        "prom_url": prom_url,
        "grafana_url": grafana_url,
        "time_range": _time_label,
        "servers": servers,
        "custom": custom_results,
    })


# ---------------------------------------------------------------------------
# VirusTotal / ipinfo country lookup
# ---------------------------------------------------------------------------

@router.post("/lookup-country", response_model=Response)
def lookup_country(
    req: List[str] = Body(..., max_length=500),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("view_business")),
):
    """Lookup country for multiple IPs via ipinfo.io (primary) + VirusTotal (fallback)."""
    results = {}
    for ip in req:
        country_code = _get_ipinfo_country(ip)
        if country_code:
            results[ip] = _to_chinese_country(country_code)
            continue
        raw = _get_virustotal_info(ip, db)
        results[ip] = _to_chinese_country(raw.get("country", "")) if raw else ""
    return Response(data=results)


# ---------------------------------------------------------------------------
# Python interpreter selection (admin only — picking a binary is RCE-adjacent)
# ---------------------------------------------------------------------------

class InterpreterTestReq(BaseModel):
    path: str = Field(..., min_length=1, max_length=512)


def _interpreter_candidates() -> List[str]:
    """Paths worth probing. Deliberately does **not** resolve through PATH.

    ``shutil.which`` would reintroduce the PATH drift the resolver exists to
    avoid, so only absolute locations are listed. Neighbours of the running
    interpreter are included because a venv's ``bin/`` usually holds the
    versioned names alongside the one we execute.

    Dedupe is by the **literal** normalized path only. Collapsing via realpath
    here would be wrong: a venv's ``bin/python`` is a symlink to the system
    interpreter, so the system one would vanish from the list even though it has
    different site-packages. Post-probe dedupe separates them by ``is_venv``.
    """
    found: List[str] = []
    seen = set()

    def _add(p: Optional[str]) -> None:
        if not p:
            return
        p = os.path.normpath(str(p))
        name = os.path.basename(p)
        # python3-config / python3.10-dbg are not interpreters.
        if name.endswith("-config") or name.endswith("-dbg") or name.endswith("-dm"):
            return
        if p in seen:
            return
        seen.add(p)
        found.append(p)

    _add(sys.executable)
    base = getattr(sys, "base_prefix", None) or sys.prefix
    for pat in (f"{base}/bin/python*", "/usr/bin/python*", "/usr/local/bin/python*",
                "/usr/bin/python", "/usr/local/bin/python"):
        for hit in sorted(glob.glob(pat)):
            _add(hit)
    # Versioned siblings of the running interpreter (venv bin dir).
    exe_dir = os.path.dirname(sys.executable) if sys.executable else ""
    if exe_dir:
        for hit in sorted(glob.glob(os.path.join(exe_dir, "python*"))):
            _add(hit)
    return found


def _effective_interpreter(db: Session, *, execute: bool = False) -> Dict[str, Any]:
    """当前生效解释器。execute=False（GET）只读探测缓存，绝不
    执行二进制（深夜 P1-6：GET 触发执行可被预取/跨站借力）；
    execute=True 只供显式 POST 发现/测试路径。"""
    path = _resolve_python_bin(db)
    if not os.path.isabs(path):
        probed = {"path": path, "ok": False, "error": "非绝对路径"}
    elif execute:
        probed = _probe_python(path, db)
    else:
        probed = _probe_python_cached(path)
    return {
        "path": path,
        "source": _python_source(db),
        # An ops pin must be visible as a lock, otherwise the admin edits the
        # page and believes the change took effect while env overrides it.
        "locked": bool(settings.SCRIPT_PYTHON_BIN),
        "configured": path,
        "ok": bool(probed.get("ok")),
        "version": probed.get("version", ""),
        "is_venv": bool(probed.get("is_venv")),
        "has_pip": bool(probed.get("has_pip")),
        "error": probed.get("error", ""),
        "isolation": probed.get("isolation", ""),
        "warning": probed.get("warning", ""),
        "cached": bool(probed.get("cached")),
    }


def _interpreter_list(db: Session, *, execute: bool) -> Dict[str, Any]:
    effective = _effective_interpreter(db, execute=execute)
    cur_key = None
    if effective.get("ok"):
        cur_key = (os.path.realpath(effective["path"]),
                   True if effective.get("is_venv") else False)
    items, seen = [], set()
    for path in _interpreter_candidates():
        info = _probe_python(path, db) if execute \
            else _probe_python_cached(path)
        # A venv and its base share a realpath but differ in site-packages, so
        # is_venv is part of the identity. Without it the system interpreter
        # disappears behind the venv symlink target. Cache-miss rows have
        # is_venv unknown (False): dedupe then only collapses exact
        # realpath duplicates until a POST discovery fills real values.
        key = (info.get("realpath") or os.path.normpath(path),
               bool(info.get("is_venv")))
        if key in seen and execute:
            continue
        if key in seen and os.path.normpath(path) in {
                os.path.normpath(i["path"]) for i in items}:
            continue
        seen.add(key)
        info["is_current"] = (
            bool(cur_key) and key == cur_key) or (
            not execute
            and os.path.normpath(path)
            == os.path.normpath(effective["path"]))
        items.append(info)
    return {"effective": effective, "items": items}


@router.get("/python-interpreters", response_model=Response[dict])
def list_python_interpreters(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_scripts")),
):
    """解释器列表（只读缓存版）：GET 绝不执行探测（深夜 P1-6）。

    未探测过的候选以 ok=False + 「尚未探测」占位；真探测走
    POST /python-interpreters/discover（脚本执行总开关 + 统一
    执行闸），结果回填缓存后 GET 即可见。
    """
    return Response(data=_interpreter_list(db, execute=False))


@router.post("/python-interpreters/discover", response_model=Response[dict])
def discover_python_interpreters(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_scripts")),
):
    """显式发现并实测解释器候选（执行二进制，故 POST + 总开关）。"""
    _require_script_execution_enabled(db)
    return Response(data=_interpreter_list(db, execute=True))


@router.post("/python-interpreters/test", response_model=Response[dict])
def test_python_interpreter(
    req: InterpreterTestReq,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_scripts")),
):
    """Validate a custom interpreter path before it is saved.

    Gated by the script-execution switch because this executes an admin-supplied
    binary. It must answer like Python (the probe payload) — that stops a bare
    ``/bin/bash`` or ``/tmp/evil`` from being saved as the interpreter.
    """
    _require_script_execution_enabled(db)
    return Response(data=_probe_python(req.path, db))


@router.get("/python-interpreters/effective", response_model=Response[dict])
def get_effective_interpreter(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("operate", "execute_scripts", "manage_scripts")),
):
    """Which interpreter scripts will actually use. Read-only, for the scripts page.

    Read-only, so ``operate`` (scripts page) or either script permission
    suffices. Discovery/probing stays ``manage_scripts``-only.
    """
    return Response(data=_effective_interpreter(db))


# ---------------------------------------------------------------------------
# Python dependency management (manage_scripts — installs execute code)
# ---------------------------------------------------------------------------

_CORE_PACKAGES = {
    "pip", "setuptools", "wheel", "fastapi", "uvicorn", "sqlalchemy", "pymysql",
    "pydantic", "pydantic-settings", "python-multipart", "cryptography",
    "python-jose", "passlib", "bcrypt", "elasticsearch", "apscheduler", "httpx",
}

# pip 安装的唯一合法形态：name==version（固定版本）。
# URL / 本地路径 / VCS / extras / 版本范围 / 选项注入一律拒绝 ——
# pip 的参数面就是任意代码执行面，白名单之外不给任何发挥空间。
_PINNED_PKG_RE = re.compile(
    r"^([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9])"
    r"==([A-Za-z0-9][A-Za-z0-9.!+_-]*)$"
)
_PKG_NAME_RE = re.compile(r"^([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9])$")


def _normalize_pkg_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _validate_pip_install(pkg: str) -> Optional[str]:
    """校验 pip 安装请求。返回错误消息，None = 放行。

    两道闸：1) 必须是 name==version 固定版本；2) 必须命中
    PIP_ALLOWED_PACKAGES 白名单（条目写包名 = 任意固定版本，
    写 name==version = 只允许该版本）。白名单默认空 = 全部拒绝，
    报错里明说，避免管理员以为是网络问题。
    """
    match = _PINNED_PKG_RE.match(pkg or "")
    if not match:
        return "包格式不合规：仅允许 name==version 固定版本（拒绝 URL/路径/版本范围/选项）"
    name, version = _normalize_pkg_name(match.group(1)), match.group(2)
    allowed = settings.pip_allowed_packages
    if not allowed:
        return "PIP_ALLOWED_PACKAGES 白名单未配置，默认不允许安装任何包；请在环境变量中显式列出允许的包"
    for entry in allowed:
        entry_match = _PINNED_PKG_RE.match(entry)
        if entry_match:
            if (_normalize_pkg_name(entry_match.group(1)) == name
                    and entry_match.group(2) == version):
                return None
        elif _PKG_NAME_RE.match(entry) and _normalize_pkg_name(entry) == name:
            return None
    return f"包 {name}=={version} 不在 PIP_ALLOWED_PACKAGES 白名单内"


def _pip_context(db, *, create_venv=False):
    """pip 的隔离计划与目标解释器。返回 (plan, python, target, error)。

    隔离可用（setuid/sudo）时 pip 以 secscript 跑、装进脚本专用
    venv；隔离关闭/同用户/已确认风险的降级时维持旧行为装应用
    venv，但 plan/warning 明示。无人确认的降级由调用方拒绝。
    """
    plan = _plan_for_binary(_isolation_plan(),
                            _resolve_python_bin(db), "脚本解释器")
    if plan["mode"] in ("setuid", "sudo"):
        if create_venv:
            python, error = _ensure_script_venv(plan, db=db)
            return plan, python, "script-venv", error
        if _script_venv_ready():
            return plan, _script_venv_python(), "script-venv", ""
        return plan, "", "script-venv", ""
    return plan, _resolve_python_bin(db), "app-venv", ""


def _pip_env(target: str) -> Dict[str, str]:
    env = _scrubbed_env()
    if target == "script-venv":
        # pip 缓存/TMP 落脚本 venv 内（隔离用户可写），不写平台 HOME。
        env["HOME"] = _script_venv_dir()
        env["TMPDIR"] = _script_venv_dir()
    return env


def _pip_degraded_note(plan) -> str:
    if plan["mode"] == "degraded":
        return (f"（隔离告警：{plan['warning']}；本次 pip 以平台用户"
                "执行并装入应用 venv，未隔离）")
    return ""


# pip 包列表缓存（深夜 P1-6）：GET 只读缓存不执行 pip list；
# POST /pip-packages/refresh 显式刷新（总开关+统一执行闸）。
_PIP_CACHE_TTL = 600.0
_pip_list_cache: Dict[str, Any] = {}


def _pip_list_cached(python: str, target: str):
    hit = _pip_list_cache.get((python, target))
    if hit and time.monotonic() - hit[0] < _PIP_CACHE_TTL:
        return hit[1]
    return None


@router.get("/pip-packages", response_model=Response[List[dict]])
def list_pip_packages(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_scripts")),
):
    """包列表只读缓存版：GET 绝不执行 pip（深夜 P1-6）。

    未刷新过返回空列表 + 明示文案；真刷新走 POST
    /pip-packages/refresh。隔离可用时只列脚本专用 venv 的包，
    隔离关闭/降级时列应用 venv 并明示（口径不变）。
    """
    plan, python, target, _ = _pip_context(db)
    if target == "script-venv" and not python:
        return Response(
            msg="脚本依赖环境尚未创建：安装第一个包时将以隔离用户 "
                f"{plan['user']} 自动创建（{_script_venv_dir()}）；"
                "应用自身依赖不在此列表",
            data=[])
    cached = _pip_list_cached(python, target)
    if cached is None:
        return Response(
            msg="包列表尚未刷新（只读缓存；打开依赖管理将自动刷新）",
            data=[])
    return Response(msg=cached["msg"], data=cached["data"])


@router.post("/pip-packages/refresh", response_model=Response[List[dict]])
def refresh_pip_packages(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_scripts")),
):
    """显式刷新包列表：执行 pip list，故 POST + 总开关 + 执行闸。"""
    _require_script_execution_enabled(db)
    plan, python, target, _ = _pip_context(db)
    refusal = _execution_gate_refusal(plan, "pip", db)
    if refusal:
        return Response(code=400, msg=refusal, data=[])
    if target == "script-venv" and not python:
        return Response(
            msg="脚本依赖环境尚未创建：安装第一个包时将以隔离用户 "
                f"{plan['user']} 自动创建（{_script_venv_dir()}）；"
                "应用自身依赖不在此列表",
            data=[])
    try:
        result = _run_isolated(
            [python, "-m", "pip", "list", "--format=json"], plan,
            timeout=30, env=_pip_env(target))
        packages = json.loads(result.stdout)
        msg = "success"
        note = _pip_degraded_note(plan)
        if note:
            msg = note
        data = [{"name": p["name"], "version": p["version"],
                 "source": target} for p in packages]
        _pip_list_cache[(python, target)] = (
            time.monotonic(), {"msg": msg, "data": data})
        return Response(msg=msg, data=data)
    except Exception as e:
        return Response(code=400, msg=f"获取包列表失败: {str(e)}", data=[])


@router.post("/pip-install", response_model=Response)
def pip_install(
    req: PipInstallReq,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_scripts")),
):
    """Install a pinned, allowlisted package as the isolation user.

    pip 构建钩子是任意代码执行，必须以 secscript 跑并装进脚本
    venv；以平台用户跑 pip 可读 .env 并给应用 venv 投毒。
    """
    _require_script_execution_enabled(db)
    pkg = req.package.strip()
    if not pkg:
        return Response(code=400, msg="包名不能为空")
    error = _validate_pip_install(pkg)
    if error:
        _audit(db, current_user.username, "pip安装", pkg,
               status="failure", detail=error)
        return Response(code=400, msg=error)
    plan, python, target, error = _pip_context(db, create_venv=True)
    refusal = _execution_gate_refusal(plan, "pip", db)
    if refusal:
        _audit(db, current_user.username, "pip安装", pkg,
               status="failure", detail=refusal)
        return Response(code=400, msg=refusal)
    if error:
        _audit(db, current_user.username, "pip安装", pkg,
               status="failure", detail=error)
        return Response(code=400, msg=error)
    try:
        result = _run_isolated(
            [python, "-m", "pip", "install", pkg, "--quiet", "--no-input",
             "--disable-pip-version-check"],
            plan, timeout=120, env=_pip_env(target))
        stdout = result.stdout.decode("utf-8", errors="replace")
        stderr = result.stderr.decode("utf-8", errors="replace")
        if result.returncode == 0:
            _pip_list_cache.clear()
            _audit(db, current_user.username, "pip安装", pkg,
                   detail=f"isolation={plan['mode']} target={target}")
            return Response(
                msg=f"安装成功: {pkg}{_pip_degraded_note(plan)}",
                data={"package": pkg, "ok": True,
                      "isolation": plan["mode"], "target": target})
        err_msg = re.sub(r"\x1b\[[0-9;]*m", "", stderr or stdout).strip()
        _audit(db, current_user.username, "pip安装", pkg,
               status="failure",
               detail=f"isolation={plan['mode']} target={target} "
                      f"{err_msg[:400]}")
        return Response(code=400, msg=f"安装失败: {err_msg[:500]}")
    except subprocess.TimeoutExpired:
        _audit(db, current_user.username, "pip安装", pkg,
               status="failure", detail="timeout")
        return Response(code=400, msg="安装超时（超过 2 分钟）")
    except Exception as e:
        _audit(db, current_user.username, "pip安装", pkg,
               status="failure", detail=str(e)[:500])
        return Response(code=400, msg=f"安装异常: {str(e)}")


@router.post("/pip-uninstall", response_model=Response)
def pip_uninstall(
    req: PipUninstallReq,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_scripts")),
):
    """Uninstall a package as the isolation user (script venv only
    when isolation is available; app dependencies are not managed
    here). 包名形态与核心依赖保护照旧。"""
    _require_script_execution_enabled(db)
    pkg = req.package.strip()
    if not pkg:
        return Response(code=400, msg="包名不能为空")
    if not _PKG_NAME_RE.match(pkg):
        return Response(code=400, msg="包名格式不合规：仅允许包名")
    if _normalize_pkg_name(pkg) in _CORE_PACKAGES:
        return Response(code=400, msg=f"禁止卸载核心依赖: {pkg}")
    plan, python, target, _ = _pip_context(db)
    refusal = _execution_gate_refusal(plan, "pip", db)
    if refusal:
        _audit(db, current_user.username, "pip卸载", pkg,
               status="failure", detail=refusal)
        return Response(code=400, msg=refusal)
    if target == "script-venv" and not python:
        msg = ("脚本依赖环境尚未创建，无可卸载的包"
               "（应用自身依赖不在此卸载）")
        _audit(db, current_user.username, "pip卸载", pkg,
               status="failure", detail=msg)
        return Response(code=400, msg=msg)
    try:
        result = _run_isolated(
            [python, "-m", "pip", "uninstall", pkg, "-y", "--quiet"],
            plan, timeout=60, env=_pip_env(target))
        if result.returncode == 0:
            _pip_list_cache.clear()
            _audit(db, current_user.username, "pip卸载", pkg,
                   detail=f"isolation={plan['mode']} target={target}")
            return Response(
                msg=f"卸载成功: {pkg}{_pip_degraded_note(plan)}",
                data={"package": pkg, "ok": True,
                      "isolation": plan["mode"], "target": target})
        err = re.sub(r"\x1b\[[0-9;]*m", "",
                     result.stderr.decode("utf-8", errors="replace")).strip()
        _audit(db, current_user.username, "pip卸载", pkg,
               status="failure", detail=err[:300])
        return Response(code=400, msg=f"卸载失败: {err[:300]}")
    except Exception as e:
        _audit(db, current_user.username, "pip卸载", pkg,
               status="failure", detail=str(e)[:500])
        return Response(code=400, msg=f"卸载异常: {str(e)}")


# ---------------------------------------------------------------------------
# Custom metrics
# ---------------------------------------------------------------------------

@router.get("/custom-metrics", response_model=Response)
def list_custom_metrics(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("view_business")),
):
    metrics = db.query(CustomMetric).order_by(CustomMetric.created_at.desc()).all()
    return Response(data=[{
        "id": m.id,
        "name": m.name,
        "description": m.description,
        "promql": m.promql,
        "unit": m.unit,
        "created_at": m.created_at.strftime("%Y-%m-%d %H:%M:%S") if m.created_at else "",
        "updated_at": m.updated_at.strftime("%Y-%m-%d %H:%M:%S") if m.updated_at else "",
    } for m in metrics])


@router.post("/custom-metrics", response_model=Response)
def create_custom_metric(
    req: CustomMetricCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_system")),
):
    if db.query(CustomMetric).filter(CustomMetric.name == req.name).first():
        return Response(code=409, msg=f"指标名称「{req.name}」已存在")
    metric = CustomMetric(
        name=req.name, description=req.description, promql=req.promql, unit=req.unit,
    )
    db.add(metric)
    db.commit()
    return Response(msg=f"自定义指标「{req.name}」创建成功")


@router.put("/custom-metrics/{metric_id}", response_model=Response)
def update_custom_metric(
    metric_id: int,
    req: CustomMetricUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_system")),
):
    metric = db.query(CustomMetric).filter(CustomMetric.id == metric_id).first()
    if not metric:
        return Response(code=404, msg="指标不存在")
    if req.name is not None and req.name != metric.name:
        if db.query(CustomMetric).filter(
            CustomMetric.name == req.name, CustomMetric.id != metric_id
        ).first():
            return Response(code=409, msg=f"指标名称「{req.name}」已存在")
        metric.name = req.name
    if req.description is not None:
        metric.description = req.description
    if req.promql is not None:
        metric.promql = req.promql
    if req.unit is not None:
        metric.unit = req.unit
    db.commit()
    return Response(msg="自定义指标更新成功")


@router.delete("/custom-metrics/{metric_id}", response_model=Response)
def delete_custom_metric(
    metric_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_system")),
):
    metric = db.query(CustomMetric).filter(CustomMetric.id == metric_id).first()
    if not metric:
        return Response(code=404, msg="指标不存在")
    name = metric.name
    db.delete(metric)
    db.commit()
    return Response(msg=f"自定义指标「{name}」已删除")


# ---------------------------------------------------------------------------
# Server aliases
# ---------------------------------------------------------------------------

@router.get("/server-aliases", response_model=Response)
def get_server_aliases(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("view_business")),
):
    row = db.query(SystemConfig).filter(SystemConfig.key == "server_aliases").first()
    if not row or not row.value:
        return Response(data={})
    try:
        return Response(data=json.loads(row.value))
    except Exception:
        return Response(data={})


@router.put("/server-aliases", response_model=Response)
def set_server_aliases(
    req: Dict[str, str],
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_system")),
):
    row = db.query(SystemConfig).filter(SystemConfig.key == "server_aliases").first()
    if not row:
        row = SystemConfig(key="server_aliases", value="{}")
        db.add(row)
    row.value = json.dumps(req, ensure_ascii=False)
    db.commit()
    return Response(msg="别名保存成功", data=req)
