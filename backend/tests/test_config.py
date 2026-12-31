"""Startup configuration: secrets must not silently fall back to placeholders.

在子进程里 import app.core.config 验证：早先用 importlib.reload
在本进程重载 config 模块，会把其他模块已绑定的 settings 对象
劈成两份（旧引用指向旧对象、新引用指向新对象），全量测试顺序
污染、单跑绿全量红。子进程隔离后本进程 settings 不受影响。
"""
import json
import os
import subprocess
import sys

_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

_PROBE = (
    "import json;"
    "from app.core.config import settings;"
    "print(json.dumps({'SECRET_KEY': settings.SECRET_KEY,"
    " 'USE_SQLITE': settings.USE_SQLITE}))"
)


def _load_settings_in_subprocess(**env):
    full_env = dict(os.environ)
    full_env.update(env)
    # 子进程 cwd=backend，与生产启动一致（.env 相对路径解析相同）
    return subprocess.run(
        [sys.executable, "-c", _PROBE],
        cwd=_BACKEND_DIR, env=full_env,
        capture_output=True, text=True, timeout=60,
    )


def test_rejects_placeholder_secret_key():
    proc = _load_settings_in_subprocess(
        ALLOW_INSECURE_DEFAULTS="0",
        SECRET_KEY="sec-sys-2024-safe-key",
        JWT_SECRET_KEY="a" * 32,
        USE_SQLITE="1",
    )
    assert proc.returncode != 0
    assert "SECRET_KEY" in proc.stderr


def test_rejects_empty_mysql_password_without_sqlite():
    proc = _load_settings_in_subprocess(
        ALLOW_INSECURE_DEFAULTS="0",
        SECRET_KEY="b" * 32,
        JWT_SECRET_KEY="c" * 32,
        MYSQL_PASSWORD="",
        USE_SQLITE="0",
    )
    assert proc.returncode != 0
    assert proc.stderr.strip()


def test_accepts_real_secrets():
    proc = _load_settings_in_subprocess(
        ALLOW_INSECURE_DEFAULTS="0",
        SECRET_KEY="d" * 32,
        JWT_SECRET_KEY="e" * 32,
        USE_SQLITE="1",
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    data = json.loads(proc.stdout.strip().splitlines()[-1])
    assert data["SECRET_KEY"] == "d" * 32
    assert data["USE_SQLITE"] is True


def test_allowed_origins_parsed():
    from app.core.config import settings

    assert isinstance(settings.allowed_origins, list)
