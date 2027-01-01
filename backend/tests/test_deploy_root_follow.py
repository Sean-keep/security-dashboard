"""部署脚本 Nginx 选块回归：产物必须落到实际生效 root。

2027-01-01 线上回归：用户生效 root 是
/opt/security-dashboard/frontend/dist（default_server 块），
脚本自有站点块 root /var/www/security-dashboard 带历次误落盘
写下的部署标记。无目标域名时旧评分让自有块（标记+自有加分）
胜过用户块，产物写进 /var/www，Nginx 仍返回旧版，收尾核对
sha 不一致报错。
"""
import os
import subprocess
import textwrap
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "deploy-ubuntu.sh"


def _extract_functions() -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    start = text.index('INSTALL_DIR="${INSTALL_DIR:-')
    end = text.index("# ---------- 前置检查 ----------")
    return text[start:end]


def _make_frontend(root: Path, marker: bool = False) -> None:
    (root / "assets").mkdir(parents=True, exist_ok=True)
    (root / "index.html").write_text(
        '<title>安全态势监控平台</title><script src="assets/index-abc.js">',
        encoding="utf-8",
    )
    if marker:
        (root / ".security-dashboard-deploy").write_text(
            "security-dashboard\n", encoding="utf-8"
        )


def _run_detect(tmp_path: Path, nginx_conf: str) -> subprocess.CompletedProcess:
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    fake = bindir / "nginx"
    fake.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "-T" ]; then cat "$FAKE_NGINX_CONF"; exit 0; fi\n'
        "exit 0\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    conf = tmp_path / "nginx.conf"
    conf.write_text(nginx_conf, encoding="utf-8")
    harness = tmp_path / "harness.sh"
    harness.write_text(
        "set -uo pipefail\n"
        + _extract_functions()
        + "\ndetect_existing_nginx\n"
        + 'printf "WEB_ROOT=%s\\n" "$WEB_ROOT"\n'
        + 'printf "EXISTING=%s\\n" "$NGINX_EXISTING"\n',
        encoding="utf-8",
    )
    env = dict(os.environ)
    env["PATH"] = f"{bindir}:{env['PATH']}"
    env["FAKE_NGINX_CONF"] = str(conf)
    env["INSTALL_DIR"] = str(tmp_path / "opt" / "security-dashboard")
    for k in ("WEB_ROOT", "SERVER_NAME", "PUBLIC_URL", "HTTP_PORT"):
        env.pop(k, None)
    return subprocess.run(
        ["bash", str(harness)], capture_output=True, text=True, env=env, timeout=60
    )


def test_user_default_block_wins_over_own_marked_block(tmp_path):
    install = tmp_path / "opt" / "security-dashboard"
    dist = install / "frontend" / "dist"
    _make_frontend(dist)
    varwww = tmp_path / "var" / "www" / "security-dashboard"
    _make_frontend(varwww, marker=True)
    conf = textwrap.dedent(
        f"""\
        # configuration file /etc/nginx/nginx.conf:
        http {{
        # configuration file /etc/nginx/sites-enabled/security-dashboard:
        server {{
            listen 80;
            server_name _;
            root {varwww};
            location /api/ {{ proxy_pass http://127.0.0.1:5000; }}
        }}
        # configuration file /etc/nginx/conf.d/user.conf:
        server {{
            listen 80 default_server;
            server_name _;
            root {dist};
            location /api/ {{ proxy_pass http://127.0.0.1:5000; }}
        }}
        }}
        """
    )
    r = _run_detect(tmp_path, conf)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"WEB_ROOT={dist}" in r.stdout
    assert "EXISTING=user" in r.stdout


def test_location_root_is_effective_root(tmp_path):
    dist = tmp_path / "srv" / "dist"
    _make_frontend(dist)
    conf = textwrap.dedent(
        f"""\
        # configuration file /etc/nginx/nginx.conf:
        http {{
        # configuration file /etc/nginx/conf.d/user.conf:
        server {{
            listen 80 default_server;
            server_name _;
            location / {{
                root {dist};
            }}
            location /api/ {{ proxy_pass http://127.0.0.1:5000; }}
        }}
        }}
        """
    )
    r = _run_detect(tmp_path, conf)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"WEB_ROOT={dist}" in r.stdout
