"""部署收尾 Nginx 入口探活回归（2027-01-01 线上）。

用户拓扑：域名 xjdash.20kpaym.com，现有 Nginx 只反代
/api/ -> http://127.0.0.1:5000/api/，没有 location /health。
后端绑 127.0.0.1 直连健康、与上游一致，但收尾强制经入口
抓 /health（落到 SPA 静态页），误报「上游不一致」部署失败。

口径：从 nginx -T 解析选中块实际反代的 location，上游地址
自动对齐后端绑定；入口探活打实际被反代的路径（有 /api/
就探 /api/health，后端提供别名），不改用户 Nginx。
"""
import os
import subprocess
import textwrap
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "deploy-ubuntu.sh"


def _extract(start_marker, end_marker):
    text = SCRIPT.read_text(encoding="utf-8")
    return text[text.index(start_marker):text.index(end_marker)]


def _make_frontend(root: Path) -> None:
    (root / "assets").mkdir(parents=True, exist_ok=True)
    (root / "index.html").write_text(
        '<title>安全态势监控平台</title><script src="assets/index-abc.js">',
        encoding="utf-8",
    )


def _run(tmp_path, nginx_conf, tail, env_extra=None):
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
    install = tmp_path / "opt" / "security-dashboard"
    (install / "backend").mkdir(parents=True, exist_ok=True)
    # detect 段（含 nginx_server_blocks）+ 绑定解析/refine 段
    body = (
        "set -uo pipefail\n"
        f'INSTALL_DIR="{install}"\n'
        + _extract('INSTALL_DIR="${INSTALL_DIR:-',
                   "# ---------- 前置检查 ----------")
        + _extract("# ---------- 数据库模式判定", "# 无 systemd 的环境")
        + "\ndetect_existing_nginx\nrefine_bind_from_nginx_upstream\n"
        + tail
    )
    harness = tmp_path / "harness.sh"
    harness.write_text(body, encoding="utf-8")
    env = dict(os.environ)
    env["PATH"] = f"{bindir}:{env['PATH']}"
    env["FAKE_NGINX_CONF"] = str(conf)
    env["INSTALL_DIR"] = str(install)
    for k in ("WEB_ROOT", "SERVER_NAME", "PUBLIC_URL", "HTTP_PORT",
              "BACKEND_BIND_HOST", "TRUSTED_PROXY_CIDRS", "EXTERNAL_DB",
              "MYSQL_HOST"):
        env.pop(k, None)
    env.update(env_extra or {})
    return subprocess.run(["bash", str(harness)], capture_output=True,
                          text=True, env=env, timeout=60)


TAIL = (
    'printf "PROBE=%s\\n" "${NGINX_HEALTH_PROBE_PATH:-}"\n'
    'printf "API_PROXY=%s\\n" "${NGINX_API_PROXY_PASS:-}"\n'
    'printf "HEALTH_PROXY=%s\\n" "${NGINX_HEALTH_PROXY_PASS:-}"\n'
    'printf "BIND=%s SOURCE=%s\\n" "$BACKEND_BIND_HOST_RESOLVED" '
    '"$BACKEND_BIND_SOURCE"\n'
    'printf "CIDRS=%s\\n" "$TRUSTED_PROXY_CIDRS_RESOLVED"\n'
)


def test_api_only_proxy_probes_api_health(tmp_path):
    """用户拓扑复现：只有 /api/ 反代、无 /health location。"""
    install = tmp_path / "opt" / "security-dashboard"
    dist = install / "frontend" / "dist"
    _make_frontend(dist)
    conf = textwrap.dedent(
        f"""\
        # configuration file /etc/nginx/nginx.conf:
        http {{
        # configuration file /etc/nginx/conf.d/user.conf:
        server {{
            listen 80;
            server_name xjdash.20kpaym.com;
            root {dist};
            location / {{
                try_files $uri $uri/ /index.html;
            }}
            location /api/ {{
                proxy_pass http://127.0.0.1:5000/api/;
                proxy_set_header X-Real-IP $remote_addr;
                proxy_set_header X-Forwarded-For $remote_addr;
            }}
        }}
        }}
        """
    )
    r = _run(tmp_path, conf, TAIL,
             {"PUBLIC_URL": "http://xjdash.20kpaym.com"})
    assert r.returncode == 0, r.stdout + r.stderr
    # 入口探活必须打被反代的 /api/health，不能打未反代的 /health
    assert "PROBE=/api/health" in r.stdout
    assert "API_PROXY=http://127.0.0.1:5000/api/" in r.stdout
    assert "HEALTH_PROXY=\n" in r.stdout
    # 上游与绑定一致，来源不能再写「待核查修订」
    assert "BIND=127.0.0.1" in r.stdout
    assert "待现有 Nginx 上游核查修订" not in r.stdout


def test_upstream_block_internal_ip_aligns_bind(tmp_path):
    """proxy_pass 写 upstream 名：解析 upstream{} 地址对齐绑定。"""
    install = tmp_path / "opt" / "security-dashboard"
    dist = install / "frontend" / "dist"
    _make_frontend(dist)
    conf = textwrap.dedent(
        f"""\
        # configuration file /etc/nginx/nginx.conf:
        http {{
            upstream sec_backend {{
                server 10.0.0.5:5000;
            }}
        # configuration file /etc/nginx/conf.d/user.conf:
        server {{
            listen 80;
            server_name xjdash.20kpaym.com;
            root {dist};
            location /api/ {{
                proxy_pass http://sec_backend;
                proxy_set_header X-Real-IP $remote_addr;
                proxy_set_header X-Forwarded-For $remote_addr;
            }}
        }}
        }}
        """
    )
    r = _run(tmp_path, conf, TAIL,
             {"PUBLIC_URL": "http://xjdash.20kpaym.com"})
    assert r.returncode == 0, r.stdout + r.stderr
    assert "PROBE=/api/health" in r.stdout
    assert "BIND=10.0.0.5" in r.stdout
    assert "10.0.0.5/32" in r.stdout


def test_env_bind_yields_to_upstream_but_cli_pins(tmp_path):
    """旧脚本写回 .env 的 127.0.0.1 不能锁死绑定：上游内网 IP
    时自动对齐；命令行显式绑定才硬钉（冲突只警告）。"""
    install = tmp_path / "opt" / "security-dashboard"
    dist = install / "frontend" / "dist"
    _make_frontend(dist)
    (install / "backend").mkdir(parents=True, exist_ok=True)
    (install / "backend" / ".env").write_text(
        "BACKEND_BIND_HOST=127.0.0.1\n", encoding="utf-8")
    conf = textwrap.dedent(
        f"""\
        # configuration file /etc/nginx/nginx.conf:
        http {{
        # configuration file /etc/nginx/conf.d/user.conf:
        server {{
            listen 80;
            server_name xjdash.20kpaym.com;
            root {dist};
            location /api/ {{
                proxy_pass http://10.0.0.5:5000/api/;
                proxy_set_header X-Real-IP $remote_addr;
                proxy_set_header X-Forwarded-For $remote_addr;
            }}
        }}
        }}
        """
    )
    r = _run(tmp_path, conf, TAIL,
             {"PUBLIC_URL": "http://xjdash.20kpaym.com"})
    assert r.returncode == 0, r.stdout + r.stderr
    assert "BIND=10.0.0.5" in r.stdout

    r = _run(tmp_path, conf, TAIL,
             {"PUBLIC_URL": "http://xjdash.20kpaym.com",
              "BACKEND_BIND_HOST": "127.0.0.1"})
    assert r.returncode == 0, r.stdout + r.stderr
    assert "BIND=127.0.0.1" in r.stdout
    assert "冲突" in r.stderr


def test_health_only_proxy_probes_health(tmp_path):
    install = tmp_path / "opt" / "security-dashboard"
    dist = install / "frontend" / "dist"
    _make_frontend(dist)
    conf = textwrap.dedent(
        f"""\
        # configuration file /etc/nginx/nginx.conf:
        http {{
        # configuration file /etc/nginx/conf.d/user.conf:
        server {{
            listen 80;
            server_name xjdash.20kpaym.com;
            root {dist};
            location = /health {{
                proxy_pass http://127.0.0.1:5000/health;
            }}
        }}
        }}
        """
    )
    r = _run(tmp_path, conf, TAIL,
             {"PUBLIC_URL": "http://xjdash.20kpaym.com"})
    assert r.returncode == 0, r.stdout + r.stderr
    assert "PROBE=/health" in r.stdout
    assert "HEALTH_PROXY=http://127.0.0.1:5000/health" in r.stdout
