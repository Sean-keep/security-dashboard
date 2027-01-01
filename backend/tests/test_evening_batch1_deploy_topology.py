"""2027-01-01 晚评审批次1（部署拓扑 P1-1/2/5/6）回归。

P1-1 后端绑定三路不一致：start.sh/deploy-ubuntu.sh/deploy.sh/compose
     统一 BACKEND_BIND_HOST + TRUSTED_PROXY_CIDRS，健康检查不假绿。
P1-2 存量代理头：未覆写自动翻转、对端空不默认可信、过宽网段校验。
P1-5 EXTERNAL_DB 显式优先（localhost/服务名外部库不误判本机）。
P1-6 无 .git 已有部署停机前拦截。
"""
import os
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[2]
DEPLOY_UBUNTU = ROOT / "scripts" / "deploy-ubuntu.sh"


class _FakeRequest:
    def __init__(self, headers=None, client_host="10.0.0.5"):
        self.headers = headers or {}
        self.client = (type("C", (), {"host": client_host})()
                       if client_host is not None else None)


def _client_ip(monkeypatch, req, trusted=True, cidrs=None):
    from app.core.config import settings
    from app.services.login_ip_allowlist import get_client_ip

    monkeypatch.setattr(settings, "TRUSTED_PROXY_HEADERS", trusted)
    if cidrs is not None:
        monkeypatch.setattr(settings, "TRUSTED_PROXY_CIDRS", cidrs)
    return get_client_ip(req)


# ── P1-2 对端空 / 过宽网段 ─────────────────────────────────────────
def test_unknown_peer_not_trusted_as_loopback(monkeypatch):
    """对端为空/非 IP 不回退 127.0.0.1：伪造头不采信，白名单拒绝。"""
    from app.services.login_ip_allowlist import ip_allowed

    for host in (None, "", "testclient"):
        req = _FakeRequest({"X-Real-IP": "203.0.113.7"}, client_host=host)
        assert _client_ip(monkeypatch, req) == "", host
    assert ip_allowed("", ["127.0.0.1"]) is False
    assert ip_allowed("", []) is True  # 未启用白名单不影响登录


def test_overbroad_trusted_cidrs_dropped(monkeypatch):
    req = _FakeRequest({"X-Real-IP": "203.0.113.7"},
                       client_host="192.168.1.50")
    # 0.0.0.0/0、/7 过宽：丢弃，不变成无条件采信
    assert _client_ip(monkeypatch, req, cidrs="0.0.0.0/0") == "192.168.1.50"
    assert _client_ip(monkeypatch, req, cidrs="128.0.0.0/1") == "192.168.1.50"
    # compose 默认私网段在界内：正常采信
    assert _client_ip(
        monkeypatch, req,
        cidrs="127.0.0.1/32,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
    ) == "203.0.113.7"
    req6 = _FakeRequest({"X-Real-IP": "203.0.113.8"}, client_host="fd00::2")
    assert _client_ip(monkeypatch, req6, cidrs="::/0") == "fd00::2"
    assert _client_ip(monkeypatch, req6, cidrs="fd00::/8") == "fd00::2"  # </16 丢弃
    assert _client_ip(monkeypatch, req6, cidrs="fd00::/16") == "203.0.113.8"


# ── P1-1 compose / deploy.sh / start.sh 口径 ──────────────────────
def test_compose_passes_bind_and_trusted_vars():
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    # 前端容器反代 sec-backend:5000：容器内必须绑 0.0.0.0 且可覆盖
    assert "BACKEND_BIND_HOST: ${BACKEND_BIND_HOST:-0.0.0.0}" in compose
    assert "TRUSTED_PROXY_CIDRS: ${TRUSTED_PROXY_CIDRS:-" in compose
    assert "172.16.0.0/12" in compose
    assert "TRUSTED_PROXY_HEADERS: ${TRUSTED_PROXY_HEADERS:-1}" in compose
    # 健康检查不假绿：后端探实际绑定、前端经 nginx 探 /health 本体
    backend = compose.split("# FastAPI backend")[1].split("# Vue3 SPA")[0]
    assert "BACKEND_BIND_HOST" in backend.split("healthcheck:")[1]
    frontend = compose.split("# Vue3 SPA")[1]
    assert "condition: service_healthy" in frontend
    assert "127.0.0.1/health" in frontend
    assert "status" in frontend and "healthy" in frontend
    assert "wget -qO- http://127.0.0.1/ " not in frontend


def test_deploy_sh_bind_not_hardcoded():
    deploy_sh = (ROOT / "scripts" / "deploy.sh").read_text(encoding="utf-8")
    assert "--host 0.0.0.0" not in deploy_sh
    assert "--host $BIND_HOST" in deploy_sh
    assert "BACKEND_BIND_HOST" in deploy_sh
    # 容器 .env 也是来源（与 start.sh 同优先级）
    assert "sed -n 's/^[[:space:]]*BACKEND_BIND_HOST" in deploy_sh


def test_start_sh_echoes_proxy_posture():
    start_sh = (ROOT / "backend" / "start.sh").read_text(encoding="utf-8")
    assert "TRUSTED_PROXY_CIDRS" in start_sh
    assert "Proxy posture" in start_sh


def test_deploy_ubuntu_bind_everywhere():
    text = DEPLOY_UBUNTU.read_text(encoding="utf-8")
    assert "--host 127.0.0.1" not in text
    assert '--host "$BACKEND_BIND_HOST_RESOLVED"' in text
    assert "--host ${BACKEND_BIND_HOST_RESOLVED}" in text  # systemd unit
    assert "http://127.0.0.1:5000/health" not in text
    assert "$BACKEND_PROBE_URL_HOST:5000/health" in text
    # 入口 /health 不通默认 die，同一逃生阀放行
    assert "入口不在本机时传 ALLOW_NGINX_ROOT_CONFLICT=1" in text


# ── 脚本片段实跑 ───────────────────────────────────────────────────
def _segment(start_marker, end_marker):
    text = DEPLOY_UBUNTU.read_text(encoding="utf-8")
    return text[text.index(start_marker):text.index(end_marker)]


def _run_bash(tmp_path, body, env_extra=None):
    harness = tmp_path / "harness.sh"
    harness.write_text(
        "set -uo pipefail\n"
        'log() { printf "LOG %s\\n" "$*"; }\n'
        'warn() { printf "WARN %s\\n" "$*" >&2; }\n'
        'die() { printf "DIE %s\\n" "$*" >&2; exit 1; }\n'
        + body,
        encoding="utf-8",
    )
    env = dict(os.environ)
    for k in ("EXTERNAL_DB", "MYSQL_HOST", "BACKEND_BIND_HOST",
              "TRUSTED_PROXY_CIDRS", "TRUSTED_PROXY_HEADERS"):
        env.pop(k, None)
    env.update(env_extra or {})
    return subprocess.run(["bash", str(harness)], capture_output=True,
                          text=True, env=env, timeout=60)


def _db_bind_body(tmp_path, tail=""):
    install = tmp_path / "opt" / "security-dashboard"
    (install / "backend").mkdir(parents=True, exist_ok=True)
    seg = _segment("# ---------- 数据库模式判定",
                   "# 无 systemd 的环境")
    return (f'INSTALL_DIR="{install}"\n' + seg + tail), install


def test_external_db_explicit_wins_over_localhost(tmp_path):
    body, _ = _db_bind_body(
        tmp_path,
        'printf "EXT=%s HOST=%s\\n" "$EXTERNAL_DB" "$CFG_MYSQL_HOST"\n')
    r = _run_bash(tmp_path, body,
                  {"EXTERNAL_DB": "1", "MYSQL_HOST": "localhost"})
    assert r.returncode == 0, r.stderr
    assert "EXT=1 HOST=127.0.0.1" in r.stdout  # localhost→TCP，不误判本机

    r = _run_bash(tmp_path, body,
                  {"EXTERNAL_DB": "1", "MYSQL_HOST": "mysql"})
    assert "EXT=1 HOST=mysql" in r.stdout  # 服务名外部库

    r = _run_bash(tmp_path, body, {"MYSQL_HOST": "mysql"})
    assert "EXT=0" in r.stdout  # 无显式时占位值仍按本机（兼容存量）

    r = _run_bash(tmp_path, body,
                  {"EXTERNAL_DB": "0", "MYSQL_HOST": "10.0.0.5"})
    assert "EXT=0" in r.stdout  # 显式 0 同样最高优先级

    r = _run_bash(tmp_path, body, {"EXTERNAL_DB": "2"})
    assert r.returncode != 0 and "EXTERNAL_DB 只接受" in r.stderr


def test_external_db_persisted_in_env_wins(tmp_path):
    body, install = _db_bind_body(
        tmp_path, 'printf "EXT=%s\\n" "$EXTERNAL_DB"\n')
    (install / "backend" / ".env").write_text(
        "EXTERNAL_DB=1\nMYSQL_HOST=localhost\n", encoding="utf-8")
    r = _run_bash(tmp_path, body)
    assert r.returncode == 0, r.stderr
    assert "EXT=1" in r.stdout  # 重跑不传也保持外部模式


def test_bind_resolution_and_upstream_follow(tmp_path):
    tail = ('NGINX_PROXY_PASS="http://10.0.0.5:5000/api/"\n'
            "refine_bind_from_nginx_upstream\n"
            'printf "BIND=%s CIDRS=%s\\n" "$BACKEND_BIND_HOST_RESOLVED" '
            '"$TRUSTED_PROXY_CIDRS_RESOLVED"\n')
    body, _ = _db_bind_body(tmp_path, tail)
    r = _run_bash(tmp_path, body)
    assert r.returncode == 0, r.stderr
    # 上游内网 IP：自动跟随绑该 IP 并并入可信网段，不升级即 502
    assert "BIND=10.0.0.5" in r.stdout
    assert "10.0.0.5/32" in r.stdout

    # 显式绑定不被上游覆盖（冲突只警告，入口核对 die 兜底）
    r = _run_bash(tmp_path, body, {"BACKEND_BIND_HOST": "127.0.0.1"})
    assert "BIND=127.0.0.1" in r.stdout
    assert "冲突" in r.stderr

    # 过宽可信网段部署期直接报错
    r = _run_bash(tmp_path, body, {"TRUSTED_PROXY_CIDRS": "0.0.0.0/0"})
    assert r.returncode != 0 and "过宽" in r.stderr


def test_no_git_existing_deploy_intercepted_before_stop(tmp_path):
    seg = _segment("# ---------- 无 .git 已有部署拦截",
                   "# ---------- 安装系统依赖")
    install = tmp_path / "security-dashboard"
    (install / "backend").mkdir(parents=True)
    (install / "backend" / ".env").write_text("SECRET_KEY=x\n")
    body = f'INSTALL_DIR="{install}"\n' + seg + 'echo REACHED\n'
    r = _run_bash(tmp_path, body)
    assert r.returncode != 0
    assert "无 .git" in r.stderr and "REACHED" not in r.stdout

    # 空目录（全新克隆）与有 .git（升级）放行
    empty = tmp_path / "empty"
    empty.mkdir()
    r = _run_bash(tmp_path, f'INSTALL_DIR="{empty}"\n' + seg + "echo OK\n")
    assert r.returncode == 0 and "OK" in r.stdout
    (install / ".git").mkdir()
    r = _run_bash(tmp_path, body.replace("REACHED", "OK"))
    assert r.returncode == 0 and "OK" in r.stdout


def test_stock_trusted_headers_flip_only_when_unoverwritten(tmp_path):
    seg = _segment('if [ -n "${TRUSTED_PROXY_HEADERS:-}" ]; then',
                   'log "TRUSTED_PROXY_HEADERS：$TRUSTED_PROXY_DECISION"')
    env_file = tmp_path / ".env"

    def run(current, safe, cmdline=None):
        env_file.write_text(f"TRUSTED_PROXY_HEADERS={current}\n",
                            encoding="utf-8")
        body = (
            f'ENV_FILE="{env_file}"\nENV_WAS_NEW=0\n'
            f'NGINX_EXISTING="user"\nNGINX_PROXY_HEADERS_SAFE="{safe}"\n'
            'NGINX_PROXY_XRI="__ABSENT__"\nNGINX_PROXY_XFF="__ABSENT__"\n'
            "force_env() { sed -i \"s|^$1=.*|$1=$2|\" \"$ENV_FILE\"; }\n"
            "set_env() { grep -qE \"^$1=.+\" \"$ENV_FILE\" || "
            "printf '%s=%s\\n' \"$1\" \"$2\" >> \"$ENV_FILE\"; }\n"
            "print_proxy_header_snippet() { echo SNIPPET; }\n"
            + seg
            + '\nprintf "DECISION=%s\\n" "$TRUSTED_PROXY_DECISION"\n'
        )
        extra = {"TRUSTED_PROXY_HEADERS": cmdline} if cmdline else {}
        r = _run_bash(tmp_path, body, extra)
        assert r.returncode == 0, r.stderr
        return env_file.read_text(encoding="utf-8"), r

    # 存量 1 + 确认未覆写 → 自动翻转 0
    content, r = run("1", "0")
    assert "TRUSTED_PROXY_HEADERS=0" in content
    assert "翻转" in r.stdout
    # 存量 1 + 无法核查 → 保留只警告
    content, r = run("1", "unknown")
    assert "TRUSTED_PROXY_HEADERS=1" in content
    # 存量 0 + 已覆写 → 不擅自开启
    content, _ = run("0", "1")
    assert "TRUSTED_PROXY_HEADERS=0" in content
    # 命令行显式 1 → 以它为准（警告风险）
    content, r = run("0", "0", cmdline="1")
    assert "TRUSTED_PROXY_HEADERS=1" in content
    assert "伪造" in r.stderr
