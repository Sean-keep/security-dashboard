#!/bin/bash
# Entrypoint: scheduler (background) + uvicorn (foreground).
# Works in the Docker image (code at /app, deps on PATH) and in a bare-metal
# checkout (code anywhere, deps in backend/venv) — paths resolve relative to
# this script instead of hardcoding /app.
# All sensitive configuration comes from environment variables — see .env.example.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Prefer the project venv when present (bare-metal deploy creates backend/venv
# but does not put it on PATH); fall back to whatever is on PATH (Docker image
# installs deps system-wide).
if [ -x "$SCRIPT_DIR/venv/bin/uvicorn" ]; then
    PYTHON="$SCRIPT_DIR/venv/bin/python"
    UVICORN="$SCRIPT_DIR/venv/bin/uvicorn"
else
    PYTHON="$(command -v python || command -v python3 || true)"
    UVICORN="$(command -v uvicorn || true)"
fi
[ -n "$PYTHON" ] || { echo "python not found (looked in $SCRIPT_DIR/venv/bin and PATH)" >&2; exit 1; }
[ -n "$UVICORN" ] || { echo "uvicorn not found (looked in $SCRIPT_DIR/venv/bin and PATH); install deps first: pip install -r requirements.txt" >&2; exit 1; }

# /var/log may not be writable by the non-root app user; log next to the code.
DATA_DIR="$SCRIPT_DIR/data"
mkdir -p "$DATA_DIR"

# 脚本出站防火墙每次入口启动重装（root 入口时）：容器重建后
# iptables 规则与标记新鲜度（boot_id/netns）都已失效，不重装
# STRICT 模式会拒绝脚本。非 root 入口无权装规则，跳过——标记
# 过期时后端会明示拒绝/告警，不静默冒充生效。失败不挡后端
# 启动（健康检查/页面仍可用），但大声警告且安装脚本已删标记。
if [ "$(id -u)" = "0" ]; then
    for fw in /usr/local/sbin/sec-script-firewall.sh \
              "$SCRIPT_DIR/../scripts/script-firewall.sh"; do
        if [ -f "$fw" ]; then
            echo "Reinstalling script egress firewall ($fw)..."
            bash "$fw" || echo "WARNING: script egress firewall install failed; marker removed, STRICT mode will refuse scripts until fixed" >&2
            break
        fi
    done
fi
SCHEDULER_LOG="$DATA_DIR/scheduler.log"

SCHEDULER_PID=""

cleanup() {
    # Kill the scheduler if this script exits without exec'ing uvicorn.
    # Once `exec` succeeds the shell is replaced and the container/runtime
    # tears down the process group on stop.
    if [ -n "${SCHEDULER_PID}" ] && kill -0 "${SCHEDULER_PID}" 2>/dev/null; then
        echo "Stopping scheduler (PID ${SCHEDULER_PID})..."
        kill "${SCHEDULER_PID}" 2>/dev/null || true
        wait "${SCHEDULER_PID}" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

echo "Starting scheduler..."
"$PYTHON" -u "$SCRIPT_DIR/run_scheduler.py" >> "${SCHEDULER_LOG}" 2>&1 &
SCHEDULER_PID=$!
echo "Scheduler started (PID ${SCHEDULER_PID}), logging to ${SCHEDULER_LOG}"

# Give the scheduler a moment to boot, then print the recent log lines so a
# freshly started container is debuggable from `docker logs` alone.
sleep 2
if [ -f "${SCHEDULER_LOG}" ]; then
    echo "--- scheduler log (tail) ---"
    tail -n 20 "${SCHEDULER_LOG}" || true
    echo "--- end scheduler log ---"
fi

# workers=1 is required: the in-process rate limiter and the scheduler
# heartbeat both assume a single worker. Do not raise --workers without first
# moving that state to a shared store (e.g. Redis).
#
# Bind loopback by default: the UI/API are reached through the same-host
# Nginx reverse proxy, and a 0.0.0.0 backend lets anyone who can reach
# port 5000 bypass Nginx and spoof forwarded headers at the login
# allowlist. Override with BACKEND_BIND_HOST (shell env wins, then
# backend/.env) only when direct access is really needed (container port
# publishing, intranet IP:port) — 0.0.0.0 means the backend is directly
# reachable, so firewall it to the proxy/trusted networks.
BIND_HOST="${BACKEND_BIND_HOST:-}"
if [ -z "$BIND_HOST" ] && [ -f "$SCRIPT_DIR/.env" ]; then
    BIND_HOST="$(sed -n 's/^[[:space:]]*BACKEND_BIND_HOST[[:space:]]*=[[:space:]]*//p' "$SCRIPT_DIR/.env" | tail -n 1 | tr -d '"'"'"' \r')"
fi
BIND_HOST="${BIND_HOST:-127.0.0.1}"
case "$BIND_HOST" in
    *[!0-9A-Fa-f.:]*)
        echo "WARNING: BACKEND_BIND_HOST='$BIND_HOST' is not an IP address, falling back to 127.0.0.1" >&2
        BIND_HOST="127.0.0.1"
        ;;
esac
if [ "$BIND_HOST" = "0.0.0.0" ] || [ "$BIND_HOST" = "::" ]; then
    echo "WARNING: BACKEND_BIND_HOST=$BIND_HOST — backend listens on ALL interfaces and is directly reachable, bypassing Nginx. Forwarded headers are still only trusted from TRUSTED_PROXY_CIDRS peers, but firewall port 5000 to proxy/trusted networks." >&2
fi
# Same variable names/precedence on every launch path (start.sh /
# deploy-ubuntu.sh / deploy.sh / compose): BACKEND_BIND_HOST decides
# the listen address, TRUSTED_PROXY_HEADERS+TRUSTED_PROXY_CIDRS
# decide whose forwarded headers count. The app reads the latter two
# from env/.env itself; echo the effective posture so a topology
# mismatch (e.g. loopback bind behind a container proxy = 502s, or
# trusted headers with loopback-only CIDRS = visitor IP never seen)
# is visible in the startup log instead of silently wrong.
TRUSTED_HEADERS="${TRUSTED_PROXY_HEADERS:-}"
TRUSTED_CIDRS="${TRUSTED_PROXY_CIDRS:-}"
if [ -f "$SCRIPT_DIR/.env" ]; then
    [ -n "$TRUSTED_HEADERS" ] || TRUSTED_HEADERS="$(sed -n 's/^[[:space:]]*TRUSTED_PROXY_HEADERS[[:space:]]*=[[:space:]]*//p' "$SCRIPT_DIR/.env" | tail -n 1 | tr -d '"'"'"' \r')"
    [ -n "$TRUSTED_CIDRS" ] || TRUSTED_CIDRS="$(sed -n 's/^[[:space:]]*TRUSTED_PROXY_CIDRS[[:space:]]*=[[:space:]]*//p' "$SCRIPT_DIR/.env" | tail -n 1 | tr -d '"'"'"' \r')"
fi
echo "Proxy posture: TRUSTED_PROXY_HEADERS=${TRUSTED_HEADERS:-0} TRUSTED_PROXY_CIDRS=${TRUSTED_CIDRS:-127.0.0.1/32,::1/128 (default)}"
case ",$TRUSTED_CIDRS," in
    *,0.0.0.0/0,*|*,::/0,*)
        echo "WARNING: TRUSTED_PROXY_CIDRS contains a /0 network — over-broad entries are dropped by the backend (fail-closed); set the proxy's real source range instead." >&2
        ;;
esac
echo "Starting web server on $BIND_HOST:5000..."
exec "$UVICORN" app.main:app --host "$BIND_HOST" --port 5000 --workers 1
