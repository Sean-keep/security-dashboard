#!/bin/bash
# Deploy into the running monolithic `security-dashboard-v2` container.
#
# 实测出来的布局（别猜，容器里跑的是 ubuntu:22.04 + mysqld + nginx + uvicorn +
# run_scheduler 四合一）：
#   后端  /opt/security-dashboard/backend   （自有 venv/、.env —— 两者都不许碰）
#   前端  /opt/security-dashboard/frontend/dist   ← 不在 backend 下！
#   nginx :80  ← 宿主 :8880     uvicorn :5000    mysql :3306 ← 宿主 :3307
#
# 两个反复踩到的坑，脚本里已经处理掉：
#   1. `docker cp src_dir DEST` 当 DEST 已存在时是**嵌套**成 DEST/src_dir，
#      不是合并。要合并必须写 `src_dir/.`。dist 也一样 —— 是合并不是替换，
#      旧的带 hash 的 chunk 会残留，必须先清空。
#   2. `pkill -f "uvicorn"` 会匹配到 docker exec 自己的命令行，把自己杀了
#      （exit 143）。必须按 PID。
#
# Usage:
#   ./scripts/deploy.sh              # backend + frontend
#   ./scripts/deploy.sh backend      # only backend
#   ./scripts/deploy.sh frontend     # only frontend (runs npm run build first)
#   ./scripts/deploy.sh migrate      # only run new SQL under backend/migrations
set -euo pipefail

CONTAINER="${CONTAINER:-security-dashboard-v2}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND="/opt/security-dashboard/backend"
DIST="/opt/security-dashboard/frontend/dist"
WHAT="${1:-all}"

# 并发锁（评审 P2）：两个部署同时跑会互相停进程/拷一半代码。
# flock 拿不到锁直接退出，不排队等（等到的那次部署的代码可能
# 已不是操作者以为的版本）。锁文件按容器名区分。
DEPLOY_LOCK="/tmp/security-dashboard-deploy-${CONTAINER}.lock"
if command -v flock >/dev/null 2>&1; then
    exec 9>"$DEPLOY_LOCK"
    if ! flock -n 9; then
        echo "❌ 已有部署在跑（锁 $DEPLOY_LOCK 被占），等它结束或确认无残留进程后重跑" >&2
        exit 1
    fi
else
    echo "⚠️ 本机无 flock，跳过部署并发锁——不要同时跑两个 deploy.sh" >&2
fi

if ! docker ps --format '{{.Names}}' | grep -qx "$CONTAINER"; then
    echo "❌ container '$CONTAINER' is not running" >&2
    exit 1
fi

# 按 PID 收拾，不用 pkill —— 见文件头第 2 条。
# 停机必须确认退出（评审 P1-22）：以前 kill 后只 sleep 2，
# 旧调度器没退干净就拷代码/跑迁移，会双写库；健康检查也
# 可能打到旧进程假成功。TERM 等 15s → KILL 再等 5s →
# 仍活着报错中止，不带病部署。
app_pids() {
    docker exec "$CONTAINER" sh -c \
        'ps -eo pid,args | awk "/[r]un_scheduler.py|[u]vicorn app.main/ {print \$1}"'
}
# 失败回滚（评审 P0-2）：停机后任一步失败，trap 尝试把应用
# 拉回来，而不是留一个停着的服务等人工发现。拷代码/迁移可能
# 已部分完成，拉起的是当前容器内代码——先恢复可用，再人工
# 核对日志决定重跑还是回退。健康检查失败不算回滚触发点
# （进程已拉起，重复拉起无意义），由 check_health 明示。
STOPPED=0
STARTED=0
rollback_on_failure() {
    local rc=$?
    trap - EXIT
    if [ "$rc" -ne 0 ] && [ "$STOPPED" = "1" ] && [ "$STARTED" != "1" ]; then
        echo "⚠️ 部署失败（exit $rc）且旧进程已停，尝试拉起应用恢复服务…" >&2
        if start_app; then
            echo "⚠️ 已尝试拉起后端/调度器；代码/迁移可能只完成一部分，请核对日志后决定重跑部署或回退，不要当部署成功" >&2
        else
            echo "❌ 拉起失败，服务仍停着：手动 docker exec $CONTAINER 看 $BACKEND/uvicorn.log 与 scheduler.log" >&2
        fi
    fi
    exit "$rc"
}
trap rollback_on_failure EXIT
stop_app() {
    local pids i
    pids="$(app_pids | tr '\n' ' ')"
    [ -n "${pids# }" ] || return 0
    STOPPED=1
    echo "🛑 停止旧后端/调度器（PID:$pids）并确认退出…"
    # shellcheck disable=SC2086
    docker exec "$CONTAINER" kill $pids 2>/dev/null || true
    for i in $(seq 1 15); do
        [ -z "$(app_pids)" ] && { echo "✅ 旧进程已退出"; return 0; }
        sleep 1
    done
    echo "⚠️ 旧进程 TERM 后仍存活，改 KILL" >&2
    pids="$(app_pids | tr '\n' ' ')"
    # shellcheck disable=SC2086
    docker exec "$CONTAINER" kill -9 $pids 2>/dev/null || true
    for i in $(seq 1 5); do
        [ -z "$(app_pids)" ] && { echo "✅ 旧进程已退出（KILL）"; return 0; }
        sleep 1
    done
    echo "❌ 旧进程停不掉（PID:$(app_pids | tr '\n' ' ')），中止部署：手动处理后重跑，不要在旧调度器运行时迁移" >&2
    return 1
}

# 后端绑定口径与 start.sh/deploy-ubuntu.sh/compose 统一（评审
# 20270101晚 P1-1）：BACKEND_BIND_HOST 命令行 env > 容器内
# backend/.env > 默认。本容器布局 nginx 与后端同容器、5000 还
# 映射到宿主，默认绑 127.0.0.1 会打断宿主直连 5000，故无显式
# 配置时保留历史 0.0.0.0 并大声警告——收紧前先确认宿主端口
# 映射/反代上游指哪，再在容器 .env 写 BACKEND_BIND_HOST=127.0.0.1
# （或内网 IP）重跑。转发头信任由容器 .env 的
# TRUSTED_PROXY_HEADERS/TRUSTED_PROXY_CIDRS 决定（应用自读），
# 本脚本只回显有效值供核对，不改写生产 .env。
resolve_bind_host() {
    if [ -n "${BACKEND_BIND_HOST:-}" ]; then
        printf '%s' "$BACKEND_BIND_HOST"; return 0
    fi
    local v
    v="$(docker exec "$CONTAINER" sh -c \
        "sed -n 's/^[[:space:]]*BACKEND_BIND_HOST[[:space:]]*=[[:space:]]*//p' $BACKEND/.env 2>/dev/null | tail -n 1" \
        | tr -d '"'"'"' \r')"
    if [ -n "$v" ]; then printf '%s' "$v"; return 0; fi
    printf '0.0.0.0'
}
BIND_HOST=""
start_app() {
    STARTED=1
    BIND_HOST="$(resolve_bind_host)"
    case "$BIND_HOST" in
        *[!0-9A-Fa-f.:]*)
            echo "❌ BACKEND_BIND_HOST='$BIND_HOST' 不是 IP 地址，拒绝启动（改命令行 env 或容器 $BACKEND/.env）" >&2
            return 1 ;;
    esac
    if [ "$BIND_HOST" = "0.0.0.0" ] || [ "$BIND_HOST" = "::" ]; then
        echo "⚠️  后端绑 $BIND_HOST:5000（全部网卡，宿主映射/内网可直达、绕过 nginx）；转发头仍只认容器 .env TRUSTED_PROXY_CIDRS 内的对端。收紧：在容器 $BACKEND/.env 写 BACKEND_BIND_HOST=127.0.0.1 后重跑（先确认没有宿主直连 5000 的依赖）" >&2
    fi
    docker exec "$CONTAINER" sh -c \
        "grep -E '^TRUSTED_PROXY_(HEADERS|CIDRS)=' $BACKEND/.env 2>/dev/null" \
        | sed 's/^/   容器 .env /' || true
    echo "🚀 后端绑 $BIND_HOST:5000"
    # 跟容器当前的启动命令保持一致：uvicorn 走 venv，调度器走系统 python3.10
    docker exec -d "$CONTAINER" sh -c \
        "cd $BACKEND && exec ./venv/bin/python3 ./venv/bin/uvicorn app.main:app --host $BIND_HOST --port 5000 --workers 1 >> uvicorn.log 2>&1"
    docker exec -d "$CONTAINER" sh -c \
        "cd $BACKEND && exec /usr/bin/python3.10 -u run_scheduler.py >> scheduler.log 2>&1"
    sleep 5
}

push_backend() {
    echo "📦 backend → $CONTAINER:$BACKEND"
    # 绝对路径：docker cp 对相对路径的解析会随 cwd 漂
    # 注意 /. 后缀 —— 见文件头第 1 条
    docker cp "$ROOT/backend/app/api"      "$CONTAINER:$BACKEND/app/"
    docker cp "$ROOT/backend/app/core"     "$CONTAINER:$BACKEND/app/"
    docker cp "$ROOT/backend/app/models"   "$CONTAINER:$BACKEND/app/"
    docker cp "$ROOT/backend/app/schemas"  "$CONTAINER:$BACKEND/app/"
    docker cp "$ROOT/backend/app/services" "$CONTAINER:$BACKEND/app/"
    docker cp "$ROOT/backend/app/utils"    "$CONTAINER:$BACKEND/app/"
    docker cp "$ROOT/backend/app/main.py"  "$CONTAINER:$BACKEND/app/main.py"
    docker cp "$ROOT/backend/run_scheduler.py" "$CONTAINER:$BACKEND/run_scheduler.py"
    docker cp "$ROOT/backend/migrations/." "$CONTAINER:$BACKEND/migrations/"
    echo "✅ backend copied"
    echo "   未触碰：$BACKEND/.env（生产密钥）、$BACKEND/venv（容器自己的依赖）"
    echo "   未触碰：$BACKEND/app/data（容器自己的 sqlite 残留）"
}

# 构建前置（评审 P0-1/P0-2）：lock 同步 + 前端 build + 后端
# 语法编译全部在停机之前做，失败时旧服务原样运行，不进停机
# 窗口。停机后只拷已构建产物 + 迁移 + 启动。
preflight_frontend() {
    echo "🔍 前置检查：lock 同步 + 前端构建（停机前）"
    node "$ROOT/scripts/check-lock-sync.mjs"
    if [ ! -d "$ROOT/frontend/node_modules" ]; then
        (cd "$ROOT/frontend" && npm ci --no-audit --no-fund)
    fi
    (cd "$ROOT/frontend" && npm run build)
}
preflight_backend() {
    echo "🔍 前置检查：后端语法编译（停机前）"
    python3 -m compileall -q "$ROOT/backend/app" "$ROOT/backend/run_scheduler.py"
}

push_frontend() {
    echo "📦 frontend dist → $CONTAINER:$DIST"
    # 先清空再拷：dist/. 是合并，见文件头第 1 条
    docker exec "$CONTAINER" sh -c "rm -rf $DIST/*"
    docker cp "$ROOT/frontend/dist/." "$CONTAINER:$DIST/"
    echo "✅ frontend deployed ($(docker exec "$CONTAINER" sh -c "ls $DIST/assets | wc -l") assets)"
}

run_migrations() {
    echo "🛢  migrations"
    docker exec "$CONTAINER" sh -c "
        set -e
        cd $BACKEND
        set -a; . ./.env 2>/dev/null; set +a
        DB=\"\${MYSQL_DATABASE:-security_dashboard}\"
        U=\"\${MYSQL_USER:-root}\"
        for f in migrations/*.sql; do
            echo \"--- \$f\"
            MYSQL_PWD=\"\${MYSQL_PASSWORD}\" mysql -u\"\$U\" -h\"\${MYSQL_HOST:-127.0.0.1}\" \"\$DB\" < \"\$f\"
        done
        echo '✅ migrations applied (全部幂等，可重复跑)'
    "
}

check_health() {
    # 重试等新进程就绪，并核 /health 的 pid 确是容器内当前
    # uvicorn 进程（版本标识，防旧进程应答假成功，评审 P1-22）。
    local i body pid live
    for i in $(seq 1 30); do
        body="$(curl -fsS -m 3 "http://localhost:8880/health" 2>/dev/null || true)"
        # 验 DB（评审 P2）：/health DB 断时回 200 + degraded，
        # 必须同时 status=healthy 且 database=ok 才算健康。
        if printf '%s' "$body" | grep -Eq '"status":[[:space:]]*"healthy"' \
            && printf '%s' "$body" | grep -Eq '"database":[[:space:]]*"ok"'; then
            pid="$(printf '%s' "$body" \
                | sed -n 's/.*"pid":[[:space:]]*\([0-9][0-9]*\).*/\1/p')"
            live="$(docker exec "$CONTAINER" sh -c \
                'ps -eo pid,args | awk "/[u]vicorn app.main/ {print \$1}"' \
                2>/dev/null | tr '\n' ' ')"
            case " $live " in
                *" $pid "*)
                    echo "✅ healthy（pid=$pid 与容器内 uvicorn 一致）: $body"
                    # 调度器也要在：后端健康但调度器死 = 规则全停
                    if docker exec "$CONTAINER" sh -c \
                        'ps -eo args | grep -q "[r]un_scheduler.py"'; then
                        echo "✅ 调度器进程存活"
                        return 0
                    fi
                    echo "❌ 后端健康但调度器未运行 —— 看 $BACKEND/scheduler.log" >&2
                    return 1
                    ;;
                *)
                    echo "⏳ /health pid=${pid:-无} 与容器内 uvicorn（${live:-无}）不一致，疑似旧进程应答，继续等…" >&2
                    ;;
            esac
        fi
        sleep 2
    done
    echo "⚠️  /health 未通过（新进程未就绪或旧进程占端口）—— 看 docker logs $CONTAINER 或 $BACKEND/uvicorn.log" >&2
    return 1
}

case "$WHAT" in
    backend)  preflight_backend; stop_app; push_backend; run_migrations; start_app; check_health ;;
    frontend) preflight_frontend; push_frontend; check_health ;;
    migrate)  stop_app; run_migrations; start_app; check_health ;;
    all)      preflight_backend; preflight_frontend; stop_app; push_backend; push_frontend; run_migrations; start_app; check_health ;;
    *) echo "usage: $0 [backend|frontend|migrate|all]" >&2; exit 2 ;;
esac

echo "=== done ==="
echo "Web:  http://localhost:8880"
echo "API:  http://localhost:5000/api/docs"
