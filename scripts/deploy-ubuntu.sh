#!/usr/bin/env bash
# Security Dashboard — Ubuntu 服务器部署脚本（裸机安装，不使用容器）
#
# 适用：Ubuntu 22.04 / 24.04（x86_64 / arm64），全新服务器或已有部署的升级。
# 方式：apt 安装 MySQL 8 / Python 3.11+ / Node 20 / Nginx，后端与调度器
#       由 systemd 托管（sec-backend / sec-scheduler），前端构建后由
#       Nginx 托管并反代 /api/ 到本机 5000 端口。MySQL 只监听本机。
#
# 用法（在服务器上以 root 或 sudo 运行）：
#   sudo bash deploy-ubuntu.sh                 # 全新部署 / 升级到最新 main
#   sudo HTTP_PORT=8880 bash deploy-ubuntu.sh  # 前端改走 8880 端口
#   sudo ES_HOST=10.0.0.5 ES_PASSWORD=xxx bash deploy-ubuntu.sh
#
# 可选环境变量：
#   MYSQL_HOST/MYSQL_PORT/MYSQL_USER/MYSQL_PASSWORD/MYSQL_DATABASE
#                  外部 MySQL（已有数据库时用）。MYSQL_HOST 不是本机地址时
#                  进入外部库模式：不装 mysql-server、不启动本机 MySQL、
#                  不建库建用户，只连外部库备份/初始化/迁移；库须事先建好，
#                  账号须有该库的建表/改表权限。也可以先把这些写进
#                  backend/.env 再直接跑脚本，效果相同。不填则用本机 MySQL。
#   INSTALL_DIR    安装目录（默认 /opt/security-dashboard）
#   REPO_URL       仓库地址（默认 https://github.com/Sean-keep/security-dashboard.git）
#   BRANCH         部署分支（默认 main）
#   HTTP_PORT      Nginx 对外端口（默认 80）
#   WEB_ROOT       前端产物落盘目录。默认尊重现有 Nginx 配置：
#                  检测 HTTP_PORT 上生效 server 块的 root，产物
#                  部署到该 root，不修改用户 Nginx 指向；无现有
#                  配置时才写脚本自己的站点配置（root 默认
#                  /var/www/security-dashboard）。显式传 WEB_ROOT
#                  则以它为准（与生效 root 不一致时明确警告，
#                  生效核对不一致默认报错退出）。
#   ALLOW_NGINX_ROOT_CONFLICT
#                  1 = Nginx 入口 index.html 与落盘不一致时只
#                  大声警告不报错（自有反代/入口不在本机时用）；
#                  默认 0，不一致报错，不静默报部署成功。
#   PUBLIC_URL     对外访问地址，如 https://sec.example.com（用于 ALLOWED_ORIGINS；
#                  不填则按本机 IP 生成 http://<IP>）
#   ES_HOST/ES_PORT/ES_SCHEME/ES_USER/ES_PASSWORD/ES_INDEX
#                  Elasticsearch 连接信息；不填 ES_PASSWORD 时生成占位值，
#                  之后在 backend/.env 改成真实值再重启 sec-backend。
#   ENABLE_UFW     1 = 自动放行 SSH 与 HTTP_PORT（默认 0，不动防火墙）
#   BACKUP_KEEP    升级前数据库备份保留份数（默认 7，超出轮转删除
#                  最旧的；备份文件权限 600、backups/ 目录 700）
#   INITIAL_ADMIN_PASSWORD
#                  首次部署自选初始管理员口令（须满足密码策略）；
#                  不填则随机生成 20 位一次性口令，创建时只打印
#                  一次，首次登录强制改密。已有部署忽略此变量，
#                  绝不重置存量账号。改密完成前勿对外开放平台。
#   ALLOW_SCRIPT_ISOLATION_DEGRADED
#                  1 = 脚本隔离用户/sudoers 配置失败时只大声警告继续部署
#                  （脚本降级同用户执行）；默认 0，失败直接报错退出，
#                  不静默——容器/无 systemd 时后端以 secapp 非 root 运行，
#                  没有 sudo 降权脚本就只能未隔离执行。
#   SCRIPT_ISOLATION_STRICT（写 backend/.env，不用命令行传）
#                  隔离实测降权成功后，.env 缺此键时自动补 true
#                  （新部署默认严格：隔离不可用拒绝执行）；.env 已
#                  显式写 true/false 一律不覆盖——显式 false 是回退
#                  开关（降级告警执行，改完重跑本脚本或重启后端）。
#                  隔离配置失败且 ALLOW_SCRIPT_ISOLATION_DEGRADED=1
#                  时不写 true，避免脚本全被拒绝；存量 .env 无此键
#                  且未重跑本脚本时后端保持降级告警并提示补设。
#
# 幂等性：
#   - backend/.env 已存在时不覆盖，只补齐缺失的必填密钥与
#     SCRIPT_ISOLATION_STRICT（隔离实测成功且缺键时补 true，
#     显式 true/false 不动）；
#   - 数据库已有用户时不跑初始化 SQL，只备份后跑幂等迁移；
#   - 重复运行 = 拉最新代码 + 重装依赖 + 重建前端 + 迁移 + 健康检查。
#
# 升级停机窗口（评审 P0-1/P0-2）：已有部署升级时，先把新代码
# 拉到 staging 目录完成前端 npm ci+build、后端语法编译与依赖
# 预装（旧服务照常运行），全部通过才停机；停机后只切换代码、
# 备份/迁移、装依赖（pip 缓存已热）、拷预构建前端、启动。
# 前置构建失败旧服务原样不动；停机后失败 trap 按阶段回滚：
# 迁移前失败回退旧代码并拉起旧服务，迁移中/后失败尝试拉起
# 当前代码并大声警告（备份路径见日志），不留停着的服务。
# 并发部署由 flock 互斥，第二个直接报错退出。
set -euo pipefail

INSTALL_DIR="${INSTALL_DIR:-/opt/security-dashboard}"
REPO_URL="${REPO_URL:-https://github.com/Sean-keep/security-dashboard.git}"
BRANCH="${BRANCH:-main}"
HTTP_PORT="${HTTP_PORT:-80}"
ENABLE_UFW="${ENABLE_UFW:-0}"
APP_USER="secapp"
WEB_ROOT_EXPLICIT=0
[ -n "${WEB_ROOT:-}" ] && WEB_ROOT_EXPLICIT=1
WEB_ROOT="${WEB_ROOT:-/var/www/security-dashboard}"
NGINX_EXISTING=""        # user=用户现有配置 own=本脚本站点 unknown=配置解析失败
NGINX_EFFECTIVE_ROOT=""
NGINX_EFFECTIVE_FILE=""
NGINX_EFFECTIVE_NAMES=""

log()  { printf '\n==> %s\n' "$*"; }
warn() { printf '⚠️  %s\n' "$*" >&2; }
die()  { printf '❌ %s\n' "$*" >&2; exit 1; }

# ---------- Nginx 现有配置检测（尊重用户配置，不改指向） ----------
# 用户 Nginx 可能已有 server 块（如 root 指向
# /opt/security-dashboard/frontend/dist）。脚本绝不改写用户
# root：检测 HTTP_PORT 上生效的 server 块（default_server
# 优先，否则该端口第一个，与 Nginx 对未匹配 Host 的选择
# 一致），前端产物部署到它的 root。只有无现有配置监听该
# 端口时，才写脚本自己的站点配置。发行版默认站点
# （sites-enabled/default + /var/www/html）不算用户配置。
# 输出以 | 分隔（tab 是 IFS 空白会折叠空字段）：文件 |
# listen列表(端口[:default],...) | server_name | root |
# location root 列表；http 级 root
# 以文件列为 __http__ 的一行输出。
nginx_server_blocks() {
  # 先按 { } ; 拆行，单行 server { listen 80; root ...; }
  # 也能解析；带引号字符串里的分隔符极少出现在 root/listen
  # 相关指令上，可接受。
  nginx -T 2>/dev/null | sed 's/{/{\n/g; s/}/}\n/g; s/;/;\n/g' | awk '
    /^# configuration file / {
      f=$0; sub(/^# configuration file /,"",f); sub(/:$/,"",f); curfile=f; next
    }
    {
      line=$0; sub(/#.*/,"",line)
      t=line; gsub(/^[ \t]+|[ \t]+$/,"",t)
      opens=gsub(/\{/,"{",line); closes=gsub(/\}/,"}",line)
      if (!in_server && t ~ /^server[ \t]*\{/) {
        in_server=1; srv_level=depth+1; srv_file=curfile
        listens=""; names=""; root=""; loc_roots=""
      } else if (in_server && depth==srv_level && t ~ /^listen[ \t]/) {
        split(t,a,/[ \t;]+/); addr=a[2]; port=addr; sub(/.*:/,"",port)
        if (port ~ /^[0-9]+$/) {
          d=(t ~ /default_server/) ? ":default" : ""
          listens=listens (listens?",":"") port d
        }
      } else if (in_server && depth==srv_level && t ~ /^server_name[ \t]/) {
        n=t; sub(/^server_name[ \t]+/,"",n); sub(/;.*/,"",n)
        names=names (names?" ":"") n
      } else if (in_server && depth==srv_level && t ~ /^root[ \t]/) {
        split(t,a,/[ \t;]+/); root=a[2]
      } else if (in_server && depth>srv_level && t ~ /^root[ \t]/) {
        split(t,a,/[ \t;]+/)
        if (index("," loc_roots ",", "," a[2] ",")==0)
          loc_roots=loc_roots (loc_roots?",":"") a[2]
      } else if (!in_server && depth==1 && t ~ /^root[ \t]/) {
        split(t,a,/[ \t;]+/); http_root=a[2]
      }
      depth+=opens-closes
      if (in_server && depth<srv_level) {
        printf "%s|%s|%s|%s|%s\n", srv_file, listens, names, root, loc_roots
        in_server=0
      }
    }
    END { if (http_root!="") printf "__http__|||%s|\n", http_root }
  '
}
detect_existing_nginx() {
  command -v nginx >/dev/null 2>&1 || return 0
  local blocks http_root="" first="" eff="" line f listens names root loc
  if ! blocks="$(nginx_server_blocks)" || [ -z "$blocks" ]; then
    # 配置解析失败（nginx -T 报错）：不改用户配置，产物落默认
    # 目录，最终生效核对会明示；先大声警告不静默。
    if ! nginx -t >/dev/null 2>&1; then
      warn "现有 Nginx 配置校验未通过（nginx -t 报错），无法检测生效 root：不修改用户 Nginx 配置，前端产物落盘 $WEB_ROOT，页面可能不更新；先修 nginx -t 报错再重跑"
      NGINX_EXISTING="unknown"
      return 0
    fi
    return 0
  fi
  while IFS='|' read -r f listens names root loc; do
    [ "$f" = "__http__" ] && { http_root="$root"; continue; }
    case ",$listens," in
      *",$HTTP_PORT,"*|*",$HTTP_PORT:default,"*) ;;
      *) continue ;;
    esac
    # 发行版默认站点不算用户配置（全新安装时写脚本自己的配置）
    case "$f" in
      */sites-enabled/default|*/sites-available/default)
        [ "$root" = "/var/www/html" ] && continue ;;
    esac
    [ -z "$first" ] && first="$f|$listens|$names|$root|$loc"
    case ",$listens," in
      *",$HTTP_PORT:default,"*) [ -z "$eff" ] && eff="$f|$listens|$names|$root|$loc" ;;
    esac
    # 其余同端口 server 块 root 不同时明示（不同域名各有 root，
    # 本次只部署生效块的 root，不动其他块）
    log "检测到现有 Nginx server 块：$f（listen $listens，server_name ${names:-_}，root ${root:-（继承）}）"
  done <<EOF
$blocks
EOF
  [ -z "$eff" ] && eff="$first"
  [ -z "$eff" ] && return 0
  IFS='|' read -r NGINX_EFFECTIVE_FILE _ NGINX_EFFECTIVE_NAMES NGINX_EFFECTIVE_ROOT NGINX_EFFECTIVE_LOC_ROOTS <<EOF
$eff
EOF
  [ -z "$NGINX_EFFECTIVE_ROOT" ] && NGINX_EFFECTIVE_ROOT="$http_root"
  case "$NGINX_EFFECTIVE_FILE" in
    */sites-enabled/security-dashboard|*/sites-available/security-dashboard)
      NGINX_EXISTING="own" ;;
    *) NGINX_EXISTING="user" ;;
  esac
  if [ -n "${NGINX_EFFECTIVE_LOC_ROOTS:-}" ]; then
    warn "生效 server 块 location 内另有 root（$NGINX_EFFECTIVE_LOC_ROOTS）：location root 优先于 server root，若 / 的 location 指向别处页面仍可能不更新，最终生效核对会明示"
  fi
  if [ -z "$NGINX_EFFECTIVE_ROOT" ] && [ "$WEB_ROOT_EXPLICIT" != "1" ]; then
    die "现有 Nginx 生效 server 块（$NGINX_EFFECTIVE_FILE，端口 $HTTP_PORT）未设置 root 且无 http 级 root，无法确定前端产物落盘目录：给该 server 块加 root 后重跑，或显式传 WEB_ROOT=<目录>（脚本不修改你的 Nginx 配置）"
  fi
  case "$NGINX_EFFECTIVE_ROOT" in
    ""|/*) ;;
    *) [ "$WEB_ROOT_EXPLICIT" = "1" ] || die "现有 Nginx 生效 root 不是绝对路径（$NGINX_EFFECTIVE_ROOT，$NGINX_EFFECTIVE_FILE），无法确定落盘目录：改成绝对路径或显式传 WEB_ROOT=<目录>（脚本不修改你的 Nginx 配置）" ;;
  esac
  if [ "$WEB_ROOT_EXPLICIT" = "1" ]; then
    if [ "$WEB_ROOT" != "$NGINX_EFFECTIVE_ROOT" ]; then
      warn "显式 WEB_ROOT=$WEB_ROOT 与现有 Nginx 生效 root=$NGINX_EFFECTIVE_ROOT（$NGINX_EFFECTIVE_FILE）不一致：产物按 WEB_ROOT 落盘，页面可能不更新；不修改你的 Nginx 配置"
    fi
  else
    WEB_ROOT="$NGINX_EFFECTIVE_ROOT"
  fi
  log "尊重现有 Nginx 配置：生效 server 块 $NGINX_EFFECTIVE_FILE（server_name ${NGINX_EFFECTIVE_NAMES:-_}，root $NGINX_EFFECTIVE_ROOT），前端产物部署到 $WEB_ROOT，不修改 Nginx 指向"
}

# ---------- 前置检查 ----------
[ "$(id -u)" -eq 0 ] || die "请用 root 或 sudo 运行：sudo bash $0"
[ -r /etc/os-release ] || die "无法识别系统，本脚本仅支持 Ubuntu"
# shellcheck disable=SC1091
. /etc/os-release
[ "${ID:-}" = "ubuntu" ] || die "本脚本仅支持 Ubuntu（当前：${ID:-unknown}）"
case "${VERSION_ID:-}" in
  22.04|24.04) ;;
  *) warn "未在 Ubuntu ${VERSION_ID:-?} 上验证过，继续尝试…" ;;
esac

export DEBIAN_FRONTEND=noninteractive

# ---------- 部署并发锁（评审 P2） ----------
# 两个部署同时跑会互相停进程/reset 代码/跑迁移。flock 拿不到
# 直接退出不排队（排队等到的那次代码版本可能已变）。锁随进程
# 退出自动释放，不留死锁文件。注意：直接拉起的守护进程
# （nohup 后端/调度器、nginx、mysqld_safe）必须 9>&- 关掉锁
# fd，否则常驻进程持有锁、后续部署永远被挡。
DEPLOY_LOCK_FILE="/var/lock/security-dashboard-deploy.lock"
if command -v flock >/dev/null 2>&1; then
  exec 9>"$DEPLOY_LOCK_FILE" || die "无法打开部署锁文件 $DEPLOY_LOCK_FILE"
  if ! flock -n 9; then
    # 旧版脚本拉起的常驻进程（后端/调度器/nginx）可能继承了锁 fd
    # 一直持有，部署进程本身早已退出——这时不能让用户手动删锁/
    # kill。扫 /proc 找持锁者：有 deploy-ubuntu.sh 在跑才是真并发，
    # 拒绝；持锁者全是常驻进程则判定残留锁，改用 v2 锁文件接管
    # （旧 fd 随旧进程被本次部署停掉而释放，新拉起的进程已 9>&-）。
    LOCK_HOLDERS=""
    DEPLOY_RUNNING=0
    for fd in /proc/[0-9]*/fd/*; do
      [ "$(readlink "$fd" 2>/dev/null)" = "$DEPLOY_LOCK_FILE" ] || continue
      holder_pid="${fd#/proc/}"; holder_pid="${holder_pid%%/*}"
      [ "$holder_pid" = "$$" ] && continue
      holder_cmd="$(tr '\0' ' ' < "/proc/$holder_pid/cmdline" 2>/dev/null || true)"
      LOCK_HOLDERS="$LOCK_HOLDERS $holder_pid($holder_cmd)"
      case "$holder_cmd" in *deploy-ubuntu.sh*) DEPLOY_RUNNING=1 ;; esac
    done
    if [ "$DEPLOY_RUNNING" = "1" ]; then
      die "已有部署在跑（持锁：$LOCK_HOLDERS）：等它结束再重跑，不要并发部署"
    fi
    warn "部署锁被常驻进程残留持有（$LOCK_HOLDERS），无部署进程在跑，自动接管"
    exec 9>"$DEPLOY_LOCK_FILE.v2" || die "无法打开部署锁文件 $DEPLOY_LOCK_FILE.v2"
    flock -n 9 || die "已有部署在跑（锁 $DEPLOY_LOCK_FILE.v2 被占）：等它结束再重跑，不要并发部署"
  fi
else
  warn "本机无 flock，跳过部署并发锁——不要同时跑两个 deploy-ubuntu.sh"
fi

# ---------- 数据库模式判定（本机 / 外部） ----------
# 优先级：命令行环境变量 > 已有 backend/.env > 本机默认。
# MYSQL_HOST 指向非本机地址 = 外部库：不装不启本机 MySQL、不建库建用户。
# .env.example 里的 MYSQL_HOST=mysql 是 compose 占位值，不算外部库。
EXISTING_ENV="$INSTALL_DIR/backend/.env"
existing_env_val() {
  [ -f "$EXISTING_ENV" ] && grep -E "^$1=" "$EXISTING_ENV" | tail -n1 | cut -d= -f2- || true
}
CFG_MYSQL_HOST="${MYSQL_HOST:-$(existing_env_val MYSQL_HOST)}"
case "$CFG_MYSQL_HOST" in
  ""|127.0.0.1|localhost|::1|mysql) EXTERNAL_DB=0 ;;
  *) EXTERNAL_DB=1 ;;
esac
# 无 systemd 的环境（容器等）：跳过 systemctl，服务改直接拉起
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  HAS_SYSTEMD=1
else
  HAS_SYSTEMD=0
  warn "未检测到 systemd（容器环境？）：跳过 systemctl，后端/调度器/Nginx 改为直接启动进程"
fi

# ---------- 旧进程停机（systemd / 无 systemd 统一） ----------
# 评审 P1-22：无 systemd 环境以前直到部署最后才 pkill，迁移/
# 更新期间旧调度器继续写库；pkill 不确认退出可能双进程并存，
# 健康检查打到旧进程假成功。现在更新代码前就按 PID 停并确认
# 退出（TERM 等 15s → KILL 再等 5s → 仍活着直接报错，不在旧
# 调度器运行时跑迁移），健康检查再核 /health 的 pid/started_at
# 不是旧进程。只认 cwd 在本安装目录内、或命令行带本安装目录
# 路径的 uvicorn/run_scheduler，不误杀同机其他应用。
OLD_APP_PIDS=""
app_pids() {
  local pid cwd cmd
  command -v pgrep >/dev/null 2>&1 || return 0
  for pid in $(pgrep -f '[u]vicorn app\.main:app|[r]un_scheduler\.py' 2>/dev/null || true); do
    [ "$pid" = "$$" ] && continue
    cwd="$(readlink "/proc/$pid/cwd" 2>/dev/null || true)"
    cmd="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)"
    case "$cwd" in
      "$INSTALL_DIR"|"$INSTALL_DIR"/*) printf '%s\n' "$pid"; continue ;;
    esac
    case "$cmd" in
      *"$INSTALL_DIR"*) printf '%s\n' "$pid" ;;
    esac
  done
}
scheduler_pids() {
  local pid cmd
  for pid in $(app_pids); do
    cmd="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)"
    case "$cmd" in *run_scheduler.py*) printf '%s\n' "$pid" ;; esac
  done
}
stop_old_app_processes() {
  local pids pid i alive
  pids="$(app_pids | tr '\n' ' ')"
  # pidfile 兜底：命令行形态变了扫描没认出的，按 pidfile 补，
  # 但必须核对 cmdline 确属本应用，防 PID 复用误杀无关进程。
  local f cmd
  for f in "$INSTALL_DIR/backend/data/sec-backend.pid" \
           "$INSTALL_DIR/backend/data/sec-scheduler.pid"; do
    [ -f "$f" ] || continue
    pid="$(cat "$f" 2>/dev/null || true)"
    case "$pid" in ''|*[!0-9]*) continue ;; esac
    kill -0 "$pid" 2>/dev/null || continue
    case " $pids " in *" $pid "*) continue ;; esac
    cmd="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)"
    case "$cmd" in
      *uvicorn*app.main*|*run_scheduler.py*) pids="$pids $pid" ;;
    esac
  done
  pids="$(printf '%s' "$pids" | tr -s ' ')"
  [ -n "${pids# }" ] || return 0
  log "停止旧后端/调度器进程（PID:$pids）——更新/迁移期间旧调度器不得继续写库"
  # shellcheck disable=SC2086
  kill $pids 2>/dev/null || true
  for i in $(seq 1 15); do
    alive=""
    for pid in $pids; do kill -0 "$pid" 2>/dev/null && alive="$alive $pid"; done
    [ -z "$alive" ] && break
    sleep 1
  done
  if [ -n "${alive:-}" ]; then
    warn "旧进程 TERM 后仍存活（PID:$alive），改 KILL"
    # shellcheck disable=SC2086
    kill -9 $alive 2>/dev/null || true
    for i in $(seq 1 5); do
      local still=""
      for pid in $alive; do kill -0 "$pid" 2>/dev/null && still="$still $pid"; done
      alive="$still"
      [ -z "$alive" ] && break
      sleep 1
    done
  fi
  if [ -n "${alive:-}" ]; then
    die "旧后端/调度器进程停不掉（PID:$alive）：请手动 kill 后重跑本脚本，不要在旧调度器运行时迁移/更新（会双写库）"
  fi
  rm -f "$INSTALL_DIR/backend/data/sec-backend.pid" \
        "$INSTALL_DIR/backend/data/sec-scheduler.pid"
  log "旧进程已确认全部退出"
}

# ---------- 失败回滚（评审 P0-2） ----------
# 阶段机：preflight（旧服务未停，失败什么都不用做）→ stopped /
# pre-migration（已停机、库未动：回退旧代码+拉起旧服务）→
# migrating（库可能已部分迁移：不回退代码，尝试拉起当前代码
# 并警告靠备份核对）→ started（已拉起走健康检查：不重复拉起，
# 由健康检查明示）→ done。WAS_RUNNING 只在升级前服务确实在
# 跑时为 1，原本停着的服务部署失败不被擅自拉起。
DEPLOY_PHASE="preflight"
WAS_RUNNING=0
UPGRADE=0
OLD_HEAD=""
STAGING_DIR=""
start_app_direct() {
  (cd "$INSTALL_DIR/backend" && runuser -u "$APP_USER" -- \
    nohup "$INSTALL_DIR/backend/venv/bin/uvicorn" app.main:app \
    --host 127.0.0.1 --port 5000 --workers 1 \
    >> "$INSTALL_DIR/backend/data/sec-backend.log" 2>&1 9>&- &)
  (cd "$INSTALL_DIR/backend" && runuser -u "$APP_USER" -- \
    nohup "$INSTALL_DIR/backend/venv/bin/python" run_scheduler.py \
    >> "$INSTALL_DIR/backend/data/sec-scheduler.log" 2>&1 9>&- &)
}
restart_app_best_effort() {
  if [ "$HAS_SYSTEMD" = "1" ]; then
    systemctl restart nginx sec-backend sec-scheduler 2>/dev/null || true
  else
    nginx -s reload 2>/dev/null 9>&- || nginx 2>/dev/null 9>&- || true
    start_app_direct || true
  fi
}
deploy_exit_trap() {
  local rc=$?
  trap - EXIT
  if [ -n "$STAGING_DIR" ] && [ -d "$STAGING_DIR" ]; then
    rm -rf "$STAGING_DIR"
  fi
  if [ "$rc" -ne 0 ] && [ "$WAS_RUNNING" = "1" ]; then
    case "$DEPLOY_PHASE" in
      stopped|pre-migration)
        warn "部署失败（exit $rc，阶段 $DEPLOY_PHASE，数据库尚未迁移）：回退旧代码并拉起旧服务…"
        if [ "$UPGRADE" = "1" ] && [ -n "$OLD_HEAD" ]; then
          git -C "$INSTALL_DIR" reset --hard -q "$OLD_HEAD" 2>/dev/null \
            || warn "回退旧代码（$OLD_HEAD）失败，请手动 git -C $INSTALL_DIR reset --hard $OLD_HEAD"
        fi
        restart_app_best_effort
        warn "已尝试恢复旧服务；.env 可能已被本次部署补齐/改动，请核对后决定重跑部署。不要当部署成功"
        ;;
      migrating)
        warn "部署失败（exit $rc，迁移阶段）：数据库可能已部分迁移，不回退代码，尝试拉起当前代码恢复服务…"
        restart_app_best_effort
        warn "请立即核对迁移报错与 $INSTALL_DIR/backups/ 下最新备份，确认结构完整后再决定重跑或恢复备份。不要当部署成功"
        ;;
      started)
        warn "部署失败（exit $rc，服务已拉起但未通过健康/调度器检查）：不重复拉起，按上方日志指针排查"
        ;;
      verified)
        warn "部署收尾失败（exit $rc）：后端健康与调度器存活均已验活、服务在运行，失败在收尾步骤，不重复拉起，按上方输出排查；确认页面正常后可重跑本脚本走完收尾"
        ;;
      *)
        : # preflight：旧服务未停，无需回滚
        ;;
    esac
  fi
  exit "$rc"
}
trap deploy_exit_trap EXIT

# ---------- 安装系统依赖 ----------
if [ "$EXTERNAL_DB" = "1" ]; then
  log "安装系统依赖（外部 MySQL：$CFG_MYSQL_HOST，只装客户端 / Nginx / 构建工具）"
  MYSQL_PKG="mysql-client"
else
  log "安装系统依赖（本机 MySQL / Nginx / 构建工具）"
  MYSQL_PKG="mysql-server"
fi
apt-get update -qq
# sudo 必须装：后端以 secapp（非 root）运行，脚本隔离靠 sudo 降权到
# secscript；容器镜像常不带 sudo，以前没装就静默跳过 sudoers，
# 脚本只能未隔离降级执行。
apt-get install -y -qq \
  git curl openssl ca-certificates gnupg sudo iptables procps \
  "$MYSQL_PKG" nginx \
  build-essential pkg-config default-libmysqlclient-dev >/dev/null
command -v sudo >/dev/null 2>&1 || \
  die "sudo 安装失败：脚本隔离降权需要 sudo，请手动 apt-get install -y sudo 后重跑"
# Nginx 已装：停机前先检测现有配置生效 root（产物落盘目标），
# 配置有问题在旧服务未停时就明示，不停机后才发现页面没更新。
detect_existing_nginx

# Python ≥ 3.11（22.04 自带 3.10，走 deadsnakes；24.04 自带 3.12）
PYBIN=""
for p in python3.12 python3.11; do
  command -v "$p" >/dev/null 2>&1 && { PYBIN="$p"; break; }
done
if [ -z "$PYBIN" ]; then
  log "安装 Python 3.11（deadsnakes PPA）"
  apt-get install -y -qq software-properties-common >/dev/null
  add-apt-repository -y ppa:deadsnakes/ppa >/dev/null
  apt-get update -qq
  apt-get install -y -qq python3.11 python3.11-venv python3.11-dev >/dev/null
  PYBIN="python3.11"
else
  apt-get install -y -qq "${PYBIN}-venv" "${PYBIN}-dev" >/dev/null 2>&1 || \
    apt-get install -y -qq python3-venv python3-dev >/dev/null
fi
log "Python：$($PYBIN --version)"

# Node.js ≥ 18（构建前端用；不足则装 NodeSource 20）
NODE_MAJOR=0
command -v node >/dev/null 2>&1 && NODE_MAJOR="$(node -v | sed 's/^v//;s/\..*//')"
if [ "$NODE_MAJOR" -lt 18 ]; then
  log "安装 Node.js 20（NodeSource）"
  curl -fsSL https://deb.nodesource.com/setup_20.x | bash - >/dev/null
  apt-get install -y -qq nodejs >/dev/null
fi
log "Node：$(node -v)，npm：$(npm -v)"

# ---------- 服务用户 ----------
id "$APP_USER" >/dev/null 2>&1 || \
  useradd --system --home-dir "$INSTALL_DIR" --shell /usr/sbin/nologin "$APP_USER"
# 脚本隔离用户：巡检脚本以此低权限用户执行，读不到 .env/平台配置。
# 后端始终以 secapp（非 root）运行——systemd 单元 User=secapp，
# 无 systemd/容器时 runuser -u secapp 直接拉起——所以降权只能走
# sudo，容器/无 systemd 也必须建 secscript + sudoers，不能跳过。
# sudoers 只允许 secapp 以 secscript 身份运行 env/true，不给其他权限。
# 任一步失败默认报错退出（不静默降级）；确需先部署后补隔离时
# ALLOW_SCRIPT_ISOLATION_DEGRADED=1 大声警告后继续。
SCRIPT_USER="${SCRIPT_RUN_USER:-secscript}"
# 只有实测降权成功才算隔离就绪（决定后面是否给 .env 补 STRICT=true）；
# 任一步失败（含降级继续部署）都保持 0，不写 true 打死脚本。
ISOLATION_OK=0
isolation_fail() {
  ISOLATION_OK=0
  if [ "${ALLOW_SCRIPT_ISOLATION_DEGRADED:-0}" = "1" ]; then
    warn "脚本隔离配置失败：$1（ALLOW_SCRIPT_ISOLATION_DEGRADED=1，继续部署；脚本将未隔离降级执行并告警，请尽快修复后重跑本脚本）"
    return 0
  fi
  die "脚本隔离配置失败：$1。请修复后重跑本脚本；确需先部署后补隔离时 ALLOW_SCRIPT_ISOLATION_DEGRADED=1 重跑（脚本未隔离降级执行）"
}
if ! id "$SCRIPT_USER" >/dev/null 2>&1; then
  useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin "$SCRIPT_USER" || \
    isolation_fail "隔离用户 $SCRIPT_USER 创建失败（useradd 报错见上）"
fi
id "$SCRIPT_USER" >/dev/null 2>&1 || \
  isolation_fail "隔离用户 $SCRIPT_USER 不存在"
command -v sudo >/dev/null 2>&1 || \
  isolation_fail "sudo 不存在（apt-get install -y sudo 后重跑）"
# sudoers 命令必须是全路径。command -v 对 shell 内置命令只回名字
# （command -v true → "true"），写进 sudoers 会被 visudo 拒
# （expected a fully-qualified path name）。用 type -P 只查 PATH
# 里的外部命令，再按常见位置兜底，并校验确为可执行文件。
resolve_bin() { # resolve_bin NAME CANDIDATE...
  local name="$1"; shift
  local p
  p="$(type -P "$name" 2>/dev/null || true)"
  if [ -n "$p" ] && [ -x "$p" ]; then printf '%s' "$p"; return 0; fi
  for p in "$@"; do
    if [ -x "$p" ]; then printf '%s' "$p"; return 0; fi
  done
  return 1
}
ENV_BIN="$(resolve_bin env /usr/bin/env /bin/env)" || \
  isolation_fail "找不到 env 的全路径（/usr/bin/env 不存在），无法写 sudoers"
TRUE_BIN="$(resolve_bin true /usr/bin/true /bin/true)" || \
  isolation_fail "找不到 true 的全路径（/usr/bin/true、/bin/true 均不存在），无法写 sudoers"
mkdir -p /etc/sudoers.d || isolation_fail "/etc/sudoers.d 创建失败"
SUDOERS_FILE=/etc/sudoers.d/security-dashboard-scripts
# 先写临时文件过 visudo 校验，校验通过再落位，避免坏规则留在
# /etc/sudoers.d 里影响系统 sudo。
SUDOERS_TMP="$(mktemp)" || isolation_fail "sudoers 临时文件创建失败"
if printf '%s ALL=(%s) NOPASSWD: %s, %s\n' \
    "$APP_USER" "$SCRIPT_USER" "$ENV_BIN" "$TRUE_BIN" > "$SUDOERS_TMP"; then
  if command -v visudo >/dev/null 2>&1; then
    visudo -cf "$SUDOERS_TMP" >/dev/null || {
      rm -f "$SUDOERS_TMP"
      isolation_fail "sudoers 规则校验失败（visudo -cf 报错）：$APP_USER ALL=($SCRIPT_USER) NOPASSWD: $ENV_BIN, $TRUE_BIN"
    }
  fi
  install -m 440 "$SUDOERS_TMP" "$SUDOERS_FILE" || {
    rm -f "$SUDOERS_TMP"
    isolation_fail "sudoers 规则写入失败：$SUDOERS_FILE"
  }
  rm -f "$SUDOERS_TMP"
else
  rm -f "$SUDOERS_TMP"
  isolation_fail "sudoers 规则写入失败：$SUDOERS_FILE"
fi
# 实测降权链路（与后端 _sudo_can_drop 同一探针）：配了但跑不通
# 等于没配，当场报错而不是等用户跑脚本时才发现降级。
if id "$SCRIPT_USER" >/dev/null 2>&1 && [ -f "$SUDOERS_FILE" ]; then
  if runuser -u "$APP_USER" -- sudo -n -u "$SCRIPT_USER" -- "$TRUE_BIN" 2>/dev/null; then
    ISOLATION_OK=1
    log "脚本隔离就绪：$APP_USER 可经 sudo 降权到 $SCRIPT_USER"
  else
    isolation_fail "$APP_USER 经 sudo 降权到 $SCRIPT_USER 实测失败（sudo -n -u $SCRIPT_USER $TRUE_BIN），检查 $SUDOERS_FILE 与 sudo 配置"
  fi
fi

# ---------- 拉取 / 更新代码（构建前置，停机后置） ----------
# 评审 P0-1/P0-2：以前先停服务再 reset/迁移/pip/npm，lock 不同步
# 之类构建失败在停机后才爆且无回滚。现在升级路径先 fetch 新
# 代码到 staging 目录，把前端 npm ci+build、后端语法编译、依赖
# 预装全部做完（旧服务照常运行），通过后才停机切换；停机后
# 只 reset + 备份/迁移 + 装依赖（pip 缓存已热）+ 拷预构建产物。
# 全新部署没有旧服务可保，克隆后按原路径构建。
[ -d "$INSTALL_DIR/.git" ] && UPGRADE=1
OLD_APP_PIDS=" $(app_pids | tr '\n' ' ') "
if [ -n "${OLD_APP_PIDS# }" ] && [ "$OLD_APP_PIDS" != "  " ]; then
  WAS_RUNNING=1
elif [ "$HAS_SYSTEMD" = "1" ] && systemctl is-active --quiet sec-backend 2>/dev/null; then
  WAS_RUNNING=1
fi
if [ "$UPGRADE" = "1" ]; then
  # 目录属主是服务用户，root 操作 git 需先标记 safe.directory
  git config --global --add safe.directory "$INSTALL_DIR"
  OLD_HEAD="$(git -C "$INSTALL_DIR" rev-parse HEAD 2>/dev/null || true)"
  log "前置构建（旧服务不停）：拉取分支 $BRANCH 到 staging 并预构建…"
  git -C "$INSTALL_DIR" fetch --depth 1 origin "$BRANCH" \
    || die "拉取代码失败（旧服务未停、未改动）：检查网络/仓库后重跑"
  STAGING_DIR="$(mktemp -d "${INSTALL_DIR}.staging.XXXXXX")" \
    || die "创建 staging 目录失败（旧服务未停、未改动）"
  if ! git -C "$INSTALL_DIR" archive "origin/$BRANCH" | tar -x -C "$STAGING_DIR"; then
    die "导出新代码到 staging 失败（旧服务未停、未改动）"
  fi
  for sh in "$STAGING_DIR"/scripts/*.sh; do
    bash -n "$sh" || die "新代码脚本语法错误：$sh（旧服务未停、未改动）"
  done
  node "$STAGING_DIR/scripts/check-lock-sync.mjs" "$STAGING_DIR/frontend" \
    || die "新代码 package.json 与 package-lock.json 不同步（旧服务未停、未改动）：先在仓库重生成 lock 再部署"
  if ! (cd "$STAGING_DIR/frontend" && npm ci --no-audit --no-fund >/dev/null \
        && npm run build >/dev/null); then
    die "前端预构建失败（npm ci/build，旧服务未停、未改动）：修复后重跑，不要停机硬上"
  fi
  "$PYBIN" -m compileall -q "$STAGING_DIR/backend/app" \
      "$STAGING_DIR/backend/run_scheduler.py" \
    || die "后端代码语法编译失败（旧服务未停、未改动）"
  if ! "$PYBIN" -m venv "$STAGING_DIR/.venv-check" \
      || ! "$STAGING_DIR/.venv-check/bin/pip" install -q \
           -r "$STAGING_DIR/backend/requirements.txt"; then
    die "后端依赖预装失败（旧服务未停、未改动）：检查 requirements/网络后重跑"
  fi
  log "前置构建通过（前端产物与依赖均已验证），开始停机切换"
fi
# 停服务，避免迁移期间旧进程写库。systemd 与无 systemd 都停：
# systemd 先 systemctl stop，再扫描确认无残留（历史上手工
# nohup 拉起的进程 systemd 管不到）；无 systemd 直接按 PID 停。
DEPLOY_PHASE="stopped"
if [ "$HAS_SYSTEMD" = "1" ]; then
  systemctl stop sec-backend sec-scheduler 2>/dev/null || true
fi
stop_old_app_processes
DEPLOY_PHASE="pre-migration"
if [ "$UPGRADE" = "1" ]; then
  log "更新代码：$INSTALL_DIR（分支 $BRANCH，fetch 已在前置构建完成）"
  git -C "$INSTALL_DIR" checkout -q "$BRANCH"
  git -C "$INSTALL_DIR" reset --hard -q "origin/$BRANCH"
else
  log "克隆代码到 $INSTALL_DIR（分支 $BRANCH）"
  mkdir -p "$(dirname "$INSTALL_DIR")"
  git clone --depth 1 --branch "$BRANCH" "$REPO_URL" "$INSTALL_DIR"
fi
cd "$INSTALL_DIR"
mkdir -p backend/data backups
# Shell 脚本私网隔离（OS 级）：secscript uid 防火墙 DROP 私网/回环/
# metadata，公网放行。失败不 die（容器缺 NET_ADMIN 时 Python 守卫
# 仍在，Shell 在 STRICT 下会被后端拒绝并明示原因），但大声警告。
if [ -f scripts/script-firewall.sh ]; then
  install -m 755 scripts/script-firewall.sh /usr/local/sbin/sec-script-firewall.sh 2>/dev/null || true
  if SCRIPT_RUN_USER="$SCRIPT_USER" SCRIPT_NETWORK_ALLOWLIST="${SCRIPT_NETWORK_ALLOWLIST:-}" \
      bash scripts/script-firewall.sh; then
    log "脚本网络防火墙就绪（Shell/Python 统一私网策略）"
  else
    warn "脚本网络防火墙未装上（见上）：Shell 脚本私网访问未受 OS 级限制，STRICT 模式下 Shell 将被拒绝执行；给容器加 NET_ADMIN 或在宿主机装规则后重跑本脚本"
  fi
fi
chown -R "$APP_USER:$APP_USER" "$INSTALL_DIR"

# ---------- 生成 / 补齐 backend/.env ----------
ENV_FILE="backend/.env"
gen() { openssl rand -hex "${1:-32}"; }
# .env 值写回必须转义 sed 替换串（评审 P2）：密码/URL 含 & | \
# 时裸拼 sed 会写坏整行（& 展开为匹配全文、| 截断、\ 转义下一
# 字符）。含换行的值 .env 格式本身装不下，直接报错不写半截。
write_env_value() { # write_env_value KEY VALUE —— 覆盖或追加
  local key="$1" val="$2" esc
  case "$val" in
    *$'\n'*|*$'\r'*) die ".env 值含换行，拒绝写入：$key（检查命令行传入的该变量）" ;;
  esac
  esc="$(printf '%s' "$val" | sed -e 's/[\\&|]/\\&/g')"
  if grep -qE "^${key}=" "$ENV_FILE"; then
    sed -i "s|^${key}=.*|${key}=${esc}|" "$ENV_FILE"
  else
    printf '%s=%s\n' "$key" "$val" >> "$ENV_FILE"
  fi
}
set_env() { # set_env KEY VALUE —— 仅当该键缺失或为空时写入
  local key="$1" val="$2"
  if grep -qE "^${key}=.+" "$ENV_FILE"; then return 0; fi
  write_env_value "$key" "$val"
}
ENV_WAS_NEW=0
if [ ! -f "$ENV_FILE" ]; then
  log "生成 $ENV_FILE（密钥随机生成，请妥善备份）"
  cp .env.example "$ENV_FILE"
  ENV_WAS_NEW=1
fi
set_env SECRET_KEY "$(gen 32)"
set_env JWT_SECRET_KEY "$(gen 32)"
set_env SECRET_ENCRYPTION_KEY "$(gen 32)"
# 裸机部署的固定项：强制覆盖 .env.example 里的 compose 取值（如 MYSQL_HOST=mysql）
force_env() { write_env_value "$1" "$2"; }
if [ "$EXTERNAL_DB" = "1" ]; then
  # 外部库：命令行给了就以命令行为准写回 .env，没给的保留 .env 现值；
  # 密码不自动生成——生成了也连不上外部库，只会误导排查
  force_env MYSQL_HOST "$CFG_MYSQL_HOST"
  [ -n "${MYSQL_PORT:-}" ] && force_env MYSQL_PORT "$MYSQL_PORT"
  [ -n "${MYSQL_USER:-}" ] && force_env MYSQL_USER "$MYSQL_USER"
  [ -n "${MYSQL_PASSWORD:-}" ] && force_env MYSQL_PASSWORD "$MYSQL_PASSWORD"
  [ -n "${MYSQL_DATABASE:-}" ] && force_env MYSQL_DATABASE "$MYSQL_DATABASE"
  set_env MYSQL_PORT "3306"
  grep -qE '^MYSQL_USER=.+' "$ENV_FILE" || die "外部 MySQL 缺 MYSQL_USER：命令行传 MYSQL_USER=... 或先写进 backend/.env"
  grep -qE '^MYSQL_PASSWORD=.+' "$ENV_FILE" || die "外部 MySQL 缺 MYSQL_PASSWORD：命令行传 MYSQL_PASSWORD=... 或先写进 backend/.env"
  grep -qE '^MYSQL_DATABASE=.+' "$ENV_FILE" || die "外部 MySQL 缺 MYSQL_DATABASE：命令行传 MYSQL_DATABASE=... 或先写进 backend/.env"
else
  set_env MYSQL_PASSWORD "$(gen 16)"
  force_env MYSQL_HOST "127.0.0.1"
  set_env MYSQL_PORT "3306"
  set_env MYSQL_USER "secapp"
  set_env MYSQL_DATABASE "security_dashboard"
fi
force_env USE_SQLITE "0"
force_env ALLOW_INSECURE_DEFAULTS "0"
set_env ENABLE_SCRIPT_EXECUTION "false"
# 脚本隔离严格模式：实测降权成功后缺键补 true（新部署默认严格、
# 存量升级重跑本脚本即转严格）；已有显式 true/false 不覆盖
# （set_env 只补缺失/空值）——显式 false 是回退开关。隔离没配好
# （降级继续部署）绝不写 true，否则脚本全被拒绝；新 .env 从
# .env.example 拷来的 true 不是用户显式值，此时删键回到未设置
# （后端降级告警执行并提示），下次隔离修好重跑会自动补 true。
if [ "$ISOLATION_OK" = "1" ]; then
  if grep -qE '^SCRIPT_ISOLATION_STRICT=.+' "$ENV_FILE"; then
    log "SCRIPT_ISOLATION_STRICT 已显式配置（$(grep -E '^SCRIPT_ISOLATION_STRICT=' "$ENV_FILE" | tail -n1)），不覆盖"
  else
    set_env SCRIPT_ISOLATION_STRICT "true"
    log "脚本隔离已实测就绪，backend/.env 补 SCRIPT_ISOLATION_STRICT=true（隔离不可用将拒绝执行；回退改 false 后重启后端）"
  fi
else
  warn "脚本隔离未实测就绪：不写 SCRIPT_ISOLATION_STRICT=true，脚本降级告警执行；修复隔离后重跑本脚本自动补齐"
  if [ "$ENV_WAS_NEW" = "1" ]; then
    sed -i '/^SCRIPT_ISOLATION_STRICT=/d' "$ENV_FILE"
  fi
fi
force_env TRUSTED_PROXY_HEADERS "1"
if [ -n "${ES_PASSWORD:-}" ]; then
  set_env ES_PASSWORD "$ES_PASSWORD"
else
  grep -qE '^ES_PASSWORD=.+' "$ENV_FILE" || \
    warn "未提供 ES_PASSWORD，先生成占位值；ES 相关功能需在 backend/.env 填真实密码后重启 sec-backend"
  set_env ES_PASSWORD "$(gen 16)"
fi
[ -n "${ES_HOST:-}" ] && set_env ES_HOST "$ES_HOST"
[ -n "${ES_PORT:-}" ] && set_env ES_PORT "$ES_PORT"
[ -n "${ES_SCHEME:-}" ] && set_env ES_SCHEME "$ES_SCHEME"
[ -n "${ES_USER:-}" ] && set_env ES_USER "$ES_USER"
[ -n "${ES_INDEX:-}" ] && set_env ES_INDEX "$ES_INDEX"
SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
PUBLIC_URL="${PUBLIC_URL:-http://${SERVER_IP:-localhost}}"
set_env ALLOWED_ORIGINS "$PUBLIC_URL"
case "$PUBLIC_URL" in https://*) set_env COOKIE_SECURE "1" ;; esac
chown "$APP_USER:$APP_USER" "$ENV_FILE"
chmod 600 "$ENV_FILE"

env_val() { grep -E "^$1=" "$ENV_FILE" | tail -n1 | cut -d= -f2-; }
DB_HOST="$(env_val MYSQL_HOST)"
DB_PORT="$(env_val MYSQL_PORT)"; DB_PORT="${DB_PORT:-3306}"
DB_NAME="$(env_val MYSQL_DATABASE)"
DB_USER="$(env_val MYSQL_USER)"
DB_PASS="$(env_val MYSQL_PASSWORD)"

if [ "$EXTERNAL_DB" = "1" ]; then
  # ---------- 外部 MySQL：只连接，不装不启不建库建用户 ----------
  log "连接外部 MySQL：$DB_HOST:$DB_PORT/$DB_NAME（用户 $DB_USER）"
  MYSQL_PWD="$DB_PASS" mysql -h"$DB_HOST" -P"$DB_PORT" -u"$DB_USER" -e "SELECT 1" "$DB_NAME" >/dev/null 2>&1 \
    || die "连不上外部 MySQL $DB_HOST:$DB_PORT/$DB_NAME：确认库已建好、账号密码正确、账号有该库建表/改表权限、本机 IP 在白名单内"
else
  # ---------- 本机 MySQL：建库建用户 ----------
  log "启动 MySQL 并创建数据库/应用用户（仅本机访问）"
  if [ "$HAS_SYSTEMD" = "1" ]; then
    systemctl enable --now mysql >/dev/null 2>&1 || systemctl enable --now mysqld \
      || die "MySQL 服务启动失败，查看：journalctl -u mysql"
  else
    service mysql start >/dev/null 2>&1 || mysqld_safe --user=mysql >/dev/null 2>&1 9>&- &
  fi
  for _ in $(seq 1 30); do mysqladmin ping --silent 2>/dev/null && break; sleep 2; done
  mysqladmin ping --silent 2>/dev/null || die "MySQL 未能启动，查看：journalctl -u mysql"
  mysql -uroot <<SQL
CREATE DATABASE IF NOT EXISTS \`$DB_NAME\` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '$DB_USER'@'127.0.0.1' IDENTIFIED BY '$DB_PASS';
ALTER USER '$DB_USER'@'127.0.0.1' IDENTIFIED BY '$DB_PASS';
GRANT ALL PRIVILEGES ON \`$DB_NAME\`.* TO '$DB_USER'@'127.0.0.1';
FLUSH PRIVILEGES;
SQL
fi

mysql_exec() { MYSQL_PWD="$DB_PASS" mysql -h"$DB_HOST" -P"$DB_PORT" -u"$DB_USER" "$DB_NAME" "$@"; }

USER_COUNT="$(mysql_exec -N -e \
  "SELECT COUNT(*) FROM information_schema.tables
    WHERE table_schema='$DB_NAME' AND table_name='users';" 2>/dev/null || echo 0)"
if [ "$USER_COUNT" = "1" ]; then
  USER_COUNT="$(mysql_exec -N -e "SELECT COUNT(*) FROM users;" 2>/dev/null || echo 0)"
else
  USER_COUNT=0
fi

if [ "$USER_COUNT" = "0" ]; then
  DEPLOY_PHASE="migrating"
  log "首次部署：初始化数据库（建表；初始管理员稍后随机口令创建）"
  # 初始化 SQL 写死了库名 dashboard 且含 CREATE DATABASE：去掉建库语句，
  # 把 USE 改到实际库名，再以应用用户执行（应用用户无建库权限）
  sed -e '/^CREATE DATABASE IF NOT EXISTS dashboard/,/utf8mb4_unicode_ci;/d' \
      -e "s/^USE dashboard;/USE \`$DB_NAME\`;/" \
      docs/mysql_init_dashboard.sql | mysql_exec
  FIRST_INSTALL=1
else
  FIRST_INSTALL=0
  log "已有部署：先备份数据库，再跑幂等迁移"
  # 备份含全库数据（含密钥密文/账号哈希）：目录 700、文件 600，
  # 以前默认 644 同机任意用户可读。先写临时文件、成功且非空才
  # 落位，mysqldump 失败不留半截备份冒充成功；保留 BACKUP_KEEP
  # 份（默认 7）轮转删最旧，以前无限累积占满磁盘。
  BACKUP_KEEP="${BACKUP_KEEP:-7}"
  case "$BACKUP_KEEP" in
    ''|*[!0-9]*|0) die "BACKUP_KEEP 须为正整数（当前：$BACKUP_KEEP）" ;;
  esac
  mkdir -p backups
  chown "$APP_USER:$APP_USER" backups
  chmod 700 backups
  BACKUP="backups/${DB_NAME}-$(date +%Y%m%d-%H%M%S).sql"
  BACKUP_TMP="${BACKUP}.tmp.$$"
  if ! MYSQL_PWD="$DB_PASS" mysqldump -h"$DB_HOST" -P"$DB_PORT" -u"$DB_USER" \
      --single-transaction "$DB_NAME" > "$BACKUP_TMP"; then
    rm -f "$BACKUP_TMP"
    die "数据库备份失败（mysqldump 报错见上），已中止升级：没有可用备份不跑迁移"
  fi
  if [ ! -s "$BACKUP_TMP" ]; then
    rm -f "$BACKUP_TMP"
    die "数据库备份为空文件，已中止升级：没有可用备份不跑迁移"
  fi
  chmod 600 "$BACKUP_TMP"
  mv "$BACKUP_TMP" "$BACKUP"
  chown "$APP_USER:$APP_USER" "$BACKUP"
  chmod 600 "$BACKUP"
  log "备份完成：$INSTALL_DIR/$BACKUP（权限 600，保留最近 $BACKUP_KEEP 份）"
  ls -1t backups/"$DB_NAME"-*.sql 2>/dev/null | tail -n "+$((BACKUP_KEEP + 1))" \
    | while IFS= read -r old_backup; do
        [ -f "$old_backup" ] || continue
        rm -f -- "$old_backup"
        log "备份轮转：删除最旧备份 $old_backup"
      done
fi

# 迁移两种情况都跑：初始化 SQL 已合并全部迁移、与模型一致，首次部署
# 再跑一遍纯属兜底（幂等无害），防以后模型加了列而初始化 SQL 没同步
# ——create_all 只建缺失的表、不补列，缺列就是线上 Unknown column。
DEPLOY_PHASE="migrating"
log "跑幂等迁移（兜底补齐表结构）"
for f in backend/migrations/*.sql; do
  echo "--- $f"
  mysql_exec < "$f"
done

# ---------- 后端依赖（venv） ----------
log "安装后端依赖（venv）"
if [ ! -x backend/venv/bin/python ]; then
  "$PYBIN" -m venv backend/venv
fi
backend/venv/bin/pip install -q --upgrade pip
backend/venv/bin/pip install -q -r backend/requirements.txt
chown -R "$APP_USER:$APP_USER" backend/venv backend/data
# 脚本专用 venv 目录：pip 以隔离用户运行并装到这里（脚本可 import，
# 平台不 import，隔离用户写不了应用 venv）。预建并 chown 给隔离
# 用户，后端首次 pip 安装时在其中建 venv；重跑部署时已装包一并
# chown 回隔离用户（上面的 chown -R backend/data 会先翻成平台用户）。
mkdir -p backend/data/script-venv
chown -Rh "$SCRIPT_USER:$SCRIPT_USER" backend/data/script-venv 2>/dev/null || \
  warn "脚本 venv 目录 chown 给 $SCRIPT_USER 失败，pip 安装将报错明示"
chmod 755 backend/data/script-venv 2>/dev/null || true

# 初始管理员：初始化 SQL 不再种已知口令账号。首次部署（users
# 为空）时随机生成一次性口令创建 admin 并只打印这一次，首次
# 登录强制改密；已有部署绝不重置存量账号。创建失败直接退出，
# 不带着「无管理员/已知口令」状态继续对外起服务。
if [ "$FIRST_INSTALL" = "1" ]; then
  log "创建初始管理员（随机一次性口令，只打印一次，请立即保存）"
  (cd backend && venv/bin/python scripts/create_initial_admin.py)
fi
# 脚本隔离用户要能执行 venv 解释器（只放行遍历+执行，不放宽 .env）
chmod o+x "$INSTALL_DIR" backend backend/data backend/venv backend/venv/bin 2>/dev/null || true

# ---------- 前端产物 ----------
# 升级路径用停机前 staging 预构建的 dist（评审 P0-2，停机窗口
# 不再含 npm ci/build）；全新部署无 staging，现构建。
if [ -n "$STAGING_DIR" ] && [ -d "$STAGING_DIR/frontend/dist" ]; then
  log "使用停机前预构建的前端产物"
  FRONTEND_DIST="$STAGING_DIR/frontend/dist"
else
  log "构建前端（npm ci + build）"
  (cd frontend && npm ci --no-audit --no-fund >/dev/null && npm run build >/dev/null)
  FRONTEND_DIST="frontend/dist"
fi
# 落盘目标可能是用户现有 Nginx root（如 frontend/dist 本身）：
# 先把产物暂存到临时目录再清目标，避免 dist 与 WEB_ROOT 同
# 目录时把源产物一起删掉；目标目录已有无关文件（非前端产物）
# 时拒绝清空，防止误删用户站点文件。
case "$WEB_ROOT" in
  /*) ;;
  *) die "前端落盘目录不是绝对路径：$WEB_ROOT" ;;
esac
case "$WEB_ROOT" in
  /|/var|/var/www|/etc|/etc/nginx|/opt|"$INSTALL_DIR")
    die "前端落盘目录过于宽泛，拒绝清空：$WEB_ROOT（检查 Nginx root 或 WEB_ROOT）" ;;
esac
if [ -d "$WEB_ROOT" ] && [ -n "$(ls -A "$WEB_ROOT" 2>/dev/null)" ] \
    && [ ! -f "$WEB_ROOT/index.html" ] && [ ! -d "$WEB_ROOT/assets" ]; then
  die "前端落盘目录 $WEB_ROOT 已有非前端产物文件且无 index.html/assets，拒绝清空覆盖：确认该目录是本平台前端 root 后重跑，或显式传 WEB_ROOT=<目录>"
fi
FRONTEND_TMP="$(mktemp -d)"
cp -r "$FRONTEND_DIST/." "$FRONTEND_TMP/"
mkdir -p "$WEB_ROOT"
rm -rf "${WEB_ROOT:?}/"*
cp -r "$FRONTEND_TMP/." "$WEB_ROOT/"
rm -rf "$FRONTEND_TMP"
if [ "$NGINX_EXISTING" = "user" ]; then
  # 用户 root 不改属主，只保证 Nginx worker 可读
  chmod -R a+rX "$WEB_ROOT"
else
  chown -R www-data:www-data "$WEB_ROOT"
fi
# 产物落盘核对：index.html 必须存在且引用的 hashed assets 都在，
# 并打印哈希+时间——部署后页面没变化时先对这行，区分「产物没
# 更新」与「浏览器/CDN 缓存或 Nginx root 指错目录」。
[ -f "$WEB_ROOT/index.html" ] || die "前端产物复制后 $WEB_ROOT/index.html 不存在，部署中止"
FRONTEND_INDEX_SHA="$(sha256sum "$WEB_ROOT/index.html" | cut -d' ' -f1)"
log "前端产物已落盘：$WEB_ROOT/index.html sha256=${FRONTEND_INDEX_SHA:0:12} mtime=$(date -r "$WEB_ROOT/index.html" '+%F %T' 2>/dev/null || echo '?')"

# ---------- Nginx ----------
if [ -n "$NGINX_EXISTING" ]; then
  # 已有配置监听该端口：尊重现有配置，不写站点文件、不改
  # root、不删默认站点；产物已部署到生效 root（见检测日志）。
  log "保留现有 Nginx 配置（端口 $HTTP_PORT，root $WEB_ROOT），不修改指向"
  if [ "$NGINX_EXISTING" != "unknown" ]; then
    nginx -t >/dev/null || die "现有 Nginx 配置校验未通过（nginx -t 报错）：不修改你的配置，先修配置后重跑"
  fi
  [ "$HAS_SYSTEMD" = "1" ] && systemctl enable nginx >/dev/null 2>&1 || true
else
log "配置 Nginx（端口 $HTTP_PORT）"
cat > /etc/nginx/sites-available/security-dashboard <<EOF
server {
    listen ${HTTP_PORT};
    server_name _;
    root ${WEB_ROOT};
    index index.html;

    location / {
        try_files \$uri \$uri/ /index.html;
    }

    # index.html 绝不能缓存：它引用 hashed assets，浏览器/CDN
    # 缓存旧 index.html 就会一直加载旧版 JS（部署了页面没变化）。
    location = /index.html {
        add_header Cache-Control "no-cache, no-store, must-revalidate";
    }

    # hashed assets 文件名带内容哈希，可长缓存
    location /assets/ {
        add_header Cache-Control "public, max-age=31536000, immutable";
        try_files \$uri =404;
    }

    location = /health {
        proxy_pass http://127.0.0.1:5000/health;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
    }

    location /api/ {
        proxy_pass http://127.0.0.1:5000/api/;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Host \$http_host;
        proxy_set_header X-Forwarded-Proto \$scheme;
        # 这两行对 PUT/POST 至关重要，不可省略
        proxy_set_header Content-Type \$content_type;
        proxy_set_header Content-Length \$content_length;
        client_max_body_size 16m;
    }

    location = /metrics {
        proxy_pass http://127.0.0.1:5000/metrics;
        proxy_set_header Host \$host;
    }
}
EOF
ln -sf /etc/nginx/sites-available/security-dashboard /etc/nginx/sites-enabled/security-dashboard
rm -f /etc/nginx/sites-enabled/default
nginx -t >/dev/null
[ "$HAS_SYSTEMD" = "1" ] && systemctl enable nginx >/dev/null 2>&1 || true
fi

# ---------- systemd 服务 ----------
if [ "$HAS_SYSTEMD" = "1" ]; then
log "写入 systemd 服务（sec-backend / sec-scheduler）"
# 外部库时不依赖本机 mysql.service，否则 unit 会因找不到服务起不来
if [ "$EXTERNAL_DB" = "1" ]; then MYSQL_UNIT=""; else MYSQL_UNIT="mysql.service"; fi
cat > /etc/systemd/system/sec-backend.service <<EOF
[Unit]
Description=Security Dashboard Backend
After=network.target ${MYSQL_UNIT} sec-script-firewall.service
Wants=sec-script-firewall.service
${MYSQL_UNIT:+Requires=${MYSQL_UNIT}}

[Service]
Type=simple
User=${APP_USER}
WorkingDirectory=${INSTALL_DIR}/backend
EnvironmentFile=${INSTALL_DIR}/backend/.env
ExecStart=${INSTALL_DIR}/backend/venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 5000 --workers 1
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/sec-scheduler.service <<EOF
[Unit]
Description=Security Dashboard Scheduler
After=network.target ${MYSQL_UNIT} sec-backend.service
${MYSQL_UNIT:+Requires=${MYSQL_UNIT}}

[Service]
Type=simple
User=${APP_USER}
WorkingDirectory=${INSTALL_DIR}/backend
EnvironmentFile=${INSTALL_DIR}/backend/.env
ExecStart=${INSTALL_DIR}/backend/venv/bin/python run_scheduler.py
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/sec-script-firewall.service <<EOF
[Unit]
Description=Security Dashboard script egress firewall (secscript uid)
After=network-pre.target
Before=sec-backend.service
# 每次开机重装规则并重写新鲜度标记；失败时脚本删除标记，后端
# STRICT 模式拒绝脚本执行（fail-closed），不拿旧标记冒充生效。

[Service]
Type=oneshot
Environment=SCRIPT_RUN_USER=${SCRIPT_USER}
ExecStart=/usr/local/sbin/sec-script-firewall.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable sec-backend sec-scheduler sec-script-firewall >/dev/null 2>&1 || true
fi

# ---------- 防火墙（可选） ----------
if [ "$ENABLE_UFW" = "1" ]; then
  log "配置 ufw：放行 SSH 与 $HTTP_PORT"
  apt-get install -y -qq ufw >/dev/null
  ufw allow OpenSSH >/dev/null
  ufw allow "${HTTP_PORT}/tcp" >/dev/null
  ufw --force enable >/dev/null
fi

# ---------- 启动并健康检查 ----------
log "启动服务并等待健康检查…"
# 本次拉起时刻：健康检查要求 /health 的 started_at 不早于此
# （留 2s 容差），且 pid 不在更新前记录的旧进程集合里——
# 旧进程没停干净占着 5000 时回的 healthy 不算部署成功。
SERVICE_START_EPOCH="$(date +%s)"
DEPLOY_PHASE="started"
if [ "$HAS_SYSTEMD" = "1" ]; then
  systemctl restart nginx
  systemctl restart sec-backend sec-scheduler
else
  # 无 systemd：直接拉起进程（日志落 backend/data/）。旧进程
  # 已在更新代码前停净并确认退出，这里再扫一遍防部署期间被
  # 人手工拉起的进程与新进程双跑。
  nginx -s reload 2>/dev/null 9>&- || nginx 9>&-
  stop_old_app_processes
  start_app_direct
fi
# 健康检查以直连后端为准：用户环境可能挂 Cloudflare/自有反代，Nginx
# 没起或 HTTP_PORT 不是实际入口时，走 Nginx 的检查会误报部署失败，
# 实际后端是好的。Nginx 入口不通只警告，不 die。
HEALTHY=0
LAST_HEALTH=""
HEALTH_PID=""
HEALTH_STARTED=""
HEALTH_VERSION=""
for i in $(seq 1 45); do
  LAST_HEALTH="$(curl -fsS -m 3 http://127.0.0.1:5000/health 2>/dev/null || true)"
  # 验 DB（评审 P2）：/health DB 断时回 200 + status=degraded/
  # database=error，只 grep healthy 字样不够（degraded 响应里
  # 不含 healthy，但口径写死双字段更稳），双字段都对才算健康。
  if echo "$LAST_HEALTH" | grep -Eq '"status":[[:space:]]*"healthy"' \
      && echo "$LAST_HEALTH" | grep -Eq '"database":[[:space:]]*"ok"'; then
    HEALTH_PID="$(printf '%s' "$LAST_HEALTH" \
      | sed -n 's/.*"pid":[[:space:]]*\([0-9][0-9]*\).*/\1/p')"
    HEALTH_STARTED="$(printf '%s' "$LAST_HEALTH" \
      | sed -n 's/.*"started_at":[[:space:]]*\([0-9][0-9]*\).*/\1/p')"
    HEALTH_VERSION="$(printf '%s' "$LAST_HEALTH" \
      | sed -n 's/.*"version":[[:space:]]*"\([^"]*\)".*/\1/p')"
    # 版本标识核对：pid 必须存在、不是更新前的旧进程、
    # started_at 必须在本轮拉起之后。旧代码没有 pid 字段时
    # 这里会一直不通过并在超时后明示——那说明 5000 上跑的
    # 不是本次部署的新进程（旧进程未停/端口被占），不能假成功。
    if [ -n "$HEALTH_PID" ] && [ -n "$HEALTH_STARTED" ] \
        && [ "$HEALTH_STARTED" -ge $((SERVICE_START_EPOCH - 2)) ]; then
      case "$OLD_APP_PIDS" in
        *" $HEALTH_PID "*) : ;;  # 旧进程应答，继续等
        *) HEALTHY=1; break ;;
      esac
    fi
  fi
  [ $((i % 10)) -eq 0 ] && log "等待后端健康…（$((i * 2))s，后端直连暂未就绪）"
  sleep 2
done
if [ "$HAS_SYSTEMD" = "1" ]; then
  systemctl --no-pager --lines=0 status sec-backend sec-scheduler nginx 2>/dev/null \
    | grep -E '●|Active:' || true
fi
if [ "$HEALTHY" != "1" ]; then
  log "后端直连 http://127.0.0.1:5000/health 最后一次响应：${LAST_HEALTH:-（无响应）}"
  log "若响应 healthy 但 pid/started_at 是旧进程（更新前 PID:$OLD_APP_PIDS，本轮拉起时刻 $SERVICE_START_EPOCH），说明旧进程未停干净占着 5000 端口，新进程起不来——先停旧进程再重跑，不要当部署成功。"
  if [ "$HAS_SYSTEMD" = "1" ]; then
    die "健康检查未通过（后端直连），查看日志：journalctl -u sec-backend -n 100"
  else
    die "健康检查未通过（后端直连），查看日志：tail -n 100 $INSTALL_DIR/backend/data/sec-backend.log"
  fi
fi
log "后端健康检查通过（直连 127.0.0.1:5000，version=${HEALTH_VERSION:-?} pid=$HEALTH_PID started_at=$HEALTH_STARTED）"
# pidfile 记录本次进程（供下次停机兜底与人工核对；停机主路径
# 仍是 cwd/cmdline 扫描确认，不单靠 pidfile）
mkdir -p "$INSTALL_DIR/backend/data"
printf '%s\n' "$HEALTH_PID" > "$INSTALL_DIR/backend/data/sec-backend.pid"
# 调度器也要验活：后端健康但调度器死了，规则/报告全停而页面
# 看似正常（评审 P2 健康检查不验调度器）。
SCHED_OK=0
for i in $(seq 1 10); do
  if [ "$HAS_SYSTEMD" = "1" ]; then
    if systemctl is-active --quiet sec-scheduler; then SCHED_OK=1; break; fi
  elif [ -n "$(scheduler_pids)" ]; then
    SCHED_OK=1; break
  fi
  sleep 1
done
if [ "$SCHED_OK" != "1" ]; then
  if [ "$HAS_SYSTEMD" = "1" ]; then
    die "后端健康但调度器 sec-scheduler 未运行：journalctl -u sec-scheduler -n 100（规则/定时报告不会执行，不要当部署成功）"
  else
    die "后端健康但调度器进程未运行：tail -n 100 $INSTALL_DIR/backend/data/sec-scheduler.log（规则/定时报告不会执行，不要当部署成功）"
  fi
fi
# 不能用 `scheduler_pids | head -n1` 取首个 PID：set -o pipefail
# 下 head 读满一行就关管道，调度器进程多于一个时生产者继续写
# 触发 SIGPIPE，整脚本以 exit 141 退出——后端/调度器其实都已
# 正常拉起，却误报部署失败（2026-12-31 线上实证）。先全量捕获
# 再用 shell 展开取首行，全程无提前关闭的管道。
SCHED_PIDS_ALL="$(scheduler_pids)"
SCHED_PID="${SCHED_PIDS_ALL%%$'\n'*}"
[ -n "$SCHED_PID" ] && printf '%s\n' "$SCHED_PID" \
  > "$INSTALL_DIR/backend/data/sec-scheduler.pid"
case "$SCHED_PIDS_ALL" in
  *$'\n'*)
    warn "检测到多个调度器进程（PID: $(printf '%s' "$SCHED_PIDS_ALL" | tr '\n' ' ')）：单实例锁下只有一个在跑任务、其余待机，但仍建议核对是否重复拉起，保留一个即可"
    ;;
esac
log "调度器进程存活（PID ${SCHED_PID:-systemd 托管}）"
# 健康与调度器都已验活：此后失败是收尾步骤问题，trap 文案
# 不能再说「未通过健康/调度器检查」误导排查方向。
DEPLOY_PHASE="verified"
NGINX_HEALTH="$(curl -fsS -m 3 "http://127.0.0.1:${HTTP_PORT}/health" 2>/dev/null || true)"
if ! echo "$NGINX_HEALTH" | grep -Eq '"status":[[:space:]]*"healthy"' \
    || ! echo "$NGINX_HEALTH" | grep -Eq '"database":[[:space:]]*"ok"'; then
  log "⚠️ Nginx 入口 http://127.0.0.1:${HTTP_PORT}/health 未通（后端本身正常）。"
  log "   若前面挂 Cloudflare/自有反代可忽略；否则检查 Nginx 是否启动、HTTP_PORT 是否与实际入口一致。"
fi
# 静态产物生效核对：经 Nginx 入口抓 index.html 与落盘哈希比对。
# 不一致说明实际生效的 Nginx root 不是 $WEB_ROOT（自有 nginx.conf
# 未 include sites-enabled / 另有 server 块抢答），或中间层缓存
# 旧版——页面没变化先查这里，不要怀疑构建。
NGINX_INDEX_TMP="$(mktemp)"
NGINX_HTTP_CODE="$(curl -sS -m 3 -o "$NGINX_INDEX_TMP" -w '%{http_code}' "http://127.0.0.1:${HTTP_PORT}/index.html?deploy_check=$(date +%s)" 2>/dev/null || echo 000)"
NGINX_INDEX_SHA="$(sha256sum "$NGINX_INDEX_TMP" | cut -d' ' -f1)"
rm -f "$NGINX_INDEX_TMP"
if [ "$NGINX_HTTP_CODE" = "200" ] && [ -n "${FRONTEND_INDEX_SHA:-}" ] && [ "$NGINX_INDEX_SHA" = "$FRONTEND_INDEX_SHA" ]; then
  log "前端产物生效核对通过（Nginx 入口 index.html sha256=${NGINX_INDEX_SHA:0:12} 与落盘 $WEB_ROOT 一致）"
elif [ "$NGINX_HTTP_CODE" = "200" ]; then
  # 入口能通但返回的不是本次产物：生效 root 与落盘不一致，
  # 页面必然是旧版。默认报错退出不报部署成功（服务本身已
  # 拉起，trap 会明示）；入口不在本机时显式 ALLOW 放行。
  if [ "${ALLOW_NGINX_ROOT_CONFLICT:-0}" = "1" ]; then
    warn "前端产物生效核对未通过：Nginx 入口 index.html sha256=${NGINX_INDEX_SHA:0:12}，落盘 $WEB_ROOT sha256=${FRONTEND_INDEX_SHA:0:12}。已按 ALLOW_NGINX_ROOT_CONFLICT=1 放行；页面仍是旧版时查 nginx -T 生效 root 与缓存"
  else
    die "前端产物未生效：Nginx 入口（127.0.0.1:${HTTP_PORT}）返回的 index.html sha256=${NGINX_INDEX_SHA:0:12}，与落盘 $WEB_ROOT 的 ${FRONTEND_INDEX_SHA:0:12} 不一致。实际生效的 Nginx root 不是 $WEB_ROOT（查 nginx -T 的 server 块 root/default_server），或中间层缓存旧版。脚本不修改你的 Nginx 配置；修正 root 指向或缓存后重跑，或入口不在本机时传 ALLOW_NGINX_ROOT_CONFLICT=1。不要当部署成功"
  fi
else
  warn "前端产物生效核对无法完成：Nginx 入口 http://127.0.0.1:${HTTP_PORT}/index.html 返回 ${NGINX_HTTP_CODE}（落盘 $WEB_ROOT sha256=${FRONTEND_INDEX_SHA:0:12}）。若前面挂 Cloudflare/自有反代可忽略；否则检查 Nginx 是否启动、HTTP_PORT 是否与实际入口一致"
fi

# ---------- 完成 ----------
DEPLOY_PHASE="done"
cat <<EOF

✅ 部署完成（裸机安装，无容器）

  访问地址：${PUBLIC_URL}$([ "$HTTP_PORT" != "80" ] && echo ":$HTTP_PORT")
  安装目录：$INSTALL_DIR
  配置文件：$INSTALL_DIR/backend/.env（权限 600，含全部密钥，请备份）
EOF
if [ "$FIRST_INSTALL" = "1" ]; then
  cat <<'EOF'
  初始账号与随机一次性口令已在上方创建时打印，只打印一次；
  首次登录强制改密，改完即失效。改密完成前请勿对外开放）
EOF
else
  PENDING_ADMIN_PW="$(mysql_exec -N -e \
    "SELECT COUNT(*) FROM users WHERE username='admin' AND must_change_password=1;" \
    2>/dev/null || echo 0)"
  if [ "$PENDING_ADMIN_PW" != "0" ]; then
    warn "admin 仍处于强制改密状态（初始/重置口令尚未修改）：请立即登录改密，改密前勿对外开放；若是旧版已知初始口令部署，未改密前任何人都能用公开口令接管"
  fi
fi
if [ "$HAS_SYSTEMD" = "1" ]; then
  cat <<EOF

  常用命令：
    systemctl status sec-backend sec-scheduler   # 服务状态
    journalctl -u sec-backend -f                 # 后端日志
    journalctl -u sec-scheduler -f               # 调度器日志
    systemctl restart sec-backend sec-scheduler  # 重启应用
    sudo bash $INSTALL_DIR/scripts/deploy-ubuntu.sh  # 升级（自动备份+迁移）
EOF
else
  cat <<EOF

  常用命令（无 systemd）：
    ps aux | grep -E 'uvicorn|run_scheduler'      # 进程状态
    tail -f $INSTALL_DIR/backend/data/sec-backend.log    # 后端日志
    tail -f $INSTALL_DIR/backend/data/sec-scheduler.log  # 调度器日志
    curl http://127.0.0.1:5000/health            # 后端健康检查
    sudo bash $INSTALL_DIR/scripts/deploy-ubuntu.sh  # 升级/重启（自动备份+迁移）
EOF
fi
cat <<EOF

  注意：
    - 脚本执行默认关闭；确认需要时在系统设置 → 安全设置里开启（即时生效，
      不用重启），并配合 execute_scripts / manage_scripts 权限点收紧授权。
      backend/.env 的 ENABLE_SCRIPT_EXECUTION 只是页面未设置时的默认值。
    - 脚本隔离严格模式：隔离实测成功时 .env 缺键已自动补
      SCRIPT_ISOLATION_STRICT=true（隔离不可用拒绝执行）；显式 false
      不会被覆盖，是回退开关（降级告警执行，改完重启后端）。
    - 自动封堵（Cloudflare/GCP）默认关闭；配置与开启在系统设置 → 安全设置，
      凭据在页面填（加密落库），开启前先把平台出口 IP 加进封堵白名单。
    - ES_PASSWORD 若为占位值，填真实值后重启后端（重跑本脚本即可）。
    - 对外提供 HTTPS 时，在 Nginx 前加证书并把 backend/.env 的 COOKIE_SECURE 置 1。
EOF
