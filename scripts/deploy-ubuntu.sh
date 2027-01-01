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
#   EXTERNAL_DB    1=外部库 / 0=本机库，显式指定最高优先级（命令行 >
#                  backend/.env 已存值 > 按 MYSQL_HOST 猜）。外部库经
#                  localhost 端口转发、sidecar 或 Compose 服务名 mysql
#                  接入时必须传 EXTERNAL_DB=1，否则会被误判本机库、
#                  静默切到空的本地库。显式值会写回 backend/.env，
#                  下次重跑不传也保持该模式；改回本机库传 EXTERNAL_DB=0。
#   BACKEND_BIND_HOST
#                  后端监听地址（与 start.sh/deploy.sh/compose 同名同
#                  口径）。优先级：命令行 > backend/.env > 现有 Nginx
#                  proxy_pass 上游 IP（上游写内网 IP:5000、或写
#                  upstream 名且 upstream{} 里是内网 IP 时自动绑该
#                  IP，不打断现有拓扑；backend/.env 已存值多半是旧
#                  脚本写回的，与上游冲突时让位于上游并明示，命令
#                  行显式传才硬钉）> 127.0.0.1。直连内网 IP:5000
#                  访问时显式传该 IP 或 0.0.0.0（全网卡，务必防火墙
#                  只放行可信网段）。有效值写回 backend/.env，systemd/
#                  直拉/自有 Nginx 模板/健康检查全部按它走。
#   TRUSTED_PROXY_CIDRS
#                  转发头只认这些网段内的对端（逗号分隔 CIDR）。
#                  命令行 > backend/.env > 默认回环；上游 IP 自动绑
#                  定时把该 IP/32 并入（同机 Nginx 来源地址）。过宽
#                  条目（v4 </8、v6 </16，如 0.0.0.0/0）直接报错。
#   INSTALL_DIR    安装目录（默认 /opt/security-dashboard）
#   REPO_URL       仓库地址（默认 https://github.com/Sean-keep/security-dashboard.git）
#   BRANCH         部署分支（默认 main）
#   HTTP_PORT      Nginx 对外端口（默认 80）。现有配置在该端口
#                  无 server 块、只有 443 块（443-only）时按
#                  server_name/唯一性识别 443 块，不另写 80 站点。
#   SERVER_NAME    平台域名，如 sec.example.com。同机多域名时
#                  按 server_name 精确匹配现有 server 块落盘，
#                  不按 default_server/第一个猜；也可只传
#                  PUBLIC_URL 由其 host 推导。都不传时用已有
#                  .env 的 ALLOWED_ORIGINS 域名作软目标，再靠
#                  平台部署标记唯一识别；仍无法区分多站点时
#                  明确报错列出各块，不写错站点、不假成功。
#   WEB_ROOT       前端产物落盘目录。默认尊重现有 Nginx 配置：
#                  产物部署到匹配 server 块的现有 root，不修改
#                  用户 Nginx 指向；无现有配置时才写脚本自己的
#                  站点配置（root 默认 /var/www/security-dashboard）。
#                  显式传 WEB_ROOT 则以它为准（与生效 root 不
#                  一致时明确警告，生效核对不一致默认报错退出）。
#                  落盘强校验：拒绝源码目录（含 .git/package.json
#                  +src/backend）、用户站点特征、系统/安装目录；
#                  非空目录须含平台部署标记（.security-dashboard-
#                  deploy）或存量产物指纹。产物先拷同父目录
#                  staging 再 rename 原子切换，旧目录整目录
#                  备份保留最近 2 份可回滚，不 rm -rf 未校验路径。
#   ALLOW_UNMARKED_WEB_ROOT
#                  1 = 落盘目录非空且无平台标记/指纹时仍放行
#                  （源码/用户站点特征仍拒绝；旧内容整目录备份）。
#   ALLOW_NGINX_ROOT_CONFLICT
#                  1 = Nginx 入口核对（带 Host 头抓 index.html
#                  比哈希）不一致/不通时只大声警告不报错（自有
#                  反代/入口不在本机时用）；默认 0，报错退出，
#                  不静默报部署成功。
#   PUBLIC_URL     对外访问地址，如 https://sec.example.com（用于
#                  ALLOWED_ORIGINS 与 server_name 匹配；不填则
#                  按本机 IP 生成 http://<IP>）
#   TRUSTED_PROXY_HEADERS
#                  显式传 0/1 时以它为准写 backend/.env。不传时
#                  不强制开启：脚本自有 Nginx 站点（模板覆写
#                  转发头）或核查现有 Nginx /api/ 确实覆写
#                  X-Real-IP/X-Forwarded-For 时才置 1；未覆写/
#                  无法核查时新配置默认 0 并给出配置片段警告
#                  （不擅自改用户 Nginx）。存量 .env 为 1 但核查
#                  确认未覆写时自动翻转 0 并大声警告（旧脚本强制
#                  写的 1 可被客户端伪造登录 IP；翻转后判定 IP 变
#                  为对端地址，登录白名单须含对端如 127.0.0.1，
#                  修好 Nginx 覆写后传 TRUSTED_PROXY_HEADERS=1
#                  重跑恢复）；无法核查（无 proxy_pass）时保留
#                  存量值只警告，不凭猜测翻转。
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
#                  开关（显式确认降级风险，改完重跑本脚本或重启后端）。
#                  隔离配置失败且 ALLOW_SCRIPT_ISOLATION_DEGRADED=1
#                  时不写 true；存量 .env 无此键时后端默认拒绝降级，
#                  页面「降级执行风险确认」开关可临时放行（审计）。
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
HTTP_PORT_EXPLICIT=0
[ -n "${HTTP_PORT:-}" ] && HTTP_PORT_EXPLICIT=1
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
NGINX_EFFECTIVE_LOC_ROOTS=""
NGINX_EFFECTIVE_PORT=""
NGINX_EFFECTIVE_SCHEME="http"
NGINX_VERIFY_HOST=""
NGINX_VERIFY_ADDR="127.0.0.1"
NGINX_PROXY_HEADERS_SAFE="unknown"  # 1=覆写 0=未覆写 unknown=无法核查
NGINX_PROXY_XRI=""
NGINX_PROXY_XFF=""
NGINX_PROXY_PASS=""       # 选中块主反代 proxy_pass（/api/ 优先，其次 /、/health）
NGINX_API_PROXY_PASS=""   # location /api/ 的 proxy_pass 原值
NGINX_HEALTH_PROXY_PASS="" # location /health 的 proxy_pass 原值
NGINX_API_HEALTH_PROXY_PASS="" # location /api/health 的 proxy_pass 原值
NGINX_ROOT_PROXY_PASS=""  # location / 的 proxy_pass 原值
NGINX_UPSTREAMS=""        # upstream{} 解析结果 name=addr,addr;name2=...
NGINX_HEALTH_PROBE_PATH="" # 入口探活路径（按实际被反代的 location 选）
NGINX_OWN_CUSTOM=""      # 自有站点文件已被 certbot/TLS/自定义改过（深夜评审 P1-32）
TRUSTED_PROXY_DECISION=""
BACKEND_BIND_HOST_RESOLVED=""   # 有效绑定（命令行/.env/上游推导/回环）
BACKEND_BIND_SOURCE=""
TRUSTED_PROXY_CIDRS_RESOLVED=""
TRUSTED_PROXY_CIDRS_EXPLICIT=0

log()  { printf '\n==> %s\n' "$*"; }
warn() { printf '⚠️  %s\n' "$*" >&2; }
die()  { printf '❌ %s\n' "$*" >&2; exit 1; }

# ---------- Nginx 现有配置检测（尊重用户配置，不改指向） ----------
# 评审 P1-25：同机多域名时生效块必须按 server_name 匹配，
# 不能按 default_server/同端口第一个猜——猜错会把产物写进
# 别的站点 root 还报成功。匹配口径：
#   - 目标域名来自 SERVER_NAME 参数，或 PUBLIC_URL 的 host；
#     都没传时用已有 backend/.env 的 ALLOWED_ORIGINS 首个域名
#     作软目标（匹配上用，匹配不上不单独报错）；
#   - 目标域名与某 server_name 精确/通配匹配 -> 选该块
#     （同名多块优先 HTTP_PORT/443、ssl、default_server）；
#   - 无目标域名时：同端口多块 root 不同且无法用平台部署
#     标记/指纹唯一识别 -> 明确报错列出各块，要求传
#     PUBLIC_URL/SERVER_NAME，绝不猜一个写；
#   - 443-only（HTTP_PORT 上无块、只有 443 块）：目标域名
#     匹配或全机只有一个 root 时选 443 块，生效核对走
#     https+SNI/Host；多块无法区分同样报错；
#   - 80 跳转 https 的纯跳转块不作落盘目标（有其他块时排除）。
# 脚本绝不改写用户 root/server_name：产物部署到选中块的
# 现有 root。只有无任何现有 server 块时，才写脚本自己的
# 站点配置。发行版默认站点（sites-enabled/default +
# /var/www/html）不算用户配置。
# nginx_server_blocks 输出以 | 分隔：文件 | listen列表
# (端口[+default][+ssl]@地址,...) | server_name | root |
# location root 列表 | server级proxy头(any|xri|xff) |
# location /api/ 头(any|xri|xff|proxy_pass) |
# location / 头(any|xri|xff|proxy_pass) | 是否https跳转 |
# location / root | /health proxy_pass | /api/health proxy_pass。
# upstream{} 块另输出一行 __upstreams__|name=addr,addr;...。
# http 级 root/头以文件列为 __http__ 的一行输出（root 在
# 第 4 列、头在 server 级三列）。头值缺失用 __ABSENT__。
nginx_server_blocks() {
  # 先按 { } ; 拆行，单行 server { listen 80; root ...; }
  # 也能解析；带引号字符串里的分隔符极少出现在 root/listen
  # 相关指令上，可接受。
  nginx -T 2>/dev/null | sed 's/{/{\n/g; s/}/}\n/g; s/;/;\n/g' | awk '
    function hdr(name, val,    ln) {
      ln=tolower(name)
      if (ln!="x-real-ip" && ln!="x-forwarded-for") return
      if (ctx=="srv") { if (ln=="x-real-ip") srv_xri=val; else srv_xff=val }
      else if (ctx=="api") { if (ln=="x-real-ip") api_xri=val; else api_xff=val }
      else if (ctx=="rootloc") { if (ln=="x-real-ip") rl_xri=val; else rl_xff=val }
      else if (ctx=="http") { if (ln=="x-real-ip") http_xri=val; else http_xff=val }
    }
    /^# configuration file / {
      f=$0; sub(/^# configuration file /,"",f); sub(/:$/,"",f); curfile=f; next
    }
    {
      line=$0; sub(/#.*/,"",line)
      t=line; gsub(/^[ \t]+|[ \t]+$/,"",t)
      opens=gsub(/\{/,"{",line); closes=gsub(/\}/,"}",line)
      if (!in_server && t ~ /^server[ \t]*\{/) {
        in_server=1; srv_level=depth+1; srv_file=curfile
        listens=""; names=""; root=""; loc_roots=""; redirect=0
        srv_any=0; srv_xri="__ABSENT__"; srv_xff="__ABSENT__"
        api_any=0; api_xri="__ABSENT__"; api_xff="__ABSENT__"; api_proxy=""
        rl_any=0; rl_xri="__ABSENT__"; rl_xff="__ABSENT__"; rl_proxy=""; rl_root=""
        health_proxy=""; apihealth_proxy=""
        in_loc=0; loc_kind=""
      } else if (!in_server && t ~ /^upstream[ \t]+[^ \t{]+[ \t]*\{/) {
        split(t,a,/[ \t{]+/); in_upstream=1; up_level=depth+1
        up_name=a[2]; up_servers=""
      } else if (in_upstream && depth==up_level && t ~ /^server[ \t]/) {
        split(t,a,/[ \t;]+/)
        if (a[2] != "") up_servers=up_servers (up_servers?",":"") a[2]
      } else if (in_server && depth==srv_level && t ~ /^location[ \t]/) {
        n=split(t,a,/[ \t]+/); path=a[n]
        if (path=="{") path=a[n-1]
        sub(/\{.*/,"",path)
        in_loc=1; loc_level=depth+1
        if (path=="/api/" || path=="/api") loc_kind="api"
        else if (path=="/api/health") loc_kind="apihealth"
        else if (path=="/health") loc_kind="health"
        else if (path=="/") loc_kind="rootloc"
        else loc_kind="other"
      } else if (in_server && !in_loc && depth==srv_level && t ~ /^listen[ \t]/) {
        split(t,a,/[ \t;]+/); addr=a[2]; port=addr; sub(/.*:/,"",port)
        if (port ~ /^[0-9]+$/) {
          tok=port
          if (t ~ /default_server/) tok=tok "+default"
          if (t ~ /[ \t]ssl([ \t;]|$)/) tok=tok "+ssl"
          listens=listens (listens?",":"") tok "@" addr
        }
      } else if (in_server && !in_loc && depth==srv_level && t ~ /^server_name[ \t]/) {
        n=t; sub(/^server_name[ \t]+/,"",n); sub(/;.*/,"",n)
        names=names (names?" ":"") n
      } else if (in_server && !in_loc && depth==srv_level && t ~ /^root[ \t]/) {
        split(t,a,/[ \t;]+/); root=a[2]
      } else if (in_server && !in_loc && depth==srv_level && t ~ /^return[ \t]+30[12][ \t]+https:\/\//) {
        redirect=1
      } else if (t ~ /^proxy_set_header[ \t]/) {
        split(t,a,/[ \t;]+/)
        if (in_server && in_loc && depth==loc_level) {
          ctx=loc_kind
          if (ctx=="api") api_any=1; else if (ctx=="rootloc") rl_any=1
          hdr(a[2], a[3])
        } else if (in_server && !in_loc && depth==srv_level) {
          ctx="srv"; srv_any=1; hdr(a[2], a[3])
        } else if (!in_server && depth==1) {
          ctx="http"; http_any=1; hdr(a[2], a[3])
        }
      } else if (t ~ /^proxy_pass[ \t]/ && in_server && in_loc && depth==loc_level) {
        split(t,a,/[ \t;]+/)
        if (loc_kind=="api") api_proxy=a[2]
        else if (loc_kind=="apihealth") apihealth_proxy=a[2]
        else if (loc_kind=="health") health_proxy=a[2]
        else if (loc_kind=="rootloc") rl_proxy=a[2]
      } else if (in_server && depth>srv_level && t ~ /^root[ \t]/) {
        split(t,a,/[ \t;]+/)
        if (in_loc && loc_kind=="rootloc") rl_root=a[2]
        if (index("," loc_roots ",", "," a[2] ",")==0)
          loc_roots=loc_roots (loc_roots?",":"") a[2]
      } else if (!in_server && depth==1 && t ~ /^root[ \t]/) {
        split(t,a,/[ \t;]+/); http_root=a[2]
      }
      depth+=opens-closes
      if (in_loc && depth<loc_level) { in_loc=0; loc_kind="" }
      if (in_server && depth<srv_level) {
        printf "%s|%s|%s|%s|%s|%d|%s|%s|%d|%s|%s|%s|%d|%s|%s|%s|%d|%s|%s|%s\n", \
          srv_file, listens, names, root, loc_roots, \
          srv_any, srv_xri, srv_xff, \
          api_any, api_xri, api_xff, api_proxy, \
          rl_any, rl_xri, rl_xff, rl_proxy, redirect, rl_root, \
          health_proxy, apihealth_proxy
        in_server=0; in_loc=0
      }
      if (in_upstream && depth<up_level) {
        upstreams=upstreams (upstreams?";":"") up_name "=" up_servers
        in_upstream=0
      }
    }
    END {
      if (upstreams!="")
        printf "__upstreams__|%s\n", upstreams
      if (http_root!="" || http_any)
        printf "__http__|||%s||%d|%s|%s||||||||\n", \
          http_root, http_any, \
          (http_xri==""?"__ABSENT__":http_xri), \
          (http_xff==""?"__ABSENT__":http_xff)
    }
  '
}

# 目标域名/端口解析：SERVER_NAME > PUBLIC_URL > 已有 .env
# ALLOWED_ORIGINS（软目标）。IP/localhost 不作域名目标。
TARGET_HOST=""
TARGET_SCHEME=""
TARGET_PORT=""
TARGET_SOURCE="none"
PREFERRED_PORT=""
parse_target_host() {
  local raw="" hostport=""
  TARGET_HOST=""; TARGET_SCHEME=""; TARGET_PORT=""; TARGET_SOURCE="none"
  if [ -n "${SERVER_NAME:-}" ]; then
    raw="${SERVER_NAME%% *}"; TARGET_SOURCE="explicit"
  elif [ -n "${PUBLIC_URL:-}" ]; then
    raw="$PUBLIC_URL"; TARGET_SOURCE="explicit"
  elif declare -F existing_env_val >/dev/null 2>&1; then
    raw="$(existing_env_val ALLOWED_ORIGINS | cut -d, -f1)"
    [ -n "$raw" ] && TARGET_SOURCE="env"
  fi
  case "$raw" in
    https://*) TARGET_SCHEME="https"; raw="${raw#https://}" ;;
    http://*)  TARGET_SCHEME="http";  raw="${raw#http://}" ;;
  esac
  hostport="${raw%%/*}"
  hostport="${hostport##*@}"
  case "$hostport" in
    \[*\]:*) TARGET_PORT="${hostport##*:}"; hostport="${hostport%%\]:*}"; hostport="${hostport#\[}" ;;
    *:*) TARGET_PORT="${hostport##*:}"; hostport="${hostport%%:*}" ;;
  esac
  case "$TARGET_PORT" in ''|*[!0-9]*) TARGET_PORT="" ;; esac
  hostport="$(printf '%s' "$hostport" | tr '[:upper:]' '[:lower:]')"
  hostport="${hostport%.}"
  case "$hostport" in
    ''|localhost|*[!a-z0-9.-]*|.*|*..*) TARGET_HOST="" ;;
    *)
      if printf '%s' "$hostport" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'; then
        TARGET_HOST=""
      else
        TARGET_HOST="$hostport"
      fi
      ;;
  esac
  [ "$TARGET_SOURCE" = "env" ] && [ -z "$TARGET_HOST" ] && TARGET_SOURCE="none"
  if [ "${HTTP_PORT_EXPLICIT:-0}" = "1" ]; then
    PREFERRED_PORT="$HTTP_PORT"
  elif [ -n "$TARGET_PORT" ]; then
    PREFERRED_PORT="$TARGET_PORT"
  elif [ "$TARGET_SCHEME" = "https" ]; then
    PREFERRED_PORT="443"
  elif [ "$TARGET_SCHEME" = "http" ]; then
    PREFERRED_PORT="80"
  else
    PREFERRED_PORT="$HTTP_PORT"
  fi
}

block_field() { printf '%s' "$1" | cut -d'|' -f"$2"; }

# listen 列表查询：token 形如 443+default+ssl@0.0.0.0:443
listen_token_for_port() { # listens port -> token 或空
  local tok
  local IFS=','
  for tok in $1; do
    case "$tok" in "$2"|"$2"+*|"$2"@*) printf '%s' "$tok"; return 0 ;; esac
  done
  return 1
}
block_listens_port() { listen_token_for_port "$1" "$2" >/dev/null; }
block_first_port() {
  local tok="${1%%,*}"
  tok="${tok%%@*}"; tok="${tok%%+*}"
  printf '%s' "$tok"
}
# 选中块的生效端口：优先 PREFERRED_PORT，其次 443，其次第一个
block_effective_port() { # listens
  if block_listens_port "$1" "$PREFERRED_PORT"; then
    printf '%s' "$PREFERRED_PORT"
  elif block_listens_port "$1" "443"; then
    printf '443'
  else
    block_first_port "$1"
  fi
}
# 生效核对要连的地址：listen 绑特定 IP 就连那个 IP，
# 通配/只写端口连 127.0.0.1
block_verify_addr() { # listens port
  local tok addr
  tok="$(listen_token_for_port "$1" "$2" || true)"
  addr="${tok##*@}"
  case "$addr" in
    \[*\]:*) addr="${addr%%\]:*}"; addr="${addr#\[}" ;;
    *:*) addr="${addr%:*}"; addr="${addr#[}"; addr="${addr%]}" ;;
    *) addr="" ;;
  esac
  case "$addr" in ''|0.0.0.0|'*'|'::') addr="127.0.0.1" ;; esac
  printf '%s' "$addr"
}
# server_name 是否匹配目标域名：exact / *.example.com /
# .example.com（nginx 语义）；_ 与正则名不算匹配
block_name_matches() { # names target
  local name
  for name in $1; do
    name="$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]')"
    name="${name%.}"
    case "$name" in
      "$2") return 0 ;;
      \*.*)
        case "$2" in *."${name#\*.}") [ "$2" != "${name#\*.}" ] && return 0 ;; esac
        ;;
      .*)
        [ "$2" = "${name#.}" ] && return 0
        case "$2" in *"$name") return 0 ;; esac
        ;;
    esac
  done
  return 1
}
block_first_concrete_name() { # names
  local name
  for name in $1; do
    case "$name" in _|'*'|.*|'~'*) continue ;; esac
    printf '%s' "$name" | tr '[:upper:]' '[:lower:]'
    return 0
  done
  return 1
}

# 平台前端目录识别：部署标记文件，或存量指纹（index.html
# 平台标题 + assets/ + hashed JS 引用）。泛泛的
# index.html+assets 不算——别的站点也长那样（P1-26）。
FRONTEND_MARKER=".security-dashboard-deploy"
root_has_marker() {
  [ -f "$1/$FRONTEND_MARKER" ] \
    && grep -q 'security-dashboard' "$1/$FRONTEND_MARKER" 2>/dev/null
}
root_has_fingerprint() {
  [ -f "$1/index.html" ] && [ -d "$1/assets" ] \
    && grep -q '安全态势监控平台' "$1/index.html" 2>/dev/null \
    && grep -Eq 'assets/[^"]+\.js' "$1/index.html" 2>/dev/null
}
root_is_platform_frontend() {
  [ -d "$1" ] && { root_has_marker "$1" || root_has_fingerprint "$1"; }
}

# 代理头覆写核查（P1-1 部署侧）：后端优先采信 X-Real-IP，
# 其次 XFF 最右跳。安全口径：X-Real-IP 被覆写为
# $remote_addr；或 X-Real-IP 被清空且 XFF 覆写为
# $remote_addr/$proxy_add_x_forwarded_for（最右跳恒为对端）。
# 其余（未设置透传客户端头、$http_x_* 等）都可伪造。
proxy_headers_safe() { # xri xff
  local xri="$1" xff="$2"
  xri="${xri%\"}"; xri="${xri#\"}"; xri="${xri%\'}"; xri="${xri#\'}"
  xff="${xff%\"}"; xff="${xff#\"}"; xff="${xff%\'}"; xff="${xff#\'}"
  [ "$xri" = '$remote_addr' ] && return 0
  case "$xri" in ''|'""'|"''")
    case "$xff" in '$remote_addr'|'$proxy_add_x_forwarded_for') return 0 ;; esac
    ;;
  esac
  return 1
}
print_proxy_header_snippet() {
  cat >&2 <<'EOF'
   请在该 server 块的 location /api/（及 /health）里加上覆写转发头
   （脚本不擅自改你的 Nginx 配置，改完 nginx -t && nginx -s reload，
   再重跑本脚本会自动识别并开启信任）：
       proxy_set_header X-Real-IP $remote_addr;
       proxy_set_header X-Forwarded-For $remote_addr;
   注意：前面挂 Cloudflare 时 $remote_addr 是 CF 边缘节点 IP，
   登录白名单判定的是边缘 IP 而非访客 IP；要按访客 IP 判定需先
   用 real_ip 模块（set_real_ip_from CF 网段 + real_ip_header
   CF-Connecting-IP）把 $remote_addr 还原为访客 IP。
EOF
}

# ---------- 前端落盘守卫（评审 P1-26） ----------
# 目标目录强校验，停机前先验一遍（validate 在 detect 后
# 立即调用）、落盘时再验。拒绝：系统目录、安装目录本身/
# 其祖先/其内非 frontend/dist 的路径、源码目录（含 .git、
# package.json+src、backend/）、用户站点特征（index.php、
# wp-config、.env 等）；符号链接先解析到真实路径再校验，
# 切换作用于真实目录、链接本身不动。非空目录只接受：
# 含部署标记、或存量平台指纹；其余默认拒绝，确属本平台
# root 时 ALLOW_UNMARKED_WEB_ROOT=1 显式放行（仍留备份）。
WEB_ROOT_RESOLVED=""
WEB_ROOT_STATE=""
validate_web_root_target() {
  local resolved install_resolved entries
  case "$WEB_ROOT" in
    /*) ;;
    *) die "前端落盘目录不是绝对路径：$WEB_ROOT" ;;
  esac
  if [ -e "$WEB_ROOT" ] || [ -L "$WEB_ROOT" ]; then
    [ -d "$WEB_ROOT" ] || die "前端落盘目标存在但不是目录：$WEB_ROOT，拒绝覆盖"
    resolved="$(readlink -f "$WEB_ROOT")" \
      || die "无法解析前端落盘目录真实路径：$WEB_ROOT"
  else
    resolved="$(readlink -m "$WEB_ROOT")" \
      || die "无法解析前端落盘目录真实路径：$WEB_ROOT"
  fi
  install_resolved="$(readlink -m "$INSTALL_DIR")"
  case "$resolved" in
    /|/bin|/boot|/dev|/etc|/home|/lib|/lib64|/opt|/proc|/root|/run|/sbin|/srv|/sys|/usr|/var|/var/www|/var/log|/var/lib)
      die "前端落盘目录过于宽泛/是系统目录，拒绝清空：$WEB_ROOT（真实路径 $resolved；检查 Nginx root 或 WEB_ROOT）" ;;
    /etc/*|/usr/*|/proc/*|/sys/*|/dev/*|/boot/*|/run/*)
      die "前端落盘目录在系统目录内，拒绝清空：$WEB_ROOT（真实路径 $resolved；检查 Nginx root 或 WEB_ROOT）" ;;
  esac
  if [ "$resolved" = "$install_resolved" ]; then
    die "前端落盘目录就是安装目录本身，拒绝清空：$resolved（检查 Nginx root，应指向 frontend/dist 或独立站点目录）"
  fi
  case "$install_resolved" in
    "$resolved"/*)
      die "前端落盘目录是安装目录的祖先，拒绝清空：$resolved（安装目录 $install_resolved 在其内）" ;;
  esac
  case "$resolved" in
    "$install_resolved"/*)
      if [ "$resolved" != "$install_resolved/frontend/dist" ]; then
        die "前端落盘目录在安装目录内但不是 frontend/dist，拒绝清空：$resolved（源码/后端目录不能作落盘目标；检查 Nginx root 或 WEB_ROOT）"
      fi
      ;;
  esac
  WEB_ROOT_RESOLVED="$resolved"
  if [ ! -e "$resolved" ]; then
    WEB_ROOT_STATE="new"
    return 0
  fi
  entries="$(ls -A "$resolved" 2>/dev/null || true)"
  if [ -z "$entries" ]; then
    WEB_ROOT_STATE="empty"
    return 0
  fi
  # 源码/用户站点特征：一律拒绝，ALLOW_UNMARKED 也不放行
  if [ -e "$resolved/.git" ]; then
    die "前端落盘目录含 .git（源码仓库），拒绝清空：$resolved（检查 Nginx root 是否指错到源码目录）"
  fi
  if [ -f "$resolved/package.json" ] && [ -d "$resolved/src" ]; then
    die "前端落盘目录像前端源码目录（package.json+src），拒绝清空：$resolved（应指向构建产物 dist 或独立站点目录）"
  fi
  if [ -d "$resolved/backend" ] || [ -f "$resolved/backend/.env" ] \
      || [ -d "$resolved/node_modules" ]; then
    die "前端落盘目录含 backend/node_modules（源码目录特征），拒绝清空：$resolved"
  fi
  if [ -f "$resolved/index.php" ] || [ -f "$resolved/wp-config.php" ] \
      || [ -f "$resolved/composer.json" ] || [ -d "$resolved/wp-admin" ] \
      || [ -f "$resolved/.env" ]; then
    die "前端落盘目录含用户站点特征（index.php/wp-config/composer/.env 等），拒绝清空：$resolved（检查 Nginx root 是否指到别的站点）"
  fi
  if root_has_marker "$resolved"; then
    WEB_ROOT_STATE="marker"
    return 0
  fi
  if root_has_fingerprint "$resolved"; then
    WEB_ROOT_STATE="legacy"
    log "前端落盘目录是存量平台产物（标题+assets 指纹，无部署标记）：$resolved，本次落盘将补写标记 $FRONTEND_MARKER"
    return 0
  fi
  if [ "${ALLOW_UNMARKED_WEB_ROOT:-0}" = "1" ]; then
    WEB_ROOT_STATE="unmarked-allowed"
    warn "前端落盘目录无平台标记/指纹，已按 ALLOW_UNMARKED_WEB_ROOT=1 放行：$resolved（旧内容将整目录备份保留，可回滚）"
    return 0
  fi
  die "前端落盘目录 $resolved 非空且无平台部署标记/指纹，拒绝清空覆盖（现有内容：$(printf '%s' "$entries" | head -n 10 | tr '\n' ' ')）。确认它就是本平台前端 root 时传 ALLOW_UNMARKED_WEB_ROOT=1 重跑（旧内容整目录备份），或显式传 WEB_ROOT=<目录>；脚本不修改你的 Nginx 指向"
}

# 前端原子切换：产物先拷到目标同父目录的 staging（同文件
# 系统），校验+写标记后 rename 切换，旧目录整目录改名
# 备份保留（最近 2 份），不 rm -rf 未校验路径。目标是
# 挂载点无法 rename 时降级为整目录备份拷贝+原地替换并
# 大声警告（非原子）。旧 root 的 .well-known（ACME 续期）
# 带入新产物，其余非产物文件只留在备份里并明示。
FRONTEND_STAGING_DIR=""
FRONTEND_BACKUP_DIR=""
deploy_frontend_atomic() { # FRONTEND_DIST 已构建产物目录
  local parent base staging backup old_entries entry asset_ref
  validate_web_root_target
  [ -f "$FRONTEND_DIST/index.html" ] \
    || die "前端构建产物缺 index.html：$FRONTEND_DIST，部署中止"
  parent="$(dirname "$WEB_ROOT_RESOLVED")"
  base="$(basename "$WEB_ROOT_RESOLVED")"
  mkdir -p "$parent" || die "无法创建前端落盘父目录：$parent"
  staging="$(mktemp -d "$parent/.security-dashboard-frontend-staging.XXXXXX")" \
    || die "无法在 $parent 创建前端 staging 目录（父目录不可写？）"
  FRONTEND_STAGING_DIR="$staging"
  cp -r "$FRONTEND_DIST/." "$staging/" \
    || die "前端产物拷贝到 staging 失败：$staging"
  # ACME/域名验证文件带入，避免切换后证书续期断掉
  if [ -d "$WEB_ROOT_RESOLVED/.well-known" ] && [ ! -e "$staging/.well-known" ]; then
    cp -r "$WEB_ROOT_RESOLVED/.well-known" "$staging/.well-known" \
      || warn "旧 root 的 .well-known 带入失败，证书续期可能受影响（旧文件在备份目录里）"
  fi
  FRONTEND_INDEX_SHA="$(sha256sum "$staging/index.html" | cut -d' ' -f1)"
  # index 引用的 hashed asset 必须真实存在，防半截产物切换
  asset_ref="$(grep -oE 'assets/[^"]+\.js' "$staging/index.html" | head -n 1 || true)"
  if [ -n "$asset_ref" ] && [ ! -f "$staging/$asset_ref" ]; then
    die "前端产物不完整：index.html 引用的 $asset_ref 不存在，拒绝切换（旧产物未动）"
  fi
  printf 'security-dashboard frontend deploy marker\nindex_sha256=%s\ndeployed_at=%s\n' \
    "$FRONTEND_INDEX_SHA" "$(date '+%F %T %z')" > "$staging/$FRONTEND_MARKER"
  chmod -R a+rX "$staging"
  if [ "$NGINX_EXISTING" != "user" ] && id www-data >/dev/null 2>&1; then
    chown -R www-data:www-data "$staging" || true
  fi
  # 旧目录里非产物文件明示（只进备份，不带入新 root）
  if [ -d "$WEB_ROOT_RESOLVED" ]; then
    old_entries=""
    for entry in "$WEB_ROOT_RESOLVED"/* "$WEB_ROOT_RESOLVED"/.[!.]*; do
      [ -e "$entry" ] || continue
      entry="$(basename "$entry")"
      [ -e "$staging/$entry" ] && continue
      old_entries="$old_entries $entry"
    done
    [ -n "$old_entries" ] && warn "旧前端目录含非产物文件（不带入新 root，只保留在备份目录）：$old_entries"
  fi
  backup="$parent/.security-dashboard-frontend-backup-$(date +%Y%m%d-%H%M%S)-$$"
  FRONTEND_BACKUP_DIR=""
  if [ -e "$WEB_ROOT_RESOLVED" ]; then
    if mv "$WEB_ROOT_RESOLVED" "$backup" 2>/dev/null; then
      FRONTEND_BACKUP_DIR="$backup"
      if ! mv "$staging" "$WEB_ROOT_RESOLVED" 2>/dev/null; then
        mv "$backup" "$WEB_ROOT_RESOLVED" 2>/dev/null || true
        die "前端新产物切换失败，已尝试恢复旧目录 $WEB_ROOT_RESOLVED（备份 $backup）；不要当部署成功"
      fi
    elif command -v mountpoint >/dev/null 2>&1 \
        && mountpoint -q "$WEB_ROOT_RESOLVED"; then
      # 挂载点目录 rename 不了：整目录备份拷贝后原地替换。
      # 路径已过强校验，删除只作用于该目录内容。
      warn "前端落盘目录是挂载点（$WEB_ROOT_RESOLVED），无法 rename 原子切换：降级为备份拷贝+原地替换（非原子，切换瞬间页面可能短暂不完整）"
      mkdir -p "$backup"
      cp -a "$WEB_ROOT_RESOLVED/." "$backup/" \
        || die "前端旧产物备份拷贝失败，已中止切换（旧产物未动）：$backup"
      FRONTEND_BACKUP_DIR="$backup"
      find "$WEB_ROOT_RESOLVED" -mindepth 1 -delete \
        || die "前端旧产物清理失败（挂载点降级路径），备份在 $backup，请手动核对 $WEB_ROOT_RESOLVED"
      cp -r "$staging/." "$WEB_ROOT_RESOLVED/" \
        || die "前端新产物原地拷贝失败，备份在 $backup，请手动恢复到 $WEB_ROOT_RESOLVED"
      rm -rf "$staging"
    else
      die "前端旧目录改名备份失败：$WEB_ROOT_RESOLVED -> $backup（权限/跨文件系统？），已中止切换，旧产物未动"
    fi
  else
    mv "$staging" "$WEB_ROOT_RESOLVED" \
      || die "前端新产物落盘失败：$staging -> $WEB_ROOT_RESOLVED"
  fi
  FRONTEND_STAGING_DIR=""
  [ -f "$WEB_ROOT_RESOLVED/index.html" ] \
    || die "前端产物切换后 $WEB_ROOT_RESOLVED/index.html 不存在，部署中止（备份 ${FRONTEND_BACKUP_DIR:-无}）"
  FRONTEND_INDEX_SHA="$(sha256sum "$WEB_ROOT_RESOLVED/index.html" | cut -d' ' -f1)"
  if [ "$WEB_ROOT" != "$WEB_ROOT_RESOLVED" ]; then
    log "前端落盘目标是符号链接：$WEB_ROOT -> $WEB_ROOT_RESOLVED，产物切换作用于真实目录，链接不变"
  fi
  log "前端产物已落盘：$WEB_ROOT_RESOLVED/index.html sha256=${FRONTEND_INDEX_SHA:0:12} mtime=$(date -r "$WEB_ROOT_RESOLVED/index.html" '+%F %T' 2>/dev/null || echo '?')"
  if [ -n "$FRONTEND_BACKUP_DIR" ]; then
    log "旧前端整目录备份：$FRONTEND_BACKUP_DIR（回滚：mv $WEB_ROOT_RESOLVED ${WEB_ROOT_RESOLVED}.bad && mv $FRONTEND_BACKUP_DIR $WEB_ROOT_RESOLVED，再 reload Nginx）"
    # 只保留最近 2 份本脚本的备份（名字模式+平台标记/指纹双核）
    local old_backup keep=0
    while IFS= read -r old_backup; do
      [ -d "$old_backup" ] || continue
      keep=$((keep + 1))
      [ "$keep" -le 2 ] && continue
      case "$(basename "$old_backup")" in
        .security-dashboard-frontend-backup-*)
          if root_is_platform_frontend "$old_backup" \
              || [ -z "$(ls -A "$old_backup" 2>/dev/null)" ]; then
            rm -rf "$old_backup"
            log "前端备份轮转：删除更旧备份 $old_backup（保留最近 2 份）"
          fi
          ;;
      esac
    done <<EOF
$(ls -1dt "$parent"/.security-dashboard-frontend-backup-* 2>/dev/null || true)
EOF
  fi
}

detect_existing_nginx() {
  command -v nginx >/dev/null 2>&1 || return 0
  parse_target_host
  NGINX_EFFECTIVE_PORT="$PREFERRED_PORT"
  NGINX_EFFECTIVE_SCHEME="${TARGET_SCHEME:-http}"
  NGINX_VERIFY_HOST="$TARGET_HOST"
  NGINX_VERIFY_ADDR="127.0.0.1"
  local blocks http_root="" http_any=0 http_xri="__ABSENT__" http_xff="__ABSENT__"
  if ! blocks="$(nginx_server_blocks)" || [ -z "$blocks" ]; then
    if ! nginx -t >/dev/null 2>&1; then
      # 配置本身坏了还继续落盘默认目录 = 假成功。停机前报错，
      # 旧服务未停；确知入口不在本机时显式放行。
      if [ "${ALLOW_NGINX_ROOT_CONFLICT:-0}" = "1" ] && [ "$WEB_ROOT_EXPLICIT" = "1" ]; then
        NGINX_EXISTING="unknown"
        warn "现有 Nginx 配置校验未通过（nginx -t 报错），已按 ALLOW_NGINX_ROOT_CONFLICT=1 + 显式 WEB_ROOT 放行：不修改你的 Nginx 配置，产物落盘 $WEB_ROOT，生效核对仍会明示"
        return 0
      fi
      die "现有 Nginx 配置校验未通过（nginx -t 报错），无法确定生效 server 块/root：先修 nginx -t 报错再重跑（旧服务未停、未改动）；确知入口不在本机时传 WEB_ROOT=<目录> ALLOW_NGINX_ROOT_CONFLICT=1。脚本不修改你的 Nginx 配置"
    fi
    return 0
  fi
  local -a cand=()
  local line f listens names root loc
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    f="$(block_field "$line" 1)"
    if [ "$f" = "__upstreams__" ]; then
      NGINX_UPSTREAMS="$(block_field "$line" 2)"
      continue
    fi
    if [ "$f" = "__http__" ]; then
      http_root="$(block_field "$line" 4)"
      http_any="$(block_field "$line" 6)"
      http_xri="$(block_field "$line" 7)"
      http_xff="$(block_field "$line" 8)"
      continue
    fi
    listens="$(block_field "$line" 2)"
    names="$(block_field "$line" 3)"
    root="$(block_field "$line" 4)"
    # 发行版默认站点不算用户配置（全新安装时写脚本自己的配置）
    case "$f" in
      */sites-enabled/default|*/sites-available/default)
        [ "$root" = "/var/www/html" ] && continue ;;
    esac
    cand+=("$line")
    log "检测到现有 Nginx server 块：$f（listen $listens，server_name ${names:-_}，root ${root:-（继承 http 级）}）"
  done <<EOF
$blocks
EOF
  [ "${#cand[@]}" -eq 0 ] && return 0
  # 纯 https 跳转块不作落盘目标（有其他块时排除）
  local -a pool_all=() i
  for i in "${!cand[@]}"; do
    [ "$(block_field "${cand[$i]}" 17)" = "1" ] || pool_all+=("$i")
  done
  if [ "${#pool_all[@]}" -eq 0 ]; then
    if [ "$WEB_ROOT_EXPLICIT" = "1" ]; then
      NGINX_EXISTING="user"
      warn "现有 Nginx 只有 https 跳转 server 块、无可落盘的站点块：按显式 WEB_ROOT=$WEB_ROOT 落盘，不修改你的 Nginx 配置；生效核对带 Host 头验证，不一致会报错"
      return 0
    fi
    die "现有 Nginx 只有 https 跳转 server 块（80 跳 443），没有可落盘的站点块：TLS 站点可能在别的机器/配置里。传 PUBLIC_URL=https://<域名> 或 SERVER_NAME=<域名> 让脚本按 server_name 匹配 443 块，或显式传 WEB_ROOT=<目录>。脚本不修改你的 Nginx 配置，不要当部署成功"
  fi
  # 候选评分：优先端口 > https ssl > 平台标记/指纹 >
  # default_server/本脚本站点。同分多 root = 歧义，不猜。
  pick_best() { # 模式(name|pool|root) 索引...；结果 PICKED / PICK_AMBIGUOUS
    # pool 模式（无目标域名）default_server 不加分：它只是
    # 未匹配 Host 的兜底，不能证明是本平台站点（P1-25）。
    local mode="$1"; shift
    PICKED=""; PICK_AMBIGUOUS=0
    local best=-1 idx score eff_root best_root="" tok port
    for idx in "$@"; do
      listens="$(block_field "${cand[$idx]}" 2)"
      root="$(block_field "${cand[$idx]}" 4)"
      [ -z "$root" ] && root="$http_root"
      [ -z "$root" ] && root="$(block_field "${cand[$idx]}" 18)"
      score=0
      block_listens_port "$listens" "$PREFERRED_PORT" && score=$((score + 16))
      port="$(block_effective_port "$listens")"
      tok="$(listen_token_for_port "$listens" "$port" || true)"
      if [ "$TARGET_SCHEME" = "https" ]; then
        case "$tok" in *+ssl*) score=$((score + 8)) ;; esac
      fi
      local is_platform=0
      if [ -n "$root" ] && root_is_platform_frontend "$root"; then
        is_platform=1; score=$((score + 4))
      fi
      # 存量生效 root 常是 $INSTALL_DIR/frontend/dist（用户原有
      # 配置指向构建产物目录）：这是强证据，优先于脚本默认的
      # /var/www/security-dashboard——后者的部署标记可能是历次
      # 误落盘时脚本自己写进去的，不能反过来证明它在生效。
      if [ -n "$root" ] \
          && [ "$(readlink -m "$root")" = "$(readlink -m "$INSTALL_DIR/frontend/dist")" ]; then
        score=$((score + 8))
      fi
      if [ "$mode" != "pool" ]; then
        case "$tok" in *+default*) score=$((score + 2)) ;; esac
      elif [ "$is_platform" = "1" ]; then
        # 无目标域名时，default_server 是 IP/无 Host 访问的实际
        # 生效块；其 root 又是平台前端时必须胜过脚本自有站点块，
        # 否则产物写进自有块 root、页面仍是旧版（2027-01-01 回归）。
        # root 非平台的 default 块不加分，避免多站点误写别的站点。
        case "$tok" in *+default*) score=$((score + 6)) ;; esac
      fi
      # 脚本自有站点块只在已按域名/显式 root 缩小候选时作平局
      # 参考；pool 模式下不加分——它可能是历次误部署留下的，
      # 加分会自我强化地一直选错块。
      if [ "$mode" != "pool" ]; then
        case "$(block_field "${cand[$idx]}" 1)" in
          */sites-enabled/security-dashboard|*/sites-available/security-dashboard)
            score=$((score + 2)) ;;
        esac
      fi
      eff_root="$root"
      [ -n "$eff_root" ] && [ -e "$eff_root" ] \
        && eff_root="$(readlink -f "$eff_root" 2>/dev/null || printf '%s' "$eff_root")"
      if [ "$score" -gt "$best" ]; then
        best="$score"; PICKED="$idx"; best_root="$eff_root"; PICK_AMBIGUOUS=0
      elif [ "$score" -eq "$best" ] && [ "$eff_root" != "$best_root" ]; then
        PICK_AMBIGUOUS=1
      fi
    done
  }
  list_candidates() {
    local idx
    for idx in "${pool_all[@]}"; do
      printf '   - %s（listen %s，server_name %s，root %s）\n' \
        "$(block_field "${cand[$idx]}" 1)" \
        "$(block_field "${cand[$idx]}" 2)" \
        "$(block_field "${cand[$idx]}" 3)" \
        "$(block_field "${cand[$idx]}" 4)" >&2
    done
  }
  local -a name_matches=() pref_pool=() marker_pool=()
  for i in "${pool_all[@]}"; do
    names="$(block_field "${cand[$i]}" 3)"
    listens="$(block_field "${cand[$i]}" 2)"
    root="$(block_field "${cand[$i]}" 4)"
    [ -z "$root" ] && root="$http_root"
    [ -z "$root" ] && root="$(block_field "${cand[$i]}" 18)"
    if [ -n "$TARGET_HOST" ] && block_name_matches "$names" "$TARGET_HOST"; then
      name_matches+=("$i")
    fi
    block_listens_port "$listens" "$PREFERRED_PORT" && pref_pool+=("$i")
    [ -n "$root" ] && root_is_platform_frontend "$root" && marker_pool+=("$i")
  done
  local selected="" reason=""
  if [ "${#name_matches[@]}" -gt 0 ]; then
    pick_best name "${name_matches[@]}"
    if [ "$PICK_AMBIGUOUS" = "1" ]; then
      warn "目标域名 $TARGET_HOST 匹配多个 server 块且 root 不同，无法确定落盘站点："
      list_candidates
      die "请用 HTTP_PORT=<端口> 指定站点端口，或显式传 WEB_ROOT=<目录> 后重跑；脚本不猜、不修改你的 Nginx 配置"
    fi
    selected="$PICKED"
    reason="server_name 匹配目标域名 $TARGET_HOST（来源 $TARGET_SOURCE）"
  elif [ -n "$TARGET_HOST" ] && [ "$TARGET_SOURCE" = "explicit" ]; then
    if [ "${#pool_all[@]}" -eq 1 ]; then
      selected="${pool_all[0]}"
      reason="全机只有一个站点块（目标域名 $TARGET_HOST 未出现在 server_name，按唯一站点处理）"
      warn "目标域名 $TARGET_HOST 不在现有 server_name 里，但全机只有一个站点块，按该块落盘；若域名经 Cloudflare 回源且回源 Host 不同，请核对回源配置"
    elif [ "${#marker_pool[@]}" -eq 1 ]; then
      selected="${marker_pool[0]}"
      reason="目标域名 $TARGET_HOST 未匹配 server_name，但只有一个块的 root 含平台标记/指纹"
      warn "目标域名 $TARGET_HOST 不在任何 server_name 里：按平台标记唯一识别落盘块；请核对 Nginx server_name/回源 Host，生效核对将用该块域名带 Host 头验证"
    elif [ "$WEB_ROOT_EXPLICIT" = "1" ]; then
      NGINX_EXISTING="user"
      warn "目标域名 $TARGET_HOST 不匹配任何现有 server_name（多站点）：按显式 WEB_ROOT=$WEB_ROOT 落盘，不修改你的 Nginx 配置；生效核对带 Host: $TARGET_HOST 验证，不一致会报错（入口不在本机时 ALLOW_NGINX_ROOT_CONFLICT=1）"
      list_candidates
      return 0
    else
      warn "目标域名 $TARGET_HOST 不匹配任何现有 server_name，同机多站点无法确定落盘目标："
      list_candidates
      die "请传 SERVER_NAME=<Nginx 里实际的 server_name> 或 PUBLIC_URL=https://<实际域名>，或显式传 WEB_ROOT=<目录> 后重跑；脚本不把产物写进别的站点、不修改你的 Nginx 配置"
    fi
  else
    local -a pool=()
    if [ "${#pref_pool[@]}" -gt 0 ]; then
      pool=("${pref_pool[@]}")
    else
      pool=("${pool_all[@]}")
      log "端口 $PREFERRED_PORT 上无现有 server 块（443-only 或自定义端口）：在全部现有块中按唯一性/平台标记识别"
    fi
    if [ "$WEB_ROOT_EXPLICIT" = "1" ]; then
      local -a root_matches=() web_resolved
      web_resolved="$(readlink -m "$WEB_ROOT")"
      for i in "${pool_all[@]}"; do
        root="$(block_field "${cand[$i]}" 4)"
        [ -z "$root" ] && root="$http_root"
        [ -z "$root" ] && root="$(block_field "${cand[$i]}" 18)"
        [ -n "$root" ] && [ "$(readlink -m "$root")" = "$web_resolved" ] \
          && root_matches+=("$i")
      done
      if [ "${#root_matches[@]}" -gt 0 ]; then
        pick_best root "${root_matches[@]}"
        selected="$PICKED"
        reason="显式 WEB_ROOT 与该块 root 一致"
      else
        NGINX_EXISTING="user"
        warn "显式 WEB_ROOT=$WEB_ROOT 不等于任何现有 server 块的 root：按 WEB_ROOT 落盘，不修改你的 Nginx 配置；生效核对带 Host 头验证，不一致会报错（入口不在本机时 ALLOW_NGINX_ROOT_CONFLICT=1）"
        list_candidates
        return 0
      fi
    else
      pick_best pool "${pool[@]}"
      if [ "$PICK_AMBIGUOUS" = "1" ]; then
        warn "同机多站点且未传目标域名，无法确定哪个是本平台站点（拒绝按 default_server/第一个猜）："
        list_candidates
        die "请传 PUBLIC_URL=https://<平台域名> 或 SERVER_NAME=<平台域名> 按 server_name 匹配，或显式传 WEB_ROOT=<目录> 后重跑；脚本不把产物写进别的站点、不修改你的 Nginx 配置"
      fi
      selected="$PICKED"
      if [ "${#pool[@]}" -eq 1 ]; then
        reason="端口 $PREFERRED_PORT/全机只有一个候选站点块"
      else
        reason="多候选按优先端口/平台标记唯一识别"
      fi
    fi
  fi
  local sel="${cand[$selected]}"
  NGINX_EFFECTIVE_FILE="$(block_field "$sel" 1)"
  NGINX_EFFECTIVE_NAMES="$(block_field "$sel" 3)"
  NGINX_EFFECTIVE_ROOT="$(block_field "$sel" 4)"
  NGINX_EFFECTIVE_LOC_ROOTS="$(block_field "$sel" 5)"
  [ -z "$NGINX_EFFECTIVE_ROOT" ] && NGINX_EFFECTIVE_ROOT="$http_root"
  # server/http 级无 root 但 location / 里有 root：那就是实际生效 root
  [ -z "$NGINX_EFFECTIVE_ROOT" ] && NGINX_EFFECTIVE_ROOT="$(block_field "$sel" 18)"
  listens="$(block_field "$sel" 2)"
  NGINX_EFFECTIVE_PORT="$(block_effective_port "$listens")"
  local eff_tok
  eff_tok="$(listen_token_for_port "$listens" "$NGINX_EFFECTIVE_PORT" || true)"
  case "$eff_tok" in *+ssl*) NGINX_EFFECTIVE_SCHEME="https" ;; *) NGINX_EFFECTIVE_SCHEME="http" ;; esac
  NGINX_VERIFY_ADDR="$(block_verify_addr "$listens" "$NGINX_EFFECTIVE_PORT")"
  if [ -n "$TARGET_HOST" ] && block_name_matches "$NGINX_EFFECTIVE_NAMES" "$TARGET_HOST"; then
    NGINX_VERIFY_HOST="$TARGET_HOST"
  else
    NGINX_VERIFY_HOST="$(block_first_concrete_name "$NGINX_EFFECTIVE_NAMES" || true)"
    [ -z "$NGINX_VERIFY_HOST" ] && NGINX_VERIFY_HOST="$TARGET_HOST"
  fi
  case "$NGINX_EFFECTIVE_FILE" in
    */sites-enabled/security-dashboard|*/sites-available/security-dashboard)
      NGINX_EXISTING="own" ;;
    *) NGINX_EXISTING="user" ;;
  esac
  # 自有站点被 certbot/人工加过 TLS 或自定义指令时，它已是用户
  # 配置（深夜评审 P1-32）：按模板重写会抹掉 443 ssl 块/证书、
  # 把明文写到 443 还报成功。识别后走保留分支：跟随生效
  # root/端口/scheme，不重写、不改指向。文件里另有 ssl listen
  # 而选中块是 80 明文块时，生效核对与 COOKIE_SECURE 按 TLS
  # 块走（certbot 的 443 块与 80 块同 root 为常态，产物哈希
  # 核对会兜底 root 不一致）。
  NGINX_OWN_CUSTOM=""
  if [ "$NGINX_EXISTING" = "own" ]; then
    local own_f
    for own_f in "$NGINX_EFFECTIVE_FILE" \
        /etc/nginx/sites-available/security-dashboard \
        /etc/nginx/sites-enabled/security-dashboard; do
      [ -n "$own_f" ] && [ -f "$own_f" ] || continue
      if grep -Eq 'ssl_certificate|listen[[:space:]][^;]*[[:space:]]ssl([[:space:];]|$)|certbot|auth_basic' "$own_f"; then
        NGINX_OWN_CUSTOM="$own_f"
        break
      fi
    done
    if [ -n "$NGINX_OWN_CUSTOM" ] && [ "$NGINX_EFFECTIVE_SCHEME" != "https" ]; then
      local own_ssl_port
      own_ssl_port="$(grep -Eo 'listen[[:space:]]+(\[::\]:)?[0-9]+[^;]*[[:space:]]ssl([[:space:];]|$)' "$NGINX_OWN_CUSTOM" 2>/dev/null | head -n1 | grep -Eo '[0-9]+' | head -n1 || true)"
      if [ -n "$own_ssl_port" ]; then
        warn "自有站点文件 $NGINX_OWN_CUSTOM 含 TLS（listen $own_ssl_port ssl）：生效核对/COOKIE_SECURE 按 https://$NGINX_VERIFY_ADDR:$own_ssl_port 走，不重写该文件"
        NGINX_EFFECTIVE_SCHEME="https"
        NGINX_EFFECTIVE_PORT="$own_ssl_port"
      fi
    fi
  fi
  # 代理头有效值：location /api/（无则 /）有任一
  # proxy_set_header 时只认该级，否则继承 server 级，
  # 再否则 http 级（nginx 继承语义）。
  local lvl_any lvl_xri lvl_xff lvl_proxy
  if [ -n "$(block_field "$sel" 12)" ] || [ "$(block_field "$sel" 9)" = "1" ]; then
    lvl_any="$(block_field "$sel" 9)"; lvl_xri="$(block_field "$sel" 10)"
    lvl_xff="$(block_field "$sel" 11)"; lvl_proxy="$(block_field "$sel" 12)"
  elif [ -n "$(block_field "$sel" 16)" ] || [ "$(block_field "$sel" 13)" = "1" ]; then
    lvl_any="$(block_field "$sel" 13)"; lvl_xri="$(block_field "$sel" 14)"
    lvl_xff="$(block_field "$sel" 15)"; lvl_proxy="$(block_field "$sel" 16)"
  else
    lvl_any=""; lvl_xri="__ABSENT__"; lvl_xff="__ABSENT__"; lvl_proxy=""
  fi
  if [ "$lvl_any" != "1" ]; then
    if [ "$(block_field "$sel" 6)" = "1" ]; then
      lvl_xri="$(block_field "$sel" 7)"; lvl_xff="$(block_field "$sel" 8)"
    elif [ "$http_any" = "1" ]; then
      lvl_xri="$http_xri"; lvl_xff="$http_xff"
    fi
  fi
  NGINX_PROXY_XRI="$lvl_xri"
  NGINX_PROXY_XFF="$lvl_xff"
  NGINX_API_PROXY_PASS="$(block_field "$sel" 12)"
  NGINX_ROOT_PROXY_PASS="$(block_field "$sel" 16)"
  NGINX_HEALTH_PROXY_PASS="$(block_field "$sel" 19)"
  NGINX_API_HEALTH_PROXY_PASS="$(block_field "$sel" 20)"
  # 主反代（绑定对齐对象）：/api/ 是页面 API 的实际入口，优先；
  # 无 /api/ 时退到 / 全站反代，再退到 /health。
  NGINX_PROXY_PASS="$NGINX_API_PROXY_PASS"
  [ -z "$NGINX_PROXY_PASS" ] && NGINX_PROXY_PASS="$NGINX_ROOT_PROXY_PASS"
  [ -z "$NGINX_PROXY_PASS" ] && NGINX_PROXY_PASS="$NGINX_HEALTH_PROXY_PASS"
  [ -z "$NGINX_PROXY_PASS" ] && NGINX_PROXY_PASS="$NGINX_API_HEALTH_PROXY_PASS"
  # 入口探活路径按实际被反代的 location 选：现有配置常只有
  # /api/ 反代、没有 /health（/health 落 SPA 静态页），强制探
  # /health 会把上游与绑定明明一致的部署误报失败（2027-01-01
  # xjdash.20kpaym.com 线上）。有 /api/（或 / 全站反代）就探
  # /api/health（后端别名，proxy_pass 带不带 URI 都落到它）；
  # 只有 /health 反代才探 /health；都没有则无入口可探，收尾明示。
  if [ -n "$NGINX_API_PROXY_PASS" ] || [ -n "$NGINX_API_HEALTH_PROXY_PASS" ] \
      || [ -n "$NGINX_ROOT_PROXY_PASS" ]; then
    NGINX_HEALTH_PROBE_PATH="/api/health"
  elif [ -n "$NGINX_HEALTH_PROXY_PASS" ]; then
    NGINX_HEALTH_PROBE_PATH="/health"
  else
    NGINX_HEALTH_PROBE_PATH=""
  fi
  log "选中块反代：/api/=${NGINX_API_PROXY_PASS:-（无）} /health=${NGINX_HEALTH_PROXY_PASS:-（无）} /=${NGINX_ROOT_PROXY_PASS:-（无）}${NGINX_UPSTREAMS:+ upstream{}=$NGINX_UPSTREAMS}；入口探活路径 ${NGINX_HEALTH_PROBE_PATH:-（无反代 location）}"
  if [ -z "$lvl_proxy" ]; then
    NGINX_PROXY_HEADERS_SAFE="unknown"
    if [ "$NGINX_EXISTING" = "user" ]; then
      warn "选中 server 块里没找到 /api/（或 /）的 proxy_pass，无法核查转发头覆写：TRUSTED_PROXY_HEADERS 默认关闭（新配置），登录 IP 将按对端地址判定；API 若经其他反代接入，请确认其覆写 X-Real-IP/X-Forwarded-For 后再在 backend/.env 手工置 1"
    fi
  elif proxy_headers_safe "$lvl_xri" "$lvl_xff"; then
    NGINX_PROXY_HEADERS_SAFE="1"
    log "转发头核查通过：选中块 /api/ 覆写 X-Real-IP=$lvl_xri X-Forwarded-For=$lvl_xff，客户端无法伪造"
  else
    NGINX_PROXY_HEADERS_SAFE="0"
    if [ "$NGINX_EXISTING" = "user" ]; then
      warn "选中 server 块未覆写转发头（X-Real-IP=$lvl_xri X-Forwarded-For=$lvl_xff）：客户端可伪造登录 IP，TRUSTED_PROXY_HEADERS 将关闭（新配置默认 0，存量 .env 为 1 时自动翻转 0 并在收尾明示；命令行显式传 1 可覆盖但风险自担）"
      print_proxy_header_snippet
    fi
  fi
  if [ -n "${NGINX_EFFECTIVE_LOC_ROOTS:-}" ]; then
    warn "选中 server 块 location 内另有 root（$NGINX_EFFECTIVE_LOC_ROOTS）：location root 优先于 server root，若 / 的 location 指向别处页面仍可能不更新，最终生效核对带 Host 头验证会明示"
  fi
  if [ -z "$NGINX_EFFECTIVE_ROOT" ] && [ "$WEB_ROOT_EXPLICIT" != "1" ]; then
    die "选中 Nginx server 块（$NGINX_EFFECTIVE_FILE，server_name ${NGINX_EFFECTIVE_NAMES:-_}）未设置 root 且无 http 级 root，无法确定前端产物落盘目录：给该 server 块加 root 后重跑，或显式传 WEB_ROOT=<目录>（脚本不修改你的 Nginx 配置）"
  fi
  case "$NGINX_EFFECTIVE_ROOT" in
    ""|/*) ;;
    *) [ "$WEB_ROOT_EXPLICIT" = "1" ] || die "选中 Nginx server 块 root 不是绝对路径（$NGINX_EFFECTIVE_ROOT，$NGINX_EFFECTIVE_FILE），无法确定落盘目录：改成绝对路径或显式传 WEB_ROOT=<目录>（脚本不修改你的 Nginx 配置）" ;;
  esac
  if [ "$WEB_ROOT_EXPLICIT" = "1" ]; then
    if [ "$(readlink -m "$WEB_ROOT")" != "$(readlink -m "$NGINX_EFFECTIVE_ROOT")" ]; then
      warn "显式 WEB_ROOT=$WEB_ROOT 与选中 server 块 root=$NGINX_EFFECTIVE_ROOT（$NGINX_EFFECTIVE_FILE）不一致：产物按 WEB_ROOT 落盘，页面可能不更新；不修改你的 Nginx 配置，生效核对不一致默认报错"
    fi
  else
    WEB_ROOT="$NGINX_EFFECTIVE_ROOT"
  fi
  log "尊重现有 Nginx 配置：选中 server 块 $NGINX_EFFECTIVE_FILE（$reason；listen $listens，server_name ${NGINX_EFFECTIVE_NAMES:-_}，root $NGINX_EFFECTIVE_ROOT），前端产物部署到 $WEB_ROOT，不修改 Nginx 指向；生效核对将带 Host: ${NGINX_VERIFY_HOST:-（无）} 请求 $NGINX_EFFECTIVE_SCHEME://$NGINX_VERIFY_ADDR:$NGINX_EFFECTIVE_PORT"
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
# 评审 20270101晚 P1-5：外部库经 localhost 端口转发/sidecar/
# Compose 服务名 mysql 接入时，按 host 猜会误判本机库、装本机
# MySQL 并静默切到空本地库（数据"消失"）。EXTERNAL_DB 显式值
# 最高优先级：命令行 > backend/.env 已存值 > 按 MYSQL_HOST 猜。
# 显式值稍后写回 .env 持久化（猜出来的不写，避免日后改 host
# 被旧猜测锁死）。外部库：不装不启本机 MySQL、不建库建用户。
EXISTING_ENV="$INSTALL_DIR/backend/.env"
existing_env_val() {
  [ -f "$EXISTING_ENV" ] && grep -E "^$1=" "$EXISTING_ENV" | tail -n1 | cut -d= -f2- || true
}
CFG_MYSQL_HOST="${MYSQL_HOST:-$(existing_env_val MYSQL_HOST)}"
EXTERNAL_DB_EXPLICIT=0
EXTERNAL_DB_SOURCE=""
if [ -n "${EXTERNAL_DB:-}" ]; then
  EXTERNAL_DB_EXPLICIT=1; EXTERNAL_DB_SOURCE="命令行显式指定"
elif [ -n "$(existing_env_val EXTERNAL_DB)" ]; then
  EXTERNAL_DB="$(existing_env_val EXTERNAL_DB)"
  EXTERNAL_DB_EXPLICIT=1; EXTERNAL_DB_SOURCE="backend/.env 已存值"
else
  # .env.example 里的 MYSQL_HOST=mysql 是 compose 占位值，不算外部库；
  # 经服务名/localhost 转发接外部库的必须显式传 EXTERNAL_DB=1。
  case "$CFG_MYSQL_HOST" in
    ""|127.0.0.1|localhost|::1|mysql) EXTERNAL_DB=0 ;;
    *) EXTERNAL_DB=1 ;;
  esac
  EXTERNAL_DB_SOURCE="按 MYSQL_HOST=${CFG_MYSQL_HOST:-（空）} 推断"
fi
case "$EXTERNAL_DB" in
  0|1) ;;
  *) die "EXTERNAL_DB 只接受 0 或 1（当前：$EXTERNAL_DB，来源：$EXTERNAL_DB_SOURCE）" ;;
esac
if [ "$EXTERNAL_DB" = "1" ]; then
  [ -n "$CFG_MYSQL_HOST" ] || die "EXTERNAL_DB=1 但未给 MYSQL_HOST：命令行传 MYSQL_HOST=... 或先写进 backend/.env"
  if [ "$CFG_MYSQL_HOST" = "localhost" ]; then
    # mysql 客户端连 localhost 走 unix socket 并忽略端口，端口
    # 转发/sidecar 场景连的是 socket 后的本机库；改 127.0.0.1
    # 强制 TCP 才打到转发端口。应用侧 PyMySQL 同口径。
    log "外部 MySQL 经 localhost 接入：MYSQL_HOST 改记 127.0.0.1 走 TCP（端口转发/sidecar），不用 unix socket"
    CFG_MYSQL_HOST="127.0.0.1"
  fi
  log "数据库模式：外部 MySQL $CFG_MYSQL_HOST（$EXTERNAL_DB_SOURCE；不装不启本机 MySQL、不建库建用户）"
else
  log "数据库模式：本机 MySQL（$EXTERNAL_DB_SOURCE；外部库经 localhost/服务名接入请传 EXTERNAL_DB=1 重跑，否则会切到本机空库）"
fi

# ---------- 后端绑定 / 可信代理网段解析 ----------
# 评审 20270101晚 P1-1：三路启动（start.sh/deploy-ubuntu.sh/
# deploy.sh/compose）统一 BACKEND_BIND_HOST + TRUSTED_PROXY_CIDRS
# 口径。此处先按命令行 > 已有 .env > 回环定初值（回滚拉起旧
# 服务也要用）；detect_existing_nginx 之后再按现有上游 IP 修订
# （见 refine_bind_from_nginx_upstream），最终值写回 .env。
is_ip_addr() { # is_ip_addr VALUE —— v4 四段数字 / v6 含冒号的 hex 串
  case "$1" in
    *:*)
      case "$1" in *[!0-9A-Fa-f.:]*) return 1 ;; *) return 0 ;; esac ;;
    *.*.*.*)
      case "$1" in *[!0-9.]*) return 1 ;; esac
      local IFS=. o
      # shellcheck disable=SC2086
      set -- $1
      [ "$#" -eq 4 ] || return 1
      for o in "$@"; do
        case "$o" in ""|*[!0-9]*) return 1 ;; esac
        [ "$o" -le 255 ] || return 1
      done
      return 0 ;;
    *) return 1 ;;
  esac
}
validate_trusted_cidrs() { # validate_trusted_cidrs VALUE —— 过宽/非法直接 die
  local entry addr prefix old_ifs="$IFS"
  IFS=','
  # shellcheck disable=SC2086
  set -- $1
  IFS="$old_ifs"
  for entry in "$@"; do
    entry="$(printf '%s' "$entry" | tr -d ' \t')"
    [ -n "$entry" ] || continue
    addr="${entry%%/*}"
    is_ip_addr "$addr" || die "TRUSTED_PROXY_CIDRS 条目不合法：$entry（填 CIDR，如 127.0.0.1/32、172.17.0.0/16）"
    case "$entry" in
      */*)
        prefix="${entry##*/}"
        case "$prefix" in ""|*[!0-9]*) die "TRUSTED_PROXY_CIDRS 条目前缀不合法：$entry" ;; esac
        case "$addr" in
          *:*)
            [ "$prefix" -ge 16 ] && [ "$prefix" -le 128 ] \
              || die "TRUSTED_PROXY_CIDRS 条目过宽/不合法：$entry（IPv6 至少 /16；::/0 等于无条件采信转发头）" ;;
          *)
            [ "$prefix" -ge 8 ] && [ "$prefix" -le 32 ] \
              || die "TRUSTED_PROXY_CIDRS 条目过宽/不合法：$entry（IPv4 至少 /8；0.0.0.0/0 等于无条件采信转发头，只填反代实际来源网段）" ;;
        esac ;;
    esac
  done
}
if [ -n "${BACKEND_BIND_HOST:-}" ]; then
  BACKEND_BIND_HOST_RESOLVED="$BACKEND_BIND_HOST"
  BACKEND_BIND_SOURCE="命令行显式指定"
elif [ -n "$(existing_env_val BACKEND_BIND_HOST)" ]; then
  BACKEND_BIND_HOST_RESOLVED="$(existing_env_val BACKEND_BIND_HOST)"
  BACKEND_BIND_SOURCE="backend/.env 已存值"
else
  BACKEND_BIND_HOST_RESOLVED="127.0.0.1"
  BACKEND_BIND_SOURCE="默认回环（待现有 Nginx 上游核查修订）"
fi
is_ip_addr "$BACKEND_BIND_HOST_RESOLVED" \
  || die "BACKEND_BIND_HOST='$BACKEND_BIND_HOST_RESOLVED' 不是 IP 地址（来源：$BACKEND_BIND_SOURCE；填 127.0.0.1 / 内网 IP / 0.0.0.0）"
TRUSTED_PROXY_CIDRS_EXPLICIT=0
if [ -n "${TRUSTED_PROXY_CIDRS:-}" ]; then
  TRUSTED_PROXY_CIDRS_RESOLVED="$TRUSTED_PROXY_CIDRS"
  TRUSTED_PROXY_CIDRS_EXPLICIT=1
elif [ -n "$(existing_env_val TRUSTED_PROXY_CIDRS)" ]; then
  TRUSTED_PROXY_CIDRS_RESOLVED="$(existing_env_val TRUSTED_PROXY_CIDRS)"
  TRUSTED_PROXY_CIDRS_EXPLICIT=1
else
  TRUSTED_PROXY_CIDRS_RESOLVED="127.0.0.1/32,::1/128"
fi
validate_trusted_cidrs "$TRUSTED_PROXY_CIDRS_RESOLVED"
# 探活/反代目标地址：绑全网卡时经回环探，绑具体 IP 时探该 IP
# （绑内网 IP 时 127.0.0.1:5000 无人监听，探回环必然假失败）。
backend_probe_host() {
  case "$BACKEND_BIND_HOST_RESOLVED" in
    0.0.0.0|::|"") printf '127.0.0.1' ;;
    *) printf '%s' "$BACKEND_BIND_HOST_RESOLVED" ;;
  esac
}
backend_probe_url_host() { # IPv6 在 URL/proxy_pass 里须加方括号
  local h
  h="$(backend_probe_host)"
  case "$h" in *:*) printf '[%s]' "$h" ;; *) printf '%s' "$h" ;; esac
}
# 现有 Nginx 上游修订绑定（detect_existing_nginx 之后、停机之前
# 调用）：上游写内网 IP:5000 而后端只绑回环 = 升级即 502（P1-1）。
# 上游地址从选中块主反代 proxy_pass 解析：直写 IP/localhost，或
# 写 upstream 名时查 nginx -T 的 upstream{} server 列表（多个
# 不同 IP 时绑 0.0.0.0 覆盖全部，不逐个猜）。无命令行显式绑定
# 时跟随上游绑（backend/.env 已存值多半是旧脚本写回的，与上游
# 冲突时让位于上游并明示，否则首跑写回 127.0.0.1 就把绑定锁死、
# 上游改内网 IP 后再也对不齐），并把上游 IP/32 并入可信网段
# （同机 Nginx 以该地址为来源对端）；命令行显式绑定与上游冲突
# 时不擅自改，大声警告，入口探活失败会 die，不假成功。
merge_trusted_cidr_for_ip() { # ip —— CIDRS 未显式配置时并入 /32|/128
  local ip="$1"
  case "$ip" in 127.0.0.1|::1|0.0.0.0|::|"") return 0 ;; esac
  if [ "$TRUSTED_PROXY_CIDRS_EXPLICIT" = "1" ]; then
    case ",$TRUSTED_PROXY_CIDRS_RESOLVED," in
      *",$ip/32,"*|*",$ip/128,"*) ;;
      *) warn "TRUSTED_PROXY_CIDRS 已显式配置（$TRUSTED_PROXY_CIDRS_RESOLVED），未自动并入上游 IP $ip：转发头要被采信，Nginx 来源对端须落在该网段内，请自行核对" ;;
    esac
    return 0
  fi
  case ",$TRUSTED_PROXY_CIDRS_RESOLVED," in
    *",$ip/32,"*|*",$ip/128,"*) ;;
    *)
      case "$ip" in
        *:*) TRUSTED_PROXY_CIDRS_RESOLVED="$TRUSTED_PROXY_CIDRS_RESOLVED,$ip/128" ;;
        *) TRUSTED_PROXY_CIDRS_RESOLVED="$TRUSTED_PROXY_CIDRS_RESOLVED,$ip/32" ;;
      esac
      log "可信代理网段并入上游 IP：TRUSTED_PROXY_CIDRS=$TRUSTED_PROXY_CIDRS_RESOLVED（同机 Nginx 来源对端）"
      ;;
  esac
}
# proxy_pass 主机部分 -> 上游 IP 列表（空格分隔）打到 stdout；
# 解析不了（主机名/upstream 未定义/unix socket/变量）返回非 0。
resolve_proxy_upstream_ips() { # proxy_pass 原值
  local up hostport host port entry name addrs addr ahost aport out=""
  up="${1#*://}"
  case "$1" in *unix:*) return 1 ;; esac
  hostport="${up%%/*}"
  case "$hostport" in
    \[*\]:*) host="${hostport%%]*}"; host="${host#[}"; port="${hostport##*:}" ;;
    *:*) host="${hostport%%:*}"; port="${hostport##*:}" ;;
    *) host="$hostport"; port="" ;;
  esac
  case "$port" in ""|5000) ;; *) return 2 ;; esac
  case "$host" in
    localhost) printf '127.0.0.1'; return 0 ;;
  esac
  if is_ip_addr "$host"; then printf '%s' "$host"; return 0; fi
  # upstream 名：查 nginx -T 解析出的 upstream{} server 列表
  local old_ifs="$IFS"
  IFS=';'
  # shellcheck disable=SC2086
  set -- ${NGINX_UPSTREAMS:-}
  IFS="$old_ifs"
  for entry in "$@"; do
    name="${entry%%=*}"; addrs="${entry#*=}"
    [ "$name" = "$host" ] || continue
    IFS=','
    # shellcheck disable=SC2086
    set -- $addrs
    IFS="$old_ifs"
    for addr in "$@"; do
      case "$addr" in
        \[*\]:*) ahost="${addr%%]*}"; ahost="${ahost#[}"; aport="${addr##*:}" ;;
        *:*) ahost="${addr%%:*}"; aport="${addr##*:}" ;;
        *) ahost="$addr"; aport="" ;;
      esac
      case "$aport" in ""|5000) ;; *) continue ;; esac
      [ "$ahost" = "localhost" ] && ahost="127.0.0.1"
      is_ip_addr "$ahost" || continue
      case " $out " in *" $ahost "*) ;; *) out="$out $ahost" ;; esac
    done
    [ -n "$out" ] && { printf '%s' "${out# }"; return 0; }
    return 1
  done
  return 1
}
refine_bind_from_nginx_upstream() {
  # 显式绑具体非回环 IP 时同机 Nginx 来源对端就是该 IP
  merge_trusted_cidr_for_ip "$BACKEND_BIND_HOST_RESOLVED"
  [ -n "${NGINX_PROXY_PASS:-}" ] || return 0
  local ips rc=0 host
  ips="$(resolve_proxy_upstream_ips "$NGINX_PROXY_PASS")" || rc=$?
  if [ "$rc" = "2" ]; then
    warn "现有 Nginx 上游 $NGINX_PROXY_PASS 端口不是 5000：本脚本后端固定监听 5000，入口探活将验证 ${NGINX_HEALTH_PROBE_PATH:-/api/health} 是否通；上游指向别处请自行核对拓扑"
    return 0
  fi
  if [ "$rc" != "0" ] || [ -z "$ips" ]; then
    warn "现有 Nginx 上游 $NGINX_PROXY_PASS 无法解析为本机 IP（主机名/upstream 未定义/unix socket/变量）：无法自动对齐后端绑定，当前绑 $BACKEND_BIND_HOST_RESOLVED（$BACKEND_BIND_SOURCE）；入口探活失败将报错，不假成功"
    return 0
  fi
  # 多个不同上游 IP：单进程只能绑 0.0.0.0 覆盖全部
  case "$ips" in
    *" "*) host="0.0.0.0" ;;
    *) host="$ips" ;;
  esac
  local ip
  for ip in $ips; do merge_trusted_cidr_for_ip "$ip"; done
  # 已覆盖上游（绑同 IP / 全网卡 / 回环对回环）：确认对齐，
  # 来源不再写「待核查修订」误导收尾排查。
  case "$BACKEND_BIND_HOST_RESOLVED" in
    "$host"|0.0.0.0|::)
      case "$BACKEND_BIND_SOURCE" in
        默认回环*) BACKEND_BIND_SOURCE="默认回环（已核与现有 Nginx 上游 $NGINX_PROXY_PASS 一致）" ;;
      esac
      log "后端绑定 $BACKEND_BIND_HOST_RESOLVED（$BACKEND_BIND_SOURCE）与现有 Nginx 上游 $NGINX_PROXY_PASS（$ips:5000）一致"
      return 0 ;;
  esac
  case "$BACKEND_BIND_SOURCE" in
    命令行*)
      warn "后端绑定 $BACKEND_BIND_HOST_RESOLVED（$BACKEND_BIND_SOURCE）与现有 Nginx 上游 $NGINX_PROXY_PASS（$ips:5000）冲突：Nginx 反代将 502。改 BACKEND_BIND_HOST=$host（或 0.0.0.0）重跑，或改 Nginx 上游；入口探活失败将报错退出"
      return 0 ;;
    backend/.env*)
      log "backend/.env 已存绑定 $BACKEND_BIND_HOST_RESOLVED 与现有 Nginx 上游 $NGINX_PROXY_PASS（$ips:5000）冲突：.env 值多半是旧脚本写回的，按上游自动对齐改绑 $host（要硬钉绑定请命令行传 BACKEND_BIND_HOST=$BACKEND_BIND_HOST_RESOLVED）"
      ;;
  esac
  BACKEND_BIND_HOST_RESOLVED="$host"
  BACKEND_BIND_SOURCE="跟随现有 Nginx 上游 $NGINX_PROXY_PASS"
  if [ "$host" = "0.0.0.0" ]; then
    log "现有 Nginx 上游指向多个 IP（$ips:5000）：后端绑 0.0.0.0 覆盖全部（直连亦可达，请防火墙只放行可信网段）"
  else
    log "现有 Nginx 上游指向 $host:5000：后端改绑 $host（只绑该 IP，不放开全网卡；直连 $host:5000 亦可达，请防火墙只放行可信网段）"
  fi
}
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
    --host "$BACKEND_BIND_HOST_RESOLVED" --port 5000 --workers 1 \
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
  # 前端 staging 未切换成功时清掉（已切换时变量已置空，
  # 路径是本脚本 mktemp 的同父目录临时目录）
  if [ -n "${FRONTEND_STAGING_DIR:-}" ] && [ -d "$FRONTEND_STAGING_DIR" ]; then
    case "$(basename "$FRONTEND_STAGING_DIR")" in
      .security-dashboard-frontend-staging.*) rm -rf "$FRONTEND_STAGING_DIR" ;;
    esac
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

# ---------- 无 .git 已有部署拦截（停机前） ----------
# 评审 20270101晚 P1-6：容器拷贝式布局（代码拷进镜像/目录，
# 无 .git）以前仅以 .git 判升级，无 .git 先停旧进程再 clone
# 到非空目录必失败，回滚又假定 venv/secapp 布局拉不回来。
# 在装依赖/停机之前先判：目录非空且无 .git 一律报错退出，
# 旧服务原样运行，给出可执行出路，不带病停机。
if [ -e "$INSTALL_DIR" ] && [ ! -d "$INSTALL_DIR" ]; then
  die "INSTALL_DIR=$INSTALL_DIR 存在但不是目录：换一个安装目录（INSTALL_DIR=...）后重跑，旧服务未动"
fi
if [ -d "$INSTALL_DIR" ] && [ ! -d "$INSTALL_DIR/.git" ] \
    && [ -n "$(ls -A "$INSTALL_DIR" 2>/dev/null)" ]; then
  if [ -f "$INSTALL_DIR/backend/.env" ] || [ -d "$INSTALL_DIR/backend/app" ] \
      || [ -d "$INSTALL_DIR/frontend/dist" ]; then
    die "检测到已有部署但无 .git（容器拷贝式布局）：$INSTALL_DIR。本脚本升级靠 git 拉代码，继续会先停旧进程再 clone 到非空目录必失败，故在停机前拦截，旧服务未动。出路：① 备份 backend/.env 与 backend/data 后把整个目录改名移走，重跑本脚本全新克隆，再把 .env 放回重跑一次走升级路径；② 或换 INSTALL_DIR=新目录 全新部署后迁移 .env/数据；③ 或自行 git init 并配好 origin 后重跑（注意 reset --hard 会覆盖本地改动，先备份）"
  fi
  die "INSTALL_DIR=$INSTALL_DIR 非空且无 .git，clone 必失败：清空/移走该目录，或换 INSTALL_DIR=空目录 后重跑。旧服务未动"
fi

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
# 绑定跟随现有上游（停机前修订，见 refine_bind_from_nginx_upstream）
refine_bind_from_nginx_upstream
log "后端绑定：$BACKEND_BIND_HOST_RESOLVED:5000（$BACKEND_BIND_SOURCE）；TRUSTED_PROXY_CIDRS=$TRUSTED_PROXY_CIDRS_RESOLVED"
# 落盘目标强校验也在停机前做：指错站点/源码目录时旧服务
# 未停就报错，不等迁移完、服务停了才发现不能落盘。
validate_web_root_target
log "前端落盘目标校验通过：$WEB_ROOT（真实路径 $WEB_ROOT_RESOLVED，状态 $WEB_ROOT_STATE）"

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
    warn "脚本隔离配置失败：$1（ALLOW_SCRIPT_ISOLATION_DEGRADED=1，继续部署；脚本隔离不可用将默认拒绝执行；确需先跑存量脚本，部署后在系统设置 → 安全设置开启「降级执行风险确认」，并尽快修复后重跑本脚本）"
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
# 绑定/可信网段有效值写回 .env：start.sh 手工重启、systemd
# EnvironmentFile 与应用配置读到同一口径，不再三路各绑各的。
force_env BACKEND_BIND_HOST "$BACKEND_BIND_HOST_RESOLVED"
force_env TRUSTED_PROXY_CIDRS "$TRUSTED_PROXY_CIDRS_RESOLVED"
# EXTERNAL_DB 只持久化显式值（命令行/.env 已存）：猜出来的模式
# 不落盘，日后改 MYSQL_HOST 仍按新 host 重新判定。
if [ "$EXTERNAL_DB_EXPLICIT" = "1" ]; then
  force_env EXTERNAL_DB "$EXTERNAL_DB"
fi
set_env ENABLE_SCRIPT_EXECUTION "false"
# 脚本隔离严格模式：实测降权成功后缺键补 true（新部署默认严格、
# 存量升级重跑本脚本即转严格）；已有显式 true/false 不覆盖
# （set_env 只补缺失/空值）——显式 false 是回退开关。隔离没配好
# （降级继续部署）绝不写 true，否则脚本全被拒绝；新 .env 从
# .env.example 拷来的 true 不是用户显式值，此时删键回到未设置
# （后端默认拒绝降级，页面风险确认开关可临时放行），下次隔离修好重跑会自动补 true。
if [ "$ISOLATION_OK" = "1" ]; then
  if grep -qE '^SCRIPT_ISOLATION_STRICT=.+' "$ENV_FILE"; then
    log "SCRIPT_ISOLATION_STRICT 已显式配置（$(grep -E '^SCRIPT_ISOLATION_STRICT=' "$ENV_FILE" | tail -n1)），不覆盖"
  else
    set_env SCRIPT_ISOLATION_STRICT "true"
    log "脚本隔离已实测就绪，backend/.env 补 SCRIPT_ISOLATION_STRICT=true（隔离不可用将拒绝执行；回退改 false 后重启后端）"
  fi
else
  warn "脚本隔离未实测就绪：不写 SCRIPT_ISOLATION_STRICT=true，隔离不可用时脚本默认拒绝执行；确需先跑存量脚本，部署后在系统设置 → 安全设置开启「降级执行风险确认」；修复隔离后重跑本脚本自动补齐"
  if [ "$ENV_WAS_NEW" = "1" ]; then
    sed -i '/^SCRIPT_ISOLATION_STRICT=/d' "$ENV_FILE"
  fi
fi
# 代理头信任（评审 P1-1 部署侧 + 20270101晚 P1-2 存量闭环）：
# 不无条件强制 1。脚本自有 Nginx 模板覆写 X-Real-IP/XFF，可
# 置 1；保留现有 Nginx 时按 detect 的覆写核查结果决定。
# 存量 .env 为 1（多为旧脚本强制写的）但核查确认未覆写时
# 自动翻转 0：不翻转等于明知可伪造登录 IP 还留着，只警告
# 已被评审判定未闭环。翻转后判定 IP 变对端地址，收尾明示
# 白名单须含对端；修好 Nginx 覆写后传 =1 重跑恢复。无法
# 核查（无 proxy_pass，API 可能经别处反代）时保留存量值
# 只警告，不凭猜测翻转。命令行显式传 0/1 时以它为准。
if [ -n "${TRUSTED_PROXY_HEADERS:-}" ]; then
  case "$TRUSTED_PROXY_HEADERS" in
    0|1) ;;
    *) die "TRUSTED_PROXY_HEADERS 只接受 0 或 1（当前：$TRUSTED_PROXY_HEADERS）" ;;
  esac
  force_env TRUSTED_PROXY_HEADERS "$TRUSTED_PROXY_HEADERS"
  TRUSTED_PROXY_DECISION="命令行显式指定 $TRUSTED_PROXY_HEADERS"
  if [ "$TRUSTED_PROXY_HEADERS" = "1" ] && [ "$NGINX_PROXY_HEADERS_SAFE" != "1" ] \
      && [ -n "$NGINX_EXISTING" ]; then
    warn "已按命令行置 TRUSTED_PROXY_HEADERS=1，但现有 Nginx 转发头覆写核查未通过（X-Real-IP=${NGINX_PROXY_XRI:-?} X-Forwarded-For=${NGINX_PROXY_XFF:-?}）：客户端可伪造登录 IP 绕过白名单，请按下方片段修 Nginx"
    print_proxy_header_snippet
  fi
else
  if [ -z "$NGINX_EXISTING" ]; then
    TRUSTED_PROXY_COMPUTED="1"
    TRUSTED_PROXY_REASON="脚本自有 Nginx 站点模板覆写转发头"
  elif [ "$NGINX_PROXY_HEADERS_SAFE" = "1" ]; then
    TRUSTED_PROXY_COMPUTED="1"
    TRUSTED_PROXY_REASON="现有 Nginx /api/ 已核查覆写转发头"
  else
    TRUSTED_PROXY_COMPUTED="0"
    TRUSTED_PROXY_REASON="现有 Nginx 未覆写/无法核查转发头，默认关闭信任"
  fi
  if [ "$ENV_WAS_NEW" = "1" ]; then
    force_env TRUSTED_PROXY_HEADERS "$TRUSTED_PROXY_COMPUTED"
    TRUSTED_PROXY_DECISION="新配置置 $TRUSTED_PROXY_COMPUTED（$TRUSTED_PROXY_REASON）"
  elif grep -qE '^TRUSTED_PROXY_HEADERS=.+' "$ENV_FILE"; then
    TRUSTED_PROXY_CURRENT="$(grep -E '^TRUSTED_PROXY_HEADERS=' "$ENV_FILE" | tail -n1 | cut -d= -f2-)"
    if [ "$TRUSTED_PROXY_CURRENT" = "1" ] && [ "$NGINX_PROXY_HEADERS_SAFE" = "0" ]; then
      # 核查确认未覆写：存量 1 可被伪造，自动翻转 0（P1-2）。
      force_env TRUSTED_PROXY_HEADERS "0"
      TRUSTED_PROXY_DECISION="存量 .env 为 1 但现有 Nginx 未覆写转发头，已自动翻转 0（登录 IP 改按对端地址判定，白名单须含对端如 127.0.0.1；修好 Nginx 覆写后传 TRUSTED_PROXY_HEADERS=1 重跑恢复按访客 IP 判定）"
      warn "backend/.env 存量 TRUSTED_PROXY_HEADERS=1，但现有 Nginx 未覆写转发头：客户端可伪造登录 IP 绕过白名单。已自动翻转 0。注意登录判定 IP 变为对端地址，登录白名单若不含对端（如 127.0.0.1）会被拒——先把对端加入白名单，或按下方片段修 Nginx 覆写后传 TRUSTED_PROXY_HEADERS=1 重跑"
      print_proxy_header_snippet
    elif [ "$TRUSTED_PROXY_CURRENT" = "1" ] && [ "$NGINX_PROXY_HEADERS_SAFE" = "unknown" ]; then
      TRUSTED_PROXY_DECISION="保留已有 .env 值 1（无法核查转发头覆写：选中块无 proxy_pass，API 可能经别处反代；请人工确认反代覆写 X-Real-IP/X-Forwarded-For，否则传 TRUSTED_PROXY_HEADERS=0 重跑关闭）"
      warn "backend/.env 现有 TRUSTED_PROXY_HEADERS=1，但无法核查 Nginx 转发头覆写（无 proxy_pass）：保留不翻转，请人工确认反代确实覆写转发头，否则登录 IP 可伪造"
    else
      TRUSTED_PROXY_DECISION="保留已有 .env 值 $TRUSTED_PROXY_CURRENT（核查结论应为 $TRUSTED_PROXY_COMPUTED：$TRUSTED_PROXY_REASON）"
      if [ "$TRUSTED_PROXY_CURRENT" = "0" ] && [ "$TRUSTED_PROXY_COMPUTED" = "1" ]; then
        log "backend/.env 现有 TRUSTED_PROXY_HEADERS=0，保留不翻转（$TRUSTED_PROXY_REASON；登录 IP 将按对端地址判定，白名单需含对端；要开启传 TRUSTED_PROXY_HEADERS=1 重跑）"
      fi
    fi
  else
    set_env TRUSTED_PROXY_HEADERS "$TRUSTED_PROXY_COMPUTED"
    TRUSTED_PROXY_DECISION="缺键补 $TRUSTED_PROXY_COMPUTED（$TRUSTED_PROXY_REASON）"
  fi
fi
log "TRUSTED_PROXY_HEADERS：$TRUSTED_PROXY_DECISION"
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
# COOKIE_SECURE 按入口 scheme 显式写（夜评审 P1-24）：纯 HTTP
# 首装若留 1，浏览器不回传 Secure cookie，登录态不持久而健康
# 检查全绿假成功。新 .env 按 scheme 强制；存量只补缺失不翻转
# 用户显式值，http 入口存量为 1 时大声警告。
case "$PUBLIC_URL" in https://*) COOKIE_SECURE_WANT=1 ;; *) COOKIE_SECURE_WANT=0 ;; esac
[ "${NGINX_EFFECTIVE_SCHEME:-}" = "https" ] && COOKIE_SECURE_WANT=1
if [ "$ENV_WAS_NEW" = "1" ]; then
  force_env COOKIE_SECURE "$COOKIE_SECURE_WANT"
else
  set_env COOKIE_SECURE "$COOKIE_SECURE_WANT"
  if [ "$COOKIE_SECURE_WANT" = "0" ] && grep -qE '^COOKIE_SECURE=(1|true|True)$' "$ENV_FILE"; then
    warn "入口为 HTTP 但 backend/.env COOKIE_SECURE=1：浏览器不会回传 Secure cookie，登录态不持久；纯 HTTP 部署改 0 后重启，对外 HTTPS 则传 PUBLIC_URL=https://<域名> 重跑"
  fi
fi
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

# 首装判定查询失败绝不吞成 0（深夜评审 P1-34）：查不到就按
# 空库走会半恢复库抢占建管理员/跳过备份。失败/非数字直接
# die（set -e 下赋值子 shell 失败即退出），先修连接/权限。
db_count() { # $1=SQL $2=说明；stdout 只出数字
  local out
  if ! out="$(mysql_exec -N -e "$1")"; then
    die "首装判定查询失败（$2，mysql 报错见上）：无法确认库是否为空，不按空库继续（防半恢复库抢占建管理员/跳过备份）；修好连接/权限后重跑"
  fi
  case "$out" in
    ''|*[!0-9]*) die "首装判定查询返回异常（$2：$out）：不按空库继续，核对数据库后重跑" ;;
  esac
  printf '%s' "$out"
}
USER_TABLE_EXISTS="$(db_count \
  "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='$DB_NAME' AND table_name='users';" \
  "users 表存在性")"
if [ "$USER_TABLE_EXISTS" = "1" ]; then
  USER_COUNT="$(db_count "SELECT COUNT(*) FROM users;" "users 行数")"
else
  USER_COUNT=0
fi

# 首装判定（夜评审 P1-28 + 深夜评审 P1-34）：users 为空不等于
# 首装。半恢复库（users 空但业务表有数据）必须走备份+迁移、
# 且不建初始 admin 抢占。清单覆盖全部模型表（表名以
# backend/app/models 的 __tablename__ 为准，system_config 单数，
# 旧清单表名写错永远查不到）；表不存在按 0，查询
# 失败 die 不吞。判定在初始化 SQL/迁移之前，种子行尚未写入，
# 故 system_config/role_permissions 有行即存量数据。
BIZ_ROWS=0
for t in addresses address_domains address_domain_daily alerts \
    domain_assets blocklist block_batch_jobs system_config \
    count_watermarks custom_metrics rule_execution_logs \
    ingest_endpoints ingest_logs ingest_senders inspection_reports \
    rule_metric_states notification_outbox operation_logs \
    remote_executions remote_hosts role_permissions rules \
    scheduled_report_runs scripts script_run_logs login_logs \
    user_sessions whitelist_entries; do
  n="$(db_count "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='$DB_NAME' AND table_name='$t';" "$t 表存在性")"
  if [ "$n" = "1" ]; then
    c="$(db_count "SELECT COUNT(*) FROM \`$t\`;" "$t 行数")"
    BIZ_ROWS=$((BIZ_ROWS + c))
  fi
done
if [ "$USER_COUNT" = "0" ] && [ "$BIZ_ROWS" = "0" ]; then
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
  if [ "$USER_COUNT" = "0" ]; then
    warn "users 为空但业务表已有 $BIZ_ROWS 行（半恢复/异常库）：按已有部署备份+迁移，不创建初始管理员；恢复账号后人工核对"
  fi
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
# 落盘：强校验（停机前已验、此处复验）+ 同父目录 staging
# + rename 原子切换 + 旧目录整目录备份。目标可能是用户
# 现有 root（如 frontend/dist 本身，与构建产物同目录时
# 先拷 staging 再切换，不会把源产物删掉）。
deploy_frontend_atomic

# ---------- Nginx ----------
if [ -n "$NGINX_EXISTING" ] && { [ "$NGINX_EXISTING" != "own" ] || [ -n "${NGINX_OWN_CUSTOM:-}" ]; }; then
  # 已有配置监听该端口：尊重现有配置，不写站点文件、不改
  # root、不删默认站点；产物已部署到生效 root（见检测日志）。
  # 自有站点被 certbot/TLS/自定义改过同理（P1-32）：重写模板
  # 会抹 TLS/证书，绝不重写，跟随生效 root/端口/scheme。
  if [ -n "${NGINX_OWN_CUSTOM:-}" ]; then
    warn "自有站点文件 $NGINX_OWN_CUSTOM 已含 TLS/自定义配置（多半 certbot 或人工改过）：不按模板重写、不改指向，产物已落生效 root $WEB_ROOT；HTTP_PORT 改端口对该文件不生效，要改请手工改该文件后 nginx -t && nginx -s reload"
  fi
  log "保留现有 Nginx 配置（生效 $NGINX_EFFECTIVE_SCHEME://$NGINX_VERIFY_ADDR:$NGINX_EFFECTIVE_PORT，Host ${NGINX_VERIFY_HOST:-（无）}，root $WEB_ROOT），不修改指向"
  if [ "$NGINX_EXISTING" != "unknown" ]; then
    nginx -t >/dev/null || die "现有 Nginx 配置校验未通过（nginx -t 报错）：不修改你的配置，先修配置后重跑"
  fi
  [ "$HAS_SYSTEMD" = "1" ] && systemctl enable nginx >/dev/null 2>&1 || true
else
# 自有站点：生效核对打本机 HTTP_PORT（模板覆写转发头，
# server_name 用目标域名或 _）
# 自有站点每次按模板重写（夜评审 P1-25，改 HTTP_PORT 生效）；
# 未显式传 HTTP_PORT 时沿用现有自有站点端口，不擅自挪端口。
if [ "$NGINX_EXISTING" = "own" ] && [ "$HTTP_PORT_EXPLICIT" != "1" ] && [ -n "${NGINX_EFFECTIVE_PORT:-}" ]; then
  HTTP_PORT="$NGINX_EFFECTIVE_PORT"
fi
NGINX_EFFECTIVE_PORT="$HTTP_PORT"
NGINX_EFFECTIVE_SCHEME="http"
NGINX_VERIFY_ADDR="127.0.0.1"
NGINX_VERIFY_HOST="${TARGET_HOST:-}"
NGINX_PROXY_HEADERS_SAFE="1"
NGINX_API_PROXY_PASS="http://$(backend_probe_url_host):5000/api/"
NGINX_HEALTH_PROXY_PASS="http://$(backend_probe_url_host):5000/health"
NGINX_HEALTH_PROBE_PATH="/api/health"
log "配置 Nginx（端口 $HTTP_PORT，server_name ${TARGET_HOST:-_}）"
# 重写前备份自有站点（P1-32）：模板校验失败回滚备份，不留
# 坏配置；备份在 sites-available 不被 include，保留最近 5 份。
OWN_SITE_FILE="/etc/nginx/sites-available/security-dashboard"
OWN_SITE_BACKUP=""
if [ -f "$OWN_SITE_FILE" ]; then
  OWN_SITE_BACKUP="$OWN_SITE_FILE.bak-$(date +%Y%m%d-%H%M%S)"
  cp -a "$OWN_SITE_FILE" "$OWN_SITE_BACKUP"
  log "自有站点重写前已备份：$OWN_SITE_BACKUP"
  ls -1t "$OWN_SITE_FILE".bak-* 2>/dev/null | tail -n +6 \
    | while IFS= read -r old_bak; do rm -f -- "$old_bak"; done || true
fi
cat > /etc/nginx/sites-available/security-dashboard <<EOF
server {
    listen ${HTTP_PORT};
    server_name ${TARGET_HOST:-_};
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
        proxy_pass http://$(backend_probe_url_host):5000/health;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
    }

    location /api/ {
        proxy_pass http://$(backend_probe_url_host):5000/api/;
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
        proxy_pass http://$(backend_probe_url_host):5000/metrics;
        proxy_set_header Host \$host;
    }
}
EOF
ln -sf /etc/nginx/sites-available/security-dashboard /etc/nginx/sites-enabled/security-dashboard
if ! nginx -t >/dev/null; then
  if [ -n "${OWN_SITE_BACKUP:-}" ] && [ -f "$OWN_SITE_BACKUP" ]; then
    cp -a "$OWN_SITE_BACKUP" "$OWN_SITE_FILE"
    warn "自有站点模板 nginx -t 校验失败，已回滚备份 $OWN_SITE_BACKUP（旧配置未生效变更）"
  fi
  die "自有 Nginx 站点模板校验失败（nginx -t 报错见上）：已回滚/未启用新模板，先修配置后重跑，不要当部署成功"
fi
rm -f /etc/nginx/sites-enabled/default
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
ExecStart=${INSTALL_DIR}/backend/venv/bin/uvicorn app.main:app --host ${BACKEND_BIND_HOST_RESOLVED} --port 5000 --workers 1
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
# 先起后端/调度器再 reload Nginx（夜评审 P1-26）：Nginx 故障
# 不连带后端不启动；Nginx 失败先警告，收尾入口探活仍会 die
# 明示（除非 ALLOW_NGINX_ROOT_CONFLICT=1），不假成功。
if [ "$HAS_SYSTEMD" = "1" ]; then
  systemctl restart sec-backend sec-scheduler
  systemctl restart nginx || warn "Nginx restart 失败（后端已启动）：查 systemctl status nginx / nginx -t，入口探活将明示"
else
  stop_old_app_processes
  start_app_direct
  nginx -s reload 2>/dev/null 9>&- || nginx 9>&- || warn "Nginx reload/启动失败（后端已启动）：查 nginx -t，入口探活将明示"
fi
# 健康检查先直连后端实际绑定地址（绑内网 IP 时探回环必假失败），
# 再经 Nginx 入口核 /health + 静态产物：入口不通默认 die 不假绿
# （评审 20270101晚 P1-1，静态页通但 /api/ 502 以前报成功）；
# 入口不在本机（Cloudflare/自有反代）时 ALLOW_NGINX_ROOT_CONFLICT=1
# 放行并大声警告。
BACKEND_PROBE_URL_HOST="$(backend_probe_url_host)"
HEALTHY=0
LAST_HEALTH=""
HEALTH_PID=""
HEALTH_STARTED=""
HEALTH_VERSION=""
for i in $(seq 1 45); do
  LAST_HEALTH="$(curl -fsS -m 3 "http://$BACKEND_PROBE_URL_HOST:5000/health" 2>/dev/null || true)"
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
  log "后端直连 http://$BACKEND_PROBE_URL_HOST:5000/health（绑 $BACKEND_BIND_HOST_RESOLVED，$BACKEND_BIND_SOURCE）最后一次响应：${LAST_HEALTH:-（无响应）}"
  log "若响应 healthy 但 pid/started_at 是旧进程（更新前 PID:$OLD_APP_PIDS，本轮拉起时刻 $SERVICE_START_EPOCH），说明旧进程未停干净占着 5000 端口，新进程起不来——先停旧进程再重跑，不要当部署成功。"
  if [ "$HAS_SYSTEMD" = "1" ]; then
    die "健康检查未通过（后端直连），查看日志：journalctl -u sec-backend -n 100"
  else
    die "健康检查未通过（后端直连），查看日志：tail -n 100 $INSTALL_DIR/backend/data/sec-backend.log"
  fi
fi
log "后端健康检查通过（直连 $BACKEND_PROBE_URL_HOST:5000，绑 $BACKEND_BIND_HOST_RESOLVED，version=${HEALTH_VERSION:-?} pid=$HEALTH_PID started_at=$HEALTH_STARTED）"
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
# Nginx 入口核对必须打到选中 server 块：带 Host 头（https
# 还要 SNI）请求生效端口，--resolve 把域名指到本机监听
# 地址，避免多域名时 default_server 抢答验错站点（P1-25）。
NGINX_VERIFY_PORT="${NGINX_EFFECTIVE_PORT:-$HTTP_PORT}"
NGINX_VERIFY_SCHEME="${NGINX_EFFECTIVE_SCHEME:-http}"
declare -a NGINX_CURL_ARGS=(-sS -m 5)
if [ "$NGINX_VERIFY_SCHEME" = "https" ]; then
  # 回源/自签证书不验链：这里验的是本机块返回的产物哈希
  NGINX_CURL_ARGS+=(-k)
fi
if [ -n "${NGINX_VERIFY_HOST:-}" ]; then
  NGINX_CURL_ARGS+=(--resolve "${NGINX_VERIFY_HOST}:${NGINX_VERIFY_PORT}:${NGINX_VERIFY_ADDR}"
                    -H "Host: ${NGINX_VERIFY_HOST}")
  NGINX_VERIFY_BASE="${NGINX_VERIFY_SCHEME}://${NGINX_VERIFY_HOST}:${NGINX_VERIFY_PORT}"
else
  NGINX_VERIFY_BASE="${NGINX_VERIFY_SCHEME}://${NGINX_VERIFY_ADDR}:${NGINX_VERIFY_PORT}"
fi
# 入口探活打实际被反代的路径（detect 按 nginx -T 选中块判定）：
# 只有 /api/ 反代探 /api/health，只有 /health 反代探 /health。
# 主路径不通时若另一条也被反代，再试另一条（/health 上游可能
# 是旧地址，/api/ 通就证明页面 API 链路通）。两条都不通才 die，
# 并带 HTTP 码与响应摘要区分 502（上游不通）/404/200 静态页
# （路径未反代）。入口不在本机时 ALLOW_NGINX_ROOT_CONFLICT=1 放行。
[ -n "${NGINX_HEALTH_PROBE_PATH:-}" ] || NGINX_HEALTH_PROBE_PATH="/api/health"
NGINX_PROBE_OK=0
NGINX_PROBE_DETAIL=""
PROBE_PATHS="$NGINX_HEALTH_PROBE_PATH"
# 有 /api/ 反代时只认 /api/health（夜评审 P1-27）：/health 通
# 证明不了 /api/ 路由（URI 改写型上游真实 API 全 404）。
if [ -z "${NGINX_API_PROXY_PASS:-}" ]; then PROBE_PATHS="$PROBE_PATHS /api/health /health"; fi
for probe_path in $PROBE_PATHS; do
  case " $NGINX_PROBE_DETAIL " in *" $probe_path "*) continue ;; esac
  # 只试被反代的路径（自有站点模板两者都有）；无反代信息时
  # （入口不在本机/未知配置）两条都试，失败按逃生阀口径处理
  if [ -n "${NGINX_EFFECTIVE_FILE:-}" ] && [ "$NGINX_EXISTING" != "unknown" ]; then
    case "$probe_path" in
      /api/health)
        [ -n "${NGINX_API_PROXY_PASS:-}${NGINX_API_HEALTH_PROXY_PASS:-}${NGINX_ROOT_PROXY_PASS:-}" ] || continue ;;
      /health)
        [ -n "${NGINX_HEALTH_PROXY_PASS:-}${NGINX_ROOT_PROXY_PASS:-}" ] || continue ;;
    esac
  fi
  probe_tmp="$(mktemp)"
  probe_code="$(curl "${NGINX_CURL_ARGS[@]}" -o "$probe_tmp" -w '%{http_code}' \
    "$NGINX_VERIFY_BASE$probe_path" 2>/dev/null || echo 000)"
  probe_body="$(head -c 200 "$probe_tmp" 2>/dev/null | tr '\n' ' ')"
  rm -f "$probe_tmp"
  NGINX_PROBE_DETAIL="$NGINX_PROBE_DETAIL $probe_path -> HTTP $probe_code ${probe_body:+($probe_body)};"
  probe_pid="$(printf '%s' "$probe_body" | sed -n 's/.*"pid":[[:space:]]*\([0-9][0-9]*\).*/\1/p')"
  if [ "$probe_code" = "200" ] \
      && printf '%s' "$probe_body" | grep -Eq '"status":[[:space:]]*"healthy"' \
      && printf '%s' "$probe_body" | grep -Eq '"database":[[:space:]]*"ok"' \
      && [ -n "$probe_pid" ] && [ "$probe_pid" = "$HEALTH_PID" ]; then
    NGINX_PROBE_OK=1
    NGINX_HEALTH_PROBE_PATH="$probe_path"
    break
  fi
done
if [ "$NGINX_PROBE_OK" != "1" ]; then
  if [ "${ALLOW_NGINX_ROOT_CONFLICT:-0}" = "1" ]; then
    warn "Nginx 入口探活未通（$NGINX_VERIFY_BASE，Host: ${NGINX_VERIFY_HOST:-（无）}；$NGINX_PROBE_DETAIL 后端直连正常，绑 $BACKEND_BIND_HOST_RESOLVED:5000）。已按 ALLOW_NGINX_ROOT_CONFLICT=1 放行；页面 API 若 502，查 Nginx 上游 ${NGINX_PROXY_PASS:-（未识别）} 与后端绑定是否一致"
  else
    die "Nginx 入口探活未通（$NGINX_VERIFY_BASE，Host: ${NGINX_VERIFY_HOST:-（无）}；$NGINX_PROBE_DETAIL 后端直连正常，绑 $BACKEND_BIND_HOST_RESOLVED:5000，$BACKEND_BIND_SOURCE）：502 多半上游 ${NGINX_PROXY_PASS:-（未识别）} 与后端绑定不一致或 Nginx 未启动，404/200 静态页多半该路径未反代。脚本不修改你的 Nginx 配置；核对上游指向后端绑定地址（或传 BACKEND_BIND_HOST=<上游 IP> 重跑）后重试，入口不在本机时传 ALLOW_NGINX_ROOT_CONFLICT=1。不要当部署成功"
  fi
else
  log "Nginx 入口健康核对通过（$NGINX_VERIFY_BASE$NGINX_HEALTH_PROBE_PATH healthy+database ok）"
fi
# 真实 API 探活（深夜评审 P1-33）：health 通证明不了页面 API
# 通——proxy_pass 带 URI 改写（/api/health→/health 通、
# /api/auth/me→/auth/me 全 404）或只有 =/api/health 一条
# location 时旧探活全绿。未登录 GET /api/auth/me 必须回后端
# 401 {"detail":"Not authenticated"}（nginx basic auth 的 401
# 是 HTML、SPA 兜底是 200、改写错位是 404，都不算通）。
# 只有 /health 反代、无任何 /api 反代的存量配置不强制（页面
# API 可能走别的入口），但明示未验。
NGINX_API_PROBE_NEEDED=0
if [ -n "${NGINX_API_PROXY_PASS:-}${NGINX_API_HEALTH_PROXY_PASS:-}${NGINX_ROOT_PROXY_PASS:-}" ] \
    || [ "${NGINX_EXISTING:-}" = "own" ] || [ -z "${NGINX_EFFECTIVE_FILE:-}" ]; then
  NGINX_API_PROBE_NEEDED=1
fi
if [ "$NGINX_API_PROBE_NEEDED" = "1" ]; then
  api_probe_tmp="$(mktemp)"
  api_probe_code="$(curl "${NGINX_CURL_ARGS[@]}" -o "$api_probe_tmp" -w '%{http_code}' \
    "$NGINX_VERIFY_BASE/api/auth/me" 2>/dev/null || echo 000)"
  api_probe_body="$(head -c 200 "$api_probe_tmp" 2>/dev/null | tr '\n' ' ')"
  rm -f "$api_probe_tmp"
  if [ "$api_probe_code" = "401" ] \
      && printf '%s' "$api_probe_body" | grep -q 'Not authenticated'; then
    log "Nginx 真实 API 核对通过（$NGINX_VERIFY_BASE/api/auth/me 未登录回后端 401，/api/ 路由真实通）"
  elif [ "${ALLOW_NGINX_ROOT_CONFLICT:-0}" = "1" ]; then
    warn "Nginx 真实 API 核对未通过：GET $NGINX_VERIFY_BASE/api/auth/me（Host: ${NGINX_VERIFY_HOST:-（无）}）回 HTTP $api_probe_code ${api_probe_body:+($api_probe_body)}，期望后端 401 Not authenticated。已按 ALLOW_NGINX_ROOT_CONFLICT=1 放行；页面 API 多半不通，查 location /api/ 的 proxy_pass 是否带 URI 改写/只有 =/api/health"
  else
    die "Nginx 真实 API 核对未通过：GET $NGINX_VERIFY_BASE/api/auth/me（Host: ${NGINX_VERIFY_HOST:-（无）}）回 HTTP $api_probe_code ${api_probe_body:+($api_probe_body)}，期望后端 401 Not authenticated。health 通但真实 API 不通多半 proxy_pass 带 URI 改写（/api/ 被剥掉）或只有 =/api/health 一条 location；脚本不修改你的 Nginx 配置，location /api/ 应 proxy_pass 到后端 /api/（或不带 URI 全路径转发）。入口不在本机时传 ALLOW_NGINX_ROOT_CONFLICT=1。不要当部署成功"
  fi
else
  warn "选中 server 块只有 /health 反代、无 /api/ 反代：真实 API（/api/auth/me）未经入口核对，页面 API 若走该入口将不通，请自行核对"
fi
# 静态产物生效核对：经选中块抓 index.html 与落盘新哈希比对。
# 不一致/不通说明实际生效 root 不是落盘目录（多域名选错块、
# location root 抢答、中间层缓存旧版）——默认报错不假成功，
# 入口不在本机时显式 ALLOW_NGINX_ROOT_CONFLICT=1 放行。
NGINX_INDEX_TMP="$(mktemp)"
NGINX_HTTP_CODE="$(curl "${NGINX_CURL_ARGS[@]}" -o "$NGINX_INDEX_TMP" -w '%{http_code}' "$NGINX_VERIFY_BASE/index.html?deploy_check=$(date +%s)" 2>/dev/null || echo 000)"
NGINX_INDEX_SHA="$(sha256sum "$NGINX_INDEX_TMP" | cut -d' ' -f1)"
rm -f "$NGINX_INDEX_TMP"
if [ "$NGINX_HTTP_CODE" = "200" ] && [ -n "${FRONTEND_INDEX_SHA:-}" ] && [ "$NGINX_INDEX_SHA" = "$FRONTEND_INDEX_SHA" ]; then
  log "前端产物生效核对通过（$NGINX_VERIFY_BASE Host: ${NGINX_VERIFY_HOST:-（无）} 返回 index.html sha256=${NGINX_INDEX_SHA:0:12}，与落盘 $WEB_ROOT_RESOLVED 一致）"
else
  NGINX_VERIFY_DETAIL="请求 $NGINX_VERIFY_BASE/index.html（Host: ${NGINX_VERIFY_HOST:-（无）}）返回 HTTP $NGINX_HTTP_CODE，index.html sha256=${NGINX_INDEX_SHA:0:12}，落盘 $WEB_ROOT_RESOLVED sha256=${FRONTEND_INDEX_SHA:0:12}"
  case "$NGINX_HTTP_CODE" in
    301|302|307|308)
      NGINX_VERIFY_DETAIL="$NGINX_VERIFY_DETAIL；入口在跳转（多半 80 跳 https），请传 PUBLIC_URL=https://<域名> 或 SERVER_NAME=<域名> 让脚本匹配 443 块" ;;
  esac
  if [ "${ALLOW_NGINX_ROOT_CONFLICT:-0}" = "1" ]; then
    warn "前端产物生效核对未通过：$NGINX_VERIFY_DETAIL。已按 ALLOW_NGINX_ROOT_CONFLICT=1 放行；页面仍是旧版时查 nginx -T 选中块 root/location root 与缓存"
  else
    die "前端产物未生效：$NGINX_VERIFY_DETAIL。实际生效的 Nginx root 不是落盘目录（多域名选错块/location root 抢答/中间层缓存旧版），或入口不在本机。脚本不修改你的 Nginx 配置；核对 nginx -T 的 server_name/root 后传 PUBLIC_URL/SERVER_NAME 重跑，入口不在本机时传 ALLOW_NGINX_ROOT_CONFLICT=1。不要当部署成功"
  fi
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
    curl http://$(backend_probe_url_host):5000/health  # 后端健康检查（绑 $BACKEND_BIND_HOST_RESOLVED）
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
      不会被覆盖，是回退开关（显式确认降级风险，改完重启后端）；隔离不可用默认拒绝，页面「降级执行风险确认」开关可即时放行（审计）。
    - 后端绑定：$BACKEND_BIND_HOST_RESOLVED:5000（$BACKEND_BIND_SOURCE）；
      TRUSTED_PROXY_CIDRS=$TRUSTED_PROXY_CIDRS_RESOLVED；
      数据库模式：$([ "$EXTERNAL_DB" = "1" ] && echo "外部 MySQL $CFG_MYSQL_HOST" || echo "本机 MySQL")（$EXTERNAL_DB_SOURCE）。
    - TRUSTED_PROXY_HEADERS：${TRUSTED_PROXY_DECISION}。现有 Nginx
      未覆写转发头时不要手工置 1（登录 IP 可伪造绕过白名单），
      先在 location /api/ 加 proxy_set_header X-Real-IP \$remote_addr;
      与 X-Forwarded-For \$remote_addr; 再重跑本脚本。
    - 自动封堵（Cloudflare/GCP）默认关闭；配置与开启在系统设置 → 安全设置，
      凭据在页面填（加密落库），开启前先把平台出口 IP 加进封堵白名单。
    - ES_PASSWORD 若为占位值，填真实值后重启后端（重跑本脚本即可）。
    - 对外提供 HTTPS 时，在 Nginx 前加证书并把 backend/.env 的 COOKIE_SECURE 置 1。
EOF
