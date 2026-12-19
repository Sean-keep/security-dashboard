#!/usr/bin/env bash
# Security Dashboard — Ubuntu 服务器一键部署脚本
#
# 适用：Ubuntu 22.04 / 24.04（x86_64 / arm64），全新服务器或已有部署的升级。
# 方式：Docker Compose 起 mysql + backend + frontend 三个容器（调度器在
#       backend 容器内并行启动），MySQL 不对宿主机开放端口。
#
# 用法（在服务器上以 root 或 sudo 运行）：
#   sudo bash deploy-ubuntu.sh                 # 全新部署 / 升级到最新 main
#   sudo HTTP_PORT=8880 bash deploy-ubuntu.sh  # 前端改走 8880 端口
#   sudo ES_HOST=10.0.0.5 ES_PASSWORD=xxx bash deploy-ubuntu.sh
#
# 可选环境变量：
#   INSTALL_DIR    安装目录（默认 /opt/security-dashboard）
#   REPO_URL       仓库地址（默认 https://github.com/Sean-keep/security-dashboard.git）
#   BRANCH         部署分支（默认 main）
#   HTTP_PORT      前端对外端口（默认 80）
#   PUBLIC_URL     对外访问地址，如 https://sec.example.com（用于 ALLOWED_ORIGINS；
#                  不填则按本机 IP 生成 http://<IP>）
#   ES_HOST/ES_PORT/ES_SCHEME/ES_USER/ES_PASSWORD/ES_INDEX
#                  Elasticsearch 连接信息；不填 ES_PASSWORD 时生成占位值，
#                  之后在系统设置页或 .env 里改成真实值再重启 backend。
#   ENABLE_UFW     1 = 自动放行 SSH 与 HTTP_PORT（默认 0，不动防火墙）
#
# 幂等性：
#   - .env 已存在时不覆盖，只补齐缺失的必填密钥；
#   - 数据库已有用户时不跑初始化 SQL，只备份后跑幂等迁移；
#   - 重复运行 = 拉最新代码 + 重建镜像 + 迁移 + 健康检查。
set -euo pipefail

INSTALL_DIR="${INSTALL_DIR:-/opt/security-dashboard}"
REPO_URL="${REPO_URL:-https://github.com/Sean-keep/security-dashboard.git}"
BRANCH="${BRANCH:-main}"
HTTP_PORT="${HTTP_PORT:-80}"
ENABLE_UFW="${ENABLE_UFW:-0}"

log()  { printf '\n==> %s\n' "$*"; }
warn() { printf '⚠️  %s\n' "$*" >&2; }
die()  { printf '❌ %s\n' "$*" >&2; exit 1; }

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

# ---------- 安装基础工具与 Docker ----------
export DEBIAN_FRONTEND=noninteractive
log "安装基础工具（git / curl / openssl / ca-certificates）"
apt-get update -qq
apt-get install -y -qq git curl openssl ca-certificates >/dev/null

if ! command -v docker >/dev/null 2>&1; then
  log "安装 Docker（官方脚本）"
  curl -fsSL https://get.docker.com | sh
fi
systemctl enable --now docker >/dev/null 2>&1 || true
docker compose version >/dev/null 2>&1 || die "docker compose 插件不可用，请检查 Docker 安装"
log "Docker 就绪：$(docker --version)"

# ---------- 拉取 / 更新代码 ----------
if [ -d "$INSTALL_DIR/.git" ]; then
  log "更新代码：$INSTALL_DIR（分支 $BRANCH）"
  git -C "$INSTALL_DIR" fetch --depth 1 origin "$BRANCH"
  git -C "$INSTALL_DIR" checkout -q "$BRANCH"
  git -C "$INSTALL_DIR" reset --hard -q "origin/$BRANCH"
else
  log "克隆代码到 $INSTALL_DIR（分支 $BRANCH）"
  mkdir -p "$(dirname "$INSTALL_DIR")"
  git clone --depth 1 --branch "$BRANCH" "$REPO_URL" "$INSTALL_DIR"
fi
cd "$INSTALL_DIR"

# ---------- 生成 / 补齐 .env ----------
gen() { openssl rand -hex "${1:-32}"; }
set_env() { # set_env KEY VALUE —— 仅当 .env 里该键缺失或为空时写入
  local key="$1" val="$2"
  if grep -qE "^${key}=.+" .env; then return 0; fi
  if grep -qE "^${key}=" .env; then
    sed -i "s|^${key}=.*|${key}=${val}|" .env
  else
    printf '%s=%s\n' "$key" "$val" >> .env
  fi
}

if [ ! -f .env ]; then
  log "生成 .env（密钥随机生成，请妥善备份）"
  cp .env.example .env
fi
chmod 600 .env
set_env SECRET_KEY "$(gen 32)"
set_env JWT_SECRET_KEY "$(gen 32)"
set_env SECRET_ENCRYPTION_KEY "$(gen 32)"
set_env MYSQL_ROOT_PASSWORD "$(gen 16)"
set_env MYSQL_PASSWORD "$(gen 16)"
set_env MYSQL_HOST "mysql"
set_env USE_SQLITE "0"
set_env ALLOW_INSECURE_DEFAULTS "0"
set_env ENABLE_SCRIPT_EXECUTION "false"
set_env TRUSTED_PROXY_HEADERS "1"
if [ -n "${ES_PASSWORD:-}" ]; then
  set_env ES_PASSWORD "$ES_PASSWORD"
else
  if ! grep -qE '^ES_PASSWORD=.+' .env; then
    warn "未提供 ES_PASSWORD，先生成占位值；ES 相关功能需在 .env 填真实密码后重启 backend"
  fi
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

# 前端端口：80 时用 compose 默认；否则生成 override
if [ "$HTTP_PORT" != "80" ]; then
  cat > docker-compose.override.yml <<EOF
services:
  frontend:
    ports: !override
      - "${HTTP_PORT}:80"
EOF
  log "前端端口：$HTTP_PORT（docker-compose.override.yml）"
fi

# ---------- 防火墙（可选） ----------
if [ "$ENABLE_UFW" = "1" ]; then
  log "配置 ufw：放行 SSH 与 $HTTP_PORT"
  apt-get install -y -qq ufw >/dev/null
  ufw allow OpenSSH >/dev/null
  ufw allow "${HTTP_PORT}/tcp" >/dev/null
  ufw --force enable >/dev/null
fi

# ---------- 启动容器栈 ----------
log "构建并启动容器（mysql + backend + frontend），首次构建需要几分钟…"
docker compose up -d --build

log "等待 MySQL 健康…"
for _ in $(seq 1 60); do
  state="$(docker inspect -f '{{.State.Health.Status}}' sec-mysql 2>/dev/null || echo starting)"
  [ "$state" = "healthy" ] && break
  sleep 2
done
[ "$(docker inspect -f '{{.State.Health.Status}}' sec-mysql 2>/dev/null)" = "healthy" ] \
  || die "MySQL 未在 120 秒内健康，查看日志：docker compose logs mysql"

# 读 .env 里的数据库凭据（只取需要的键，不 source 整个文件）
env_val() { grep -E "^$1=" .env | tail -n1 | cut -d= -f2-; }
DB_NAME="$(env_val MYSQL_DATABASE)"; DB_NAME="${DB_NAME:-security_dashboard}"
DB_USER="$(env_val MYSQL_USER)";     DB_USER="${DB_USER:-secapp}"
DB_PASS="$(env_val MYSQL_PASSWORD)"

mysql_exec() { # mysql_exec < sql文件；或 mysql_exec -e "SQL"
  docker compose exec -T -e MYSQL_PWD="$DB_PASS" mysql \
    mysql -u"$DB_USER" "$DB_NAME" "$@"
}

USER_COUNT="$(mysql_exec -N -e \
  "SELECT COUNT(*) FROM information_schema.tables
    WHERE table_schema='$DB_NAME' AND table_name='users';" 2>/dev/null || echo 0)"
if [ "$USER_COUNT" = "1" ]; then
  USER_COUNT="$(mysql_exec -N -e "SELECT COUNT(*) FROM users;" 2>/dev/null || echo 0)"
else
  USER_COUNT=0
fi

if [ "$USER_COUNT" = "0" ]; then
  log "首次部署：初始化数据库（建表 + 默认管理员）"
  mysql_exec < docs/mysql_init_dashboard.sql
  FIRST_INSTALL=1
else
  FIRST_INSTALL=0
  log "已有部署：先备份数据库，再跑幂等迁移"
  mkdir -p backups
  BACKUP="backups/${DB_NAME}-$(date +%Y%m%d-%H%M%S).sql"
  docker compose exec -T -e MYSQL_PWD="$DB_PASS" mysql \
    mysqldump -u"$DB_USER" --single-transaction "$DB_NAME" > "$BACKUP"
  log "备份完成：$INSTALL_DIR/$BACKUP"
  for f in backend/migrations/*.sql; do
    echo "--- $f"
    mysql_exec < "$f"
  done
fi

# 重启 backend 让它在迁移后的表结构上启动（调度器随 backend 一起起）
log "重启 backend 并等待健康检查…"
docker compose restart backend >/dev/null
HEALTHY=0
for _ in $(seq 1 45); do
  if curl -fsS "http://127.0.0.1:${HTTP_PORT}/health" 2>/dev/null | grep -q healthy; then
    HEALTHY=1; break
  fi
  sleep 2
done
docker compose ps
[ "$HEALTHY" = "1" ] || die "健康检查未通过，查看日志：cd $INSTALL_DIR && docker compose logs backend"

# ---------- 完成 ----------
cat <<EOF

✅ 部署完成

  访问地址：${PUBLIC_URL}$([ "$HTTP_PORT" != "80" ] && echo ":$HTTP_PORT")
  安装目录：$INSTALL_DIR
  配置文件：$INSTALL_DIR/.env（权限 600，含全部密钥，请备份）
EOF
if [ "$FIRST_INSTALL" = "1" ]; then
  cat <<'EOF'
  初始账号：admin / ChangeMe2026（首次登录强制改密，改完即失效）
EOF
fi
cat <<'EOF'

  常用命令（在安装目录下）：
    docker compose ps                 # 查看容器状态
    docker compose logs -f backend    # 后端 + 调度器日志
    docker compose restart backend    # 重启后端
    sudo bash scripts/deploy-ubuntu.sh  # 升级到最新代码（自动备份+迁移）

  注意：
    - 脚本执行默认关闭；确认需要时在 .env 置 ENABLE_SCRIPT_EXECUTION=true
      并配合 execute_scripts / manage_scripts 权限点收紧授权。
    - ES_PASSWORD 若为占位值，填真实值后执行 docker compose restart backend。
    - 对外提供 HTTPS 时，在前面加反向代理并把 .env 的 COOKIE_SECURE 置 1。
EOF
