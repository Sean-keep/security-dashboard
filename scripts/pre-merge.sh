#!/usr/bin/env bash
# 本地 pre-merge 一键检查（不加 CI，合并前在本地跑这一条）：
#   lock 同步 + shell 语法/shellcheck + ruff（有则查）+
#   后端全量 pytest + 前端 lint + 前端 build，任一失败即非零退出。
#
# 用法：
#   bash scripts/pre-merge.sh           # 全部
#   bash scripts/pre-merge.sh --backend # 只后端（含 ruff）
#   bash scripts/pre-merge.sh --frontend# 只前端（含 lock 同步）
#   PYTHON=/path/to/python bash scripts/pre-merge.sh
#
# 后端解释器：$PYTHON > backend/venv > backend/.venv > python3。
# 前端缺 node_modules 时自动 npm ci（按 package-lock 安装）。
# lock 同步每次都查（评审 P0-1/P3）：以前只在无 node_modules 时
# npm ci，本地有旧 node_modules 就假绿，lock 不同步拖到部署
# 停机后才爆。npm ci --dry-run 查不出 lock 多条目，用
# scripts/check-lock-sync.mjs 直接比对。
# ruff/shellcheck 有则查、无则明示跳过（不静默假绿，评审 P3）。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN_BACKEND=1
RUN_FRONTEND=1
case "${1:-}" in
  --backend) RUN_FRONTEND=0 ;;
  --frontend) RUN_BACKEND=0 ;;
  "") ;;
  *) echo "未知参数：$1（可用 --backend / --frontend）" >&2; exit 2 ;;
esac

fail() { echo "❌ pre-merge 失败：$1" >&2; exit 1; }

# ---------- 部署脚本语法 + shellcheck（两种模式都查） ----------
echo "== shell 脚本检查（bash -n + shellcheck）=="
for sh in "$ROOT"/scripts/*.sh; do
  bash -n "$sh" || fail "bash -n $sh"
done
echo "✅ bash -n 全部通过"
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck "$ROOT"/scripts/*.sh || fail "shellcheck"
  echo "✅ shellcheck 通过"
else
  echo "⚠️ 跳过 shellcheck：本机未安装（装了会自动查 scripts/*.sh）"
fi

if [ "$RUN_BACKEND" = 1 ]; then
  PY="${PYTHON:-}"
  if [ -z "$PY" ]; then
    for cand in "$ROOT/backend/venv/bin/python" \
                "$ROOT/backend/.venv/bin/python"; do
      if [ -x "$cand" ]; then PY="$cand"; break; fi
    done
  fi
  PY="${PY:-python3}"
  echo "== ruff（后端静态检查）=="
  if command -v ruff >/dev/null 2>&1; then
    (cd "$ROOT/backend" && ruff check app scripts run_scheduler.py) \
      || fail "ruff"
    echo "✅ ruff 通过"
  elif "$PY" -m ruff --version >/dev/null 2>&1; then
    (cd "$ROOT/backend" && "$PY" -m ruff check app scripts run_scheduler.py) \
      || fail "ruff"
    echo "✅ ruff 通过"
  else
    echo "⚠️ 跳过 ruff：未安装（pip install -r backend/requirements-dev.txt 后会自动查）"
  fi
  echo "== 后端全量测试（$PY -m pytest）=="
  (cd "$ROOT/backend" && "$PY" -m pytest -q) \
    || fail "后端全量测试未全绿"
  echo "✅ 后端全量测试通过"
fi

if [ "$RUN_FRONTEND" = 1 ]; then
  echo "== 前端 lock 同步检查 =="
  command -v node >/dev/null 2>&1 || fail "找不到 node，无法查 lock 同步/构建前端"
  node "$ROOT/scripts/check-lock-sync.mjs" || fail "package.json 与 package-lock.json 不同步"
  echo "== 前端 lint + build =="
  cd "$ROOT/frontend"
  if [ ! -d node_modules ]; then
    echo "node_modules 不存在，执行 npm ci ..."
    npm ci || fail "npm ci"
  fi
  npm run lint || fail "前端 lint"
  npm run build || fail "前端 build"
  echo "✅ 前端 lint/build 通过"
fi

echo "✅ pre-merge 全部通过，可以开 PR / 合并"
