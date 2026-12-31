#!/usr/bin/env bash
# 本地 pre-merge 一键检查（不加 CI，合并前在本地跑这一条）：
#   后端全量 pytest + 前端 lint + 前端 build，任一失败即非零退出。
#
# 用法：
#   bash scripts/pre-merge.sh           # 全部
#   bash scripts/pre-merge.sh --backend # 只后端全量
#   bash scripts/pre-merge.sh --frontend# 只前端 lint/build
#   PYTHON=/path/to/python bash scripts/pre-merge.sh
#
# 后端解释器：$PYTHON > backend/venv > backend/.venv > python3。
# 前端缺 node_modules 时自动 npm ci（按 package-lock 安装）。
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

if [ "$RUN_BACKEND" = 1 ]; then
  PY="${PYTHON:-}"
  if [ -z "$PY" ]; then
    for cand in "$ROOT/backend/venv/bin/python" \
                "$ROOT/backend/.venv/bin/python"; do
      if [ -x "$cand" ]; then PY="$cand"; break; fi
    done
  fi
  PY="${PY:-python3}"
  echo "== 后端全量测试（$PY -m pytest）=="
  (cd "$ROOT/backend" && "$PY" -m pytest -q) \
    || fail "后端全量测试未全绿"
  echo "✅ 后端全量测试通过"
fi

if [ "$RUN_FRONTEND" = 1 ]; then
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
