#!/usr/bin/env python3
"""按文件名序执行 backend/migrations/*.sql 幂等迁移（评审 P1-17）。

用途：Docker Compose 的 init 服务升级时跑迁移——以前 compose 只
create_all+建管理员，升级缺列也表面健康。现在 init 在建表/建
管理员之后调本脚本全量重跑幂等迁移（与 deploy-ubuntu.sh /
deploy.sh 的 mysql 客户端路径同口径），迁移失败 init 非零退出，
backend 因 depends_on service_completed_successfully 不会启动，
不会带着缺列的库假健康。

连接参数走环境变量 MYSQL_HOST/MYSQL_PORT/MYSQL_USER/
MYSQL_PASSWORD/MYSQL_DATABASE（与 compose init 服务一致）。
用法：python run_migrations.py [迁移目录]（默认 backend/migrations，
相对仓库根或当前目录任一能找到即可；compose 里传挂载路径）。

只依赖 pymysql（后端镜像已装，纯 Python 驱动）。语句切分处理
-- 行注释、/* */ 块注释与单/双引号、反引号内的分号；迁移里的
PREPARE/EXECUTE/DEALLOCATE 是普通语句，逐条执行即可。注意
20260922 迁移末尾会 SELECT 出 ingest token，日志含明文（与
docs/migrations.md 的提醒一致，确认日志去向）。
"""
import os
import sys
from pathlib import Path


def split_statements(sql: str):
    """按顶层分号切分 SQL，跳过注释与引号内的分号。"""
    stmts = []
    buf = []
    i, n = 0, len(sql)
    quote = None  # 当前引号字符：' " `
    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""
        if quote:
            buf.append(ch)
            if ch == "\\" and quote != "`" and nxt:
                buf.append(nxt)
                i += 2
                continue
            if ch == quote:
                if nxt == quote:  # '' 转义
                    buf.append(nxt)
                    i += 2
                    continue
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "-" and nxt == "-" and (i + 2 >= n or sql[i + 2] in " \t\r\n"):
            # 行注释：跳到行尾（保留换行防语句粘连）
            while i < n and sql[i] != "\n":
                i += 1
            buf.append("\n")
            continue
        if ch == "/" and nxt == "*":
            end = sql.find("*/", i + 2)
            i = n if end == -1 else end + 2
            buf.append(" ")
            continue
        if ch == ";":
            stmt = "".join(buf).strip()
            if stmt:
                stmts.append(stmt)
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        stmts.append(tail)
    return stmts


def find_migrations_dir(arg):
    if arg:
        return Path(arg)
    for cand in (Path("backend/migrations"), Path(__file__).resolve().parent.parent / "backend" / "migrations"):
        if cand.is_dir():
            return cand
    return Path("backend/migrations")


def main() -> int:
    mig_dir = find_migrations_dir(sys.argv[1] if len(sys.argv) > 1 else None)
    files = sorted(mig_dir.glob("*.sql"))
    if not files:
        print(f"❌ 迁移目录 {mig_dir} 下没有 .sql 文件", file=sys.stderr)
        return 1

    try:
        import pymysql
    except ImportError:
        print("❌ 缺 pymysql，无法跑迁移（后端镜像/venv 里应已安装）", file=sys.stderr)
        return 1

    conn = pymysql.connect(
        host=os.environ.get("MYSQL_HOST", "127.0.0.1"),
        port=int(os.environ.get("MYSQL_PORT", "3306")),
        user=os.environ.get("MYSQL_USER", "root"),
        password=os.environ.get("MYSQL_PASSWORD", ""),
        database=os.environ.get("MYSQL_DATABASE", "security_dashboard"),
        charset="utf8mb4",
        autocommit=True,
    )
    try:
        with conn.cursor() as cur:
            for f in files:
                print(f"--- {f.name}", flush=True)
                stmts = split_statements(f.read_text(encoding="utf-8"))
                for idx, stmt in enumerate(stmts, 1):
                    try:
                        cur.execute(stmt)
                        # 吃掉结果集（SELECT note / token 等），防
                        # 下一条语句撞 "commands out of sync"。
                        while cur.nextset():
                            pass
                    except Exception as exc:
                        print(
                            f"❌ 迁移失败：{f.name} 第 {idx}/{len(stmts)} 条语句：{exc}",
                            file=sys.stderr,
                        )
                        return 1
    finally:
        conn.close()
    print(f"✅ 迁移完成（{len(files)} 个文件，全部幂等）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
