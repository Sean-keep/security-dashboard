"""代码级评审第四批「部署雷」回归（P1-18/19/20/22/25 + 备份轮转）。

- 初始化 SQL / 结构体检与模型逐表逐列对齐（自动比对守卫，
  以前 init 缺 user_sessions 整表+5 列、体检缺 17 列、token
  期望仍 64，手动路径照文档做直接 Unknown column）
- blocklist.active_key 生成列进模型（全新库也有并发唯一约束，
  以前只在迁移里有）；迁移加唯一键前预检去重
- 迁移顺序守卫：asset_auto_discover 排在建表迁移之前，先建表
- 无 systemd 部署先停旧进程并确认退出，健康检查核 pid/started_at
  版本标识 + 调度器存活；备份 600 + 轮转
- Compose init 服务首启建管理员（以前全新 compose 无管理员）
- /health 带 version/pid/started_at
"""
import os
import re
from pathlib import Path

import pytest
from sqlalchemy.exc import IntegrityError

import app.models  # noqa: F401
from app.models.base import Base
from app.models.blocklist import BlocklistEntry

REPO = Path(__file__).resolve().parents[2]

_COLUMN_TYPES = {
    "INT", "BIGINT", "VARCHAR", "TEXT", "MEDIUMTEXT", "LONGTEXT",
    "DATETIME", "DATE", "TIME", "TINYINT", "BOOLEAN", "FLOAT",
    "DOUBLE", "JSON",
}


def _model_schema():
    return {
        t.name: {c.name for c in t.columns}
        for t in Base.metadata.tables.values()
    }


def _init_sql_schema():
    sql = (REPO / "docs/mysql_init_dashboard.sql").read_text()
    schema = {}
    for m in re.finditer(
            r"CREATE TABLE IF NOT EXISTS `?(\w+)`? \((.*?)\)\s*ENGINE",
            sql, re.S | re.I):
        cols = set()
        for line in m.group(2).splitlines():
            cm = re.match(r"\s*`?(\w+)`?\s+([A-Za-z]+)", line)
            if cm and cm.group(2).upper() in _COLUMN_TYPES:
                cols.add(cm.group(1))
        schema[m.group(1)] = cols
    return schema


def _check_sql_schema():
    chk = (REPO / "scripts/check_mysql_schema.sql").read_text()
    body = chk.split("INSERT INTO _sc_expect (")[1]
    body = body.split("INSERT INTO _sc_expect_index")[0]
    schema = {}
    for tbl, col in re.findall(r"\('(\w+)','(\w+)','[^']+'", body):
        schema.setdefault(tbl, set()).add(col)
    return schema


def test_init_sql_matches_models_table_by_table():
    """init SQL 与模型 26 表逐列一致，缺表/缺列直接红。"""
    model, init = _model_schema(), _init_sql_schema()
    assert set(init) == set(model), (
        f"init 缺表 {sorted(set(model) - set(init))}，"
        f"多表 {sorted(set(init) - set(model))}")
    for tbl in sorted(model):
        assert init[tbl] == model[tbl], (
            f"{tbl}: init 缺列 {sorted(model[tbl] - init[tbl])}，"
            f"多列 {sorted(init[tbl] - model[tbl])}")


def test_check_sql_matches_models_table_by_table():
    """体检期望与模型逐列一致（以前缺 domain_assets/whitelist 17 列）。"""
    model, check = _model_schema(), _check_sql_schema()
    assert set(check) == set(model)
    for tbl in sorted(model):
        assert check[tbl] == model[tbl], (
            f"{tbl}: 体检缺列 {sorted(model[tbl] - check[tbl])}，"
            f"多列 {sorted(check[tbl] - model[tbl])}")


def test_check_sql_token_width_and_active_key_index():
    chk = (REPO / "scripts/check_mysql_schema.sql").read_text()
    # token 存 sha256: 哈希 71 字符，期望列宽必须 128 不是 64
    assert "('ingest_endpoints','token','VARCHAR(128)'" in chk
    assert "('remote_hosts','token','VARCHAR(128)'" in chk
    assert "('blocklist','uq_blocklist_active_key','active_key',1)" in chk
    # VARCHAR 变窄也要报类型不符（同为 str 族以前查不出来）
    assert "REGEXP_SUBSTR" in chk


def test_active_key_generated_column_unique(db_session):
    """模型 active_key：同 IP+渠道 active/pending 只许一条，
    CF 按域名区分，脚本渠道 NULL 不受约束。"""
    db_session.add(BlocklistEntry(
        ip="1.2.3.4", channel="cloudflare", domain="a.com",
        status="active"))
    db_session.commit()
    row = db_session.query(BlocklistEntry).first()
    assert row.active_key == "1.2.3.4|cloudflare|a.com"
    # 同域名 pending 重复 → 唯一键拒绝
    db_session.add(BlocklistEntry(
        ip="1.2.3.4", channel="cloudflare", domain="a.com",
        status="pending"))
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()
    # 不同域名 / 脚本渠道 / 已 removed 都不受约束
    db_session.add_all([
        BlocklistEntry(ip="1.2.3.4", channel="cloudflare",
                       domain="b.com", status="active"),
        BlocklistEntry(ip="1.2.3.4", channel="script", status="active"),
        BlocklistEntry(ip="1.2.3.4", channel="script", status="active"),
        BlocklistEntry(ip="1.2.3.4", channel="cloudflare",
                       domain="a.com", status="removed"),
    ])
    db_session.commit()


def test_migration_order_guard_asset_auto_discover():
    """asset 迁移排在建表迁移之前：必须先建表再 ALTER。"""
    sql = (REPO / "backend/migrations/"
           "20261230_asset_auto_discover.sql").read_text()
    create_at = sql.index("CREATE TABLE IF NOT EXISTS domain_assets")
    alter_at = sql.index("ALTER TABLE domain_assets")
    assert create_at < alter_at
    # 建表守卫带完整列（含 source/confirmed），后面的 ALTER 跳过
    guard = sql[create_at:alter_at]
    assert "source" in guard and "confirmed" in guard
    # whitelist 建表也带两列，单独跑它结构完整
    wl = (REPO / "backend/migrations/"
          "20261230_whitelist_assets.sql").read_text()
    assert "source" in wl and "confirmed" in wl


def test_migration_active_key_dedupe_before_unique():
    """加 active_key 唯一键前先去重存量重复行，且仅列不存在时。"""
    sql = (REPO / "backend/migrations/"
           "20261230_security_review_auth_remote.sql").read_text()
    dedupe_at = sql.index("迁移去重")
    alter_at = sql.index("ADD COLUMN active_key")
    assert dedupe_at < alter_at
    assert "@has_active_key = 0" in sql
    # 保留规则：active 优先于 pending、同状态保留 id 最大
    assert "keep_row.status = ''active''" in sql
    assert "keep_row.id > b.id" in sql


def test_deploy_ubuntu_stops_old_processes_before_update():
    sh = (REPO / "scripts/deploy-ubuntu.sh").read_text()
    # 晚评审 P0-2：先 fetch 到 staging 预构建（旧服务不停），
    # 停旧进程后才 reset 切换代码，确认退出
    fetch_at = sh.index("git -C \"$INSTALL_DIR\" fetch")
    stop_at = sh.index("stop_old_app_processes", fetch_at)
    reset_at = sh.index('reset --hard -q "origin/$BRANCH"')
    assert fetch_at < stop_at < reset_at
    assert "旧进程已确认全部退出" in sh
    assert "旧调度器运行时迁移" in sh
    # 启动段不再用不确认退出的裸 pkill
    start_section = sh[sh.index("启动并健康检查"):]
    assert "pkill" not in start_section
    # 健康检查核版本标识 + 调度器存活
    assert "HEALTH_PID" in sh and "HEALTH_STARTED" in sh
    assert "OLD_APP_PIDS" in sh
    assert "调度器进程存活" in sh
    # 备份 600 + 轮转 + 失败中止
    assert "chmod 700 backups" in sh
    assert "chmod 600 \"$BACKUP\"" in sh
    assert "BACKUP_KEEP" in sh
    assert "没有可用备份不跑迁移" in sh


def test_deploy_sh_stops_and_verifies_health_pid():
    sh = (REPO / "scripts/deploy.sh").read_text()
    assert "旧进程已退出" in sh
    assert "中止部署" in sh
    assert "与容器内 uvicorn 一致" in sh
    assert "调度器进程存活" in sh


def test_compose_init_service_creates_admin():
    compose = (REPO / "docker-compose.yml").read_text()
    assert "sec-init" in compose
    assert "create_initial_admin.py" in compose
    assert "--init-db" in compose and "--if-empty" in compose
    assert "service_completed_successfully" in compose
    assert "INITIAL_ADMIN_PASSWORD" in compose


def test_create_initial_admin_if_empty(client, engine, monkeypatch):
    """--if-empty：已有用户跳过退出 0（compose init 重跑安全），
    不带 flag 仍拒绝退出 2（不重置存量账号）。"""
    import importlib.util

    from sqlalchemy.orm import sessionmaker

    import app.models.base as base_mod
    # main() 内部 from app.models.base import SessionLocal，
    # 注入测试库的 sessionmaker，conftest 已种 admin → 已有用户
    monkeypatch.setattr(
        base_mod, "SessionLocal",
        sessionmaker(autocommit=False, autoflush=False, bind=engine))
    path = REPO / "backend/scripts/create_initial_admin.py"
    spec = importlib.util.spec_from_file_location(
        "create_initial_admin_b4", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.main(["--if-empty"]) == 0
    assert mod.main([]) == 2


def test_health_carries_version_identity(client):
    body = client.get("/health").json()
    assert body["status"] == "healthy"
    assert body["pid"] == os.getpid()
    assert isinstance(body["started_at"], int) and body["started_at"] > 0
    assert body["version"]
