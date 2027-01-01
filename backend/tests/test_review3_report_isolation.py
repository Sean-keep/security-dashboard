"""第三轮复审 A/B：报告同日同人唯一 + 脚本隔离严格模式三态。

A. InspectionReport UNIQUE(report_date, created_by)：重复生成覆盖、
   并发撞键回退更新、迁移先去重后加键。
B. SCRIPT_ISOLATION_STRICT 三态：显式 true 拒绝、显式 false 降级、
   未设置（存量无键）默认拒绝、页面风险确认可放行；新部署由部署脚本实测降权
   成功后补 true。
"""
import logging
from pathlib import Path

import pytest
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

REPO = Path(__file__).resolve().parents[2]


def _fields(content="{}"):
    return {
        "generated_at": "2026-12-31 09:00:00",
        "address_count": 0,
        "script_count": 0,
        "content": content,
        "scripts_json": "[]",
    }


# ── A. 报告唯一键 ────────────────────────────────────────────────────

def test_model_has_unique_constraint():
    from app.models.inspection_report import InspectionReport

    uniques = [
        c for c in InspectionReport.__table__.constraints
        if c.__class__.__name__ == "UniqueConstraint"
    ]
    assert any(
        [col.name for col in c.columns] == ["report_date", "created_by"]
        and c.name == "uq_inspection_reports_date_creator"
        for c in uniques
    )
    # created_by 可空会让唯一键被 NULL 绕过
    assert InspectionReport.__table__.c.created_by.nullable is False


def test_direct_duplicate_insert_rejected(db_session):
    from app.models.inspection_report import InspectionReport

    db_session.add(InspectionReport(
        report_date="2026-12-31", created_by="alice",
        generated_at="t", content="{}"))
    db_session.commit()
    db_session.add(InspectionReport(
        report_date="2026-12-31", created_by="alice",
        generated_at="t", content="{}"))
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_regenerate_same_day_same_user_overwrites(db_session):
    from app.api.reports import generate_inspection_report
    from app.models.inspection_report import InspectionReport

    first = generate_inspection_report(
        db_session, created_by="alice", date="2026-12-31",
        include_addresses=False, include_monitoring=False,
        summary_text="第一版")
    second = generate_inspection_report(
        db_session, created_by="alice", date="2026-12-31",
        include_addresses=False, include_monitoring=False,
        summary_text="第二版")
    assert second["id"] == first["id"]
    rows = db_session.query(InspectionReport).all()
    assert len(rows) == 1
    assert "第二版" in rows[0].content

    # 不同人同日是两份；空 created_by 归 admin，不留 NULL 后门
    generate_inspection_report(
        db_session, created_by="bob", date="2026-12-31",
        include_addresses=False, include_monitoring=False)
    generate_inspection_report(
        db_session, created_by="", date="2026-12-31",
        include_addresses=False, include_monitoring=False)
    creators = {r.created_by for r in db_session.query(InspectionReport)}
    assert creators == {"alice", "bob", "admin"}


def test_concurrent_insert_collision_falls_back_to_update(
        db_session, engine, monkeypatch):
    """模拟并发：本请求查到无行后、commit 前，另一请求先插了同键行。

    输家 commit 撞唯一键应回滚重查、覆盖赢家行，而不是抛 500；
    最终只有一行，内容为最后写入者。
    """
    from app.api.reports import _save_inspection_report
    from app.models.inspection_report import InspectionReport

    real_commit = db_session.commit
    state = {"raced": False}

    def racing_commit():
        if not state["raced"]:
            state["raced"] = True
            winner = sessionmaker(bind=engine)()
            try:
                winner.add(InspectionReport(
                    report_date="2026-12-31", created_by="alice",
                    generated_at="winner", content='{"from":"winner"}'))
                winner.commit()
            finally:
                winner.close()
            raise IntegrityError(
                "INSERT INTO inspection_reports ...", {},
                Exception("UNIQUE constraint failed"))
        return real_commit()

    monkeypatch.setattr(db_session, "commit", racing_commit)
    rec = _save_inspection_report(
        db_session, report_date="2026-12-31", created_by="alice",
        fields=_fields(content='{"from":"loser-last-writer"}'))
    rows = db_session.query(InspectionReport).all()
    assert len(rows) == 1
    assert rec.id == rows[0].id
    assert "loser-last-writer" in rows[0].content


def test_migration_dedups_before_unique_and_is_idempotent_shaped():
    sql = (REPO / "backend/migrations"
           / "20261231_inspection_report_unique.sql").read_text()
    # 顺序：回填 NULL → 去重保留 id 最大 → NOT NULL → 唯一键
    i_backfill = sql.index("SET created_by = 'admin'")
    i_delete = sql.index("DELETE r FROM inspection_reports")
    i_notnull = sql.index("MODIFY COLUMN created_by")
    i_unique = sql.index("ADD UNIQUE KEY uq_inspection_reports_date_creator")
    assert i_backfill < i_delete < i_notnull < i_unique
    assert "keep_row.id > r.id" in sql  # 保留 id 最大一条
    # 唯一键有 information_schema 守卫，重复执行不报错
    assert "information_schema.STATISTICS" in sql
    assert "already present, skipping" in sql

    init_sql = (REPO / "docs/mysql_init_dashboard.sql").read_text()
    assert ("UNIQUE KEY uq_inspection_reports_date_creator "
            "(report_date, created_by)") in init_sql
    check_sql = (REPO / "scripts/check_mysql_schema.sql").read_text()
    assert ("'inspection_reports','uq_inspection_reports_date_creator',"
            "'report_date,created_by',1") in check_sql
    assert "NON_UNIQUE" in check_sql  # 普通同名索引不能蒙混过关


# ── B. 隔离严格模式三态 ──────────────────────────────────────────────

def _settings(monkeypatch, **overrides):
    monkeypatch.delenv("SCRIPT_ISOLATION_STRICT", raising=False)
    from app.core.config import Settings

    kwargs = {
        "_env_file": None,
        "SECRET_KEY": "x" * 32,
        "JWT_SECRET_KEY": "y" * 32,
        "USE_SQLITE": True,
    }
    kwargs.update(overrides)
    return Settings(**kwargs)


def test_strict_unset_is_legacy_degrade_not_refuse(monkeypatch, caplog):
    with caplog.at_level(logging.WARNING, logger="app.core.config"):
        s = _settings(monkeypatch)
    assert s.SCRIPT_ISOLATION_STRICT is None
    assert s.script_isolation_strict_state == "unset"
    assert s.script_isolation_strict_enabled is False
    # 启动提示补设方式
    assert "SCRIPT_ISOLATION_STRICT 未设置" in caplog.text
    assert "deploy-ubuntu.sh" in caplog.text


def test_strict_explicit_true_false_and_empty(monkeypatch):
    s = _settings(monkeypatch, SCRIPT_ISOLATION_STRICT="true")
    assert s.script_isolation_strict_state == "true"
    assert s.script_isolation_strict_enabled is True

    s = _settings(monkeypatch, SCRIPT_ISOLATION_STRICT="false")
    assert s.script_isolation_strict_state == "false"
    assert s.script_isolation_strict_enabled is False

    # .env 写了键但留空 = 未设置，不能解析报错打不起来
    s = _settings(monkeypatch, SCRIPT_ISOLATION_STRICT="")
    assert s.script_isolation_strict_state == "unset"


@pytest.fixture()
def _degraded_isolation(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "SCRIPT_RUN_USER",
                        "secscript-no-such-user")
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_ENABLED", True)
    return settings


def test_unset_strict_refuses_by_default(_degraded_isolation,
                                         monkeypatch):
    """晚评审 P1-4：存量未设置不再降级以平台用户执行，默认拒绝；
    页面风险确认开关放行路径见 test_evening_batch2_authz_script.py。"""
    from app.api.inspect import _run_script

    monkeypatch.setattr(_degraded_isolation,
                        "SCRIPT_ISOLATION_STRICT", None)
    result = _run_script("print('hi')", lang="python")
    assert result["exit_code"] == 1
    assert "hi" not in result["stdout"]
    assert result["isolation"] == "degraded-blocked"
    assert "默认拒绝" in result["stderr"]
    assert "降级执行风险确认" in result["stderr"]


def test_explicit_false_degrades_explicit_true_refuses(
        _degraded_isolation, monkeypatch):
    from app.api.inspect import _run_script

    monkeypatch.setattr(_degraded_isolation,
                        "SCRIPT_ISOLATION_STRICT", False)
    result = _run_script("print('hi')", lang="python")
    assert result["exit_code"] == 0
    assert "[隔离告警]" in result["stderr"]
    assert "未设置" not in result["stderr"]

    monkeypatch.setattr(_degraded_isolation,
                        "SCRIPT_ISOLATION_STRICT", True)
    result = _run_script("print('hi')", lang="python")
    assert result["exit_code"] == 1
    assert "拒绝执行" in result["stderr"]
    assert result["isolation"] == "degraded-blocked"


def test_deploy_script_writes_strict_only_after_verified_drop():
    sh = (REPO / "scripts/deploy-ubuntu.sh").read_text()
    # 实测降权成功才置 ISOLATION_OK=1
    assert 'sudo -n -u "$SCRIPT_USER"' in sh
    assert "ISOLATION_OK=1" in sh
    # 补 true 受 ISOLATION_OK 守卫，且用只补缺失的 set_env（显式值不覆盖）
    gate = sh.index('if [ "$ISOLATION_OK" = "1" ]; then')
    write = sh.index('set_env SCRIPT_ISOLATION_STRICT "true"')
    assert gate < write
    assert "已显式配置" in sh and "不覆盖" in sh
    # 隔离失败降级部署时不写 true；新 .env 的模板 true 要删键回未设置
    assert "不写 SCRIPT_ISOLATION_STRICT=true" in sh
    assert "sed -i '/^SCRIPT_ISOLATION_STRICT=/d'" in sh
    # 示例文件默认严格，README 写明三态与回退
    assert "SCRIPT_ISOLATION_STRICT=true" in (
        REPO / "backend/.env.example").read_text()
    readme = (REPO / "README.md").read_text()
    assert "三态" in readme and "回退开关" in readme


def test_deploy_sudoers_uses_fully_qualified_paths(tmp_path):
    """command -v true 回 shell 内置名 "true"，写进 sudoers 被
    visudo 拒（expected a fully-qualified path name，用户服务器
    实报）。部署脚本必须 type -P 解析全路径、先校验后落位。"""
    import re
    import shutil
    import subprocess

    sh = (REPO / "scripts/deploy-ubuntu.sh").read_text()
    assert "$(command -v true" not in sh and "$(command -v env" not in sh
    assert 'type -P "$name"' in sh
    assert 'resolve_bin env /usr/bin/env /bin/env' in sh
    assert 'resolve_bin true /usr/bin/true /bin/true' in sh
    # 先写临时文件过 visudo，再 install 落位
    assert 'visudo -cf "$SUDOERS_TMP"' in sh
    assert 'install -m 440 "$SUDOERS_TMP" "$SUDOERS_FILE"' in sh
    # 后端探针/执行与 sudoers 同一全路径解析，不写死单一位置
    inspect_py = (REPO / "backend/app/api/inspect.py").read_text()
    assert '_resolve_bin("true", "/usr/bin/true", "/bin/true")' in inspect_py
    assert '_resolve_bin("env", "/usr/bin/env", "/bin/env")' in inspect_py

    # 实测：按脚本逻辑解析出的规则能过 visudo，旧写法不能
    env_bin = shutil.which("env") or "/usr/bin/env"
    true_bin = shutil.which("true") or "/usr/bin/true"
    assert env_bin.startswith("/") and true_bin.startswith("/")
    visudo = shutil.which("visudo")
    if visudo:
        good = tmp_path / "sudoers.good"
        good.write_text(
            f"secapp ALL=(secscript) NOPASSWD: {env_bin}, {true_bin}\n")
        assert subprocess.run(
            [visudo, "-cf", str(good)],
            capture_output=True).returncode == 0
        bad = tmp_path / "sudoers.bad"
        bad.write_text(
            "secapp ALL=(secscript) NOPASSWD: /usr/bin/env, true\n")
        assert subprocess.run(
            [visudo, "-cf", str(bad)],
            capture_output=True).returncode != 0
    # 规则里每个命令都是全路径
    rule = f"secapp ALL=(secscript) NOPASSWD: {env_bin}, {true_bin}"
    cmds = rule.split("NOPASSWD:")[1].split(",")
    assert all(re.match(r"\s*/", c) for c in cmds)
