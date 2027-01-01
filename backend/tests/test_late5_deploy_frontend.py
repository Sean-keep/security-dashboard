"""深夜评审 P1-32..38 回归：部署前端批次5。

32 自有 Nginx 站点含 TLS/自定义不重写+备份回滚
33 入口探活加真实 API 期望 401
34 首装判定 system_config 表名+全清单+失败不吞
35 跨账号刷新 hash 路径
36 跨账号清理 marker+pending 绑账号
37 Compose COOKIE_SECURE 默认 0
38 Compose init 先迁移后建管理员+半恢复防护
"""
import importlib.util
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = (ROOT / "scripts/deploy-ubuntu.sh").read_text()
COMPOSE = (ROOT / "docker-compose.yml").read_text()
ENV_EXAMPLE = (ROOT / ".env.example").read_text()
USER_JS = (ROOT / "frontend/src/store/user.js").read_text()
BLOCK_DIALOG = (ROOT / "frontend/src/components/BlockDialog.vue").read_text()


# ---- 32 ----
def test_own_site_with_tls_not_rewritten():
    assert "NGINX_OWN_CUSTOM" in DEPLOY
    assert "ssl_certificate" in DEPLOY and "auth_basic" in DEPLOY
    # 保留分支覆盖 own+custom
    assert '[ "$NGINX_EXISTING" != "own" ] || [ -n "${NGINX_OWN_CUSTOM:-}" ]' in DEPLOY
    # 跟随生效 root，不改指向的文案在保留分支
    assert "不按模板重写、不改指向" in DEPLOY


def test_own_site_rewrite_backup_and_rollback():
    assert "OWN_SITE_BACKUP" in DEPLOY
    assert 'cp -a "$OWN_SITE_FILE" "$OWN_SITE_BACKUP"' in DEPLOY
    assert 'cp -a "$OWN_SITE_BACKUP" "$OWN_SITE_FILE"' in DEPLOY
    # nginx -t 失败回滚后 die，不留坏配置
    assert "已回滚备份" in DEPLOY
    # 默认站点删除在校验通过之后
    assert DEPLOY.index("if ! nginx -t") < DEPLOY.index(
        "rm -f /etc/nginx/sites-enabled/default")


def test_own_site_template_has_no_custom_trigger_words():
    # 模板本身不能含触发词，否则每次重跑都误判自定义永不更新
    tpl = DEPLOY.split("cat > /etc/nginx/sites-available/security-dashboard <<EOF")[1]
    tpl = tpl.split("\nEOF")[0]
    for word in ("ssl_certificate", "auth_basic", "certbot"):
        assert word not in tpl
    assert not re.search(r"listen[^\n;]*\bssl\b", tpl)


# ---- 33 ----
def test_probe_real_api_expect_401():
    assert "/api/auth/me" in DEPLOY
    assert 'api_probe_code" = "401"' in DEPLOY
    assert "Not authenticated" in DEPLOY
    assert "NGINX_API_PROBE_NEEDED" in DEPLOY
    # health 探活之后、静态产物核对之前
    assert DEPLOY.index("入口健康核对通过") < DEPLOY.index("api_probe_code")
    assert DEPLOY.index("api_probe_code") < DEPLOY.index("前端产物生效核对")


def test_unauthenticated_me_is_401(client):
    # 探活期望的后端真实行为：未登录 /api/auth/me 回 401
    resp = client.get("/api/auth/me")
    assert resp.status_code == 401
    assert "Not authenticated" in resp.text


# ---- 34 ----
def test_first_install_table_list_complete_and_singular():
    assert "system_configs" not in DEPLOY
    # 全部模型表都在清单里
    models = ""
    for p in (ROOT / "backend/app/models").glob("*.py"):
        models += p.read_text()
    tables = set(re.findall(r'__tablename__\s*=\s*["\'](\w+)["\']', models))
    assert tables, "模型表清单为空"
    for t in tables - {"users"}:
        assert re.search(rf"\b{re.escape(t)}\b", DEPLOY), f"首装清单漏表 {t}"


def test_first_install_query_failure_not_swallowed():
    assert "db_count()" in DEPLOY
    assert "首装判定查询失败" in DEPLOY
    assert "不按空库继续" in DEPLOY
    # 旧的吞错写法在首装判定段消失
    seg = DEPLOY.split("# 首装判定查询失败绝不吞成 0")[1].split("FIRST_INSTALL=1")[0]
    assert "|| echo 0" not in seg


# ---- 35 ----
def test_cross_account_reload_uses_hash():
    assert "reloadToHash" in USER_JS
    assert "window.location.replace('/login')" not in USER_JS
    assert "window.location.replace(normalized" not in USER_JS
    assert "`${base}#${route}`" in USER_JS
    assert "window.location.reload()" in USER_JS
    assert "reloadToHash('/login')" in USER_JS


# ---- 36 ----
def test_cross_account_marker_survives_401_clear():
    assert "security-dashboard:last-username" in USER_JS
    # setAuth/fetchMe 都以 marker 兜底识别跨账号
    assert USER_JS.count("lastUsername()") >= 2
    assert "clearPendingBatch()" in USER_JS


def test_pending_batch_bound_to_owner():
    assert "owner: currentUsername()" in BLOCK_DIALOG
    assert "data.owner !== currentUsername()" in BLOCK_DIALOG
    # 无 owner 旧记录丢弃
    assert "!data.owner" in BLOCK_DIALOG


# ---- 37 ----
def test_compose_cookie_secure_default_http():
    assert "COOKIE_SECURE: ${COOKIE_SECURE:-0}" in COMPOSE
    assert "COOKIE_SECURE: ${COOKIE_SECURE:-1}" not in COMPOSE
    assert "\nCOOKIE_SECURE=0" in ENV_EXAMPLE
    assert "\nCOOKIE_SECURE=1" not in ENV_EXAMPLE


# ---- 38 ----
def test_compose_init_migrates_before_admin():
    cmd = [ln for ln in COMPOSE.splitlines() if "create_initial_admin.py" in ln
           and "command:" in ln][0]
    assert cmd.index("--init-db-only") < cmd.index("run_migrations.py")
    assert cmd.index("run_migrations.py") < cmd.index("--if-empty")
    # 旧顺序（先建管理员）消失
    assert "--init-db --if-empty &&" not in COMPOSE


def _load_admin_mod():
    path = ROOT / "backend/scripts/create_initial_admin.py"
    spec = importlib.util.spec_from_file_location("create_initial_admin_late5", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_admin_half_restored_db_refused(db_session):
    """users 空但业务表有数据：拒绝抢占建管理员。"""
    from sqlalchemy import text
    db_session.execute(text(
        "INSERT INTO alerts (id, title, severity, status, created_at) "
        "VALUES (1, 'x', 'high', 'pending', '2027-01-01 00:00:00')"))
    db_session.commit()
    # conftest 种了 admin，先删掉模拟半恢复
    db_session.execute(text("DELETE FROM users"))
    db_session.commit()
    mod = _load_admin_mod()
    assert mod.business_row_count(db_session) >= 1
    with pytest.raises(RuntimeError, match="半恢复"):
        mod.create_initial_admin(db_session)


def test_admin_seed_tables_not_half_restored(db_session):
    """种子表 system_config/role_permissions 有行不算半恢复，
    全新库迁移后仍能建管理员。"""
    from sqlalchemy import text
    db_session.execute(text("DELETE FROM users"))
    db_session.execute(text(
        "INSERT INTO system_config (`key`, value) VALUES ('k', 'v')"))
    db_session.commit()
    mod = _load_admin_mod()
    assert mod.business_row_count(db_session) == 0
    user, plain = mod.create_initial_admin(db_session)
    assert user.username == "admin" and plain


def test_admin_business_tables_cover_models():
    mod = _load_admin_mod()
    models = ""
    for p in (ROOT / "backend/app/models").glob("*.py"):
        models += p.read_text()
    tables = set(re.findall(r'__tablename__\s*=\s*["\'](\w+)["\']', models))
    assert tables - {"users", "system_config", "role_permissions"} \
        == set(mod.BUSINESS_TABLES)
