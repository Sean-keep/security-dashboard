from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
DEPLOY = (ROOT / "scripts/deploy-ubuntu.sh").read_text()
USER = (ROOT / "frontend/src/store/user.js").read_text()

def test_cookie_secure_by_scheme():
    assert "COOKIE_SECURE_WANT" in DEPLOY
    assert 'force_env COOKIE_SECURE "$COOKIE_SECURE_WANT"' in DEPLOY

def test_own_nginx_rewritten():
    assert '[ "$NGINX_EXISTING" != "own" ]' in DEPLOY

def test_backend_before_nginx():
    assert DEPLOY.index("systemctl restart sec-backend") < DEPLOY.index("systemctl restart nginx ||")

def test_probe_pid_and_api_only():
    assert 'probe_pid' in DEPLOY and '"$probe_pid" = "$HEALTH_PID"' in DEPLOY
    assert "PROBE_PATHS" in DEPLOY

def test_first_install_business_rows():
    assert "BIZ_ROWS" in DEPLOY and 'USER_COUNT" = "0" ] && [ "$BIZ_ROWS" = "0"' in DEPLOY

def test_logout_waits_and_reloads():
    # 深夜评审 P1-35：hash 路径整页刷新，replace('/login') 无
    # SPA fallback 时 404，已改为 reloadToHash('/login')
    assert "Promise.race" in USER and "reloadToHash('/login')" in USER
    assert "prevUser !== normalized.username" in USER
