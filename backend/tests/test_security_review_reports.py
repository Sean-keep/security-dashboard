"""安全审查 P0/P1/P2：报告生成 POST 化、CSRF Origin 校验、脚本源码
权限、脚本输出流式截断、报告地址 N+1。

- 报告生成是写操作（入库 + 可执行脚本），GET 必须 405 且无副作用；
  GET 列表/详情只读保持。报告内脚本执行落 ScriptRunLog（trigger=report）。
- CSRF：cookie 认证的写请求校验 Origin/Referer 与 Host 一致；
  Bearer / 无 cookie 的机器请求放行（策略见 app/main.py 注释）。
- GET /inspect/scripts 的 content 只给 manage_scripts。
- _run_script 输出边读边截断：父进程内存有界、子进程不因管道满阻塞。
"""
import time

from sqlalchemy import event

from app.api.inspect import _BoundedOutput, _run_script
from app.core.config import settings
from tests.conftest import login_headers

EVIL = "https://evil.example.com"
SAME = "http://testserver"


def _saved_script(db_session, content="print('ran-in-report')"):
    from app.models.script import Script

    script = Script(name="probe", script_type="python", content=content)
    db_session.add(script)
    db_session.commit()
    db_session.refresh(script)
    return script


# ── P0-2 报告生成 POST 化 + 审计 ─────────────────────────────────────

def test_get_inspection_is_405_and_has_no_side_effects(client, db_session):
    from app.models.inspection_report import InspectionReport
    from app.models.script_run import ScriptRunLog

    script = _saved_script(db_session)
    h = login_headers(client)
    resp = client.get(
        f"/api/reports/inspection?script_ids={script.id}", headers=h)
    assert resp.status_code == 405, resp.text
    # 无副作用：没生成报告、没跑脚本
    assert db_session.query(InspectionReport).count() == 0
    assert db_session.query(ScriptRunLog).count() == 0


def test_post_inspection_generates_and_audits_script_run(client, db_session):
    from app.models.script_run import ScriptRunLog

    script = _saved_script(db_session)
    h = login_headers(client)
    resp = client.post(
        "/api/reports/inspection",
        json={"script_ids": [script.id],
              "include_addresses": False, "include_monitoring": False},
        headers=h,
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]
    assert data["scripts"][0]["exit_code"] == 0
    assert "ran-in-report" in data["scripts"][0]["stdout"]

    runs = db_session.query(ScriptRunLog).all()
    assert len(runs) == 1
    assert runs[0].trigger == "report"
    assert runs[0].run_by == "admin"
    assert runs[0].script_id == script.id
    assert runs[0].exit_code == 0
    assert "ran-in-report" in runs[0].stdout_tail

    # GET 只读列表/详情保持可用
    listed = client.get("/api/reports", headers=h)
    assert listed.status_code == 200
    assert listed.json()["data"]["total"] == 1
    detail = client.get(f"/api/reports/{data['id']}", headers=h)
    assert detail.status_code == 200
    assert detail.json()["data"]["scripts"][0]["name"] == "probe"


def test_post_inspection_accepts_legacy_string_params(client, db_session):
    """旧 GET query 形态（逗号串 / "0"）平移到 POST body 仍可解析。"""
    script = _saved_script(db_session)
    h = login_headers(client)
    resp = client.post(
        "/api/reports/inspection",
        json={"script_ids": str(script.id), "endpoint_ids": "",
              "include_addresses": "0", "include_monitoring": "false",
              "section_order": "summary,addresses"},
        headers=h,
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["data"]["script_count"] == 1
    assert resp.json()["data"]["section_order"] == ["summary", "addresses"]


def test_post_inspection_empty_body_defaults(client):
    h = login_headers(client)
    resp = client.post(
        "/api/reports/inspection",
        json={"include_addresses": False, "include_monitoring": False},
        headers=h,
    )
    assert resp.status_code == 200, resp.text


# ── CSRF Origin/Referer 校验 ─────────────────────────────────────────

def _cookie_login(client):
    resp = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "AdminPass1"})
    assert resp.status_code == 200, resp.text
    assert client.cookies.get(settings.ACCESS_COOKIE_NAME)
    return resp.json()["data"]["token"]


_WRITE_BODY = {"include_addresses": False, "include_monitoring": False}


def test_csrf_cross_site_origin_with_cookie_rejected(client):
    _cookie_login(client)
    resp = client.post("/api/reports/inspection", json=_WRITE_BODY,
                       headers={"Origin": EVIL})
    assert resp.status_code == 403, resp.text
    assert "CSRF" in resp.text


def test_csrf_same_origin_with_cookie_passes(client):
    _cookie_login(client)
    resp = client.post("/api/reports/inspection", json=_WRITE_BODY,
                       headers={"Origin": SAME})
    assert resp.status_code == 200, resp.text


def test_csrf_cross_site_referer_with_cookie_rejected(client):
    _cookie_login(client)
    resp = client.post("/api/reports/inspection", json=_WRITE_BODY,
                       headers={"Origin": "", "Referer": EVIL + "/attack.html"})
    assert resp.status_code == 403, resp.text


def test_csrf_sec_fetch_cross_site_with_cookie_rejected(client):
    _cookie_login(client)
    resp = client.post("/api/reports/inspection", json=_WRITE_BODY,
                       headers={"Sec-Fetch-Site": "cross-site"})
    assert resp.status_code == 403, resp.text


def test_csrf_cookie_without_origin_or_referer_rejected(client):
    """第五轮：cookie 写请求无 Origin/Referer 明确拒绝（用 Bearer 代替）。"""
    _cookie_login(client)
    resp = client.post("/api/reports/inspection", json=_WRITE_BODY,
                       headers={"Origin": ""})
    assert resp.status_code == 403, resp.text


def test_csrf_bearer_token_cross_origin_passes(client):
    """Bearer 认证不靠 cookie，跨站页面也附带不了 token —— 放行。"""
    token = _cookie_login(client)
    client.cookies.clear()
    resp = client.post(
        "/api/reports/inspection", json=_WRITE_BODY,
        headers={"Origin": EVIL, "Authorization": f"Bearer {token}"})
    assert resp.status_code == 200, resp.text


def test_csrf_login_cross_origin_rejected_without_cookie(client):
    """登录是 cookie 建立点：尚无 cookie 也校验来源，防登录 CSRF。"""
    resp = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "AdminPass1"},
        headers={"Origin": EVIL})
    assert resp.status_code == 403, resp.text
    assert not client.cookies.get(settings.ACCESS_COOKIE_NAME)


def test_csrf_read_request_not_checked(client):
    _cookie_login(client)
    resp = client.get("/api/reports", headers={"Origin": EVIL})
    assert resp.status_code == 200, resp.text


def test_csrf_allowlisted_origin_passes(client, monkeypatch):
    monkeypatch.setattr(settings, "ALLOWED_ORIGINS", EVIL)
    _cookie_login(client)
    resp = client.post("/api/reports/inspection", json=_WRITE_BODY,
                       headers={"Origin": EVIL})
    assert resp.status_code == 200, resp.text


# ── P1 脚本源码权限 ──────────────────────────────────────────────────

def test_list_scripts_content_only_for_manage_scripts(
        client, db_session, operator_user, sec_admin_user):
    _saved_script(db_session, content="print('top-secret-source')")

    # operate（报告页勾选）：名称/描述/状态在，源码不在
    h = login_headers(client, "operator", "OperPass1")
    items = client.get("/api/inspect/scripts", headers=h).json()["data"]
    assert items and items[0]["name"] == "probe"
    assert "is_active" in items[0] and "description" in items[0]
    assert "content" not in items[0]

    # execute_scripts（sec_admin）：能按 id 跑，不能读源码
    h = login_headers(client, "sec", "SecPass1!")
    items = client.get("/api/inspect/scripts", headers=h).json()["data"]
    assert "content" not in items[0]

    # manage_scripts（sys_admin）：编辑需要源码，照常下发
    h = login_headers(client)
    items = client.get("/api/inspect/scripts", headers=h).json()["data"]
    assert items[0]["content"] == "print('top-secret-source')"


# ── P1-5 脚本输出流式截断 ────────────────────────────────────────────

def test_bounded_output_sink():
    sink = _BoundedOutput(10)
    sink.feed(b"12345")
    sink.feed(b"67890ABCDE")
    sink.feed(b"more")
    assert sink.total == 19
    assert sink.text().startswith("1234567890")
    assert "已截断" in sink.text()


def test_run_script_huge_output_bounded_and_not_blocked(monkeypatch):
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_ENABLED", False)
    monkeypatch.setattr(settings, "SCRIPT_MAX_OUTPUT_BYTES", 4096)
    # stdout/stderr 各写 ~8MB 交错输出：管道不排空就会死锁到超时，
    # 全量捕获则父进程内存随输出涨。两者都不该发生。
    code = (
        "import sys\n"
        "chunk = 'x' * 65536\n"
        "for i in range(128):\n"
        "    sys.stdout.write(chunk)\n"
        "    sys.stdout.flush()\n"
        "    sys.stderr.write(chunk)\n"
        "    sys.stderr.flush()\n"
        "print('DONE')\n"
    )
    started = time.monotonic()
    result = _run_script(code, lang="python", timeout=20)
    elapsed = time.monotonic() - started
    assert result["exit_code"] == 0, result
    assert elapsed < 15
    assert len(result["stdout"]) < 6000
    assert len(result["stderr"]) < 6000
    assert "已截断" in result["stdout"]
    assert "已截断" in result["stderr"]


def test_run_script_timeout_still_kills_group(monkeypatch):
    monkeypatch.setattr(settings, "SCRIPT_ISOLATION_ENABLED", False)
    result = _run_script(
        "import time\nprint('before', flush=True)\ntime.sleep(30)\n",
        lang="python", timeout=1)
    assert result["exit_code"] == 124
    assert "before" in result["stdout"]
    assert "超时" in result["stderr"]


# ── P2 报告攻击地址 N+1 ──────────────────────────────────────────────

def test_report_addresses_single_alert_query(db_session, engine):
    from app.api.reports import generate_inspection_report
    from app.models.address import Address
    from app.models.alert import Alert
    from app.utils.timezone import local_now

    now = local_now()
    for i in range(30):
        ip = f"203.0.113.{i}"
        db_session.add(Address(ip_address=ip, attack_count=i,
                               created_at=now, updated_at=now))
        db_session.add(Alert(title="t", src_ip=ip, created_at=now,
                             handle_suggestion=f"old-{i}"))
        db_session.add(Alert(title="t", src_ip=ip, created_at=now,
                             handle_suggestion=f"latest-{i}"))
    db_session.commit()

    statements = []

    def _count(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", _count)
    try:
        data = generate_inspection_report(
            db_session, created_by="tester",
            include_addresses=True, include_monitoring=False)
    finally:
        event.remove(engine, "before_cursor_execute", _count)

    alert_queries = [s for s in statements if "FROM alerts" in s]
    assert len(alert_queries) == 1, alert_queries
    by_ip = {a["ip_address"]: a["handle_suggestion"]
             for a in data["addresses"]}
    assert len(by_ip) == 30
    # 同一时刻多条告警取 id 最大（最新插入）那条
    assert by_ip["203.0.113.7"] == "latest-7"
