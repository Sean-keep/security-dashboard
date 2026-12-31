"""第六批前端整改的后端配套：UI 配置最小化、连接测试测表单、
封堵确认逐渠道真实明细。"""
from app.api import settings as settings_api
from app.models.blocklist import BlocklistEntry
from app.models.config import SystemConfig
from app.services import auto_block as ab
from tests.conftest import login_headers


def test_ui_config_only_ui_keys_for_viewer(client, viewer_user):
    h = login_headers(client, "viewer", "ViewPass1")
    resp = client.get("/api/settings/ui-config", headers=h)
    assert resp.status_code == 200
    data = resp.json()["data"]
    assert set(data) == {
        "ui_theme", "ui_primary_color", "ui_density",
        "ui_sidebar_collapse", "ui_site_title",
    }
    # 全量配置（含连接地址）不再下发给无 manage_system 的登录用户
    assert client.get("/api/settings/config", headers=h).status_code == 403


def test_config_still_available_for_admin(client):
    h = login_headers(client)
    assert client.get("/api/settings/config", headers=h).status_code == 200


def test_cfg_overrides_form_semantics(db_session):
    row = SystemConfig(key="es_host", value="saved.example", group_name="es")
    secret = SystemConfig(key="es_password", value="saved-secret", group_name="es")
    db_session.add_all([row, secret])
    db_session.commit()
    # 非密钥以表单为准（改了测新的，清空测空不回退已保存假成功）
    assert settings_api._cfg(db_session, "es_host", "", {"es_host": "new.example"}) == "new.example"
    assert settings_api._cfg(db_session, "es_host", "fallback", {"es_host": ""}) == "fallback"
    # 密钥留空 = 用已保存值（表单里没有明文）
    assert settings_api._cfg(db_session, "es_password", "", {"es_password": ""}) == "saved-secret"
    assert settings_api._cfg(db_session, "es_password", "", {"es_password": "typed"}) == "typed"


def test_test_es_post_uses_form_values(client, monkeypatch):
    seen = {}

    class FakeClient:
        def info(self):
            return {"cluster_name": "c", "version": {"number": "8.0"}}

    def fake_build(db, overrides=None):
        seen.update(overrides or {})
        return FakeClient()

    monkeypatch.setattr(settings_api, "_build_es_client", fake_build)
    h = login_headers(client)
    resp = client.post("/api/settings/test-es", headers=h,
                       json={"es_host": "form.example", "es_port": 9201})
    assert resp.json()["code"] == 200
    assert resp.json()["data"]["connected"] is True
    assert seen["es_host"] == "form.example"
    # GET 兼容：无 body 测已保存配置
    seen.clear()
    resp = client.get("/api/settings/test-es", headers=h)
    assert resp.json()["code"] == 200 and seen == {}


def test_test_endpoints_require_manage_system(client, viewer_user):
    h = login_headers(client, "viewer", "ViewPass1")
    assert client.post("/api/settings/test-es", headers=h, json={}).status_code == 403
    assert client.get("/api/settings/test-mysql", headers=h).status_code == 403
    assert client.post("/api/settings/test-grafana", headers=h, json={}).status_code == 403


def test_confirm_returns_per_channel_results(db_session, monkeypatch):
    """确认多渠道：results 逐渠道以台账真实状态为准，不写死 active。"""
    ab.set_enabled(db_session, True, "admin")
    entry = BlocklistEntry(ip="8.8.8.8", channel="cloudflare",
                           domain="example.com", status="pending",
                           source="manual", reason="t")
    db_session.add(entry)
    db_session.commit()

    class FakeChannel:
        def __init__(self, name):
            self.name = name

        def block(self, ip, domain=""):
            if self.name == "gcp":
                raise ab.BlockError("gcp denied")
            return "ref-" + self.name

    monkeypatch.setattr(
        ab, "get_channel",
        lambda db, name, client=None, **kw: FakeChannel(name))
    out = ab.confirm_entry(db_session, entry, operator="admin",
                           channels=["cloudflare", "gcp"],
                           domain="example.com")
    assert out["status"] == "active"
    by_channel = {r["channel"]: r for r in out["results"]}
    assert by_channel["cloudflare"]["status"] == "active"
    # GCP 实际失败就报 failed，不能跟着主渠道一起假成功
    assert by_channel["gcp"]["status"] == "failed"
    assert "gcp denied" in by_channel["gcp"]["message"]
