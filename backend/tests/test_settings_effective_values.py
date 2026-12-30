"""设置页展示实际生效值：DB 空/种子默认值回退 .env，页面保存优先。

部署时 ES/MySQL/登录策略常只写在 backend/.env，DB 里只有种子默认值；
旧接口只回 DB 值，连接设置默认只剩页面填的 Grafana 有内容。
密钥任何状态只报已配置，永不回明文。
"""
import pytest

from tests.conftest import login_headers


@pytest.fixture()
def env_settings(monkeypatch):
    from app.core.config import settings

    touched = []

    def set_env(attr, value):
        touched.append(attr)
        monkeypatch.setattr(settings, attr, value)

    yield set_env
    for attr in touched:
        settings.model_fields_set.discard(attr)


def _seed(db, pairs):
    from app.models.config import SystemConfig

    for key, val in pairs:
        row = db.query(SystemConfig).filter(SystemConfig.key == key).first()
        if row is None:
            db.add(SystemConfig(key=key, value=val, label=key, group_name="test"))
        else:
            row.value = val
    db.commit()


def _config(client, headers):
    resp = client.get("/api/settings/config", headers=headers)
    assert resp.status_code == 200
    flat = {}
    for rows in resp.json()["data"].values():
        for row in rows:
            flat[row["key"]] = row
    return flat, resp.text


def test_env_values_shown_when_db_blank_or_seeded(client, db_session, env_settings):
    h = login_headers(client)
    _seed(db_session, [
        ("es_host", ""), ("es_port", "9200"), ("es_user", ""), ("es_password", ""),
        ("mysql_host", "localhost"), ("mysql_password", ""),
        ("login_max_attempts", "5"),
    ])
    env_settings("ES_HOST", "es.env.internal")
    env_settings("ES_PORT", 9243)
    env_settings("ES_USER", "elastic")
    env_settings("ES_PASSWORD", "EnvSecretES!")
    env_settings("MYSQL_HOST", "mysql.env.internal")
    env_settings("MYSQL_PASSWORD", "EnvSecretMySQL!")
    env_settings("LOGIN_MAX_ATTEMPTS", 9)

    flat, raw = _config(client, h)
    assert flat["es_host"]["value"] == "es.env.internal"
    assert flat["es_host"]["source"] == "env"
    # 种子默认值 9200 不能遮住 .env 显式端口
    assert flat["es_port"]["value"] == "9243"
    assert flat["es_port"]["source"] == "env"
    assert flat["es_user"]["value"] == "elastic"
    assert flat["mysql_host"]["value"] == "mysql.env.internal"
    assert flat["mysql_host"]["source"] == "env"
    assert flat["login_max_attempts"]["value"] == "9"
    assert flat["login_max_attempts"]["source"] == "env"
    # 密钥：env 里有也算已配置，但永不明文
    assert flat["es_password"]["value"] == ""
    assert flat["es_password"]["secret_set"] is True
    assert flat["es_password"]["source"] == "env"
    assert flat["mysql_password"]["secret_set"] is True
    assert "EnvSecretES!" not in raw
    assert "EnvSecretMySQL!" not in raw


def test_db_value_wins_over_env(client, db_session, env_settings):
    h = login_headers(client)
    _seed(db_session, [("es_host", "es.db.internal"), ("es_password", "DbSecret!")])
    env_settings("ES_HOST", "es.env.internal")
    env_settings("ES_PASSWORD", "EnvSecret!")

    flat, raw = _config(client, h)
    assert flat["es_host"]["value"] == "es.db.internal"
    assert flat["es_host"]["source"] == "db"
    assert flat["es_password"]["secret_set"] is True
    assert flat["es_password"]["source"] == "db"
    assert "DbSecret!" not in raw and "EnvSecret!" not in raw


def test_page_save_overrides_env(client, db_session, env_settings):
    h = login_headers(client)
    _seed(db_session, [("es_host", "")])
    env_settings("ES_HOST", "es.env.internal")

    resp = client.put("/api/settings/config",
                      json={"updates": {"es_host": "es.page.internal"}}, headers=h)
    assert resp.json()["code"] == 200
    flat, _raw = _config(client, h)
    assert flat["es_host"]["value"] == "es.page.internal"
    assert flat["es_host"]["source"] == "db"


def test_missing_rows_still_returned_for_cards(client, db_session):
    """种子关掉/行缺失时四张连接卡的 key 也要齐全，页面不空白。"""
    h = login_headers(client)
    flat, _raw = _config(client, h)
    for key in ("es_host", "mysql_host", "grafana_url", "script_python_bin",
                "login_max_attempts"):
        assert key in flat
