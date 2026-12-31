"""规则列表索引显示：以用户选择的阶段索引为准，不误显系统默认索引。

回归：新建规则选 admin 索引，列表显示 nginx（系统默认）。
根因是 rule.es_index 冗余字段在新建时被写成默认索引，
用户改阶段索引时没跟随，列表又展示 es_index。
"""
import json

from tests.conftest import login_headers


def test_create_rule_es_index_follows_stage_index(client, admin_user, db_session):
    headers = login_headers(client)
    created = client.post("/api/rules", json={
        "name": "admin 索引规则",
        "es_index": "online*nginx*",  # 前端旧行为：误送默认索引
        "stages": [{"id": "s1", "index": "online*admin*"}],
    }, headers=headers).json()["data"]
    assert created["es_index"] == "online*admin*"

    listed = client.get("/api/rules", headers=headers).json()["data"]
    rows = listed.get("list") or listed.get("items") or [] if isinstance(listed, dict) else listed
    row = next(r for r in rows if r["id"] == created["id"])
    assert row["es_index"] == "online*admin*"


def test_legacy_rule_display_corrected_without_migration(client, admin_user, db_session):
    """存量规则 es_index 已存错，列表接口按阶段索引纠正显示。"""
    from app.models.rule import Rule

    rule = Rule(
        name="存量规则",
        es_index="online*nginx*",
        stages=json.dumps([{"id": "s1", "index": "online*admin*"}]),
        source_type="logs",
    )
    db_session.add(rule)
    db_session.commit()

    headers = login_headers(client)
    got = client.get(f"/api/rules/{rule.id}", headers=headers).json()["data"]
    assert got["es_index"] == "online*admin*"


def test_update_rule_stage_index_syncs_es_index(client, admin_user, db_session):
    headers = login_headers(client)
    created = client.post("/api/rules", json={
        "name": "改索引规则",
        "stages": [{"id": "s1", "index": "online*nginx*"}],
    }, headers=headers).json()["data"]
    assert created["es_index"] == "online*nginx*"

    resp = client.put(f"/api/rules/{created['id']}", json={
        "es_index": "online*nginx*",
        "stages": [{"id": "s1", "index": "online*admin*"}],
    }, headers=headers)
    assert resp.status_code == 200, resp.text
    got = client.get(f"/api/rules/{created['id']}", headers=headers).json()["data"]
    assert got["es_index"] == "online*admin*"
