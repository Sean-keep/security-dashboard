"""第六轮评审第五批（稳定性）回归：P1-4/5/6/21/23/24。

- async 同步阻塞改同步 def 走线程池（封堵/规则执行预览/连接
  测试/登录 bcrypt）
- 封堵跨进程锁（MySQL GET_LOCK 按 Zone/规则粒度，封解续重试
  到期回查统一）
- external_ref 改 TEXT + 迁移
- 同 Zone 多域名解封引用计数、到期未清扫不被自愈加回
- 国家查询缓存 + IP 校验 + 先查台账
"""
import inspect
import io
import json
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from sqlalchemy import Text

from app.models.address import Address
from app.models.blocklist import BlocklistEntry
from app.models.config import SystemConfig
from app.services import auto_block as ab
from app.utils.timezone import local_now

_BACKEND = Path(__file__).resolve().parent.parent
_ROOT = _BACKEND.parent


# ── P1-21 async 改同步 def ───────────────────────────────────────────

def test_blocking_endpoints_are_sync_def():
    """同步 IO 接口必须是同步 def（FastAPI 线程池），不是 async
    堵事件循环。逐个钉住本批改的入口，防回退。"""
    from app.api import auth, blocklist, rules, settings
    from app.api.security import get_current_user
    from app.core.permissions import require_permission

    sync_endpoints = [
        # 封堵确认/解封/手动/续期/重试/回查/驳回/渠道连接测试
        blocklist.manual_block, blocklist.unblock, blocklist.renew,
        blocklist.retry, blocklist.confirm, blocklist.verify,
        blocklist.reject, blocklist.test_auto_block_channel,
        # 规则执行/预览/连接测试
        rules.es_health, rules.es_indices, rules.es_preview,
        rules.telegram_test, rules.promql_test, rules.run_rule,
        rules.execute_rule_endpoint,
        # 连接测试
        settings.test_es, settings.test_mysql,
        settings.test_prometheus, settings.test_grafana,
        # 登录/改密 bcrypt
        auth.login, auth.change_password,
        # 鉴权依赖本身查库，也走线程池
        get_current_user, require_permission("operate"),
    ]
    for fn in sync_endpoints:
        assert not inspect.iscoroutinefunction(fn), fn.__name__


# ── P1-4 跨进程锁 ────────────────────────────────────────────────────

class _FakeResult:
    def __init__(self, value):
        self._value = value

    def scalar(self):
        return self._value


class _FakeConn:
    def __init__(self, engine):
        self.engine = engine
        self.closed = False

    def execute(self, stmt, params=None):
        sql = str(stmt)
        self.engine.calls.append((sql, params))
        if "GET_LOCK" in sql:
            return _FakeResult(self.engine.get_lock_result)
        return _FakeResult(1)

    def close(self):
        self.closed = True


class _FakeBind:
    class dialect:
        name = "mysql"

    class url:
        database = "security_dashboard"

    def __init__(self, get_lock_result=1):
        self.get_lock_result = get_lock_result
        self.calls = []
        self.conns = []

    def connect(self):
        conn = _FakeConn(self)
        self.conns.append(conn)
        return conn


class _FakeDb:
    def __init__(self, bind):
        self._bind = bind

    def get_bind(self):
        return self._bind


def test_cross_process_lock_uses_mysql_get_lock():
    bind = _FakeBind(get_lock_result=1)
    db = _FakeDb(bind)
    with ab._resource_lock(db, "cloudflare-zone:zone1"):
        # 嵌套同名锁引用计数重入，不再向 MySQL 要第二次
        with ab._resource_lock(db, "cloudflare-zone:zone1"):
            pass
    sqls = [c[0] for c in bind.calls]
    assert sum("GET_LOCK" in s for s in sqls) == 1
    assert sum("RELEASE_LOCK" in s for s in sqls) == 1
    # 锁名在 MySQL 64 字符上限内
    name = bind.calls[0][1]["name"]
    assert len(name) <= 64
    assert bind.conns and all(c.closed for c in bind.conns)


def test_cross_process_lock_timeout_raises_not_bare_run():
    bind = _FakeBind(get_lock_result=0)
    db = _FakeDb(bind)
    with pytest.raises(ab.BlockError, match="繁忙"):
        with ab._block_lock(db, "8.8.8.8", "cloudflare", "example.com"):
            pass
    assert bind.conns and all(c.closed for c in bind.conns)


def test_lock_keys_are_zone_and_rule_granular(db_session):
    """资源锁键：CF 按 Zone、GCP 按项目+规则，不同 IP 同规则
    必须同锁（防读-改-写全集互相覆盖）。"""
    gcp = ab.GcpFirewallChannel(db_session)
    gcp.project_id, gcp.policy_name = "proj1", "deny"
    gcp.firewall_type, gcp.region = "classic", ""
    assert gcp._lock_key() == "gcp:proj1:classic::deny"
    # 操作锁键同 IP+渠道+域名一致、不同域名不同锁
    assert ab._lock_name(db_session, "op:cloudflare:8.8.8.8:a.com:") != \
        ab._lock_name(db_session, "op:cloudflare:8.8.8.8:b.com:")


# ── P1-6 同 Zone 多域名引用计数 ──────────────────────────────────────

def _set(db, key, value):
    row = db.query(SystemConfig).filter(SystemConfig.key == key).first()
    if row is None:
        row = SystemConfig(key=key, group_name="auto_block")
        db.add(row)
    row.value = value
    db.commit()


def _cf_client():
    state = {"rules": []}

    def handler(request):
        path = request.url.path
        if "entrypoint" in path:
            return httpx.Response(200, json={"success": True, "result": {
                "id": "rs1", "rules": state["rules"]}})
        if path.endswith("/rulesets/rs1/rules") and request.method == "POST":
            body = json.loads(request.content)
            rule = {"id": f"rule{len(state['rules']) + 1}", **body}
            state["rules"].append(rule)
            return httpx.Response(200, json={"success": True, "result": rule})
        if "/rulesets/rs1/rules/" in path and request.method == "PATCH":
            rid = path.rsplit("/", 1)[-1]
            body = json.loads(request.content)
            for r in state["rules"]:
                if r["id"] == rid:
                    r.update(body)
            return httpx.Response(200, json={"success": True, "result": {}})
        if "/rulesets/rs1/rules/" in path and request.method == "DELETE":
            rid = path.rsplit("/", 1)[-1]
            state["rules"] = [r for r in state["rules"] if r["id"] != rid]
            return httpx.Response(200, json={"success": True, "result": {}})
        return httpx.Response(404, json={"success": False, "errors": []})

    return httpx.Client(transport=httpx.MockTransport(handler)), state


def _cf_ips(state):
    ips = []
    for r in state["rules"]:
        ips.extend(ab.CloudflareChannel._parse_ips(r["expression"]))
    return ips


@pytest.fixture()
def cf_config(db_session):
    _set(db_session, "cf_api_token", "cf-secret-token")
    ab.save_config(db_session, {"cf_zone_ids": [
        {"name": "example.com", "zone_id": "zone1"}]}, "admin")


def test_same_zone_multi_domain_unblock_refcount(db_session, cf_config):
    """同 IP 打 a/b 两个子域名（同一 Zone）：解一条不能摘 IP，
    另一条台账仍 active 却实际未封；最后一条解封才摘除。"""
    client, state = _cf_client()
    for domain in ("a.example.com", "b.example.com"):
        out = ab.block_ip(db_session, "8.8.8.8", ["cloudflare"],
                          domain=domain, duration_hours=24,
                          operator="admin", client=client)
        assert out[0]["status"] == "active", out
    assert _cf_ips(state) == ["8.8.8.8"]
    entries = (db_session.query(BlocklistEntry)
               .order_by(BlocklistEntry.id).all())
    assert len(entries) == 2

    out = ab.unblock_entry(db_session, entries[0], client=client)
    assert out["status"] == "removed"
    # 引用计数 >0：IP 仍在规则里，b 域名封堵不受影响
    assert _cf_ips(state) == ["8.8.8.8"]
    assert entries[1].status == "active"

    out = ab.unblock_entry(db_session, entries[1], client=client)
    assert out["status"] == "removed"
    assert _cf_ips(state) == []


def test_expired_entry_not_healed_back(db_session, cf_config):
    """已到期未清扫的 IP 不被自愈加回规则。"""
    client, state = _cf_client()
    ab.block_ip(db_session, "8.8.4.4", ["cloudflare"],
                domain="example.com", duration_hours=1, client=client)
    entry = db_session.query(BlocklistEntry).one()
    entry.expires_at = local_now() - timedelta(minutes=5)
    db_session.commit()
    # 模拟规则被人工清掉后封另一个 IP：同步集合不应含到期 IP
    state["rules"] = []
    out = ab.block_ip(db_session, "1.1.1.1", ["cloudflare"],
                      domain="example.com", duration_hours=24,
                      client=client)
    assert out[0]["status"] == "active"
    assert _cf_ips(state) == ["1.1.1.1"]
    # 到期清扫照常结台账
    result = ab.expire_due_blocks(db_session, client=client)
    assert result == {"expired": 1, "failed": 0}
    assert _cf_ips(state) == ["1.1.1.1"]


# ── P1-5 external_ref TEXT ───────────────────────────────────────────

def test_external_ref_is_text_everywhere(db_session):
    assert isinstance(BlocklistEntry.__table__.c.external_ref.type, Text)
    long_ref = json.dumps({"script_id": 1, "output": "x" * 500})
    assert len(long_ref) > 256
    entry = BlocklistEntry(ip="8.8.8.8", channel="script",
                           status="active", external_ref=long_ref)
    db_session.add(entry)
    db_session.commit()
    db_session.refresh(entry)
    assert entry.external_ref == long_ref

    migration = (_BACKEND / "migrations"
                 / "20261231_blocklist_external_ref_text.sql")
    text = migration.read_text(encoding="utf-8")
    assert "MODIFY COLUMN external_ref TEXT" in text
    assert "information_schema" in text  # 幂等守卫
    init_sql = (_ROOT / "docs" / "mysql_init_dashboard.sql").read_text(
        encoding="utf-8")
    assert "external_ref TEXT" in init_sql
    assert "external_ref VARCHAR(256)" not in init_sql


# ── P1-23 国家查询缓存 + IP 校验 + 先查台账 ──────────────────────────

@pytest.fixture()
def country_cache_clean():
    from app.api import addresses
    addresses._COUNTRY_CACHE.clear()
    yield addresses
    addresses._COUNTRY_CACHE.clear()


def test_country_lookup_validates_ip_before_external(
        country_cache_clean, monkeypatch):
    addresses = country_cache_clean

    def _boom(*args, **kwargs):
        raise AssertionError("非法/内网 IP 不应外呼")

    monkeypatch.setattr(addresses.urllib.request, "urlopen", _boom)
    for bad in ("", "not-an-ip", "8.8.8.8/../../etc", "192.168.1.1",
                "10.0.0.1", "127.0.0.1", "169.254.169.254", "::1"):
        assert addresses._lookup_country_single(bad) == ""


def test_country_lookup_cached(country_cache_clean, monkeypatch):
    addresses = country_cache_clean
    calls = []

    def _fake_urlopen(req, timeout=0):
        calls.append(req.full_url)
        return io.BytesIO(json.dumps({"country": "US"}).encode())

    monkeypatch.setattr(addresses.urllib.request, "urlopen",
                        _fake_urlopen)
    assert addresses._lookup_country_single("8.8.8.8") == "美国"
    assert addresses._lookup_country_single("8.8.8.8") == "美国"
    assert len(calls) == 1  # 第二次走 TTL 缓存，不再外呼


def test_country_ledger_first_no_external(db_session, monkeypatch):
    """台账已有国家：规则写台账时直接用，不外呼。"""
    from app.services.rule_executor import RuleExecutor

    def _boom(ip):
        raise AssertionError("台账已有国家不应外呼")

    monkeypatch.setattr(
        "app.services.rule_executor._lookup_country_single", _boom)
    old = Address(ip_address="8.8.8.8", country="美国", status="active",
                  attack_count=1,
                  created_at=local_now() - timedelta(days=1))
    db_session.add(old)
    db_session.commit()
    ex = RuleExecutor(db_session)
    action = {"table": "addresses", "mapping": {
        "ip_address": "src_ip", "domain": "server_name",
        "attack_count": "count", "severity": "high"}}
    ex._write_mysql(action, [{"src_ip": "8.8.8.8",
                              "server_name": "a.example.com",
                              "count": 2}])
    rows = (db_session.query(Address)
            .order_by(Address.id.desc()).all())
    assert rows[0].country == "美国"


# ── P1-24 pre-merge 脚本存在且可执行 ─────────────────────────────────

def test_pre_merge_script_exists():
    script = _ROOT / "scripts" / "pre-merge.sh"
    assert script.exists()
    text = script.read_text(encoding="utf-8")
    assert "pytest" in text and "npm run lint" in text
    assert "npm run build" in text
