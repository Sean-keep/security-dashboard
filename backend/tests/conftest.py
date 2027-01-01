"""
Test fixtures — SQLite in-memory DB, insecure-default escape hatch, seeded admin.
"""
import os

# Must be set BEFORE app.core.config is imported: Settings validates secrets
# at construction time and refuses to build with placeholder keys.
os.environ.setdefault("ALLOW_INSECURE_DEFAULTS", "1")
os.environ.setdefault("USE_SQLITE", "1")
os.environ.setdefault("SECRET_KEY", "test-secret-key-not-for-production-use")
os.environ.setdefault("JWT_SECRET_KEY", "test-jwt-secret-key-not-for-production")
os.environ.setdefault("SEED_SYSTEM_CONFIG", "0")
os.environ.setdefault("ENABLE_SCRIPT_EXECUTION", "1")
# 测试机不建 secscript 隔离用户：显式 false = 已确认降级风险
# （生产默认拒绝降级，见晚评审 P1-4）；拒绝/页面风险确认路径在
# test_evening_batch2_authz_script.py 等里单独打开测。
os.environ.setdefault("SCRIPT_ISOLATION_STRICT", "0")

import logging  # noqa: E402

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app.models.base import Base, get_db  # noqa: E402


@pytest.fixture()
def engine():
    eng = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    # Import every model so metadata is complete.
    import app.models  # noqa: F401
    Base.metadata.create_all(bind=eng)
    yield eng
    Base.metadata.drop_all(bind=eng)
    eng.dispose()


@pytest.fixture()
def db_session(engine):
    Session = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    session = Session()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def admin_user(db_session):
    """系统管理员。名字里带 admin 是历史包袱 —— 老测试都按这个名取，
    角色本身已经是三权分立里的 sys_admin，不是旧的一把抓 admin。"""
    from app.api.security import get_password_hash
    from app.models.user import User

    user = User(
        username="admin",
        password_hash=get_password_hash("AdminPass1"),
        nickname="Admin",
        role="sys_admin",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


@pytest.fixture()
def sec_admin_user(db_session):
    """安全管理员 —— 持「授权」那把钥匙。"""
    from app.api.security import get_password_hash
    from app.models.user import User

    user = User(
        username="sec",
        password_hash=get_password_hash("SecPass1!"),
        nickname="Sec",
        role="sec_admin",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


@pytest.fixture()
def audit_admin_user(db_session):
    """审计管理员 —— 只看审计，其余什么钥匙都没有。"""
    from app.api.security import get_password_hash
    from app.models.user import User

    user = User(
        username="audit",
        password_hash=get_password_hash("AuditPass1"),
        nickname="Audit",
        role="audit_admin",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


@pytest.fixture()
def operator_user(db_session):
    from app.api.security import get_password_hash
    from app.models.user import User

    user = User(
        username="operator",
        password_hash=get_password_hash("OperPass1"),
        nickname="Op",
        role="operator",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


@pytest.fixture()
def viewer_user(db_session):
    from app.api.security import get_password_hash
    from app.models.user import User

    user = User(
        username="viewer",
        password_hash=get_password_hash("ViewPass1"),
        nickname="View",
        role="viewer",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


@pytest.fixture()
def client(engine, admin_user):
    from app.main import app

    Session = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    def _override_get_db():
        session = Session()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = _override_get_db
    # client= 回环对端：模拟同机反代/直连的真实 socket 对端。
    # 默认 testclient 非 IP，对端未知时 get_client_ip 返回空串
    # fail-closed（评审 20270101晚 P1-2），不再假回退 127.0.0.1。
    with TestClient(app, headers={"Origin": "http://testserver"},
                    client=("127.0.0.1", 50000)) as c:  # 模拟浏览器同源写请求带 Origin
        yield c
    app.dependency_overrides.clear()


def login_headers(client, username="admin", password="AdminPass1"):
    """Log in and return an Authorization header dict (Bearer path)."""
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    token = resp.json()["data"]["token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(autouse=True)
def _restore_logging_state():
    """每个测试后恢复全局 logging 状态，防顺序污染。

    alembic fileConfig / 个别测试改 logger.disabled、level 或
    handlers 后不恢复，后跑的 caplog 断言会莫名失败（全量红、
    单跑绿）。快照全部已注册 logger + root，测试结束还原；
    测试中新创建的 logger 只清 disabled 标记。"""
    def _snapshot():
        state = {}
        for name, logger in list(
                logging.Logger.manager.loggerDict.items()):
            if isinstance(logger, logging.Logger):
                state[name] = (logger.disabled, logger.level,
                               list(logger.handlers), logger.propagate)
        root = logging.getLogger()
        state[""] = (root.disabled, root.level,
                     list(root.handlers), root.propagate)
        return state

    before = _snapshot()
    yield
    for name, logger in list(logging.Logger.manager.loggerDict.items()):
        if not isinstance(logger, logging.Logger):
            continue
        if name in before:
            (logger.disabled, logger.level,
             logger.handlers, logger.propagate) = (
                before[name][0], before[name][1],
                list(before[name][2]), before[name][3])
        else:
            logger.disabled = False
    root = logging.getLogger()
    (root.disabled, root.level, root.handlers, root.propagate) = (
        before[""][0], before[""][1], list(before[""][2]),
        before[""][3])
