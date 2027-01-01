"""
Settings API Endpoints - System Configuration
"""
import re
import threading
from contextlib import contextmanager
from urllib.parse import urlparse
from datetime import datetime

from app.utils.timezone import local_now
from typing import List, Dict, Any, Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import text as sa_text
from sqlalchemy.orm import Session
from pydantic import BaseModel

from app.models.base import get_db
from app.models.user import User
from app.models.config import SystemConfig, is_secret_config_key
from app.models.operation_log import OperationLog
from app.core.config import config_bool, effective_config_value, settings as app_settings
from app.core.es_index import validate_es_index_pattern
from app.core.http_client import safe_urlopen
from app.core.secrets import is_encrypted, is_hashed_token
from app.schemas.common import Response
from app.api.security import get_current_user, get_password_hash, verify_password
from app.core.permissions import (
    CAN_ASSIGN_MATRIX,
    PERMISSIONS,
    ROLE_DESCRIPTIONS,
    ROLE_LABELS,
    ROLE_PERMISSIONS,
    SEPARATION_OF_POWERS,
    VALID_ROLES,
    assert_can_modify_account,
    ensure_role_permissions,
    has_permission,
    normalize_role,
    permission_matrix,
    permissions_for,
    require_permission,
    save_role_permissions,
)
from app.core.policy import validate_password_strength
from app.services.script_execution import (
    DEGRADED_RISK_CONFIG_KEY,
    SCRIPT_EXECUTION_CONFIG_KEY,
    degraded_risk_state,
    script_execution_state,
)
from app.services.login_ip_allowlist import (
    LOGIN_IP_ALLOWLIST_KEY,
    get_client_ip,
    ip_allowed,
    load_allowlist,
    parse_allowlist,
)

router = APIRouter(prefix="/settings", tags=["Settings"])

# 出站一律不回传这类 key 的明文。TG 那套（_redact_actions + 留空保持）是同项目的
# 正确模板，这里补上 —— 早先 GET /settings/config 会把 es_password / mysql_password /
# grafana_api_key 等原样吐给任意登录用户，而 ConnectionPanel 界面上还显示成 ********。
# 与模型层落库加密用同一套判定（app.models.config.is_secret_config_key），
# 避免「界面掩码了但落库没加密」或反过来。


def _is_runtime_key(key: str) -> bool:
    """运行态键 —— 调度器自己在写的东西，不是配置。

    早先 `scheduler_heartbeat` 会跟着 GET /settings/config 原样吐到系统设置页上，
    分组还是 `general`：一串 ISO 时间戳混在可编辑配置里，看着像坏了的字段，
    而且 PUT /settings/config 还允许人去改它 —— 改完调度器状态就假了。
    """
    k = (key or "").strip()
    return k.startswith("scheduler_") or k.startswith("runtime_")


def _is_secret_key(key: str) -> bool:
    return is_secret_config_key(key)


def _audit(db, username, action, target="", status="success", detail=""):
    """高风险动作审计（操作者/动作/对象/结果）。只 add 不 commit，
    跟随调用方的事务一起落库 —— 动作回滚时审计也不该单独留下成功记录。"""
    db.add(OperationLog(
        log_type="operation", username=username or "", action=action,
        target=str(target)[:255], status=status, detail=str(detail)[:2000],
    ))


def _mask_config_row(row: SystemConfig) -> dict:
    secret = _is_secret_key(row.key)
    # 实际生效值：DB 空/只有种子默认值时回退 .env（ES/MySQL 常只配在
    # .env，页面只读 DB 会显示未配置）。密钥只判是否已配置，不回明文，
    # 也不触发解密（密钥不对时不该让配置页整体 500）。
    if secret:
        db_set = bool(row.stored_value.strip())
        _env_val, env_source = effective_config_value(row.key, "")
        env_set = env_source == "env"
        value, source = "", ("db" if db_set else "env" if env_set else "default")
        secret_set = db_set or env_set
    else:
        value, source = effective_config_value(row.key, row.value)
        secret_set = None
    return {
        "id": row.id,
        "key": row.key,
        "value": value,
        "source": source,
        "secret_set": secret_set,
        "label": row.label,
        "description": row.description,
        "group_name": row.group_name,
    }


# === User Management（三权分立） ===
#
# 账号管理（manage_accounts）和授权（manage_authz）是两把不同的钥匙：
#   系统管理员建号 / 禁用 / 重置密码 —— 建号时的初始角色属「初始任命」；
#   安全管理员改角色 —— 后续变更属「授权」。
# 把两件事塞进同一个接口（旧的 PUT /users 既改昵称又改角色）等于把两把钥匙
# 合成一把，三权分立从接口层就漏了。所以角色变更单独开一个路由。

class UserCreate(BaseModel):
    username: str
    password: str
    nickname: str = ""
    role: str = "operator"
    is_active: bool = True


class UserUpdate(BaseModel):
    """账号资料。**故意不含 role** —— 改角色走 /users/{id}/role。"""
    nickname: str = None
    is_active: bool = None
    password: str = None
    old_password: str = None  # 改自己密码时必填（验旧密）


class UserRoleUpdate(BaseModel):
    role: str


def _user_row(u: User) -> dict:
    return {
        "id": u.id,
        "username": u.username,
        "nickname": u.nickname,
        "role": u.role,
        "is_active": u.is_active,
        "last_login": u.last_login.isoformat() if u.last_login else None,
        "login_count": u.login_count or 0,
        "must_change_password": bool(getattr(u, "must_change_password", False)),
        "created_at": u.created_at.isoformat() if u.created_at else None,
    }


def _count_other_active_sys_admins(db: Session, exclude_id: int) -> int:
    return _count_other_active_role(db, exclude_id, "sys_admin")


def _count_other_active_role(db: Session, exclude_id: int, role: str) -> int:
    return (
        db.query(User)
        .filter(User.id != exclude_id, User.role == role,
                User.is_active.is_(True))
        .count()
    )


def _active_role_count(db: Session, role: str) -> int:
    return (
        db.query(User)
        .filter(User.role == role, User.is_active.is_(True))
        .count()
    )


# 三权在任者角色：任一角色的最后一个在任者都不能被禁用/删除/改走，
# 否则该把钥匙无人持有且（sec/audit）无法再任命，平台锁死。
_HOLDER_ROLES = ("sys_admin", "sec_admin", "audit_admin")
_HOLDER_LOCK_REASON = {
    "sys_admin": "否则没人能再建号",
    "sec_admin": "否则没人能再授权（改角色），三权锁死",
    "audit_admin": "否则没人能再看审计日志",
}


def _last_holder_block_reason(db: Session, user: User, verb: str) -> str:
    """user 是其三权角色最后一个在任者时的拒绝原因，空串 = 放行。

    只护「在任」（is_active）：已禁用的账号不算在任者，清理它不
    影响钥匙归属；反过来，另一个同角色账号若已禁用，也不算接班人。
    """
    role = normalize_role(user.role)
    if role not in _HOLDER_ROLES or not user.is_active:
        return ""
    if _count_other_active_role(db, user.id, role) > 0:
        return ""
    return (f"不能{verb}最后一个在任{ROLE_LABELS[role]}，"
            f"{_HOLDER_LOCK_REASON[role]}；请先任命接班人再操作")


# 用户管理临界区锁：缺位任命与最后在任者护栏都是「先数人头再动手」，
# 并发下两人同时数到「还有一个/还缺位」会双双放行（两个 sec 互降、
# 两个 sys 同时直建两个 sec）。进程内锁串行化本进程，MySQL 再加
# GET_LOCK 跨进程；SQLite 单写者 + 进程内锁足够。
_user_mgmt_lock = threading.Lock()


@contextmanager
def _user_management_critical_section(db: Session):
    with _user_mgmt_lock:
        # GET_LOCK 绑专用连接：业务会话 commit 后连接回池，锁若绑在
        # 业务连接上会残留在池里（RELEASE 可能落到另一条连接上），
        # 后续操作被一把没人持有的锁挡住。专用连接持有到业务
        # commit 完成后再释放，数人头与落库对其他进程原子可见。
        lock_conn = None
        try:
            if db.bind is not None and db.bind.dialect.name == "mysql":
                lock_conn = db.bind.connect()
                got = lock_conn.execute(
                    sa_text("SELECT GET_LOCK('sd_user_mgmt', 5)")).scalar()
                if got != 1:
                    raise HTTPException(
                        status_code=409,
                        detail="用户管理正被其他操作占用，请稍后重试")
            yield
        finally:
            if lock_conn is not None:
                try:
                    lock_conn.execute(
                        sa_text("SELECT RELEASE_LOCK('sd_user_mgmt')"))
                except Exception:
                    pass
                lock_conn.close()


# 账号管理护栏（2027-01-01 评审 P1-3 + 晚评审 P1-3）：建号者掌握
# 初始密码、重置者掌握新密码 —— 能给审计/安全管理员建号或重置
# 密码，就能冒充他们，三权分立名存实亡。所以：
# - 已有在任者时不能直接创建安全/审计管理员账号，也不能创建权限
#   高于自身（目标角色权限集不是自身子集）的账号；任命路径是先建
#   普通账号、本人改掉初始密码后，由安全管理员改角色（见
#   update_user_role）。
# - **缺位例外（受控任命）**：该角色一个在任者都没有时（首装只建
#   sys_admin、或唯一在任者已失效），系统管理员可直建首任——否则
#   第一个 sec/audit 永远产生不了，只能改库。直建强制改密
#   （must_change_password，未改密前除改密外接口一律 403）+ 审计
#   单独记「缺位任命」；一旦有人在任，例外立即关闭。禁用/删除/
#   改走最后一个在任者被护栏挡住，sys 无法先制造缺位再直建傀儡。
# - 不能重置安全/审计管理员（及权限高于自身角色）账号的密码；
#   本人忘记密码走线下核验后由安全管理员先降为普通角色再重置，
#   或直接新建账号重新任命。重置自己/普通账号不受影响。
_PROTECTED_ACCOUNT_ROLES = ("sec_admin", "audit_admin")


def _is_vacant(db: Session, role: str) -> bool:
    """该三权角色是否缺位（无在任者）。已禁用账号不占位。"""
    return _active_role_count(db, role) == 0


def _account_guard_reason(db: Session, actor: User, target_role: str,
                          action: str) -> str:
    """建号/重置密码护栏。返回拒绝原因，空串 = 放行。"""
    role = normalize_role(target_role)
    # 同级三权在任者互重置（深夜 P1-8）：sys_admin 重置另一个
    # sys_admin 掌握新密码即可冒充同级。重置自己走自改密验旧密
    # 路径（调用方已排除 self），这里只拦重置他人同级。
    if action == "reset" and role in _HOLDER_ROLES \
            and role == normalize_role(actor.role):
        return (f"不能重置同级{ROLE_LABELS[role]}账号的密码"
                f"（重置者掌握新密码，等于可冒充同级）。请线下"
                f"核验本人后，由安全管理员先改为普通角色再重置，"
                f"或新建账号重新任命")
    if role in _PROTECTED_ACCOUNT_ROLES:
        if action == "create":
            if _is_vacant(db, role):
                return ""  # 缺位受控任命，见 create_user
            return (f"不能直接创建{ROLE_LABELS[role]}账号（已有在任者；"
                    f"初始密码由创建者掌握，等于可冒充该角色）。请先创建"
                    f"普通账号，本人修改初始密码后，由安全管理员改角色任命")
        return (f"不能重置{ROLE_LABELS[role]}账号的密码（重置者掌握新密码，"
                f"等于可冒充该角色）。请线下核验本人后，由安全管理员先改"
                f"为普通角色再重置，或新建账号重新任命")
    actor_perms = permissions_for(actor.role, db)
    target_perms = permissions_for(role, db)
    if not target_perms <= actor_perms:
        return (f"不能{'创建' if action == 'create' else '重置'}权限高于自身"
                f"的「{ROLE_LABELS[role]}」账号（其权限含自身没有的 "
                f"{sorted(target_perms - actor_perms)}）")
    return ""


@router.get("/users", response_model=Response[List[dict]])
async def list_users(
    db: Session = Depends(get_db),
    # 建号的人和授权的人都要能看到名单 —— 但只有各自那一半能动。
    current_user: User = Depends(require_permission("manage_accounts", "manage_authz")),
):
    """List all users. Held by 系统管理员（账号）and 安全管理员（授权）."""
    rows = db.query(User).order_by(User.created_at.desc()).all()
    return Response(data=[_user_row(u) for u in rows])


@router.post("/users", response_model=Response)
async def create_user(
    request: UserCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_accounts")),
):
    """Create a user (系统管理员). The role here is 初始任命 —— 后续变更归授权。

    sec/audit 缺位时走受控任命（直建首任 + 强制改密 + 审计）；
    已有在任者时直建被护栏拒绝。判定与落库在同一临界区内，
    并发直建不会双双钻过缺位判定。
    """
    with _user_management_critical_section(db):
        return _create_user_impl(request, db, current_user)


def _create_user_impl(request: UserCreate, db: Session,
                      current_user: User) -> Response:
    try:
        validate_password_strength(request.password)
    except ValueError as exc:
        return Response(code=400, msg=str(exc))

    if db.query(User).filter(User.username == request.username).first():
        return Response(code=409, msg="用户名已存在")

    if request.role not in VALID_ROLES:
        return Response(code=400, msg=f"角色必须是 {'/'.join(VALID_ROLES)} 之一")

    guard = _account_guard_reason(db, current_user, request.role, "create")
    if guard:
        _audit(db, current_user.username, "创建用户", request.username,
               status="failure", detail=f"role={request.role}; {guard}")
        db.commit()
        return Response(code=403, msg=guard)

    # 缺位受控任命：该角色无在任者时 sys 直建首任。强制启用
    # （建个禁用的占位账号会让缺位判定一直开着，可批量预置傀儡
    # 再逐个启用）+ 强制改密（下方 must_change_password，未改密
    # 前除改密外接口一律 403）+ 审计单独记「缺位任命」。
    bootstrap = (request.role in _PROTECTED_ACCOUNT_ROLES
                 and _is_vacant(db, request.role))
    user = User(
        username=request.username,
        password_hash=get_password_hash(request.password),
        nickname=request.nickname or request.username,
        role=request.role,
        is_active=True if bootstrap else request.is_active,
        # 初始密码是管理员设的，本人首次登录必须改掉。
        must_change_password=True,
    )

    db.add(user)
    if bootstrap:
        _audit(db, current_user.username,
               f"缺位任命{ROLE_LABELS[request.role]}", request.username,
               detail=f"role={request.role}; 该角色无在任者，系统管理员"
                      f"受控直建首任；must_change_password=true")
    else:
        _audit(db, current_user.username, "创建用户", request.username,
               detail=f"role={request.role}")
    db.commit()

    if bootstrap:
        return Response(
            msg=f"已缺位任命「{request.username}」为"
                f"{ROLE_LABELS[request.role]}（该角色此前无在任者）；"
                f"本人首次登录必须修改初始密码，任命已记录审计日志")
    return Response(msg="用户创建成功")


@router.put("/users/{user_id}", response_model=Response)
async def update_user(
    user_id: int,
    request: UserUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_accounts")),
):
    """Update account profile (系统管理员). 角色不在这里改 —— 见 /users/{id}/role。"""
    with _user_management_critical_section(db):
        return _update_user_impl(user_id, request, db, current_user)


def _update_user_impl(user_id: int, request: UserUpdate, db: Session,
                      current_user: User) -> Response:
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        return Response(code=404, msg="用户不存在")

    # 全部护栏先于任何字段变更判定：被拒时昵称/启停也不该顺带
    # 改掉，审计 commit 更不能把半成品变更一起落库。
    if request.password and user.id != current_user.id:
        guard = _account_guard_reason(db, current_user, user.role, "reset")
        if guard:
            _audit(db, current_user.username, "重置用户密码", user.username,
                   status="failure", detail=guard)
            db.commit()
            return Response(code=403, msg=guard)
    if request.password and user.id == current_user.id:
        # 自改密验旧密（深夜 P1-8）：被盗 access token 不能直接
        # 改密锁死主人；正常改密走 /auth/change-password 同口径。
        if not request.old_password or not verify_password(
                request.old_password, user.password_hash):
            _audit(db, current_user.username, "修改密码", user.username,
                   status="failure", detail="自改密未提供或旧密码不正确")
            db.commit()
            return Response(
                code=401,
                msg="修改自己密码必须提供正确的旧密码（old_password）")
    if request.password:
        try:
            validate_password_strength(request.password)
        except ValueError as exc:
            _audit(db, current_user.username,
                   "修改密码" if user.id == current_user.id
                   else "重置用户密码",
                   user.username, status="failure", detail=str(exc))
            db.commit()
            return Response(code=400, msg=str(exc))
    if request.is_active is not None and request.is_active is False \
            and user.is_active:
        try:
            assert_can_modify_account(current_user, user, action="disable")
        except HTTPException as exc:
            _audit(db, current_user.username, "禁用用户", user.username,
                   status="failure", detail=str(exc.detail))
            db.commit()
            return Response(code=400, msg=str(exc.detail))
        # 护最后一个在任者（sys/sec/audit 一视同仁）：禁用唯一
        # sec 后再走缺位直建傀儡的路也一并堵死。
        block = _last_holder_block_reason(db, user, "禁用")
        if block:
            _audit(db, current_user.username, "禁用用户", user.username,
                   status="failure", detail=block)
            db.commit()
            return Response(code=400, msg=block)

    if request.nickname is not None and request.nickname != user.nickname:
        _audit(db, current_user.username, "更新用户资料", user.username,
               detail=f"nickname: {user.nickname} -> {request.nickname}")
        user.nickname = request.nickname

    if request.is_active is not None \
            and bool(request.is_active) != bool(user.is_active):
        user.is_active = request.is_active
        _audit(db, current_user.username,
               "启用用户" if request.is_active else "禁用用户",
               user.username, detail=f"role={user.role}")
        if not request.is_active:
            # 禁用即撤销全部 refresh 会话，与重置密码同口径。
            from app.api.security import revoke_all_user_sessions
            revoke_all_user_sessions(db, user.id)

    if request.password:
        user.password_hash = get_password_hash(request.password)
        # 管理员重置的密码是临时密码，本人登录后必须改；自己改自己不算。
        if user.id != current_user.id:
            user.must_change_password = True
            _audit(db, current_user.username, "重置用户密码", user.username)
        else:
            _audit(db, current_user.username, "修改密码", user.username,
                   detail="经用户管理自改密（已验旧密码）")
        # 重置/修改密码后撤销该用户全部 refresh 会话，旧 token 不能再续期
        from app.api.security import revoke_all_user_sessions
        revoke_all_user_sessions(db, user.id)

    db.commit()
    return Response(msg="更新成功")


@router.put("/users/{user_id}/role", response_model=Response)
async def update_user_role(
    user_id: int,
    request: UserRoleUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_authz")),
):
    """Change a user's role (安全管理员 only). 这就是「授权」那把钥匙。"""
    with _user_management_critical_section(db):
        return _update_user_role_impl(user_id, request, db, current_user)


def _update_user_role_impl(user_id: int, request: UserRoleUpdate,
                           db: Session, current_user: User) -> Response:
    if request.role not in VALID_ROLES:
        return Response(code=400, msg=f"角色必须是 {'/'.join(VALID_ROLES)} 之一")

    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        return Response(code=404, msg="用户不存在")

    try:
        assert_can_modify_account(current_user, user, action="role-change")
    except HTTPException as exc:
        return Response(code=400, msg=str(exc.detail))

    new_role = request.role
    # 任命护栏（评审 P1-3）：账号还带着管理员设的初始密码
    # （must_change_password）时不能任命为管理员角色 —— 创建者知道
    # 初始密码，任命完就能冒充登录。本人改掉初始密码后再任命。
    if new_role in ("sys_admin",) + _PROTECTED_ACCOUNT_ROLES \
            and getattr(user, "must_change_password", False):
        return Response(
            code=400,
            msg=f"「{user.username}」尚未修改初始密码，不能任命为"
                f"{ROLE_LABELS[new_role]}（初始密码由创建者掌握）；"
                f"请本人登录改密后再任命")
    # 把最后一个在任者改走（sys/sec/audit）等于禁用它：钥匙无人
    # 持有。先任命接班人，再改这位。
    if normalize_role(user.role) != new_role:
        block = _last_holder_block_reason(db, user, "改走")
        if block:
            _audit(db, current_user.username, "变更用户角色", user.username,
                   status="failure",
                   detail=f"{user.role} -> {new_role}; {block}")
            db.commit()
            return Response(code=400, msg=block)

    old_role = user.role
    user.role = new_role
    _audit(db, current_user.username, "变更用户角色", user.username,
           detail=f"{old_role} -> {new_role}")
    db.commit()
    return Response(
        msg=f"已将「{user.username}」的角色从 {ROLE_LABELS.get(normalize_role(old_role), old_role)} "
            f"改为 {ROLE_LABELS.get(new_role, new_role)}",
        data={"user_id": user.id, "old_role": old_role, "role": new_role},
    )


@router.delete("/users/{user_id}", response_model=Response)
async def delete_user(
    user_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_accounts")),
):
    """Delete user (系统管理员)."""
    with _user_management_critical_section(db):
        return _delete_user_impl(user_id, db, current_user)


def _delete_user_impl(user_id: int, db: Session,
                      current_user: User) -> Response:
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        return Response(code=404, msg="用户不存在")

    try:
        assert_can_modify_account(current_user, user, action="delete")
    except HTTPException as exc:
        _audit(db, current_user.username, "删除用户", user.username,
               status="failure", detail=str(exc.detail))
        db.commit()
        return Response(code=400, msg=str(exc.detail))

    block = _last_holder_block_reason(db, user, "删除")
    if block:
        _audit(db, current_user.username, "删除用户", user.username,
               status="failure", detail=block)
        db.commit()
        return Response(code=400, msg=block)

    _audit(db, current_user.username, "删除用户", user.username,
           detail=f"role={user.role}")
    db.delete(user)
    db.commit()

    return Response(msg="删除成功")


@router.get("/permissions", response_model=Response[dict])
async def get_permission_matrix(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """三权分立矩阵 + 当前用户的权限点。任意登录用户可看 —— 这不是秘密，
    正是让人看懂「谁能干什么」的界面。矩阵存在 ``role_permissions`` 表里，
    系统管理员可在界面上勾选分配。"""
    ensure_role_permissions(db)
    return Response(data={
        "permissions": list(PERMISSIONS),
        "separation_of_powers": list(SEPARATION_OF_POWERS),
        "roles": list(permission_matrix(db)),
        "role_labels": ROLE_LABELS,
        "role_descriptions": ROLE_DESCRIPTIONS,
        # 「恢复默认」按钮的权威来源，不是前端那份副本
        "defaults": {r: sorted(ps) for r, ps in ROLE_PERMISSIONS.items()},
        "my_role": normalize_role(current_user.role),
        "my_permissions": sorted(permissions_for(current_user.role, db)),
        # 能不能进编辑态（勾选分配）。系统管理员走 manage_accounts 这把钥匙
        "can_assign": has_permission(current_user, *CAN_ASSIGN_MATRIX, db=db),
    })


class RolePermissionsUpdate(BaseModel):
    """整张「角色 → 权限」矩阵。**一次提交整张表** —— 三权独占是跨角色的约束，
    一次改一个角色没法校验「这把钥匙是不是已经配给别人了」。"""
    roles: Dict[str, List[str]]


@router.put("/permissions", response_model=Response)
async def save_permission_matrix(
    request: RolePermissionsUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(*CAN_ASSIGN_MATRIX)),
):
    """勾选分配角色权限矩阵（系统管理员 / 安全管理员）。

    三条底线由 ``validate_role_matrix`` 硬校验，勾也踩不过去：
    一个角色不能同时握两项三权；每项三权只认一个在任者；每项三权必须有人接。
    另有编辑者底线（评审 P1-3）：不能给自己所在角色新增权限，也不能
    把自己没有的权限授予任何角色（防傀儡账号绕三权）。
    """
    ensure_role_permissions(db)
    try:
        cleaned = save_role_permissions(
            db, request.roles, updated_by=current_user.username,
            actor_role=current_user.role)
    except ValueError as exc:
        _audit(db, current_user.username, "变更权限矩阵", "role_permissions",
               status="failure", detail=str(exc))
        db.commit()
        return Response(code=400, msg=str(exc))
    _audit(db, current_user.username, "变更权限矩阵", "role_permissions",
           detail="; ".join(
               f"{role}={','.join(sorted(perms))}" for role, perms in sorted(cleaned.items())
           ))
    db.commit()
    return Response(
        msg="权限矩阵已更新",
        data={"roles": list(permission_matrix(db))},
    )


# === System Configuration ===

# 界面外观默认值。启动种子 + SQL 迁移都会建这些 key，这里再兜一层：SEED 关掉
# 且迁移没跑的库也能存外观配置 —— 界面管理页不该因为「key 不存在」而废掉。
# 只允许 ui_ 前缀的 key 走这条自动补建，其余未知 key 仍然照旧硬拒。
UI_CONFIG_DEFAULTS = {
    "ui_theme": ("light", "主题模式", "light 或 dark"),
    "ui_primary_color": ("#409eff", "主色", "Element Plus 主色（十六进制）"),
    "ui_density": ("default", "表格密度", "default / small / large"),
    "ui_sidebar_collapse": ("false", "侧边栏默认折叠", "true 或 false"),
    "ui_site_title": ("安全巡检平台", "站点标题", "侧边栏左上角显示的名称"),
}

# 脚本运行时配置。默认值留空 = 「随应用解释器」，跟 config.py 的
# SCRIPT_PYTHON_BIN 默认一致 —— 新装好的库不该凭空钉死一个路径。
SCRIPT_CONFIG_DEFAULTS = {
    "script_python_bin": ("", "Python 解释器", "留空 = 随应用解释器；否则填绝对路径"),
}

# 连接/安全配置。种子关掉或迁移没跑时 DB 可能没这些行，页面就只剩
# Grafana 一张卡有内容；这里补齐行，值再由 effective_config_value
# 回退 .env 生效值展示。
CONNECTION_CONFIG_DEFAULTS = {
    "es_host": ("", "ES 地址", "Elasticsearch 主机地址", "es"),
    "es_port": ("9200", "ES 端口", "Elasticsearch 端口", "es"),
    "es_scheme": ("https", "ES 协议", "http 或 https", "es"),
    "es_verify_certs": ("true", "ES 验证证书", "https 时是否验证证书 (true/false)", "es"),
    "es_user": ("", "ES 用户名", "Elasticsearch 用户名（可选）", "es"),
    "es_password": ("", "ES 密码", "Elasticsearch 密码（可选）", "es"),
    "es_index": ("security-logs-*", "ES 索引", "查询使用的索引通配符", "es"),
    "mysql_host": ("localhost", "MySQL 地址", "MySQL 主机地址", "mysql"),
    "mysql_port": ("3306", "MySQL 端口", "MySQL 端口", "mysql"),
    "mysql_user": ("root", "MySQL 用户", "MySQL 用户名", "mysql"),
    "mysql_password": ("", "MySQL 密码", "MySQL 密码", "mysql"),
    "mysql_database": ("security_dashboard", "MySQL 数据库", "数据库名", "mysql"),
    "grafana_url": ("", "Grafana 地址", "Grafana URL", "grafana"),
    "grafana_auth_mode": ("apikey", "Grafana 认证方式", "apikey 或 basic", "grafana"),
    "grafana_api_key": ("", "Grafana API Key", "API Key（可选）", "grafana"),
    "grafana_user": ("", "Grafana 用户名", "Basic Auth 用户名（可选）", "grafana"),
    "grafana_password": ("", "Grafana 密码", "Basic Auth 密码（可选）", "grafana"),
    "login_max_attempts": ("5", "登录失败锁定阈值", "连续失败多少次后锁定账号", "security"),
    "login_lockout_minutes": ("15", "登录锁定时长（分钟）", "锁定多少分钟后自动解锁", "security"),
}

# key → group_name
_CONFIG_GROUPS = {
    **{k: "ui" for k in UI_CONFIG_DEFAULTS},
    **{k: "script" for k in SCRIPT_CONFIG_DEFAULTS},
    **{k: v[3] for k, v in CONNECTION_CONFIG_DEFAULTS.items()},
}
_ALL_CONFIG_DEFAULTS = {
    **UI_CONFIG_DEFAULTS,
    **SCRIPT_CONFIG_DEFAULTS,
    **{k: v[:3] for k, v in CONNECTION_CONFIG_DEFAULTS.items()},
}

# ── 通用配置白名单（2027-01-01 夜评 P1-2）────────────────────────────
# PUT /settings/config 此前只拦 4 个键，凡是 SystemConfig 里有的行都能
# 改：cf_rule_name 改成取反规则名、report_template 塞 script_ids、
# scheduled_report_config 改收件人、retention_operation_logs_days=1
# 次夜删审计 —— 等于绕过所有专用面板的校验与审计。通用入口只许改
# 通用面板真正管的那批键；其余一律拒绝并指明专用入口。新增通用键
# 必须同步加进这里并在 _validate_generic_config 给校验。
GENERIC_CONFIG_KEYS = frozenset(_ALL_CONFIG_DEFAULTS) | frozenset({
    "prometheus_url", "prometheus_user", "prometheus_password",
    "virustotal_api_key", "metrics_token", "grafana_verify_certs",
    "retention_ingest_logs_days", "retention_execution_logs_days",
    "retention_operation_logs_days", "retention_login_logs_days",
    "retention_remote_executions_days", "retention_alerts_resolved_days",
    "retention_notification_outbox_days",
    "retention_address_domain_daily_days",
})

# 有专用面板/接口的键（及前缀）：通用入口拒绝时明示去哪改，不静默。
_DEDICATED_CONFIG_HINTS = (
    ("auto_block_enabled", "自动封堵开关请在系统设置 → 安全设置中操作（变更会记录审计日志）"),
    ("cf_", "Cloudflare 封堵配置请在系统设置 → 安全设置（自动封堵）中操作"),
    ("gcp_", "GCP 封堵配置请在系统设置 → 安全设置（自动封堵）中操作"),
    ("auto_block_", "自动封堵配置请在系统设置 → 安全设置中操作"),
    ("report_template", "巡检报告模板请在巡检报告页保存（含脚本清单校验）"),
    ("scheduled_report_", "定时报告计划请在巡检报告页保存（发送配置有权限校验）"),
    ("server_aliases", "服务器别名请在巡检指标页保存"),
)


def _dedicated_config_hint(key: str) -> Optional[str]:
    if key == LOGIN_IP_ALLOWLIST_KEY:
        return "登录 IP 白名单请在系统设置 → 安全设置中操作（防锁死校验并记录审计日志）"
    if key == SCRIPT_EXECUTION_CONFIG_KEY:
        return "脚本执行开关请在系统设置 → 安全设置中操作（变更会记录审计日志）"
    if key == DEGRADED_RISK_CONFIG_KEY:
        return ("脚本隔离降级风险确认请在系统设置 → 安全设置中操作"
                "（开启需二次确认并记录审计日志）")
    for prefix, hint in _DEDICATED_CONFIG_HINTS:
        if key == prefix or (prefix.endswith("_") and key.startswith(prefix)):
            return hint
    return None


_INT_CONFIG_RANGES = {
    "es_port": (1, 65535), "mysql_port": (1, 65535),
    "login_max_attempts": (1, 20), "login_lockout_minutes": (1, 1440),
}
_RETENTION_KEYS = frozenset(k for k in GENERIC_CONFIG_KEYS
                            if k.startswith("retention_"))
# 审计类日志保留下限：0=不清理，或至少 30 天。设成 1 天等于次夜
# 把审计证据删掉，通用入口不许（确需更短请改库并自行留痕）。
_AUDIT_RETENTION_KEYS = frozenset({
    "retention_operation_logs_days", "retention_login_logs_days"})
_BOOL_CONFIG_KEYS = frozenset({
    "es_verify_certs", "grafana_verify_certs", "ui_sidebar_collapse"})
_ENUM_CONFIG_VALUES = {
    "es_scheme": ("http", "https"),
    "grafana_auth_mode": ("apikey", "basic"),
    "ui_theme": ("light", "dark"),
    "ui_density": ("default", "small", "large"),
}
_URL_CONFIG_KEYS = frozenset({"grafana_url", "prometheus_url"})
_HOST_CONFIG_KEYS = frozenset({"es_host", "mysql_host"})


def _validate_generic_config(key: str, text: str):
    """逐键校验 + 归一化。返回 (错误文案|None, 归一化值)。"""
    if any(ord(ch) < 32 and ch not in "\t" for ch in text):
        return f"{key} 含控制字符，未保存", text
    if len(text) > (8192 if _is_secret_key(key) else 2048):
        return f"{key} 过长，未保存", text
    if key in _INT_CONFIG_RANGES or key in _RETENTION_KEYS:
        try:
            value = int(text.strip())
        except ValueError:
            return f"{key} 必须是整数，未保存", text
        if key in _RETENTION_KEYS:
            if value < 0 or value > 3650:
                return f"{key} 应在 0–3650 天（0=不清理），未保存", text
            if key in _AUDIT_RETENTION_KEYS and 0 < value < 30:
                return (f"{key} 是审计日志保留期，只能填 0（不清理）或"
                        f"至少 30 天，未保存", text)
        else:
            lo, hi = _INT_CONFIG_RANGES[key]
            if not lo <= value <= hi:
                return f"{key} 应在 {lo}–{hi} 之间，未保存", text
        return None, str(value)
    if key in _BOOL_CONFIG_KEYS:
        lowered = text.strip().lower()
        if lowered not in ("true", "false"):
            return f"{key} 只能是 true 或 false，未保存", text
        return None, lowered
    if key in _ENUM_CONFIG_VALUES:
        lowered = text.strip().lower()
        if lowered not in _ENUM_CONFIG_VALUES[key]:
            return (f"{key} 只能是 {'/'.join(_ENUM_CONFIG_VALUES[key])}，"
                    f"未保存", text)
        return None, lowered
    if key in _URL_CONFIG_KEYS:
        value = text.strip().rstrip("/")
        if not value:
            return None, ""
        parsed = urlparse(value)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return f"{key} 必须是 http/https 完整地址，未保存", text
        if parsed.username or parsed.password:
            return f"{key} 不许内嵌账号密码（会进日志），请用单独的账号/密钥字段，未保存", text
        return None, value
    if key in _HOST_CONFIG_KEYS:
        value = text.strip()
        if not value:
            return None, ""
        bare = value[1:-1] if value.startswith("[") and value.endswith("]") else value
        if not re.fullmatch(r"[A-Za-z0-9._\-:]+", bare) or "://" in value:
            return f"{key} 只能填主机名/IP（不带协议与路径），未保存", text
        return None, value
    if key == "ui_primary_color":
        value = text.strip().lower()
        if not re.fullmatch(r"#[0-9a-f]{6}", value):
            return "ui_primary_color 必须是 #rrggbb 十六进制颜色，未保存", text
        return None, value
    if key == "ui_site_title":
        value = text.strip()
        if not value or len(value) > 100:
            return "ui_site_title 不能为空且不超过 100 字，未保存", text
        return None, value
    if key == "script_python_bin":
        value = text.strip()
        if value and not value.startswith("/"):
            return "script_python_bin 必须是绝对路径（或留空随应用解释器），未保存", text
        return None, value
    if key == "es_index":
        # 深夜 P1-7：只允许单个业务索引模式，* / 系统索引 /
        # 逗号多索引一律拒绝（view_raw_logs 不能扩到全集群）。
        value = text.strip()
        error = validate_es_index_pattern(value)
        if error:
            return f"{error}，未保存", text
        return None, value
    if key == "mysql_database":
        value = text.strip()
        if value and not re.fullmatch(r"[A-Za-z0-9_$\-]+", value):
            return "mysql_database 含非法字符，未保存", text
        return None, value
    if key.endswith("_user"):
        value = text.strip()
        if len(value) > 128 or any(ch.isspace() for ch in value):
            return f"{key} 不能含空白且不超过 128 字，未保存", text
        return None, value
    return None, text


def _ensure_ui_config(db: Session) -> dict:
    """补齐缺失的界面/脚本配置项，返回 key → SystemConfig 行。幂等。

    界面和脚本的配置都归这里补：``save_config`` 对没有 SystemConfig 行的 key
    硬拒，而 ``SEED_SYSTEM_CONFIG=0``（测试就是这么配的）时启动 seed 根本不跑，
    光靠 ``_seed_system_config`` 会让保存直接 400。这正是 ui_* 当初要在这里
    再兜一层的原因，脚本配置同理。
    """
    existing = {
        r.key: r for r in db.query(SystemConfig)
        .filter(SystemConfig.key.in_(list(_ALL_CONFIG_DEFAULTS)))
        .all()
    }
    added = False
    for key, (val, label, desc) in _ALL_CONFIG_DEFAULTS.items():
        if key in existing:
            continue
        row = SystemConfig(
            key=key, value=val, label=label, description=desc,
            group_name=_CONFIG_GROUPS[key],
        )
        db.add(row)
        existing[key] = row
        added = True
    if added:
        db.commit()
    return existing


@router.get("/ui-config", response_model=Response[Dict[str, str]])
async def get_ui_config(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    """界面外观最小配置：任意登录用户换主题只需要 ui_* 五项。

    早先前端为换主题拉全量 GET /settings/config，连接地址等非密钥配置
    跟着下发给所有登录用户（含 viewer）。这里只回 ui_*，其余配置
    走 manage_system 的 /config。
    """
    _ensure_ui_config(db)
    rows = {
        r.key: r for r in db.query(SystemConfig)
        .filter(SystemConfig.key.in_(list(UI_CONFIG_DEFAULTS))).all()
    }
    return Response(data={
        key: (rows[key].value if key in rows and rows[key].value not in (None, "")
              else default[0])
        for key, default in UI_CONFIG_DEFAULTS.items()
    })


@router.get("/config", response_model=Response[Dict[str, List[dict]]])
async def get_config(db: Session = Depends(get_db), current_user: User = Depends(require_permission("manage_system"))):
    """Get all system config (grouped). Secret values are never returned.

    运行态键（scheduler_*）和 runtime 分组在这里被滤掉 —— 它们不是配置，
    见 ``_is_runtime_key``。
    """
    _ensure_ui_config(db)
    rows = db.query(SystemConfig).order_by(SystemConfig.group_name, SystemConfig.id).all()

    groups = {}
    for r in rows:
        if _is_runtime_key(r.key) or (r.group_name or "") == "runtime":
            continue
        # 脚本执行开关有专用接口/面板（带来源标注与审计），不在通用
        # 配置列表里重复露一个可编辑文本框。
        if r.key in (SCRIPT_EXECUTION_CONFIG_KEY, DEGRADED_RISK_CONFIG_KEY):
            continue
        # 登录 IP 白名单有专用接口/面板（防锁死校验+审计），不在通用列表重复露。
        if r.key == LOGIN_IP_ALLOWLIST_KEY:
            continue
        # 自动封堵配置有专用面板/接口（凭据只报是否已配置、开关带审计），
        # 不在通用配置列表里重复露。
        if (r.group_name or "") == "auto_block":
            continue
        # 通用列表只露白名单键：报告模板/定时计划/别名等专用配置
        # 不在这里出现，也就不会被当成可编辑文本框改掉（P1-2）。
        if r.key not in GENERIC_CONFIG_KEYS:
            continue
        groups.setdefault(r.group_name, []).append(_mask_config_row(r))

    return Response(data=groups)


class ConfigUpdateRequest(BaseModel):
    updates: Dict[str, str]


@router.put("/config", response_model=Response)
async def save_config(
    request: ConfigUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_system"))
):
    """Save system config (系统管理员).

    只许改 GENERIC_CONFIG_KEYS 白名单内的键（夜评 P1-2）：专用面板
    的键（封堵/报告/白名单/脚本开关等）拒绝并指明入口，未知键拒绝，
    逐键校验通过后才落库（全批原子，不留半改）。全部实际变更记
    审计：非密钥记旧→新，密钥只记 key 名。
    Secret keys are write-only: sending "" keeps the existing value.
    """
    for key in request.updates:
        hint = _dedicated_config_hint(key)
        if hint:
            return Response(code=400, msg=hint)
    not_allowed = sorted(k for k in request.updates
                         if k not in GENERIC_CONFIG_KEYS)
    if not_allowed:
        return Response(
            code=400,
            msg=f"以下配置项不允许经通用接口修改，未保存："
                f"{', '.join(not_allowed)}。请使用对应专用面板。",
        )
    _ensure_ui_config(db)
    rows = {r.key: r for r in db.query(SystemConfig).all()
            if r.key in GENERIC_CONFIG_KEYS}
    missing = sorted(k for k in request.updates if k not in rows)
    if missing:
        return Response(
            code=400,
            msg=f"以下配置项尚未初始化，未保存：{', '.join(missing)}。"
                f"请先在系统配置初始化中加入这些 key。",
        )

    # 先全批校验归一化，再动任何一行 —— 一项不合法整批不保存。
    normalized = {}
    for key, value in request.updates.items():
        error, text = _validate_generic_config(key, str(value))
        if error:
            return Response(code=400, msg=error)
        normalized[key] = text

    # 改址强制重输密钥（深夜 P1-3 两步外带）：先保存改端点、
    # 密钥留空保持，再点测试已保存配置，旧密钥就发到新端点。
    # 端点身份（地址/端口/协议/账号/TLS 校验开关）变化且已有
    # 生效密钥时，必须在同一批重新填写该密钥才保存；只改
    # es_index 等非身份字段不受影响。首次配置（无生效密钥）
    # 改地址不受影响。
    for secret_key, identity_keys in _ENDPOINT_IDENTITY_KEYS.items():
        if (normalized.get(secret_key) or "").strip():
            continue  # 同批重填了密钥：操作者明示给新端点的
        if secret_key == "grafana_api_key":
            new_mode = _endpoint_identity_value(
                db, "grafana_auth_mode", normalized)
            if new_mode == "basic":
                continue  # basic 模式下 api_key 休眠；切回时再查
        secret_row = rows.get(secret_key)
        existing_secret = effective_config_value(
            secret_key,
            secret_row.value if secret_row else "")[0]
        if not (existing_secret or "").strip():
            continue
        changed_identity = [
            k for k in identity_keys
            if k in normalized
            and _endpoint_identity_value(db, k, normalized)
            != _endpoint_identity_value(db, k, None)]
        if changed_identity:
            return Response(
                code=400,
                msg=(f"修改 {', '.join(changed_identity)} 会改变"
                     f"端点身份，已保存的 {secret_key} 不会自动"
                     f"带到新端点（防密钥外带）。请在同一表单"
                     f"重新填写 {secret_key} 后再保存，未保存。"))

    saved, kept = 0, []
    changed_secret_keys = []
    changed_plain = []
    for key, text in normalized.items():
        cfg = rows[key]
        if _is_secret_key(key) and not text.strip():
            # 留空 = 没改。绝不能把已配置的密钥冲成空串。
            # 但旧明文存量借这次保存顺手加密/哈希：把解密后的值重新
            # 赋值，模型层落库时即编码。已编码的不动，避免无谓重加密。
            stored = cfg.stored_value
            if stored and not is_encrypted(stored) and not is_hashed_token(stored):
                cfg.value = cfg.value
                cfg.updated_at = local_now()
            kept.append(key)
            continue
        old = cfg.value or ""
        if text == old:
            kept.append(key)
            continue
        cfg.value = text
        cfg.updated_at = local_now()
        saved += 1
        if _is_secret_key(key):
            changed_secret_keys.append(key)
        else:
            changed_plain.append(
                f"{key}: {old[:120] or '(空)'} -> {text[:120] or '(空)'}")

    if changed_secret_keys:
        # 只记 key 名，绝不记值。
        _audit(db, current_user.username, "变更密钥配置",
               ",".join(sorted(changed_secret_keys)))
    if changed_plain:
        _audit(db, current_user.username, "变更系统配置",
               ",".join(sorted(c.split(":")[0] for c in changed_plain)),
               detail="; ".join(sorted(changed_plain)))
    db.commit()

    msg = f"配置保存成功，共更新 {saved} 项"
    if kept:
        msg += f"；{len(kept)} 项未变更（密钥留空保持原值）"
    return Response(msg=msg, data={"saved": saved, "kept": kept})


# === 脚本执行总开关 ===
#
# 页面设置（SystemConfig）优先、缺键回退 .env 的 ENABLE_SCRIPT_EXECUTION，
# 改完即时生效不用重启 —— 语义见 app/services/script_execution.py。
# 只有 manage_system 能看能改；开关开不等于人人能执行，
# execute_scripts/manage_scripts/block_ip 权限闸照旧。

def _script_execution_payload(db) -> dict:
    """开关状态 + 脚本隔离现状 + 降级风险确认状态（页面据此提示）。"""
    from app.api.inspect import _isolation_plan

    plan = _isolation_plan()
    risk = degraded_risk_state(db)
    return {
        **script_execution_state(db),
        "isolation": {
            "enabled": bool(app_settings.SCRIPT_ISOLATION_ENABLED),
            "mode": plan["mode"],          # setuid|sudo|same-user|disabled|degraded
            "user": plan["user"],
            "warning": plan["warning"],    # degraded 时的降级原因
            "strict": app_settings.script_isolation_strict_enabled,
            # true=显式严格 false=显式降级 unset=存量未设置（默认拒绝）
            "strict_state": app_settings.script_isolation_strict_state,
            # 降级风险确认：accepted=false 时隔离不可用默认拒绝执行；
            # source=page 页面开关 / env .env 显式 false / none 无人确认
            "degraded_risk_accepted": risk["accepted"],
            "degraded_risk_source": risk["source"],
        },
    }


@router.get("/script-execution", response_model=Response[dict])
async def get_script_execution(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_system")),
):
    """当前开关状态 + 来源（db=页面设置 / env=.env 默认值）+ 隔离现状。"""
    return Response(data=_script_execution_payload(db))


class ScriptExecutionUpdate(BaseModel):
    # 两个开关都可选、只改传了的：总开关与降级风险确认是两件事，
    # 拨一个不该顺带把另一个写成页面值。
    enabled: Optional[bool] = None
    degraded_risk_accepted: Optional[bool] = None
    # 开启降级风险确认必须显式二次确认（前端弹窗确认后才传 true）
    confirm_risk: bool = False


def _upsert_config(db, key, value, label, description):
    row = db.query(SystemConfig).filter(SystemConfig.key == key).first()
    if row is None:
        row = SystemConfig(key=key, label=label, description=description,
                           group_name="security")
        db.add(row)
    row.value = value
    row.updated_at = local_now()
    return row


@router.put("/script-execution", response_model=Response[dict])
async def save_script_execution(
    request: ScriptExecutionUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_system")),
):
    """拨动开关并落库 + 审计。第一次拨动才建键 —— 在此之前一直吃 .env 默认值。

    降级风险确认开启需 confirm_risk=true（明示风险：隔离不可用时
    脚本以平台用户执行、可读 .env）；关闭随时可关，关后恢复默认
    拒绝（页面值优先于 .env 的 STRICT=false）。
    """
    if request.enabled is None and request.degraded_risk_accepted is None:
        return Response(code=400, msg="未指定要修改的开关")
    if request.degraded_risk_accepted and not request.confirm_risk:
        return Response(
            code=400,
            msg="开启降级风险确认需二次确认：隔离不可用时脚本将以平台"
                "用户执行（未隔离，可读 backend/.env）。确认风险后重试。")

    msgs = []
    if request.enabled is not None:
        before = script_execution_state(db)
        _upsert_config(
            db, SCRIPT_EXECUTION_CONFIG_KEY,
            "true" if request.enabled else "false",
            "脚本执行开关",
            "true=允许执行巡检脚本（仍需 execute_scripts 等权限）；"
            "页面未设置时以 .env 的 ENABLE_SCRIPT_EXECUTION 为准")
        _audit(
            db, current_user.username,
            "开启脚本执行" if request.enabled else "关闭脚本执行",
            SCRIPT_EXECUTION_CONFIG_KEY,
            detail=f"{'开启' if before['enabled'] else '关闭'}"
                   f"（来源 {'页面设置' if before['source'] == 'db' else '.env 默认值'}）"
                   f" -> {'开启' if request.enabled else '关闭'}（页面设置）",
        )
        msgs.append("脚本执行已开启，即时生效" if request.enabled
                    else "脚本执行已关闭，即时生效")
    if request.degraded_risk_accepted is not None:
        before_risk = degraded_risk_state(db)
        _upsert_config(
            db, DEGRADED_RISK_CONFIG_KEY,
            "true" if request.degraded_risk_accepted else "false",
            "脚本隔离降级风险确认",
            "true=隔离不可用时允许以平台用户降级执行（已确认风险）；"
            "false/未设置=默认拒绝。页面设置优先于 .env STRICT=false")
        _audit(
            db, current_user.username,
            "确认脚本隔离降级风险" if request.degraded_risk_accepted
            else "撤销脚本隔离降级风险确认",
            DEGRADED_RISK_CONFIG_KEY,
            detail=f"accepted={before_risk['accepted']}"
                   f"（来源 {before_risk['source']}） -> "
                   f"accepted={request.degraded_risk_accepted}（页面设置）"
                   + ("；已二次确认风险" if request.degraded_risk_accepted
                      else "；恢复默认拒绝降级执行"),
        )
        msgs.append("已确认降级风险：隔离不可用时脚本将以平台用户执行，"
                    "即时生效" if request.degraded_risk_accepted
                    else "已撤销降级风险确认：隔离不可用时默认拒绝执行，"
                         "即时生效")
    db.commit()
    return Response(msg="；".join(msgs), data=_script_execution_payload(db))


@router.get("/es-default", response_model=Response[dict])
async def get_es_default(db: Session = Depends(get_db), current_user: User = Depends(require_permission("operate", "manage_system"))):
    """Get ES default config for rule creation.

    The password is write-only: callers only learn whether one is configured.
    Rule creation never needs it — the backend reads ES creds from SystemConfig.
    """
    cfg_keys = ["es_host", "es_port", "es_scheme", "es_verify_certs", "es_user", "es_password", "es_index"]
    cfg = {}

    for key in cfg_keys:
        row = db.query(SystemConfig).filter(SystemConfig.key == key).first()
        cfg[key] = effective_config_value(key, row.value if row else "")[0]

    return Response(data={
        "host": cfg.get("es_host", "localhost"),
        "port": cfg.get("es_port", "9200"),
        "scheme": cfg.get("es_scheme", "https"),
        # 缺失/空 = 默认校验（true）；只有显式 false 才关。
        "verify_certs": "true" if config_bool(cfg.get("es_verify_certs"), default=app_settings.ES_VERIFY_CERTS) else "false",
        "user": cfg.get("es_user", ""),
        # 不回传明文；建规则用不到它，后端自己从 SystemConfig 读
        "password": "",
        "password_set": bool((cfg.get("es_password") or "").strip()),  # cfg 已透明解密
        "default_index": cfg.get("es_index", "security-logs-*")
    })


# === 连接测试（使用当前系统配置） ===

def _cfg(db, key, default="", overrides=None):
    """实际生效值：页面配置优先，DB 空/种子默认值回退 .env。

    连接测试必须测页面上展示的生效值，不能测种子占位 localhost。
    overrides = 编辑表单里未保存的值（POST 测试）：非密钥字段以表单
    为准（清空就测空，不回退已保存值假成功）；密钥留空 = 保持已保存
    值（与保存语义一致，表单里本来就没有明文）。
    """
    if overrides and key in overrides:
        raw = overrides[key]
        text = "" if raw is None else str(raw)
        if text != "" or not is_secret_config_key(key):
            return text if text != "" else default
    row = db.query(SystemConfig).filter(SystemConfig.key == key).first()
    value, _source = effective_config_value(key, row.value if row else "")
    return value if value != "" else default


# 连接测试的「端点身份」字段（夜评 P1-1）：表单覆盖了其中任一项且
# 与已保存值不一致时，已保存密钥不再随请求发出 —— 否则填一个攻击者
# 地址、密钥留空，就能把 ES/Grafana/MySQL 的已保存密钥外带走。
# 密钥本身在表单里填了新值时用新值（那是操作者自己输入的）。
_ENDPOINT_IDENTITY_KEYS = {
    # TLS 校验开关入身份（深夜 P1-3）：关校验等于换了可信端点，
    # 已保存密钥不再随请求发出/自动带到新配置。
    "es_password": ("es_host", "es_port", "es_scheme", "es_user",
                    "es_verify_certs"),
    "mysql_password": ("mysql_host", "mysql_port", "mysql_user",
                       "mysql_database"),
    "grafana_api_key": ("grafana_url", "grafana_auth_mode",
                        "grafana_verify_certs"),
    "grafana_password": ("grafana_url", "grafana_auth_mode", "grafana_user",
                         "grafana_verify_certs"),
    "prometheus_password": ("prometheus_url", "prometheus_user"),
}
_ENDPOINT_DEFAULTS = {
    "es_host": "localhost", "es_port": "9200", "es_scheme": "https",
    "mysql_host": "localhost", "mysql_port": "3306",
    "mysql_user": "root", "mysql_database": "security_dashboard",
    "grafana_auth_mode": "apikey",
    "es_verify_certs": "true", "grafana_verify_certs": "true",
}


def _endpoint_identity_value(db, key, overrides):
    """身份字段的生效值（表单优先），归一化后可比对。"""
    value = _cfg(db, key, _ENDPOINT_DEFAULTS.get(key, ""), overrides)
    value = str(value or "").strip()
    if key.endswith("_host") or key in ("es_scheme", "grafana_auth_mode"):
        value = value.lower()
    if key == "grafana_url":
        # 只小写 scheme/host，路径大小写敏感不能一起抹掉
        parsed = urlparse(value.rstrip("/"))
        value = (f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
                 f"{parsed.path}") if parsed.netloc else value.rstrip("/")
    if key.endswith("verify_certs"):
        value = str(config_bool(value, default=True)).lower()
    if key.endswith("_port"):
        try:
            value = str(int(value))
        except ValueError:
            pass
    return value


def _saved_secret(db, key, overrides=None):
    """连接测试取密钥：表单填了用表单的；留空只在端点身份与已保存
    配置完全一致时才回退已保存值，身份被改过则返回空（不带密钥
    测新地址，失败提示里明说需重新填密钥）。"""
    if overrides and key in overrides:
        text = "" if overrides[key] is None else str(overrides[key])
        if text:
            return text
    identity_keys = _ENDPOINT_IDENTITY_KEYS.get(key, ())
    for identity_key in identity_keys:
        if (_endpoint_identity_value(db, identity_key, overrides)
                != _endpoint_identity_value(db, identity_key, None)):
            return ""
    return _cfg(db, key, "", None)


def _build_es_client(db, overrides=None):
    """依据 SystemConfig 中的 ES 配置构造 Elasticsearch 客户端"""
    from elasticsearch import Elasticsearch

    host = _cfg(db, "es_host", "localhost", overrides) or "localhost"
    port = int(_cfg(db, "es_port", "9200", overrides) or "9200")
    scheme = _cfg(db, "es_scheme", "https", overrides) or "https"
    user = _cfg(db, "es_user", "", overrides)
    password = _saved_secret(db, "es_password", overrides)
    verify = config_bool(_cfg(db, "es_verify_certs", "", overrides), default=app_settings.ES_VERIFY_CERTS)
    if not verify:
        import logging
        logging.getLogger(__name__).warning(
            "ES TLS 证书校验已显式关闭（es_verify_certs=false），存在中间人风险"
        )

    url = f"{scheme}://{host}:{port}"
    kwargs = {"verify_certs": verify, "request_timeout": 10}
    if user and password:
        kwargs["basic_auth"] = (user, password)
    return Elasticsearch([url], **kwargs)


@router.get("/test-es", response_model=Response[dict])
@router.post("/test-es", response_model=Response[dict])
def test_es(payload: Dict[str, Any] = None, db: Session = Depends(get_db),
            current_user: User = Depends(require_permission("manage_system"))):
    """测试 ES 连接。POST 带编辑表单值测未保存配置；GET 测已保存配置。"""
    import time
    try:
        start = time.time()
        client = _build_es_client(db, payload)
        info = client.info()
        latency = round((time.time() - start) * 1000, 2)
        return Response(data={
            "connected": True,
            "latency_ms": latency,
            "cluster_name": info.get("cluster_name"),
            "version": info.get("version", {}).get("number") if isinstance(info.get("version"), dict) else None,
            "error": None
        })
    except Exception as e:
        return Response(code=400, msg="ES 连接失败", data={
            "connected": False,
            "error": str(e)[:300]
        })


@router.get("/test-mysql", response_model=Response[dict])
@router.post("/test-mysql", response_model=Response[dict])
def test_mysql(payload: Dict[str, Any] = None, db: Session = Depends(get_db),
               current_user: User = Depends(require_permission("manage_system"))):
    """测试 MySQL 连接。POST 带编辑表单值测未保存配置；GET 测已保存配置。"""
    import time
    import pymysql
    host = _cfg(db, "mysql_host", "localhost", payload) or "localhost"
    port = int(_cfg(db, "mysql_port", "3306", payload) or "3306")
    user = _cfg(db, "mysql_user", "root", payload)
    password = _saved_secret(db, "mysql_password", payload)
    database = _cfg(db, "mysql_database", "security_dashboard", payload)
    try:
        start = time.time()
        conn = pymysql.connect(
            host=host, port=port, user=user, password=password,
            database=database, connect_timeout=5, read_timeout=5
        )
        with conn.cursor() as cur:
            cur.execute("SELECT VERSION()")
            ver = cur.fetchone()[0]
        conn.close()
        latency = round((time.time() - start) * 1000, 2)
        return Response(data={
            "connected": True,
            "latency_ms": latency,
            "version": ver,
            "error": None
        })
    except Exception as e:
        return Response(code=400, msg="MySQL 连接失败", data={
            "connected": False,
            "error": str(e)[:300]
        })


@router.get("/test-prometheus", response_model=Response[dict])
def test_prometheus(db: Session = Depends(get_db), current_user: User = Depends(require_permission("manage_system"))):
    """兼容旧接口，重定向到 Grafana"""
    return test_grafana(None, db, current_user)


def _grafana_headers(db, overrides=None) -> dict:
    """根据配置构建 Grafana 请求头（支持 API Key 和 Basic Auth，含浏览器 UA）"""
    import base64
    auth_mode = _cfg(db, "grafana_auth_mode", "apikey", overrides)
    ua = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'}
    if auth_mode == "basic":
        user = _cfg(db, "grafana_user", "", overrides)
        pwd = _saved_secret(db, "grafana_password", overrides)
        if user and pwd:
            token = base64.b64encode(f"{user}:{pwd}".encode()).decode()
            return {**ua, "Authorization": f"Basic {token}"}
    else:
        api_key = _saved_secret(db, "grafana_api_key", overrides)
        if api_key:
            return {**ua, "Authorization": f"Bearer {api_key}"}
    return ua


@router.get("/test-grafana", response_model=Response[dict])
@router.post("/test-grafana", response_model=Response[dict])
def test_grafana(payload: Dict[str, Any] = None, db: Session = Depends(get_db),
                 current_user: User = Depends(require_permission("manage_system"))):
    """测试 Grafana 连接（支持 API Key 和 Basic Auth）
    区分：未配置 / 连接被拒绝 / 认证失败 / 成功
    """
    import urllib.request, ssl, urllib.error
    url = (_cfg(db, "grafana_url", "", payload) or "").rstrip("/")
    if not url:
        return Response(code=400, msg="未配置 Grafana 地址，请在下方填入 Grafana URL，如 http://192.168.1.100:3000", data={
            "connected": False, "stage": "no_url", "error": "grafana_url 为空"
        })

    # 默认校验证书；仅 grafana_verify_certs 显式 false 时才关，并警告。
    ctx = ssl.create_default_context()
    if not config_bool(_cfg(db, "grafana_verify_certs", "", payload), default=app_settings.GRAFANA_VERIFY_CERTS):
        import logging
        logging.getLogger(__name__).warning(
            "Grafana TLS 证书校验已显式关闭（grafana_verify_certs=false），存在中间人风险"
        )
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    auth_mode = _cfg(db, "grafana_auth_mode", "apikey", payload)
    version_info = None
    stage = ""

    try:
        # 阶段1：带认证请求 /api/search
        # 必须带浏览器 UA，否则 CDN/代理会直接返回 403
        headers = _grafana_headers(db, payload)
        test_url = url + "/api/search"
        req = urllib.request.Request(test_url, headers=headers)
        with safe_urlopen(req, timeout=10, context=ctx) as resp:
            import json
            result = json.loads(resp.read().decode())
        stage = "auth_ok"

        # 阶段2：尝试 /api/health 获取版本
        try:
            health_url = url + "/api/health"
            req2 = urllib.request.Request(health_url, headers=_grafana_headers(db, payload))
            with safe_urlopen(req2, timeout=8, context=ctx) as r2:
                import json
                version_info = json.loads(r2.read().decode())
        except Exception:
            pass  # health 可选

        return Response(data={
            "connected": True,
            "stage": "ok",
            "version": version_info.get("version") if version_info else None,
            "commit": version_info.get("commit") if version_info else None,
            "auth_mode": auth_mode,
            "error": None
        })

    except urllib.error.HTTPError as e:
        if e.code == 401:
            # API Key 无效（401），自动尝试 Basic Auth 作为降级
            if auth_mode == "apikey":
                import base64
                basic_user = _cfg(db, "grafana_user", "", payload)
                basic_pwd = _saved_secret(db, "grafana_password", payload)
                if basic_user and basic_pwd:
                    try:
                        bt = base64.b64encode(f"{basic_user}:{basic_pwd}".encode()).decode()
                        fallback_req = urllib.request.Request(
                            url + "/api/search",
                            headers={
                                'Authorization': f'Basic {bt}',
                                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                            }
                        )
                        with safe_urlopen(fallback_req, timeout=10, context=ctx) as fallback_resp:
                            import json
                            result = json.loads(fallback_resp.read().decode())
                        # Basic auth works! Key is invalid, switch suggestion
                        return Response(data={
                            "connected": True,
                            "stage": "ok_fallback_basic",
                            "auth_mode": "basic (API Key failed, auto-fallback)",
                            "basic_auth_works": True,
                            "note": "API Key 无效，已自动使用 Basic Auth 连接成功。建议重新生成 API Key 或改用 Basic Auth 认证模式。"
                        })
                    except Exception:
                        pass  # Basic auth also failed, fall through

                hint = (
                    "API Key 无效（HTTP 401）。"
                    "请重新生成 Grafana API Key（Grafana → Administration → API Keys → New API Key，角色选 Viewer）"
                )
                return Response(code=400, msg=hint, data={
                    "connected": False, "stage": "auth_invalid", "auth_mode": auth_mode,
                    "error": "HTTP 401: Unauthorized"
                })
            else:
                hint = "用户名或密码错误（HTTP 401），请确认 Grafana 账号密码正确。"
                return Response(code=400, msg=hint, data={
                    "connected": False, "stage": "auth_invalid", "auth_mode": auth_mode,
                    "error": "HTTP 401: Unauthorized"
                })
        elif e.code == 403:
            # 403 = credentials provided but access denied (possibly behind proxy/CF)
            if auth_mode == "apikey":
                hint = (
                    "API Key 验证被拒绝（HTTP 403）。"
                    "Grafana 可能部署在需要浏览器 Cookie 验证的代理/CDN 后面（如 Cloudflare），"
                    "此时 API Key 无法直接调用。"
                    "建议：1) 确认 Grafana 可直接 IP:Port 访问（不经过代理）；2) 或改用 Basic Auth 试试"
                )
            else:
                hint = "Basic Auth 被拒绝（HTTP 403），可能 Grafana 在代理/CDN 后面，账号密码无法直接认证。"
            return Response(code=400, msg=hint, data={
                "connected": False, "stage": "auth_forbidden", "auth_mode": auth_mode,
                "error": f"HTTP 403: Forbidden"
            })
        elif e.code == 404:
            return Response(code=400, msg="Grafana /api/search 返回 404，请确认 Grafana 版本（需 9.x+）", data={
                "connected": False, "stage": "not_found", "error": "HTTP 404"
            })
        else:
            return Response(code=400, msg=f"Grafana HTTP 错误: {e.code} {e.reason}", data={
                "connected": False, "stage": f"http_{e.code}", "error": f"HTTP {e.code}: {e.reason}"
            })
    except urllib.error.URLError as e:
        reason = str(e.reason)
        if "Connection refused" in reason:
            return Response(code=400, msg="Grafana 连接被拒绝，请确认 Grafana 已启动且地址/端口正确", data={
                "connected": False, "stage": "connection_refused",
                "grafana_url": url, "error": "Connection refused"
            })
        elif "timeout" in reason.lower():
            return Response(code=400, msg="Grafana 连接超时，请检查网络或防火墙设置", data={
                "connected": False, "stage": "timeout", "error": "连接超时"
            })
        elif "Name or service not known" in reason or "nodename nor servname" in reason:
            return Response(code=400, msg="Grafana 主机名无法解析，请检查 URL 是否正确", data={
                "connected": False, "stage": "dns_failed", "error": f"DNS 解析失败: {reason[:100]}"
            })
        else:
            return Response(code=400, msg=f"Grafana 连接失败: {reason[:200]}", data={
                "connected": False, "stage": "url_error", "error": reason[:200]
            })
    except Exception as e:
        return Response(code=400, msg=f"Grafana 连接异常: {str(e)[:200]}", data={
            "connected": False, "stage": "exception", "error": str(e)[:200]
        })


# === 登录 IP 白名单 ===

class LoginIpAllowlistUpdate(BaseModel):
    entries: List[str] = []
    # 当前 IP 不在新名单内时必须二次确认才保存（防把自己锁在门外）
    confirm_lockout: bool = False


@router.get("/login-ip-allowlist", response_model=Response[dict])
async def get_login_ip_allowlist(
    http_request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_system")),
):
    """当前白名单 + 本次请求 IP 是否在名单内（页面据此提示防锁死）。"""
    entries = load_allowlist(db)
    current_ip = get_client_ip(http_request)
    return Response(data={
        "entries": entries,
        "enabled": bool(entries),
        "current_ip": current_ip,
        "current_ip_allowed": ip_allowed(current_ip, entries),
    })


@router.put("/login-ip-allowlist", response_model=Response[dict])
async def save_login_ip_allowlist(
    request: LoginIpAllowlistUpdate,
    http_request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("manage_system")),
):
    """保存白名单（空 = 不限制）。当前 IP 不在新名单内且未二次确认时
    返回 409 不保存；内网/回环不自动放行，需显式加入。变更记审计。"""
    try:
        entries = parse_allowlist(request.entries)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    current_ip = get_client_ip(http_request)
    if entries and not ip_allowed(current_ip, entries) \
            and not request.confirm_lockout:
        raise HTTPException(
            status_code=409,
            detail=f"当前 IP（{current_ip}）不在新白名单内，保存后你将无法"
                   f"再次登录。确认无误请二次确认后保存。")
    row = db.query(SystemConfig).filter(
        SystemConfig.key == LOGIN_IP_ALLOWLIST_KEY).first()
    value = "\n".join(entries)
    if row:
        row.value = value
        row.updated_at = local_now()
    else:
        db.add(SystemConfig(
            key=LOGIN_IP_ALLOWLIST_KEY, value=value,
            label="登录 IP 白名单",
            description="空=不限制；启用后名单外拒绝登录，内网/回环需显式加入",
            group_name="security"))
    _audit(db, current_user.username, "变更登录IP白名单",
           f"{len(entries)} 条" if entries else "清空（不限制）",
           detail=f"current_ip={current_ip}")
    db.commit()
    return Response(msg="登录 IP 白名单已保存" if entries else "已清空白名单，登录不限制 IP",
                    data={"entries": entries, "enabled": bool(entries),
                          "current_ip": current_ip,
                          "current_ip_allowed": ip_allowed(current_ip, entries)})


# === Login Logs ===

@router.get("/login-logs", response_model=Response[dict])
async def login_logs(
    page: int = 1,
    page_size: int = 20,
    status: str = "",
    keyword: str = "",
    date_from: str = "",
    date_to: str = "",
    db: Session = Depends(get_db),
    # 登录记录：审计管理员 + 系统管理员（manage_system）可看；
    # 操作审计日志不在此接口、仍审计独占，三权不扩大。
    current_user: User = Depends(require_permission("audit", "manage_system"))
):
    """Get login logs（兼容接口，内部改为查询日志中心 OperationLog 表 log_type='login'）"""
    from app.models.operation_log import OperationLog

    query = db.query(OperationLog).filter(OperationLog.log_type == "login")
    if status:
        # 兼容旧参数：'fail'/'locked' → 'failure'
        mapped = "failure" if status in ("fail", "locked", "failure") else status
        query = query.filter(OperationLog.status == mapped)
    if keyword:
        from sqlalchemy import or_
        esc = keyword.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like = f"%{esc}%"
        query = query.filter(or_(
            OperationLog.username.like(like, escape="\\"),
            OperationLog.ip_address.like(like, escape="\\"),
        ))
    for val, is_from in ((date_from, True), (date_to, False)):
        if val:
            try:
                from datetime import datetime as _dt
                dt = _dt.strptime(val[:10], "%Y-%m-%d")
                if not is_from:
                    dt = dt.replace(hour=23, minute=59, second=59)
                query = query.filter(
                    OperationLog.created_at >= dt if is_from
                    else OperationLog.created_at <= dt)
            except ValueError:
                pass

    total = query.count()
    rows = query.order_by(OperationLog.created_at.desc()).offset((page - 1) * page_size).limit(page_size).all()

    def _compat_status(s):
        # 兼容旧前端：'failure' → 'fail'
        return "fail" if s == "failure" else s

    return Response(data={
        "total": total,
        "page": page,
        "page_size": page_size,
        "list": [{
            "id": r.id,
            "username": r.username,
            "ip_address": r.ip_address,
            "user_agent": getattr(r, "user_agent", None),
            "status": _compat_status(r.status),
            "reason": r.detail or "",
            "created_at": r.created_at.isoformat() if r.created_at else None
        } for r in rows]
    })
