"""
Authentication API Endpoints
"""
from datetime import datetime, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response as FastAPIResponse
from sqlalchemy.orm import Session

from app.core.config import effective_config_value, settings
from app.core.policy import validate_password_strength
from app.models.base import get_db
from app.models.user import User, LoginLog
from app.models.operation_log import OperationLog
from app.models.config import SystemConfig
from app.schemas.auth import (
    ChangePasswordRequest,
    LoginData,
    LoginRequest,
    LoginResponse,
    RefreshResponse,
    UserInfo,
    UserResponse,
)
from app.schemas.common import Response
from app.api.security import (
    consume_refresh_session,
    create_access_token,
    decode_refresh_claims,
    get_current_user,
    get_live_refresh_session,
    get_password_hash,
    issue_refresh_session,
    revoke_all_user_sessions,
    revoke_refresh_session,
    verify_password,
)
from app.core.permissions import require_permission
from app.services.login_ip_allowlist import (
    get_client_ip, ip_allowed, load_allowlist,
)
from app.utils.timezone import local_now

router = APIRouter(prefix="/auth", tags=["Authentication"])


# 登录 / /me 响应需带 must_change_password，前端靠它跳改密页。
# schemas/auth.py 不在本模块所有权内，故在此派生带该字段的响应模型，
# 而不是绕过 response_model 裸返回 dict（那样 OpenAPI 与校验一起丢）。
class UserInfoOut(UserInfo):
    must_change_password: bool = False


class LoginDataOut(LoginData):
    user: UserInfoOut


class LoginResponseOut(LoginResponse):
    data: LoginDataOut


class RefreshResponseOut(RefreshResponse):
    data: LoginDataOut


class UserResponseOut(UserResponse):
    must_change_password: bool = False


def _user_info(user: User) -> UserInfoOut:
    return UserInfoOut(
        id=user.id,
        username=user.username,
        nickname=user.nickname,
        role=user.role,
        must_change_password=bool(getattr(user, "must_change_password", False)),
    )


def _get_config(db: Session, key: str, default: str = "") -> str:
    cfg = db.query(SystemConfig).filter(SystemConfig.key == key).first()
    value, _source = effective_config_value(key, cfg.value if cfg else "")
    return value if value != "" else default


def _login_limits(db: Session) -> tuple[int, int]:
    """锁定阈值（配置值钳制 + 解析失败回退默认，坏配置不能打挂登录）。"""
    def _int(key, default, lo, hi):
        try:
            return max(lo, min(hi, int(_get_config(db, key, str(default)))))
        except (TypeError, ValueError):
            return default
    return (
        _int("login_max_attempts", settings.LOGIN_MAX_ATTEMPTS, 1, 20),
        _int("login_lockout_minutes", settings.LOGIN_LOCKOUT_MINUTES, 1, 1440),
    )


# 只数凭证类失败：白名单拒绝/账号禁用不是猜密码，计入会让正常用户
# 被连带锁定；"locked" 行是锁定期间的拒绝记录，计入会让锁定被
# 持续尝试无限续期（攻击者可永久锁死受害者）。
_CREDENTIAL_FAIL_REASONS = ("", "wrong_password", "user_not_found")


def _trailing_failures(logs) -> int:
    """尾部连续凭证失败数；同维度一次成功清零（logs 按时间倒序）。"""
    count = 0
    for log in logs:
        if log.status == "success":
            break
        if log.status in ("fail", "failure") and \
                (log.reason or "") in _CREDENTIAL_FAIL_REASONS:
            count += 1
    return count


def _check_login_lockout(db: Session, ip: str, username: str) -> tuple[bool, str]:
    """登录锁定三维度（2027-01-01 夜评 P1-6 + 深夜 P1-2）。

    此前纯 IP 尾部连续失败：持低权账号的人「4 次失败猜管理员 +
    1 次自己成功登录」循环即可无限爆破，成功把整个 IP 的失败
     streak 清零。现按维度分别计数，成功只清自己那一份：
    - (IP, 账号)：连续失败 >= 阈值锁定（同账号同 IP 成功清零）；
    - 账号（任意 IP）：连续失败 >= 4×阈值锁定（分布式爆破；
      阈值放大避免任何人 5 次失败就锁死管理员账号做 DoS，
      本人成功登录清零）；
    - IP（任意账号）：窗口内凭证失败总数 >= 6×阈值锁定
      （密码喷洒；成功不清零，窗口滑出自动解除）。

    深夜 P1-2：查询只取「凭证失败 + 成功」行，locked/白名单/
    禁用等非凭证行不进 limit 窗口——此前刷数百 locked 行能把
    凭证失败挤出 limit、计数归零循环猜密。IP 维度改 SQL 聚合
    计数，不再 limit 截断后内存数。
    """
    from sqlalchemy import and_, func, or_

    max_attempts, lockout_minutes = _login_limits(db)
    since = local_now() - timedelta(minutes=lockout_minutes)
    uname = (username or "").strip().lower()
    msg = f"登录失败次数过多，已锁定 {lockout_minutes} 分钟"

    relevant = or_(
        LoginLog.status == "success",
        and_(LoginLog.status.in_(("fail", "failure")),
             func.coalesce(LoginLog.reason, "").in_(
                 _CREDENTIAL_FAIL_REASONS)),
    )

    def _logs(*filters, limit):
        return (db.query(LoginLog)
                .filter(LoginLog.created_at > since, relevant, *filters)
                .order_by(LoginLog.created_at.desc(), LoginLog.id.desc())
                .limit(limit).all())

    same_user = func.lower(LoginLog.username) == uname
    if uname:
        # 只需看到阈值行：尾部全是凭证失败即达阈值，中间有成功
        # 则 streak 更短，limit=阈值足够判定。
        pair = _logs(LoginLog.ip_address == ip, same_user,
                     limit=max_attempts)
        if _trailing_failures(pair) >= max_attempts:
            return True, msg
        account = _logs(same_user, limit=max_attempts * 4)
        if _trailing_failures(account) >= max_attempts * 4:
            return True, msg
    ip_failures = (
        db.query(func.count(LoginLog.id))
        .filter(LoginLog.created_at > since,
                LoginLog.ip_address == ip,
                LoginLog.status.in_(("fail", "failure")),
                func.coalesce(LoginLog.reason, "").in_(
                    _CREDENTIAL_FAIL_REASONS))
        .scalar()) or 0
    if ip_failures >= max_attempts * 6:
        return True, msg
    return False, ""


# 旧名兼容（外部脚本/测试可能引用）
def _check_ip_lockout(db: Session, ip: str, username: str = "") -> tuple[bool, str]:
    return _check_login_lockout(db, ip, username)


def _set_auth_cookies(response: FastAPIResponse, access: str, refresh: str) -> None:
    # COOKIE_SECURE 生产默认开（config 默认 True、.env.example 置 1）。
    # ALLOW_INSECURE_DEFAULTS 是本地开发逃生门（http://localhost 上
    # Secure cookie 根本不会被浏览器回送），该模式下不打 Secure；
    # 生产严禁开这个开关，启动时 config 会警告。
    secure = settings.COOKIE_SECURE and not settings.ALLOW_INSECURE_DEFAULTS
    common = {"httponly": True, "samesite": "lax", "secure": secure, "path": "/"}
    response.set_cookie(
        settings.ACCESS_COOKIE_NAME,
        access,
        max_age=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        **common,
    )
    response.set_cookie(
        settings.REFRESH_COOKIE_NAME,
        refresh,
        max_age=settings.JWT_REFRESH_TOKEN_EXPIRE_DAYS * 86400,
        **common,
    )


def _clear_auth_cookies(response: FastAPIResponse) -> None:
    # delete 必须带与 set 相同的 secure/samesite/httponly 属性，
    # 否则部分浏览器不认这条删除指令，旧 cookie 还留着。
    secure = settings.COOKIE_SECURE and not settings.ALLOW_INSECURE_DEFAULTS
    for name in (settings.ACCESS_COOKIE_NAME, settings.REFRESH_COOKIE_NAME):
        response.delete_cookie(name, path="/", secure=secure,
                               httponly=True, samesite="lax")


def _refresh_token_from(request: Request) -> str:
    return (
        request.cookies.get(settings.REFRESH_COOKIE_NAME)
        or (request.headers.get("X-Refresh-Token") or "").strip()
    )


def _record_login(db: Session, req: Request, username: str, client_ip: str,
                  status: str, reason: str = "",
                  sample_seconds: int = 0) -> bool:
    """登录成功/失败统一落两处：login_logs（锁定判定）+ 日志中心
    operation_logs（log_type=login，含登录账号/地址/时间/客户端）。
    调用方负责 commit（成功路径与会话签发同事务）。

    sample_seconds>0 时采样落库（深夜 P1-2）：同 IP 或同账号在
    窗口内已有同 status/reason 记录则跳过双表写入——locked 与
    白名单拒绝可被未认证者无限刷，双表洪泛本身就是 DoS，且
    locked 行曾挤出锁定计数窗口。凭证失败/成功不采样（锁定
    判定与审计需要全量）。返回是否实际落库。
    """
    if sample_seconds > 0:
        from sqlalchemy import func, or_

        since = local_now() - timedelta(seconds=sample_seconds)
        exists = (
            db.query(LoginLog.id)
            .filter(LoginLog.created_at > since,
                    LoginLog.status == status,
                    LoginLog.reason == reason,
                    or_(LoginLog.ip_address == client_ip,
                        func.lower(LoginLog.username)
                        == (username or "").strip().lower()))
            .first())
        if exists:
            return False
    user_agent = req.headers.get("User-Agent", "")[:512]
    db.add(LoginLog(username=username, ip_address=client_ip,
                    status=status, reason=reason, user_agent=user_agent))
    db.add(OperationLog(
        log_type="login", username=username, action="登录",
        ip_address=client_ip, user_agent=user_agent or None,
        status="success" if status == "success" else "failure",
        detail=reason or None,
    ))
    return True


@router.post("/login", response_model=LoginResponseOut)
def login(
    request: LoginRequest,
    req: Request,
    response: FastAPIResponse,
    db: Session = Depends(get_db),
):
    """Login with IP-based lockout and a generic failure message.

    凭证错误 401 带 ``invalid_credentials:`` 前缀（与
    must_change_password 前缀同一约定）：前端据此区分「密码输错」
    与「会话过期」——前者只提示、不清登录态不跳页，后者才走
    静默刷新/跳登录。改密原密码错误同理。
    """
    client_ip = get_client_ip(req)

    # 登录 IP 白名单（系统设置 → 安全设置）：空 = 不限制；启用后名单外
    # 拒绝并记登录日志。内网/回环不自动放行，需显式加入名单。
    if not ip_allowed(client_ip, load_allowlist(db)):
        _record_login(db, req, request.username, client_ip, "fail",
                      "ip_not_allowlisted", sample_seconds=60)
        db.commit()
        raise HTTPException(
            status_code=403,
            detail=f"当前 IP（{client_ip}）不在登录白名单内，已拒绝登录")

    locked, lock_msg = _check_login_lockout(db, client_ip, request.username)
    if locked:
        _record_login(db, req, request.username, client_ip, "locked",
                      lock_msg, sample_seconds=60)
        db.commit()
        raise HTTPException(status_code=429, detail=lock_msg)

    user = db.query(User).filter(User.username == request.username).first()

    if not user:
        _record_login(db, req, request.username, client_ip, "fail", "user_not_found")
        db.commit()
        raise HTTPException(status_code=401, detail="invalid_credentials: 用户名或密码错误")

    if not user.is_active:
        _record_login(db, req, request.username, client_ip, "fail", "account_disabled")
        db.commit()
        raise HTTPException(status_code=403, detail="账户已被禁用，请联系管理员")

    if not verify_password(request.password, user.password_hash):
        _record_login(db, req, request.username, client_ip, "fail", "wrong_password")
        db.commit()
        raise HTTPException(status_code=401, detail="invalid_credentials: 用户名或密码错误")

    user.last_login = local_now()
    user.login_count = (user.login_count or 0) + 1
    user.error_count = 0

    _record_login(db, req, request.username, client_ip, "success")

    access = create_access_token(data={"sub": str(user.id)})
    # refresh 落服务端会话行（jti），登出/改密/踢出靠撤销该行生效。
    refresh = issue_refresh_session(
        db, user.id,
        user_agent=req.headers.get("User-Agent", ""),
        ip_address=client_ip,
    )
    db.commit()

    _set_auth_cookies(response, access, refresh)

    return LoginResponseOut(
        code=200,
        msg="登录成功",
        data=LoginDataOut(token=access, refresh_token=refresh, user=_user_info(user)),
    )


@router.post("/refresh", response_model=RefreshResponseOut)
async def refresh_token(
    request: Request,
    response: FastAPIResponse,
    db: Session = Depends(get_db),
):
    """Exchange a refresh token for a fresh access token (and rotate refresh).

    轮换是一次性的：旧 jti 的会话行在本次刷新中被撤销，旧 token 再
    拿来刷直接 401。无 jti / 无会话行（会话表上线前的存量 token）
    同样 401，要求重新登录 —— 不设宽限，宽限等于继续放行不可撤销
    的旧 token。Access token 不受影响，用户感知是续期时重登一次。
    """
    token = _refresh_token_from(request)
    if not token:
        raise HTTPException(status_code=401, detail="缺少刷新令牌")

    claims = decode_refresh_claims(token)
    if claims is None:
        raise HTTPException(status_code=401, detail="刷新令牌无效或已过期，请重新登录")

    session = get_live_refresh_session(db, claims["jti"], claims["user_id"])
    if session is None:
        # 已撤销（登出/改密/踢出/已轮换用掉）或存量无会话行。
        raise HTTPException(status_code=401, detail="刷新令牌已失效，请重新登录")

    user = db.query(User).filter(User.id == claims["user_id"]).first()
    if user is None or not user.is_active:
        revoke_all_user_sessions(db, claims["user_id"])
        db.commit()
        raise HTTPException(status_code=401, detail="账户不可用")

    # 登录 IP 白名单在续期时重新判定（评审 P1-2）：只查登录不查
    # refresh，改白名单/换 IP/被盗 refresh 从名单外都能无限续期，
    # 白名单对已登录会话永不生效。拒绝时不消费旧会话 —— 回到名单内
    # IP 还能续，也免得名单外的人拿偷来的 token 把本人的会话烧掉；
    # access token 本身到期前仍可用（无状态，见 logout 注释）。
    client_ip = get_client_ip(request)
    if not ip_allowed(client_ip, load_allowlist(db)):
        _record_login(db, request, user.username, client_ip, "fail",
                      "ip_not_allowlisted_refresh", sample_seconds=60)
        db.commit()
        raise HTTPException(
            status_code=403,
            detail=f"当前 IP（{client_ip}）不在登录白名单内，已拒绝续期，请在白名单内网络重新登录")
    if getattr(user, "must_change_password", False):
        # 管理员重置密码后旧会话不该再续期：全部撤销，改密后重登。
        # （重置入口在 settings.py 不在本模块，这里是兜底闸。）
        revoke_all_user_sessions(db, user.id)
        db.commit()
        raise HTTPException(
            status_code=403,
            detail="must_change_password: 请先修改密码后重新登录",
        )

    # 原子消费旧会话：并发双刷只有一个成功，另一个在这里被拒。
    if not consume_refresh_session(db, claims["jti"]):
        db.rollback()
        raise HTTPException(status_code=401, detail="刷新令牌已失效，请重新登录")

    access = create_access_token(data={"sub": str(user.id)})
    new_refresh = issue_refresh_session(
        db, user.id,
        user_agent=request.headers.get("User-Agent", ""),
        ip_address=client_ip,
    )
    db.commit()
    _set_auth_cookies(response, access, new_refresh)

    return RefreshResponseOut(code=200, msg="刷新成功", data=LoginDataOut(
        token=access,
        refresh_token=new_refresh,
        user=_user_info(user),
    ))


@router.post("/logout", response_model=Response)
async def logout(
    request: Request,
    response: FastAPIResponse,
    db: Session = Depends(get_db),
):
    """登出：撤销当前 refresh 会话并清 cookie。

    Access token 无状态、无法即时作废，最长再活一个 access 有效期；
    但 refresh 被撤销后无法再续期。无 refresh token 时也照常返回
    成功（登出是幂等动作，不该因为没带 token 就报错卡住前端）。
    """
    token = _refresh_token_from(request)
    if token:
        claims = decode_refresh_claims(token)
        if claims is not None:
            revoke_refresh_session(db, claims["jti"])
            db.commit()
    _clear_auth_cookies(response)
    return Response(msg="已退出登录")


@router.post("/users/{user_id}/revoke-sessions", response_model=Response)
async def revoke_user_sessions(
    user_id: int,
    db: Session = Depends(get_db),
    # 踢出归账号管理（manage_accounts，与建号/禁用/重置密码同一把
    # 钥匙，见 settings.py 用户管理）；授权钥匙（manage_authz）不管会话。
    current_user: User = Depends(require_permission("manage_accounts")),
):
    """管理员踢出指定用户的全部会话（撤销其全部 refresh token）。

    对方已签发的 access token 最长再活一个 access 有效期，之后
    refresh 被拒、被迫重新登录。需要立即断 access 的场景请同时
    禁用账号（get_current_user 会查 is_active）。
    """
    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        return Response(code=404, msg="用户不存在")
    revoked = revoke_all_user_sessions(db, user.id)
    db.add(OperationLog(
        log_type="operation", username=current_user.username,
        action="踢出用户全部会话", target=user.username,
        status="success", detail=f"revoked_sessions={revoked}",
    ))
    db.commit()
    return Response(msg=f"已撤销「{user.username}」的 {revoked} 条会话",
                    data={"user_id": user.id, "revoked": revoked})


@router.get("/me", response_model=Response[UserResponseOut])
async def get_me(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    # 从库里读矩阵，不是从常量读 —— 系统管理员勾选分配之后 /me 要跟着变
    from app.core.permissions import permissions_for

    return Response(data=UserResponseOut(
        id=current_user.id,
        username=current_user.username,
        nickname=current_user.nickname,
        role=current_user.role,
        is_active=current_user.is_active,
        last_login=current_user.last_login,
        login_count=current_user.login_count,
        created_at=current_user.created_at,
        permissions=sorted(permissions_for(current_user.role, db)),
        must_change_password=bool(getattr(current_user, "must_change_password", False)),
    ))


@router.post("/change-password", response_model=Response)
def change_password(
    request: ChangePasswordRequest,
    req: Request,
    response: FastAPIResponse,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not verify_password(request.old_password, current_user.password_hash):
        raise HTTPException(status_code=401, detail="invalid_credentials: 原密码不正确")

    try:
        validate_password_strength(request.new_password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if request.new_password == request.old_password:
        raise HTTPException(status_code=400, detail="新密码不能与原密码相同")

    was_forced = bool(getattr(current_user, "must_change_password", False))
    current_user.password_hash = get_password_hash(request.new_password)
    current_user.must_change_password = False
    # 改密撤销全部旧会话（其它设备/被窃 token 一并失效），再给当前
    # 设备签发一条新会话并回写 cookie —— 本人不用被自己踢下线，
    # 但改密前签发的任何 refresh token 都不能再用。
    revoked = revoke_all_user_sessions(db, current_user.id)
    refresh = issue_refresh_session(
        db, current_user.id,
        user_agent=req.headers.get("User-Agent", ""),
        ip_address=get_client_ip(req),
    )
    db.add(OperationLog(
        log_type="operation", username=current_user.username,
        action="修改密码", target=current_user.username, status="success",
        detail=("forced_change;" if was_forced else "") + f"revoked_sessions={revoked}",
    ))
    db.commit()
    _set_auth_cookies(
        response,
        create_access_token(data={"sub": str(current_user.id)}),
        refresh,
    )

    return Response(msg="密码修改成功")
