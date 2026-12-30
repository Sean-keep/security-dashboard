"""
Security Utilities - JWT + Password Hashing

Tokens are delivered two ways:
1. ``Authorization: Bearer`` — for scripts / API clients (token is in the body
   of the login response).
2. ``HttpOnly; SameSite=Lax`` cookies — for the SPA, so an XSS cannot read the
   token out of ``localStorage``.

Access tokens are short-lived and carry ``type="access"``; refresh tokens carry
``type="refresh"`` and are only accepted by ``/api/auth/refresh``.

Refresh tokens are additionally backed by a server-side session row
(``user_sessions``, keyed by the JWT ``jti``): refresh requires a live row,
rotation revokes the old row (one-time use), and logout / password change /
admin kick revoke rows so a leaked refresh token can actually be killed.
Tokens minted before the session table existed have no row and are rejected
at refresh time (re-login required; no grace period).
"""
from datetime import timedelta
from typing import Optional
from uuid import uuid4

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.base import get_db
from app.models.user import User
from app.models.user_session import UserSession
from app.utils.timezone import local_now, utc_now

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# auto_error=False so cookie-based clients (the SPA) can authenticate without
# an Authorization header.
security = HTTPBearer(auto_error=False)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def _encode(subject: str, token_type: str, expires_delta: timedelta,
            jti: Optional[str] = None) -> str:
    payload = {
        "sub": subject,
        "type": token_type,
        # jti makes every token byte-distinct. Without it two tokens minted in
        # the same second are identical, so a "rotation" is a silent no-op.
        # For refresh tokens the jti is also the user_sessions lookup key.
        "jti": jti or uuid4().hex,
        "iat": utc_now(),
        "exp": utc_now() + expires_delta,
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """Create a short-lived access token. ``data`` must contain ``sub``."""
    subject = str(data.get("sub", ""))
    delta = expires_delta or timedelta(minutes=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES)
    token = _encode(subject, "access", delta)
    # Preserve any extra claims callers pass (kept for compatibility).
    if len(data) > 1:
        payload = jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
        for key, value in data.items():
            if key not in ("sub", "type", "exp", "iat"):
                payload[key] = value
        payload["exp"] = payload["exp"]
        token = jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    return token


def create_refresh_token(user_id: int, jti: Optional[str] = None) -> str:
    """Mint a refresh JWT. Without a matching ``user_sessions`` row (see
    :func:`issue_refresh_session`) it will be rejected at refresh time —
    this bare form exists for tests / claim checks only."""
    return _encode(
        str(user_id),
        "refresh",
        timedelta(days=settings.JWT_REFRESH_TOKEN_EXPIRE_DAYS),
        jti=jti,
    )


# ── Refresh 会话（服务端可撤销） ─────────────────────────────────────
def issue_refresh_session(db: Session, user_id: int, *,
                          user_agent: str = "", ip_address: str = "") -> str:
    """签发 refresh token 并落一条会话行。调用方负责 commit。"""
    jti = uuid4().hex
    db.add(UserSession(
        jti=jti,
        user_id=user_id,
        expires_at=local_now() + timedelta(days=settings.JWT_REFRESH_TOKEN_EXPIRE_DAYS),
        user_agent=(user_agent or "")[:512],
        ip_address=(ip_address or "")[:64],
    ))
    db.flush()
    return create_refresh_token(user_id, jti=jti)


def decode_refresh_claims(token: str) -> Optional[dict]:
    """校验 refresh JWT 并返回 {user_id, jti}；无效返回 None。

    无 jti 的 token（极旧版本签发）直接判无效 —— 没有 jti 就没有
    服务端会话可查，按存量策略要求重新登录。
    """
    try:
        payload = jwt.decode(token, settings.JWT_SECRET_KEY,
                             algorithms=[settings.JWT_ALGORITHM])
    except JWTError:
        return None
    if payload.get("type") != "refresh":
        return None
    jti = payload.get("jti")
    if not jti:
        return None
    try:
        user_id = int(payload.get("sub"))
    except (TypeError, ValueError):
        return None
    return {"user_id": user_id, "jti": str(jti)}


def get_live_refresh_session(db: Session, jti: str, user_id: int) -> Optional[UserSession]:
    """查一条未撤销、未过期、且属于该用户的会话行。"""
    row = db.query(UserSession).filter(UserSession.jti == jti).first()
    if row is None or row.user_id != user_id:
        return None
    if row.revoked_at is not None:
        return None
    if row.expires_at is not None and row.expires_at <= local_now():
        return None
    return row


def consume_refresh_session(db: Session, jti: str) -> bool:
    """一次性使用：原子地把会话行标撤销。并发双刷只有一个能成功。

    用带 ``revoked_at IS NULL`` 条件的 UPDATE 而不是先查后改 ——
    先查后改在两个请求同时刷新同一 token 时会双双放行，轮换就
    失去「旧 token 用后失效」的意义。调用方负责 commit。
    """
    now = local_now()
    updated = (
        db.query(UserSession)
        .filter(UserSession.jti == jti, UserSession.revoked_at.is_(None))
        .update({"revoked_at": now, "last_used_at": now},
                synchronize_session=False)
    )
    return updated == 1


def revoke_refresh_session(db: Session, jti: str) -> bool:
    """撤销单条会话（登出）。已撤销/不存在返回 False。调用方 commit。"""
    if not jti:
        return False
    updated = (
        db.query(UserSession)
        .filter(UserSession.jti == jti, UserSession.revoked_at.is_(None))
        .update({"revoked_at": local_now()}, synchronize_session=False)
    )
    return updated == 1


def revoke_all_user_sessions(db: Session, user_id: int) -> int:
    """撤销某用户全部未撤销会话（改密/重置/管理员踢出）。返回条数。

    调用方负责 commit。Access token 是无状态的、不在此列 —— 它最长
    再活一个 access 有效期，之后 refresh 被拒即被迫重新登录。
    """
    return (
        db.query(UserSession)
        .filter(UserSession.user_id == user_id,
                UserSession.revoked_at.is_(None))
        .update({"revoked_at": local_now()}, synchronize_session=False)
    )


def decode_token(token: str, expected_type: str = "access") -> Optional[int]:
    """Decode a JWT and return the user id, or None when invalid."""
    try:
        payload = jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
    except JWTError:
        return None
    if payload.get("type") != expected_type:
        # Reject refresh tokens used as access tokens (and vice versa).
        return None
    user_id = payload.get("sub")
    if user_id is None:
        return None
    try:
        return int(user_id)
    except (TypeError, ValueError):
        return None


def decode_access_token(token: str) -> Optional[int]:
    return decode_token(token, expected_type="access")


def decode_refresh_token(token: str) -> Optional[int]:
    return decode_token(token, expected_type="refresh")


def _extract_token(
    credentials: Optional[HTTPAuthorizationCredentials],
    request: Request,
) -> Optional[str]:
    if credentials and credentials.credentials:
        return credentials.credentials
    return request.cookies.get(settings.ACCESS_COOKIE_NAME)


async def get_current_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    db: Session = Depends(get_db),
) -> User:
    """Authenticate via Bearer header or HttpOnly cookie."""
    token = _extract_token(credentials, request)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user_id = decode_access_token(token)
    if user_id is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled",
        )
    # 强制改密闸：初始管理员 / 被重置密码的账号，改密前只允许
    # /auth/me（前端靠它知道要跳改密页）、/auth/change-password、
    # /auth/logout。其余已认证接口一律 403，detail 带
    # must_change_password 字样供前端识别。闸放在 get_current_user
    # 而不是逐个路由 —— 新路由只要走鉴权就自动被罩住，不会漏。
    if getattr(user, "must_change_password", False):
        path = (request.url.path or "").rstrip("/")
        allowed = ("/auth/me", "/auth/change-password", "/auth/logout")
        if not path.endswith(allowed):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="must_change_password: 首次登录必须先修改密码",
            )
    return user


# 角色鉴权已迁到 app.core.permissions（三权分立）。
# 早先这里有 get_current_admin_user / require_roles，那是「admin 一把抓」的旧模型，
# 与三权分立直接冲突，所以删掉而不是留着当兼容层 —— 留着就有人绕过去用。
