"""Refresh Token 服务端会话（可撤销）。

Refresh JWT 本身是无状态的，签发后在过期前无法作废 —— 泄露即等于
7 天的续期权。这张表把每个 refresh token 的 ``jti`` 落库，刷新时
必须命中一行未撤销、未过期的记录，且轮换时旧行立即撤销（一次性
使用）。登出 / 改密 / 管理员踢出都靠撤销这里的行生效。

存量策略：本表上线前签发的 refresh token 虽带 jti，但库里没有对应
行，刷新时一律拒绝并要求重新登录（不设宽限期 —— 宽限等于继续
放行不可撤销的旧 token）。Access token 不受影响，最长再活一个
access 有效期，用户感知是「下次续期时重新登录一次」。
"""
from sqlalchemy import Column, DateTime, ForeignKey, Index, Integer, String

from app.models.base import Base
from app.utils.timezone import local_now


class UserSession(Base):
    __tablename__ = "user_sessions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    # JWT 的 jti claim（uuid4 hex）。唯一索引同时是刷新路径的查询键。
    jti = Column(String(64), unique=True, index=True, nullable=False,
                 comment="refresh token 的 jti")
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"),
                     index=True, nullable=False, comment="所属用户")
    expires_at = Column(DateTime, nullable=False, comment="与 JWT exp 对齐的过期时间（naive local）")
    # 非空 = 已撤销（轮换用掉 / 登出 / 改密 / 管理员踢出都写这里）。
    revoked_at = Column(DateTime, nullable=True, comment="撤销时间，空=有效")
    created_at = Column(DateTime, default=local_now, nullable=False)
    last_used_at = Column(DateTime, nullable=True, comment="最近一次轮换使用时间")
    # 审计辅助：这条会话从哪登的。不是校验条件（IP 会变，绑死会误杀）。
    user_agent = Column(String(512), default="", comment="签发时 User-Agent")
    ip_address = Column(String(64), default="", comment="签发时来源 IP")

    __table_args__ = (
        Index("ix_user_sessions_user_revoked", "user_id", "revoked_at"),
    )

    def __repr__(self):
        return f"<UserSession(id={self.id}, user_id={self.user_id}, revoked={self.revoked_at is not None})>"
