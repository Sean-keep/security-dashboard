"""
User and LoginLog Models
"""
from sqlalchemy import Boolean, Column, DateTime, Integer, String

from app.models.base import Base
from app.utils.timezone import local_now


class User(Base):
    """User model"""
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    password_hash = Column(String(256), nullable=False)
    nickname = Column(String(128), default="")
    # 三权分立：sys_admin / sec_admin / audit_admin / operator / viewer
    # 详见 app.core.permissions —— 那里是角色↔权限的唯一事实来源。
    role = Column(String(32), default="operator")
    is_active = Column(Boolean, default=True)
    # 初始管理员 / 管理员重置密码后为 True：登录后除 /me、改密、登出外
    # 一律 403（见 app/api/security.py get_current_user），改密成功清零。
    must_change_password = Column(Boolean, default=False, nullable=False, server_default="0")
    last_login = Column(DateTime, nullable=True)
    login_count = Column(Integer, default=0)
    error_count = Column(Integer, default=0)
    locked_until = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=local_now, nullable=True)

    def __repr__(self):
        return f"<User(id={self.id}, username='{self.username}', role='{self.role}')>"


class LoginLog(Base):
    """Login log model"""
    __tablename__ = "login_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(64), index=True)
    ip_address = Column(String(64), index=True)
    user_agent = Column(String(512), default="")
    status = Column(String(32), default="fail")  # success / fail / locked
    reason = Column(String(128), default="")
    created_at = Column(DateTime, default=local_now, index=True)

    def __repr__(self):
        return f"<LoginLog(id={self.id}, username='{self.username}', status='{self.status}')>"
