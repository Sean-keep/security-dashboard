"""
Remote Host Model - 孤岛服务器标识（仅用于反向推送鉴权）
后端不主动连接目标，目标主动 POST 结果回来，用 token 鉴权。

token 只存 SHA-256 哈希（sha256: 前缀，71 字符，故列宽 128）：
赋值明文自动哈希，读取得到的是哈希，明文只在创建/轮换时由调用方
保留一份返回给用户。校验用 app.core.secrets.verify_token(provided,
host.token)，兼容迁移前的旧明文存量。
"""
from datetime import datetime

from sqlalchemy import Column, Integer, String, DateTime
from sqlalchemy.ext.hybrid import hybrid_property

from app.core.secrets import hash_token
from app.models.base import Base


class RemoteHost(Base):
    """远程孤岛主机（仅用于接收推送时鉴权与标识）"""
    __tablename__ = "remote_hosts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    alias = Column(String(128), nullable=False, unique=True, index=True)
    _token = Column("token", String(128), nullable=False, unique=True, index=True)
    last_seen = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.now)
    created_by = Column(String(64), default="")

    @hybrid_property
    def token(self):
        return self._token

    @token.setter
    def token(self, plaintext):
        self._token = hash_token(plaintext) if plaintext else plaintext

    @token.expression
    def token(cls):
        return cls._token
