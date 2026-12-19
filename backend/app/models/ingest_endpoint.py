from sqlalchemy import Column, DateTime, Integer, String, Text
from sqlalchemy.ext.hybrid import hybrid_property

from app.core.secrets import hash_token
from app.models.base import Base
from app.utils.timezone import local_now


class IngestEndpoint(Base):
    """自定义 API 接收接口（源端往 /api/remote/ingest/{name} 推送数据即自动存储）"""

    __tablename__ = 'ingest_endpoints'

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(64), unique=True, index=True, nullable=False, comment='接口名称（URL 路径段，唯一）')
    description = Column(Text, nullable=True, comment='接口说明')
    # 推送密钥（X-Ingest-Token）只存 SHA-256 哈希（sha256: 前缀，71 字符，
    # 故列宽 128）。赋值明文自动哈希，读取得到的是哈希 —— 明文只在
    # 创建/轮换时由调用方保留一份返回给用户，之后不可还原。
    # 校验用 app.core.secrets.verify_token(provided, ep.token)，
    # 它同时兼容迁移前的旧明文存量。
    _token = Column('token', String(128), nullable=True, index=True, comment='推送密钥哈希（sha256:）')
    # 存活信号：没有它就分不清「agent 挂了」和「本来就没数据」。
    # 与 scheduler_heartbeat 同一个思路 —— 时间戳变陈旧即视为静默。
    last_received_at = Column(DateTime, nullable=True, comment='最近一次成功接收时间')
    created_at = Column(DateTime, default=local_now)
    updated_at = Column(DateTime, default=local_now, onupdate=local_now)

    @hybrid_property
    def token(self):
        return self._token

    @token.setter
    def token(self, plaintext):
        self._token = hash_token(plaintext) if plaintext else plaintext

    @token.expression
    def token(cls):
        return cls._token
