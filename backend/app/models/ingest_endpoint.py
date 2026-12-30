from sqlalchemy import Boolean, Column, DateTime, Integer, String, Text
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
    # 兼容模式：True = 允许不带 token 推送（旧语义，源端脚本改不了时用）。
    # 新建接口默认 False，必须带 X-Ingest-Token；存量接口由迁移脚本
    # 20261230_security_review_auth_remote.sql 统一标 True 不直接断供，
    # 管理员在接口管理页逐个关闭。带了错误 token 任何模式都拒。
    allow_anonymous = Column(Boolean, nullable=False, default=False,
                             comment='兼容模式：允许无 token 推送（存量接口迁移标记）')
    # 源 IP 白名单（逗号分隔的 IP/CIDR）。仅约束兼容模式下的无 token
    # 推送；带正确 token 的请求不受此限。空 = 不限制（兼容模式裸奔，
    # 页面会显式警告）。
    allowed_ips = Column(Text, nullable=True, default='',
                         comment='兼容模式源 IP 白名单（IP/CIDR，逗号分隔，空=不限）')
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
