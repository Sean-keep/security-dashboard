"""Blocklist Model - 自动封堵台账（Cloudflare / GCP）

每行 = 一个 IP 在一个途径上的一次封堵。规则命中自动封、页面手动封、
到期解封、失败重试都以这张表为准：先落台账再调外部 API，失败行
status=failed 留痕可重试，绝不出现「封了但不知道」或「以为封了其实没封」。

status: pending（待人工确认）/ active（生效中）/ expired（到期已解封）/
        removed（手动解封）/ rejected（驳回）/ failed（调用外部 API 失败）
channel: cloudflare（域名安全规则）/ gcp（VPC 防火墙策略）
"""
from sqlalchemy import Column, Computed, DateTime, Index, Integer, String, Text, text

from app.models.base import Base, TimestampMixin


class BlocklistEntry(Base, TimestampMixin):
    """One IP blocked (or attempted) on one channel."""
    __tablename__ = "blocklist"
    __table_args__ = (
        Index("ix_blocklist_ip_channel_status", "ip", "channel", "status"),
        Index("ix_blocklist_status_expires", "status", "expires_at"),
        # (domain, status)：威胁评分批量查各资产域名下 active 封堵 IP
        Index("ix_blocklist_domain_status", "domain", "status"),
        # active_key 生成列唯一键：同 IP+渠道（CF 再按域名）只许一条
        # active/pending，防并发重复落账。脚本渠道 active_key 为 NULL
        # 不受约束（靠进程内锁，与迁移 20261230 语义一致）。
        Index("uq_blocklist_active_key", "active_key", unique=True),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    ip = Column(String(64), nullable=False, index=True)
    channel = Column(String(32), nullable=False, index=True)
    # 攻击域名（CF 按此路由到对应域名 Zone 的安全规则；GCP 不用）
    domain = Column(String(256), default="")
    # 来源：规则名 / manual（页面手动）/ 告警标识
    source = Column(String(256), default="")
    reason = Column(Text, default="")
    blocked_at = Column(DateTime, nullable=True)
    # NULL = 永久封禁（不自动解封）
    expires_at = Column(DateTime, nullable=True)
    status = Column(String(32), default="active", index=True)
    operator = Column(String(128), default="")
    error = Column(Text, default="")
    # 外部系统引用：CF 实际封堵 Zone 列表 JSON / GCP 规则优先级，
    # 脚本渠道含 500 字输出摘要的 JSON（全长约 570 字）。必须 TEXT：
    # VARCHAR(256) 在 MySQL 严格模式下封堵成功后落账失败，台账与
    # 实际不一致。存量库靠迁移 20261231_blocklist_external_ref_text。
    external_ref = Column(Text, default="")
    # 封堵状态回查：外部规则是否仍含该 IP（ok/abnormal/error/unsupported）
    last_checked_at = Column(DateTime, nullable=True)
    verify_status = Column(String(32), default="")
    verify_error = Column(Text, default="")
    # 并发唯一键的生成列（DB 计算，应用永不写入）。此前只存在于
    # 迁移 20261230_security_review_auth_remote.sql，模型/init/体检
    # 均无：全新库（create_all/初始化 SQL）没有并发唯一约束，存量
    # 与全新库结构漂移。表达式必须与迁移/init SQL 逐字等价；
    # CONCAT/CASE 在 MySQL 8 与 SQLite（测试）均可执行。
    active_key = Column(
        String(384),
        Computed(
            text(
                "CASE WHEN channel <> 'script' "
                "AND status IN ('active', 'pending') "
                "THEN CONCAT(ip, '|', channel, '|', "
                "CASE WHEN channel = 'cloudflare' "
                "THEN COALESCE(domain, '') ELSE '' END) "
                "ELSE NULL END"
            ),
            persisted=True,
        ),
        nullable=True,
    )

    def __repr__(self):
        return f"<BlocklistEntry(ip='{self.ip}', channel='{self.channel}', status='{self.status}')>"
