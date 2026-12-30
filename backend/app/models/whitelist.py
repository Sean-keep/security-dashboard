"""Whitelist Model - 封堵白名单（永远不被封堵）

每行 = 一个 IP 或 CIDR 网段。所有封堵渠道（CF/GCP/脚本）执行前
统一查这张表：命中即跳过/拒绝。expires_at 为空 = 永久；
enabled=0 = 停用（不生效，保留记录）。旧的设置页文本白名单与
地址台账 status=whitelist 仍兼容读取（见 services/whitelist_assets）。
"""
from sqlalchemy import Boolean, Column, DateTime, Index, Integer, String, Text

from app.models.base import Base, TimestampMixin


class WhitelistEntry(Base, TimestampMixin):
    __tablename__ = "whitelist_entries"
    __table_args__ = (
        Index("ix_whitelist_enabled_expires", "enabled", "expires_at"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    # IP 或 CIDR，如 1.2.3.4 / 10.0.0.0/8（存归一化后的文本）
    value = Column(String(64), nullable=False, index=True)
    reason = Column(Text, default="")
    created_by = Column(String(128), default="")
    expires_at = Column(DateTime, nullable=True)  # NULL = 永久
    enabled = Column(Boolean, default=True, nullable=False)
    # 来源：manual（页面添加）/ legacy_config / legacy_address（迁移）
    source = Column(String(32), default="manual")

    def __repr__(self):
        return f"<WhitelistEntry(value='{self.value}', enabled={self.enabled})>"
