"""Asset Model - 域名资产

每行 = 一个主域名资产。子域名攻击自动归属主域名（后缀匹配，
最长匹配优先）。allow_auto_block=0 的资产只告警不自动封；
资产外域名同样只告警不自动封（手动封仍可）。cf_zone_id/cf_zone_name
是自动查找 Zone 的结果缓存，页面展示用，可空。
"""
from sqlalchemy import Boolean, Column, Integer, String, Text

from app.models.base import Base, TimestampMixin


class DomainAsset(Base, TimestampMixin):
    __tablename__ = "domain_assets"

    id = Column(Integer, primary_key=True, autoincrement=True)
    domain = Column(String(256), nullable=False, unique=True, index=True)
    business_line = Column(String(128), default="")
    owner = Column(String(128), default="")
    # low/medium/high/critical
    importance = Column(String(32), default="medium")
    # 资产等级 S1-S5（评分目标资产重要性，固定不随攻击变）
    asset_level = Column(String(8), default="S3", nullable=False, server_default="S3")
    allow_auto_block = Column(Boolean, default=True, nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)
    remark = Column(Text, default="")
    cf_zone_id = Column(String(64), default="")
    cf_zone_name = Column(String(256), default="")
    created_by = Column(String(128), default="")
    # manual=人工登记 / auto_discovered=攻击域名自动识别
    source = Column(String(32), default="manual")
    # 自动识别资产待确认（confirmed=0）：只告警不自动封，
    # 用户在资产页确认/编辑后置 1，才可开启自动封堵
    confirmed = Column(Boolean, default=True, nullable=False)

    def __repr__(self):
        return f"<DomainAsset(domain='{self.domain}')>"
