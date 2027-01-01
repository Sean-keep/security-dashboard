"""CountWatermark — 计数水位按规则/窗口隔离（夜评 P1-8）。

addresses / address_domains 行上的 last_window_count 是全行
单值：不同窗口的规则交替跑同一 IP 时互相覆盖快照，增量虚高
或恒零。本表按 (scope, entity_key, rule_key) 存每条规则自己
的上一轮窗口快照与窗口末端，互不串扰。行上旧列保留作最近
一轮镜像（兼容既有诊断/存量读取），不再作增量判定依据
（无 rule_key 的旧调用方除外，见 address_domains）。
"""
from sqlalchemy import (
    Column, DateTime, Index, Integer, String, UniqueConstraint)

from app.models.base import Base, TimestampMixin


class CountWatermark(Base, TimestampMixin):
    __tablename__ = "count_watermarks"
    __table_args__ = (
        UniqueConstraint("scope", "entity_key", "rule_key",
                         name="uq_count_watermarks_scope_entity_rule"),
        Index("ix_count_watermarks_scope_entity", "scope", "entity_key"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    # address / address_domain
    scope = Column(String(32), nullable=False)
    # address: ip；address_domain: ip|主域名
    entity_key = Column(String(512), nullable=False)
    # rule_id:窗口指纹（规则改窗口/过滤即新水位，首轮建基线）
    rule_key = Column(String(128), nullable=False)
    snapshot = Column(Integer, nullable=False, default=0,
                      server_default="0")
    prev_end = Column(DateTime, nullable=True)
