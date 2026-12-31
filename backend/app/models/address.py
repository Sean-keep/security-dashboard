"""
Address Model - Attack Address List
"""
from datetime import datetime
from sqlalchemy import Column, Index, Integer, String, Text, DateTime
from app.models.base import Base, TimestampMixin


class Address(Base, TimestampMixin):
    """Attack address model"""
    __tablename__ = "addresses"
    # (domain, end_time)：资产威胁评分（风险参考分）按域名筛选 +
    # 24h/7d 时间窗聚合下推 SQL，缺它就是全表扫描。存量库走
    # migrations/20261230_threat_score_indexes.sql 幂等补建。
    __table_args__ = (
        Index("ix_addresses_domain_end", "domain", "end_time"),
        {'extend_existing': True},
    )
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    ip_address = Column(String(64), nullable=False, index=True)
    country = Column(String(128), default="")
    domain = Column(String(256), default="")
    start_time = Column(DateTime, nullable=True)
    end_time = Column(DateTime, nullable=True)
    duration = Column(Integer, default=0)  # seconds
    attack_count = Column(Integer, default=0)
    # 上一轮规则窗口计数快照：重叠时间窗只累增量（见 rule_executor
    # _window_delta），否则 1 分钟跑/10 分钟窗同一批日志累加约 10 次。
    last_window_count = Column(Integer, default=0, nullable=False, server_default="0")
    severity = Column(String(32), default="medium")  # low/medium/high/critical
    status = Column(String(32), default="active")  # active/blocked/whitelist
    source = Column(String(64), default="")
    remark = Column(Text, default="")
    
    def __repr__(self):
        return f"<Address(id={self.id}, ip='{self.ip_address}', severity='{self.severity}')>"
