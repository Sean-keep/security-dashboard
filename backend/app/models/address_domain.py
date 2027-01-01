"""AddressDomain Model - 攻击 IP 与攻击域名一对多关联。

addresses 以 IP（+日）为行、domain 只留最新一个；一个 IP 攻击多个
域名时其余域名会丢，CF 逐域名封堵就漏封。本表按 (ip, 主域名) 一行
保存全部关联：attack_count/last_attack_at 为该域名下累计。
"""
from sqlalchemy import Column, Date, DateTime, Index, Integer, String, UniqueConstraint

from app.models.base import Base, TimestampMixin


class AddressDomain(Base, TimestampMixin):
    __tablename__ = "address_domains"
    __table_args__ = (
        UniqueConstraint("ip_address", "domain",
                         name="uq_address_domains_ip_domain"),
        Index("ix_address_domains_ip", "ip_address"),
        Index("ix_address_domains_domain", "domain"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    ip_address = Column(String(64), nullable=False)
    # 主域名（registrable domain，归一化小写）
    domain = Column(String(256), nullable=False)
    attack_count = Column(Integer, default=0)
    last_window_count = Column(Integer, default=0, nullable=False, server_default="0")
    last_attack_at = Column(DateTime, nullable=True)

    def __repr__(self):
        return (f"<AddressDomain(ip='{self.ip_address}', "
                f"domain='{self.domain}')>")


class AddressDomainDaily(Base, TimestampMixin):
    """逐日逐域名计数（晚间评审 P1-16）。

    address_domains.attack_count 是全时累计，拿它当当日份额权重会让
    历史量级偷走今日份额（历史打 A 10 万、今日只打 B，A 仍幻影
    得分）。本表按 (ip, 主域名, 自然日) 记当日增量，评分归属只认
    当日行；多域名一条记录的总数在写入时均分拆到各域名（余数
    依次给前面的域名，整数守恒）。stat_date 为增量归属日（窗口
    结束/落账日），与 addresses 按创建日建行的语义对齐。
    """
    __tablename__ = "address_domain_daily"
    __table_args__ = (
        UniqueConstraint("ip_address", "domain", "stat_date",
                         name="uq_address_domain_daily_ip_domain_date"),
        Index("ix_address_domain_daily_ip_date", "ip_address", "stat_date"),
        Index("ix_address_domain_daily_domain_date", "domain", "stat_date"),
        Index("ix_address_domain_daily_date", "stat_date"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    ip_address = Column(String(64), nullable=False)
    domain = Column(String(256), nullable=False)
    stat_date = Column(Date, nullable=False)
    attack_count = Column(Integer, nullable=False, default=0,
                          server_default="0")
    last_attack_at = Column(DateTime, nullable=True)

    def __repr__(self):
        return (f"<AddressDomainDaily(ip='{self.ip_address}', "
                f"domain='{self.domain}', date='{self.stat_date}')>")
