"""AddressDomain Model - 攻击 IP 与攻击域名一对多关联。

addresses 以 IP（+日）为行、domain 只留最新一个；一个 IP 攻击多个
域名时其余域名会丢，CF 逐域名封堵就漏封。本表按 (ip, 主域名) 一行
保存全部关联：attack_count/last_attack_at 为该域名下累计。
"""
from sqlalchemy import Column, DateTime, Index, Integer, String, UniqueConstraint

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
