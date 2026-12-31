"""
Inspection Report Model - 巡检报告存储
"""
from datetime import datetime
from sqlalchemy import Column, DateTime, Integer, String, UniqueConstraint

from app.models.base import Base, LongText


class InspectionReport(Base):
    """巡检报告"""
    __tablename__ = "inspection_reports"
    __table_args__ = (
        # 同一天同一个人只留一份：重复点「生成」是覆盖而不是插第二行。
        # 应用层先查后写挡不住并发（两请求都查到无行再各插一行），
        # 唯一键是最后一道闸，保存处撞键后回退更新已有行
        # （见 app/api/reports.py）。存量重复行由迁移
        # backend/migrations/20261231_inspection_report_unique.sql
        # 清理（保留 id 最大一条）后再加此键。
        UniqueConstraint(
            "report_date", "created_by",
            name="uq_inspection_reports_date_creator",
        ),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    report_date = Column(String(20), nullable=False, index=True)           # 报告日期 YYYY-MM-DD
    generated_at = Column(String(30), nullable=False)                       # 生成时间 CST
    address_count = Column(Integer, default=0)
    script_count = Column(Integer, default=0)
    # 完整报告内容 JSON（存储可预览的摘要；不含 scripts stdout 以控制体积）
    # MEDIUMTEXT ≈ 16MB，足够存储完整报告内容
    content = Column(LongText, nullable=False)
    # 原始 scripts stdout 用于导出
    scripts_json = Column(LongText, nullable=True)
    # NOT NULL：唯一键里 NULL 互不相等（MySQL/SQLite 皆然），可空就
    # 等于给并发重复留了后门。存量 NULL 由迁移回填 'admin'。
    created_by = Column(String(100), nullable=False, default="admin")
    # manual=手动生成 scheduled=定时生成；delivery_* 记录发送结果（存档/已发/失败）
    source = Column(String(20), default="manual")
    schedule_period = Column(String(20), default="")
    delivery_status = Column(String(30), default="")
    delivery_detail = Column(String(500), default="")
    created_at = Column(DateTime, default=datetime.now, index=True)
