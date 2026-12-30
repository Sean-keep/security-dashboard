"""
Inspection Report Model - 巡检报告存储
"""
from datetime import datetime
from sqlalchemy import Column, Integer, String, DateTime
from app.models.base import Base, LongText


class InspectionReport(Base):
    """巡检报告"""
    __tablename__ = "inspection_reports"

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
    created_by = Column(String(100), default="admin")
    # manual=手动生成 scheduled=定时生成；delivery_* 记录发送结果（存档/已发/失败）
    source = Column(String(20), default="manual")
    schedule_period = Column(String(20), default="")
    delivery_status = Column(String(30), default="")
    delivery_detail = Column(String(500), default="")
    created_at = Column(DateTime, default=datetime.now, index=True)
