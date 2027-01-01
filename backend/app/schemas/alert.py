"""
Alert Schemas
"""
from typing import Optional
from datetime import datetime
from pydantic import BaseModel, ConfigDict, Field, field_serializer, field_validator

from app.utils.timezone import format_dt, to_local


class AlertUpdate(BaseModel):
    """Update alert request.

    ``assignee`` / ``due_at`` / ``resolution_reason`` drive the handling
    workflow (处置闭环); ``resolved_by`` / ``resolved_at`` are stamped by
    the server from the acting user, never taken from the client.
    ``due_at`` is stored naive Asia/Shanghai like every DB timestamp; an
    aware input is converted, a naive input is taken as local.
    """
    status: Optional[str] = None
    severity: Optional[str] = None
    handle_suggestion: Optional[str] = None
    assignee: Optional[str] = Field(default=None, max_length=64)
    due_at: Optional[datetime] = None
    resolution_reason: Optional[str] = Field(default=None, max_length=255)

    @field_validator("due_at", mode="before")
    @classmethod
    def _empty_due_at_is_none(cls, value):
        return None if value == "" else value

    @field_validator("due_at")
    @classmethod
    def _due_at_local(cls, value):
        return to_local(value) if value is not None else None


class AlertResponse(BaseModel):
    """Alert response"""
    id: int
    rule_id: Optional[int] = None
    rule_name: str
    title: str
    content: str
    src_ip: str
    dst_ip: str
    event_count: int
    severity: str
    status: str
    category: str
    handle_suggestion: Optional[str] = None
    raw_log: str = ""
    raw_logs: Optional[str] = None
    # 服务端从 raw_log 派生的目的域名（列表封堵弹窗用，不必回吐原文）
    domain: str = ""
    created_at: Optional[datetime] = None
    confirmed_at: Optional[datetime] = None
    resolved_at: Optional[datetime] = None
    # 处置闭环字段；旧行给默认值，响应形状保持稳定。
    assignee: str = ""
    due_at: Optional[datetime] = None
    resolved_by: str = ""
    resolution_reason: str = ""

    model_config = ConfigDict(from_attributes=True)

    @field_serializer('created_at', 'confirmed_at', 'resolved_at', 'due_at')
    def serialize_dt(self, dt: Optional[datetime], _info):
        return format_dt(dt)


class AlertListResponse(AlertResponse):
    """列表形状（夜评 P1-4）：不回吐 raw_log/raw_logs 全文。

    此前列表每页 200 条带完整 ES _source，绕过 view_raw_logs 且
    响应体爆炸；域名改走派生字段 domain，原文只在详情按权回吐。
    """
    raw_log: str = ""
    raw_logs: Optional[str] = None


class AlertStatsResponse(BaseModel):
    """Alert statistics response"""
    total: int
    today: int
    critical: int
    high: int
    pending: int
    trend: list
