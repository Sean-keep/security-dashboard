"""
Logs API Endpoints - 日志中心（登录日志 + 操作日志）
"""
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from app.models.base import get_db
from app.models.operation_log import OperationLog
from app.models.user import User
from app.schemas.common import Response, PaginatedResponse, PaginatedData
from app.api.security import get_current_user
from app.core.permissions import has_permission, require_permission

router = APIRouter(prefix="/logs", tags=["Logs"])


class OperationLogResponse(BaseModel):
    """Operation log response schema"""
    model_config = ConfigDict(from_attributes=True)

    id: int
    log_type: Optional[str] = "operation"
    username: Optional[str] = ""
    action: Optional[str] = ""
    target: Optional[str] = None
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    status: Optional[str] = "success"
    detail: Optional[str] = None
    created_at: Optional[datetime] = None


class OperationLogCreate(BaseModel):
    """Create operation log request"""
    log_type: str = "operation"  # login / operation
    username: str = ""
    action: str = ""
    target: Optional[str] = None
    ip_address: Optional[str] = None
    status: str = "success"  # success / failure
    detail: Optional[str] = None


def _parse_dt(val: str):
    """Parse a date/datetime string in common formats"""
    if not val:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(val, fmt)
        except ValueError:
            continue
    return None


@router.get("", response_model=PaginatedResponse[OperationLogResponse])
async def list_logs(
    log_type: str = Query(default="", description="Filter: ''=all, 'login', 'operation'"),
    keyword: str = Query(default="", description="Search username/action"),
    status: str = Query(default="", description="Filter by status success/failure"),
    date_from: str = Query(default="", description="Start date YYYY-MM-DD"),
    date_to: str = Query(default="", description="End date YYYY-MM-DD"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=200),
    db: Session = Depends(get_db),
    # 三权口径：操作审计仍是审计管理员独占；系统管理员（manage_system）
    # 只放开登录记录（log_type=login），不授予 audit 权限、不扩大其他审计数据。
    current_user: User = Depends(require_permission("audit", "manage_system"))
):
    """List logs with filtering and pagination"""
    from fastapi import HTTPException
    from sqlalchemy import or_

    if not has_permission(current_user, "audit", db=db):
        # 系统管理员：只看登录记录。显式要操作日志直接 403，不静默改口径；
        # 未指定类型时收窄为 login，绝不返回 operation 行。
        if log_type and log_type != "login":
            raise HTTPException(
                status_code=403,
                detail="系统管理员只能查看登录记录，操作审计日志为审计管理员独占")
        log_type = "login"

    query = db.query(OperationLog)

    if log_type:
        query = query.filter(OperationLog.log_type == log_type)
    if keyword:
        # 账号 / 登录地址(IP) / 操作 / 对象都能搜；转义 LIKE 通配符，
        # 免得搜 % 把全表捞出来。
        esc = keyword.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like = f"%{esc}%"
        query = query.filter(
            or_(
                OperationLog.username.like(like, escape="\\"),
                OperationLog.ip_address.like(like, escape="\\"),
                OperationLog.action.like(like, escape="\\"),
                OperationLog.target.like(like, escape="\\")
            )
        )
    if status:
        query = query.filter(OperationLog.status == status)

    if date_from:
        dt = _parse_dt(date_from)
        if dt:
            query = query.filter(OperationLog.created_at >= dt)
    if date_to:
        dt = _parse_dt(date_to)
        if dt:
            if len(date_to) <= 10:
                dt = dt.replace(hour=23, minute=59, second=59)
            query = query.filter(OperationLog.created_at <= dt)

    query = query.order_by(OperationLog.created_at.desc(), OperationLog.id.desc())

    total = query.count()
    rows = query.offset((page - 1) * page_size).limit(page_size).all()

    return PaginatedResponse(
        data=PaginatedData(
            total=total,
            page=page,
            page_size=page_size,
            list=[OperationLogResponse.model_validate(r) for r in rows]
        )
    )


@router.post("", response_model=Response[OperationLogResponse])
async def create_log(
    request: OperationLogCreate,
    http_request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("operate"))
):
    """Write an operation log entry.

    username / ip_address are taken from the authenticated connection, not the
    body — otherwise this is a free "log whatever you like as anyone" forge.
    """
    log = OperationLog(
        log_type=request.log_type or "operation",
        username=current_user.username,
        action=request.action,
        target=request.target,
        ip_address=(http_request.client.host if http_request.client else "") or None,
        status=request.status or "success",
        detail=request.detail
    )
    db.add(log)
    db.commit()
    db.refresh(log)
    return Response(msg="日志写入成功", data=OperationLogResponse.model_validate(log))


# ── 通知队列（outbox）可见/重发（P1-17）────────────────────────
# failed 以前停放无入口、只能查库；这里给 operate 角色列表+重发。
# payload（含加密 bot_token）永不回吐，只给摘要预览。

@router.get("/notification-outbox")
def list_notification_outbox(
    status: str = Query(default=""),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("operate")),
):
    from app.services.notification_outbox import list_outbox

    return Response(data=list_outbox(db, status=status, page=page,
                                     page_size=page_size))


@router.post("/notification-outbox/{row_id}/retry")
def retry_notification_outbox(
    row_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("operate")),
):
    from fastapi import HTTPException

    from app.services.notification_outbox import retry_outbox

    try:
        summary = retry_outbox(db, row_id)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    db.add(OperationLog(
        log_type="operation", username=current_user.username,
        action="重发通知", target=f"outbox#{row_id}",
        status="success" if summary["status"] == "sent" else "failure",
        detail=f"重发后状态 {summary['status']}"
               + (f"：{summary['last_error']}" if summary["last_error"]
                  else "")))
    db.commit()
    msg = {"sent": "已送达", "pending": "已重新入队，等待重试",
           "failed": "重发仍失败"}.get(summary["status"], summary["status"])
    return Response(msg=msg, data=summary)
