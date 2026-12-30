"""
Security Dashboard Backend - FastAPI Application

Thin assembly layer: startup seeding lives in ``app.services.startup_seed``,
scheduler status / Prometheus export in ``app.services.scheduler_status``.
"""
import time
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse

from app.core.config import settings
from app.core.logging import get_logger, new_request_id, request_id_var, setup_logging
from app.models.base import init_db, get_db
from app.api import auth, addresses, rules, alerts, settings as settings_api
from app.api.dashboard import router as dashboard_router
from app.api.security import get_current_user
from app.api.inspect import router as inspect_router
from app.api.reports import router as reports_router
from app.api.remote import router as remote_router
from app.api.execution_logs import router as execution_logs_router
from app.api.logs import router as logs_router
from app.api.raw_logs import router as raw_logs_router
from app.api.blocklist import router as blocklist_router
from app.api.assets import router as assets_router
from app.services.scheduler_status import (
    render_prometheus_text,
    scheduler_snapshot,
    verify_metrics_token,
)
from app.services.startup_seed import (
    migrate_legacy_roles,
    migrate_login_logs,
    seed_role_permissions,
    seed_system_config,
)

setup_logging()
logger = get_logger(__name__)

# Backwards-compatible alias (old private name).
_scheduler_snapshot = scheduler_snapshot


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info(
        "%s v%s starting (db=%s, es=%s:%s)",
        settings.APP_NAME, settings.APP_VERSION,
        "SQLite" if settings.USE_SQLITE else "MySQL",
        settings.ES_HOST, settings.ES_PORT,
        extra={"event": "app.startup"},
    )
    init_db()
    migrate_login_logs()
    migrate_legacy_roles()
    seed_role_permissions()
    seed_system_config()
    # 调度器由独立进程运行（run_scheduler.py），不在 web worker 中启动
    logger.info("scheduler runs as a separate process (run_scheduler.py)")
    yield
    logger.info("shutting down", extra={"event": "app.shutdown"})


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    lifespan=lifespan,
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
)


@app.middleware("http")
async def request_id_middleware(request: Request, call_next):
    """Attach/propagate X-Request-ID; log method/path/status/duration.

    Query strings are deliberately not logged (tokens must not land in
    access logs — that is also why /metrics takes its token via header).
    """
    rid = (request.headers.get("x-request-id") or "").strip()[:64] or new_request_id()
    token = request_id_var.set(rid)
    started = time.monotonic()
    try:
        response = await call_next(request)
    finally:
        request_id_var.reset(token)
    response.headers["X-Request-ID"] = rid
    logger.info(
        "%s %s -> %s", request.method, request.url.path, response.status_code,
        extra={
            "event": "http.request",
            "request_id": rid,
            "method": request.method,
            "path": request.url.path,
            "status": response.status_code,
            "duration_ms": int((time.monotonic() - started) * 1000),
        },
    )
    return response


# CORS: explicit origin list + credentials. Never `*` with credentials —
# that combination is either rejected by browsers or a credential leak.
_origins = settings.allowed_origins
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins if _origins else [],
    allow_credentials=bool(_origins),
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=[
        "Authorization", "Content-Type", "X-Refresh-Token",
        "X-Ingest-Token", "X-Request-ID", "X-Metrics-Token",
    ],
    max_age=600,
)

app.include_router(auth.router, prefix="/api")
app.include_router(addresses.router, prefix="/api")
app.include_router(rules.router, prefix="/api")
app.include_router(alerts.router, prefix="/api")
app.include_router(settings_api.router, prefix="/api")
app.include_router(dashboard_router, prefix="/api")
app.include_router(execution_logs_router, prefix="/api")
app.include_router(logs_router, prefix="/api")
app.include_router(reports_router)
app.include_router(inspect_router)
app.include_router(remote_router, prefix="/api")
app.include_router(raw_logs_router, prefix="/api")
app.include_router(blocklist_router, prefix="/api")
app.include_router(assets_router, prefix="/api")


@app.get("/")
async def root():
    return {
        "name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "status": "running",
    }


@app.get("/health")
def health(db=Depends(get_db)):
    """Liveness/readiness: verifies the DB is reachable, not just that the
    process is up. Used by compose healthchecks."""
    from sqlalchemy import text
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        # /health 无需鉴权。把异常原文吐出去等于给外人一份连接串/驱动栈。
        logger.exception("database liveness probe failed")
        return {"status": "degraded", "database": "error"}
    return {"status": "healthy", "database": "ok"}


@app.get("/api/scheduler/status", dependencies=[Depends(get_current_user)])
async def scheduler_status(db=Depends(get_db)):
    """Scheduler status from DB heartbeat + rule table (see scheduler_status)."""
    from app.schemas.common import Response

    return Response(data=scheduler_snapshot(db))


@app.get("/api/scheduler/health", dependencies=[Depends(get_current_user)])
async def scheduler_health(db=Depends(get_db)):
    """调度器健康检查：毛病清单 + 近 24h 执行统计。给调度中心页顶部的健康条用。"""
    from app.schemas.common import Response

    snap = scheduler_snapshot(db)
    return Response(data={
        "healthy": snap["healthy"],
        "running": snap["running"],
        "problems": snap["problems"],
        "stale_rules": snap["stale_rules"],
        "consecutive_failures_max": snap["consecutive_failures_max"],
        "counts_24h": snap["counts_24h"],
        "heartbeat_at": snap["heartbeat_at"],
        "heartbeat_age_seconds": snap["heartbeat_age_seconds"],
        "last_activity_at": snap["last_activity_at"],
        "last_activity_age_seconds": snap["last_activity_age_seconds"],
        "job_count": len(snap["jobs"]),
    })


@app.get("/metrics")
async def metrics(
    db=Depends(get_db),
    authorization: str = Header(default=""),
    x_metrics_token: str = Header(default=""),
):
    """Prometheus 文本格式导出（手写，不引 prometheus_client）。

    若 `system_config.metrics_token` 非空，须以请求头传递：
    ``Authorization: Bearer <token>`` 或 ``X-Metrics-Token: <token>``。
    查询参数 token **不再接受**（会进代理/访问日志）。存储值兼容明文与
    ``sha256:<hex>`` 哈希两种形态，常量时间比较。为空时开放（内网抓取）。
    """
    from app.models.config import SystemConfig

    row = db.query(SystemConfig).filter(SystemConfig.key == "metrics_token").first()
    expected = (row.value if row else "") or ""
    if expected.strip():
        provided = x_metrics_token.strip()
        if not provided and authorization.lower().startswith("bearer "):
            provided = authorization[7:].strip()
        if not provided:
            raise HTTPException(status_code=401, detail="缺少 metrics token（请用请求头传递）")
        if not verify_metrics_token(expected, provided):
            raise HTTPException(status_code=403, detail="metrics token 不匹配")

    snap = scheduler_snapshot(db)
    return PlainTextResponse(
        render_prometheus_text(snap),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=5000, reload=settings.DEBUG)
