"""
Security Dashboard Backend - FastAPI Application

Thin assembly layer: startup seeding lives in ``app.services.startup_seed``,
scheduler status / Prometheus export in ``app.services.scheduler_status``.
"""
import ipaddress
import os
import time
from contextlib import asynccontextmanager
from typing import Optional
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse

from app.core.config import settings
from app.core.logging import get_logger, new_request_id, request_id_var, setup_logging
from app.models.base import init_db, get_db
from app.api import auth, addresses, rules, alerts, settings as settings_api
from app.api.dashboard import router as dashboard_router
from app.core.permissions import require_permission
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
    # 批量封堵任务恢复清扫（晚评审 P1-7）：web 重启后 queued
    # 任务重新派发、lease 过期 running 重排队，不等属主轮询。
    # 调度器另有每分钟清扫；认领 CAS 防两边重复执行。
    try:
        from app.models.base import SessionLocal
        from app.services.auto_block import recover_batch_jobs
        _db = SessionLocal()
        try:
            recover_batch_jobs(_db, SessionLocal)
        finally:
            _db.close()
    except Exception:
        logger.warning("batch job recovery on startup failed",
                       exc_info=True)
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

# CSRF: cookie 认证的写接口校验请求来源与本站一致。
#
# SameSite=Lax 已挡住跨站 POST 带 cookie，但子域被攻陷、Lax 旁路、
# 同站不同源（http/https 混部）仍能借 cookie 发写请求，故再加一层
# Origin/Referer 与 Host 一致性校验（纵深防御，不替代 SameSite）。
#
# 放行策略（非浏览器请求不受影响）：
# - 带 Authorization: Bearer 的请求不校验 —— 鉴权优先取 Bearer 而非
#   cookie（见 api/security._extract_token），跨站页面也无法在不知
#   token 的情况下附带该头（附带即触发 CORS 预检）。脚本/API 客户端
#   走这条。
# - 无 cookie 的写请求不校验 —— 远程接收（X-Ingest-Token）、指标
#   抓取等机器入口不靠 cookie 认证，CSRF 无从借力。例外是登录/
#   刷新/登出三个 cookie 建立点：即使尚无 cookie 也校验来源，防
#   登录 CSRF（把攻击者账号的 cookie 种进受害者浏览器）。
# - cookie 认证但既无 Origin 也无 Referer 时放行 —— 现代浏览器对
#   写请求必带 Origin（同源 POST 亦然），两者皆无只可能是 curl
#   之类非浏览器客户端手动带 cookie；此时 Sec-Fetch-Site 若为
#   cross-site 仍拒绝。
# - Origin 命中 CORS 白名单（ALLOWED_ORIGINS，前后端分离部署）放行。
# - Sec-Fetch-Site 为 same-origin/same-site 时浏览器已确认同站，放行
#   （该头是 forbidden header，跨站页面无法伪造）；cross-site 拒绝。
# - host 比对（夜评 P1-7 + 深夜 P1-9 默认严格）：hostname 必须
#   一致；Origin 带非默认端口时必须有同端口 Host/X-Forwarded-
#   Host/X-Forwarded-Port 佐证 —— 同 IP 其他端口应用借 cookie
#   发写请求（Sec-Fetch-Site=same-site）在此被拦。正常浏览器
#   同源写请求带 Sec-Fetch-Site: same-origin 已在上方放行，
#   内网 IP:端口（反代丢端口）与 CF 拓扑不受影响；无该头的
#   cookie 客户端用 Bearer/ALLOWED_ORIGINS/反代透传端口，
#   或显式 CSRF_STRICT_PORT=0 回退（不推荐）。
# - X-Forwarded-Host/Forwarded 只在可信反代对端（TRUSTED_PROXY_*
#   同登录白名单口径）或 Host 本身是内网/回环/内网名（反代改写
#   Host 的拓扑）时采信；本站以公网 Host 直达时伪造的转发头
#   不再能把 Origin 洗白。
# - scheme：只认 http/https；COOKIE_SECURE 开时公网 hostname 的
#   http Origin 拒绝（Secure cookie 本就不该出现在 http 请求里，
#   出现说明降级/伪造；内网 IP http 访问与 CF https Origin 不受
#   影响，存量 http 公网部署请显式 COOKIE_SECURE=0 或把确切
#   Origin 写进 ALLOWED_ORIGINS）。
_CSRF_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_CSRF_AUTH_PATHS = {"/api/auth/login", "/api/auth/refresh", "/api/auth/logout"}


def _hostname_of(value: str) -> str:
    """从 host[:port] / [ipv6][:port] 提取小写 hostname，忽略端口。"""
    text = (value or "").strip().strip('"').lower()
    if not text:
        return ""
    if "://" in text:
        text = urlparse(text).netloc
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    if text.startswith("["):
        end = text.find("]")
        return text[1:end] if end > 0 else text.strip("[]")
    return text.split(":")[0].rstrip(".")


def _host_port_of(value: str):
    """host[:port] / [ipv6][:port] → (hostname, port|None)。"""
    text = (value or "").strip().strip('"').lower()
    if "://" in text:
        text = urlparse(text).netloc
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    hostname = _hostname_of(text)
    port = None
    rest = text
    if rest.startswith("["):
        end = rest.find("]")
        rest = rest[end + 1:] if end > 0 else ""
        if rest.startswith(":") and rest[1:].isdigit():
            port = int(rest[1:])
    elif rest.count(":") == 1:
        _host, _sep, port_text = rest.partition(":")
        if port_text.isdigit():
            port = int(port_text)
    return hostname, port


def _is_internal_host(hostname: str) -> bool:
    """回环/私网/链路本地 IP 或内网名（无点、.local/.internal/.lan）。"""
    if not hostname:
        return False
    try:
        addr = ipaddress.ip_address(hostname)
        return bool(addr.is_loopback or addr.is_private
                    or addr.is_link_local or addr.is_reserved)
    except ValueError:
        pass
    return ("." not in hostname
            or hostname.endswith((".local", ".internal", ".lan", ".home")))


def _request_host_candidates(request: Request) -> list:
    """本站可接受 (hostname, port|None) 候选：Host +（条件采信的）转发 host。

    转发头采信条件见上方策略注释（夜评 P1-7）：可信反代对端，
    或 Host 是内网形态（反代把 Host 改写成内网、公网名在转发头里）。
    """
    host_value = request.headers.get("host") or ""
    candidates = [_host_port_of(host_value)]
    host_internal = _is_internal_host(candidates[0][0])
    if not host_internal:
        from app.services.login_ip_allowlist import trusted_proxy_peer
        if not trusted_proxy_peer(request):
            return [c for c in candidates if c[0]]
    forwarded_host = request.headers.get("x-forwarded-host") or ""
    for part in forwarded_host.split(","):
        if part.strip():
            candidates.append(_host_port_of(part))
    for part in (request.headers.get("forwarded") or "").split(","):
        for param in part.split(";"):
            param = param.strip()
            if param.lower().startswith("host="):
                candidates.append(_host_port_of(param[5:]))
    # X-Forwarded-Port（深夜 P1-9 透传端口）：与转发 host 同一
    # 信任条件才采信（走到这里已过可信/内网判定）。只给无端口
    # 候选补端口，不覆盖 Host/XFH 已带的明确端口。
    forwarded_port = (request.headers.get("x-forwarded-port")
                      or "").split(",")[0].strip()
    if forwarded_port.isdigit() and 0 < int(forwarded_port) <= 65535:
        candidates = [
            (host, port if port is not None else int(forwarded_port))
            for host, port in candidates]
    return [c for c in candidates if c[0]]


def _request_hostnames(request: Request) -> set:
    """兼容旧名：候选 hostname 集合。"""
    return {host for host, _port in _request_host_candidates(request)}


def _csrf_reject_reason(request: Request) -> Optional[str]:
    """返回拒绝原因；None = 放行。策略见上方注释。"""
    if request.method.upper() not in _CSRF_WRITE_METHODS:
        return None
    authorization = (request.headers.get("authorization") or "").strip()
    if authorization.lower().startswith("bearer ") and authorization[7:].strip():
        return None
    has_auth_cookie = bool(
        request.cookies.get(settings.ACCESS_COOKIE_NAME)
        or request.cookies.get(settings.REFRESH_COOKIE_NAME)
    )
    if not has_auth_cookie and request.url.path not in _CSRF_AUTH_PATHS:
        return None
    sec_fetch_site = (
        request.headers.get("sec-fetch-site") or "").strip().lower()
    if sec_fetch_site == "cross-site":
        return "Sec-Fetch-Site: cross-site"
    if sec_fetch_site == "same-origin":
        return None
    # same-site != same-origin：子域被攻陷时浏览器仍带 cookie，
    # 必须继续校验 Origin/Referer 与本站 hostname 一致（下方）。
    origin = (request.headers.get("origin") or "").strip()
    referer = (request.headers.get("referer") or "").strip()
    candidate = origin or referer
    if not candidate:
        # Cookie 认证写请求无 Origin/Referer：现代浏览器同源 POST
        # 必带 Origin，缺失只可能是伪造/异常客户端，明确拒绝。
        # 非浏览器客户端请用 Bearer token（上方已放行）。
        if has_auth_cookie:
            return "missing Origin/Referer on cookie-authenticated write"
        return None  # 登录等无 cookie 入口：有 Origin 时下方校验
    allowed = {o.rstrip("/") for o in settings.allowed_origins}
    if origin and origin.rstrip("/") in allowed:
        return None
    parsed = urlparse(candidate)
    if not parsed.netloc or not parsed.hostname:
        # Origin: null（沙箱 iframe 等）或畸形来源，cookie 写请求不放行
        return f"unparseable origin: {candidate[:64]}"
    if f"{parsed.scheme}://{parsed.netloc}" in allowed:
        return None
    if parsed.scheme not in ("http", "https"):
        return f"origin scheme {parsed.scheme} not http/https"
    origin_host = parsed.hostname.lower().rstrip(".")
    try:
        origin_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return f"unparseable origin port: {candidate[:64]}"
    candidates = _request_host_candidates(request)
    same_host = [port for host, port in candidates if host == origin_host]
    if not same_host:
        return (f"origin host {parsed.hostname} "
                f"!= host {sorted({h for h, _ in candidates})}")
    # 端口比对（P1-7/P1-9）：默认严格，非默认端口 Origin 必须
    # 有同端口佐证；浏览器同源请求已由 Sec-Fetch-Site 放行，
    # 这里拦的是 same-site 跨端口借 cookie 与无头客户端。
    if not any(port == origin_port for port in same_host):
        # 双非默认端口不一致才拦：CF Flexible（Origin https:443、
        # 回源 Host 带 :80）与反代改写默认端口是正常拓扑；同 IP
        # 其他端口攻击的 Origin/Host 都是非默认端口且不一致。
        if (origin_port not in (80, 443)
                and any(port not in (None, 80, 443) for port in same_host)):
            return (f"origin port {origin_port} != host port "
                    f"{sorted(p for p in same_host if p is not None)} "
                    f"for {origin_host}")
        if settings.CSRF_STRICT_PORT and origin_port not in (80, 443):
            return (f"origin port {origin_port} has no host port "
                    f"corroboration (CSRF_STRICT_PORT)")
    # scheme 收紧（P1-7）：Secure cookie 部署下，公网 hostname 的
    # http Origin 不该带着 cookie 出现。内网 IP http、CF https
    # Origin、ALLOWED_ORIGINS 精确命中（上方已放行）不受影响。
    if (parsed.scheme == "http" and settings.COOKIE_SECURE
            and not settings.ALLOW_INSECURE_DEFAULTS
            and not _is_internal_host(origin_host)):
        return (f"http origin {origin_host} with secure cookies "
                f"(set COOKIE_SECURE=0 for http deployment or "
                f"allowlist the exact origin)")
    return None


@app.middleware("http")
async def csrf_origin_middleware(request: Request, call_next):
    reason = _csrf_reject_reason(request)
    if reason:
        logger.warning(
            "CSRF check rejected %s %s (%s)",
            request.method, request.url.path, reason,
            extra={"event": "csrf.rejected", "method": request.method,
                   "path": request.url.path},
        )
        return JSONResponse(
            status_code=403,
            content={"code": 403, "msg": "CSRF 校验失败：请求来源与本站不一致",
                     "data": None},
        )
    return await call_next(request)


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


# /api/health 是 /health 的别名：存量 Nginx 常只反代 /api/、
# 没有 location /health，部署收尾经入口探活打 /api/health 才能
# 验证反代链路，不必改用户 Nginx。
# 进程启动时刻（模块加载时）。部署健康检查靠 pid+started_at
# 区分新旧进程：无 systemd 升级时旧进程没停干净，/health 打到
# 旧进程也会回 healthy——只看 healthy 是假成功（评审 P1-22）。
_PROCESS_STARTED_AT = int(time.time())


@app.get("/health")
@app.get("/api/health")
def health(db=Depends(get_db)):
    """Liveness/readiness: verifies the DB is reachable, not just that the
    process is up. Used by compose healthchecks.

    version/pid/started_at 是部署版本标识：部署脚本核对 pid 与
    本次拉起的进程一致、started_at 不早于本次部署，才算新进程
    健康。pid 本身不是凭据，/ 已公开 version，此处同口径。
    """
    from sqlalchemy import text
    identity = {
        "version": settings.APP_VERSION,
        "pid": os.getpid(),
        "started_at": _PROCESS_STARTED_AT,
    }
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        # /health 无需鉴权。把异常原文吐出去等于给外人一份连接串/驱动栈。
        logger.exception("database liveness probe failed")
        return {"status": "degraded", "database": "error", **identity}
    return {"status": "healthy", "database": "ok", **identity}


@app.get("/api/scheduler/status", dependencies=[Depends(require_permission("operate", "manage_system"))])
async def scheduler_status(db=Depends(get_db)):
    """Scheduler status from DB heartbeat + rule table (see scheduler_status)."""
    from app.schemas.common import Response

    return Response(data=scheduler_snapshot(db))


@app.get("/api/scheduler/health", dependencies=[Depends(require_permission("operate", "manage_system"))])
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
    # 默认只绑回环（经同机 Nginx 反代访问）；BACKEND_BIND_HOST=0.0.0.0
    # 是显式放开直连，风险说明见 app/core/config.py 同名字段。
    uvicorn.run("main:app", host=settings.BACKEND_BIND_HOST or "127.0.0.1",
                port=5000, reload=settings.DEBUG)
