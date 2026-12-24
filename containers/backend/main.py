"""
SCYTHE FastAPI application entry point.
"""

import asyncio
from contextlib import asynccontextmanager
import json
import logging
import sys
from typing import Optional
import structlog

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, status, Request, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from api.routes import router
from api.email_routes import email_router
from api.google_routes import router as google_router
from auth.routes import router as auth_router
from auth.jwt import JWTError, decode_access_token
from config import settings
from database.database import get_db_session
from database.models import Scan, User
from schemas.responses import HealthCheckResponse, ErrorResponse
from websocket.websocket_manager import websocket_manager

if settings.is_production:
    structlog.configure(
        processors=[
            structlog.stdlib.filter_by_level,
            structlog.stdlib.add_logger_name,
            structlog.stdlib.add_log_level,
            structlog.stdlib.PositionalArgumentsFormatter(),
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer()
        ],
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )
    logging.basicConfig(
        format="%(message)s",
        stream=sys.stdout,
        level=logging.INFO,
    )
    logger = structlog.get_logger(__name__)
else:
    structlog.configure(
        processors=[
            structlog.stdlib.filter_by_level,
            structlog.stdlib.add_logger_name,
            structlog.stdlib.add_log_level,
            structlog.stdlib.PositionalArgumentsFormatter(),
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.dev.ConsoleRenderer()
        ],
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )
    logging.basicConfig(level=logging.DEBUG if settings.DEBUG else logging.INFO)
    logger = structlog.get_logger(__name__)



@asynccontextmanager
async def _lifespan(app: FastAPI):
    """Start background tasks on startup, clean up on shutdown."""
    websocket_manager.start_heartbeat(interval_sec=300)
    yield
    # Cancel the heartbeat task (and any orphaned listen tasks)
    hb_task = websocket_manager._listen_tasks.get("__heartbeat__")
    if hb_task:
        hb_task.cancel()


app = FastAPI(
    title=settings.APP_NAME,
    debug=settings.DEBUG and not settings.is_production,
    docs_url=None if settings.is_production else "/docs",
    redoc_url=None if settings.is_production else "/redoc",
    openapi_url=None if settings.is_production else "/openapi.json",
    lifespan=_lifespan,
)

_raw_origins = getattr(settings, "CORS_ALLOWED_ORIGINS", "") or ""
_allowed_origins: list[str] = [
    o.strip() for o in _raw_origins.split(",") if o.strip()
]
if not _allowed_origins:
    if settings.is_production:
        raise RuntimeError(
            "CORS_ALLOWED_ORIGINS must be explicitly set when running in production. "
            "Configure CORS_ALLOWED_ORIGINS with allowed origins before deploying."
        )
    # Safe default for dev: allow localhost only
    _allowed_origins = [
        "http://localhost",
        "https://localhost",
        "http://localhost:3000",
        "https://localhost:3000",
    ]
    logger.warning(
        "CORS_ALLOWED_ORIGINS not set — defaulting to localhost only. "
        "Add your Chrome extension origin (chrome-extension://<id>) to "
        "CORS_ALLOWED_ORIGINS in backend/.env before deploying."
    )

_raw_hosts = getattr(settings, "ALLOWED_HOSTS", "") or ""
_allowed_hosts: list[str] = [
    h.strip() for h in _raw_hosts.split(",") if h.strip()
]
if not _allowed_hosts or "*" in _allowed_hosts or (settings.is_production and all(h.lower() in {"localhost", "127.0.0.1", "backend", "nginx", "0.0.0.0"} for h in _allowed_hosts)):  # nosec B104
    if settings.is_production:
        raise RuntimeError(
            f"ALLOWED_HOSTS ({settings.ALLOWED_HOSTS!r}) is empty, contains wildcard '*', or only contains default internal hostnames while running in production. "
            "Explicitly define allowed domain hostnames in ALLOWED_HOSTS for production."
        )
    if not _allowed_hosts:
        _allowed_hosts = ["*"]

app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=_allowed_hosts,
)
_raw_proxies = getattr(settings, "TRUSTED_PROXIES", "127.0.0.1,nginx,localhost") or "127.0.0.1,nginx,localhost"
_trusted_proxies = [p.strip() for p in _raw_proxies.split(",") if p.strip()] or ["127.0.0.1", "nginx", "localhost"]

app.add_middleware(
    ProxyHeadersMiddleware,
    trusted_hosts=_trusted_proxies,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_origin_regex=None if settings.is_production else r"^chrome-extension://.*$",
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response

MAX_BODY_SIZE = 55 * 1024 * 1024  # 55MB max body size (aligned with nginx 55M for 50MB uploads)


class _BodyTooLargeError(Exception):
    pass


def _body_too_large_response(path: str) -> JSONResponse:
    return JSONResponse(
        status_code=413,
        content={"error": True, "status_code": 413, "detail": "Request body exceeds 50MB limit", "path": path},
    )


@app.middleware("http")
async def limit_request_body_size(request: Request, call_next):
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_BODY_SIZE:
                return _body_too_large_response(request.url.path)
        except ValueError:
            pass

    orig_receive = getattr(request, "_receive", None)
    if callable(orig_receive):
        received_bytes = 0

        async def _bounded_receive():
            nonlocal received_bytes
            message = await orig_receive()
            if message.get("type") == "http.request":
                received_bytes += len(message.get("body", b""))
                if received_bytes > MAX_BODY_SIZE:
                    raise _BodyTooLargeError()
            return message

        request._receive = _bounded_receive

    try:
        return await call_next(request)
    except _BodyTooLargeError:
        return _body_too_large_response(request.url.path)

@app.middleware("http")
async def audit_logging_middleware(request: Request, call_next):
    import time
    start_time = time.time()
    response = await call_next(request)
    duration_ms = round((time.time() - start_time) * 1000, 2)
    path = request.url.path
    if path.startswith("/api/auth") or request.method in {"POST", "PUT", "DELETE", "PATCH"}:
        client_ip = request.client.host if request.client else "unknown"
        logger.info(
            "AUDIT_LOG: method=%s path=%s ip=%s status=%d duration_ms=%.2f",
            request.method, path, client_ip, response.status_code, duration_ms
        )
    return response

app.include_router(auth_router)
app.include_router(google_router)
app.include_router(router)
app.include_router(email_router)  # V10 Email: POST /api/email/investigate


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    detail_str = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
    error_content = ErrorResponse(
        error=True,
        status_code=exc.status_code,
        detail=detail_str,
        path=request.url.path,
    ).model_dump(mode="json")
    return JSONResponse(
        status_code=exc.status_code,
        content=error_content,
        headers=getattr(exc, "headers", None)
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    error_content = ErrorResponse(
        error=True,
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        detail="Validation error: " + "; ".join([f"{'.'.join(str(loc) for loc in err['loc'])}: {err['msg']}" for err in exc.errors()]),
        path=request.url.path,
    ).model_dump(mode="json")
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content=error_content,
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled exception during request processing", path=request.url.path)
    error_content = ErrorResponse(
        error=True,
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail="Internal Server Error" if settings.is_production else f"Internal Server Error: {str(exc)}",
        path=request.url.path,
    ).model_dump(mode="json")
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content=error_content,
    )



@app.get("/", response_model=HealthCheckResponse)
def root() -> HealthCheckResponse:
    return HealthCheckResponse(service=settings.APP_NAME)


_WS_AUTH_TIMEOUT_SECONDS = 10.0
_WS_MAX_AUTH_FRAME_BYTES = 16384


async def _ws_frame_auth(websocket: WebSocket) -> Optional[str]:
    try:
        raw = await asyncio.wait_for(
            websocket.receive_text(),
            timeout=_WS_AUTH_TIMEOUT_SECONDS,
        )
    except asyncio.TimeoutError:
        logger.warning("WebSocket auth frame not received within %.1fs — closing", _WS_AUTH_TIMEOUT_SECONDS)
        return None
    except WebSocketDisconnect:
        return None
    except Exception as exc:
        logger.warning("WebSocket auth frame read failed (%s) — closing", type(exc).__name__)
        return None

    if len(raw.encode("utf-8")) > _WS_MAX_AUTH_FRAME_BYTES:
        return None
    try:
        frame = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        logger.warning("WebSocket auth frame is not valid JSON — closing")
        return None

    if not isinstance(frame, dict):
        return None
    if frame.get("type") != "auth":
        logger.warning("WebSocket first frame type=%r, expected 'auth' — closing", frame.get("type"))
        return None

    token = frame.get("token")
    if not isinstance(token, str) or not token:
        logger.warning("WebSocket auth frame missing 'token' field — closing")
        return None

    try:
        with get_db_session() as db:
            # Consult durable RevokedToken storage as well as the Redis cache.
            payload = decode_access_token(token, db=db)
            user_id = payload.get("sub")
            if not user_id:
                logger.warning("WebSocket JWT has no 'sub' claim — closing")
                return None
            user = db.query(User).filter(User.id == user_id).first()
            from auth.dependencies import is_token_version_valid
            if not user or (hasattr(user, "is_active") and not user.is_active) or not is_token_version_valid(user, payload):
                logger.warning("WebSocket auth failed: user %s not found, inactive, or token version stale", user_id)
                return None
    except JWTError:
        logger.warning("WebSocket auth frame contains invalid or revoked JWT — closing")
        return None
    except Exception:
        logger.exception("WebSocket auth DB lookup error")
        return None

    return user_id


@app.websocket("/ws/scan/{scan_id}")
async def ws_scan(websocket: WebSocket, scan_id: str):
    await websocket.accept()

    authenticated_user_id = await _ws_frame_auth(websocket)
    if authenticated_user_id is None:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    # Authorisation: the scan must belong to the authenticated user
    with get_db_session() as db:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        owner_id = scan.user_id if scan else None

    if owner_id is None or owner_id != authenticated_user_id:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    await websocket_manager.connect_browser(scan_id, websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        websocket_manager.disconnect_browser(scan_id, websocket)


@app.websocket("/ws/user/{user_id}")
async def ws_user(websocket: WebSocket, user_id: str):
    await websocket.accept()

    authenticated_user_id = await _ws_frame_auth(websocket)
    if authenticated_user_id is None or authenticated_user_id != user_id:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    if not await websocket_manager.connect_user(user_id, websocket):
        return
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        await websocket_manager.disconnect_user(user_id, websocket)
