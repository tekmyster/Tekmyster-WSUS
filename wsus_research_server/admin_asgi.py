from __future__ import annotations

import time
import traceback
import uuid
from urllib.parse import parse_qs

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBearer
from starlette.responses import Response as StarletteResponse

from . import PRODUCT_NAME, __version__
from .auth import AuthenticationError, AuthorizationError
from .http_types import RequestContext
from .rate_limit import FixedWindowRateLimiter
from .services import Services
from .traffic import classify_traffic

PREFIX_OPENAPI_PATHS = {
    ("POST", "/api/v1/synchronization/jobs/"): ("/api/v1/synchronization/jobs/{job_id}/cancel"),
    ("GET", "/api/v1/deployment/task-templates/"): (
        "/api/v1/deployment/task-templates/{template_id}"
    ),
    ("GET", "/api/v1/deployments/"): ("/api/v1/deployments/{deployment_path:path}"),
    ("POST", "/api/v1/deployments/"): ("/api/v1/deployments/{deployment_path:path}"),
}


def build_admin_app(services: Services) -> FastAPI:
    bearer = HTTPBearer(auto_error=False)
    app = FastAPI(
        title=f"{PRODUCT_NAME} Administrative API",
        summary="Authenticated update administration, integration, and protocol API",
        version=__version__,
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
        redoc_url=None,
    )
    app.state.services = services
    rate_limiter = FixedWindowRateLimiter(services.settings.admin_requests_per_minute)

    @app.middleware("http")
    async def administrative_boundary(request: Request, call_next):
        started = time.monotonic()
        correlation_id = str(uuid.uuid4())
        client_address = request.client.host if request.client else "unknown"

        def record_traffic(status: int, principal=None) -> None:
            services.store.record_traffic_event(
                traffic_class=classify_traffic(
                    "admin", request.url.path, request.headers.get("user-agent")
                ),
                listener="admin",
                method=request.method,
                path=request.url.path,
                client_address=client_address,
                user_agent=request.headers.get("user-agent"),
                status=status,
                duration_ms=(time.monotonic() - started) * 1000,
                correlation_id=correlation_id,
                actor=principal.subject if principal else None,
                authenticated=principal is not None,
            )

        if not rate_limiter.allow(client_address):
            services.store.audit(
                "admin-rate-limit",
                "denied",
                client_address,
                {"path": request.url.path},
                correlation_id,
            )
            response = JSONResponse(
                {"error": "request rate limit exceeded"},
                status_code=429,
                headers={"Retry-After": "60"},
            )
            response.headers["X-Correlation-ID"] = correlation_id
            response.headers["X-Content-Type-Options"] = "nosniff"
            record_traffic(response.status_code)
            return response
        public_permission = None
        if request.method == "POST" and request.url.path in {
            "/api/v1/auth/ad/login",
            "/api/v1/auth/local/login",
        }:
            public_permission = "public:login"
        elif request.url.path == "/api/v1/auth/initial-setup" and request.method in {
            "GET",
            "POST",
        }:
            public_permission = "public:initial-setup"
        if public_permission:
            request.state.correlation_id = correlation_id
            request.state.incoming_correlation_id = request.headers.get("x-correlation-id")
            request.state.principal = None
            request.state.required_permission = public_permission
            response = await call_next(request)
            response.headers["X-Correlation-ID"] = correlation_id
            response.headers["X-Content-Type-Options"] = "nosniff"
            record_traffic(response.status_code)
            return response
        supplied = request.headers.get("authorization", "")
        if supplied.startswith("Bearer "):
            supplied = supplied[7:]
        else:
            supplied = request.headers.get("x-admin-token", "")
        assert services.authentication is not None
        try:
            principal = services.authentication.authenticate(supplied)
        except AuthenticationError:
            services.store.audit(
                "admin-authentication",
                "denied",
                client_address,
                {"path": request.url.path},
                correlation_id,
            )
            response = JSONResponse(
                {"error": "admin authentication required"},
                status_code=401,
                headers={"WWW-Authenticate": 'Bearer realm="wsus-research-admin"'},
            )
            response.headers["X-Correlation-ID"] = correlation_id
            response.headers["X-Content-Type-Options"] = "nosniff"
            record_traffic(response.status_code)
            return response
        try:
            permission = services.authentication.authorize(
                principal, request.method, request.url.path
            )
        except AuthorizationError as exc:
            services.store.audit(
                action="admin-authorization",
                outcome="denied",
                client_address=client_address,
                detail={"path": request.url.path, "required_permission": str(exc)},
                correlation_id=correlation_id,
                actor=principal.subject,
                actor_roles=principal.roles,
            )
            response = JSONResponse({"error": "forbidden"}, status_code=403)
            response.headers["X-Correlation-ID"] = correlation_id
            response.headers["X-Content-Type-Options"] = "nosniff"
            record_traffic(response.status_code, principal)
            return response
        request.state.correlation_id = correlation_id
        request.state.incoming_correlation_id = request.headers.get("x-correlation-id")
        request.state.principal = principal
        request.state.required_permission = permission
        services.store.audit(
            "admin-authentication",
            "allowed",
            client_address,
            {"path": request.url.path, "auth_method": principal.auth_method},
            correlation_id,
            actor=principal.subject,
            actor_roles=principal.roles,
        )
        try:
            response = await call_next(request)
        except Exception:
            record_traffic(500, principal)
            raise
        services.store.audit(
            action=f"{request.method} {request.url.path}",
            outcome=str(response.status_code),
            client_address=client_address,
            detail={"required_permission": permission},
            correlation_id=correlation_id,
            actor=principal.subject,
            actor_roles=principal.roles,
        )
        response.headers["X-Correlation-ID"] = correlation_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        record_traffic(response.status_code, principal)
        return response

    for (method, path), _handler in services.admin_registry.routes.items():
        app.add_api_route(
            path,
            _make_endpoint(services),
            methods=[method],
            name=_route_name(method, path),
            dependencies=[Depends(bearer)],
        )
    for method, prefix, _handler in services.admin_registry.prefix_routes:
        parameter = _route_name(method, prefix) + "_path"
        route_path = PREFIX_OPENAPI_PATHS.get((method, prefix), prefix + "{" + parameter + ":path}")
        app.add_api_route(
            route_path,
            _make_endpoint(services),
            methods=[method],
            name=_route_name(method, route_path),
            dependencies=[Depends(bearer)],
        )
    return app


def _make_endpoint(services: Services):
    async def endpoint(request: Request) -> StarletteResponse:
        started = time.monotonic()
        correlation_id = request.state.correlation_id
        incoming_id = request.state.incoming_correlation_id
        if incoming_id and len(incoming_id) > 128:
            incoming_id = incoming_id[:128]
        client_address = request.client.host if request.client else "unknown"
        raw_length = request.headers.get("content-length", "0")
        try:
            content_length = int(raw_length)
        except ValueError:
            return _json_error("invalid Content-Length", 400)
        if content_length < 0:
            return _json_error("invalid Content-Length", 400)
        if content_length > services.settings.max_admin_request_body_bytes:
            return _json_error("request body too large", 413)
        body = await request.body()
        if len(body) > services.settings.max_admin_request_body_bytes:
            return _json_error("request body too large", 413)

        services.store.begin_request(
            correlation_id,
            incoming_id,
            request.url.query,
        )
        principal = request.state.principal
        if principal is not None:
            services.store.set_request_principal(principal.subject, principal.roles)
        status = 500
        try:
            headers = {key: value for key, value in request.headers.items()}
            context = RequestContext(
                method=request.method,
                path=request.url.path,
                query=parse_qs(request.url.query),
                headers=headers,
                body=body,
                client_address=client_address,
                services=services,
                correlation_id=correlation_id,
                incoming_correlation_id=incoming_id,
                listener_kind="admin",
                principal=principal,
            )
            handler = services.admin_registry.resolve(request.method, request.url.path)
            if handler is None:
                result = _json_error("admin route not found", 404)
                status = 404
                return result
            try:
                response = handler(context)
            except Exception as exc:
                services.store.record_service_error(
                    correlation_id=correlation_id,
                    client_address=client_address,
                    listener="admin",
                    method=request.method,
                    path=request.url.path,
                    error_type=type(exc).__name__,
                    message=str(exc),
                    stack_trace=traceback.format_exc(),
                )
                services.store.audit(
                    "admin-handler-exception",
                    "failed",
                    client_address,
                    {"type": type(exc).__name__, "path": request.url.path},
                    correlation_id,
                )
                result = _json_error("internal server error", 500)
                status = 500
                return result
            status = response.status
            return StarletteResponse(
                content=response.body,
                status_code=response.status,
                headers=response.headers,
            )
        finally:
            duration_ms = (time.monotonic() - started) * 1000
            services.store.finalize_request(correlation_id, status, duration_ms)
            services.store.end_request()

    return endpoint


def _json_error(message: str, status: int) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status)


def _route_name(method: str, path: str) -> str:
    normalized = "_".join(item for item in path.split("/") if item)
    return f"{method.lower()}_{normalized}".replace("-", "_")
