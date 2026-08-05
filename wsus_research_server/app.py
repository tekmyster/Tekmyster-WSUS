from __future__ import annotations

import ssl
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import uvicorn

from .admin_asgi import build_admin_app
from .auth import AuthenticationError, AuthorizationError
from .autonomous_sync import AutonomousSynchronizationProvider
from .config import load_settings
from .directory_scheduler import DirectorySyncScheduler
from .http_types import RequestContext, Response
from .offline_catalog import OfflineCatalog
from .plugin_loader import load_external_plugins
from .plugins import PluginRegistry
from .plugins_builtin import content_stub, soap_scaffold, web_ui
from .rate_limit import FixedWindowRateLimiter
from .report_scheduler import ReportScheduler
from .rest_api import encode_json
from .rest_api import register as register_rest_api
from .services import Services
from .store import Store
from .synchronization import DisabledSynchronizationProvider
from .traffic import classify_traffic


def _is_wsus_client_request(method: str, path: str, headers: dict[str, str]) -> bool:
    user_agent = headers.get("User-Agent", "")
    if user_agent.casefold().startswith("windows-update-agent/"):
        return True
    soap_action = headers.get("SOAPAction") or headers.get("Soapaction")
    return method == "POST" and path in soap_scaffold.SOAP_ENDPOINTS and bool(soap_action)


class ResearchRequestHandler(BaseHTTPRequestHandler):
    server_version = "WSUSResearchServer/0.2"

    def do_GET(self) -> None:
        self._handle()

    def do_POST(self) -> None:
        self._handle()

    def do_HEAD(self) -> None:
        self._handle()

    def _handle(self) -> None:
        started = time.monotonic()
        self._principal = None
        correlation_id = str(uuid.uuid4())
        parsed = urlparse(self.path)
        headers = {key: value for key, value in self.headers.items()}
        traffic_class = classify_traffic(
            self.server.listener_kind, parsed.path, headers.get("User-Agent")
        )
        incoming_id = headers.get("X-Correlation-ID")
        if incoming_id and len(incoming_id) > 128:
            incoming_id = incoming_id[:128]
        services: Services = self.server.services
        store = services.store
        client_address = self.client_address[0]
        store.begin_request(correlation_id, incoming_id, parsed.query)
        try:
            if not self.server.rate_limiter.allow(client_address):
                response = encode_json({"error": "request rate limit exceeded"}, status=429)
                response.headers["Retry-After"] = "60"
                store.audit(
                    f"{self.server.listener_kind}-rate-limit",
                    "denied",
                    client_address,
                    {"path": parsed.path},
                    correlation_id,
                )
                self._send(response, correlation_id)
                return
            authorization_failure = self._authorization_failure(
                client_address, headers, correlation_id
            )
            if authorization_failure is not None:
                self._send(authorization_failure, correlation_id)
                return
            principal = getattr(self, "_principal", None)
            if principal is not None:
                store.set_request_principal(principal.subject, principal.roles)

            raw_length = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_length)
            except ValueError:
                response = encode_json({"error": "invalid Content-Length"}, status=400)
                self._record_transport_failure(
                    parsed.path, client_address, headers, b"", response, "invalid-content-length"
                )
                self._send(response, correlation_id)
                return

            if length < 0:
                response = encode_json({"error": "invalid Content-Length"}, status=400)
                self._record_transport_failure(
                    parsed.path, client_address, headers, b"", response, "invalid-content-length"
                )
                self._send(response, correlation_id)
                return
            if length > services.settings.max_request_body_bytes:
                response = encode_json(
                    {
                        "error": "request body too large",
                        "max_request_body_bytes": services.settings.max_request_body_bytes,
                        "received_content_length": length,
                    },
                    status=413,
                )
                self._record_transport_failure(
                    parsed.path, client_address, headers, b"", response, "request-limit"
                )
                self._send(response, correlation_id)
                return

            body = self.rfile.read(length) if length else b""
            if self.server.listener_kind == "wsus" and _is_wsus_client_request(
                self.command, parsed.path, headers
            ):
                services.store.record_client(client_address, headers.get("User-Agent"), parsed.path)
            ctx = RequestContext(
                method=self.command,
                path=parsed.path,
                query=parse_qs(parsed.query),
                headers=headers,
                body=body,
                client_address=client_address,
                services=services,
                correlation_id=correlation_id,
                incoming_correlation_id=incoming_id,
                listener_kind=self.server.listener_kind,
                principal=principal,
            )
            handler = self.server.registry.resolve(self.command, parsed.path)
            if handler is None:
                response = encode_json(
                    {
                        "error": "not found",
                        "path": parsed.path,
                        "note": "No plugin registered for this listener route.",
                    },
                    status=404,
                )
                self._record_transport_failure(
                    parsed.path, client_address, headers, body, response, "unmatched"
                )
            else:
                try:
                    response = handler(ctx)
                except Exception as exc:
                    response = encode_json({"error": "internal server error"}, status=500)
                    log_id = services.store.record_request(
                        self.command,
                        parsed.path,
                        client_address,
                        response.status,
                        "exception",
                        notes=repr(exc),
                    )
                    services.store.record_capture(
                        log_id,
                        headers,
                        body,
                        response.body,
                        services.settings.log_raw_payloads,
                        response.headers,
                    )
            if self.server.listener_kind == "admin":
                services.store.audit(
                    action=f"{self.command} {parsed.path}",
                    outcome=str(response.status),
                    client_address=client_address,
                    correlation_id=correlation_id,
                )
            self._send(response, correlation_id)
        finally:
            duration_ms = (time.monotonic() - started) * 1000
            status = getattr(self, "_response_status", 500)
            store.finalize_request(correlation_id, status, duration_ms)
            principal = getattr(self, "_principal", None)
            store.record_traffic_event(
                traffic_class=traffic_class,
                listener=self.server.listener_kind,
                method=self.command,
                path=parsed.path,
                client_address=client_address,
                user_agent=headers.get("User-Agent"),
                status=status,
                duration_ms=duration_ms,
                correlation_id=correlation_id,
                actor=principal.subject if principal else None,
                authenticated=principal is not None,
            )
            store.end_request()

    def _authorization_failure(
        self, client_address: str, headers: dict[str, str], correlation_id: str
    ) -> Response | None:
        services: Services = self.server.services
        if self.server.listener_kind == "wsus":
            request_path = urlparse(self.path).path
            if request_path == "/ui-api/v1/bootstrap-token":
                return None
            if (
                request_path == "/ui-api/v1/auth/initial-setup"
                and self.command in {"GET", "POST"}
            ):
                return None
            if request_path in {"/ui-api/v1/auth/ad/login", "/ui-api/v1/auth/local/login"} and self.command == "POST":
                return None
            if request_path.startswith("/ui-api/"):
                return self._admin_authorization_failure(client_address, headers, correlation_id)
            if request_path in {"/", "/ui"} or request_path.startswith("/ui/"):
                return None
            if client_address not in services.settings.allowed_client_addresses:
                response = encode_json({"error": "client address is not allowlisted"}, status=403)
                services.store.audit(
                    "wsus-client-allowlist",
                    "denied",
                    client_address,
                    {"path": urlparse(self.path).path},
                    correlation_id,
                )
                return response
            return None

        return self._admin_authorization_failure(client_address, headers, correlation_id)

    def _admin_authorization_failure(
        self, client_address: str, headers: dict[str, str], correlation_id: str
    ) -> Response | None:
        services: Services = self.server.services
        request_path = urlparse(self.path).path
        if (
            request_path == "/api/v1/auth/initial-setup"
            and self.command in {"GET", "POST"}
        ):
            return None
        if request_path in {"/api/v1/auth/ad/login", "/api/v1/auth/local/login"} and self.command == "POST":
            return None
        supplied = headers.get("Authorization", "")
        if supplied.startswith("Bearer "):
            supplied = supplied[7:]
        else:
            supplied = headers.get("X-Admin-Token", "")
        assert services.authentication is not None
        try:
            principal = services.authentication.authenticate(supplied)
        except AuthenticationError:
            services.store.audit(
                "admin-authentication",
                "denied",
                client_address,
                {"path": urlparse(self.path).path},
                correlation_id,
            )
            return Response(
                status=401,
                body=b'{"error":"admin authentication required"}\n',
                headers={
                    "Content-Type": "application/json; charset=utf-8",
                    "WWW-Authenticate": 'Bearer realm="wsus-research-admin"',
                },
            )
        try:
            services.authentication.authorize(principal, self.command, urlparse(self.path).path)
        except AuthorizationError as exc:
            services.store.audit(
                "admin-authorization",
                "denied",
                client_address,
                {"path": urlparse(self.path).path, "required_permission": str(exc)},
                correlation_id,
                actor=principal.subject,
                actor_roles=principal.roles,
            )
            return Response(
                status=403,
                body=b'{"error":"forbidden"}\n',
                headers={"Content-Type": "application/json; charset=utf-8"},
            )
        self._principal = principal
        return None

    def _record_transport_failure(
        self,
        path: str,
        client_address: str,
        headers: dict[str, str],
        body: bytes,
        response: Response,
        protocol_area: str,
    ) -> None:
        services: Services = self.server.services
        log_id = services.store.record_request(
            self.command,
            path,
            client_address,
            response.status,
            protocol_area,
            notes=f"Request rejected by {self.server.listener_kind} listener transport.",
        )
        if self.server.listener_kind == "wsus":
            services.store.record_capture(
                log_id,
                headers,
                body,
                response.body,
                services.settings.log_raw_payloads,
                response.headers,
            )

    def _send(self, response: Response, correlation_id: str) -> None:
        self._response_status = response.status
        self.send_response(response.status)
        has_content_length = False
        for key, value in response.headers.items():
            self.send_header(key, value)
            if key.lower() == "content-length":
                has_content_length = True
        self.send_header("X-Correlation-ID", correlation_id)
        self.send_header("X-Content-Type-Options", "nosniff")
        if not has_content_length:
            self.send_header("Content-Length", str(len(response.body)))
        self.end_headers()
        if self.command != "HEAD":
            if response.stream is not None:
                response.stream(self.wfile)
            elif response.body:
                self.wfile.write(response.body)

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write(
            "%s %s - - [%s] %s\n"
            % (
                self.server.listener_kind,
                self.client_address[0],
                self.log_date_time_string(),
                fmt % args,
            )
        )


class WSUSResearchHandler(ResearchRequestHandler):
    pass


class AdminResearchHandler(ResearchRequestHandler):
    pass


class ResearchHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        server_address,
        handler_class,
        services: Services,
        registry: PluginRegistry | None = None,
        listener_kind: str = "wsus",
    ):
        super().__init__(server_address, handler_class)
        self.services = services
        self.listener_kind = listener_kind
        if registry is not None:
            self.registry = registry
        elif listener_kind == "admin":
            self.registry = services.admin_registry
        else:
            self.registry = services.wsus_registry
        requests_per_minute = (
            services.settings.admin_requests_per_minute
            if listener_kind == "admin"
            else services.settings.wsus_requests_per_minute
        )
        self.rate_limiter = FixedWindowRateLimiter(requests_per_minute)


def build_services(argv: list[str] | None = None) -> Services:
    settings = load_settings(argv)
    Path(settings.content_dir).mkdir(parents=True, exist_ok=True)
    wsus_registry = PluginRegistry()
    admin_registry = PluginRegistry()
    store = Store(
        settings.database_path,
        settings.max_capture_rows,
        tuple(settings.redacted_headers),
    )
    recovered_content_jobs = store.recover_interrupted_jobs("content-download")
    if recovered_content_jobs:
        store.audit(
            "content-job-recovery",
            "completed",
            "local-service",
            {"interrupted_jobs_marked_failed": recovered_content_jobs},
            actor="system:content-service",
            actor_roles=("System Operator",),
            object_type="job-type",
            object_id="content-download",
            before={"states": ["queued", "running"]},
            after={"state": "failed"},
        )
    catalog = None
    if settings.metadata_fixture_path:
        catalog = OfflineCatalog.load(settings.metadata_fixture_path, settings.approved_update_ids)
        default_group = store.create_test_group(
            "controlled-lab-default",
            "Default controlled Windows Update client group",
            "startup-configuration",
            "wsus",
        )
        for update_id in settings.approved_update_ids:
            store.set_approval(
                update_id=update_id.lower(),
                target_group="controlled-lab-default",
                state="approved",
                actor="startup-configuration",
                source="approved_update_ids",
                group_id=int(default_group["id"]),
            )
    synchronization = (
        AutonomousSynchronizationProvider(settings, store)
        if settings.synchronization_enabled
        else DisabledSynchronizationProvider()
    )
    services = Services(
        settings=settings,
        store=store,
        wsus_registry=wsus_registry,
        admin_registry=admin_registry,
        catalog=catalog,
        synchronization=synchronization,
    )
    recovered_deployments = store.recover_interrupted_deployments()
    if recovered_deployments:
        assert services.deployment_provider is not None
        readiness = services.deployment_provider.readiness()
        store.audit(
            "direct-deployment-recovery",
            "queued" if readiness.get("enabled") else "blocked",
            "local-service",
            {
                "deployment_ids": recovered_deployments,
                "provider": readiness.get("provider"),
                "blocked_reasons": readiness.get("blocked_reasons", []),
            },
            actor="system:deployment-recovery",
            actor_roles=("System Operator",),
            object_type="deployment",
        )
        if readiness.get("enabled"):
            assert services.deployments is not None
            for deployment_id in recovered_deployments:
                services.deployments.submit(deployment_id)
    if isinstance(synchronization, AutonomousSynchronizationProvider):
        synchronization.set_refresh_catalog(services.refresh_catalog)
    if settings.serve_fixture_content and catalog is not None:
        store.create_content_download_job(
            list(settings.approved_update_ids),
            actor="startup-content-verification",
            source="startup-configuration",
            content_dir=settings.content_dir,
            allow_network_fetch=False,
            require_platform_signature=settings.deployment_mode == "production",
        )
    register_rest_api(admin_registry)
    _register_wsus_transport(wsus_registry)
    web_ui.register(wsus_registry)
    soap_scaffold.register(wsus_registry)
    content_stub.register(wsus_registry)
    load_external_plugins(
        wsus_registry,
        admin_registry,
        settings.plugin_modules,
        settings.required_plugin_modules,
    )
    return services


def _register_wsus_transport(registry: PluginRegistry) -> None:
    registry.add_plugin("wsus_transport", "WSUS listener liveness probe")
    registry.add_route("GET", "/health", _wsus_health, "wsus_transport")


def _wsus_health(ctx: RequestContext) -> Response:
    return encode_json({"ok": True, "service": "wsus-research-wsus", "listener": "wsus"})


def _configure_wsus_tls_context(context: ssl.SSLContext) -> None:
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    # Server 2012 R2 WUA offers ECDHE/RSA CBC suites but not ECDHE/RSA GCM.
    # Keep TLS 1.0/1.1 disabled while retaining those TLS 1.2 compatibility suites.
    context.set_ciphers(
        "ECDHE+AESGCM:ECDHE+CHACHA20:ECDHE-RSA-AES256-SHA384:ECDHE-RSA-AES128-SHA256"
    )


def _build_wsus_tls_context(cert_path: str, key_path: str) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    _configure_wsus_tls_context(context)
    context.load_cert_chain(certfile=cert_path, keyfile=key_path)
    return context


def _wrap_tls(httpd: ResearchHTTPServer, cert_path: str, key_path: str) -> None:
    context = _build_wsus_tls_context(cert_path, key_path)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)


def main(argv: list[str] | None = None) -> None:
    services = build_services(argv)
    settings = services.settings
    wsus_server = ResearchHTTPServer(
        (settings.host, settings.port),
        WSUSResearchHandler,
        services,
        services.wsus_registry,
        "wsus",
    )
    wsus_scheme = "http"
    if settings.tls_cert or settings.tls_key:
        if not settings.tls_cert or not settings.tls_key:
            raise SystemExit("--tls-cert and --tls-key must be provided together")
        _wrap_tls(wsus_server, settings.tls_cert, settings.tls_key)
        wsus_scheme = "https"

    admin_server: uvicorn.Server | None = None
    admin_thread: threading.Thread | None = None
    if not settings.disable_admin:
        admin_config = uvicorn.Config(
            build_admin_app(services),
            host=settings.admin_host,
            port=settings.admin_port,
            log_level="warning",
            access_log=False,
            ssl_certfile=settings.admin_tls_cert,
            ssl_keyfile=settings.admin_tls_key,
        )
        admin_server = uvicorn.Server(admin_config)
        admin_thread = threading.Thread(
            target=admin_server.run,
            name="wsus-research-admin",
            daemon=True,
        )
        admin_thread.start()
        deadline = time.monotonic() + 10
        while not admin_server.started and admin_thread.is_alive():
            if time.monotonic() >= deadline:
                raise RuntimeError("Administrative ASGI listener did not become ready")
            time.sleep(0.05)
        if not admin_server.started:
            raise RuntimeError("Administrative ASGI listener exited during startup")

    print(
        f"WSUS research listener: {wsus_scheme}://{wsus_server.server_address[0]}:"
        f"{wsus_server.server_address[1]}"
    )
    if admin_server:
        admin_scheme = "https" if settings.admin_tls_cert else "http"
        print(
            f"Administrative listener: {admin_scheme}://{settings.admin_host}:"
            f"{settings.admin_port} ({settings.auth_mode} authentication required)"
        )
    print(f"Database store: {services.store.database_path}")
    if isinstance(services.synchronization, AutonomousSynchronizationProvider):
        services.synchronization.start()
    report_scheduler = ReportScheduler(services.store, settings.report_dir)
    report_scheduler.start()
    directory_scheduler = DirectorySyncScheduler(services)
    directory_scheduler.start()
    try:
        wsus_server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        report_scheduler.stop()
        directory_scheduler.stop()
        if isinstance(services.synchronization, AutonomousSynchronizationProvider):
            services.synchronization.stop()
        wsus_server.server_close()
        if admin_server:
            admin_server.should_exit = True
        if admin_thread:
            admin_thread.join(timeout=5)
        services.store.close()
