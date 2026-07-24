from __future__ import annotations

import base64
import gzip
import hashlib
import json
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path
from xml.etree import ElementTree

from fastapi.testclient import TestClient
from pydantic import ValidationError

from wsus_research_server.admin_asgi import build_admin_app
from wsus_research_server.app import ResearchHTTPServer, WSUSResearchHandler, build_services
from wsus_research_server.capture_bundle import add_hmac_signature, verify_hmac_signatures
from wsus_research_server.differential import compare_capture_bundles
from wsus_research_server.plugin_loader import load_external_plugins
from wsus_research_server.plugins import PluginRegistry
from wsus_research_server.plugins_builtin.web_ui import _can_bootstrap_ui_token
from wsus_research_server.rate_limit import FixedWindowRateLimiter
from wsus_research_server.schemas import ContentDownloadJobRequest


class ServerHarness:
    def __init__(
        self,
        fixture: bool = False,
        serve_fixture_content: bool = False,
        max_capture_rows: int = 10000,
        allowed_client: str = "127.0.0.1",
        redacted_headers: tuple[str, ...] | None = None,
    ):
        self.tmp = tempfile.TemporaryDirectory()
        self.admin_token = "unit-test-admin-token"
        root = Path(self.tmp.name)
        self.db = root / "test.sqlite3"
        self.content = root / "content"
        self.reports = root / "reports"
        self.fixture_digest = base64.b64encode(hashlib.sha1(b"fixture-cab").digest()).decode(
            "ascii"
        )
        args = [
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--admin-port",
            "8081",
            "--admin-token",
            self.admin_token,
            "--allowed-client",
            allowed_client,
            "--db",
            str(self.db),
            "--content-dir",
            str(self.content),
            "--report-dir",
            str(self.reports),
            "--max-request-body-bytes",
            "4096",
            "--max-capture-rows",
            str(max_capture_rows),
        ]
        if fixture:
            fixture_root = root / "fixture"
            self._create_fixture(fixture_root)
            args.extend(
                [
                    "--metadata-fixture",
                    str(fixture_root),
                    "--approve-update-id",
                    "22222222-2222-2222-2222-222222222222",
                ]
            )
            if serve_fixture_content:
                args.append("--serve-fixture-content")
                self.content.mkdir(parents=True, exist_ok=True)
                staged_name = hashlib.sha1(b"fixture-cab").hexdigest() + ".cab"
                (self.content / staged_name).write_bytes(b"fixture-cab")
        if redacted_headers:
            for header in redacted_headers:
                args.extend(["--redact-header", header])
        services = build_services(args)
        self.services = services
        self.wsus_server = ResearchHTTPServer(
            ("127.0.0.1", 0),
            WSUSResearchHandler,
            services,
            services.wsus_registry,
            "wsus",
        )
        self.wsus_thread = threading.Thread(target=self.wsus_server.serve_forever, daemon=True)
        self.wsus_thread.start()
        self.host, self.port = self.wsus_server.server_address
        self.admin_host, self.admin_port = "127.0.0.1", 8081
        self.admin_client = TestClient(build_admin_app(services))

    def _create_fixture(self, root: Path) -> None:
        (root / "core").mkdir(parents=True)
        (root / "extended").mkdir()
        (root / "localized" / "en").mkdir(parents=True)
        package = (
            """<OfflineSyncPackage><Updates>
<Update CreationDate="2026-07-16T12:00:00Z" UpdateId="11111111-1111-1111-1111-111111111111" RevisionNumber="1" RevisionId="101" DeploymentAction="Bundle" IsLeaf="true" />
<Update CreationDate="2026-07-16T12:00:01Z" UpdateId="22222222-2222-2222-2222-222222222222" RevisionNumber="1" RevisionId="102" IsLeaf="true" />
</Updates><FileLocations><FileLocation Id="%s" Url="https://example.invalid/fixture.cab" /></FileLocations></OfflineSyncPackage>"""
            % self.fixture_digest
        )
        package_bytes = package.encode("utf-8")
        (root / "package.xml").write_bytes(package_bytes)
        (root / "fixture-manifest.json").write_text(
            json.dumps(
                {
                    "format": "wsus-research-offline-fixture-v1",
                    "package_xml_sha256": hashlib.sha256(package_bytes).hexdigest(),
                    "source": "unit-test",
                }
            ),
            encoding="utf-8",
        )
        (root / "core" / "101").write_text(
            '<UpdateIdentity UpdateID="11111111-1111-1111-1111-111111111111" RevisionNumber="1" />'
            '<Properties UpdateType="Software" /><ApplicabilityRules><IsInstalled><False /></IsInstalled></ApplicabilityRules>',
            encoding="utf-8",
        )
        (root / "core" / "102").write_text(
            '<UpdateIdentity UpdateID="22222222-2222-2222-2222-222222222222" RevisionNumber="1" />'
            '<Properties UpdateType="Software" ExplicitlyDeployable="true" />'
            '<Relationships><BundledUpdates><UpdateIdentity UpdateID="11111111-1111-1111-1111-111111111111" RevisionNumber="1" /></BundledUpdates></Relationships>',
            encoding="utf-8",
        )
        (root / "extended" / "101").write_text(
            f'<ExtendedProperties Handler="test" /><Files><File Digest="{self.fixture_digest}" '
            'DigestAlgorithm="SHA1" FileName="fixture.cab" Size="11" /></Files>',
            encoding="utf-8",
        )
        (root / "extended" / "102").write_text(
            '<ExtendedProperties DefaultPropertiesLanguage="en"><KBArticleID>1234567</KBArticleID></ExtendedProperties>',
            encoding="utf-8",
        )
        (root / "localized" / "en" / "102").write_text(
            "<LocalizedProperties><Language>en</Language><Title>Fixture Update</Title></LocalizedProperties>",
            encoding="utf-8",
        )

    def request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        listener: str | None = None,
        authenticate: bool = True,
    ):
        listener = listener or (
            "admin" if path.startswith("/api/") or path == "/metrics" else "wsus"
        )
        request_headers = dict(headers or {})
        if listener == "admin" and authenticate:
            request_headers.setdefault("Authorization", f"Bearer {self.admin_token}")
        if listener == "admin":
            response = self.admin_client.request(
                method,
                path,
                content=body,
                headers=request_headers,
            )
            return response.status_code, response.headers, response.content
        host, port = self.host, self.port
        conn = HTTPConnection(host, port, timeout=5)
        conn.request(method, path, body=body, headers=request_headers)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, dict(resp.getheaders()), data

    def close(self):
        self.wsus_server.shutdown()
        self.wsus_server.server_close()
        self.wsus_thread.join(timeout=5)
        self.admin_client.close()
        self.services.store.close()
        self.tmp.cleanup()


class WSUSResearchServerTests(unittest.TestCase):
    def setUp(self):
        self.harness = ServerHarness()

    def tearDown(self):
        self.harness.close()

    def test_content_download_request_accepts_a_hard_50_gb_ceiling(self):
        update_id = "11111111-1111-1111-1111-111111111111"
        request = ContentDownloadJobRequest(
            update_ids=[update_id],
            allow_network_fetch=True,
            max_download_bytes=50 * 1024 * 1024 * 1024,
        )
        self.assertEqual(request.max_download_bytes, 50 * 1024 * 1024 * 1024)
        with self.assertRaises(ValidationError):
            ContentDownloadJobRequest(
                update_ids=[update_id],
                allow_network_fetch=True,
                max_download_bytes=(50 * 1024 * 1024 * 1024) + 1,
            )

    def test_health(self):
        status, headers, body = self.harness.request("GET", "/api/v1/health")
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["service"], "wsus-research-server")

    def test_admin_status_endpoints(self):
        status, headers, body = self.harness.request("GET", "/api/v1/ready")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["ready"])

        status, headers, body = self.harness.request("GET", "/api/v1/version")
        self.assertEqual(status, 200)
        version = json.loads(body)
        self.assertEqual(version["service"], "wsus-research-server")
        self.assertEqual(version["version"], "0.9.0-beta.1")

        status, headers, body = self.harness.request("GET", "/api/v1/config")
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertEqual(payload["max_request_body_bytes"], 4096)
        self.assertFalse(payload["tls_enabled"])

        status, headers, body = self.harness.request("GET", "/api/v1/capabilities")
        self.assertEqual(status, 200)
        self.assertIn("wsus_facing", json.loads(body))

        status, headers, body = self.harness.request("GET", "/api/v1/protocol/status")
        self.assertEqual(status, 200)
        self.assertIn("operations", json.loads(body))

        status, headers, body = self.harness.request("GET", "/metrics")
        self.assertEqual(status, 200)
        self.assertIn(b"wsus_research_request_logs_total", body)

        status, headers, body = self.harness.request("GET", "/api/openapi.json")
        self.assertEqual(status, 200)
        openapi = json.loads(body)
        self.assertIn("HTTPBearer", openapi["components"]["securitySchemes"])
        self.assertIn("/api/v1/health", openapi["paths"])
        self.assertIn("/api/v1/synchronization/jobs/{job_id}/cancel", openapi["paths"])
        self.assertIn("/api/v1/deployment/task-templates", openapi["paths"])
        self.assertIn("/api/v1/deployments/direct/dry-run", openapi["paths"])
        self.assertIn("/api/v1/deployments/{deployment_path}", openapi["paths"])

        status, headers, body = self.harness.request("GET", "/api/v1/synchronization/status")
        self.assertEqual(status, 200)
        sync_status = json.loads(body)
        self.assertFalse(sync_status["enabled"])
        self.assertFalse(sync_status["outbound_fetching"])
        self.assertEqual(sync_status["persistence"]["run_count"], 0)
        self.assertEqual(sync_status["persistence"]["metadata_count"], 0)

        status, headers, body = self.harness.request(
            "GET", "/api/v1/synchronization/runs?page=1&page_size=10"
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["total"], 0)

        status, headers, body = self.harness.request(
            "GET", "/api/v1/synchronization/metadata?page=1&page_size=10"
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["total"], 0)
        with self.assertRaisesRegex(RuntimeError, "Synchronization is disabled"):
            self.harness.services.synchronization.synchronize()

    def test_listener_isolation_and_deny_by_default_admin_authentication(self):
        self.assertNotEqual(self.harness.port, self.harness.admin_port)

        status, headers, body = self.harness.request("GET", "/api/v1/health", listener="wsus")
        self.assertEqual(status, 404)

        status, headers, body = self.harness.request(
            "GET", "/api/v1/health", listener="admin", authenticate=False
        )
        self.assertEqual(status, 401)
        self.assertIn("Bearer", headers["WWW-Authenticate"])

        status, headers, body = self.harness.request("GET", "/health", listener="wsus")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["listener"], "wsus")

    def test_wsus_tls_listener_serves_authenticated_web_console(self):
        status, headers, body = self.harness.request("GET", "/", listener="wsus")
        self.assertEqual(status, 302)
        self.assertEqual(headers["Location"], "/ui/")

        status, headers, body = self.harness.request("GET", "/ui/", listener="wsus")
        self.assertEqual(status, 200)
        self.assertIn(b"Tekmyster WSUS", body)
        self.assertIn("Content-Security-Policy", headers)

        status, headers, body = self.harness.request(
            "GET", "/ui-api/v1/bootstrap-token", listener="wsus", authenticate=False
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["access_token"], self.harness.admin_token)
        self.assertEqual(headers["Cache-Control"], "no-store")

        status, headers, body = self.harness.request(
            "GET", "/ui-api/v1/health", listener="wsus", authenticate=False
        )
        self.assertEqual(status, 401)

        status, headers, body = self.harness.request(
            "GET",
            "/ui-api/v1/health",
            listener="wsus",
            headers={"Authorization": f"Bearer {self.harness.admin_token}"},
            authenticate=False,
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["service"], "wsus-research-server")

        status, headers, body = self.harness.request("GET", "/api/v1/hosts")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["total"], 0)

    def test_web_ui_bootstrap_token_is_available_to_private_lab_networks(self):
        self.assertTrue(_can_bootstrap_ui_token("127.0.0.1"))
        self.assertTrue(_can_bootstrap_ui_token("192.0.2.50"))
        self.assertTrue(_can_bootstrap_ui_token("192.168.1.10"))
        self.assertFalse(_can_bootstrap_ui_token("8.8.8.8"))
        self.assertFalse(_can_bootstrap_ui_token("not-an-ip"))

    def test_web_ui_assets_expose_accessible_reliable_administration_workflows(self):
        harness = ServerHarness(fixture=True)
        try:
            status, headers, body = harness.request("GET", "/ui/", listener="wsus")
            self.assertEqual(status, 200)
            html = body.decode("utf-8")
            self.assertIn('role="status"', html)
            self.assertIn('aria-live="polite"', html)
            self.assertIn('role="dialog"', html)
            self.assertIn('aria-modal="true"', html)
            self.assertIn('id="remember-token"', html)
            self.assertIn('id="ad-login-form"', html)
            self.assertIn('id="local-login-form"', html)
            self.assertIn('type="password"', html)
            self.assertIn('class="nav-group"', html)
            self.assertIn('id="context-menu"', html)
            self.assertIn('class="status-bar"', html)
            self.assertIn('id="background-activity"', html)
            self.assertIn('id="workflow-toggle"', html)
            self.assertIn('id="workflow-wizard"', html)
            self.assertIn('id="workflow-wizard-next"', html)
            self.assertIn('href="/ui/content"', html)
            self.assertIn('href="/ui/help"', html)
            self.assertIn('id="page-loading"', html)
            self.assertIn('aria-label="Loading page"', html)
            self.assertIn('<body class="is-page-loading" aria-busy="true">', html)
            self.assertNotIn('aria-label="Loading page" hidden', html)
            self.assertEqual(html.count('class="loading-semicircle '), 2)
            self.assertIn("Tekmyster WSUS Administration", html)
            self.assertIn("<h1>Tekmyster WSUS</h1>", html)
            self.assertIn("Version 0.9.0-beta.1", html)
            self.assertIn('class="release-badge">Beta</span>', html)
            self.assertNotIn("WSUS Research Console", html)

            status, headers, body = harness.request("GET", "/ui/app.js", listener="wsus")
            self.assertEqual(status, 200)
            script = body.decode("utf-8")
            for expected in (
                "new AbortController()",
                "routeGeneration",
                "clearRouteTimers()",
                "scheduleRouteTask",
                "error.status === 401",
                "error.status === 403",
                'window.addEventListener("unhandledrejection"',
                'event.key === "F5"',
                'event.key === "ContextMenu"',
                'event.shiftKey && event.key === "F10"',
                'event.key === "Tab" && !dialogBackdrop.hidden',
                'link.setAttribute("aria-current", "page")',
                "enhanceAccessibility()",
                'sessionStorage.setItem("wsusResearchAdminToken"',
                'fetch("/ui-api/v1/auth/ad/login"',
                'fetch("/ui-api/v1/auth/local/login"',
                'form.querySelector(\'input[name="password"]\').value = ""',
                "Products and Classifications",
                "Synchronization History",
                "Group Policy deployment",
                "Direct script deployment",
                "No result reported for this computer.",
                "Scoped Administrators",
                'id="administrator-form"',
                "Find domain user",
                "All Update Services",
                "Refresh Summary",
                "data-edit-administrator",
                'class="form-grid administrator-wizard"',
                'data-administrator-step="0"',
                'data-administrator-step="3"',
                "Select OUs...",
                "Select Groups...",
                'api("/v1/directory/tree")',
                'api("/v1/directory/groups?limit=1000")',
                "function distinguishedNamesFromText(value)",
                "API Tokens",
                "Developer API",
                "Protocol Architecture",
                "WSUS Protocol Architecture",
                "What the implementation must supply",
                "Project-observed",
                'href="/ui/help?topic=developer-protocol"',
                'id="developer-download-openapi"',
                'api("/v1/developer/openapi")',
                'optionalApi("/v1/developer/routes"',
                'optionalApi("/v1/protocol/status"',
                'optionalApi("/v1/synchronization/status"',
                "X-Correlation-ID",
                "Idempotency-Key",
                "Live endpoint catalog",
                "Server Health",
                "Plugins / Components",
                "function propertyTabs(",
                "function bindPropertyTabs(",
                "function openContextMenu(",
                "function updateShellStatus(",
                "function setBackgroundActivity(",
                'if (message !== "Console data loaded.") showToast(message, kind);',
                "navigator.clipboard.writeText(label)",
                'data-href="/ui/computers/',
                "state.selectedDirectoryComputers.size",
                "state.selectedUpdates.size",
                "async function renderContent(params = {})",
                "Decline Updates Globally",
                "Approve and Download Content",
                "Microsoft WSUS Administration Workflow",
                "function showPageLoading()",
                "function hidePageLoading()",
                'document.body.classList.add("is-page-loading")',
                "async function bootstrapLocalToken() {\n  showPageLoading();",
                "async function renderHelp(params = {})",
                "Knowledge Base — Revision 3.0.",
                'src="${source}"',
                "function contextualHelpLink(title)",
                'href="/ui/help?topic=${encodeURIComponent(topic)}"',
                "const source = topic ? `/ui/help-document#${encodeURIComponent(topic)}`",
                "const workflowSteps = [",
                "Step ${state.workflowWizardStep + 1} of ${workflowSteps.length}",
                "function renderWorkflowWizard()",
                "function selectWorkflowStep(index, navigateToStep = true)",
                'id="start-guided-workflow"',
                'max="50"',
                "max_download_gb=50",
                "hard 50 GB server-download ceiling",
            ):
                self.assertIn(expected, script)
            self.assertNotIn('class="metric"', script)

            status, headers, body = harness.request("GET", "/ui/styles.css", listener="wsus")
            self.assertEqual(status, 200)
            styles = body.decode("utf-8")
            self.assertIn("prefers-reduced-motion: reduce", styles)
            self.assertIn("focus-visible", styles)
            self.assertIn("overflow-x: auto", styles)
            self.assertIn(".property-tabs", styles)
            self.assertIn(".context-menu", styles)
            self.assertIn(".status-bar", styles)
            self.assertIn(".nav-group", styles)
            self.assertIn(".page-loading", styles)
            self.assertIn(".loading-semicircle-outer", styles)
            self.assertIn(".loading-semicircle-inner", styles)
            self.assertIn("@keyframes loading-clockwise", styles)
            self.assertIn("@keyframes loading-counterclockwise", styles)
            self.assertIn(
                ".page-loading-dots span { animation-duration: 1.2s !important; animation-iteration-count: infinite !important; }",
                styles,
            )
            self.assertIn(
                ".loading-semicircle-outer { animation-duration: 1.15s !important; animation-iteration-count: infinite !important; }",
                styles,
            )
            self.assertIn(
                ".loading-semicircle-inner { animation-duration: .82s !important; animation-iteration-count: infinite !important; }",
                styles,
            )
            self.assertIn(".help-frame", styles)
            self.assertIn(".context-help", styles)
            self.assertIn(".workflow-wizard", styles)
            self.assertIn(".wizard-step-list", styles)
            self.assertIn(".api-reference-grid", styles)
            self.assertIn(".method-badge", styles)
            self.assertIn(".protocol-flow", styles)
            self.assertIn(".evidence-label", styles)
            self.assertNotIn("border-radius: 999px", styles)

            status, headers, body = harness.request("GET", "/ui/help-document", listener="wsus")
            self.assertEqual(status, 200)
            self.assertIn("text/html", headers["Content-Type"])
            help_html = body.decode("utf-8")
            self.assertIn("Tekmyster WSUS Administrator Knowledge Base", help_html)
            self.assertIn("Tekmyster WSUS 0.9.0-beta.1 (Beta)", help_html)
            self.assertIn("data:image/jpeg;base64,", help_html)
            self.assertIn('id="review-updates"', help_html)
            self.assertIn('id="troubleshooting"', help_html)
            self.assertIn('id="developer-api"', help_html)
            self.assertIn("Administration &gt; Developer API", help_html)
            self.assertIn('id="developer-protocol"', help_html)
            self.assertIn("Missing implementation responsibility", help_html)
            self.assertIn("Administration &gt; Protocol Architecture", help_html)
        finally:
            harness.close()

    def test_connection_traffic_is_separated_by_audit_class(self):
        self.harness.request("GET", "/ui/", listener="wsus")
        self.harness.request("GET", "/health", listener="wsus")
        body = b"<Envelope><GetConfig /></Envelope>"
        self.harness.request(
            "POST",
            "/ClientWebService/client.asmx",
            body=body,
            headers={
                "SOAPAction": '"http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/GetConfig"',
                "User-Agent": "Windows-Update-Agent/10.0.19041.1 Client-Protocol/2.0",
            },
            listener="wsus",
        )

        expected = {
            "client": "client",
            "administrative": "administrative",
            "visitors": "visitor",
            "system": "system",
        }
        for endpoint, traffic_class in expected.items():
            status, headers, response = self.harness.request(
                "GET", f"/api/v1/traffic/{endpoint}?page_size=50"
            )
            self.assertEqual(status, 200)
            payload = json.loads(response)
            self.assertGreaterEqual(payload["total"], 1)
            self.assertTrue(
                all(item["traffic_class"] == traffic_class for item in payload["items"])
            )

    def test_wsus_tls_listener_exposes_management_console_routes(self):
        harness = ServerHarness(fixture=True)
        try:
            for path in (
                "/ui/computers",
                "/ui/directory",
                "/ui/computer-groups",
                "/ui/hosts",
                "/ui/groups",
                "/ui/updates",
                "/ui/content",
                "/ui/options",
                "/ui/approvals",
                "/ui/automatic-approvals",
                "/ui/synchronizations",
                "/ui/reports",
                "/ui/compliance",
                "/ui/jobs",
                "/ui/help",
                "/ui/troubleshooting",
                "/ui/administration",
                "/ui/advanced-diagnostics",
            ):
                status, headers, body = harness.request("GET", path, listener="wsus")
                self.assertEqual(status, 200)
                self.assertIn(b"Tekmyster WSUS", body)

            auth = {"Authorization": f"Bearer {harness.admin_token}"}
            status, headers, body = harness.request(
                "GET",
                "/ui-api/v1/hosts?page_size=5",
                listener="wsus",
                headers=auth,
                authenticate=False,
            )
            self.assertEqual(status, 200)
            self.assertIn("items", json.loads(body))

            status, headers, body = harness.request(
                "GET",
                "/ui-api/v1/updates?page_size=5",
                listener="wsus",
                headers=auth,
                authenticate=False,
            )
            self.assertEqual(status, 200)
            updates = json.loads(body)
            self.assertGreaterEqual(updates["total"], 1)

            status, headers, body = harness.request(
                "GET",
                "/ui-api/v1/update-categories",
                listener="wsus",
                headers=auth,
                authenticate=False,
            )
            self.assertEqual(status, 200)
            self.assertIn("products", json.loads(body))

            status, headers, body = harness.request(
                "GET",
                "/ui-api/v1/sync/options",
                listener="wsus",
                headers=auth,
                authenticate=False,
            )
            self.assertEqual(status, 200)
            self.assertIn("default_update_selection", json.loads(body))

            status, headers, body = harness.request(
                "GET",
                "/ui-api/v1/synchronization/status",
                listener="wsus",
                headers=auth,
                authenticate=False,
            )
            self.assertEqual(status, 200)
            self.assertIn("persistence", json.loads(body))

            status, headers, body = harness.request(
                "GET",
                "/ui-api/v1/synchronization/runs?page_size=5",
                listener="wsus",
                headers=auth,
                authenticate=False,
            )
            self.assertEqual(status, 200)
            self.assertIn("items", json.loads(body))

            status, headers, body = harness.request(
                "GET",
                "/ui-api/v1/troubleshooting-bundle?profile=minimal&limit=5",
                listener="wsus",
                headers=auth,
                authenticate=False,
            )
            self.assertEqual(status, 200)
            self.assertIn("sections", json.loads(body))

            status, headers, body = harness.request(
                "GET",
                "/ui-api/v1/group-policy/status",
                listener="wsus",
                headers=auth,
                authenticate=False,
            )
            self.assertEqual(status, 200)
            self.assertIn("write_provider", json.loads(body))

            status, headers, body = harness.request(
                "GET",
                "/ui-api/v1/group-policy/gpos?page_size=5",
                listener="wsus",
                headers=auth,
                authenticate=False,
            )
            self.assertEqual(status, 200)
            self.assertIn("items", json.loads(body))

            status, headers, body = harness.request(
                "GET",
                "/ui-api/v1/audit/integrity",
                listener="wsus",
                headers=auth,
                authenticate=False,
            )
            self.assertIn(status, {200, 409})
            self.assertIn("valid", json.loads(body))

            status, headers, body = harness.request(
                "GET",
                "/ui-api/v1/directory/settings",
                listener="wsus",
                headers=auth,
                authenticate=False,
            )
            self.assertEqual(status, 200)
            self.assertIn("enabled", json.loads(body))

            status, headers, body = harness.request(
                "GET",
                "/ui-api/v1/deployment/task-templates",
                listener="wsus",
                headers=auth,
                authenticate=False,
            )
            self.assertEqual(status, 200)
            self.assertGreaterEqual(len(json.loads(body)["items"]), 2)

            status, headers, body = harness.request(
                "GET",
                "/ui-api/v1/auth/tokens",
                listener="wsus",
                headers=auth,
                authenticate=False,
            )
            self.assertEqual(status, 200)
            self.assertIn("items", json.loads(body))

            status, headers, body = harness.request(
                "POST",
                "/ui-api/v1/updates/download-selection/preview",
                listener="wsus",
                headers={**auth, "Content-Type": "application/json"},
                authenticate=False,
                body=json.dumps(
                    {
                        "mode": "all_matching",
                        "filters": {"classification": updates["items"][0]["classification"]},
                        "exclude_update_ids": [],
                        "actor": "unit-test",
                    }
                ).encode("utf-8"),
            )
            self.assertEqual(status, 200)
            self.assertIn("selected_update_count", json.loads(body))

            status, headers, body = harness.request(
                "POST",
                "/ui-api/v1/groups",
                listener="wsus",
                headers={**auth, "Content-Type": "application/json"},
                authenticate=False,
                body=json.dumps(
                    {
                        "name": "UI Pilot Ring",
                        "type": "deployment_ring",
                        "description": "Created through the UI alias contract test",
                        "actor": "unit-test",
                    }
                ).encode("utf-8"),
            )
            self.assertEqual(status, 201)
            group = json.loads(body)

            status, headers, body = harness.request(
                "POST",
                "/ui-api/v1/approvals/dry-run",
                listener="wsus",
                headers={**auth, "Content-Type": "application/json"},
                authenticate=False,
                body=json.dumps(
                    {
                        "update_ids": [updates["items"][0]["id"]],
                        "group_ids": [group["id"]],
                        "state": "approved",
                        "actor": "unit-test",
                    }
                ).encode("utf-8"),
            )
            self.assertEqual(status, 200)
            self.assertTrue(json.loads(body)["dry_run"])
        finally:
            harness.close()

    def test_automatic_approval_rule_applies_matching_updates_to_computer_group(self):
        harness = ServerHarness(fixture=True)
        try:
            status, _, groups_body = harness.request(
                "GET", "/api/v1/groups?page_size=50&include_builtin=true"
            )
            self.assertEqual(status, 200)
            groups = json.loads(groups_body)["items"]
            all_computers = next(
                group for group in groups if group["builtin_key"] == "all-computers"
            )
            status, _, updates_body = harness.request("GET", "/api/v1/updates?page_size=50")
            self.assertEqual(status, 200)
            update = json.loads(updates_body)["items"][0]
            rule_payload = {
                "name": "Automatically approve fixture classification",
                "enabled": True,
                "classifications": [update["classification"]],
                "products": [],
                "group_ids": [all_computers["id"]],
                "deadline_days": None,
                "actor": "unit-test",
                "justification": "Validate WSUS automatic approval behavior",
            }
            status, _, rule_body = harness.request(
                "POST",
                "/api/v1/automatic-approval-rules",
                body=json.dumps(rule_payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(status, 201)
            rule = json.loads(rule_body)
            self.assertGreaterEqual(rule["reconciliation"]["approvals_created"], 1)
            status, _, approvals_body = harness.request(
                "GET", f"/api/v1/approvals?group_id={all_computers['id']}&page_size=50"
            )
            self.assertEqual(status, 200)
            approvals = json.loads(approvals_body)["items"]
            self.assertTrue(any(item["state"] == "approved" for item in approvals))
            child_payload = {
                "name": "Pilot",
                "description": "Inherited approval test",
                "type": "wsus",
                "parent_id": all_computers["id"],
                "actor": "unit-test",
            }
            status, _, child_body = harness.request(
                "POST",
                "/api/v1/groups",
                body=json.dumps(child_payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(status, 201)
            child = json.loads(child_body)
            status, _, scoped_body = harness.request(
                "GET",
                f"/api/v1/updates?id={update['id']}&group_id={child['id']}&page_size=10",
            )
            self.assertEqual(status, 200)
            scoped_update = json.loads(scoped_body)["items"][0]
            self.assertEqual(scoped_update["approval_state"], "approved")
            self.assertTrue(scoped_update["approval_inherited"])
            self.assertEqual(scoped_update["approval_group_name"], "All Computers")
        finally:
            harness.close()

    def test_wsus_client_allowlist_is_enforced(self):
        harness = ServerHarness(allowed_client="192.0.2.10")
        try:
            status, headers, body = harness.request("GET", "/health", listener="wsus")
            self.assertEqual(status, 403)
            self.assertIn(b"not allowlisted", body)

            status, headers, body = harness.request("GET", "/ui/", listener="wsus")
            self.assertEqual(status, 200)
            self.assertIn(b"Tekmyster WSUS", body)

            status, headers, body = harness.request(
                "GET", "/ui-api/v1/health", listener="wsus", authenticate=False
            )
            self.assertEqual(status, 401)

            status, headers, body = harness.request(
                "GET",
                "/ui-api/v1/health",
                listener="wsus",
                headers={"Authorization": f"Bearer {harness.admin_token}"},
                authenticate=False,
            )
            self.assertEqual(status, 200)
        finally:
            harness.close()

    def test_correlation_ids_and_filtered_structured_logs(self):
        body = b"""<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><GetConfig /></s:Body></s:Envelope>"""
        status, headers, response = self.harness.request(
            "POST",
            "/ClientWebService/client.asmx?experiment=correlation",
            body=body,
            headers={
                "SOAPAction": '"http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/GetConfig"',
                "X-Correlation-ID": "untrusted-upstream-id",
            },
        )
        self.assertEqual(status, 200)
        correlation_id = headers["X-Correlation-ID"]
        self.assertNotEqual(correlation_id, "untrusted-upstream-id")

        status, headers, log_body = self.harness.request(
            "GET", f"/api/v1/logs?correlation_id={correlation_id}"
        )
        self.assertEqual(status, 200)
        logs = json.loads(log_body)
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]["incoming_correlation_id"], "untrusted-upstream-id")
        self.assertEqual(logs[0]["query_string"], "experiment=correlation")
        self.assertEqual(logs[0]["experiment_id"], "correlation")
        self.assertIsNotNone(logs[0]["duration_ms"])
        capture_id = logs[0]["capture_id"]
        for query in (
            "experiment=correlation",
            "client=127.0.0.1",
            "endpoint=/ClientWebService/client.asmx",
            "operation=http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/GetConfig",
            "plugin=client-web-service",
            f"capture_id={capture_id}",
        ):
            with self.subTest(query=query):
                status, headers, filtered_body = self.harness.request(
                    "GET", f"/api/v1/logs?{query}"
                )
                self.assertEqual(status, 200)
                self.assertEqual(len(json.loads(filtered_body)), 1)
        status, headers, capture_body = self.harness.request(
            "GET",
            "/api/v1/captures?experiment=correlation&operation=http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/GetConfig",
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(capture_body)[0]["id"], capture_id)

    def test_sensitive_headers_are_redacted_and_raw_access_is_audited(self):
        body = b"""<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><Unknown /></s:Body></s:Envelope>"""
        status, headers, response = self.harness.request(
            "POST",
            "/ClientWebService/client.asmx",
            body=body,
            headers={
                "SOAPAction": '"http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/Unknown"',
                "Cookie": "do-not-store-this-secret",
            },
        )
        self.assertEqual(status, 501)
        status, headers, captures_body = self.harness.request("GET", "/api/v1/captures")
        capture = json.loads(captures_body)[0]
        self.assertEqual(capture["headers"]["Cookie"], "[REDACTED]")
        self.assertEqual(capture["redaction"]["request_headers"], ["Cookie"])

        status, headers, raw = self.harness.request(
            "GET", f"/api/v1/captures/{capture['id']}/raw/request"
        )
        self.assertEqual(status, 200)
        self.assertEqual(raw, body)
        status, headers, errors_body = self.harness.request("GET", "/api/v1/logs/errors")
        self.assertEqual(status, 200)
        self.assertTrue(any(item["status"] == 501 for item in json.loads(errors_body)))
        status, headers, warnings_body = self.harness.request("GET", "/api/v1/logs/warnings")
        self.assertEqual(status, 200)
        self.assertTrue(
            any("unknown" in item["notes"].lower() for item in json.loads(warnings_body))
        )
        status, headers, audit_body = self.harness.request(
            "GET", "/api/v1/audit?action=raw-capture-request"
        )
        self.assertTrue(any(item["outcome"] == "allowed" for item in json.loads(audit_body)))

        custom = ServerHarness(redacted_headers=("x-research-secret",))
        try:
            custom.request(
                "POST",
                "/ClientWebService/client.asmx",
                body=body,
                headers={
                    "SOAPAction": '"http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/Unknown"',
                    "X-Research-Secret": "redact-me",
                },
            )
            status, headers, custom_captures = custom.request("GET", "/api/v1/captures")
            self.assertEqual(
                json.loads(custom_captures)[0]["headers"]["X-Research-Secret"], "[REDACTED]"
            )
        finally:
            custom.close()

    def test_admin_exceptions_are_bounded_and_retrievable_only_through_auth(self):
        self.harness.services.admin_registry.add_plugin(
            "unit_test_failure", "Unit-test exception route"
        )

        def fail_handler(_context):
            raise RuntimeError("unit-test-sensitive-detail")

        self.harness.services.admin_registry.add_route(
            "GET", "/api/v1/unit-test-failure", fail_handler, "unit_test_failure"
        )
        with TestClient(build_admin_app(self.harness.services)) as client:
            response = client.get(
                "/api/v1/unit-test-failure",
                headers={"Authorization": f"Bearer {self.harness.admin_token}"},
            )
        self.assertEqual(response.status_code, 500)
        self.assertNotIn("unit-test-sensitive-detail", response.text)

        status, headers, unauthenticated = self.harness.request(
            "GET", "/api/v1/logs/exceptions", listener="admin", authenticate=False
        )
        self.assertEqual(status, 401)
        status, headers, errors_body = self.harness.request(
            "GET", "/api/v1/logs/exceptions?error_type=RuntimeError"
        )
        self.assertEqual(status, 200)
        errors = json.loads(errors_body)
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0]["message"], "unit-test-sensitive-detail")
        self.assertIn("RuntimeError", errors[0]["stack_trace"])

    def test_malformed_or_unsafe_xml_is_rejected(self):
        body = b"""<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><GetConfig>&e;</GetConfig></s:Body></s:Envelope>"""
        status, headers, response = self.harness.request(
            "POST",
            "/ClientWebService/client.asmx",
            body=body,
            headers={
                "SOAPAction": '"http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/GetConfig"'
            },
        )
        self.assertEqual(status, 400)
        self.assertIn(b"Client.InvalidXml", response)

    def test_request_body_limit_rejects_before_handler(self):
        body = b"x" * 5000
        status, headers, response = self.harness.request(
            "POST",
            "/ClientWebService/client.asmx",
            body=body,
            headers={
                "SOAPAction": '"http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/GetConfig"'
            },
        )
        self.assertEqual(status, 413)
        self.assertIn(b"request body too large", response)

        status, headers, response = self.harness.request(
            "POST",
            "/api/v1/metadata",
            body=json.dumps({"kind": "x", "payload": {"value": "y" * 5000}}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            listener="admin",
        )
        self.assertEqual(status, 201)

    def test_get_config_returns_documented_scaffold_response(self):
        body = b"""<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><GetConfig /></soap:Body></soap:Envelope>"""
        status, headers, response = self.harness.request(
            "POST",
            "/ClientWebService/client.asmx",
            body=body,
            headers={
                "SOAPAction": '"http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/GetConfig"'
            },
        )
        self.assertEqual(status, 200)
        self.assertIn(b"GetConfigResponse", response)
        self.assertIn(b"SimpleTargeting", response)
        self.assertIn(b"ProtocolVersion", response)

        status, headers, captures = self.harness.request("GET", "/api/v1/captures")
        self.assertEqual(status, 200)
        payload = json.loads(captures)
        self.assertEqual(len(payload), 1)
        self.assertIn("GetConfig", payload[0]["headers"]["SOAPAction"])
        self.assertNotIn("body", payload[0])
        status, headers, raw_request = self.harness.request(
            "GET", f"/api/v1/captures/{payload[0]['id']}/raw/request"
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "application/octet-stream")
        self.assertIn(b"GetConfig", raw_request)

    def test_capture_bundle_validation_import_and_strict_replay(self):
        request_body = b"""<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><GetConfig /></s:Body></s:Envelope>"""
        status, headers, response = self.harness.request(
            "POST",
            "/ClientWebService/client.asmx",
            body=request_body,
            headers={
                "SOAPAction": '"http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/GetConfig"'
            },
        )
        self.assertEqual(status, 200)
        status, headers, captures_body = self.harness.request("GET", "/api/v1/captures")
        capture_id = json.loads(captures_body)[0]["id"]

        status, headers, bundle_body = self.harness.request(
            "GET", f"/api/v1/capture-bundles/export?capture_id={capture_id}"
        )
        self.assertEqual(status, 200)
        bundle = json.loads(bundle_body)
        status, headers, validation_body = self.harness.request(
            "POST",
            "/api/v1/capture-bundles/validate",
            body=json.dumps(bundle).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(validation_body)["valid"])

        differential = compare_capture_bundles(bundle, bundle)
        self.assertTrue(differential["equal"])
        self.assertTrue(differential["sequence_equal"])
        changed_bundle = json.loads(json.dumps(bundle))
        changed_bundle["manifest"]["exchange"]["status"] = 503
        changed_differential = compare_capture_bundles(bundle, changed_bundle)
        self.assertFalse(changed_differential["equal"])
        self.assertIn("status", changed_differential["human_report"])

        signed = add_hmac_signature(bundle, b"unit-test-signing-key", "unit-test-key")
        self.assertTrue(
            verify_hmac_signatures(signed, {"unit-test-key": b"unit-test-signing-key"})[0][
                "verified"
            ]
        )
        self.assertFalse(
            verify_hmac_signatures(signed, {"unit-test-key": b"wrong-key"})[0]["verified"]
        )
        status, headers, signed_validation_body = self.harness.request(
            "POST",
            "/api/v1/capture-bundles/validate",
            body=json.dumps(signed).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(signed_validation_body)["signature_count"], 1)

        compressed = json.loads(json.dumps(bundle))
        request_name = compressed["manifest"]["exchange"]["request_object"]
        request_payload = base64.b64decode(compressed["objects"][request_name]["data"])
        compressed["objects"][request_name]["encoding"] = "base64+gzip"
        compressed["objects"][request_name]["data"] = base64.b64encode(
            gzip.compress(request_payload)
        ).decode("ascii")
        status, headers, compressed_validation_body = self.harness.request(
            "POST",
            "/api/v1/capture-bundles/validate",
            body=json.dumps(compressed).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(compressed_validation_body)["valid"])

        oversized = json.loads(json.dumps(compressed))
        oversized_payload = b"x" * (16 * 1024 * 1024 + 1)
        oversized_digest = hashlib.sha256(oversized_payload).hexdigest()
        oversized["objects"][request_name].update(
            {
                "data": base64.b64encode(gzip.compress(oversized_payload)).decode("ascii"),
                "size": len(oversized_payload),
                "sha256": oversized_digest,
            }
        )
        oversized["manifest"]["objects"][request_name].update(
            {"size": len(oversized_payload), "sha256": oversized_digest}
        )
        status, headers, oversized_body = self.harness.request(
            "POST",
            "/api/v1/capture-bundles/validate",
            body=json.dumps(oversized).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 400)
        self.assertIn("decompressed size limit", json.loads(oversized_body)["error"])

        exchange = bundle["manifest"]["exchange"]
        replay_request = {
            "capture_id": capture_id,
            "method": exchange["method"],
            "path": exchange["path"],
            "query_string": exchange["query_string"],
            "headers": exchange["headers"],
            "body_base64": bundle["objects"][exchange["request_object"]]["data"],
        }
        status, headers, replay_body = self.harness.request(
            "POST",
            "/api/v1/replay/strict",
            body=json.dumps(replay_request).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        replay = json.loads(replay_body)
        self.assertTrue(replay["match"])
        self.assertEqual(base64.b64decode(replay["response"]["body_base64"]), response)

        replay_request["body_base64"] = base64.b64encode(b"different").decode("ascii")
        status, headers, mismatch_body = self.harness.request(
            "POST",
            "/api/v1/replay/strict",
            body=json.dumps(replay_request).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 409)
        self.assertFalse(json.loads(mismatch_body)["match"])

        status, headers, import_body = self.harness.request(
            "POST",
            "/api/v1/capture-bundles/import",
            body=json.dumps(bundle).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 201)
        self.assertFalse(json.loads(import_body)["trusted"])

        corrupt = json.loads(json.dumps(bundle))
        corrupt["objects"]["request.bin"]["data"] = base64.b64encode(b"corrupt").decode("ascii")
        status, headers, invalid_body = self.harness.request(
            "POST",
            "/api/v1/capture-bundles/validate",
            body=json.dumps(corrupt).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 400)
        self.assertFalse(json.loads(invalid_body)["valid"])

        status, headers, sessions_body = self.harness.request("GET", "/api/v1/sessions")
        self.assertEqual(status, 200)
        sessions = json.loads(sessions_body)
        self.assertEqual(len(sessions), 1)
        session_id = sessions[0]["id"]
        status, headers, session_body = self.harness.request(
            "GET", f"/api/v1/sessions/{session_id}"
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(session_body)["exchanges"]), 1)

        status, headers, normalized_body = self.harness.request(
            "GET", f"/api/v1/captures/{capture_id}/normalized"
        )
        normalized = json.loads(normalized_body)
        self.assertEqual(normalized["request"]["format"], "xml-c14n2")
        self.assertEqual(normalized["response"]["format"], "xml-c14n2")

        status, headers, compare_body = self.harness.request(
            "GET", f"/api/v1/captures/compare?left={capture_id}&right={capture_id}"
        )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(compare_body)["equal"])

        status, headers, session_bundle_body = self.harness.request(
            "GET", f"/api/v1/capture-bundles/export?session_id={session_id}"
        )
        self.assertEqual(status, 200)
        session_bundle = json.loads(session_bundle_body)
        self.assertEqual(session_bundle["manifest"]["session"]["exchange_count"], 1)
        self.assertIn("parser_versions", session_bundle["manifest"])
        exchange_manifest = session_bundle["manifest"]["exchanges"][0]
        session_replay_request = {
            "session_id": session_id,
            "requests": [
                {
                    "method": exchange_manifest["method"],
                    "path": exchange_manifest["path"],
                    "query_string": exchange_manifest["query_string"],
                    "headers": exchange_manifest["headers"],
                    "body_base64": session_bundle["objects"][exchange_manifest["request_object"]][
                        "data"
                    ],
                }
            ],
        }
        status, headers, replay_body = self.harness.request(
            "POST",
            "/api/v1/replay/strict-session",
            body=json.dumps(session_replay_request).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(replay_body)["match"])
        session_replay_request["requests"] = []
        status, headers, mismatch_body = self.harness.request(
            "POST",
            "/api/v1/replay/strict-session",
            body=json.dumps(session_replay_request).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 409)
        self.assertFalse(json.loads(mismatch_body)["match"])

    def test_persisted_replay_scenario_is_bounded_audited_and_deterministic(self):
        request_body = b'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><GetConfig /></s:Body></s:Envelope>'
        status, headers, response = self.harness.request(
            "POST",
            "/ClientWebService/client.asmx",
            body=request_body,
            headers={
                "SOAPAction": '"http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/GetConfig"'
            },
        )
        self.assertEqual(status, 200)
        status, headers, sessions_body = self.harness.request("GET", "/api/v1/sessions")
        session_id = json.loads(sessions_body)[0]["id"]
        status, headers, bundle_body = self.harness.request(
            "GET", f"/api/v1/capture-bundles/export?session_id={session_id}"
        )
        bundle = json.loads(bundle_body)
        exchange = bundle["manifest"]["exchanges"][0]
        replay_request = {
            "method": exchange["method"],
            "path": exchange["path"],
            "query_string": exchange["query_string"],
            "headers": exchange["headers"],
            "body_base64": bundle["objects"][exchange["request_object"]]["data"],
        }
        scenario_request = {
            "name": "get-config-strict",
            "source_session_id": session_id,
            "mode": "strict",
            "response_authorized": True,
            "actor": "unit-test",
            "evidence_references": ["unit-test-capture"],
            "transformations": [
                {
                    "kind": "set_header",
                    "header": "X-Replay-Scenario",
                    "value": "get-config-strict",
                    "source_evidence": "unit-test-capture",
                }
            ],
        }
        status, headers, scenario_body = self.harness.request(
            "POST",
            "/api/v1/replay/scenarios",
            body=json.dumps(scenario_request).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 201)
        scenario = json.loads(scenario_body)
        scenario_id = scenario["id"]

        run_request = {"requests": [replay_request], "authorize_response": False}
        status, headers, run_body = self.harness.request(
            "POST",
            f"/api/v1/replay/scenarios/{scenario_id}/run",
            body=json.dumps(run_request).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        withheld = json.loads(run_body)
        self.assertEqual(withheld["state"], "completed")
        self.assertEqual(withheld["result"]["response_disposition"], "withheld-not-authorized")

        run_request["authorize_response"] = True
        status, headers, run_body = self.harness.request(
            "POST",
            f"/api/v1/replay/scenarios/{scenario_id}/run",
            body=json.dumps(run_request).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        completed = json.loads(run_body)
        result = completed["result"]
        self.assertTrue(result["match"])
        self.assertEqual(result["response_disposition"], "authorized-offline-output")
        self.assertEqual(
            result["responses"][0]["headers"]["X-Replay-Scenario"],
            "get-config-strict",
        )
        self.assertEqual(base64.b64decode(result["responses"][0]["body_base64"]), response)
        self.assertTrue(result["transformations"][0]["applied"])

        run_id = completed["id"]
        status, headers, cancel_body = self.harness.request(
            "POST",
            f"/api/v1/replay/runs/{run_id}/cancel",
            body=json.dumps({"actor": "unit-test"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 409)
        self.assertFalse(json.loads(cancel_body)["changed"])

        status, headers, detail_body = self.harness.request(
            "GET", f"/api/v1/replay/scenarios/{scenario_id}"
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(detail_body)["runs"]), 2)

    def test_experiment_and_evidence_records(self):
        experiment = {
            "schema_version": "wsus-research-experiment-v1",
            "experiment_id": "unit-test-experiment",
            "objective": "Exercise durable experiment storage",
            "status": "completed",
            "client": {"name": "unit-test"},
            "environment": {"kind": "isolated"},
            "procedure": ["run contract test"],
            "expected_result": "record persists",
            "actual_result": "record persisted",
            "interpretation": "contract satisfied",
            "confidence": "high",
            "cleanup": {"result": "complete"},
        }
        status, headers, body = self.harness.request(
            "POST",
            "/api/v1/experiments",
            body=json.dumps(experiment).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 201)
        evidence = {
            "experiment_id": experiment["experiment_id"],
            "evidence_type": "test-output",
            "reference": "tests/test_server.py",
            "sha256": hashlib.sha256(b"evidence").hexdigest(),
            "metadata": {"result": "pass"},
        }
        status, headers, body = self.harness.request(
            "POST",
            "/api/v1/evidence",
            body=json.dumps(evidence).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 201)
        status, headers, body = self.harness.request(
            "GET", "/api/v1/evidence?experiment_id=unit-test-experiment"
        )
        self.assertEqual(len(json.loads(body)), 1)

        status, headers, bundle_body = self.harness.request(
            "GET", "/api/v1/troubleshooting-bundle?profile=standard&limit=10"
        )
        self.assertEqual(status, 200)
        bundle = json.loads(bundle_body)
        self.assertEqual(bundle["schema_version"], "wsus-research-troubleshooting-bundle-v1")
        self.assertIn("protocol_status", bundle["sections"])
        self.assertIn("logs", bundle["sections"])
        self.assertNotIn("admin_token", bundle["sections"]["configuration"])
        self.assertIn("configuration", bundle["section_sha256"])

        status, headers, minimal_body = self.harness.request(
            "GET", "/api/v1/troubleshooting-bundle?profile=minimal"
        )
        self.assertEqual(status, 200)
        self.assertNotIn("logs", json.loads(minimal_body)["sections"])

        planned = {**experiment, "experiment_id": "unit-test-cancellable", "status": "running"}
        status, headers, body = self.harness.request(
            "POST",
            "/api/v1/experiments",
            body=json.dumps(planned).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 201)
        status, headers, cancel_body = self.harness.request(
            "POST",
            "/api/v1/experiments/unit-test-cancellable/cancel",
            body=json.dumps({"actor": "unit-test", "reason": "contract cancellation"}).encode(
                "utf-8"
            ),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        cancelled = json.loads(cancel_body)
        self.assertTrue(cancelled["changed"])
        self.assertEqual(cancelled["status"], "cancelled")
        status, headers, detail_body = self.harness.request(
            "GET", "/api/v1/experiments/unit-test-cancellable"
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            json.loads(detail_body)["record"]["cancellation"]["actor"],
            "lab:bootstrap-administrator",
        )
        status, headers, second_cancel_body = self.harness.request(
            "POST",
            "/api/v1/experiments/unit-test-cancellable/cancel",
            body=json.dumps({"actor": "unit-test", "reason": "repeat"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 409)
        self.assertFalse(json.loads(second_cancel_body)["changed"])

    def test_get_authorization_cookie_returns_documented_scaffold_response(self):
        body = b"""<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><GetAuthorizationCookie xmlns="http://www.microsoft.com/SoftwareDistribution/Server/SimpleAuthWebService"><clientId>aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee</clientId><dnsName>wsuslab-srv01.example.test</dnsName></GetAuthorizationCookie></s:Body></s:Envelope>"""
        status, headers, response = self.harness.request(
            "POST",
            "/SimpleAuthWebService/SimpleAuth.asmx",
            body=body,
            headers={
                "SOAPAction": '"http://www.microsoft.com/SoftwareDistribution/Server/SimpleAuthWebService/GetAuthorizationCookie"'
            },
        )
        self.assertEqual(status, 200)
        self.assertIn(b"GetAuthorizationCookieResponse", response)
        self.assertIn(b"SimpleTargeting", response)

        root = ElementTree.fromstring(response)
        cookie_data = None
        for element in root.iter():
            if element.tag.rsplit("}", 1)[-1] == "CookieData":
                cookie_data = element.text
        self.assertIsNotNone(cookie_data)
        decoded = json.loads(base64.b64decode(cookie_data).decode("utf-8"))
        self.assertEqual(decoded["clientId"], "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        self.assertEqual(decoded["dnsName"], "wsuslab-srv01.example.test")
        self.assertEqual(decoded["issuer"], "wsus-research-server")

    def test_client_identifiers_tags_groups_and_bundle(self):
        auth_body = b"""<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><GetAuthorizationCookie xmlns="http://www.microsoft.com/SoftwareDistribution/Server/SimpleAuthWebService"><clientId>aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee</clientId><dnsName>wsuslab-srv01.example.test</dnsName></GetAuthorizationCookie></s:Body></s:Envelope>"""
        self.harness.request(
            "POST",
            "/SimpleAuthWebService/SimpleAuth.asmx",
            body=auth_body,
            headers={
                "SOAPAction": '"http://www.microsoft.com/SoftwareDistribution/Server/SimpleAuthWebService/GetAuthorizationCookie"'
            },
        )
        status, headers, clients_body = self.harness.request("GET", "/api/v1/clients")
        client = json.loads(clients_body)[0]
        self.assertEqual(client["identity_basis"], "observed-network-address-provisional")
        client_id = client["id"]

        status, headers, detail_body = self.harness.request("GET", f"/api/v1/clients/{client_id}")
        detail = json.loads(detail_body)
        kinds = {item["kind"] for item in detail["identifiers"]}
        self.assertEqual(kinds, {"network-address", "wua-client-id", "dns-name"})

        group = {"name": "lab-ring-1", "description": "Controlled clients", "actor": "unit-test"}
        status, headers, group_body = self.harness.request(
            "POST",
            "/api/v1/test-groups",
            body=json.dumps(group).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 201)
        status, headers, tag_body = self.harness.request(
            "POST",
            f"/api/v1/clients/{client_id}/tags",
            body=json.dumps({"tag": "controlled", "actor": "unit-test"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertTrue(json.loads(tag_body)["changed"])
        status, headers, assignment_body = self.harness.request(
            "POST",
            f"/api/v1/clients/{client_id}/groups",
            body=json.dumps({"group_name": "lab-ring-1", "actor": "unit-test"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertTrue(json.loads(assignment_body)["changed"])
        status, headers, detail_body = self.harness.request("GET", f"/api/v1/clients/{client_id}")
        detail = json.loads(detail_body)
        self.assertEqual(detail["tags"][0]["tag"], "controlled")
        self.assertEqual(detail["groups"][0]["name"], "lab-ring-1")

        status, headers, bundle_body = self.harness.request(
            "GET", f"/api/v1/clients/{client_id}/bundle"
        )
        self.assertEqual(status, 200)
        bundle = json.loads(bundle_body)
        self.assertEqual(bundle["schema_version"], "wsus-research-client-bundle-v1")
        self.assertIn("client", bundle["section_sha256"])

    def test_get_cookie_returns_documented_scaffold_response(self):
        body = b"""<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><GetCookie xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService"><authCookies><AuthorizationCookie><PlugInId>SimpleTargeting</PlugInId><CookieData>eyJpc3N1ZXIiOiAid3N1cy1yZXNlYXJjaC1zZXJ2ZXIifQ==</CookieData></AuthorizationCookie></authCookies><oldCookie><Expiration>2026-07-16T15:09:08Z</Expiration></oldCookie><lastChange>2026-07-16T15:03:40Z</lastChange><currentTime>2026-07-16T15:09:08Z</currentTime><protocolVersion>2.0</protocolVersion></GetCookie></s:Body></s:Envelope>"""
        status, headers, response = self.harness.request(
            "POST",
            "/ClientWebService/client.asmx",
            body=body,
            headers={
                "SOAPAction": '"http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/GetCookie"'
            },
        )
        self.assertEqual(status, 200)
        self.assertIn(b"GetCookieResponse", response)
        self.assertIn(b"Expiration", response)
        self.assertIn(b"EncryptedData", response)

        root = ElementTree.fromstring(response)
        encrypted_data = None
        for element in root.iter():
            if element.tag.rsplit("}", 1)[-1] == "EncryptedData":
                encrypted_data = element.text
        self.assertIsNotNone(encrypted_data)
        decoded = json.loads(base64.b64decode(encrypted_data).decode("utf-8"))
        self.assertEqual(decoded["issuer"], "wsus-research-server")
        self.assertEqual(decoded["protocolVersion"], "2.0")

    def test_sync_updates_returns_empty_documented_scaffold_response(self):
        body = b"""<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><SyncUpdates xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService"><cookie><Expiration>2026-07-16T15:09:08Z</Expiration><EncryptedData>eyJpc3N1ZXIiOiAid3N1cy1yZXNlYXJjaC1zZXJ2ZXIifQ==</EncryptedData></cookie><parameters><ExpressQuery>false</ExpressQuery></parameters></SyncUpdates></s:Body></s:Envelope>"""
        status, headers, response = self.harness.request(
            "POST",
            "/ClientWebService/client.asmx",
            body=body,
            headers={
                "SOAPAction": '"http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/SyncUpdates"'
            },
        )
        self.assertEqual(status, 200)
        self.assertIn(b"SyncUpdatesResponse", response)
        self.assertIn(b"NewUpdates", response)
        self.assertIn(b"OutOfScopeRevisionIDs", response)
        self.assertIn(b"ChangedUpdates", response)
        self.assertIn(b"Truncated>false</Truncated>", response)
        self.assertIn(b"NewCookie", response)

        root = ElementTree.fromstring(response)
        encrypted_data = None
        for element in root.iter():
            if element.tag.rsplit("}", 1)[-1] == "EncryptedData":
                encrypted_data = element.text
        self.assertIsNotNone(encrypted_data)
        decoded = json.loads(base64.b64decode(encrypted_data).decode("utf-8"))
        self.assertEqual(decoded["issuer"], "wsus-research-server")
        self.assertEqual(decoded["operation"], "SyncUpdates")

    def test_report_event_batch_is_captured_and_acknowledged(self):
        body = b"""<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><ReportEventBatch xmlns="http://www.microsoft.com/SoftwareDistribution"><cookie><Expiration>2026-07-16T15:09:08Z</Expiration></cookie><events><ReportingEvent><ComputerID>aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee</ComputerID><OSVersion><Major>10</Major><Minor>0</Minor><Build>17763</Build><Revision>9020</Revision></OSVersion><ProcessorArchitecture>Amd64Compatible</ProcessorArchitecture><EventID>201</EventID><UpdateID><UpdateID>11111111-1111-1111-1111-111111111111</UpdateID><RevisionNumber>1</RevisionNumber></UpdateID><Win32HResult>2359301</Win32HResult></ReportingEvent></events></ReportEventBatch></s:Body></s:Envelope>"""
        status, headers, response = self.harness.request(
            "POST",
            "/ReportingWebService/ReportingWebService.asmx",
            body=body,
            headers={
                "SOAPAction": '"http://www.microsoft.com/SoftwareDistribution/ReportEventBatch"'
            },
        )
        self.assertEqual(status, 200)
        self.assertIn(b"ReportEventBatchResponse", response)
        self.assertIn(b"ReportEventBatchResult>true</ReportEventBatchResult>", response)

        status, headers, reports = self.harness.request("GET", "/api/v1/reports")
        self.assertEqual(status, 200)
        payload = json.loads(reports)
        self.assertEqual(len(payload), 1)
        self.assertIn("ReportEventBatch", payload[0]["soap_action"])
        self.assertIn("ComputerID", payload[0]["payload_text"])
        self.assertEqual(payload[0]["parsed"]["inventory"]["os_build"], "17763")
        self.assertEqual(payload[0]["parsed"]["events"][0]["win32_hresult"], 2359301)
        self.assertEqual(payload[0]["parsed"]["client_update_states"][0]["state"], "pending_reboot")

        status, headers, hosts = self.harness.request("GET", "/api/v1/hosts")
        self.assertEqual(status, 200)
        host = json.loads(hosts)["items"][0]
        self.assertEqual(host["os_build"], "17763")
        self.assertEqual(host["os_friendly_name"], "Windows Server 2019 or Windows 10 version 1809")
        self.assertEqual(host["os_friendly_name_source"], "build-inference")
        self.assertEqual(host["architecture"], "Amd64Compatible")
        self.assertTrue(host["reboot_required"])

    def test_unknown_soap_capture_returns_explicit_fault(self):
        body = b"""<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><Unknown /></soap:Body></soap:Envelope>"""
        status, headers, response = self.harness.request(
            "POST",
            "/ClientWebService/client.asmx",
            body=body,
            headers={
                "SOAPAction": '"http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/Unknown"'
            },
        )
        self.assertEqual(status, 501)
        self.assertIn(b"captured-not-implemented", response)

    def test_metadata_create_and_list(self):
        item = {
            "kind": "observed-action",
            "external_id": "GetConfig",
            "revision": "capture-001",
            "payload": {"unknowns": ["response-schema"]},
            "source": "unit-test",
        }
        status, headers, body = self.harness.request(
            "POST",
            "/api/v1/metadata",
            body=json.dumps(item).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 201)
        created = json.loads(body)
        self.assertGreater(created["id"], 0)

        status, headers, body = self.harness.request("GET", "/api/v1/metadata")
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertEqual(payload[0]["kind"], "observed-action")
        self.assertEqual(payload[0]["payload"]["unknowns"], ["response-schema"])

        status, headers, body = self.harness.request(
            "POST",
            "/api/v1/metadata",
            body=json.dumps({"kind": "", "unexpected": True}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 422)
        self.assertEqual(json.loads(body)["error"], "metadata validation failed")

    def test_content_stub_rejects_unregistered_file(self):
        content_file = self.harness.content / "wu" / "test.cab"
        content_file.parent.mkdir(parents=True)
        content_file.write_bytes(b"fake-cab")
        status, headers, body = self.harness.request("GET", "/Content/wu/test.cab")
        self.assertEqual(status, 403)
        self.assertIn(b"not authorized", body)

        status, headers, body = self.harness.request("GET", "/Content/%2e%2e/secret")
        self.assertEqual(status, 400)

    def test_capture_retention_is_bounded(self):
        harness = ServerHarness(max_capture_rows=2)
        try:
            body = b"""<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><Unknown /></s:Body></s:Envelope>"""
            for _ in range(3):
                harness.request(
                    "POST",
                    "/ClientWebService/client.asmx",
                    body=body,
                    headers={
                        "SOAPAction": '"http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/Unknown"'
                    },
                )
            status, headers, captures_body = harness.request("GET", "/api/v1/captures")
            self.assertEqual(len(json.loads(captures_body)), 2)
            self.assertEqual(harness.services.store.health()["max_capture_rows"], 2)
        finally:
            harness.close()

    def test_plugin_listing(self):
        status, headers, body = self.harness.request("GET", "/api/v1/plugins")
        self.assertEqual(status, 200)
        plugins = {item["name"] for item in json.loads(body)}
        self.assertIn("admin_api", plugins)
        self.assertIn("soap_scaffold", plugins)
        self.assertIn("content_stub", plugins)


class PluginLoaderTests(unittest.TestCase):
    def test_versioned_hooks_are_ordered_inspectable_and_validated(self):
        registry = PluginRegistry()
        registry.add_plugin("first", "first hook plugin")
        registry.add_plugin("second", "second hook plugin")
        registry.add_hook("metadata_transform", lambda value: value + "-first", "first")
        registry.add_hook("metadata_transform", lambda value: value + "-second", "second")
        self.assertEqual(
            registry.run_hooks("metadata_transform", "value"),
            ["value-first", "value-second"],
        )
        inventory = registry.hook_inventory()
        self.assertEqual([item["plugin"] for item in inventory], ["first", "second"])
        self.assertEqual(registry.list_plugins()[0]["hooks"], ["metadata_transform@1"])
        with self.assertRaisesRegex(ValueError, "Unsupported hook name"):
            registry.add_hook("unknown", lambda: None, "first")
        with self.assertRaisesRegex(ValueError, "Unsupported hook API version"):
            registry.add_hook("metrics", lambda: None, "first", hook_api_version="2")

    def test_optional_plugin_failure_is_isolated_and_visible(self):
        wsus = PluginRegistry()
        admin = PluginRegistry()
        load_external_plugins(
            wsus,
            admin,
            ("wsus_research_test_missing_optional_plugin",),
            (),
        )
        inventory = wsus.list_plugins()
        self.assertEqual(len(inventory), 1)
        self.assertEqual(inventory[0]["status"], "failed_optional")
        self.assertIn("ModuleNotFoundError", inventory[0]["error"])

    def test_required_plugin_failure_stops_startup_clearly(self):
        with self.assertRaisesRegex(RuntimeError, "Required plugin failed to load"):
            load_external_plugins(
                PluginRegistry(),
                PluginRegistry(),
                (),
                ("wsus_research_test_missing_required_plugin",),
            )


class RateLimiterTests(unittest.TestCase):
    def test_fixed_window_limit_and_reset(self):
        limiter = FixedWindowRateLimiter(2)
        self.assertTrue(limiter.allow("client", now=10))
        self.assertTrue(limiter.allow("client", now=11))
        self.assertFalse(limiter.allow("client", now=12))
        self.assertTrue(limiter.allow("client", now=70))


class OfflineCatalogProtocolTests(unittest.TestCase):
    soap_action_prefix = "http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/"

    def test_catalog_inspection_and_audited_approval_ledger(self):
        harness = ServerHarness(fixture=True)
        try:
            status, headers, body = harness.request("GET", "/api/v1/updates?assigned_only=true")
            self.assertEqual(status, 200)
            update_page = json.loads(body)
            updates = update_page["items"]
            self.assertEqual(update_page["total"], 2)
            self.assertEqual(len(updates), 2)
            self.assertEqual(
                updates[1]["provenance"]["deployment_action_and_assignment"],
                "prototype-owned-configuration",
            )

            status, headers, detail_body = harness.request("GET", "/api/v1/updates/102")
            self.assertEqual(status, 200)
            detail = json.loads(detail_body)
            self.assertEqual(detail["update_id"], "22222222-2222-2222-2222-222222222222")
            self.assertEqual(detail["languages"], ["en"])
            self.assertEqual(
                detail["relationships"]["bundled_updates"],
                ["11111111-1111-1111-1111-111111111111"],
            )
            golden = json.loads(
                (
                    Path(__file__).resolve().parent.parent
                    / "fixtures"
                    / "golden"
                    / "management-update-102.json"
                ).read_text(encoding="utf-8")
            )
            self.assertEqual({key: detail[key] for key in golden}, golden)
            status, headers, raw_body = harness.request("GET", "/api/v1/updates/102/raw/core")
            self.assertEqual(status, 200)
            self.assertEqual(headers["Content-Type"], "application/octet-stream")
            self.assertIn(b"UpdateIdentity", raw_body)

            status, headers, compare_body = harness.request(
                "GET", "/api/v1/updates/compare?left=101&right=102"
            )
            self.assertEqual(status, 200)
            self.assertFalse(json.loads(compare_body)["equal"])

            status, headers, approvals_body = harness.request("GET", "/api/v1/approvals")
            self.assertEqual(json.loads(approvals_body)["total"], 1)
            decline = {
                "update_ids": ["22222222-2222-2222-2222-222222222222"],
                "actor": "unit-test",
                "source": "unit-test",
                "justification": "global decline contract test",
                "dry_run": True,
            }
            status, headers, dry_run_body = harness.request(
                "POST",
                "/api/v1/updates/decline",
                body=json.dumps(decline).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(status, 200)
            self.assertTrue(json.loads(dry_run_body)["dry_run"])
            self.assertEqual(json.loads(dry_run_body)["scope"], "global")

            decline["dry_run"] = False
            status, headers, write_body = harness.request(
                "POST",
                "/api/v1/updates/decline",
                body=json.dumps(decline).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(status, 201)
            self.assertEqual(json.loads(write_body)["changed_update_count"], 1)
            status, headers, repeat_body = harness.request(
                "POST",
                "/api/v1/updates/decline",
                body=json.dumps(decline).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(json.loads(repeat_body)["changed_update_count"], 0)
            status, headers, detail_body = harness.request("GET", "/api/v1/updates/102")
            self.assertTrue(json.loads(detail_body)["is_declined"])
            status, headers, summary_body = harness.request("GET", "/api/v1/approvals/summary")
            self.assertEqual(json.loads(summary_body)["scope_model"], "update-by-computer-group")
            status, headers, validation_body = harness.request("GET", "/api/v1/metadata/validate")
            validation = json.loads(validation_body)
            self.assertTrue(validation["valid"])
            self.assertEqual(validation["update_count"], 2)
            status, headers, export_body = harness.request(
                "GET", "/api/v1/metadata/export?page_size=1"
            )
            self.assertEqual(status, 200)
            self.assertIn("attachment", headers["Content-Disposition"])
            self.assertEqual(len(json.loads(export_body)["items"]), 1)
        finally:
            harness.close()

    def test_management_api_is_persistent_paginated_and_evidence_qualified(self):
        harness = ServerHarness(fixture=True)
        try:
            harness.services.store.record_client(
                "10.0.0.10",
                "Windows-Update-Agent/10.0.1.2 Client-Protocol/2.0",
                "/ClientWebService/client.asmx",
            )
            harness.services.store.record_client(
                "10.0.0.20",
                "Windows-Update-Agent/10.0.3.4 Client-Protocol/2.0",
                "/ClientWebService/client.asmx",
            )
            harness.services.store.update_client_inventory_by_address(
                "10.0.0.10",
                os_name="Microsoft Windows Server 2016 Datacenter",
                os_build="14393",
                architecture="amd64",
            )
            harness.services.store.update_client_inventory_by_address(
                "10.0.0.20",
                os_name="Microsoft Windows Server 2019 Datacenter",
                os_build="17763",
                architecture="amd64",
            )
            harness.services.store.add_client_identifier_by_address(
                "10.0.0.10", "dns-name", "alpha.lab.example", "unit-test", "client-reported"
            )
            harness.services.store.add_client_identifier_by_address(
                "10.0.0.20", "dns-name", "beta.lab.example", "unit-test", "client-reported"
            )

            status, headers, hosts_body = harness.request(
                "GET", "/api/v1/hosts?page=1&page_size=1&sort=display_name&order=asc&q=lab.example"
            )
            self.assertEqual(status, 200)
            host_page = json.loads(hosts_body)
            self.assertEqual(host_page["page_size"], 1)
            self.assertEqual(host_page["total"], 2)
            self.assertEqual(host_page["items"][0]["reported_hostname"], "alpha")
            self.assertEqual(host_page["items"][0]["agent_version"], "10.0.1.2")
            status, headers, invalid_query_body = harness.request(
                "GET", "/api/v1/hosts?sort=not_a_column"
            )
            self.assertEqual(status, 400)
            self.assertIn("unsupported sort field", json.loads(invalid_query_body)["error"])
            status, headers, missing_host_body = harness.request("GET", "/api/v1/hosts/999999")
            self.assertEqual(status, 404)
            self.assertEqual(json.loads(missing_host_body)["error"], "host not found")

            group_payload = {
                "name": "Pilot Ring",
                "type": "deployment_ring",
                "description": "Controlled pilot hosts",
                "actor": "unit-test",
            }
            status, headers, group_body = harness.request(
                "POST",
                "/api/v1/groups",
                body=json.dumps(group_payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(status, 201)
            group = json.loads(group_body)
            group_id = group["id"]
            host_ids = [
                item["id"]
                for item in harness.services.store.query_hosts(
                    1, 50, "lab.example", "display_name", "asc", {}
                )["items"]
            ]
            identity_action = {
                "canonical_host_id": host_ids[0],
                "related_host_id": host_ids[1],
                "action": "merge",
                "actor": "unit-test",
                "reason": "synthetic cloned-client identity exercise",
                "dry_run": True,
            }
            status, headers, identity_dry_body = harness.request(
                "POST",
                "/api/v1/hosts/identity-actions",
                body=json.dumps(identity_action).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(status, 200)
            self.assertFalse(json.loads(identity_dry_body)["raw_history_rewritten"])
            identity_action["dry_run"] = False
            status, headers, identity_body = harness.request(
                "POST",
                "/api/v1/hosts/identity-actions",
                body=json.dumps(identity_action).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(status, 201)
            self.assertTrue(json.loads(identity_body)["changed"])
            status, headers, host_detail_body = harness.request(
                "GET", f"/api/v1/hosts/{host_ids[0]}"
            )
            self.assertEqual(len(json.loads(host_detail_body)["identity_actions"]), 1)
            status, headers, member_body = harness.request(
                "POST",
                f"/api/v1/groups/{group_id}/members",
                body=json.dumps({"host_ids": host_ids, "actor": "unit-test"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(member_body)["added"], 2)

            status, headers, groups_body = harness.request(
                "GET", "/api/v1/groups?type=deployment_ring&sort=member_count&order=desc"
            )
            groups_page = json.loads(groups_body)
            self.assertEqual(groups_page["total"], 1)
            self.assertEqual(groups_page["items"][0]["member_count"], 2)

            status, headers, updates_body = harness.request(
                "GET", "/api/v1/updates?page_size=1&q=Fixture%20Update&sort=title&order=asc"
            )
            self.assertEqual(status, 200)
            updates_page = json.loads(updates_body)
            self.assertEqual(updates_page["total"], 1)
            update = updates_page["items"][0]
            self.assertEqual(update["kb_ids"], ["1234567"])
            update_id = update["id"]

            approval_payload = {
                "update_ids": [update_id],
                "group_ids": [group_id],
                "state": "approved",
                "actor": "unit-test",
            }
            status, headers, impact_body = harness.request(
                "POST",
                "/api/v1/approvals/dry-run",
                body=json.dumps(approval_payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(status, 200)
            impact = json.loads(impact_body)
            self.assertEqual(impact["affected_update_count"], 1)
            self.assertEqual(impact["affected_group_count"], 1)
            self.assertEqual(impact["affected_host_count"], 2)
            self.assertEqual(impact["blocked_reasons"], [])

            status, headers, commit_body = harness.request(
                "POST",
                "/api/v1/approvals",
                body=json.dumps(approval_payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(status, 201)
            commit = json.loads(commit_body)
            self.assertEqual(commit["job_state"], "completed")
            job_id = commit["job_id"]

            status, headers, unknown_body = harness.request(
                "GET", f"/api/v1/hosts/{host_ids[0]}/update-state?state=unknown&page_size=1"
            )
            unknown_page = json.loads(unknown_body)
            self.assertGreater(unknown_page["total"], 0)
            self.assertEqual(unknown_page["items"][0]["evidence_state"], "unknown")

            state_payload = {
                "update_id": update_id,
                "state": "needed",
                "source": "unit-test-observation",
                "evidence_state": "synthetic-test-evidence",
                "evidence_reference": "test-management-api",
                "actor": "unit-test",
            }
            status, headers, state_body = harness.request(
                "POST",
                f"/api/v1/hosts/{host_ids[0]}/update-state",
                body=json.dumps(state_payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(status, 201)
            self.assertEqual(json.loads(state_body)["state"], "needed")

            status, headers, needed_body = harness.request(
                "GET",
                f"/api/v1/updates?group_id={group_id}&applicability=needed&page_size=50",
            )
            self.assertEqual(status, 200)
            needed_page = json.loads(needed_body)
            self.assertEqual(needed_page["total"], 1)
            self.assertEqual(needed_page["items"][0]["needed_count"], 1)
            self.assertEqual(needed_page["items"][0]["applicable_count"], 1)
            self.assertEqual(needed_page["scope"]["computer_count"], 2)
            self.assertEqual(needed_page["scope"]["status_reporting_computer_count"], 1)
            self.assertEqual(
                {item["os_build"] for item in needed_page["scope"]["operating_systems"]},
                {"14393", "17763"},
            )

            status, headers, wrong_os_body = harness.request(
                "GET",
                f"/api/v1/updates?group_id={group_id}&applicability=needed&os_build=17763&page_size=50",
            )
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(wrong_os_body)["total"], 0)

            status, headers, matching_os_body = harness.request(
                "GET",
                f"/api/v1/updates?group_id={group_id}&applicability=needed&os_build=14393&page_size=50",
            )
            self.assertEqual(status, 200)
            matching_os_page = json.loads(matching_os_body)
            self.assertEqual(matching_os_page["total"], 1)
            self.assertEqual(matching_os_page["scope"]["computer_count"], 1)

            status, headers, applicability_body = harness.request(
                "GET", f"/api/v1/updates/{update_id}/applicability?state=needed"
            )
            applicability = json.loads(applicability_body)
            self.assertEqual(applicability["total"], 1)
            self.assertEqual(applicability["items"][0]["host_id"], host_ids[0])

            status, headers, builtin_groups_body = harness.request(
                "GET", "/api/v1/groups?page_size=50&include_builtin=true"
            )
            all_computers_id = next(
                item["id"]
                for item in json.loads(builtin_groups_body)["items"]
                if item["builtin_key"] == "all-computers"
            )
            status, headers, all_computers_body = harness.request(
                "GET",
                f"/api/v1/updates/{update_id}/applicability?group_id={all_computers_id}&page_size=50",
            )
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(all_computers_body)["total"], 2)

            pending_reboot_payload = {
                **state_payload,
                "state": "pending_reboot",
                "evidence_reference": "test-pending-reboot",
            }
            status, headers, state_body = harness.request(
                "POST",
                f"/api/v1/hosts/{host_ids[1]}/update-state",
                body=json.dumps(pending_reboot_payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(status, 201)
            self.assertEqual(json.loads(state_body)["state"], "pending_reboot")

            status, headers, compliance_body = harness.request("GET", "/api/v1/compliance/summary")
            compliance = json.loads(compliance_body)
            self.assertEqual(compliance["states"]["needed"], 1)
            self.assertEqual(compliance["states"]["pending_reboot"], 1)
            self.assertGreater(compliance["states"]["unknown"], 0)

            view_payload = {
                "name": "Pilot hosts",
                "resource": "hosts",
                "table_state": {"filters": {"group_id": group_id}, "sort": "display_name"},
                "actor": "unit-test",
                "is_default": True,
            }
            status, headers, view_body = harness.request(
                "POST",
                "/api/v1/saved-views",
                body=json.dumps(view_payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(status, 201)
            view = json.loads(view_body)
            status, headers, update_view_body = harness.request(
                "PUT",
                f"/api/v1/saved-views/{view['id']}",
                body=json.dumps({"name": "Pilot host table", "actor": "unit-test"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(update_view_body)["name"], "Pilot host table")

            status, headers, jobs_body = harness.request("GET", "/api/v1/jobs?state=completed")
            jobs_page = json.loads(jobs_body)
            self.assertEqual(jobs_page["total"], 1)
            status, headers, job_body = harness.request("GET", f"/api/v1/jobs/{job_id}")
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(job_body)["state"], "completed")

            status, headers, delete_body = harness.request(
                "DELETE", f"/api/v1/saved-views/{view['id']}"
            )
            self.assertEqual(status, 200)
            self.assertTrue(json.loads(delete_body)["deleted"])
            status, headers, remove_body = harness.request(
                "DELETE", f"/api/v1/groups/{group_id}/members/{host_ids[1]}"
            )
            self.assertEqual(status, 200)
            self.assertTrue(json.loads(remove_body)["removed"])
        finally:
            harness.close()

    def test_fixture_sync_cache_and_extended_metadata_flow(self):
        harness = ServerHarness(fixture=True)
        try:
            status, headers, body = harness.request("GET", "/api/v1/metadata/fixture")
            self.assertEqual(status, 200)
            fixture_status = json.loads(body)
            self.assertEqual(fixture_status["revision_count"], 2)
            self.assertEqual(fixture_status["assigned_revision_count"], 2)
            self.assertEqual(fixture_status["provenance"]["state"], "manifest-verified")

            initial_cookie = base64.b64encode(
                json.dumps({"issuer": "wsus-research-server"}).encode("utf-8")
            ).decode("ascii")
            sync_request = self._sync_request(initial_cookie)
            status, headers, response = harness.request(
                "POST",
                "/ClientWebService/client.asmx",
                body=sync_request,
                headers={"SOAPAction": f'"{self.soap_action_prefix}SyncUpdates"'},
            )
            self.assertEqual(status, 200)
            root = ElementTree.fromstring(response)
            updates = [item for item in root.iter() if item.tag.rsplit("}", 1)[-1] == "UpdateInfo"]
            self.assertEqual(len(updates), 2)
            self.assertIn(b"<Action>Bundle</Action>", response)
            self.assertIn(b"<Action>Install</Action>", response)
            new_cookie = self._element_text(root, "EncryptedData")
            decoded_cookie = json.loads(base64.b64decode(new_cookie))
            self.assertTrue(decoded_cookie["catalog_delivered"])

            status, headers, response = harness.request(
                "POST",
                "/ClientWebService/client.asmx",
                body=self._sync_request(new_cookie),
                headers={"SOAPAction": f'"{self.soap_action_prefix}SyncUpdates"'},
            )
            self.assertEqual(status, 200)
            root = ElementTree.fromstring(response)
            updates = [item for item in root.iter() if item.tag.rsplit("}", 1)[-1] == "UpdateInfo"]
            self.assertEqual(updates, [])

            cached_request = (
                '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
                '<SyncUpdates xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService">'
                f"<cookie><EncryptedData>{initial_cookie}</EncryptedData></cookie>"
                "<parameters><ExpressQuery>false</ExpressQuery><OtherCachedUpdateIDs>"
                "<int>101</int><int>102</int></OtherCachedUpdateIDs><SkipSoftwareSync>false</SkipSoftwareSync>"
                "</parameters></SyncUpdates></s:Body></s:Envelope>"
            ).encode("utf-8")
            status, headers, response = harness.request(
                "POST",
                "/ClientWebService/client.asmx",
                body=cached_request,
                headers={"SOAPAction": f'"{self.soap_action_prefix}SyncUpdates"'},
            )
            self.assertEqual(status, 200)
            root = ElementTree.fromstring(response)
            new_updates = next(
                item for item in root.iter() if item.tag.rsplit("}", 1)[-1] == "NewUpdates"
            )
            changed_updates = next(
                item for item in root.iter() if item.tag.rsplit("}", 1)[-1] == "ChangedUpdates"
            )
            self.assertEqual(list(new_updates), [])
            self.assertEqual(len(list(changed_updates)), 2)
            self.assertNotIn(b"&lt;UpdateIdentity", ElementTree.tostring(changed_updates))

            refresh = b"""<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><RefreshCache xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService"><globalIDs><UpdateIdentity><UpdateID>22222222-2222-2222-2222-222222222222</UpdateID><RevisionNumber>1</RevisionNumber></UpdateIdentity></globalIDs></RefreshCache></s:Body></s:Envelope>"""
            status, headers, response = harness.request(
                "POST",
                "/ClientWebService/client.asmx",
                body=refresh,
                headers={"SOAPAction": f'"{self.soap_action_prefix}RefreshCache"'},
            )
            self.assertEqual(status, 200)
            self.assertIn(b"<RevisionID>102</RevisionID>", response)
            self.assertIn(b"<Action>Install</Action>", response)

            extended = b"""<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><GetExtendedUpdateInfo xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService"><revisionIDs><int>101</int><int>102</int></revisionIDs><infoTypes><XmlUpdateFragmentType>Extended</XmlUpdateFragmentType><XmlUpdateFragmentType>LocalizedProperties</XmlUpdateFragmentType></infoTypes><locales><string>en-US</string></locales></GetExtendedUpdateInfo></s:Body></s:Envelope>"""
            status, headers, response = harness.request(
                "POST",
                "/ClientWebService/client.asmx",
                body=extended,
                headers={"SOAPAction": f'"{self.soap_action_prefix}GetExtendedUpdateInfo"'},
            )
            self.assertEqual(status, 200)
            self.assertIn(b"fixture.cab", response)
            self.assertIn(b"Fixture Update", response)
            self.assertNotIn(b"/Content/", response)
        finally:
            harness.close()

    def test_decline_removes_previously_cached_update_and_dependencies(self):
        harness = ServerHarness(fixture=True)
        try:
            initial_cookie = base64.b64encode(
                json.dumps({"issuer": "wsus-research-server"}).encode("utf-8")
            ).decode("ascii")
            status, headers, response = harness.request(
                "POST",
                "/ClientWebService/client.asmx",
                body=self._sync_request(initial_cookie),
                headers={"SOAPAction": f'"{self.soap_action_prefix}SyncUpdates"'},
            )
            self.assertEqual(status, 200)
            self.assertIn(b"<ID>102</ID>", response)

            status, headers, decline_body = harness.request(
                "POST",
                "/api/v1/updates/decline",
                body=json.dumps(
                    {
                        "update_ids": ["22222222-2222-2222-2222-222222222222"],
                        "actor": "unit-test",
                        "source": "unit-test",
                        "justification": "global decline scope test",
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(status, 201, decline_body)
            cached_request = (
                '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
                '<SyncUpdates xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService">'
                f"<cookie><EncryptedData>{initial_cookie}</EncryptedData></cookie>"
                "<parameters><OtherCachedUpdateIDs><int>101</int><int>102</int>"
                "</OtherCachedUpdateIDs><SkipSoftwareSync>false</SkipSoftwareSync>"
                "</parameters></SyncUpdates></s:Body></s:Envelope>"
            ).encode("utf-8")
            status, headers, response = harness.request(
                "POST",
                "/ClientWebService/client.asmx",
                body=cached_request,
                headers={"SOAPAction": f'"{self.soap_action_prefix}SyncUpdates"'},
            )
            self.assertEqual(status, 200)
            root = ElementTree.fromstring(response)
            out_of_scope = next(
                item
                for item in root.iter()
                if item.tag.rsplit("}", 1)[-1] == "OutOfScopeRevisionIDs"
            )
            self.assertEqual(
                [int(item.text or "0") for item in out_of_scope],
                [102],
            )
        finally:
            harness.close()

    def test_file_location_is_exposed_only_for_explicitly_staged_content(self):
        harness = ServerHarness(fixture=True, serve_fixture_content=True)
        try:
            request = (
                '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
                '<GetFileLocations xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService">'
                f"<fileDigests><base64Binary>{harness.fixture_digest}</base64Binary></fileDigests>"
                "</GetFileLocations></s:Body></s:Envelope>"
            ).encode("utf-8")
            status, headers, response = harness.request(
                "POST",
                "/ClientWebService/client.asmx",
                body=request,
                headers={"SOAPAction": f'"{self.soap_action_prefix}GetFileLocations"'},
            )
            self.assertEqual(status, 200)
            digest_hex = hashlib.sha1(b"fixture-cab").hexdigest()
            self.assertIn(f"/Content/{digest_hex}.cab".encode("ascii"), response)

            status, headers, content = harness.request("GET", f"/Content/{digest_hex}.cab")
            self.assertEqual(status, 200)
            self.assertEqual(content, b"fixture-cab")

            status, headers, content = harness.request(
                "GET", f"/Content/{digest_hex}.cab", headers={"Range": "bytes=1-3"}
            )
            self.assertEqual(status, 206)
            self.assertEqual(headers["Content-Range"], "bytes 1-3/11")
            self.assertEqual(content, b"ixt")

            status, headers, content = harness.request("HEAD", f"/Content/{digest_hex}.cab")
            self.assertEqual(status, 200)
            self.assertEqual(headers["Content-Length"], "11")
            self.assertEqual(content, b"")
        finally:
            harness.close()

    @staticmethod
    def _sync_request(cookie: str) -> bytes:
        return (
            '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
            '<SyncUpdates xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService">'
            f"<cookie><EncryptedData>{cookie}</EncryptedData></cookie>"
            "<parameters><ExpressQuery>false</ExpressQuery><SkipSoftwareSync>false</SkipSoftwareSync>"
            "</parameters></SyncUpdates></s:Body></s:Envelope>"
        ).encode("utf-8")

    @staticmethod
    def _element_text(root: ElementTree.Element, name: str) -> str:
        for element in root.iter():
            if element.tag.rsplit("}", 1)[-1] == name and element.text:
                return element.text
        raise AssertionError(f"Element {name} not found")


if __name__ == "__main__":
    unittest.main()
