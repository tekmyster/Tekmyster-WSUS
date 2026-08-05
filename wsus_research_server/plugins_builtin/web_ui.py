from __future__ import annotations

from dataclasses import replace
from ipaddress import ip_address
from pathlib import Path

from .. import PRODUCT_NAME, RELEASE_CHANNEL, __version__
from .. import rest_api
from ..http_types import RequestContext, Response

HELP_DOCUMENT = Path(__file__).resolve().parents[1] / "web_help" / "kb.html"

UI_ROUTES = (
    "/ui/",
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
    "/ui/protocol",
    "/ui/captures",
    "/ui/audit",
    "/ui/system",
)


def register(registry) -> None:
    registry.add_plugin("web_ui", "Administrative web console on the WSUS TLS listener")
    registry.add_route("GET", "/", redirect_to_ui, "web_ui")
    registry.add_route("GET", "/ui", redirect_to_ui, "web_ui")
    for route in UI_ROUTES:
        registry.add_route("GET", route, ui_index, "web_ui")
    registry.add_prefix_route("GET", "/ui/computers/", ui_index, "web_ui")
    registry.add_prefix_route("GET", "/ui/computer-groups/", ui_index, "web_ui")
    registry.add_prefix_route("GET", "/ui/hosts/", ui_index, "web_ui")
    registry.add_prefix_route("GET", "/ui/groups/", ui_index, "web_ui")
    registry.add_prefix_route("GET", "/ui/updates/", ui_index, "web_ui")
    registry.add_prefix_route("GET", "/ui/jobs/", ui_index, "web_ui")
    registry.add_route("GET", "/ui/app.js", ui_app_js, "web_ui")
    registry.add_route("GET", "/ui/styles.css", ui_styles_css, "web_ui")
    registry.add_route("GET", "/ui/help-document", ui_help_document, "web_ui")

    registry.add_route("GET", "/ui-api/v1/bootstrap-token", ui_bootstrap_token, "web_ui")
    _alias(registry, "GET", "/ui-api/v1/auth/me", rest_api.auth_me)
    _alias(registry, "GET", "/ui-api/v1/auth/initial-setup", rest_api.auth_initial_setup_status)
    _alias(registry, "POST", "/ui-api/v1/auth/initial-setup", rest_api.auth_initial_setup)
    _alias(registry, "POST", "/ui-api/v1/auth/ad/login", rest_api.auth_ad_login)
    _alias(registry, "POST", "/ui-api/v1/auth/local/login", rest_api.auth_local_login)
    _alias(registry, "GET", "/ui-api/v1/auth/roles", rest_api.auth_roles)
    _alias(registry, "GET", "/ui-api/v1/auth/administrators", rest_api.auth_administrators)
    _alias(registry, "POST", "/ui-api/v1/auth/administrators", rest_api.auth_administrator_create)
    _prefix_alias(registry, "PUT", "/ui-api/v1/auth/administrators/", rest_api.auth_administrator_update)
    _alias(registry, "GET", "/ui-api/v1/auth/tokens", rest_api.auth_tokens)
    _alias(registry, "POST", "/ui-api/v1/auth/tokens", rest_api.auth_token_create)
    _prefix_alias(registry, "DELETE", "/ui-api/v1/auth/tokens/", rest_api.auth_token_revoke)
    _alias(registry, "GET", "/ui-api/v1/health", rest_api.health)
    _alias(registry, "GET", "/ui-api/v1/ready", rest_api.ready)
    _alias(registry, "GET", "/ui-api/v1/version", rest_api.version)
    _alias(registry, "GET", "/ui-api/v1/config", rest_api.config)
    _alias(registry, "GET", "/ui-api/v1/developer/routes", rest_api.developer_routes)
    _alias(registry, "GET", "/ui-api/v1/developer/openapi", rest_api.developer_openapi)
    _alias(registry, "GET", "/ui-api/v1/capabilities", rest_api.capabilities)
    _alias(registry, "GET", "/ui-api/v1/metrics/summary", rest_api.metrics_summary)
    _alias(registry, "GET", "/ui-api/v1/plugins", rest_api.plugins)
    _alias(registry, "GET", "/ui-api/v1/protocol/status", rest_api.protocol_status)
    _alias(registry, "GET", "/ui-api/v1/logs", rest_api.logs)
    _alias(registry, "GET", "/ui-api/v1/logs/errors", rest_api.log_errors)
    _alias(registry, "GET", "/ui-api/v1/logs/warnings", rest_api.log_warnings)
    _alias(registry, "GET", "/ui-api/v1/traffic/client", rest_api.traffic_events)
    _alias(
        registry,
        "GET",
        "/ui-api/v1/traffic/administrative",
        rest_api.traffic_events,
    )
    _alias(registry, "GET", "/ui-api/v1/traffic/visitors", rest_api.traffic_events)
    _alias(registry, "GET", "/ui-api/v1/traffic/system", rest_api.traffic_events)
    _alias(registry, "GET", "/ui-api/v1/traffic/integrity", rest_api.traffic_integrity)
    _alias(registry, "GET", "/ui-api/v1/audit", rest_api.audit_events)
    _alias(registry, "GET", "/ui-api/v1/audit/integrity", rest_api.audit_integrity)
    _alias(registry, "GET", "/ui-api/v1/troubleshooting-bundle", rest_api.troubleshooting_bundle)
    _alias(registry, "GET", "/ui-api/v1/captures", rest_api.captures)
    _alias(registry, "GET", "/ui-api/v1/captures/compare", rest_api.capture_compare)
    _prefix_alias(registry, "GET", "/ui-api/v1/captures/", rest_api.capture_detail)
    _alias(registry, "GET", "/ui-api/v1/sessions", rest_api.sessions)
    _prefix_alias(registry, "GET", "/ui-api/v1/sessions/", rest_api.session_detail)
    _alias(registry, "GET", "/ui-api/v1/clients", rest_api.clients)
    _prefix_alias(registry, "GET", "/ui-api/v1/clients/", rest_api.client_detail)
    _alias(registry, "GET", "/ui-api/v1/hosts", rest_api.hosts)
    _prefix_alias(registry, "GET", "/ui-api/v1/hosts/", rest_api.host_detail)
    _alias(registry, "POST", "/ui-api/v1/hosts/identity-actions", rest_api.host_identity_action)
    _prefix_alias(registry, "POST", "/ui-api/v1/hosts/", rest_api.host_write)
    _alias(registry, "GET", "/ui-api/v1/directory/status", rest_api.directory_status)
    _alias(registry, "GET", "/ui-api/v1/directory/settings", rest_api.directory_settings)
    _alias(registry, "PUT", "/ui-api/v1/directory/settings", rest_api.directory_settings_write)
    _alias(registry, "POST", "/ui-api/v1/directory/sync", rest_api.directory_sync)
    _alias(registry, "GET", "/ui-api/v1/directory/tree", rest_api.directory_tree)
    _alias(registry, "GET", "/ui-api/v1/directory/tree/root", rest_api.directory_tree_root)
    _alias(
        registry,
        "GET",
        "/ui-api/v1/directory/tree/children",
        rest_api.directory_tree_children,
    )
    _alias(registry, "GET", "/ui-api/v1/directory/search", rest_api.directory_search)
    _alias(registry, "GET", "/ui-api/v1/directory/users", rest_api.directory_users)
    _alias(registry, "GET", "/ui-api/v1/directory/groups", rest_api.directory_groups)
    _alias(registry, "GET", "/ui-api/v1/directory/computers", rest_api.directory_computers)
    _prefix_alias(
        registry, "GET", "/ui-api/v1/directory/computers/", rest_api.directory_computer_detail
    )
    _alias(
        registry,
        "GET",
        "/ui-api/v1/directory/non-domain-clients",
        rest_api.directory_non_domain_clients,
    )
    _alias(registry, "POST", "/ui-api/v1/directory/onboarding/dry-run", rest_api.onboarding_dry_run)
    _alias(registry, "POST", "/ui-api/v1/directory/onboarding", rest_api.onboarding_create)
    _alias(
        registry,
        "GET",
        "/ui-api/v1/deployment/task-templates",
        rest_api.deployment_task_templates,
    )
    _prefix_alias(
        registry,
        "GET",
        "/ui-api/v1/deployment/task-templates/",
        rest_api.deployment_task_template_detail,
    )
    _alias(
        registry,
        "POST",
        "/ui-api/v1/deployments/direct/dry-run",
        rest_api.direct_deployment_dry_run,
    )
    _alias(
        registry,
        "POST",
        "/ui-api/v1/deployments/direct",
        rest_api.direct_deployment_create,
    )
    _prefix_alias(registry, "GET", "/ui-api/v1/deployments/", rest_api.deployment_detail)
    _prefix_alias(registry, "POST", "/ui-api/v1/deployments/", rest_api.deployment_action)
    _alias(registry, "GET", "/ui-api/v1/group-policy/status", rest_api.group_policy_status)
    _alias(registry, "GET", "/ui-api/v1/group-policy/gpos", rest_api.group_policy_collection)
    _alias(
        registry,
        "POST",
        "/ui-api/v1/group-policy/changes/dry-run",
        rest_api.group_policy_change_dry_run,
    )
    _alias(registry, "POST", "/ui-api/v1/group-policy/changes", rest_api.group_policy_change_write)
    _alias(registry, "GET", "/ui-api/v1/group-policy/changes", rest_api.group_policy_changes)
    _prefix_alias(
        registry,
        "GET",
        "/ui-api/v1/group-policy/changes/",
        rest_api.group_policy_change_detail,
    )
    _prefix_alias(
        registry,
        "POST",
        "/ui-api/v1/group-policy/changes/",
        rest_api.group_policy_change_rollback,
    )
    _alias(registry, "GET", "/ui-api/v1/admin/scopes", rest_api.admin_scopes)
    _alias(registry, "POST", "/ui-api/v1/admin/scopes", rest_api.admin_scope_create)
    _prefix_alias(registry, "PUT", "/ui-api/v1/admin/scopes/", rest_api.admin_scope_update)
    _prefix_alias(registry, "DELETE", "/ui-api/v1/admin/scopes/", rest_api.admin_scope_delete)
    _alias(registry, "GET", "/ui-api/v1/groups", rest_api.groups)
    _alias(registry, "POST", "/ui-api/v1/groups", rest_api.group_create)
    _prefix_alias(registry, "GET", "/ui-api/v1/groups/", rest_api.group_detail)
    _prefix_alias(registry, "POST", "/ui-api/v1/groups/", rest_api.group_members_write)
    _prefix_alias(registry, "DELETE", "/ui-api/v1/groups/", rest_api.group_member_delete)
    _alias(registry, "GET", "/ui-api/v1/sync/options", rest_api.sync_options)
    _alias(registry, "POST", "/ui-api/v1/sync/options/preview", rest_api.sync_options_preview)
    _alias(registry, "PUT", "/ui-api/v1/sync/options", rest_api.sync_options_write)
    _alias(registry, "GET", "/ui-api/v1/update-categories", rest_api.update_categories)
    _alias(registry, "GET", "/ui-api/v1/updates", rest_api.update_list)
    _alias(registry, "GET", "/ui-api/v1/updates/compare", rest_api.update_compare)
    _alias(
        registry,
        "POST",
        "/ui-api/v1/updates/download-selection/preview",
        rest_api.download_selection_preview,
    )
    _alias(
        registry,
        "POST",
        "/ui-api/v1/updates/download-selection",
        rest_api.download_selection_write,
    )
    _alias(registry, "POST", "/ui-api/v1/updates/decline", rest_api.update_decline)
    _alias(registry, "POST", "/ui-api/v1/updates/reinstate", rest_api.update_reinstate)
    _prefix_alias(registry, "GET", "/ui-api/v1/updates/", rest_api.update_detail)
    _alias(registry, "POST", "/ui-api/v1/content/download-jobs", rest_api.content_download_job)
    _alias(registry, "GET", "/ui-api/v1/content/status", rest_api.content_status)
    _alias(
        registry,
        "GET",
        "/ui-api/v1/content/approved-updates",
        rest_api.approved_content_updates,
    )
    _alias(registry, "GET", "/ui-api/v1/approvals", rest_api.approvals)
    _alias(registry, "GET", "/ui-api/v1/approvals/summary", rest_api.approval_summary)
    _alias(registry, "POST", "/ui-api/v1/approvals", rest_api.approval_write)
    _alias(registry, "POST", "/ui-api/v1/approvals/dry-run", rest_api.approval_dry_run)
    _alias(registry, "GET", "/ui-api/v1/approvals/history", rest_api.approval_history)
    _alias(registry, "GET", "/ui-api/v1/approvals/conflicts", rest_api.approval_conflicts)
    _alias(
        registry,
        "GET",
        "/ui-api/v1/automatic-approval-rules",
        rest_api.automatic_approval_rules,
    )
    _alias(
        registry,
        "POST",
        "/ui-api/v1/automatic-approval-rules",
        rest_api.automatic_approval_rule_create,
    )
    _prefix_alias(
        registry,
        "PUT",
        "/ui-api/v1/automatic-approval-rules/",
        rest_api.automatic_approval_rule_update,
    )
    _prefix_alias(
        registry,
        "DELETE",
        "/ui-api/v1/automatic-approval-rules/",
        rest_api.automatic_approval_rule_delete,
    )
    _alias(registry, "GET", "/ui-api/v1/compliance/summary", rest_api.compliance_summary)
    _alias(registry, "GET", "/ui-api/v1/saved-views", rest_api.saved_views)
    _alias(registry, "POST", "/ui-api/v1/saved-views", rest_api.saved_view_create)
    _prefix_alias(registry, "PUT", "/ui-api/v1/saved-views/", rest_api.saved_view_update)
    _prefix_alias(registry, "DELETE", "/ui-api/v1/saved-views/", rest_api.saved_view_delete)
    _alias(registry, "GET", "/ui-api/v1/jobs", rest_api.jobs)
    _prefix_alias(registry, "GET", "/ui-api/v1/jobs/", rest_api.job_detail)
    _alias(registry, "GET", "/ui-api/v1/metadata", rest_api.metadata_list)
    _alias(registry, "GET", "/ui-api/v1/metadata/fixture", rest_api.metadata_fixture_status)
    _alias(registry, "GET", "/ui-api/v1/reports", rest_api.reports)
    _alias(registry, "GET", "/ui-api/v1/experiments", rest_api.experiments)
    _prefix_alias(registry, "GET", "/ui-api/v1/experiments/", rest_api.experiment_detail)
    _alias(registry, "GET", "/ui-api/v1/evidence", rest_api.evidence)
    _alias(registry, "GET", "/ui-api/v1/synchronization/status", rest_api.synchronization_status)
    _alias(registry, "POST", "/ui-api/v1/synchronization/run", rest_api.synchronization_run)
    _prefix_alias(
        registry,
        "POST",
        "/ui-api/v1/synchronization/jobs/",
        rest_api.synchronization_job_cancel,
    )
    _alias(registry, "GET", "/ui-api/v1/synchronization/runs", rest_api.synchronization_runs)
    _prefix_alias(
        registry,
        "GET",
        "/ui-api/v1/synchronization/runs/",
        rest_api.synchronization_run_detail,
    )


def _alias(registry, method: str, path: str, handler) -> None:
    registry.add_route(method, path, _api(handler), "web_ui")


def _prefix_alias(registry, method: str, prefix: str, handler) -> None:
    registry.add_prefix_route(method, prefix, _api(handler), "web_ui")


def _api(handler):
    def wrapped(ctx: RequestContext) -> Response:
        api_path = ctx.path.replace("/ui-api", "/api", 1)
        return handler(replace(ctx, path=api_path, listener_kind="admin"))

    return wrapped


def redirect_to_ui(ctx: RequestContext) -> Response:
    return Response(status=302, headers={"Location": "/ui/", "Content-Type": "text/plain"})


def ui_bootstrap_token(ctx: RequestContext) -> Response:
    if ctx.services.settings.deployment_mode != "lab":
        return rest_api.encode_json(
            {"error": "bootstrap authentication is disabled in production mode"}, status=404
        )
    if not _can_bootstrap_ui_token(ctx.client_address):
        ctx.services.store.audit(
            "ui-bootstrap-token",
            "denied",
            ctx.client_address,
            {"reason": "not-loopback-or-private-management-network"},
            ctx.correlation_id,
        )
        return rest_api.encode_json(
            {
                "error": "bootstrap token is available only from loopback or private management networks"
            },
            status=403,
        )
    token = ctx.services.settings.admin_token
    if not token:
        return rest_api.encode_json({"error": "admin token is not configured"}, status=503)
    ctx.services.store.audit(
        "ui-bootstrap-token",
        "allowed",
        ctx.client_address,
        {"scope": "local-ui"},
        ctx.correlation_id,
    )
    response = rest_api.encode_json(
        {
            "token_type": "Bearer",
            "access_token": token,
            "scope": "admin",
            "source": "management-network-bootstrap",
        }
    )
    response.headers["Cache-Control"] = "no-store"
    return response


def _can_bootstrap_ui_token(client_address: str) -> bool:
    if client_address in {"127.0.0.1", "::1"}:
        return True
    try:
        parsed = ip_address(client_address)
    except ValueError:
        return False
    return parsed.is_private


def ui_index(ctx: RequestContext) -> Response:
    body = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>@@PRODUCT_NAME@@ Administration</title>
  <link rel="stylesheet" href="/ui/styles.css">
</head>
<body class="is-page-loading" aria-busy="true" data-loading-animation="square-dance">
  <div id="page-loading" class="page-loading" role="status" aria-live="polite" aria-atomic="true" aria-label="Loading page">
    <div class="page-loading-content">
      <div class="page-loading-label">Loading<span class="page-loading-dots" aria-hidden="true"><span>.</span><span>.</span><span>.</span></span></div>
      <div class="loading-animation loading-square-dance" aria-hidden="true">
        <span></span><span></span><span></span><span></span>
      </div>
      <div class="loading-animation loading-sliding-tiles" aria-hidden="true">
        <span></span><span></span><span></span><span></span>
      </div>
      <div class="loading-animation page-loading-rings" aria-hidden="true">
        <span class="loading-semicircle loading-semicircle-outer"></span>
        <span class="loading-semicircle loading-semicircle-inner"></span>
      </div>
      <div class="loading-animation loading-progress-tiles" aria-hidden="true">
        <span></span><span></span><span></span><span></span>
      </div>
    </div>
  </div>
  <header class="topbar">
    <div class="product-title">
      <span class="product-mark" aria-hidden="true"></span>
      <div>
        <p class="eyebrow">@@PRODUCT_NAME@@ Administration</p>
        <div class="product-heading"><h1>@@PRODUCT_NAME@@</h1><span class="release-badge">@@RELEASE_CHANNEL@@</span></div>
        <p class="product-version">Version @@PRODUCT_VERSION@@</p>
      </div>
    </div>
    <div class="top-actions">
      <span class="shell-indicator" id="environment"><span aria-hidden="true"></span>Server status</span>
      <span class="connection-chip" id="connection-state">Disconnected</span>
      <a class="shell-link" id="background-activity" href="/ui/jobs">Jobs: idle</a>
      <button id="refresh" type="button">Refresh</button>
      <button id="connect-toggle" type="button" aria-expanded="false" aria-controls="connection-panel">Connection</button>
      <button id="appearance-toggle" type="button" aria-expanded="false" aria-controls="appearance-panel">Appearance</button>
      <button id="workflow-toggle" type="button" aria-expanded="false" aria-controls="workflow-wizard">Workflow</button>
      <a class="shell-link" href="/ui/help">Help</a>
      <a class="shell-link" id="account-link" href="/ui/administration?section=users">Administrator</a>
    </div>
  </header>
  <main class="layout">
    <aside class="rail" aria-label="Primary navigation">
      <a href="/ui/" data-route="overview"><span class="nav-icon overview" aria-hidden="true"></span>Overview</a>
      <details class="nav-group" open><summary>Update Management</summary>
        <a href="/ui/updates" data-route="updates"><span class="nav-icon updates" aria-hidden="true"></span>Updates</a>
        <a href="/ui/content" data-route="content"><span class="nav-icon updates" aria-hidden="true"></span>Download Status</a>
        <a href="/ui/computers" data-route="computers"><span class="nav-icon computers" aria-hidden="true"></span>Computers</a>
        <a href="/ui/directory" data-route="directory"><span class="nav-icon directory" aria-hidden="true"></span>Directory</a>
        <a href="/ui/computer-groups" data-route="computer-groups"><span class="nav-icon groups" aria-hidden="true"></span>Computer Groups</a>
        <a href="/ui/synchronizations" data-route="synchronizations"><span class="nav-icon sync" aria-hidden="true"></span>Synchronizations</a>
        <a href="/ui/reports" data-route="reports"><span class="nav-icon reports" aria-hidden="true"></span>Reports</a>
        <a href="/ui/options" data-route="options"><span class="nav-icon options" aria-hidden="true"></span>Options</a>
      </details>
      <details class="nav-group" open><summary>Operations</summary>
        <a href="/ui/jobs" data-route="jobs"><span class="nav-icon jobs" aria-hidden="true"></span>Jobs</a>
        <a href="/ui/troubleshooting" data-route="troubleshooting"><span class="nav-icon troubleshoot" aria-hidden="true"></span>Troubleshooting</a>
        <a href="/ui/administration" data-route="administration"><span class="nav-icon administration" aria-hidden="true"></span>Administration</a>
      </details>
    </aside>
    <section class="content">
      <div id="status" class="status" role="status">Linking console.</div>
      <section id="view" class="view" aria-live="polite"></section>
    </section>
  </main>
  <section id="toasts" class="toast-region" aria-live="polite" aria-label="Notifications"></section>
  <div id="context-menu" class="context-menu" role="menu" hidden></div>
  <footer class="status-bar" aria-label="Application status"><span id="status-route">Overview</span><span id="status-selection">No objects selected</span><span id="status-connection">Disconnected</span></footer>
  <aside id="connection-panel" class="connection-panel" aria-labelledby="auth-heading" hidden>
    <div class="panel-title">
      <div>
        <h2 id="auth-heading">Administration Connection</h2>
        <p class="hint">Connect to the administration API. Production deployments should use managed access controls.</p>
      </div>
      <button id="connection-close" type="button" aria-label="Close connection panel">Close</button>
    </div>
    <form id="token-form" class="token-form">
      <label for="token">Bearer token</label>
      <input id="token" name="token" type="password" autocomplete="off" placeholder="Paste bearer token">
      <label><input id="remember-token" name="remember_token" type="checkbox"> Remember on this browser</label>
      <button type="submit" class="primary">Connect</button>
      <button type="button" id="forget-token">Forget</button>
    </form>
    <details id="initial-setup-method" class="auth-method" hidden>
      <summary>Complete first-run administrator setup</summary>
      <form id="initial-setup-form" class="form-grid">
        <p class="hint">Enter the one-time setup token from the server configuration, then create the first local administrator. The setup endpoint closes after this account is created.</p>
        <label class="form-row">One-time setup token <input name="setup_token" type="password" autocomplete="off" required></label>
        <label class="form-row">User name <input name="username" autocomplete="username" required></label>
        <label class="form-row">Display name <input name="display_name" autocomplete="name" required></label>
        <label class="form-row">Password <input name="password" type="password" autocomplete="new-password" minlength="12" required></label>
        <label class="form-row">Confirm password <input name="password_confirm" type="password" autocomplete="new-password" minlength="12" required></label>
        <p id="initial-setup-unavailable" class="status bad" hidden>Set WSUS_RESEARCH_INITIAL_ADMIN_SETUP_TOKEN on the server and restart the service before completing setup.</p>
        <div class="actions"><button type="submit" class="primary">Create administrator</button></div>
      </form>
    </details>
    <details class="auth-method">
      <summary>Sign in with a local administrator account</summary>
      <form id="local-login-form" class="form-grid">
        <label class="form-row">User name <input name="username" autocomplete="username" required></label>
        <label class="form-row">Password <input name="password" type="password" autocomplete="current-password" required></label>
        <div class="actions"><button type="submit" class="primary">Sign in</button></div>
      </form>
    </details>
    <details class="auth-method">
      <summary>Sign in with Active Directory</summary>
      <form id="ad-login-form" class="form-grid">
        <label class="form-row">User name <input name="username" autocomplete="username" required></label>
        <label class="form-row">Password <input name="password" type="password" autocomplete="current-password" required></label>
        <div class="actions"><button type="submit" class="primary">Sign in</button></div>
      </form>
    </details>
    <p class="hint">Without Remember, the token is kept only for this browser tab. The token is never shown after entry.</p>
  </aside>
  <aside id="appearance-panel" class="connection-panel appearance-panel" aria-labelledby="appearance-heading" hidden>
    <div class="panel-title">
      <div>
        <h2 id="appearance-heading">Loading Screen</h2>
        <p class="hint">Choose the progress animation used while console pages load.</p>
      </div>
      <button id="appearance-close" type="button" aria-label="Close loading screen settings">Close</button>
    </div>
    <fieldset class="appearance-options">
      <legend>Animation</legend>
      <label><input type="radio" name="loading_animation" value="square-dance"> Windows Square Dance <span>Four blue panes shuffle and pulse around the Windows layout.</span></label>
      <label><input type="radio" name="loading_animation" value="sliding-tiles"> Sliding Tiles <span>Four blue panes move one at a time through a sliding-puzzle sequence.</span></label>
      <label><input type="radio" name="loading_animation" value="rings"> Rotating Rings <span>Classic counter-rotating blue progress rings.</span></label>
      <label><input type="radio" name="loading_animation" value="progress-tiles"> Progress Tiles <span>Compact blue tiles pulse from left to right.</span></label>
    </fieldset>
    <div class="actions">
      <button id="appearance-preview" type="button">Preview</button>
      <button id="appearance-default" type="button">Restore Default</button>
    </div>
    <p class="hint">This preference is saved only in this browser.</p>
  </aside>
  <aside id="workflow-wizard" class="workflow-wizard" aria-labelledby="workflow-wizard-title" hidden>
    <div class="wizard-heading">
      <div>
        <p class="eyebrow" id="workflow-wizard-progress">Guided workflow</p>
        <h2 id="workflow-wizard-title">Tekmyster WSUS Guided Workflow</h2>
      </div>
      <button type="button" id="workflow-wizard-close" aria-label="Close guided workflow">Close</button>
    </div>
    <ol id="workflow-wizard-steps" class="wizard-step-list" aria-label="Workflow steps"></ol>
    <div class="wizard-body">
      <h3 id="workflow-wizard-step-title"></h3>
      <p id="workflow-wizard-description"></p>
      <p id="workflow-wizard-check" class="wizard-check"></p>
      <a id="workflow-wizard-help" class="wizard-help" href="/ui/help">Open help for this step</a>
    </div>
    <div class="wizard-actions">
      <button type="button" id="workflow-wizard-back">Back</button>
      <button type="button" id="workflow-wizard-open">Open Step</button>
      <button type="button" id="workflow-wizard-next" class="primary">Next</button>
    </div>
  </aside>
  <div id="dialog-backdrop" class="dialog-backdrop" hidden>
    <section id="dialog" class="dialog" role="dialog" aria-modal="true" aria-labelledby="dialog-title" aria-describedby="dialog-message">
      <h2 id="dialog-title">Confirm action</h2>
      <p id="dialog-message" class="hint"></p>
      <form id="dialog-form" class="form-grid">
        <div id="dialog-fields"></div>
        <div class="actions">
          <button type="button" id="dialog-cancel">Cancel</button>
          <button type="submit" id="dialog-confirm" class="primary">Apply</button>
        </div>
      </form>
    </section>
  </div>
  <script src="/ui/app.js"></script>
</body>
</html>
"""
    return Response(
        body=(
            body.replace("@@PRODUCT_NAME@@", PRODUCT_NAME)
            .replace("@@PRODUCT_VERSION@@", __version__)
            .replace("@@RELEASE_CHANNEL@@", RELEASE_CHANNEL)
            .encode("utf-8")
        ),
        headers={
            "Content-Type": "text/html; charset=utf-8",
            "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store",
        },
    )


def ui_help_document(ctx: RequestContext) -> Response:
    if not HELP_DOCUMENT.is_file():
        return Response(
            status=404,
            body=b"Administrator help is not installed.",
            headers={"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"},
        )
    return Response(
        body=HELP_DOCUMENT.read_bytes(),
        headers={
            "Content-Type": "text/html; charset=utf-8",
            "Content-Security-Policy": (
                "default-src 'none'; img-src data:; style-src 'unsafe-inline'; "
                "font-src data:; object-src 'none'; base-uri 'none'; frame-ancestors 'self'"
            ),
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store",
        },
    )


def ui_styles_css(ctx: RequestContext) -> Response:
    body = """
:root {
  color-scheme: light;
  --bg: #f5f6f8;
  --panel: #ffffff;
  --panel-2: #f3f5f8;
  --panel-3: #eef3f8;
  --text: #1b1f23;
  --muted: #5d6878;
  --line: #d7dde5;
  --line-strong: #b8c2cf;
  --accent: #0f6cbd;
  --accent-hover: #0b5cab;
  --accent-soft: #e7f1ff;
  --ok: #107c10;
  --warn: #8a6100;
  --bad: #a4262c;
  --shadow: 0 12px 28px rgb(0 0 0 / 12%);
  --radius: 2px;
  --radius-lg: 3px;
  --space-1: 4px;
  --space-2: 8px;
  --space-3: 12px;
  --space-4: 16px;
  --space-5: 20px;
  --topbar-height: 58px;
  --rail-width: 224px;
  --control-height: 29px;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font: 14px/1.45 Segoe UI, system-ui, -apple-system, sans-serif;
  overflow-x: hidden;
  padding-bottom: 23px;
}
body.is-page-loading { overflow: hidden; }
.page-loading {
  position: fixed;
  inset: 0;
  z-index: 100;
  display: grid;
  place-items: center;
  background: var(--panel);
}
.page-loading[hidden] { display: none; }
.page-loading-content {
  display: grid;
  justify-items: center;
  gap: 18px;
}
.page-loading-label {
  color: var(--accent);
  font-size: 20px;
  font-weight: 600;
  letter-spacing: 0;
}
.page-loading-dots { display: inline-block; min-width: 27px; text-align: left; }
.page-loading-dots span {
  display: inline-block;
  opacity: .18;
  animation: loading-period 1.2s infinite ease-in-out;
}
.page-loading-dots span:nth-child(2) { animation-delay: .16s; }
.page-loading-dots span:nth-child(3) { animation-delay: .32s; }
.loading-animation { display: none; }
body[data-loading-animation="square-dance"] .loading-square-dance,
body[data-loading-animation="sliding-tiles"] .loading-sliding-tiles,
body[data-loading-animation="rings"] .page-loading-rings,
body[data-loading-animation="progress-tiles"] .loading-progress-tiles { display: block; }
.loading-square-dance {
  position: relative;
  width: 64px;
  height: 64px;
}
.loading-square-dance span {
  position: absolute;
  left: 0;
  top: 0;
  width: 30px;
  height: 30px;
  background: #0078d4;
  animation: loading-square-path 2.8s infinite cubic-bezier(.45, 0, .55, 1), loading-square-pulse 1.4s infinite ease-in-out;
  will-change: transform, background-color;
}
.loading-square-dance span:nth-child(2) { background: #106ebe; animation-delay: -.7s; }
.loading-square-dance span:nth-child(3) { background: #2b88d8; animation-delay: -1.4s; }
.loading-square-dance span:nth-child(4) { background: #005a9e; animation-delay: -2.1s; }
.loading-sliding-tiles {
  position: relative;
  width: 98px;
  height: 64px;
}
.loading-sliding-tiles span {
  position: absolute;
  left: 0;
  top: 0;
  width: 30px;
  height: 30px;
  background: #0078d4;
  animation-duration: 6.4s, 1.5s;
  animation-timing-function: cubic-bezier(.4, 0, .2, 1), ease-in-out;
  animation-iteration-count: infinite, infinite;
  will-change: transform, background-color;
}
.loading-sliding-tiles span:nth-child(1) { animation-name: loading-slide-a, loading-square-pulse; animation-delay: 0s, 0s; }
.loading-sliding-tiles span:nth-child(2) { animation-name: loading-slide-b, loading-square-pulse; animation-delay: 0s, -.375s; }
.loading-sliding-tiles span:nth-child(3) { animation-name: loading-slide-c, loading-square-pulse; animation-delay: 0s, -.75s; }
.loading-sliding-tiles span:nth-child(4) { animation-name: loading-slide-d, loading-square-pulse; animation-delay: 0s, -1.125s; }
.page-loading-rings { position: relative; width: 86px; height: 86px; }
.loading-progress-tiles {
  width: 92px;
  height: 24px;
  white-space: nowrap;
}
.loading-progress-tiles span {
  display: inline-block;
  width: 16px;
  height: 16px;
  margin: 4px 3px;
  background: #0f6cbd;
  animation: loading-tile-pulse 1.2s infinite ease-in-out;
}
.loading-progress-tiles span:nth-child(2) { animation-delay: .14s; background: #1976c9; }
.loading-progress-tiles span:nth-child(3) { animation-delay: .28s; background: #2b88d8; }
.loading-progress-tiles span:nth-child(4) { animation-delay: .42s; background: #5b9bd5; }
.loading-semicircle {
  position: absolute;
  left: 50%;
  top: 50%;
  border-style: solid;
  border-color: transparent;
  border-radius: 50%;
}
.loading-semicircle-outer {
  width: 78px;
  height: 78px;
  border-width: 5px;
  border-top-color: var(--accent);
  border-right-color: var(--accent);
  animation: loading-clockwise 1.15s linear infinite;
}
.loading-semicircle-inner {
  width: 46px;
  height: 46px;
  border-width: 4px;
  border-top-color: #5b9bd5;
  border-right-color: #5b9bd5;
  animation: loading-counterclockwise .82s linear infinite;
}
@keyframes loading-period {
  0%, 70%, 100% { opacity: .18; transform: translateY(0); }
  35% { opacity: 1; transform: translateY(-3px); }
}
@keyframes loading-square-path {
  0%, 100% { transform: translate(0, 0); }
  25% { transform: translate(34px, 0); }
  50% { transform: translate(34px, 34px); }
  75% { transform: translate(0, 34px); }
}
@keyframes loading-square-pulse {
  0%, 100% { background-color: #005a9e; }
  50% { background-color: #69b9f3; }
}
@keyframes loading-slide-a {
  0%, 6.25% { transform: translate(0, 0); }
  12.5%, 31.25% { transform: translate(34px, 0); }
  37.5%, 62.5% { transform: translate(68px, 0); }
  68.75%, 87.5% { transform: translate(34px, 0); }
  93.75%, 100% { transform: translate(0, 0); }
}
@keyframes loading-slide-b {
  0% { transform: translate(34px, 0); }
  6.25%, 25% { transform: translate(68px, 0); }
  31.25%, 68.75% { transform: translate(68px, 34px); }
  75%, 93.75% { transform: translate(68px, 0); }
  100% { transform: translate(34px, 0); }
}
@keyframes loading-slide-c {
  0%, 18.75% { transform: translate(68px, 34px); }
  25%, 43.75% { transform: translate(34px, 34px); }
  50% { transform: translate(0, 34px); }
  56.25%, 75% { transform: translate(34px, 34px); }
  81.25%, 100% { transform: translate(68px, 34px); }
}
@keyframes loading-slide-d {
  0%, 12.5% { transform: translate(34px, 34px); }
  18.75%, 37.5% { transform: translate(0, 34px); }
  43.75%, 56.25% { transform: translate(0, 0); }
  62.5%, 81.25% { transform: translate(0, 34px); }
  87.5%, 100% { transform: translate(34px, 34px); }
}
@keyframes loading-tile-pulse {
  0%, 70%, 100% { opacity: .35; transform: scale(.78); }
  35% { opacity: 1; transform: scale(1); }
}
@keyframes loading-clockwise {
  from { transform: translate(-50%, -50%) rotate(0deg); }
  to { transform: translate(-50%, -50%) rotate(360deg); }
}
@keyframes loading-counterclockwise {
  from { transform: translate(-50%, -50%) rotate(0deg); }
  to { transform: translate(-50%, -50%) rotate(-360deg); }
}
button, input, select, textarea { font: inherit; }
button {
  border: 1px solid var(--line);
  background: var(--panel);
  color: var(--text);
  border-radius: var(--radius);
  min-height: var(--control-height);
  padding: 5px 10px;
  cursor: pointer;
}
button.primary { background: var(--accent); border-color: var(--accent); color: white; }
button:disabled { opacity: .55; cursor: not-allowed; }
button:hover:not(:disabled), a:hover { border-color: var(--accent); }
button.primary:hover:not(:disabled) { background: var(--accent-hover); }
button:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible, a:focus-visible {
  outline: 3px solid color-mix(in srgb, var(--accent) 42%, transparent);
  outline-offset: 2px;
}
.topbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: var(--space-4);
  min-height: var(--topbar-height);
  padding: 10px var(--space-5);
  border-bottom: 1px solid var(--line);
  background: var(--panel);
  position: sticky;
  top: 0;
  z-index: 4;
}
.product-title { display: flex; align-items: center; gap: 9px; min-width: 220px; }
.product-mark { width: 19px; height: 19px; background: linear-gradient(#4f5e6e 0 0) 1px 1px / 7px 7px no-repeat, linear-gradient(#4f5e6e 0 0) 11px 1px / 7px 7px no-repeat, linear-gradient(#4f5e6e 0 0) 1px 11px / 7px 7px no-repeat, linear-gradient(var(--accent) 0 0) 11px 11px / 7px 7px no-repeat; flex: 0 0 auto; }
.product-heading { display: flex; align-items: center; gap: 8px; }
.product-version { margin: 1px 0 0; color: var(--muted); font-size: 11px; }
.release-badge { border: 1px solid #8a6914; background: #fff7d6; color: #6b4f00; padding: 1px 5px; font-size: 10px; font-weight: 700; letter-spacing: .04em; text-transform: uppercase; }
.top-actions { display: flex; align-items: center; gap: 8px; }
.eyebrow { margin: 0; color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .06em; }
h1, h2, h3 { margin: 0; letter-spacing: 0; }
h1 { font-size: 21px; }
h2 { font-size: 20px; }
h3 { font-size: 15px; }
.shell-indicator, .connection-chip { display: inline-flex; align-items: center; gap: 5px; color: var(--muted); white-space: nowrap; }
.shell-indicator > span, .connection-chip::before { content: ""; width: 7px; height: 7px; border-radius: 50%; background: var(--muted); flex: 0 0 auto; }
.shell-indicator.ok > span, .connection-chip.ok::before { background: var(--ok); }
.shell-indicator.bad > span, .connection-chip.bad::before { background: var(--bad); }
.connection-chip {
  padding: 4px 3px;
}
.connection-chip.ok { color: var(--ok); }
.connection-chip.bad { color: var(--bad); }
.shell-link { color: var(--text); text-decoration: none; border-left: 1px solid var(--line); padding: 3px 0 3px 9px; white-space: nowrap; }
.layout { display: grid; grid-template-columns: var(--rail-width) minmax(0, 1fr); min-height: calc(100vh - var(--topbar-height)); }
.rail {
  border-right: 1px solid var(--line);
  padding: 8px 7px;
  background: var(--panel);
  position: sticky;
  top: var(--topbar-height);
  height: calc(100vh - var(--topbar-height));
  overflow: auto;
}
.rail a {
  display: flex;
  align-items: center;
  gap: 7px;
  color: var(--text);
  text-decoration: none;
  min-height: 27px;
  padding: 3px 7px;
  border: 1px solid transparent;
}
.rail a:hover { background: var(--panel-2); border-color: var(--line); }
.rail a.active { background: var(--accent-soft); border-color: #7aa7d9; color: #0b4f8a; font-weight: 600; }
.nav-group { margin: 7px 0 2px; }
.nav-group summary {
  color: var(--muted);
  font-size: 11px;
  font-weight: 600;
  padding: 4px 7px;
  text-transform: uppercase;
  cursor: pointer;
  user-select: none;
}
.nav-group > a { padding-left: 15px; }
.nav-icon { width: 15px; height: 13px; border: 1px solid #657180; background: linear-gradient(#fdfefe 0 55%, #c9d5e3 55%); display: inline-block; flex: 0 0 auto; position: relative; }
.nav-icon.updates::after, .nav-icon.sync::after { content: ""; position: absolute; width: 5px; height: 5px; border: 1px solid var(--accent); border-radius: 50%; right: -3px; bottom: -3px; background: white; }
.nav-icon.computers::after, .nav-icon.directory::after { content: ""; position: absolute; left: 3px; right: 3px; bottom: -4px; border-bottom: 2px solid #657180; }
.nav-icon.groups { box-shadow: 3px 3px 0 -1px white, 3px 3px 0 0 #657180; }
.nav-icon.reports { background: repeating-linear-gradient(to top, #c9d5e3 0 2px, white 2px 4px); }
.nav-icon.options, .nav-icon.administration { border-radius: 50%; background: #e8edf3; }
.nav-icon.jobs { background: linear-gradient(90deg, #d4dfeb 0 45%, white 45%); }
.nav-icon.troubleshoot { border-color: var(--warn); background: #fff8d8; }
.content { padding: var(--space-4); display: grid; gap: var(--space-3); min-width: 0; align-content: start; }
.panel {
  min-width: 0;
  max-width: 100%;
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: 0;
  padding: var(--space-3);
}
.connection-panel {
  position: fixed;
  top: calc(var(--topbar-height) + 8px);
  right: 16px;
  z-index: 8;
  width: min(520px, calc(100vw - 32px));
  max-height: calc(100vh - var(--topbar-height) - 24px);
  overflow-y: auto;
  display: grid;
  gap: 12px;
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: var(--radius-lg);
  box-shadow: var(--shadow);
  padding: var(--space-3);
}
.connection-panel[hidden] { display: none; }
.appearance-panel { width: min(430px, calc(100vw - 32px)); }
.appearance-options {
  display: grid;
  gap: 0;
  margin: 0;
  padding: 0;
  border: 1px solid var(--line);
}
.appearance-options legend { margin-left: 8px; padding: 0 4px; font-weight: 600; }
.appearance-options label {
  display: grid;
  grid-template-columns: 18px minmax(0, 1fr);
  column-gap: 7px;
  padding: 8px;
  border-bottom: 1px solid var(--line);
  cursor: pointer;
}
.appearance-options label:last-child { border-bottom: 0; }
.appearance-options label:hover { background: var(--accent-soft); }
.appearance-options input { grid-row: 1 / span 2; align-self: start; margin: 2px 0 0; }
.appearance-options span { color: var(--muted); font-size: 12px; }
.workflow-wizard {
  position: fixed;
  right: 16px;
  bottom: 34px;
  z-index: 9;
  width: min(440px, calc(100vw - 32px));
  max-height: calc(100vh - var(--topbar-height) - 54px);
  display: grid;
  gap: 12px;
  overflow: auto;
  background: var(--panel);
  border: 1px solid var(--line-strong);
  border-top: 4px solid var(--accent);
  border-radius: var(--radius-lg);
  box-shadow: var(--shadow);
  padding: 14px;
}
.workflow-wizard[hidden] { display: none; }
.wizard-heading { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
.wizard-heading h2 { margin: 0; font-size: 19px; }
.wizard-heading .eyebrow { margin: 0 0 2px; color: var(--accent); }
.wizard-step-list { display: grid; grid-template-columns: repeat(6, 1fr); gap: 5px; margin: 0; padding: 0; list-style: none; }
.wizard-step-list button { width: 100%; min-width: 0; padding: 5px 2px; border-color: var(--line); color: var(--muted); }
.wizard-step-list button[data-state="complete"] { border-color: var(--ok); color: var(--ok); }
.wizard-step-list button[aria-current="step"] { border-color: var(--accent); background: var(--accent); color: #fff; }
.wizard-body { display: grid; gap: 7px; border-top: 1px solid var(--line); padding-top: 11px; }
.wizard-body h3, .wizard-body p { margin: 0; }
.wizard-check { padding: 8px 9px; border-left: 3px solid var(--accent); background: var(--panel-3); color: var(--muted); }
.wizard-help { width: fit-content; color: var(--accent); }
.wizard-actions { display: flex; justify-content: flex-end; gap: 7px; flex-wrap: wrap; }
.administrator-wizard { gap: 14px; }
.administrator-wizard-steps { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 6px; margin: 0; padding: 0; list-style: none; }
.administrator-wizard-steps button { width: 100%; min-height: 52px; display: flex; align-items: center; gap: 7px; justify-content: flex-start; text-align: left; color: var(--muted); }
.administrator-wizard-steps button span { width: 24px; height: 24px; display: inline-grid; place-items: center; border: 1px solid currentColor; border-radius: 50%; flex: 0 0 auto; }
.administrator-wizard-steps button[aria-current="step"] { color: #fff; border-color: var(--accent); background: var(--accent); }
.administrator-wizard-steps button[data-state="complete"] { color: var(--ok); border-color: var(--ok); }
.administrator-wizard-page { min-height: 270px; display: grid; align-content: start; gap: 10px; border: 1px solid var(--line); border-radius: var(--radius-lg); background: var(--panel-2); padding: 16px; }
.administrator-wizard-page[hidden] { display: none; }
.administrator-wizard-page h4, .administrator-wizard-page p { margin: 0; }
.object-picker-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 8px; align-items: end; }
.object-picker-row > button { margin-bottom: 1px; }
.dialog.object-picker-dialog { width: min(860px, 100%); max-height: calc(100vh - 40px); overflow: auto; }
.object-picker { display: grid; gap: 10px; }
.object-picker-list { max-height: min(52vh, 520px); overflow: auto; border: 1px solid var(--line); background: var(--bg); padding: 8px; }
.object-picker-node { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: 7px; align-items: start; padding: 5px 7px; border-radius: var(--radius); }
.object-picker-node:hover { background: var(--selection); }
.object-picker-node small { display: block; color: var(--muted); overflow-wrap: anywhere; }
.object-picker-children { margin-left: 22px; border-left: 1px solid var(--line); padding-left: 6px; }
.token-form { display: grid; grid-template-columns: minmax(0, 1fr) auto auto; gap: 8px; align-items: end; }
.token-form label { grid-column: 1 / -1; color: var(--muted); }
.auth-method { border-top: 1px solid var(--line); padding-top: 8px; }
.auth-method summary { cursor: pointer; font-weight: 600; }
.auth-method form { margin-top: 8px; }
.dialog-backdrop {
  position: fixed;
  inset: 0;
  z-index: 12;
  display: grid;
  place-items: center;
  background: rgb(0 0 0 / 34%);
  padding: 20px;
}
.dialog-backdrop[hidden] { display: none; }
.dialog {
  width: min(560px, 100%);
  display: grid;
  gap: 10px;
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: var(--radius-lg);
  box-shadow: 0 18px 44px rgb(0 0 0 / 24%);
  padding: var(--space-4);
}
input, select, textarea {
  min-width: 0;
  border: 1px solid var(--line);
  background: var(--bg);
  color: var(--text);
  border-radius: var(--radius);
  min-height: var(--control-height);
  padding: 6px 9px;
}
textarea { min-height: 76px; resize: vertical; }
.status { border-left: 4px solid var(--warn); padding: 8px 10px; background: var(--panel); border-radius: var(--radius); }
.status.ok { border-color: var(--ok); }
.status.bad { border-color: var(--bad); }
.view { display: grid; gap: 14px; min-width: 0; max-width: 100%; }
.view > * { min-width: 0; max-width: 100%; }
.help-panel { padding: 0; overflow: hidden; background: #eef1f5; }
.help-frame { display: block; width: 100%; height: calc(100vh - 174px); min-height: 720px; border: 0; background: #fff; }
.state-panel {
  display: grid;
  gap: 8px;
  max-width: 780px;
  border-left: 4px solid var(--warn);
}
.state-panel.bad { border-left-color: var(--bad); }
.state-panel.ok { border-left-color: var(--ok); }
.state-panel p { margin: 0; color: var(--muted); }
.state-panel .actions { margin-top: 4px; }
.toast-region {
  position: fixed;
  right: var(--space-4);
  bottom: var(--space-4);
  z-index: 20;
  display: grid;
  gap: var(--space-2);
  width: min(420px, calc(100vw - 32px));
  pointer-events: none;
}
.toast {
  pointer-events: auto;
  background: var(--panel);
  border: 1px solid var(--line-strong);
  border-left: 4px solid var(--accent);
  border-radius: var(--radius-lg);
  box-shadow: var(--shadow);
  padding: 10px 12px;
}
.toast.ok { border-left-color: var(--ok); }
.toast.bad { border-left-color: var(--bad); }
.page-head, .panel-title, .toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}
.page-head p, .hint { color: var(--muted); margin: 4px 0 0; }
.page-title-row { display: flex; align-items: center; gap: 8px; }
.page-title-row h2 { margin: 0; }
.context-help {
  display: inline-grid;
  place-items: center;
  width: 21px;
  height: 21px;
  flex: 0 0 21px;
  border: 1px solid var(--accent);
  border-radius: 50%;
  color: var(--accent);
  background: var(--panel);
  font: 700 13px/1 Georgia, serif;
  text-decoration: none;
}
.context-help:hover, .context-help:focus-visible { color: #fff; background: var(--accent); }
.breadcrumb { color: var(--muted); font-size: 12px; margin-bottom: 2px; }
.command-bar, .toolbar { justify-content: flex-start; margin-top: 12px; }
.toolbar input, .toolbar select { min-width: 180px; }
.command-bar { display: flex; gap: 7px; flex-wrap: wrap; }
.command-bar a, .page-head > .actions > a {
  display: inline-flex;
  align-items: center;
  min-height: var(--control-height);
  border: 1px solid var(--line);
  border-radius: var(--radius);
  background: var(--panel);
  color: var(--text);
  padding: 4px 10px;
  text-decoration: none;
}
.command-bar a:hover, .page-head > .actions > a:hover { border-color: var(--accent); background: var(--panel-2); }
.subnav { display: flex; gap: 6px; flex-wrap: wrap; }
.subnav a { border: 1px solid var(--line); border-radius: 6px; color: var(--text); padding: 5px 8px; text-decoration: none; }
.subnav a.active { background: #e7f1ff; border-color: var(--accent); color: #0f4f8a; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; }
.summary-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(145px, 1fr));
  margin: 0;
  border: 1px solid var(--line);
  background: var(--panel);
}
.summary-strip div { min-width: 0; padding: 6px 9px; border-right: 1px solid var(--line); }
.summary-strip div:last-child { border-right: 0; }
.summary-strip dt { color: var(--muted); font-size: 11px; }
.summary-strip dd { margin: 1px 0 0; font-size: 14px; font-weight: 600; overflow-wrap: anywhere; }
.workflow-steps { display: grid; grid-template-columns: repeat(6, minmax(125px, 1fr)); gap: 8px; }
.workflow-steps a { display: grid; gap: 4px; min-height: 72px; padding: 10px; border: 1px solid var(--line); border-radius: 4px; background: var(--surface-alt); color: var(--text); text-decoration: none; }
.workflow-steps a:hover, .workflow-steps a:focus { border-color: var(--accent); background: var(--selection); }
.workflow-steps span { color: var(--muted); font-size: 11px; line-height: 1.35; }
@media (max-width: 1100px) { .workflow-steps { grid-template-columns: repeat(3, minmax(140px, 1fr)); } }
.split { display: grid; grid-template-columns: minmax(0, 1fr) 360px; gap: 14px; align-items: start; }
.metric, .detail-card { padding: 6px 9px; border-right: 1px solid var(--line); background: var(--panel); }
.metric strong { display: block; font-size: 14px; }
.metric span, .detail-card span { color: var(--muted); }
.table-wrap { min-width: 0; max-width: 100%; overflow: auto; border: 1px solid var(--line); border-radius: 0; background: var(--panel); }
table { width: 100%; border-collapse: collapse; min-width: 850px; }
th, td { border-bottom: 1px solid var(--line); padding: 8px 10px; text-align: left; vertical-align: top; }
th { color: var(--muted); font-weight: 700; background: var(--panel-2); position: sticky; top: 0; z-index: 1; }
.sort-button {
  border: 0;
  background: transparent;
  color: inherit;
  font: inherit;
  padding: 0;
  text-align: left;
}
.sort-button:hover, .sort-button:focus { color: var(--accent); text-decoration: underline; }
.sort-marker { color: var(--accent); margin-left: 4px; }
tr:last-child td { border-bottom: 0; }
tr.clickable { cursor: pointer; }
tr.clickable:hover { background: var(--panel-2); }
tr.selected td { background: var(--accent-soft); }
code, .json { font-family: Consolas, ui-monospace, monospace; font-size: 12px; }
.json { overflow: auto; background: var(--panel-2); border: 1px solid var(--line); border-radius: var(--radius-lg); padding: 12px; max-height: 520px; }
.api-reference-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.api-reference-grid > .panel { margin: 0; }
.api-route-path { font-family: Consolas, ui-monospace, monospace; font-size: 12px; overflow-wrap: anywhere; }
.method-badge { display: inline-block; min-width: 48px; padding: 2px 5px; border: 1px solid var(--line-strong); background: var(--panel-2); color: var(--text); font: 700 11px Consolas, ui-monospace, monospace; text-align: center; }
.method-badge.post, .method-badge.put, .method-badge.patch { border-color: #8c7400; background: #fff8cf; color: #5e4c00; }
.method-badge.delete { border-color: #a33; background: #fff0f0; color: #8b1f1f; }
.api-list { margin: 6px 0 0; padding-left: 20px; }
.api-list li { margin: 4px 0; }
.protocol-flow { display: grid; grid-template-columns: repeat(5, minmax(135px, 1fr)); gap: 8px; margin: 10px 0; }
.protocol-stage { position: relative; min-width: 0; border: 1px solid var(--line); border-top: 3px solid var(--accent); background: var(--panel-2); padding: 9px; }
.protocol-stage strong { display: block; margin-bottom: 4px; }
.protocol-stage span { color: var(--muted); font-size: 12px; line-height: 1.4; }
.evidence-key { display: flex; gap: 7px; flex-wrap: wrap; margin: 8px 0; }
.evidence-label { display: inline-block; border: 1px solid var(--line-strong); padding: 2px 6px; background: var(--panel-2); font-size: 11px; font-weight: 700; }
.evidence-label.observed { border-color: #3d7d45; color: #25652e; background: #f1fff2; }
.evidence-label.owned { border-color: #8c7400; color: #5e4c00; background: #fff8cf; }
.badge { display: inline-flex; align-items: center; gap: 5px; font-size: 12px; white-space: nowrap; }
.badge::before { content: ""; width: 7px; height: 7px; border: 1px solid currentColor; border-radius: 50%; background: transparent; }
.badge.ok { color: var(--ok); }
.badge.ok::before { background: var(--ok); }
.badge.warn { color: var(--warn); }
.badge.warn::before { background: var(--warn); }
.badge.bad { color: var(--bad); }
.badge.bad::before { background: var(--bad); }
.property-tabs { display: flex; gap: 0; border-bottom: 1px solid var(--line-strong); margin: 0 0 10px; }
.property-tabs button { min-height: 27px; border: 0; border-right: 1px solid var(--line); border-radius: 0; background: var(--panel-2); padding: 4px 12px; }
.property-tabs button.active { background: var(--panel); color: var(--accent); font-weight: 600; border-top: 2px solid var(--accent); margin-bottom: -1px; }
.property-page[hidden] { display: none; }
.audit-metadata { margin-top: 10px; border-top: 1px solid var(--line); padding-top: 7px; }
.audit-metadata summary { cursor: pointer; color: var(--muted); }
.audit-metadata .details-list { margin-top: 7px; }
.context-menu { position: fixed; z-index: 30; min-width: 190px; border: 1px solid #8a96a3; background: var(--panel); box-shadow: 2px 3px 8px rgb(0 0 0 / 20%); padding: 3px; }
.context-menu[hidden] { display: none; }
.context-menu button { display: block; width: 100%; border: 0; border-radius: 0; background: transparent; text-align: left; min-height: 25px; padding: 3px 22px 3px 8px; }
.context-menu button:hover, .context-menu button:focus { background: var(--accent); color: white; outline: 0; }
.context-menu hr { border: 0; border-top: 1px solid var(--line); margin: 3px; }
.status-bar { position: fixed; left: 0; right: 0; bottom: 0; z-index: 10; height: 23px; display: grid; grid-template-columns: 220px minmax(0, 1fr) auto; align-items: center; border-top: 1px solid var(--line-strong); background: var(--panel-2); color: var(--muted); font-size: 11px; }
.status-bar span { padding: 2px 8px; border-right: 1px solid var(--line); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.actions { display: flex; gap: 7px; flex-wrap: wrap; }
.muted { color: var(--muted); }
.selection { border-left: 4px solid var(--accent); }
.form-grid { display: grid; gap: 10px; }
.form-row { display: grid; gap: 4px; }
.definition-list { display: grid; gap: 7px; margin: 8px 0 12px; }
.definition-list div {
  display: grid;
  grid-template-columns: 150px minmax(0, 1fr);
  gap: 10px;
  align-items: baseline;
  border-bottom: 1px solid var(--line);
  padding-bottom: 6px;
}
.definition-list div:last-child { border-bottom: 0; padding-bottom: 0; }
.definition-list span { color: var(--muted); }
.definition-list strong { min-width: 0; overflow-wrap: anywhere; font-size: 13px; }
.chip-list { display: flex; gap: 6px; flex-wrap: wrap; margin: 8px 0 12px; }
.settings-shell { display: grid; grid-template-columns: 220px minmax(0, 1fr); gap: var(--space-3); align-items: start; }
.group-management-shell { display: grid; grid-template-columns: minmax(220px, 260px) minmax(0, 1fr); gap: 10px; align-items: start; min-width: 0; max-width: 100%; }
.group-tree-pane { padding: 7px; border-radius: 0; }
.group-tree { display: grid; gap: 0; margin-top: 6px; }
.group-tree a {
  display: grid;
  grid-template-columns: 16px minmax(0, 1fr) auto;
  gap: 6px;
  align-items: center;
  min-height: 25px;
  padding: 3px 5px;
  border: 1px solid transparent;
  color: var(--text);
  text-decoration: none;
}
.group-tree a:hover { background: var(--panel-2); }
.group-tree a.active { background: var(--accent-soft); border-color: #7aa7d9; }
.group-tree .tree-icon { transform: scale(.9); }
.group-tree-count { color: var(--muted); font-size: 12px; }
.group-work-area, .group-work-area > .panel, .group-members, .group-members .panel-title, .group-members .table-wrap { min-width: 0; max-width: 100%; }
.group-work-area { display: grid; gap: 10px; }
.group-command-bar { display: flex; gap: 7px; flex-wrap: wrap; align-items: center; }
.group-command-bar .spacer { flex: 1; }
.group-members table { min-width: 760px; }
.group-summary { grid-template-columns: repeat(5, minmax(0, 1fr)); }
.settings-nav {
  position: sticky;
  top: calc(var(--topbar-height) + 16px);
  display: grid;
  gap: 4px;
  border: 1px solid var(--line);
  border-radius: var(--radius-lg);
  background: var(--panel);
  padding: var(--space-2);
}
.settings-nav a {
  color: var(--text);
  text-decoration: none;
  border: 1px solid transparent;
  border-radius: var(--radius);
  padding: 7px 9px;
}
.settings-nav a:hover, .settings-nav a:focus { border-color: var(--accent); background: var(--accent-soft); }
.settings-content { min-width: 0; }
.category-tools {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 6px;
  margin: 8px 0;
}
.category-tools > * { min-width: 0; width: 100%; }
.category-list { display: grid; gap: 0; max-height: 460px; overflow: auto; border: 1px solid var(--line); background: var(--panel); }
.category-header, .category-item {
  display: grid;
  grid-template-columns: 20px minmax(260px, 1fr) minmax(160px, 220px) 82px;
  gap: 5px;
  align-items: center;
  min-width: 600px;
}
.category-header { position: sticky; top: 0; z-index: 1; min-height: 27px; padding: 3px 7px; border-bottom: 1px solid var(--line-strong); background: var(--panel-2); color: var(--muted); font-size: 12px; font-weight: 600; }
.category-item {
  min-height: 27px;
  border: 0;
  border-bottom: 1px solid var(--line);
  border-radius: 0;
  padding: 3px 7px;
  background: var(--panel);
}
.category-item:hover { background: var(--accent-soft); }
.category-item.child .category-name { padding-left: 20px; }
.category-name { overflow-wrap: anywhere; }
.category-meta { color: var(--muted); font-size: 12px; }
.category-count { color: var(--text); text-align: right; font-variant-numeric: tabular-nums; }
.category-empty { display: none; color: var(--muted); margin: 8px 0 0; }
.category-empty.visible { display: block; }
.choice-panel { min-width: 0; border: 0; border-radius: 0; padding: 0; background: transparent; }
.choice-panel h3 { margin-bottom: 8px; }
.options-product-grid { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 12px; }
.options-product-grid .all-products { grid-column: 1 / -1; }
.choice-panel[hidden], .options-product-grid[hidden], .actions[hidden], #selected-language-list[hidden], #options-result[hidden] { display: none !important; }
.updates-workbench { display: grid; grid-template-columns: minmax(0, 1fr) 320px; gap: 10px; align-items: start; }
.update-grid-panel, .update-grid-panel .table-wrap { min-width: 0; max-width: 100%; }
.update-download-pane { position: sticky; top: calc(var(--topbar-height) + 12px); }
.result-box { margin-top: 10px; }
.directory-shell { display: grid; grid-template-columns: minmax(520px, 1fr) 390px; gap: 10px; align-items: start; }
.tree-panel {
  max-height: 760px;
  overflow: auto;
  border-radius: 0;
  padding: 8px;
}
.tree-panel .panel-title { margin-bottom: 4px; }
.tree-panel .toolbar { margin-top: 6px; }
.tree-list { display: grid; gap: 0; margin-top: 6px; overflow: auto; padding: 2px 0 8px; font-size: 13px; }
.tree-node {
  display: grid;
  grid-template-columns: minmax(330px, 1fr) 118px 92px;
  column-gap: 8px;
  align-items: center;
  border: 1px solid transparent;
  border-radius: 0;
  padding: 1px 4px 1px 0;
  min-height: 22px;
  min-width: 570px;
  width: 100%;
  position: relative;
}
.tree-node:hover { background: #f3f6fb; }
.tree-node.filtered-out { display: none; }
.tree-node.selected { background: #dbeafe; border-color: #99c2f1; }
.tree-node.focused, .tree-node:focus { background: #e8f1fb; border-color: #7aa7d9; outline: 1px dotted #1f2937; outline-offset: -2px; }
.tree-node.branch { font-weight: 400; }
.tree-node.level-0.branch { font-weight: 700; }
.tree-object {
  display: flex;
  align-items: center;
  gap: 3px;
  min-width: 0;
}
.tree-guides {
  align-self: stretch;
  display: flex;
  flex: none;
  min-height: 20px;
  pointer-events: none;
}
.tree-guide {
  position: relative;
  flex: 0 0 18px;
  width: 18px;
  min-height: 100%;
}
.tree-guide.continue::before,
.tree-guide.elbow::before {
  content: "";
  position: absolute;
  left: 8px;
  top: 0;
  bottom: 0;
  border-left: 1px solid #b8c2d1;
}
.tree-guide.elbow:not(.continue)::before { bottom: 50%; }
.tree-guide.elbow::after {
  content: "";
  position: absolute;
  left: 8px;
  right: 0;
  top: 50%;
  border-top: 1px solid #b8c2d1;
}
.tree-toggle {
  width: 14px;
  height: 18px;
  border: 0;
  background: transparent;
  padding: 0;
  text-align: center;
  font-size: 11px;
  line-height: 18px;
  color: #374151;
  z-index: 1;
  min-height: 18px;
}
.tree-toggle:hover, .tree-toggle:focus { background: transparent; color: #000; text-decoration: none; }
.tree-toggle-spacer { width: 14px; height: 18px; }
.tree-node input[type="checkbox"] {
  flex: 0 0 13px;
  width: 13px;
  height: 13px;
  min-height: 13px;
  margin: 0;
  padding: 0;
}
.tree-icon {
  position: relative;
  display: inline-block;
  flex: 0 0 16px;
  width: 16px;
  height: 16px;
  z-index: 1;
}
.tree-icon.domain::before {
  content: "";
  position: absolute;
  inset: 1px 2px;
  border: 1px solid #315d9a;
  border-radius: 50%;
  background:
    linear-gradient(to bottom, transparent 46%, #315d9a 46%, #315d9a 54%, transparent 54%),
    linear-gradient(to right, transparent 46%, #315d9a 46%, #315d9a 54%, transparent 54%),
    #dbeafe;
  box-shadow: inset 3px 0 0 rgba(49,93,154,.14), inset -3px 0 0 rgba(49,93,154,.14);
}
.tree-icon.ou::before, .tree-icon.container::before {
  content: "";
  position: absolute;
  left: 1px;
  top: 3px;
  width: 14px;
  height: 11px;
  border: 1px solid #b7791f;
  border-radius: 1px;
  background: #f8d775;
  clip-path: polygon(0 25%, 28% 25%, 34% 0, 68% 0, 75% 25%, 100% 25%, 100% 100%, 0 100%);
}
.tree-icon.container::after {
  content: "";
  position: absolute;
  left: 2px;
  right: 2px;
  top: 7px;
  border-top: 1px solid rgba(255,255,255,.75);
}
.tree-icon.ou::after {
  content: "";
  position: absolute;
  right: 0;
  bottom: 0;
  width: 6px;
  height: 6px;
  border: 1px solid #315d9a;
  background: linear-gradient(90deg, #dbeafe 45%, #315d9a 45%, #315d9a 55%, #dbeafe 55%);
  box-shadow: 0 0 0 1px #fff;
}
.tree-icon.computer::before, .tree-icon.workstation::before, .tree-icon.server::before, .tree-icon.domain-controller::before {
  content: "";
  position: absolute;
  left: 2px;
  top: 2px;
  width: 12px;
  height: 9px;
  border: 1px solid #64748b;
  border-radius: 1px;
  background: linear-gradient(#f1f5f9, #cbd5e1);
}
.tree-icon.workstation::before { border-color: #315d9a; background: linear-gradient(#dbeafe, #93c5fd); }
.tree-icon.computer::after, .tree-icon.workstation::after, .tree-icon.server::after, .tree-icon.domain-controller::after {
  content: "";
  position: absolute;
  left: 6px;
  top: 12px;
  width: 5px;
  height: 3px;
  border-top: 2px solid #64748b;
  border-bottom: 1px solid #64748b;
}
.tree-icon.server::before, .tree-icon.domain-controller::before {
  width: 9px;
  height: 13px;
  left: 4px;
  top: 1px;
  background: linear-gradient(#e2e8f0, #94a3b8);
}
.tree-icon.server::after {
  left: 6px;
  top: 4px;
  width: 5px;
  height: 1px;
  border-top: 1px solid #475569;
  border-bottom: 3px double #475569;
}
.tree-icon.domain-controller::before { border-color: #315d9a; background: linear-gradient(#dbeafe, #94a3b8); }
.tree-icon.domain-controller::after {
  left: 9px;
  top: 8px;
  width: 6px;
  height: 7px;
  border: 0;
  background: #315d9a;
  clip-path: polygon(50% 0, 100% 18%, 88% 72%, 50% 100%, 12% 72%, 0 18%);
  box-shadow: none;
}
.tree-node.offline .tree-icon::before, .tree-node.unreachable .tree-icon::before { border-color: var(--bad); filter: grayscale(.75); opacity: .72; }
.tree-name { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-weight: 400; }
.tree-column {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  color: #4b5563;
  font-size: 12px;
  font-weight: 400;
  padding-left: 4px;
}
.tree-count { color: var(--muted); }
.tree-status { display: flex; align-items: center; gap: 5px; }
.tree-state-indicator {
  position: relative;
  flex: 0 0 7px;
  width: 7px;
  height: 7px;
  border: 1px solid #6b7280;
  border-radius: 50%;
  background: #f3f4f6;
}
.tree-status.online .tree-state-indicator { border-color: #107c10; background: #107c10; }
.tree-status.offline, .tree-status.unreachable { color: var(--bad); }
.tree-status.offline .tree-state-indicator, .tree-status.unreachable .tree-state-indicator { border-color: var(--bad); background: var(--bad); }
.tree-status.disabled { color: #6b7280; }
.tree-status.disabled .tree-state-indicator { border-radius: 1px; background: #d1d5db; }
.tree-status.disabled .tree-state-indicator::after {
  content: "";
  position: absolute;
  left: -1px;
  top: 2px;
  width: 7px;
  border-top: 1px solid #4b5563;
  transform: rotate(-45deg);
}
.tree-node.offline .tree-name, .tree-node.unreachable .tree-name { color: #8b1e1e; }
.tree-node.disabled .tree-name { color: #6b7280; }
.tree-node.disabled .tree-icon { filter: grayscale(1); opacity: .55; }
.selected-list { display: grid; gap: 0; max-height: 220px; overflow: auto; margin-top: 8px; border-top: 1px solid var(--line); }
.selected-item {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  gap: 8px;
  align-items: center;
  border-bottom: 1px solid var(--line);
  padding: 5px 2px;
}
.deployment-methods {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 0;
  margin: 0;
  padding: 0;
  border: 1px solid var(--line-strong);
}
.deployment-methods legend {
  padding: 0 0 4px;
  color: var(--muted);
  font-size: 12px;
}
.deployment-method-option {
  position: relative;
  display: flex;
  align-items: center;
  gap: 6px;
  min-height: 32px;
  padding: 5px 8px;
  background: var(--panel);
  cursor: pointer;
}
.deployment-method-option + .deployment-method-option { border-left: 1px solid var(--line-strong); }
.deployment-method-option:has(input:checked) { background: var(--accent-soft); box-shadow: inset 0 -2px 0 var(--accent); }
.deployment-method-option input { min-height: auto; margin: 0; }
.deployment-method-fields { display: grid; gap: 8px; }
.deployment-method-fields[hidden] { display: none; }
.deployment-summary {
  display: grid;
  grid-template-columns: 140px minmax(0, 1fr);
  gap: 4px 8px;
  margin: 0;
  padding: 7px 0;
  border-top: 1px solid var(--line);
  border-bottom: 1px solid var(--line);
}
.deployment-summary dt { color: var(--muted); }
.deployment-summary dd { margin: 0; overflow-wrap: anywhere; }
.deployment-command-bar {
  display: flex;
  justify-content: flex-end;
  gap: 7px;
  padding-top: 2px;
}
.deployment-job-summary { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin: 8px 0 4px; }
.deployment-job-summary > span:last-child { color: var(--muted); margin-left: auto; }
.deployment-state { display: inline-flex; align-items: center; gap: 5px; text-transform: capitalize; white-space: nowrap; }
.deployment-state > span { width: 7px; height: 7px; border: 1px solid currentColor; border-radius: 50%; background: currentColor; }
.deployment-state.ok { color: var(--ok); }
.deployment-state.warn { color: var(--warn); }
.deployment-state.bad { color: var(--bad); }
.compact-status { display: inline-flex; align-items: center; gap: 5px; white-space: nowrap; }
.compact-status > span { width: 7px; height: 7px; border: 1px solid #6b7280; border-radius: 50%; background: transparent; }
.compact-status.ok { color: var(--ok); }
.compact-status.ok > span { border-color: var(--ok); background: var(--ok); }
.compact-status.warn { color: var(--warn); }
.compact-status.warn > span { border-color: var(--warn); background: var(--warn); }
.compact-status.bad { color: var(--bad); }
.compact-status.bad > span { border-color: var(--bad); background: var(--bad); }
.compact-list { margin: 4px 0 10px; padding-left: 20px; line-height: 1.5; }
.deployment-progress { display: block; width: 100%; height: 12px; margin: 4px 0 8px; accent-color: var(--accent); }
.deployment-results table { min-width: 720px; font-size: 12px; }
.deployment-results th, .deployment-results td { padding: 5px 7px; }
.deployment-output { max-width: 420px; max-height: 180px; overflow: auto; margin: 4px 0 0; padding: 6px; background: var(--panel-2); border: 1px solid var(--line); white-space: pre-wrap; }
.selection-bar {
  display: flex;
  gap: 8px;
  align-items: center;
  justify-content: space-between;
  border: 1px solid var(--line);
  border-radius: var(--radius-lg);
  background: var(--panel-2);
  padding: 8px;
  margin-top: 10px;
}
.save-bar {
  position: sticky;
  bottom: var(--space-3);
  z-index: 3;
  display: flex;
  gap: var(--space-2);
  align-items: center;
  justify-content: space-between;
  border: 1px solid var(--line-strong);
  border-left: 4px solid var(--accent);
  border-radius: var(--radius-lg);
  background: var(--panel);
  box-shadow: var(--shadow);
  padding: 10px 12px;
}
.save-bar[hidden] { display: none; }
.save-bar strong { display: block; }
.save-bar span { color: var(--muted); }
.details-pane { position: sticky; top: calc(var(--topbar-height) + 16px); display: grid; gap: 10px; }
.details-list { display: grid; grid-template-columns: 140px minmax(0, 1fr); gap: 6px 10px; }
.details-list dt { color: var(--muted); }
.details-list dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
.scope-list { display: grid; gap: 8px; }
.scope-card { border: 1px solid var(--line); border-radius: var(--radius-lg); padding: 10px; background: var(--panel); }
.scope-list { display: grid; gap: 8px; }
.scope-card { border-radius: 0; padding: 8px 10px; box-shadow: none; }
.scope-card .details-list { margin: 6px 0; }
.dialog .actions { justify-content: flex-end; }
.inline-list { display: flex; gap: 5px; flex-wrap: wrap; }
.plain-values span:not(:last-child)::after { content: ","; color: var(--muted); }
@media (max-width: 1180px) {
  :root { --rail-width: 196px; }
  .content { padding: var(--space-3); }
  table { min-width: 760px; }
  .directory-shell { grid-template-columns: minmax(0, 1fr) 360px; }
}
@media (max-width: 980px) {
  .layout, .split, .directory-shell, .settings-shell, .group-management-shell, .updates-workbench, .api-reference-grid, .protocol-flow { grid-template-columns: 1fr; }
  .options-product-grid { grid-template-columns: 1fr; }
  .options-product-grid .all-products { grid-column: auto; }
  .rail { position: static; height: auto; border-right: 0; border-bottom: 1px solid var(--line); }
  .rail a { display: inline-flex; width: auto; }
  .nav-group { min-width: max-content; }
  .nav-group > a { padding-left: 7px; }
  .settings-nav { position: static; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); }
  .token-form { grid-template-columns: 1fr; }
  .category-tools { grid-template-columns: 1fr; }
  .details-pane { position: static; }
  .update-download-pane { position: static; }
  .topbar { align-items: flex-start; }
  .top-actions { justify-content: flex-end; flex-wrap: wrap; }
}
@media (max-width: 680px) {
  .topbar { display: grid; gap: var(--space-2); padding: var(--space-3); }
  .top-actions { justify-content: flex-start; }
  .rail { white-space: nowrap; overflow-x: auto; }
  .content { padding: var(--space-2); }
  .page-head, .panel-title, .selection-bar { align-items: flex-start; }
  .workflow-wizard { left: 8px; right: 8px; bottom: 31px; width: auto; max-height: calc(100vh - 48px); }
  .toolbar input, .toolbar select, .toolbar button, .command-bar button, .command-bar a { width: 100%; }
  table { min-width: 700px; }
  .group-summary { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .administrator-wizard-steps { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .object-picker-row { grid-template-columns: 1fr; }
  .object-picker-row > button { width: 100%; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { scroll-behavior: auto !important; transition-duration: 0.01ms !important; animation-duration: 0.01ms !important; animation-iteration-count: 1 !important; }
  /* Keep essential progress feedback while replacing spatial movement with a gentle pulse. */
  .page-loading-dots span { animation-duration: 1.2s !important; animation-iteration-count: infinite !important; }
  .loading-semicircle-outer { animation-duration: 1.15s !important; animation-iteration-count: infinite !important; }
  .loading-semicircle-inner { animation-duration: .82s !important; animation-iteration-count: infinite !important; }
  .loading-square-dance span {
    animation-name: loading-square-pulse !important;
    animation-duration: 1.8s !important;
    animation-iteration-count: infinite !important;
  }
  .loading-square-dance span:nth-child(1) { transform: translate(0, 0) !important; }
  .loading-square-dance span:nth-child(2) { transform: translate(34px, 0) !important; }
  .loading-square-dance span:nth-child(3) { transform: translate(34px, 34px) !important; }
  .loading-square-dance span:nth-child(4) { transform: translate(0, 34px) !important; }
  .loading-sliding-tiles { width: 64px; }
  .loading-sliding-tiles span {
    animation-name: loading-square-pulse !important;
    animation-duration: 1.8s !important;
    animation-iteration-count: infinite !important;
  }
  .loading-sliding-tiles span:nth-child(1) { transform: translate(0, 0) !important; }
  .loading-sliding-tiles span:nth-child(2) { transform: translate(34px, 0) !important; }
  .loading-sliding-tiles span:nth-child(3) { transform: translate(34px, 34px) !important; }
  .loading-sliding-tiles span:nth-child(4) { transform: translate(0, 34px) !important; }
  .loading-progress-tiles span { animation-duration: 1.8s !important; animation-iteration-count: infinite !important; }
}
"""
    return Response(
        body=body.encode("utf-8"),
        headers={"Content-Type": "text/css; charset=utf-8", "Cache-Control": "no-store"},
    )


def ui_app_js(ctx: RequestContext) -> Response:
    body = r"""
const workflowSteps = [
  { title: "Synchronize", href: "/ui/synchronizations", topic: "synchronization", description: "Confirm products, classifications, languages, source, and schedule, then synchronize Microsoft Update metadata.", check: "Continue after the synchronization job completes without errors." },
  { title: "Evaluate", href: "/ui/computers", topic: "windows-clients", description: "Review reporting computers, operating-system inventory, last contact, and Needed, Installed, Failed, Pending Reboot, or No Status results.", check: "Resolve missing or stale client reports before selecting deployment updates." },
  { title: "Organize", href: "/ui/computer-groups", topic: "computer-groups", description: "Place computers into deployment rings and review inherited approvals before changing membership.", check: "Confirm the target group, member count, parent, and Same as Parent behavior." },
  { title: "Approve", href: "/ui/updates?applicability=needed&max_download_gb=50", topic: "approvals", description: "Filter to client-applicable updates, select explicit rows, choose the target computer group, preview, and approve with a hard 50 GB server-download ceiling.", check: "Verify the exact update × computer-group assignments, deadline, and download ceiling before approval." },
  { title: "Deliver", href: "/ui/content?max_download_gb=50", topic: "update-content", description: "Monitor approved content under the 50 GB ceiling and verify local files, or confirm Microsoft Update delivery according to the configured mode.", check: "The ceiling is a maximum, not a target; do not promote until required content reports Ready." },
  { title: "Report", href: "/ui/reports", topic: "monitoring-reports", description: "Validate deployment results, compliance, failures, pending restarts, and computers with No Status.", check: "Export evidence and close the change only after the target group meets its success criteria." },
];

const storedWorkflowStep = Number(sessionStorage.getItem("wsusWorkflowStep") || 0);
const state = {
  token: sessionStorage.getItem("wsusResearchAdminToken") || localStorage.getItem("wsusResearchAdminToken") || "",
  initialSetup: { required: false, available: false },
  route: "overview",
  selectedUpdates: new Set(),
  downloadOverrides: new Map(),
  selectedGroups: new Set(),
  selectedDirectoryComputers: new Set(),
  expandedDirectoryNodes: new Set(),
  directoryExpansionInitialized: false,
  focusedDirectoryNodeKey: "",
  lastDirectorySelectionKey: "",
  directoryNodes: new Map(),
  directoryChildren: new Map(),
  directoryLoadedParents: new Set(),
  directoryRootIds: [],
  directoryLoadingNodes: new Set(),
  deploymentPreviewKey: "",
  deploymentPreview: null,
  approvalPreviewKey: "",
  deploymentPollToken: 0,
  routeGeneration: 0,
  routeAbortController: null,
  routeTimers: new Set(),
  workflowWizardActive: sessionStorage.getItem("wsusWorkflowActive") === "true",
  workflowWizardStep: Number.isInteger(storedWorkflowStep) ? Math.max(0, Math.min(workflowSteps.length - 1, storedWorkflowStep)) : 0,
  last: {},
};

const $ = (id) => document.getElementById(id);
const view = $("view");
const statusBox = $("status");
const toastRegion = $("toasts");
const tokenInput = $("token");
const rememberToken = $("remember-token");
const connectionPanel = $("connection-panel");
const initialSetupMethod = $("initial-setup-method");
const connectionState = $("connection-state");
const contextMenu = $("context-menu");
const dialogBackdrop = $("dialog-backdrop");
const dialogForm = $("dialog-form");
const pageLoading = $("page-loading");
const appearancePanel = $("appearance-panel");
const workflowWizard = $("workflow-wizard");
const loadingAnimationStorageKey = "wsusLoadingAnimation";
const loadingAnimations = new Set(["square-dance", "sliding-tiles", "rings", "progress-tiles"]);
let activeDialog = null;
let dialogReturnFocus = null;
let loadingPreviewTimer = null;
new MutationObserver(() => enhanceAccessibility()).observe(view, { childList: true, subtree: true });
tokenInput.value = state.token;
rememberToken.checked = Boolean(localStorage.getItem("wsusResearchAdminToken"));
applyLoadingAnimation(localStorage.getItem(loadingAnimationStorageKey) || "square-dance", false);
updateConnectionState();
renderWorkflowWizard();

function applyLoadingAnimation(value, persist = true) {
  const animation = loadingAnimations.has(value) ? value : "square-dance";
  document.body.dataset.loadingAnimation = animation;
  appearancePanel.querySelectorAll('input[name="loading_animation"]').forEach((input) => { input.checked = input.value === animation; });
  if (persist) localStorage.setItem(loadingAnimationStorageKey, animation);
  return animation;
}

function toggleAppearancePanel(show) {
  appearancePanel.hidden = !show;
  $("appearance-toggle").setAttribute("aria-expanded", show ? "true" : "false");
  if (show) {
    toggleConnectionPanel(false);
    appearancePanel.querySelector('input[name="loading_animation"]:checked')?.focus();
  }
}

function previewLoadingAnimation() {
  window.clearTimeout(loadingPreviewTimer);
  toggleAppearancePanel(false);
  showPageLoading();
  loadingPreviewTimer = window.setTimeout(() => hidePageLoading(), 2600);
}

function showPageLoading() {
  pageLoading.hidden = false;
  document.body.classList.add("is-page-loading");
  document.body.setAttribute("aria-busy", "true");
}

function hidePageLoading() {
  pageLoading.hidden = true;
  document.body.classList.remove("is-page-loading");
  document.body.setAttribute("aria-busy", "false");
}

function persistWorkflowWizard() {
  sessionStorage.setItem("wsusWorkflowActive", state.workflowWizardActive ? "true" : "false");
  sessionStorage.setItem("wsusWorkflowStep", String(state.workflowWizardStep));
}

function renderWorkflowWizard() {
  workflowWizard.hidden = !state.workflowWizardActive;
  $("workflow-toggle").setAttribute("aria-expanded", state.workflowWizardActive ? "true" : "false");
  $("workflow-toggle").textContent = state.workflowWizardActive ? `Workflow ${state.workflowWizardStep + 1}/${workflowSteps.length}` : "Workflow";
  if (!state.workflowWizardActive) return;
  const step = workflowSteps[state.workflowWizardStep];
  $("workflow-wizard-progress").textContent = `Step ${state.workflowWizardStep + 1} of ${workflowSteps.length}`;
  $("workflow-wizard-step-title").textContent = `${state.workflowWizardStep + 1}. ${step.title}`;
  $("workflow-wizard-description").textContent = step.description;
  $("workflow-wizard-check").textContent = step.check;
  $("workflow-wizard-help").href = `/ui/help?topic=${encodeURIComponent(step.topic)}`;
  $("workflow-wizard-help").setAttribute("aria-label", `Open help for ${step.title}`);
  $("workflow-wizard-back").disabled = state.workflowWizardStep === 0;
  $("workflow-wizard-next").textContent = state.workflowWizardStep === workflowSteps.length - 1 ? "Finish" : "Next";
  $("workflow-wizard-open").textContent = `Open ${step.title}`;
  $("workflow-wizard-steps").innerHTML = workflowSteps.map((item, index) => `
    <li><button type="button" data-wizard-step="${index}" data-state="${index < state.workflowWizardStep ? "complete" : index === state.workflowWizardStep ? "current" : "pending"}" ${index === state.workflowWizardStep ? 'aria-current="step"' : ""} aria-label="Step ${index + 1}: ${escapeHtml(item.title)}">${index + 1}</button></li>
  `).join("");
}

function openWorkflowWizard(step = state.workflowWizardStep) {
  state.workflowWizardStep = Math.max(0, Math.min(workflowSteps.length - 1, Number(step) || 0));
  state.workflowWizardActive = true;
  persistWorkflowWizard();
  renderWorkflowWizard();
  $("workflow-wizard-step-title").focus?.();
}

function closeWorkflowWizard() {
  state.workflowWizardActive = false;
  persistWorkflowWizard();
  renderWorkflowWizard();
}

function selectWorkflowStep(index, navigateToStep = true) {
  state.workflowWizardStep = Math.max(0, Math.min(workflowSteps.length - 1, index));
  persistWorkflowWizard();
  renderWorkflowWizard();
  if (navigateToStep) navigate(workflowSteps[state.workflowWizardStep].href);
}

$("workflow-wizard-close").addEventListener("click", closeWorkflowWizard);
$("workflow-toggle").addEventListener("click", () => state.workflowWizardActive ? closeWorkflowWizard() : openWorkflowWizard());
$("appearance-toggle").addEventListener("click", () => toggleAppearancePanel(appearancePanel.hidden));
$("appearance-close").addEventListener("click", () => toggleAppearancePanel(false));
$("appearance-preview").addEventListener("click", previewLoadingAnimation);
$("appearance-default").addEventListener("click", () => applyLoadingAnimation("square-dance"));
appearancePanel.querySelectorAll('input[name="loading_animation"]').forEach((input) => {
  input.addEventListener("change", () => applyLoadingAnimation(input.value));
});
$("workflow-wizard-back").addEventListener("click", () => selectWorkflowStep(state.workflowWizardStep - 1));
$("workflow-wizard-open").addEventListener("click", () => navigate(workflowSteps[state.workflowWizardStep].href));
$("workflow-wizard-next").addEventListener("click", () => {
  if (state.workflowWizardStep === workflowSteps.length - 1) {
    closeWorkflowWizard();
    showToast("Guided update workflow completed.", "ok");
    return;
  }
  selectWorkflowStep(state.workflowWizardStep + 1);
});
$("workflow-wizard-steps").addEventListener("click", (event) => {
  const button = event.target.closest("[data-wizard-step]");
  if (button) selectWorkflowStep(Number(button.dataset.wizardStep));
});

class ApiError extends Error {
  constructor(message, status, payload = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.payload = payload;
  }
}

const routes = {
  "/ui/": "overview",
  "/ui/computers": "computers",
  "/ui/directory": "directory",
  "/ui/computer-groups": "computer-groups",
  "/ui/hosts": "computers",
  "/ui/groups": "computer-groups",
  "/ui/updates": "updates",
  "/ui/content": "content",
  "/ui/options": "options",
  "/ui/approvals": "approvals",
  "/ui/automatic-approvals": "automatic-approvals",
  "/ui/synchronizations": "synchronizations",
  "/ui/reports": "reports",
  "/ui/compliance": "reports",
  "/ui/jobs": "jobs",
  "/ui/help": "help",
  "/ui/troubleshooting": "troubleshooting",
  "/ui/administration": "administration",
  "/ui/advanced-diagnostics": "advanced-diagnostics",
  "/ui/protocol": "advanced-diagnostics",
  "/ui/captures": "advanced-diagnostics",
  "/ui/audit": "administration",
  "/ui/system": "administration",
};

document.addEventListener("click", (event) => {
  const link = event.target.closest("a[href^='/ui']");
  if (!link) return;
  event.preventDefault();
  navigate(link.getAttribute("href"));
});

$("token-form").addEventListener("submit", (event) => {
  event.preventDefault();
  state.token = tokenInput.value.trim();
  sessionStorage.setItem("wsusResearchAdminToken", state.token);
  if (rememberToken.checked) localStorage.setItem("wsusResearchAdminToken", state.token);
  else localStorage.removeItem("wsusResearchAdminToken");
  toggleConnectionPanel(false);
  updateConnectionState();
  renderCurrent();
});

$("initial-setup-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const submit = form.querySelector('button[type="submit"]');
  const payload = Object.fromEntries(new FormData(form).entries());
  if (payload.password !== payload.password_confirm) {
    setStatus("The administrator passwords do not match.", "bad");
    form.querySelector('input[name="password_confirm"]').value = "";
    return;
  }
  delete payload.password_confirm;
  submit.disabled = true;
  try {
    const response = await fetch("/ui-api/v1/auth/initial-setup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      cache: "no-store",
    });
    const result = await response.json();
    if (!response.ok) throw new ApiError(result.error || "Initial administrator setup failed", response.status, result);
    state.token = result.access_token || "";
    state.initialSetup = { required: false, available: false };
    sessionStorage.setItem("wsusResearchAdminToken", state.token);
    localStorage.removeItem("wsusResearchAdminToken");
    rememberToken.checked = false;
    tokenInput.value = "";
    initialSetupMethod.hidden = true;
    form.reset();
    $("account-link").textContent = result.principal?.display_name || result.principal?.subject || "Administrator";
    toggleConnectionPanel(false);
    updateConnectionState();
    setStatus("Initial administrator created. Remove the one-time setup token from the server configuration.", "ok");
    await renderCurrent();
  } catch (error) {
    form.querySelector('input[name="setup_token"]').value = "";
    form.querySelector('input[name="password"]').value = "";
    form.querySelector('input[name="password_confirm"]').value = "";
    setStatus(error.message || "Initial administrator setup failed.", "bad");
  } finally {
    submit.disabled = false;
  }
});

$("ad-login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const submit = form.querySelector('button[type="submit"]');
  const payload = Object.fromEntries(new FormData(form).entries());
  submit.disabled = true;
  try {
    const response = await fetch("/ui-api/v1/auth/ad/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      cache: "no-store",
    });
    const result = await response.json();
    if (!response.ok) throw new ApiError(result.error || "Active Directory sign-in failed", response.status, result);
    state.token = result.access_token || "";
    sessionStorage.setItem("wsusResearchAdminToken", state.token);
    localStorage.removeItem("wsusResearchAdminToken");
    rememberToken.checked = false;
    tokenInput.value = "";
    form.reset();
    $("account-link").textContent = result.principal?.display_name || result.principal?.subject || "Administrator";
    toggleConnectionPanel(false);
    updateConnectionState();
    await renderCurrent();
  } catch (error) {
    form.querySelector('input[name="password"]').value = "";
    setStatus(error.message || "Active Directory sign-in failed.", "bad");
  } finally {
    submit.disabled = false;
  }
});

$("local-login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const submit = form.querySelector('button[type="submit"]');
  const payload = Object.fromEntries(new FormData(form).entries());
  submit.disabled = true;
  try {
    const response = await fetch("/ui-api/v1/auth/local/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      cache: "no-store",
    });
    const result = await response.json();
    if (!response.ok) throw new ApiError(result.error || "Local administrator sign-in failed", response.status, result);
    state.token = result.access_token || "";
    sessionStorage.setItem("wsusResearchAdminToken", state.token);
    localStorage.removeItem("wsusResearchAdminToken");
    rememberToken.checked = false;
    tokenInput.value = "";
    form.reset();
    $("account-link").textContent = result.principal?.display_name || result.principal?.subject || "Administrator";
    toggleConnectionPanel(false);
    updateConnectionState();
    await renderCurrent();
  } catch (error) {
    form.querySelector('input[name="password"]').value = "";
    setStatus(error.message || "Local administrator sign-in failed.", "bad");
  } finally {
    submit.disabled = false;
  }
});

$("forget-token").addEventListener("click", () => {
  state.token = "";
  tokenInput.value = "";
  rememberToken.checked = false;
  sessionStorage.removeItem("wsusResearchAdminToken");
  localStorage.removeItem("wsusResearchAdminToken");
  updateConnectionState();
  toggleConnectionPanel(true);
  setStatus("Token forgotten. Paste the admin bearer token to load data.", "bad");
});

$("refresh").addEventListener("click", () => renderCurrent());
$("connect-toggle").addEventListener("click", () => toggleConnectionPanel(connectionPanel.hidden));
$("connection-close").addEventListener("click", () => toggleConnectionPanel(false));

function toggleConnectionPanel(show) {
  if (show && appearancePanel) {
    appearancePanel.hidden = true;
    $("appearance-toggle").setAttribute("aria-expanded", "false");
  }
  connectionPanel.hidden = !show;
  $("connect-toggle").setAttribute("aria-expanded", show ? "true" : "false");
  if (show) {
    const setupToken = initialSetupMethod.querySelector('input[name="setup_token"]');
    if (state.initialSetup.required && setupToken) setupToken.focus();
    else tokenInput.focus();
  }
}

function updateConnectionState(kind = "") {
  const connected = Boolean(state.token);
  connectionState.textContent = connected ? "Connected" : "Disconnected";
  connectionState.className = `connection-chip ${kind || (connected ? "ok" : "bad")}`;
  $("status-connection").textContent = connected ? "Connected" : "Disconnected";
}

function updateShellStatus() {
  $("status-route").textContent = routeLabel(state.route);
  const selected = state.selectedDirectoryComputers.size || state.selectedUpdates.size || state.selectedGroups.size;
  $("status-selection").textContent = selected ? `${selected} object${selected === 1 ? "" : "s"} selected` : "No objects selected";
}

function setBackgroundActivity(jobs = []) {
  const active = (jobs || []).filter((job) => ["queued", "running", "active"].includes(String(job.state || "").toLowerCase())).length;
  const link = $("background-activity");
  link.textContent = active ? `Jobs: ${active} active` : "Jobs: idle";
  link.classList.toggle("active-operation", active > 0);
}

function closeContextMenu() {
  contextMenu.hidden = true;
  contextMenu.innerHTML = "";
}

function openContextMenu(target, x, y) {
  const href = target.dataset.href || "";
  const label = target.querySelector(".tree-name")?.textContent?.trim() || target.cells?.[0]?.textContent?.trim() || "selected object";
  contextMenu.innerHTML = `${href ? '<button type="button" role="menuitem" data-context-action="open">Open</button>' : ""}<button type="button" role="menuitem" data-context-action="properties">Properties</button><hr><button type="button" role="menuitem" data-context-action="copy">Copy name</button><button type="button" role="menuitem" data-context-action="refresh">Refresh</button>`;
  contextMenu.dataset.href = href;
  contextMenu.dataset.label = label;
  contextMenu.dataset.treeKey = target.dataset.treeNodeKey || "";
  contextMenu.hidden = false;
  const width = 200;
  const height = contextMenu.offsetHeight || 120;
  contextMenu.style.left = `${Math.max(4, Math.min(x, window.innerWidth - width - 4))}px`;
  contextMenu.style.top = `${Math.max(4, Math.min(y, window.innerHeight - height - 28))}px`;
  contextMenu.querySelector("button")?.focus();
}

document.addEventListener("contextmenu", (event) => {
  const target = event.target.closest("tr[data-href], .tree-node");
  if (!target) return;
  event.preventDefault();
  openContextMenu(target, event.clientX, event.clientY);
});
contextMenu.addEventListener("click", async (event) => {
  const action = event.target.closest("[data-context-action]")?.dataset.contextAction;
  if (!action) return;
  const href = contextMenu.dataset.href;
  const label = contextMenu.dataset.label;
  const treeKey = contextMenu.dataset.treeKey;
  closeContextMenu();
  if (action === "open" && href) navigate(href);
  if (action === "properties") {
    if (href) navigate(href);
    else view.querySelector(`[data-tree-node-key="${CSS.escape(treeKey)}"]`)?.click();
  }
  if (action === "copy") {
    await navigator.clipboard.writeText(label);
    showToast(`Copied ${label}.`, "ok");
  }
  if (action === "refresh") renderCurrent();
});
document.addEventListener("pointerdown", (event) => { if (!contextMenu.hidden && !event.target.closest("#context-menu")) closeContextMenu(); });

function openDialog({ title, message, confirmLabel = "Apply", fields = "", wide = false }) {
  dialogReturnFocus = document.activeElement;
  $("dialog-title").textContent = title;
  $("dialog-message").textContent = message;
  $("dialog-confirm").textContent = confirmLabel;
  $("dialog-fields").innerHTML = fields;
  $("dialog").classList.toggle("object-picker-dialog", Boolean(wide));
  dialogBackdrop.hidden = false;
  const first = dialogForm.querySelector("input, textarea, select, button");
  if (first) first.focus();
  return new Promise((resolve) => {
    activeDialog = resolve;
  });
}

function closeDialog(result) {
  if (!activeDialog) return;
  const resolve = activeDialog;
  activeDialog = null;
  dialogBackdrop.hidden = true;
  $("dialog-fields").innerHTML = "";
  $("dialog").classList.remove("object-picker-dialog");
  if (dialogReturnFocus && typeof dialogReturnFocus.focus === "function") dialogReturnFocus.focus();
  dialogReturnFocus = null;
  resolve(result);
}

function navigate(path) {
  showPageLoading();
  history.pushState({}, "", path);
  renderCurrent();
}

function clearRouteTimers() {
  state.routeTimers.forEach((timer) => window.clearTimeout(timer));
  state.routeTimers.clear();
  state.deploymentPollToken += 1;
}

function scheduleRouteTask(callback, delay) {
  const generation = state.routeGeneration;
  const timer = window.setTimeout(async () => {
    state.routeTimers.delete(timer);
    if (generation !== state.routeGeneration) return;
    try { await callback(); } catch (error) {
      if (error.name !== "AbortError") setStatus(error.message || "Background refresh failed.", "bad");
    }
  }, delay);
  state.routeTimers.add(timer);
  return timer;
}

window.addEventListener("popstate", () => {
  showPageLoading();
  renderCurrent();
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && !contextMenu.hidden) closeContextMenu();
  if (event.key === "Escape" && !connectionPanel.hidden) toggleConnectionPanel(false);
  if (event.key === "Escape" && !appearancePanel.hidden) toggleAppearancePanel(false);
  if (event.key === "Escape" && !dialogBackdrop.hidden) closeDialog(null);
  if (event.key === "F5") { event.preventDefault(); renderCurrent(); }
  if ((event.key === "ContextMenu" || (event.shiftKey && event.key === "F10")) && event.target.closest?.("tr[data-href], .tree-node")) {
    event.preventDefault();
    const rect = event.target.closest("tr[data-href], .tree-node").getBoundingClientRect();
    openContextMenu(event.target.closest("tr[data-href], .tree-node"), rect.left + 24, rect.top + Math.min(rect.height, 24));
  }
  const navLink = event.target.closest?.(".rail a");
  if (navLink && ["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) {
    const links = Array.from(document.querySelectorAll(".rail a"));
    const index = links.indexOf(navLink);
    const target = event.key === "Home" ? links[0] : event.key === "End" ? links[links.length - 1] : event.key === "ArrowDown" ? links[Math.min(index + 1, links.length - 1)] : links[Math.max(index - 1, 0)];
    event.preventDefault();
    target.focus();
  }
  if (event.key === "Tab" && !dialogBackdrop.hidden) {
    const focusable = Array.from($("dialog").querySelectorAll('button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href]')).filter((item) => item.offsetParent !== null);
    if (!focusable.length) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
    else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
  }
});
$("dialog-cancel").addEventListener("click", () => closeDialog(null));
dialogForm.addEventListener("submit", (event) => {
  event.preventDefault();
  closeDialog(Object.fromEntries(new FormData(dialogForm).entries()));
});

function currentRoute() {
  const path = window.location.pathname;
  if (path.startsWith("/ui/computers/")) return "computer-detail";
  if (path.startsWith("/ui/computer-groups/")) return "computer-group-detail";
  if (path.startsWith("/ui/hosts/")) return "host-detail";
  if (path.startsWith("/ui/groups/")) return "group-detail";
  if (path.startsWith("/ui/updates/")) return "update-detail";
  if (path.startsWith("/ui/jobs/")) return "job-detail";
  return routes[path] || "overview";
}

function setStatus(message, kind = "") {
  statusBox.textContent = message;
  statusBox.className = `status ${kind}`;
  $("status-selection").textContent = message;
  if (kind === "ok" || kind === "bad") {
    updateConnectionState(kind);
    if (message !== "Console data loaded.") showToast(message, kind);
  }
}

function showToast(message, kind = "") {
  if (!toastRegion || !message) return;
  const toast = document.createElement("div");
  toast.className = `toast ${kind}`;
  toast.setAttribute("role", kind === "bad" ? "alert" : "status");
  toast.textContent = message;
  toastRegion.appendChild(toast);
  window.setTimeout(() => toast.remove(), kind === "bad" ? 9000 : 5000);
}

async function api(path, options = {}) {
  if (!state.token) throw new Error("Admin token is required.");
  const headers = { ...(options.headers || {}), Authorization: `Bearer ${state.token}` };
  if (options.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
  const method = String(options.method || "GET").toUpperCase();
  const signal = options.signal || (method === "GET" ? state.routeAbortController?.signal : undefined);
  const response = await fetch(`/ui-api${path}`, { ...options, headers, signal, cache: "no-store" });
  if (response.status === 401 && !options.__retriedAfterTokenRefresh) {
    const refreshed = await refreshLocalToken();
    if (refreshed) return api(path, { ...options, __retriedAfterTokenRefresh: true });
  }
  if (!response.ok) {
    let detail = `${response.status} ${response.statusText}`;
    let payload = null;
    try {
      payload = await response.json();
      detail = payload.error || JSON.stringify(payload);
    } catch (_) {}
    throw new ApiError(detail, response.status, payload);
  }
  if (response.status === 204) return {};
  const contentType = response.headers.get("Content-Type") || "";
  if (!contentType.toLowerCase().includes("json")) throw new ApiError("The administration API returned a non-JSON response.", response.status);
  try {
    const payload = await response.json();
    if (payload === null || typeof payload !== "object") throw new Error("JSON response must be an object or array.");
    return payload;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    throw new ApiError(`Invalid administration API response: ${error.message}`, response.status);
  }
}

async function optionalApi(path, fallback, options = {}) {
  try {
    return await api(path, options);
  } catch (error) {
    if (error.name === "AbortError") throw error;
    return { __error: error.message, ...fallback };
  }
}

function canBootstrapLocal() {
  return ["127.0.0.1", "localhost", "[::1]"].includes(window.location.hostname);
}

async function refreshLocalToken() {
  const response = await fetch("/ui-api/v1/bootstrap-token", { cache: "no-store" });
  if (!response.ok) return false;
  const payload = await response.json();
  state.token = payload.access_token || "";
  tokenInput.value = state.token;
  sessionStorage.setItem("wsusResearchAdminToken", state.token);
  updateConnectionState();
  return Boolean(state.token);
}

async function refreshInitialSetupState() {
  const response = await fetch("/ui-api/v1/auth/initial-setup", { cache: "no-store" });
  if (!response.ok) throw new Error("initial setup status unavailable");
  const payload = await response.json();
  state.initialSetup = {
    required: Boolean(payload.setup_required),
    available: Boolean(payload.setup_available),
  };
  initialSetupMethod.hidden = !state.initialSetup.required;
  initialSetupMethod.open = state.initialSetup.required;
  $("initial-setup-unavailable").hidden = state.initialSetup.available;
  return state.initialSetup;
}

function qs(params) {
  const search = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== "") search.set(key, value);
  });
  return search.toString();
}

async function fetchAllPages(path, baseParams = {}, pageSize = 200, maxPages = 100) {
  const items = [];
  let page = Number(baseParams.page || 1);
  let total = null;
  for (let index = 0; index < maxPages; index += 1) {
    const payload = await api(`${path}?${qs({ ...baseParams, page, page_size: pageSize })}`);
    const pageItems = payload.items || [];
    items.push(...pageItems);
    total = Number(payload.total ?? items.length);
    if (!pageItems.length || items.length >= total) break;
    page += 1;
  }
  return { items, total: total ?? items.length, pages_loaded: Math.max(1, Math.ceil(items.length / pageSize)) };
}

function routeLabel(route) {
  return ({
    overview: "Overview",
    updates: "Updates",
    "update-detail": "Updates",
    content: "Updates / Download Status",
    approvals: "Updates / Approve Updates",
    "automatic-approvals": "Options / Automatic Approvals",
    computers: "Computers",
    "computer-detail": "Computers",
    directory: "Directory",
    "computer-groups": "Computer Groups",
    "computer-group-detail": "Computer Groups",
    synchronizations: "Synchronizations",
    reports: "Reports",
    options: "Options",
    jobs: "Jobs",
    "job-detail": "Jobs",
    help: "Help",
    troubleshooting: "Troubleshooting",
    administration: "Administration",
    "advanced-diagnostics": "Administration / Advanced Diagnostics",
  })[route] || "Update Services";
}

function pageHeader(title, description, actions = "") {
  const crumb = routeLabel(state.route);
  const help = contextualHelpLink(title);
  return `<div class="page-head"><div><div class="breadcrumb">Tekmyster WSUS / ${escapeHtml(crumb)}</div><div class="page-title-row"><h2>${escapeHtml(title)}</h2>${help}</div><p>${escapeHtml(description)}</p></div><div class="actions">${actions}</div></div>`;
}

function contextualHelpLink(title) {
  const topic = ({
    overview: "operating-model",
    options: "update-scope-delivery",
    synchronizations: "synchronization",
    computers: "windows-clients",
    directory: "windows-clients",
    "computer-detail": "windows-clients",
    "host-detail": "windows-clients",
    "computer-groups": "computer-groups",
    "computer-group-detail": "computer-groups",
    "group-detail": "computer-groups",
    updates: "review-updates",
    "update-detail": "review-updates",
    approvals: "approvals",
    "automatic-approvals": "automatic-approvals",
    content: "update-content",
    reports: "monitoring-reports",
    compliance: "deployment-reporting",
    jobs: "monitoring-reports",
    "job-detail": "monitoring-reports",
    troubleshooting: "troubleshooting",
    administration: "administration-security",
    "advanced-diagnostics": "troubleshooting",
    protocol: "known-limitations",
    captures: "troubleshooting",
    audit: "administration-security",
    system: "administration-security",
  })[state.route];
  if (!topic || state.route === "help") return "";
  const label = `Help for ${title}`;
  return `<a class="context-help" href="/ui/help?topic=${encodeURIComponent(topic)}" title="${escapeHtml(label)}" aria-label="${escapeHtml(label)}">i</a>`;
}

function remoteTokenHelp() {
  return statePanel(
    "bad",
    "Administration Connection Required",
    `This browser is connected through ${window.location.host}. Use the configured administration sign-in method or paste an authorized bearer token.`,
    '<button type="button" data-open-connection>Open Connection</button>',
  );
}

function statePanel(kind, title, message, actions = "") {
  return `
    <section class="panel state-panel ${escapeHtml(kind)}">
      <h3>${escapeHtml(title)}</h3>
      <p>${escapeHtml(message)}</p>
      ${actions ? `<div class="actions">${actions}</div>` : ""}
    </section>
  `;
}

function bindStateActions() {
  view.querySelectorAll("[data-open-connection]").forEach((button) => {
    button.addEventListener("click", () => toggleConnectionPanel(true));
  });
}

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (char) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[char]));
}

function formatDateTime(value) {
  const raw = String(value || "");
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(raw)) return raw || "No Status";
  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) return raw;
  return new Intl.DateTimeFormat(undefined, { dateStyle: "short", timeStyle: "medium" }).format(parsed);
}

function text(value) {
  if (value === null || value === undefined || value === "") return "No Status";
  if (Array.isArray(value)) return value.length ? value.join(", ") : "None";
  if (typeof value === "object") return JSON.stringify(value);
  if (typeof value === "string") return formatDateTime(value);
  return String(value);
}

function listFromText(value) {
  return String(value || "").split(/\r?\n|,/).map((item) => item.trim()).filter(Boolean);
}

function distinguishedNamesFromText(value) {
  return String(value || "").split(/\r?\n|;/).map((item) => item.trim()).filter(Boolean);
}

function intListFromText(value) {
  return listFromText(value).map((item) => Number(item)).filter((item) => Number.isInteger(item));
}

function badge(value) {
  const raw = text(value);
  const lower = raw.toLowerCase();
  let tone = "";
  if (["ok", "ready", "completed", "installed", "approved", "manifest-verified"].some((item) => lower.includes(item))) tone = "ok";
  if (["unknown", "needed", "warning", "running", "pending"].some((item) => lower.includes(item))) tone = "warn";
  if (["failed", "error", "denied", "blocked"].some((item) => lower.includes(item))) tone = "bad";
  return compactStatus(raw, tone);
}

function propertyTabs(tabs, active = tabs[0]?.id) {
  return `<div class="property-tabs" role="tablist">${tabs.map((tab) => `<button type="button" role="tab" data-property-tab="${escapeHtml(tab.id)}" aria-selected="${tab.id === active ? "true" : "false"}" class="${tab.id === active ? "active" : ""}">${escapeHtml(tab.label)}</button>`).join("")}</div>${tabs.map((tab) => `<section class="property-page" data-property-page="${escapeHtml(tab.id)}" role="tabpanel" ${tab.id === active ? "" : "hidden"}>${tab.html}</section>`).join("")}`;
}

function auditMetadataBlock(metadata = {}) {
  const rows = [
    ["Requested by", metadata.actor],
    ["Justification", metadata.justification],
    ["Correlation ID", metadata.correlationId],
    ["Recorded", metadata.recordedAt],
  ].filter(([, value]) => value !== undefined && value !== null && value !== "");
  if (!rows.length) return "";
  return `<details class="audit-metadata"><summary>Audit information</summary><dl class="details-list">${rows.map(([label, value]) => `<dt>${escapeHtml(label)}</dt><dd>${escapeHtml(text(value))}</dd>`).join("")}</dl></details>`;
}

function bindPropertyTabs() {
  view.querySelectorAll("[data-property-tab]").forEach((button) => {
    button.addEventListener("keydown", (event) => {
      if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
      const tabs = Array.from(button.closest("[role=tablist]").querySelectorAll("[data-property-tab]"));
      const index = tabs.indexOf(button);
      const target = event.key === "Home" ? tabs[0] : event.key === "End" ? tabs[tabs.length - 1] : event.key === "ArrowRight" ? tabs[(index + 1) % tabs.length] : tabs[(index - 1 + tabs.length) % tabs.length];
      event.preventDefault();
      target.click();
    });
    button.addEventListener("click", () => {
    const id = button.dataset.propertyTab;
    const root = button.closest(".panel") || view;
    root.querySelectorAll("[data-property-tab]").forEach((tab) => {
      const active = tab.dataset.propertyTab === id;
      tab.classList.toggle("active", active);
      tab.setAttribute("aria-selected", active ? "true" : "false");
    });
    root.querySelectorAll("[data-property-page]").forEach((page) => { page.hidden = page.dataset.propertyPage !== id; });
    button.focus();
    });
  });
}

function percent(numerator, denominator) {
  const total = Number(denominator || 0);
  if (!total) return "No Status";
  return `${Math.round((Number(numerator || 0) / total) * 100)}%`;
}

function statusCount(summary, key) {
  return Number(summary?.states?.[key] || summary?.[key] || 0);
}

function wsusViewLinks(section, links) {
  return `<nav class="subnav" aria-label="${escapeHtml(section)} views">${links.map((item) => `<a href="${item.href}" ${item.active ? 'class="active"' : ""}>${escapeHtml(item.label)}</a>`).join("")}</nav>`;
}

function table(columns, rows, options = {}) {
  if (!rows || rows.length === 0) return '<p class="hint">No records returned.</p>';
  const head = columns.map((col) => {
    if (!col.sort) return `<th scope="col">${escapeHtml(col.label)}</th>`;
    const active = options.sort === col.sort;
    const nextOrder = active && options.order !== "desc" ? "desc" : "asc";
    const marker = active ? `<span class="sort-marker">${options.order === "desc" ? "desc" : "asc"}</span>` : "";
    return `<th scope="col"><button class="sort-button" type="button" data-sort-key="${escapeHtml(col.sort)}" data-sort-order="${escapeHtml(nextOrder)}">${escapeHtml(col.label)}${marker}</button></th>`;
  }).join("");
  const body = rows.map((row) => {
    const attrs = options.href ? ` class="clickable" data-href="${escapeHtml(options.href(row))}" tabindex="0"` : "";
    const cells = columns.map((col) => `<td>${col.html ? col.html(row) : escapeHtml(text(col.value(row)))}</td>`).join("");
    return `<tr${attrs}>${cells}</tr>`;
  }).join("");
  return `<div class="table-wrap"><table${options.label ? ` aria-label="${escapeHtml(options.label)}"` : ""}><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
}

function paginationControls(collection, id) {
  const page = Number(collection?.page || 1);
  const pageSize = Number(collection?.page_size || 50);
  const total = Number(collection?.total || 0);
  const pageCount = Math.max(1, Number(collection?.page_count || Math.ceil(total / pageSize) || 1));
  const start = total ? ((page - 1) * pageSize) + 1 : 0;
  const end = Math.min(total, page * pageSize);
  return `
    <div class="selection-bar" data-pagination="${escapeHtml(id)}">
      <span>${escapeHtml(`${start}-${end} of ${total}`)}</span>
      <div class="actions">
        <button type="button" data-page-target="${escapeHtml(id)}" data-page="${page - 1}" ${page <= 1 ? "disabled" : ""}>Previous</button>
        <span>Page ${escapeHtml(page)} of ${escapeHtml(pageCount)}</span>
        <button type="button" data-page-target="${escapeHtml(id)}" data-page="${page + 1}" ${page >= pageCount ? "disabled" : ""}>Next</button>
      </div>
    </div>
  `;
}

function bindPagination(id, callback, params = {}) {
  view.querySelectorAll(`[data-page-target="${id}"]`).forEach((button) => {
    button.addEventListener("click", () => callback({ ...params, page: Number(button.dataset.page) }));
  });
}

function bindTableSort(callback, params = {}) {
  view.querySelectorAll("[data-sort-key]").forEach((button) => {
    button.addEventListener("click", () => {
      callback({ ...params, sort: button.dataset.sortKey, order: button.dataset.sortOrder || "asc", page: 1 });
    });
  });
}

function downloadText(filename, content, type = "text/plain") {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function csvValue(value) {
  const raw = text(value);
  return /[",\n]/.test(raw) ? `"${raw.replaceAll('"', '""')}"` : raw;
}

function rowsToCsv(rows) {
  const items = rows || [];
  const keys = Array.from(new Set(items.flatMap((row) => Object.keys(row || {}))));
  return [keys.join(","), ...items.map((row) => keys.map((key) => csvValue(row[key])).join(","))].join("\n");
}

function formatBytes(value) {
  const bytes = Number(value || 0);
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let unitIndex = 0;
  let size = bytes;
  while (size >= 1024 && unitIndex < units.length - 1) {
    size /= 1024;
    unitIndex += 1;
  }
  const formatted = unitIndex === 0
    ? String(Math.trunc(size))
    : size.toFixed(2).replace(/\.?0+$/, "");
  return `${formatted}${units[unitIndex]}`;
}

function checkedValues(selector) {
  return Array.from(view.querySelectorAll(`${selector}:checked`)).map((item) => item.value);
}

function directoryComputerName(item) {
  if (String(item.node_type || "").toLowerCase() === "directorycomputer" && item.name) return item.name;
  return item.display_name || item.dns_host_name || item.sam_account_name || item.fqdn || item.reported_hostname || item.name || `Computer ${item.id}`;
}

function directoryComputerKey(item, prefix = "ad") {
  const identity = item.object_guid || item.objectGuid || item.id || item.managed_host_id || item.wsus_client_id || directoryComputerName(item);
  return `${prefix}:${identity}`;
}

function directoryNodeKey(row) {
  const node = row?.node || {};
  const identity = node.object_guid || node.objectGuid || node.id || node.distinguished_name || node.name;
  return `${row?.branch || "domain"}:${identity}`;
}

function directoryComputerStatus(item) {
  return item.installation_status || item.update_state || item.scan_status || item.policy_state || item.match_method || (item.managed_host_id ? "Managed" : "No Status");
}

function normalizeTreeNode(node, fallbackName = "Domain Joined") {
  if (!node || typeof node !== "object") return { name: fallbackName, children: [], computers: [] };
  return {
    ...node,
    name: node.name || node.ou || node.distinguished_name || fallbackName,
    distinguished_name: node.distinguished_name || node.dn || node.ou_dn || "",
    object_type: node.object_type || node.objectType || node.type || node.kind || "",
    children: node.children || node.ous || [],
    computers: node.computers || node.items || [],
  };
}

function directoryNodeKind(row) {
  if (row.branch === "domain" && row.level === 0) return "domain";
  const raw = String(row.node?.object_type || row.node?.objectType || row.node?.object_class || row.node?.type || row.node?.kind || "").toLowerCase();
  if (raw.includes("container") || raw === "cn") return "container";
  return "ou";
}

function directoryNodeIcon(row) {
  const kind = row.type === "computer" ? directoryComputerType(row.computer) : directoryNodeKind(row);
  const label = ({
    domain: "Domain",
    ou: "Organizational unit",
    container: "Container",
    computer: "Computer",
    workstation: "Workstation",
    server: "Server",
    "domain-controller": "Domain controller",
  })[kind] || "Directory object";
  return `<span class="tree-icon ${escapeHtml(kind)}" title="${escapeHtml(label)}" aria-label="${escapeHtml(label)}" role="img"></span>`;
}

function isDirectoryComputerUnavailable(item) {
  return ["offline", "unreachable", "disabled"].includes(directoryComputerAvailability(item).state);
}

function directoryComputerAvailability(item) {
  if (item.enabled === false) return { state: "disabled", label: "Disabled" };
  if (item.reachable === false) return { state: "unreachable", label: "Unreachable" };
  if (item.online === false) return { state: "offline", label: "Offline" };
  if (item.online === true || item.reachable === true) return { state: "online", label: "Online" };
  const reported = String(item.availability_status || item.connectivity_state || item.reachability_status || item.client_status || "").toLowerCase();
  if (["unreachable", "inaccessible", "unavailable"].some((word) => reported.includes(word))) return { state: "unreachable", label: "Unreachable" };
  if (reported.includes("offline")) return { state: "offline", label: "Offline" };
  if (reported.includes("online") || reported.includes("reachable")) return { state: "online", label: "Online" };
  return { state: "unknown", label: "" };
}

function directoryComputerType(item) {
  const raw = String(item.computer_type || item.computerType || item.object_type || item.objectType || "").toLowerCase();
  if (raw.includes("domain") && raw.includes("controller")) return "domain-controller";
  if (raw.includes("server")) return "server";
  if (raw.includes("workstation")) return "workstation";
  const primaryGroup = String(item.primary_group_id || item.primaryGroupID || item.primary_group || "");
  if (primaryGroup === "516" || primaryGroup === "521") return "domain-controller";
  const os = String(item.operating_system || item.operatingSystem || "").toLowerCase();
  if (os.includes("domain controller")) return "domain-controller";
  if (os.includes("windows server")) return "server";
  if (os.includes("windows")) return "workstation";
  return "computer";
}

function flattenDirectoryTree(node, level = 0, rows = [], branch = "domain", guides = []) {
  const normalized = normalizeTreeNode(node);
  rows.push({ type: "ou", branch, level, guides, node: normalized });
  const entries = [
    ...(normalized.computers || []).map((computer) => ({ type: "computer", computer })),
    ...(normalized.children || []).map((child) => ({ type: "ou", child })),
  ];
  entries.forEach((entry, index) => {
    const childGuides = [...guides, index < entries.length - 1];
    if (entry.type === "computer") {
      rows.push({ type: "computer", branch, level: level + 1, guides: childGuides, computer: entry.computer });
      return;
    }
    flattenDirectoryTree(entry.child, level + 1, rows, branch, childGuides);
  });
  return rows;
}

function isLazyDirectoryComputer(node) {
  const kind = String(node?.node_type || node?.object_type || node?.objectType || "").toLowerCase();
  return kind.includes("computer");
}

function mergeLazyDirectoryNodes(items, parentId = null) {
  const childIds = [];
  for (const raw of items || []) {
    const node = { ...raw };
    if (node.parent_id === undefined) node.parent_id = parentId;
    node.distinguished_name = node.distinguished_name || node.distinguishedName || "";
    node.object_type = node.object_type || node.objectType || node.node_type || "container";
    state.directoryNodes.set(String(node.id), node);
    childIds.push(String(node.id));
  }
  if (parentId !== null) state.directoryChildren.set(String(parentId), childIds);
  return childIds;
}

function appendLazyDirectoryChild(parentId, childId) {
  if (parentId === null || parentId === undefined) return;
  const key = String(parentId);
  const children = state.directoryChildren.get(key) || [];
  if (!children.includes(String(childId))) state.directoryChildren.set(key, [...children, String(childId)]);
}

function mergeDirectorySearchResults(items) {
  for (const result of items || []) {
    let previousId = null;
    for (const rawAncestor of result.ancestor_path || []) {
      const existing = state.directoryNodes.get(String(rawAncestor.id)) || {};
      const ancestor = { ...existing, ...rawAncestor, parent_id: existing.parent_id ?? previousId, selectable: false, has_children: true };
      state.directoryNodes.set(String(ancestor.id), ancestor);
      appendLazyDirectoryChild(ancestor.parent_id, ancestor.id);
      state.expandedDirectoryNodes.add(`${String(ancestor.id) === "non-domain-root" ? "non-domain" : "domain"}:${ancestor.id}`);
      previousId = ancestor.id;
    }
    const node = { ...result };
    delete node.ancestor_path;
    state.directoryNodes.set(String(node.id), node);
    appendLazyDirectoryChild(node.parent_id ?? previousId, node.id);
  }
}

async function loadDirectoryChildren(parentId, force = false) {
  const id = String(parentId);
  if (!force && state.directoryLoadedParents.has(id)) return;
  state.directoryLoadingNodes.add(id);
  try {
    const first = await api(`/v1/directory/tree/children?parent_id=${encodeURIComponent(id)}&page=1&page_size=200`);
    const items = [...(first.items || [])];
    const total = Number(first.total || items.length);
    for (let page = 2; items.length < total; page += 1) {
      const next = await api(`/v1/directory/tree/children?parent_id=${encodeURIComponent(id)}&page=${page}&page_size=200`);
      items.push(...(next.items || []));
      if (!(next.items || []).length) break;
    }
    mergeLazyDirectoryNodes(items, id);
    state.directoryLoadedParents.add(id);
  } finally {
    state.directoryLoadingNodes.delete(id);
  }
}

async function loadDirectorySubtree(parentId) {
  await loadDirectoryChildren(parentId);
  const childIds = state.directoryChildren.get(String(parentId)) || [];
  for (const childId of childIds) {
    const child = state.directoryNodes.get(String(childId));
    if (child?.has_children && !isLazyDirectoryComputer(child)) await loadDirectorySubtree(childId);
  }
}

function flattenLazyDirectoryNode(nodeId, level = 0, rows = [], branch = "domain", guides = []) {
  const node = state.directoryNodes.get(String(nodeId));
  if (!node) return rows;
  if (isLazyDirectoryComputer(node)) {
    rows.push({ type: "computer", branch, level, guides, computer: node, nonDomain: branch === "non-domain" });
    return rows;
  }
  rows.push({ type: "ou", branch, level, guides, node });
  const children = state.directoryChildren.get(String(node.id)) || [];
  children.forEach((childId, index) => {
    flattenLazyDirectoryNode(childId, level + 1, rows, branch, [...guides, index < children.length - 1]);
  });
  return rows;
}

function lazyDirectoryRows(computersPrimary) {
  const rows = [];
  for (const rootId of state.directoryRootIds) {
    const branch = rootId === "non-domain-root" ? "non-domain" : "domain";
    if (computersPrimary && branch === "non-domain") continue;
    flattenLazyDirectoryNode(rootId, 0, rows, branch, []);
  }
  return rows;
}

function directorySearchText(row) {
  if (row.type === "ou") return [row.node.name, row.node.distinguished_name].join(" ").toLowerCase();
  const item = row.computer;
  return [
    directoryComputerName(item),
    item.dns_host_name,
    item.fqdn,
    item.distinguished_name,
    item.operating_system,
    item.os_name,
    item.ip_address,
    item.wsus_client_id,
    item.policy_state,
  ].filter(Boolean).join(" ").toLowerCase();
}

function categoryList(items, name, selected, listId = name, options = {}) {
  if (!items || items.length === 0) return '<p class="hint">No categories are available in the loaded catalog.</p>';
  const selectedSet = new Set(selected || []);
  const safeListId = escapeHtml(listId);
  const types = Array.from(new Set(items.map((item) => item.type || "category"))).sort();
  return `
    <div class="category-tools" data-category-tools="${safeListId}">
      <input type="search" data-category-search="${safeListId}" placeholder="Search name or type">
      <select data-category-type="${safeListId}">
        <option value="">All types</option>
        ${types.map((type) => `<option value="${escapeHtml(type)}">${escapeHtml(type)}</option>`).join("")}
      </select>
      <select data-category-selected="${safeListId}">
        <option value="">All selections</option>
        <option value="selected">Selected only</option>
        <option value="unselected">Unselected only</option>
      </select>
      <select data-category-sort="${safeListId}">
        <option value="name-asc">Name A-Z</option>
        <option value="name-desc">Name Z-A</option>
        <option value="type-asc">Type A-Z</option>
        <option value="updates-desc">Updates high-low</option>
        <option value="updates-asc">Updates low-high</option>
      </select>
    </div>
    <div class="category-list" data-category-list="${safeListId}"><div class="category-header" aria-hidden="true"><span></span><span>Name</span><span>Type / source</span><span>Updates</span></div>${items.map((item) => {
    const isChild = Boolean(item.parent_id);
    const checked = selectedSet.has(item.id) || item.selected_explicitly || (options.checkInherited && item.selected) ? "checked" : "";
    const inherited = item.selected && !selectedSet.has(item.id) && !item.selected_explicitly;
    const disabled = item.disabled ? "disabled" : "";
    const reason = item.selection_reason ? `, ${item.selection_reason}` : "";
    return `<label class="category-item ${isChild ? "child" : ""}" data-name="${escapeHtml(item.name)}" data-type="${escapeHtml(item.type || "")}" data-updates="${Number(item.update_count || 0)}" data-inherited="${inherited ? "true" : "false"}">
      <input type="checkbox" name="${name}" value="${escapeHtml(item.id)}" ${checked} ${disabled}>
      <span class="category-name">${escapeHtml(item.name)}</span>
      <span class="category-meta">${escapeHtml(item.type)}${reason}</span>
      <span class="category-count">${escapeHtml(text(item.update_count))}</span>
    </label>`;
  }).join("")}</div>
  <p class="category-empty" data-category-empty="${safeListId}">No matching categories.</p>`;
}

function windowsVersionProducts(computers, products) {
  const productItems = products || [];
  const broadWindowsSelected = productItems.some((product) => product.type === "ProductFamily" && product.selected_explicitly && /^windows$/i.test(String(product.name || "").trim()));
  const detected = new Map();
  for (const computer of computers || []) {
    const osText = [computer.os_name, computer.os_build, computer.operating_system].filter(Boolean).join(" ");
    const version = detectedWindowsVersion(osText);
    if (!version) continue;
    const current = detected.get(version.key) || { ...version, count: 0 };
    current.count += 1;
    detected.set(version.key, current);
  }
  const choices = [];
  for (const version of detected.values()) {
    const terms = version.terms.map((term) => term.toLowerCase());
    const matches = productItems.filter((product) => {
      const name = String(product.name || "").toLowerCase();
      if (product.type && product.type !== "Product") return false;
      return terms.every((term) => name.includes(term));
    });
    const exactMatches = matches.filter((product) => String(product.name || "").toLowerCase() === version.label.toLowerCase());
    if (!exactMatches.length) {
      choices.push({
        id: `unmatched:${version.key}`,
        name: `${version.label} (${version.count} computers)`,
        type: "connected computer OS",
        update_count: 0,
        disabled: true,
        selection_reason: "exact update product is not present in the synchronized catalog",
      });
      continue;
    }
    for (const product of exactMatches.slice(0, 1)) {
      choices.push({
        ...product,
        selected: product.selected || broadWindowsSelected,
        name: `${version.label} (${version.count} computers) - ${product.name}`,
        type: "connected computer OS",
        selection_reason: broadWindowsSelected && !product.selected ? "migrated from the broad Windows selection for connected computers" : "detected from connected computers",
      });
    }
  }
  return choices;
}

function selectedCategoryChips(items, selected, emptyText = "No selections") {
  const selectedSet = new Set(selected || []);
  const selectedItems = (items || []).filter((item) => selectedSet.has(item.id));
  if (!selectedItems.length) return `<p class="hint">${escapeHtml(emptyText)}</p>`;
  return `<div class="inline-list plain-values">${selectedItems.slice(0, 24).map((item) => `<span>${escapeHtml(item.name || item.id)}</span>`).join("")}${selectedItems.length > 24 ? `<span>+${escapeHtml(selectedItems.length - 24)} more</span>` : ""}</div>`;
}

function selectedCategoryList(items, selected, emptyText = "No selections") {
  const selectedSet = new Set(selected || []);
  const selectedItems = (items || []).filter((item) => selectedSet.has(item.id));
  if (!selectedItems.length) return `<p class="hint">${escapeHtml(emptyText)}</p>`;
  return `<ul class="compact-list">${selectedItems.map((item) => `<li>${escapeHtml(item.name || item.id)}</li>`).join("")}</ul>`;
}

function detectedWindowsVersion(value) {
  const textValue = String(value || "").toLowerCase();
  if (!textValue.includes("windows")) return null;
  const server = textValue.match(/windows\s+server\s+(2025|2022|2019|2016|2012|2008)/);
  if (server) return { key: `windows-server-${server[1]}`, label: `Windows Server ${server[1]}`, terms: ["windows", "server", server[1]] };
  const client = textValue.match(/windows\s+(11|10|8\.1|8|7)/);
  if (client) return { key: `windows-${client[1]}`, label: `Windows ${client[1]}`, terms: ["windows", client[1]] };
  return null;
}

function bindCategoryControls() {
  const categoryCheckboxes = Array.from(view.querySelectorAll('.category-item input[type="checkbox"][name]'));
  const selectedKeys = new Set(categoryCheckboxes.filter((checkbox) => checkbox.checked).map((checkbox) => `${checkbox.name}\u0000${checkbox.value}`));
  categoryCheckboxes.forEach((checkbox) => { if (selectedKeys.has(`${checkbox.name}\u0000${checkbox.value}`)) checkbox.checked = true; });
  categoryCheckboxes.forEach((checkbox) => {
    checkbox.addEventListener("change", () => {
      view.querySelectorAll(`.category-item input[type="checkbox"][name="${CSS.escape(checkbox.name)}"]`).forEach((peer) => {
        if (peer.value === checkbox.value) peer.checked = checkbox.checked;
      });
    });
  });
  view.querySelectorAll("[data-category-tools]").forEach((toolset) => {
    const id = toolset.dataset.categoryTools;
    const selectorId = window.CSS && CSS.escape ? CSS.escape(id) : String(id).replace(/["\\]/g, "\\$&");
    const list = view.querySelector(`[data-category-list="${selectorId}"]`);
    const empty = view.querySelector(`[data-category-empty="${selectorId}"]`);
    if (!list) return;
    const apply = () => {
      const search = String(view.querySelector(`[data-category-search="${selectorId}"]`)?.value || "").toLowerCase();
      const type = String(view.querySelector(`[data-category-type="${selectorId}"]`)?.value || "");
      const selected = String(view.querySelector(`[data-category-selected="${selectorId}"]`)?.value || "");
      const sort = String(view.querySelector(`[data-category-sort="${selectorId}"]`)?.value || "name-asc");
      const items = Array.from(list.querySelectorAll(".category-item"));
      const [sortKey, sortDir] = sort.split("-");
      items.sort((a, b) => {
        const aValue = sortKey === "updates" ? Number(a.dataset.updates || 0) : String(a.dataset[sortKey] || "").toLowerCase();
        const bValue = sortKey === "updates" ? Number(b.dataset.updates || 0) : String(b.dataset[sortKey] || "").toLowerCase();
        if (aValue < bValue) return sortDir === "desc" ? 1 : -1;
        if (aValue > bValue) return sortDir === "desc" ? -1 : 1;
        return 0;
      }).forEach((item) => list.appendChild(item));
      let visible = 0;
      items.forEach((item) => {
        const checked = Boolean(item.querySelector("input")?.checked);
        const matchesSearch = !search || item.dataset.name.toLowerCase().includes(search) || item.dataset.type.toLowerCase().includes(search);
        const matchesType = !type || item.dataset.type === type;
        const matchesSelected = !selected || (selected === "selected" ? checked : !checked);
        const show = matchesSearch && matchesType && matchesSelected;
        item.style.display = show ? "" : "none";
        if (show) visible += 1;
      });
      if (empty) empty.classList.toggle("visible", visible === 0);
    };
    toolset.querySelectorAll("input, select").forEach((control) => control.addEventListener("input", apply));
    apply();
  });
}

function bindClickableRows() {
  view.querySelectorAll("tr[data-href]").forEach((row) => {
    row.addEventListener("click", (event) => {
      if (event.target.closest("input, button, select, textarea, a")) return;
      navigate(row.dataset.href);
    });
    row.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") return;
      event.preventDefault();
      navigate(row.dataset.href);
    });
  });
}

function enhanceAccessibility() {
  view.querySelectorAll("input, select, textarea").forEach((control) => {
    const labelled = control.getAttribute("aria-label") || control.getAttribute("aria-labelledby") || control.closest("label") || (control.id && document.querySelector(`label[for="${CSS.escape(control.id)}"]`));
    if (!labelled) control.setAttribute("aria-label", control.placeholder || control.name?.replaceAll("_", " ") || control.type || "Control");
    if (control.required) control.setAttribute("aria-required", "true");
  });
  view.querySelectorAll("table:not([aria-label])").forEach((tableElement) => {
    const panel = tableElement.closest("section, article, .panel");
    const heading = panel?.querySelector("h2, h3, h4") || view.querySelector(".page-head h2");
    tableElement.setAttribute("aria-label", heading?.textContent?.trim() || "Administrative data");
  });
  view.querySelectorAll(".compact-status").forEach((status) => status.setAttribute("aria-label", status.textContent.trim()));
  view.querySelectorAll("nav a.active").forEach((link) => link.setAttribute("aria-current", "page"));
}

function bindSearch(formId, callback, params = {}) {
  const form = $(formId);
  if (!form) return;
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    callback({ ...params, ...Object.fromEntries(new FormData(form).entries()), page: 1 });
  });
}

function formSnapshot(form) {
  if (!form) return "";
  const values = Array.from(form.querySelectorAll("input, select, textarea")).map((control) => {
    const key = control.name || control.id || control.dataset.directorySetting || control.dataset.categorySearch || control.dataset.categoryType || control.dataset.categorySelected || control.dataset.categorySort || "";
    if (control.type === "checkbox" || control.type === "radio") return [key, control.type, control.value, control.checked];
    if (control.tagName === "SELECT" && control.multiple) return [key, "select-multiple", Array.from(control.selectedOptions).map((option) => option.value).sort()];
    return [key, control.tagName, control.value];
  });
  values.sort((left, right) => JSON.stringify(left).localeCompare(JSON.stringify(right)));
  return JSON.stringify(values);
}

function bindDirtySaveBar(formId, barId, callbacks = {}) {
  const form = $(formId);
  const bar = $(barId);
  if (!form || !bar) return { markClean: () => {} };
  const baseline = { value: formSnapshot(form) };
  const update = () => {
    bar.hidden = formSnapshot(form) === baseline.value;
  };
  form.addEventListener("input", update);
  form.addEventListener("change", update);
  const cancel = bar.querySelector("[data-dirty-cancel]");
  const save = bar.querySelector("[data-dirty-save]");
  const preview = bar.querySelector("[data-dirty-preview]");
  if (cancel) cancel.addEventListener("click", () => callbacks.cancel ? callbacks.cancel() : renderCurrent());
  if (save) save.addEventListener("click", () => callbacks.save && callbacks.save());
  if (preview) preview.addEventListener("click", () => callbacks.preview && callbacks.preview());
  return {
    markClean: () => {
      baseline.value = formSnapshot(form);
      update();
    },
    update,
  };
}

function setActiveNav(route) {
  const active = ({
    "computer-detail": "computers",
    "host-detail": "computers",
    "computer-group-detail": "computer-groups",
    "group-detail": "computer-groups",
    "update-detail": "updates",
    "job-detail": "jobs",
    protocol: "administration",
    captures: "administration",
    audit: "administration",
    system: "administration",
  })[route] || route;
  document.querySelectorAll(".rail a").forEach((link) => {
    const selected = link.dataset.route === active;
    link.classList.toggle("active", selected);
    if (selected) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
}

async function renderCurrent() {
  clearRouteTimers();
  if (state.routeAbortController) state.routeAbortController.abort();
  state.routeAbortController = new AbortController();
  const renderGeneration = ++state.routeGeneration;
  state.route = currentRoute();
  updateShellStatus();
  setActiveNav(state.route);
  view.setAttribute("aria-busy", "true");
  if (!state.token && state.route !== "help") {
    const lockedMessage = state.initialSetup.required
      ? "Create the first local administrator to unlock the console."
      : "Sign in or paste an authorized administration token to load console data.";
    view.innerHTML = pageHeader("Console Locked", lockedMessage) + remoteTokenHelp();
    toggleConnectionPanel(true);
    bindStateActions();
    view.setAttribute("aria-busy", "false");
    hidePageLoading();
    return;
  }
  const renderers = {
    overview: renderOverview,
    computers: renderComputers,
    directory: renderDirectory,
    hosts: renderComputers,
    "computer-detail": renderComputerDetail,
    "host-detail": renderHostDetail,
    "computer-groups": renderComputerGroups,
    groups: renderComputerGroups,
    "computer-group-detail": renderComputerGroupDetail,
    "group-detail": renderGroupDetail,
    updates: renderUpdates,
    content: renderContent,
    "update-detail": renderUpdateDetail,
    options: renderOptions,
    approvals: renderApprovals,
    "automatic-approvals": renderAutomaticApprovals,
    synchronizations: renderSynchronizations,
    reports: renderReports,
    compliance: renderReports,
    jobs: renderJobs,
    "job-detail": renderJobDetail,
    help: renderHelp,
    troubleshooting: renderTroubleshooting,
    administration: renderAdministration,
    "advanced-diagnostics": renderAdvancedDiagnostics,
    protocol: renderProtocol,
    captures: renderCaptures,
    audit: renderAudit,
    system: renderSystem,
  };
  try {
    setStatus(`Loading ${state.route.replace("-", " ")}...`);
    await renderers[state.route](Object.fromEntries(new URLSearchParams(window.location.search).entries()));
    if (renderGeneration !== state.routeGeneration) return;
    enhanceAccessibility();
    view.setAttribute("aria-busy", "false");
    setStatus("Console data loaded.", "ok");
    if (state.route !== "overview") {
      $("environment").innerHTML = '<span aria-hidden="true"></span>Service reachable';
      $("environment").className = "shell-indicator ok";
    }
  } catch (error) {
    if (error.name === "AbortError" || renderGeneration !== state.routeGeneration) return;
    view.setAttribute("aria-busy", "false");
    $("environment").innerHTML = '<span aria-hidden="true"></span>Service attention';
    $("environment").className = "shell-indicator bad";
    if (error.status === 401) {
      state.token = "";
      tokenInput.value = "";
      sessionStorage.removeItem("wsusResearchAdminToken");
      localStorage.removeItem("wsusResearchAdminToken");
      updateConnectionState("bad");
      toggleConnectionPanel(true);
      setStatus("Administration authentication is required.", "bad");
      view.innerHTML = pageHeader("Connection Required", "Sign in or paste an authorized administration token to continue.") + remoteTokenHelp();
      bindStateActions();
      return;
    }
    if (error.status === 403) {
      setStatus(`Unable to load ${state.route}: permission denied`, "bad");
      view.innerHTML = pageHeader("Permission Denied", "Your account is authenticated but does not have permission to view or perform this operation.") +
        statePanel("bad", "Access Not Granted", error.message || "The server denied this request.", '<a href="/ui/">Return to Overview</a>');
      return;
    }
    setStatus(`Unable to load ${state.route}: ${error.message}`, "bad");
    view.innerHTML = pageHeader("Load Failed", "The console could not load this view from the administration API.") +
      statePanel("bad", "Request Failed", error.message || "The backend request failed.", '<button type="button" id="retry-load">Retry</button>');
    const retry = $("retry-load");
    if (retry) retry.addEventListener("click", () => renderCurrent());
  } finally {
    if (renderGeneration === state.routeGeneration) hidePageLoading();
  }
}

window.addEventListener("unhandledrejection", (event) => {
  if (event.reason?.name === "AbortError") {
    event.preventDefault();
    return;
  }
  event.preventDefault();
  const message = event.reason?.message || "The administrative action could not be completed.";
  setStatus(message, "bad");
});

async function renderOverview() {
  const [health, ready, metrics, computers, groups, updates, approvedUpdates, unapprovedUpdates, declinedUpdates, compliance, jobs, sync, syncOptions, content, audit, approvalSummary] = await Promise.all([
    api("/v1/health"),
    api("/v1/ready"),
    api("/v1/metrics/summary"),
    api("/v1/hosts?page_size=5"),
    api("/v1/groups?page_size=100"),
    api("/v1/updates?page_size=5&sort=arrival_date&order=desc"),
    api("/v1/updates?page_size=5&is_assigned=true&sort=arrival_date&order=desc"),
    api("/v1/updates?page_size=5&is_assigned=false&is_declined=false&sort=arrival_date&order=desc"),
    api("/v1/updates?page_size=5&is_declined=true&sort=arrival_date&order=desc"),
    api("/v1/compliance/summary"),
    api("/v1/jobs?page_size=5"),
    api("/v1/synchronization/status"),
    api("/v1/sync/options"),
    api("/v1/content/status"),
    api("/v1/audit?limit=5"),
    api("/v1/approvals/summary"),
  ]);
  const installed = statusCount(compliance, "installed");
  const failed = statusCount(compliance, "failed");
  const needed = statusCount(compliance, "needed");
  const unknown = statusCount(compliance, "unknown");
  const knownStates = Object.entries(compliance.states || {}).filter(([key]) => !["unknown", "no_status", "no status"].includes(key.toLowerCase())).reduce((sum, [, value]) => sum + Number(value || 0), 0);
  const compliantStates = installed + statusCount(compliance, "not_applicable");
  const syncLast = sync.last_synchronization_at || sync.last_completed_at || sync.last_run?.completed_at || sync.persistence?.last_run?.completed_at || "";
  const failedDownloads = Number(content.updates?.failed || 0) + Number(content.files?.failed || 0);
  const missingFiles = content.files?.missing;
  const activeSync = (jobs.items || []).find((job) => String(job.job_type || "").includes("synchronization") && ["queued", "running", "active"].includes(String(job.state || "").toLowerCase()));
  const setupSteps = [
    { name: "Administration access", complete: Boolean(state.token), status: state.token ? "Connected" : "Required", href: "/ui/administration" },
    { name: "Server readiness", complete: Boolean(ready.ready), status: ready.ready ? "Ready" : "Attention required", href: "/ui/administration?section=health" },
    { name: "Products and classifications", complete: Boolean((syncOptions.products || []).length && (syncOptions.classifications || []).length), status: `${(syncOptions.products || []).length} products, ${(syncOptions.classifications || []).length} classifications`, href: "/ui/options#options-products" },
    { name: "Update files and languages", complete: Boolean((syncOptions.languages || []).length && syncOptions.download_mode), status: `${(syncOptions.languages || []).length || "No"} languages; ${syncOptions.download_mode || "not configured"}`, href: "/ui/options#options-files" },
    { name: "Initial synchronization", complete: Boolean(syncLast), status: syncLast || "Never synchronized", href: "/ui/synchronizations" },
    { name: "Pilot computer group", complete: (groups.items || []).some((group) => /pilot|controlled lab/i.test(group.name || "")), status: (groups.items || []).some((group) => /pilot|controlled lab/i.test(group.name || "")) ? "Configured" : "Not configured", href: "/ui/computer-groups" },
    { name: "Update approval", complete: Number(approvalSummary.approved_unique_update_count || 0) > 0, status: Number(approvalSummary.approved_unique_update_count || 0) > 0 ? `${approvalSummary.approved_unique_update_count} unique updates; ${approvalSummary.approval_assignment_count} group assignments` : "No approved updates", href: "/ui/updates?approval=not-approved" },
    { name: "Approved content readiness", complete: content.delivery_mode !== "local" || Number(content.approved_missing_content_update_count || 0) === 0, status: content.delivery_mode === "local" ? `${content.approved_missing_content_update_count || 0} approved updates missing content` : `${String(content.delivery_mode || "").replaceAll("_", " ")} mode`, href: "/ui/content" },
    { name: "Client reporting", complete: Number(computers.total || 0) > 0, status: Number(computers.total || 0) > 0 ? `${computers.total} computers reporting` : "No computers reporting", href: "/ui/computers" },
  ];
  const setupIncomplete = setupSteps.filter((step) => !step.complete);
  const complianceValue = unknown > 0 ? "Incomplete" : knownStates ? percent(compliantStates, knownStates) : "No Status";
  $("environment").innerHTML = `<span aria-hidden="true"></span>${ready.ready ? "Service ready" : "Service attention"}`;
  $("environment").className = `shell-indicator ${ready.ready ? "ok" : "bad"}`;
  setBackgroundActivity(jobs.items || []);
  view.innerHTML = `
    ${pageHeader("Overview", "At a glance status for synchronization, computers, update approvals, downloads, and compliance.", `<div class="command-bar"><button type="button" id="start-guided-workflow">${state.workflowWizardStep > 0 ? "Resume Guided Workflow" : "Start Guided Workflow"}</button><button type="button" id="sync-now" ${activeSync ? 'disabled title="A synchronization is already active"' : ""}>Synchronize Now</button><a href="/ui/updates">View Updates</a><a href="/ui/reports">View Reports</a></div>`)}
    ${setupIncomplete.length ? `<section class="panel setup-panel"><div class="panel-title"><h3>Complete Update Services Setup</h3><span class="hint">${setupIncomplete.length} of ${setupSteps.length} steps require attention</span></div>${table([
      { label: "Step", value: (row) => row.name },
      { label: "State", html: (row) => compactStatus(row.complete ? "Complete" : "Required", row.complete ? "ok" : "warn") },
      { label: "Details", value: (row) => row.status },
      { label: "Action", html: (row) => `<a href="${row.href}">${row.complete ? "Review" : "Configure"}</a>` },
    ], setupSteps, { label: "Update Services setup" })}</section>` : ""}
    <section class="panel"><div class="panel-title"><h3>Microsoft WSUS Administration Workflow</h3><span class="hint">Routine administration stays in this console</span></div><div class="workflow-steps"><a href="/ui/synchronizations"><strong>1. Synchronize</strong><span>Obtain update metadata</span></a><a href="/ui/computers"><strong>2. Evaluate</strong><span>Clients report Needed, Installed, Failed, or Not Applicable</span></a><a href="/ui/computer-groups"><strong>3. Organize</strong><span>Assign computers to deployment groups</span></a><a href="/ui/updates?status=needed"><strong>4. Approve</strong><span>Target updates to computer groups</span></a><a href="/ui/content"><strong>5. Deliver</strong><span>Download locally or route clients to Microsoft</span></a><a href="/ui/reports"><strong>6. Report</strong><span>Verify deployment and compliance</span></a></div></section>
    <section><div class="panel-title"><h3>At A Glance</h3><span class="hint">Current update services state</span></div>
      <dl class="summary-strip">
        <div><dt>Last Synchronization</dt><dd>${escapeHtml(text(syncLast || "Never"))}</dd></div>
        <div><dt>Synchronization</dt><dd>${compactStatus(activeSync?.state || sync.status || (sync.enabled ? "Ready" : "No Status"), activeSync ? "warn" : "")}</dd></div>
        <div><dt>Total Computers</dt><dd>${escapeHtml(text(computers.total ?? "No Status"))}</dd></div>
        <div><dt>Need Updates</dt><dd>${escapeHtml(text(compliance.states && "needed" in compliance.states ? needed : "No Status"))}</dd></div>
        <div><dt>Failed Updates</dt><dd>${escapeHtml(text(compliance.states && "failed" in compliance.states ? failed : "No Status"))}</dd></div>
        <div><dt>Pending Reboot</dt><dd>${escapeHtml(text(compliance.states && "pending_reboot" in compliance.states ? statusCount(compliance, "pending_reboot") : "No Status"))}</dd></div>
        <div><dt>Total Updates</dt><dd>${escapeHtml(text(updates.total ?? "No Status"))}</dd></div>
        <div><dt>Unique Approved Updates</dt><dd>${escapeHtml(text(approvalSummary.approved_unique_update_count ?? "No Status"))}</dd></div>
        <div><dt>Approval Assignments</dt><dd>${escapeHtml(text(approvalSummary.approval_assignment_count ?? "No Status"))}</dd></div>
        <div><dt>Not Approved</dt><dd>${escapeHtml(text(unapprovedUpdates.total ?? "No Status"))}</dd></div>
        <div><dt>Declined</dt><dd>${escapeHtml(text(declinedUpdates.total ?? "No Status"))}</dd></div>
        <div><dt>Content Ready</dt><dd>${escapeHtml(text(content.content_ready_update_count ?? "No Status"))}</dd></div>
        <div><dt>Failed Downloads</dt><dd>${escapeHtml(text(content.updates || content.files ? failedDownloads : "No Status"))}</dd></div>
        <div><dt>Compliance</dt><dd>${escapeHtml(complianceValue)}</dd></div>
        <div><dt>No Status</dt><dd>${escapeHtml(text(compliance.states && "unknown" in compliance.states ? unknown : "No Status"))}</dd></div>
      </dl>
    </section>
    <section class="split">
      <div class="panel"><div class="panel-title"><h3>Unapproved Updates</h3><a href="/ui/updates?approval=not-approved">View Updates</a></div>${updateTable(unapprovedUpdates.items || [])}</div>
      <div class="panel"><div class="panel-title"><h3>Computers Needing Attention</h3><a href="/ui/computers?status=needed">View Computers</a></div>${hostTable((computers.items || []).filter((computer) => Number(computer.needed_count || computer.failed_count || 0) > 0 || computer.reboot_required))}</div>
    </section>
    <section class="split">
      <div class="panel"><div class="panel-title"><h3>Failed Update Installations</h3><a href="/ui/updates?status=failed">View Failed Updates</a></div>${updateTable((updates.items || []).filter((update) => Number(update.failed_count || 0) > 0))}</div>
      <div class="panel"><div class="panel-title"><h3>Current Jobs</h3><a href="/ui/jobs">View Jobs</a></div>${table([
        { label: "Job", value: (row) => row.job_type || row.type },
        { label: "State", html: (row) => compactStatus(row.state || "No Status", ["failed", "cancelled"].includes(String(row.state || "").toLowerCase()) ? "bad" : ["queued", "running"].includes(String(row.state || "").toLowerCase()) ? "warn" : "") },
        { label: "Started", value: (row) => row.started_at || row.created_at },
      ], jobs.items || [], { label: "Current jobs" })}</div>
    </section>
    <section class="split">
      <div class="panel"><div class="panel-title"><h3>Synchronization And Content</h3><a href="/ui/content">View Download Status</a></div><dl class="definition-list"><div><span>Content selected</span><strong>${escapeHtml(text(content.selected_update_count ?? "No Status"))}</strong></div><div><span>Approved missing content</span><strong>${escapeHtml(text(content.approved_missing_content_update_count ?? "No Status"))}</strong></div><div><span>Missing files</span><strong>${escapeHtml(text(missingFiles ?? "No Status"))}</strong></div><div><span>Expected size</span><strong>${escapeHtml(content.expected_download_bytes === undefined || content.expected_download_bytes === null ? "No Status" : formatBytes(content.expected_download_bytes))}</strong></div><div><span>Delivery mode</span><strong>${escapeHtml(String(content.delivery_mode || "No Status").replaceAll("_", " "))}</strong></div></dl></div>
      <div class="panel"><div class="panel-title"><h3>Recent Administrative Actions</h3><a href="/ui/administration?section=audit">Audit Log</a></div>${table([
        { label: "Action", value: (r) => r.action },
        { label: "Outcome", html: (r) => compactStatus(r.outcome || "No Status", ["failed", "denied", "blocked"].includes(String(r.outcome || "").toLowerCase()) ? "bad" : "ok") },
        { label: "Time", value: (r) => r.created_at },
      ], audit, { label: "Recent administrative actions" })}</div>
    </section>
    <section class="panel"><div class="panel-title"><h3>Server Health</h3><a href="/ui/administration?section=health">Open Administration</a></div><dl class="definition-list"><div><span>Readiness</span><strong>${compactStatus(ready.ready ? "Ready" : "Not Ready", ready.ready ? "ok" : "bad")}</strong></div><div><span>Request logs</span><strong>${escapeHtml(text(health.store?.request_log_count ?? "No Status"))}</strong></div><div><span>Jobs</span><strong>${escapeHtml(text(jobs.total ?? "No Status"))}</strong></div><div><span>Store</span><strong>${escapeHtml(text(metrics.store?.database || health.store?.database || "No Status"))}</strong></div></dl></section>
  `;
  $("start-guided-workflow")?.addEventListener("click", () => openWorkflowWizard());
  const syncButton = $("sync-now");
  if (syncButton) syncButton.addEventListener("click", async () => {
    syncButton.disabled = true;
    try {
      const result = await api("/v1/synchronization/run", { method: "POST", body: JSON.stringify({ actor: "web-ui" }) });
      setStatus(`Synchronization requested: ${text(result.state || result.status || "started")}`, "ok");
      navigate("/ui/synchronizations");
    } catch (error) {
      syncButton.disabled = false;
      throw error;
    }
  });
  bindClickableRows();
}

async function renderDirectory(params = {}) {
  const computersPrimary = params.primary === "computers" || state.route === "computers" || state.route === "hosts";
  const [me, status, settings, treeRoot, computers, nonDomain, gpoStatus, gpos, taskTemplates] = await Promise.all([
    optionalApi("/v1/auth/me", { permissions: [], roles: [], resource_scope: {} }),
    optionalApi("/v1/directory/status", { enabled: false }),
    optionalApi("/v1/directory/settings", {}),
    optionalApi("/v1/directory/tree/root", { items: [], total: 0 }),
    optionalApi("/v1/directory/computers?page_size=200", { items: [], total: 0 }),
    optionalApi("/v1/directory/non-domain-clients?page_size=200", { items: [], total: 0 }),
    optionalApi("/v1/group-policy/status", { enabled: false, counts: {} }),
    optionalApi("/v1/group-policy/gpos?page_size=100&sort=display_name&order=asc", { items: [] }),
    optionalApi("/v1/deployment/task-templates", { items: [] }),
  ]);
  const canOnboard = (me.permissions || []).includes("client-onboarding:manage") || (me.roles || []).includes("Global Administrator");
  const rootItems = treeRoot.items || [];
  mergeLazyDirectoryNodes(rootItems);
  state.directoryRootIds = rootItems.map((item) => String(item.id));
  const domainRootId = state.directoryRootIds.find((id) => id !== "non-domain-root");
  if (!state.directoryExpansionInitialized && domainRootId) {
    try {
      await loadDirectoryChildren(domainRootId);
    } catch (error) {
      treeRoot.__error = error.message;
    }
  }
  if (!state.directoryExpansionInitialized && !computersPrimary && state.directoryRootIds.includes("non-domain-root")) {
    try {
      await loadDirectoryChildren("non-domain-root");
    } catch (error) {
      treeRoot.__error = treeRoot.__error || error.message;
    }
  }
  let rows = lazyDirectoryRows(computersPrimary);
  const domainRows = rows.filter((row) => row.branch === "domain");
  const nonDomainItems = nonDomain.items || [];
  if (!state.directoryExpansionInitialized) {
    if (domainRows[0]) state.expandedDirectoryNodes.add(directoryNodeKey(domainRows[0]));
    if (!computersPrimary) {
      const nonDomainRoot = rows.find((row) => row.branch === "non-domain" && row.type === "ou");
      if (nonDomainRoot) state.expandedDirectoryNodes.add(directoryNodeKey(nonDomainRoot));
    }
    state.directoryExpansionInitialized = true;
  }
  state.last.directoryRows = rows;
  state.last.directoryComputers = computers.items || [];
  state.last.directoryGpos = gpos.items || [];
  state.last.deploymentTaskTemplates = taskTemplates.items || [];
  const selectedRecords = rows
    .filter((row) => row.type === "computer" && state.selectedDirectoryComputers.has(directoryComputerKey(row.computer, row.nonDomain ? "wsus" : "ad")))
    .map((row) => row.computer);
  const selectedCount = selectedRecords.length;
  const directoryOperatingSystems = Array.from(new Set(rows
    .filter((row) => row.type === "computer")
    .map((row) => String(row.computer.operating_system || row.computer.os_name || "").trim())
    .filter(Boolean))).sort((left, right) => left.localeCompare(right));
  const directoryComputerGroups = Array.from(new Set(rows
    .filter((row) => row.type === "computer")
    .map((row) => String(row.computer.group_name || row.computer.computer_group || row.computer.group || "").trim())
    .filter(Boolean))).sort((left, right) => left.localeCompare(right));
  view.innerHTML = `
    ${pageHeader(computersPrimary ? "Computers" : "Directory", computersPrimary ? "Active Directory domain tree for computer selection and deployment." : "Select computers from the connected Active Directory tree and deploy client configuration through Group Policy or direct script jobs.", `<div class="command-bar"><button type="button" id="directory-sync" ${status.enabled ? "" : "disabled title=\"Directory synchronization is disabled in Directory Settings\""}>Sync Directory</button><button type="button" id="prepare-wsus-client">Deploy To Selected</button><a href="/ui/administration">Scoped Administrators</a><a href="/ui/options">Directory Settings</a></div>`)}
    ${wsusViewLinks(computersPrimary ? "Computers" : "Directory", [
      { label: "Active Directory Tree", href: "/ui/computers", active: computersPrimary },
      { label: "Directory Operations", href: "/ui/directory", active: !computersPrimary },
      { label: "Scoped Administrators", href: "/ui/administration" },
      { label: "Client Onboarding", href: "/ui/directory" },
    ])}
    <dl class="summary-strip">
      <div><dt>Directory integration</dt><dd>${status.enabled ? "Enabled" : "Disabled"}</dd></div>
      <div><dt>Last directory sync</dt><dd>${escapeHtml(text(status.last_sync_at || status.last_completed_at || status.last_run?.completed_at || "No Status"))}</dd></div>
      <div><dt>Domain computers</dt><dd>${escapeHtml(text(computers.total ?? (computers.items || []).length))}</dd></div>
      <div><dt>Connected WSUS clients</dt><dd>${escapeHtml(text((computers.items || []).filter((item) => item.managed_host_id).length))}</dd></div>
      <div><dt>Non-domain clients</dt><dd>${escapeHtml(text(computersPrimary ? "Directory only" : (nonDomain.total ?? nonDomainItems.length)))}</dd></div>
      <div><dt>Selected</dt><dd>${selectedCount}</dd></div>
    </dl>
    ${(status.__error || treeRoot.__error) ? `<section class="status bad">Directory data is partially available: ${escapeHtml(status.__error || treeRoot.__error)}</section>` : ""}
    <section class="directory-shell">
      <section class="panel tree-panel">
        <div class="panel-title">
          <h3>Computers</h3>
          <span class="hint">Visible objects respect the current administrator scope.</span>
        </div>
        <form id="directory-filter" class="toolbar">
          <input name="search" type="search" placeholder="Search hostname, FQDN, OU, OS, IP, WSUS client ID">
          <select name="branch">
            <option value="">${computersPrimary ? "Domain joined" : "Domain and non-domain"}</option>
            <option value="domain">Domain joined</option>
            ${computersPrimary ? "" : '<option value="non-domain">Non-domain joined</option>'}
          </select>
          <select name="managed" aria-label="Connected clients">
            <option value="">All connection states</option>
            <option value="managed">Connected WSUS clients</option>
            <option value="unmanaged">Not connected to WSUS</option>
          </select>
          <select name="group">
            <option value="">Any computer group</option>
            ${directoryComputerGroups.map((group) => `<option value="${escapeHtml(group.toLowerCase())}">${escapeHtml(group)}</option>`).join("")}
          </select>
          <select name="status">
            <option value="">Any update status</option>
            <option value="needed">Needed</option>
            <option value="failed">Failed</option>
            <option value="installed">Installed</option>
            <option value="pending">Pending reboot</option>
            <option value="no status">No Status</option>
          </select>
          <select name="os">
            <option value="">Any operating system</option>
            ${directoryOperatingSystems.map((os) => `<option value="${escapeHtml(os.toLowerCase())}">${escapeHtml(os)}</option>`).join("")}
          </select>
          <select name="last_seen">
            <option value="">Any last contact</option>
            <option value="7">Within 7 days</option>
            <option value="30">Within 30 days</option>
            <option value="90">Within 90 days</option>
            <option value="stale">More than 90 days</option>
            <option value="never">Never reported</option>
          </select>
          <select name="enabled">
            <option value="">Enabled and disabled</option>
            <option value="true">Enabled</option>
            <option value="false">Disabled</option>
          </select>
        </form>
        <div class="selection-bar">
          <strong id="directory-selection-status" role="status" aria-live="polite"><span id="directory-selection-count">${selectedCount}</span> selected</strong>
          <button type="button" id="clear-directory-selection" ${selectedCount ? "" : "disabled"}>Clear selection</button>
        </div>
        <div id="directory-tree" class="tree-list" role="tree" aria-label="Active Directory computers" aria-multiselectable="true">${directoryTreeHtml(rows)}</div>
      </section>
      <aside class="details-pane">
        <section class="panel" id="directory-details">${directoryDetailsHtml(selectedRecords)}</section>
        <section class="panel" id="deployment-panel">
          <h3>Multi-Computer Deployment</h3>
          <form id="deployment-form" class="form-grid">
            <fieldset class="deployment-methods">
              <legend>Deployment method</legend>
              <label class="deployment-method-option"><input type="radio" name="deployment_method" value="gpo" checked> Group Policy</label>
              <label class="deployment-method-option"><input type="radio" name="deployment_method" value="direct_script"> Direct script</label>
            </fieldset>
            <div id="deployment-gpo-fields" class="deployment-method-fields">
              <label class="form-row">Group Policy object / target scope
                <select name="gpo_target" id="gpo-target">
                  <option value="">Select authorized GPO</option>
                  ${(gpos.items || []).map((gpo) => `<option value="${escapeHtml(gpo.gpo_guid || gpo.id || gpo.guid)}">${escapeHtml(gpo.display_name || gpo.name || gpo.gpo_guid || gpo.id)}</option>`).join("")}
                </select>
              </label>
              <label class="form-row">Update Services URL
                <input name="server_url" value="https://${escapeHtml(window.location.host)}" placeholder="https://server:8531">
              </label>
              <p class="hint">The selected authorized GPO is previewed before any policy change is submitted.</p>
            </div>
            <div id="deployment-script-fields" class="deployment-method-fields" hidden>
              <label class="form-row">Script or task
                <select name="task" id="deployment-task">
                  ${(taskTemplates.items || []).map((template) => `<option value="${escapeHtml(template.id)}">${escapeHtml(template.name || template.id)} (revision ${escapeHtml(text(template.revision || 1))})</option>`).join("") || '<option value="">No approved task templates available</option>'}
                </select>
              </label>
              <p class="hint">Only backend-approved task templates are available. Arbitrary script entry is disabled.</p>
            </div>
            <label class="form-row">Justification
              <textarea name="justification" placeholder="Required before deployment"></textarea>
            </label>
            <dl class="deployment-summary">
              <dt>Selected computers</dt><dd id="deployment-selected-count">${selectedCount}</dd>
              <dt>GPO provider</dt><dd>${escapeHtml(text(gpoStatus.write_provider || gpoStatus.provider_id || gpoStatus.provider || "No Status"))}</dd>
              <dt>GPO write mode</dt><dd>${gpoStatus.write_enabled ? "Enabled" : "Disabled"}</dd>
              <dt>Direct execution</dt><dd>${escapeHtml(text(taskTemplates.provider?.enabled === false ? "Disabled" : (taskTemplates.items || []).length ? "Templates available" : "Unavailable"))}</dd>
              <dt>Authorization</dt><dd>${canOnboard ? "Deployment permitted" : "Read only"}</dd>
            </dl>
            <div class="deployment-command-bar">
              <button type="button" id="deployment-preview" ${canOnboard ? "" : "disabled"}>Preview</button>
              <button type="button" id="deployment-submit" class="primary" disabled>Apply</button>
            </div>
          </form>
          <div id="deployment-result" class="status result-box" role="status" aria-live="polite">${canOnboard ? "Select computers and preview the deployment before applying it." : "Your account cannot manage client deployment."}</div>
        </section>
      </aside>
    </section>
  `;
  bindDirectoryTree();
  bindDirectoryFilters();
  $("clear-directory-selection").addEventListener("click", () => {
    state.selectedDirectoryComputers.clear();
    state.lastDirectorySelectionKey = "";
    updateDirectorySelectionUi();
  });
  $("directory-sync").addEventListener("click", async () => {
    const result = await api("/v1/directory/sync", { method: "POST", body: JSON.stringify({ actor: "web-ui" }) });
    setStatus(`Directory synchronization queued: ${result.job_id || result.state || "running"}`, "ok");
  });
  $("prepare-wsus-client").addEventListener("click", () => $("deployment-preview").focus());
  bindDeploymentActions();
}

function directoryTreeHtml(rows) {
  const html = [];
  let collapsedLevel = null;
  rows.forEach((row, index) => {
    if (collapsedLevel !== null && row.level > collapsedLevel) return;
    if (collapsedLevel !== null && row.level <= collapsedLevel) collapsedLevel = null;
    if (row.type === "ou") {
      const key = directoryNodeKey(row);
      const count = Number(row.node.child_count ?? directoryDescendantComputers(row).length);
      const expanded = state.expandedDirectoryNodes.has(key);
      const expandable = row.node.has_children !== false;
      const loading = state.directoryLoadingNodes.has(String(row.node.id));
      const focused = state.focusedDirectoryNodeKey === key;
      const keyboardEntry = focused || (!state.focusedDirectoryNodeKey && row.branch === "domain" && row.level === 0);
      html.push(`<div class="tree-node branch level-${row.level} ${focused ? "focused" : ""}" data-row="${index}" data-type="ou" data-branch="${row.branch}" data-tree-node-key="${escapeHtml(key)}" data-node-id="${escapeHtml(row.node.id)}" data-level="${row.level}" data-search="${escapeHtml(directorySearchText(row))}" title="${escapeHtml(row.node.distinguished_name || row.node.name)}" role="treeitem" aria-level="${row.level + 1}" ${expandable ? `aria-expanded="${expanded ? "true" : "false"}"` : ""} tabindex="${keyboardEntry ? "0" : "-1"}">
        <span class="tree-object">
          ${directoryTreeGuides(row)}
          ${expandable ? `<button type="button" class="tree-toggle" data-tree-toggle="${escapeHtml(key)}" aria-label="${expanded ? "Collapse" : "Expand"} ${escapeHtml(row.node.name)}" ${loading ? "disabled" : ""}>${loading ? "&#8230;" : expanded ? "&#9662;" : "&#9656;"}</button>` : '<span class="tree-toggle-spacer" aria-hidden="true"></span>'}
          <input type="checkbox" data-select-ou="${index}" aria-label="Select branch">
          ${directoryNodeIcon(row)}
          <span class="tree-name">${escapeHtml(row.node.name)}</span>
        </span>
        <span class="tree-column tree-count">${count}</span>
        <span class="tree-column" aria-hidden="true"></span>
      </div>`);
      if (!expanded) collapsedLevel = row.level;
      return;
    }
    const prefix = row.nonDomain ? "wsus" : "ad";
    const key = directoryComputerKey(row.computer, prefix);
    const availability = directoryComputerAvailability(row.computer);
    const statusText = availability.label || directoryComputerStatus(row.computer);
    const focused = state.focusedDirectoryNodeKey === key;
    const operatingSystem = String(row.computer.operating_system || row.computer.os_name || "").toLowerCase();
    const lastSeen = row.computer.last_status_report_at || row.computer.last_contacted_at || row.computer.last_seen_at || row.computer.last_seen || "";
    const computerGroup = String(row.computer.group_name || row.computer.computer_group || row.computer.group || "").toLowerCase();
    html.push(`<div class="tree-node computer level-${row.level} ${state.selectedDirectoryComputers.has(key) ? "selected" : ""} ${focused ? "focused" : ""} ${availability.state}" data-key="${escapeHtml(key)}" data-tree-node-key="${escapeHtml(key)}" ${row.computer.managed_host_id ? `data-href="/ui/computers/${escapeHtml(row.computer.managed_host_id)}"` : ""} data-row="${index}" data-type="computer" data-branch="${row.branch}" data-level="${row.level}" data-managed="${row.computer.managed_host_id || row.nonDomain ? "managed" : "unmanaged"}" data-group="${escapeHtml(computerGroup)}" data-enabled="${row.computer.enabled === false ? "false" : "true"}" data-availability="${escapeHtml(availability.state)}" data-status="${escapeHtml(directoryComputerStatus(row.computer).toLowerCase())}" data-os="${escapeHtml(operatingSystem)}" data-last-seen="${escapeHtml(lastSeen)}" data-search="${escapeHtml(directorySearchText(row))}" title="${escapeHtml(row.computer.distinguished_name || directoryComputerName(row.computer))}" role="treeitem" aria-level="${row.level + 1}" aria-selected="${state.selectedDirectoryComputers.has(key) ? "true" : "false"}" tabindex="${focused ? "0" : "-1"}">
      <span class="tree-object">
        ${directoryTreeGuides(row)}
        <span class="tree-toggle-spacer" aria-hidden="true"></span>
        <input type="checkbox" data-select-computer="${escapeHtml(key)}" ${state.selectedDirectoryComputers.has(key) ? "checked" : ""} ${row.computer.selectable === false ? "disabled" : ""}>
        ${directoryNodeIcon(row)}
        <span class="tree-name">${escapeHtml(directoryComputerName(row.computer))}</span>
      </span>
      <span class="tree-column tree-status ${escapeHtml(availability.state)}" title="Availability: ${escapeHtml(availability.label || "Unknown")}; Update status: ${escapeHtml(directoryComputerStatus(row.computer))}"><span class="tree-state-indicator" aria-hidden="true"></span>${escapeHtml(statusText)}</span>
      <span class="tree-column tree-source">${escapeHtml(row.nonDomain ? "Non-Domain" : (row.computer.managed_host_id ? "Matched" : "AD Only"))}</span>
    </div>`);
  });
  return html.join("");
}

function directoryTreeGuides(row) {
  const guides = Array.isArray(row.guides) ? row.guides : [];
  return `<span class="tree-guides" aria-hidden="true">${guides.map((continues, index) => {
    const classes = ["tree-guide"];
    if (continues) classes.push("continue");
    if (index === guides.length - 1) classes.push("elbow");
    return `<span class="${classes.join(" ")}"></span>`;
  }).join("")}</span>`;
}

function directoryDescendantComputers(row) {
  if (!row || row.type !== "ou") return [];
  const dn = String(row.node?.distinguished_name || "").toLowerCase();
  const startIndex = (state.last.directoryRows || []).indexOf(row);
  const descendants = [];
  for (let index = startIndex + 1; index < (state.last.directoryRows || []).length; index += 1) {
    const candidate = state.last.directoryRows[index];
    if (candidate.level <= row.level) break;
    if (candidate.type === "computer") descendants.push(candidate);
  }
  if (descendants.length) return descendants;
  return (state.last.directoryRows || []).filter((candidate) => {
    if (candidate.type !== "computer") return false;
    if (row.branch === "non-domain") return candidate.branch === "non-domain";
    if (!dn) return candidate.branch === "domain";
    return String(candidate.computer.distinguished_name || "").toLowerCase().endsWith(dn);
  });
}

function selectedDirectoryRecords() {
  return (state.last.directoryRows || [])
    .filter((row) => row.type === "computer" && state.selectedDirectoryComputers.has(directoryComputerKey(row.computer, row.nonDomain ? "wsus" : "ad")))
    .map((row) => row.computer);
}

function updateDirectorySelectionUi() {
  const selectedRecords = selectedDirectoryRecords();
  const count = selectedRecords.length;
  const countEl = $("directory-selection-count");
  if (countEl) countEl.textContent = String(count);
  const selectionStatus = $("directory-selection-status");
  if (selectionStatus) selectionStatus.setAttribute("aria-label", `${count} computers selected`);
  const clearButton = $("clear-directory-selection");
  if (clearButton) clearButton.disabled = count === 0;
  const deploymentCount = $("deployment-selected-count");
  if (deploymentCount) deploymentCount.textContent = String(count);
  const details = $("directory-details");
  if (details) details.innerHTML = directoryDetailsHtml(selectedRecords);
  view.querySelectorAll("[data-key]").forEach((node) => {
    const selected = state.selectedDirectoryComputers.has(node.dataset.key);
    node.classList.toggle("selected", selected);
    node.setAttribute("aria-selected", selected ? "true" : "false");
    const checkbox = node.querySelector("[data-select-computer]");
    if (checkbox) checkbox.checked = selected;
  });
  updateDirectoryBranchCheckboxes();
  bindDirectorySelectionRemove();
  invalidateDeploymentPreview();
  updateShellStatus();
}

function updateDirectoryBranchCheckboxes() {
  view.querySelectorAll("[data-select-ou]").forEach((checkbox) => {
    const row = state.last.directoryRows[Number(checkbox.dataset.selectOu)];
    const descendants = directoryDescendantComputers(row).filter((candidate) => candidate.type === "computer");
    const selectable = descendants.filter((candidate) => candidate.computer.selectable !== false);
    const selected = selectable.filter((candidate) => state.selectedDirectoryComputers.has(directoryComputerKey(candidate.computer, candidate.nonDomain ? "wsus" : "ad")));
    checkbox.checked = Boolean(selectable.length && selected.length === selectable.length);
    checkbox.indeterminate = Boolean(selected.length && selected.length < selectable.length);
    checkbox.disabled = !selectable.length && !row?.node?.has_children;
  });
}

function directoryDetailsHtml(selectedRecords) {
  if (!selectedRecords.length) {
    return `<h3>Details</h3><p class="hint">Select a computer or OU to view membership, WSUS match status, and onboarding eligibility.</p>`;
  }
  if (selectedRecords.length > 1) {
    const managed = selectedRecords.filter((item) => item.managed_host_id).length;
    return `<h3>Selection Summary</h3><dl class="deployment-summary"><dt>Selected computers</dt><dd>${selectedRecords.length}</dd><dt>Matched to WSUS</dt><dd>${managed}</dd><dt>AD only</dt><dd>${selectedRecords.length - managed}</dd></dl>
      <div class="selected-list">${selectedRecords.map((item) => {
        const key = directoryComputerKey(item, item.distinguished_name ? "ad" : "wsus");
        return `<div class="selected-item"><span>${escapeHtml(directoryComputerName(item))}</span><button type="button" data-remove-directory-selection="${escapeHtml(key)}">Remove</button></div>`;
      }).join("")}</div>`;
  }
  const item = selectedRecords[0];
  const dn = String(item.distinguished_name || "");
  const ou = dn.split(",").slice(1).join(",");
  const availability = directoryComputerAvailability(item);
  const availabilityTone = availability.state === "online" ? "ok" : ["offline", "unreachable"].includes(availability.state) ? "bad" : "";
  const updateState = directoryComputerStatus(item);
  const updateStatusAction = item.managed_host_id
    ? `<div class="actions"><a href="/ui/computers/${escapeHtml(item.managed_host_id)}?tab=updates">View Installed And Needed Updates</a></div>`
    : '<p class="hint">This Active Directory computer has not been matched to a reporting WSUS client, so per-update installation status is not available yet.</p>';
  return `<h3>${escapeHtml(directoryComputerName(item))}</h3>
    <dl class="details-list">
      <dt>Hostname</dt><dd>${escapeHtml(text(item.sam_account_name || item.name || item.display_name))}</dd>
      <dt>FQDN</dt><dd>${escapeHtml(text(item.dns_host_name || item.fqdn))}</dd>
      <dt>OU</dt><dd>${escapeHtml(text(ou))}</dd>
      <dt>Distinguished Name</dt><dd>${escapeHtml(text(item.distinguished_name))}</dd>
      <dt>Operating System</dt><dd>${escapeHtml(text(item.operating_system || item.os_name))}</dd>
      <dt>Computer Group</dt><dd>${escapeHtml(text(item.group_name || item.computer_group || item.group || "No Status"))}</dd>
      <dt>IP Address</dt><dd>${escapeHtml(text(item.ip_address))}</dd>
      <dt>DNS</dt><dd>${escapeHtml(text(item.dns_host_name || item.fqdn))}</dd>
      <dt>WSUS Client ID</dt><dd>${escapeHtml(text(item.wsus_client_id))}</dd>
      <dt>Last Check-in</dt><dd>${escapeHtml(text(item.last_contacted_at || item.last_seen_at))}</dd>
      <dt>Last Status Report</dt><dd>${escapeHtml(text(item.last_status_report_at || item.last_contacted_at || item.last_seen_at))}</dd>
      <dt>Last Boot</dt><dd>${escapeHtml(text(item.last_boot_at || item.last_boot_time))}</dd>
      <dt>Availability</dt><dd>${compactStatus(availability.label || "Unknown", availabilityTone)}</dd>
      <dt>Pending Reboot</dt><dd>${compactStatus(item.reboot_required ? "Pending Reboot" : "No Status", item.reboot_required ? "warn" : "")}</dd>
      <dt>Needed Updates</dt><dd>${escapeHtml(text(item.needed_update_count ?? item.needed_updates ?? "No Status"))}</dd>
      <dt>Failed Updates</dt><dd>${escapeHtml(text(item.failed_update_count ?? item.failed_updates ?? "No Status"))}</dd>
      <dt>Compliance</dt><dd>${escapeHtml(text(item.compliance_percent ?? item.compliance ?? "No Status"))}</dd>
      <dt>Client Version</dt><dd>${escapeHtml(text(item.client_version || item.agent_version || "No Status"))}</dd>
      <dt>Assigned GPO</dt><dd>${escapeHtml(text(item.assigned_gpo || item.source_gpo || "No Status"))}</dd>
      <dt>Deployment Eligibility</dt><dd>${compactStatus(item.selectable === false ? "Not selectable" : "Eligible", item.selectable === false ? "bad" : "ok")}</dd>
      <dt>Policy State</dt><dd>${compactStatus(item.policy_state || item.match_method || "No Status")}</dd>
      <dt>Update State</dt><dd>${compactStatus(updateState, String(updateState).toLowerCase().includes("failed") ? "bad" : String(updateState).toLowerCase().includes("needed") ? "warn" : "")}</dd>
    </dl>${updateStatusAction}`;
}

function compactStatus(value, tone = "") {
  return `<span class="compact-status ${escapeHtml(tone)}"><span aria-hidden="true"></span>${escapeHtml(text(value))}</span>`;
}

function bindDirectorySelectionRemove() {
  view.querySelectorAll("[data-remove-directory-selection]").forEach((button) => {
    button.addEventListener("click", () => {
      state.selectedDirectoryComputers.delete(button.dataset.removeDirectorySelection);
      updateDirectorySelectionUi();
    });
  });
}

function bindDirectoryTree() {
  const tree = $("directory-tree");
  const focusRow = (row) => {
    if (!row) return;
    state.focusedDirectoryNodeKey = row.dataset.treeNodeKey || "";
    tree.querySelectorAll(".tree-node").forEach((candidate) => {
      const active = candidate === row;
      candidate.tabIndex = active ? 0 : -1;
      candidate.classList.toggle("focused", active);
    });
    row.focus({ preventScroll: true });
  };
  const selectableComputerRows = () => Array.from(tree.querySelectorAll('.tree-node.computer')).filter((row) => {
    const checkbox = row.querySelector('[data-select-computer]');
    return row.offsetParent !== null && checkbox && !checkbox.disabled;
  });
  const selectComputerRow = (row, options = {}) => {
    if (!row || row.dataset.type !== "computer") return;
    const checkbox = row.querySelector('[data-select-computer]');
    if (!checkbox || checkbox.disabled) return;
    const key = row.dataset.key;
    if (options.range) {
      const rows = selectableComputerRows();
      const anchorIndex = rows.findIndex((candidate) => candidate.dataset.key === state.lastDirectorySelectionKey);
      const targetIndex = rows.indexOf(row);
      const startIndex = anchorIndex >= 0 ? anchorIndex : targetIndex;
      if (!options.additive) state.selectedDirectoryComputers.clear();
      for (const candidate of rows.slice(Math.min(startIndex, targetIndex), Math.max(startIndex, targetIndex) + 1)) {
        state.selectedDirectoryComputers.add(candidate.dataset.key);
      }
      if (!state.lastDirectorySelectionKey) state.lastDirectorySelectionKey = key;
    } else if (options.toggle) {
      if (state.selectedDirectoryComputers.has(key)) state.selectedDirectoryComputers.delete(key);
      else state.selectedDirectoryComputers.add(key);
      state.lastDirectorySelectionKey = key;
    } else {
      state.selectedDirectoryComputers.clear();
      state.selectedDirectoryComputers.add(key);
      state.lastDirectorySelectionKey = key;
    }
    updateDirectorySelectionUi();
  };
  const toggleBranch = async (key, expand = null) => {
    state.focusedDirectoryNodeKey = key;
    const shouldExpand = expand === null ? !state.expandedDirectoryNodes.has(key) : expand;
    if (shouldExpand) {
      const currentRow = (state.last.directoryRows || []).find((row) => row.type === "ou" && directoryNodeKey(row) === key);
      if (currentRow?.node?.has_children) await loadDirectoryChildren(currentRow.node.id);
      state.expandedDirectoryNodes.add(key);
    }
    else state.expandedDirectoryNodes.delete(key);
    await renderDirectory();
    const focused = Array.from(view.querySelectorAll("[data-tree-node-key]")).find((row) => row.dataset.treeNodeKey === key);
    if (focused) focused.focus({ preventScroll: true });
  };
  view.querySelectorAll("[data-tree-toggle]").forEach((button) => {
    button.addEventListener("click", () => toggleBranch(button.dataset.treeToggle));
  });
  tree.querySelectorAll(".tree-node").forEach((row) => {
    row.addEventListener("click", (event) => {
      if (event.target.closest("button, input")) return;
      focusRow(row);
      if (row.dataset.type === "computer") {
        selectComputerRow(row, { range: event.shiftKey, toggle: event.ctrlKey || event.metaKey, additive: (event.ctrlKey || event.metaKey) && event.shiftKey });
      }
    });
    row.addEventListener("dblclick", (event) => {
      if (event.target.closest("button, input")) return;
      if (row.dataset.type === "ou") toggleBranch(row.dataset.treeNodeKey);
      if (row.dataset.type === "computer" && row.dataset.href) navigate(row.dataset.href);
    });
    row.addEventListener("keydown", (event) => {
      const selectAll = (event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "a";
      if (event.target !== row || (!selectAll && !["ArrowDown", "ArrowUp", "ArrowRight", "ArrowLeft", "Home", "End", "Enter", " ", "Escape"].includes(event.key))) return;
      const visibleRows = Array.from(tree.querySelectorAll(".tree-node")).filter((candidate) => candidate.offsetParent !== null);
      const index = visibleRows.indexOf(row);
      if (event.key === "ArrowDown" || event.key === "ArrowUp") {
        const target = event.key === "ArrowDown" ? (visibleRows[index + 1] || row) : (visibleRows[index - 1] || row);
        focusRow(target);
        if (event.shiftKey && target.dataset.type === "computer") selectComputerRow(target, { range: true, additive: event.ctrlKey || event.metaKey });
      }
      if (event.key === "Home") focusRow(visibleRows[0]);
      if (event.key === "End") focusRow(visibleRows[visibleRows.length - 1]);
      if (selectAll) {
        state.selectedDirectoryComputers.clear();
        for (const candidate of selectableComputerRows()) state.selectedDirectoryComputers.add(candidate.dataset.key);
        updateDirectorySelectionUi();
      }
      if (event.key === "Escape") {
        state.selectedDirectoryComputers.clear();
        state.lastDirectorySelectionKey = "";
        updateDirectorySelectionUi();
      }
      if (event.key === "Enter" && row.dataset.type === "ou") toggleBranch(row.dataset.treeNodeKey);
      if (event.key === "ArrowRight" && row.dataset.type === "ou") {
        if (row.getAttribute("aria-expanded") !== "true") toggleBranch(row.dataset.treeNodeKey, true);
        else if (visibleRows[index + 1] && Number(visibleRows[index + 1].dataset.level) > Number(row.dataset.level)) focusRow(visibleRows[index + 1]);
      }
      if (event.key === "ArrowLeft") {
        if (row.dataset.type === "ou" && row.getAttribute("aria-expanded") === "true") toggleBranch(row.dataset.treeNodeKey, false);
        else {
          const parent = visibleRows.slice(0, index).reverse().find((candidate) => candidate.dataset.type === "ou" && Number(candidate.dataset.level) < Number(row.dataset.level));
          focusRow(parent || row);
        }
      }
      if (event.key === " ") {
        const checkbox = row.querySelector("input[type=checkbox]:not(:disabled)");
        if (checkbox) {
          checkbox.checked = !checkbox.checked;
          checkbox.dispatchEvent(new Event("change", { bubbles: true }));
        }
      }
      event.preventDefault();
    });
  });
  view.querySelectorAll("[data-select-computer]").forEach((checkbox) => {
    checkbox.addEventListener("change", () => {
      if (checkbox.checked) state.selectedDirectoryComputers.add(checkbox.dataset.selectComputer);
      else state.selectedDirectoryComputers.delete(checkbox.dataset.selectComputer);
      state.lastDirectorySelectionKey = checkbox.dataset.selectComputer;
      updateDirectorySelectionUi();
    });
  });
  view.querySelectorAll("[data-select-ou]").forEach((checkbox) => {
    checkbox.addEventListener("change", async () => {
      let row = state.last.directoryRows[Number(checkbox.dataset.selectOu)];
      const checked = checkbox.checked;
      if (checked && row?.node?.has_children) {
        checkbox.disabled = true;
        await loadDirectorySubtree(row.node.id);
        await renderDirectory();
        row = (state.last.directoryRows || []).find((candidate) => candidate.type === "ou" && String(candidate.node.id) === String(row.node.id));
      }
      for (const candidate of directoryDescendantComputers(row)) {
        if (candidate.computer.selectable === false) continue;
        const key = directoryComputerKey(candidate.computer, candidate.nonDomain ? "wsus" : "ad");
        if (checked) state.selectedDirectoryComputers.add(key);
        else state.selectedDirectoryComputers.delete(key);
      }
      updateDirectorySelectionUi();
    });
  });
  bindDirectorySelectionRemove();
  updateDirectoryBranchCheckboxes();
}

function bindDirectoryFilters() {
  const form = $("directory-filter");
  let rows = state.last.directoryRows || [];
  const apply = () => {
    const data = new FormData(form);
    const search = String(data.get("search") || "").toLowerCase();
    const branch = String(data.get("branch") || "");
    const managed = String(data.get("managed") || "");
    const group = String(data.get("group") || "");
    const status = String(data.get("status") || "");
    const os = String(data.get("os") || "");
    const lastSeen = String(data.get("last_seen") || "");
    const enabled = String(data.get("enabled") || "");
    const active = Boolean(search || branch || managed || group || status || os || lastSeen || enabled);
    const visibleRows = new Set();
    const now = Date.now();
    const computerMatches = (row) => {
      if (row.type !== "computer") return false;
      const item = row.computer;
      const searchable = directorySearchText(row);
      const itemBranch = row.branch;
      const itemManaged = item.managed_host_id || row.nonDomain ? "managed" : "unmanaged";
      const itemGroup = String(item.group_name || item.computer_group || item.group || "").toLowerCase();
      const itemStatus = directoryComputerStatus(item).toLowerCase();
      const itemEnabled = item.enabled === false ? "false" : "true";
      const itemOs = String(item.operating_system || item.os_name || "").toLowerCase();
      const lastValue = item.last_status_report_at || item.last_contacted_at || item.last_seen_at || item.last_seen || "";
      const lastTime = Date.parse(lastValue);
      const ageDays = Number.isFinite(lastTime) ? (now - lastTime) / 86400000 : null;
      const matchesLastSeen = !lastSeen
        || (lastSeen === "never" && ageDays === null)
        || (lastSeen === "stale" && ageDays !== null && ageDays > 90)
        || (/^\d+$/.test(lastSeen) && ageDays !== null && ageDays <= Number(lastSeen));
      return (!search || searchable.includes(search))
        && (!branch || itemBranch === branch)
        && (!managed || itemManaged === managed)
        && (!group || itemGroup === group)
        && (!status || itemStatus.includes(status))
        && (!os || itemOs === os)
        && matchesLastSeen
        && (!enabled || itemEnabled === enabled);
    };
    rows.forEach((row, index) => {
      if (search && row.type === "ou" && directorySearchText(row).includes(search)) {
        visibleRows.add(index);
        let parentLevel = row.level - 1;
        for (let parentIndex = index - 1; parentIndex >= 0 && parentLevel >= 0; parentIndex -= 1) {
          const candidate = rows[parentIndex];
          if (candidate.type === "ou" && candidate.level === parentLevel && candidate.branch === row.branch) {
            visibleRows.add(parentIndex);
            state.expandedDirectoryNodes.add(directoryNodeKey(candidate));
            parentLevel -= 1;
          }
        }
      }
      if (!computerMatches(row)) return;
      visibleRows.add(index);
      let parentLevel = row.level - 1;
      for (let parentIndex = index - 1; parentIndex >= 0 && parentLevel >= 0; parentIndex -= 1) {
        const candidate = rows[parentIndex];
        if (candidate.type === "ou" && candidate.level === parentLevel && candidate.branch === row.branch) {
          visibleRows.add(parentIndex);
          state.expandedDirectoryNodes.add(directoryNodeKey(candidate));
          parentLevel -= 1;
        }
      }
    });
    if (!active) rows.forEach((_, index) => visibleRows.add(index));
    const tree = $("directory-tree");
    tree.innerHTML = directoryTreeHtml(rows);
    bindDirectoryTree();
    tree.querySelectorAll(".tree-node").forEach((node) => node.classList.toggle("filtered-out", !visibleRows.has(Number(node.dataset.row))));
    const resultCount = Array.from(visibleRows).filter((index) => rows[index]?.type === "computer").length;
    tree.setAttribute("aria-label", active ? `Active Directory computers, ${resultCount} matching computers` : "Active Directory computers");
  };
  let searchTimer = null;
  form.querySelectorAll("input, select").forEach((control) => control.addEventListener("input", async () => {
    if (control.name !== "search") {
      if (control.name === "managed" && control.value) {
        const domainRootId = state.directoryRootIds.find((id) => id !== "non-domain-root");
        if (domainRootId) {
          await loadDirectorySubtree(domainRootId);
          rows = lazyDirectoryRows(state.route === "computers" || state.route === "hosts");
          state.last.directoryRows = rows;
        }
      }
      apply();
      return;
    }
    window.clearTimeout(searchTimer);
    const query = String(control.value || "").trim();
    if (query.length < 2) {
      apply();
      return;
    }
    searchTimer = window.setTimeout(async () => {
      try {
        const result = await api(`/v1/directory/search?q=${encodeURIComponent(query)}&page=1&page_size=200`);
        mergeDirectorySearchResults(result.items || []);
        rows = lazyDirectoryRows(state.route === "computers" || state.route === "hosts");
        state.last.directoryRows = rows;
        apply();
      } catch (error) {
        setStatus(`Directory search failed: ${error.message}`, "bad");
      }
    }, 300);
  }));
  apply();
}

function selectedDirectoryIds() {
  return (state.last.directoryRows || [])
    .filter((row) => row.type === "computer" && !row.nonDomain && state.selectedDirectoryComputers.has(directoryComputerKey(row.computer, "ad")))
    .map((row) => Number(row.computer.computer_id ?? row.computer.id))
    .filter((id) => Number.isInteger(id));
}

function deploymentPayload() {
  const form = $("deployment-form");
  const data = new FormData(form);
  const serverUrl = String(data.get("server_url") || "").trim();
  const reason = String(data.get("justification") || "").trim();
  return {
    deployment_method: data.get("deployment_method"),
    directory_computer_ids: selectedDirectoryIds(),
    gpo_target: String(data.get("gpo_target") || "").trim(),
    task: data.get("task"),
    server_url: serverUrl,
    justification: reason,
  };
}

function deploymentPayloadKey(payload) {
  return JSON.stringify({
    deployment_method: payload.deployment_method,
    directory_computer_ids: [...payload.directory_computer_ids].sort((a, b) => a - b),
    gpo_target: payload.gpo_target,
    task: payload.task,
    server_url: payload.server_url,
    justification: payload.justification,
  });
}

function invalidateDeploymentPreview(message = "Preview required before Apply.") {
  state.deploymentPreviewKey = "";
  state.deploymentPreview = null;
  const submit = $("deployment-submit");
  if (submit) submit.disabled = true;
  const resultBox = $("deployment-result");
  if (resultBox && resultBox.dataset.previewed === "true") {
    resultBox.className = "status result-box";
    resultBox.dataset.previewed = "false";
    resultBox.textContent = message;
  }
}

function updateDeploymentMethodUi() {
  const method = String(new FormData($("deployment-form")).get("deployment_method") || "gpo");
  $("deployment-gpo-fields").hidden = method !== "gpo";
  $("deployment-script-fields").hidden = method !== "direct_script";
  invalidateDeploymentPreview("Deployment method changed. Preview the updated deployment before Apply.");
}

function wsusPolicyRegistryValues(serverUrl) {
  return [
    {
      key: "HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsUpdate",
      value_name: "WUServer",
      value: serverUrl,
      type: "String",
    },
    {
      key: "HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsUpdate",
      value_name: "WUStatusServer",
      value: serverUrl,
      type: "String",
    },
    {
      key: "HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU",
      value_name: "UseWUServer",
      value: 1,
      type: "DWord",
    },
  ];
}

function groupPolicyDeploymentPayload(payload, previewHash = "") {
  const request = {
    action: "set_registry_value",
    target: payload.gpo_target,
    changes: { registry_values: wsusPolicyRegistryValues(payload.server_url) },
    actor: "web-ui",
    reason: payload.justification || "WebUI Group Policy deployment preview",
  };
  if (previewHash) request.preview_hash = previewHash;
  return request;
}

function directScriptDeploymentPayload(payload, previewHash = "") {
  const template = (state.last.deploymentTaskTemplates || []).find((item) => item.id === payload.task);
  const request = {
    template_id: payload.task,
    computer_ids: payload.directory_computer_ids,
    parameters: {},
    justification: payload.justification,
  };
  if (template?.revision) request.template_revision = Number(template.revision);
  if (previewHash) request.preview_hash = previewHash;
  return request;
}

function deploymentSummaryHtml(payload, result, mode) {
  const selected = selectedDirectoryRecords();
  const blocked = result.blocked_reasons || [];
  const warnings = result.warnings || [];
  return `<strong>${escapeHtml(mode)}</strong>
    <dl class="deployment-summary">
      <dt>Selected computers</dt><dd>${selected.length}</dd>
      <dt>Deployment method</dt><dd>${payload.deployment_method === "gpo" ? "Group Policy" : "Direct Script"}</dd>
      <dt>Task</dt><dd>${escapeHtml(payload.task || "Configure Update Services client policy")}</dd>
      ${payload.deployment_method === "gpo" ? `<dt>Target GPO</dt><dd>${escapeHtml(payload.gpo_target || "No GPO selected")}</dd>` : ""}
      <dt>Affected computers</dt><dd>${escapeHtml(text(result.affected_computer_count ?? result.target_count ?? selected.length))}</dd>
      <dt>Blocked reasons</dt><dd>${blocked.length}</dd>
      <dt>Warnings</dt><dd>${warnings.length}</dd>
    </dl>
    ${blocked.length ? `<div class="status bad"><strong>Blocked</strong><p>${escapeHtml(blocked.join(", "))}</p></div>` : ""}
    ${warnings.length ? `<div class="status"><strong>Warnings</strong><p>${escapeHtml(warnings.join(", "))}</p></div>` : ""}
    <h4>Selected Computers</h4>
    <div class="selected-list">${selected.slice(0, 30).map((item) => `<div class="selected-item"><span>${escapeHtml(directoryComputerName(item))}</span>${badge(directoryComputerStatus(item))}</div>`).join("")}${selected.length > 30 ? `<p class="hint">+${escapeHtml(selected.length - 30)} more selected computers</p>` : ""}</div>`;
}

function deploymentErrorHtml(error) {
  const details = Array.isArray(error?.payload?.details) ? error.payload.details : [];
  const blocked = error?.payload?.blocked_reasons || [];
  const guidance = error?.status === 409
    ? "The preview is stale or the target changed. Preview the deployment again before applying it."
    : error?.status === 403
      ? "Your account is not authorized for one or more selected targets."
      : "";
  return `<strong>Deployment request failed</strong><p>${escapeHtml(error?.message || "The deployment request failed.")}</p>${guidance ? `<p>${escapeHtml(guidance)}</p>` : ""}${blocked.length ? `<div class="status bad"><strong>Blocked</strong><p>${escapeHtml(blocked.join(", "))}</p></div>` : ""}${details.length ? `<ul>${details.map((detail) => `<li>${escapeHtml(`${(detail.loc || []).join(".")}: ${detail.msg || "Invalid value"}`)}</li>`).join("")}</ul>` : ""}`;
}

function normalizedDeploymentState(value) {
  const stateValue = String(value || "pending").toLowerCase().replaceAll("_", "-");
  if (["completed", "complete", "succeeded", "successful", "success"].includes(stateValue)) return "successful";
  if (["failed", "error"].includes(stateValue)) return "failed";
  if (["cancelled", "canceled"].includes(stateValue)) return "cancelled";
  if (["partial", "partially-completed"].includes(stateValue)) return "partial";
  if (["unreachable", "offline"].includes(stateValue)) return "unreachable";
  if (["running", "in-progress", "executing"].includes(stateValue)) return "running";
  if (["queued", "pending", "planned"].includes(stateValue)) return stateValue === "queued" ? "queued" : "pending";
  return "pending";
}

function deploymentStateIndicator(value) {
  const normalized = normalizedDeploymentState(value);
  const tone = normalized === "successful" ? "ok" : ["failed", "unreachable", "cancelled", "partial"].includes(normalized) ? "bad" : "warn";
  return `<span class="deployment-state ${tone}"><span aria-hidden="true"></span>${escapeHtml(normalized.replace("-", " "))}</span>`;
}

function deploymentComputerResults(job) {
  const candidates = [job?.computer_results, job?.results, job?.target_results, job?.metadata?.computer_results, job?.metadata?.results];
  return candidates.find((items) => Array.isArray(items)) || [];
}

function deploymentProgressHtml(job, targets) {
  const results = deploymentComputerResults(job);
  const byIdentity = new Map();
  results.forEach((item) => {
    [item.computer_id, item.directory_computer_id, item.id, item.computer_name, item.name, item.fqdn].filter((value) => value !== undefined && value !== null).forEach((value) => byIdentity.set(String(value).toLowerCase(), item));
  });
  const rows = targets.map((target) => {
    const keys = [target.id, target.object_guid, target.name, target.dns_host_name, target.fqdn].filter((value) => value !== undefined && value !== null).map((value) => String(value).toLowerCase());
    const result = keys.map((key) => byIdentity.get(key)).find(Boolean);
    const stateValue = result?.state || result?.status || job?.state || "queued";
    const detail = result?.redacted_error || result?.error || result?.message || (results.length ? "No result reported for this computer." : "Awaiting per-computer execution result from the deployment service.");
    const output = result?.output_excerpt || result?.output || result?.stdout || result?.stderr || "";
    return `<tr><td>${escapeHtml(directoryComputerName(target))}</td><td>${deploymentStateIndicator(stateValue)}</td><td>${escapeHtml(text(detail))}</td><td>${output ? `<details><summary>View output</summary><pre class="deployment-output">${escapeHtml(text(output))}</pre></details>` : ""}</td></tr>`;
  }).join("");
  const total = Number(job?.progress_total ?? job?.target_count ?? targets.length) || targets.length;
  const current = Number(job?.progress_current ?? results.filter((item) => ["successful", "failed", "cancelled", "unreachable"].includes(normalizedDeploymentState(item.state || item.status))).length) || 0;
  return `<div class="deployment-job-summary"><strong>Deployment ${escapeHtml(text(job?.id || job?.deployment_id || job?.job_id))}</strong>${deploymentStateIndicator(job?.state || job?.deployment_state || "queued")}<span>${current} of ${total} processed</span></div>
    <progress class="deployment-progress" max="${Math.max(total, 1)}" value="${Math.min(current, total)}">${current} of ${total}</progress>
    <div class="table-wrap deployment-results"><table><thead><tr><th>Computer</th><th>Status</th><th>Details</th><th>Execution Output</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

function deploymentActionControlsHtml(deployment) {
  const stateValue = normalizedDeploymentState(deployment?.state || deployment?.deployment_state);
  const id = deployment?.id || deployment?.deployment_id;
  if (!id) return "";
  const canCancel = ["queued", "pending", "running"].includes(stateValue);
  const canRetry = ["failed", "partial"].includes(stateValue);
  if (!canCancel && !canRetry) return "";
  return `<div class="deployment-command-bar">
    ${canRetry ? `<button type="button" data-deployment-action="retry" data-deployment-id="${escapeHtml(id)}">Retry Failed Targets</button>` : ""}
    ${canCancel ? `<button type="button" data-deployment-action="cancel" data-deployment-id="${escapeHtml(id)}">Cancel Deployment</button>` : ""}
  </div>`;
}

function bindDeploymentResultActions(targets, resultBox) {
  resultBox.querySelectorAll("[data-deployment-action]").forEach((button) => {
    button.addEventListener("click", async () => {
      const action = button.dataset.deploymentAction;
      const deploymentId = button.dataset.deploymentId;
      const values = await openDialog({
        title: action === "cancel" ? "Cancel Deployment" : "Retry Failed Targets",
        message: action === "cancel"
          ? "Cancel pending work for this deployment? Running target work may finish before cancellation is observed."
          : "Create a retry for failed and unreachable targets only? Successful targets will not run again.",
        confirmLabel: action === "cancel" ? "Cancel Deployment" : "Retry",
        danger: action === "cancel",
        fields: '<label class="form-row">Justification <textarea name="justification" required></textarea></label>',
      });
      if (!values) return;
      const justification = String(values.justification || "").trim();
      if (!justification) return;
      button.disabled = true;
      try {
        const updated = await api(`/v1/deployments/${encodeURIComponent(deploymentId)}/${action}`, {
          method: "POST",
          headers: { "Idempotency-Key": crypto.randomUUID() },
          body: JSON.stringify({ justification }),
        });
        resultBox.innerHTML = `<strong>${action === "cancel" ? "Cancellation requested" : "Retry queued"}</strong>${deploymentProgressHtml(updated, targets)}${deploymentActionControlsHtml(updated)}`;
        bindDeploymentResultActions(targets, resultBox);
        void pollDirectDeployment(updated.id || updated.deployment_id || deploymentId, targets, resultBox);
      } catch (error) {
        resultBox.className = "status result-box bad";
        resultBox.innerHTML = deploymentErrorHtml(error);
      }
    });
  });
}

async function pollDeploymentJob(jobId, targets, resultBox) {
  const pollToken = ++state.deploymentPollToken;
  for (let attempt = 0; attempt < 150; attempt += 1) {
    if (pollToken !== state.deploymentPollToken || !resultBox.isConnected) return;
    try {
      const job = await api(`/v1/jobs/${encodeURIComponent(jobId)}`);
      resultBox.className = `status result-box ${normalizedDeploymentState(job.state) === "successful" ? "ok" : normalizedDeploymentState(job.state) === "failed" ? "bad" : ""}`;
      resultBox.innerHTML = `<strong>Direct script deployment</strong><p>The request is tracked as a background job. Queue acceptance is not treated as execution success.</p>${deploymentProgressHtml(job, targets)}`;
      if (["successful", "failed", "cancelled"].includes(normalizedDeploymentState(job.state))) return;
    } catch (error) {
      resultBox.className = "status result-box bad";
      resultBox.innerHTML = `<strong>Deployment status unavailable</strong><p>${escapeHtml(error.message)}</p><p>The deployment may still be running. Open Background Jobs to continue monitoring.</p>`;
      return;
    }
    await new Promise((resolve) => window.setTimeout(resolve, 2000));
  }
}

async function pollDirectDeployment(deploymentId, targets, resultBox) {
  const pollToken = ++state.deploymentPollToken;
  for (let attempt = 0; attempt < 150; attempt += 1) {
    if (pollToken !== state.deploymentPollToken || !resultBox.isConnected) return;
    try {
      const deployment = await api(`/v1/deployments/${encodeURIComponent(deploymentId)}`);
      const stateValue = normalizedDeploymentState(deployment.state || deployment.deployment_state);
      resultBox.className = `status result-box ${stateValue === "successful" ? "ok" : ["failed", "partial", "cancelled"].includes(stateValue) ? "bad" : ""}`;
      resultBox.innerHTML = `<strong>Direct deployment</strong><p>Queue acceptance is not execution success. Status is reported from each target.</p>${deploymentProgressHtml(deployment, targets)}${deploymentActionControlsHtml(deployment)}${deployment.job_id ? `<p><a href="/ui/jobs/${escapeHtml(deployment.job_id)}">View Background Job</a></p>` : ""}`;
      bindDeploymentResultActions(targets, resultBox);
      if (["successful", "failed", "partial", "cancelled"].includes(stateValue)) return;
    } catch (error) {
      resultBox.className = "status result-box bad";
      resultBox.innerHTML = `<strong>Deployment status unavailable</strong><p>${escapeHtml(error.message)}</p><p>The deployment may still be running. Open Background Jobs to continue monitoring.</p>`;
      return;
    }
    await new Promise((resolve) => window.setTimeout(resolve, 2000));
  }
}

function bindDeploymentActions() {
  const preview = $("deployment-preview");
  const submit = $("deployment-submit");
  const resultBox = $("deployment-result");
  if (!preview || !submit) return;
  $("deployment-form").querySelectorAll("input, select, textarea").forEach((control) => {
    const deploymentChanged = () => {
      if (control.name === "deployment_method") updateDeploymentMethodUi();
      else invalidateDeploymentPreview("Deployment settings changed. Preview the updated deployment before Apply.");
    };
    control.addEventListener("change", deploymentChanged);
    if (control.matches('input:not([type="radio"]), textarea')) control.addEventListener("input", deploymentChanged);
  });
  updateDeploymentMethodUi();
  preview.addEventListener("click", async () => {
    preview.disabled = true;
    submit.disabled = true;
    resultBox.className = "status result-box";
    resultBox.textContent = "Previewing deployment impact...";
    try {
      const payload = deploymentPayload();
      if (!selectedDirectoryRecords().length) throw new Error("Select one or more computers before previewing deployment.");
      if (!String(payload.justification || "").trim()) throw new Error("Enter a justification before previewing deployment.");
      if (payload.deployment_method === "gpo" && !payload.gpo_target) throw new Error("Select an authorized Group Policy object before previewing deployment.");
      if (payload.deployment_method === "direct_script" && !payload.task) throw new Error("Select an approved task template before previewing deployment.");
      const result = payload.deployment_method === "gpo"
        ? await api("/v1/group-policy/changes/dry-run", { method: "POST", body: JSON.stringify(groupPolicyDeploymentPayload(payload)) })
        : await api("/v1/deployments/direct/dry-run", { method: "POST", body: JSON.stringify(directScriptDeploymentPayload(payload)) });
      resultBox.className = `status result-box ${result.blocked_reasons?.length ? "bad" : "ok"}`;
      resultBox.innerHTML = deploymentSummaryHtml(payload, result, "Deployment Preview");
      resultBox.dataset.previewed = "true";
      state.deploymentPreviewKey = result.blocked_reasons?.length ? "" : deploymentPayloadKey(payload);
      state.deploymentPreview = state.deploymentPreviewKey ? result : null;
      submit.disabled = !state.deploymentPreviewKey;
    } catch (error) {
      state.deploymentPreviewKey = "";
      state.deploymentPreview = null;
      resultBox.className = "status result-box bad";
      resultBox.dataset.previewed = "false";
      resultBox.innerHTML = deploymentErrorHtml(error);
    } finally {
      preview.disabled = false;
    }
  });
  submit.addEventListener("click", async () => {
    try {
      const payload = deploymentPayload();
      if (!selectedDirectoryRecords().length) throw new Error("Select one or more computers before deployment.");
      if (!String(payload.justification || "").trim()) throw new Error("Justification is required before creating an onboarding job.");
      if (!state.deploymentPreviewKey || state.deploymentPreviewKey !== deploymentPayloadKey(payload)) throw new Error("Preview the current deployment settings before applying them.");
      const dryRun = state.deploymentPreview;
      if (!dryRun?.preview_hash) throw new Error("The deployment preview is missing its verification hash. Preview again.");
      if (dryRun.blocked_reasons?.length) throw new Error(`Deployment blocked: ${dryRun.blocked_reasons.join(", ")}`);
      const confirmed = await openDialog({
        title: "Confirm Deployment",
        message: `Deploy ${payload.task || "the selected task"} to ${selectedDirectoryRecords().length} selected computers using ${payload.deployment_method === "gpo" ? "Group Policy" : "direct script"}?`,
        confirmLabel: "Apply",
        fields: `<label class="form-row">Type DEPLOY to confirm <input name="confirm" required></label>`,
      });
      if (!confirmed || String(confirmed.confirm || "").trim().toUpperCase() !== "DEPLOY") return;
      submit.disabled = true;
      resultBox.className = "status result-box";
      resultBox.textContent = "Submitting deployment...";
      const selectedTargets = selectedDirectoryRecords().map((item) => ({ ...item }));
      const result = payload.deployment_method === "gpo"
        ? await api("/v1/group-policy/changes", {
            method: "POST",
            headers: { "Idempotency-Key": crypto.randomUUID() },
            body: JSON.stringify(groupPolicyDeploymentPayload(payload, dryRun.preview_hash)),
          })
        : await api("/v1/deployments/direct", {
            method: "POST",
            headers: { "Idempotency-Key": crypto.randomUUID() },
            body: JSON.stringify(directScriptDeploymentPayload(payload, dryRun.preview_hash)),
          });
      state.deploymentPreviewKey = "";
      state.deploymentPreview = null;
      resultBox.className = "status result-box";
      resultBox.innerHTML = payload.deployment_method === "gpo"
        ? `<strong>Group Policy deployment submitted</strong><p>Transaction ${escapeHtml(result.id || result.transaction_id || "created")} is tracked in the Audit Log and Group Policy change history. Review the transaction before treating deployment as complete.</p><p><a href="/ui/administration?section=audit">View Audit Log</a></p>`
        : `<strong>Direct deployment queued</strong><p>Deployment ${escapeHtml(result.id || result.deployment_id)}${result.job_id ? ` is linked to <a href="/ui/jobs/${escapeHtml(result.job_id)}">Job ${escapeHtml(result.job_id)}</a>` : ""}. Queue acceptance is not execution success.</p>${deploymentProgressHtml({ id: result.id || result.deployment_id, job_id: result.job_id, state: result.state || "queued", target_count: selectedTargets.length }, selectedTargets)}${deploymentActionControlsHtml(result)}`;
      if (payload.deployment_method === "direct_script") bindDeploymentResultActions(selectedTargets, resultBox);
      if (payload.deployment_method === "direct_script" && (result.id || result.deployment_id)) void pollDirectDeployment(result.id || result.deployment_id, selectedTargets, resultBox);
    } catch (error) {
      submit.disabled = true;
      resultBox.className = "status result-box bad";
      resultBox.innerHTML = deploymentErrorHtml(error);
    }
  });
}

function hostTable(items, options = {}) {
  return table([
    { label: "Name", sort: "display_name", value: (r) => r.display_name || r.reported_hostname || r.fqdn },
    { label: "Domain/FQDN", sort: "fqdn", value: (r) => r.fqdn },
    { label: "IP Address", value: (r) => r.ip_address || r.client_address },
    { label: "OS Friendly Name", sort: "os_friendly_name", value: (r) => r.os_friendly_name || r.os_name || "Unknown" },
    { label: "Version / Build", sort: "os_build", value: (r) => r.os_build || "Unknown" },
    { label: "Last Contact", sort: "last_contacted_at", value: (r) => r.last_contacted_at },
    { label: "Last Scan", sort: "last_scan_at", value: (r) => r.last_scan_at },
    { label: "Scan Status", sort: "scan_status", html: (r) => badge(r.scan_status) },
    { label: "Status", html: (r) => badge(r.reboot_required ? "Pending Reboot" : r.scan_status || "No Status") },
  ], items, { href: (r) => `/ui/computers/${r.id}`, sort: options.sort, order: options.order });
}

async function renderComputers(params = {}) {
  return renderDirectory({ ...params, primary: "computers" });
}

async function renderComputerDetail(params = {}) {
  const id = window.location.pathname.split("/").pop();
  const locationParams = new URLSearchParams(window.location.search);
  const requestedTab = params.tab || locationParams.get("tab") || "general";
  const query = {
    page: Number(params.page || locationParams.get("page") || 1),
    page_size: Math.min(200, Number(params.page_size || locationParams.get("page_size") || 50)),
    q: params.q ?? locationParams.get("q") ?? "",
    state: params.state ?? locationParams.get("state") ?? "installed",
    sort: params.sort || locationParams.get("sort") || "state",
    order: params.order || locationParams.get("order") || "asc",
  };
  const stateQuery = { ...query };
  if (!stateQuery.q) delete stateQuery.q;
  if (!stateQuery.state) delete stateQuery.state;
  const countFor = (stateName) => optionalApi(`/v1/hosts/${id}/update-state?page=1&page_size=1&state=${encodeURIComponent(stateName)}`, { total: 0 });
  const [host, states, installed, needed, failed, pendingReboot, noStatus, groups, approvals] = await Promise.all([
    api(`/v1/hosts/${id}`),
    api(`/v1/hosts/${id}/update-state?${qs(stateQuery)}`),
    countFor("installed"),
    countFor("needed"),
    countFor("failed"),
    countFor("pending_reboot"),
    countFor("unknown"),
    optionalApi("/v1/groups?page_size=100&sort=name&order=asc", { items: [] }),
    optionalApi("/v1/approvals?page_size=200", { items: [] }),
  ]);
  const hostGroupIds = new Set((host.group_ids || []).map(String));
  const hostGroups = (groups.items || []).filter((group) => hostGroupIds.has(String(group.id)));
  const effectiveApprovalAssignments = (approvals.items || []).filter((approval) => hostGroupIds.has(String(approval.group_id)));
  const updateTable = table([
    { label: "Update", sort: "title", value: (r) => r.title || r.update_id },
    { label: "KB Article", value: (r) => Array.isArray(r.kb_ids) ? r.kb_ids.join(", ") : r.kb_ids },
    { label: "Installation Status", sort: "state", html: (r) => compactStatus(r.state === "unknown" ? "No Status" : String(r.state || "unknown").replaceAll("_", " "), r.state === "failed" ? "bad" : ["needed", "pending_install", "pending_reboot"].includes(r.state) ? "warn" : r.state === "installed" ? "ok" : "") },
    { label: "Status Source", value: (r) => r.source === "no-observation" ? "No client status reported" : r.source },
    { label: "Last Reported", value: (r) => r.observed_at || "No Status" },
  ], states.items, { href: (r) => `/ui/updates/${r.update_id}`, sort: query.sort, order: query.order, label: "Computer update installation status" });
  const generalDetails = `<dl class="details-list"><dt>Name</dt><dd>${escapeHtml(text(host.display_name || host.reported_hostname))}</dd><dt>Domain / FQDN</dt><dd>${escapeHtml(text(host.fqdn))}</dd><dt>IP Address</dt><dd>${escapeHtml(text(host.ip_address || host.client_address))}</dd><dt>Operating System</dt><dd>${escapeHtml(text(host.os_friendly_name || host.os_name || "Unknown"))}</dd><dt>Version / Build</dt><dd>${escapeHtml(text(host.os_build || "Unknown"))}</dd><dt>Computer groups</dt><dd>${escapeHtml(hostGroups.map((group) => group.name).join(", ") || "No explicit group membership")}</dd><dt>Approval source</dt><dd>Derived from computer-group membership</dd><dt>OS name source</dt><dd>${escapeHtml(text(host.os_friendly_name_source || "Unknown"))}</dd></dl>`;
  const groupsPage = `<p class="hint">This computer has no direct per-host approvals. Its effective approval assignments come from the computer groups below.</p>${table([
    { label: "Computer Group", html: (group) => `<a href="/ui/computer-groups?group_id=${encodeURIComponent(group.id)}">${escapeHtml(group.name)}</a>` },
    { label: "Type", value: (group) => group.type },
    { label: "Members", value: (group) => group.member_count },
  ], hostGroups, { label: "Computer group membership" })}<h4>Group-Derived Approval Assignments</h4>${table([
    { label: "Update", html: (approval) => `<a href="/ui/updates/${encodeURIComponent(approval.update_id)}">${escapeHtml(approval.update_title || approval.update_id)}</a>` },
    { label: "Source group", value: (approval) => approval.group_name || approval.target_group },
    { label: "Approval", html: (approval) => compactStatus(approval.state || "No Status", String(approval.state || "").includes("declin") ? "bad" : String(approval.state || "").includes("approv") ? "ok" : "") },
    { label: "Deadline", value: (approval) => approval.deadline_at || "None" },
  ], effectiveApprovalAssignments, { label: "Effective group-derived approval assignments" })}`;
  const updatesPage = `
    <form id="computer-update-filter" class="toolbar">
      <input name="q" type="search" value="${escapeHtml(query.q)}" placeholder="Search update title or KB">
      <select name="state" aria-label="Installation status">
        <option value="">All catalog entries, including No Status</option>
        ${[["installed", "Installed"], ["needed", "Needed"], ["failed", "Failed"], ["pending_download", "Pending Download"], ["pending_install", "Pending Install"], ["pending_reboot", "Pending Reboot"], ["not_applicable", "Not Applicable"], ["unknown", "No Status"], ["superseded", "Superseded"], ["declined", "Declined"], ["not_approved", "Not Approved"]].map(([value, label]) => `<option value="${value}" ${query.state === value ? "selected" : ""}>${label}</option>`).join("")}
      </select>
      <button type="submit">Search</button>
      <button type="button" id="computer-update-clear">Clear</button>
    </form>
    <div class="selection-bar" aria-label="Common update status views">
      <span>Update status views</span>
      <div class="actions">
        <button type="button" data-computer-update-state="installed">Installed (${escapeHtml(text(installed.total || 0))})</button>
        <button type="button" data-computer-update-state="needed">Needed (${escapeHtml(text(needed.total || 0))})</button>
        <button type="button" data-computer-update-state="failed">Failed (${escapeHtml(text(failed.total || 0))})</button>
        <button type="button" data-computer-update-state="pending_reboot">Pending Reboot (${escapeHtml(text(pendingReboot.total || 0))})</button>
        <button type="button" data-computer-update-state="unknown">No Status (${escapeHtml(text(noStatus.total || 0))})</button>
      </div>
    </div>
    <p class="hint">Installation status comes from WSUS client observations. No Status means the update exists in the synchronized catalog but this computer has not reported an authoritative state for it.</p>
    ${updateTable}
    ${paginationControls(states, "computer-updates")}`;
  const activeTab = requestedTab;
  view.innerHTML = `
    ${pageHeader(host.display_name || `Computer ${id}`, "Computer summary, group membership, update installation status, and troubleshooting details.", '<a href="/ui/computers">Back to Computers</a>')}
    <dl class="summary-strip"><div><dt>Last Contact</dt><dd>${escapeHtml(text(host.last_contacted_at))}</dd></div><div><dt>Last Status Report</dt><dd>${escapeHtml(text(host.last_status_report_at || host.last_contacted_at))}</dd></div><div><dt>Last Scan</dt><dd>${escapeHtml(text(host.last_scan_at))}</dd></div><div><dt>Installed</dt><dd>${escapeHtml(text(installed.total || 0))}</dd></div><div><dt>Needed</dt><dd>${escapeHtml(text(needed.total || 0))}</dd></div><div><dt>Failed</dt><dd>${escapeHtml(text(failed.total || 0))}</dd></div><div><dt>Pending Reboot</dt><dd>${escapeHtml(text(pendingReboot.total || 0))}</dd></div><div><dt>No Status</dt><dd>${escapeHtml(text(noStatus.total || 0))}</dd></div></dl>
    <section class="panel"><h3>Computer Properties</h3>${propertyTabs([
      { id: "general", label: "General", html: generalDetails },
      { id: "updates", label: "Updates", html: updatesPage },
      { id: "groups", label: `Computer Groups (${hostGroups.length})`, html: groupsPage },
      { id: "advanced", label: "Advanced", html: '<p class="hint">Client protocol and diagnostic data is available in Advanced Diagnostics.</p><p><a href="/ui/advanced-diagnostics">Open Advanced Diagnostics</a></p>' },
    ], activeTab)}</section>
  `;
  bindClickableRows();
  bindPropertyTabs();
  bindTableSort((next) => renderComputerDetail({ ...query, ...next, tab: "updates" }), query);
  bindPagination("computer-updates", (next) => renderComputerDetail({ ...query, ...next, tab: "updates" }), query);
  const filter = $("computer-update-filter");
  filter.addEventListener("submit", (event) => {
    event.preventDefault();
    const data = new FormData(filter);
    renderComputerDetail({ ...query, q: String(data.get("q") || "").trim(), state: String(data.get("state") || ""), page: 1, tab: "updates" });
  });
  filter.querySelector("select[name=state]").addEventListener("change", () => filter.requestSubmit());
  $("computer-update-clear").addEventListener("click", () => renderComputerDetail({ page: 1, page_size: query.page_size, sort: query.sort, order: query.order, q: "", state: "", tab: "updates" }));
  view.querySelectorAll("[data-computer-update-state]").forEach((button) => {
    button.addEventListener("click", () => renderComputerDetail({ ...query, state: button.dataset.computerUpdateState, page: 1, tab: "updates" }));
  });
}

const renderHosts = renderComputers;
const renderHostDetail = renderComputerDetail;

async function renderComputerGroups(params = {}) {
  const query = { page_size: 200, sort: "name", order: "asc", include_builtin: "true" };
  const [groups, hosts] = await Promise.all([
    api(`/v1/groups?${qs(query)}`),
    api("/v1/hosts?page_size=200&sort=display_name&order=asc"),
  ]);
  const requestedGroupId = String(params.group_id || "");
  const selectedSummary = (groups.items || []).find((group) => String(group.id) === requestedGroupId) || (groups.items || [])[0] || null;
  const selectedGroup = selectedSummary ? await api(`/v1/groups/${selectedSummary.id}`) : null;
  const groupApprovals = selectedGroup ? await optionalApi(`/v1/approvals?group_id=${encodeURIComponent(selectedGroup.id)}&page_size=200`, { items: [], total: 0 }) : { items: [], total: 0 };
  const memberIds = new Set((selectedGroup?.members || []).map((item) => String(item.id || item.host_id)));
  const availableHosts = (hosts.items || []).filter((host) => !memberIds.has(String(host.id)));
  const groupTypeLabel = (value) => value === "deployment_ring" ? "Deployment ring" : value === "dynamic" ? "Dynamic group" : "Computer group";
  const allComputersGroup = (groups.items || []).find((group) => group.builtin_key === "all-computers");
  const unassignedGroup = (groups.items || []).find((group) => group.builtin_key === "unassigned-computers");
  const customGroups = (groups.items || []).filter((group) => !group.is_builtin);
  const renderGroupChildren = (parentId, depth = 1) => customGroups
    .filter((group) => String(group.parent_id || "") === String(parentId || ""))
    .sort((left, right) => String(left.name).localeCompare(String(right.name)))
    .map((group) => `<a href="/ui/computer-groups?group_id=${encodeURIComponent(group.id)}" class="${selectedGroup && String(group.id) === String(selectedGroup.id) ? "active" : ""}" data-group-id="${escapeHtml(group.id)}" style="padding-left:${18 + Math.max(1, depth) * 12}px"><span class="tree-icon ${group.type === "deployment_ring" ? "ou" : "container"}" aria-hidden="true"></span><span>${escapeHtml(group.name)}</span><span class="group-tree-count">${escapeHtml(text(group.member_count))}</span></a>${renderGroupChildren(group.id, depth + 1)}`).join("");
  const groupLinks = renderGroupChildren(allComputersGroup?.id, 1);
  const memberRows = (selectedGroup?.members || []).map((host) => `<tr><td>${escapeHtml(host.display_name || host.reported_hostname || host.fqdn || host.id)}</td><td>${escapeHtml(text(host.fqdn))}</td><td>${escapeHtml(text(host.os_friendly_name || host.os_name))}</td><td>${escapeHtml(text(host.last_contacted_at))}</td><td>${selectedGroup.is_builtin ? '<span class="hint">Automatic</span>' : `<button type="button" data-remove-group-member="${escapeHtml(host.id || host.host_id)}">Remove</button>`}</td></tr>`).join("");
  view.innerHTML = `
    ${pageHeader("Computer Groups", "Manage server-side targeting and review the approvals inherited by member computers.", `<div class="command-bar"><button type="button" id="create-group">New Group</button>${selectedGroup ? `<a href="/ui/approvals?group_id=${encodeURIComponent(selectedGroup.id)}">Approve Updates for This Group</a>` : '<a href="/ui/updates">Review Updates</a>'}</div>`)}
    <section class="group-management-shell">
      <aside class="panel group-tree-pane">
        <div class="panel-title"><h3>Update Services</h3><span class="hint">${escapeHtml(text(groups.total))} groups</span></div>
        <nav class="group-tree" aria-label="Computer groups">
          ${allComputersGroup ? `<a href="/ui/computer-groups?group_id=${encodeURIComponent(allComputersGroup.id)}" class="${selectedGroup && String(selectedGroup.id) === String(allComputersGroup.id) ? "active" : ""}"><span class="tree-icon domain" aria-hidden="true"></span><span>All Computers</span><span class="group-tree-count">${escapeHtml(text(allComputersGroup.member_count))}</span></a>` : ""}
          ${unassignedGroup ? `<a href="/ui/computer-groups?group_id=${encodeURIComponent(unassignedGroup.id)}" class="${selectedGroup && String(selectedGroup.id) === String(unassignedGroup.id) ? "active" : ""}" style="padding-left:30px"><span class="tree-icon container" aria-hidden="true"></span><span>Unassigned Computers</span><span class="group-tree-count">${escapeHtml(text(unassignedGroup.member_count))}</span></a>` : ""}
          ${groupLinks || '<p class="hint">No custom computer groups.</p>'}
        </nav>
      </aside>
      <section class="group-work-area">
        ${selectedGroup ? `
          <section class="panel">
            <div class="panel-title"><h3>${escapeHtml(selectedGroup.name)}</h3><span>${compactStatus(selectedGroup.is_builtin ? "Built-in computer group" : groupTypeLabel(selectedGroup.type), selectedGroup.type === "deployment_ring" ? "ok" : "")}</span></div>
            <dl class="summary-strip group-summary">
              <div><dt>Members</dt><dd>${escapeHtml(text(selectedGroup.member_count))}</dd></div>
              <div><dt>Membership</dt><dd>${selectedGroup.builtin_key === "all-computers" ? "Every computer" : selectedGroup.builtin_key === "unassigned-computers" ? "No custom group membership" : selectedGroup.type === "dynamic" ? "Rule-based" : "Server-side targeting"}</dd></div>
              <div><dt>Pending reboot</dt><dd>No Status</dd></div>
              <div><dt>Failed updates</dt><dd>No Status</dd></div>
              <div><dt>Compliance</dt><dd>No Status</dd></div>
            </dl>
            <dl class="details-list"><dt>Description</dt><dd>${escapeHtml(text(selectedGroup.description || "No description"))}</dd><dt>Approval behavior</dt><dd>Approvals assigned here apply to this computer group. Child groups inherit the approval as Same as Parent unless a more specific approval is assigned.</dd><dt>Approval assignments</dt><dd>${escapeHtml(text(groupApprovals.total || 0))}</dd><dt>Updated</dt><dd>${escapeHtml(text(selectedGroup.updated_at))}</dd></dl>
          </section>
          <section class="panel"><div class="panel-title"><h3>Approval Assignments for ${escapeHtml(selectedGroup.name)}</h3><a href="/ui/approvals?group_id=${encodeURIComponent(selectedGroup.id)}">Manage</a></div>${table([
            { label: "Update", html: (approval) => `<a href="/ui/updates/${encodeURIComponent(approval.update_id)}">${escapeHtml(approval.update_title || approval.update_id)}</a>` },
            { label: "Approval", html: (approval) => compactStatus(approval.state || "No Status", String(approval.state || "").includes("approv") ? "ok" : "") },
            { label: "Deadline", value: (approval) => approval.deadline_at || "None" },
            { label: "Updated", value: (approval) => approval.updated_at },
          ], groupApprovals.items || [], { label: `Approval assignments for ${selectedGroup.name}` })}</section>
          <section class="panel group-members">
            <div class="panel-title"><h3>Members</h3><div class="group-command-bar"><button type="button" id="add-group-member" ${availableHosts.length && selectedGroup.type !== "dynamic" && !selectedGroup.is_builtin ? "" : "disabled"}>Add Computer</button><span class="hint">${selectedGroup.is_builtin ? "Membership is maintained automatically." : "A computer can belong to more than one group."}</span></div></div>
            <div class="table-wrap"><table><thead><tr><th>Name</th><th>FQDN</th><th>Operating System</th><th>Last Contact</th><th>Action</th></tr></thead><tbody>${memberRows || '<tr><td colspan="5">No computers are members of this group.</td></tr>'}</tbody></table></div>
          </section>` : '<section class="panel"><h3>No Computer Groups</h3><p class="hint">Create a computer group to manage explicit membership and approval scope.</p></section>'}
      </section>
    </section>
  `;
  $("create-group").addEventListener("click", async () => {
    const values = await openDialog({
      title: "New Computer Group",
      message: "Create a WSUS computer group or deployment ring.",
      confirmLabel: "Create",
      fields: `<label class="form-row">Name <input name="name" required maxlength="128"></label><label class="form-row">Parent computer group <select name="parent_id">${(groups.items || []).filter((group) => group.builtin_key !== "unassigned-computers").map((group) => `<option value="${escapeHtml(group.id)}" ${group.builtin_key === "all-computers" ? "selected" : ""}>${escapeHtml("  ".repeat(group.depth || 0) + group.name)}</option>`).join("")}</select></label><label class="form-row">Type <select name="type"><option value="wsus">Computer group</option><option value="deployment_ring">Deployment ring</option></select></label><label class="form-row">Description <textarea name="description" maxlength="2000"></textarea></label>`,
    });
    if (!values) return;
    const created = await api("/v1/groups", { method: "POST", body: JSON.stringify({ name: values.name, type: values.type, description: values.description || "", parent_id: Number(values.parent_id), actor: "web-ui" }) });
    renderComputerGroups({ group_id: created.id });
  });
  const addMember = $("add-group-member");
  if (addMember) addMember.addEventListener("click", async () => {
    const values = await openDialog({
      title: `Add Computer To ${selectedGroup.name}`,
      message: "Select a computer to add as an explicit member.",
      confirmLabel: "Add",
      fields: `<label class="form-row">Computer <select name="host_id">${availableHosts.map((host) => `<option value="${escapeHtml(host.id)}">${escapeHtml(host.display_name || host.fqdn || host.reported_hostname || host.id)}</option>`).join("")}</select></label>`,
    });
    if (!values) return;
    await api(`/v1/groups/${selectedGroup.id}/members`, { method: "POST", body: JSON.stringify({ host_ids: [Number(values.host_id)], actor: "web-ui" }) });
    renderComputerGroups({ group_id: selectedGroup.id });
  });
  view.querySelectorAll("[data-remove-group-member]").forEach((button) => button.addEventListener("click", async () => {
    const confirmed = await openDialog({ title: "Remove Computer From Group", message: "Remove this computer from the selected group? The computer record is not deleted.", confirmLabel: "Remove" });
    if (!confirmed) return;
    await api(`/v1/groups/${selectedGroup.id}/members/${button.dataset.removeGroupMember}`, { method: "DELETE" });
    renderComputerGroups({ group_id: selectedGroup.id });
  }));
}

async function renderComputerGroupDetail() {
  const id = window.location.pathname.split("/").pop();
  await renderComputerGroups({ group_id: id });
}

const renderGroups = renderComputerGroups;
const renderGroupDetail = renderComputerGroupDetail;

async function renderOptions(params = {}) {
  const [options, categories, content, computers, directoryConfig, directoryStatus, synchronizationStatus] = await Promise.all([
    api("/v1/sync/options"),
    api("/v1/update-categories"),
    api("/v1/content/status"),
    fetchAllPages("/v1/hosts", { sort: "last_contacted_at", order: "desc" }),
    optionalApi("/v1/directory/settings", {}),
    optionalApi("/v1/directory/status", { enabled: false }),
    optionalApi("/v1/synchronization/status", {}),
  ]);
  const products = options.products || [];
  const classifications = options.classifications || [];
  const languages = options.languages || ["all"];
  const contentStore = options.content_store || { mode: "local", defer_downloads: false, verify_digests: true, cache_retention_days: 30, cache_max_bytes: 107374182400, cache_max_file_bytes: 21474836480 };
  const windowsProducts = windowsVersionProducts(computers.items || [], categories.products || []);
  const languageItems = (categories.languages || []).map((language) => ({ id: language, name: language, type: "Language", update_count: 0 }));
  const section = params.section || "products";
  const optionSections = [
    ["products", "Products and Classifications"],
    ["files", "Update Files and Languages"],
    ["content", "Update Source and Proxy Server"],
    ["directory", "Directory Services"],
  ];
  view.innerHTML = `
    ${pageHeader("Options", "Configure Products and Classifications, Update Files and Languages, synchronization source, approvals, and maintenance settings.", `<div class="command-bar">${["products", "files"].includes(section) ? '<button type="button" id="options-preview-top">Preview</button><button type="button" id="options-save-top">Save Options</button>' : ""}<a href="/ui/synchronizations">Synchronizations</a></div>`)}
    ${wsusViewLinks("Options", [
      { label: "Products and Classifications", href: "/ui/options?section=products", active: section === "products" },
      { label: "Update Files and Languages", href: "/ui/options?section=files", active: section === "files" },
      { label: "Synchronization Schedule", href: "/ui/synchronizations" },
      { label: "Automatic Approvals", href: "/ui/automatic-approvals" },
      { label: "Update Source and Proxy Server", href: "/ui/options?section=content", active: section === "content" },
      { label: "Computers", href: "/ui/computers" },
      { label: "Directory Services", href: "/ui/options?section=directory", active: section === "directory" },
      { label: "Server Cleanup", href: "/ui/troubleshooting?view=content-errors" },
    ])}
    <dl class="summary-strip">
      <div><dt>Selected products</dt><dd>${products.length}</dd></div><div><dt>Classifications</dt><dd>${classifications.length}</dd></div><div><dt>Connected computers</dt><dd>${escapeHtml(text(computers.total ?? computers.items.length))}</dd></div><div><dt>Languages</dt><dd>${escapeHtml(languages.join(", "))}</dd></div><div><dt>Selected updates</dt><dd>${escapeHtml(text(content.selected_update_count ?? "No Status"))}</dd></div><div><dt>Content ready</dt><dd>${escapeHtml(text(content.content_ready_update_count ?? "No Status"))}</dd></div><div><dt>Expected size</dt><dd>${escapeHtml(content.expected_download_bytes === undefined ? "No Status" : formatBytes(content.expected_download_bytes))}</dd></div><div><dt>File delivery</dt><dd>${escapeHtml(String(content.delivery_mode || contentStore.mode || "No Status").replaceAll("_", " "))}</dd></div>
    </dl>
    <section class="settings-shell">
      <nav class="settings-nav" aria-label="Options sections">
        ${optionSections.map(([id, label]) => `<a href="/ui/options?section=${id}" class="${section === id ? "active" : ""}">${label}</a>`).join("")}
        <a href="/ui/synchronizations">Synchronization Schedule</a><a href="/ui/automatic-approvals">Automatic Approvals</a><a href="/ui/troubleshooting?view=content-errors">Server Cleanup</a>
      </nav>
      <section class="settings-content">
      <form id="options-form" class="form-grid">
        <div class="options-product-grid" ${section === "products" ? "" : "hidden"}>
          <div class="choice-panel" id="options-windows">
            <h3>Windows Versions</h3>
            <p class="hint">Detected from connected Computers. Selecting these entries selects the matching update Products.</p>
            ${categoryList(windowsProducts, "products", products, "windows-versions", { checkInherited: true })}
          </div>
          <div class="choice-panel" id="options-classifications">
            <h3>Classifications</h3>
            <p class="hint">Select classifications such as Critical Updates, Security Updates, Drivers, and other loaded categories.</p>
            ${categoryList(categories.classifications || [], "classifications", classifications, "classifications")}
          </div>
          <div class="choice-panel all-products" id="options-products">
            <h3>All Products</h3>
            <p class="hint">Use this only when you need a product that is not represented by currently connected Computers.</p>
            ${categoryList(categories.products || [], "products", products, "products")}
          </div>
        </div>
        <div class="choice-panel" id="options-files" ${section === "files" ? "" : "hidden"}>
            <h3>Update Files And Languages</h3>
            <label class="form-row">Languages
              <select name="language_mode">
                <option value="all" ${languages.includes("all") ? "selected" : ""}>Download all languages</option>
                <option value="selected" ${languages.includes("all") ? "" : "selected"}>Download selected language tags</option>
              </select>
            </label>
            <div id="selected-language-list" ${languages.includes("all") ? "hidden" : ""}>${categoryList(languageItems, "languages", languages.includes("all") ? [] : languages, "languages")}</div>
            <label class="form-row">Download mode
              <select name="download_mode">
                <option value="download_selected" ${options.download_mode === "download_selected" ? "selected" : ""}>Download update files for selected updates</option>
                <option value="metadata_only" ${options.download_mode === "metadata_only" ? "selected" : ""}>Metadata only</option>
              </select>
            </label>
            <label class="form-row">Update file delivery
              <select name="content_mode">
                <option value="local" ${contentStore.mode === "local" ? "selected" : ""}>Store update files locally on this server</option>
                <option value="microsoft_update" ${contentStore.mode === "microsoft_update" ? "selected" : ""}>Do not store update files locally; computers install from Microsoft Update</option>
              </select>
            </label>
            <label class="form-row">Default update selection
              <select name="default_update_selection">
                <option value="all" ${options.default_update_selection === "all" ? "selected" : ""}>All matching updates selected by default</option>
                <option value="none" ${options.default_update_selection === "none" ? "selected" : ""}>No updates selected by default</option>
              </select>
            </label>
            <label><input type="checkbox" name="defer_downloads" ${contentStore.defer_downloads ? "checked" : ""}> Download update files to this server only when updates are approved</label>
            ${contentStore.mode === "on_demand_cache" ? '<p class="status warn"><strong>Legacy delivery mode detected.</strong> Select one of the Microsoft WSUS delivery choices above and save.</p>' : ""}
            <dl class="deployment-summary" id="content-impact"><dt>Client download source</dt><dd>${contentStore.mode === "microsoft_update" ? "Microsoft Update" : "Update Services server"}</dd><dt>Local storage</dt><dd>${contentStore.mode === "local" ? "Update files stored locally" : "Metadata only"}</dd><dt>Language scope</dt><dd>${escapeHtml(languages.includes("all") ? "All available languages" : languages.join(", "))}</dd><dt>File processing</dt><dd>${contentStore.defer_downloads ? "After approval" : "During synchronization"}</dd></dl>
        </div>
        <div class="choice-panel" id="options-content" ${section === "content" ? "" : "hidden"}>
            <h3>Update Source And Proxy Server</h3>
            <dl class="summary-strip"><div><dt>Selected updates</dt><dd>${escapeHtml(text(content.selected_update_count ?? "No Status"))}</dd></div><div><dt>Content ready</dt><dd>${escapeHtml(text(content.content_ready_update_count ?? "No Status"))}</dd></div><div><dt>Missing files</dt><dd>${escapeHtml(text(content.files?.missing ?? "No Status"))}</dd></div><div><dt>Expected size</dt><dd>${escapeHtml(content.expected_download_bytes === undefined ? "No Status" : formatBytes(content.expected_download_bytes))}</dd></div></dl>
            <dl class="details-list"><dt>Synchronization source</dt><dd>${escapeHtml(text(synchronizationStatus.source || synchronizationStatus.upstream || "No Status"))}</dd><dt>Delivery mode</dt><dd>${escapeHtml(text(content.delivery_mode || contentStore.mode || "No Status"))}</dd><dt>Network fetch</dt><dd>${compactStatus(content.network_fetch_enabled ? "Enabled" : "Disabled", content.network_fetch_enabled ? "ok" : "")}</dd><dt>Proxy settings</dt><dd>Not supported by the current synchronization-options API</dd></dl>
            <p class="hint">System paths and internal storage details are available under Administration.</p>
        </div>
        <div class="choice-panel" id="options-directory" ${section === "directory" ? "" : "hidden"}>
            <h3>Directory Services</h3>
            <dl class="summary-strip"><div><dt>AD integration</dt><dd>${directoryConfig.enabled || directoryStatus.enabled ? "Enabled" : "Disabled"}</dd></div><div><dt>Domain</dt><dd>${escapeHtml(directoryConfig.domain || "Not configured")}</dd></div><div><dt>Base DN</dt><dd>${escapeHtml(directoryConfig.base_dn || "Not configured")}</dd></div><div><dt>Sync interval</dt><dd>${escapeHtml(directoryConfig.sync_interval_minutes ? `${directoryConfig.sync_interval_minutes} minutes` : "No Status")}</dd></div></dl>
            <dl class="details-list">
              <dt>Directory URL</dt><dd>${escapeHtml(directoryConfig.url || "Not configured")}</dd>
              <dt>Computer Search Base</dt><dd>${escapeHtml(directoryConfig.computer_search_base || directoryConfig.base_dn || "Not configured")}</dd>
              <dt>User Search Base</dt><dd>${escapeHtml(directoryConfig.user_search_base || directoryConfig.base_dn || "Not configured")}</dd>
              <dt>Group Search Base</dt><dd>${escapeHtml(directoryConfig.group_search_base || directoryConfig.base_dn || "Not configured")}</dd>
              <dt>Bind Account</dt><dd>${compactStatus(directoryConfig.bind_dn ? "Configured" : "Not Configured", directoryConfig.bind_dn ? "ok" : "warn")}</dd>
              <dt>Bind Secret</dt><dd>${compactStatus(directoryConfig.bind_secret_configured ? "Configured" : "Not Configured", directoryConfig.bind_secret_configured ? "ok" : "warn")}</dd>
              <dt>TLS Validation</dt><dd>${compactStatus(directoryConfig.validate_tls ? "Enabled" : "Disabled", directoryConfig.validate_tls ? "ok" : "bad")}</dd>
            </dl>
            <div class="form-grid">
              <label><input type="checkbox" data-directory-setting="enabled" ${directoryConfig.enabled ? "checked" : ""}> Enable Active Directory integration</label>
              <label class="form-row">Directory URL <input data-directory-setting="url" value="${escapeHtml(directoryConfig.url || "")}" placeholder="ldaps://dc.example.com:636"></label>
              <label class="form-row">Domain <input data-directory-setting="domain" value="${escapeHtml(directoryConfig.domain || "")}" placeholder="example.com"></label>
              <label class="form-row">Base DN <input data-directory-setting="base_dn" value="${escapeHtml(directoryConfig.base_dn || "")}" placeholder="DC=example,DC=com"></label>
              <label class="form-row">Bind DN <input data-directory-setting="bind_dn" value="${escapeHtml(directoryConfig.bind_dn || "")}" placeholder="CN=svc-wsus,OU=Service Accounts,DC=example,DC=com"></label>
              <label class="form-row">Rotate bind password <input data-directory-setting="bind_password" type="password" autocomplete="new-password" placeholder="${directoryConfig.bind_secret_configured ? "Leave blank to keep existing secret" : "Required when first configuring"}"></label>
              <label><input type="checkbox" data-directory-setting="validate_tls" ${directoryConfig.validate_tls !== false ? "checked" : ""}> Validate LDAPS certificate</label>
              <label class="form-row">CA file <input data-directory-setting="ca_file" value="${escapeHtml(directoryConfig.ca_file || "")}" placeholder="Optional trusted CA file path"></label>
              <label class="form-row">Computer search base <input data-directory-setting="computer_search_base" value="${escapeHtml(directoryConfig.computer_search_base || directoryConfig.base_dn || "")}"></label>
              <label class="form-row">User search base <input data-directory-setting="user_search_base" value="${escapeHtml(directoryConfig.user_search_base || directoryConfig.base_dn || "")}"></label>
              <label class="form-row">Group search base <input data-directory-setting="group_search_base" value="${escapeHtml(directoryConfig.group_search_base || directoryConfig.base_dn || "")}"></label>
              <label class="form-row">Sync interval minutes <input data-directory-setting="sync_interval_minutes" type="number" min="5" max="10080" value="${Number(directoryConfig.sync_interval_minutes || 60)}"></label>
              <label class="form-row">Session minutes <input data-directory-setting="session_minutes" type="number" min="5" max="1440" value="${Number(directoryConfig.session_minutes || 60)}"></label>
              <label class="form-row">Group role mappings <textarea data-directory-setting="group_role_mappings" placeholder="CN=Patch Admins,OU=Groups,DC=example,DC=com=Patch Administrator">${escapeHtml((directoryConfig.group_role_mappings || []).join("\n"))}</textarea></label>
              <label class="form-row">Justification <textarea data-directory-setting="justification" placeholder="Required for audit before saving directory settings"></textarea></label>
            </div>
            <div class="actions">
              <button type="button" id="directory-settings-save">Save Directory Settings</button>
              <button type="button" id="directory-sync-options">Sync Directory</button>
              <a href="/ui/directory">View Directory</a>
              <a href="/ui/administration">Add Administrators</a>
            </div>
            <p class="hint">Directory settings changes are audited. Restart the service after enabling directory integration so the scheduled synchronization worker adopts the interval.</p>
        </div>
        <div class="actions" ${["products", "files"].includes(section) ? "" : "hidden"}>
          <button type="button" id="options-preview">Preview Options</button>
          <button type="button" id="options-save" class="primary">Save Options</button>
        </div>
        <div id="options-save-bar" class="save-bar" hidden>
          <div>
            <strong>Unsaved option changes</strong>
            <span>Preview the impact, save changes, or cancel to reload the last server values.</span>
          </div>
          <div class="actions">
            <button type="button" data-dirty-cancel>Cancel</button>
            <button type="button" data-dirty-preview>Preview Changes</button>
            <button type="button" class="primary" data-dirty-save>Save</button>
          </div>
        </div>
      </form>
      <div id="options-result" class="status result-box" ${section === "content" ? "hidden" : ""}>${section === "directory" ? "Directory actions are previewed and confirmed before changes are applied." : "No options preview yet."}</div>
      </section>
    </section>
  `;
  const payloadFromOptions = () => {
    const form = $("options-form");
    const data = new FormData(form);
    const languageMode = data.get("language_mode") || (languages.includes("all") ? "all" : "selected");
    const rawLanguages = data.getAll("languages").map((item) => String(item).trim()).filter(Boolean);
    const hasProductControls = Boolean(form.querySelector("input[name='products']"));
    const hasClassificationControls = Boolean(form.querySelector("input[name='classifications']"));
    const selectedProducts = new Set(hasProductControls ? checkedValues("input[name='products']") : products);
    const connectedWindowsProducts = new Set(checkedValues("[data-category-list='windows-versions'] input[name='products']"));
    if (connectedWindowsProducts.size) {
      const byId = new Map((categories.products || []).map((item) => [item.id, item]));
      for (const productId of connectedWindowsProducts) {
        let parentId = byId.get(productId)?.parent_id;
        while (parentId) {
          selectedProducts.delete(parentId);
          parentId = byId.get(parentId)?.parent_id;
        }
      }
    }
    return {
      products: Array.from(selectedProducts),
      classifications: Array.from(new Set(hasClassificationControls ? checkedValues("input[name='classifications']") : classifications)),
      languages: languageMode === "all" ? ["all"] : (rawLanguages.length ? rawLanguages : (languages.includes("all") ? [] : languages)),
      download_mode: data.get("download_mode") || options.download_mode,
      default_update_selection: data.get("default_update_selection") || options.default_update_selection,
      content_store: {
        mode: data.get("content_mode") || contentStore.mode,
        defer_downloads: data.has("content_mode") ? Boolean(data.get("defer_downloads")) : Boolean(contentStore.defer_downloads),
        verify_digests: true,
        cache_retention_days: Number(data.get("cache_retention_days") || contentStore.cache_retention_days || 30),
        cache_max_bytes: data.get("cache_max_gb") ? Number(data.get("cache_max_gb")) * 1073741824 : Number(contentStore.cache_max_bytes || 107374182400),
        cache_max_file_bytes: data.get("cache_max_file_gb") ? Number(data.get("cache_max_file_gb")) * 1073741824 : Number(contentStore.cache_max_file_bytes || 21474836480),
      },
    };
  };
  const payloadFromDirectorySettings = () => {
    const get = (name) => view.querySelector(`[data-directory-setting="${name}"]`);
    const payload = {
      enabled: Boolean(get("enabled")?.checked),
      url: String(get("url")?.value || "").trim(),
      domain: String(get("domain")?.value || "").trim(),
      base_dn: String(get("base_dn")?.value || "").trim(),
      bind_dn: String(get("bind_dn")?.value || "").trim(),
      validate_tls: Boolean(get("validate_tls")?.checked),
      ca_file: String(get("ca_file")?.value || "").trim() || null,
      computer_search_base: String(get("computer_search_base")?.value || "").trim() || null,
      user_search_base: String(get("user_search_base")?.value || "").trim() || null,
      group_search_base: String(get("group_search_base")?.value || "").trim() || null,
      sync_interval_minutes: Number(get("sync_interval_minutes")?.value || 60),
      session_minutes: Number(get("session_minutes")?.value || 60),
      group_role_mappings: String(get("group_role_mappings")?.value || "").split(/\r?\n/).map((item) => item.trim()).filter(Boolean),
      justification: String(get("justification")?.value || "").trim(),
    };
    const bindPassword = String(get("bind_password")?.value || "");
    if (bindPassword) payload.bind_password = bindPassword;
    return payload;
  };
  let optionsDirty = { markClean: () => {} };
  const previewOptions = async () => {
    const pending = payloadFromOptions();
    const validation = [];
    if (!pending.products.length) validation.push("Select at least one update product.");
    if (!pending.classifications.length) validation.push("Select at least one update classification.");
    if (!pending.languages.length) validation.push("Select at least one language or choose all languages.");
    if (validation.length) {
      $("options-result").className = "status result-box bad";
      $("options-result").innerHTML = `<strong>Preview blocked</strong><p>${escapeHtml(validation.join(" "))}</p>`;
      return { blocked_reasons: validation };
    }
    const result = await api("/v1/sync/options/preview", { method: "POST", body: JSON.stringify(payloadFromOptions()) });
    $("options-result").className = `status result-box ${result.blocked_reasons?.length ? "bad" : "ok"}`;
    $("options-result").innerHTML = `<strong>Preview</strong><dl class="deployment-summary"><dt>Products</dt><dd>${pending.products.length}</dd><dt>Classifications</dt><dd>${pending.classifications.length}</dd><dt>Languages</dt><dd>${escapeHtml(pending.languages.join(", "))}</dd><dt>Download mode</dt><dd>${escapeHtml(text(pending.download_mode))}</dd><dt>Content delivery</dt><dd>${escapeHtml(text(pending.content_store.mode))}</dd><dt>Warnings</dt><dd>${escapeHtml((result.warnings || []).join("; ") || "None")}</dd><dt>Blocked reasons</dt><dd>${escapeHtml((result.blocked_reasons || []).join("; ") || "None")}</dd></dl>`;
    return result;
  };
  const saveOptions = async () => {
    const preview = await previewOptions();
    if (preview.blocked_reasons?.length) {
      setStatus("Options save blocked by preview warnings.", "bad");
      return;
    }
    const pendingPayload = payloadFromOptions();
    const products = pendingPayload.products || [];
    const classifications = pendingPayload.classifications || [];
    const confirmation = await openDialog({
      title: "Save Update Services Options",
      message: "Saving these options changes the synchronization and update-file selection scope used by this server.",
      confirmLabel: "Save Options",
      fields: `
        <dl class="deployment-summary"><dt>Products</dt><dd>${products.length}</dd><dt>Classifications</dt><dd>${classifications.length}</dd><dt>Languages</dt><dd>${escapeHtml((pendingPayload.languages || []).join(", "))}</dd><dt>Content mode</dt><dd>${escapeHtml(pendingPayload.content_store?.mode || "No Status")}</dd></dl>
        <label class="form-row">Justification
          <textarea name="justification" required placeholder="Required for audit"></textarea>
        </label>
      `,
    });
    const justification = String(confirmation?.justification || "").trim();
    if (!justification) return;
    const payload = { ...pendingPayload, actor: "web-ui", source: "web-ui", justification };
    const result = await api("/v1/sync/options", { method: "PUT", body: JSON.stringify(payload) });
    $("options-result").className = "status result-box ok";
    $("options-result").innerHTML = `<strong>Options saved</strong><p>${escapeHtml(text(result.message || "The synchronization scope and content settings were updated."))}</p>`;
    optionsDirty.markClean();
    setStatus("Options saved.", "ok");
  };
  $("options-preview").addEventListener("click", previewOptions);
  $("options-save").addEventListener("click", saveOptions);
  bindCategoryControls();
  optionsDirty = bindDirtySaveBar("options-form", "options-save-bar", {
    preview: previewOptions,
    save: saveOptions,
    cancel: () => renderOptions(params),
  });
  const previewTop = $("options-preview-top");
  if (previewTop) previewTop.addEventListener("click", () => $("options-preview").click());
  const saveTop = $("options-save-top");
  if (saveTop) saveTop.addEventListener("click", () => $("options-save").click());
  const directorySync = $("directory-sync-options");
  if (directorySync) directorySync.addEventListener("click", async () => {
    const result = await api("/v1/directory/sync", { method: "POST", body: JSON.stringify({ actor: "web-ui" }) });
    $("options-result").className = "status result-box ok";
    $("options-result").innerHTML = `<strong>Directory synchronization requested</strong><p>Job ${escapeHtml(text(result.job_id || result.id || "queued"))} can be monitored from Jobs.</p>`;
  });
  const directorySettingsSave = $("directory-settings-save");
  if (directorySettingsSave) directorySettingsSave.addEventListener("click", async () => {
    const payload = payloadFromDirectorySettings();
    const confirmation = await openDialog({
      title: "Save Directory Settings",
      message: "Directory settings control AD integration, scoped administrator lookup, and directory synchronization.",
      confirmLabel: "Save Directory Settings",
      fields: `
        <dl class="deployment-summary"><dt>Integration</dt><dd>${payload.enabled ? "Enabled" : "Disabled"}</dd><dt>Domain</dt><dd>${escapeHtml(payload.domain || "Not configured")}</dd><dt>Directory URL</dt><dd>${escapeHtml(payload.url || "Not configured")}</dd><dt>Sync interval</dt><dd>${payload.sync_interval_minutes || 0} minutes</dd></dl>
        <label class="form-row">Justification
          <textarea name="justification" required placeholder="Required for audit"></textarea>
        </label>
      `,
    });
    const justification = String(confirmation?.justification || "").trim();
    if (!justification) return;
    payload.justification = justification;
    const result = await api("/v1/directory/settings", { method: "PUT", body: JSON.stringify(payload) });
    $("options-result").className = "status result-box ok";
    $("options-result").innerHTML = `<strong>Directory settings saved</strong><p>${escapeHtml(text(result.message || "Restart the service after enabling directory integration or changing the sync interval."))}</p>`;
    optionsDirty.markClean();
    setStatus("Directory settings saved.", "ok");
  });
  const languageModeControl = view.querySelector('[name="language_mode"]');
  const updateContentImpact = () => {
    const impact = $("content-impact");
    if (!impact) return;
    const mode = view.querySelector('[name="content_mode"]')?.value || contentStore.mode;
    const selectedLanguageValues = checkedValues('input[name="languages"]');
    const languageScope = languageModeControl?.value === "all" ? "All available languages" : (selectedLanguageValues.join(", ") || "No languages selected");
    const deferred = Boolean(view.querySelector('[name="defer_downloads"]')?.checked);
    impact.innerHTML = `<dt>Client download source</dt><dd>${mode === "microsoft_update" ? "Microsoft Update" : "Update Services server"}</dd><dt>Local storage</dt><dd>${mode === "local" ? "Update files stored locally" : "Metadata only"}</dd><dt>Language scope</dt><dd>${escapeHtml(languageScope)}</dd><dt>File processing</dt><dd>${deferred ? "After approval" : "During synchronization"}</dd>`;
  };
  if (languageModeControl) languageModeControl.addEventListener("change", () => {
    const languageList = $("selected-language-list");
    if (languageList) languageList.hidden = languageModeControl.value === "all";
    updateContentImpact();
  });
  view.querySelectorAll('[name="content_mode"], [name="defer_downloads"], input[name="languages"]').forEach((control) => control.addEventListener("change", updateContentImpact));
}

async function renderContent(params = {}) {
  const maxDownloadGb = Math.min(50, Math.max(0.1, Number(params.max_download_gb || 1)));
  const [content, approved, jobs] = await Promise.all([
    api("/v1/content/status"),
    api("/v1/content/approved-updates"),
    optionalApi("/v1/jobs?page_size=20&job_type=content-download&sort=created_at&order=desc", { items: [], total: 0 }),
  ]);
  const items = approved.items || [];
  const selected = new Set(items.filter((item) => !item.content_ready).map((item) => String(item.id)));
  const mode = content.delivery_mode || "local";
  const modeDetails = {
    local: ["Server-hosted content", "The server downloads and verifies approved files, then clients retrieve them from this Update Services server."],
    microsoft_update: ["Microsoft Update delivery", "This server provides approval metadata. Clients download approved files directly from Microsoft Update."],
    on_demand_cache: ["Legacy delivery mode", "This custom mode is outside the Microsoft WSUS administration model. Choose a supported WSUS delivery option under Update Files and Languages."],
  }[mode] || [mode, "The configured content delivery mode is reported by the server."];
  const storage = content.storage || {};
  const fileFailures = Number(content.files?.failed || 0) + Number(content.files?.missing || 0) + Number(content.files?.quarantined || 0);
  const worklistTable = table([
    { label: "Select", html: (item) => `<input type="checkbox" data-content-update value="${escapeHtml(item.id)}" ${selected.has(String(item.id)) ? "checked" : ""} aria-label="Select ${escapeHtml(item.title || item.id)}">` },
    { label: "Update", html: (item) => `<a href="/ui/updates/${encodeURIComponent(item.id)}">${escapeHtml((item.kb_ids || []).join(", ") || item.title || item.id)}</a><div class="hint">${escapeHtml(item.title || item.id)}</div>` },
    { label: "Target groups", value: (item) => item.target_group_count },
    { label: "Approval assignments", value: (item) => item.approval_assignment_count },
    { label: "Content state", html: (item) => compactStatus(item.content_ready ? "Ready" : item.download_status || "Not downloaded", item.content_ready ? "ok" : String(item.download_status || "").includes("fail") ? "bad" : "warn") },
    { label: "Downloaded", html: (item) => `${escapeHtml(formatBytes(item.downloaded_bytes || 0))} / ${escapeHtml(formatBytes(item.download_bytes || 0))}` },
  ], items, { label: "Approved update content worklist" });
  view.innerHTML = `
    ${pageHeader("Download Status", "Review and download approved update files stored on this server.", '<div class="command-bar"><a href="/ui/updates">Select Updates</a><a href="/ui/approvals">Approve Updates</a><a href="/ui/options?section=files">Update Files and Languages</a></div>')}
    <section class="status ${mode === "local" && content.approved_missing_content_update_count ? "warn" : "ok"}"><strong>${escapeHtml(modeDetails[0])}</strong><p>${escapeHtml(modeDetails[1])}</p></section>
    <dl class="summary-strip">
      <div><dt>Unique approved updates</dt><dd>${escapeHtml(text(content.approved_unique_update_count || 0))}</dd></div>
      <div><dt>Approved and ready</dt><dd>${escapeHtml(text(content.approved_content_ready_update_count || 0))}</dd></div>
      <div><dt>Approved missing content</dt><dd>${escapeHtml(text(content.approved_missing_content_update_count || 0))}</dd></div>
      <div><dt>Downloaded files</dt><dd>${escapeHtml(text(content.files?.downloaded || 0))}</dd></div>
      <div><dt>File problems</dt><dd>${escapeHtml(text(fileFailures))}</dd></div>
      <div><dt>Content stored</dt><dd>${escapeHtml(formatBytes(content.downloaded_bytes || 0))}</dd></div>
      <div><dt>Disk free</dt><dd>${storage.available ? escapeHtml(formatBytes(storage.free_bytes || 0)) : "Unavailable"}</dd></div>
    </dl>
    <section class="split">
      <div class="panel">
        <div class="panel-title"><h3>Delivery Behavior</h3><a href="/ui/options?section=files">Change mode</a></div>
        <dl class="definition-list">
          <div><span>Approval scope</span><strong>Update × computer group</strong></div>
          <div><span>Client source</span><strong>${mode === "microsoft_update" ? "Microsoft Update" : "This Update Services server"}</strong></div>
          <div><span>Network fetch</span><strong>${mode === "local" ? "After update approval or synchronization" : "Performed by computers"}</strong></div>
          <div><span>Verification</span><strong>Digest and configured signature policy</strong></div>
          <div><span>Deferred download</span><strong>${content.defer_downloads ? "Enabled" : "Disabled"}</strong></div>
        </dl>
      </div>
      <div class="panel">
        <h3>Content State</h3>
        <dl class="definition-list">
          ${Object.entries(content.updates || {}).map(([key, value]) => `<div><span>${escapeHtml(key.replaceAll("_", " "))}</span><strong>${escapeHtml(text(value))}</strong></div>`).join("")}
        </dl>
      </div>
    </section>
    <section class="panel">
      <div class="panel-title"><div><h3>Approved Update Worklist</h3><p class="hint">One row per uniquely approved update. Target-group and assignment counts show the approval scope.</p></div><span class="hint" id="content-selected-count">${selected.size} selected</span></div>
      <div class="selection-bar"><span>Actions apply only to the checked update IDs.</span><div class="actions"><button type="button" id="content-select-missing">Select Missing</button><button type="button" id="content-clear">Clear</button><button type="button" id="content-verify" ${items.length ? "" : "disabled"}>Verify Local Files</button><button type="button" id="content-download" class="primary" ${mode === "local" && items.length ? "" : "disabled"}>Download Missing Files</button></div></div>
      ${worklistTable}
      ${mode !== "local" ? `<p class="hint">Download Missing Files is disabled because the current mode is ${escapeHtml(modeDetails[0])}. ${mode === "microsoft_update" ? "Clients perform the download." : "Content is populated by client requests."}</p>` : ""}
      <div id="content-result" class="status result-box">Select updates and choose an action. Verification never authorizes a network download.</div>
    </section>
    <section class="panel"><div class="panel-title"><h3>Recent Content Jobs</h3><a href="/ui/jobs">All Jobs</a></div>${table([
      { label: "Job", html: (job) => `<a href="/ui/jobs/${escapeHtml(job.id)}">${escapeHtml(job.id)}</a>` },
      { label: "State", html: (job) => compactStatus(job.state || "No Status", String(job.state || "").includes("fail") ? "bad" : String(job.state || "").includes("complete") ? "ok" : "warn") },
      { label: "Progress", value: (job) => `${job.progress_current || 0}/${job.progress_total || 0}` },
      { label: "Network fetch", value: (job) => job.metadata?.network_fetch ? "Authorized" : "No" },
      { label: "Started", value: (job) => job.started_at || job.created_at },
    ], jobs.items || [], { label: "Recent content jobs" })}</section>
  `;
  bindClickableRows();
  const selectedIds = () => Array.from(selected);
  const updateSelectedUi = () => {
    $("content-selected-count").textContent = `${selected.size} selected`;
    $("content-verify").disabled = !selected.size;
    $("content-download").disabled = mode !== "local" || !selected.size;
  };
  view.querySelectorAll("[data-content-update]").forEach((box) => box.addEventListener("change", () => {
    box.checked ? selected.add(box.value) : selected.delete(box.value);
    updateSelectedUi();
  }));
  $("content-select-missing").addEventListener("click", () => {
    selected.clear();
    items.filter((item) => !item.content_ready).forEach((item) => selected.add(String(item.id)));
    view.querySelectorAll("[data-content-update]").forEach((box) => { box.checked = selected.has(box.value); });
    updateSelectedUi();
  });
  $("content-clear").addEventListener("click", () => {
    selected.clear();
    view.querySelectorAll("[data-content-update]").forEach((box) => { box.checked = false; });
    updateSelectedUi();
  });
  $("content-verify").addEventListener("click", async () => {
    const ids = selectedIds();
    if (!ids.length) return;
    const confirmation = await openDialog({ title: "Verify Local Update Files", message: `Verify locally stored files for ${ids.length} selected updates? This action does not download from the network.`, confirmLabel: "Verify Files" });
    if (!confirmation) return;
    const result = await api("/v1/content/download-jobs", { method: "POST", body: JSON.stringify({ update_ids: ids, actor: "web-ui", source: "web-ui", allow_network_fetch: false }) });
    $("content-result").className = `status result-box ${result.state === "completed" ? "ok" : result.state === "failed" ? "bad" : "warn"}`;
    $("content-result").innerHTML = `<strong>Verification ${escapeHtml(text(result.state || "submitted"))}</strong><p>Job <a href="/ui/jobs/${escapeHtml(result.id)}">${escapeHtml(result.id)}</a> processed only the ${ids.length} selected update IDs.</p>`;
  });
  $("content-download").addEventListener("click", async () => {
    const ids = selectedIds();
    if (!ids.length || mode !== "local") return;
    const fields = await openDialog({
      title: "Download Missing Update Files",
      message: `Authorize this server to fetch missing files for ${ids.length} selected approved updates. Existing files are verified before use.`,
      confirmLabel: "Authorize Download",
      fields: `<label class="form-row">Maximum network download (GB)<input name="max_gb" type="number" min="0.1" max="50" step="0.1" value="${escapeHtml(maxDownloadGb)}" required><span class="hint">Hard ceiling for this job; the server may download less and cannot authorize more than 50 GB.</span></label><label class="form-row">Type DOWNLOAD to confirm<input name="confirmation" required autocomplete="off"></label>`,
    });
    if (!fields) return;
    if (String(fields.confirmation || "").trim() !== "DOWNLOAD") {
      $("content-result").className = "status result-box bad";
      $("content-result").textContent = "Download was not authorized. Type DOWNLOAD exactly in the confirmation field.";
      return;
    }
    const maxBytes = Math.round(Number(fields.max_gb || 1) * 1024 * 1024 * 1024);
    const result = await api("/v1/content/download-jobs", { method: "POST", body: JSON.stringify({ update_ids: ids, actor: "web-ui", source: "web-ui", allow_network_fetch: true, max_download_bytes: maxBytes }) });
    $("content-result").className = `status result-box ${result.state === "completed" ? "ok" : result.state === "failed" ? "bad" : "warn"}`;
    $("content-result").innerHTML = `<strong>Content job ${escapeHtml(text(result.state || "submitted"))}</strong><p>Job <a href="/ui/jobs/${escapeHtml(result.id)}">${escapeHtml(result.id)}</a> was authorized for at most ${escapeHtml(formatBytes(maxBytes))}. Review the job result for verified, missing, failed, or quarantined files.</p>`;
  });
  updateSelectedUi();
}

async function renderUpdates(params = {}) {
  const maxDownloadGb = Math.min(50, Math.max(0.1, Number(params.max_download_gb || 1)));
  const query = { page: Number(params.page || 1), page_size: Math.min(200, Number(params.page_size || 50)), sort: params.sort || "arrival_date", order: params.order || "desc" };
  for (const key of ["q", "product", "classification", "severity", "download_status", "is_superseded", "operating_system", "os_build"]) if (params[key]) query[key] = params[key];
  const [categories, content, groups] = await Promise.all([
    api("/v1/update-categories"),
    api("/v1/content/status"),
    api("/v1/groups?page_size=200&include_builtin=true&sort=name&order=asc"),
  ]);
  const allComputers = (groups.items || []).find((group) => group.builtin_key === "all-computers");
  const selectedGroupId = String(params.group_id || allComputers?.id || "");
  const applicability = String(params.applicability || params.status || "needed").replaceAll("_", "-");
  if (selectedGroupId) query.group_id = selectedGroupId;
  query.applicability = applicability;
  if (["approved", "uninstall", "not-approved", "declined"].includes(params.approval)) query.approval_state = params.approval;
  const updates = await api(`/v1/updates?${qs(query)}`);
  const selectedGroup = (groups.items || []).find((group) => String(group.id) === selectedGroupId);
  if (state.last.updateGroupId && state.last.updateGroupId !== selectedGroupId) state.selectedUpdates.clear();
  state.last.updateGroupId = selectedGroupId;
  const updateHref = (href) => {
    const additions = [];
    if (selectedGroupId) additions.push(`group_id=${encodeURIComponent(selectedGroupId)}`);
    if (params.os_build) additions.push(`os_build=${encodeURIComponent(params.os_build)}`);
    return additions.length ? `${href}${href.includes("?") ? "&" : "?"}${additions.join("&")}` : href;
  };
  state.last.updates = updates;
  const visibleItems = updates.items || [];
  const selectedCount = state.selectedUpdates.size;
  const productOptions = (categories.products || []).map((item) => `<option value="${escapeHtml(item.id)}" ${params.product === item.id ? "selected" : ""}>${escapeHtml(item.name)}</option>`).join("");
  const classificationOptions = (categories.classifications || []).map((item) => `<option value="${escapeHtml(item.name)}" ${params.classification === item.name ? "selected" : ""}>${escapeHtml(item.name)}</option>`).join("");
  const osOptions = (updates.scope?.operating_systems || []).map((item) => `<option value="${escapeHtml(item.os_build)}" ${String(params.os_build || "") === String(item.os_build) ? "selected" : ""}>${escapeHtml(item.operating_system || "Unknown Windows version")} — build ${escapeHtml(item.os_build || "Unknown")} (${escapeHtml(item.computer_count)} computers)</option>`).join("");
  const scopedComputers = Number(updates.scope?.computer_count || 0);
  const reportingComputers = Number(updates.scope?.status_reporting_computer_count || 0);
  const scopeWarning = applicability !== "all" && reportingComputers < scopedComputers
    ? `<section class="status warn"><strong>Applicability reporting is incomplete.</strong><p>${reportingComputers} of ${scopedComputers} computers in this scope have reported Windows Update Agent status. Needed views show only client-reported applicable updates; no catalog-only update is silently treated as needed. Trigger a scan on missing computers before approving broadly.</p></section>`
    : "";
  view.innerHTML = `
    ${pageHeader("Updates", "Select updates that Windows Update Agent reports as applicable to computers in the active scope.", `<div class="command-bar"><button type="button" id="approve-selected" ${selectedCount ? "" : "disabled"}>Approve</button><button type="button" id="decline-selected" ${selectedCount ? "" : "disabled"}>Decline</button><button type="button" id="export-updates">Export</button><a href="/ui/options?section=products">Products and Classifications</a></div>`)}
    ${wsusViewLinks("Update", [
      { label: "Updates Needed by Computers", href: updateHref("/ui/updates?applicability=needed"), active: applicability === "needed" && !params.classification && !params.approval },
      { label: "Critical Updates Needed", href: updateHref("/ui/updates?classification=Critical Updates&applicability=needed"), active: params.classification === "Critical Updates" && applicability === "needed" },
      { label: "Security Updates Needed", href: updateHref("/ui/updates?classification=Security Updates&applicability=needed"), active: params.classification === "Security Updates" && applicability === "needed" },
      { label: "All Applicable Updates", href: updateHref("/ui/updates?applicability=applicable"), active: applicability === "applicable" },
      { label: "Failed or Problem Updates", href: updateHref("/ui/updates?applicability=failed"), active: applicability === "failed" },
      { label: "Installed Updates", href: updateHref("/ui/updates?applicability=installed"), active: applicability === "installed" },
      { label: "All Synchronized Updates", href: updateHref("/ui/updates?applicability=all"), active: applicability === "all" && !params.approval },
      { label: "Declined Updates", href: updateHref("/ui/updates?approval=declined&applicability=all"), active: params.approval === "declined" },
      { label: "Unapproved Updates", href: updateHref("/ui/updates?approval=not-approved"), active: params.approval === "not-approved" },
      { label: "Download Status", href: updateHref("/ui/updates?view=download&applicability=all"), active: params.view === "download" },
    ])}
    <dl class="summary-strip"><div><dt>Computer group</dt><dd>${escapeHtml(selectedGroup?.name || updates.scope?.group_name || "All Computers")}</dd></div><div><dt>Computers in scope</dt><dd>${scopedComputers}</dd></div><div><dt>Reporting applicability</dt><dd>${reportingComputers} / ${scopedComputers}</dd></div><div><dt>Matching updates</dt><dd>${escapeHtml(text(updates.total ?? "No Status"))}</dd></div><div><dt>Rows shown</dt><dd>${visibleItems.length}</dd></div><div><dt>Selected rows</dt><dd id="update-selection-count">${selectedCount}</dd></div><div><dt>Content ready</dt><dd>${escapeHtml(text(content.content_ready_update_count ?? "No Status"))}</dd></div></dl>
    ${scopeWarning}
    <section class="panel">
      <form id="update-search" class="toolbar">
        <input name="q" placeholder="Search title, KB, update ID" value="${escapeHtml(params.q || "")}">
        <select name="group_id" aria-label="Computer group">${(groups.items || []).map((group) => `<option value="${escapeHtml(group.id)}" ${String(group.id) === selectedGroupId ? "selected" : ""}>${escapeHtml("  ".repeat(group.depth || 0) + group.name)}</option>`).join("")}</select>
        <select name="os_build" aria-label="Operating system"><option value="">Any operating system in this group</option>${osOptions}</select>
        <select name="applicability"><option value="needed" ${applicability === "needed" ? "selected" : ""}>Needed by computers</option><option value="applicable" ${applicability === "applicable" ? "selected" : ""}>Applicable (needed or installed)</option><option value="failed" ${applicability === "failed" ? "selected" : ""}>Failed</option><option value="installed" ${applicability === "installed" ? "selected" : ""}>Installed</option><option value="not-applicable" ${applicability === "not-applicable" ? "selected" : ""}>Not Applicable</option><option value="no-status" ${applicability === "no-status" ? "selected" : ""}>No Status</option><option value="all" ${applicability === "all" ? "selected" : ""}>All synchronized updates</option></select>
        <select name="approval"><option value="">Approval: Any</option><option value="approved" ${params.approval === "approved" ? "selected" : ""}>Approved for Install</option><option value="uninstall" ${params.approval === "uninstall" ? "selected" : ""}>Approved for Removal</option><option value="not-approved" ${params.approval === "not-approved" ? "selected" : ""}>Not Approved</option><option value="declined" ${params.approval === "declined" ? "selected" : ""}>Declined</option></select>
        <select name="product"><option value="">Any product</option>${productOptions}</select>
        <select name="classification"><option value="">Any classification</option>${classificationOptions}</select>
        <select name="severity"><option value="">Severity: Any</option>${["Critical", "Important", "Moderate", "Low"].map((value) => `<option value="${value}" ${params.severity === value ? "selected" : ""}>${value}</option>`).join("")}</select>
        <select name="download_status">
          <option value="">Any download status</option>
          ${[["not_downloaded", "Not downloaded"], ["queued", "Queued"], ["downloading", "Downloading"], ["downloaded", "Downloaded"], ["failed", "Failed"], ["not_applicable", "Not applicable"]].map(([value, label]) => `<option value="${value}" ${params.download_status === value ? "selected" : ""}>${label}</option>`).join("")}
        </select>
        <button type="submit">Filter Updates</button>
      </form>
    </section>
    <section class="updates-workbench">
      <div class="panel update-grid-panel">
        <div class="panel-title"><h3>${updates.total} Updates</h3><span class="hint">${visibleItems.length} rows on this page</span></div>
        <div class="selection-bar"><span><strong>${selectedCount}</strong> selected for administrative action</span><div class="actions"><button type="button" id="select-update-page">Select Page</button><button type="button" id="clear-update-selection" ${selectedCount ? "" : "disabled"}>Clear Selection</button></div></div>
        ${updateTable(visibleItems, { ...query, max_download_gb: maxDownloadGb, selectable: true })}
        ${paginationControls(updates, "updates")}
      </div>
      <aside class="panel update-download-pane">
        <h3>Selected Updates for Download</h3>
        <dl class="deployment-summary"><dt>Selection scope</dt><dd>${escapeHtml(selectedGroup?.name || "All Computers")} — ${escapeHtml(params.os_build ? `build ${params.os_build}` : "all operating systems in group")}</dd><dt>Applicability</dt><dd>${escapeHtml(applicability.replaceAll("-", " "))}</dd><dt>Selected updates</dt><dd>${selectedCount}</dd><dt>Delivery mode</dt><dd>${escapeHtml(text(content.delivery_mode || "local"))}</dd></dl>
        <form id="download-selection-form" class="form-grid">
          <p class="hint">Only explicitly selected, client-applicable updates are added to the server download selection. Filtering the catalog never selects updates by itself.</p>
          <div class="actions">
            <button type="button" id="download-preview" ${selectedCount ? "" : "disabled"}>Preview Selection</button>
            <button type="button" id="download-commit" class="primary" ${selectedCount ? "" : "disabled"}>Apply Selection</button>
            <button type="button" id="content-job" ${selectedCount ? "" : "disabled"}>Verify Selected Files</button>
            <a href="/ui/content">Open Download Status</a>
          </div>
        </form>
        <div id="download-result" class="status result-box">No download selection preview yet.</div>
      </aside>
    </section>
  `;
  bindSearch("update-search", renderUpdates, query);
  const updateSearchForm = $("update-search");
  for (const fieldName of ["group_id", "os_build", "applicability", "approval", "product", "classification"]) {
    updateSearchForm.elements[fieldName].addEventListener("change", () => {
      if (fieldName === "group_id" || fieldName === "os_build") state.selectedUpdates.clear();
      updateSearchForm.requestSubmit();
    });
  }
  bindPagination("updates", renderUpdates, params);
  bindTableSort(renderUpdates, query);
  const updateSelectionUi = () => {
    const count = state.selectedUpdates.size;
    const countElement = $("update-selection-count");
    if (countElement) countElement.textContent = count;
    const barText = view.querySelector('.update-grid-panel .selection-bar > span');
    if (barText) barText.innerHTML = `<strong>${count}</strong> selected for administrative action`;
    $("approve-selected").disabled = !count;
    $("decline-selected").disabled = !count;
    $("content-job").disabled = !count;
    $("download-preview").disabled = !count;
    $("download-commit").disabled = !count;
    $("clear-update-selection").disabled = !count;
    updateShellStatus();
  };
  view.querySelectorAll("[data-select-update]").forEach((box) => {
    box.addEventListener("change", () => {
      box.checked ? state.selectedUpdates.add(box.value) : state.selectedUpdates.delete(box.value);
      updateSelectionUi();
    });
  });
  view.querySelectorAll("[data-download-update]").forEach((box) => {
    box.addEventListener("change", () => {
      const original = (state.last.updates?.items || []).find((item) => String(item.id) === box.value)?.download_selected;
      if (Boolean(original) === box.checked) state.downloadOverrides.delete(box.value);
      else state.downloadOverrides.set(box.value, box.checked);
      $("download-override-count").textContent = state.downloadOverrides.size;
    });
  });
  $("select-update-page").addEventListener("click", () => {
    visibleItems.filter((item) => Number(item.applicable_count || 0) > 0).forEach((item) => state.selectedUpdates.add(String(item.id)));
    view.querySelectorAll("[data-select-update]:not(:disabled)").forEach((box) => { box.checked = true; });
    updateSelectionUi();
  });
  $("clear-update-selection").addEventListener("click", () => {
    state.selectedUpdates.clear();
    view.querySelectorAll("[data-select-update]").forEach((box) => { box.checked = false; });
    updateSelectionUi();
  });
  const selectionPayload = () => {
    return {
      mode: "explicit",
      filters: {},
      include_update_ids: Array.from(state.selectedUpdates),
      exclude_update_ids: [],
      actor: "web-ui",
      source: "web-ui",
    };
  };
  $("download-preview").addEventListener("click", async () => {
    const result = await api("/v1/updates/download-selection/preview", { method: "POST", body: JSON.stringify(selectionPayload()) });
    $("download-result").className = `status result-box ${result.blocked_reasons?.length ? "bad" : "ok"}`;
    $("download-result").innerHTML = `<strong>Download selection preview</strong><dl class="deployment-summary"><dt>Matching updates</dt><dd>${escapeHtml(text(result.matching_update_count ?? result.selected_update_count ?? "No Status"))}</dd><dt>Selected updates</dt><dd>${escapeHtml(text(result.selected_update_count ?? "No Status"))}</dd><dt>Download size</dt><dd>${escapeHtml(result.expected_download_bytes === undefined ? "No Status" : formatBytes(result.expected_download_bytes))}</dd><dt>Included overrides</dt><dd>${selectionPayload().include_update_ids.length}</dd><dt>Excluded overrides</dt><dd>${selectionPayload().exclude_update_ids.length}</dd><dt>Warnings</dt><dd>${escapeHtml((result.warnings || []).join("; ") || "None")}</dd><dt>Blocked reasons</dt><dd>${escapeHtml((result.blocked_reasons || []).join("; ") || "None")}</dd></dl>`;
  });
  $("download-commit").addEventListener("click", async () => {
    const preview = await api("/v1/updates/download-selection/preview", { method: "POST", body: JSON.stringify(selectionPayload()) });
    if (preview.blocked_reasons?.length) {
      $("download-result").className = "status result-box bad";
      $("download-result").innerHTML = `<strong>Apply blocked</strong><p>${escapeHtml(preview.blocked_reasons.join("; "))}</p>`;
      return;
    }
    const confirmation = await openDialog({ title: "Apply Download Selection", message: `Apply this selection to ${preview.selected_update_count ?? "the matching"} updates?`, confirmLabel: "Apply Selection" });
    if (!confirmation) return;
    const result = await api("/v1/updates/download-selection", { method: "POST", body: JSON.stringify(selectionPayload()) });
    $("download-result").className = "status result-box ok";
    $("download-result").innerHTML = `<strong>Selection applied</strong><p>${escapeHtml(text(result.message || `${result.selected_update_count ?? "Matching"} updates are selected for download.`))}</p>`;
    state.downloadOverrides.clear();
    renderUpdates(params);
  });
  $("content-job").addEventListener("click", async () => {
    const updateIds = Array.from(state.selectedUpdates);
    if (!updateIds.length) return;
    const confirmation = await openDialog({ title: "Verify Selected Update Files", message: `Verify locally stored files for ${updateIds.length} selected updates? This action does not authorize network downloads.`, confirmLabel: "Verify Files" });
    if (!confirmation) return;
    const result = await api("/v1/content/download-jobs", { method: "POST", body: JSON.stringify({ update_ids: updateIds, actor: "web-ui", source: "web-ui", allow_network_fetch: false }) });
    $("download-result").className = `status result-box ${result.state === "completed" ? "ok" : result.state === "failed" ? "bad" : ""}`;
    $("download-result").innerHTML = `<strong>Content verification job</strong><p>Job <a href="/ui/jobs/${escapeHtml(result.id)}">${escapeHtml(result.id)}</a>: ${escapeHtml(text(result.state || "queued"))}. Only the ${updateIds.length} explicitly selected update IDs were processed; no network fetch was authorized.</p>`;
  });
  const approveButton = $("approve-selected");
  if (approveButton) approveButton.addEventListener("click", () => navigate(`/ui/approvals?group_id=${encodeURIComponent(selectedGroupId)}&max_download_gb=${encodeURIComponent(maxDownloadGb)}`));
  $("decline-selected").addEventListener("click", async () => {
    const updateIds = Array.from(state.selectedUpdates);
    if (!updateIds.length) return;
    const fields = await openDialog({
      title: "Decline Updates Globally",
      message: `Decline ${updateIds.length} selected updates for every computer? Declined updates are removed from evaluation and installation, and existing group approvals are withdrawn.`,
      confirmLabel: "Decline Globally",
      fields: '<label class="form-row">Justification<textarea name="justification" required></textarea></label><label class="form-row">Type DECLINE to confirm<input name="confirmation" required autocomplete="off"></label>',
    });
    if (!fields) return;
    if (String(fields.confirmation || "").trim() !== "DECLINE") {
      $("download-result").className = "status result-box bad";
      $("download-result").textContent = "Updates were not declined. Type DECLINE exactly to confirm the global operation.";
      return;
    }
    const payload = { update_ids: updateIds, actor: "web-ui", source: "web-ui", justification: String(fields.justification || "").trim() };
    await api("/v1/updates/decline", { method: "POST", body: JSON.stringify({ ...payload, dry_run: true }) });
    const result = await api("/v1/updates/decline", { method: "POST", body: JSON.stringify(payload) });
    state.selectedUpdates.clear();
    setStatus(`${result.changed_update_count} updates declined globally.`, "ok");
    await renderUpdates({ ...params, approval: "declined" });
  });
  $("export-updates").addEventListener("click", () => downloadText("updates.csv", rowsToCsv(visibleItems), "text/csv"));
  bindClickableRows();
}

function updateTable(items, options = {}) {
  const columns = [
    { label: "Title", sort: "title", value: (r) => r.title },
    { label: "Classification", sort: "classification", value: (r) => r.classification },
    { label: "Products", value: (r) => r.products },
    { label: "KB Article", value: (r) => r.kb_ids },
    { label: "MSRC Severity", sort: "severity", html: (r) => compactStatus(r.severity || "No Status", String(r.severity || "").toLowerCase() === "critical" ? "bad" : "") },
    { label: "Approval", sort: "is_assigned", html: (r) => {
      const approvalState = r.is_declined ? "declined" : (r.approval_state || (r.is_assigned ? "approved" : "not-approved"));
      const label = ({ approved: "Approved for Install", uninstall: "Approved for Removal", declined: "Declined", "not-approved": "Not Approved" })[approvalState] || approvalState;
      const inherited = r.approval_inherited && r.approval_group_name ? ` (inherited from ${r.approval_group_name})` : "";
      return compactStatus(`${label}${inherited}`, approvalState === "declined" ? "bad" : ["approved", "uninstall"].includes(approvalState) ? "ok" : "");
    } },
    { label: "Installed / Not Applicable %", value: (r) => r.installed_percent ?? "No Status" },
    { label: "Needed", value: (r) => r.needed_count ?? "No Status" },
    { label: "Failed", value: (r) => r.failed_count ?? "No Status" },
    { label: "Pending Reboot", value: (r) => r.pending_reboot_count ?? "No Status" },
    { label: "No Status", value: (r) => r.no_status_count ?? "No Status" },
    { label: "Download Status", sort: "download_status", html: (r) => compactStatus(r.download_status || "Not Downloaded", String(r.download_status || "").toLowerCase() === "failed" ? "bad" : r.content_ready ? "ok" : "") },
    { label: "Released / Arrival Date", sort: "arrival_date", value: (r) => r.arrival_date || r.creation_date },
    { label: "Supersedence", value: (r) => r.supersedence || "No Status" },
    { label: "Content Ready", html: (r) => compactStatus(r.content_ready ? "Ready" : "Not Ready", r.content_ready ? "ok" : "") },
  ];
  if (options.selectable) columns.unshift({ label: "Select", html: (r) => `<input type="checkbox" value="${escapeHtml(r.id)}" data-select-update aria-label="Select ${escapeHtml(r.title || r.id)}" ${state.selectedUpdates.has(String(r.id)) ? "checked" : ""} ${Number(r.applicable_count || 0) > 0 ? "" : "disabled"}>` });
  return table(columns, items, { href: (r) => {
    const detailQuery = new URLSearchParams();
    if (options.group_id) detailQuery.set("group_id", options.group_id);
    if (options.max_download_gb) detailQuery.set("max_download_gb", options.max_download_gb);
    const suffix = detailQuery.toString();
    return `/ui/updates/${r.id}${suffix ? `?${suffix}` : ""}`;
  }, sort: options.sort, order: options.order });
}

async function renderUpdateDetail(params = {}) {
  const maxDownloadGb = Math.min(50, Math.max(0.1, Number(params.max_download_gb || 1)));
  const id = window.location.pathname.split("/").pop();
  const groups = await api("/v1/groups?page_size=200&include_builtin=true&sort=name&order=asc");
  const allComputers = (groups.items || []).find((group) => group.builtin_key === "all-computers");
  const selectedGroupId = String(params.group_id || allComputers?.id || "");
  const [updateBase, scopedUpdates, applicability, approvals] = await Promise.all([
    api(`/v1/updates/${encodeURIComponent(id)}`),
    api(`/v1/updates?id=${encodeURIComponent(id)}&group_id=${encodeURIComponent(selectedGroupId)}&page_size=1`),
    api(`/v1/updates/${encodeURIComponent(id)}/applicability?page_size=50&group_id=${encodeURIComponent(selectedGroupId)}`),
    optionalApi(`/v1/approvals?update_id=${encodeURIComponent(id)}&page_size=100`, { items: [] }),
  ]);
  const update = { ...updateBase, ...((scopedUpdates.items || [])[0] || {}) };
  const selectedGroup = (groups.items || []).find((group) => String(group.id) === selectedGroupId);
  const neededComputers = (applicability.items || []).filter((item) => String(item.state || "").toLowerCase().includes("needed"));
  const failedComputers = (applicability.items || []).filter((item) => String(item.state || "").toLowerCase().includes("failed"));
  view.innerHTML = `
    ${pageHeader(update.title || `Update ${id}`, "Approval, installation, content, and affected computer status for this update.", `<div class="command-bar"><a href="/ui/updates">Back to Updates</a><button type="button" id="detail-approve" ${update.is_declined ? "disabled" : ""}>Approve</button><button type="button" id="detail-decline">${update.is_declined ? "Reinstate as Not Approved" : "Decline Globally"}</button><button type="button" id="detail-export">Export</button></div>`)}
    <dl class="summary-strip"><div><dt>Computer Group</dt><dd>${escapeHtml(selectedGroup?.name || "All Computers")}</dd></div><div><dt>KB Article</dt><dd>${escapeHtml((update.kb_ids || []).join(", ") || "None")}</dd></div><div><dt>Classification</dt><dd>${escapeHtml(text(update.classification))}</dd></div><div><dt>Severity</dt><dd>${compactStatus(update.severity || "No Status", String(update.severity || "").toLowerCase() === "critical" ? "bad" : "")}</dd></div><div><dt>Approval</dt><dd>${compactStatus(update.is_declined ? "Declined" : update.approval_state === "uninstall" ? "Approved for Removal" : update.is_assigned ? "Approved for Install" : "Not Approved", update.is_declined ? "bad" : update.is_assigned ? "ok" : "")}${update.approval_inherited && update.approval_group_name ? `<div class="hint">Inherited from ${escapeHtml(update.approval_group_name)}</div>` : ""}</dd></div><div><dt>Content</dt><dd>${compactStatus(update.content_ready ? "Ready" : update.download_status || "No Status", update.content_ready ? "ok" : String(update.download_status || "").includes("fail") ? "bad" : "")}</dd></div><div><dt>Needed</dt><dd>${neededComputers.length}</dd></div><div><dt>Failed</dt><dd>${failedComputers.length}</dd></div></dl>
    <section class="split">
      <div class="panel"><div class="panel-title"><h3>Computer Installation Status</h3><span class="hint">${escapeHtml(text(applicability.total ?? (applicability.items || []).length))} computers</span></div>${table([
        { label: "Computer", value: (r) => r.display_name || r.host_id },
        { label: "Installation Status", html: (r) => compactStatus(r.state || "No Status", String(r.state || "").includes("failed") ? "bad" : String(r.state || "").includes("installed") ? "ok" : "") },
        { label: "Last Status Report", value: (r) => r.observed_at },
      ], applicability.items, { href: (r) => `/ui/computers/${r.host_id}` })}</div>
      <div class="panel"><h3>Update Details</h3><dl class="details-list"><dt>Products</dt><dd>${escapeHtml(text(update.products))}</dd><dt>Released / arrival</dt><dd>${escapeHtml(text(update.arrival_date || update.creation_date))}</dd><dt>Description</dt><dd>${escapeHtml(update.description || "No description is available for this update.")}</dd><dt>Download status</dt><dd>${compactStatus(update.download_status || "No Status", String(update.download_status || "").includes("fail") ? "bad" : update.content_ready ? "ok" : "")}</dd><dt>Download size</dt><dd>${escapeHtml(update.download_bytes === undefined ? "No Status" : formatBytes(update.download_bytes))}</dd></dl><details><summary>Advanced</summary><dl class="details-list"><dt>Revision</dt><dd>${escapeHtml(text(update.revision_id || update.revision_number))}</dd><dt>Supersedence</dt><dd>${escapeHtml(text(update.supersedence || update.superseded_by))}</dd><dt>Dependencies</dt><dd>${escapeHtml(text(update.dependencies))}</dd><dt>Update ID</dt><dd>${escapeHtml(id)}</dd></dl></details></div>
    </section>
    <section class="panel"><div class="panel-title"><h3>Approval By Computer Group</h3><span class="hint">${(approvals.items || []).length} records</span></div>${table([{ label: "Computer Group", value: (row) => row.group_name || row.target_group || row.group_id }, { label: "Approval", html: (row) => compactStatus(row.state || "No Status", String(row.state || "").includes("declin") ? "bad" : String(row.state || "").includes("approv") ? "ok" : "") }, { label: "Deadline", value: (row) => row.deadline_at || "None" }, { label: "Updated", value: (row) => row.updated_at }], approvals.items || [], { label: "Approval by computer group" })}</section>
  `;
  $("detail-approve").addEventListener("click", () => { state.selectedUpdates.add(String(id)); navigate(`/ui/approvals?group_id=${encodeURIComponent(selectedGroupId)}&max_download_gb=${encodeURIComponent(maxDownloadGb)}`); });
  $("detail-decline").addEventListener("click", async () => {
    const declining = !update.is_declined;
    const fields = await openDialog({ title: declining ? "Decline Update Globally" : "Reinstate Update", message: declining ? "This removes the update from evaluation and installation for every computer and withdraws group approvals." : "This restores the update as Not Approved so clients can evaluate applicability, but it will not install until approved for a group.", confirmLabel: declining ? "Decline Globally" : "Reinstate", fields: '<label class="form-row">Justification<textarea name="justification" required></textarea></label>' });
    if (!fields) return;
    await api(declining ? "/v1/updates/decline" : "/v1/updates/reinstate", { method: "POST", body: JSON.stringify({ update_ids: [String(id)], actor: "web-ui", source: "web-ui", justification: String(fields.justification || "").trim() }) });
    await renderUpdateDetail();
  });
  $("detail-export").addEventListener("click", () => downloadText(`update-${id}.json`, JSON.stringify({ update, applicability: applicability.items || [], approvals: approvals.items || [] }, null, 2), "application/json"));
  bindClickableRows();
}

async function renderApprovals(params = {}) {
  const maxDownloadGb = Math.min(50, Math.max(0.1, Number(params.max_download_gb || 1)));
  if (params.group_id) {
    state.selectedGroups.clear();
    state.selectedGroups.add(String(params.group_id));
  }
  const groups = await api("/v1/groups?page_size=100&include_builtin=true&sort=name&order=asc");
  const allComputers = (groups.items || []).find((group) => group.builtin_key === "all-computers");
  const selectedGroupId = String(params.group_id || Array.from(state.selectedGroups)[0] || allComputers?.id || "");
  if (!state.selectedGroups.size && selectedGroupId) state.selectedGroups.add(selectedGroupId);
  const [updates, approvals, conflicts, options, content, approvalSummary] = await Promise.all([
    api(`/v1/updates?page_size=200&sort=arrival_date&order=desc&applicability=applicable&group_id=${encodeURIComponent(selectedGroupId)}`),
    api("/v1/approvals?page_size=50"),
    api("/v1/approvals/conflicts"),
    api("/v1/sync/options"),
    api("/v1/content/status"),
    api("/v1/approvals/summary"),
  ]);
  const deliveryMode = content.delivery_mode || options.content_store?.mode || "local";
  const deliveryDescription = deliveryMode === "microsoft_update"
    ? "Clients download approved files directly from Microsoft Update. This server supplies approval metadata only."
    : deliveryMode === "on_demand_cache"
      ? "A legacy custom delivery mode is configured. Change Update Files and Languages to a Microsoft WSUS delivery option before approving updates."
      : "This server downloads and verifies approved files, then clients retrieve them from this server.";
  view.innerHTML = `
    ${pageHeader("Approve Updates", "Approve updates for computer groups and set an optional deadline.", '<div class="command-bar"><button type="button" id="approval-preview-top">Preview</button><button type="button" id="approval-apply-top" disabled>Approve</button><button type="button" id="approval-cancel-top">Cancel</button><a href="/ui/content">Download Status</a></div>')}
    <dl class="summary-strip"><div><dt>Approval assignments</dt><dd>${escapeHtml(text(approvalSummary.approval_assignment_count || 0))}</dd></div><div><dt>Unique approved updates</dt><dd>${escapeHtml(text(approvalSummary.approved_unique_update_count || 0))}</dd></div><div><dt>Targeted groups</dt><dd>${escapeHtml(text(approvalSummary.targeted_group_count || 0))}</dd></div><div><dt>Approved missing content</dt><dd>${escapeHtml(text(content.approved_missing_content_update_count || 0))}</dd></div></dl>
    <section class="split">
      <div class="panel">
        <h3>Approval Wizard</h3>
        <form id="approval-form" class="form-grid">
          <label class="form-row">Step 1: Applicable Updates <select name="update_ids" multiple size="8">${updates.items.map((u) => `<option value="${u.id}" ${state.selectedUpdates.has(String(u.id)) ? "selected" : ""}>${escapeHtml((u.kb_ids || []).join(", ") || u.id)} - ${escapeHtml(u.title || "")} (${escapeHtml(text(u.actionable_count || 0))} needed, ${escapeHtml(text(u.installed_count || 0))} installed)</option>`).join("")}</select><span class="hint">Only updates reported applicable by Windows Update Agent for the selected computer group are offered for approval.</span></label>
          <label class="form-row">Step 2: Target Computer Group <select name="group_ids">${groups.items.map((g) => `<option value="${g.id}" ${String(g.id) === selectedGroupId ? "selected" : ""}>${escapeHtml(g.name)} — ${escapeHtml(text(g.member_count || 0))} computers</option>`).join("")}</select><span class="hint">This approval is evaluated against one computer group. Return to Updates to change the group or operating-system scope.</span></label>
          <label class="form-row">Step 3: Approval Action <select name="state"><option value="approved" ${params.action !== "not-approved" ? "selected" : ""}>Approved for Install</option><option value="uninstall">Approved for Removal</option><option value="not-approved" ${params.action === "not-approved" ? "selected" : ""}>Not Approved</option><option value="same-as-parent">Same as Parent</option></select><span class="hint">Approved for Removal applies only when the selected update supports removal. Decline is a separate global action.</span></label>
          <label><input name="apply_to_children" type="checkbox"> Apply to Children</label>
          <label class="form-row">Deadline <input name="deadline_at" type="datetime-local"><span class="hint">Optional. At the deadline, Windows Update Agent performs the approved Install or Uninstall action, overriding the normal client schedule.</span></label>
          <input name="reboot_policy" type="hidden" value="respect_client_policy">
          <label class="form-row">Step 4: Justification <textarea name="justification" required placeholder="Required for audit"></textarea></label>
          <fieldset><legend>Step 5: Content Delivery</legend><dl class="deployment-summary"><dt>Current mode</dt><dd>${escapeHtml(deliveryMode.replaceAll("_", " "))}</dd><dt>Result</dt><dd>${escapeHtml(deliveryDescription)}</dd></dl><label class="form-row" id="approval-download-limit">Maximum server download (GB)<input name="max_download_gb" type="number" min="0.1" max="50" step="0.1" value="${escapeHtml(maxDownloadGb)}"><span class="hint">Hard ceiling for this approval content job. Used only for Approved for Install in server-hosted content mode; the server may download less.</span></label></fieldset>
          <input type="hidden" name="actor" value="web-ui">
          <div class="actions"><button type="button" id="dry-run">Preview</button><button class="primary" type="button" id="commit" disabled>Approve</button><button type="button" id="approval-cancel">Cancel</button></div>
        </form>
        <div id="approval-result" class="status">No approval preview yet.</div>
      </div>
      <div class="panel"><h3>Current Approval Assignments</h3><p class="hint">Each row is one update assigned to one computer group—not a global or per-host approval.</p>${table([
        { label: "Update", value: (r) => r.update_title || r.update_id },
        { label: "Computer Group", value: (r) => r.group_name || r.target_group },
        { label: "Approval", html: (r) => compactStatus(r.state || "No Status", String(r.state || "").includes("declin") ? "bad" : String(r.state || "").includes("approv") ? "ok" : "") },
        { label: "Updated", value: (r) => r.updated_at },
      ], approvals.items, { label: "Update by computer-group approval assignments" })}<h3>Warnings</h3><p class="hint">Supersedence, conflict, and dependency warnings appear here when reported by the server.</p>${table([
        { label: "Type", value: (r) => r.type || r.reason || "Warning" },
        { label: "Update", value: (r) => r.update_id },
        { label: "Computer Group", value: (r) => r.group_id || r.group_name },
      ], Array.isArray(conflicts) ? conflicts : (conflicts.items || []))}</div>
    </section>
  `;
  const payloadFromForm = () => {
    const form = $("approval-form");
    const data = new FormData(form);
    const update_ids = Array.from(form.elements.update_ids.selectedOptions).map((item) => item.value);
    const group_ids = Array.from(form.elements.group_ids.selectedOptions).map((item) => Number(item.value));
    const payload = { update_ids, group_ids, state: data.get("state"), apply_to_children: data.get("apply_to_children") === "on", actor: "web-ui", source: "web-ui", justification: String(data.get("justification") || "").trim(), reboot_policy: data.get("reboot_policy") };
    const deadline = String(data.get("deadline_at") || "");
    if (deadline) payload.deadline_at = new Date(deadline).toISOString();
    return payload;
  };
  const form = $("approval-form");
  form.elements.group_ids.addEventListener("change", () => {
    const nextGroupId = String(form.elements.group_ids.value || "");
    state.selectedGroups.clear();
    state.selectedGroups.add(nextGroupId);
    state.selectedUpdates.clear();
    navigate(`/ui/approvals?group_id=${encodeURIComponent(nextGroupId)}`);
  });
  const approvalOperationKey = () => JSON.stringify({ payload: payloadFromForm(), max_download_gb: Number(new FormData(form).get("max_download_gb") || 1), delivery_mode: deliveryMode });
  const updateApprovalOutcome = () => {
    const action = String(new FormData(form).get("state") || "approved");
    const downloads = action === "approved" && deliveryMode === "local";
    $("approval-download-limit").hidden = !downloads;
    const label = action === "uninstall"
      ? "Approve for Removal"
      : action === "same-as-parent"
        ? "Use Same as Parent"
        : action !== "approved"
      ? "Apply"
      : deliveryMode === "local"
        ? "Approve and Download Content"
        : deliveryMode === "microsoft_update"
          ? "Approve — Clients Download from Microsoft"
          : "Resolve Delivery Mode";
    $("commit").textContent = label;
    $("approval-apply-top").textContent = label;
  };
  const invalidatePreview = () => {
    state.approvalPreviewKey = "";
    $("commit").disabled = true;
    $("approval-apply-top").disabled = true;
  };
  form.addEventListener("input", invalidatePreview);
  form.addEventListener("change", invalidatePreview);
  form.elements.state.addEventListener("change", updateApprovalOutcome);
  updateApprovalOutcome();
  $("dry-run").addEventListener("click", async () => {
    const payload = payloadFromForm();
    if (deliveryMode === "on_demand_cache") {
      $("approval-result").className = "status bad";
      $("approval-result").innerHTML = '<strong>Choose a Microsoft WSUS delivery option first.</strong><p>Open <a href="/ui/options?section=files">Update Files and Languages</a>, select local storage or Microsoft Update, and save.</p>';
      return;
    }
    if (!payload.update_ids.length || !payload.group_ids.length || !payload.justification) {
      $("approval-result").className = "status bad";
      $("approval-result").textContent = "Select at least one update and computer group, and enter a justification before previewing.";
      return;
    }
    const result = await api("/v1/approvals/dry-run", { method: "POST", body: JSON.stringify(payload) });
    $("approval-result").className = `status ${result.blocked_reasons?.length ? "bad" : "ok"}`;
    const supersedenceWarnings = Array.isArray(result.supersedence_warnings) ? result.supersedence_warnings : [];
    const previewWarnings = Array.isArray(result.warnings) ? result.warnings : [];
    const previewConflicts = Array.isArray(result.conflicts) ? result.conflicts : [];
    $("approval-result").innerHTML = `<strong>Preview impact</strong><dl class="deployment-summary"><dt>Approval scope</dt><dd>${payload.update_ids.length} updates × ${result.group_count ?? payload.group_ids.length} computer groups${payload.apply_to_children ? " including child groups" : ""}</dd><dt>Updates</dt><dd>${result.update_count ?? payload.update_ids.length}</dd><dt>Target computer groups</dt><dd>${result.group_count ?? payload.group_ids.length}</dd><dt>Computers affected</dt><dd>${escapeHtml(text(result.computer_count ?? "No Status"))}</dd><dt>Needed count</dt><dd>${escapeHtml(text(result.needed_count ?? "No Status"))}</dd><dt>Failed count</dt><dd>${escapeHtml(text(result.failed_count ?? "No Status"))}</dd><dt>Content size</dt><dd>${escapeHtml(result.download_bytes === undefined ? "No Status" : formatBytes(result.download_bytes))}</dd><dt>Delivery outcome</dt><dd>${escapeHtml(payload.state === "approved" ? deliveryDescription : payload.state === "uninstall" ? "The client receives an Uninstall deployment when the update supports removal." : payload.state === "same-as-parent" ? "Explicit approvals are removed and each selected group inherits its parent deployment." : "No content download is initiated for this approval action.")}</dd><dt>Deadline</dt><dd>${escapeHtml(payload.deadline_at || "None — client schedule applies")}</dd><dt>Restart behavior</dt><dd>Controlled by Windows Update client policy</dd><dt>Warnings</dt><dd>${escapeHtml(previewWarnings.map((item) => item.message || item.reason || item).join("; ") || "None")}</dd><dt>Supersedence warnings</dt><dd>${escapeHtml(supersedenceWarnings.map((item) => item.message || item.reason || item).join("; ") || "None")}</dd><dt>Conflicts</dt><dd>${escapeHtml(previewConflicts.map((item) => item.message || item.reason || item).join("; ") || "None")}</dd><dt>Blocked reasons</dt><dd>${escapeHtml((result.blocked_reasons || []).join("; ") || "None")}</dd></dl>`;
    if (!result.blocked_reasons?.length) {
      state.approvalPreviewKey = approvalOperationKey();
      $("commit").disabled = false;
      $("approval-apply-top").disabled = false;
    }
  });
  $("commit").addEventListener("click", async () => {
    const payload = payloadFromForm();
    if (state.approvalPreviewKey !== approvalOperationKey()) {
      invalidatePreview();
      $("approval-result").className = "status bad";
      $("approval-result").textContent = "The approval changed after preview. Preview again before applying.";
      return;
    }
    const operationLabel = $("commit").textContent;
    const confirmation = await openDialog({ title: "Confirm Update Approval", message: `Apply ${payload.state.replaceAll("-", " ")} to ${payload.update_ids.length} updates for ${payload.group_ids.length} computer groups? ${payload.state === "approved" ? deliveryDescription : "No content download will be initiated."}`, confirmLabel: operationLabel });
    if (!confirmation) return;
    const result = await api("/v1/approvals", { method: "POST", body: JSON.stringify(payload) });
    let contentJob = null;
    if (payload.state === "approved" && deliveryMode === "local") {
      const maxBytes = Math.round(Number(new FormData(form).get("max_download_gb") || 1) * 1024 * 1024 * 1024);
      contentJob = await api("/v1/content/download-jobs", { method: "POST", body: JSON.stringify({ update_ids: payload.update_ids, actor: "web-ui", source: "approval-workflow", allow_network_fetch: true, max_download_bytes: maxBytes }) });
    }
    const contentFailed = contentJob && contentJob.state === "failed";
    $("approval-result").className = `status ${contentFailed ? "bad" : "ok"}`;
    const deliveryResult = payload.state !== "approved"
      ? "No content action was required."
      : contentJob
        ? `Content job <a href="/ui/jobs/${escapeHtml(contentJob.id)}">${escapeHtml(contentJob.id)}</a> finished with state ${escapeHtml(text(contentJob.state))}.`
        : deliveryMode === "microsoft_update"
          ? "Approval applied; clients will download the files from Microsoft Update."
          : "Approval applied; this server will fetch and cache files when a client first requests them.";
    $("approval-result").innerHTML = `<strong>${contentFailed ? "Approval applied — content unavailable" : "Approval and delivery workflow applied"}</strong><p>${escapeHtml(text(result.message || `${payload.update_ids.length} updates were updated for ${payload.group_ids.length} computer groups.`))}</p><p>${deliveryResult}</p>${contentFailed ? '<p><a href="/ui/content">Open Download Status</a> to review missing, failed, or quarantined files.</p>' : ""}`;
    state.selectedUpdates.clear();
    invalidatePreview();
  });
  const previewTop = $("approval-preview-top");
  if (previewTop) previewTop.addEventListener("click", () => $("dry-run").click());
  const applyTop = $("approval-apply-top");
  if (applyTop) applyTop.addEventListener("click", () => $("commit").click());
  $("approval-cancel").addEventListener("click", () => navigate("/ui/updates"));
  $("approval-cancel-top").addEventListener("click", () => navigate("/ui/updates"));
}

async function renderAutomaticApprovals() {
  const [rules, groups, categories] = await Promise.all([
    api("/v1/automatic-approval-rules"),
    api("/v1/groups?page_size=200&include_builtin=true&sort=name&order=asc"),
    api("/v1/update-categories"),
  ]);
  const groupById = new Map((groups.items || []).map((group) => [Number(group.id), group.name]));
  const classificationItems = categories.classifications || [];
  const productItems = categories.products || [];
  const option = (item, name) => `<option value="${escapeHtml(item.id || item.name)}">${escapeHtml(item.name || item.id)}</option>`;
  view.innerHTML = `
    ${pageHeader("Automatic Approvals", "Create rules that automatically approve synchronized updates for selected computer groups.", '<div class="command-bar"><a href="/ui/options">Options</a><a href="/ui/approvals">Approve Updates Manually</a></div>')}
    <section class="status"><strong>WSUS rule behavior</strong><p>Enabled rules are evaluated after synchronization. Matching updates are Approved for Install for each selected computer group. Deleting a rule does not remove approvals the rule already created.</p></section>
    <section class="split">
      <div class="panel">
        <h3 id="automatic-rule-form-title">New Automatic Approval Rule</h3>
        <form id="automatic-rule-form" class="form-grid">
          <label class="form-row">Name <input name="name" required maxlength="128"></label>
          <label><input type="checkbox" name="enabled" checked> Enable this rule</label>
          <label class="form-row">Classifications <select name="classifications" multiple size="7">${classificationItems.map((item) => option(item)).join("")}</select><span class="hint">Select one or more update classifications, products, or both.</span></label>
          <label class="form-row">Products <select name="products" multiple size="7">${productItems.map((item) => option(item)).join("")}</select></label>
          <label class="form-row">Computer groups <select name="group_ids" multiple size="7">${(groups.items || []).map((group) => `<option value="${escapeHtml(group.id)}">${escapeHtml("  ".repeat(group.depth || 0) + group.name)}</option>`).join("")}</select></label>
          <label class="form-row">Deadline (days after approval) <input name="deadline_days" type="number" min="0" max="3650" placeholder="No deadline"></label>
          <label class="form-row">Justification <textarea name="justification" required maxlength="2000"></textarea></label>
          <input type="hidden" name="actor" value="web-ui">
          <div class="actions"><button class="primary" type="submit" id="automatic-rule-save">Create Rule</button><button type="button" id="automatic-rule-cancel" hidden>Cancel Edit</button></div>
        </form>
        <div id="automatic-rule-result" class="status result-box">Rules are applied to current matching updates when saved and after each synchronization.</div>
      </div>
      <div class="panel">
        <div class="panel-title"><h3>Automatic Approval Rules</h3><span class="hint">${escapeHtml(text(rules.total || 0))} rules</span></div>
        ${table([
          { label: "Rule", value: (rule) => rule.name },
          { label: "Status", html: (rule) => compactStatus(rule.enabled ? "Enabled" : "Disabled", rule.enabled ? "ok" : "") },
          { label: "Classifications / Products", value: (rule) => [...(rule.classifications || []), ...(rule.products || [])].join(", ") },
          { label: "Computer Groups", value: (rule) => (rule.group_ids || []).map((id) => groupById.get(Number(id)) || id).join(", ") },
          { label: "Deadline", value: (rule) => rule.deadline_days === null || rule.deadline_days === undefined ? "None" : `${rule.deadline_days} days` },
          { label: "Actions", html: (rule) => `<button type="button" data-rule-edit="${escapeHtml(rule.id)}">Edit</button> <button type="button" data-rule-delete="${escapeHtml(rule.id)}">Delete</button>` },
        ], rules.items || [], { label: "Automatic approval rules" })}
      </div>
    </section>
  `;
  const form = $("automatic-rule-form");
  let editingRuleId = null;
  const setSelections = (name, selected) => {
    const values = new Set((selected || []).map(String));
    Array.from(form.elements[name].options).forEach((item) => { item.selected = values.has(String(item.value)); });
  };
  const resetForm = () => {
    editingRuleId = null;
    form.reset();
    form.elements.enabled.checked = true;
    $("automatic-rule-form-title").textContent = "New Automatic Approval Rule";
    $("automatic-rule-save").textContent = "Create Rule";
    $("automatic-rule-cancel").hidden = true;
  };
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const data = new FormData(form);
    const payload = {
      name: String(data.get("name") || "").trim(),
      enabled: data.get("enabled") === "on",
      classifications: data.getAll("classifications").map(String),
      products: data.getAll("products").map(String),
      group_ids: data.getAll("group_ids").map(Number),
      deadline_days: data.get("deadline_days") === "" ? null : Number(data.get("deadline_days")),
      actor: "web-ui",
      justification: String(data.get("justification") || "").trim(),
    };
    if ((!payload.classifications.length && !payload.products.length) || !payload.group_ids.length) {
      $("automatic-rule-result").className = "status result-box bad";
      $("automatic-rule-result").textContent = "Select at least one classification or product and at least one computer group.";
      return;
    }
    const result = await api(editingRuleId ? `/v1/automatic-approval-rules/${editingRuleId}` : "/v1/automatic-approval-rules", { method: editingRuleId ? "PUT" : "POST", body: JSON.stringify(payload) });
    setStatus(`Automatic approval rule saved; ${result.reconciliation?.approvals_created || 0} approvals created.`, "ok");
    renderAutomaticApprovals();
  });
  $("automatic-rule-cancel").addEventListener("click", resetForm);
  view.querySelectorAll("[data-rule-edit]").forEach((button) => button.addEventListener("click", () => {
    const rule = (rules.items || []).find((item) => String(item.id) === String(button.dataset.ruleEdit));
    if (!rule) return;
    editingRuleId = rule.id;
    form.elements.name.value = rule.name || "";
    form.elements.enabled.checked = Boolean(rule.enabled);
    form.elements.deadline_days.value = rule.deadline_days ?? "";
    form.elements.justification.value = rule.justification || "";
    setSelections("classifications", rule.classifications);
    setSelections("products", rule.products);
    setSelections("group_ids", rule.group_ids);
    $("automatic-rule-form-title").textContent = "Edit Automatic Approval Rule";
    $("automatic-rule-save").textContent = "Save Rule";
    $("automatic-rule-cancel").hidden = false;
    form.scrollIntoView({ behavior: "smooth", block: "start" });
  }));
  view.querySelectorAll("[data-rule-delete]").forEach((button) => button.addEventListener("click", async () => {
    const rule = (rules.items || []).find((item) => String(item.id) === String(button.dataset.ruleDelete));
    const confirmed = await openDialog({ title: "Delete Automatic Approval Rule", message: `Delete ${rule?.name || "this rule"}? Existing approvals created by the rule remain in effect.`, confirmLabel: "Delete Rule" });
    if (!confirmed) return;
    await api(`/v1/automatic-approval-rules/${button.dataset.ruleDelete}`, { method: "DELETE" });
    renderAutomaticApprovals();
  }));
}

async function renderSynchronizations(params = {}) {
  const query = { page: params.page || 1, page_size: params.page_size || 25, sort: params.sort || "started_at", order: params.order || "desc" };
  const [sync, options, categories, runs, jobs, content] = await Promise.all([
    api("/v1/synchronization/status"),
    api("/v1/sync/options"),
    api("/v1/update-categories"),
    optionalApi(`/v1/synchronization/runs?${qs(query)}`, { items: [], total: 0, page: 1, page_size: query.page_size }),
    optionalApi("/v1/jobs?page_size=10&job_type=microsoft-synchronization&sort=created_at&order=desc", { items: [] }),
    optionalApi("/v1/content/status", {}),
  ]);
  const persistence = sync.persistence || {};
  const lastRun = sync.last_run || persistence.last_run || {};
  const activeJob = sync.active_job || sync.current_job || (jobs.items || []).find((job) => ["queued", "running", "active"].includes(String(job.state || "").toLowerCase()));
  const products = options.products || [];
  const classifications = options.classifications || [];
  const languages = options.languages || [];
  const syncActive = Boolean(activeJob?.id);
  view.innerHTML = `
    ${pageHeader("Synchronizations", "Monitor update metadata synchronization, selected scope, content readiness, and run history.", `<div class="command-bar"><button type="button" id="sync-run" ${syncActive ? 'disabled title="A synchronization is already active"' : ""}>Synchronize Now</button><a href="/ui/options#options-products">Products and Classifications</a><a href="/ui/options#options-files">Update Files and Languages</a><a href="/ui/jobs">View Jobs</a></div>`)}
    <dl class="summary-strip">
      <div><dt>Last Synchronization</dt><dd>${escapeHtml(text(sync.last_synchronization_at || sync.last_completed_at || lastRun.completed_at || "No Status"))}</dd></div>
      <div><dt>Next Scheduled</dt><dd>${escapeHtml(text(sync.next_synchronization_at || "No Status"))}</dd></div>
      <div><dt>Current Status</dt><dd>${compactStatus(activeJob?.state || sync.status || sync.state || (sync.enabled ? "Ready" : "Disabled"), syncActive ? "warn" : "ok")}</dd></div>
      <div><dt>New Updates</dt><dd>${escapeHtml(text(sync.new_update_count ?? lastRun.metadata_count ?? "No Status"))}</dd></div>
      <div><dt>Sync Errors</dt><dd>${escapeHtml(text(sync.error_count ?? persistence.error_count ?? "No Status"))}</dd></div>
    </dl>
    <section class="split">
      <div class="panel">
        <h3>Current Synchronization Scope</h3>
        <div class="definition-list">
          <div><span>Update Source</span><strong>${escapeHtml(text(sync.source || sync.upstream || options.upstream_url || "No Status"))}</strong></div>
          <div><span>Products</span><strong>${escapeHtml(products.length)}</strong></div>
          <div><span>Classifications</span><strong>${escapeHtml(classifications.length)}</strong></div>
          <div><span>Languages</span><strong>${escapeHtml(languages.length ? languages.join(", ") : "No Status")}</strong></div>
          <div><span>Content Mode</span><strong>${escapeHtml(options.download_mode || "No Status")}</strong></div>
        </div>
        <h4>Selected Products</h4>
        ${selectedCategoryList(categories.products || [], products, "No products are selected.")}
        <h4>Selected Classifications</h4>
        ${selectedCategoryList(categories.classifications || [], classifications, "No classifications are selected.")}
      </div>
      <div class="panel">
        <h3>Current Run</h3>
        <div class="definition-list">
          <div><span>State</span><strong>${compactStatus(activeJob?.state || sync.state || sync.status || "No Status", syncActive ? "warn" : "")}</strong></div>
          <div><span>Job</span><strong>${activeJob?.id ? `<a href="/ui/jobs/${escapeHtml(activeJob.id)}">Job ${escapeHtml(activeJob.id)}</a>` : "No active job"}</strong></div>
          <div><span>Progress</span><strong>${escapeHtml(activeJob ? `${activeJob.progress_current || 0}/${activeJob.progress_total || 0}` : "No Status")}</strong></div>
          <div><span>Downloaded Files</span><strong>${escapeHtml(content.downloaded_files ?? content.downloaded_count ?? "No Status")}</strong></div>
          <div><span>Failed Downloads</span><strong>${escapeHtml(content.failed_downloads ?? content.failed_count ?? 0)}</strong></div>
        </div>
        ${activeJob?.id ? `<div class="toolbar"><button type="button" id="sync-cancel">Cancel Synchronization</button></div>` : '<p class="hint">No queued or running synchronization job is currently reported.</p>'}
      </div>
    </section>
    <section class="panel">
      <div class="panel-title"><h3>Synchronization History</h3><span class="hint">${escapeHtml(text(runs.total || 0))} runs</span></div>
      ${table([
        { label: "Started", value: (r) => r.started_at, sort: "started_at" },
        { label: "Completed", value: (r) => r.completed_at, sort: "completed_at" },
        { label: "State", html: (r) => compactStatus(r.state || "No Status", String(r.state || "").toLowerCase().includes("fail") ? "bad" : ""), sort: "state" },
        { label: "Phase", value: (r) => r.phase, sort: "phase" },
        { label: "Provider", value: (r) => r.provider, sort: "provider" },
        { label: "Updates", value: (r) => r.metadata_count ?? r.revision_count, sort: "metadata_count" },
        { label: "Source", value: (r) => r.source || r.upstream },
      ], runs.items || [], { sort: query.sort, order: query.order })}
      ${paginationControls(runs, "sync-runs")}
    </section>
  `;
  $("sync-run").addEventListener("click", async () => {
    const result = await api("/v1/synchronization/run", { method: "POST", body: JSON.stringify({ actor: "web-ui" }) });
    setStatus(`Synchronization requested: ${text(result.state || result.status || "started")}`, "ok");
    await renderSynchronizations({ ...params, page: 1 });
  });
  const cancel = $("sync-cancel");
  if (cancel && activeJob?.id) cancel.addEventListener("click", async () => {
    const fields = await openDialog({
      title: "Cancel Synchronization",
      message: `Request cancellation for synchronization job ${activeJob.id}. Already committed metadata is retained by the server.`,
      confirmLabel: "Cancel Synchronization",
      fields: '<label class="form-row">Reason <textarea name="reason" required placeholder="Required audit reason"></textarea></label>',
    });
    if (!fields) return;
    const result = await api(`/v1/synchronization/jobs/${activeJob.id}/cancel`, { method: "POST", body: JSON.stringify({ reason: fields.reason }) });
    setStatus(`Synchronization cancellation ${text(result.state || "requested")}`, "ok");
    await renderSynchronizations(params);
  });
  bindPagination("sync-runs", renderSynchronizations, params);
  bindTableSort(renderSynchronizations, params);
  if (syncActive) scheduleRouteTask(() => currentRoute() === "synchronizations" && renderSynchronizations(params), 2000);
}

async function renderReports(params = {}) {
  const reportType = params.report || "update_status_summary";
  const [compliance, reports, groups, updates, hosts, syncStatus, approvals] = await Promise.all([
    api("/v1/compliance/summary"),
    optionalApi("/v1/reports", { items: [] }),
    optionalApi("/v1/groups?page_size=100&sort=name&order=asc", { items: [] }),
    optionalApi("/v1/updates?page_size=50&sort=arrival_date&order=desc", { items: [] }),
    optionalApi("/v1/hosts?page_size=50&sort=last_contacted_at&order=desc", { items: [] }),
    optionalApi("/v1/synchronization/status", {}),
    optionalApi("/v1/approvals?page_size=50", { items: [] }),
  ]);
  const reportTypes = [
    ["update_status_summary", "Update Status Summary"],
    ["computer_status_summary", "Computer Status Summary"],
    ["computer_detailed_status", "Computer Detailed Status"],
    ["update_detailed_status", "Update Detailed Status"],
    ["failed_updates", "Failed Updates"],
    ["needed_updates", "Needed Updates"],
    ["compliance_by_group", "Compliance by Computer Group"],
    ["pending_reboot", "Pending Reboot"],
    ["synchronization_history", "Synchronization History"],
    ["approval_history", "Approval History"],
  ];
  const knownReports = Array.isArray(reports.items) && reports.items.length ? reports.items : reportTypes.map(([id, name]) => ({ id, name }));
  const selectedGroupId = String(params.group_id || "");
  const selectedProduct = String(params.product || "");
  const selectedClassification = String(params.classification || "");
  const filteredUpdates = (updates.items || []).filter((update) => {
    const products = Array.isArray(update.products) ? update.products : [update.products].filter(Boolean);
    return (!selectedProduct || products.includes(selectedProduct)) && (!selectedClassification || update.classification === selectedClassification);
  });
  const filteredHosts = (hosts.items || []).filter((host) => {
    if (!selectedGroupId) return true;
    const groupIds = [host.group_id, ...(Array.isArray(host.group_ids) ? host.group_ids : []), ...(Array.isArray(host.groups) ? host.groups.map((group) => group.id || group.group_id) : [])].filter((value) => value !== undefined && value !== null).map(String);
    return groupIds.includes(selectedGroupId);
  });
  const filteredApprovals = (approvals.items || []).filter((approval) => !selectedGroupId || String(approval.group_id || approval.target_group_id || "") === selectedGroupId);
  const rowsByReport = {
    update_status_summary: Object.entries(compliance.states || {}).map(([status, count]) => ({ status, count })),
    computer_status_summary: [
      { status: selectedGroupId ? "Selected Computer Group" : "All Computers", count: selectedGroupId ? filteredHosts.length : (hosts.total ?? (hosts.items || []).length) },
      { status: "Pending Reboot", count: filteredHosts.filter((host) => host.reboot_required).length },
      { status: "No Status", count: filteredHosts.filter((host) => !host.scan_status || host.scan_status === "unknown").length },
    ],
    computer_detailed_status: filteredHosts,
    update_detailed_status: filteredUpdates,
    failed_updates: filteredUpdates.filter((item) => Number(item.failed_count || 0) > 0 || String(item.installation_status || "").toLowerCase().includes("failed")),
    needed_updates: filteredUpdates.filter((item) => Number(item.needed_count || 0) > 0),
    compliance_by_group: (groups.items || []).filter((group) => !selectedGroupId || String(group.id) === selectedGroupId).map((group) => ({ group_id: group.id, group: group.name, members: group.member_count, compliance: "No Status", failed_updates: "No Status", pending_reboot: "No Status" })),
    pending_reboot: filteredHosts.filter((host) => host.reboot_required),
    synchronization_history: [syncStatus].filter((item) => Object.keys(item || {}).length),
    approval_history: filteredApprovals,
  };
  const currentRows = rowsByReport[reportType] || [];
  state.last.reportRows = currentRows;
  const reportOptions = knownReports.map((report) => {
    const id = report.id || report.key || report.name;
    const name = report.name || report.title || id;
    return `<option value="${escapeHtml(id)}" ${id === reportType ? "selected" : ""}>${escapeHtml(name)}</option>`;
  }).join("");
  const groupOptions = (groups.items || []).map((group) => `<option value="${escapeHtml(group.id)}" ${String(params.group_id || "") === String(group.id) ? "selected" : ""}>${escapeHtml(group.name)}</option>`).join("");
  const productOptions = Array.from(new Set((updates.items || []).flatMap((update) => Array.isArray(update.products) ? update.products : [update.products]).filter(Boolean))).map((product) => `<option value="${escapeHtml(product)}" ${params.product === product ? "selected" : ""}>${escapeHtml(product)}</option>`).join("");
  const classificationOptions = Array.from(new Set((updates.items || []).map((update) => update.classification).filter(Boolean))).map((classification) => `<option value="${escapeHtml(classification)}" ${params.classification === classification ? "selected" : ""}>${escapeHtml(classification)}</option>`).join("");
  view.innerHTML = `
    ${pageHeader("Reports", "Run update, computer, approval, synchronization, and compliance reports.", '<div class="command-bar"><button type="button" id="report-run-top">Run Report</button><button type="button" id="report-export-csv">Export CSV</button><button type="button" id="report-export-json">Export JSON</button><button type="button" disabled title="PDF export is not supported by the current backend">Export PDF</button></div>')}
    ${wsusViewLinks("Reports", reportTypes.map(([id, label]) => ({ label, href: `/ui/reports?report=${id}`, active: id === reportType })))}
    <section class="panel">
      <form id="report-params" class="toolbar">
        <select name="report">${reportOptions}</select>
        <select name="group_id"><option value="">All Computer Groups</option>${groupOptions}</select>
        <select name="product"><option value="">All Products</option>${productOptions}</select>
        <select name="classification"><option value="">All Classifications</option>${classificationOptions}</select>
        <button type="submit">Run Report</button>
      </form>
    </section>
    <dl class="summary-strip">
      <div><dt>Rows</dt><dd>${currentRows.length}</dd></div>
      <div><dt>Installed</dt><dd>${escapeHtml(text(statusCount(compliance, "installed")))}</dd></div>
      <div><dt>Needed</dt><dd>${escapeHtml(text(statusCount(compliance, "needed")))}</dd></div>
      <div><dt>Failed</dt><dd>${escapeHtml(text(statusCount(compliance, "failed")))}</dd></div>
      <div><dt>Pending reboot</dt><dd>${escapeHtml(text(statusCount(compliance, "pending_reboot") || rowsByReport.pending_reboot.length))}</dd></div>
      <div><dt>No Status</dt><dd>${escapeHtml(text(statusCount(compliance, "unknown")))}</dd></div>
    </dl>
    <section class="panel">
      <div class="panel-title"><h3>${escapeHtml(reportTypes.find(([id]) => id === reportType)?.[1] || "Report Results")}</h3><span class="hint">Current page uses supported backend summaries and loaded collection rows.</span></div>
      ${table(reportColumns(reportType), currentRows)}
    </section>
  `;
  $("report-params").addEventListener("submit", (event) => {
    event.preventDefault();
    renderReports(Object.fromEntries(new FormData(event.target).entries()));
  });
  $("report-run-top").addEventListener("click", () => $("report-params").requestSubmit());
  $("report-export-csv").addEventListener("click", () => downloadText(`${reportType}.csv`, rowsToCsv(state.last.reportRows || []), "text/csv"));
  $("report-export-json").addEventListener("click", () => downloadText(`${reportType}.json`, JSON.stringify(state.last.reportRows || [], null, 2), "application/json"));
}

function reportColumns(reportType) {
  if (reportType === "computer_detailed_status" || reportType === "pending_reboot") return [
    { label: "Computer", value: (r) => r.display_name || r.reported_hostname || r.fqdn || r.id },
    { label: "Operating System", value: (r) => r.os_friendly_name || r.os_name || "Unknown" },
    { label: "Last Contact", value: (r) => r.last_contacted_at },
    { label: "Last Status Report", value: (r) => r.last_status_report_at || r.last_contacted_at },
    { label: "Pending Reboot", html: (r) => compactStatus(r.reboot_required ? "Yes" : "No", r.reboot_required ? "warn" : "") },
    { label: "Status", html: (r) => compactStatus(r.scan_status || "No Status", String(r.scan_status || "").toLowerCase().includes("failed") ? "bad" : "") },
  ];
  if (reportType === "update_detailed_status" || reportType === "failed_updates" || reportType === "needed_updates") return [
    { label: "Title", value: (r) => r.title },
    { label: "Classification", value: (r) => r.classification },
    { label: "KB Article", value: (r) => r.kb_ids },
    { label: "Approval", html: (r) => compactStatus(r.is_assigned ? "Approved" : "Not Approved", r.is_assigned ? "ok" : "") },
    { label: "Needed", value: (r) => r.needed_count ?? "No Status" },
    { label: "Failed", value: (r) => r.failed_count ?? "No Status" },
    { label: "Download Status", html: (r) => compactStatus(r.download_status || "No Status", String(r.download_status || "").toLowerCase().includes("failed") ? "bad" : "") },
  ];
  if (reportType === "compliance_by_group") return [
    { label: "Computer Group", value: (r) => r.group },
    { label: "Members", value: (r) => r.members },
    { label: "Compliance", value: (r) => r.compliance },
    { label: "Failed Updates", value: (r) => r.failed_updates },
    { label: "Pending Reboot", value: (r) => r.pending_reboot },
  ];
  if (reportType === "approval_history") return [
    { label: "Update", value: (r) => r.update_title || r.update_id },
    { label: "Computer Group", value: (r) => r.group_name || r.target_group },
    { label: "Approval", html: (r) => compactStatus(r.state || "No Status") },
    { label: "Updated", value: (r) => r.updated_at },
  ];
  if (reportType === "synchronization_history") return [
    { label: "Last Synchronization", value: (r) => r.last_synchronization || r.last_sync_at || r.updated_at },
    { label: "Status", html: (r) => compactStatus(r.status || r.state || "No Status", String(r.status || r.state || "").toLowerCase().includes("failed") ? "bad" : "") },
    { label: "Source", value: (r) => r.upstream_url || r.source || "No Status" },
    { label: "Errors", value: (r) => r.error_count || 0 },
  ];
  return [
    { label: "Status", html: (r) => compactStatus(r.status || "No Status", String(r.status || "").toLowerCase().includes("failed") ? "bad" : "") },
    { label: "Count", value: (r) => r.count },
  ];
}

const renderCompliance = renderReports;

async function renderHelp(params = {}) {
  const topic = String(params.topic || "").replace(/[^a-z0-9-]/gi, "");
  const source = topic ? `/ui/help-document#${encodeURIComponent(topic)}` : "/ui/help-document";
  view.innerHTML = `
    ${pageHeader("Administrator Help", "Tekmyster WSUS Administrator Knowledge Base — Revision 3.2.")}
    <section class="panel help-panel">
      <iframe id="help-frame" class="help-frame" src="${source}" title="Tekmyster WSUS Administrator Knowledge Base"></iframe>
    </section>
  `;
  const frame = $("help-frame");
  await new Promise((resolve) => {
    const fallback = window.setTimeout(resolve, 10000);
    frame.addEventListener("load", () => {
      window.clearTimeout(fallback);
      window.requestAnimationFrame(() => {
        window.requestAnimationFrame(() => {
          window.scrollTo(0, 0);
          resolve();
        });
      });
    }, { once: true });
  });
}

async function renderTroubleshooting(params = {}) {
  const viewMode = params.view || "client-status";
  const [errors, warnings, jobs, content, hosts, updates, syncRuns, audit] = await Promise.all([
    optionalApi("/v1/logs/errors?limit=100", []),
    optionalApi("/v1/logs/warnings?limit=100", []),
    optionalApi("/v1/jobs?page_size=50&sort=created_at&order=desc", { items: [], total: 0 }),
    optionalApi("/v1/content/status", {}),
    optionalApi("/v1/hosts?page_size=100&sort=last_contacted_at&order=desc", { items: [], total: 0 }),
    optionalApi("/v1/updates?page_size=100&sort=arrival_date&order=desc", { items: [], total: 0 }),
    optionalApi("/v1/synchronization/runs?page_size=50&sort=started_at&order=desc", { items: [], total: 0 }),
    optionalApi("/v1/audit?limit=100", []),
  ]);
  const errorRows = Array.isArray(errors) ? errors : (errors.items || []);
  const warningRows = Array.isArray(warnings) ? warnings : (warnings.items || []);
  const jobRows = jobs.items || [];
  const hostRows = hosts.items || [];
  const updateRows = updates.items || [];
  const syncRows = syncRuns.items || [];
  const auditRows = Array.isArray(audit) ? audit : (audit.items || []);
  const failedUpdates = updateRows.filter((item) => Number(item.failed_count || 0) > 0 || String(item.installation_status || "").toLowerCase().includes("failed"));
  const staleHosts = hostRows.filter((host) => String(host.scan_status || host.status || "").toLowerCase().includes("failed") || Number(host.failed_updates || 0) > 0 || host.reboot_required);
  const syncProblems = [
    ...syncRows.filter((run) => ["failed", "error", "cancelled"].some((state) => String(run.state || "").toLowerCase().includes(state))).map((run) => ({ ...run, row_type: "Synchronization Run" })),
    ...jobRows.filter((job) => String(job.job_type || "").includes("synchronization") && ["failed", "cancelled"].some((state) => String(job.state || "").toLowerCase().includes(state))).map((job) => ({ ...job, row_type: "Background Job" })),
    ...errorRows.filter((row) => String(row.path || row.message || "").toLowerCase().includes("synchronization")).map((row) => ({ ...row, row_type: "Log Error" })),
  ];
  const contentProblems = [
    ...jobRows.filter((job) => String(job.job_type || "").includes("content") && ["failed", "cancelled"].some((state) => String(job.state || "").toLowerCase().includes(state))).map((job) => ({ ...job, row_type: "Background Job" })),
    ...errorRows.filter((row) => String(row.path || row.message || "").toLowerCase().includes("content")).map((row) => ({ ...row, row_type: "Log Error" })),
  ];
  const rowsByView = {
    "client-status": staleHosts.length ? staleHosts : hostRows,
    "failed-updates": failedUpdates,
    "sync-errors": syncProblems,
    "content-errors": contentProblems,
    "event-audit": auditRows,
    warnings: warningRows,
  };
  const baseRows = rowsByView[viewMode] || rowsByView["client-status"];
  const search = String(params.search || "").toLowerCase();
  const severity = String(params.severity || "").toLowerCase();
  const source = String(params.source || "");
  const timeRange = String(params.time_range || "");
  const now = Date.now();
  const troubleshootingSource = (row) => String(row.row_type || row.job_type || row.listener || row.protocol_area || row.object_type || row.classification || "Other");
  const troubleshootingSeverity = (row) => {
    const value = String(row.severity || row.level || row.state || row.status || row.outcome || row.error_type || "info").toLowerCase();
    if (["failed", "error", "denied", "blocked"].some((term) => value.includes(term))) return "error";
    if (["warning", "warn", "cancelled"].some((term) => value.includes(term))) return "warning";
    return "info";
  };
  const troubleshootingTime = (row) => Date.parse(row.created_at || row.timestamp || row.started_at || row.arrival_date || row.last_contacted_at || "");
  const visibleRows = baseRows.filter((row) => {
    const rowTime = troubleshootingTime(row);
    const ageHours = Number.isFinite(rowTime) ? (now - rowTime) / 3600000 : null;
    const matchesTime = !timeRange
      || (timeRange === "24h" && ageHours !== null && ageHours <= 24)
      || (timeRange === "7d" && ageHours !== null && ageHours <= 168)
      || (timeRange === "30d" && ageHours !== null && ageHours <= 720);
    const searchable = Object.values(row || {}).filter((value) => ["string", "number", "boolean"].includes(typeof value)).join(" ").toLowerCase();
    return (!search || searchable.includes(search))
      && (!severity || troubleshootingSeverity(row) === severity)
      && (!source || troubleshootingSource(row) === source)
      && matchesTime;
  });
  const sources = Array.from(new Set(baseRows.map(troubleshootingSource))).sort();
  const sourceErrors = [errors, warnings, jobs, content, hosts, updates, syncRuns, audit].filter((result) => result?.__error).map((result) => result.__error);
  state.last.troubleshootingRows = visibleRows;
  const viewLinks = [
    ["client-status", "Client Status"],
    ["failed-updates", "Failed Updates"],
    ["sync-errors", "Synchronization Errors"],
    ["content-errors", "Content Errors"],
    ["event-audit", "Event Log / Audit"],
    ["warnings", "Warnings"],
  ];
  view.innerHTML = `
    ${pageHeader("Troubleshooting", "Investigate client status, failed updates, synchronization errors, content errors, and audit events.", '<div class="command-bar"><button type="button" id="troubleshooting-refresh">Refresh</button><button type="button" id="troubleshooting-export">Export Bundle</button><button type="button" id="troubleshooting-export-csv">Export CSV</button><a href="/ui/advanced-diagnostics">Advanced Diagnostics</a></div>')}
    ${wsusViewLinks("Troubleshooting", viewLinks.map(([id, label]) => ({ label, href: `/ui/troubleshooting?view=${id}`, active: id === viewMode })))}
    <dl class="summary-strip">
      <div><dt>Client items</dt><dd>${hosts.__error ? "Unavailable" : hostRows.length}</dd></div>
      <div><dt>Failed updates</dt><dd>${updates.__error ? "Unavailable" : failedUpdates.length}</dd></div>
      <div><dt>Synchronization problems</dt><dd>${syncRuns.__error || jobs.__error || errors.__error ? "Partial" : syncProblems.length}</dd></div>
      <div><dt>Content problems</dt><dd>${content.__error || jobs.__error || errors.__error ? "Partial" : contentProblems.length + Number(content.missing_content_count || 0)}</dd></div>
      <div><dt>Errors</dt><dd>${errors.__error ? "Unavailable" : errorRows.length}</dd></div>
      <div><dt>Warnings</dt><dd>${warnings.__error ? "Unavailable" : warningRows.length}</dd></div>
    </dl>
    ${sourceErrors.length ? `<div class="status bad"><strong>Partial troubleshooting data</strong><p>${escapeHtml(sourceErrors.join("; "))}</p></div>` : ""}
    <section class="panel">
      <form id="troubleshooting-filter" class="toolbar">
        <input type="search" name="search" placeholder="Search evidence" value="${escapeHtml(params.search || "")}">
        <select name="time_range"><option value="">Any time</option>${[["24h", "Last 24 hours"], ["7d", "Last 7 days"], ["30d", "Last 30 days"]].map(([value, label]) => `<option value="${value}" ${timeRange === value ? "selected" : ""}>${label}</option>`).join("")}</select>
        <select name="severity"><option value="">Any severity</option>${["error", "warning", "info"].map((value) => `<option value="${value}" ${severity === value ? "selected" : ""}>${value}</option>`).join("")}</select>
        <select name="source"><option value="">Any source</option>${sources.map((value) => `<option value="${escapeHtml(value)}" ${source === value ? "selected" : ""}>${escapeHtml(value)}</option>`).join("")}</select>
        <button type="submit">Apply Filters</button><button type="button" id="troubleshooting-clear">Clear</button>
      </form>
    </section>
    <section class="split">
      <div class="panel" id="troubleshooting-results">
        <div class="panel-title"><h3>${escapeHtml(viewLinks.find(([id]) => id === viewMode)?.[1] || "Client Status")}</h3><span class="hint">${escapeHtml(visibleRows.length)} records</span></div>
        ${table(troubleshootingColumns(viewMode), visibleRows)}
      </div>
      <div class="panel">
        <div id="troubleshooting-detail">${troubleshootingDetailHtml(visibleRows[0])}</div>
        <h3>Investigation Summary</h3>
        <div class="definition-list">
          <div><span>Selected View</span><strong>${escapeHtml(viewLinks.find(([id]) => id === viewMode)?.[1] || viewMode)}</strong></div>
          <div><span>Background Jobs</span><strong><a href="/ui/jobs">${escapeHtml(jobs.total ?? jobRows.length)}</a></strong></div>
          <div><span>Selected Updates</span><strong>${escapeHtml(content.selected_update_count ?? "No Status")}</strong></div>
          <div><span>Downloaded Updates</span><strong>${escapeHtml(content.content_ready_update_count ?? content.downloaded_count ?? "No Status")}</strong></div>
          <div><span>Missing Update Files</span><strong>${escapeHtml(content.missing_content_count || 0)}</strong></div>
          <div><span>Failed Downloads</span><strong>${escapeHtml(content.failed_download_count || content.failed_count || 0)}</strong></div>
        </div>
        <div class="toolbar">
          <a href="/ui/synchronizations">Open Synchronizations</a>
          <a href="/ui/updates?status=failed">Open Updates</a>
          <a href="/ui/computers">Open Computers</a>
        </div>
      </div>
    </section>
  `;
  $("troubleshooting-refresh").addEventListener("click", () => renderTroubleshooting(params));
  $("troubleshooting-export-csv").addEventListener("click", () => downloadText(`${viewMode}.csv`, rowsToCsv(state.last.troubleshootingRows || []), "text/csv"));
  $("troubleshooting-export").addEventListener("click", async () => {
    const bundle = await api("/v1/troubleshooting-bundle?profile=standard&limit=100");
    downloadText("troubleshooting-bundle.json", JSON.stringify(bundle, null, 2), "application/json");
    setStatus("Troubleshooting bundle exported.", "ok");
  });
  $("troubleshooting-filter").addEventListener("submit", (event) => {
    event.preventDefault();
    renderTroubleshooting({ ...params, ...Object.fromEntries(new FormData(event.target).entries()) });
  });
  $("troubleshooting-clear").addEventListener("click", () => renderTroubleshooting({ view: viewMode }));
  view.querySelectorAll("#troubleshooting-results tbody tr").forEach((row, index) => {
    row.classList.add("clickable");
    row.tabIndex = 0;
    const select = () => {
      view.querySelectorAll("#troubleshooting-results tbody tr").forEach((candidate) => candidate.classList.remove("selected"));
      row.classList.add("selected");
      $("troubleshooting-detail").innerHTML = troubleshootingDetailHtml(visibleRows[index]);
      bindTroubleshootingCopy();
    };
    row.addEventListener("click", select);
    row.addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); select(); } });
  });
  bindTroubleshootingCopy();
}

function troubleshootingDetailHtml(row) {
  if (!row) return '<h3>Evidence Details</h3><p class="hint">No records match the current filters.</p>';
  const time = row.created_at || row.timestamp || row.started_at || row.arrival_date || row.last_contacted_at || "No Status";
  const source = row.row_type || row.job_type || row.listener || row.protocol_area || row.object_type || row.classification || "Other";
  const stateValue = row.state || row.status || row.outcome || row.scan_status || row.error_type || "No Status";
  const objectValue = [row.object_type, row.object_id].filter(Boolean).join(" ") || row.title || row.display_name || row.reported_hostname || row.path || "No Status";
  const message = row.error_text || row.message || row.notes || row.error || row.description || "No additional details.";
  const correlation = row.correlation_id || "";
  return `<h3>Evidence Details</h3><dl class="details-list"><dt>Time</dt><dd>${escapeHtml(text(time))}</dd><dt>Source</dt><dd>${escapeHtml(text(source))}</dd><dt>Status</dt><dd>${compactStatus(stateValue, String(stateValue).toLowerCase().includes("fail") || String(stateValue).toLowerCase().includes("error") ? "bad" : "")}</dd><dt>Object</dt><dd>${escapeHtml(text(objectValue))}</dd><dt>Message</dt><dd>${escapeHtml(text(message))}</dd><dt>Correlation ID</dt><dd>${correlation ? `<code>${escapeHtml(correlation)}</code> <button type="button" data-copy-correlation="${escapeHtml(correlation)}">Copy</button>` : "No Status"}</dd></dl>`;
}

function bindTroubleshootingCopy() {
  view.querySelectorAll("[data-copy-correlation]").forEach((button) => button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(button.dataset.copyCorrelation);
      setStatus("Correlation ID copied.", "ok");
    } catch (_) {
      setStatus("Clipboard access is unavailable. Select the correlation ID and copy it manually.", "bad");
    }
  }));
}

function troubleshootingColumns(viewMode) {
  if (viewMode === "client-status") return [
    { label: "Computer", value: (r) => r.display_name || r.reported_hostname || r.fqdn || r.id },
    { label: "Operating System", value: (r) => r.os_friendly_name || r.os_name || r.operating_system },
    { label: "Last Contact", value: (r) => r.last_contacted_at },
    { label: "Last Status Report", value: (r) => r.last_status_report_at || r.last_contacted_at },
    { label: "Failed Updates", value: (r) => r.failed_updates || r.failed_count || 0 },
    { label: "Pending Reboot", html: (r) => compactStatus(r.reboot_required ? "Pending Reboot" : "No", r.reboot_required ? "warn" : "") },
    { label: "Status", html: (r) => compactStatus(r.scan_status || r.status || "No Status", String(r.scan_status || r.status || "").toLowerCase().includes("failed") ? "bad" : "") },
  ];
  if (viewMode === "failed-updates") return [
    { label: "Title", value: (r) => r.title },
    { label: "Classification", value: (r) => r.classification },
    { label: "KB Article", value: (r) => r.kb_ids },
    { label: "Needed", value: (r) => r.needed_count || 0 },
    { label: "Failed", value: (r) => r.failed_count || 0 },
    { label: "Approval", html: (r) => compactStatus(r.is_assigned ? "Approved" : "Not Approved", r.is_assigned ? "ok" : "") },
    { label: "Download Status", html: (r) => compactStatus(r.download_status || "No Status") },
  ];
  if (viewMode === "sync-errors" || viewMode === "content-errors") return [
    { label: "Type", value: (r) => r.row_type || r.job_type || "Event" },
    { label: "State", html: (r) => compactStatus(r.state || r.status || r.error_type || "No Status", "bad") },
    { label: "Started", value: (r) => r.started_at || r.created_at || r.timestamp },
    { label: "Completed", value: (r) => r.completed_at },
    { label: "Area", value: (r) => r.path || r.job_type || r.phase || r.listener },
    { label: "Message", value: (r) => r.error_text || r.message || r.notes || r.error || "" },
  ];
  if (viewMode === "event-audit") return [
    { label: "Time", value: (r) => r.created_at || r.timestamp },
    { label: "Action", value: (r) => r.action },
    { label: "Outcome", html: (r) => compactStatus(r.outcome || "No Status", String(r.outcome || "").toLowerCase().includes("denied") ? "bad" : "") },
    { label: "Actor", value: (r) => r.actor },
    { label: "Object", value: (r) => [r.object_type, r.object_id].filter(Boolean).join(" ") },
    { label: "Correlation ID", value: (r) => r.correlation_id },
  ];
  return [
    { label: "Time", value: (r) => r.created_at || r.timestamp },
    { label: "Area", value: (r) => r.listener || r.protocol_area || r.path },
    { label: "Message", value: (r) => r.message || r.notes || r.error_type || r.status },
    { label: "Correlation ID", value: (r) => r.correlation_id },
  ];
}

async function renderAdministration(params = {}) {
  const [health, ready, version, config, capabilities, plugins, audit, me, roles, administrators, adminScopes, groups, tokens, directoryStatus, developerRoutes, synchronizationStatus, protocolStatus] = await Promise.all([
    api("/v1/health"),
    api("/v1/ready"),
    api("/v1/version"),
    api("/v1/config"),
    api("/v1/capabilities"),
    api("/v1/plugins"),
    api("/v1/audit?limit=50"),
    optionalApi("/v1/auth/me", { roles: [], permissions: [], resource_scope: {} }),
    optionalApi("/v1/auth/roles", { roles: [], permissions: [] }),
    optionalApi("/v1/auth/administrators", { items: [] }),
    optionalApi("/v1/admin/scopes?page_size=100", { items: [], total: 0 }),
    optionalApi("/v1/groups?page_size=100", { items: [] }),
    optionalApi("/v1/auth/tokens", { items: [] }),
    optionalApi("/v1/directory/status", { enabled: false }),
    optionalApi("/v1/developer/routes", { items: [], total: 0 }),
    optionalApi("/v1/synchronization/status", { enabled: false, state: "No Status" }),
    optionalApi("/v1/protocol/status", { supported_clients: [], operations: [] }),
  ]);
  const canManageScopes = (me.permissions || []).includes("devices:scope-manage") || (me.roles || []).includes("Global Administrator");
  const canManageAdministrators = (me.permissions || []).includes("rbac:manage") || (me.roles || []).includes("Global Administrator");
  const section = params.section || "users";
  const roleItems = Array.isArray(roles.items) && roles.items.length
    ? roles.items
    : Array.isArray(roles.roles)
      ? roles.roles.map((role) => typeof role === "string" ? { name: role } : role)
      : Object.entries(roles.roles || {}).map(([name, value]) => ({ name, ...(typeof value === "object" ? value : {}) }));
  const auditRows = Array.isArray(audit) ? audit : (audit.items || []);
  state.last.adminScopes = adminScopes.items || [];
  state.last.administrators = administrators.items || [];
  const adminSections = [
    ["users", "Users and Roles"],
    ["scopes", "Scoped Administrators"],
    ["tokens", "API Tokens"],
    ["developer", "Developer API"],
    ["protocol", "Protocol Architecture"],
    ["audit", "Audit Log"],
    ["health", "Server Health"],
    ["components", "Plugins / Components"],
  ];
  const administratorRows = (administrators.items || []).map((item) => ({ ...item, role_text: (item.roles || []).join(", "), scope_text: (item.resource_scope?.assignment_ids || []).length ? "Selected computer scope" : "All Update Services" }));
  const usersSection = `<section class="panel"><div class="panel-title"><h3>Administrators</h3><span class="hint">${administratorRows.length} application-managed account${administratorRows.length === 1 ? "" : "s"}</span></div>${administratorRows.length ? table([
    { label: "Administrator", value: (row) => row.display_name },
    { label: "User name", value: (row) => row.username },
    { label: "Identity Source", value: (row) => row.identity_type === "active-directory" ? "Active Directory" : "Local account" },
    { label: "Roles", value: (row) => row.role_text },
    { label: "Scope", value: (row) => row.scope_text },
    { label: "Status", html: (row) => compactStatus(row.enabled ? "Enabled" : "Disabled", row.enabled ? "ok" : "") },
    { label: "Actions", html: (row) => `<button type="button" data-edit-administrator="${escapeHtml(row.subject)}">Edit</button>` },
  ], administratorRows) : '<p class="hint">No application-managed administrators exist yet. The bootstrap token or configured identity-provider mappings remain available.</p>'}</section>
    <section class="panel"><div class="panel-title"><h3 id="administrator-form-title">Add Administrator</h3><span class="hint">Local or Active Directory user</span></div>
      <form id="administrator-form" class="form-grid administrator-wizard">
        <ol class="administrator-wizard-steps" aria-label="Administrator wizard steps">
          <li><button type="button" data-administrator-step-button="0" aria-current="step"><span>1</span> Account</button></li>
          <li><button type="button" data-administrator-step-button="1"><span>2</span> Roles</button></li>
          <li><button type="button" data-administrator-step-button="2"><span>3</span> Computer Scope</button></li>
          <li><button type="button" data-administrator-step-button="3"><span>4</span> Confirmation</button></li>
        </ol>
        <section class="administrator-wizard-page" data-administrator-step="0">
          <p class="eyebrow">Step 1 of 4</p><h4>Choose an account</h4>
          <p class="hint">Like the Windows directory object picker, select the identity source first and then resolve the account.</p>
          <label class="form-row">Identity source <select name="identity_type"><option value="local">Update Services local account</option><option value="active-directory">Active Directory user</option></select></label>
          <div id="local-administrator-fields">
            <label class="form-row">User name <input name="username" autocomplete="off" placeholder="wsusadmin"></label>
            <label class="form-row">Display name <input name="display_name" placeholder="WSUS Administrator"></label>
            <label class="form-row">Initial password <input name="password" type="password" autocomplete="new-password" minlength="12"></label>
            <label class="form-row">Confirm password <input name="password_confirm" type="password" autocomplete="new-password" minlength="12"></label>
          </div>
          <div id="domain-administrator-fields" hidden>
            <label class="form-row">Find domain user <span class="toolbar"><input name="domain_search" placeholder="Name, user name, or UPN"><button type="button" id="domain-user-search">Find</button></span></label>
            <div id="domain-user-results" class="result-box status">Search Active Directory and select a validated user.</div>
            <input name="principal_subject" type="hidden">
            <p id="selected-domain-user" class="hint">No domain user selected.</p>
          </div>
          <label><input type="checkbox" name="enabled" checked> Administrator enabled</label>
        </section>
        <section class="administrator-wizard-page" data-administrator-step="1" hidden>
          <p class="eyebrow">Step 2 of 4</p><h4>Assign Update Services roles</h4>
          <p class="hint">Select the least-privileged role or roles required for this administrator's duties.</p>
          <label class="form-row">Update Services roles <select name="roles" multiple size="8">${roleItems.map((role) => `<option value="${escapeHtml(role.name || role.role)}">${escapeHtml(role.name || role.role)} — ${escapeHtml(role.description || "Defined by server policy")}</option>`).join("")}</select></label>
        </section>
        <section class="administrator-wizard-page" data-administrator-step="2" hidden>
          <p class="eyebrow">Step 3 of 4</p><h4>Choose the computer scope</h4>
          <fieldset id="administrator-scope-fields"><legend>Access applies to</legend>
            <label><input type="radio" name="scope_mode" value="global" checked> All Update Services</label>
            <label><input type="radio" name="scope_mode" value="selected"> Selected computers and groups</label>
            <div id="administrator-selected-scope" hidden>
              <div class="object-picker-row"><label class="form-row">OU distinguished names <textarea name="ou_dns" placeholder="Select graphically or enter OU=Servers,DC=example,DC=com manually"></textarea></label><button type="button" id="select-administrator-ous">Select OUs...</button></div>
              <div class="object-picker-row"><label class="form-row">AD security groups <textarea name="directory_groups" placeholder="Select graphically or enter CN=Server Admins,OU=Groups,DC=example,DC=com manually"></textarea></label><button type="button" id="select-administrator-directory-groups">Select Groups...</button></div>
              <label class="form-row">WSUS computer groups <select name="wsus_group_ids" multiple size="5">${(groups.items || []).map((group) => `<option value="${group.id}">${escapeHtml(group.name)}</option>`).join("")}</select></label>
              <p class="hint">Graphical selections and manually entered distinguished names are combined. One value per line.</p>
            </div>
          </fieldset>
        </section>
        <section class="administrator-wizard-page" data-administrator-step="3" hidden>
          <p class="eyebrow">Step 4 of 4</p><h4>Confirm administrator access</h4>
          <label class="form-row">Justification <textarea name="justification" required placeholder="Required for the audit log"></textarea></label>
          <div id="administrator-result" class="status">Review the identity, roles, and computer scope before finishing.</div>
          <button type="button" id="administrator-preview">Refresh Summary</button>
        </section>
        <div id="administrator-wizard-status" class="status">Step 1: choose the administrator account.</div>
        <div class="wizard-actions"><button type="button" id="administrator-cancel" hidden>Cancel Edit</button><button type="button" id="administrator-back">Back</button><button type="button" id="administrator-next" class="primary">Next</button><button type="submit" id="administrator-finish" class="primary" hidden ${canManageAdministrators ? "" : "disabled"}>Finish</button></div>
      </form>
      ${!directoryStatus.enabled ? '<p class="hint">Active Directory user search becomes available after Directory integration and service credentials are configured.</p>' : ""}
      ${administrators.__error ? `<p class="status bad">Administrator API unavailable: ${escapeHtml(administrators.__error)}</p>` : ""}
    </section>
    <section class="panel"><div class="panel-title"><h3>Available Roles</h3><span class="hint">${roleItems.length} roles</span></div>${table([
      { label: "Role", value: (row) => row.name || row.role },
      { label: "Description", value: (row) => row.description || "No description provided" },
      { label: "Permissions", value: (row) => (row.permissions || []).join(", ") || "Defined by backend" },
    ], roleItems)}</section>`;
  const scopesSection = `<section class="split"><div class="panel"><div class="panel-title"><h3>Scope Assignments</h3><span class="hint">${adminScopes.total ?? (adminScopes.items || []).length} assignments</span></div>${adminScopeListHtml(adminScopes.items || [])}</div>
    <div class="panel"><h3 id="scope-form-title">Add Scope Assignment</h3><form id="admin-scope-form" class="form-grid">
      <label class="form-row">Administrator subject <input name="principal_subject" placeholder="user@domain.example or DOMAIN\\user" required></label>
      <label class="form-row">Assignment name <input name="name" placeholder="Helpdesk - Workstations OU" required></label>
      <p class="hint">Roles are assigned under <a href="/ui/administration?section=users">Users and Roles</a>. This advanced form changes computer scope only.</p>
      <label class="form-row">OU distinguished names <textarea name="ou_dns" placeholder="OU=Workstations,DC=example,DC=com"></textarea></label>
      <label class="form-row">AD security groups <textarea name="directory_groups" placeholder="CN=Patch Administrators,OU=Groups,DC=example,DC=com"></textarea></label>
      <label class="form-row">WSUS computer groups <select name="wsus_group_ids" multiple size="5">${(groups.items || []).map((group) => `<option value="${group.id}">${escapeHtml(group.name)}</option>`).join("")}</select></label>
      <label><input type="checkbox" name="enabled" checked> Enabled</label>
      <dl class="deployment-summary"><dt>Current roles</dt><dd>${escapeHtml((me.roles || []).join(", ") || "No Status")}</dd><dt>Known roles</dt><dd>${roleItems.length}</dd><dt>Scope management</dt><dd>${canManageScopes ? "Allowed" : "Not allowed"}</dd></dl>
      <div id="scope-preview" class="status">Effective access summary updates before save.</div>
      <div class="actions"><button type="button" id="scope-preview-button">Preview</button><button type="button" id="scope-cancel-edit" hidden>Cancel Edit</button><button type="submit" class="primary" ${canManageScopes ? "" : "disabled"}>Save Assignment</button></div>
    </form>${adminScopes.__error ? `<p class="status bad">Scoped administrator API unavailable: ${escapeHtml(adminScopes.__error)}</p>` : ""}</div></section>`;
  const tokensSection = `<section class="split"><div class="panel"><div class="panel-title"><h3>API Tokens</h3><span class="hint">${(tokens.items || []).length} tokens</span></div>${apiTokenTable(tokens.items || [])}${tokens.__error ? `<p class="status bad">API token API unavailable: ${escapeHtml(tokens.__error)}</p>` : ""}</div>
    <div class="panel"><h3>Create API Token</h3><form id="api-token-form" class="form-grid">
      <label class="form-row">Name <input name="name" required placeholder="Automation - reports export"></label><label class="form-row">Subject <input name="subject" placeholder="${escapeHtml(me.subject || "Current administrator")}"></label>
      <label class="form-row">Roles <select name="roles" multiple size="5">${roleItems.map((role) => `<option value="${escapeHtml(role.name || role.role)}">${escapeHtml(role.name || role.role)}</option>`).join("")}</select></label>
      <label class="form-row">Scoped permissions <textarea name="scopes" placeholder="Optional comma-separated permission names"></textarea></label><label class="form-row">Expires at <input name="expires_at" type="datetime-local"></label>
      <label class="form-row">Justification <textarea name="justification" required placeholder="Required for audit"></textarea></label><button type="submit" class="primary">Create Token</button></form>
      <div id="api-token-result" class="status result-box">Token secrets are shown only once after creation.</div></div></section>`;
  const configuredAdminHost = String(config.admin_host || "127.0.0.1");
  const displayedAdminHost = configuredAdminHost.includes(":") && !configuredAdminHost.startsWith("[") ? `[${configuredAdminHost}]` : configuredAdminHost;
  const adminScheme = config.admin_tls_enabled ? "https" : "http";
  const canonicalApiBase = `${adminScheme}://${displayedAdminHost}:${config.admin_port || 8081}/api/v1`;
  const canonicalDocsUrl = `${adminScheme}://${displayedAdminHost}:${config.admin_port || 8081}/api/docs`;
  const loopbackAdmin = ["127.0.0.1", "::1", "localhost"].includes(configuredAdminHost);
  const developerQuery = String(params.developer_q || "").trim().toLowerCase();
  const developerFamily = String(params.developer_family || "");
  const allDeveloperRoutes = developerRoutes.items || [];
  const developerFamilies = Array.from(new Set(allDeveloperRoutes.map((item) => item.family).filter(Boolean))).sort();
  const filteredDeveloperRoutes = allDeveloperRoutes.filter((item) => {
    const matchesFamily = !developerFamily || item.family === developerFamily;
    const searchable = [item.method, item.path, item.operation, item.permission, item.plugin, item.family].join(" ").toLowerCase();
    return matchesFamily && (!developerQuery || searchable.includes(developerQuery));
  });
  const pythonApiSample = [
    "import os",
    "import requests",
    "",
    `base = ${JSON.stringify(canonicalApiBase)}`,
    "session = requests.Session()",
    "session.headers.update({",
    "    \"Authorization\": f\"Bearer {os.environ['WSUS_API_TOKEN']}\",",
    "    \"Accept\": \"application/json\",",
    "})",
    "response = session.get(f\"{base}/auth/me\", timeout=30)",
    "response.raise_for_status()",
    "print(response.json())",
    "print(response.headers.get(\"X-Correlation-ID\"))",
  ].join("\n");
  const powershellApiSample = [
    `$base = ${JSON.stringify(canonicalApiBase)}`,
    "$headers = @{ Authorization = \"Bearer $env:WSUS_API_TOKEN\"; Accept = \"application/json\" }",
    "$response = Invoke-RestMethod -Method Get -Uri \"$base/auth/me\" -Headers $headers",
    "$response | ConvertTo-Json -Depth 10",
  ].join("\n");
  const curlApiSample = `curl.exe -sS -H "Authorization: Bearer %WSUS_API_TOKEN%" -H "Accept: application/json" "${canonicalApiBase}/auth/me"`;
  const developerRouteRows = filteredDeveloperRoutes.map((item) => ({ ...item, method_class: String(item.method || "get").toLowerCase() }));
  const developerSection = `<section class="panel">
      <div class="panel-title"><div><p class="eyebrow">Versioned integration contract</p><h3>Tekmyster WSUS Developer API</h3></div><span class="hint">${escapeHtml(text(developerRoutes.total || allDeveloperRoutes.length))} registered routes</span></div>
      <p>Integrate reporting, compliance, approvals, computer-group administration, synchronization, content, and operational workflows through the authenticated administrative API. Use the versioned <code>/api/v1</code> contract; the <code>/ui-api/v1</code> paths are same-origin WebUI aliases, not the external integration contract.</p>
      <div class="command-bar"><button type="button" id="developer-download-openapi">Download OpenAPI JSON</button><button type="button" id="developer-copy-python">Copy Python Example</button><button type="button" id="developer-copy-powershell">Copy PowerShell Example</button><a href="/ui/help?topic=developer-api">Open Developer KB</a></div>
      <dl class="summary-strip"><div><dt>Canonical base URL</dt><dd><code>${escapeHtml(canonicalApiBase)}</code></dd></div><div><dt>Authentication</dt><dd>Bearer API token</dd></div><div><dt>API version</dt><dd>${escapeHtml(developerRoutes.api_version || "v1")}</dd></div><div><dt>Request limit</dt><dd>${escapeHtml(text(config.max_admin_request_body_bytes || "Configured by server"))}</dd></div></dl>
      ${loopbackAdmin ? '<p class="status warn"><b>Local access only:</b> the administrative listener is bound to loopback. Run the integration on this server, or have a Global Administrator configure a private management binding, TLS, and network restrictions before remote use.</p>' : `<p class="status warn"><b>Remote listener:</b> restrict ${escapeHtml(configuredAdminHost)} to trusted management networks and require TLS before transmitting credentials.</p>`}
    </section>
    <section class="api-reference-grid">
      <div class="panel"><h3>1. Create an integration identity</h3><ol class="api-list"><li>Open <a href="/ui/administration?section=tokens">Administration &gt; API Tokens</a>.</li><li>Create a named token with the least-privileged role and computer scope.</li><li>Copy the secret when it is displayed; it is shown only once.</li><li>Store it in a secret manager as <code>WSUS_API_TOKEN</code>. Do not embed it in source code.</li></ol><p class="hint">Use local or AD sessions for interactive administration. Use a named <code>wsusr_...</code> token for services and scheduled jobs.</p></div>
      <div class="panel"><h3>2. Authenticate and authorize</h3><pre class="json">Authorization: Bearer WSUS_API_TOKEN
Accept: application/json
Content-Type: application/json</pre><p>Roles grant permissions; administrator scope limits the computers, OUs, AD security groups, and WSUS groups that the identity can access. Verify the effective identity with <code>GET /auth/me</code>. Out-of-scope resources return <code>403</code> or are omitted from scoped collections.</p></div>
      <div class="panel"><h3>3. Follow the request contract</h3><ul class="api-list"><li>Send JSON for mutations and ISO 8601 timestamps with a timezone.</li><li>Use <code>page</code>, <code>page_size</code>, endpoint-specific filters, and supported sort fields for collections.</li><li>Record every response's <code>X-Correlation-ID</code> with your job/change ID.</li><li>Honor <code>Retry-After</code> on <code>429</code>; use bounded exponential backoff for transient <code>5xx</code> failures.</li><li>Do not retry a non-idempotent mutation unless its workflow supports an <code>Idempotency-Key</code>.</li></ul></div>
      <div class="panel"><h3>4. Preview, commit, and verify</h3><ol class="api-list"><li>Read the current resource and stable IDs.</li><li>Call the workflow's dry-run or preview endpoint when available.</li><li>Review targets, blocked reasons, warnings, content bytes, and the preview hash.</li><li>Commit with a specific justification and required <code>Idempotency-Key</code>.</li><li>Poll the returned job and verify compliance, content, and audit evidence. Approval or job acceptance is not installation success.</li></ol></div>
    </section>
    <section class="panel"><div class="panel-title"><h3>Working examples</h3><span class="hint">Token values remain outside the source</span></div>
      <h4>Python</h4><pre class="json">${escapeHtml(pythonApiSample)}</pre>
      <h4>PowerShell</h4><pre class="json">${escapeHtml(powershellApiSample)}</pre>
      <h4>curl.exe</h4><pre class="json">${escapeHtml(curlApiSample)}</pre>
    </section>
    <section class="panel"><h3>Responses and errors</h3><div class="table-wrap"><table aria-label="Developer API response codes"><thead><tr><th>Status</th><th>Meaning</th><th>Integration action</th></tr></thead><tbody>
      <tr><td><code>200/201/204</code></td><td>Request completed</td><td>Consume the response; retain the correlation ID.</td></tr><tr><td><code>202</code></td><td>Asynchronous job accepted</td><td>Poll the returned job ID until a terminal state.</td></tr><tr><td><code>400/422</code></td><td>Query, schema, or business validation failed</td><td>Correct the request; do not retry unchanged.</td></tr><tr><td><code>401</code></td><td>Credential is missing, invalid, expired, or revoked</td><td>Refresh/replace the credential; do not loop.</td></tr><tr><td><code>403</code></td><td>Permission or resource scope denied access</td><td>Review the token's role and scoped administrator assignment.</td></tr><tr><td><code>409</code></td><td>State, preview, or idempotency conflict</td><td>Re-read and re-preview before deciding whether to retry.</td></tr><tr><td><code>413/429</code></td><td>Body or rate limit exceeded</td><td>Reduce the request or honor <code>Retry-After</code>.</td></tr><tr><td><code>500/502/503</code></td><td>Server/provider failure</td><td>Capture the correlation ID and perform only a bounded safe retry.</td></tr>
    </tbody></table></div></section>
    <section class="panel"><div class="panel-title"><div><h3>Live endpoint catalog</h3><p class="hint">Generated from the routes registered by this running server.</p></div><span class="hint">${filteredDeveloperRoutes.length} shown</span></div>
      <form id="developer-route-filter" class="toolbar"><input name="developer_q" type="search" placeholder="Search path, operation, or permission" value="${escapeHtml(params.developer_q || "")}"><select name="developer_family"><option value="">All endpoint families</option>${developerFamilies.map((family) => `<option value="${escapeHtml(family)}" ${developerFamily === family ? "selected" : ""}>${escapeHtml(family)}</option>`).join("")}</select><button type="submit">Apply Filters</button><button type="button" id="developer-route-clear">Clear</button></form>
      ${developerRoutes.__error ? `<p class="status bad">Live route catalog unavailable: ${escapeHtml(developerRoutes.__error)}</p>` : developerRouteRows.length ? table([
        { label: "Method", html: (row) => `<span class="method-badge ${escapeHtml(row.method_class)}">${escapeHtml(row.method)}</span>` },
        { label: "Path", html: (row) => `<span class="api-route-path">${escapeHtml(row.path)}</span>` },
        { label: "Operation", value: (row) => row.operation },
        { label: "Required permission", html: (row) => `<code>${escapeHtml(row.permission || "No Status")}</code>` },
        { label: "Family", value: (row) => row.family },
      ], developerRouteRows, { label: "Live Developer API endpoint catalog" }) : '<p class="hint">No endpoints match the current filters.</p>'}
      <p class="hint">Interactive documentation: <a href="${escapeHtml(canonicalDocsUrl)}" target="_blank" rel="noopener">${escapeHtml(canonicalDocsUrl)}</a>. The machine-readable contract is also available at <code>/api/openapi.json</code> on the administrative listener.</p>
    </section>`;
  const protocolOperations = protocolStatus.operations || [];
  const protocolClients = protocolStatus.supported_clients || [];
  const protocolSection = `<section class="panel">
      <div class="panel-title"><div><p class="eyebrow">Implementation guide</p><h3>WSUS Protocol Architecture</h3></div><span class="hint">Microsoft wire contracts + missing implementation layer</span></div>
      <p>Microsoft documents the SOAP/HTTP message contracts and conceptual protocol phases. This guide documents the engineering glue needed to build this application: practical operation sequencing, durable population, client identity correlation, approval projection, content authorization, reporting qualification, retries, recovery, and behavior observed from real Windows Update Agent clients.</p>
      <div class="command-bar"><a href="/ui/help?topic=developer-protocol">Open Full Protocol KB</a><a href="/ui/advanced-diagnostics">Inspect Protocol Evidence</a><a href="/ui/synchronizations">View Synchronization Runs</a></div>
      <dl class="summary-strip"><div><dt>Upstream protocol</dt><dd>${escapeHtml(synchronizationStatus.protocol || "MS-WSUSSS")}</dd></div><div><dt>Synchronization</dt><dd>${escapeHtml(synchronizationStatus.state || (config.synchronization_enabled ? "Enabled" : "Disabled"))}</dd></div><div><dt>Upstream</dt><dd>${escapeHtml(synchronizationStatus.upstream || "Configured at service startup")}</dd></div><div><dt>Client operations</dt><dd>${protocolOperations.length}</dd></div><div><dt>Validated client builds</dt><dd>${protocolClients.length}</dd></div></dl>
      <div class="evidence-key"><span class="evidence-label">Microsoft-defined</span><span class="evidence-label observed">Project-observed</span><span class="evidence-label owned">Application-owned</span><span class="evidence-label">Inference</span></div>
      <p class="hint">Keep these provenance labels attached to code, tests, evidence, and documentation. A valid XML shape does not prove Microsoft-origin semantics or compatibility across untested Windows builds.</p>
    </section>
    <section class="panel"><h3>The three planes</h3><div class="protocol-flow">
      <div class="protocol-stage"><strong>1. Microsoft upstream</strong><span>This server acts as a downstream server and calls MS-WSUSSS SOAP services.</span></div>
      <div class="protocol-stage"><strong>2. Durable population</strong><span>Raw revision evidence is parsed, bounded, persisted, projected, and reconciled.</span></div>
      <div class="protocol-stage"><strong>3. Administrative policy</strong><span>Products, classifications, groups, approvals, deadlines, and content selection are local intent.</span></div>
      <div class="protocol-stage"><strong>4. Windows clients</strong><span>WUA initiates MS-WUSP scans and evaluates Microsoft applicability rules locally.</span></div>
      <div class="protocol-stage"><strong>5. Content and reporting</strong><span>Authorized bytes are delivered; qualified WUA reports populate compliance.</span></div>
    </div><p><b>Critical separation:</b> synchronization imports what exists; approval controls what a group may install; content selection controls where bytes come from; WUA decides local applicability; reporting provides evidence of the resulting state. None of those states implies the next.</p></section>
    <section class="panel"><div class="panel-title"><h3>What the implementation must supply</h3><span class="hint">The layer beyond the wire schema</span></div>${table([
      { label: "Implementation question", value: (row) => row.question },
      { label: "This server's answer", value: (row) => row.answer },
      { label: "Provenance", html: (row) => `<span class="evidence-label ${escapeHtml(row.kind)}">${escapeHtml(row.provenance)}</span>` },
    ], [
      { question: "How is protocol state persisted?", answer: "Transactional metadata, update/file, client/identifier, group, approval, job, report, and anchor domains in SQLite/PostgreSQL.", provenance: "Application-owned", kind: "owned" },
      { question: "When is an anchor committed?", answer: "Only after the complete bounded phase is parsed, persisted, projected, summarized, and marked completed.", provenance: "Application-owned", kind: "owned" },
      { question: "How are repeated revisions handled?", answer: "Known (UpdateID, RevisionNumber) identities are reused; only unknown identities fetch full metadata.", provenance: "Observed + owned", kind: "observed" },
      { question: "How do approvals reach WUA?", answer: "Resolve the requesting client's group lineage, rank decisions, apply global declines, and add dependency closure during SyncUpdates.", provenance: "Application-owned", kind: "owned" },
      { question: "What identifies a computer?", answer: "Retain transport address, WUA client ID, DNS name, reporting computer ID, directory identities, and explicit merge/separate evidence.", provenance: "Observed + owned", kind: "observed" },
      { question: "When may content be disclosed?", answer: "Reauthorize at URL generation and byte serving; require selection, effective approval, and mode-specific readiness.", provenance: "Application-owned", kind: "owned" },
      { question: "How do reports become compliance?", answer: "Retain bounded raw evidence, but promote only recognized update GUID and state mappings.", provenance: "Application-owned", kind: "owned" },
    ], { label: "WSUS implementation gap ledger" })}</section>
    <section class="panel"><div class="panel-title"><h3>Upstream synchronization sequence</h3><span class="hint">This server is the MS-WSUSSS caller</span></div>${table([
      { label: "Order", value: (row) => row.order },
      { label: "SOAP operation", html: (row) => `<code>${escapeHtml(row.operation)}</code>` },
      { label: "Service", html: (row) => `<span class="api-route-path">${escapeHtml(row.path)}</span>` },
      { label: "State produced", value: (row) => row.result },
    ], [
      { order: 1, operation: "GetAuthConfig", path: "/ServerSyncWebService/ServerSyncWebService.asmx", result: "Upstream synchronization capabilities" },
      { order: 2, operation: "GetAuthorizationCookie", path: "/DssAuthWebService/DssAuthWebService.asmx", result: "PlugInId and CookieData for the stable server identity" },
      { order: 3, operation: "GetCookie", path: "/ServerSyncWebService/ServerSyncWebService.asmx", result: "Expiration and EncryptedData synchronization cookie" },
      { order: 4, operation: "GetConfigData", path: "/ServerSyncWebService/ServerSyncWebService.asmx", result: "Configuration anchor and upstream batch ceiling" },
      { order: 5, operation: "GetRevisionIdList", path: "/ServerSyncWebService/ServerSyncWebService.asmx", result: "Revision identities and next phase anchor" },
      { order: 6, operation: "GetUpdateData", path: "/ServerSyncWebService/ServerSyncWebService.asmx", result: "Bounded update/category metadata batches" },
      { order: 7, operation: "GetDeployments (optional)", path: "/ServerSyncWebService/ServerSyncWebService.asmx", result: "Replica deployment data; not used by normal autonomous import" },
    ], { label: "MS-WSUSSS synchronization transaction" })}
      <p>The scheduler performs a configuration phase (<code>GetConfig=true</code>) followed by a filtered software phase (<code>GetConfig=false</code>). Product/category, classification, and language filters come from durable Options. Known revision identities are reused, new records are fetched in the upstream-advertised batch size, projection flushes at 500 records, and phase anchors advance only after full success.</p>
      <p class="hint">Every phase is independently recorded. Retries are immediate, then 5 seconds, then 30 seconds. Cancellation is checked between requests, batches, phases, and reconciliation. Interrupted runs are marked failed after restart.</p>
    </section>
    <section class="panel"><h3>How upstream metadata populates the service</h3><div class="protocol-flow">
      <div class="protocol-stage"><strong>SOAP evidence</strong><span>Bounded response and revision identity.</span></div><div class="protocol-stage"><strong>Safe parsing</strong><span>XML/Cabinet limits, identity match, file digests and URLs.</span></div><div class="protocol-stage"><strong>Durable metadata</strong><span>Raw normalized revision with run and evidence references.</span></div><div class="protocol-stage"><strong>Management projection</strong><span>Updates, categories, files, selection and readiness.</span></div><div class="protocol-stage"><strong>Reconciliation</strong><span>Products, classifications, prerequisites, dependencies and supersedence.</span></div>
    </div>
      <ul class="api-list"><li>Cabinets must have the <code>MSCF</code> signature, declared bounded size, exactly one safe extracted file, exact extracted length, and valid XML.</li><li>The payload identity must match the response UpdateID and revision number.</li><li>Primary SHA-1, optional SHA-256, expected bytes, source URL, languages, localized properties, category IDs, and relationships are retained.</li><li>Categories/detectoids populate category inventory; software becomes <code>management_updates</code>; files become <code>update_content_files</code>.</li><li>Reconciliation resolves friendly product/classification names, leaf state, supersedence, dependency graphs, missing references, and parser warnings before refreshing the client catalog.</li></ul>
    </section>
    <section class="panel"><div class="panel-title"><h3>Windows Update Agent sequence</h3><span class="hint">WUA initiates every connection</span></div>${table([
      { label: "Order", value: (row) => row.order },
      { label: "Operation", html: (row) => `<code>${escapeHtml(row.operation)}</code>` },
      { label: "Server responsibility", value: (row) => row.behavior },
      { label: "What this adds", value: (row) => row.glue },
    ], [
      { order: 1, operation: "GetConfig", behavior: "Advertise SimpleTargeting, service URL, protocol and request limits.", glue: "Generate listener-correct URLs and bounded current state." },
      { order: 2, operation: "GetAuthorizationCookie", behavior: "Accept client ID, DNS name, and TargetGroupName; return opaque cookie.", glue: "Correlate identifiers and apply only known client-side target groups." },
      { order: 3, operation: "GetCookie", behavior: "Return bounded synchronization cookie.", glue: "Use application-owned state; never claim it is a Microsoft token." },
      { order: 4, operation: "SyncUpdates", behavior: "Return new, changed, and out-of-scope revisions, maximum 200 per response.", glue: "Resolve per-client approvals, group inheritance, declines, deadlines, dependencies, cached IDs and continuation." },
      { order: 5, operation: "RefreshCache", behavior: "Map GUID/revision identities to compact revision IDs.", glue: "Preserve stable identity and current deployment projection." },
      { order: 6, operation: "GetExtendedUpdateInfo", behavior: "Return core, extended and localized fragments.", glue: "Apply locale fallback and omit unknown/out-of-scope revisions." },
      { order: 7, operation: "GetFileLocations", behavior: "Return a content URL for requested digests.", glue: "Authorize selection, effective approval, dependencies, decline state, delivery mode, and readiness." },
      { order: 8, operation: "Content GET/HEAD/Range", behavior: "Transfer content from local store, cache, or Microsoft.", glue: "Constrain paths, reauthorize, validate range and verify cached bytes before promotion." },
      { order: 9, operation: "ReportEventBatch", behavior: "Acknowledge WUA activity reports.", glue: "Retain raw evidence and promote only recognized identities/states into compliance." },
    ], { label: "Windows Update Agent protocol sequence and implementation behavior" })}
      <p><b>Applicability remains client-owned:</b> WUA evaluates Microsoft detection rules against the local OS, architecture, registry, files, components, and servicing state. The server's Needed/Installed/Failed views are reported or explicitly imported evidence; an unreported client remains <b>No Status</b>.</p>
    </section>
    <section class="api-reference-grid">
      <div class="panel"><h3>Content delivery modes</h3><dl class="details-list"><dt>Local</dt><dd>Return this server's URL only after exact staged content is verified and ready.</dd><dt>Microsoft Update</dt><dd>Return an allowlisted Microsoft URL; the client needs permitted Internet content access.</dd><dt>On-demand cache</dt><dd>Return this server's URL, relay an authorized Microsoft file on miss, verify exact length/digest, then atomically cache it.</dd></dl><p class="hint">Downloading never creates approval. Approval never proves applicability or installation.</p></div>
      <div class="panel"><h3>Identity and reporting boundary</h3><p>A computer begins as a transport observation and accumulates WUA, DNS, reporting, and directory identifiers. IP address alone is not a permanent machine identity.</p><p><code>ReportEventBatch</code> can update recognized OS/build, architecture, update state, scan time, and reboot evidence. Unknown events remain evidence and are not silently converted into compliance.</p></div>
    </section>
    <section class="panel"><h3>Reimplementation source map</h3>${table([
      { label: "Concern", value: (row) => row.concern }, { label: "Primary source", html: (row) => `<code>${escapeHtml(row.source)}</code>` }, { label: "Start with", html: (row) => `<code>${escapeHtml(row.entry)}</code>` },
    ], [
      { concern: "Listener and transport boundary", source: "wsus_research_server/app.py", entry: "ResearchRequestHandler._handle" },
      { concern: "Upstream MS-WSUSSS client", source: "wsus_research_server/synchronization.py", entry: "ReferenceSynchronizationProbe.probe" },
      { concern: "Two-phase import and recovery", source: "wsus_research_server/autonomous_sync.py", entry: "AutonomousSynchronizationProvider._run_cycle" },
      { concern: "Metadata/catalog conversion", source: "wsus_research_server/offline_catalog.py", entry: "OfflineCatalog.merge_synchronization_records" },
      { concern: "WUA SOAP operations", source: "wsus_research_server/plugins_builtin/soap_scaffold.py", entry: "handle_soap / sync_updates_response" },
      { concern: "Content serving and relay", source: "wsus_research_server/plugins_builtin/content_stub.py", entry: "serve_content / _relay_and_cache" },
      { concern: "Persistence and policy resolution", source: "wsus_research_server/store.py", entry: "effective_approval_decisions / project_synchronization_records" },
    ], { label: "Protocol implementation source map" })}
      <p class="status warn"><b>Compatibility boundary:</b> the live status currently reports ${protocolClients.length} validated Windows/WUA builds and ${protocolOperations.length} tracked client-operation contracts. Unknown builds are untested, not implicitly supported. Replica downstream-server workflows and full WSUS parity remain outside the implemented boundary.</p>
    </section>`;
  const filteredAudit = auditRows.filter((row) => (!params.action || String(row.action || "").toLowerCase().includes(String(params.action).toLowerCase())) && (!params.actor || String(row.actor || "").toLowerCase().includes(String(params.actor).toLowerCase())) && (!params.outcome || String(row.outcome || "") === String(params.outcome)));
  const auditSection = `<section class="panel"><form id="admin-audit-filter" class="toolbar"><input name="action" placeholder="Action" value="${escapeHtml(params.action || "")}"><input name="actor" placeholder="Actor" value="${escapeHtml(params.actor || "")}"><select name="outcome"><option value="">Any outcome</option>${["allowed", "denied", "blocked", "failed"].map((value) => `<option value="${value}" ${params.outcome === value ? "selected" : ""}>${value}</option>`).join("")}</select><button type="submit">Apply Filters</button><button type="button" id="admin-audit-clear">Clear</button></form>${table([
    { label: "Time", value: (row) => row.created_at }, { label: "Action", value: (row) => row.action }, { label: "Outcome", html: (row) => compactStatus(row.outcome || "No Status", ["denied", "blocked", "failed"].includes(String(row.outcome)) ? "bad" : "ok") }, { label: "Actor", value: (row) => row.actor }, { label: "Object", value: (row) => [row.object_type, row.object_id].filter(Boolean).join(" ") }, { label: "Client", value: (row) => row.client_address }, { label: "Correlation ID", value: (row) => row.correlation_id },
  ], filteredAudit)}</section>`;
  const healthRows = [
    { component: "Administration API", readiness: ready.ready ? "Ready" : "Not Ready", health: "Connected", detail: version.version || "No Status" },
    { component: "Data Store", readiness: health.store ? "Ready" : "Not Ready", health: health.store ? "Connected" : "Unavailable", detail: health.store?.database || "No Status" },
    { component: "Capabilities", readiness: Object.keys(capabilities || {}).length ? "Ready" : "No Status", health: `${Object.keys(capabilities || {}).length} reported`, detail: "See Advanced Diagnostics for raw capability data" },
    { component: "Request Logging", readiness: "Ready", health: `${health.store?.request_log_count ?? 0} records`, detail: "Audit and request evidence store" },
  ];
  const healthSection = `<section class="panel"><div class="panel-title"><h3>Server Health</h3><span>${compactStatus(ready.ready ? "Ready" : "Not Ready", ready.ready ? "ok" : "bad")}</span></div>${table([{ label: "Component", value: (row) => row.component }, { label: "Readiness", html: (row) => compactStatus(row.readiness, row.readiness === "Ready" ? "ok" : row.readiness === "Not Ready" ? "bad" : "") }, { label: "Health", value: (row) => row.health }, { label: "Details", value: (row) => row.detail }], healthRows)}<p class="hint">Raw configuration remains under Advanced Diagnostics.</p></section>`;
  const pluginItems = Array.isArray(plugins) ? plugins : (plugins.items || []);
  const componentsSection = `<section class="panel"><div class="panel-title"><h3>Plugins / Components</h3><span class="hint">${pluginItems.length} components</span></div>${table([{ label: "Name", value: (row) => row.name || row.plugin_id || row.id }, { label: "Type", value: (row) => row.type || row.kind || "Plugin" }, { label: "Version", value: (row) => row.version || "No Status" }, { label: "State", html: (row) => compactStatus(row.state || row.status || (row.enabled === false ? "Disabled" : "Enabled"), row.enabled === false ? "" : "ok") }, { label: "Capability", value: (row) => row.capability || row.description || row.route_count || "No Status" }], pluginItems)}</section>`;
  const sectionBodies = { users: usersSection, scopes: scopesSection, tokens: tokensSection, developer: developerSection, protocol: protocolSection, audit: auditSection, health: healthSection, components: componentsSection };
  view.innerHTML = `
    ${pageHeader("Administration", "Manage access, audit, health, components, and advanced diagnostics.", '<div class="command-bar"><button type="button" id="administration-refresh">Refresh</button><a href="/ui/advanced-diagnostics">Advanced Diagnostics</a></div>')}
    <dl class="summary-strip"><div><dt>Version</dt><dd>${escapeHtml(version.version || "unknown")}</dd></div><div><dt>Readiness</dt><dd>${ready.ready ? "Ready" : "Not Ready"}</dd></div><div><dt>Components</dt><dd>${pluginItems.length}</dd></div><div><dt>Admin token</dt><dd>${config.admin_token_configured ? "Configured" : "Not configured"}</dd></div></dl>
    <section class="settings-shell"><nav class="settings-nav" aria-label="Administration sections">${adminSections.map(([id, label]) => `<a href="/ui/administration?section=${id}" class="${section === id ? "active" : ""}">${label}</a>`).join("")}<a href="/ui/advanced-diagnostics">Advanced Diagnostics</a></nav><div class="settings-content">${sectionBodies[section] || usersSection}</div></section>
  `;
  $("administration-refresh").addEventListener("click", () => renderAdministration(params));
  if (section === "users") bindAdministratorManagement(Boolean(directoryStatus.enabled));
  if (section === "scopes") { bindAdminScopeForm(); bindAdminScopeActions(); }
  if (section === "tokens") bindApiTokenActions();
  if (section === "developer") {
    $("developer-download-openapi").addEventListener("click", async () => {
      const document = await api("/v1/developer/openapi");
      downloadText("update-services-openapi.json", JSON.stringify(document, null, 2), "application/json");
    });
    $("developer-copy-python").addEventListener("click", async () => navigator.clipboard.writeText(pythonApiSample));
    $("developer-copy-powershell").addEventListener("click", async () => navigator.clipboard.writeText(powershellApiSample));
    $("developer-route-filter").addEventListener("submit", (event) => { event.preventDefault(); renderAdministration({ section: "developer", ...Object.fromEntries(new FormData(event.target).entries()) }); });
    $("developer-route-clear").addEventListener("click", () => renderAdministration({ section: "developer" }));
  }
  if (section === "audit") {
    $("admin-audit-filter").addEventListener("submit", (event) => { event.preventDefault(); renderAdministration({ section: "audit", ...Object.fromEntries(new FormData(event.target).entries()) }); });
    $("admin-audit-clear").addEventListener("click", () => renderAdministration({ section: "audit" }));
  }
}

function adminScopeListHtml(items) {
  if (!items.length) return '<p class="hint">No scoped administrator assignments returned.</p>';
  return `<div class="scope-list">${items.map((item) => `
    <article class="scope-card">
      <div class="panel-title">
        <h3>${escapeHtml(item.name || `Scope ${item.id}`)}</h3>
        ${compactStatus(item.enabled ? "Enabled" : "Disabled", item.enabled ? "ok" : "")}
      </div>
      <dl class="details-list">
        <dt>Administrator</dt><dd>${escapeHtml(text(item.principal_subject))}</dd>
        <dt>OU Scope</dt><dd>${inlineBadges(item.ou_dns || [])}</dd>
        <dt>AD Groups</dt><dd>${inlineBadges(item.directory_groups || [])}</dd>
        <dt>WSUS Groups</dt><dd>${inlineBadges(item.wsus_group_ids || [])}</dd>
        <dt>Updated</dt><dd>${escapeHtml(text(item.updated_at || item.created_at))}</dd>
      </dl>
      <div class="actions"><button type="button" data-edit-scope="${escapeHtml(item.id)}">Edit</button><button type="button" data-delete-scope="${escapeHtml(item.id)}">Remove</button></div>
    </article>`).join("")}</div>`;
}

function bindAdministratorManagement(directoryEnabled) {
  const form = $("administrator-form");
  const result = $("administrator-result");
  if (!form || !result) return;
  const identity = form.elements.identity_type;
  const localFields = $("local-administrator-fields");
  const domainFields = $("domain-administrator-fields");
  const selectedScope = $("administrator-selected-scope");
  const submit = form.querySelector('button[type="submit"]');
  const canSubmitAdministrator = !submit.disabled;
  const wizardPages = Array.from(form.querySelectorAll("[data-administrator-step]"));
  const wizardStepButtons = Array.from(form.querySelectorAll("[data-administrator-step-button]"));
  const wizardStatus = $("administrator-wizard-status");
  let administratorStep = 0;
  let maximumAdministratorStep = 0;

  const selectedRoles = () => Array.from(form.elements.roles.selectedOptions).map((item) => item.value);
  const selectedScopePayload = () => ({
    ou_dns: distinguishedNamesFromText(new FormData(form).get("ou_dns")),
    directory_groups: distinguishedNamesFromText(new FormData(form).get("directory_groups")),
    wsus_group_ids: Array.from(form.elements.wsus_group_ids.selectedOptions).map((item) => Number(item.value)),
  });
  const accountStepReady = () => {
    const domain = identity.value === "active-directory";
    const subject = form.dataset.subject || String(form.elements.principal_subject.value || "");
    const identityReady = Boolean(form.elements.username.value.trim() && form.elements.display_name.value.trim() && (!domain || subject));
    const passwordReady = domain || Boolean(form.dataset.subject) || (form.elements.password.value.length >= 12 && form.elements.password.value === form.elements.password_confirm.value);
    return identityReady && passwordReady;
  };
  const roleStepReady = () => selectedRoles().length > 0;
  const scopeStepReady = () => {
    if (form.elements.scope_mode.value === "global") return true;
    const scope = selectedScopePayload();
    return scope.ou_dns.length + scope.directory_groups.length + scope.wsus_group_ids.length > 0;
  };
  const stepReady = (step) => step === 0 ? accountStepReady() : step === 1 ? roleStepReady() : step === 2 ? scopeStepReady() : Boolean(form.elements.justification.value.trim());
  const stepIncompleteMessage = (step) => [
    "Choose a valid local account or a resolved Active Directory user. Local passwords must match and contain at least 12 characters.",
    "Select at least one Update Services role.",
    "Choose All Update Services or select at least one OU, AD security group, or WSUS computer group.",
    "Enter the required audit justification and review the effective access summary.",
  ][step];
  const showAdministratorStep = (step) => {
    administratorStep = Math.max(0, Math.min(3, Number(step) || 0));
    wizardPages.forEach((page) => { page.hidden = Number(page.dataset.administratorStep) !== administratorStep; });
    wizardStepButtons.forEach((button, index) => {
      button.removeAttribute("aria-current");
      button.dataset.state = index < administratorStep ? "complete" : index === administratorStep ? "current" : "pending";
      button.disabled = index > maximumAdministratorStep;
      if (index === administratorStep) button.setAttribute("aria-current", "step");
    });
    $("administrator-back").disabled = administratorStep === 0;
    $("administrator-next").hidden = administratorStep === 3;
    submit.hidden = administratorStep !== 3;
    wizardStatus.className = "status";
    wizardStatus.textContent = `Step ${administratorStep + 1} of 4: ${["choose the administrator account", "assign Update Services roles", "choose the computer scope", "confirm and finish"][administratorStep]}.`;
    if (administratorStep === 3) preview();
    wizardPages[administratorStep]?.querySelector("h4")?.focus?.();
  };
  const refreshVisibility = () => {
    const domain = identity.value === "active-directory";
    localFields.hidden = domain;
    domainFields.hidden = !domain;
    form.elements.password.required = !domain && !form.dataset.subject;
    form.elements.password_confirm.required = !domain && !form.dataset.subject;
    $("domain-user-search").disabled = !directoryEnabled;
    selectedScope.hidden = form.elements.scope_mode.value !== "selected";
  };
  const preview = () => {
    const domain = identity.value === "active-directory";
    const subject = form.dataset.subject || String(form.elements.principal_subject.value || "");
    const roles = selectedRoles();
    const scope = selectedScopePayload();
    const scoped = form.elements.scope_mode.value === "selected";
    const scopeCount = scope.ou_dns.length + scope.directory_groups.length + scope.wsus_group_ids.length;
    const identityReady = Boolean(form.elements.username.value.trim() && form.elements.display_name.value.trim() && (!domain || subject));
    const passwordReady = domain || Boolean(form.dataset.subject) || (form.elements.password.value.length >= 12 && form.elements.password.value === form.elements.password_confirm.value);
    const ready = identityReady && passwordReady && roles.length > 0 && (!scoped || scopeCount > 0) && Boolean(form.elements.justification.value.trim());
    submit.disabled = !canSubmitAdministrator || !ready;
    result.className = `status ${ready ? "ok" : "warn"}`;
    result.innerHTML = `<strong>Effective access preview</strong><dl class="deployment-summary"><dt>Identity</dt><dd>${escapeHtml(form.elements.display_name.value || "Required")}</dd><dt>Source</dt><dd>${domain ? "Active Directory" : "Local account"}</dd><dt>Roles</dt><dd>${escapeHtml(roles.join(", ") || "Select at least one")}</dd><dt>Computer scope</dt><dd>${scoped ? `${scopeCount} selected scope value${scopeCount === 1 ? "" : "s"}` : "All Update Services"}</dd><dt>Status</dt><dd>${form.elements.enabled.checked ? "Enabled" : "Disabled"}</dd></dl>${ready ? "" : "<p>Complete the required identity, password, role, scope, and justification fields.</p>"}`;
    return ready;
  };
  const reset = () => {
    form.reset();
    delete form.dataset.subject;
    identity.disabled = false;
    form.elements.enabled.checked = true;
    form.elements.principal_subject.value = "";
    $("selected-domain-user").textContent = "No domain user selected.";
    $("domain-user-results").textContent = "Search Active Directory and select a validated user.";
    $("administrator-form-title").textContent = "Add Administrator";
    submit.textContent = "Finish";
    $("administrator-cancel").hidden = true;
    $("administrator-scope-fields").hidden = false;
    maximumAdministratorStep = 0;
    refreshVisibility();
    preview();
    showAdministratorStep(0);
  };

  identity.addEventListener("change", () => {
    form.elements.principal_subject.value = "";
    if (identity.value === "active-directory") {
      form.elements.username.value = "";
      form.elements.display_name.value = "";
      form.elements.password.value = "";
      form.elements.password_confirm.value = "";
    }
    refreshVisibility();
    preview();
  });
  form.querySelectorAll("input, textarea, select").forEach((control) => control.addEventListener("input", () => { refreshVisibility(); preview(); }));
  $("administrator-preview").addEventListener("click", preview);
  $("administrator-cancel").addEventListener("click", reset);
  $("administrator-back").addEventListener("click", () => showAdministratorStep(administratorStep - 1));
  $("administrator-next").addEventListener("click", () => {
    if (!stepReady(administratorStep)) {
      wizardStatus.className = "status warn";
      wizardStatus.textContent = stepIncompleteMessage(administratorStep);
      return;
    }
    maximumAdministratorStep = Math.max(maximumAdministratorStep, administratorStep + 1);
    showAdministratorStep(administratorStep + 1);
  });
  wizardStepButtons.forEach((button) => button.addEventListener("click", () => {
    const target = Number(button.dataset.administratorStepButton);
    if (target <= maximumAdministratorStep) showAdministratorStep(target);
  }));

  const applyObjectPickerSelection = (control, selected, available) => {
    const existing = distinguishedNamesFromText(control.value);
    const availableKeys = new Set(available.map((item) => item.toLocaleLowerCase()));
    const manualOnly = existing.filter((item) => !availableKeys.has(item.toLocaleLowerCase()));
    control.value = [...new Set([...manualOnly, ...selected])].join("\n");
    control.dispatchEvent(new Event("input", { bubbles: true }));
  };
  const bindObjectPickerFilter = () => {
    const filter = $("directory-object-picker-filter");
    if (!filter) return;
    filter.addEventListener("input", () => {
      const needle = filter.value.trim().toLocaleLowerCase();
      $("dialog-fields").querySelectorAll("[data-picker-search]").forEach((item) => {
        item.hidden = Boolean(needle) && !String(item.dataset.pickerSearch || "").toLocaleLowerCase().includes(needle);
      });
    });
  };
  const openOuPicker = async () => {
    try {
      const response = await api("/v1/directory/tree");
      const root = response.domainJoined || {};
      const ous = [];
      const walk = (node, depth = 0) => {
        const children = (node.children || []).map((child) => walk(child, depth + 1)).join("");
        if (node.object_type === "domain") return `<div class="object-picker-node"><span aria-hidden="true">▾</span><span><strong>${escapeHtml(node.name || "Domain")}</strong><small>${escapeHtml(node.distinguished_name || "")}</small></span></div><div class="object-picker-children">${children}</div>`;
        const selectable = node.object_type === "organizationalUnit";
        if (selectable) ous.push(String(node.distinguished_name));
        const checked = distinguishedNamesFromText(form.elements.ou_dns.value).some((value) => value.toLocaleLowerCase() === String(node.distinguished_name || "").toLocaleLowerCase());
        return `<div data-picker-search="${escapeHtml(`${node.name || ""} ${node.distinguished_name || ""}`)}"><label class="object-picker-node"><input type="checkbox" name="directory_choice_${ous.length}_${depth}" value="${escapeHtml(node.distinguished_name || "")}" ${selectable ? "" : "disabled"} ${checked && selectable ? "checked" : ""}><span><strong>${escapeHtml(node.name || "Directory container")}</strong><small>${escapeHtml(node.distinguished_name || "")}${selectable ? "" : " — container"}</small></span></label>${children ? `<div class="object-picker-children">${children}</div>` : ""}</div>`;
      };
      const treeHtml = walk(root);
      const promise = openDialog({
        title: "Select Organizational Units",
        message: "Select one or more OUs from the synchronized Active Directory tree. Existing manual values that are not in the tree are preserved.",
        confirmLabel: "Add Selected OUs",
        wide: true,
        fields: `<div class="object-picker"><label class="form-row">Find <input id="directory-object-picker-filter" placeholder="OU name or distinguished name"></label><div class="object-picker-list" role="tree" aria-label="Active Directory organizational units">${treeHtml || '<p class="hint">No synchronized OUs are available.</p>'}</div></div>`,
      });
      bindObjectPickerFilter();
      const values = await promise;
      if (!values) return;
      const selected = Object.entries(values).filter(([key]) => key.startsWith("directory_choice_")).map(([, value]) => String(value)).filter(Boolean);
      applyObjectPickerSelection(form.elements.ou_dns, selected, ous);
    } catch (error) {
      wizardStatus.className = "status bad";
      wizardStatus.textContent = error.message || "The Active Directory OU picker could not be opened.";
    }
  };
  const openDirectoryGroupPicker = async () => {
    try {
      const response = await api("/v1/directory/groups?limit=1000");
      const groups = response.items || [];
      const current = distinguishedNamesFromText(form.elements.directory_groups.value).map((value) => value.toLocaleLowerCase());
      const promise = openDialog({
        title: "Select Active Directory Security Groups",
        message: "Select one or more synchronized Active Directory groups. Existing manual values that are not in the directory result are preserved.",
        confirmLabel: "Add Selected Groups",
        wide: true,
        fields: `<div class="object-picker"><label class="form-row">Find <input id="directory-object-picker-filter" placeholder="Group name, account name, or distinguished name"></label><div class="object-picker-list" aria-label="Active Directory security groups">${groups.length ? groups.map((group, index) => `<label class="object-picker-node" data-picker-search="${escapeHtml(`${group.name || ""} ${group.sam_account_name || ""} ${group.distinguished_name || ""}`)}"><input type="checkbox" name="directory_choice_${index}" value="${escapeHtml(group.distinguished_name)}" ${current.includes(String(group.distinguished_name).toLocaleLowerCase()) ? "checked" : ""}><span><strong>${escapeHtml(group.name)}</strong><small>${escapeHtml(group.sam_account_name || "No account name")} · ${escapeHtml(group.distinguished_name)}</small></span></label>`).join("") : '<p class="hint">No synchronized directory groups are available. Run Directory synchronization or enter a distinguished name manually.</p>'}</div></div>`,
      });
      bindObjectPickerFilter();
      const values = await promise;
      if (!values) return;
      const selected = Object.entries(values).filter(([key]) => key.startsWith("directory_choice_")).map(([, value]) => String(value)).filter(Boolean);
      applyObjectPickerSelection(form.elements.directory_groups, selected, groups.map((group) => String(group.distinguished_name)));
    } catch (error) {
      wizardStatus.className = "status bad";
      wizardStatus.textContent = error.message || "The Active Directory group picker could not be opened.";
    }
  };
  $("select-administrator-ous").addEventListener("click", openOuPicker);
  $("select-administrator-directory-groups").addEventListener("click", openDirectoryGroupPicker);

  $("domain-user-search").addEventListener("click", async () => {
    const box = $("domain-user-results");
    const search = String(form.elements.domain_search.value || "").trim();
    if (search.length < 2) {
      box.className = "result-box status warn";
      box.textContent = "Enter at least two characters.";
      return;
    }
    box.className = "result-box status";
    box.textContent = "Searching Active Directory...";
    try {
      const response = await api(`/v1/directory/users?search=${encodeURIComponent(search)}&limit=25`);
      const users = response.items || [];
      box.innerHTML = users.length ? users.map((user, index) => `<button type="button" class="list-choice" data-domain-user="${index}" ${user.enabled ? "" : "disabled"}><strong>${escapeHtml(user.display_name)}</strong><span>${escapeHtml(user.user_principal_name || user.username)}${user.enabled ? "" : " — disabled in AD"}</span></button>`).join("") : '<span class="hint">No matching domain users found.</span>';
      box.querySelectorAll("[data-domain-user]").forEach((button) => button.addEventListener("click", () => {
        const user = users[Number(button.dataset.domainUser)];
        form.elements.principal_subject.value = user.subject;
        form.elements.username.value = user.username;
        form.elements.display_name.value = user.display_name;
        $("selected-domain-user").textContent = `Selected: ${user.display_name} (${user.user_principal_name || user.username})`;
        preview();
      }));
    } catch (error) {
      box.className = "result-box status bad";
      box.textContent = error.message || "Active Directory user search failed.";
    }
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!preview()) return;
    const data = new FormData(form);
    const editingSubject = form.dataset.subject;
    const roles = selectedRoles();
    const payload = {
      display_name: String(data.get("display_name") || "").trim(),
      roles,
      enabled: Boolean(data.get("enabled")),
      justification: String(data.get("justification") || "").trim(),
    };
    if (data.get("password")) payload.password = String(data.get("password"));
    submit.disabled = true;
    try {
      let administrator;
      if (editingSubject) {
        administrator = await api(`/v1/auth/administrators/${encodeURIComponent(editingSubject)}`, { method: "PUT", body: JSON.stringify(payload) });
      } else {
        administrator = await api("/v1/auth/administrators", {
          method: "POST",
          body: JSON.stringify({
            ...payload,
            identity_type: String(data.get("identity_type")),
            username: String(data.get("username") || "").trim(),
            principal_subject: data.get("identity_type") === "active-directory" ? String(data.get("principal_subject") || "") : null,
            password: data.get("identity_type") === "local" ? String(data.get("password") || "") : null,
          }),
        });
      }
      const scopes = (state.last.adminScopes || []).filter((scope) => scope.principal_subject === administrator.subject);
      if (form.elements.scope_mode.value === "selected") {
        const scopePayload = { principal_subject: administrator.subject, name: `${administrator.display_name} computer scope`, ...selectedScopePayload(), enabled: true };
        if (scopes.length) {
          await api(`/v1/admin/scopes/${scopes[0].id}`, { method: "PUT", body: JSON.stringify(scopePayload) });
          for (const extra of scopes.slice(1)) await api(`/v1/admin/scopes/${extra.id}`, { method: "DELETE" });
        } else {
          await api("/v1/admin/scopes", { method: "POST", body: JSON.stringify(scopePayload) });
        }
      } else {
        for (const scope of scopes) await api(`/v1/admin/scopes/${scope.id}`, { method: "DELETE" });
      }
      result.className = "status ok";
      result.textContent = editingSubject ? "Administrator access updated. Existing application sessions were revoked." : "Administrator created and ready to sign in.";
      await renderAdministration({ section: "users" });
    } catch (error) {
      result.className = "status bad";
      result.textContent = error.message || "Administrator access could not be saved.";
      preview();
    }
  });

  view.querySelectorAll("[data-edit-administrator]").forEach((button) => button.addEventListener("click", () => {
    const item = (state.last.administrators || []).find((admin) => admin.subject === button.dataset.editAdministrator);
    if (!item) return;
    form.dataset.subject = item.subject;
    identity.value = item.identity_type;
    identity.disabled = true;
    form.elements.username.value = item.username;
    form.elements.display_name.value = item.display_name;
    form.elements.principal_subject.value = item.subject;
    Array.from(form.elements.roles.options).forEach((option) => { option.selected = (item.roles || []).includes(option.value); });
    form.elements.enabled.checked = item.enabled !== false;
    const scopes = (state.last.adminScopes || []).filter((scope) => scope.principal_subject === item.subject);
    form.elements.scope_mode.value = scopes.length ? "selected" : "global";
    form.elements.ou_dns.value = [...new Set(scopes.flatMap((scope) => scope.ou_dns || []))].join("\n");
    form.elements.directory_groups.value = [...new Set(scopes.flatMap((scope) => scope.directory_groups || []))].join("\n");
    const groupIds = new Set(scopes.flatMap((scope) => scope.wsus_group_ids || []).map(String));
    Array.from(form.elements.wsus_group_ids.options).forEach((option) => { option.selected = groupIds.has(option.value); });
    if (item.identity_type === "active-directory") $("selected-domain-user").textContent = `Selected: ${item.display_name} (${item.username})`;
    $("administrator-form-title").textContent = "Edit Administrator";
    submit.textContent = "Apply Access Changes";
    $("administrator-cancel").hidden = false;
    refreshVisibility();
    preview();
    form.scrollIntoView({ behavior: "smooth", block: "start" });
  }));
  reset();
}

function inlineBadges(items) {
  const values = Array.isArray(items) ? items : [];
  if (!values.length) return '<span class="muted">none</span>';
  return `<span class="inline-list plain-values">${values.map((item) => `<span>${escapeHtml(item)}</span>`).join("")}</span>`;
}

function adminScopePayload(form) {
  const data = new FormData(form);
  return {
    principal_subject: String(data.get("principal_subject") || "").trim(),
    name: String(data.get("name") || "").trim(),
    ou_dns: distinguishedNamesFromText(data.get("ou_dns")),
    directory_groups: distinguishedNamesFromText(data.get("directory_groups")),
    wsus_group_ids: Array.from(form.elements.wsus_group_ids.selectedOptions).map((item) => Number(item.value)),
    enabled: Boolean(data.get("enabled")),
  };
}

function bindAdminScopeForm() {
  const form = $("admin-scope-form");
  const preview = $("scope-preview");
  if (!form || !preview) return;
  const renderPreview = () => {
    const payload = adminScopePayload(form);
    const totalScopes = payload.ou_dns.length + payload.directory_groups.length + payload.wsus_group_ids.length;
    const valid = Boolean(payload.principal_subject && payload.name && totalScopes);
    preview.className = `status ${valid ? "ok" : totalScopes || payload.principal_subject || payload.name ? "warn" : ""}`;
    preview.innerHTML = `<strong>Effective access summary</strong><dl class="deployment-summary"><dt>Administrator</dt><dd>${escapeHtml(payload.principal_subject || "Required")}</dd><dt>OU scopes</dt><dd>${payload.ou_dns.length}</dd><dt>AD groups</dt><dd>${payload.directory_groups.length}</dd><dt>WSUS groups</dt><dd>${payload.wsus_group_ids.length}</dd><dt>Status</dt><dd>${payload.enabled ? "Enabled" : "Disabled"}</dd></dl>${totalScopes ? "" : '<p>Select at least one OU, AD security group, or WSUS computer group.</p>'}`;
    return valid;
  };
  form.querySelectorAll("input, textarea, select").forEach((control) => control.addEventListener("input", renderPreview));
  $("scope-preview-button").addEventListener("click", renderPreview);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const payload = adminScopePayload(form);
    if (!renderPreview()) return;
    try {
      const scopeId = form.dataset.scopeId;
      await api(scopeId ? `/v1/admin/scopes/${scopeId}` : "/v1/admin/scopes", { method: scopeId ? "PUT" : "POST", body: JSON.stringify(payload) });
      preview.className = "status ok";
      preview.textContent = scopeId ? "Scope assignment updated." : "Scope assignment saved.";
      await renderAdministration({ section: "scopes" });
    } catch (error) {
      preview.className = "status bad";
      preview.textContent = error.message || "The scope assignment could not be saved.";
    }
  });
  $("scope-cancel-edit").addEventListener("click", () => {
    form.reset();
    form.elements.enabled.checked = true;
    delete form.dataset.scopeId;
    $("scope-form-title").textContent = "Add Scope Assignment";
    form.querySelector('button[type="submit"]').textContent = "Save Assignment";
    $("scope-cancel-edit").hidden = true;
    renderPreview();
  });
  renderPreview();
}

function bindAdminScopeActions() {
  view.querySelectorAll("[data-edit-scope]").forEach((button) => {
    button.addEventListener("click", () => {
      const item = (state.last.adminScopes || []).find((scope) => String(scope.id) === String(button.dataset.editScope));
      const form = $("admin-scope-form");
      if (!item || !form) return;
      form.dataset.scopeId = item.id;
      form.elements.principal_subject.value = item.principal_subject || "";
      form.elements.name.value = item.name || "";
      form.elements.ou_dns.value = (item.ou_dns || []).join("\n");
      form.elements.directory_groups.value = (item.directory_groups || []).join("\n");
      Array.from(form.elements.wsus_group_ids.options).forEach((option) => { option.selected = (item.wsus_group_ids || []).map(String).includes(option.value); });
      form.elements.enabled.checked = item.enabled !== false;
      $("scope-form-title").textContent = "Edit Scope Assignment";
      form.querySelector('button[type="submit"]').textContent = "Apply";
      $("scope-cancel-edit").hidden = false;
      $("scope-preview-button").click();
      form.elements.name.focus();
    });
  });
  view.querySelectorAll("[data-delete-scope]").forEach((button) => {
    button.addEventListener("click", async () => {
      const item = (state.last.adminScopes || []).find((scope) => String(scope.id) === String(button.dataset.deleteScope));
      const response = await openDialog({
        title: "Remove Scope Assignment",
        message: `Remove ${item?.name || "this scope assignment"}? The administrator may lose access to computers in this scope.`,
        confirmLabel: "Remove",
        fields: '<label class="form-row">Justification <textarea name="justification" required placeholder="Required for audit"></textarea></label>',
      });
      if (!String(response?.justification || "").trim()) return;
      await api(`/v1/admin/scopes/${button.dataset.deleteScope}`, { method: "DELETE" });
      renderAdministration({ section: "scopes" });
    });
  });
}

function apiTokenTable(items) {
  return table([
    { label: "Name", value: (r) => r.name },
    { label: "Subject", value: (r) => r.subject },
    { label: "Roles", value: (r) => r.roles },
    { label: "Scopes", value: (r) => r.scopes },
    { label: "Expires", value: (r) => r.expires_at || "Never" },
    { label: "Last Used", value: (r) => r.last_used_at || "Never" },
    { label: "State", html: (r) => compactStatus(r.revoked_at ? "Revoked" : "Active", r.revoked_at ? "" : "ok") },
    { label: "Actions", html: (r) => r.revoked_at ? "" : `<button type="button" data-revoke-token="${escapeHtml(r.token_id)}">Revoke</button>` },
  ], items || []);
}

function bindApiTokenActions() {
  const form = $("api-token-form");
  const resultBox = $("api-token-result");
  if (form) {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const data = new FormData(form);
      const expiresAt = String(data.get("expires_at") || "");
      const payload = {
        name: String(data.get("name") || "").trim(),
        subject: String(data.get("subject") || "").trim() || null,
        roles: Array.from(form.elements.roles.selectedOptions).map((item) => item.value),
        scopes: listFromText(data.get("scopes")),
        justification: String(data.get("justification") || "").trim(),
      };
      if (expiresAt) payload.expires_at = new Date(expiresAt).toISOString();
      const result = await api("/v1/auth/tokens", { method: "POST", body: JSON.stringify(payload) });
      resultBox.className = "status result-box ok";
      resultBox.innerHTML = `<strong>Token created</strong><p>Copy this secret now. It will not be shown again.</p><pre class="json">${escapeHtml(result.token || "")}</pre>`;
      form.reset();
    });
  }
  view.querySelectorAll("[data-revoke-token]").forEach((button) => {
    button.addEventListener("click", async () => {
      const response = await openDialog({
        title: "Revoke API Token",
        message: "Revoking a token immediately prevents future API use with that secret. This action is audited.",
        confirmLabel: "Revoke",
        fields: '<label class="form-row">Reason <textarea name="reason" required placeholder="Required for audit"></textarea></label>',
      });
      const reason = String(response?.reason || "").trim();
      if (!reason) return;
      await api(`/v1/auth/tokens/${button.dataset.revokeToken}`, { method: "DELETE", body: JSON.stringify({ reason }) });
      renderAdministration({ section: "tokens" });
    });
  });
}

function jobDuration(job) {
  const start = Date.parse(job.started_at || job.created_at || "");
  const end = Date.parse(job.completed_at || "");
  if (!Number.isFinite(start)) return "No Status";
  const seconds = Math.max(0, Math.floor(((Number.isFinite(end) ? end : Date.now()) - start) / 1000));
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const remainder = seconds % 60;
  if (hours) return `${hours}h ${minutes}m`;
  if (minutes) return `${minutes}m ${remainder}s`;
  return `${remainder}s`;
}

function jobRelatedObject(job) {
  return job.object_id || job.related_object || job.metadata?.object_id || job.metadata?.plan_id || job.metadata?.update_id || job.metadata?.group_id || "No Status";
}

async function renderAdvancedDiagnostics() {
  const [protocol, captures, config, capabilities, clientTraffic, adminTraffic, visitorTraffic, systemTraffic] = await Promise.all([
    api("/v1/protocol/status"),
    api("/v1/captures?limit=50"),
    api("/v1/config"),
    api("/v1/capabilities"),
    api("/v1/traffic/client?page_size=50"),
    api("/v1/traffic/administrative?page_size=50"),
    api("/v1/traffic/visitors?page_size=50"),
    api("/v1/traffic/system?page_size=50"),
  ]);
  const trafficTable = (items) => table([
    { label: "Time", value: (r) => r.created_at },
    { label: "Source", value: (r) => r.client_address },
    { label: "Method", value: (r) => r.method },
    { label: "Path", value: (r) => r.path },
    { label: "Status", html: (r) => badge(r.status) },
    { label: "Actor", value: (r) => r.actor || "Unauthenticated" },
  ], items || []);
  view.innerHTML = `
    ${pageHeader("Advanced Diagnostics", "Low-level protocol, capture, and internal diagnostic views for administrators.", '<div class="command-bar"><a href="/ui/administration">Administration</a><a href="/ui/troubleshooting">Troubleshooting</a></div>')}
    <section class="split">
      <div class="panel"><h3>Protocol Operations</h3>${table([
        { label: "Operation", value: (r) => r.operation },
        { label: "Endpoint", value: (r) => r.endpoint },
        { label: "Discovery", html: (r) => badge(r.discovery_state) },
        { label: "Implementation", html: (r) => badge(r.implementation_state) },
        { label: "Validation", value: (r) => r.validation_state },
      ], protocol.operations || [])}</div>
      <div class="panel"><h3>Protocol Captures</h3>${table([
        { label: "ID", value: (r) => r.id },
        { label: "Created", value: (r) => r.created_at },
        { label: "Path", value: (r) => r.path },
        { label: "Status", html: (r) => badge(r.status) },
      ], captures)}</div>
    </section>
    <section class="split">
      <div class="panel"><div class="panel-title"><h3>Windows Client Traffic</h3><span class="hint">${clientTraffic.total} recorded connections</span></div>${trafficTable(clientTraffic.items)}</div>
      <div class="panel"><div class="panel-title"><h3>Administrative Traffic</h3><span class="hint">${adminTraffic.total} recorded connections</span></div>${trafficTable(adminTraffic.items)}</div>
    </section>
    <section class="split">
      <div class="panel"><div class="panel-title"><h3>Visitor Traffic</h3><span class="hint">${visitorTraffic.total} recorded connections</span></div>${trafficTable(visitorTraffic.items)}</div>
      <div class="panel"><div class="panel-title"><h3>System And Health Traffic</h3><span class="hint">${systemTraffic.total} recorded connections</span></div>${trafficTable(systemTraffic.items)}</div>
    </section>
    <section class="panel"><h3>Internal Diagnostics</h3><pre class="json">${escapeHtml(JSON.stringify({ config, capabilities }, null, 2))}</pre></section>
  `;
}

async function renderJobs(params = {}) {
  const query = { page: params.page || 1, page_size: params.page_size || 50, sort: params.sort || "created_at", order: params.order || "desc" };
  if (params.q) query.q = params.q;
  if (params.state) query.state = params.state;
  if (params.job_type) query.job_type = params.job_type;
  if (params.actor) query.actor = params.actor;
  const jobs = await api(`/v1/jobs?${qs(query)}`);
  const items = jobs.items || [];
  const runningCount = items.filter((job) => ["queued", "running"].includes(String(job.state || "").toLowerCase())).length;
  const failedCount = items.filter((job) => String(job.state || "").toLowerCase().includes("failed")).length;
  setBackgroundActivity(items);
  view.innerHTML = `
    ${pageHeader("Background Jobs", "Track long-running operations such as approvals, synchronization, content verification, imports, and onboarding.", '<div class="command-bar"><button type="button" id="jobs-refresh">Refresh</button><a href="/ui/synchronizations">Synchronizations</a><a href="/ui/troubleshooting">Troubleshooting</a></div>')}
    <dl class="summary-strip">
      <div><dt>Total jobs</dt><dd>${escapeHtml(text(jobs.total ?? items.length))}</dd></div>
      <div><dt>Queued or running</dt><dd>${runningCount}</dd></div>
      <div><dt>Failed on page</dt><dd>${failedCount}</dd></div>
      <div><dt>Page size</dt><dd>${escapeHtml(text(jobs.page_size || query.page_size))}</dd></div>
    </dl>
    <section class="panel">
      <form id="jobs-filter" class="toolbar">
        <input type="search" name="q" placeholder="Search jobs" value="${escapeHtml(query.q || "")}">
        <select name="state">
          <option value="">All states</option>
          ${["queued", "running", "completed", "failed", "cancelled"].map((state) => `<option value="${state}" ${query.state === state ? "selected" : ""}>${state}</option>`).join("")}
        </select>
        <select name="job_type">
          <option value="">All job types</option>
          ${Array.from(new Set(items.map((job) => job.job_type).filter(Boolean))).sort().map((type) => `<option value="${escapeHtml(type)}" ${query.job_type === type ? "selected" : ""}>${escapeHtml(type)}</option>`).join("")}
        </select>
        <input name="actor" placeholder="Requested by" value="${escapeHtml(query.actor || "")}">
        <button type="submit">Apply Filters</button>
        <button type="button" id="jobs-clear">Clear</button>
      </form>
      ${table([
      { label: "ID", sort: "id", value: (r) => r.id },
      { label: "Type", sort: "job_type", value: (r) => r.job_type },
      { label: "State", sort: "state", html: (r) => deploymentStateIndicator(r.state) },
      { label: "Progress", value: (r) => `${r.progress_current || 0}/${r.progress_total || 0}` },
      { label: "Requested By", sort: "actor", value: (r) => r.actor },
      { label: "Created", sort: "created_at", value: (r) => r.created_at },
      { label: "Started", sort: "started_at", value: (r) => r.started_at },
      { label: "Completed", sort: "completed_at", value: (r) => r.completed_at },
      { label: "Duration", value: (r) => jobDuration(r) },
      { label: "Related Object", value: (r) => jobRelatedObject(r) },
      { label: "Result / Error", value: (r) => r.error_text || r.error || r.result?.message || r.result?.state || "No error reported" },
    ], items, { href: (r) => `/ui/jobs/${r.id}`, sort: query.sort, order: query.order })}${paginationControls(jobs, "jobs")}</section>
  `;
  $("jobs-refresh").addEventListener("click", () => renderJobs(query));
  $("jobs-clear").addEventListener("click", () => renderJobs({ page: 1 }));
  $("jobs-filter").addEventListener("submit", (event) => {
    event.preventDefault();
    renderJobs({ ...query, ...Object.fromEntries(new FormData(event.target).entries()), page: 1 });
  });
  bindPagination("jobs", renderJobs, query);
  bindTableSort(renderJobs, query);
  bindClickableRows();
}

async function renderJobDetail() {
  const id = window.location.pathname.split("/").pop();
  const job = await api(`/v1/jobs/${id}`);
  view.innerHTML = `
    ${pageHeader(`Job ${id}`, "Background job status, progress, result, and error state.", '<div class="command-bar"><a href="/ui/jobs">Back to Jobs</a><button type="button" id="job-refresh">Refresh</button><a href="/ui/troubleshooting">Troubleshooting</a><a href="/ui/administration">Audit Log</a></div>')}
    <dl class="summary-strip">
      <div><dt>Type</dt><dd>${escapeHtml(text(job.job_type))}</dd></div>
      <div><dt>State</dt><dd>${deploymentStateIndicator(job.state)}</dd></div>
      <div><dt>Progress</dt><dd>${escapeHtml(`${job.progress_current || 0}/${job.progress_total || 0}`)}</dd></div>
      <div><dt>Duration</dt><dd>${escapeHtml(jobDuration(job))}</dd></div>
      <div><dt>Requested by</dt><dd>${escapeHtml(text(job.actor || "No Status"))}</dd></div>
    </dl>
    <section class="split">
      <div class="panel">
        <h3>Job Details</h3>
        <div class="definition-list">
          <div><span>Started</span><strong>${escapeHtml(job.started_at || "No Status")}</strong></div>
          <div><span>Completed</span><strong>${escapeHtml(job.completed_at || "No Status")}</strong></div>
          <div><span>Progress</span><strong>${escapeHtml(`${job.progress_current || 0}/${job.progress_total || 0}`)}</strong></div>
          <div><span>Related Object</span><strong>${escapeHtml(jobRelatedObject(job))}</strong></div>
          <div><span>Correlation ID</span><strong>${escapeHtml(job.correlation_id || "No Status")}</strong></div>
        </div>
      </div>
      <div class="panel">
        <h3>Result</h3>
        ${job.error_text || job.error ? `<div class="status bad">${escapeHtml(job.error_text || job.error)}</div>` : `<p class="hint">No error reported.</p>`}
        ${job.result ? `<dl class="definition-list"><div><span>Outcome</span><strong>${escapeHtml(text(job.result.state || job.result.status || job.state))}</strong></div><div><span>Message</span><strong>${escapeHtml(text(job.result.message || job.result.summary || "No Status"))}</strong></div></dl><details><summary>Advanced result data</summary><pre class="json">${escapeHtml(JSON.stringify(job.result, null, 2))}</pre></details>` : ""}
        ${auditMetadataBlock({ actor: job.actor, justification: job.justification || job.metadata?.justification, correlationId: job.correlation_id, recordedAt: job.created_at })}
      </div>
    </section>
  `;
  $("job-refresh").addEventListener("click", renderJobDetail);
}

async function renderProtocol() {
  const protocol = await api("/v1/protocol/status");
  view.innerHTML = `
    ${pageHeader("Advanced Diagnostics", "Low-level update services protocol status for administrators.")}
    <section class="panel">${table([
      { label: "Operation", value: (r) => r.operation },
      { label: "Endpoint", value: (r) => r.endpoint },
      { label: "Discovery", html: (r) => badge(r.discovery_state) },
      { label: "Implementation", html: (r) => badge(r.implementation_state) },
      { label: "Validation", value: (r) => r.validation_state },
      { label: "Confidence", html: (r) => badge(r.confidence) },
    ], protocol.operations || [])}</section>
  `;
}

async function renderCaptures() {
  const captures = await api("/v1/captures?limit=100");
  view.innerHTML = `
    ${pageHeader("Protocol Captures", "Low-level protocol and content exchanges for advanced troubleshooting.")}
    <section class="panel">${table([
      { label: "ID", value: (r) => r.id },
      { label: "Created", value: (r) => r.created_at },
      { label: "Path", value: (r) => r.path },
      { label: "Operation", value: (r) => r.soap_action },
      { label: "Status", html: (r) => badge(r.status) },
      { label: "Request Bytes", value: (r) => r.request_bytes },
      { label: "Correlation ID", value: (r) => r.correlation_id },
    ], captures)}</section>
  `;
}

async function renderAudit(params = {}) {
  const query = { limit: params.limit || 100 };
  for (const key of ["action", "outcome", "actor", "object_type", "object_id", "correlation_id", "client_address"]) {
    if (params[key]) query[key] = params[key];
  }
  const [audit, integrity] = await Promise.all([
    api(`/v1/audit?${qs(query)}`),
    optionalApi("/v1/audit/integrity", { valid: false, error: "Integrity status unavailable" }),
  ]);
  const rows = Array.isArray(audit) ? audit : (audit.items || []);
  state.last.auditRows = rows;
  view.innerHTML = `
    ${pageHeader("Audit Log", "Review administrative actions, authorization outcomes, object changes, and audit-chain integrity.", '<div class="command-bar"><button type="button" id="audit-refresh">Refresh</button><button type="button" id="audit-export-csv">Export CSV</button><button type="button" id="audit-export-json">Export JSON</button><a href="/ui/administration">Administration</a></div>')}
    <dl class="summary-strip"><div><dt>Visible Events</dt><dd>${rows.length}</dd></div><div><dt>Integrity</dt><dd>${compactStatus(integrity.valid ? "Valid" : "Attention Required", integrity.valid ? "ok" : "bad")}</dd></div><div><dt>Chain Head</dt><dd>${escapeHtml(text(integrity.head_hash || integrity.latest_hash || "No Status"))}</dd></div><div><dt>Limit</dt><dd>${escapeHtml(text(query.limit))}</dd></div></dl>
    <section class="panel">
      <form id="audit-filter" class="toolbar">
        <input name="action" placeholder="Action" value="${escapeHtml(query.action || "")}">
        <select name="outcome">
          <option value="">All outcomes</option>
          ${["allowed", "denied", "completed", "accepted", "failed"].map((outcome) => `<option value="${outcome}" ${query.outcome === outcome ? "selected" : ""}>${outcome}</option>`).join("")}
        </select>
        <input name="actor" placeholder="Actor" value="${escapeHtml(query.actor || "")}">
        <input name="object_type" placeholder="Object type" value="${escapeHtml(query.object_type || "")}">
        <input name="object_id" placeholder="Object ID" value="${escapeHtml(query.object_id || "")}">
        <input name="correlation_id" placeholder="Correlation ID" value="${escapeHtml(query.correlation_id || "")}">
        <button type="submit">Apply Filters</button>
        <button type="button" id="audit-clear">Clear</button>
      </form>
      ${integrity.valid ? "" : `<div class="status bad"><strong>Audit integrity needs attention</strong><p>${escapeHtml(integrity.error || integrity.reason || "The backend did not report a valid audit chain.")}</p></div>`}
      ${table([
        { label: "ID", value: (r) => r.id },
        { label: "Created", value: (r) => r.created_at || r.timestamp },
        { label: "Action", value: (r) => r.action },
        { label: "Outcome", html: (r) => badge(r.outcome || "No Status") },
        { label: "Actor", value: (r) => r.actor },
        { label: "Object", value: (r) => [r.object_type, r.object_id].filter(Boolean).join(" ") },
        { label: "Client", value: (r) => r.client_address },
        { label: "Correlation ID", value: (r) => r.correlation_id },
        { label: "Justification", value: (r) => r.justification || "" },
      ], rows)}
    </section>
  `;
  $("audit-refresh").addEventListener("click", () => renderAudit(params));
  $("audit-clear").addEventListener("click", () => renderAudit({}));
  $("audit-filter").addEventListener("submit", (event) => {
    event.preventDefault();
    renderAudit(Object.fromEntries(new FormData(event.target).entries()));
  });
  $("audit-export-csv").addEventListener("click", () => downloadText("audit-log.csv", rowsToCsv(state.last.auditRows || []), "text/csv"));
  $("audit-export-json").addEventListener("click", () => downloadText("audit-log.json", JSON.stringify(state.last.auditRows || [], null, 2), "application/json"));
}

async function renderSystem() {
  const [health, ready, version, config, capabilities, sync, plugins] = await Promise.all([
    api("/v1/health"),
    api("/v1/ready"),
    api("/v1/version"),
    api("/v1/config"),
    api("/v1/capabilities"),
    api("/v1/synchronization/status"),
    api("/v1/plugins"),
  ]);
  view.innerHTML = `
    ${pageHeader("Server Health", "Service health, redacted configuration, component state, and synchronization status.")}
    <dl class="summary-strip"><div><dt>Version</dt><dd>${escapeHtml(text(version.version || "unknown"))}</dd></div><div><dt>Ready</dt><dd>${compactStatus(ready.ready ? "Ready" : "Not Ready", ready.ready ? "ok" : "bad")}</dd></div><div><dt>Components</dt><dd>${escapeHtml(text(plugins.length))}</dd></div><div><dt>Synchronization</dt><dd>${compactStatus(sync.enabled ? "Enabled" : "Disabled", sync.enabled ? "ok" : "warn")}</dd></div></dl>
    <section class="panel"><pre class="json">${escapeHtml(JSON.stringify({ health, ready, version, config, capabilities, synchronization: sync, plugins }, null, 2))}</pre></section>
  `;
}

async function bootstrapLocalToken() {
  showPageLoading();
  try {
    const setup = await refreshInitialSetupState();
    if (setup.required) {
      state.token = "";
      tokenInput.value = "";
      sessionStorage.removeItem("wsusResearchAdminToken");
      localStorage.removeItem("wsusResearchAdminToken");
      rememberToken.checked = false;
      updateConnectionState("bad");
      setStatus(
        setup.available
          ? "Complete first-run administrator setup."
          : "Configure a one-time initial administrator setup token on the server."
      );
      renderCurrent();
      return;
    }
    if (state.token) {
      renderCurrent();
      return;
    }
    setStatus(canBootstrapLocal() ? "Linking local UI session..." : "Checking whether this browser can use local bootstrap...");
    const linked = await refreshLocalToken();
    if (!linked) throw new Error("bootstrap token unavailable");
    renderCurrent();
  } catch (error) {
    const remoteHelp = canBootstrapLocal()
      ? "Open https://127.0.0.1:8443/ui/ on the server, or paste the admin bearer token manually."
      : "Run .\\scripts\\show-current-admin-token.ps1 on the server and paste the returned token.";
    setStatus(`Token link failed: ${error.message}. ${remoteHelp}`, "bad");
    renderCurrent();
  }
}

bootstrapLocalToken();
"""
    return Response(
        body=body.encode("utf-8"),
        headers={
            "Content-Type": "application/javascript; charset=utf-8",
            "Cache-Control": "no-store",
        },
    )
