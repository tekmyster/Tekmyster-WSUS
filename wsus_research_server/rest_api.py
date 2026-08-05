from __future__ import annotations

import hashlib
import hmac
import json
import shutil
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from pydantic import ValidationError

from . import __version__
from .auth import (
    ROLE_DESCRIPTIONS,
    ROLE_PERMISSIONS,
    AuthenticationError,
    permission_for_request,
)
from .autonomous_sync import (
    AutonomousSynchronizationProvider,
    SynchronizationBusyError,
)
from .capture_bundle import (
    BundleValidationError,
    export_capture_bundle,
    export_session_bundle,
    manifest_sha256,
    strict_replay,
    strict_replay_session,
    validate_capture_bundle,
)
from .config import _validate
from .directory import DirectoryError
from .directory_config import save_directory_config
from .group_policy_providers import GroupPolicyProviderError
from .http_types import RequestContext, Response
from .normalization import compare_exchanges, normalize_payload
from .replay import run_replay_scenario
from .report_scheduler import ReportScheduler
from .reporting import ReportGenerationError, generate_compliance_export
from .schemas import (
    AdministratorCreate,
    AdministratorUpdate,
    AdminScopeCreate,
    AdminScopeUpdate,
    ApiTokenCreate,
    ApiTokenRevoke,
    ApprovalPromotionRequest,
    ApprovalSecondApproval,
    ApprovalTemplateCreate,
    ApprovalTemplateUpdate,
    ApprovalUndoRequest,
    ApprovalWrite,
    AutomaticApprovalRuleWrite,
    ClientGroupAssignment,
    ClientPolicyObservationImport,
    ClientTagWrite,
    ComplianceExceptionCreate,
    ComplianceExceptionRevoke,
    ComplianceSnapshotCreate,
    ContentDownloadJobRequest,
    DeploymentActionRequest,
    DirectDeploymentRequest,
    DirectoryLogin,
    DirectorySettingsWrite,
    DownloadSelectionRequest,
    EvidenceCreate,
    ExperimentCancel,
    ExperimentRecord,
    GlobalUpdateStateRequest,
    GroupPolicyChangePlan,
    GroupPolicyInventoryImport,
    GroupPolicyRollbackRequest,
    HostIdentityAction,
    HostUpdateStateWrite,
    InitialAdministratorSetup,
    LocalLogin,
    ManagementApprovalRequest,
    ManagementGroupCreate,
    ManagementGroupMembers,
    MetadataCreate,
    OnboardingRequest,
    RemediationCreate,
    RemediationDiscoveryRequest,
    RemediationUpdate,
    ReplayRunCancel,
    ReplayRunRequest,
    ReplayScenarioCreate,
    ReportExportCreate,
    ReportScheduleCreate,
    ReportScheduleUpdate,
    SavedViewCreate,
    SavedViewUpdate,
    SynchronizationCancelRequest,
    SyncOptionsSelection,
    SyncOptionsWrite,
    TestGroupWrite,
)
from .troubleshooting import build_troubleshooting_bundle

MAX_REPORT_EXPORT_BYTES = 64 * 1024 * 1024


def encode_json(payload: object, status: int = 200) -> Response:
    body = json.dumps(payload, indent=2, sort_keys=True, default=_json_error_value).encode("utf-8")
    return Response(
        status=status, body=body, headers={"Content-Type": "application/json; charset=utf-8"}
    )


def _json_error_value(value: object) -> str:
    if isinstance(value, Exception):
        return str(value)
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def register(registry) -> None:
    registry.add_plugin("admin_api", "Admin and debug REST API")
    registry.add_route("GET", "/health", health, "admin_api")
    registry.add_route("GET", "/api/v1/health", health, "admin_api")
    registry.add_route("GET", "/api/v1/ready", ready, "admin_api")
    registry.add_route("GET", "/api/v1/version", version, "admin_api")
    registry.add_route("GET", "/api/v1/config", config, "admin_api")
    registry.add_route("GET", "/api/v1/developer/routes", developer_routes, "admin_api")
    registry.add_route("GET", "/api/v1/developer/openapi", developer_openapi, "admin_api")
    registry.add_route("GET", "/api/v1/auth/me", auth_me, "admin_api")
    registry.add_route("GET", "/api/v1/auth/initial-setup", auth_initial_setup_status, "admin_api")
    registry.add_route("POST", "/api/v1/auth/initial-setup", auth_initial_setup, "admin_api")
    registry.add_route("POST", "/api/v1/auth/ad/login", auth_ad_login, "admin_api")
    registry.add_route("POST", "/api/v1/auth/local/login", auth_local_login, "admin_api")
    registry.add_route("GET", "/api/v1/auth/roles", auth_roles, "admin_api")
    registry.add_route("GET", "/api/v1/auth/administrators", auth_administrators, "admin_api")
    registry.add_route(
        "POST", "/api/v1/auth/administrators", auth_administrator_create, "admin_api"
    )
    registry.add_prefix_route(
        "PUT", "/api/v1/auth/administrators/", auth_administrator_update, "admin_api"
    )
    registry.add_route("GET", "/api/v1/auth/tokens", auth_tokens, "admin_api")
    registry.add_route("POST", "/api/v1/auth/tokens", auth_token_create, "admin_api")
    registry.add_prefix_route("DELETE", "/api/v1/auth/tokens/", auth_token_revoke, "admin_api")
    registry.add_route("GET", "/api/v1/logs", logs, "admin_api")
    registry.add_route("GET", "/api/v1/logs/errors", log_errors, "admin_api")
    registry.add_route("GET", "/api/v1/logs/warnings", log_warnings, "admin_api")
    registry.add_route("GET", "/api/v1/logs/exceptions", log_exceptions, "admin_api")
    registry.add_route("GET", "/api/v1/traffic/client", traffic_events, "admin_api")
    registry.add_route("GET", "/api/v1/traffic/administrative", traffic_events, "admin_api")
    registry.add_route("GET", "/api/v1/traffic/visitors", traffic_events, "admin_api")
    registry.add_route("GET", "/api/v1/traffic/system", traffic_events, "admin_api")
    registry.add_route("GET", "/api/v1/traffic/integrity", traffic_integrity, "admin_api")
    registry.add_route("GET", "/api/v1/captures", captures, "admin_api")
    registry.add_prefix_route("GET", "/api/v1/captures/", capture_detail, "admin_api")
    registry.add_route("GET", "/api/v1/captures/compare", capture_compare, "admin_api")
    registry.add_route("GET", "/api/v1/sessions", sessions, "admin_api")
    registry.add_prefix_route("GET", "/api/v1/sessions/", session_detail, "admin_api")
    registry.add_route("GET", "/api/v1/capture-bundles/export", bundle_export, "admin_api")
    registry.add_route("POST", "/api/v1/capture-bundles/validate", bundle_validate, "admin_api")
    registry.add_route("POST", "/api/v1/capture-bundles/import", bundle_import, "admin_api")
    registry.add_route("POST", "/api/v1/replay/strict", replay_strict, "admin_api")
    registry.add_route("POST", "/api/v1/replay/strict-session", replay_strict_session, "admin_api")
    registry.add_route("GET", "/api/v1/replay/scenarios", replay_scenarios, "admin_api")
    registry.add_route("POST", "/api/v1/replay/scenarios", replay_scenario_create, "admin_api")
    registry.add_prefix_route(
        "GET", "/api/v1/replay/scenarios/", replay_scenario_detail, "admin_api"
    )
    registry.add_prefix_route("POST", "/api/v1/replay/scenarios/", replay_scenario_run, "admin_api")
    registry.add_route("GET", "/api/v1/replay/runs", replay_runs, "admin_api")
    registry.add_prefix_route("GET", "/api/v1/replay/runs/", replay_run_detail, "admin_api")
    registry.add_prefix_route("POST", "/api/v1/replay/runs/", replay_run_cancel, "admin_api")
    registry.add_route("GET", "/api/v1/metadata", metadata_list, "admin_api")
    registry.add_route("POST", "/api/v1/metadata", metadata_create, "admin_api")
    registry.add_route("GET", "/api/v1/metadata/fixture", metadata_fixture_status, "admin_api")
    registry.add_route("GET", "/api/v1/metadata/export", metadata_export, "admin_api")
    registry.add_route("GET", "/api/v1/metadata/validate", metadata_validate, "admin_api")
    registry.add_route("GET", "/api/v1/sync/options", sync_options, "admin_api")
    registry.add_route("POST", "/api/v1/sync/options/preview", sync_options_preview, "admin_api")
    registry.add_route("PUT", "/api/v1/sync/options", sync_options_write, "admin_api")
    registry.add_route("GET", "/api/v1/update-categories", update_categories, "admin_api")
    registry.add_route("GET", "/api/v1/updates", update_list, "admin_api")
    registry.add_route("GET", "/api/v1/updates/compare", update_compare, "admin_api")
    registry.add_route(
        "POST",
        "/api/v1/updates/download-selection/preview",
        download_selection_preview,
        "admin_api",
    )
    registry.add_route(
        "POST", "/api/v1/updates/download-selection", download_selection_write, "admin_api"
    )
    registry.add_route("POST", "/api/v1/updates/decline", update_decline, "admin_api")
    registry.add_route("POST", "/api/v1/updates/reinstate", update_reinstate, "admin_api")
    registry.add_prefix_route("GET", "/api/v1/updates/", update_detail, "admin_api")
    registry.add_route("POST", "/api/v1/content/download-jobs", content_download_job, "admin_api")
    registry.add_route("GET", "/api/v1/content/status", content_status, "admin_api")
    registry.add_route(
        "GET", "/api/v1/content/approved-updates", approved_content_updates, "admin_api"
    )
    registry.add_route("GET", "/api/v1/approvals", approvals, "admin_api")
    registry.add_route("GET", "/api/v1/approvals/summary", approval_summary, "admin_api")
    registry.add_route("GET", "/api/v1/approval-templates", approval_templates, "admin_api")
    registry.add_route("POST", "/api/v1/approval-templates", approval_template_create, "admin_api")
    registry.add_prefix_route(
        "GET", "/api/v1/approval-templates/", approval_template_detail, "admin_api"
    )
    registry.add_prefix_route(
        "PUT", "/api/v1/approval-templates/", approval_template_update, "admin_api"
    )
    registry.add_prefix_route(
        "DELETE", "/api/v1/approval-templates/", approval_template_delete, "admin_api"
    )
    registry.add_route(
        "GET", "/api/v1/automatic-approval-rules", automatic_approval_rules, "admin_api"
    )
    registry.add_route(
        "POST", "/api/v1/automatic-approval-rules", automatic_approval_rule_create, "admin_api"
    )
    registry.add_prefix_route(
        "PUT", "/api/v1/automatic-approval-rules/", automatic_approval_rule_update, "admin_api"
    )
    registry.add_prefix_route(
        "DELETE", "/api/v1/automatic-approval-rules/", automatic_approval_rule_delete, "admin_api"
    )
    registry.add_route("GET", "/api/v1/approvals/conflicts", approval_conflicts, "admin_api")
    registry.add_route(
        "POST",
        "/api/v1/approvals/promotions/dry-run",
        approval_promotion_dry_run,
        "admin_api",
    )
    registry.add_route(
        "POST", "/api/v1/approvals/promotions", approval_promotion_write, "admin_api"
    )
    registry.add_route("POST", "/api/v1/approvals/undo/dry-run", approval_undo_dry_run, "admin_api")
    registry.add_route("POST", "/api/v1/approvals/undo", approval_undo_write, "admin_api")
    registry.add_route("POST", "/api/v1/approvals/dry-run", approval_dry_run, "admin_api")
    registry.add_route("POST", "/api/v1/approvals", approval_write, "admin_api")
    registry.add_prefix_route("POST", "/api/v1/approvals/", approval_second_approval, "admin_api")
    registry.add_route("GET", "/api/v1/approvals/history", approval_history, "admin_api")
    registry.add_route("GET", "/api/v1/clients", clients, "admin_api")
    registry.add_prefix_route("GET", "/api/v1/clients/", client_detail, "admin_api")
    registry.add_prefix_route("POST", "/api/v1/clients/", client_write, "admin_api")
    registry.add_route("GET", "/api/v1/test-groups", test_groups, "admin_api")
    registry.add_route("POST", "/api/v1/test-groups", test_group_write, "admin_api")
    registry.add_route("GET", "/api/v1/hosts", hosts, "admin_api")
    registry.add_route("POST", "/api/v1/hosts/identity-actions", host_identity_action, "admin_api")
    registry.add_prefix_route("GET", "/api/v1/hosts/", host_detail, "admin_api")
    registry.add_prefix_route("POST", "/api/v1/hosts/", host_write, "admin_api")
    registry.add_route("GET", "/api/v1/directory/status", directory_status, "admin_api")
    registry.add_route("GET", "/api/v1/directory/settings", directory_settings, "admin_api")
    registry.add_route("PUT", "/api/v1/directory/settings", directory_settings_write, "admin_api")
    registry.add_route("POST", "/api/v1/directory/sync", directory_sync, "admin_api")
    registry.add_route("GET", "/api/v1/directory/tree", directory_tree, "admin_api")
    registry.add_route("GET", "/api/v1/directory/tree/root", directory_tree_root, "admin_api")
    registry.add_route(
        "GET", "/api/v1/directory/tree/children", directory_tree_children, "admin_api"
    )
    registry.add_route("GET", "/api/v1/directory/search", directory_search, "admin_api")
    registry.add_route("GET", "/api/v1/directory/users", directory_users, "admin_api")
    registry.add_route("GET", "/api/v1/directory/groups", directory_groups, "admin_api")
    registry.add_route("GET", "/api/v1/directory/computers", directory_computers, "admin_api")
    registry.add_prefix_route(
        "GET", "/api/v1/directory/computers/", directory_computer_detail, "admin_api"
    )
    registry.add_route(
        "GET", "/api/v1/directory/non-domain-clients", directory_non_domain_clients, "admin_api"
    )
    registry.add_route(
        "POST", "/api/v1/directory/onboarding/dry-run", onboarding_dry_run, "admin_api"
    )
    registry.add_route("POST", "/api/v1/directory/onboarding", onboarding_create, "admin_api")
    registry.add_route(
        "GET", "/api/v1/deployment/task-templates", deployment_task_templates, "admin_api"
    )
    registry.add_prefix_route(
        "GET", "/api/v1/deployment/task-templates/", deployment_task_template_detail, "admin_api"
    )
    registry.add_route(
        "POST", "/api/v1/deployments/direct/dry-run", direct_deployment_dry_run, "admin_api"
    )
    registry.add_route("POST", "/api/v1/deployments/direct", direct_deployment_create, "admin_api")
    registry.add_prefix_route("GET", "/api/v1/deployments/", deployment_detail, "admin_api")
    registry.add_prefix_route("POST", "/api/v1/deployments/", deployment_action, "admin_api")
    registry.add_route("GET", "/api/v1/admin/scopes", admin_scopes, "admin_api")
    registry.add_route("POST", "/api/v1/admin/scopes", admin_scope_create, "admin_api")
    registry.add_prefix_route("PUT", "/api/v1/admin/scopes/", admin_scope_update, "admin_api")
    registry.add_prefix_route("DELETE", "/api/v1/admin/scopes/", admin_scope_delete, "admin_api")
    registry.add_route("GET", "/api/v1/groups", groups, "admin_api")
    registry.add_route("POST", "/api/v1/groups", group_create, "admin_api")
    registry.add_prefix_route("GET", "/api/v1/groups/", group_detail, "admin_api")
    registry.add_prefix_route("POST", "/api/v1/groups/", group_members_write, "admin_api")
    registry.add_prefix_route("DELETE", "/api/v1/groups/", group_member_delete, "admin_api")
    registry.add_route("GET", "/api/v1/compliance/summary", compliance_summary, "admin_api")
    registry.add_route("GET", "/api/v1/compliance/trends", compliance_trends, "admin_api")
    registry.add_route("GET", "/api/v1/compliance/exceptions", compliance_exceptions, "admin_api")
    registry.add_route(
        "POST", "/api/v1/compliance/exceptions", compliance_exception_create, "admin_api"
    )
    registry.add_prefix_route(
        "GET", "/api/v1/compliance/exceptions/", compliance_exception_detail, "admin_api"
    )
    registry.add_prefix_route(
        "POST", "/api/v1/compliance/exceptions/", compliance_exception_revoke, "admin_api"
    )
    registry.add_route("GET", "/api/v1/compliance/snapshots", compliance_snapshots, "admin_api")
    registry.add_route(
        "POST", "/api/v1/compliance/snapshots", compliance_snapshot_create, "admin_api"
    )
    registry.add_prefix_route(
        "GET", "/api/v1/compliance/snapshots/", compliance_snapshot_detail, "admin_api"
    )
    registry.add_route("GET", "/api/v1/saved-views", saved_views, "admin_api")
    registry.add_route("POST", "/api/v1/saved-views", saved_view_create, "admin_api")
    registry.add_prefix_route("PUT", "/api/v1/saved-views/", saved_view_update, "admin_api")
    registry.add_prefix_route("DELETE", "/api/v1/saved-views/", saved_view_delete, "admin_api")
    registry.add_route("GET", "/api/v1/jobs", jobs, "admin_api")
    registry.add_prefix_route("GET", "/api/v1/jobs/", job_detail, "admin_api")
    registry.add_route("GET", "/api/v1/remediations", remediations, "admin_api")
    registry.add_route("POST", "/api/v1/remediations", remediation_create, "admin_api")
    registry.add_route("POST", "/api/v1/remediations/discover", remediation_discover, "admin_api")
    registry.add_prefix_route("GET", "/api/v1/remediations/", remediation_detail, "admin_api")
    registry.add_prefix_route("PUT", "/api/v1/remediations/", remediation_update, "admin_api")
    registry.add_route("GET", "/api/v1/reports", reports, "admin_api")
    registry.add_route("GET", "/api/v1/reports/schedules", report_schedules, "admin_api")
    registry.add_route("POST", "/api/v1/reports/schedules", report_schedule_create, "admin_api")
    registry.add_prefix_route(
        "GET", "/api/v1/reports/schedules/", report_schedule_detail, "admin_api"
    )
    registry.add_prefix_route(
        "PUT", "/api/v1/reports/schedules/", report_schedule_update, "admin_api"
    )
    registry.add_prefix_route(
        "DELETE", "/api/v1/reports/schedules/", report_schedule_delete, "admin_api"
    )
    registry.add_prefix_route(
        "POST", "/api/v1/reports/schedules/", report_schedule_run, "admin_api"
    )
    registry.add_route("GET", "/api/v1/reports/exports", report_exports, "admin_api")
    registry.add_route("POST", "/api/v1/reports/exports", report_export_create, "admin_api")
    registry.add_prefix_route("GET", "/api/v1/reports/exports/", report_export_detail, "admin_api")
    registry.add_route("GET", "/api/v1/experiments", experiments, "admin_api")
    registry.add_route("POST", "/api/v1/experiments", experiment_create, "admin_api")
    registry.add_prefix_route("GET", "/api/v1/experiments/", experiment_detail, "admin_api")
    registry.add_prefix_route("POST", "/api/v1/experiments/", experiment_cancel, "admin_api")
    registry.add_route("GET", "/api/v1/evidence", evidence, "admin_api")
    registry.add_route("POST", "/api/v1/evidence", evidence_create, "admin_api")
    registry.add_route("GET", "/api/v1/audit", audit_events, "admin_api")
    registry.add_route("GET", "/api/v1/audit/integrity", audit_integrity, "admin_api")
    registry.add_route("GET", "/api/v1/troubleshooting-bundle", troubleshooting_bundle, "admin_api")
    registry.add_route("GET", "/api/v1/synchronization/status", synchronization_status, "admin_api")
    registry.add_route("POST", "/api/v1/synchronization/run", synchronization_run, "admin_api")
    registry.add_prefix_route(
        "POST", "/api/v1/synchronization/jobs/", synchronization_job_cancel, "admin_api"
    )
    registry.add_route("GET", "/api/v1/synchronization/runs", synchronization_runs, "admin_api")
    registry.add_prefix_route(
        "GET", "/api/v1/synchronization/runs/", synchronization_run_detail, "admin_api"
    )
    registry.add_route(
        "GET", "/api/v1/synchronization/metadata", synchronization_metadata, "admin_api"
    )
    registry.add_route("GET", "/api/v1/group-policy/status", group_policy_status, "admin_api")
    registry.add_route("GET", "/api/v1/group-policy/changes", group_policy_changes, "admin_api")
    registry.add_prefix_route(
        "GET", "/api/v1/group-policy/changes/", group_policy_change_detail, "admin_api"
    )
    registry.add_route("GET", "/api/v1/group-policy/gpos", group_policy_collection, "admin_api")
    registry.add_route(
        "GET", "/api/v1/group-policy/computers", group_policy_collection, "admin_api"
    )
    registry.add_route("GET", "/api/v1/group-policy/links", group_policy_collection, "admin_api")
    registry.add_route("GET", "/api/v1/group-policy/settings", group_policy_collection, "admin_api")
    registry.add_route(
        "GET", "/api/v1/group-policy/effective-policy", group_policy_collection, "admin_api"
    )
    registry.add_route("GET", "/api/v1/group-policy/drift", group_policy_collection, "admin_api")
    registry.add_route("GET", "/api/v1/group-policy/imports", group_policy_collection, "admin_api")
    registry.add_route(
        "GET",
        "/api/v1/group-policy/client-observation-imports",
        group_policy_collection,
        "admin_api",
    )
    registry.add_route("POST", "/api/v1/group-policy/imports", group_policy_import, "admin_api")
    registry.add_route(
        "POST",
        "/api/v1/group-policy/client-observations",
        group_policy_client_observation,
        "admin_api",
    )
    registry.add_route(
        "POST", "/api/v1/group-policy/changes/dry-run", group_policy_change_dry_run, "admin_api"
    )
    registry.add_route(
        "POST", "/api/v1/group-policy/changes", group_policy_change_write, "admin_api"
    )
    registry.add_prefix_route(
        "POST", "/api/v1/group-policy/changes/", group_policy_change_rollback, "admin_api"
    )
    registry.add_route("GET", "/api/v1/plugins", plugins, "admin_api")
    registry.add_route("GET", "/api/v1/protocol/status", protocol_status, "admin_api")
    registry.add_route("GET", "/api/v1/capabilities", capabilities, "admin_api")
    registry.add_route("GET", "/api/v1/metrics/summary", metrics_summary, "admin_api")
    registry.add_route("GET", "/metrics", metrics, "admin_api")


def _limit(ctx: RequestContext) -> int:
    raw = ctx.query.get("limit", ["100"])[0]
    try:
        return int(raw)
    except ValueError:
        return 100


def _collection_query(
    ctx: RequestContext,
    *,
    allowed_sorts: set[str],
    allowed_filters: set[str],
    default_sort: str,
    default_order: str = "desc",
) -> tuple[dict | None, Response | None]:
    try:
        page = int(ctx.query.get("page", ["1"])[0])
        page_size = int(ctx.query.get("page_size", ctx.query.get("limit", ["50"]))[0])
    except ValueError:
        return None, encode_json({"error": "page and page_size must be integers"}, status=400)
    if page < 1:
        return None, encode_json({"error": "page must be at least 1"}, status=400)
    if page_size < 1 or page_size > 200:
        return None, encode_json({"error": "page_size must be between 1 and 200"}, status=400)
    search = ctx.query.get("q", ctx.query.get("search", [""]))[0].strip()
    if len(search) > 256:
        return None, encode_json({"error": "search must not exceed 256 characters"}, status=400)
    sort = ctx.query.get("sort", [default_sort])[0]
    if sort not in allowed_sorts:
        return None, encode_json(
            {"error": "unsupported sort field", "allowed": sorted(allowed_sorts)},
            status=400,
        )
    order = ctx.query.get("order", [default_order])[0].lower()
    if order not in {"asc", "desc"}:
        return None, encode_json({"error": "order must be asc or desc"}, status=400)
    reserved = {"page", "page_size", "limit", "q", "search", "sort", "order"}
    filters: dict[str, str] = {}
    for key, values in ctx.query.items():
        if key in reserved:
            continue
        if key not in allowed_filters:
            return None, encode_json(
                {"error": f"unsupported filter: {key}", "allowed": sorted(allowed_filters)},
                status=400,
            )
        filters[key] = values[0]
    return {
        "page": page,
        "page_size": page_size,
        "search": search,
        "sort": sort,
        "order": order,
        "filters": filters,
    }, None


def health(ctx: RequestContext) -> Response:
    try:
        store_health = {"available": True, **ctx.services.store.health()}
    except Exception as exc:
        store_health = {"available": False, "error_type": type(exc).__name__}
    return encode_json(
        {
            "ok": True,
            "service": "wsus-research-server",
            "settings": {
                "host": ctx.services.settings.host,
                "port": ctx.services.settings.port,
                "admin_host": ctx.services.settings.admin_host,
                "admin_port": ctx.services.settings.admin_port,
                "database_path": ctx.services.store.database_path,
                "content_dir": ctx.services.settings.content_dir,
                "log_raw_payloads": ctx.services.settings.log_raw_payloads,
                "tls_enabled": bool(
                    ctx.services.settings.tls_cert and ctx.services.settings.tls_key
                ),
                "metadata_fixture_enabled": ctx.services.catalog is not None,
            },
            "store": store_health,
        }
    )


def ready(ctx: RequestContext) -> Response:
    try:
        store_health = ctx.services.store.health()
    except Exception as exc:
        return encode_json({"ready": False, "reason": type(exc).__name__}, status=503)
    return encode_json(
        {
            "ready": True,
            "store": store_health,
            "fixture_loaded": ctx.services.catalog is not None,
        }
    )


def version(ctx: RequestContext) -> Response:
    return encode_json({"service": "wsus-research-server", "version": __version__})


def config(ctx: RequestContext) -> Response:
    settings = ctx.services.settings
    return encode_json(
        {
            "host": settings.host,
            "port": settings.port,
            "admin_host": settings.admin_host,
            "admin_port": settings.admin_port,
            "admin_authentication": "bearer-token-required",
            "deployment_mode": settings.deployment_mode,
            "auth_mode": settings.auth_mode,
            "directory": {
                "enabled": settings.directory_enabled,
                "url": settings.directory_url,
                "domain": settings.directory_domain,
                "base_dn": settings.directory_base_dn,
                "bind_identity_configured": bool(settings.directory_bind_dn),
                "bind_secret_configured": bool(settings.directory_bind_password),
                "validate_tls": settings.directory_validate_tls,
                "ca_file": _redact_path(settings.directory_ca_file),
                "computer_search_base": settings.directory_computer_search_base,
                "user_search_base": settings.directory_user_search_base,
                "group_search_base": settings.directory_group_search_base,
                "sync_interval_minutes": settings.directory_sync_interval_minutes,
                "group_role_mapping_count": len(settings.directory_group_role_mappings),
            },
            "admin_token_configured": bool(settings.admin_token),
            "allow_non_loopback_admin": settings.allow_non_loopback_admin,
            "allowed_client_addresses": list(settings.allowed_client_addresses),
            "database_path": ctx.services.store.database_path,
            "content_dir": settings.content_dir,
            "report_dir": settings.report_dir,
            "log_raw_payloads": settings.log_raw_payloads,
            "tls_enabled": bool(settings.tls_cert and settings.tls_key),
            "admin_tls_enabled": bool(settings.admin_tls_cert and settings.admin_tls_key),
            "tls_cert": _redact_path(settings.tls_cert),
            "tls_key": _redact_path(settings.tls_key),
            "max_request_body_bytes": settings.max_request_body_bytes,
            "max_admin_request_body_bytes": settings.max_admin_request_body_bytes,
            "wsus_requests_per_minute": settings.wsus_requests_per_minute,
            "admin_requests_per_minute": settings.admin_requests_per_minute,
            "max_capture_rows": settings.max_capture_rows,
            "redacted_headers": list(settings.redacted_headers),
            "metadata_fixture_path": _redact_path(settings.metadata_fixture_path),
            "approved_update_ids": list(settings.approved_update_ids),
            "serve_fixture_content": settings.serve_fixture_content,
            "synchronization_enabled": settings.synchronization_enabled,
            "group_policy_write_enabled": settings.group_policy_write_enabled,
            "group_policy_domain": settings.group_policy_domain,
            "group_policy_server": settings.group_policy_server,
            "group_policy_backup_dir": _redact_path(settings.group_policy_backup_dir),
            "group_policy_authorized_target_count": len(settings.group_policy_authorized_targets),
        }
    )


def auth_me(ctx: RequestContext) -> Response:
    principal = ctx.principal
    assert principal is not None
    return encode_json(
        {
            "subject": principal.subject,
            "display_name": principal.display_name,
            "roles": sorted(principal.roles),
            "scopes": sorted(principal.scopes),
            "permissions": sorted(principal.permissions),
            "auth_method": principal.auth_method,
            "token_id": principal.token_id,
            "resource_scope": {
                "assignment_ids": sorted(principal.scope_assignment_ids),
                "ou_dns": sorted(principal.allowed_ou_dns),
                "directory_groups": sorted(principal.allowed_directory_groups),
                "wsus_group_ids": sorted(principal.allowed_wsus_group_ids),
            },
        }
    )


def developer_routes(ctx: RequestContext) -> Response:
    registry = ctx.services.admin_registry
    plugin_routes = {
        route.rstrip("*"): plugin.name
        for plugin in registry.plugins.values()
        for route in plugin.routes
    }
    items = []
    for (method, path), handler in registry.routes.items():
        if method == "POST" and path in {
            "/api/v1/auth/ad/login",
            "/api/v1/auth/local/login",
        }:
            permission = "public:login"
        elif path == "/api/v1/auth/initial-setup":
            permission = "public:initial-setup"
        else:
            permission = permission_for_request(method, path)
        items.append(
            {
                "method": method,
                "path": path,
                "operation": handler.__name__.replace("_", " "),
                "operation_id": handler.__name__,
                "permission": permission,
                "plugin": plugin_routes.get(f"{method} {path}", "admin_api"),
                "family": _developer_route_family(path),
                "mutation": method not in {"GET", "HEAD", "OPTIONS"},
                "prefix_route": False,
            }
        )
    for method, prefix, handler in registry.prefix_routes:
        path = prefix + "{resource_path}"
        items.append(
            {
                "method": method,
                "path": path,
                "operation": handler.__name__.replace("_", " "),
                "operation_id": handler.__name__,
                "permission": permission_for_request(method, prefix),
                "plugin": plugin_routes.get(f"{method} {prefix}", "admin_api"),
                "family": _developer_route_family(prefix),
                "mutation": method not in {"GET", "HEAD", "OPTIONS"},
                "prefix_route": True,
            }
        )
    items.sort(key=lambda item: (item["family"], item["path"], item["method"]))
    return encode_json(
        {
            "items": items,
            "total": len(items),
            "api_version": "v1",
            "canonical_prefix": "/api/v1",
            "webui_alias_prefix": "/ui-api/v1",
            "openapi_path": "/api/openapi.json",
            "interactive_docs_path": "/api/docs",
        }
    )


def developer_openapi(ctx: RequestContext) -> Response:
    from .admin_asgi import build_admin_app

    document = build_admin_app(ctx.services).openapi()
    return encode_json(document)


def _developer_route_family(path: str) -> str:
    normalized = path.removeprefix("/api/v1/")
    first = normalized.split("/", 1)[0] if normalized else "core"
    return {
        "auth": "Identity and access",
        "admin": "Identity and access",
        "directory": "Directory and onboarding",
        "hosts": "Computers and groups",
        "clients": "Computers and groups",
        "groups": "Computers and groups",
        "test-groups": "Computers and groups",
        "updates": "Updates and approvals",
        "approvals": "Updates and approvals",
        "approval-templates": "Updates and approvals",
        "automatic-approval-rules": "Updates and approvals",
        "content": "Content",
        "sync": "Synchronization",
        "synchronization": "Synchronization",
        "update-categories": "Synchronization",
        "compliance": "Compliance and reports",
        "reports": "Compliance and reports",
        "jobs": "Operations",
        "remediations": "Operations",
        "troubleshooting": "Operations",
        "audit": "Audit and evidence",
        "traffic": "Audit and evidence",
        "captures": "Audit and evidence",
        "sessions": "Audit and evidence",
        "evidence": "Audit and evidence",
        "experiments": "Audit and evidence",
        "replay": "Audit and evidence",
        "group-policy": "Group Policy",
        "developer": "Developer reference",
    }.get(first, "Core and diagnostics")


def auth_ad_login(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = DirectoryLogin.model_validate(payload)
        assert ctx.services.authentication is not None
        principal, token = ctx.services.authentication.authenticate_ad_credentials(
            model.username, model.password
        )
    except ValidationError as exc:
        return encode_json(
            {"error": "login validation failed", "details": exc.errors()}, status=422
        )
    except AuthenticationError:
        ctx.services.store.audit("ad-login", "denied", ctx.client_address, {}, ctx.correlation_id)
        return encode_json(
            {"error": "invalid credentials or no mapped application role"}, status=401
        )
    ctx.services.store.audit(
        "ad-login",
        "allowed",
        ctx.client_address,
        {"auth_method": "active-directory"},
        ctx.correlation_id,
        actor=principal.subject,
        actor_roles=principal.roles,
    )
    return encode_json(
        {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": ctx.services.settings.directory_session_minutes * 60,
            "principal": {
                "subject": principal.subject,
                "display_name": principal.display_name,
                "roles": sorted(principal.roles),
            },
        }
    )


def auth_initial_setup_status(ctx: RequestContext) -> Response:
    required = not ctx.services.store.has_administrators()
    response = encode_json(
        {
            "setup_required": required,
            "setup_available": required
            and bool(ctx.services.settings.initial_admin_setup_token),
            "auth_mode": ctx.services.settings.auth_mode,
        }
    )
    response.headers["Cache-Control"] = "no-store"
    return response


def auth_initial_setup(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = InitialAdministratorSetup.model_validate(payload)
    except ValidationError as exc:
        ctx.services.store.audit(
            "initial-administrator-setup",
            "denied",
            ctx.client_address,
            {"reason": "invalid-request", "error_count": len(exc.errors())},
            ctx.correlation_id,
        )
        return encode_json(
            {"error": "initial administrator validation failed"},
            status=422,
        )
    if ctx.services.store.has_administrators():
        return encode_json({"error": "initial administrator setup is already complete"}, status=409)
    expected_token = ctx.services.settings.initial_admin_setup_token
    if not expected_token:
        return encode_json(
            {"error": "initial administrator setup token is not configured"}, status=503
        )
    if not hmac.compare_digest(
        model.setup_token.encode("utf-8"), expected_token.encode("utf-8")
    ):
        ctx.services.store.audit(
            "initial-administrator-setup",
            "denied",
            ctx.client_address,
            {"reason": "invalid-setup-token"},
            ctx.correlation_id,
        )
        return encode_json({"error": "invalid initial administrator setup token"}, status=401)
    try:
        administrator = ctx.services.store.initialize_local_administrator(
            {
                "username": model.username,
                "display_name": model.display_name,
                "password": model.password,
            }
        )
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=422)
    if administrator is None:
        return encode_json({"error": "initial administrator setup is already complete"}, status=409)
    assert ctx.services.authentication is not None
    principal, token = ctx.services.authentication.authenticate_local_credentials(
        model.username, model.password
    )
    ctx.services.store.audit(
        "initial-administrator-setup",
        "allowed",
        ctx.client_address,
        {"auth_method": "local-account"},
        ctx.correlation_id,
        actor=principal.subject,
        actor_roles=principal.roles,
        object_type="administrator",
        object_id=principal.subject,
        after=administrator,
    )
    response = encode_json(
        {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": ctx.services.settings.directory_session_minutes * 60,
            "principal": {
                "subject": principal.subject,
                "display_name": principal.display_name,
                "roles": sorted(principal.roles),
            },
        },
        status=201,
    )
    response.headers["Cache-Control"] = "no-store"
    return response


def auth_local_login(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = LocalLogin.model_validate(payload)
        assert ctx.services.authentication is not None
        principal, token = ctx.services.authentication.authenticate_local_credentials(
            model.username, model.password
        )
    except ValidationError as exc:
        return encode_json(
            {"error": "login validation failed", "details": exc.errors()}, status=422
        )
    except AuthenticationError:
        ctx.services.store.audit(
            "local-login", "denied", ctx.client_address, {}, ctx.correlation_id
        )
        return encode_json({"error": "invalid local administrator credentials"}, status=401)
    ctx.services.store.audit(
        "local-login",
        "allowed",
        ctx.client_address,
        {"auth_method": "local-account"},
        ctx.correlation_id,
        actor=principal.subject,
        actor_roles=principal.roles,
    )
    return encode_json(
        {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": ctx.services.settings.directory_session_minutes * 60,
            "principal": {
                "subject": principal.subject,
                "display_name": principal.display_name,
                "roles": sorted(principal.roles),
            },
        }
    )


def auth_administrators(ctx: RequestContext) -> Response:
    return encode_json({"items": ctx.services.store.list_administrators()})


def _validate_administrator_roles(roles: list[str]) -> Response | None:
    unknown = sorted(set(roles) - ROLE_PERMISSIONS.keys())
    if unknown:
        return encode_json(
            {"error": "unknown administrator role", "unknown_roles": unknown}, status=422
        )
    return None


def auth_administrator_create(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = AdministratorCreate.model_validate(payload)
    except ValidationError as exc:
        return encode_json(
            {"error": "administrator validation failed", "details": exc.errors()}, status=422
        )
    role_error = _validate_administrator_roles(model.roles)
    if role_error:
        return role_error
    if model.identity_type == "active-directory":
        directory = ctx.services.directory
        if directory is None:
            return encode_json({"error": "Active Directory provider is unavailable"}, status=503)
        try:
            matches = directory.search_users(model.username, 25)
        except DirectoryError as exc:
            return encode_json({"error": str(exc)}, status=409)
        selected = next(
            (item for item in matches if item.get("subject") == model.principal_subject), None
        )
        if selected is None or not selected.get("enabled", False):
            return encode_json(
                {"error": "select an enabled user returned by Active Directory search"}, status=422
            )
        payload = model.model_dump()
        payload.update(
            username=str(selected["username"]),
            display_name=str(selected["display_name"]),
        )
    else:
        payload = model.model_dump()
    try:
        result = ctx.services.store.create_administrator(payload, ctx.actor)
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=409)
    ctx.services.store.audit(
        "administrator-create",
        "allowed",
        ctx.client_address,
        {"justification": model.justification},
        ctx.correlation_id,
        actor=ctx.actor,
        object_type="administrator",
        object_id=result["subject"],
        after=result,
    )
    return encode_json(result, status=201)


def auth_administrator_update(ctx: RequestContext) -> Response:
    subject = unquote(ctx.path.removeprefix("/api/v1/auth/administrators/").split("/", 1)[0])
    if not subject:
        return encode_json({"error": "administrator subject is required"}, status=400)
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = AdministratorUpdate.model_validate(payload)
    except ValidationError as exc:
        return encode_json(
            {"error": "administrator validation failed", "details": exc.errors()}, status=422
        )
    if model.roles is not None:
        role_error = _validate_administrator_roles(model.roles)
        if role_error:
            return role_error
    before = ctx.services.store.get_administrator(subject)
    if before is None:
        return encode_json({"error": "administrator not found"}, status=404)
    try:
        result = ctx.services.store.update_administrator(
            subject, model.model_dump(exclude_none=True, exclude={"justification"})
        )
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=409)
    assert result is not None
    ctx.services.store.audit(
        "administrator-update",
        "allowed",
        ctx.client_address,
        {"justification": model.justification},
        ctx.correlation_id,
        actor=ctx.actor,
        object_type="administrator",
        object_id=subject,
        before=before,
        after=result,
    )
    return encode_json(result)


def _resource_scope(ctx: RequestContext) -> tuple[set[int] | None, set[int] | None]:
    principal = ctx.principal
    assert principal is not None
    if "Global Administrator" in principal.roles or not principal.scope_assignment_ids:
        return None, None
    scope = {
        "ou_dns": principal.allowed_ou_dns,
        "directory_groups": principal.allowed_directory_groups,
        "wsus_group_ids": principal.allowed_wsus_group_ids,
    }
    return ctx.services.store.scoped_host_ids(
        scope
    ), ctx.services.store.scoped_directory_computer_ids(scope)


def _allowed_wsus_group_ids(ctx: RequestContext) -> set[int] | None:
    principal = ctx.principal
    assert principal is not None
    if "Global Administrator" in principal.roles or not principal.scope_assignment_ids:
        return None
    return set(principal.allowed_wsus_group_ids)


def _scope_denied(ctx: RequestContext, object_type: str, object_id: object) -> Response:
    ctx.services.store.audit(
        "scoped-authorization",
        "denied",
        ctx.client_address,
        {"object_type": object_type, "object_id": str(object_id)},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
    )
    return encode_json(
        {"error": "resource is outside the administrator's assigned scope"}, status=403
    )


def auth_roles(ctx: RequestContext) -> Response:
    return encode_json(
        {
            "items": [
                {
                    "name": name,
                    "description": ROLE_DESCRIPTIONS.get(name, ""),
                    "permissions": sorted(permissions),
                }
                for name, permissions in ROLE_PERMISSIONS.items()
            ]
        }
    )


def auth_tokens(ctx: RequestContext) -> Response:
    subject = ctx.query.get("subject", [None])[0]
    return encode_json({"items": ctx.services.store.list_api_tokens(subject)})


def auth_token_create(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = ApiTokenCreate.model_validate(payload)
    except ValidationError as exc:
        return encode_json(
            {"error": "API token validation failed", "details": exc.errors()}, status=422
        )
    principal = ctx.principal
    assert principal is not None
    settings = ctx.services.settings
    if not settings.api_token_pepper:
        return encode_json({"error": "automation tokens are not configured"}, status=409)
    subject = model.subject or principal.subject
    roles = model.roles or sorted(principal.roles)
    unknown_roles = sorted(set(roles) - ROLE_PERMISSIONS.keys())
    known_permissions = set().union(
        *(permissions - {"*"} for permissions in ROLE_PERMISSIONS.values())
    )
    unknown_scopes = sorted(set(model.scopes) - known_permissions)
    if unknown_roles or unknown_scopes:
        return encode_json(
            {
                "error": "unknown token role or scope",
                "roles": unknown_roles,
                "scopes": unknown_scopes,
            },
            status=422,
        )
    expires_at: str | None = None
    if model.expires_at is not None:
        expiry = model.expires_at.astimezone(timezone.utc)
        if expiry <= datetime.now(timezone.utc):
            return encode_json({"error": "expires_at must be in the future"}, status=422)
        expires_at = expiry.isoformat().replace("+00:00", "Z")
    try:
        result = ctx.services.store.create_api_token(
            name=model.name,
            subject=subject,
            roles=roles,
            scopes=model.scopes,
            created_by=principal.subject,
            expires_at=expires_at,
            pepper=settings.api_token_pepper,
        )
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=409)
    ctx.services.store.audit(
        "api-token-create",
        "allowed",
        ctx.client_address,
        {"token_id": result["token_id"]},
        ctx.correlation_id,
        object_type="api-token",
        object_id=str(result["token_id"]),
        after={key: value for key, value in result.items() if key != "token"},
        justification=model.justification,
    )
    return encode_json(result, status=201)


def auth_token_revoke(ctx: RequestContext) -> Response:
    token_id = ctx.path.removeprefix("/api/v1/auth/tokens/")
    if not token_id or "/" in token_id:
        return encode_json({"error": "API token not found"}, status=404)
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = ApiTokenRevoke.model_validate(payload)
    except ValidationError as exc:
        return encode_json(
            {"error": "API token revocation validation failed", "details": exc.errors()},
            status=422,
        )
    result = ctx.services.store.revoke_api_token(token_id, ctx.actor, model.reason)
    if result is None:
        return encode_json({"error": "API token not found"}, status=404)
    ctx.services.store.audit(
        "api-token-revoke",
        "allowed",
        ctx.client_address,
        {"token_id": token_id},
        ctx.correlation_id,
        object_type="api-token",
        object_id=token_id,
        after=result,
        justification=model.reason,
    )
    return encode_json(result)


def _redact_path(path: str | None) -> str | None:
    if not path:
        return None
    return str(Path(path).name)


def logs(ctx: RequestContext) -> Response:
    filters = _traffic_filters(ctx)
    return encode_json(ctx.services.store.list_request_logs(_limit(ctx), filters))


def traffic_events(ctx: RequestContext) -> Response:
    requested_class = ctx.path.rsplit("/", 1)[-1]
    traffic_class = {
        "client": "client",
        "administrative": "administrative",
        "visitors": "visitor",
        "system": "system",
    }.get(requested_class)
    if traffic_class is None:
        return encode_json({"error": "unsupported traffic class"}, status=404)
    query, error = _collection_query(
        ctx,
        allowed_sorts={
            "id",
            "created_at",
            "listener",
            "method",
            "path",
            "client_address",
            "status",
            "duration_ms",
            "correlation_id",
            "actor",
            "authenticated",
        },
        allowed_filters={
            "listener",
            "method",
            "path",
            "client_address",
            "status",
            "correlation_id",
            "actor",
            "authenticated",
        },
        default_sort="created_at",
    )
    if error:
        return error
    assert query is not None
    return encode_json(
        ctx.services.store.query_traffic_events(**query, traffic_class=traffic_class)
    )


def traffic_integrity(ctx: RequestContext) -> Response:
    result = ctx.services.store.verify_traffic_chain()
    return encode_json(result, status=200 if result["valid"] else 409)


def log_errors(ctx: RequestContext) -> Response:
    return encode_json(
        ctx.services.store.list_request_logs(_limit(ctx), _traffic_filters(ctx), mode="errors")
    )


def log_warnings(ctx: RequestContext) -> Response:
    return encode_json(
        ctx.services.store.list_request_logs(_limit(ctx), _traffic_filters(ctx), mode="warnings")
    )


def log_exceptions(ctx: RequestContext) -> Response:
    filters = _filters(
        ctx,
        {"correlation_id", "client_address", "listener", "method", "path", "error_type"},
    )
    return encode_json(ctx.services.store.list_service_errors(_limit(ctx), filters))


def captures(ctx: RequestContext) -> Response:
    filters = _traffic_filters(ctx, include_session=True)
    return encode_json(ctx.services.store.list_captures(_limit(ctx), filters))


def _traffic_filters(ctx: RequestContext, include_session: bool = False) -> dict[str, str]:
    allowed = {
        "correlation_id",
        "client_address",
        "path",
        "protocol_area",
        "soap_action",
        "status",
        "capture_id",
        "experiment_id",
        "client",
        "endpoint",
        "operation",
        "plugin",
        "created_from",
        "created_to",
        "experiment",
        "time_from",
        "time_to",
    }
    if include_session:
        allowed.add("session_id")
    filters = _filters(ctx, allowed)
    aliases = {
        "experiment": "experiment_id",
        "time_from": "created_from",
        "time_to": "created_to",
    }
    for source, target in aliases.items():
        if source in filters:
            filters[target] = filters.pop(source)
    return filters


def capture_detail(ctx: RequestContext) -> Response:
    parts = ctx.path.removeprefix("/api/v1/captures/").split("/")
    try:
        capture_id = int(parts[0])
    except ValueError:
        return encode_json({"error": "capture id must be an integer"}, status=400)
    if len(parts) == 3 and parts[1] == "raw" and parts[2] in {"request", "response"}:
        payload = ctx.services.store.get_capture_raw(capture_id, parts[2])
        if payload is None:
            return encode_json({"error": "capture not found"}, status=404)
        ctx.services.store.audit(
            action=f"raw-capture-{parts[2]}",
            outcome="allowed",
            client_address=ctx.client_address,
            detail={"capture_id": capture_id, "bytes": len(payload)},
            correlation_id=ctx.correlation_id,
        )
        return Response(
            status=200,
            body=payload,
            headers={
                "Content-Type": "application/octet-stream",
                "Content-Disposition": f'attachment; filename="capture-{capture_id}-{parts[2]}.bin"',
            },
        )
    if len(parts) == 2 and parts[1] == "normalized":
        exchange = ctx.services.store.get_exchange(capture_id)
        if exchange is None:
            return encode_json({"error": "capture not found"}, status=404)
        return encode_json(
            {
                "capture_id": capture_id,
                "request": normalize_payload(exchange["body"]),
                "response": normalize_payload(exchange["response_body"]),
            }
        )
    if len(parts) != 1:
        return encode_json({"error": "capture route not found"}, status=404)
    capture = ctx.services.store.get_capture(capture_id)
    if capture is None:
        return encode_json({"error": "capture not found"}, status=404)
    return encode_json(capture)


def capture_compare(ctx: RequestContext) -> Response:
    try:
        left_id = int(ctx.query.get("left", [""])[0])
        right_id = int(ctx.query.get("right", [""])[0])
    except ValueError:
        return encode_json({"error": "left and right must be capture IDs"}, status=400)
    left = ctx.services.store.get_exchange(left_id)
    right = ctx.services.store.get_exchange(right_id)
    if left is None or right is None:
        return encode_json({"error": "capture not found"}, status=404)
    return encode_json(compare_exchanges(left, right))


def sessions(ctx: RequestContext) -> Response:
    return encode_json(ctx.services.store.list_sessions(_limit(ctx)))


def session_detail(ctx: RequestContext) -> Response:
    try:
        session_id = int(ctx.path.rsplit("/", 1)[-1])
    except ValueError:
        return encode_json({"error": "session id must be an integer"}, status=400)
    session = ctx.services.store.get_session(session_id)
    if session is None:
        return encode_json({"error": "session not found"}, status=404)
    return encode_json(session)


def bundle_export(ctx: RequestContext) -> Response:
    capture_raw = ctx.query.get("capture_id", [""])[0]
    session_raw = ctx.query.get("session_id", [""])[0]
    if bool(capture_raw) == bool(session_raw):
        return encode_json({"error": "provide exactly one of capture_id or session_id"}, status=400)
    try:
        item_id = int(capture_raw or session_raw)
    except ValueError:
        return encode_json({"error": "export id must be an integer"}, status=400)
    try:
        bundle = (
            export_capture_bundle(ctx.services.store, item_id)
            if capture_raw
            else export_session_bundle(ctx.services.store, item_id)
        )
    except KeyError:
        return encode_json({"error": "capture or session not found"}, status=404)
    ctx.services.store.audit(
        "capture-bundle-export",
        "allowed",
        ctx.client_address,
        {"capture_id": item_id} if capture_raw else {"session_id": item_id},
        ctx.correlation_id,
    )
    return encode_json(bundle)


def bundle_validate(ctx: RequestContext) -> Response:
    bundle, error = _json_object(ctx)
    if error:
        return error
    try:
        manifest = validate_capture_bundle(bundle)
    except BundleValidationError as exc:
        return encode_json({"valid": False, "error": str(exc)}, status=400)
    return encode_json(
        {
            "valid": True,
            "bundle_id": manifest["bundle_id"],
            "manifest_sha256": manifest_sha256(manifest),
            "trust": "not-evaluated",
            "signature_count": len(manifest.get("signatures", [])),
            "signature_verification": "key-required"
            if manifest.get("signatures")
            else "not-signed",
        }
    )


def bundle_import(ctx: RequestContext) -> Response:
    bundle, error = _json_object(ctx)
    if error:
        return error
    try:
        manifest = validate_capture_bundle(bundle)
        digest = manifest_sha256(manifest)
        bundle_row_id = ctx.services.store.add_imported_bundle(
            manifest["bundle_id"], digest, manifest
        )
    except BundleValidationError as exc:
        return encode_json({"error": str(exc)}, status=400)
    except Exception as exc:
        if "UNIQUE constraint" in str(exc):
            return encode_json({"error": "bundle already imported"}, status=409)
        raise
    return encode_json(
        {
            "id": bundle_row_id,
            "bundle_id": manifest["bundle_id"],
            "manifest_sha256": digest,
            "trusted": False,
        },
        status=201,
    )


def replay_strict(ctx: RequestContext) -> Response:
    request, error = _json_object(ctx)
    if error:
        return error
    try:
        result = strict_replay(ctx.services.store, request)
    except KeyError:
        return encode_json({"error": "capture not found"}, status=404)
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=400)
    status = 200 if result["match"] else 409
    return encode_json(result, status=status)


def replay_strict_session(ctx: RequestContext) -> Response:
    request, error = _json_object(ctx)
    if error:
        return error
    try:
        result = strict_replay_session(ctx.services.store, request)
    except KeyError:
        return encode_json({"error": "session not found"}, status=404)
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=400)
    return encode_json(result, status=200 if result["match"] else 409)


def replay_scenarios(ctx: RequestContext) -> Response:
    filters = _filters(ctx, {"name", "source_session_id", "mode", "actor", "state"})
    return encode_json(ctx.services.store.list_rows("replay_scenarios", _limit(ctx), filters))


def replay_scenario_create(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = ReplayScenarioCreate.model_validate(payload)
        scenario = ctx.services.store.create_replay_scenario(
            name=model.name,
            source_session_id=model.source_session_id,
            mode=model.mode,
            match_config={"fields": list(model.match_fields)},
            transformations=[
                item.model_dump(mode="json", exclude_none=True) for item in model.transformations
            ],
            response_authorized=model.response_authorized,
            actor=ctx.actor,
            evidence_references=model.evidence_references,
        )
    except ValidationError as exc:
        return encode_json(
            {"error": "replay scenario validation failed", "details": exc.errors()},
            status=422,
        )
    except KeyError:
        return encode_json({"error": "source session not found"}, status=404)
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=409)
    ctx.services.store.audit(
        "replay-scenario-create",
        "allowed",
        ctx.client_address,
        {
            "scenario_id": scenario["id"],
            "source_session_id": model.source_session_id,
            "mode": model.mode,
        },
        ctx.correlation_id,
    )
    return encode_json(scenario, status=201)


def replay_scenario_detail(ctx: RequestContext) -> Response:
    suffix = ctx.path.removeprefix("/api/v1/replay/scenarios/")
    if "/" in suffix:
        return encode_json({"error": "replay scenario route not found"}, status=404)
    try:
        scenario_id = int(suffix)
    except ValueError:
        return encode_json({"error": "scenario id must be an integer"}, status=400)
    scenario = ctx.services.store.get_replay_scenario(scenario_id)
    if scenario is None:
        return encode_json({"error": "replay scenario not found"}, status=404)
    scenario["runs"] = ctx.services.store.list_rows(
        "replay_runs", _limit(ctx), {"scenario_id": str(scenario_id)}
    )
    return encode_json(scenario)


def replay_scenario_run(ctx: RequestContext) -> Response:
    suffix = ctx.path.removeprefix("/api/v1/replay/scenarios/")
    parts = suffix.split("/")
    if len(parts) != 2 or parts[1] != "run":
        return encode_json({"error": "replay scenario route not found"}, status=404)
    try:
        scenario_id = int(parts[0])
    except ValueError:
        return encode_json({"error": "scenario id must be an integer"}, status=400)
    scenario = ctx.services.store.get_replay_scenario(scenario_id)
    if scenario is None:
        return encode_json({"error": "replay scenario not found"}, status=404)
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = ReplayRunRequest.model_validate(payload)
    except ValidationError as exc:
        return encode_json(
            {"error": "replay run validation failed", "details": exc.errors()},
            status=422,
        )
    input_record = model.model_dump(mode="json")
    run_id = ctx.services.store.begin_replay_run(scenario_id, model.run_label, input_record)
    try:
        result = run_replay_scenario(ctx.services.store, scenario, input_record)
        run = ctx.services.store.complete_replay_run(run_id, "completed", result)
    except Exception as exc:
        run = ctx.services.store.complete_replay_run(
            run_id, "failed", None, f"{type(exc).__name__}: {exc}"
        )
        ctx.services.store.audit(
            "replay-scenario-run",
            "failed",
            ctx.client_address,
            {"scenario_id": scenario_id, "run_id": run_id, "error_type": type(exc).__name__},
            ctx.correlation_id,
        )
        return encode_json(run, status=422)
    ctx.services.store.audit(
        "replay-scenario-run",
        "matched" if result["match"] else "mismatch",
        ctx.client_address,
        {
            "scenario_id": scenario_id,
            "run_id": run_id,
            "mode": result["mode"],
            "response_disposition": result["response_disposition"],
        },
        ctx.correlation_id,
    )
    return encode_json(run, status=200 if result["match"] else 409)


def replay_runs(ctx: RequestContext) -> Response:
    filters = _filters(ctx, {"scenario_id", "state", "run_label", "cancel_requested"})
    return encode_json(ctx.services.store.list_rows("replay_runs", _limit(ctx), filters))


def replay_run_detail(ctx: RequestContext) -> Response:
    suffix = ctx.path.removeprefix("/api/v1/replay/runs/")
    if "/" in suffix:
        return encode_json({"error": "replay run route not found"}, status=404)
    try:
        run_id = int(suffix)
    except ValueError:
        return encode_json({"error": "run id must be an integer"}, status=400)
    run = ctx.services.store.get_replay_run(run_id)
    if run is None:
        return encode_json({"error": "replay run not found"}, status=404)
    return encode_json(run)


def replay_run_cancel(ctx: RequestContext) -> Response:
    suffix = ctx.path.removeprefix("/api/v1/replay/runs/")
    parts = suffix.split("/")
    if len(parts) != 2 or parts[1] != "cancel":
        return encode_json({"error": "replay run route not found"}, status=404)
    try:
        run_id = int(parts[0])
    except ValueError:
        return encode_json({"error": "run id must be an integer"}, status=400)
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        ReplayRunCancel.model_validate(payload)
    except ValidationError as exc:
        return encode_json(
            {"error": "replay cancellation validation failed", "details": exc.errors()},
            status=422,
        )
    run = ctx.services.store.cancel_replay_run(run_id)
    if run is None:
        return encode_json({"error": "replay run not found"}, status=404)
    ctx.services.store.audit(
        "replay-run-cancel",
        "cancelled" if run["changed"] else "already-terminal",
        ctx.client_address,
        {"run_id": run_id, "actor": ctx.actor},
        ctx.correlation_id,
    )
    return encode_json(run, status=200 if run["changed"] else 409)


def metadata_list(ctx: RequestContext) -> Response:
    return encode_json(ctx.services.store.list_rows("metadata", _limit(ctx)))


def metadata_create(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = MetadataCreate.model_validate(payload)
    except ValidationError as exc:
        return encode_json(
            {"error": "metadata validation failed", "details": exc.errors()}, status=422
        )
    metadata_id = ctx.services.store.add_metadata(
        kind=model.kind,
        external_id=model.external_id,
        revision=model.revision,
        payload=model.payload,
        source=model.source,
    )
    return encode_json({"id": metadata_id}, status=201)


def metadata_fixture_status(ctx: RequestContext) -> Response:
    if ctx.services.catalog is None:
        return encode_json({"enabled": False})
    return encode_json(ctx.services.catalog.status())


def metadata_export(ctx: RequestContext) -> Response:
    response = update_list(ctx)
    if response.status == 200:
        response.headers["Content-Disposition"] = (
            'attachment; filename="wsus-research-metadata-export.json"'
        )
    return response


def metadata_validate(ctx: RequestContext) -> Response:
    return encode_json(ctx.services.store.metadata_validation_summary())


def sync_options(ctx: RequestContext) -> Response:
    return encode_json(ctx.services.store.get_sync_options())


def update_categories(ctx: RequestContext) -> Response:
    return encode_json(ctx.services.store.query_update_categories())


def sync_options_preview(ctx: RequestContext) -> Response:
    record, error = _json_object(ctx)
    if error:
        return error
    try:
        model = SyncOptionsSelection.model_validate(record)
    except ValidationError as exc:
        return encode_json(
            {"error": "sync options validation failed", "details": exc.errors()}, status=422
        )
    return encode_json(ctx.services.store.preview_sync_options(model.model_dump(mode="json")))


def sync_options_write(ctx: RequestContext) -> Response:
    record, error = _json_object(ctx)
    if error:
        return error
    try:
        model = SyncOptionsWrite.model_validate(record)
        persisted = model.model_dump(mode="json")
        persisted["actor"] = ctx.actor
        result = ctx.services.store.save_sync_options(persisted)
    except ValidationError as exc:
        return encode_json(
            {"error": "sync options validation failed", "details": exc.errors()}, status=422
        )
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=409)
    ctx.services.store.audit(
        "sync-options-write",
        "allowed",
        ctx.client_address,
        {
            "actor": ctx.actor,
            "source": model.source,
            "products": model.products,
            "classifications": model.classifications,
            "languages": model.languages,
            "preview": result["preview"],
        },
        ctx.correlation_id,
    )
    return encode_json(result)


def download_selection_preview(ctx: RequestContext) -> Response:
    record, error = _json_object(ctx)
    if error:
        return error
    try:
        model = DownloadSelectionRequest.model_validate(record)
    except ValidationError as exc:
        return encode_json(
            {"error": "download selection validation failed", "details": exc.errors()},
            status=422,
        )
    return encode_json(ctx.services.store.preview_download_selection(model.model_dump(mode="json")))


def download_selection_write(ctx: RequestContext) -> Response:
    record, error = _json_object(ctx)
    if error:
        return error
    try:
        model = DownloadSelectionRequest.model_validate(record)
        persisted = model.model_dump(mode="json")
        persisted["actor"] = ctx.actor
        result = ctx.services.store.commit_download_selection(persisted)
    except ValidationError as exc:
        return encode_json(
            {"error": "download selection validation failed", "details": exc.errors()},
            status=422,
        )
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=409)
    ctx.services.store.audit(
        "download-selection-write",
        "allowed",
        ctx.client_address,
        {
            "actor": ctx.actor,
            "source": model.source,
            "job_id": result["job_id"],
            "affected_update_count": result["affected_update_count"],
        },
        ctx.correlation_id,
    )
    return encode_json(result, status=201)


def update_decline(ctx: RequestContext) -> Response:
    return _global_update_state(ctx, declined=True)


def update_reinstate(ctx: RequestContext) -> Response:
    return _global_update_state(ctx, declined=False)


def _global_update_state(ctx: RequestContext, *, declined: bool) -> Response:
    record, error = _json_object(ctx)
    if error:
        return error
    try:
        model = GlobalUpdateStateRequest.model_validate(record)
        result = ctx.services.store.set_updates_declined(
            model.update_ids,
            declined=declined,
            actor=ctx.actor,
            source=model.source,
            justification=model.justification,
            dry_run=model.dry_run,
        )
    except ValidationError as exc:
        return encode_json(
            {"error": "global update state validation failed", "details": exc.errors()},
            status=422,
        )
    except KeyError as exc:
        return encode_json({"error": f"update not found: {exc.args[0]}"}, status=404)
    if not model.dry_run:
        ctx.services.refresh_catalog()
    action = "update-decline" if declined else "update-reinstate"
    ctx.services.store.audit(
        action,
        "allowed" if model.dry_run else "completed",
        ctx.client_address,
        result,
        ctx.correlation_id,
        actor=ctx.actor,
        object_type="update-batch",
        object_id=",".join(model.update_ids),
        justification=model.justification,
    )
    return encode_json(result, status=200 if model.dry_run else 201)


def content_download_job(ctx: RequestContext) -> Response:
    record, error = _json_object(ctx)
    if error:
        return error
    try:
        model = ContentDownloadJobRequest.model_validate(record)
    except ValidationError as exc:
        return encode_json(
            {"error": "content download job validation failed", "details": exc.errors()},
            status=422,
        )
    result = ctx.services.store.create_content_download_job(
        model.update_ids,
        ctx.actor,
        model.source,
        ctx.services.settings.content_dir,
        model.allow_network_fetch,
        model.max_download_bytes,
        ctx.services.settings.synchronization_proxy_url,
        ctx.services.settings.deployment_mode == "production",
    )
    ctx.services.store.audit(
        "content-download-job",
        "allowed",
        ctx.client_address,
        {
            "actor": ctx.actor,
            "source": model.source,
            "job_id": result["id"],
            "state": result["state"],
            "allow_network_fetch": model.allow_network_fetch,
        },
        ctx.correlation_id,
    )
    return encode_json(result, status=202)


def content_status(ctx: RequestContext) -> Response:
    result = ctx.services.store.content_status()
    content_dir = Path(ctx.services.settings.content_dir)
    try:
        usage = shutil.disk_usage(content_dir)
        result["storage"] = {
            "available": True,
            "total_bytes": usage.total,
            "used_bytes": usage.used,
            "free_bytes": usage.free,
        }
    except OSError as exc:
        result["storage"] = {
            "available": False,
            "error": f"{type(exc).__name__}: {exc}",
        }
    return encode_json(result)


def approved_content_updates(ctx: RequestContext) -> Response:
    items = ctx.services.store.approved_content_updates()
    return encode_json({"items": items, "total": len(items)})


def update_list(ctx: RequestContext) -> Response:
    query, error = _collection_query(
        ctx,
        allowed_sorts={
            "id",
            "revision_id",
            "title",
            "classification",
            "severity",
            "arrival_date",
            "is_declined",
            "is_superseded",
            "source",
            "evidence_state",
            "is_assigned",
            "update_type",
            "download_selected",
            "download_status",
            "download_bytes",
            "downloaded_bytes",
            "content_file_count",
            "content_ready",
        },
        allowed_filters={
            "id",
            "revision_id",
            "classification",
            "severity",
            "is_declined",
            "is_superseded",
            "source",
            "evidence_state",
            "is_assigned",
            "assigned_only",
            "update_type",
            "download_selected",
            "download_status",
            "content_ready",
            "product",
            "kb_id",
            "group_id",
            "approval_state",
            "applicability",
            "operating_system",
            "os_build",
        },
        default_sort="arrival_date",
    )
    if error:
        return error
    assert query is not None
    if "assigned_only" in query["filters"]:
        value = query["filters"].pop("assigned_only")
        if value.lower() in {"1", "true", "yes"}:
            query["filters"]["is_assigned"] = "true"
    allowed_group_ids = _allowed_wsus_group_ids(ctx)
    if allowed_group_ids is not None:
        supplied_group_id = query["filters"].get("group_id")
        if supplied_group_id is None:
            if len(allowed_group_ids) == 1:
                query["filters"]["group_id"] = str(next(iter(allowed_group_ids)))
            else:
                return encode_json(
                    {"error": "a computer group is required for this scoped administrator"},
                    status=400,
                )
        else:
            try:
                normalized_group_id = int(supplied_group_id)
            except ValueError:
                return encode_json({"error": "computer group ID must be an integer"}, status=400)
            if normalized_group_id not in allowed_group_ids:
                return _scope_denied(ctx, "computer-group", supplied_group_id)
    try:
        return encode_json(ctx.services.store.query_management_updates(**query))
    except KeyError:
        return encode_json({"error": "computer group not found"}, status=404)
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=400)


def update_detail(ctx: RequestContext) -> Response:
    parts = ctx.path.removeprefix("/api/v1/updates/").split("/")
    update = ctx.services.store.get_management_update(parts[0])
    if update is None:
        return encode_json({"error": "update not found"}, status=404)
    if len(parts) == 2 and parts[1] == "applicability":
        query, error = _collection_query(
            ctx,
            allowed_sorts={"id", "display_name", "state", "last_contacted_at"},
            allowed_filters={"state", "scan_status", "group_id"},
            default_sort="state",
            default_order="asc",
        )
        if error:
            return error
        assert query is not None
        allowed_group_ids = _allowed_wsus_group_ids(ctx)
        supplied_group_id = query["filters"].get("group_id")
        if allowed_group_ids is not None:
            if supplied_group_id is None:
                if len(allowed_group_ids) == 1:
                    query["filters"]["group_id"] = str(next(iter(allowed_group_ids)))
                else:
                    return encode_json(
                        {"error": "a computer group is required for this scoped administrator"},
                        status=400,
                    )
            else:
                try:
                    normalized_group_id = int(supplied_group_id)
                except ValueError:
                    return encode_json(
                        {"error": "computer group ID must be an integer"}, status=400
                    )
                if normalized_group_id not in allowed_group_ids:
                    return _scope_denied(ctx, "computer-group", supplied_group_id)
        result = ctx.services.store.query_update_applicability(update["id"], **query)
        return encode_json(result)
    catalog = ctx.services.catalog
    revision = catalog.by_revision_id.get(update["revision_id"]) if catalog is not None else None
    if len(parts) == 1:
        detail = dict(update)
        detail["localized_languages"] = sorted(revision.localized_xml) if revision else []
        detail["source_update_id"] = revision.source_update_id if revision else update["id"]
        detail["raw_fragments"] = {
            "core": revision is not None,
            "extended": bool(revision and revision.extended_xml is not None),
            "localized": sorted(revision.localized_xml) if revision else [],
        }
        detail["provenance"] = {
            "catalog": update["source"],
            "evidence_state": update["evidence_state"],
            "deployment_action_and_assignment": "prototype-owned-configuration",
        }
        return encode_json(detail)
    if len(parts) == 3 and parts[1] == "raw":
        if revision is None:
            return encode_json({"error": "raw metadata is unavailable"}, status=404)
        fragment_type = parts[2]
        fragment: str | None
        if fragment_type == "core":
            fragment = revision.core_xml
        elif fragment_type == "extended":
            fragment = revision.extended_xml
        elif fragment_type == "localized":
            locale = ctx.query.get("locale", ["en"])[0].lower()
            fragment = revision.localized_xml.get(locale)
        else:
            return encode_json({"error": "raw fragment type not found"}, status=404)
        if fragment is None:
            return encode_json({"error": "raw fragment not found"}, status=404)
        ctx.services.store.audit(
            "raw-metadata-fragment",
            "allowed",
            ctx.client_address,
            {"revision_id": update["revision_id"], "fragment_type": fragment_type},
            ctx.correlation_id,
        )
        return Response(
            status=200,
            body=fragment.encode("utf-8"),
            headers={
                "Content-Type": "application/octet-stream",
                "Content-Disposition": f'attachment; filename="revision-{update["revision_id"]}-{fragment_type}.xml"',
            },
        )
    return encode_json({"error": "update route not found"}, status=404)


def update_compare(ctx: RequestContext) -> Response:
    catalog = ctx.services.catalog
    if catalog is None:
        return encode_json({"error": "offline fixture is not enabled"}, status=404)
    try:
        left_id = int(ctx.query.get("left", [""])[0])
        right_id = int(ctx.query.get("right", [""])[0])
    except ValueError:
        return encode_json({"error": "left and right must be revision IDs"}, status=400)
    left = catalog.by_revision_id.get(left_id)
    right = catalog.by_revision_id.get(right_id)
    if left is None or right is None:
        return encode_json({"error": "revision not found"}, status=404)
    fields = ["update_id", "revision_number", "action", "is_assigned", "is_leaf"]
    differences = [
        {"field": field, "left": getattr(left, field), "right": getattr(right, field)}
        for field in fields
        if getattr(left, field) != getattr(right, field)
    ]
    for field in ("core_xml", "extended_xml", "localized_xml", "files"):
        if getattr(left, field) != getattr(right, field):
            differences.append({"field": field, "left": "different", "right": "different"})
    return encode_json(
        {
            "equal": not differences,
            "left_revision_id": left_id,
            "right_revision_id": right_id,
            "differences": differences,
        }
    )


def _revision_summary(revision) -> dict:
    return {
        "revision_id": revision.revision_id,
        "update_id": revision.update_id,
        "revision_number": revision.revision_number,
        "action": revision.action,
        "is_assigned": revision.is_assigned,
        "is_leaf": revision.is_leaf,
        "files": [
            {
                "digest": item.digest,
                "staged_name": item.staged_name,
                "file_name": item.file_name,
            }
            for item in revision.files
        ],
        "provenance": {
            "core_extended_localized": "offline-fixture-source",
            "deployment_action_and_assignment": "prototype-owned-configuration",
        },
    }


def approvals(ctx: RequestContext) -> Response:
    query, error = _collection_query(
        ctx,
        allowed_sorts={
            "id",
            "update_id",
            "group_id",
            "target_group",
            "state",
            "actor",
            "source",
            "deadline_at",
            "expires_at",
            "reboot_policy",
            "emergency",
            "requires_second_approval",
            "second_approver",
            "created_at",
            "updated_at",
        },
        allowed_filters={
            "id",
            "update_id",
            "group_id",
            "target_group",
            "state",
            "actor",
            "source",
            "reboot_policy",
            "emergency",
            "requires_second_approval",
            "second_approver",
        },
        default_sort="updated_at",
    )
    if error:
        return error
    assert query is not None
    return encode_json(ctx.services.store.query_management_approvals(**query))


def approval_summary(ctx: RequestContext) -> Response:
    return encode_json(ctx.services.store.approval_summary())


def approval_history(ctx: RequestContext) -> Response:
    filters = _filters(
        ctx,
        {"approval_id", "update_id", "target_group", "new_state", "actor", "source", "dry_run"},
    )
    return encode_json(ctx.services.store.list_rows("approval_history", _limit(ctx), filters))


def approval_conflicts(ctx: RequestContext) -> Response:
    items = ctx.services.store.approval_conflicts()
    return encode_json({"items": items, "total": len(items)})


def approval_promotion_dry_run(ctx: RequestContext) -> Response:
    return _approval_promotion(ctx, dry_run=True)


def approval_promotion_write(ctx: RequestContext) -> Response:
    return _approval_promotion(ctx, dry_run=False)


def _approval_promotion(ctx: RequestContext, *, dry_run: bool) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = ApprovalPromotionRequest.model_validate(payload)
    except ValidationError as exc:
        return encode_json(
            {"error": "approval promotion validation failed", "details": exc.errors()},
            status=422,
        )
    plan = ctx.services.store.approval_promotion_plan(
        model.source_group_id,
        model.target_group_ids,
        model.update_ids,
        override_conflicts=model.override_conflicts,
    )
    response: dict[str, Any] = {"dry_run": dry_run, **plan}
    if dry_run:
        ctx.services.store.audit(
            "approval-promotion-dry-run",
            "blocked" if plan["blocked_reasons"] else "allowed",
            ctx.client_address,
            {
                "source_group_id": model.source_group_id,
                "target_group_ids": model.target_group_ids,
                "update_ids": model.update_ids,
                "blocked_reasons": plan["blocked_reasons"],
            },
            ctx.correlation_id,
            actor=ctx.actor,
            actor_roles=ctx.principal.roles if ctx.principal else (),
            object_type="approval-promotion",
            object_id=str(model.source_group_id),
            justification=model.justification,
        )
        return encode_json(response)
    if plan["blocked_reasons"]:
        return encode_json(response, status=422)

    job_id = ctx.services.store.create_job(
        "approval-promotion",
        ctx.actor,
        int(plan["approval_operation_count"]),
        {
            "source_group_id": model.source_group_id,
            "target_group_ids": model.target_group_ids,
            "update_ids": model.update_ids,
            "override_conflicts": model.override_conflicts,
        },
    )
    ctx.services.store.update_job(job_id, "running", 0)
    groups_by_id = {int(item["id"]): item for item in plan["groups"]}
    completed = 0
    changed = 0
    try:
        for source in plan["source_approvals"]:
            for group_id in model.target_group_ids:
                group = groups_by_id[group_id]
                result = ctx.services.store.set_approval(
                    update_id=str(source["update_id"]),
                    target_group=str(group["name"]),
                    state="approved",
                    actor=ctx.actor,
                    source=f"approval-promotion:{model.source_group_id}",
                    group_id=group_id,
                    justification=model.justification,
                    deadline_at=source.get("deadline_at"),
                    expires_at=source.get("expires_at"),
                    maintenance_window=source.get("maintenance_window"),
                    reboot_policy=str(source.get("reboot_policy") or "respect_client_policy"),
                    emergency=bool(source.get("emergency")),
                    requires_second_approval=bool(source.get("requires_second_approval")),
                    template_name=source.get("template_name"),
                )
                changed += int(bool(result["changed"]))
                completed += 1
        job = ctx.services.store.update_job(
            job_id,
            "completed",
            completed,
            {"changed_approval_count": changed, **plan},
        )
    except Exception as exc:
        ctx.services.store.update_job(
            job_id,
            "failed",
            completed,
            error_text=f"{type(exc).__name__}: {exc}",
        )
        raise
    response.update(
        {
            "job_id": job_id,
            "job_state": job["state"],
            "changed_approval_count": changed,
            "protocol_effect_immediate": True,
            "requires_restart_for_protocol_effect": False,
        }
    )
    ctx.services.refresh_catalog()
    ctx.services.store.audit(
        "approval-promotion-commit",
        "completed",
        ctx.client_address,
        {
            "job_id": job_id,
            "source_group_id": model.source_group_id,
            "target_group_ids": model.target_group_ids,
            "update_ids": model.update_ids,
            "changed_approval_count": changed,
            "override_conflicts": model.override_conflicts,
        },
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="approval-promotion",
        object_id=str(job_id),
        before={"source_group_id": model.source_group_id},
        after={"target_group_ids": model.target_group_ids, "update_ids": model.update_ids},
        justification=model.justification,
    )
    return encode_json(response, status=201)


def approval_undo_dry_run(ctx: RequestContext) -> Response:
    return _approval_undo(ctx, dry_run=True)


def approval_undo_write(ctx: RequestContext) -> Response:
    return _approval_undo(ctx, dry_run=False)


def _approval_undo(ctx: RequestContext, *, dry_run: bool) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = ApprovalUndoRequest.model_validate(payload)
    except ValidationError as exc:
        return encode_json(
            {"error": "approval undo validation failed", "details": exc.errors()}, status=422
        )
    plan = ctx.services.store.approval_undo_plan(model.approval_id)
    blocked_reasons = list(plan["blocked_reasons"])
    if model.expected_history_id is not None and model.expected_history_id != plan["history_id"]:
        blocked_reasons.append("approval-changed-after-preview")
    if not dry_run and model.expected_history_id is None:
        blocked_reasons.append("expected_history_id-is-required")
    plan["blocked_reasons"] = sorted(set(blocked_reasons))
    response = {"dry_run": dry_run, **plan}
    if dry_run:
        ctx.services.store.audit(
            "approval-undo-dry-run",
            "blocked" if blocked_reasons else "allowed",
            ctx.client_address,
            {"approval_id": model.approval_id, "blocked_reasons": blocked_reasons},
            ctx.correlation_id,
            actor=ctx.actor,
            actor_roles=ctx.principal.roles if ctx.principal else (),
            object_type="approval",
            object_id=str(model.approval_id),
            before=plan.get("before"),
            after=plan.get("after"),
            justification=model.justification,
        )
        return encode_json(response)
    if blocked_reasons:
        return encode_json(response, status=409)

    assert model.expected_history_id is not None
    after = plan["after"]
    assert isinstance(after, dict)
    policy = after["policy"]
    assert isinstance(policy, dict)
    current = ctx.services.store.get_approval(model.approval_id)
    if current is None:
        return encode_json({"error": "approval not found"}, status=404)
    try:
        result = ctx.services.store.set_approval(
            update_id=str(current["update_id"]),
            target_group=str(current["target_group"]),
            state=str(after["state"]),
            actor=ctx.actor,
            source="approval-undo",
            group_id=current.get("group_id"),
            justification=policy.get("justification") or model.justification,
            deadline_at=policy.get("deadline_at"),
            expires_at=policy.get("expires_at"),
            maintenance_window=policy.get("maintenance_window"),
            reboot_policy=str(policy.get("reboot_policy") or "respect_client_policy"),
            emergency=bool(policy.get("emergency")),
            requires_second_approval=bool(policy.get("requires_second_approval")),
            template_name=policy.get("template_name"),
            expected_history_id=model.expected_history_id,
        )
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=409)
    ctx.services.refresh_catalog()
    ctx.services.store.audit(
        "approval-undo-commit",
        "completed",
        ctx.client_address,
        {"approval_id": model.approval_id, "history_id": model.expected_history_id},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="approval",
        object_id=str(model.approval_id),
        before=plan["before"],
        after=plan["after"],
        justification=model.justification,
    )
    return encode_json(
        {
            **response,
            "dry_run": False,
            "result": result,
            "protocol_effect_immediate": True,
            "requires_restart_for_protocol_effect": False,
        },
        status=201,
    )


def approval_write(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    if "update_ids" in payload or "group_ids" in payload:
        return _management_approval(ctx, payload, dry_run=False)
    try:
        model = ApprovalWrite.model_validate(payload)
    except ValidationError as exc:
        return encode_json(
            {"error": "approval validation failed", "details": exc.errors()}, status=422
        )
    if model.state == "declined":
        return encode_json(
            {
                "error": "Decline is global. Use /api/v1/updates/decline instead of a group approval."
            },
            status=409,
        )
    update_id = model.update_id.lower()
    if (
        ctx.services.settings.deployment_mode == "production"
        and not model.dry_run
        and not model.justification
    ):
        return encode_json(
            {"error": "justification is required for production approval changes"},
            status=422,
        )
    if ctx.services.store.get_management_update(update_id) is None:
        return encode_json({"error": "update ID is not present in the managed catalog"}, status=404)
    result = ctx.services.store.set_approval(
        update_id,
        model.target_group,
        model.state,
        ctx.actor,
        model.source,
        model.dry_run,
        justification=model.justification or "legacy-lab-no-justification",
        deadline_at=model.deadline_at.isoformat() if model.deadline_at else None,
        expires_at=model.expires_at.isoformat() if model.expires_at else None,
        maintenance_window=model.maintenance_window,
        reboot_policy=model.reboot_policy,
        emergency=model.emergency,
        requires_second_approval=model.requires_second_approval,
        template_name=model.template_name,
    )
    result["protocol_effect_immediate"] = not model.dry_run
    result["requires_restart_for_protocol_effect"] = False
    if not model.dry_run:
        ctx.services.refresh_catalog()
    ctx.services.store.audit(
        "approval-dry-run" if model.dry_run else "approval-write",
        "allowed",
        ctx.client_address,
        {
            "update_id": update_id,
            "target_group": model.target_group,
            "state": model.state,
            "changed": result["changed"],
            "justification": model.justification,
        },
        ctx.correlation_id,
        actor=ctx.actor,
        object_type="approval",
        object_id=f"{update_id}:{model.target_group}",
        before={"state": result.get("previous_state")},
        after={"state": model.state, "policy": result.get("policy")},
        justification=model.justification,
    )
    return encode_json(result, status=200 if model.dry_run else 201)


def approval_second_approval(ctx: RequestContext) -> Response:
    suffix = ctx.path.removeprefix("/api/v1/approvals/").strip("/")
    parts = suffix.split("/")
    if len(parts) != 2 or parts[1] != "second-approval":
        return encode_json({"error": "approval action not found"}, status=404)
    try:
        approval_id = int(parts[0])
    except ValueError:
        return encode_json({"error": "approval ID must be an integer"}, status=400)
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = ApprovalSecondApproval.model_validate(payload)
        result = ctx.services.store.second_approve(
            approval_id,
            ctx.actor,
            model.justification,
        )
    except ValidationError as exc:
        return encode_json(
            {"error": "second approval validation failed", "details": exc.errors()},
            status=422,
        )
    except LookupError:
        return encode_json({"error": "approval not found"}, status=404)
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=409)
    ctx.services.store.audit(
        "approval-second-approval",
        "completed",
        ctx.client_address,
        {"approval_id": approval_id},
        ctx.correlation_id,
        actor=ctx.actor,
        object_type="approval",
        object_id=str(approval_id),
        before={"second_approver": None},
        after={"second_approver": ctx.actor},
        justification=model.justification,
    )
    result["protocol_effect_immediate"] = True
    ctx.services.refresh_catalog()
    return encode_json(result, status=201)


def approval_dry_run(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    return _management_approval(ctx, payload, dry_run=True)


def _management_approval(ctx: RequestContext, payload: dict, dry_run: bool) -> Response:
    payload, template_error = _apply_approval_template(ctx, payload)
    if template_error:
        return template_error
    try:
        model = ManagementApprovalRequest.model_validate(payload)
    except ValidationError as exc:
        return encode_json(
            {"error": "management approval validation failed", "details": exc.errors()},
            status=422,
        )
    if model.apply_to_children:
        try:
            model.group_ids = ctx.services.store.group_ids_with_descendants(model.group_ids)
        except KeyError as exc:
            return encode_json({"error": f"computer group not found: {exc.args[0]}"}, status=404)
    allowed_group_ids = _allowed_wsus_group_ids(ctx)
    if allowed_group_ids is not None:
        denied_group_ids = set(model.group_ids) - allowed_group_ids
        if denied_group_ids:
            return _scope_denied(ctx, "computer-group", sorted(denied_group_ids)[0])
    if (
        ctx.services.settings.deployment_mode == "production"
        and not dry_run
        and not model.justification
    ):
        return encode_json(
            {"error": "justification is required for production approval changes"},
            status=422,
        )
    impact = ctx.services.store.approval_impact(model.update_ids, model.group_ids)
    response: dict[str, object] = {
        "dry_run": dry_run,
        "state": model.state,
        "protocol_effect_immediate": not dry_run,
        "requires_restart_for_protocol_effect": False,
        "policy": {
            "justification": model.justification,
            "deadline_at": model.deadline_at.isoformat() if model.deadline_at else None,
            "expires_at": model.expires_at.isoformat() if model.expires_at else None,
            "maintenance_window": model.maintenance_window,
            "reboot_policy": model.reboot_policy,
            "emergency": model.emergency,
            "requires_second_approval": model.requires_second_approval,
            "template_name": model.template_name,
            "apply_to_children": model.apply_to_children,
        },
        **impact,
    }
    if dry_run:
        ctx.services.store.audit(
            "management-approval-dry-run",
            "blocked" if impact["blocked_reasons"] else "allowed",
            ctx.client_address,
            {
                "affected_update_count": impact["affected_update_count"],
                "affected_group_count": impact["affected_group_count"],
                "affected_host_count": impact["affected_host_count"],
                "blocked_reasons": impact["blocked_reasons"],
            },
            ctx.correlation_id,
        )
        return encode_json(response)
    if impact["blocked_reasons"]:
        return encode_json(response, status=422)

    operation_count = len(model.update_ids) * len(model.group_ids)
    job_id = ctx.services.store.create_job(
        "bulk-approval",
        ctx.actor,
        operation_count,
        {
            "update_ids": model.update_ids,
            "group_ids": model.group_ids,
            "state": model.state,
            "source": model.source,
            "policy": response["policy"],
        },
    )
    ctx.services.store.update_job(job_id, "running", 0)
    changed = 0
    completed = 0
    try:
        groups_by_id = {int(item["id"]): item for item in impact["groups"]}
        for update_id in model.update_ids:
            for group_id in model.group_ids:
                group = groups_by_id[group_id]
                if model.state == "same-as-parent":
                    result = ctx.services.store.clear_group_approval(
                        update_id,
                        group_id,
                        ctx.actor,
                        model.source,
                        model.justification or "same-as-parent",
                    )
                else:
                    result = ctx.services.store.set_approval(
                        update_id=update_id,
                        target_group=str(group["name"]),
                        state=model.state,
                        actor=ctx.actor,
                        source=model.source,
                        group_id=group_id,
                        justification=model.justification or "legacy-lab-no-justification",
                        deadline_at=model.deadline_at.isoformat() if model.deadline_at else None,
                        expires_at=model.expires_at.isoformat() if model.expires_at else None,
                        maintenance_window=model.maintenance_window,
                        reboot_policy=model.reboot_policy,
                        emergency=model.emergency,
                        requires_second_approval=model.requires_second_approval,
                        template_name=model.template_name,
                    )
                changed += int(bool(result["changed"]))
                completed += 1
        job = ctx.services.store.update_job(
            job_id,
            "completed",
            completed,
            {"changed_approval_count": changed, **impact},
        )
    except Exception as exc:
        ctx.services.store.update_job(
            job_id,
            "failed",
            completed,
            error_text=f"{type(exc).__name__}: {exc}",
        )
        raise
    response.update(
        {
            "job_id": job_id,
            "job_state": job["state"],
            "approval_operation_count": operation_count,
            "changed_approval_count": changed,
        }
    )
    ctx.services.refresh_catalog()
    ctx.services.store.audit(
        "management-approval-commit",
        "completed",
        ctx.client_address,
        {
            "job_id": job_id,
            "operation_count": operation_count,
            "changed_approval_count": changed,
        },
        ctx.correlation_id,
        actor=ctx.actor,
        object_type="approval-batch",
        object_id=str(job_id),
        before=None,
        after={
            "state": model.state,
            "update_ids": model.update_ids,
            "group_ids": model.group_ids,
            "policy": response["policy"],
        },
        justification=model.justification,
    )
    return encode_json(response, status=201)


def _apply_approval_template(
    ctx: RequestContext, payload: dict[str, Any]
) -> tuple[dict[str, Any], Response | None]:
    template_name = payload.get("template_name")
    if template_name is None:
        return payload, None
    if not isinstance(template_name, str) or not template_name.strip():
        return payload, None
    template = ctx.services.store.get_approval_template_by_name(template_name.strip())
    if template is None:
        return payload, encode_json({"error": "approval template not found"}, status=404)
    result = dict(payload)
    now = datetime.now(timezone.utc)
    defaults: dict[str, Any] = {
        "maintenance_window": template["maintenance_window"],
        "reboot_policy": template["reboot_policy"],
        "emergency": template["emergency"],
        "requires_second_approval": template["requires_second_approval"],
    }
    if template.get("deadline_offset_days") is not None:
        defaults["deadline_at"] = (
            now + timedelta(days=int(template["deadline_offset_days"]))
        ).isoformat()
    if template.get("expiry_offset_days") is not None:
        defaults["expires_at"] = (
            now + timedelta(days=int(template["expiry_offset_days"]))
        ).isoformat()
    for key, value in defaults.items():
        if key not in result:
            result[key] = value
    result["template_name"] = str(template["name"])
    return result, None


def approval_templates(ctx: RequestContext) -> Response:
    query, error = _collection_query(
        ctx,
        allowed_sorts={
            "id",
            "name",
            "created_at",
            "updated_at",
            "deadline_offset_days",
            "expiry_offset_days",
            "reboot_policy",
        },
        allowed_filters={
            "id",
            "name",
            "reboot_policy",
            "emergency",
            "requires_second_approval",
        },
        default_sort="name",
        default_order="asc",
    )
    if error:
        return error
    assert query is not None
    return encode_json(ctx.services.store.query_approval_templates(**query))


def approval_template_create(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        supplied = ApprovalTemplateCreate.model_validate(payload)
        template = ctx.services.store.create_approval_template(
            supplied.model_dump(mode="json"), ctx.actor
        )
    except ValidationError as exc:
        return encode_json(
            {"error": "approval template validation failed", "details": exc.errors()},
            status=422,
        )
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=409)
    ctx.services.store.audit(
        "approval-template-create",
        "allowed",
        ctx.client_address,
        {"template_id": template["id"]},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="approval-template",
        object_id=str(template["id"]),
        after=template,
    )
    return encode_json(template, status=201)


def _approval_template_id(ctx: RequestContext) -> tuple[int | None, Response | None]:
    suffix = ctx.path.removeprefix("/api/v1/approval-templates/").strip("/")
    if not suffix.isdigit() or int(suffix) < 1:
        return None, encode_json({"error": "invalid approval template id"}, status=400)
    return int(suffix), None


def approval_template_detail(ctx: RequestContext) -> Response:
    template_id, error = _approval_template_id(ctx)
    if error:
        return error
    assert template_id is not None
    template = ctx.services.store.get_approval_template(template_id)
    return (
        encode_json(template)
        if template is not None
        else encode_json({"error": "approval template not found"}, status=404)
    )


def approval_template_update(ctx: RequestContext) -> Response:
    template_id, error = _approval_template_id(ctx)
    if error:
        return error
    assert template_id is not None
    existing = ctx.services.store.get_approval_template(template_id)
    if existing is None:
        return encode_json({"error": "approval template not found"}, status=404)
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        supplied = ApprovalTemplateUpdate.model_validate(payload)
        changes = supplied.model_dump(exclude_unset=True, mode="json")
        candidate = {
            key: existing[key]
            for key in (
                "name",
                "description",
                "deadline_offset_days",
                "expiry_offset_days",
                "maintenance_window",
                "reboot_policy",
                "emergency",
                "requires_second_approval",
            )
        }
        candidate.update(changes)
        ApprovalTemplateCreate.model_validate(candidate)
        updated = ctx.services.store.update_approval_template(template_id, changes, ctx.actor)
    except ValidationError as exc:
        return encode_json(
            {"error": "approval template validation failed", "details": exc.errors()},
            status=422,
        )
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=409)
    assert updated is not None
    ctx.services.store.audit(
        "approval-template-update",
        "allowed",
        ctx.client_address,
        {"template_id": template_id},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="approval-template",
        object_id=str(template_id),
        before=existing,
        after=updated,
    )
    return encode_json(updated)


def approval_template_delete(ctx: RequestContext) -> Response:
    template_id, error = _approval_template_id(ctx)
    if error:
        return error
    assert template_id is not None
    existing = ctx.services.store.get_approval_template(template_id)
    if existing is None:
        return encode_json({"error": "approval template not found"}, status=404)
    ctx.services.store.delete_approval_template(template_id)
    ctx.services.store.audit(
        "approval-template-delete",
        "allowed",
        ctx.client_address,
        {"template_id": template_id},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="approval-template",
        object_id=str(template_id),
        before=existing,
    )
    return Response(status=204, body=b"")


def automatic_approval_rules(ctx: RequestContext) -> Response:
    items = ctx.services.store.list_automatic_approval_rules()
    allowed_group_ids = _allowed_wsus_group_ids(ctx)
    if allowed_group_ids is not None:
        items = [
            item
            for item in items
            if set(int(group_id) for group_id in item["group_ids"]) <= allowed_group_ids
        ]
    return encode_json({"items": items, "total": len(items)})


def automatic_approval_rule_create(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        supplied = AutomaticApprovalRuleWrite.model_validate(payload)
        allowed_group_ids = _allowed_wsus_group_ids(ctx)
        denied_group_ids = set(supplied.group_ids) - (allowed_group_ids or set())
        if allowed_group_ids is not None and denied_group_ids:
            return _scope_denied(ctx, "computer-group", sorted(denied_group_ids)[0])
        rule = ctx.services.store.create_automatic_approval_rule(supplied.model_dump(mode="json"))
        reconciliation = ctx.services.store.reconcile_automatic_approval_rules()
    except ValidationError as exc:
        return encode_json(
            {"error": "automatic approval rule validation failed", "details": exc.errors()},
            status=422,
        )
    except KeyError:
        return encode_json({"error": "computer group not found"}, status=404)
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=409)
    ctx.services.store.audit(
        "automatic-approval-rule-create",
        "allowed",
        ctx.client_address,
        {"rule_id": rule["id"], "reconciliation": reconciliation},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="automatic-approval-rule",
        object_id=str(rule["id"]),
        after=rule,
        justification=str(rule["justification"]),
    )
    return encode_json({**rule, "reconciliation": reconciliation}, status=201)


def _automatic_approval_rule_id(ctx: RequestContext) -> tuple[int | None, Response | None]:
    suffix = ctx.path.removeprefix("/api/v1/automatic-approval-rules/").strip("/")
    if not suffix.isdigit() or int(suffix) < 1:
        return None, encode_json({"error": "invalid automatic approval rule id"}, status=400)
    return int(suffix), None


def automatic_approval_rule_update(ctx: RequestContext) -> Response:
    rule_id, error = _automatic_approval_rule_id(ctx)
    if error:
        return error
    assert rule_id is not None
    existing = next(
        (
            item
            for item in ctx.services.store.list_automatic_approval_rules()
            if item["id"] == rule_id
        ),
        None,
    )
    if existing is None:
        return encode_json({"error": "automatic approval rule not found"}, status=404)
    allowed_group_ids = _allowed_wsus_group_ids(ctx)
    if allowed_group_ids is not None and not set(existing["group_ids"]) <= allowed_group_ids:
        return _scope_denied(ctx, "automatic-approval-rule", rule_id)
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        supplied = AutomaticApprovalRuleWrite.model_validate(payload)
        allowed_group_ids = _allowed_wsus_group_ids(ctx)
        denied_group_ids = set(supplied.group_ids) - (allowed_group_ids or set())
        if allowed_group_ids is not None and denied_group_ids:
            return _scope_denied(ctx, "computer-group", sorted(denied_group_ids)[0])
        updated = ctx.services.store.update_automatic_approval_rule(
            rule_id, supplied.model_dump(mode="json")
        )
        reconciliation = ctx.services.store.reconcile_automatic_approval_rules()
    except ValidationError as exc:
        return encode_json(
            {"error": "automatic approval rule validation failed", "details": exc.errors()},
            status=422,
        )
    except KeyError:
        return encode_json({"error": "computer group not found"}, status=404)
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=409)
    assert updated is not None
    ctx.services.store.audit(
        "automatic-approval-rule-update",
        "allowed",
        ctx.client_address,
        {"rule_id": rule_id, "reconciliation": reconciliation},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="automatic-approval-rule",
        object_id=str(rule_id),
        before=existing,
        after=updated,
        justification=str(updated["justification"]),
    )
    return encode_json({**updated, "reconciliation": reconciliation})


def automatic_approval_rule_delete(ctx: RequestContext) -> Response:
    rule_id, error = _automatic_approval_rule_id(ctx)
    if error:
        return error
    assert rule_id is not None
    existing = next(
        (
            item
            for item in ctx.services.store.list_automatic_approval_rules()
            if item["id"] == rule_id
        ),
        None,
    )
    if existing is None:
        return encode_json({"error": "automatic approval rule not found"}, status=404)
    allowed_group_ids = _allowed_wsus_group_ids(ctx)
    if allowed_group_ids is not None and not set(existing["group_ids"]) <= allowed_group_ids:
        return _scope_denied(ctx, "automatic-approval-rule", rule_id)
    ctx.services.store.delete_automatic_approval_rule(rule_id)
    ctx.services.store.audit(
        "automatic-approval-rule-delete",
        "allowed",
        ctx.client_address,
        {"rule_id": rule_id},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="automatic-approval-rule",
        object_id=str(rule_id),
        before=existing,
        justification="Rule deleted; existing approvals are retained as in WSUS.",
    )
    return Response(status=204, body=b"")


def directory_status(ctx: RequestContext) -> Response:
    settings = ctx.services.settings
    return encode_json(
        ctx.services.store.directory_status(
            settings.directory_enabled, settings.directory_sync_interval_minutes
        )
    )


def directory_users(ctx: RequestContext) -> Response:
    search = (ctx.query.get("search") or [""])[0].strip()
    try:
        limit = min(max(int((ctx.query.get("limit") or ["25"])[0]), 1), 100)
    except ValueError:
        return encode_json({"error": "limit must be an integer"}, status=400)
    directory = ctx.services.directory
    if directory is None:
        return encode_json({"error": "Active Directory provider is unavailable"}, status=503)
    try:
        users = directory.search_users(search, limit)
    except DirectoryError as exc:
        return encode_json({"error": str(exc)}, status=409)
    return encode_json({"items": users, "total": len(users), "search": search})


def directory_groups(ctx: RequestContext) -> Response:
    search = (ctx.query.get("search") or [""])[0].strip()
    try:
        limit = min(max(int((ctx.query.get("limit") or ["500"])[0]), 1), 1000)
    except ValueError:
        return encode_json({"error": "limit must be an integer"}, status=400)
    items = ctx.services.store.list_directory_groups(search, limit)
    return encode_json({"items": items, "total": len(items), "search": search})


def _directory_settings_payload(settings) -> dict[str, Any]:
    return {
        "enabled": settings.directory_enabled,
        "url": settings.directory_url,
        "domain": settings.directory_domain,
        "base_dn": settings.directory_base_dn,
        "bind_dn": settings.directory_bind_dn,
        "bind_secret_configured": bool(settings.directory_bind_password),
        "validate_tls": settings.directory_validate_tls,
        "ca_file": _redact_path(settings.directory_ca_file),
        "computer_search_base": settings.directory_computer_search_base,
        "user_search_base": settings.directory_user_search_base,
        "group_search_base": settings.directory_group_search_base,
        "sync_interval_minutes": settings.directory_sync_interval_minutes,
        "session_minutes": settings.directory_session_minutes,
        "group_role_mappings": list(settings.directory_group_role_mappings),
        "ad_authentication_enabled": settings.auth_mode == "ad",
    }


def directory_settings(ctx: RequestContext) -> Response:
    return encode_json(_directory_settings_payload(ctx.services.settings))


def directory_settings_write(ctx: RequestContext) -> Response:
    if ctx.principal is None or "Global Administrator" not in ctx.principal.roles:
        ctx.services.store.audit(
            "directory-settings-update",
            "denied",
            ctx.client_address,
            {"reason": "global-administrator-required"},
            ctx.correlation_id,
            actor=ctx.actor,
            actor_roles=ctx.principal.roles if ctx.principal else (),
        )
        return encode_json({"error": "Global Administrator role is required"}, status=403)
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = DirectorySettingsWrite.model_validate(payload)
    except ValidationError as exc:
        return encode_json(
            {"error": "directory settings validation failed", "details": exc.errors()},
            status=422,
        )
    current = ctx.services.settings
    updated = replace(
        current,
        directory_enabled=model.enabled,
        directory_url=model.url,
        directory_domain=model.domain,
        directory_base_dn=model.base_dn,
        directory_bind_dn=model.bind_dn,
        directory_bind_password=model.bind_password or current.directory_bind_password,
        directory_validate_tls=model.validate_tls,
        directory_ca_file=model.ca_file,
        directory_computer_search_base=model.computer_search_base or model.base_dn,
        directory_user_search_base=model.user_search_base or model.base_dn,
        directory_group_search_base=model.group_search_base or model.base_dn,
        directory_sync_interval_minutes=model.sync_interval_minutes,
        directory_session_minutes=model.session_minutes,
        directory_group_role_mappings=tuple(model.group_role_mappings),
    )
    try:
        _validate(updated)
        save_directory_config(updated.directory_config_path, updated)
    except (OSError, RuntimeError, ValueError) as exc:
        return encode_json({"error": f"directory settings were not saved: {exc}"}, status=422)
    before = _directory_settings_payload(current)
    ctx.services.reconfigure_directory(updated)
    after = _directory_settings_payload(updated)
    ctx.services.store.audit(
        "directory-settings-update",
        "allowed",
        ctx.client_address,
        {"bind_secret_rotated": model.bind_password is not None},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles,
        object_type="directory-settings",
        object_id=model.domain,
        before=before,
        after=after,
        justification=model.justification,
    )
    return encode_json(
        {
            **after,
            "applied": True,
            "scheduled_sync_requires_service_restart": True,
        }
    )


def directory_sync(ctx: RequestContext) -> Response:
    if not ctx.services.settings.directory_enabled:
        return encode_json({"error": "Active Directory integration is disabled"}, status=409)
    try:
        result = ctx.services.sync_directory(ctx.actor)
    except (DirectoryError, RuntimeError) as exc:
        ctx.services.store.audit(
            "directory-sync",
            "failed",
            ctx.client_address,
            {"error": str(exc)},
            ctx.correlation_id,
            actor=ctx.actor,
        )
        return encode_json({"error": str(exc)}, status=502)
    ctx.services.store.audit(
        "directory-sync", "allowed", ctx.client_address, result, ctx.correlation_id, actor=ctx.actor
    )
    return encode_json(result, status=202)


def directory_tree(ctx: RequestContext) -> Response:
    host_ids, computer_ids = _resource_scope(ctx)
    return encode_json(ctx.services.store.directory_tree(computer_ids, host_ids))


def directory_tree_root(ctx: RequestContext) -> Response:
    host_ids, computer_ids = _resource_scope(ctx)
    return encode_json(ctx.services.store.directory_tree_root(computer_ids, host_ids))


def directory_tree_children(ctx: RequestContext) -> Response:
    query, error = _collection_query(
        ctx,
        allowed_sorts={"name", "object_type", "distinguished_name"},
        allowed_filters={"parent_id"},
        default_sort="name",
        default_order="asc",
    )
    if error:
        return error
    assert query is not None
    parent_id = query["filters"].get("parent_id", "").strip()
    if not parent_id or len(parent_id) > 4096:
        return encode_json(
            {"error": "parent_id is required and must not exceed 4096 characters"}, status=400
        )
    host_ids, computer_ids = _resource_scope(ctx)
    try:
        result = ctx.services.store.directory_tree_children(
            parent_id,
            query["page"],
            query["page_size"],
            query["sort"],
            query["order"],
            computer_ids,
            host_ids,
        )
    except KeyError:
        return encode_json({"error": "directory parent node not found"}, status=404)
    return encode_json(result)


def directory_search(ctx: RequestContext) -> Response:
    query, error = _collection_query(
        ctx,
        allowed_sorts={"name"},
        allowed_filters=set(),
        default_sort="name",
        default_order="asc",
    )
    if error:
        return error
    assert query is not None
    if not query["search"]:
        return encode_json({"error": "q or search is required"}, status=400)
    host_ids, computer_ids = _resource_scope(ctx)
    return encode_json(
        ctx.services.store.directory_search(
            query["search"], query["page"], query["page_size"], computer_ids, host_ids
        )
    )


def directory_computers(ctx: RequestContext) -> Response:
    query, error = _collection_query(
        ctx,
        allowed_sorts={
            "id",
            "sam_account_name",
            "dns_host_name",
            "distinguished_name",
            "operating_system",
            "updated_at",
        },
        allowed_filters={"id", "enabled", "managed_host_id", "source", "evidence_state"},
        default_sort="distinguished_name",
        default_order="asc",
    )
    if error:
        return error
    assert query is not None
    _, computer_ids = _resource_scope(ctx)
    return encode_json(
        ctx.services.store.query_directory_computers(**query, allowed_computer_ids=computer_ids)
    )


def directory_computer_detail(ctx: RequestContext) -> Response:
    try:
        computer_id = int(ctx.path.removeprefix("/api/v1/directory/computers/").split("/")[0])
    except ValueError:
        return encode_json({"error": "directory computer id must be an integer"}, status=400)
    record = ctx.services.store.get_directory_computer(computer_id)
    if record is None:
        return encode_json({"error": "directory computer not found"}, status=404)
    _, computer_ids = _resource_scope(ctx)
    if computer_ids is not None and computer_id not in computer_ids:
        return _scope_denied(ctx, "directory-computer", computer_id)
    return encode_json(record)


def directory_non_domain_clients(ctx: RequestContext) -> Response:
    query, error = _collection_query(
        ctx,
        allowed_sorts={"id", "display_name", "last_contacted_at", "ip_address"},
        allowed_filters={"source", "scan_status"},
        default_sort="display_name",
        default_order="asc",
    )
    if error:
        return error
    assert query is not None
    host_ids, _ = _resource_scope(ctx)
    items = ctx.services.store.non_domain_clients(host_ids)
    search = str(query["search"]).lower()
    if search:
        items = [
            item
            for item in items
            if search
            in " ".join(
                str(item.get(key) or "")
                for key in ("display_name", "reported_hostname", "fqdn", "ip_address")
            ).lower()
        ]
    for key, value in query["filters"].items():
        items = [item for item in items if str(item.get(key)) == value]
    items.sort(
        key=lambda item: (item.get(query["sort"]) is None, item.get(query["sort"])),
        reverse=query["order"] == "desc",
    )
    total = len(items)
    start = (query["page"] - 1) * query["page_size"]
    return encode_json(
        {
            "items": items[start : start + query["page_size"]],
            "page": query["page"],
            "page_size": query["page_size"],
            "total": total,
            "search": query["search"],
            "sort": query["sort"],
            "order": query["order"],
            "filters": query["filters"],
        }
    )


def admin_scopes(ctx: RequestContext) -> Response:
    query, error = _collection_query(
        ctx,
        allowed_sorts={"id", "principal_subject", "name", "created_at", "updated_at"},
        allowed_filters={"id", "principal_subject", "enabled", "created_by"},
        default_sort="updated_at",
    )
    if error:
        return error
    assert query is not None
    return encode_json(ctx.services.store.query_admin_scopes(**query))


def admin_scope_create(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = AdminScopeCreate.model_validate(payload)
    except ValidationError as exc:
        return encode_json(
            {"error": "scope validation failed", "details": exc.errors()}, status=422
        )
    result = ctx.services.store.create_admin_scope(model.model_dump(), ctx.actor)
    ctx.services.store.audit(
        "admin-scope-create",
        "allowed",
        ctx.client_address,
        {},
        ctx.correlation_id,
        actor=ctx.actor,
        object_type="admin-scope",
        object_id=str(result["id"]),
        after=result,
    )
    return encode_json(result, status=201)


def admin_scope_update(ctx: RequestContext) -> Response:
    try:
        scope_id = int(ctx.path.removeprefix("/api/v1/admin/scopes/").split("/")[0])
    except ValueError:
        return encode_json({"error": "scope id must be an integer"}, status=400)
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = AdminScopeUpdate.model_validate(payload)
    except ValidationError as exc:
        return encode_json(
            {"error": "scope validation failed", "details": exc.errors()}, status=422
        )
    before = next(
        (
            item
            for item in ctx.services.store.query_admin_scopes(
                1, 1, "", "id", "asc", {"id": str(scope_id)}
            )["items"]
        ),
        None,
    )
    result = ctx.services.store.update_admin_scope(scope_id, model.model_dump(exclude_none=True))
    if result is None:
        return encode_json({"error": "scope not found"}, status=404)
    ctx.services.store.audit(
        "admin-scope-update",
        "allowed",
        ctx.client_address,
        {},
        ctx.correlation_id,
        actor=ctx.actor,
        object_type="admin-scope",
        object_id=str(scope_id),
        before=before,
        after=result,
    )
    return encode_json(result)


def admin_scope_delete(ctx: RequestContext) -> Response:
    try:
        scope_id = int(ctx.path.removeprefix("/api/v1/admin/scopes/").split("/")[0])
    except ValueError:
        return encode_json({"error": "scope id must be an integer"}, status=400)
    before = ctx.services.store.delete_admin_scope(scope_id)
    if before is None:
        return encode_json({"error": "scope not found"}, status=404)
    ctx.services.store.audit(
        "admin-scope-delete",
        "allowed",
        ctx.client_address,
        {},
        ctx.correlation_id,
        actor=ctx.actor,
        object_type="admin-scope",
        object_id=str(scope_id),
        before=before,
    )
    return Response(status=204)


def _onboarding_preview(ctx: RequestContext) -> tuple[dict[str, Any] | None, Response | None]:
    payload, error = _json_object(ctx)
    if error:
        return None, error
    try:
        model = OnboardingRequest.model_validate(payload)
    except ValidationError as exc:
        return None, encode_json(
            {"error": "onboarding validation failed", "details": exc.errors()}, status=422
        )
    _, allowed_ids = _resource_scope(ctx)
    targets = []
    for target_id in model.directory_computer_ids:
        record = ctx.services.store.get_directory_computer(target_id)
        if record is None:
            return None, encode_json(
                {"error": f"directory computer {target_id} not found"}, status=404
            )
        if allowed_ids is not None and target_id not in allowed_ids:
            return None, _scope_denied(ctx, "directory-computer", target_id)
        targets.append(record)
    domain_strategy = "gpo" if model.strategy == "auto" else model.strategy
    script = _onboarding_script(model.server_url) if domain_strategy == "script" else None
    return {
        "targets": targets,
        "target_count": len(targets),
        "strategy": domain_strategy,
        "server_url": model.server_url,
        "justification": model.justification,
        "script": script,
        "gpo_plan": {
            "preferred": domain_strategy == "gpo",
            "registry_policy": {
                "WUServer": model.server_url,
                "WUStatusServer": model.server_url,
                "UseWUServer": 1,
            },
            "execution": "administrator-approved Group Policy change only",
        },
        "warnings": [],
        "blocked_reasons": [],
    }, None


def onboarding_dry_run(ctx: RequestContext) -> Response:
    result, error = _onboarding_preview(ctx)
    return error or encode_json(result)


def onboarding_create(ctx: RequestContext) -> Response:
    result, error = _onboarding_preview(ctx)
    if error:
        return error
    assert result is not None
    plan = ctx.services.store.create_onboarding_plan(
        result["targets"],
        result["strategy"],
        ctx.actor,
        result["server_url"],
        result["justification"],
        result["script"],
    )
    ctx.services.store.audit(
        "client-onboarding-create",
        "allowed",
        ctx.client_address,
        {"target_count": result["target_count"], "strategy": result["strategy"]},
        ctx.correlation_id,
        actor=ctx.actor,
        object_type="onboarding-plan",
        object_id=str(plan["id"]),
        justification=result["justification"],
    )
    return encode_json({**plan, "gpo_plan": result["gpo_plan"]}, status=202)


def _onboarding_script(server_url: str) -> str:
    escaped = server_url.replace("'", "''")
    return f"""# Generated by Tekmyster WSUS. Review before local execution.\n$ErrorActionPreference = 'Stop'\n$server = '{escaped}'\n$wu = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate'\n$au = Join-Path $wu 'AU'\nNew-Item -Path $au -Force | Out-Null\nSet-ItemProperty -Path $wu -Name WUServer -Value $server -Type String\nSet-ItemProperty -Path $wu -Name WUStatusServer -Value $server -Type String\nSet-ItemProperty -Path $au -Name UseWUServer -Value 1 -Type DWord\nRestart-Service -Name wuauserv -Force\nif (Get-Command UsoClient.exe -ErrorAction SilentlyContinue) {{ UsoClient.exe RefreshSettings }}\n"""


def hosts(ctx: RequestContext) -> Response:
    query, error = _collection_query(
        ctx,
        allowed_sorts={
            "id",
            "display_name",
            "reported_hostname",
            "fqdn",
            "wsus_client_id",
            "ip_address",
            "os_name",
            "os_build",
            "architecture",
            "agent_version",
            "last_contacted_at",
            "last_scan_at",
            "scan_status",
            "reboot_required",
            "source",
            "evidence_state",
        },
        allowed_filters={
            "id",
            "reported_hostname",
            "fqdn",
            "wsus_client_id",
            "ip_address",
            "os_name",
            "os_build",
            "architecture",
            "agent_version",
            "scan_status",
            "reboot_required",
            "group_id",
            "source",
            "evidence_state",
        },
        default_sort="last_contacted_at",
    )
    if error:
        return error
    assert query is not None
    host_ids, _ = _resource_scope(ctx)
    return encode_json(ctx.services.store.query_hosts(**query, allowed_host_ids=host_ids))


def host_detail(ctx: RequestContext) -> Response:
    parts = ctx.path.removeprefix("/api/v1/hosts/").split("/")
    try:
        host_id = int(parts[0])
    except ValueError:
        return encode_json({"error": "host id must be an integer"}, status=400)
    host_ids, _ = _resource_scope(ctx)
    if host_ids is not None and host_id not in host_ids:
        return _scope_denied(ctx, "host", host_id)
    if len(parts) == 1:
        host = ctx.services.store.get_host_management(host_id)
        return (
            encode_json(host)
            if host is not None
            else encode_json({"error": "host not found"}, status=404)
        )
    if len(parts) == 2 and parts[1] == "update-state":
        query, error = _collection_query(
            ctx,
            allowed_sorts={"id", "title", "state", "arrival_date"},
            allowed_filters={"state", "classification", "severity"},
            default_sort="state",
            default_order="asc",
        )
        if error:
            return error
        assert query is not None
        result = ctx.services.store.query_host_update_states(host_id, **query)
        return (
            encode_json(result)
            if result is not None
            else encode_json({"error": "host not found"}, status=404)
        )
    return encode_json({"error": "host route not found"}, status=404)


def host_write(ctx: RequestContext) -> Response:
    parts = ctx.path.removeprefix("/api/v1/hosts/").split("/")
    if len(parts) != 2 or parts[1] != "update-state":
        return encode_json({"error": "host write route not found"}, status=404)
    try:
        host_id = int(parts[0])
    except ValueError:
        return encode_json({"error": "host id must be an integer"}, status=400)
    host_ids, _ = _resource_scope(ctx)
    if host_ids is not None and host_id not in host_ids:
        return _scope_denied(ctx, "host", host_id)
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = HostUpdateStateWrite.model_validate(payload)
        result = ctx.services.store.record_host_update_state(
            host_id=host_id,
            update_id=model.update_id,
            state=model.state,
            source=model.source,
            evidence_state=model.evidence_state,
            evidence_reference=model.evidence_reference,
            observed_at=model.observed_at,
            actor=ctx.actor,
        )
    except ValidationError as exc:
        return encode_json(
            {"error": "host update-state validation failed", "details": exc.errors()}, status=422
        )
    except KeyError as exc:
        return encode_json({"error": f"{exc.args[0]} not found"}, status=404)
    ctx.services.store.audit(
        "host-update-state-write",
        "allowed",
        ctx.client_address,
        {"host_id": host_id, "update_id": model.update_id.lower(), "state": model.state},
        ctx.correlation_id,
    )
    return encode_json(result, status=201)


def host_identity_action(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = HostIdentityAction.model_validate(payload)
        host_ids, _ = _resource_scope(ctx)
        if host_ids is not None:
            denied = {model.canonical_host_id, model.related_host_id} - host_ids
            if denied:
                return _scope_denied(ctx, "host", sorted(denied)[0])
        result = ctx.services.store.apply_host_identity_action(
            canonical_host_id=model.canonical_host_id,
            related_host_id=model.related_host_id,
            action=model.action,
            actor=ctx.actor,
            reason=model.reason,
            dry_run=model.dry_run,
        )
    except ValidationError as exc:
        return encode_json(
            {"error": "host identity action validation failed", "details": exc.errors()},
            status=422,
        )
    except KeyError:
        return encode_json({"error": "host not found"}, status=404)
    ctx.services.store.audit(
        "host-identity-action-dry-run" if model.dry_run else "host-identity-action",
        "allowed",
        ctx.client_address,
        {
            "canonical_host_id": model.canonical_host_id,
            "related_host_id": model.related_host_id,
            "action": model.action,
            "state_conflict_count": len(result["state_conflicts"]),
            "changed": result["changed"],
        },
        ctx.correlation_id,
    )
    return encode_json(result, status=200 if model.dry_run else 201)


def groups(ctx: RequestContext) -> Response:
    query, error = _collection_query(
        ctx,
        allowed_sorts={
            "id",
            "name",
            "type",
            "member_count",
            "created_at",
            "updated_at",
            "parent_id",
        },
        allowed_filters={"id", "name", "type", "parent_id", "include_builtin"},
        default_sort="name",
        default_order="asc",
    )
    if error:
        return error
    assert query is not None
    return encode_json(
        ctx.services.store.query_groups(**query, allowed_group_ids=_allowed_wsus_group_ids(ctx))
    )


def group_create(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = ManagementGroupCreate.model_validate(payload)
        created_group = ctx.services.store.create_test_group(
            model.name,
            model.description,
            ctx.actor,
            model.type,
            model.rule.model_dump(mode="json") if model.rule else None,
            model.parent_id,
        )
    except ValidationError as exc:
        return encode_json(
            {"error": "group validation failed", "details": exc.errors()}, status=422
        )
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=409)
    if model.type == "dynamic":
        ctx.services.store.refresh_dynamic_group(int(created_group["id"]), ctx.actor)
    group = ctx.services.store.get_group_management(int(created_group["id"]))
    if group is None:
        return encode_json({"error": "created group could not be read back"}, status=500)
    ctx.services.store.audit(
        "management-group-create",
        "allowed",
        ctx.client_address,
        {"group_id": group["id"], "type": group["type"]},
        ctx.correlation_id,
    )
    return encode_json(group, status=201)


def group_detail(ctx: RequestContext) -> Response:
    suffix = ctx.path.removeprefix("/api/v1/groups/")
    if "/" in suffix:
        return encode_json({"error": "group route not found"}, status=404)
    try:
        group_id = int(suffix)
    except ValueError:
        return encode_json({"error": "group id must be an integer"}, status=400)
    group = ctx.services.store.get_group_management(group_id)
    return (
        encode_json(group)
        if group is not None
        else encode_json({"error": "group not found"}, status=404)
    )


def group_members_write(ctx: RequestContext) -> Response:
    parts = ctx.path.removeprefix("/api/v1/groups/").split("/")
    if len(parts) == 2 and parts[1] == "refresh":
        host_ids, _ = _resource_scope(ctx)
        if host_ids is not None:
            return _scope_denied(ctx, "dynamic-group-refresh", parts[0])
        try:
            group_id = int(parts[0])
            result = ctx.services.store.refresh_dynamic_group(group_id, ctx.actor)
        except ValueError as exc:
            return encode_json({"error": str(exc)}, status=409)
        except KeyError:
            return encode_json({"error": "group not found"}, status=404)
        ctx.services.store.audit(
            "dynamic-group-refresh",
            "allowed",
            ctx.client_address,
            result,
            ctx.correlation_id,
            actor=ctx.actor,
            actor_roles=ctx.principal.roles if ctx.principal else (),
            object_type="group",
            object_id=str(group_id),
            after=ctx.services.store.get_group_management(group_id),
        )
        return encode_json(result)
    if len(parts) != 2 or parts[1] != "members":
        return encode_json({"error": "group write route not found"}, status=404)
    try:
        group_id = int(parts[0])
    except ValueError:
        return encode_json({"error": "group id must be an integer"}, status=400)
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = ManagementGroupMembers.model_validate(payload)
        host_ids, _ = _resource_scope(ctx)
        if host_ids is not None:
            denied = set(model.host_ids) - host_ids
            if denied:
                return _scope_denied(ctx, "host", sorted(denied)[0])
        result = ctx.services.store.add_group_members(group_id, model.host_ids, ctx.actor)
    except ValidationError as exc:
        return encode_json(
            {"error": "group membership validation failed", "details": exc.errors()}, status=422
        )
    except KeyError as exc:
        return encode_json({"error": f"member target not found: {exc.args[0]}"}, status=404)
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=409)
    ctx.services.store.audit(
        "management-group-members-add",
        "allowed",
        ctx.client_address,
        result,
        ctx.correlation_id,
    )
    return encode_json(result)


def group_member_delete(ctx: RequestContext) -> Response:
    parts = ctx.path.removeprefix("/api/v1/groups/").split("/")
    if len(parts) != 3 or parts[1] != "members":
        return encode_json({"error": "group delete route not found"}, status=404)
    try:
        group_id = int(parts[0])
        host_id = int(parts[2])
    except ValueError:
        return encode_json({"error": "group and host ids must be integers"}, status=400)
    host_ids, _ = _resource_scope(ctx)
    if host_ids is not None and host_id not in host_ids:
        return _scope_denied(ctx, "host", host_id)
    if ctx.services.store.get_group_management(group_id) is None:
        return encode_json({"error": "group not found"}, status=404)
    changed = ctx.services.store.remove_client_group(host_id, group_id)
    ctx.services.store.audit(
        "management-group-member-remove",
        "removed" if changed else "not-member",
        ctx.client_address,
        {"group_id": group_id, "host_id": host_id},
        ctx.correlation_id,
    )
    return encode_json({"group_id": group_id, "host_id": host_id, "removed": changed})


def clients(ctx: RequestContext) -> Response:
    host_ids, _ = _resource_scope(ctx)
    if host_ids is None:
        items = ctx.services.store.list_rows("clients", _limit(ctx))
    else:
        items = ctx.services.store.query_hosts(
            1, min(_limit(ctx), 200), "", "id", "asc", {}, allowed_host_ids=host_ids
        )["items"]
    for item in items:
        item["identity_basis"] = "observed-network-address-provisional"
    return encode_json(items)


def client_detail(ctx: RequestContext) -> Response:
    parts = ctx.path.removeprefix("/api/v1/clients/").split("/")
    try:
        client_id = int(parts[0])
    except ValueError:
        return encode_json({"error": "client id must be an integer"}, status=400)
    host_ids, _ = _resource_scope(ctx)
    if host_ids is not None and client_id not in host_ids:
        return _scope_denied(ctx, "client", client_id)
    client = ctx.services.store.get_client(client_id, _limit(ctx))
    if client is None:
        return encode_json({"error": "client not found"}, status=404)
    if len(parts) == 1:
        return encode_json(client)
    if len(parts) == 2 and parts[1] == "bundle":
        reports = []
        for report in client["reporting_events"]:
            payload = str(report.pop("payload_text", "") or "")
            report["payload_bytes"] = len(payload.encode("utf-8"))
            report["payload_sha256"] = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            reports.append(report)
        sections = {
            "client": {
                key: value
                for key, value in client.items()
                if key not in {"request_history", "reporting_events"}
            },
            "request_history": client["request_history"],
            "reports": reports,
            "exclusions": ["raw capture bodies", "raw reporting payloads", "update binaries"],
        }
        checksums = {
            key: hashlib.sha256(
                json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            for key, value in sections.items()
        }
        ctx.services.store.audit(
            "client-troubleshooting-bundle",
            "allowed",
            ctx.client_address,
            {"client_id": client_id},
            ctx.correlation_id,
        )
        return encode_json(
            {
                "schema_version": "wsus-research-client-bundle-v1",
                "sections": sections,
                "section_sha256": checksums,
            }
        )
    return encode_json({"error": "client route not found"}, status=404)


def client_write(ctx: RequestContext) -> Response:
    parts = ctx.path.removeprefix("/api/v1/clients/").split("/")
    try:
        client_id = int(parts[0])
    except ValueError:
        return encode_json({"error": "client id must be an integer"}, status=400)
    host_ids, _ = _resource_scope(ctx)
    if host_ids is not None and client_id not in host_ids:
        return _scope_denied(ctx, "client", client_id)
    payload, error = _json_object(ctx)
    if error:
        return error
    if len(parts) == 2 and parts[1] == "tags":
        try:
            tag_model = ClientTagWrite.model_validate(payload)
            changed = ctx.services.store.set_client_tag(
                client_id, tag_model.tag, ctx.actor, tag_model.action == "remove"
            )
        except ValidationError as exc:
            return encode_json(
                {"error": "client tag validation failed", "details": exc.errors()}, status=422
            )
        except KeyError:
            return encode_json({"error": "client not found"}, status=404)
        action = f"client-tag-{tag_model.action}"
        ctx.services.store.audit(
            action,
            "allowed",
            ctx.client_address,
            {"client_id": client_id, "tag": tag_model.tag, "changed": changed},
            ctx.correlation_id,
        )
        return encode_json({"changed": changed, "client_id": client_id, "tag": tag_model.tag})
    if len(parts) == 2 and parts[1] == "groups":
        try:
            group_model = ClientGroupAssignment.model_validate(payload)
            changed = ctx.services.store.assign_client_group(
                client_id, group_model.group_name, ctx.actor
            )
        except ValidationError as exc:
            return encode_json(
                {"error": "group assignment validation failed", "details": exc.errors()}, status=422
            )
        except KeyError:
            return encode_json({"error": "client or group not found"}, status=404)
        ctx.services.store.audit(
            "client-group-assignment",
            "allowed",
            ctx.client_address,
            {"client_id": client_id, "group": group_model.group_name, "changed": changed},
            ctx.correlation_id,
        )
        return encode_json(
            {"changed": changed, "client_id": client_id, "group": group_model.group_name}
        )
    return encode_json({"error": "client write route not found"}, status=404)


def test_groups(ctx: RequestContext) -> Response:
    return encode_json(ctx.services.store.list_rows("test_groups", _limit(ctx)))


def test_group_write(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = TestGroupWrite.model_validate(payload)
    except ValidationError as exc:
        return encode_json(
            {"error": "test group validation failed", "details": exc.errors()}, status=422
        )
    group = ctx.services.store.create_test_group(model.name, model.description, ctx.actor)
    ctx.services.store.audit(
        "test-group-write", "allowed", ctx.client_address, {"group": model.name}, ctx.correlation_id
    )
    return encode_json(group, status=201)


def reports(ctx: RequestContext) -> Response:
    return encode_json(ctx.services.store.list_rows("reports", _limit(ctx)))


def report_schedules(ctx: RequestContext) -> Response:
    query, error = _collection_query(
        ctx,
        allowed_sorts={
            "id",
            "name",
            "created_at",
            "updated_at",
            "enabled",
            "report_type",
            "scope_type",
            "interval_minutes",
            "next_run_at",
            "last_run_at",
            "last_state",
        },
        allowed_filters={
            "id",
            "enabled",
            "report_type",
            "scope_type",
            "scope_id",
            "last_state",
        },
        default_sort="next_run_at",
        default_order="asc",
    )
    if error:
        return error
    assert query is not None
    return encode_json(ctx.services.store.query_report_schedules(**query))


def report_schedule_create(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        supplied = ReportScheduleCreate.model_validate(payload)
        next_run = supplied.next_run_at or (
            datetime.now(timezone.utc) + timedelta(minutes=supplied.interval_minutes)
        )
        schedule = ctx.services.store.create_report_schedule(
            name=supplied.name,
            enabled=supplied.enabled,
            report_type=supplied.report_type,
            formats=list(supplied.formats),
            scope_type=supplied.scope_type,
            scope_id=supplied.scope_id,
            title=supplied.title,
            interval_minutes=supplied.interval_minutes,
            next_run_at=next_run.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
            retention_count=supplied.retention_count,
            actor=ctx.actor,
        )
    except ValidationError as exc:
        return encode_json(
            {"error": "report schedule validation failed", "details": exc.errors()}, status=422
        )
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=409)
    ctx.services.store.audit(
        "report-schedule-create",
        "allowed",
        ctx.client_address,
        {"schedule_id": schedule["id"]},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="report-schedule",
        object_id=str(schedule["id"]),
        after=schedule,
    )
    return encode_json(schedule, status=201)


def _report_schedule_path(ctx: RequestContext) -> tuple[int | None, str | None, Response | None]:
    suffix = ctx.path.removeprefix("/api/v1/reports/schedules/")
    identity, separator, operation = suffix.partition("/")
    if not identity.isdigit() or int(identity) < 1:
        return None, None, encode_json({"error": "invalid report schedule id"}, status=400)
    return int(identity), operation if separator else None, None


def report_schedule_detail(ctx: RequestContext) -> Response:
    schedule_id, operation, error = _report_schedule_path(ctx)
    if error:
        return error
    if operation is not None:
        return encode_json({"error": "report schedule route not found"}, status=404)
    assert schedule_id is not None
    schedule = ctx.services.store.get_report_schedule(schedule_id)
    return (
        encode_json(schedule)
        if schedule is not None
        else encode_json({"error": "report schedule not found"}, status=404)
    )


def report_schedule_update(ctx: RequestContext) -> Response:
    schedule_id, operation, error = _report_schedule_path(ctx)
    if error:
        return error
    if operation is not None:
        return encode_json({"error": "report schedule route not found"}, status=404)
    assert schedule_id is not None
    existing = ctx.services.store.get_report_schedule(schedule_id)
    if existing is None:
        return encode_json({"error": "report schedule not found"}, status=404)
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        supplied = ReportScheduleUpdate.model_validate(payload)
        changes = supplied.model_dump(exclude_unset=True, mode="json")
        candidate = {
            "name": existing["name"],
            "enabled": existing["enabled"],
            "report_type": existing["report_type"],
            "formats": existing["formats"],
            "scope_type": existing["scope_type"],
            "scope_id": existing["scope_id"],
            "title": existing["title"],
            "interval_minutes": existing["interval_minutes"],
            "next_run_at": existing["next_run_at"],
            "retention_count": existing["retention_count"],
        }
        candidate.update(changes)
        ReportScheduleCreate.model_validate(candidate)
        updated = ctx.services.store.update_report_schedule(schedule_id, changes, ctx.actor)
    except ValidationError as exc:
        return encode_json(
            {"error": "report schedule validation failed", "details": exc.errors()}, status=422
        )
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=409)
    assert updated is not None
    ctx.services.store.audit(
        "report-schedule-update",
        "allowed",
        ctx.client_address,
        {"schedule_id": schedule_id},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="report-schedule",
        object_id=str(schedule_id),
        before=existing,
        after=updated,
    )
    return encode_json(updated)


def report_schedule_delete(ctx: RequestContext) -> Response:
    schedule_id, operation, error = _report_schedule_path(ctx)
    if error:
        return error
    if operation is not None:
        return encode_json({"error": "report schedule route not found"}, status=404)
    assert schedule_id is not None
    existing = ctx.services.store.get_report_schedule(schedule_id)
    if existing is None:
        return encode_json({"error": "report schedule not found"}, status=404)
    try:
        ctx.services.store.delete_report_schedule(schedule_id)
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=409)
    ctx.services.store.audit(
        "report-schedule-delete",
        "allowed",
        ctx.client_address,
        {"schedule_id": schedule_id},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="report-schedule",
        object_id=str(schedule_id),
        before=existing,
    )
    return Response(status=204, body=b"")


def report_schedule_run(ctx: RequestContext) -> Response:
    schedule_id, operation, error = _report_schedule_path(ctx)
    if error:
        return error
    if operation != "run":
        return encode_json({"error": "report schedule route not found"}, status=404)
    assert schedule_id is not None
    schedule = ctx.services.store.get_report_schedule(schedule_id)
    if schedule is None:
        return encode_json({"error": "report schedule not found"}, status=404)
    now = datetime.now(timezone.utc)
    claimed = ctx.services.store.claim_report_schedule(
        schedule_id, str(schedule["next_run_at"]), now, force=True
    )
    if claimed is None:
        return encode_json({"error": "report schedule is already being claimed"}, status=409)
    ctx.services.store.audit(
        "report-schedule-run-request",
        "allowed",
        ctx.client_address,
        {"schedule_id": schedule_id},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="report-schedule",
        object_id=str(schedule_id),
    )
    result = ReportScheduler(ctx.services.store, ctx.services.settings.report_dir).execute(claimed)
    return encode_json(result, status=201)


def report_exports(ctx: RequestContext) -> Response:
    query, error = _collection_query(
        ctx,
        allowed_sorts={
            "id",
            "created_at",
            "completed_at",
            "report_type",
            "format",
            "state",
            "scope_type",
            "byte_count",
        },
        allowed_filters={
            "report_type",
            "format",
            "state",
            "scope_type",
            "scope_id",
            "actor",
            "schedule_id",
        },
        default_sort="created_at",
    )
    if error:
        return error
    assert query is not None
    result = ctx.services.store.query_report_exports(**query)
    result["items"] = [_public_report_export(item) for item in result["items"]]
    return encode_json(result)


def report_export_create(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        supplied = ReportExportCreate.model_validate(payload)
    except ValidationError as exc:
        return encode_json(
            {"error": "report export validation failed", "details": exc.errors()}, status=422
        )
    try:
        snapshot, export = generate_compliance_export(
            ctx.services.store,
            ctx.services.settings.report_dir,
            report_type=supplied.report_type,
            report_format=supplied.format,
            scope_type=supplied.scope_type,
            scope_id=supplied.scope_id,
            actor=ctx.actor,
            title=supplied.title,
            source="report-export",
        )
    except (KeyError, ValueError) as exc:
        return encode_json({"error": f"report scope not found or invalid: {exc}"}, status=404)
    except ReportGenerationError as exc:
        export = exc.export
        export_id = int(export["id"])
        ctx.services.store.audit(
            "report-export-create",
            "failed",
            ctx.client_address,
            {"export_id": export_id, "format": supplied.format, "error": str(exc)},
            ctx.correlation_id,
            actor=ctx.actor,
            actor_roles=ctx.principal.roles if ctx.principal else (),
            object_type="report-export",
            object_id=str(export_id),
            after=_public_report_export(export),
        )
        return encode_json(
            {"error": "report export failed", "export": _public_report_export(export)},
            status=500,
        )
    ctx.services.store.audit(
        "report-export-create",
        "allowed",
        ctx.client_address,
        {"export_id": export["id"], "snapshot_id": snapshot["id"]},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="report-export",
        object_id=str(export["id"]),
        after=_public_report_export(export),
    )
    return encode_json(_public_report_export(export), status=201)


def report_export_detail(ctx: RequestContext) -> Response:
    suffix = ctx.path.removeprefix("/api/v1/reports/exports/")
    identity, separator, operation = suffix.partition("/")
    if not identity.isdigit() or int(identity) < 1:
        return encode_json({"error": "invalid report export id"}, status=400)
    export = ctx.services.store.get_report_export(int(identity))
    if export is None:
        return encode_json({"error": "report export not found"}, status=404)
    if not separator:
        return encode_json(_public_report_export(export))
    if operation != "download":
        return encode_json({"error": "report export route not found"}, status=404)
    if export["state"] != "completed" or not export.get("file_path"):
        return encode_json({"error": "report export is not ready"}, status=409)
    report_root = Path(ctx.services.settings.report_dir).resolve()
    try:
        report_path = Path(str(export["file_path"])).resolve(strict=True)
        if not report_path.is_relative_to(report_root):
            raise ValueError("report path is outside the configured root")
        if report_path.stat().st_size > MAX_REPORT_EXPORT_BYTES:
            raise ValueError("report export exceeds the download size limit")
        content = report_path.read_bytes()
    except (OSError, ValueError) as exc:
        return encode_json({"error": f"report export unavailable: {exc}"}, status=409)
    if len(content) != int(export["byte_count"] or -1) or not hmac.compare_digest(
        hashlib.sha256(content).hexdigest(), str(export["sha256"] or "")
    ):
        ctx.services.store.audit(
            "report-export-download",
            "integrity-failed",
            ctx.client_address,
            {"export_id": export["id"]},
            ctx.correlation_id,
            actor=ctx.actor,
            actor_roles=ctx.principal.roles if ctx.principal else (),
            object_type="report-export",
            object_id=str(export["id"]),
        )
        return encode_json({"error": "report export integrity validation failed"}, status=409)
    ctx.services.store.audit(
        "report-export-download",
        "allowed",
        ctx.client_address,
        {"export_id": export["id"], "bytes": len(content)},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="report-export",
        object_id=str(export["id"]),
    )
    return Response(
        status=200,
        body=content,
        headers={
            "Content-Type": str(export["content_type"]),
            "Content-Disposition": f'attachment; filename="{export["file_name"]}"',
            "Cache-Control": "private, no-store",
        },
    )


def _public_report_export(export: dict[str, Any]) -> dict[str, Any]:
    public = dict(export)
    public.pop("file_path", None)
    return public


def compliance_summary(ctx: RequestContext) -> Response:
    scope_type = ctx.query.get("scope_type", ["global"])[0]
    scope_id = ctx.query.get("scope_id", [None])[0]
    try:
        return encode_json(ctx.services.store.compliance_summary(scope_type, scope_id))
    except KeyError:
        return encode_json({"error": "compliance scope not found"}, status=404)
    except (TypeError, ValueError) as exc:
        return encode_json({"error": str(exc)}, status=400)


def compliance_trends(ctx: RequestContext) -> Response:
    scope_type = ctx.query.get("scope_type", ["global"])[0]
    scope_id = ctx.query.get("scope_id", [None])[0]
    since = ctx.query.get("since", [None])[0]
    try:
        limit = int(ctx.query.get("limit", ["100"])[0])
        if not 2 <= limit <= 1000:
            raise ValueError("limit must be between 2 and 1000")
        ComplianceSnapshotCreate.model_validate(
            {"scope_type": scope_type, "scope_id": scope_id, "source": "trend-query"}
        )
        if since:
            parsed = datetime.fromisoformat(since.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                raise ValueError("since must include a timezone")
            since = parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        return encode_json(
            ctx.services.store.compliance_trends(scope_type, scope_id, since=since, limit=limit)
        )
    except (TypeError, ValueError, ValidationError) as exc:
        return encode_json({"error": f"invalid trend query: {exc}"}, status=400)


def compliance_exceptions(ctx: RequestContext) -> Response:
    query, error = _collection_query(
        ctx,
        allowed_sorts={
            "id",
            "created_at",
            "updated_at",
            "expires_at",
            "scope_type",
            "host_id",
            "update_id",
            "group_id",
            "reason",
            "state",
            "created_by",
        },
        allowed_filters={
            "scope_type",
            "host_id",
            "update_id",
            "group_id",
            "reason",
            "state",
            "effective_state",
            "created_by",
        },
        default_sort="created_at",
    )
    if error:
        return error
    assert query is not None
    return encode_json(ctx.services.store.query_compliance_exceptions(**query))


def compliance_exception_create(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        supplied = ComplianceExceptionCreate.model_validate(payload)
        result = ctx.services.store.create_compliance_exception(
            scope_type=supplied.scope_type,
            host_id=supplied.host_id,
            update_id=supplied.update_id,
            group_id=supplied.group_id,
            reason=supplied.reason,
            justification=supplied.justification,
            expires_at=supplied.expires_at.isoformat(),
            evidence_reference=supplied.evidence_reference,
            actor=ctx.actor,
        )
    except ValidationError as exc:
        return encode_json(
            {"error": "compliance exception validation failed", "details": exc.errors()},
            status=422,
        )
    except KeyError as exc:
        return encode_json({"error": f"exception target not found: {exc.args[0]}"}, status=404)
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=422)
    ctx.services.store.audit(
        "compliance-exception-create",
        "allowed",
        ctx.client_address,
        {"exception_id": result["id"], "expires_at": result["expires_at"]},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="compliance-exception",
        object_id=str(result["id"]),
        after=result,
        justification=supplied.justification,
    )
    return encode_json(result, status=201)


def compliance_exception_detail(ctx: RequestContext) -> Response:
    suffix = ctx.path.removeprefix("/api/v1/compliance/exceptions/")
    if "/" in suffix or not suffix.isdigit() or int(suffix) < 1:
        return encode_json({"error": "invalid compliance exception id"}, status=400)
    result = ctx.services.store.get_compliance_exception(int(suffix))
    return (
        encode_json(result)
        if result is not None
        else encode_json({"error": "compliance exception not found"}, status=404)
    )


def compliance_exception_revoke(ctx: RequestContext) -> Response:
    suffix = ctx.path.removeprefix("/api/v1/compliance/exceptions/")
    identity, separator, operation = suffix.partition("/")
    if not identity.isdigit() or int(identity) < 1 or not separator or operation != "revoke":
        return encode_json({"error": "compliance exception revoke route not found"}, status=404)
    payload, error = _json_object(ctx)
    if error:
        return error
    before = ctx.services.store.get_compliance_exception(int(identity))
    if before is None:
        return encode_json({"error": "compliance exception not found"}, status=404)
    try:
        supplied = ComplianceExceptionRevoke.model_validate(payload)
        result = ctx.services.store.revoke_compliance_exception(
            int(identity), ctx.actor, supplied.reason
        )
    except ValidationError as exc:
        return encode_json(
            {"error": "compliance exception revoke validation failed", "details": exc.errors()},
            status=422,
        )
    ctx.services.store.audit(
        "compliance-exception-revoke",
        "allowed",
        ctx.client_address,
        {"exception_id": result["id"]},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="compliance-exception",
        object_id=str(result["id"]),
        before=before,
        after=result,
        justification=supplied.reason,
    )
    return encode_json(result)


def compliance_snapshots(ctx: RequestContext) -> Response:
    query, error = _collection_query(
        ctx,
        allowed_sorts={
            "id",
            "created_at",
            "scope_type",
            "scope_id",
            "host_count",
            "update_count",
            "host_update_pair_count",
            "known_evidence_count",
        },
        allowed_filters={"scope_type", "scope_id", "actor", "source", "evidence_state"},
        default_sort="created_at",
    )
    if error:
        return error
    assert query is not None
    return encode_json(ctx.services.store.query_compliance_snapshots(**query))


def compliance_snapshot_create(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        supplied = ComplianceSnapshotCreate.model_validate(payload)
        snapshot = ctx.services.store.create_compliance_snapshot(
            supplied.scope_type,
            supplied.scope_id,
            ctx.actor,
            supplied.source,
        )
    except ValidationError as exc:
        return encode_json(
            {"error": "compliance snapshot validation failed", "details": exc.errors()},
            status=422,
        )
    except KeyError:
        return encode_json({"error": "compliance scope not found"}, status=404)
    except (TypeError, ValueError) as exc:
        return encode_json({"error": str(exc)}, status=400)
    ctx.services.store.audit(
        "compliance-snapshot-create",
        "allowed",
        ctx.client_address,
        {"snapshot_id": snapshot["id"], "scope_type": snapshot["scope_type"]},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="compliance-snapshot",
        object_id=str(snapshot["id"]),
        after=snapshot,
    )
    return encode_json(snapshot, status=201)


def compliance_snapshot_detail(ctx: RequestContext) -> Response:
    identity = ctx.path.removeprefix("/api/v1/compliance/snapshots/")
    if not identity.isdigit() or int(identity) < 1:
        return encode_json({"error": "invalid compliance snapshot id"}, status=400)
    snapshot = ctx.services.store.get_compliance_snapshot(int(identity))
    if snapshot is None:
        return encode_json({"error": "compliance snapshot not found"}, status=404)
    return encode_json(snapshot)


def saved_views(ctx: RequestContext) -> Response:
    query, error = _collection_query(
        ctx,
        allowed_sorts={"id", "name", "resource", "created_at", "updated_at", "is_default"},
        allowed_filters={"id", "name", "resource", "actor", "is_default"},
        default_sort="updated_at",
    )
    if error:
        return error
    assert query is not None
    return encode_json(ctx.services.store.query_saved_views(**query))


def saved_view_create(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = SavedViewCreate.model_validate(payload)
        view = ctx.services.store.create_saved_view(
            model.name, model.resource, model.table_state, ctx.actor, model.is_default
        )
    except ValidationError as exc:
        return encode_json(
            {"error": "saved view validation failed", "details": exc.errors()}, status=422
        )
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=409)
    ctx.services.store.audit(
        "saved-view-create",
        "allowed",
        ctx.client_address,
        {"view_id": view["id"]},
        ctx.correlation_id,
    )
    return encode_json(view, status=201)


def saved_view_update(ctx: RequestContext) -> Response:
    try:
        view_id = int(ctx.path.rsplit("/", 1)[-1])
    except ValueError:
        return encode_json({"error": "saved view id must be an integer"}, status=400)
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = SavedViewUpdate.model_validate(payload)
        changes = model.model_dump(mode="json", exclude_none=True)
        changes["actor"] = ctx.actor
        view = ctx.services.store.update_saved_view(view_id, changes)
    except ValidationError as exc:
        return encode_json(
            {"error": "saved view validation failed", "details": exc.errors()}, status=422
        )
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=409)
    if view is None:
        return encode_json({"error": "saved view not found"}, status=404)
    ctx.services.store.audit(
        "saved-view-update", "allowed", ctx.client_address, {"view_id": view_id}, ctx.correlation_id
    )
    return encode_json(view)


def saved_view_delete(ctx: RequestContext) -> Response:
    try:
        view_id = int(ctx.path.rsplit("/", 1)[-1])
    except ValueError:
        return encode_json({"error": "saved view id must be an integer"}, status=400)
    deleted = ctx.services.store.delete_saved_view(view_id)
    if not deleted:
        return encode_json({"error": "saved view not found"}, status=404)
    ctx.services.store.audit(
        "saved-view-delete", "allowed", ctx.client_address, {"view_id": view_id}, ctx.correlation_id
    )
    return encode_json({"id": view_id, "deleted": True})


def jobs(ctx: RequestContext) -> Response:
    query, error = _collection_query(
        ctx,
        allowed_sorts={"id", "created_at", "started_at", "completed_at", "job_type", "state"},
        allowed_filters={"id", "job_type", "state", "actor"},
        default_sort="created_at",
    )
    if error:
        return error
    assert query is not None
    return encode_json(ctx.services.store.query_jobs(**query))


def deployment_task_templates(ctx: RequestContext) -> Response:
    return encode_json({"items": ctx.services.store.list_deployment_task_templates()})


def deployment_task_template_detail(ctx: RequestContext) -> Response:
    template_id = ctx.path.removeprefix("/api/v1/deployment/task-templates/")
    if not template_id or "/" in template_id:
        return encode_json({"error": "task template route not found"}, status=404)
    template = ctx.services.store.get_deployment_task_template(template_id, include_script=True)
    return (
        encode_json(template)
        if template is not None
        else encode_json({"error": "task template not found"}, status=404)
    )


def _direct_deployment_preview(
    ctx: RequestContext,
) -> tuple[dict[str, Any] | None, DirectDeploymentRequest | None, Response | None]:
    payload, error = _json_object(ctx)
    if error:
        return None, None, error
    try:
        model = DirectDeploymentRequest.model_validate(payload)
    except ValidationError as exc:
        return (
            None,
            None,
            encode_json(
                {"error": "direct deployment validation failed", "details": exc.errors()},
                status=422,
            ),
        )
    template = ctx.services.store.get_deployment_task_template(
        model.template_id, model.template_revision
    )
    if template is None or not template["enabled"]:
        return None, None, encode_json({"error": "task template not found"}, status=404)
    _, allowed_computer_ids = _resource_scope(ctx)
    targets: list[dict[str, Any]] = []
    blocked_reasons: list[str] = []
    warnings: list[str] = []
    for computer_id in model.computer_ids:
        target = ctx.services.store.get_directory_computer(computer_id)
        if target is None:
            return (
                None,
                None,
                encode_json({"error": f"directory computer {computer_id} not found"}, status=404),
            )
        if allowed_computer_ids is not None and computer_id not in allowed_computer_ids:
            return None, None, _scope_denied(ctx, "directory-computer", computer_id)
        if target.get("enabled") is False:
            blocked_reasons.append(f"directory-computer-disabled:{computer_id}")
        if not target.get("dns_host_name"):
            blocked_reasons.append(f"directory-computer-fqdn-missing:{computer_id}")
        if target.get("managed_host_id") is None:
            warnings.append(f"directory-computer-has-not-checked-in:{computer_id}")
        targets.append(target)
    assert ctx.services.deployment_provider is not None
    provider = ctx.services.deployment_provider.readiness()
    blocked_reasons.extend(str(item) for item in provider.get("blocked_reasons", ()))
    canonical = {
        "template_id": template["id"],
        "template_revision": template["revision"],
        "script_sha256": template["script_sha256"],
        "computer_ids": sorted(model.computer_ids),
        "targets": sorted(
            (
                {
                    "id": int(item["id"]),
                    "object_guid": str(item["object_guid"]),
                    "fqdn": item.get("dns_host_name"),
                    "enabled": item.get("enabled"),
                    "managed_host_id": item.get("managed_host_id"),
                }
                for item in targets
            ),
            key=lambda item: int(str(item["id"])),
        ),
        "parameters": model.parameters,
    }
    preview_hash = hashlib.sha256(
        json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    result = {
        "template": template,
        "targets": [
            {
                "computer_id": str(item["id"]),
                "object_guid": item["object_guid"],
                "computer_name": str(
                    item.get("sam_account_name") or item.get("dns_host_name") or item["id"]
                ).removesuffix("$"),
                "fqdn": item.get("dns_host_name"),
                "managed_host_id": item.get("managed_host_id"),
                "enabled": item.get("enabled"),
            }
            for item in targets
        ],
        "target_count": len(targets),
        "provider": provider,
        "preview_hash": preview_hash,
        "warnings": sorted(set(warnings)),
        "blocked_reasons": sorted(set(blocked_reasons)),
    }
    result["_target_records"] = targets
    return result, model, None


def direct_deployment_dry_run(ctx: RequestContext) -> Response:
    result, _, error = _direct_deployment_preview(ctx)
    if error:
        return error
    assert result is not None
    result.pop("_target_records", None)
    ctx.services.store.audit(
        "direct-deployment-dry-run",
        "blocked" if result["blocked_reasons"] else "allowed",
        ctx.client_address,
        {
            "template_id": result["template"]["id"],
            "target_count": result["target_count"],
            "preview_hash": result["preview_hash"],
            "warnings": result["warnings"],
            "blocked_reasons": result["blocked_reasons"],
        },
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="deployment-preview",
        object_id=result["preview_hash"],
    )
    return encode_json(result)


def _idempotency_key(ctx: RequestContext) -> tuple[str | None, Response | None]:
    key = next(
        (value.strip() for name, value in ctx.headers.items() if name.lower() == "idempotency-key"),
        "",
    )
    if not key:
        return None, encode_json({"error": "Idempotency-Key header is required"}, status=400)
    if len(key) > 128 or not all(character.isalnum() or character in "._:-" for character in key):
        return None, encode_json({"error": "Idempotency-Key header is invalid"}, status=400)
    return key, None


def direct_deployment_create(ctx: RequestContext) -> Response:
    idempotency_key, key_error = _idempotency_key(ctx)
    if key_error:
        return key_error
    assert idempotency_key is not None
    result, model, error = _direct_deployment_preview(ctx)
    if error:
        return error
    assert result is not None and model is not None
    if result["blocked_reasons"]:
        result.pop("_target_records", None)
        return encode_json(result, status=422)
    if model.preview_hash != result["preview_hash"]:
        result.pop("_target_records", None)
        return encode_json({"error": "preview is missing or stale", **result}, status=409)
    existing = ctx.services.store.get_deployment_by_idempotency_key(idempotency_key)
    if existing is not None:
        if existing["preview_hash"] != result["preview_hash"]:
            return encode_json(
                {"error": "idempotency key was already used for a different deployment"},
                status=409,
            )
        existing["target_results"] = ctx.services.store.deployment_targets(int(existing["id"]))
        return encode_json(existing)
    deployment = ctx.services.store.create_deployment(
        template=result["template"],
        targets=result.pop("_target_records"),
        actor=ctx.actor,
        justification=model.justification,
        parameters=model.parameters,
        preview_hash=result["preview_hash"],
        idempotency_key=idempotency_key,
        correlation_id=ctx.correlation_id,
        source_ip=ctx.client_address,
    )
    ctx.services.store.audit(
        "direct-deployment-create",
        "accepted",
        ctx.client_address,
        {
            "deployment_id": deployment["id"],
            "job_id": deployment["job_id"],
            "template_id": deployment["template_id"],
            "target_count": deployment["target_count"],
            "preview_hash": deployment["preview_hash"],
        },
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="deployment",
        object_id=str(deployment["id"]),
        justification=model.justification,
    )
    assert ctx.services.deployments is not None
    ctx.services.deployments.submit(int(deployment["id"]))
    return encode_json(deployment, status=202)


def deployment_detail(ctx: RequestContext) -> Response:
    suffix = ctx.path.removeprefix("/api/v1/deployments/")
    parts = suffix.split("/")
    try:
        deployment_id = int(parts[0])
    except ValueError:
        return encode_json({"error": "deployment id must be an integer"}, status=400)
    deployment = ctx.services.store.get_deployment(deployment_id)
    if deployment is None:
        return encode_json({"error": "deployment not found"}, status=404)
    targets = ctx.services.store.deployment_targets(deployment_id)
    _, allowed_computer_ids = _resource_scope(ctx)
    if allowed_computer_ids is not None and any(
        int(item["computer_id"]) not in allowed_computer_ids for item in targets
    ):
        return _scope_denied(ctx, "deployment", deployment_id)
    if len(parts) == 1:
        deployment["target_results"] = targets
        return encode_json(deployment)
    if len(parts) == 2 and parts[1] == "targets":
        return encode_json({"items": targets, "total": len(targets)})
    return encode_json({"error": "deployment route not found"}, status=404)


def deployment_action(ctx: RequestContext) -> Response:
    suffix = ctx.path.removeprefix("/api/v1/deployments/")
    parts = suffix.split("/")
    if len(parts) != 2 or parts[1] not in {"cancel", "retry"}:
        return encode_json({"error": "deployment action route not found"}, status=404)
    try:
        deployment_id = int(parts[0])
    except ValueError:
        return encode_json({"error": "deployment id must be an integer"}, status=400)
    current = ctx.services.store.get_deployment(deployment_id)
    if current is None:
        return encode_json({"error": "deployment not found"}, status=404)
    targets = ctx.services.store.deployment_targets(deployment_id)
    _, allowed_computer_ids = _resource_scope(ctx)
    if allowed_computer_ids is not None and any(
        int(item["computer_id"]) not in allowed_computer_ids for item in targets
    ):
        return _scope_denied(ctx, "deployment", deployment_id)
    if parts[1] == "retry" and not any(
        item["state"] in {"failed", "unreachable"} for item in targets
    ):
        return encode_json({"error": "no failed or unreachable targets to retry"}, status=409)
    if parts[1] == "cancel" and current["state"] in {
        "successful",
        "failed",
        "partial",
        "cancelled",
    }:
        return encode_json({"error": "deployment is already terminal"}, status=409)
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = DeploymentActionRequest.model_validate(payload)
    except ValidationError as exc:
        return encode_json(
            {"error": "deployment action validation failed", "details": exc.errors()},
            status=422,
        )
    idempotency_key, key_error = _idempotency_key(ctx)
    if key_error:
        return key_error
    assert idempotency_key is not None
    try:
        first_request = ctx.services.store.register_deployment_action(
            deployment_id=deployment_id,
            action=parts[1],
            actor=ctx.actor,
            justification=model.justification,
            idempotency_key=idempotency_key,
            correlation_id=ctx.correlation_id,
        )
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=409)
    if first_request:
        if parts[1] == "cancel":
            assert ctx.services.deployments is not None
            ctx.services.deployments.cancel(deployment_id)
            result = ctx.services.store.request_deployment_cancellation(deployment_id)
        else:
            retried = ctx.services.store.retry_deployment_targets(deployment_id)
            if not retried:
                return encode_json(
                    {"error": "no failed or unreachable targets to retry"}, status=409
                )
            assert ctx.services.deployments is not None
            ctx.services.deployments.submit(deployment_id)
            result = ctx.services.store.get_deployment(deployment_id)
    else:
        result = ctx.services.store.get_deployment(deployment_id)
    ctx.services.store.audit(
        f"direct-deployment-{parts[1]}",
        "accepted",
        ctx.client_address,
        {"deployment_id": deployment_id, "idempotent_replay": not first_request},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="deployment",
        object_id=str(deployment_id),
        justification=model.justification,
    )
    return encode_json(result, status=202)


def remediations(ctx: RequestContext) -> Response:
    query, error = _collection_query(
        ctx,
        allowed_sorts={
            "id",
            "created_at",
            "updated_at",
            "kind",
            "state",
            "severity",
            "object_type",
            "object_id",
            "owner",
        },
        allowed_filters={"kind", "state", "severity", "object_type", "object_id", "owner"},
        default_sort="updated_at",
    )
    if error:
        return error
    assert query is not None
    return encode_json(ctx.services.store.query_remediation_items(**query))


def remediation_create(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        supplied = RemediationCreate.model_validate(payload)
        result = ctx.services.store.create_remediation_item(
            kind=supplied.kind,
            object_type=supplied.object_type,
            object_id=supplied.object_id,
            severity=supplied.severity,
            summary=supplied.summary,
            details=supplied.details,
            owner=supplied.owner,
            actor=ctx.actor,
            correlation_id=ctx.correlation_id,
        )
    except ValidationError as exc:
        return encode_json(
            {"error": "remediation validation failed", "details": exc.errors()}, status=422
        )
    ctx.services.store.audit(
        "remediation-create",
        "allowed",
        ctx.client_address,
        {"remediation_id": result["id"], "kind": result["kind"]},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="remediation",
        object_id=str(result["id"]),
        after=result,
    )
    return encode_json(result, status=201)


def remediation_discover(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        supplied = RemediationDiscoveryRequest.model_validate(payload)
        result = ctx.services.store.discover_remediations(
            supplied.stale_after_days,
            supplied.max_items,
            ctx.actor,
            ctx.correlation_id,
        )
    except ValidationError as exc:
        return encode_json(
            {"error": "remediation discovery validation failed", "details": exc.errors()},
            status=422,
        )
    ctx.services.store.audit(
        "remediation-discover",
        "allowed",
        ctx.client_address,
        result,
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="remediation-discovery",
        after=result,
    )
    return encode_json(result, status=201)


def remediation_detail(ctx: RequestContext) -> Response:
    suffix = ctx.path.removeprefix("/api/v1/remediations/")
    if "/" in suffix or not suffix.isdigit() or int(suffix) < 1:
        return encode_json({"error": "invalid remediation id"}, status=400)
    result = ctx.services.store.get_remediation_item(int(suffix))
    return (
        encode_json(result)
        if result is not None
        else encode_json({"error": "remediation not found"}, status=404)
    )


def remediation_update(ctx: RequestContext) -> Response:
    suffix = ctx.path.removeprefix("/api/v1/remediations/")
    if "/" in suffix or not suffix.isdigit() or int(suffix) < 1:
        return encode_json({"error": "invalid remediation id"}, status=400)
    item_id = int(suffix)
    before = ctx.services.store.get_remediation_item(item_id)
    if before is None:
        return encode_json({"error": "remediation not found"}, status=404)
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        supplied = RemediationUpdate.model_validate(payload)
        result = ctx.services.store.update_remediation_item(
            item_id,
            state=supplied.state,
            severity=supplied.severity,
            owner=supplied.owner,
            reason=supplied.reason,
            suppression_expires_at=supplied.suppression_expires_at.isoformat()
            if supplied.suppression_expires_at
            else None,
            actor=ctx.actor,
        )
    except ValidationError as exc:
        return encode_json(
            {"error": "remediation update validation failed", "details": exc.errors()},
            status=422,
        )
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=422)
    ctx.services.store.audit(
        "remediation-update",
        "allowed",
        ctx.client_address,
        {"remediation_id": item_id, "state": result["state"]},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="remediation",
        object_id=str(item_id),
        before=before,
        after=result,
        justification=supplied.reason,
    )
    return encode_json(result)


def job_detail(ctx: RequestContext) -> Response:
    try:
        job_id = int(ctx.path.rsplit("/", 1)[-1])
    except ValueError:
        return encode_json({"error": "job id must be an integer"}, status=400)
    job = ctx.services.store.get_job(job_id)
    if job is not None and job.get("job_type") == "direct-deployment":
        deployment = ctx.services.store.get_deployment_by_job(job_id)
        if deployment is not None:
            targets = ctx.services.store.deployment_targets(int(deployment["id"]))
            _, allowed_computer_ids = _resource_scope(ctx)
            if allowed_computer_ids is not None and any(
                int(item["computer_id"]) not in allowed_computer_ids for item in targets
            ):
                return _scope_denied(ctx, "job", job_id)
            job["deployment_id"] = deployment["id"]
            job["deployment_state"] = deployment["state"]
            job["target_results"] = targets
    return (
        encode_json(job) if job is not None else encode_json({"error": "job not found"}, status=404)
    )


def experiments(ctx: RequestContext) -> Response:
    return encode_json(ctx.services.store.list_rows("experiments", _limit(ctx)))


def experiment_create(ctx: RequestContext) -> Response:
    record, error = _json_object(ctx)
    if error:
        return error
    try:
        model = ExperimentRecord.model_validate(record)
        experiment_id = ctx.services.store.add_experiment(model.model_dump(mode="json"))
    except ValidationError as exc:
        return encode_json(
            {"error": "experiment validation failed", "details": exc.errors()}, status=422
        )
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=400)
    return encode_json({"id": experiment_id}, status=201)


def experiment_detail(ctx: RequestContext) -> Response:
    identity = ctx.path.removeprefix("/api/v1/experiments/")
    if not identity or "/" in identity:
        return encode_json({"error": "experiment route not found"}, status=404)
    experiment = ctx.services.store.get_experiment(identity)
    return (
        encode_json(experiment)
        if experiment is not None
        else encode_json({"error": "experiment not found"}, status=404)
    )


def experiment_cancel(ctx: RequestContext) -> Response:
    suffix = ctx.path.removeprefix("/api/v1/experiments/")
    parts = suffix.split("/")
    if len(parts) != 2 or parts[1] != "cancel":
        return encode_json({"error": "experiment route not found"}, status=404)
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = ExperimentCancel.model_validate(payload)
    except ValidationError as exc:
        return encode_json(
            {"error": "experiment cancellation validation failed", "details": exc.errors()},
            status=422,
        )
    experiment = ctx.services.store.cancel_experiment(parts[0], ctx.actor, model.reason)
    if experiment is None:
        return encode_json({"error": "experiment not found"}, status=404)
    ctx.services.store.audit(
        "experiment-cancel",
        "cancelled" if experiment["changed"] else "already-terminal",
        ctx.client_address,
        {"experiment_id": parts[0], "actor": ctx.actor, "reason": model.reason},
        ctx.correlation_id,
    )
    return encode_json(experiment, status=200 if experiment["changed"] else 409)


def evidence(ctx: RequestContext) -> Response:
    filters = _filters(ctx, {"experiment_id", "evidence_type", "reference", "sha256"})
    return encode_json(ctx.services.store.list_rows("evidence_records", _limit(ctx), filters))


def evidence_create(ctx: RequestContext) -> Response:
    record, error = _json_object(ctx)
    if error:
        return error
    try:
        model = EvidenceCreate.model_validate(record)
    except ValidationError as exc:
        return encode_json(
            {"error": "evidence validation failed", "details": exc.errors()}, status=422
        )
    evidence_id = ctx.services.store.add_evidence(
        evidence_type=model.evidence_type,
        reference=model.reference,
        sha256=model.sha256,
        metadata=model.metadata,
        experiment_id=model.experiment_id,
    )
    return encode_json({"id": evidence_id}, status=201)


def audit_events(ctx: RequestContext) -> Response:
    filters = _filters(
        ctx,
        {
            "correlation_id",
            "client_address",
            "action",
            "outcome",
            "actor",
            "object_type",
            "object_id",
        },
    )
    return encode_json(ctx.services.store.list_rows("audit_events", _limit(ctx), filters))


def audit_integrity(ctx: RequestContext) -> Response:
    result = ctx.services.store.verify_audit_chain()
    return encode_json(result, status=200 if result["valid"] else 409)


def troubleshooting_bundle(ctx: RequestContext) -> Response:
    profile = ctx.query.get("profile", ["standard"])[0]
    try:
        bundle = build_troubleshooting_bundle(ctx.services, _limit(ctx), profile)
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=400)
    ctx.services.store.audit(
        "troubleshooting-bundle-export",
        "allowed",
        ctx.client_address,
        {"profile": profile, "limit": _limit(ctx)},
        ctx.correlation_id,
    )
    return encode_json(bundle)


def synchronization_status(ctx: RequestContext) -> Response:
    provider = ctx.services.synchronization
    if provider is None:
        status = {"enabled": False, "state": "provider-unavailable"}
    else:
        status = provider.status()
    return encode_json({**status, "persistence": ctx.services.store.synchronization_status()})


def synchronization_run(ctx: RequestContext) -> Response:
    provider = ctx.services.synchronization
    if not isinstance(provider, AutonomousSynchronizationProvider):
        return encode_json({"error": "scheduled synchronization is disabled"}, status=409)
    try:
        result = provider.trigger(ctx.actor)
    except SynchronizationBusyError as exc:
        return encode_json({"error": str(exc)}, status=409)
    except RuntimeError as exc:
        return encode_json({"error": str(exc)}, status=409)
    ctx.services.store.audit(
        "synchronization-run-queued",
        "allowed",
        ctx.client_address,
        result,
        ctx.correlation_id,
        object_type="job",
        object_id=str(result["job_id"]),
    )
    return encode_json(result, status=202)


def synchronization_job_cancel(ctx: RequestContext) -> Response:
    suffix = ctx.path.removeprefix("/api/v1/synchronization/jobs/").strip("/")
    parts = suffix.split("/")
    if len(parts) != 2 or parts[1] != "cancel" or not parts[0].isdigit():
        return encode_json({"error": "synchronization job action not found"}, status=404)
    job_id = int(parts[0])
    if job_id < 1:
        return encode_json({"error": "job ID must be a positive integer"}, status=400)
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = SynchronizationCancelRequest.model_validate(payload)
    except ValidationError as exc:
        return encode_json(
            {"error": "synchronization cancellation validation failed", "details": exc.errors()},
            status=422,
        )
    provider = ctx.services.synchronization
    if not isinstance(provider, AutonomousSynchronizationProvider):
        return encode_json({"error": "scheduled synchronization is disabled"}, status=409)
    try:
        result = provider.cancel(job_id, ctx.actor, model.reason)
    except LookupError as exc:
        return encode_json({"error": str(exc)}, status=409)
    ctx.services.store.audit(
        "synchronization-cancel-request",
        "completed" if result["state"] == "cancelled" else "accepted",
        ctx.client_address,
        {**result, "reason": model.reason},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="job",
        object_id=str(job_id),
        justification=model.reason,
    )
    return encode_json(result, status=200 if result["state"] == "cancelled" else 202)


def synchronization_runs(ctx: RequestContext) -> Response:
    query, error = _collection_query(
        ctx,
        allowed_sorts={
            "id",
            "started_at",
            "completed_at",
            "provider",
            "phase",
            "state",
            "revision_count",
            "metadata_count",
        },
        allowed_filters={"id", "provider", "upstream", "phase", "state", "source"},
        default_sort="started_at",
    )
    if error:
        return error
    assert query is not None
    return encode_json(ctx.services.store.query_synchronization_runs(**query))


def synchronization_run_detail(ctx: RequestContext) -> Response:
    try:
        run_id = int(ctx.path.rsplit("/", 1)[-1])
    except ValueError:
        return encode_json({"error": "synchronization run id must be an integer"}, status=400)
    run = ctx.services.store.get_synchronization_run(run_id)
    return encode_json(run) if run else encode_json({"error": "run not found"}, status=404)


def synchronization_metadata(ctx: RequestContext) -> Response:
    query, error = _collection_query(
        ctx,
        allowed_sorts={
            "update_id",
            "revision_number",
            "updated_at",
            "run_id",
            "update_type",
            "category_type",
            "title",
            "source",
        },
        allowed_filters={
            "update_id",
            "revision_number",
            "run_id",
            "update_type",
            "category_type",
            "source",
            "evidence_state",
        },
        default_sort="updated_at",
    )
    if error:
        return error
    assert query is not None
    return encode_json(ctx.services.store.query_synchronization_metadata(**query))


def group_policy_status(ctx: RequestContext) -> Response:
    provider = ctx.services.group_policy_write
    assert provider is not None
    status = ctx.services.store.group_policy_status(
        write_enabled=provider.enabled,
        provider_id=provider.provider_id,
    )
    status["authorized_target_count"] = int(getattr(provider, "authorized_target_count", 0))
    status["supported_write_actions"] = ["set_registry_value", "remove_registry_value"]
    status["write_opt_in_required"] = True
    return encode_json(status)


def group_policy_changes(ctx: RequestContext) -> Response:
    query, error = _collection_query(
        ctx,
        allowed_sorts={
            "id",
            "created_at",
            "updated_at",
            "completed_at",
            "actor",
            "action",
            "target",
            "state",
        },
        allowed_filters={"actor", "action", "target", "state", "provider_id", "source_ip"},
        default_sort="created_at",
    )
    if error:
        return error
    assert query is not None
    return encode_json(ctx.services.store.query_group_policy_change_transactions(**query))


def group_policy_change_detail(ctx: RequestContext) -> Response:
    identity = ctx.path.removeprefix("/api/v1/group-policy/changes/")
    if not identity.isdigit() or int(identity) < 1:
        return encode_json({"error": "invalid Group Policy change transaction id"}, status=400)
    result = ctx.services.store.get_group_policy_change_transaction(int(identity))
    if result is None:
        return encode_json({"error": "Group Policy change transaction not found"}, status=404)
    return encode_json(result)


def group_policy_collection(ctx: RequestContext) -> Response:
    resource = ctx.path.removeprefix("/api/v1/group-policy/")
    contracts = {
        "gpos": (
            {
                "id",
                "display_name",
                "domain_name",
                "creation_time",
                "modification_time",
                "updated_at",
            },
            {"id", "display_name", "domain_name", "status", "evidence_state"},
            "display_name",
        ),
        "computers": (
            {"id", "sam_account_name", "dns_host_name", "operating_system", "updated_at"},
            {"object_guid", "enabled", "managed_host_id", "evidence_state"},
            "sam_account_name",
        ),
        "links": (
            {"id", "gpo_id", "scope_dn", "link_order", "updated_at"},
            {"gpo_id", "scope_dn", "enabled", "enforced", "block_inheritance"},
            "scope_dn",
        ),
        "settings": (
            {"id", "gpo_id", "policy_name", "registry_key", "value_name", "updated_at"},
            {"gpo_id", "registry_hive", "value_name", "evidence_state"},
            "registry_key",
        ),
        "effective-policy": (
            {"id", "computer_guid", "setting_key", "precedence", "updated_at"},
            {"computer_guid", "setting_key", "source_gpo_id", "evidence_state"},
            "setting_key",
        ),
        "drift": (
            {"id", "host_id", "computer_guid", "setting_key", "status", "updated_at"},
            {"host_id", "computer_guid", "setting_key", "status", "evidence_state"},
            "status",
        ),
        "imports": (
            {"id", "created_at", "collected_at", "domain_name", "collector"},
            {"schema_version", "domain_name", "collector", "actor"},
            "created_at",
        ),
        "client-observation-imports": (
            {"id", "created_at", "host_id", "setting_count", "source"},
            {"host_id", "setting_count", "source", "evidence_state", "actor"},
            "created_at",
        ),
    }
    if resource not in contracts:
        return encode_json({"error": "Group Policy resource not found"}, status=404)
    sorts, filters, default_sort = contracts[resource]
    query, error = _collection_query(
        ctx,
        allowed_sorts=sorts,
        allowed_filters=filters,
        default_sort=default_sort,
    )
    if error:
        return error
    assert query is not None
    return encode_json(ctx.services.store.query_group_policy_resource(resource, **query))


def group_policy_import(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = GroupPolicyInventoryImport.model_validate(payload)
        persisted = model.model_dump(mode="json")
        persisted["actor"] = ctx.actor
        result = ctx.services.store.import_group_policy_inventory(persisted)
    except ValidationError as exc:
        return encode_json(
            {"error": "Group Policy inventory validation failed", "details": exc.errors()},
            status=422,
        )
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=409)
    ctx.services.store.audit(
        "group-policy-inventory-import",
        "allowed",
        ctx.client_address,
        result,
        ctx.correlation_id,
    )
    return encode_json(result, status=201)


def group_policy_client_observation(ctx: RequestContext) -> Response:
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        model = ClientPolicyObservationImport.model_validate(payload)
        persisted = model.model_dump(mode="json")
        persisted["actor"] = ctx.actor
        result = ctx.services.store.import_client_policy_observations(persisted)
    except ValidationError as exc:
        return encode_json(
            {"error": "client policy observation validation failed", "details": exc.errors()},
            status=422,
        )
    except KeyError:
        return encode_json({"error": "managed host not found"}, status=404)
    ctx.services.store.audit(
        "group-policy-client-observation-import",
        "allowed",
        ctx.client_address,
        result,
        ctx.correlation_id,
    )
    return encode_json(result, status=201)


def _group_policy_change_plan(
    ctx: RequestContext,
) -> tuple[GroupPolicyChangePlan | None, Response | None]:
    payload, error = _json_object(ctx)
    if error:
        return None, error
    try:
        supplied = GroupPolicyChangePlan.model_validate(payload)
    except ValidationError as exc:
        return None, encode_json(
            {"error": "Group Policy change validation failed", "details": exc.errors()},
            status=422,
        )
    return supplied.model_copy(update={"actor": ctx.actor, "backup_reference": None}), None


def _group_policy_provider_preview(
    ctx: RequestContext, model: GroupPolicyChangePlan
) -> dict[str, Any]:
    provider = ctx.services.group_policy_write
    assert provider is not None
    result = provider.dry_run(model)
    impact = ctx.services.store.group_policy_change_impact(str(result.get("target", model.target)))
    result.update(
        {
            "actor": ctx.actor,
            "reason": model.reason,
            "requested_changes": model.changes,
            "inventory_state": impact["inventory_state"],
            "affected_scopes": impact["affected_scopes"],
            "affected_scope_count": len(impact["affected_scopes"]),
            "affected_computer_ids": impact["affected_computer_ids"],
            "affected_computer_count": impact["affected_computer_count"],
            "backup_strategy": "server-created-Backup-GPO-before-apply",
        }
    )
    _, allowed_computer_ids = _resource_scope(ctx)
    if allowed_computer_ids is not None:
        if impact["affected_computer_count"] is None:
            result.setdefault("blocked_reasons", []).append(
                "group-policy-impact-unknown-for-scoped-administrator"
            )
        elif any(
            computer_id not in allowed_computer_ids
            for computer_id in impact["affected_computer_ids"]
        ):
            result.setdefault("blocked_reasons", []).append(
                "group-policy-target-exceeds-administrator-scope"
            )
    result["blocked_reasons"] = list(dict.fromkeys(result.get("blocked_reasons", [])))
    hash_payload = {
        "action": model.action,
        "target": result.get("target"),
        "changes": model.changes,
        "provider_id": result.get("provider_id"),
        "resolved_target": result.get("resolved_target"),
        "inventory_state": impact["inventory_state"],
        "affected_scopes": impact["affected_scopes"],
        "affected_computer_ids": impact["affected_computer_ids"],
        "principal_subject": ctx.actor,
        "principal_scope_assignment_ids": sorted(
            ctx.principal.scope_assignment_ids if ctx.principal else ()
        ),
    }
    result["preview_hash"] = hashlib.sha256(
        json.dumps(hash_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return result


def group_policy_change_dry_run(ctx: RequestContext) -> Response:
    model, error = _group_policy_change_plan(ctx)
    if error:
        return error
    assert model is not None
    plan = _group_policy_provider_preview(ctx, model)
    outcome = "blocked" if plan.get("blocked_reasons") else "allowed"
    ctx.services.store.audit(
        "group-policy-change-dry-run",
        outcome,
        ctx.client_address,
        plan,
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="group-policy-object",
        object_id=model.target,
        justification=model.reason,
    )
    return encode_json(plan)


def group_policy_change_write(ctx: RequestContext) -> Response:
    idempotency_key, key_error = _idempotency_key(ctx)
    if key_error:
        return key_error
    assert idempotency_key is not None
    model, error = _group_policy_change_plan(ctx)
    if error:
        return error
    assert model is not None
    provider = ctx.services.group_policy_write
    assert provider is not None
    preview = _group_policy_provider_preview(ctx, model)
    if preview.get("blocked_reasons"):
        ctx.services.store.audit(
            "group-policy-change-commit",
            "blocked",
            ctx.client_address,
            preview,
            ctx.correlation_id,
            actor=ctx.actor,
            actor_roles=ctx.principal.roles if ctx.principal else (),
            object_type="group-policy-object",
            object_id=model.target,
            justification=model.reason,
        )
        scope_blocked = any(
            reason
            in {
                "group-policy-impact-unknown-for-scoped-administrator",
                "group-policy-target-exceeds-administrator-scope",
            }
            for reason in preview["blocked_reasons"]
        )
        return encode_json(preview, status=403 if scope_blocked else 503)
    if not model.preview_hash or not hmac.compare_digest(
        model.preview_hash, preview["preview_hash"]
    ):
        return encode_json({"error": "preview is missing or stale", **preview}, status=409)
    existing = ctx.services.store.get_group_policy_change_by_idempotency_key(idempotency_key)
    if existing is not None:
        if existing.get("preview_hash") != preview["preview_hash"]:
            return encode_json(
                {"error": "idempotency key was already used for a different Group Policy change"},
                status=409,
            )
        return encode_json(existing)
    transaction = ctx.services.store.begin_group_policy_change_transaction(
        actor=ctx.actor,
        action=model.action,
        target=str(preview["target"]),
        reason=model.reason,
        changes=model.changes,
        provider_id=provider.provider_id,
        correlation_id=ctx.correlation_id,
        source_ip=ctx.client_address,
        preview_hash=preview["preview_hash"],
        preview=preview,
        idempotency_key=idempotency_key,
    )
    transaction_id = int(transaction["id"])
    backup_reference: str | None = None
    try:
        backup_reference = provider.backup(model)
        transaction = ctx.services.store.update_group_policy_change_transaction(
            transaction_id,
            state="backed_up",
            backup_reference=backup_reference,
        )
        current_preview = _group_policy_provider_preview(ctx, model)
        if not hmac.compare_digest(preview["preview_hash"], current_preview["preview_hash"]):
            transaction = ctx.services.store.update_group_policy_change_transaction(
                transaction_id,
                state="conflict",
                backup_reference=backup_reference,
                error_text="Group Policy target changed after backup and before apply",
                completed=True,
            )
            ctx.services.store.audit(
                "group-policy-change-commit",
                "conflict",
                ctx.client_address,
                {"transaction_id": transaction_id, "state": "conflict"},
                ctx.correlation_id,
                actor=ctx.actor,
                actor_roles=ctx.principal.roles if ctx.principal else (),
                object_type="group-policy-change-transaction",
                object_id=str(transaction_id),
                before=preview,
                after=current_preview,
                justification=model.reason,
            )
            return encode_json(
                {"error": "Group Policy target changed after Preview", "transaction": transaction},
                status=409,
            )
        applied = provider.apply(model, backup_reference)
        transaction = ctx.services.store.update_group_policy_change_transaction(
            transaction_id,
            state="completed",
            backup_reference=backup_reference,
            apply_result=applied,
            completed=True,
        )
    except (GroupPolicyProviderError, OSError, PermissionError, ValueError) as exc:
        error_text = f"{type(exc).__name__}: {str(exc)[:2000]}"
        rollback_result: dict[str, Any] | None = None
        state = "failed"
        if backup_reference:
            try:
                rollback_result = provider.rollback(backup_reference)
                state = "rolled_back"
            except (GroupPolicyProviderError, OSError, PermissionError, ValueError) as rollback_exc:
                state = "rollback_failed"
                error_text += (
                    f"; rollback {type(rollback_exc).__name__}: {str(rollback_exc)[:1000]}"
                )
        transaction = ctx.services.store.update_group_policy_change_transaction(
            transaction_id,
            state=state,
            backup_reference=backup_reference,
            rollback_result=rollback_result,
            error_text=error_text,
            completed=True,
        )
        ctx.services.store.audit(
            "group-policy-change-commit",
            state,
            ctx.client_address,
            {"transaction_id": transaction_id, "state": state},
            ctx.correlation_id,
            actor=ctx.actor,
            actor_roles=ctx.principal.roles if ctx.principal else (),
            object_type="group-policy-change-transaction",
            object_id=str(transaction_id),
            before=preview,
            after=transaction,
            justification=model.reason,
        )
        return encode_json(
            {
                "error": "Group Policy change failed",
                "transaction": transaction,
                "manual_intervention_required": state == "rollback_failed",
            },
            status=500,
        )
    ctx.services.store.audit(
        "group-policy-change-commit",
        "allowed",
        ctx.client_address,
        {"transaction_id": transaction_id, "state": "completed"},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="group-policy-change-transaction",
        object_id=str(transaction_id),
        before=preview,
        after=transaction,
        justification=model.reason,
    )
    return encode_json(transaction, status=201)


def group_policy_change_rollback(ctx: RequestContext) -> Response:
    idempotency_key, key_error = _idempotency_key(ctx)
    if key_error:
        return key_error
    assert idempotency_key is not None
    suffix = ctx.path.removeprefix("/api/v1/group-policy/changes/")
    identity, separator, operation = suffix.partition("/")
    if not separator or operation != "rollback" or not identity.isdigit() or int(identity) < 1:
        return encode_json({"error": "invalid Group Policy rollback path"}, status=400)
    payload, error = _json_object(ctx)
    if error:
        return error
    try:
        request = GroupPolicyRollbackRequest.model_validate(payload)
    except ValidationError as exc:
        return encode_json(
            {"error": "Group Policy rollback validation failed", "details": exc.errors()},
            status=422,
        )
    transaction_id = int(identity)
    before = ctx.services.store.get_group_policy_change_transaction(transaction_id)
    if before is None:
        return encode_json({"error": "Group Policy change transaction not found"}, status=404)
    if before["state"] not in {"completed", "rollback_failed", "manually_rolled_back"}:
        return encode_json(
            {"error": "Group Policy change transaction is not eligible for rollback"}, status=409
        )
    backup_reference = before.get("backup_reference")
    if not backup_reference:
        return encode_json({"error": "Group Policy backup reference is missing"}, status=409)
    try:
        registered = ctx.services.store.register_group_policy_action(
            transaction_id=transaction_id,
            action="rollback",
            actor=ctx.actor,
            reason=request.reason,
            idempotency_key=idempotency_key,
            correlation_id=ctx.correlation_id,
        )
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=409)
    if not registered or before["state"] == "manually_rolled_back":
        return encode_json(before)
    provider = ctx.services.group_policy_write
    assert provider is not None
    try:
        rollback_result = provider.rollback(str(backup_reference))
        transaction = ctx.services.store.update_group_policy_change_transaction(
            transaction_id,
            state="manually_rolled_back",
            rollback_result=rollback_result,
            completed=True,
        )
    except (GroupPolicyProviderError, OSError, PermissionError, ValueError) as exc:
        transaction = ctx.services.store.update_group_policy_change_transaction(
            transaction_id,
            state="rollback_failed",
            error_text=f"{type(exc).__name__}: {str(exc)[:2000]}",
            completed=True,
        )
        ctx.services.store.audit(
            "group-policy-change-rollback",
            "failed",
            ctx.client_address,
            {"transaction_id": transaction_id},
            ctx.correlation_id,
            actor=ctx.actor,
            actor_roles=ctx.principal.roles if ctx.principal else (),
            object_type="group-policy-change-transaction",
            object_id=str(transaction_id),
            before=before,
            after=transaction,
            justification=request.reason,
        )
        return encode_json(
            {"error": "Group Policy rollback failed", "transaction": transaction}, status=500
        )
    ctx.services.store.audit(
        "group-policy-change-rollback",
        "allowed",
        ctx.client_address,
        {"transaction_id": transaction_id},
        ctx.correlation_id,
        actor=ctx.actor,
        actor_roles=ctx.principal.roles if ctx.principal else (),
        object_type="group-policy-change-transaction",
        object_id=str(transaction_id),
        before=before,
        after=transaction,
        justification=request.reason,
    )
    return encode_json(transaction)


def plugins(ctx: RequestContext) -> Response:
    return encode_json(ctx.services.plugin_inventory())


def protocol_status(ctx: RequestContext) -> Response:
    status_path = Path(__file__).resolve().parent / "protocol_status.json"
    if not status_path.exists():
        return encode_json(
            {"error": "protocol status file not found", "path": str(status_path)}, status=404
        )
    with status_path.open("r", encoding="utf-8") as handle:
        return encode_json(json.load(handle))


def capabilities(ctx: RequestContext) -> Response:
    return encode_json(
        {
            "wsus_facing": {
                "soap_endpoints": [
                    "/ClientWebService/client.asmx",
                    "/SimpleAuthWebService/SimpleAuth.asmx",
                    "/ServerSyncWebService/ServerSyncWebService.asmx",
                    "/DssAuthWebService/DssAuthWebService.asmx",
                    "/ReportingWebService/ReportingWebService.asmx",
                ],
                "content_endpoint_prefix": "/Content/",
                "unknown_soap_behavior": "capture_and_fault",
                "offline_metadata_fixture": ctx.services.catalog.status()
                if ctx.services.catalog
                else {"enabled": False},
                "fixture_content_serving": ctx.services.settings.serve_fixture_content,
                "client_allowlist": list(ctx.services.settings.allowed_client_addresses),
            },
            "admin_api": {
                "separate_listener": True,
                "bearer_authentication": True,
                "health": True,
                "readiness": True,
                "version": True,
                "redacted_config": True,
                "protocol_status": True,
                "metrics": True,
                "capture_listing": True,
                "raw_capture_access": "authenticated-and-audited",
                "capture_bundle_export_import_validation": True,
                "strict_local_replay": True,
                "strict_session_replay": True,
                "persisted_replay_scenarios": True,
                "session_listing_and_export": True,
                "normalized_capture_views": True,
                "capture_comparison": True,
                "metadata_create": True,
                "metadata_fixture_status": True,
                "experiments_and_evidence": True,
                "offline_update_inspection": True,
                "audited_approval_ledger": True,
                "client_identifiers_tags_and_groups": True,
                "management_hosts": True,
                "typed_groups_and_deployment_rings": True,
                "paginated_update_catalog": True,
                "approval_impact_and_bulk_jobs": True,
                "evidence_qualified_compliance": True,
                "saved_table_views": True,
                "job_inspection": True,
                "bounded_reference_synchronization": True,
                "synchronization_runs_and_staging": True,
                "group_policy_inventory": True,
                "group_policy_effective_policy_and_drift": True,
                "group_policy_write_mode": "disabled-read-only-default",
                "troubleshooting_bundles": True,
            },
            "not_implemented": [
                "reference WSUS differential comparison",
                "unattended production Microsoft-upstream synchronization scheduler",
            ],
        }
    )


def metrics(ctx: RequestContext) -> Response:
    health_payload = ctx.services.store.health()
    lines = [
        "# HELP wsus_research_request_logs_total Number of recorded request log rows.",
        "# TYPE wsus_research_request_logs_total gauge",
        f"wsus_research_request_logs_total {health_payload['request_log_count']}",
        "# HELP wsus_research_tls_enabled Whether TLS is configured for this listener.",
        "# TYPE wsus_research_tls_enabled gauge",
        f"wsus_research_tls_enabled {1 if ctx.services.settings.tls_cert and ctx.services.settings.tls_key else 0}",
    ]
    return Response(
        status=200,
        body=("\n".join(lines) + "\n").encode("utf-8"),
        headers={"Content-Type": "text/plain; version=0.0.4; charset=utf-8"},
    )


def metrics_summary(ctx: RequestContext) -> Response:
    return encode_json(
        {
            "service": "wsus-research-server",
            "store": ctx.services.store.health(),
            "compliance": ctx.services.store.compliance_summary(),
            "synchronization": ctx.services.synchronization.status()
            if ctx.services.synchronization
            else {"enabled": False, "state": "provider-unavailable"},
        }
    )


def _json_object(ctx: RequestContext) -> tuple[dict, Response | None]:
    try:
        payload = json.loads(ctx.text or "{}")
    except json.JSONDecodeError as exc:
        return {}, encode_json({"error": f"invalid JSON: {exc}"}, status=400)
    if not isinstance(payload, dict):
        return {}, encode_json({"error": "JSON body must be an object"}, status=400)
    return payload, None


def _filters(ctx: RequestContext, allowed: set[str]) -> dict[str, str]:
    return {
        key: values[0]
        for key, values in ctx.query.items()
        if key in allowed and values and values[0] != ""
    }
