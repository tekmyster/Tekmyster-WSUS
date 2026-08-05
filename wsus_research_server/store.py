from __future__ import annotations

import hashlib
import hmac
import json
import locale
import os
import re
import secrets
import shutil
import subprocess
import uuid
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from itertools import islice
from pathlib import Path
from threading import Lock, local
from typing import Any, Callable, cast
from urllib.parse import parse_qs, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from xml.etree import ElementTree

from .database import INTEGRITY_ERRORS, BufferedResult, CompatRow, DatabaseConnection
from .migrations import migration_active, upgrade_database

STORE_SCHEMA_VERSION = 23
STORE_MIGRATION_REVISION = "0023_initial_admin_setup"
RELATIONSHIP_METADATA_BATCH_SIZE = 25
RELATIONSHIP_UPDATE_BATCH_SIZE = 500

HOST_UPDATE_STATES = (
    "installed",
    "needed",
    "failed",
    "not_applicable",
    "unknown",
    "pending_download",
    "pending_install",
    "pending_reboot",
    "superseded",
    "declined",
    "not_approved",
)

ACTIONABLE_UPDATE_STATES = (
    "needed",
    "failed",
    "pending_download",
    "pending_install",
    "pending_reboot",
)

APPLICABLE_UPDATE_STATES = (*ACTIONABLE_UPDATE_STATES, "installed")

BUILTIN_DEPLOYMENT_TEMPLATES = (
    {
        "id": "windows-update-refresh",
        "revision": 1,
        "name": "Refresh Windows Update client",
        "description": "Refresh managed Windows Update policy and request a scan.",
        "script_text": "$ErrorActionPreference='Stop'\nRestart-Service wuauserv -Force\nif (Get-Command UsoClient.exe -ErrorAction SilentlyContinue) { UsoClient.exe RefreshSettings; UsoClient.exe StartScan } else { wuauclt.exe /resetauthorization /detectnow; wuauclt.exe /reportnow }\n",
        "timeout_seconds": 300,
        "max_output_bytes": 65536,
    },
    {
        "id": "wsus-client-health",
        "revision": 1,
        "name": "Collect WSUS client health",
        "description": "Read managed update policy and service state without changing configuration.",
        "script_text": "$ErrorActionPreference='Stop'\n$wu='HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate'\n$au=Join-Path $wu 'AU'\n[ordered]@{ ComputerName=$env:COMPUTERNAME; WUServer=(Get-ItemPropertyValue $wu WUServer -ErrorAction SilentlyContinue); WUStatusServer=(Get-ItemPropertyValue $wu WUStatusServer -ErrorAction SilentlyContinue); UseWUServer=(Get-ItemPropertyValue $au UseWUServer -ErrorAction SilentlyContinue); Services=@(Get-Service wuauserv,bits | Select-Object Name,Status,StartType) } | ConvertTo-Json -Depth 4 -Compress\n",
        "timeout_seconds": 120,
        "max_output_bytes": 65536,
    },
)


class Store:
    def __init__(
        self,
        database_path: str,
        max_capture_rows: int = 10_000,
        redacted_headers: tuple[str, ...] = (
            "authorization",
            "cookie",
            "proxy-authorization",
            "set-cookie",
            "x-admin-token",
        ),
        auto_upgrade: bool = True,
    ):
        self.max_capture_rows = max_capture_rows
        self.redacted_headers = {item.lower() for item in redacted_headers}
        self._lock = Lock()
        self._request_context = local()
        self._compact_revision_ids: dict[tuple[str, int], int] = {}
        self._used_compact_revision_ids: set[int] = set()
        self.instance_id = str(uuid.uuid4())
        self._conn = DatabaseConnection(database_path)
        self.database_path = self._conn.sanitized_identity()
        if auto_upgrade and self._conn.backend == "postgresql" and not migration_active():
            upgrade_database(database_path)
        self.migrate()
        self._hydrate_compact_revision_ids()

    def _hydrate_compact_revision_ids(self) -> None:
        with self._lock:
            rows = self._conn.execute(
                "SELECT update_id, revision_number, revision_id FROM compact_revision_ids"
            ).fetchall()
            self._compact_revision_ids = {
                (str(row["update_id"]), int(row["revision_number"])): int(row["revision_id"])
                for row in rows
            }
            self._used_compact_revision_ids = set(self._compact_revision_ids.values())

    def migrate(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS request_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    client_address TEXT,
                    status INTEGER,
                    protocol_area TEXT,
                    soap_action TEXT,
                    notes TEXT,
                    correlation_id TEXT,
                    incoming_correlation_id TEXT,
                    query_string TEXT,
                    duration_ms REAL
                );

                CREATE TABLE IF NOT EXISTS traffic_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    traffic_class TEXT NOT NULL,
                    listener TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    client_address TEXT,
                    user_agent TEXT,
                    status INTEGER NOT NULL,
                    duration_ms REAL NOT NULL,
                    correlation_id TEXT NOT NULL,
                    actor TEXT,
                    authenticated INTEGER NOT NULL DEFAULT 0,
                    previous_hash TEXT,
                    event_hash TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS capture_sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    last_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    session_key TEXT NOT NULL UNIQUE,
                    process_instance_id TEXT NOT NULL,
                    client_address TEXT NOT NULL,
                    exchange_count INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS captures (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    request_log_id INTEGER,
                    headers_json TEXT NOT NULL,
                    body BLOB,
                    response_body BLOB,
                    response_headers_json TEXT,
                    request_sha256 TEXT,
                    response_sha256 TEXT,
                    redaction_json TEXT,
                    FOREIGN KEY(request_log_id) REFERENCES request_logs(id)
                );

                CREATE TABLE IF NOT EXISTS metadata (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    kind TEXT NOT NULL,
                    external_id TEXT,
                    revision TEXT,
                    payload_json TEXT NOT NULL,
                    source TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS clients (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    first_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    last_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    client_address TEXT NOT NULL UNIQUE,
                    user_agent TEXT,
                    last_path TEXT
                );

                CREATE TABLE IF NOT EXISTS client_identifiers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    client_id INTEGER NOT NULL,
                    kind TEXT NOT NULL,
                    value TEXT NOT NULL,
                    source TEXT NOT NULL,
                    confidence TEXT NOT NULL,
                    UNIQUE(kind, value),
                    FOREIGN KEY(client_id) REFERENCES clients(id)
                );

                CREATE TABLE IF NOT EXISTS client_tags (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    client_id INTEGER NOT NULL,
                    tag TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    UNIQUE(client_id, tag),
                    FOREIGN KEY(client_id) REFERENCES clients(id)
                );

                CREATE TABLE IF NOT EXISTS test_groups (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    name TEXT NOT NULL UNIQUE,
                    description TEXT NOT NULL,
                    actor TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS client_group_memberships (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    client_id INTEGER NOT NULL,
                    group_id INTEGER NOT NULL,
                    actor TEXT NOT NULL,
                    UNIQUE(client_id, group_id),
                    FOREIGN KEY(client_id) REFERENCES clients(id),
                    FOREIGN KEY(group_id) REFERENCES test_groups(id)
                );

                CREATE TABLE IF NOT EXISTS reports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    client_address TEXT,
                    soap_action TEXT,
                    payload_text TEXT,
                    parsed_json TEXT
                );

                CREATE TABLE IF NOT EXISTS experiments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    experiment_id TEXT NOT NULL UNIQUE,
                    schema_version TEXT NOT NULL,
                    status TEXT NOT NULL,
                    record_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS evidence_records (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    experiment_id TEXT,
                    evidence_type TEXT NOT NULL,
                    reference TEXT NOT NULL,
                    sha256 TEXT,
                    metadata_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS imported_bundles (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    bundle_id TEXT NOT NULL UNIQUE,
                    manifest_sha256 TEXT NOT NULL,
                    trusted INTEGER NOT NULL DEFAULT 0,
                    manifest_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    correlation_id TEXT,
                    client_address TEXT,
                    action TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    detail_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS auth_principals (
                    subject TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    auth_method TEXT NOT NULL,
                    roles_json TEXT NOT NULL,
                    disabled INTEGER NOT NULL DEFAULT 0,
                    first_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    last_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS auth_administrators (
                    subject TEXT PRIMARY KEY,
                    identity_type TEXT NOT NULL,
                    username TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    password_hash TEXT,
                    roles_json TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_by TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(identity_type, username)
                );

                CREATE TABLE IF NOT EXISTS auth_setup_state (
                    setup_key TEXT PRIMARY KEY,
                    completed_by TEXT NOT NULL,
                    completed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS auth_api_tokens (
                    token_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    roles_json TEXT NOT NULL,
                    scopes_json TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    expires_at TEXT,
                    last_used_at TEXT,
                    revoked_at TEXT,
                    revocation_reason TEXT,
                    FOREIGN KEY(subject) REFERENCES auth_principals(subject)
                );

                CREATE TABLE IF NOT EXISTS approvals (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    update_id TEXT NOT NULL,
                    target_group TEXT NOT NULL,
                    state TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    source TEXT NOT NULL,
                    justification TEXT,
                    deadline_at TEXT,
                    expires_at TEXT,
                    maintenance_window TEXT,
                    reboot_policy TEXT NOT NULL DEFAULT 'respect_client_policy',
                    emergency INTEGER NOT NULL DEFAULT 0,
                    requires_second_approval INTEGER NOT NULL DEFAULT 0,
                    second_approver TEXT,
                    second_approved_at TEXT,
                    template_name TEXT,
                    UNIQUE(update_id, target_group)
                );

                CREATE TABLE IF NOT EXISTS approval_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    approval_id INTEGER,
                    update_id TEXT NOT NULL,
                    target_group TEXT NOT NULL,
                    previous_state TEXT,
                    new_state TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    source TEXT NOT NULL,
                    dry_run INTEGER NOT NULL DEFAULT 0,
                    policy_json TEXT,
                    previous_policy_json TEXT,
                    FOREIGN KEY(approval_id) REFERENCES approvals(id)
                );

                CREATE TABLE IF NOT EXISTS approval_templates (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    name TEXT NOT NULL UNIQUE,
                    description TEXT NOT NULL DEFAULT '',
                    deadline_offset_days INTEGER,
                    expiry_offset_days INTEGER,
                    maintenance_window TEXT,
                    reboot_policy TEXT NOT NULL DEFAULT 'respect_client_policy',
                    emergency INTEGER NOT NULL DEFAULT 0,
                    requires_second_approval INTEGER NOT NULL DEFAULT 0,
                    created_by TEXT NOT NULL,
                    updated_by TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_approval_templates_name
                    ON approval_templates(name);

                CREATE TABLE IF NOT EXISTS automatic_approval_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    name TEXT NOT NULL UNIQUE,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    classifications_json TEXT NOT NULL DEFAULT '[]',
                    products_json TEXT NOT NULL DEFAULT '[]',
                    group_ids_json TEXT NOT NULL DEFAULT '[]',
                    deadline_days INTEGER,
                    actor TEXT NOT NULL,
                    justification TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_automatic_approval_rules_name
                    ON automatic_approval_rules(name);

                CREATE TABLE IF NOT EXISTS replay_scenarios (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    name TEXT NOT NULL UNIQUE,
                    source_session_id INTEGER NOT NULL,
                    mode TEXT NOT NULL,
                    match_config_json TEXT NOT NULL,
                    transformations_json TEXT NOT NULL,
                    response_authorized INTEGER NOT NULL DEFAULT 0,
                    actor TEXT NOT NULL,
                    evidence_references_json TEXT NOT NULL,
                    state TEXT NOT NULL DEFAULT 'ready',
                    FOREIGN KEY(source_session_id) REFERENCES capture_sessions(id)
                );

                CREATE TABLE IF NOT EXISTS replay_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    completed_at TEXT,
                    scenario_id INTEGER NOT NULL,
                    state TEXT NOT NULL,
                    run_label TEXT,
                    input_json TEXT NOT NULL,
                    result_json TEXT,
                    error_text TEXT,
                    cancel_requested INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY(scenario_id) REFERENCES replay_scenarios(id)
                );

                CREATE TABLE IF NOT EXISTS management_updates (
                    id TEXT PRIMARY KEY,
                    revision_id INTEGER NOT NULL UNIQUE,
                    revision_number INTEGER NOT NULL,
                    kb_ids_json TEXT NOT NULL,
                    title TEXT,
                    classification TEXT,
                    products_json TEXT NOT NULL,
                    severity TEXT,
                    arrival_date TEXT,
                    is_declined INTEGER NOT NULL DEFAULT 0,
                    is_superseded INTEGER NOT NULL DEFAULT 0,
                    source TEXT NOT NULL,
                    evidence_state TEXT NOT NULL,
                    update_type TEXT,
                    action TEXT,
                    is_assigned INTEGER NOT NULL DEFAULT 0,
                    is_leaf INTEGER NOT NULL DEFAULT 0,
                    category_ids_json TEXT NOT NULL,
                    languages_json TEXT NOT NULL DEFAULT '[]',
                    relationships_json TEXT NOT NULL DEFAULT '{}',
                    unresolved_references_json TEXT NOT NULL DEFAULT '[]',
                    parser_warnings_json TEXT NOT NULL DEFAULT '[]',
                    raw_reference_json TEXT NOT NULL,
                    download_selected INTEGER NOT NULL DEFAULT 1,
                    download_status TEXT NOT NULL DEFAULT 'not_downloaded',
                    download_bytes INTEGER NOT NULL DEFAULT 0,
                    downloaded_bytes INTEGER NOT NULL DEFAULT 0,
                    content_file_count INTEGER NOT NULL DEFAULT 0,
                    content_ready INTEGER NOT NULL DEFAULT 0,
                    download_error TEXT,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS compact_revision_ids (
                    update_id TEXT NOT NULL,
                    revision_number INTEGER NOT NULL,
                    revision_id INTEGER NOT NULL UNIQUE,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY(update_id, revision_number)
                );

                CREATE TABLE IF NOT EXISTS update_content_files (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    update_id TEXT NOT NULL,
                    digest_algorithm TEXT NOT NULL,
                    digest_hex TEXT NOT NULL,
                    sha256_hex TEXT,
                    file_name TEXT,
                    source_url TEXT,
                    expected_bytes INTEGER,
                    downloaded_bytes INTEGER NOT NULL DEFAULT 0,
                    staged_name TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'not_downloaded',
                    content_ready INTEGER NOT NULL DEFAULT 0,
                    error_text TEXT,
                    signature_status TEXT NOT NULL DEFAULT 'not_checked',
                    signature_subject TEXT,
                    signature_thumbprint TEXT,
                    signature_checked_at TEXT,
                    verification_method TEXT NOT NULL DEFAULT 'digest-only',
                    quarantine_path TEXT,
                    source TEXT NOT NULL,
                    evidence_state TEXT NOT NULL,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(update_id, digest_algorithm, digest_hex),
                    FOREIGN KEY(update_id) REFERENCES management_updates(id)
                );

                CREATE TABLE IF NOT EXISTS sync_options (
                    id INTEGER PRIMARY KEY,
                    products_json TEXT NOT NULL,
                    classifications_json TEXT NOT NULL,
                    languages_json TEXT NOT NULL,
                    download_mode TEXT NOT NULL,
                    default_update_selection TEXT NOT NULL,
                    content_store_json TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    source TEXT NOT NULL,
                    last_saved_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS host_update_states (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    host_id INTEGER NOT NULL,
                    update_id TEXT NOT NULL,
                    state TEXT NOT NULL,
                    source TEXT NOT NULL,
                    evidence_state TEXT NOT NULL,
                    evidence_reference TEXT,
                    observed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    actor TEXT NOT NULL,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(host_id, update_id),
                    FOREIGN KEY(host_id) REFERENCES clients(id),
                    FOREIGN KEY(update_id) REFERENCES management_updates(id)
                );

                CREATE TABLE IF NOT EXISTS compliance_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    scope_type TEXT NOT NULL,
                    scope_id TEXT,
                    host_count INTEGER NOT NULL,
                    update_count INTEGER NOT NULL,
                    host_update_pair_count INTEGER NOT NULL,
                    known_evidence_count INTEGER NOT NULL,
                    states_json TEXT NOT NULL,
                    evidence_sources_json TEXT NOT NULL,
                    evidence_state TEXT NOT NULL,
                    source_max_observed_at TEXT,
                    actor TEXT NOT NULL,
                    source TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS report_exports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    completed_at TEXT,
                    report_type TEXT NOT NULL,
                    format TEXT NOT NULL,
                    state TEXT NOT NULL,
                    scope_type TEXT NOT NULL,
                    scope_id TEXT,
                    snapshot_id INTEGER NOT NULL,
                    actor TEXT NOT NULL,
                    title TEXT,
                    filters_json TEXT NOT NULL,
                    file_name TEXT,
                    file_path TEXT,
                    content_type TEXT,
                    byte_count INTEGER,
                    sha256 TEXT,
                    error_text TEXT,
                    schedule_id INTEGER,
                    FOREIGN KEY(snapshot_id) REFERENCES compliance_snapshots(id)
                );

                CREATE TABLE IF NOT EXISTS report_schedules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    name TEXT NOT NULL UNIQUE,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    report_type TEXT NOT NULL,
                    formats_json TEXT NOT NULL,
                    scope_type TEXT NOT NULL,
                    scope_id TEXT,
                    title TEXT,
                    interval_minutes INTEGER NOT NULL,
                    next_run_at TEXT NOT NULL,
                    last_run_at TEXT,
                    last_job_id INTEGER,
                    last_state TEXT,
                    last_error TEXT,
                    retention_count INTEGER NOT NULL DEFAULT 30,
                    created_by TEXT NOT NULL,
                    updated_by TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_compliance_snapshots_scope
                    ON compliance_snapshots(scope_type, scope_id, created_at);
                CREATE INDEX IF NOT EXISTS idx_report_exports_created
                    ON report_exports(created_at, state);
                CREATE INDEX IF NOT EXISTS idx_report_schedules_due
                    ON report_schedules(enabled, next_run_at);

                CREATE TABLE IF NOT EXISTS dynamic_group_rules (
                    group_id INTEGER PRIMARY KEY,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    rule_json TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    last_evaluated_at TEXT,
                    last_evaluation_count INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    FOREIGN KEY(group_id) REFERENCES test_groups(id)
                );

                CREATE TABLE IF NOT EXISTS compliance_exceptions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    expires_at TEXT NOT NULL,
                    revoked_at TEXT,
                    scope_type TEXT NOT NULL,
                    host_id INTEGER,
                    update_id TEXT,
                    group_id INTEGER,
                    reason TEXT NOT NULL,
                    justification TEXT NOT NULL,
                    state TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    revoked_by TEXT,
                    revocation_reason TEXT,
                    evidence_reference TEXT,
                    FOREIGN KEY(host_id) REFERENCES clients(id),
                    FOREIGN KEY(update_id) REFERENCES management_updates(id),
                    FOREIGN KEY(group_id) REFERENCES test_groups(id)
                );

                CREATE INDEX IF NOT EXISTS idx_compliance_exceptions_scope
                    ON compliance_exceptions(scope_type, host_id, update_id, group_id);
                CREATE INDEX IF NOT EXISTS idx_compliance_exceptions_state
                    ON compliance_exceptions(state, expires_at);

                CREATE TABLE IF NOT EXISTS remediation_items (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    completed_at TEXT,
                    kind TEXT NOT NULL,
                    state TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    object_type TEXT NOT NULL,
                    object_id TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    owner TEXT,
                    reason TEXT,
                    suppression_expires_at TEXT,
                    created_by TEXT NOT NULL,
                    updated_by TEXT NOT NULL,
                    correlation_id TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_remediation_items_state
                    ON remediation_items(state, severity, updated_at);
                CREATE INDEX IF NOT EXISTS idx_remediation_items_object
                    ON remediation_items(kind, object_type, object_id);

                CREATE TABLE IF NOT EXISTS saved_views (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    name TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    table_state_json TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    is_default INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(name, resource)
                );

                CREATE TABLE IF NOT EXISTS jobs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    started_at TEXT,
                    completed_at TEXT,
                    job_type TEXT NOT NULL,
                    state TEXT NOT NULL,
                    progress_current INTEGER NOT NULL DEFAULT 0,
                    progress_total INTEGER NOT NULL DEFAULT 0,
                    actor TEXT NOT NULL,
                    result_json TEXT,
                    error_text TEXT,
                    metadata_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS client_identity_actions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    canonical_host_id INTEGER NOT NULL,
                    related_host_id INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    FOREIGN KEY(canonical_host_id) REFERENCES clients(id),
                    FOREIGN KEY(related_host_id) REFERENCES clients(id)
                );

                CREATE TABLE IF NOT EXISTS service_errors (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    correlation_id TEXT,
                    client_address TEXT,
                    listener TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    error_type TEXT NOT NULL,
                    message TEXT NOT NULL,
                    stack_trace TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS directory_computers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    object_guid TEXT NOT NULL UNIQUE,
                    sam_account_name TEXT,
                    dns_host_name TEXT,
                    distinguished_name TEXT NOT NULL,
                    operating_system TEXT,
                    operating_system_version TEXT,
                    enabled INTEGER,
                    managed_host_id INTEGER,
                    source TEXT NOT NULL,
                    evidence_state TEXT NOT NULL,
                    raw_json TEXT NOT NULL,
                    FOREIGN KEY(managed_host_id) REFERENCES clients(id)
                );

                CREATE TABLE IF NOT EXISTS directory_groups (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    object_guid TEXT,
                    object_sid TEXT,
                    sam_account_name TEXT,
                    name TEXT NOT NULL,
                    distinguished_name TEXT NOT NULL UNIQUE,
                    raw_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS directory_group_memberships (
                    group_id INTEGER NOT NULL,
                    computer_id INTEGER NOT NULL,
                    PRIMARY KEY(group_id, computer_id),
                    FOREIGN KEY(group_id) REFERENCES directory_groups(id),
                    FOREIGN KEY(computer_id) REFERENCES directory_computers(id)
                );

                CREATE TABLE IF NOT EXISTS directory_sync_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    completed_at TEXT,
                    state TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    computer_count INTEGER NOT NULL DEFAULT 0,
                    matched_count INTEGER NOT NULL DEFAULT 0,
                    group_count INTEGER NOT NULL DEFAULT 0,
                    error_text TEXT,
                    metadata_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS deployment_task_templates (
                    id TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL,
                    method TEXT NOT NULL,
                    script_text TEXT NOT NULL,
                    script_sha256 TEXT NOT NULL,
                    timeout_seconds INTEGER NOT NULL,
                    max_output_bytes INTEGER NOT NULL,
                    execution_identity TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    builtin INTEGER NOT NULL DEFAULT 1,
                    PRIMARY KEY(id, revision)
                );

                CREATE TABLE IF NOT EXISTS deployments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    started_at TEXT,
                    completed_at TEXT,
                    job_id INTEGER NOT NULL UNIQUE,
                    template_id TEXT NOT NULL,
                    template_revision INTEGER NOT NULL,
                    method TEXT NOT NULL,
                    state TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    justification TEXT NOT NULL,
                    parameters_json TEXT NOT NULL DEFAULT '{}',
                    preview_hash TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    correlation_id TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    cancellation_requested_at TEXT,
                    FOREIGN KEY(job_id) REFERENCES jobs(id),
                    FOREIGN KEY(template_id, template_revision)
                        REFERENCES deployment_task_templates(id, revision)
                );

                CREATE TABLE IF NOT EXISTS deployment_targets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    started_at TEXT,
                    completed_at TEXT,
                    deployment_id INTEGER NOT NULL,
                    computer_id INTEGER NOT NULL,
                    managed_host_id INTEGER,
                    computer_name TEXT NOT NULL,
                    fqdn TEXT,
                    method TEXT NOT NULL,
                    state TEXT NOT NULL,
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    exit_code INTEGER,
                    error_text TEXT,
                    stdout_excerpt TEXT,
                    stderr_excerpt TEXT,
                    correlation_id TEXT NOT NULL,
                    UNIQUE(deployment_id, computer_id),
                    FOREIGN KEY(deployment_id) REFERENCES deployments(id),
                    FOREIGN KEY(computer_id) REFERENCES directory_computers(id),
                    FOREIGN KEY(managed_host_id) REFERENCES clients(id)
                );

                CREATE TABLE IF NOT EXISTS deployment_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    completed_at TEXT,
                    target_id INTEGER NOT NULL,
                    attempt INTEGER NOT NULL,
                    state TEXT NOT NULL,
                    exit_code INTEGER,
                    error_text TEXT,
                    stdout_excerpt TEXT,
                    stderr_excerpt TEXT,
                    duration_ms REAL,
                    UNIQUE(target_id, attempt),
                    FOREIGN KEY(target_id) REFERENCES deployment_targets(id)
                );

                CREATE TABLE IF NOT EXISTS deployment_action_requests (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    deployment_id INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    justification TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    correlation_id TEXT NOT NULL,
                    FOREIGN KEY(deployment_id) REFERENCES deployments(id)
                );

                CREATE INDEX IF NOT EXISTS idx_deployments_state
                    ON deployments(state, created_at);
                CREATE INDEX IF NOT EXISTS idx_deployment_targets_state
                    ON deployment_targets(deployment_id, state, computer_id);
                CREATE INDEX IF NOT EXISTS idx_deployment_attempts_target
                    ON deployment_attempts(target_id, attempt);

                CREATE TABLE IF NOT EXISTS admin_scope_assignments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    principal_subject TEXT NOT NULL,
                    name TEXT NOT NULL,
                    ou_dns_json TEXT NOT NULL DEFAULT '[]',
                    directory_groups_json TEXT NOT NULL DEFAULT '[]',
                    wsus_group_ids_json TEXT NOT NULL DEFAULT '[]',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_by TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS auth_directory_sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    expires_at TEXT NOT NULL,
                    token_hash TEXT NOT NULL UNIQUE,
                    subject TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    roles_json TEXT NOT NULL,
                    revoked_at TEXT
                );

                CREATE TABLE IF NOT EXISTS client_onboarding_plans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    actor TEXT NOT NULL,
                    strategy TEXT NOT NULL,
                    state TEXT NOT NULL,
                    target_json TEXT NOT NULL,
                    parameters_json TEXT NOT NULL,
                    script_text TEXT,
                    script_sha256 TEXT,
                    approval_state TEXT NOT NULL,
                    justification TEXT NOT NULL,
                    job_id INTEGER,
                    FOREIGN KEY(job_id) REFERENCES jobs(id)
                );

                CREATE TABLE IF NOT EXISTS group_policy_objects (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    display_name TEXT NOT NULL,
                    domain_name TEXT NOT NULL,
                    owner TEXT,
                    status TEXT,
                    creation_time TEXT,
                    modification_time TEXT,
                    wmi_filter TEXT,
                    source TEXT NOT NULL,
                    evidence_state TEXT NOT NULL,
                    raw_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS group_policy_links (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    gpo_id TEXT NOT NULL,
                    scope_dn TEXT NOT NULL,
                    link_order INTEGER,
                    enabled INTEGER NOT NULL,
                    enforced INTEGER NOT NULL,
                    block_inheritance INTEGER NOT NULL,
                    source TEXT NOT NULL,
                    evidence_state TEXT NOT NULL,
                    UNIQUE(gpo_id, scope_dn),
                    FOREIGN KEY(gpo_id) REFERENCES group_policy_objects(id)
                );

                CREATE TABLE IF NOT EXISTS group_policy_settings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    gpo_id TEXT NOT NULL,
                    policy_name TEXT,
                    registry_hive TEXT NOT NULL,
                    registry_key TEXT NOT NULL,
                    value_name TEXT NOT NULL,
                    value_type TEXT,
                    value_json TEXT NOT NULL,
                    source TEXT NOT NULL,
                    evidence_state TEXT NOT NULL,
                    UNIQUE(gpo_id, registry_hive, registry_key, value_name),
                    FOREIGN KEY(gpo_id) REFERENCES group_policy_objects(id)
                );

                CREATE TABLE IF NOT EXISTS effective_policy_values (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    computer_guid TEXT NOT NULL,
                    setting_key TEXT NOT NULL,
                    value_json TEXT NOT NULL,
                    source_gpo_id TEXT,
                    precedence INTEGER,
                    source TEXT NOT NULL,
                    evidence_state TEXT NOT NULL,
                    UNIQUE(computer_guid, setting_key),
                    FOREIGN KEY(computer_guid) REFERENCES directory_computers(object_guid),
                    FOREIGN KEY(source_gpo_id) REFERENCES group_policy_objects(id)
                );

                CREATE TABLE IF NOT EXISTS client_policy_observations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    host_id INTEGER NOT NULL,
                    setting_key TEXT NOT NULL,
                    value_json TEXT NOT NULL,
                    source TEXT NOT NULL,
                    evidence_state TEXT NOT NULL,
                    evidence_reference TEXT,
                    UNIQUE(host_id, setting_key),
                    FOREIGN KEY(host_id) REFERENCES clients(id)
                );

                CREATE TABLE IF NOT EXISTS client_policy_observation_imports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    host_id INTEGER NOT NULL,
                    replace_existing INTEGER NOT NULL,
                    setting_count INTEGER NOT NULL,
                    source TEXT NOT NULL,
                    evidence_state TEXT NOT NULL,
                    evidence_reference TEXT,
                    actor TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    FOREIGN KEY(host_id) REFERENCES clients(id)
                );

                CREATE TABLE IF NOT EXISTS group_policy_drift (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    host_id INTEGER NOT NULL,
                    computer_guid TEXT NOT NULL,
                    setting_key TEXT NOT NULL,
                    intended_value_json TEXT,
                    observed_value_json TEXT,
                    status TEXT NOT NULL,
                    evidence_state TEXT NOT NULL,
                    UNIQUE(host_id, setting_key),
                    FOREIGN KEY(host_id) REFERENCES clients(id),
                    FOREIGN KEY(computer_guid) REFERENCES directory_computers(object_guid)
                );

                CREATE TABLE IF NOT EXISTS group_policy_imports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    schema_version TEXT NOT NULL,
                    collected_at TEXT NOT NULL,
                    domain_name TEXT NOT NULL,
                    collector TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    source_sha256 TEXT NOT NULL,
                    counts_json TEXT NOT NULL,
                    warnings_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS group_policy_change_transactions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    completed_at TEXT,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    changes_json TEXT NOT NULL,
                    state TEXT NOT NULL,
                    provider_id TEXT NOT NULL,
                    backup_reference TEXT,
                    apply_result_json TEXT,
                    rollback_result_json TEXT,
                    error_text TEXT,
                    correlation_id TEXT,
                    source_ip TEXT,
                    preview_hash TEXT,
                    preview_json TEXT,
                    idempotency_key TEXT UNIQUE
                );

                CREATE INDEX IF NOT EXISTS idx_group_policy_changes_created
                    ON group_policy_change_transactions(created_at);
                CREATE INDEX IF NOT EXISTS idx_group_policy_changes_target
                    ON group_policy_change_transactions(target, state);

                CREATE TABLE IF NOT EXISTS group_policy_action_requests (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    transaction_id INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    correlation_id TEXT,
                    FOREIGN KEY(transaction_id) REFERENCES group_policy_change_transactions(id)
                );

                CREATE TABLE IF NOT EXISTS synchronization_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    completed_at TEXT,
                    provider TEXT NOT NULL,
                    upstream TEXT NOT NULL,
                    account_name TEXT NOT NULL,
                    protocol_version TEXT NOT NULL,
                    phase TEXT NOT NULL DEFAULT 'legacy',
                    state TEXT NOT NULL,
                    config_anchor TEXT,
                    sync_anchor TEXT,
                    deployment_anchor TEXT,
                    exchange_count INTEGER NOT NULL DEFAULT 0,
                    revision_count INTEGER NOT NULL DEFAULT 0,
                    metadata_count INTEGER NOT NULL DEFAULT 0,
                    reused_metadata_count INTEGER NOT NULL DEFAULT 0,
                    evidence_path TEXT NOT NULL,
                    summary_sha256 TEXT NOT NULL,
                    source TEXT NOT NULL,
                    error_text TEXT
                );

                CREATE TABLE IF NOT EXISTS synchronization_metadata (
                    update_id TEXT NOT NULL,
                    revision_number INTEGER NOT NULL,
                    first_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    run_id INTEGER NOT NULL,
                    update_type TEXT,
                    category_type TEXT,
                    title TEXT,
                    description TEXT,
                    languages_json TEXT NOT NULL,
                    payload_xml TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    source TEXT NOT NULL,
                    evidence_state TEXT NOT NULL,
                    PRIMARY KEY(update_id, revision_number),
                    FOREIGN KEY(run_id) REFERENCES synchronization_runs(id)
                );

                CREATE TABLE IF NOT EXISTS synchronization_state (
                    upstream TEXT PRIMARY KEY,
                    protocol_version TEXT NOT NULL,
                    config_anchor TEXT,
                    sync_anchor TEXT,
                    deployment_anchor TEXT,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                """
            )
            self._ensure_column("request_logs", "correlation_id", "TEXT")
            self._ensure_column("request_logs", "incoming_correlation_id", "TEXT")
            self._ensure_column("request_logs", "query_string", "TEXT")
            self._ensure_column("request_logs", "duration_ms", "REAL")
            self._ensure_column("request_logs", "session_id", "INTEGER")
            self._ensure_column("request_logs", "experiment_id", "TEXT")
            self._ensure_column("traffic_events", "previous_hash", "TEXT")
            self._ensure_column("traffic_events", "event_hash", "TEXT")
            self._ensure_column("captures", "response_headers_json", "TEXT")
            self._ensure_column("captures", "request_sha256", "TEXT")
            self._ensure_column("captures", "response_sha256", "TEXT")
            self._ensure_column("captures", "redaction_json", "TEXT")
            self._ensure_column("audit_events", "actor", "TEXT")
            self._ensure_column("audit_events", "actor_roles_json", "TEXT")
            self._ensure_column("audit_events", "object_type", "TEXT")
            self._ensure_column("audit_events", "object_id", "TEXT")
            self._ensure_column("audit_events", "before_json", "TEXT")
            self._ensure_column("audit_events", "after_json", "TEXT")
            self._ensure_column("audit_events", "justification", "TEXT")
            self._ensure_column("audit_events", "previous_hash", "TEXT")
            self._ensure_column("audit_events", "event_hash", "TEXT")
            self._ensure_column("clients", "display_name", "TEXT")
            self._ensure_column("clients", "reported_hostname", "TEXT")
            self._ensure_column("clients", "fqdn", "TEXT")
            self._ensure_column("clients", "wsus_client_id", "TEXT")
            self._ensure_column("clients", "ip_address", "TEXT")
            self._ensure_column("clients", "os_name", "TEXT")
            self._ensure_column("clients", "os_build", "TEXT")
            self._ensure_column("clients", "architecture", "TEXT")
            self._ensure_column("clients", "agent_version", "TEXT")
            self._ensure_column("clients", "last_scan_at", "TEXT")
            self._ensure_column("clients", "scan_status", "TEXT")
            self._ensure_column("clients", "reboot_required", "INTEGER")
            self._ensure_column("clients", "source", "TEXT NOT NULL DEFAULT 'observed-client'")
            self._ensure_column(
                "clients", "evidence_state", "TEXT NOT NULL DEFAULT 'transport-observed'"
            )
            self._ensure_column("test_groups", "type", "TEXT NOT NULL DEFAULT 'wsus'")
            self._ensure_column("test_groups", "updated_at", "TEXT")
            self._ensure_column("test_groups", "parent_id", "INTEGER")
            self._ensure_column("test_groups", "builtin_key", "TEXT")
            self._ensure_column("test_groups", "inherit_approvals", "INTEGER NOT NULL DEFAULT 1")
            self._ensure_column("approvals", "group_id", "INTEGER")
            self._ensure_column("approvals", "justification", "TEXT")
            self._ensure_column("approvals", "deadline_at", "TEXT")
            self._ensure_column("approvals", "expires_at", "TEXT")
            self._ensure_column("approvals", "maintenance_window", "TEXT")
            self._ensure_column(
                "approvals", "reboot_policy", "TEXT NOT NULL DEFAULT 'respect_client_policy'"
            )
            self._ensure_column("approvals", "emergency", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(
                "approvals", "requires_second_approval", "INTEGER NOT NULL DEFAULT 0"
            )
            self._ensure_column("approvals", "second_approver", "TEXT")
            self._ensure_column("approvals", "second_approved_at", "TEXT")
            self._ensure_column("approvals", "template_name", "TEXT")
            self._ensure_column("approval_history", "policy_json", "TEXT")
            self._ensure_column("approval_history", "previous_policy_json", "TEXT")
            self._ensure_column(
                "update_content_files",
                "signature_status",
                "TEXT NOT NULL DEFAULT 'not_checked'",
            )
            self._ensure_column("update_content_files", "signature_subject", "TEXT")
            self._ensure_column("update_content_files", "signature_thumbprint", "TEXT")
            self._ensure_column("update_content_files", "signature_checked_at", "TEXT")
            self._ensure_column(
                "update_content_files",
                "verification_method",
                "TEXT NOT NULL DEFAULT 'digest-only'",
            )
            self._ensure_column("update_content_files", "quarantine_path", "TEXT")
            self._ensure_column(
                "management_updates", "languages_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            self._ensure_column(
                "management_updates", "relationships_json", "TEXT NOT NULL DEFAULT '{}'"
            )
            self._ensure_column(
                "management_updates", "unresolved_references_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            self._ensure_column(
                "management_updates", "parser_warnings_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            self._ensure_column("management_updates", "is_leaf", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(
                "management_updates", "download_selected", "INTEGER NOT NULL DEFAULT 1"
            )
            self._ensure_column(
                "management_updates",
                "download_status",
                "TEXT NOT NULL DEFAULT 'not_downloaded'",
            )
            self._ensure_column(
                "management_updates", "download_bytes", "INTEGER NOT NULL DEFAULT 0"
            )
            self._ensure_column(
                "management_updates", "downloaded_bytes", "INTEGER NOT NULL DEFAULT 0"
            )
            self._ensure_column(
                "management_updates", "content_file_count", "INTEGER NOT NULL DEFAULT 0"
            )
            self._ensure_column("management_updates", "content_ready", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column("management_updates", "download_error", "TEXT")
            self._ensure_column("synchronization_runs", "phase", "TEXT NOT NULL DEFAULT 'legacy'")
            self._ensure_column(
                "synchronization_runs",
                "reused_metadata_count",
                "INTEGER NOT NULL DEFAULT 0",
            )
            self._ensure_column("report_exports", "schedule_id", "INTEGER")
            self._ensure_column("group_policy_change_transactions", "preview_hash", "TEXT")
            self._ensure_column("group_policy_change_transactions", "preview_json", "TEXT")
            self._ensure_column("group_policy_change_transactions", "idempotency_key", "TEXT")
            self._ensure_column("directory_computers", "object_sid", "TEXT")
            self._ensure_column("directory_computers", "last_synced_at", "TEXT")
            self._ensure_column("directory_computers", "match_method", "TEXT")
            self._ensure_column(
                "update_content_files", "cache_managed", "INTEGER NOT NULL DEFAULT 0"
            )
            self._ensure_column("update_content_files", "last_accessed_at", "TEXT")
            for template in BUILTIN_DEPLOYMENT_TEMPLATES:
                script_text = str(template["script_text"])
                self._conn.execute(
                    """
                    INSERT INTO deployment_task_templates
                        (id, revision, name, description, method, script_text,
                         script_sha256, timeout_seconds, max_output_bytes,
                         execution_identity, enabled, builtin)
                    VALUES (?, ?, ?, ?, 'direct_script', ?, ?, ?, ?,
                            'service-account', 1, 1)
                    ON CONFLICT(id, revision) DO NOTHING
                    """,
                    (
                        template["id"],
                        template["revision"],
                        template["name"],
                        template["description"],
                        script_text,
                        hashlib.sha256(script_text.encode("utf-8")).hexdigest(),
                        template["timeout_seconds"],
                        template["max_output_bytes"],
                    ),
                )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_report_exports_schedule "
                "ON report_exports(schedule_id, created_at)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS request_logs_correlation_idx ON request_logs(correlation_id)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS request_logs_client_idx ON request_logs(client_address)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS request_logs_session_idx ON request_logs(session_id)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS traffic_events_class_created_idx "
                "ON traffic_events(traffic_class, created_at)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS traffic_events_correlation_idx "
                "ON traffic_events(correlation_id)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS traffic_events_client_idx "
                "ON traffic_events(client_address, created_at)"
            )
            self._backfill_traffic_event_hashes_locked()
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS replay_runs_scenario_idx ON replay_runs(scenario_id)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS host_update_states_host_idx ON host_update_states(host_id)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS host_update_states_update_idx ON host_update_states(update_id)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS management_updates_download_idx ON management_updates(download_selected, download_status)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS compact_revision_ids_revision_idx ON compact_revision_ids(revision_id)"
            )
            self._conn.execute(
                """
                INSERT INTO compact_revision_ids (update_id, revision_number, revision_id)
                SELECT id, revision_number, revision_id FROM management_updates
                WHERE 1 = 1
                ON CONFLICT DO NOTHING
                """
            )

            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS update_content_files_update_idx ON update_content_files(update_id)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS directory_computers_host_idx ON directory_computers(managed_host_id)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS directory_computers_dn_idx ON directory_computers(distinguished_name)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS directory_groups_sid_idx ON directory_groups(object_sid)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS admin_scopes_subject_idx ON admin_scope_assignments(principal_subject, enabled)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS group_policy_links_scope_idx ON group_policy_links(scope_dn)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS group_policy_settings_gpo_idx ON group_policy_settings(gpo_id)"
            )
            self._conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS group_policy_changes_idempotency_idx "
                "ON group_policy_change_transactions(idempotency_key) "
                "WHERE idempotency_key IS NOT NULL"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS effective_policy_computer_idx ON effective_policy_values(computer_guid)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS group_policy_drift_status_idx ON group_policy_drift(status)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS synchronization_metadata_type_idx ON synchronization_metadata(update_type, category_type)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS synchronization_metadata_run_idx ON synchronization_metadata(run_id)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS synchronization_runs_phase_idx ON synchronization_runs(upstream, phase, state)"
            )
            self._conn.execute(
                """
                UPDATE synchronization_runs
                SET phase = CASE
                    WHEN EXISTS (
                        SELECT 1 FROM synchronization_metadata m
                        WHERE m.run_id = synchronization_runs.id
                          AND COALESCE(m.update_type, '') NOT IN ('Category', 'Detectoid')
                    ) THEN 'software'
                    WHEN EXISTS (
                        SELECT 1 FROM synchronization_metadata m
                        WHERE m.run_id = synchronization_runs.id
                    ) THEN 'configuration'
                    ELSE phase
                END
                WHERE phase = 'legacy'
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS audit_events_actor_idx ON audit_events(actor)"
            )
            self._conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS audit_events_hash_idx ON audit_events(event_hash)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS auth_api_tokens_subject_idx ON auth_api_tokens(subject)"
            )
            self._conn.execute(
                "UPDATE clients SET ip_address = client_address WHERE ip_address IS NULL"
            )
            self._conn.execute(
                "UPDATE clients SET display_name = COALESCE(reported_hostname, fqdn, client_address) WHERE display_name IS NULL"
            )
            self._conn.execute(
                "UPDATE test_groups SET updated_at = created_at WHERE updated_at IS NULL"
            )
            self._conn.execute(
                """
                INSERT INTO test_groups
                    (name, description, actor, type, updated_at, builtin_key,
                     inherit_approvals)
                VALUES ('All Computers', 'Built-in root computer group', 'system',
                        'builtin', CURRENT_TIMESTAMP, 'all-computers', 1)
                ON CONFLICT(name) DO UPDATE SET
                    type = 'builtin', builtin_key = 'all-computers'
                """
            )
            all_computers = self._conn.execute(
                "SELECT id FROM test_groups WHERE builtin_key = 'all-computers'"
            ).fetchone()
            self._conn.execute(
                """
                INSERT INTO test_groups
                    (name, description, actor, type, updated_at, parent_id,
                     builtin_key, inherit_approvals)
                VALUES ('Unassigned Computers', 'Built-in group for computers without an explicit group',
                        'system', 'builtin', CURRENT_TIMESTAMP, ?,
                        'unassigned-computers', 1)
                ON CONFLICT(name) DO UPDATE SET
                    type = 'builtin', parent_id = excluded.parent_id,
                    builtin_key = 'unassigned-computers'
                """,
                (int(all_computers["id"]),),
            )
            self._conn.execute(
                """
                UPDATE test_groups SET parent_id = ?
                WHERE builtin_key IS NULL AND parent_id IS NULL
                """,
                (int(all_computers["id"]),),
            )
            self._conn.execute(
                """
                UPDATE approvals SET state = 'not-approved', updated_at = CURRENT_TIMESTAMP
                WHERE state = 'declined'
                """
            )
            self._conn.execute(
                """
                UPDATE management_updates
                SET download_selected = 0, download_status = 'not_applicable',
                    content_ready = 0, download_bytes = 0, downloaded_bytes = 0,
                    content_file_count = 0, download_error = NULL
                WHERE update_type IN ('Category', 'Detectoid')
                """
            )

    def _backfill_traffic_event_hashes_locked(self) -> None:
        rows = self._conn.execute("SELECT * FROM traffic_events ORDER BY id").fetchall()
        if rows and all(row["event_hash"] for row in rows):
            return
        previous_hash: str | None = None
        for row in rows:
            normalized = {
                "actor": row["actor"],
                "authenticated": bool(row["authenticated"]),
                "client_address": row["client_address"],
                "correlation_id": row["correlation_id"],
                "created_at": row["created_at"],
                "duration_ms": float(row["duration_ms"]),
                "listener": row["listener"],
                "method": row["method"],
                "path": row["path"],
                "previous_hash": previous_hash,
                "status": int(row["status"]),
                "traffic_class": row["traffic_class"],
                "user_agent": row["user_agent"],
            }
            event_hash = hashlib.sha256(
                json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            self._conn.execute(
                "UPDATE traffic_events SET previous_hash = ?, event_hash = ? WHERE id = ?",
                (previous_hash, event_hash, int(row["id"])),
            )
            previous_hash = event_hash

    def _ensure_column(self, table: str, column: str, declaration: str) -> None:
        columns = self._conn.column_names(table)
        if column not in columns:
            self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {declaration}")

    def begin_request(
        self,
        correlation_id: str,
        incoming_correlation_id: str | None,
        query_string: str,
    ) -> None:
        self._request_context.correlation_id = correlation_id
        self._request_context.incoming_correlation_id = incoming_correlation_id
        self._request_context.query_string = query_string

    def set_request_principal(
        self, subject: str, roles: list[str] | tuple[str, ...] | frozenset[str]
    ) -> None:
        self._request_context.actor = subject
        self._request_context.actor_roles = tuple(sorted(roles))

    def end_request(self) -> None:
        for name in (
            "correlation_id",
            "incoming_correlation_id",
            "query_string",
            "actor",
            "actor_roles",
        ):
            if hasattr(self._request_context, name):
                delattr(self._request_context, name)

    def record_client(self, client_address: str, user_agent: str | None, path: str) -> None:
        agent_version = _extract_agent_version(user_agent)
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO clients
                    (client_address, user_agent, last_path, display_name, ip_address,
                     agent_version, source, evidence_state)
                VALUES (?, ?, ?, ?, ?, ?, 'observed-client', 'transport-observed')
                ON CONFLICT(client_address) DO UPDATE SET
                    last_seen_at = CURRENT_TIMESTAMP,
                    user_agent = excluded.user_agent,
                    last_path = excluded.last_path,
                    ip_address = excluded.ip_address,
                    agent_version = COALESCE(excluded.agent_version, clients.agent_version)
                """,
                (
                    client_address,
                    user_agent,
                    path,
                    client_address,
                    client_address,
                    agent_version,
                ),
            )
            row = self._conn.execute(
                "SELECT id FROM clients WHERE client_address = ?", (client_address,)
            ).fetchone()
            default_group = self._conn.execute(
                "SELECT id FROM test_groups WHERE name = 'controlled-lab-default'"
            ).fetchone()
            if default_group is not None:
                self._conn.execute(
                    """
                    INSERT INTO client_group_memberships (client_id, group_id, actor)
                    VALUES (?, ?, 'automatic-client-enrollment')
                    ON CONFLICT(client_id, group_id) DO NOTHING
                    """,
                    (int(row["id"]), int(default_group["id"])),
                )
            self._add_client_identifier_locked(
                int(row["id"]),
                "network-address",
                client_address,
                "transport",
                "provisional",
            )

    def add_client_identifier_by_address(
        self,
        client_address: str,
        kind: str,
        value: str,
        source: str,
        confidence: str,
    ) -> None:
        if not value:
            return
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT id FROM clients WHERE client_address = ?", (client_address,)
            ).fetchone()
            if row is None:
                return
            self._add_client_identifier_locked(int(row["id"]), kind, value, source, confidence)

    def _add_client_identifier_locked(
        self,
        client_id: int,
        kind: str,
        value: str,
        source: str,
        confidence: str,
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO client_identifiers
                (client_id, kind, value, source, confidence)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(kind, value) DO UPDATE SET
                client_id = excluded.client_id,
                source = excluded.source,
                confidence = excluded.confidence
            """,
            (client_id, kind, value, source, confidence),
        )
        if kind == "dns-name":
            hostname = value.split(".", 1)[0]
            self._conn.execute(
                """
                UPDATE clients
                SET fqdn = ?, reported_hostname = ?, display_name = ?,
                    evidence_state = 'client-reported'
                WHERE id = ?
                """,
                (value, hostname, hostname or value, client_id),
            )
        elif kind in {"wua-client-id", "reporting-computer-id"}:
            self._conn.execute(
                """
                UPDATE clients
                SET wsus_client_id = COALESCE(wsus_client_id, ?),
                    evidence_state = 'client-reported'
                WHERE id = ?
                """,
                (value, client_id),
            )

    def record_request(
        self,
        method: str,
        path: str,
        client_address: str,
        status: int,
        protocol_area: str,
        soap_action: str | None = None,
        notes: str | None = None,
    ) -> int:
        correlation_id = getattr(self._request_context, "correlation_id", None)
        incoming_id = getattr(self._request_context, "incoming_correlation_id", None)
        query_string = getattr(self._request_context, "query_string", "")
        experiment_id = parse_qs(query_string).get("experiment", [None])[0]
        if experiment_id is not None:
            experiment_id = experiment_id[:128]
        with self._lock, self._conn:
            session_id = self._ensure_session(client_address)
            cur = self._conn.execute(
                """
                INSERT INTO request_logs
                    (method, path, client_address, status, protocol_area, soap_action, notes,
                     correlation_id, incoming_correlation_id, query_string, session_id,
                     experiment_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    method,
                    path,
                    client_address,
                    status,
                    protocol_area,
                    soap_action,
                    notes,
                    correlation_id,
                    incoming_id,
                    query_string,
                    session_id,
                    experiment_id,
                ),
            )
            self._conn.execute(
                """
                UPDATE capture_sessions
                SET last_seen_at = CURRENT_TIMESTAMP, exchange_count = exchange_count + 1
                WHERE id = ?
                """,
                (session_id,),
            )
            if soap_action and soap_action.strip('"').endswith("/SyncUpdates"):
                self._conn.execute(
                    """
                    UPDATE clients
                    SET last_scan_at = CURRENT_TIMESTAMP,
                        scan_status = ?, evidence_state = 'protocol-observed'
                    WHERE client_address = ?
                    """,
                    (
                        "protocol-sync-completed" if status < 400 else "protocol-sync-failed",
                        client_address,
                    ),
                )
            return _last_insert_id(cur)

    def record_traffic_event(
        self,
        *,
        traffic_class: str,
        listener: str,
        method: str,
        path: str,
        client_address: str,
        user_agent: str | None,
        status: int,
        duration_ms: float,
        correlation_id: str,
        actor: str | None = None,
        authenticated: bool = False,
    ) -> int:
        if traffic_class not in {"client", "administrative", "visitor", "system"}:
            raise ValueError("unsupported traffic class")
        with self._lock, self._conn:
            created_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            previous = self._conn.execute(
                "SELECT event_hash FROM traffic_events "
                "WHERE event_hash IS NOT NULL ORDER BY id DESC LIMIT 1"
            ).fetchone()
            previous_hash = str(previous["event_hash"]) if previous else None
            normalized = {
                "actor": actor[:256] if actor else None,
                "authenticated": bool(authenticated),
                "client_address": client_address[:256],
                "correlation_id": correlation_id[:128],
                "created_at": created_at,
                "duration_ms": round(max(0.0, duration_ms), 3),
                "listener": listener[:32],
                "method": method[:16],
                "path": path[:2048],
                "previous_hash": previous_hash,
                "status": int(status),
                "traffic_class": traffic_class,
                "user_agent": user_agent[:512] if user_agent else None,
            }
            event_hash = hashlib.sha256(
                json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            cur = self._conn.execute(
                """
                INSERT INTO traffic_events
                    (created_at, traffic_class, listener, method, path, client_address,
                     user_agent, status, duration_ms, correlation_id, actor, authenticated,
                     previous_hash, event_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    normalized["created_at"],
                    normalized["traffic_class"],
                    normalized["listener"],
                    normalized["method"],
                    normalized["path"],
                    normalized["client_address"],
                    normalized["user_agent"],
                    normalized["status"],
                    normalized["duration_ms"],
                    normalized["correlation_id"],
                    normalized["actor"],
                    int(authenticated),
                    previous_hash,
                    event_hash,
                ),
            )
            return _last_insert_id(cur)

    def verify_traffic_chain(self) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM traffic_events ORDER BY id").fetchall()
        previous_hash: str | None = None
        for checked, row in enumerate(rows, start=1):
            if row["previous_hash"] != previous_hash or not row["event_hash"]:
                return {
                    "valid": False,
                    "events_checked": checked - 1,
                    "first_invalid_event_id": int(row["id"]),
                    "head_hash": previous_hash,
                }
            normalized = {
                "actor": row["actor"],
                "authenticated": bool(row["authenticated"]),
                "client_address": row["client_address"],
                "correlation_id": row["correlation_id"],
                "created_at": row["created_at"],
                "duration_ms": float(row["duration_ms"]),
                "listener": row["listener"],
                "method": row["method"],
                "path": row["path"],
                "previous_hash": previous_hash,
                "status": int(row["status"]),
                "traffic_class": row["traffic_class"],
                "user_agent": row["user_agent"],
            }
            expected = hashlib.sha256(
                json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            if not hmac.compare_digest(expected, str(row["event_hash"])):
                return {
                    "valid": False,
                    "events_checked": checked - 1,
                    "first_invalid_event_id": int(row["id"]),
                    "head_hash": previous_hash,
                }
            previous_hash = str(row["event_hash"])
        return {
            "valid": True,
            "events_checked": len(rows),
            "first_invalid_event_id": None,
            "head_hash": previous_hash,
        }

    def query_traffic_events(
        self,
        page: int,
        page_size: int,
        search: str,
        sort: str,
        order: str,
        filters: dict[str, str],
        *,
        traffic_class: str,
    ) -> dict[str, Any]:
        columns = {
            "id": "id",
            "created_at": "created_at",
            "traffic_class": "traffic_class",
            "listener": "listener",
            "method": "method",
            "path": "path",
            "client_address": "client_address",
            "status": "status",
            "duration_ms": "duration_ms",
            "correlation_id": "correlation_id",
            "actor": "actor",
            "authenticated": "authenticated",
        }
        clauses = ["traffic_class = ?"]
        values: list[Any] = [traffic_class]
        if search:
            token = f"%{search}%"
            clauses.append(
                "(COALESCE(path,'') LIKE ? OR COALESCE(client_address,'') LIKE ? "
                "OR COALESCE(user_agent,'') LIKE ? OR COALESCE(actor,'') LIKE ? "
                "OR COALESCE(correlation_id,'') LIKE ?)"
            )
            values.extend([token] * 5)
        for key, value in filters.items():
            if key in columns and key != "traffic_class":
                clauses.append(f"{columns[key]} = ?")
                values.append(_sql_filter_value(key, value))
        where = " WHERE " + " AND ".join(clauses)
        sort_column = columns.get(sort, "created_at")
        direction = "ASC" if order == "asc" else "DESC"
        with self._lock:
            total = int(
                self._conn.execute(
                    f"SELECT COUNT(*) AS count FROM traffic_events{where}", values
                ).fetchone()["count"]
            )
            rows = self._conn.execute(
                f"SELECT * FROM traffic_events{where} "
                f"ORDER BY {sort_column} {direction}, id DESC LIMIT ? OFFSET ?",
                [*values, page_size, (page - 1) * page_size],
            ).fetchall()
        items = [self._row_to_dict(row) for row in rows]
        for item in items:
            item["authenticated"] = bool(item["authenticated"])
        return _collection_envelope(items, page, page_size, total, search, sort, order, filters)

    def set_approval(
        self,
        update_id: str,
        target_group: str,
        state: str,
        actor: str,
        source: str,
        dry_run: bool = False,
        group_id: int | None = None,
        justification: str | None = None,
        deadline_at: str | None = None,
        expires_at: str | None = None,
        maintenance_window: str | None = None,
        reboot_policy: str = "respect_client_policy",
        emergency: bool = False,
        requires_second_approval: bool = False,
        template_name: str | None = None,
        expected_history_id: int | None = None,
    ) -> dict[str, Any]:
        if state not in {"approved", "uninstall", "not-approved"}:
            raise ValueError("approval state must be approved, uninstall, or not-approved")
        if reboot_policy not in {
            "respect_client_policy",
            "allow_restart",
            "suppress_restart",
        }:
            raise ValueError("unsupported approval reboot policy")
        policy = {
            "justification": justification,
            "deadline_at": deadline_at,
            "expires_at": expires_at,
            "maintenance_window": maintenance_window,
            "reboot_policy": reboot_policy,
            "emergency": bool(emergency),
            "requires_second_approval": bool(requires_second_approval),
            "template_name": template_name,
        }
        with self._lock, self._conn:
            existing = self._conn.execute(
                "SELECT * FROM approvals WHERE update_id = ? AND target_group = ?",
                (update_id, target_group),
            ).fetchone()
            if expected_history_id is not None:
                if existing is None:
                    raise ValueError("approval changed after preview")
                latest_history = self._conn.execute(
                    """
                    SELECT id FROM approval_history
                    WHERE approval_id = ? AND source <> 'second-approval'
                    ORDER BY id DESC LIMIT 1
                    """,
                    (existing["id"],),
                ).fetchone()
                if latest_history is None or int(latest_history["id"]) != expected_history_id:
                    raise ValueError("approval changed after preview")
            previous = str(existing["state"]) if existing else None
            previous_policy = (
                {
                    "justification": existing["justification"],
                    "deadline_at": existing["deadline_at"],
                    "expires_at": existing["expires_at"],
                    "maintenance_window": existing["maintenance_window"],
                    "reboot_policy": existing["reboot_policy"] or "respect_client_policy",
                    "emergency": bool(existing["emergency"]),
                    "requires_second_approval": bool(existing["requires_second_approval"]),
                    "template_name": existing["template_name"],
                }
                if existing
                else None
            )
            changed = previous != state or previous_policy != policy
            if dry_run:
                return {
                    "dry_run": True,
                    "changed": changed,
                    "previous_state": previous,
                    "effective_state": state,
                    "update_id": update_id,
                    "target_group": target_group,
                    "policy": policy,
                }
            if existing:
                approval_id = int(existing["id"])
                if changed or existing["actor"] != actor or existing["source"] != source:
                    self._conn.execute(
                        """
                        UPDATE approvals
                        SET state = ?, actor = ?, source = ?, group_id = ?, justification = ?,
                            deadline_at = ?, expires_at = ?, maintenance_window = ?,
                            reboot_policy = ?, emergency = ?, requires_second_approval = ?,
                            second_approver = ?, second_approved_at = ?, template_name = ?,
                            updated_at = CURRENT_TIMESTAMP
                        WHERE id = ?
                        """,
                        (
                            state,
                            actor,
                            source,
                            group_id,
                            justification,
                            deadline_at,
                            expires_at,
                            maintenance_window,
                            reboot_policy,
                            int(emergency),
                            int(requires_second_approval),
                            None if changed else existing["second_approver"],
                            None if changed else existing["second_approved_at"],
                            template_name,
                            approval_id,
                        ),
                    )
            else:
                cur = self._conn.execute(
                    """
                    INSERT INTO approvals
                        (update_id, target_group, state, actor, source, group_id,
                         justification, deadline_at, expires_at, maintenance_window,
                         reboot_policy, emergency, requires_second_approval, template_name)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        update_id,
                        target_group,
                        state,
                        actor,
                        source,
                        group_id,
                        justification,
                        deadline_at,
                        expires_at,
                        maintenance_window,
                        reboot_policy,
                        int(emergency),
                        int(requires_second_approval),
                        template_name,
                    ),
                )
                approval_id = _last_insert_id(cur)
            if changed:
                self._conn.execute(
                    """
                    INSERT INTO approval_history
                        (approval_id, update_id, target_group, previous_state,
                         new_state, actor, source, dry_run, policy_json,
                         previous_policy_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                    """,
                    (
                        approval_id,
                        update_id,
                        target_group,
                        previous,
                        state,
                        actor,
                        source,
                        json.dumps(policy, sort_keys=True),
                        json.dumps(previous_policy, sort_keys=True)
                        if previous_policy is not None
                        else None,
                    ),
                )
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
        result = self._row_to_dict(row)
        result["emergency"] = bool(result["emergency"])
        result["requires_second_approval"] = bool(result["requires_second_approval"])
        result["previous_state"] = previous
        result["policy"] = policy
        result["changed"] = changed
        result["dry_run"] = False
        return result

    def clear_group_approval(
        self,
        update_id: str,
        group_id: int,
        actor: str,
        source: str,
        justification: str,
    ) -> dict[str, Any]:
        """Remove an explicit deployment so the group uses Same as Parent."""
        with self._lock, self._conn:
            group = self._conn.execute(
                "SELECT name FROM test_groups WHERE id = ?", (group_id,)
            ).fetchone()
            if group is None:
                raise KeyError("group")
            existing = self._conn.execute(
                "SELECT * FROM approvals WHERE update_id = ? AND group_id = ?",
                (update_id, group_id),
            ).fetchone()
            if existing is None:
                return {
                    "changed": False,
                    "update_id": update_id,
                    "group_id": group_id,
                    "state": "same-as-parent",
                }
            self._conn.execute(
                """
                INSERT INTO approval_history
                    (approval_id, update_id, target_group, previous_state,
                     new_state, actor, source, dry_run, policy_json)
                VALUES (?, ?, ?, ?, 'same-as-parent', ?, ?, 0, ?)
                """,
                (
                    existing["id"],
                    update_id,
                    group["name"],
                    existing["state"],
                    actor,
                    source,
                    json.dumps({"justification": justification}, sort_keys=True),
                ),
            )
            self._conn.execute("DELETE FROM approvals WHERE id = ?", (existing["id"],))
        return {
            "changed": True,
            "update_id": update_id,
            "group_id": group_id,
            "state": "same-as-parent",
        }

    def group_ids_with_descendants(self, group_ids: list[int]) -> list[int]:
        with self._lock:
            rows = self._conn.execute("SELECT id, parent_id FROM test_groups").fetchall()
        children: dict[int, list[int]] = {}
        known = {int(row["id"]) for row in rows}
        for row in rows:
            if row["parent_id"] is not None:
                children.setdefault(int(row["parent_id"]), []).append(int(row["id"]))
        missing = [group_id for group_id in group_ids if group_id not in known]
        if missing:
            raise KeyError(missing[0])
        result = set(group_ids)
        pending = list(group_ids)
        while pending:
            for child_id in children.get(pending.pop(), []):
                if child_id not in result:
                    result.add(child_id)
                    pending.append(child_id)
        return sorted(result)

    def second_approve(
        self,
        approval_id: int,
        actor: str,
        justification: str,
    ) -> dict[str, Any]:
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
            if row is None:
                raise LookupError("approval not found")
            if not bool(row["requires_second_approval"]):
                raise ValueError("approval does not require a second approver")
            if str(row["state"]) != "approved":
                raise ValueError("only an approved decision can receive second approval")
            if str(row["actor"]) == actor:
                raise ValueError("second approver must be different from the original approver")
            if row["second_approver"]:
                raise ValueError("approval already has a second approver")
            approved_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            self._conn.execute(
                """
                UPDATE approvals
                SET second_approver = ?, second_approved_at = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (actor, approved_at, approval_id),
            )
            policy = {
                "approval_justification": row["justification"],
                "second_approval_justification": justification,
                "deadline_at": row["deadline_at"],
                "expires_at": row["expires_at"],
                "maintenance_window": row["maintenance_window"],
                "reboot_policy": row["reboot_policy"],
                "emergency": bool(row["emergency"]),
                "requires_second_approval": True,
                "second_approver": actor,
                "second_approved_at": approved_at,
                "template_name": row["template_name"],
            }
            self._conn.execute(
                """
                INSERT INTO approval_history
                    (approval_id, update_id, target_group, previous_state,
                     new_state, actor, source, dry_run, policy_json)
                VALUES (?, ?, ?, 'approved', 'approved', ?, 'second-approval', 0, ?)
                """,
                (
                    approval_id,
                    row["update_id"],
                    row["target_group"],
                    actor,
                    json.dumps(policy, sort_keys=True),
                ),
            )
            updated = self._conn.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
        result = self._row_to_dict(updated)
        result["emergency"] = bool(result["emergency"])
        result["requires_second_approval"] = bool(result["requires_second_approval"])
        return result

    def set_updates_declined(
        self,
        update_ids: list[str],
        *,
        declined: bool,
        actor: str,
        source: str,
        justification: str,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Apply WSUS-style global Decline or reinstate updates as Not Approved."""
        normalized = [item.strip().strip("{}").lower() for item in update_ids]
        with self._lock, self._conn:
            rows = self._conn.execute(
                f"SELECT id, is_declined FROM management_updates WHERE id IN ({','.join('?' for _ in normalized)})",
                normalized,
            ).fetchall()
            found = {str(row["id"]): bool(row["is_declined"]) for row in rows}
            missing = [item for item in normalized if item not in found]
            if missing:
                raise KeyError(missing[0])
            changed_ids = [item for item in normalized if found[item] != declined]
            approval_rows = self._conn.execute(
                f"SELECT * FROM approvals WHERE update_id IN ({','.join('?' for _ in normalized)})",
                normalized,
            ).fetchall()
            affected_approvals = sum(1 for row in approval_rows if row["state"] != "not-approved")
            result = {
                "dry_run": dry_run,
                "global_state": "declined" if declined else "not-approved",
                "requested_update_count": len(normalized),
                "changed_update_count": len(changed_ids),
                "withdrawn_group_approval_count": affected_approvals,
                "update_ids": normalized,
                "scope": "global",
                "client_effect": (
                    "removed-from-evaluation-and-installation"
                    if declined
                    else "available-for-evaluation-not-installation"
                ),
            }
            if dry_run:
                return result
            for row in approval_rows:
                if row["state"] == "not-approved":
                    continue
                self._conn.execute(
                    """
                    INSERT INTO approval_history
                        (approval_id, update_id, target_group, previous_state,
                         new_state, actor, source, dry_run, policy_json)
                    VALUES (?, ?, ?, ?, 'not-approved', ?, ?, 0, ?)
                    """,
                    (
                        row["id"],
                        row["update_id"],
                        row["target_group"],
                        row["state"],
                        actor,
                        source,
                        json.dumps({"justification": justification}, sort_keys=True),
                    ),
                )
            self._conn.execute(
                f"""
                UPDATE approvals
                SET state = 'not-approved', actor = ?, source = ?,
                    justification = ?, deadline_at = NULL, updated_at = CURRENT_TIMESTAMP
                WHERE update_id IN ({",".join("?" for _ in normalized)})
                """,
                [actor, source, justification, *normalized],
            )
            self._conn.execute(
                f"""
                UPDATE management_updates
                SET is_declined = ?, is_assigned = 0,
                    action = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id IN ({",".join("?" for _ in normalized)})
                """,
                [int(declined), "Block" if declined else "Evaluate", *normalized],
            )
        return result

    def reconcile_automatic_approvals(
        self,
        target_group: str = "controlled-lab-default",
        actor: str = "autonomous-synchronization",
    ) -> dict[str, int]:
        group = self.create_test_group(
            target_group,
            "Automatically enrolled WSUS clients and autonomous update policy",
            actor,
            "wsus",
        )
        group_id = int(group["id"])
        created = 0
        withdrawn = 0
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO client_group_memberships (client_id, group_id, actor)
                SELECT id, ?, ? FROM clients
                WHERE 1 = 1
                ON CONFLICT(client_id, group_id) DO NOTHING
                """,
                (group_id, actor),
            )
            selected = {
                str(row["id"])
                for row in self._conn.execute(
                    """
                    SELECT id FROM management_updates
                    WHERE update_type NOT IN ('Category', 'Detectoid')
                      AND download_selected = 1 AND is_declined = 0
                      AND is_superseded = 0
                    """
                ).fetchall()
            }
            existing = {
                str(row["update_id"]): row
                for row in self._conn.execute(
                    "SELECT * FROM approvals WHERE target_group = ?", (target_group,)
                ).fetchall()
            }
            for update_id in sorted(selected - set(existing)):
                cursor = self._conn.execute(
                    """
                    INSERT INTO approvals
                        (update_id, target_group, state, actor, source, group_id)
                    VALUES (?, ?, 'approved', ?, 'autonomous-selection-policy', ?)
                    """,
                    (update_id, target_group, actor, group_id),
                )
                approval_id = _last_insert_id(cursor)
                self._conn.execute(
                    """
                    INSERT INTO approval_history
                        (approval_id, update_id, target_group, previous_state,
                         new_state, actor, source, dry_run)
                    VALUES (?, ?, ?, NULL, 'approved', ?,
                            'autonomous-selection-policy', 0)
                    """,
                    (approval_id, update_id, target_group, actor),
                )
                created += 1
            for update_id, approval in existing.items():
                if (
                    update_id not in selected
                    and approval["state"] == "approved"
                    and approval["source"] == "autonomous-selection-policy"
                ):
                    self._conn.execute(
                        """
                        UPDATE approvals
                        SET state = 'not-approved', actor = ?, updated_at = CURRENT_TIMESTAMP
                        WHERE id = ?
                        """,
                        (actor, int(approval["id"])),
                    )
                    self._conn.execute(
                        """
                        INSERT INTO approval_history
                            (approval_id, update_id, target_group, previous_state,
                             new_state, actor, source, dry_run)
                        VALUES (?, ?, ?, 'approved', 'not-approved', ?,
                                'autonomous-selection-policy', 0)
                        """,
                        (int(approval["id"]), update_id, target_group, actor),
                    )
                    withdrawn += 1
        return {
            "group_id": group_id,
            "selected_update_count": len(selected),
            "approvals_created": created,
            "approvals_withdrawn": withdrawn,
        }

    def list_automatic_approval_rules(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM automatic_approval_rules ORDER BY name, id"
            ).fetchall()
        return [_automatic_approval_rule_payload(self._row_to_dict(row)) for row in rows]

    def create_automatic_approval_rule(self, payload: dict[str, Any]) -> dict[str, Any]:
        group_ids = sorted({int(value) for value in payload["group_ids"]})
        with self._lock, self._conn:
            found = self._conn.execute(
                f"SELECT COUNT(*) AS count FROM test_groups WHERE id IN ({','.join('?' for _ in group_ids)})",
                group_ids,
            ).fetchone()
            if found is None or int(found["count"]) != len(group_ids):
                raise KeyError("group")
            try:
                cursor = self._conn.execute(
                    """
                    INSERT INTO automatic_approval_rules
                        (name, enabled, classifications_json, products_json,
                         group_ids_json, deadline_days, actor, justification)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        payload["name"],
                        int(bool(payload["enabled"])),
                        json.dumps(sorted(set(payload["classifications"]))),
                        json.dumps(sorted(set(payload["products"]))),
                        json.dumps(group_ids),
                        payload.get("deadline_days"),
                        payload["actor"],
                        payload["justification"],
                    ),
                )
            except INTEGRITY_ERRORS as exc:
                raise ValueError("automatic approval rule name already exists") from exc
            row = self._conn.execute(
                "SELECT * FROM automatic_approval_rules WHERE id = ?",
                (_last_insert_id(cursor),),
            ).fetchone()
        assert row is not None
        return _automatic_approval_rule_payload(self._row_to_dict(row))

    def update_automatic_approval_rule(
        self, rule_id: int, payload: dict[str, Any]
    ) -> dict[str, Any] | None:
        group_ids = sorted({int(value) for value in payload["group_ids"]})
        with self._lock, self._conn:
            if (
                self._conn.execute(
                    "SELECT 1 FROM automatic_approval_rules WHERE id = ?", (rule_id,)
                ).fetchone()
                is None
            ):
                return None
            found = self._conn.execute(
                f"SELECT COUNT(*) AS count FROM test_groups WHERE id IN ({','.join('?' for _ in group_ids)})",
                group_ids,
            ).fetchone()
            if found is None or int(found["count"]) != len(group_ids):
                raise KeyError("group")
            try:
                self._conn.execute(
                    """
                    UPDATE automatic_approval_rules
                    SET name = ?, enabled = ?, classifications_json = ?,
                        products_json = ?, group_ids_json = ?, deadline_days = ?,
                        actor = ?, justification = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE id = ?
                    """,
                    (
                        payload["name"],
                        int(bool(payload["enabled"])),
                        json.dumps(sorted(set(payload["classifications"]))),
                        json.dumps(sorted(set(payload["products"]))),
                        json.dumps(group_ids),
                        payload.get("deadline_days"),
                        payload["actor"],
                        payload["justification"],
                        rule_id,
                    ),
                )
            except INTEGRITY_ERRORS as exc:
                raise ValueError("automatic approval rule name already exists") from exc
            row = self._conn.execute(
                "SELECT * FROM automatic_approval_rules WHERE id = ?", (rule_id,)
            ).fetchone()
        assert row is not None
        return _automatic_approval_rule_payload(self._row_to_dict(row))

    def delete_automatic_approval_rule(self, rule_id: int) -> bool:
        with self._lock, self._conn:
            return (
                self._conn.execute(
                    "DELETE FROM automatic_approval_rules WHERE id = ?", (rule_id,)
                ).rowcount
                > 0
            )

    def reconcile_automatic_approval_rules(self) -> dict[str, int]:
        """Apply enabled classification/product rules to synchronized updates."""
        rules = [rule for rule in self.list_automatic_approval_rules() if rule["enabled"]]
        if not rules:
            return {"enabled_rule_count": 0, "matched_update_count": 0, "approvals_created": 0}
        created = 0
        matched_updates: set[str] = set()
        with self._lock, self._conn:
            updates = self._conn.execute(
                """
                SELECT id, classification, products_json FROM management_updates
                WHERE update_type NOT IN ('Category', 'Detectoid')
                  AND is_declined = 0 AND is_superseded = 0
                """
            ).fetchall()
            groups = {
                int(row["id"]): row
                for row in self._conn.execute("SELECT id, name FROM test_groups").fetchall()
            }
            for rule in rules:
                classifications = set(rule["classifications"])
                products = set(rule["products"])
                deadline = (
                    (datetime.now(timezone.utc) + timedelta(days=int(rule["deadline_days"])))
                    .replace(microsecond=0)
                    .isoformat()
                    if rule["deadline_days"] is not None
                    else None
                )
                for update in updates:
                    update_products = set(json.loads(update["products_json"] or "[]"))
                    if (
                        classifications
                        and str(update["classification"] or "") not in classifications
                    ):
                        continue
                    if products and not products.intersection(update_products):
                        continue
                    update_id = str(update["id"]).lower()
                    matched_updates.add(update_id)
                    for group_id in rule["group_ids"]:
                        group = groups.get(int(group_id))
                        if group is None:
                            continue
                        existing = self._conn.execute(
                            "SELECT * FROM approvals WHERE update_id = ? AND target_group = ?",
                            (update_id, str(group["name"])),
                        ).fetchone()
                        if existing is not None and str(existing["state"]) == "approved":
                            continue
                        source = f"automatic-approval-rule:{rule['id']}"
                        if existing is None:
                            cursor = self._conn.execute(
                                """
                                INSERT INTO approvals
                                    (update_id, target_group, state, actor, source,
                                     group_id, deadline_at, justification)
                                VALUES (?, ?, 'approved', ?, ?, ?, ?, ?)
                                """,
                                (
                                    update_id,
                                    str(group["name"]),
                                    str(rule["actor"]),
                                    source,
                                    int(group_id),
                                    deadline,
                                    str(rule["justification"]),
                                ),
                            )
                            approval_id = _last_insert_id(cursor)
                            previous_state = None
                        else:
                            approval_id = int(existing["id"])
                            previous_state = str(existing["state"])
                            self._conn.execute(
                                """
                                UPDATE approvals SET state = 'approved', actor = ?, source = ?,
                                    group_id = ?, deadline_at = ?, justification = ?,
                                    updated_at = CURRENT_TIMESTAMP WHERE id = ?
                                """,
                                (
                                    str(rule["actor"]),
                                    source,
                                    int(group_id),
                                    deadline,
                                    str(rule["justification"]),
                                    approval_id,
                                ),
                            )
                        self._conn.execute(
                            """
                            INSERT INTO approval_history
                                (approval_id, update_id, target_group, previous_state,
                                 new_state, actor, source, dry_run)
                            VALUES (?, ?, ?, ?, 'approved', ?, ?, 0)
                            """,
                            (
                                approval_id,
                                update_id,
                                str(group["name"]),
                                previous_state,
                                str(rule["actor"]),
                                source,
                            ),
                        )
                        self._conn.execute(
                            "UPDATE management_updates SET is_assigned = 1 WHERE id = ?",
                            (update_id,),
                        )
                        created += 1
        return {
            "enabled_rule_count": len(rules),
            "matched_update_count": len(matched_updates),
            "approvals_created": created,
        }

    def withdraw_automatic_approvals(self, actor: str, reason: str) -> dict[str, int]:
        if not actor.strip() or not reason.strip():
            raise ValueError("automatic approval withdrawal requires actor and reason")
        with self._lock, self._conn:
            selected = self._conn.execute(
                """
                SELECT COUNT(*) AS count FROM approvals
                WHERE state = 'approved' AND source = 'autonomous-selection-policy'
                """
            ).fetchone()
            withdrawn = int(selected["count"] if selected else 0)
            if withdrawn:
                self._conn.execute(
                    """
                    INSERT INTO approval_history
                        (approval_id, update_id, target_group, previous_state,
                         new_state, actor, source, dry_run)
                    SELECT id, update_id, target_group, state, 'not-approved', ?,
                           'automatic-approval-default-hardening', 0
                    FROM approvals
                    WHERE state = 'approved' AND source = 'autonomous-selection-policy'
                    """,
                    (actor,),
                )
                self._conn.execute(
                    """
                    UPDATE approvals
                    SET state = 'not-approved', actor = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE state = 'approved' AND source = 'autonomous-selection-policy'
                    """,
                    (actor,),
                )
        result = {"approvals_withdrawn": withdrawn}
        self.audit(
            "automatic-approval-safety-withdrawal",
            "completed",
            "local-maintenance",
            result,
            actor=actor,
            actor_roles=("System Operator",),
            object_type="approval-policy",
            object_id="autonomous-selection-policy",
            before={"approved": withdrawn},
            after={"approved": 0, "not_approved_added": withdrawn},
            justification=reason,
        )
        return result

    def effective_approval_decisions(self, client_address: str) -> dict[str, dict[str, Any]]:
        """Resolve WSUS deployments by group depth, action, and deadline."""
        with self._lock:
            client = self._conn.execute(
                "SELECT id FROM clients WHERE client_address = ?", (client_address,)
            ).fetchone()
            groups = self._conn.execute("SELECT * FROM test_groups").fetchall()
            by_id = {int(row["id"]): row for row in groups}
            explicit_ids: list[int] = []
            if client is not None:
                explicit_ids = [
                    int(row["group_id"])
                    for row in self._conn.execute(
                        """
                        SELECT m.group_id FROM client_group_memberships m
                        JOIN test_groups g ON g.id = m.group_id
                        WHERE m.client_id = ? AND g.builtin_key IS NULL
                        """,
                        (int(client["id"]),),
                    ).fetchall()
                ]
            all_group = next((row for row in groups if row["builtin_key"] == "all-computers"), None)
            unassigned_group = next(
                (row for row in groups if row["builtin_key"] == "unassigned-computers"), None
            )
            relevant_ids: set[int] = set(explicit_ids)
            if all_group is not None:
                relevant_ids.add(int(all_group["id"]))
            if not explicit_ids and unassigned_group is not None:
                relevant_ids.add(int(unassigned_group["id"]))
            pending = list(relevant_ids)
            while pending:
                group = by_id.get(pending.pop())
                if group is None or group["parent_id"] is None:
                    continue
                parent_id = int(group["parent_id"])
                if parent_id not in relevant_ids:
                    relevant_ids.add(parent_id)
                    pending.append(parent_id)

            def depth(group_id: int) -> int:
                value = 0
                seen: set[int] = set()
                current = by_id.get(group_id)
                while current is not None and current["parent_id"] is not None:
                    if int(current["id"]) in seen:
                        break
                    seen.add(int(current["id"]))
                    value += 1
                    current = by_id.get(int(current["parent_id"]))
                return value

            relevant_names = {
                str(by_id[group_id]["name"]) for group_id in relevant_ids if group_id in by_id
            }
            approval_rows = self._conn.execute(
                """
                SELECT * FROM approvals
                WHERE NOT (state = 'not-approved' AND source = 'autonomous-selection-policy')
                """
            ).fetchall()
            globally_declined = self._conn.execute(
                "SELECT id FROM management_updates WHERE is_declined = 1"
            ).fetchall()

        action_priority = {"not-approved": 0, "uninstall": 1, "approved": 2}
        ranked: dict[str, tuple[tuple[float, ...], dict[str, Any]]] = {}
        for row in approval_rows:
            group_id = int(row["group_id"]) if row["group_id"] is not None else None
            if group_id not in relevant_ids and str(row["target_group"]) not in relevant_names:
                continue
            state = str(row["state"])
            if state == "declined":
                state = "not-approved"
            if row["expires_at"] and _timestamp_is_past(str(row["expires_at"])):
                state = "not-approved"
            if (
                state in {"approved", "uninstall"}
                and bool(row["requires_second_approval"])
                and not row["second_approver"]
            ):
                state = "not-approved"
            resolved_group_id = group_id
            if resolved_group_id is None:
                resolved_group_id = next(
                    (
                        item_id
                        for item_id in relevant_ids
                        if str(by_id[item_id]["name"]) == str(row["target_group"])
                    ),
                    None,
                )
            group_depth = depth(resolved_group_id) if resolved_group_id is not None else 0
            deadline = _parse_timestamp(row["deadline_at"])
            deadline_rank = -deadline.timestamp() if deadline is not None else float("-inf")
            rank = (
                float(group_depth),
                float(action_priority.get(state, 0)),
                1.0 if deadline is not None else 0.0,
                deadline_rank,
            )
            update_id = str(row["update_id"]).lower()
            decision = {
                "state": state,
                "deadline_at": row["deadline_at"],
                "group_id": resolved_group_id,
                "group_name": row["target_group"],
                "group_depth": group_depth,
                "approval_id": int(row["id"]),
            }
            if update_id not in ranked or rank > ranked[update_id][0]:
                ranked[update_id] = (rank, decision)
        result = {update_id: decision for update_id, (_, decision) in ranked.items()}
        for row in globally_declined:
            result[str(row["id"]).lower()] = {
                "state": "declined",
                "deadline_at": None,
                "group_id": None,
                "group_name": "All Computers",
                "group_depth": 0,
                "approval_id": None,
            }
        return result

    def group_approval_decisions(self, group_id: int) -> dict[str, dict[str, Any]]:
        """Resolve effective approvals for a computer group, including its parents."""
        with self._lock:
            groups = self._conn.execute("SELECT * FROM test_groups").fetchall()
            by_id = {int(row["id"]): row for row in groups}
            if group_id not in by_id:
                raise KeyError("group")
            lineage: list[int] = []
            current_id: int | None = group_id
            seen: set[int] = set()
            while current_id is not None and current_id not in seen:
                seen.add(current_id)
                lineage.append(current_id)
                current = by_id.get(current_id)
                current_id = (
                    int(current["parent_id"])
                    if current is not None and current["parent_id"] is not None
                    else None
                )
            depth_by_id = {
                item_id: len(lineage) - index - 1 for index, item_id in enumerate(lineage)
            }
            names = {str(by_id[item_id]["name"]) for item_id in lineage}
            approval_rows = self._conn.execute(
                """
                SELECT * FROM approvals
                WHERE NOT (state = 'not-approved' AND source = 'autonomous-selection-policy')
                """
            ).fetchall()
            globally_declined = self._conn.execute(
                "SELECT id FROM management_updates WHERE is_declined = 1"
            ).fetchall()
        action_priority = {"not-approved": 0, "uninstall": 1, "approved": 2}
        ranked: dict[str, tuple[tuple[float, ...], dict[str, Any]]] = {}
        for row in approval_rows:
            explicit_group_id = int(row["group_id"]) if row["group_id"] is not None else None
            if explicit_group_id not in depth_by_id and str(row["target_group"]) not in names:
                continue
            resolved_group_id = explicit_group_id
            if resolved_group_id is None:
                resolved_group_id = next(
                    (
                        item_id
                        for item_id in lineage
                        if str(by_id[item_id]["name"]) == str(row["target_group"])
                    ),
                    None,
                )
            state = "not-approved" if str(row["state"]) == "declined" else str(row["state"])
            if row["expires_at"] and _timestamp_is_past(str(row["expires_at"])):
                state = "not-approved"
            if (
                state in {"approved", "uninstall"}
                and bool(row["requires_second_approval"])
                and not row["second_approver"]
            ):
                state = "not-approved"
            deadline = _parse_timestamp(row["deadline_at"])
            rank = (
                float(depth_by_id.get(resolved_group_id or -1, 0)),
                float(action_priority.get(state, 0)),
                1.0 if deadline is not None else 0.0,
                -deadline.timestamp() if deadline is not None else float("-inf"),
            )
            update_id = str(row["update_id"]).lower()
            decision = {
                "state": state,
                "deadline_at": row["deadline_at"],
                "group_id": resolved_group_id,
                "group_name": row["target_group"],
                "inherited": resolved_group_id != group_id,
                "approval_id": int(row["id"]),
            }
            if update_id not in ranked or rank > ranked[update_id][0]:
                ranked[update_id] = (rank, decision)
        result = {update_id: decision for update_id, (_, decision) in ranked.items()}
        for row in globally_declined:
            result[str(row["id"]).lower()] = {
                "state": "declined",
                "deadline_at": None,
                "group_id": None,
                "group_name": "All Computers",
                "inherited": True,
                "approval_id": None,
            }
        return result

    def effective_approval_states(self, client_address: str) -> dict[str, str]:
        return {
            update_id: str(decision["state"])
            for update_id, decision in self.effective_approval_decisions(client_address).items()
        }

    def is_content_file_authorized(self, staged_name: str, client_address: str) -> bool:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT f.update_id
                FROM update_content_files f
                JOIN management_updates u ON u.id = f.update_id
                WHERE f.staged_name = ? AND f.status = 'downloaded'
                    AND f.content_ready = 1 AND u.content_ready = 1
                    AND u.download_selected = 1 AND u.is_declined = 0
                """,
                (staged_name,),
            ).fetchall()
        states = self.effective_approval_states(client_address)
        authorized = self._approved_updates_with_dependencies(states)
        return any(str(row["update_id"]).lower() in authorized for row in rows)

    def is_content_delivery_authorized(self, staged_name: str, client_address: str) -> bool:
        with self._lock:
            rows = self._conn.execute(
                """SELECT f.update_id FROM update_content_files f
                   JOIN management_updates u ON u.id = f.update_id
                   WHERE f.staged_name = ? AND u.download_selected = 1 AND u.is_declined = 0""",
                (staged_name,),
            ).fetchall()
        states = self.effective_approval_states(client_address)
        authorized = self._approved_updates_with_dependencies(states)
        return any(str(row["update_id"]).lower() in authorized for row in rows)

    def _approved_updates_with_dependencies(self, states: dict[str, str]) -> set[str]:
        authorized = {update_id for update_id, state in states.items() if state == "approved"}
        pending = list(authorized)
        with self._lock:
            while pending:
                update_id = pending.pop()
                row = self._conn.execute(
                    "SELECT relationships_json FROM management_updates WHERE id = ?",
                    (update_id,),
                ).fetchone()
                if row is None:
                    continue
                relationships = json.loads(row["relationships_json"] or "{}")
                for dependency_id in _guid_values(relationships):
                    normalized = dependency_id.lower()
                    if states.get(normalized) == "declined" or normalized in authorized:
                        continue
                    authorized.add(normalized)
                    pending.append(normalized)
        return authorized

    def content_file_by_staged_name(self, staged_name: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM update_content_files WHERE staged_name = ?", (staged_name,)
            ).fetchone()
        return self._row_to_dict(row) if row else None

    def record_cache_download(
        self, staged_name: str, *, downloaded_bytes: int, ready: bool, error: str | None = None
    ) -> None:
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT update_id FROM update_content_files WHERE staged_name = ?", (staged_name,)
            ).fetchone()
            if row is None:
                return
            self._conn.execute(
                """UPDATE update_content_files SET status = ?, content_ready = ?,
                   downloaded_bytes = ?, error_text = ?, cache_managed = 1,
                   last_accessed_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
                   WHERE staged_name = ?""",
                (
                    "downloaded" if ready else "failed",
                    int(ready),
                    downloaded_bytes,
                    error,
                    staged_name,
                ),
            )
            self._refresh_content_summaries_locked({str(row["update_id"])})

    def touch_cached_content(self, staged_name: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE update_content_files SET last_accessed_at = CURRENT_TIMESTAMP WHERE staged_name = ?",
                (staged_name,),
            )

    def cache_managed_files(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """SELECT * FROM update_content_files WHERE cache_managed = 1
                   ORDER BY COALESCE(last_accessed_at, updated_at), id"""
            ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def record_cache_eviction(self, staged_name: str) -> None:
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT update_id FROM update_content_files WHERE staged_name = ?", (staged_name,)
            ).fetchone()
            if row is None:
                return
            self._conn.execute(
                """UPDATE update_content_files SET status = 'not_downloaded', content_ready = 0,
                   downloaded_bytes = 0, error_text = NULL, cache_managed = 0,
                   last_accessed_at = NULL, updated_at = CURRENT_TIMESTAMP WHERE staged_name = ?""",
                (staged_name,),
            )
            self._refresh_content_summaries_locked({str(row["update_id"])})

    def synchronization_catalog_records(
        self,
        *,
        selected_only: bool = False,
        update_ids: set[str] | None = None,
    ) -> list[dict[str, Any]]:
        with self._lock:
            selected_ids = (
                {_normalize_guid(item) for item in update_ids}
                if update_ids is not None
                else self._protocol_catalog_update_ids_locked()
                if selected_only
                else None
            )
            if selected_ids is not None and not selected_ids:
                return []
            if selected_ids is None:
                metadata_rows = self._conn.execute(
                    """
                    SELECT * FROM synchronization_metadata
                    ORDER BY update_id, revision_number DESC
                    """
                ).fetchall()
                file_rows = self._conn.execute(
                    "SELECT * FROM update_content_files ORDER BY update_id, id"
                ).fetchall()
            else:
                metadata_rows = []
                file_rows = []
                ordered_ids = sorted(selected_ids)
                for offset in range(0, len(ordered_ids), 500):
                    batch = ordered_ids[offset : offset + 500]
                    placeholders = ",".join("?" for _ in batch)
                    metadata_rows.extend(
                        self._conn.execute(
                            f"""
                            SELECT m.* FROM synchronization_metadata m
                            JOIN management_updates u
                              ON u.id = m.update_id
                             AND u.revision_number = m.revision_number
                            WHERE u.id IN ({placeholders})
                            ORDER BY m.update_id, m.revision_number DESC
                            """,
                            batch,
                        ).fetchall()
                    )
                    file_rows.extend(
                        self._conn.execute(
                            f"""
                            SELECT * FROM update_content_files
                            WHERE update_id IN ({placeholders})
                            ORDER BY update_id, id
                            """,
                            batch,
                        ).fetchall()
                    )
        files: dict[str, list[dict[str, Any]]] = {}
        for row in file_rows:
            files.setdefault(str(row["update_id"]), []).append(self._row_to_dict(row))
        latest: dict[str, CompatRow] = {}
        for row in metadata_rows:
            latest.setdefault(str(row["update_id"]).lower(), row)
        allocated_revision_ids = self._allocate_compact_revision_ids(
            [(update_id, int(row["revision_number"])) for update_id, row in latest.items()]
        )
        records: list[dict[str, Any]] = []
        for update_id, row in latest.items():
            revision_id = allocated_revision_ids[(update_id, int(row["revision_number"]))]
            records.append(
                {
                    "update_id": update_id,
                    "revision_number": int(row["revision_number"]),
                    "revision_id": revision_id,
                    "payload_xml": row["payload_xml"],
                    "source": row["source"],
                    "evidence_state": row["evidence_state"],
                    "content_files": files.get(update_id, []),
                }
            )
        return records

    def _protocol_catalog_update_ids_locked(self) -> set[str]:
        seed_rows = self._conn.execute(
            """
            SELECT id FROM management_updates WHERE is_assigned = 1
            UNION
            SELECT update_id FROM approvals WHERE state = 'approved'
            """
        ).fetchall()
        selected = {_normalize_guid(str(row[0])) for row in seed_rows}
        pending = set(selected)
        expanded: set[str] = set()
        while pending:
            batch = sorted(pending)[:500]
            pending.difference_update(batch)
            placeholders = ",".join("?" for _ in batch)
            rows = self._conn.execute(
                f"SELECT id, relationships_json FROM management_updates "
                f"WHERE id IN ({placeholders})",
                batch,
            ).fetchall()
            for row in rows:
                update_id = _normalize_guid(str(row["id"]))
                if update_id in expanded:
                    continue
                expanded.add(update_id)
                try:
                    relationships = json.loads(row["relationships_json"] or "{}")
                except (TypeError, ValueError):
                    relationships = {}
                for relation in ("prerequisites", "bundled_updates", "dependencies"):
                    for reference in relationships.get(relation, []):
                        try:
                            dependency = _normalize_guid(str(reference))
                        except ValueError:
                            continue
                        if dependency not in selected:
                            selected.add(dependency)
                            pending.add(dependency)
        return selected

    def _ensure_session(self, client_address: str) -> int:
        session_key = f"{self.instance_id}:{client_address}"
        self._conn.execute(
            """
            INSERT INTO capture_sessions
                (session_key, process_instance_id, client_address)
            VALUES (?, ?, ?)
            ON CONFLICT(session_key) DO NOTHING
            """,
            (session_key, self.instance_id, client_address),
        )
        row = self._conn.execute(
            "SELECT id FROM capture_sessions WHERE session_key = ?", (session_key,)
        ).fetchone()
        return int(row["id"])

    def finalize_request(self, correlation_id: str, status: int, duration_ms: float) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE request_logs
                SET status = ?, duration_ms = ?
                WHERE correlation_id = ?
                """,
                (status, round(duration_ms, 3), correlation_id),
            )

    def record_capture(
        self,
        request_log_id: int,
        headers: dict[str, str],
        body: bytes,
        response_body: bytes,
        log_raw_payloads: bool,
        response_headers: dict[str, str] | None = None,
    ) -> int:
        stored_body = body if log_raw_payloads else b""
        stored_response = response_body if log_raw_payloads else b""
        safe_headers, redacted_request = _redact_headers(headers, self.redacted_headers)
        safe_response_headers, redacted_response = _redact_headers(
            response_headers or {}, self.redacted_headers
        )
        redaction = {
            "request_headers": redacted_request,
            "response_headers": redacted_response,
            "raw_body_access": "admin-authenticated-only",
        }
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                INSERT INTO captures
                    (request_log_id, headers_json, body, response_body, response_headers_json,
                     request_sha256, response_sha256, redaction_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request_log_id,
                    json.dumps(safe_headers, sort_keys=True),
                    stored_body,
                    stored_response,
                    json.dumps(safe_response_headers, sort_keys=True),
                    hashlib.sha256(body).hexdigest(),
                    hashlib.sha256(response_body).hexdigest(),
                    json.dumps(redaction, sort_keys=True),
                ),
            )
            self._trim_captures()
            return _last_insert_id(cur)

    def _trim_captures(self) -> None:
        self._conn.execute(
            """
            DELETE FROM captures
            WHERE id NOT IN (
                SELECT id FROM captures ORDER BY id DESC LIMIT ?
            )
            """,
            (self.max_capture_rows,),
        )

    def add_metadata(
        self,
        kind: str,
        external_id: str | None,
        revision: str | None,
        payload: Any,
        source: str,
    ) -> int:
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                INSERT INTO metadata (kind, external_id, revision, payload_json, source)
                VALUES (?, ?, ?, ?, ?)
                """,
                (kind, external_id, revision, json.dumps(payload, sort_keys=True), source),
            )
            return _last_insert_id(cur)

    def add_report(
        self,
        client_address: str,
        soap_action: str | None,
        payload_text: str,
        parsed: Any | None = None,
    ) -> int:
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                INSERT INTO reports (client_address, soap_action, payload_text, parsed_json)
                VALUES (?, ?, ?, ?)
                """,
                (
                    client_address,
                    soap_action,
                    payload_text,
                    json.dumps(parsed) if parsed is not None else None,
                ),
            )
            return _last_insert_id(cur)

    def update_client_inventory_by_address(
        self,
        client_address: str,
        *,
        os_build: str | None,
        architecture: str | None,
        reboot_required: bool | None = None,
        os_name: str | None = None,
    ) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                UPDATE clients
                SET os_name = COALESCE(?, os_name),
                    os_build = COALESCE(?, os_build),
                    architecture = COALESCE(?, architecture),
                    reboot_required = COALESCE(?, reboot_required),
                    evidence_state = 'client-reported-inventory'
                WHERE client_address = ?
                """,
                (
                    os_name,
                    os_build,
                    architecture,
                    None if reboot_required is None else int(reboot_required),
                    client_address,
                ),
            )
            return cur.rowcount > 0

    def add_experiment(self, record: dict[str, Any]) -> int:
        experiment_id = str(record.get("experiment_id", "")).strip()
        schema_version = str(record.get("schema_version", "")).strip()
        status = str(record.get("status", "planned")).strip()
        if not experiment_id or not schema_version:
            raise ValueError("experiment_id and schema_version are required")
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                INSERT INTO experiments (experiment_id, schema_version, status, record_json)
                VALUES (?, ?, ?, ?)
                """,
                (experiment_id, schema_version, status, json.dumps(record, sort_keys=True)),
            )
            return _last_insert_id(cur)

    def get_experiment(self, identity: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM experiments WHERE experiment_id = ? OR CAST(id AS TEXT) = ?",
                (identity, identity),
            ).fetchone()
        return self._row_to_dict(row) if row else None

    def cancel_experiment(self, identity: str, actor: str, reason: str) -> dict[str, Any] | None:
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT * FROM experiments WHERE experiment_id = ? OR CAST(id AS TEXT) = ?",
                (identity, identity),
            ).fetchone()
            if row is None:
                return None
            current = str(row["status"])
            if current not in {"planned", "running"}:
                result = self._row_to_dict(row)
                result["changed"] = False
                return result
            record = json.loads(row["record_json"])
            record["status"] = "cancelled"
            record["cancellation"] = {"actor": actor, "reason": reason}
            self._conn.execute(
                "UPDATE experiments SET status = 'cancelled', record_json = ? WHERE id = ?",
                (json.dumps(record, sort_keys=True), int(row["id"])),
            )
            row = self._conn.execute(
                "SELECT * FROM experiments WHERE id = ?", (int(row["id"]),)
            ).fetchone()
        result = self._row_to_dict(row)
        result["changed"] = True
        return result

    def add_evidence(
        self,
        evidence_type: str,
        reference: str,
        sha256: str | None,
        metadata: dict[str, Any],
        experiment_id: str | None = None,
    ) -> int:
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                INSERT INTO evidence_records
                    (experiment_id, evidence_type, reference, sha256, metadata_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    experiment_id,
                    evidence_type,
                    reference,
                    sha256,
                    json.dumps(metadata, sort_keys=True),
                ),
            )
            return _last_insert_id(cur)

    def add_imported_bundle(
        self, bundle_id: str, manifest_sha256: str, manifest: dict[str, Any]
    ) -> int:
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                INSERT INTO imported_bundles
                    (bundle_id, manifest_sha256, trusted, manifest_json)
                VALUES (?, ?, 0, ?)
                """,
                (bundle_id, manifest_sha256, json.dumps(manifest, sort_keys=True)),
            )
            return _last_insert_id(cur)

    def create_replay_scenario(
        self,
        name: str,
        source_session_id: int,
        mode: str,
        match_config: dict[str, Any],
        transformations: list[dict[str, Any]],
        response_authorized: bool,
        actor: str,
        evidence_references: list[str],
    ) -> dict[str, Any]:
        with self._lock, self._conn:
            if (
                self._conn.execute(
                    "SELECT 1 FROM capture_sessions WHERE id = ?", (source_session_id,)
                ).fetchone()
                is None
            ):
                raise KeyError(source_session_id)
            try:
                cur = self._conn.execute(
                    """
                    INSERT INTO replay_scenarios
                        (name, source_session_id, mode, match_config_json,
                         transformations_json, response_authorized, actor,
                         evidence_references_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        name,
                        source_session_id,
                        mode,
                        json.dumps(match_config, sort_keys=True),
                        json.dumps(transformations, sort_keys=True),
                        int(response_authorized),
                        actor,
                        json.dumps(evidence_references, sort_keys=True),
                    ),
                )
            except INTEGRITY_ERRORS as exc:
                if "replay_scenarios.name" in str(exc):
                    raise ValueError("replay scenario name already exists") from exc
                raise
            row = self._conn.execute(
                "SELECT * FROM replay_scenarios WHERE id = ?", (_last_insert_id(cur),)
            ).fetchone()
        return self._row_to_dict(row)

    def get_replay_scenario(self, scenario_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM replay_scenarios WHERE id = ?", (scenario_id,)
            ).fetchone()
        return self._row_to_dict(row) if row else None

    def begin_replay_run(
        self,
        scenario_id: int,
        run_label: str | None,
        input_record: dict[str, Any],
    ) -> int:
        with self._lock, self._conn:
            if (
                self._conn.execute(
                    "SELECT 1 FROM replay_scenarios WHERE id = ?", (scenario_id,)
                ).fetchone()
                is None
            ):
                raise KeyError(scenario_id)
            cur = self._conn.execute(
                """
                INSERT INTO replay_runs
                    (scenario_id, state, run_label, input_json)
                VALUES (?, 'running', ?, ?)
                """,
                (scenario_id, run_label, json.dumps(input_record, sort_keys=True)),
            )
            return _last_insert_id(cur)

    def complete_replay_run(
        self,
        run_id: int,
        state: str,
        result: dict[str, Any] | None,
        error_text: str | None = None,
    ) -> dict[str, Any]:
        if state not in {"completed", "failed", "cancelled"}:
            raise ValueError("replay run terminal state is invalid")
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE replay_runs
                SET state = ?, result_json = ?, error_text = ?,
                    completed_at = CURRENT_TIMESTAMP
                WHERE id = ? AND state = 'running'
                """,
                (
                    state,
                    json.dumps(result, sort_keys=True) if result is not None else None,
                    error_text,
                    run_id,
                ),
            )
            row = self._conn.execute("SELECT * FROM replay_runs WHERE id = ?", (run_id,)).fetchone()
        if row is None:
            raise KeyError(run_id)
        return self._row_to_dict(row)

    def get_replay_run(self, run_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM replay_runs WHERE id = ?", (run_id,)).fetchone()
        return self._row_to_dict(row) if row else None

    def cancel_replay_run(self, run_id: int) -> dict[str, Any] | None:
        with self._lock, self._conn:
            row = self._conn.execute("SELECT * FROM replay_runs WHERE id = ?", (run_id,)).fetchone()
            if row is None:
                return None
            changed = str(row["state"]) == "running"
            if changed:
                self._conn.execute(
                    """
                    UPDATE replay_runs
                    SET state = 'cancelled', cancel_requested = 1,
                        completed_at = CURRENT_TIMESTAMP
                    WHERE id = ? AND state = 'running'
                    """,
                    (run_id,),
                )
            row = self._conn.execute("SELECT * FROM replay_runs WHERE id = ?", (run_id,)).fetchone()
        result = self._row_to_dict(row)
        result["changed"] = changed
        return result

    def audit(
        self,
        action: str,
        outcome: str,
        client_address: str,
        detail: dict[str, Any] | None = None,
        correlation_id: str | None = None,
        *,
        actor: str | None = None,
        actor_roles: list[str] | tuple[str, ...] | frozenset[str] | None = None,
        object_type: str | None = None,
        object_id: str | None = None,
        before: object | None = None,
        after: object | None = None,
        justification: str | None = None,
    ) -> int:
        correlation_id = correlation_id or getattr(self._request_context, "correlation_id", None)
        actor = actor or getattr(self._request_context, "actor", None)
        context_roles = getattr(self._request_context, "actor_roles", ())
        roles = tuple(sorted(actor_roles if actor_roles is not None else context_roles))
        created_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        detail_json = json.dumps(detail or {}, sort_keys=True)
        before_json = json.dumps(before, sort_keys=True) if before is not None else None
        after_json = json.dumps(after, sort_keys=True) if after is not None else None
        with self._lock, self._conn:
            previous = self._conn.execute(
                "SELECT event_hash FROM audit_events WHERE event_hash IS NOT NULL ORDER BY id DESC LIMIT 1"
            ).fetchone()
            previous_hash = str(previous["event_hash"]) if previous else None
            chain_record = {
                "action": action,
                "actor": actor,
                "actor_roles": roles,
                "after": after_json,
                "before": before_json,
                "client_address": client_address,
                "correlation_id": correlation_id,
                "created_at": created_at,
                "detail": detail_json,
                "justification": justification,
                "object_id": object_id,
                "object_type": object_type,
                "outcome": outcome,
                "previous_hash": previous_hash,
            }
            event_hash = hashlib.sha256(
                json.dumps(chain_record, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            cur = self._conn.execute(
                """
                INSERT INTO audit_events
                    (created_at, correlation_id, client_address, action, outcome, detail_json,
                     actor, actor_roles_json, object_type, object_id, before_json, after_json,
                     justification, previous_hash, event_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    created_at,
                    correlation_id,
                    client_address,
                    action,
                    outcome,
                    detail_json,
                    actor,
                    json.dumps(roles),
                    object_type,
                    object_id,
                    before_json,
                    after_json,
                    justification,
                    previous_hash,
                    event_hash,
                ),
            )
            return _last_insert_id(cur)

    def verify_audit_chain(self) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM audit_events ORDER BY id").fetchall()
        previous_hash: str | None = None
        checked = 0
        legacy_unchained = 0
        for row in rows:
            event_hash = row["event_hash"]
            if not event_hash:
                legacy_unchained += 1
                continue
            chain_record = {
                "action": row["action"],
                "actor": row["actor"],
                "actor_roles": tuple(json.loads(row["actor_roles_json"] or "[]")),
                "after": row["after_json"],
                "before": row["before_json"],
                "client_address": row["client_address"],
                "correlation_id": row["correlation_id"],
                "created_at": row["created_at"],
                "detail": row["detail_json"],
                "justification": row["justification"],
                "object_id": row["object_id"],
                "object_type": row["object_type"],
                "outcome": row["outcome"],
                "previous_hash": row["previous_hash"],
            }
            calculated = hashlib.sha256(
                json.dumps(chain_record, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            checked += 1
            if row["previous_hash"] != previous_hash or not hmac.compare_digest(
                str(event_hash), calculated
            ):
                return {
                    "valid": False,
                    "events_checked": checked,
                    "legacy_unchained_events": legacy_unchained,
                    "first_invalid_event_id": int(row["id"]),
                    "reason": "link-mismatch"
                    if row["previous_hash"] != previous_hash
                    else "event-hash-mismatch",
                }
            previous_hash = str(event_hash)
        return {
            "valid": True,
            "events_checked": checked,
            "legacy_unchained_events": legacy_unchained,
            "first_invalid_event_id": None,
            "head_hash": previous_hash,
        }

    def record_authenticated_principal(
        self,
        subject: str,
        display_name: str,
        auth_method: str,
        roles: list[str],
    ) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO auth_principals
                    (subject, display_name, auth_method, roles_json)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(subject) DO UPDATE SET
                    display_name = excluded.display_name,
                    auth_method = excluded.auth_method,
                    roles_json = excluded.roles_json,
                    last_seen_at = CURRENT_TIMESTAMP
                """,
                (subject, display_name, auth_method, json.dumps(sorted(roles))),
            )

    def create_api_token(
        self,
        *,
        name: str,
        subject: str,
        roles: list[str],
        scopes: list[str],
        created_by: str,
        expires_at: str | None,
        pepper: str,
    ) -> dict[str, Any]:
        token_id = uuid.uuid4().hex
        token = f"wsusr_{token_id}.{secrets.token_urlsafe(32)}"
        token_hash = hmac.new(pepper.encode("utf-8"), token.encode("utf-8"), hashlib.sha256)
        with self._lock, self._conn:
            principal = self._conn.execute(
                "SELECT subject FROM auth_principals WHERE subject = ?", (subject,)
            ).fetchone()
            if principal is None:
                raise ValueError("token subject is not a known authenticated principal")
            self._conn.execute(
                """
                INSERT INTO auth_api_tokens
                    (token_id, name, subject, roles_json, scopes_json, token_hash,
                     created_by, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    token_id,
                    name,
                    subject,
                    json.dumps(sorted(roles)),
                    json.dumps(sorted(scopes)),
                    token_hash.hexdigest(),
                    created_by,
                    expires_at,
                ),
            )
        return {
            "token_id": token_id,
            "token": token,
            "name": name,
            "subject": subject,
            "roles": sorted(roles),
            "scopes": sorted(scopes),
            "expires_at": expires_at,
        }

    def authenticate_api_token(self, token: str, pepper: str) -> dict[str, Any] | None:
        identifier, separator, _secret = token.partition(".")
        if not separator or not identifier.startswith("wsusr_"):
            return None
        token_id = identifier.removeprefix("wsusr_")
        if not re.fullmatch(r"[0-9a-f]{32}", token_id):
            return None
        supplied_hash = hmac.new(
            pepper.encode("utf-8"), token.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        with self._lock, self._conn:
            row = self._conn.execute(
                """
                SELECT t.*, p.disabled
                FROM auth_api_tokens t
                JOIN auth_principals p ON p.subject = t.subject
                WHERE t.token_id = ?
                """,
                (token_id,),
            ).fetchone()
            if row is None or int(row["disabled"]) or row["revoked_at"] is not None:
                return None
            if not hmac.compare_digest(str(row["token_hash"]), supplied_hash):
                return None
            if row["expires_at"] and _timestamp_is_past(str(row["expires_at"])):
                return None
            self._conn.execute(
                "UPDATE auth_api_tokens SET last_used_at = CURRENT_TIMESTAMP WHERE token_id = ?",
                (token_id,),
            )
            result = self._row_to_dict(row)
        result["roles"] = json.loads(str(result.pop("roles_json")))
        result["scopes"] = json.loads(str(result.pop("scopes_json")))
        result.pop("token_hash", None)
        result.pop("disabled", None)
        return result

    def list_api_tokens(self, subject: str | None = None) -> list[dict[str, Any]]:
        sql = "SELECT * FROM auth_api_tokens"
        parameters: tuple[Any, ...] = ()
        if subject:
            sql += " WHERE subject = ?"
            parameters = (subject,)
        sql += " ORDER BY created_at DESC"
        with self._lock:
            rows = self._conn.execute(sql, parameters).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            item = self._row_to_dict(row)
            item["roles"] = json.loads(str(item.pop("roles_json")))
            item["scopes"] = json.loads(str(item.pop("scopes_json")))
            item.pop("token_hash", None)
            results.append(item)
        return results

    def revoke_api_token(
        self, token_id: str, revoked_by: str, reason: str
    ) -> dict[str, Any] | None:
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT * FROM auth_api_tokens WHERE token_id = ?", (token_id,)
            ).fetchone()
            if row is None:
                return None
            if row["revoked_at"] is None:
                self._conn.execute(
                    """
                    UPDATE auth_api_tokens
                    SET revoked_at = CURRENT_TIMESTAMP, revocation_reason = ?
                    WHERE token_id = ?
                    """,
                    (f"{reason} (by {revoked_by})", token_id),
                )
            row = self._conn.execute(
                "SELECT * FROM auth_api_tokens WHERE token_id = ?", (token_id,)
            ).fetchone()
        result = self._row_to_dict(row)
        result["roles"] = json.loads(str(result.pop("roles_json")))
        result["scopes"] = json.loads(str(result.pop("scopes_json")))
        result.pop("token_hash", None)
        return result

    def record_service_error(
        self,
        *,
        correlation_id: str | None,
        client_address: str,
        listener: str,
        method: str,
        path: str,
        error_type: str,
        message: str,
        stack_trace: str,
    ) -> int:
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                INSERT INTO service_errors
                    (correlation_id, client_address, listener, method, path,
                     error_type, message, stack_trace)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    correlation_id,
                    client_address,
                    listener[:32],
                    method[:16],
                    path[:2048],
                    error_type[:256],
                    message[:4000],
                    stack_trace[-32768:],
                ),
            )
            return _last_insert_id(cur)

    def list_service_errors(
        self, limit: int, filters: dict[str, str] | None = None
    ) -> list[dict[str, Any]]:
        allowed = {
            "correlation_id",
            "client_address",
            "listener",
            "method",
            "path",
            "error_type",
        }
        clauses: list[str] = []
        values: list[Any] = []
        for key, value in (filters or {}).items():
            if key in allowed:
                clauses.append(f"{key} = ?")
                values.append(value)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        values.append(max(1, min(limit, 1000)))
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM service_errors{where} ORDER BY id DESC LIMIT ?", values
            ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def list_rows(
        self,
        table: str,
        limit: int = 100,
        filters: dict[str, str] | None = None,
    ) -> list[dict[str, Any]]:
        allowed_columns = {
            "request_logs": {
                "correlation_id",
                "client_address",
                "path",
                "protocol_area",
                "soap_action",
                "status",
            },
            "metadata": {"kind", "external_id", "source"},
            "clients": {"client_address", "user_agent", "last_path"},
            "reports": {"client_address", "soap_action"},
            "experiments": {"experiment_id", "schema_version", "status"},
            "evidence_records": {"experiment_id", "evidence_type", "reference", "sha256"},
            "imported_bundles": {"bundle_id", "manifest_sha256", "trusted"},
            "audit_events": {
                "correlation_id",
                "client_address",
                "action",
                "outcome",
                "actor",
                "object_type",
                "object_id",
            },
            "capture_sessions": {"process_instance_id", "client_address"},
            "approvals": {"update_id", "target_group", "state", "actor", "source"},
            "approval_history": {
                "approval_id",
                "update_id",
                "target_group",
                "new_state",
                "actor",
                "source",
                "dry_run",
            },
            "test_groups": {"name", "actor"},
            "replay_scenarios": {"name", "source_session_id", "mode", "actor", "state"},
            "replay_runs": {"scenario_id", "state", "run_label", "cancel_requested"},
        }
        if table not in allowed_columns:
            raise ValueError(f"Unsupported table: {table}")
        limit = max(1, min(limit, 1000))
        clauses: list[str] = []
        values: list[Any] = []
        for key, value in (filters or {}).items():
            if key not in allowed_columns[table]:
                continue
            clauses.append(f"{key} = ?")
            values.append(value)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        values.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM {table}{where} ORDER BY id DESC LIMIT ?", values
            ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def list_captures(
        self, limit: int = 100, filters: dict[str, str] | None = None
    ) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 1000))
        allowed = {
            "correlation_id": "r.correlation_id",
            "client_address": "r.client_address",
            "path": "r.path",
            "protocol_area": "r.protocol_area",
            "soap_action": "r.soap_action",
            "status": "r.status",
            "session_id": "r.session_id",
            "capture_id": "c.id",
            "experiment_id": "r.experiment_id",
            "client": "r.client_address",
            "endpoint": "r.path",
            "operation": "TRIM(r.soap_action, '\"')",
            "plugin": "r.protocol_area",
        }
        clauses: list[str] = []
        values: list[Any] = []
        for key, value in (filters or {}).items():
            if key == "created_from":
                clauses.append("c.created_at >= ?")
                values.append(value)
                continue
            if key == "created_to":
                clauses.append("c.created_at <= ?")
                values.append(value)
                continue
            column = allowed.get(key)
            if column:
                clauses.append(f"{column} = ?")
                values.append(value)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        values.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT c.id, c.created_at, c.request_log_id, c.headers_json,
                       c.response_headers_json, c.request_sha256, c.response_sha256,
                       c.redaction_json, length(c.body) AS request_bytes,
                       length(c.response_body) AS response_bytes,
                       r.correlation_id, r.method, r.path, r.query_string,
                       r.client_address, r.status, r.protocol_area, r.soap_action
                       , r.session_id
                FROM captures c
                LEFT JOIN request_logs r ON r.id = c.request_log_id
                {where}
                ORDER BY c.id DESC LIMIT ?
                """,
                values,
            ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def list_request_logs(
        self,
        limit: int = 100,
        filters: dict[str, str] | None = None,
        mode: str = "all",
    ) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 1000))
        allowed = {
            "correlation_id": "r.correlation_id",
            "client_address": "r.client_address",
            "path": "r.path",
            "protocol_area": "r.protocol_area",
            "soap_action": "r.soap_action",
            "status": "r.status",
            "capture_id": "c.id",
            "experiment_id": "r.experiment_id",
            "client": "r.client_address",
            "endpoint": "r.path",
            "operation": "TRIM(r.soap_action, '\"')",
            "plugin": "r.protocol_area",
        }
        clauses: list[str] = []
        values: list[Any] = []
        for key, value in (filters or {}).items():
            if key == "created_from":
                clauses.append("r.created_at >= ?")
                values.append(value)
                continue
            if key == "created_to":
                clauses.append("r.created_at <= ?")
                values.append(value)
                continue
            column = allowed.get(key)
            if column:
                clauses.append(f"{column} = ?")
                values.append(_sql_filter_value(key, value))
        if mode == "errors":
            clauses.append("r.status >= 400")
        elif mode == "warnings":
            clauses.append(
                "(LOWER(COALESCE(r.notes,'')) LIKE '%warn%' "
                "OR LOWER(COALESCE(r.notes,'')) LIKE '%unsupported%' "
                "OR LOWER(COALESCE(r.notes,'')) LIKE '%unknown%' "
                "OR LOWER(COALESCE(r.notes,'')) LIKE '%malformed%')"
            )
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        values.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT r.*, c.id AS capture_id
                FROM request_logs r
                LEFT JOIN captures c ON c.request_log_id = r.id
                {where}
                ORDER BY r.id DESC LIMIT ?
                """,
                values,
            ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def get_capture(self, capture_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT c.id, c.created_at, c.request_log_id, c.headers_json,
                       c.response_headers_json, c.request_sha256, c.response_sha256,
                       c.redaction_json, length(c.body) AS request_bytes,
                       length(c.response_body) AS response_bytes,
                       r.correlation_id, r.method, r.path, r.query_string,
                       r.client_address, r.status, r.protocol_area, r.soap_action,
                       r.notes, r.duration_ms, r.session_id
                FROM captures c
                LEFT JOIN request_logs r ON r.id = c.request_log_id
                WHERE c.id = ?
                """,
                (capture_id,),
            ).fetchone()
        return self._row_to_dict(row) if row else None

    def get_capture_raw(self, capture_id: int, direction: str) -> bytes | None:
        column = {"request": "body", "response": "response_body"}.get(direction)
        if not column:
            raise ValueError("direction must be request or response")
        with self._lock:
            row = self._conn.execute(
                f"SELECT {column} AS payload FROM captures WHERE id = ?", (capture_id,)
            ).fetchone()
        if row is None:
            return None
        return bytes(row["payload"] or b"")

    def get_exchange(self, capture_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT c.*, r.method, r.path, r.query_string, r.client_address,
                       r.status, r.protocol_area, r.soap_action, r.correlation_id,
                       r.session_id
                FROM captures c
                JOIN request_logs r ON r.id = c.request_log_id
                WHERE c.id = ?
                """,
                (capture_id,),
            ).fetchone()
        if row is None:
            return None
        data = dict(row)
        data["body"] = bytes(data.get("body") or b"")
        data["response_body"] = bytes(data.get("response_body") or b"")
        for key in ("headers_json", "response_headers_json", "redaction_json"):
            try:
                data[key.removesuffix("_json")] = json.loads(data.get(key) or "{}")
            except json.JSONDecodeError:
                data[key.removesuffix("_json")] = {}
        return data

    def list_sessions(self, limit: int = 100) -> list[dict[str, Any]]:
        return self.list_rows("capture_sessions", limit)

    def get_session(self, session_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM capture_sessions WHERE id = ?", (session_id,)
            ).fetchone()
        if row is None:
            return None
        session = self._row_to_dict(row)
        session["exchanges"] = self.list_captures(1000, {"session_id": str(session_id)})
        return session

    def get_session_exchanges(self, session_id: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT c.*, r.method, r.path, r.query_string, r.client_address,
                       r.status, r.protocol_area, r.soap_action, r.correlation_id,
                       r.session_id
                FROM captures c
                JOIN request_logs r ON r.id = c.request_log_id
                WHERE r.session_id = ?
                ORDER BY c.id ASC
                """,
                (session_id,),
            ).fetchall()
        exchanges: list[dict[str, Any]] = []
        for row in rows:
            data = dict(row)
            data["body"] = bytes(data.get("body") or b"")
            data["response_body"] = bytes(data.get("response_body") or b"")
            for key in ("headers_json", "response_headers_json", "redaction_json"):
                try:
                    data[key.removesuffix("_json")] = json.loads(data.get(key) or "{}")
                except json.JSONDecodeError:
                    data[key.removesuffix("_json")] = {}
            exchanges.append(data)
        return exchanges

    def get_client(self, client_id: int, limit: int = 100) -> dict[str, Any] | None:
        limit = max(1, min(limit, 500))
        with self._lock:
            row = self._conn.execute("SELECT * FROM clients WHERE id = ?", (client_id,)).fetchone()
            if row is None:
                return None
            identifiers = self._conn.execute(
                "SELECT * FROM client_identifiers WHERE client_id = ? ORDER BY id", (client_id,)
            ).fetchall()
            tags = self._conn.execute(
                "SELECT * FROM client_tags WHERE client_id = ? ORDER BY tag", (client_id,)
            ).fetchall()
            groups = self._conn.execute(
                """
                SELECT g.*, m.created_at AS assigned_at, m.actor AS assigned_by
                FROM client_group_memberships m
                JOIN test_groups g ON g.id = m.group_id
                WHERE m.client_id = ? ORDER BY g.name
                """,
                (client_id,),
            ).fetchall()
            client_address = str(row["client_address"])
            request_rows = self._conn.execute(
                "SELECT * FROM request_logs WHERE client_address = ? ORDER BY id DESC LIMIT ?",
                (client_address, limit),
            ).fetchall()
            report_rows = self._conn.execute(
                "SELECT * FROM reports WHERE client_address = ? ORDER BY id DESC LIMIT ?",
                (client_address, limit),
            ).fetchall()
        result = self._row_to_dict(row)
        result["identity_model"] = "multiple-observed-identifiers; network address is provisional"
        result["identifiers"] = [self._row_to_dict(item) for item in identifiers]
        result["tags"] = [self._row_to_dict(item) for item in tags]
        result["groups"] = [self._row_to_dict(item) for item in groups]
        result["request_history"] = [self._row_to_dict(item) for item in request_rows]
        result["reporting_events"] = [self._row_to_dict(item) for item in report_rows]
        return result

    def set_client_tag(self, client_id: int, tag: str, actor: str, remove: bool) -> bool:
        with self._lock, self._conn:
            if (
                self._conn.execute("SELECT 1 FROM clients WHERE id = ?", (client_id,)).fetchone()
                is None
            ):
                raise KeyError(client_id)
            if remove:
                cur = self._conn.execute(
                    "DELETE FROM client_tags WHERE client_id = ? AND tag = ?", (client_id, tag)
                )
                return cur.rowcount > 0
            cur = self._conn.execute(
                """
                INSERT INTO client_tags (client_id, tag, actor)
                VALUES (?, ?, ?)
                ON CONFLICT(client_id, tag) DO NOTHING
                """,
                (client_id, tag, actor),
            )
            return cur.rowcount > 0

    def create_test_group(
        self,
        name: str,
        description: str,
        actor: str,
        group_type: str = "wsus",
        dynamic_rule: dict[str, Any] | None = None,
        parent_id: int | None = None,
    ) -> dict[str, Any]:
        if group_type not in {"wsus", "dynamic", "deployment_ring"}:
            raise ValueError("unsupported group type")
        with self._lock, self._conn:
            if parent_id is None:
                parent = self._conn.execute(
                    "SELECT id FROM test_groups WHERE builtin_key = 'all-computers'"
                ).fetchone()
                parent_id = int(parent["id"]) if parent is not None else None
            elif (
                self._conn.execute(
                    "SELECT 1 FROM test_groups WHERE id = ?", (parent_id,)
                ).fetchone()
                is None
            ):
                raise ValueError("parent computer group not found")
            existing = self._conn.execute(
                "SELECT id FROM test_groups WHERE name = ?", (name,)
            ).fetchone()
            if group_type == "dynamic" and dynamic_rule is None:
                existing_rule = None
                if existing is not None:
                    existing_rule = self._conn.execute(
                        "SELECT 1 FROM dynamic_group_rules WHERE group_id = ?",
                        (int(existing["id"]),),
                    ).fetchone()
                if existing_rule is None:
                    raise ValueError("dynamic groups require a rule")
            self._conn.execute(
                """
                INSERT INTO test_groups
                    (name, description, actor, type, updated_at, parent_id,
                     inherit_approvals)
                VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, ?, 1)
                ON CONFLICT(name) DO UPDATE SET
                    description = excluded.description,
                    actor = excluded.actor,
                    type = excluded.type,
                    parent_id = excluded.parent_id,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (name, description, actor, group_type, parent_id),
            )
            row = self._conn.execute("SELECT * FROM test_groups WHERE name = ?", (name,)).fetchone()
            group_id = int(row["id"])
            if group_type == "dynamic" and dynamic_rule is not None:
                self._conn.execute(
                    """
                    INSERT INTO dynamic_group_rules (group_id, rule_json, actor)
                    VALUES (?, ?, ?)
                    ON CONFLICT(group_id) DO UPDATE SET
                        rule_json = excluded.rule_json,
                        actor = excluded.actor,
                        updated_at = CURRENT_TIMESTAMP,
                        last_error = NULL
                    """,
                    (group_id, json.dumps(dynamic_rule, sort_keys=True), actor),
                )
            elif group_type != "dynamic":
                self._conn.execute(
                    "DELETE FROM dynamic_group_rules WHERE group_id = ?", (group_id,)
                )
        return self._row_to_dict(row)

    def assign_client_group(self, client_id: int, group_name: str, actor: str) -> bool:
        with self._lock, self._conn:
            client = self._conn.execute(
                "SELECT 1 FROM clients WHERE id = ?", (client_id,)
            ).fetchone()
            group = self._conn.execute(
                "SELECT id FROM test_groups WHERE name = ?", (group_name,)
            ).fetchone()
            if client is None or group is None:
                raise KeyError(client_id if client is None else group_name)
            cur = self._conn.execute(
                """
                INSERT INTO client_group_memberships (client_id, group_id, actor)
                VALUES (?, ?, ?)
                ON CONFLICT(client_id, group_id) DO NOTHING
                """,
                (client_id, int(group["id"]), actor),
            )
            return cur.rowcount > 0

    def remove_client_group(self, client_id: int, group_id: int) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "DELETE FROM client_group_memberships WHERE client_id = ? AND group_id = ?",
                (client_id, group_id),
            )
            return cur.rowcount > 0

    def sync_management_catalog(self, records: list[dict[str, Any]]) -> int:
        with self._lock, self._conn:
            option_row = self._conn.execute(
                "SELECT default_update_selection FROM sync_options WHERE id = 1"
            ).fetchone()
            select_new_updates = (
                option_row is None or option_row["default_update_selection"] == "all"
            )
            for record in records:
                self._conn.execute(
                    """
                    INSERT INTO compact_revision_ids
                        (update_id, revision_number, revision_id)
                    VALUES (?, ?, ?)
                    ON CONFLICT DO NOTHING
                    """,
                    (
                        record["id"],
                        int(record["revision_number"]),
                        int(record["revision_id"]),
                    ),
                )
                mapping_key = (str(record["id"]), int(record["revision_number"]))
                mapped = self._conn.execute(
                    """
                    SELECT revision_id FROM compact_revision_ids
                    WHERE update_id = ? AND revision_number = ?
                    """,
                    mapping_key,
                ).fetchone()
                if mapped is not None:
                    mapped_id = int(mapped["revision_id"])
                    self._compact_revision_ids[mapping_key] = mapped_id
                    self._used_compact_revision_ids.add(mapped_id)
                eligible = record.get("update_type") not in {"Category", "Detectoid"}
                initially_selected = int(eligible and select_new_updates)
                initial_status = "not_downloaded" if eligible else "not_applicable"
                self._conn.execute(
                    """
                    INSERT INTO management_updates
                        (id, revision_id, revision_number, kb_ids_json, title,
                         classification, products_json, severity, arrival_date,
                         is_declined, is_superseded, source, evidence_state,
                         update_type, action, is_assigned, is_leaf, category_ids_json,
                         languages_json, relationships_json, unresolved_references_json,
                         parser_warnings_json, raw_reference_json, download_selected,
                         download_status, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                    ON CONFLICT(id) DO UPDATE SET
                        revision_id = excluded.revision_id,
                        revision_number = excluded.revision_number,
                        kb_ids_json = excluded.kb_ids_json,
                        title = excluded.title,
                        classification = excluded.classification,
                        products_json = excluded.products_json,
                        severity = excluded.severity,
                        arrival_date = excluded.arrival_date,
                        is_declined = excluded.is_declined,
                        is_superseded = excluded.is_superseded,
                        source = excluded.source,
                        evidence_state = excluded.evidence_state,
                        update_type = excluded.update_type,
                        action = excluded.action,
                        is_assigned = excluded.is_assigned,
                        is_leaf = excluded.is_leaf,
                        category_ids_json = excluded.category_ids_json,
                        languages_json = excluded.languages_json,
                        relationships_json = excluded.relationships_json,
                        unresolved_references_json = excluded.unresolved_references_json,
                        parser_warnings_json = excluded.parser_warnings_json,
                        raw_reference_json = excluded.raw_reference_json,
                        updated_at = CURRENT_TIMESTAMP
                    """,
                    (
                        record["id"],
                        record["revision_id"],
                        record["revision_number"],
                        json.dumps(record.get("kb_ids", []), sort_keys=True),
                        record.get("title"),
                        record.get("classification"),
                        json.dumps(record.get("products", []), sort_keys=True),
                        record.get("severity"),
                        record.get("arrival_date"),
                        int(bool(record.get("is_declined"))),
                        int(bool(record.get("is_superseded"))),
                        record["source"],
                        record["evidence_state"],
                        record.get("update_type"),
                        record.get("action"),
                        int(bool(record.get("is_assigned"))),
                        int(bool(record.get("is_leaf"))),
                        json.dumps(record.get("category_ids", []), sort_keys=True),
                        json.dumps(record.get("languages", []), sort_keys=True),
                        json.dumps(record.get("relationships", {}), sort_keys=True),
                        json.dumps(record.get("unresolved_references", []), sort_keys=True),
                        json.dumps(record.get("parser_warnings", []), sort_keys=True),
                        json.dumps(record.get("raw_reference", {}), sort_keys=True),
                        initially_selected,
                        initial_status,
                    ),
                )
                existing_files = {
                    (str(row["digest_algorithm"]), str(row["digest_hex"])): row
                    for row in self._conn.execute(
                        "SELECT * FROM update_content_files WHERE update_id = ?",
                        (record["id"],),
                    ).fetchall()
                }
                self._conn.execute(
                    "DELETE FROM update_content_files WHERE update_id = ?", (record["id"],)
                )
                for item in record.get("content_files", []):
                    key = (item.get("digest_algorithm", "sha1"), item["digest_hex"])
                    previous = existing_files.get(key)
                    self._conn.execute(
                        """
                        INSERT INTO update_content_files
                            (update_id, digest_algorithm, digest_hex, sha256_hex,
                             file_name, source_url, expected_bytes, downloaded_bytes,
                             staged_name, status, content_ready, error_text,
                             signature_status, signature_subject, signature_thumbprint,
                             signature_checked_at, verification_method, quarantine_path,
                             source, evidence_state, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                        """,
                        (
                            record["id"],
                            key[0],
                            key[1],
                            item.get("sha256_hex"),
                            item.get("file_name"),
                            item.get("source_url"),
                            item.get("expected_bytes"),
                            int(previous["downloaded_bytes"]) if previous else 0,
                            item["staged_name"],
                            previous["status"] if previous else "not_downloaded",
                            int(previous["content_ready"]) if previous else 0,
                            previous["error_text"] if previous else None,
                            previous["signature_status"] if previous else "not_checked",
                            previous["signature_subject"] if previous else None,
                            previous["signature_thumbprint"] if previous else None,
                            previous["signature_checked_at"] if previous else None,
                            previous["verification_method"] if previous else "digest-only",
                            previous["quarantine_path"] if previous else None,
                            item.get("source", record["source"]),
                            item.get("evidence_state", record["evidence_state"]),
                        ),
                    )
            self._refresh_content_summaries_locked(
                {_normalize_guid(str(record["id"])) for record in records}
            )
        return len(records)

    def import_synchronization_metadata(
        self,
        *,
        provider: str,
        upstream: str,
        account_name: str,
        protocol_version: str,
        config_anchor: str | None,
        sync_anchor: str | None,
        deployment_anchor: str | None,
        exchange_count: int,
        revision_count: int,
        evidence_path: str,
        summary_sha256: str,
        source: str,
        records: list[dict[str, Any]],
    ) -> dict[str, Any]:
        phase = (
            "configuration"
            if records
            and all(
                record.get("update_type") in {None, "Category", "Detectoid"} for record in records
            )
            else "software"
        )
        with self._lock, self._conn:
            cursor = self._conn.execute(
                """
                INSERT INTO synchronization_runs
                    (provider, upstream, account_name, protocol_version, phase, state,
                     config_anchor, sync_anchor, deployment_anchor, exchange_count,
                     revision_count, metadata_count, evidence_path, summary_sha256,
                     source, completed_at)
                VALUES (?, ?, ?, ?, ?, 'completed', ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                """,
                (
                    provider,
                    upstream,
                    account_name,
                    protocol_version,
                    phase,
                    config_anchor,
                    sync_anchor,
                    deployment_anchor,
                    exchange_count,
                    revision_count,
                    len(records),
                    evidence_path,
                    summary_sha256,
                    source,
                ),
            )
            run_id = _last_insert_id(cursor)
            for record in records:
                self._upsert_synchronization_metadata_locked(run_id, source, record)
            self._conn.execute(
                """
                INSERT INTO synchronization_state
                    (upstream, protocol_version, config_anchor, sync_anchor,
                     deployment_anchor)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(upstream) DO UPDATE SET
                    protocol_version = excluded.protocol_version,
                    config_anchor = excluded.config_anchor,
                    sync_anchor = excluded.sync_anchor,
                    deployment_anchor = excluded.deployment_anchor,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (
                    upstream,
                    protocol_version,
                    config_anchor,
                    sync_anchor,
                    deployment_anchor,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM synchronization_runs WHERE id = ?", (run_id,)
            ).fetchone()
        result = self._row_to_dict(row)
        software_records = [
            record
            for record in records
            if record.get("update_type") not in {None, "Category", "Detectoid"}
        ]
        projected = self._project_synchronization_software(
            software_records,
            source=source,
            evidence_path=evidence_path,
        )
        result["management_update_count"] = projected
        return result

    def begin_synchronization_run(
        self,
        *,
        provider: str,
        upstream: str,
        account_name: str,
        protocol_version: str,
        phase: str,
        evidence_path: str,
        source: str,
    ) -> int:
        with self._lock, self._conn:
            cursor = self._conn.execute(
                """
                INSERT INTO synchronization_runs
                    (provider, upstream, account_name, protocol_version, phase, state,
                     evidence_path, summary_sha256, source)
                VALUES (?, ?, ?, ?, ?, 'running', ?, '', ?)
                """,
                (
                    provider,
                    upstream,
                    account_name,
                    protocol_version,
                    phase,
                    evidence_path,
                    source,
                ),
            )
            return _last_insert_id(cursor)

    def append_synchronization_batch(
        self,
        *,
        run_id: int,
        source: str,
        evidence_path: str,
        records: list[dict[str, Any]],
        project: bool = True,
    ) -> int:
        with self._lock, self._conn:
            run = self._conn.execute(
                "SELECT state FROM synchronization_runs WHERE id = ?", (run_id,)
            ).fetchone()
            if run is None or run["state"] != "running":
                raise ValueError("synchronization run is not active")
            for record in records:
                self._upsert_synchronization_metadata_locked(run_id, source, record)
            self._conn.execute(
                "UPDATE synchronization_runs SET metadata_count = metadata_count + ? WHERE id = ?",
                (len(records), run_id),
            )
        if not project:
            return 0
        software_records = [
            record
            for record in records
            if record.get("update_type") not in {None, "Category", "Detectoid"}
        ]
        return self._project_synchronization_software(
            software_records,
            source=source,
            evidence_path=evidence_path,
        )

    def synchronization_identities(self) -> frozenset[tuple[str, int]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT update_id, revision_number FROM synchronization_metadata"
            ).fetchall()
        return frozenset(
            (str(row["update_id"]).lower(), int(row["revision_number"])) for row in rows
        )

    def record_synchronization_reuse(self, run_id: int, count: int) -> None:
        if count < 0:
            raise ValueError("synchronization reuse count cannot be negative")
        if count == 0:
            return
        with self._lock, self._conn:
            run = self._conn.execute(
                "SELECT state FROM synchronization_runs WHERE id = ?", (run_id,)
            ).fetchone()
            if run is None or run["state"] != "running":
                raise ValueError("synchronization run is not active")
            self._conn.execute(
                """
                UPDATE synchronization_runs
                SET metadata_count = metadata_count + ?,
                    reused_metadata_count = reused_metadata_count + ?
                WHERE id = ?
                """,
                (count, count, run_id),
            )

    def project_synchronization_records(
        self, records: list[dict[str, Any]], *, source: str, evidence_path: str
    ) -> int:
        software_records = [
            record
            for record in records
            if record.get("update_type") not in {None, "Category", "Detectoid"}
        ]
        return self._project_synchronization_software(
            software_records,
            source=source,
            evidence_path=evidence_path,
        )

    def reconcile_synchronization_relationships(
        self, cancel_check: Callable[[], None] | None = None
    ) -> dict[str, int]:
        with self._lock:
            identity_rows = self._conn.execute(
                "SELECT DISTINCT update_id FROM synchronization_metadata ORDER BY update_id"
            ).fetchall()
            categories = self._category_inventory_locked()
        known_ids = {_normalize_guid(str(row["update_id"])) for row in identity_rows}
        category_by_id = {str(item["id"]): item for item in categories}
        parsed: dict[str, dict[str, Any]] = {}
        parse_errors = 0
        last_update_id = ""
        while True:
            if cancel_check is not None:
                cancel_check()
            with self._lock:
                rows = self._conn.execute(
                    """
                    SELECT current.update_id, current.update_type, current.payload_xml
                    FROM synchronization_metadata AS current
                    WHERE current.update_id > ?
                      AND current.revision_number = (
                          SELECT MAX(candidate.revision_number)
                          FROM synchronization_metadata AS candidate
                          WHERE candidate.update_id = current.update_id
                      )
                    ORDER BY current.update_id
                    LIMIT ?
                    """,
                    (last_update_id, RELATIONSHIP_METADATA_BATCH_SIZE),
                ).fetchall()
            if not rows:
                break
            for row in rows:
                update_id = _normalize_guid(str(row["update_id"]))
                if row["update_type"] in {None, "Category", "Detectoid"}:
                    continue
                payload = str(row["payload_xml"])
                if "<!doctype" in payload.casefold() or "<!entity" in payload.casefold():
                    parse_errors += 1
                    continue
                try:
                    category_values, relationships = _stream_metadata_relationships(payload)
                except ElementTree.ParseError:
                    parse_errors += 1
                    continue
                category_ids = set(category_values)
                recognized_categories = category_ids & set(category_by_id)
                classification_ids = sorted(
                    item
                    for item in recognized_categories
                    if category_by_id[item]["type"] == "UpdateClassification"
                )
                product_ids = sorted(
                    item
                    for item in recognized_categories
                    if category_by_id[item]["type"] in {"Product", "ProductFamily"}
                )
                references = {
                    item for values in relationships.values() for item in values
                } | category_ids
                warnings: list[str] = []
                if not classification_ids:
                    warnings.append(
                        "classification was not present in synchronized software metadata"
                    )
                parsed[update_id] = {
                    "category_ids": sorted(recognized_categories),
                    "classification": (
                        category_by_id[classification_ids[0]]["name"]
                        if len(classification_ids) == 1
                        else None
                    ),
                    "products": sorted(category_by_id[item]["name"] for item in product_ids),
                    "relationships": relationships,
                    "unresolved_references": sorted(references - known_ids),
                    "parser_warnings": warnings,
                }
            last_update_id = str(rows[-1]["update_id"])
        superseded_ids = {
            item
            for record in parsed.values()
            for item in record["relationships"]["superseded_updates"]
        }
        referenced_ids = {
            item
            for record in parsed.values()
            for relation in ("prerequisites", "bundled_updates", "dependencies")
            for item in record["relationships"][relation]
        }
        updated = 0
        pending_updates = iter(parsed.items())
        while batch := list(islice(pending_updates, RELATIONSHIP_UPDATE_BATCH_SIZE)):
            if cancel_check is not None:
                cancel_check()
            with self._lock, self._conn:
                for update_id, record in batch:
                    cursor = self._conn.execute(
                        """
                        UPDATE management_updates
                        SET classification = ?, products_json = ?, is_superseded = ?,
                            is_leaf = ?, category_ids_json = ?, relationships_json = ?,
                            unresolved_references_json = ?, parser_warnings_json = ?,
                            updated_at = CURRENT_TIMESTAMP
                        WHERE id = ?
                        """,
                        (
                            record["classification"],
                            json.dumps(record["products"], sort_keys=True),
                            int(update_id in superseded_ids),
                            int(update_id not in referenced_ids),
                            json.dumps(record["category_ids"], sort_keys=True),
                            json.dumps(record["relationships"], sort_keys=True),
                            json.dumps(record["unresolved_references"], sort_keys=True),
                            json.dumps(record["parser_warnings"], sort_keys=True),
                            update_id,
                        ),
                    )
                    updated += max(0, cursor.rowcount)
        return {
            "metadata_records": len(known_ids),
            "software_records": len(parsed),
            "management_updates_reconciled": updated,
            "superseded_update_count": len(superseded_ids & set(parsed)),
            "unresolved_reference_count": sum(
                len(record["unresolved_references"]) for record in parsed.values()
            ),
            "parse_error_count": parse_errors,
        }

    def recover_interrupted_synchronization_runs(self) -> int:
        with self._lock, self._conn:
            result = self._conn.execute(
                """
                UPDATE synchronization_runs
                SET state = 'failed', completed_at = CURRENT_TIMESTAMP,
                    error_text = 'service restarted while synchronization was running'
                WHERE state = 'running'
                """
            )
            return max(0, result.rowcount)

    def recover_interrupted_jobs(self, job_type: str) -> int:
        if not job_type.strip():
            raise ValueError("job type is required for interrupted-job recovery")
        with self._lock, self._conn:
            result = self._conn.execute(
                """
                UPDATE jobs
                SET state = 'failed', completed_at = CURRENT_TIMESTAMP,
                    error_text = 'service restarted while job was queued or running'
                WHERE job_type = ? AND state IN ('queued', 'running')
                """,
                (job_type,),
            )
            return max(0, result.rowcount)

    def finish_synchronization_run(
        self,
        *,
        run_id: int,
        upstream: str,
        protocol_version: str,
        config_anchor: str | None,
        sync_anchor: str | None,
        deployment_anchor: str | None,
        exchange_count: int,
        revision_count: int,
        summary_sha256: str,
    ) -> dict[str, Any]:
        with self._lock, self._conn:
            previous = self._conn.execute(
                "SELECT * FROM synchronization_state WHERE upstream = ?", (upstream,)
            ).fetchone()
            resolved_config = config_anchor or (previous["config_anchor"] if previous else None)
            resolved_sync = sync_anchor or (previous["sync_anchor"] if previous else None)
            resolved_deployment = deployment_anchor or (
                previous["deployment_anchor"] if previous else None
            )
            self._conn.execute(
                """
                UPDATE synchronization_runs
                SET state = 'completed', completed_at = CURRENT_TIMESTAMP,
                    config_anchor = ?, sync_anchor = ?, deployment_anchor = ?,
                    exchange_count = ?, revision_count = ?, summary_sha256 = ?
                WHERE id = ?
                """,
                (
                    resolved_config,
                    resolved_sync,
                    resolved_deployment,
                    exchange_count,
                    revision_count,
                    summary_sha256,
                    run_id,
                ),
            )
            self._conn.execute(
                """
                INSERT INTO synchronization_state
                    (upstream, protocol_version, config_anchor, sync_anchor, deployment_anchor)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(upstream) DO UPDATE SET
                    protocol_version = excluded.protocol_version,
                    config_anchor = excluded.config_anchor,
                    sync_anchor = excluded.sync_anchor,
                    deployment_anchor = excluded.deployment_anchor,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (
                    upstream,
                    protocol_version,
                    resolved_config,
                    resolved_sync,
                    resolved_deployment,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM synchronization_runs WHERE id = ?", (run_id,)
            ).fetchone()
        return self._row_to_dict(row)

    def fail_synchronization_run(self, run_id: int, error_text: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE synchronization_runs
                SET state = 'failed', completed_at = CURRENT_TIMESTAMP, error_text = ?
                WHERE id = ? AND state = 'running'
                """,
                (error_text[:4000], run_id),
            )

    def cancel_synchronization_run(self, run_id: int, reason: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE synchronization_runs
                SET state = 'cancelled', completed_at = CURRENT_TIMESTAMP, error_text = ?
                WHERE id = ? AND state = 'running'
                """,
                (reason[:4000], run_id),
            )

    def get_synchronization_state(self, upstream: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM synchronization_state WHERE upstream = ?", (upstream,)
            ).fetchone()
        return self._row_to_dict(row) if row else None

    def get_synchronization_resume_anchor(self, upstream: str, phase: str) -> str | None:
        if phase not in {"configuration", "software"}:
            raise ValueError("synchronization phase must be configuration or software")
        state = self.get_synchronization_state(upstream)
        if state is None:
            return None
        column = "config_anchor" if phase == "configuration" else "sync_anchor"
        anchor = state.get(column)
        if not anchor:
            return None
        with self._lock:
            completed = self._conn.execute(
                f"""
                SELECT id FROM synchronization_runs
                WHERE upstream = ? AND phase = ? AND state = 'completed'
                  AND {column} = ?
                  AND (revision_count = 0 OR metadata_count >= revision_count)
                ORDER BY id DESC LIMIT 1
                """,
                (upstream, phase, anchor),
            ).fetchone()
        return str(anchor) if completed else None

    def _upsert_synchronization_metadata_locked(
        self, run_id: int, source: str, record: dict[str, Any]
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO synchronization_metadata
                (update_id, revision_number, run_id, update_type,
                 category_type, title, description, languages_json,
                 payload_xml, payload_sha256, source, evidence_state)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(update_id, revision_number) DO UPDATE SET
                run_id = excluded.run_id,
                update_type = excluded.update_type,
                category_type = excluded.category_type,
                title = excluded.title,
                description = excluded.description,
                languages_json = excluded.languages_json,
                payload_xml = excluded.payload_xml,
                payload_sha256 = excluded.payload_sha256,
                source = excluded.source,
                evidence_state = excluded.evidence_state,
                updated_at = CURRENT_TIMESTAMP
            """,
            (
                record["update_id"],
                record["revision_number"],
                run_id,
                record.get("update_type"),
                record.get("category_type"),
                record.get("title"),
                record.get("description"),
                json.dumps(record.get("languages", []), sort_keys=True),
                record["payload_xml"],
                record["payload_sha256"],
                source,
                record.get("evidence_state", "reference-observed"),
            ),
        )

    def _project_synchronization_software(
        self,
        records: list[dict[str, Any]],
        *,
        source: str,
        evidence_path: str,
    ) -> int:
        if not records:
            return 0
        with self._lock:
            categories = self._category_inventory_locked()
        revision_ids = self._allocate_compact_revision_ids(
            [
                (_normalize_guid(record["update_id"]), int(record["revision_number"]))
                for record in records
            ]
        )
        category_by_id = {item["id"]: item for item in categories}
        projected: list[dict[str, Any]] = []
        for record in records:
            category_ids = {_normalize_guid(item) for item in record.get("category_ids", [])}
            recognized = category_ids & set(category_by_id)
            relationships = {
                "prerequisites": sorted(
                    {_normalize_guid(item) for item in record.get("prerequisite_ids", [])}
                ),
                "bundled_updates": sorted(
                    {_normalize_guid(item) for item in record.get("bundled_update_ids", [])}
                ),
                "superseded_updates": sorted(
                    {_normalize_guid(item) for item in record.get("superseded_update_ids", [])}
                ),
                "dependencies": sorted(
                    {_normalize_guid(item) for item in record.get("dependency_ids", [])}
                ),
            }
            product_ids = sorted(
                item
                for item in recognized
                if category_by_id[item]["type"] in {"Product", "ProductFamily"}
            )
            classification_ids = sorted(
                item
                for item in recognized
                if category_by_id[item]["type"] == "UpdateClassification"
            )
            title = record.get("title")
            parser_warnings: list[str] = []
            if not classification_ids:
                parser_warnings.append(
                    "classification was not present in the imported software metadata; filter context was not promoted to record fact"
                )
            projected.append(
                {
                    "id": _normalize_guid(record["update_id"]),
                    "revision_id": revision_ids[
                        (_normalize_guid(record["update_id"]), int(record["revision_number"]))
                    ],
                    "revision_number": int(record["revision_number"]),
                    "kb_ids": sorted(
                        set(re.findall(r"\bKB\d{4,10}\b", title or "", re.IGNORECASE))
                    ),
                    "title": title,
                    "classification": (
                        category_by_id[classification_ids[0]]["name"]
                        if len(classification_ids) == 1
                        else None
                    ),
                    "products": sorted(category_by_id[item]["name"] for item in product_ids),
                    "severity": None,
                    "arrival_date": record.get("creation_date"),
                    "is_declined": False,
                    "is_superseded": False,
                    "source": source,
                    "evidence_state": record.get("evidence_state", "reference-observed"),
                    "update_type": record.get("update_type"),
                    "action": None,
                    "is_assigned": False,
                    "is_leaf": False,
                    "category_ids": sorted(recognized),
                    "languages": record.get("languages", []),
                    "relationships": relationships,
                    "unresolved_references": sorted(category_ids - recognized),
                    "parser_warnings": parser_warnings,
                    "content_files": [
                        {
                            **item,
                            "source": source,
                            "evidence_state": record.get("evidence_state", "reference-observed"),
                        }
                        for item in record.get("files", [])
                    ],
                    "raw_reference": {
                        "payload_sha256": record["payload_sha256"],
                        "evidence_path": evidence_path,
                        "projection": "ms-wsusss-software-metadata",
                        "classification_state": (
                            "metadata-observed" if classification_ids else "unknown"
                        ),
                    },
                }
            )
        self.sync_management_catalog(projected)
        return len(projected)

    def _allocate_compact_revision_ids(
        self, identities: list[tuple[str, int]]
    ) -> dict[tuple[str, int], int]:
        allocated: dict[tuple[str, int], int] = {}
        with self._lock, self._conn:
            for raw_update_id, revision_number in identities:
                update_id = _normalize_guid(raw_update_id)
                key = (update_id, revision_number)
                existing = self._compact_revision_ids.get(key)
                if existing is not None:
                    allocated[key] = existing
                    continue
                candidate = _synchronization_revision_id(update_id, revision_number)
                first_candidate = candidate
                while candidate in self._used_compact_revision_ids:
                    candidate = 100_000 if candidate >= 2_147_483_647 else candidate + 1
                    if candidate == first_candidate:
                        raise RuntimeError("compact revision ID space is exhausted")
                self._conn.execute(
                    """
                    INSERT INTO compact_revision_ids
                        (update_id, revision_number, revision_id)
                    VALUES (?, ?, ?)
                    """,
                    (update_id, revision_number, candidate),
                )
                self._compact_revision_ids[key] = candidate
                self._used_compact_revision_ids.add(candidate)
                allocated[key] = candidate
        return allocated

    def synchronization_status(self) -> dict[str, Any]:
        with self._lock:
            run_count = int(
                self._conn.execute("SELECT COUNT(*) AS count FROM synchronization_runs").fetchone()[
                    "count"
                ]
            )
            metadata_count = int(
                self._conn.execute(
                    "SELECT COUNT(*) AS count FROM synchronization_metadata"
                ).fetchone()["count"]
            )
            last_run = self._conn.execute(
                "SELECT * FROM synchronization_runs ORDER BY id DESC LIMIT 1"
            ).fetchone()
            states = self._conn.execute(
                "SELECT * FROM synchronization_state ORDER BY upstream"
            ).fetchall()
        return {
            "run_count": run_count,
            "metadata_count": metadata_count,
            "last_run": self._row_to_dict(last_run) if last_run else None,
            "upstreams": [self._row_to_dict(row) for row in states],
        }

    def query_synchronization_runs(
        self,
        page: int,
        page_size: int,
        search: str,
        sort: str,
        order: str,
        filters: dict[str, str],
    ) -> dict[str, Any]:
        return self._query_simple_collection(
            "synchronization_runs",
            page,
            page_size,
            search,
            sort,
            order,
            filters,
            search_columns={"provider", "upstream", "account_name", "phase", "state", "source"},
            filter_columns={"id", "provider", "upstream", "phase", "state", "source"},
            sort_columns={
                "id",
                "started_at",
                "completed_at",
                "provider",
                "phase",
                "state",
                "revision_count",
                "metadata_count",
            },
            default_sort="started_at",
            payload=self._row_to_dict,
        )

    def get_synchronization_run(self, run_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM synchronization_runs WHERE id = ?", (run_id,)
            ).fetchone()
        return self._row_to_dict(row) if row else None

    def query_synchronization_metadata(
        self,
        page: int,
        page_size: int,
        search: str,
        sort: str,
        order: str,
        filters: dict[str, str],
    ) -> dict[str, Any]:
        filter_columns = {
            "update_id",
            "revision_number",
            "run_id",
            "update_type",
            "category_type",
            "source",
            "evidence_state",
        }
        clauses: list[str] = []
        values: list[Any] = []
        if search:
            clauses.append(
                "(COALESCE(update_id,'') LIKE ? OR COALESCE(title,'') LIKE ? "
                "OR COALESCE(description,'') LIKE ?)"
            )
            values.extend([f"%{search}%"] * 3)
        for key, value in filters.items():
            if key in filter_columns:
                if key == "id" and "," in str(value):
                    ids = [int(item) for item in str(value).split(",") if item]
                    clauses.append("id IN (" + ",".join("?" for _ in ids) + ")")
                    values.extend(ids)
                else:
                    clauses.append(f"{key} = ?")
                    values.append(_sql_filter_value(key, value))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        sort_columns = {
            "update_id",
            "revision_number",
            "updated_at",
            "run_id",
            "update_type",
            "category_type",
            "title",
            "source",
        }
        sort_column = sort if sort in sort_columns else "updated_at"
        direction = "ASC" if order == "asc" else "DESC"
        with self._lock:
            total = int(
                self._conn.execute(
                    f"SELECT COUNT(*) AS count FROM synchronization_metadata{where}", values
                ).fetchone()["count"]
            )
            rows = self._conn.execute(
                f"SELECT * FROM synchronization_metadata{where} "
                f"ORDER BY {sort_column} {direction}, update_id ASC, revision_number DESC "
                "LIMIT ? OFFSET ?",
                [*values, page_size, (page - 1) * page_size],
            ).fetchall()
        return _collection_envelope(
            [self._row_to_dict(row) for row in rows],
            page,
            page_size,
            total,
            search,
            sort,
            order,
            filters,
        )

    def import_host_evidence(
        self,
        *,
        display_name: str,
        reported_hostname: str | None,
        fqdn: str | None,
        wsus_client_id: str | None,
        ip_address: str,
        os_name: str | None,
        os_build: str | None,
        architecture: str | None,
        agent_version: str | None,
        observed_user_agent: str | None,
        last_scan_at: str | None,
        scan_status: str,
        reboot_required: bool | None,
        source: str,
        evidence_state: str,
    ) -> int:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO clients
                    (client_address, user_agent, last_path, display_name,
                     reported_hostname, fqdn, wsus_client_id, ip_address,
                     os_name, os_build, architecture, agent_version,
                     last_scan_at, scan_status, reboot_required, source,
                     evidence_state)
                VALUES (?, ?, '/evidence-import', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(client_address) DO UPDATE SET
                    display_name = excluded.display_name,
                    reported_hostname = COALESCE(excluded.reported_hostname, clients.reported_hostname),
                    fqdn = COALESCE(excluded.fqdn, clients.fqdn),
                    wsus_client_id = COALESCE(excluded.wsus_client_id, clients.wsus_client_id),
                    ip_address = excluded.ip_address,
                    os_name = COALESCE(excluded.os_name, clients.os_name),
                    os_build = COALESCE(excluded.os_build, clients.os_build),
                    architecture = COALESCE(excluded.architecture, clients.architecture),
                    agent_version = COALESCE(excluded.agent_version, clients.agent_version),
                    user_agent = COALESCE(excluded.user_agent, clients.user_agent),
                    last_scan_at = COALESCE(excluded.last_scan_at, clients.last_scan_at),
                    scan_status = excluded.scan_status,
                    reboot_required = excluded.reboot_required,
                    source = excluded.source,
                    evidence_state = excluded.evidence_state
                """,
                (
                    ip_address,
                    observed_user_agent,
                    display_name,
                    reported_hostname,
                    fqdn,
                    wsus_client_id,
                    ip_address,
                    os_name,
                    os_build,
                    architecture,
                    agent_version,
                    last_scan_at,
                    scan_status,
                    None if reboot_required is None else int(reboot_required),
                    source,
                    evidence_state,
                ),
            )
            row = self._conn.execute(
                "SELECT id FROM clients WHERE client_address = ?", (ip_address,)
            ).fetchone()
            host_id = int(row["id"])
            self._add_client_identifier_locked(
                host_id, "network-address", ip_address, source, evidence_state
            )
            if reported_hostname:
                self._add_client_identifier_locked(
                    host_id, "reported-hostname", reported_hostname, source, evidence_state
                )
            return host_id

    def query_hosts(
        self,
        page: int,
        page_size: int,
        search: str,
        sort: str,
        order: str,
        filters: dict[str, str],
        allowed_host_ids: set[int] | None = None,
    ) -> dict[str, Any]:
        columns = {
            "id": "c.id",
            "display_name": "c.display_name",
            "reported_hostname": "c.reported_hostname",
            "fqdn": "c.fqdn",
            "wsus_client_id": "c.wsus_client_id",
            "ip_address": "c.ip_address",
            "os_name": "c.os_name",
            "os_build": "c.os_build",
            "architecture": "c.architecture",
            "agent_version": "c.agent_version",
            "last_contacted_at": "c.last_seen_at",
            "last_scan_at": "c.last_scan_at",
            "scan_status": "c.scan_status",
            "reboot_required": "c.reboot_required",
            "source": "c.source",
            "evidence_state": "c.evidence_state",
        }
        clauses: list[str] = []
        values: list[Any] = []
        if allowed_host_ids is not None:
            if not allowed_host_ids:
                clauses.append("1 = 0")
            else:
                clauses.append("c.id IN (" + ",".join("?" for _ in allowed_host_ids) + ")")
                values.extend(sorted(allowed_host_ids))
        if search:
            token = f"%{search}%"
            clauses.append(
                "(COALESCE(c.display_name,'') LIKE ? OR COALESCE(c.reported_hostname,'') LIKE ? "
                "OR COALESCE(c.fqdn,'') LIKE ? OR COALESCE(c.wsus_client_id,'') LIKE ? "
                "OR COALESCE(c.ip_address,'') LIKE ? OR COALESCE(c.os_name,'') LIKE ?)"
            )
            values.extend([token] * 6)
        for key, value in filters.items():
            if key == "group_id":
                clauses.append(
                    "EXISTS (SELECT 1 FROM client_group_memberships gm "
                    "WHERE gm.client_id = c.id AND gm.group_id = ?)"
                )
                values.append(int(value))
            elif key in columns:
                clauses.append(f"{columns[key]} = ?")
                values.append(_sql_filter_value(key, value))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        sort_column = columns.get(sort, columns["last_contacted_at"])
        direction = "ASC" if order == "asc" else "DESC"
        with self._lock:
            total = int(
                self._conn.execute(
                    f"SELECT COUNT(*) AS count FROM clients c{where}", values
                ).fetchone()["count"]
            )
            rows = self._conn.execute(
                f"SELECT c.* FROM clients c{where} ORDER BY {sort_column} {direction}, c.id ASC LIMIT ? OFFSET ?",
                [*values, page_size, (page - 1) * page_size],
            ).fetchall()
            items = [self._host_payload_locked(row) for row in rows]
        return _collection_envelope(items, page, page_size, total, search, sort, order, filters)

    def get_host_management(self, host_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM clients WHERE id = ?", (host_id,)).fetchone()
            if row is None:
                return None
            result = self._host_payload_locked(row)
            identifiers = self._conn.execute(
                "SELECT * FROM client_identifiers WHERE client_id = ? ORDER BY id",
                (host_id,),
            ).fetchall()
            result["identifiers"] = [self._row_to_dict(item) for item in identifiers]
            identity_rows = self._conn.execute(
                """
                SELECT * FROM client_identity_actions
                WHERE canonical_host_id = ? OR related_host_id = ?
                ORDER BY id DESC
                """,
                (host_id, host_id),
            ).fetchall()
            result["identity_actions"] = [self._row_to_dict(item) for item in identity_rows]
            return result

    def apply_host_identity_action(
        self,
        canonical_host_id: int,
        related_host_id: int,
        action: str,
        actor: str,
        reason: str,
        dry_run: bool,
    ) -> dict[str, Any]:
        with self._lock, self._conn:
            hosts = self._conn.execute(
                "SELECT id, display_name, wsus_client_id, ip_address FROM clients WHERE id IN (?, ?)",
                (canonical_host_id, related_host_id),
            ).fetchall()
            if len(hosts) != 2:
                raise KeyError("host")
            state_conflicts = self._conn.execute(
                """
                SELECT left_state.update_id,
                       left_state.state AS canonical_state,
                       right_state.state AS related_state
                FROM host_update_states left_state
                JOIN host_update_states right_state
                  ON right_state.update_id = left_state.update_id
                WHERE left_state.host_id = ? AND right_state.host_id = ?
                  AND left_state.state <> right_state.state
                """,
                (canonical_host_id, related_host_id),
            ).fetchall()
            conflicts = [
                {
                    "update_id": row["update_id"],
                    "canonical_state": row["canonical_state"],
                    "related_state": row["related_state"],
                }
                for row in state_conflicts
            ]
            result: dict[str, Any] = {
                "dry_run": dry_run,
                "action": action,
                "canonical_host_id": canonical_host_id,
                "related_host_id": related_host_id,
                "state_conflicts": conflicts,
                "raw_history_rewritten": False,
                "changed": False,
            }
            if dry_run:
                return result
            cur = self._conn.execute(
                """
                INSERT INTO client_identity_actions
                    (canonical_host_id, related_host_id, action, actor, reason)
                VALUES (?, ?, ?, ?, ?)
                """,
                (canonical_host_id, related_host_id, action, actor, reason),
            )
            result["id"] = _last_insert_id(cur)
            result["changed"] = True
            return result

    def _host_payload_locked(self, row: CompatRow) -> dict[str, Any]:
        group_rows = self._conn.execute(
            "SELECT group_id FROM client_group_memberships WHERE client_id = ? ORDER BY group_id",
            (int(row["id"]),),
        ).fetchall()
        reboot = row["reboot_required"]
        os_name = row["os_name"]
        inferred_os_name = _friendly_os_name_from_build(row["os_build"])
        return {
            "id": int(row["id"]),
            "display_name": row["display_name"] or row["client_address"],
            "reported_hostname": row["reported_hostname"],
            "fqdn": row["fqdn"],
            "wsus_client_id": row["wsus_client_id"],
            "ip_address": row["ip_address"] or row["client_address"],
            "os_name": row["os_name"],
            "os_friendly_name": os_name or inferred_os_name,
            "os_friendly_name_source": "collected" if os_name else "build-inference",
            "os_build": row["os_build"],
            "architecture": row["architecture"],
            "agent_version": row["agent_version"],
            "last_contacted_at": row["last_seen_at"],
            "last_scan_at": row["last_scan_at"],
            "scan_status": row["scan_status"] or "unknown",
            "reboot_required": None if reboot is None else bool(reboot),
            "group_ids": [int(item["group_id"]) for item in group_rows],
            "source": row["source"] or "observed-client",
            "evidence_state": row["evidence_state"] or "transport-observed",
        }

    def query_groups(
        self,
        page: int,
        page_size: int,
        search: str,
        sort: str,
        order: str,
        filters: dict[str, str],
        allowed_group_ids: set[int] | None = None,
    ) -> dict[str, Any]:
        columns = {
            "id": "g.id",
            "name": "g.name",
            "type": "g.type",
            "created_at": "g.created_at",
            "updated_at": "g.updated_at",
            "member_count": "member_count",
            "parent_id": "g.parent_id",
        }
        clauses: list[str] = []
        values: list[Any] = []
        if search:
            token = f"%{search}%"
            clauses.append("(g.name LIKE ? OR g.description LIKE ?)")
            values.extend([token, token])
        for key, value in filters.items():
            if key in {"id", "name", "type", "parent_id"}:
                clauses.append(f"{columns[key]} = ?")
                values.append(_sql_filter_value(key, value))
        if str(filters.get("include_builtin", "false")).lower() not in {"1", "true", "yes"}:
            clauses.append("g.builtin_key IS NULL")
        if allowed_group_ids is not None:
            if allowed_group_ids:
                placeholders = ",".join("?" for _ in allowed_group_ids)
                clauses.append(f"g.id IN ({placeholders})")
                values.extend(sorted(allowed_group_ids))
            else:
                clauses.append("1 = 0")
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        sort_column = columns.get(sort, columns["name"])
        direction = "ASC" if order == "asc" else "DESC"
        with self._lock:
            total = int(
                self._conn.execute(
                    f"SELECT COUNT(*) AS count FROM test_groups g{where}", values
                ).fetchone()["count"]
            )
            rows = self._conn.execute(
                f"""
                SELECT g.*,
                       CASE g.builtin_key
                         WHEN 'all-computers' THEN (SELECT COUNT(*) FROM clients)
                         WHEN 'unassigned-computers' THEN (
                           SELECT COUNT(*) FROM clients c
                           WHERE NOT EXISTS (
                             SELECT 1 FROM client_group_memberships cm
                             JOIN test_groups cg ON cg.id = cm.group_id
                             WHERE cm.client_id = c.id AND cg.builtin_key IS NULL
                           )
                         )
                         ELSE COUNT(m.id)
                       END AS member_count,
                       r.rule_json, r.last_evaluated_at,
                       r.last_evaluation_count, r.last_error
                FROM test_groups g
                LEFT JOIN client_group_memberships m ON m.group_id = g.id
                LEFT JOIN dynamic_group_rules r ON r.group_id = g.id
                {where}
                GROUP BY g.id, r.group_id, r.rule_json, r.last_evaluated_at,
                         r.last_evaluation_count, r.last_error
                ORDER BY {sort_column} {direction}, g.id ASC
                LIMIT ? OFFSET ?
                """,
                [*values, page_size, (page - 1) * page_size],
            ).fetchall()
            hierarchy_rows = self._conn.execute("SELECT id, parent_id FROM test_groups").fetchall()
        items = [_group_payload(row) for row in rows]
        depths = _group_hierarchy_depths(hierarchy_rows)
        for item in items:
            item["depth"] = depths.get(int(item["id"]), 0)
        return _collection_envelope(items, page, page_size, total, search, sort, order, filters)

    def get_group_management(self, group_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT g.*,
                       CASE g.builtin_key
                         WHEN 'all-computers' THEN (SELECT COUNT(*) FROM clients)
                         WHEN 'unassigned-computers' THEN (
                           SELECT COUNT(*) FROM clients c
                           WHERE NOT EXISTS (
                             SELECT 1 FROM client_group_memberships cm
                             JOIN test_groups cg ON cg.id = cm.group_id
                             WHERE cm.client_id = c.id AND cg.builtin_key IS NULL
                           )
                         )
                         ELSE COUNT(m.id)
                       END AS member_count,
                       r.rule_json, r.last_evaluated_at,
                       r.last_evaluation_count, r.last_error
                FROM test_groups g
                LEFT JOIN client_group_memberships m ON m.group_id = g.id
                LEFT JOIN dynamic_group_rules r ON r.group_id = g.id
                WHERE g.id = ?
                GROUP BY g.id, r.group_id, r.rule_json, r.last_evaluated_at,
                         r.last_evaluation_count, r.last_error
                """,
                (group_id,),
            ).fetchone()
            if row is None:
                return None
            if row["builtin_key"] == "all-computers":
                member_rows = self._conn.execute(
                    "SELECT * FROM clients ORDER BY display_name, id"
                ).fetchall()
            elif row["builtin_key"] == "unassigned-computers":
                member_rows = self._conn.execute(
                    """
                    SELECT c.* FROM clients c
                    WHERE NOT EXISTS (
                      SELECT 1 FROM client_group_memberships m
                      JOIN test_groups g ON g.id = m.group_id
                      WHERE m.client_id = c.id AND g.builtin_key IS NULL
                    )
                    ORDER BY c.display_name, c.id
                    """
                ).fetchall()
            else:
                member_rows = self._conn.execute(
                    """
                    SELECT c.* FROM clients c
                    JOIN client_group_memberships m ON m.client_id = c.id
                    WHERE m.group_id = ? ORDER BY c.display_name, c.id
                    """,
                    (group_id,),
                ).fetchall()
            result = _group_payload(row)
            hierarchy_rows = self._conn.execute("SELECT id, parent_id FROM test_groups").fetchall()
            result["depth"] = _group_hierarchy_depths(hierarchy_rows).get(group_id, 0)
            result["members"] = [self._host_payload_locked(item) for item in member_rows]
            return result

    def add_group_members(self, group_id: int, host_ids: list[int], actor: str) -> dict[str, Any]:
        with self._lock, self._conn:
            group = self._conn.execute(
                "SELECT * FROM test_groups WHERE id = ?", (group_id,)
            ).fetchone()
            if group is None:
                raise KeyError("group")
            if group["type"] == "dynamic":
                raise ValueError("dynamic groups do not accept explicit members")
            placeholders = ",".join("?" for _ in host_ids)
            found = {
                int(row["id"])
                for row in self._conn.execute(
                    f"SELECT id FROM clients WHERE id IN ({placeholders})", host_ids
                ).fetchall()
            }
            missing = sorted(set(host_ids) - found)
            if missing:
                raise KeyError(f"hosts:{','.join(str(item) for item in missing)}")
            added = 0
            for host_id in host_ids:
                cur = self._conn.execute(
                    """
                    INSERT INTO client_group_memberships (client_id, group_id, actor)
                    VALUES (?, ?, ?) ON CONFLICT(client_id, group_id) DO NOTHING
                    """,
                    (host_id, group_id, actor),
                )
                added += max(0, cur.rowcount)
            self._conn.execute(
                "UPDATE test_groups SET updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (group_id,),
            )
        return {"group_id": group_id, "requested": len(host_ids), "added": added}

    def refresh_dynamic_group(self, group_id: int, actor: str) -> dict[str, Any]:
        with self._lock, self._conn:
            group = self._conn.execute(
                """
                SELECT g.id, g.name, g.type, r.rule_json
                FROM test_groups g
                LEFT JOIN dynamic_group_rules r ON r.group_id = g.id
                WHERE g.id = ?
                """,
                (group_id,),
            ).fetchone()
            if group is None:
                raise KeyError("group")
            if group["type"] != "dynamic" or not group["rule_json"]:
                raise ValueError("group is not a configured dynamic group")
            try:
                rule = json.loads(group["rule_json"])
                hosts = self._conn.execute("SELECT * FROM clients ORDER BY id").fetchall()
                tag_rows = self._conn.execute(
                    "SELECT client_id, tag FROM client_tags ORDER BY client_id, tag"
                ).fetchall()
                directory_rows = self._conn.execute(
                    """
                    SELECT managed_host_id, distinguished_name
                    FROM directory_computers
                    WHERE managed_host_id IS NOT NULL
                    ORDER BY managed_host_id, distinguished_name
                    """
                ).fetchall()
                compliance_rows = self._conn.execute(
                    """
                    SELECT host_id, state, COUNT(*) AS state_count
                    FROM host_update_states
                    GROUP BY host_id, state
                    ORDER BY host_id, state
                    """
                ).fetchall()
                tags: dict[int, list[str]] = {}
                for row in tag_rows:
                    tags.setdefault(int(row["client_id"]), []).append(str(row["tag"]))
                ous: dict[int, list[str]] = {}
                for row in directory_rows:
                    ous.setdefault(int(row["managed_host_id"]), []).append(
                        str(row["distinguished_name"])
                    )
                states: dict[int, list[str]] = {}
                for row in compliance_rows:
                    states.setdefault(int(row["host_id"]), []).append(str(row["state"]))
                desired = {
                    int(host["id"])
                    for host in hosts
                    if _dynamic_rule_matches(
                        rule,
                        _dynamic_host_facts(
                            host,
                            tags.get(int(host["id"]), []),
                            ous.get(int(host["id"]), []),
                            states.get(int(host["id"]), []),
                        ),
                    )
                }
            except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
                self._conn.execute(
                    """
                    UPDATE dynamic_group_rules
                    SET last_error = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE group_id = ?
                    """,
                    (f"{type(exc).__name__}: {exc}"[:2000], group_id),
                )
                raise ValueError(f"dynamic group rule evaluation failed: {exc}") from exc
            existing = {
                int(row["client_id"])
                for row in self._conn.execute(
                    "SELECT client_id FROM client_group_memberships WHERE group_id = ?",
                    (group_id,),
                ).fetchall()
            }
            added_ids = sorted(desired - existing)
            removed_ids = sorted(existing - desired)
            for host_id in added_ids:
                self._conn.execute(
                    """
                    INSERT INTO client_group_memberships (client_id, group_id, actor)
                    VALUES (?, ?, ?)
                    ON CONFLICT(client_id, group_id) DO NOTHING
                    """,
                    (host_id, group_id, actor),
                )
            if removed_ids:
                placeholders = ",".join("?" for _ in removed_ids)
                self._conn.execute(
                    f"DELETE FROM client_group_memberships WHERE group_id = ? "
                    f"AND client_id IN ({placeholders})",
                    [group_id, *removed_ids],
                )
            self._conn.execute(
                """
                UPDATE dynamic_group_rules
                SET last_evaluated_at = CURRENT_TIMESTAMP,
                    last_evaluation_count = ?, last_error = NULL,
                    updated_at = CURRENT_TIMESTAMP
                WHERE group_id = ?
                """,
                (len(hosts), group_id),
            )
            self._conn.execute(
                "UPDATE test_groups SET updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (group_id,),
            )
            return {
                "group_id": group_id,
                "group_name": group["name"],
                "evaluated_host_count": len(hosts),
                "matched_host_count": len(desired),
                "added_host_ids": added_ids,
                "removed_host_ids": removed_ids,
                "changed": bool(added_ids or removed_ids),
            }

    def apply_client_side_targeting(
        self, client_address: str, target_group_name: str
    ) -> dict[str, Any]:
        """Apply WUA TargetGroupName membership reported through SimpleTargeting."""
        names = [item.strip() for item in target_group_name.split(";") if item.strip()]
        with self._lock, self._conn:
            client = self._conn.execute(
                "SELECT id FROM clients WHERE client_address = ?", (client_address,)
            ).fetchone()
            if client is None:
                return {"changed": False, "reason": "client-not-registered", "groups": []}
            client_id = int(client["id"])
            groups = []
            for name in names:
                row = self._conn.execute(
                    """
                    SELECT * FROM test_groups
                    WHERE LOWER(name) = LOWER(?) AND builtin_key IS NULL
                    """,
                    (name,),
                ).fetchone()
                if row is not None:
                    groups.append(row)
            desired = {int(row["id"]) for row in groups}
            existing = {
                int(row["group_id"])
                for row in self._conn.execute(
                    """
                    SELECT group_id FROM client_group_memberships
                    WHERE client_id = ? AND actor = 'client-side-targeting'
                    """,
                    (client_id,),
                ).fetchall()
            }
            for group_id in existing - desired:
                self._conn.execute(
                    """
                    DELETE FROM client_group_memberships
                    WHERE client_id = ? AND group_id = ? AND actor = 'client-side-targeting'
                    """,
                    (client_id, group_id),
                )
            for group_id in desired:
                self._conn.execute(
                    """
                    INSERT INTO client_group_memberships (client_id, group_id, actor)
                    VALUES (?, ?, 'client-side-targeting')
                    ON CONFLICT(client_id, group_id) DO NOTHING
                    """,
                    (client_id, group_id),
                )
        return {
            "changed": existing != desired,
            "groups": [str(row["name"]) for row in groups],
            "unknown_groups": [
                name
                for name in names
                if name.casefold() not in {str(row["name"]).casefold() for row in groups}
            ],
        }

    def query_management_updates(
        self,
        page: int,
        page_size: int,
        search: str,
        sort: str,
        order: str,
        filters: dict[str, str],
    ) -> dict[str, Any]:
        filters = dict(filters)
        reported_filters = dict(filters)
        group_id_text = filters.pop("group_id", None)
        approval_state_filter = filters.pop("approval_state", None)
        applicability_filter = filters.pop("applicability", None)
        operating_system_filter = filters.pop("operating_system", None)
        os_build_filter = filters.pop("os_build", None)
        group_id = int(group_id_text) if group_id_text is not None else None
        decisions = self.group_approval_decisions(group_id) if group_id is not None else {}
        applicability = str(applicability_filter or "all").strip().lower().replace("_", "-")
        if applicability not in {
            "all",
            "needed",
            "applicable",
            "installed",
            "failed",
            "not-applicable",
            "no-status",
        }:
            raise ValueError("unsupported applicability filter")
        columns = {
            "id": "u.id",
            "revision_id": "u.revision_id",
            "title": "u.title",
            "classification": "u.classification",
            "severity": "u.severity",
            "arrival_date": "u.arrival_date",
            "is_declined": "u.is_declined",
            "is_superseded": "u.is_superseded",
            "source": "u.source",
            "evidence_state": "u.evidence_state",
            "is_assigned": "u.is_assigned",
            "is_leaf": "u.is_leaf",
            "update_type": "u.update_type",
            "download_selected": "u.download_selected",
            "download_status": "u.download_status",
            "download_bytes": "u.download_bytes",
            "downloaded_bytes": "u.downloaded_bytes",
            "content_file_count": "u.content_file_count",
            "content_ready": "u.content_ready",
        }
        clauses: list[str] = []
        values: list[Any] = []
        with self._lock:
            group_clause, group_values, group_scope = self._update_group_scope_locked(group_id)
            operating_systems = [
                {
                    "operating_system": str(row["os_name"] or ""),
                    "os_build": str(row["os_build"] or ""),
                    "computer_count": int(row["computer_count"]),
                }
                for row in self._conn.execute(
                    f"""
                    SELECT c.os_name, c.os_build, COUNT(*) AS computer_count
                    FROM clients c WHERE {group_clause}
                    GROUP BY c.os_name, c.os_build
                    ORDER BY c.os_name, c.os_build
                    """,
                    group_values,
                ).fetchall()
            ]
        client_clause = group_clause
        client_values = list(group_values)
        if operating_system_filter:
            client_clause += " AND LOWER(COALESCE(c.os_name, '')) = LOWER(?)"
            client_values.append(operating_system_filter)
        if os_build_filter:
            client_clause += " AND COALESCE(c.os_build, '') = ?"
            client_values.append(os_build_filter)
        if search:
            token = f"%{search}%"
            clauses.append(
                "(u.id LIKE ? OR COALESCE(u.title,'') LIKE ? OR u.kb_ids_json LIKE ? "
                "OR COALESCE(u.classification,'') LIKE ? OR u.products_json LIKE ?)"
            )
            values.extend([token] * 5)
        for key, value in filters.items():
            if key == "id":
                clauses.append("u.id = ?")
                values.append(_normalize_guid(value))
            elif key == "product":
                clauses.append("(u.products_json LIKE ? OR u.category_ids_json LIKE ?)")
                values.extend([f'%"{value}"%', f'%"{_normalize_guid(value)}"%'])
            elif key == "classification":
                clauses.append("(u.classification = ? OR u.category_ids_json LIKE ?)")
                values.extend([value, f'%"{_normalize_guid(value)}"%'])
            elif key == "kb_id":
                clauses.append("u.kb_ids_json LIKE ?")
                values.append(f'%"{value}"%')
            elif key in columns:
                clauses.append(f"{columns[key]} = ?")
                values.append(_sql_filter_value(key, value))
        applicability_states: tuple[str, ...] = ()
        if applicability == "needed":
            applicability_states = ACTIONABLE_UPDATE_STATES
        elif applicability == "applicable":
            applicability_states = APPLICABLE_UPDATE_STATES
        elif applicability == "installed":
            applicability_states = ("installed",)
        elif applicability == "failed":
            applicability_states = ("failed",)
        elif applicability == "not-applicable":
            applicability_states = ("not_applicable",)
        if applicability_states:
            state_placeholders = ",".join("?" for _ in applicability_states)
            clauses.append(
                "EXISTS (SELECT 1 FROM host_update_states hs "
                "JOIN clients c ON c.id = hs.host_id "
                f"WHERE hs.update_id = u.id AND {client_clause} "
                f"AND hs.state IN ({state_placeholders}))"
            )
            values.extend([*client_values, *applicability_states])
        elif applicability == "no-status":
            clauses.append(
                "EXISTS (SELECT 1 FROM clients c "
                f"WHERE {client_clause} AND NOT EXISTS ("
                "SELECT 1 FROM host_update_states hs WHERE hs.host_id = c.id "
                "AND hs.update_id = u.id AND hs.state <> 'unknown'))"
            )
            values.extend(client_values)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        sort_column = columns.get(sort, columns["arrival_date"])
        direction = "ASC" if order == "asc" else "DESC"
        with self._lock:
            computer_count = int(
                self._conn.execute(
                    f"SELECT COUNT(*) AS count FROM clients c WHERE {client_clause}",
                    client_values,
                ).fetchone()["count"]
            )
            reporting_computer_count = int(
                self._conn.execute(
                    f"""
                    SELECT COUNT(DISTINCT hs.host_id) AS count
                    FROM host_update_states hs
                    JOIN clients c ON c.id = hs.host_id
                    WHERE {client_clause} AND hs.state <> 'unknown'
                    """,
                    client_values,
                ).fetchone()["count"]
            )
            total = int(
                self._conn.execute(
                    f"SELECT COUNT(*) AS count FROM management_updates u{where}", values
                ).fetchone()["count"]
            )
            if group_id is not None and approval_state_filter:
                rows = self._conn.execute(
                    f"SELECT u.* FROM management_updates u{where} ORDER BY {sort_column} {direction}, u.revision_id ASC",
                    values,
                ).fetchall()
            else:
                rows = self._conn.execute(
                    f"SELECT u.* FROM management_updates u{where} ORDER BY {sort_column} {direction}, u.revision_id ASC LIMIT ? OFFSET ?",
                    [*values, page_size, (page - 1) * page_size],
                ).fetchall()
        items = [_management_update_payload(row) for row in rows]
        if group_id is not None:
            for item in items:
                decision = decisions.get(str(item["id"]).lower())
                state = str(decision["state"]) if decision else "not-approved"
                item["approval_state"] = state
                item["approval_group_id"] = decision.get("group_id") if decision else None
                item["approval_group_name"] = decision.get("group_name") if decision else None
                item["approval_inherited"] = bool(decision.get("inherited")) if decision else False
                item["approval_deadline_at"] = decision.get("deadline_at") if decision else None
                item["is_assigned"] = state in {"approved", "uninstall"}
            if approval_state_filter:
                expected = approval_state_filter.strip().lower()
                items = [item for item in items if str(item["approval_state"]).lower() == expected]
                total = len(items)
                items = items[(page - 1) * page_size : page * page_size]
        state_counts: dict[str, dict[str, int]] = {}
        if items:
            item_ids = [str(item["id"]) for item in items]
            placeholders = ",".join("?" for _ in item_ids)
            with self._lock:
                count_rows = self._conn.execute(
                    f"""
                    SELECT hs.update_id, hs.state, COUNT(*) AS state_count
                    FROM host_update_states hs
                    JOIN clients c ON c.id = hs.host_id
                    WHERE {client_clause} AND hs.update_id IN ({placeholders})
                    GROUP BY hs.update_id, hs.state
                    """,
                    [*client_values, *item_ids],
                ).fetchall()
            for row in count_rows:
                state_counts.setdefault(str(row["update_id"]), {})[str(row["state"])] = int(
                    row["state_count"]
                )
        for item in items:
            counts = state_counts.get(str(item["id"]), {})
            item["needed_count"] = sum(
                counts.get(state, 0) for state in ("needed", "pending_download", "pending_install")
            )
            item["failed_count"] = counts.get("failed", 0)
            item["pending_reboot_count"] = counts.get("pending_reboot", 0)
            item["installed_count"] = counts.get("installed", 0)
            item["not_applicable_count"] = counts.get("not_applicable", 0)
            item["actionable_count"] = sum(
                counts.get(state, 0) for state in ACTIONABLE_UPDATE_STATES
            )
            item["applicable_count"] = sum(
                counts.get(state, 0) for state in APPLICABLE_UPDATE_STATES
            )
            known_count = sum(count for state, count in counts.items() if state != "unknown")
            item["no_status_count"] = max(0, computer_count - known_count)
            item["installed_percent"] = (
                round(
                    100 * (item["installed_count"] + item["not_applicable_count"]) / computer_count,
                    1,
                )
                if computer_count
                else None
            )
            item["applicability_evidence"] = (
                "client-reported-windows-update-agent" if counts else "no-status"
            )
        result = _collection_envelope(
            items, page, page_size, total, search, sort, order, reported_filters
        )
        result["scope"] = {
            **group_scope,
            "computer_count": computer_count,
            "status_reporting_computer_count": reporting_computer_count,
            "operating_system": operating_system_filter,
            "os_build": os_build_filter,
            "operating_systems": operating_systems,
            "applicability": applicability,
            "evidence": "client-reported-windows-update-agent",
        }
        return result

    def _update_group_scope_locked(
        self, group_id: int | None
    ) -> tuple[str, list[Any], dict[str, Any]]:
        if group_id is None:
            return (
                "1 = 1",
                [],
                {
                    "group_id": None,
                    "group_name": "All Computers",
                    "group_builtin_key": "all-computers",
                },
            )
        group = self._conn.execute(
            "SELECT id, name, builtin_key FROM test_groups WHERE id = ?", (group_id,)
        ).fetchone()
        if group is None:
            raise KeyError("group")
        scope = {
            "group_id": int(group["id"]),
            "group_name": str(group["name"]),
            "group_builtin_key": group["builtin_key"],
        }
        if group["builtin_key"] == "all-computers":
            return "1 = 1", [], scope
        if group["builtin_key"] == "unassigned-computers":
            return (
                "NOT EXISTS (SELECT 1 FROM client_group_memberships gm "
                "JOIN test_groups scoped_group ON scoped_group.id = gm.group_id "
                "WHERE gm.client_id = c.id AND scoped_group.builtin_key IS NULL)",
                [],
                scope,
            )
        return (
            "EXISTS (SELECT 1 FROM client_group_memberships gm "
            "WHERE gm.client_id = c.id AND gm.group_id = ?)",
            [group_id],
            scope,
        )

    def get_management_update(self, identity: str) -> dict[str, Any] | None:
        normalized = identity.strip().strip("{}").lower()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM management_updates WHERE id = ? OR CAST(revision_id AS TEXT) = ?",
                (normalized, normalized),
            ).fetchone()
        return _management_update_payload(row) if row else None

    def get_sync_options(self) -> dict[str, Any]:
        with self._lock:
            categories = self._category_inventory_locked()
            return self._sync_options_locked(categories)

    def get_synchronization_filter(self) -> dict[str, Any]:
        with self._lock:
            categories = self._category_inventory_locked()
            options = self._sync_options_locked(categories)
        children: dict[str, list[str]] = {}
        for item in categories:
            for parent_id in item["parent_ids"]:
                children.setdefault(parent_id, []).append(item["id"])
        expanded = _expand_category_descendants(set(options["products"]), children)
        category_types = {item["id"]: item["type"] for item in categories}
        languages = options["languages"]
        language_lcids = (
            [] if languages == ["all"] else [_language_to_lcid(item) for item in languages]
        )
        return {
            "get_config": False,
            "category_ids": sorted(
                item
                for item in expanded
                if category_types.get(item) in {"Product", "ProductFamily"}
            ),
            "classification_ids": sorted(options["classifications"]),
            "language_lcids": sorted(language_lcids),
            "language_mode": "all" if languages == ["all"] else "selected",
            "selection_origin": options["selection_origin"],
        }

    def query_update_categories(self) -> dict[str, Any]:
        with self._lock:
            categories = self._category_inventory_locked()
            options = self._sync_options_locked(categories)
            update_rows = self._conn.execute(
                "SELECT category_ids_json FROM management_updates"
            ).fetchall()
            language_rows = self._conn.execute(
                "SELECT languages_json FROM synchronization_metadata"
            ).fetchall()
        by_id = {item["id"]: item for item in categories}
        children: dict[str, list[str]] = {}
        for item in categories:
            for parent_id in item["parent_ids"]:
                children.setdefault(parent_id, []).append(item["id"])
        explicit_products = set(options["products"])
        selected_products = _expand_category_descendants(explicit_products, children)
        selected_classifications = set(options["classifications"])
        counts = {item["id"]: 0 for item in categories}
        for row in update_rows:
            direct = set(json.loads(row["category_ids_json"] or "[]"))
            counted = set(direct)
            pending = list(direct)
            while pending:
                current = by_id.get(pending.pop())
                if current is None:
                    continue
                for parent_id in current["parent_ids"]:
                    if parent_id not in counted:
                        counted.add(parent_id)
                        pending.append(parent_id)
            for category_id in counted:
                if category_id in counts:
                    counts[category_id] += 1
        languages = {
            language
            for row in language_rows
            for language in json.loads(row["languages_json"] or "[]")
            if language
        }

        def payload(item: dict[str, Any]) -> dict[str, Any]:
            category_id = item["id"]
            explicit = category_id in (
                explicit_products
                if item["type"] in {"Product", "ProductFamily"}
                else selected_classifications
            )
            selected = category_id in (
                selected_products
                if item["type"] in {"Product", "ProductFamily"}
                else selected_classifications
            )
            return {
                **item,
                "parent_id": item["parent_ids"][0] if item["parent_ids"] else None,
                "children": sorted(children.get(category_id, [])),
                "selected": selected,
                "selected_explicitly": explicit,
                "selection_reason": "explicit" if explicit else "inherited" if selected else None,
                "update_count": counts[category_id],
            }

        return {
            "products": [
                payload(item) for item in categories if item["type"] in {"Product", "ProductFamily"}
            ],
            "classifications": [
                payload(item) for item in categories if item["type"] == "UpdateClassification"
            ],
            "companies": [payload(item) for item in categories if item["type"] == "Company"],
            "languages": sorted(languages),
            "selection_origin": options["selection_origin"],
            "count_scope": "loaded-management-projection",
            "hierarchy_semantics": {
                "parent_includes_current_and_future_descendants": True,
                "child_does_not_select_parent": True,
            },
        }

    def preview_sync_options(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            categories = self._category_inventory_locked()
            by_id = {item["id"]: item for item in categories}
            children: dict[str, list[str]] = {}
            for item in categories:
                for parent_id in item["parent_ids"]:
                    children.setdefault(parent_id, []).append(item["id"])
            products = set(payload["products"])
            classifications = set(payload["classifications"])
            missing_products = sorted(products - set(by_id))
            missing_classifications = sorted(classifications - set(by_id))
            wrong_products = sorted(
                item
                for item in products & set(by_id)
                if by_id[item]["type"] not in {"Product", "ProductFamily"}
            )
            wrong_classifications = sorted(
                item
                for item in classifications & set(by_id)
                if by_id[item]["type"] != "UpdateClassification"
            )
            blocked_reasons = [
                *(f"product-not-found:{item}" for item in missing_products),
                *(f"classification-not-found:{item}" for item in missing_classifications),
                *(f"not-a-product:{item}" for item in wrong_products),
                *(f"not-a-classification:{item}" for item in wrong_classifications),
            ]
            for language in payload["languages"]:
                if language == "all":
                    continue
                try:
                    _language_to_lcid(language)
                except ValueError:
                    blocked_reasons.append(f"language-not-supported:{language}")
            if not products:
                blocked_reasons.append("at-least-one-product-required")
            if not classifications:
                blocked_reasons.append("at-least-one-classification-required")
            expanded_products = _expand_category_descendants(products, children)
            rows = self._conn.execute("SELECT * FROM management_updates").fetchall()
            matched_rows = [
                row
                for row in rows
                if _download_eligible(row)
                and bool(set(json.loads(row["category_ids_json"] or "[]")) & expanded_products)
                and bool(set(json.loads(row["category_ids_json"] or "[]")) & classifications)
                and _language_matches(
                    json.loads(row["languages_json"] or "[]"), payload["languages"]
                )
            ]
            files = self._content_files_for_update_ids_locked(
                {str(row["id"]) for row in matched_rows}
            )
        known_bytes = sum(
            int(item["expected_bytes"]) for item in files if item["expected_bytes"] is not None
        )
        unknown_size_count = sum(1 for item in files if item["expected_bytes"] is None)
        warnings = [
            "preview covers the loaded management projection; future upstream revisions are not counted"
        ]
        delivery_mode = payload["content_store"]["mode"]
        if delivery_mode == "microsoft_update":
            warnings.append(
                "clients must be able to reach Microsoft Update and must not have the public-update connection blocked by policy"
            )
        elif delivery_mode == "on_demand_cache":
            warnings.append(
                "server storage is bounded by the relay cache limit; first requests still consume Microsoft download bandwidth"
            )
        if unknown_size_count:
            warnings.append(
                f"{unknown_size_count} content files have no authoritative size; estimated bytes exclude them"
            )
        return {
            "matched_update_count": len(matched_rows),
            "matched_revision_count": len(matched_rows),
            "matched_content_file_count": len(files),
            "estimated_download_bytes": known_bytes,
            "estimated_server_download_bytes": known_bytes if delivery_mode == "local" else 0,
            "estimated_client_download_bytes": known_bytes,
            "delivery_mode": delivery_mode,
            "cache_max_bytes": payload["content_store"].get("cache_max_bytes", 107374182400),
            "cache_retention_days": payload["content_store"].get("cache_retention_days", 30),
            "unknown_download_size_count": unknown_size_count,
            "included_products": [
                {"id": item, "name": by_id[item]["name"]}
                for item in sorted(products & set(by_id) - set(wrong_products))
            ],
            "included_product_ids_expanded": sorted(expanded_products),
            "included_classifications": [
                {"id": item, "name": by_id[item]["name"]}
                for item in sorted(classifications & set(by_id) - set(wrong_classifications))
            ],
            "languages": payload["languages"],
            "warnings": warnings,
            "blocked_reasons": blocked_reasons,
            "scope": "loaded-management-projection",
        }

    def save_sync_options(self, payload: dict[str, Any]) -> dict[str, Any]:
        preview = self.preview_sync_options(payload)
        if preview["blocked_reasons"]:
            raise ValueError(";".join(preview["blocked_reasons"]))
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO sync_options
                    (id, products_json, classifications_json, languages_json,
                     download_mode, default_update_selection, content_store_json,
                     actor, source, last_saved_at)
                VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(id) DO UPDATE SET
                    products_json = excluded.products_json,
                    classifications_json = excluded.classifications_json,
                    languages_json = excluded.languages_json,
                    download_mode = excluded.download_mode,
                    default_update_selection = excluded.default_update_selection,
                    content_store_json = excluded.content_store_json,
                    actor = excluded.actor,
                    source = excluded.source,
                    last_saved_at = CURRENT_TIMESTAMP
                """,
                (
                    json.dumps(payload["products"], sort_keys=True),
                    json.dumps(payload["classifications"], sort_keys=True),
                    json.dumps(payload["languages"], sort_keys=True),
                    payload["download_mode"],
                    payload["default_update_selection"],
                    json.dumps(payload["content_store"], sort_keys=True),
                    payload["actor"],
                    payload["source"],
                ),
            )
            categories = self._category_inventory_locked()
            result = self._sync_options_locked(categories)
        result["preview"] = preview
        return result

    def preview_download_selection(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            rows = [
                row
                for row in self._conn.execute("SELECT * FROM management_updates").fetchall()
                if _download_eligible(row)
            ]
            by_id = {str(row["id"]): row for row in rows}
            matching = {
                update_id
                for update_id, row in by_id.items()
                if _update_matches_download_filters(row, payload["filters"])
            }
            include = set(payload["include_update_ids"])
            exclude = set(payload["exclude_update_ids"])
            missing = sorted((include | exclude) - set(by_id))
            if payload["mode"] == "all_matching":
                selected = (matching | include) - exclude
                affected = matching | include | exclude
            else:
                selected = include - exclude
                affected = include | exclude
            files = self._content_files_for_update_ids_locked(selected)
            currently_selected = {
                update_id for update_id, row in by_id.items() if bool(row["download_selected"])
            }
        unknown_size_count = sum(1 for item in files if item["expected_bytes"] is None)
        warnings: list[str] = []
        declined = sorted(item for item in selected if bool(by_id[item]["is_declined"]))
        if declined:
            warnings.append(f"{len(declined)} selected updates are declined")
        no_manifest = sorted(
            item
            for item in selected
            if not any(str(file["update_id"]) == item for file in files)
            and not json.loads(by_id[item]["relationships_json"] or "{}").get("bundled_updates")
        )
        if no_manifest:
            warnings.append(
                f"{len(no_manifest)} selected updates have no loaded content-file manifest"
            )
        if unknown_size_count:
            warnings.append(
                f"{unknown_size_count} selected content files have no authoritative size"
            )
        return {
            "mode": payload["mode"],
            "matched_update_count": len(matching),
            "selected_update_count": len(selected),
            "deselected_update_count": len(exclude & set(by_id)),
            "affected_update_count": len(affected & set(by_id)),
            "newly_selected_update_count": len(selected - currently_selected),
            "newly_deselected_update_count": len((exclude & set(by_id)) & currently_selected),
            "content_file_count": len(files),
            "estimated_download_bytes": sum(
                int(item["expected_bytes"]) for item in files if item["expected_bytes"] is not None
            ),
            "unknown_download_size_count": unknown_size_count,
            "selected_update_ids": sorted(selected),
            "deselected_update_ids": sorted(exclude & set(by_id)),
            "warnings": warnings,
            "blocked_reasons": [f"update-not-found:{item}" for item in missing],
        }

    def commit_download_selection(self, payload: dict[str, Any]) -> dict[str, Any]:
        impact = self.preview_download_selection(payload)
        if impact["blocked_reasons"]:
            raise ValueError(";".join(impact["blocked_reasons"]))
        selected = set(impact["selected_update_ids"])
        deselected = set(impact["deselected_update_ids"])
        with self._lock, self._conn:
            for update_id in sorted(selected):
                self._conn.execute(
                    "UPDATE management_updates SET download_selected = 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                    (update_id,),
                )
            for update_id in sorted(deselected):
                self._conn.execute(
                    "UPDATE management_updates SET download_selected = 0, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                    (update_id,),
                )
            cursor = self._conn.execute(
                """
                INSERT INTO jobs
                    (started_at, completed_at, job_type, state, progress_current,
                     progress_total, actor, result_json, metadata_json)
                VALUES (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'download-selection',
                        'completed', ?, ?, ?, ?, ?)
                """,
                (
                    impact["affected_update_count"],
                    impact["affected_update_count"],
                    payload["actor"],
                    json.dumps(impact, sort_keys=True),
                    json.dumps(
                        {"source": payload["source"], "mode": payload["mode"]},
                        sort_keys=True,
                    ),
                ),
            )
            job_id = _last_insert_id(cursor)
        return {**impact, "job_id": job_id, "job_state": "completed"}

    def create_content_download_job(
        self,
        update_ids: list[str],
        actor: str,
        source: str,
        content_dir: str,
        allow_network_fetch: bool = False,
        max_download_bytes: int = 100 * 1024 * 1024,
        proxy_url: str | None = None,
        require_platform_signature: bool = False,
    ) -> dict[str, Any]:
        with self._lock, self._conn:
            all_rows = self._conn.execute("SELECT * FROM management_updates").fetchall()
            by_id = {str(row["id"]): row for row in all_rows if _download_eligible(row)}
            requested = (
                set(update_ids)
                if update_ids
                else {
                    update_id for update_id, row in by_id.items() if bool(row["download_selected"])
                }
            )
            missing_updates = sorted(requested - set(by_id))
            files = self._content_files_for_update_ids_locked(requested & set(by_id))
            cursor = self._conn.execute(
                """
                INSERT INTO jobs
                    (started_at, job_type, state, progress_total, actor, metadata_json)
                VALUES (CURRENT_TIMESTAMP, 'content-download', 'running', ?, ?, ?)
                """,
                (
                    len(files),
                    actor,
                    json.dumps(
                        {
                            "source": source,
                            "update_ids": sorted(requested),
                            "network_fetch": allow_network_fetch,
                            "max_download_bytes": max_download_bytes,
                            "proxy_configured": bool(proxy_url),
                            "signature_policy": (
                                "platform-required-for-signable-files"
                                if require_platform_signature
                                else "digest-only-lab"
                            ),
                        },
                        sort_keys=True,
                    ),
                ),
            )
            job_id = _last_insert_id(cursor)

        verified = 0
        missing_files = 0
        failed = 0
        fetched_files = 0
        fetched_bytes = 0
        signature_verified = 0
        signature_not_applicable = 0
        quarantined = 0
        errors: list[str] = [f"update-not-found:{item}" for item in missing_updates]
        root = Path(content_dir).resolve()
        root.mkdir(parents=True, exist_ok=True)
        for item in files:
            status = "downloaded"
            error = None
            downloaded_bytes = 0
            signature = {
                "status": "not_checked",
                "subject": None,
                "thumbprint": None,
                "checked_at": None,
                "method": "digest-only",
            }
            quarantine_path: str | None = None
            candidate: Path | None = None
            try:
                candidate = (root / str(item["staged_name"])).resolve()
                candidate.relative_to(root)
                if not candidate.is_file():
                    if allow_network_fetch and item["source_url"]:
                        downloaded = _download_content_file(
                            str(item["source_url"]),
                            candidate,
                            max_download_bytes - fetched_bytes,
                            job_id,
                            str(item["digest_algorithm"]),
                            str(item["digest_hex"]),
                            str(item["sha256_hex"]) if item["sha256_hex"] else None,
                            int(item["expected_bytes"])
                            if item["expected_bytes"] is not None
                            else None,
                            proxy_url,
                        )
                        fetched_files += 1
                        fetched_bytes += downloaded
                    else:
                        status = "missing"
                        error = (
                            "staged content file is missing and has no source URL"
                            if not item["source_url"]
                            else "staged content file is missing; network fetch was not authorized"
                        )
                        missing_files += 1
                if candidate.is_file():
                    downloaded_bytes = candidate.stat().st_size
                    expected = item["expected_bytes"]
                    if expected is not None and downloaded_bytes != int(expected):
                        raise ValueError(
                            f"size mismatch: expected {expected}, observed {downloaded_bytes}"
                        )
                    sha1 = _hash_file(candidate, "sha1")
                    if sha1 != str(item["digest_hex"]).lower():
                        raise ValueError("SHA-1 digest mismatch")
                    if (
                        item["sha256_hex"]
                        and _hash_file(candidate, "sha256") != str(item["sha256_hex"]).lower()
                    ):
                        raise ValueError("SHA-256 digest mismatch")
                    if require_platform_signature:
                        signature = _verify_platform_signature(candidate)
                        if signature["status"] == "valid":
                            signature_verified += 1
                        elif signature["status"] == "not_applicable":
                            signature_not_applicable += 1
                        else:
                            raise ValueError(
                                f"platform signature verification failed: {signature['status']}"
                            )
                    else:
                        signature["status"] = "not_required_lab"
                    verified += 1
            except (OSError, ValueError) as exc:
                error = str(exc)
                failed += 1
                status = "failed"
                if candidate is not None and candidate.is_file():
                    try:
                        quarantine_root = root / ".quarantine"
                        quarantine_root.mkdir(parents=True, exist_ok=True)
                        quarantine = quarantine_root / f"{candidate.name}.{job_id}.quarantine"
                        candidate.replace(quarantine)
                        quarantine_path = str(quarantine)
                        status = "quarantined"
                        quarantined += 1
                    except OSError as quarantine_error:
                        error = f"{error}; quarantine failed: {quarantine_error}"
            with self._lock, self._conn:
                self._conn.execute(
                    """
                    UPDATE update_content_files
                    SET status = ?, content_ready = ?, downloaded_bytes = ?,
                        error_text = ?, signature_status = ?, signature_subject = ?,
                        signature_thumbprint = ?, signature_checked_at = ?,
                        verification_method = ?, quarantine_path = ?,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = ?
                    """,
                    (
                        status,
                        int(status == "downloaded"),
                        downloaded_bytes,
                        error,
                        signature["status"],
                        signature["subject"],
                        signature["thumbprint"],
                        signature["checked_at"],
                        signature["method"],
                        quarantine_path,
                        int(item["id"]),
                    ),
                )

        with self._lock, self._conn:
            self._refresh_content_summaries_locked()
            if missing_updates or not files:
                state = "blocked"
                if not files:
                    errors.append("no-content-file-manifests-for-selected-updates")
            elif failed or missing_files:
                state = "failed"
            else:
                state = "completed"
            result = {
                "requested_update_count": len(requested),
                "content_file_count": len(files),
                "verified_file_count": verified,
                "missing_file_count": missing_files,
                "failed_file_count": failed,
                "network_fetch_performed": fetched_files > 0,
                "network_fetch_authorized": allow_network_fetch,
                "network_fetched_file_count": fetched_files,
                "network_fetched_bytes": fetched_bytes,
                "signature_policy": (
                    "platform-required-for-signable-files"
                    if require_platform_signature
                    else "digest-only-lab"
                ),
                "signature_verified_file_count": signature_verified,
                "signature_not_applicable_file_count": signature_not_applicable,
                "quarantined_file_count": quarantined,
                "errors": errors,
            }
            self._conn.execute(
                """
                UPDATE jobs
                SET state = ?, progress_current = ?, completed_at = CURRENT_TIMESTAMP,
                    result_json = ?, error_text = ?
                WHERE id = ?
                """,
                (
                    state,
                    verified + missing_files + failed,
                    json.dumps(result, sort_keys=True),
                    "; ".join(errors) if errors else None,
                    job_id,
                ),
            )
            row = self._conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
        return self._row_to_dict(row)

    def content_status(self) -> dict[str, Any]:
        with self._lock:
            updates = [
                row
                for row in self._conn.execute("SELECT * FROM management_updates").fetchall()
                if _download_eligible(row)
            ]
            files = self._conn.execute("SELECT * FROM update_content_files").fetchall()
            option_row = self._conn.execute(
                "SELECT content_store_json FROM sync_options WHERE id = 1"
            ).fetchone()
        content_store = (
            json.loads(option_row["content_store_json"] or "{}")
            if option_row is not None
            else self.get_sync_options()["content_store"]
        )
        update_states = {
            state: sum(1 for row in updates if row["download_status"] == state)
            for state in (
                "not_downloaded",
                "queued",
                "downloading",
                "downloaded",
                "failed",
                "not_applicable",
            )
        }
        file_states = {
            state: sum(1 for row in files if row["status"] == state)
            for state in (
                "not_downloaded",
                "queued",
                "downloading",
                "downloaded",
                "missing",
                "failed",
                "quarantined",
            )
        }
        result = {
            "selected_update_count": sum(1 for row in updates if bool(row["download_selected"])),
            "content_ready_update_count": sum(1 for row in updates if bool(row["content_ready"])),
            "updates": update_states,
            "files": file_states,
            "content_file_count": len(files),
            "expected_download_bytes": sum(
                int(row["expected_bytes"]) for row in files if row["expected_bytes"] is not None
            ),
            "unknown_size_file_count": sum(1 for row in files if row["expected_bytes"] is None),
            "downloaded_bytes": sum(int(row["downloaded_bytes"]) for row in files),
            "verification_required": True,
            "signature_states": {
                state: sum(1 for row in files if row["signature_status"] == state)
                for state in sorted({str(row["signature_status"]) for row in files})
            },
            "network_fetch_enabled": True,
            "network_fetch_default": False,
            "network_fetch_mode": "explicit-per-job",
            "delivery_mode": content_store.get("mode", "local"),
            "client_downloads_direct_from_microsoft": content_store.get("mode")
            == "microsoft_update",
            "on_demand_relay_enabled": content_store.get("mode") == "on_demand_cache",
            "cache_retention_days": content_store.get("cache_retention_days", 30),
            "cache_max_bytes": content_store.get("cache_max_bytes", 107374182400),
            "cache_used_bytes": sum(
                int(row["downloaded_bytes"]) for row in files if bool(row["cache_managed"])
            ),
            "cache_managed_file_count": sum(1 for row in files if bool(row["cache_managed"])),
            "network_fetch_allowed_domains": [
                "download.windowsupdate.com",
                "*.download.windowsupdate.com",
            ],
        }
        approval_summary = self.approval_summary()
        result["approved_unique_update_count"] = approval_summary["approved_unique_update_count"]
        result["approved_content_ready_update_count"] = approval_summary[
            "approved_content_ready_update_count"
        ]
        result["approved_missing_content_update_count"] = approval_summary[
            "approved_missing_content_update_count"
        ]
        return result

    def _category_inventory_locked(self) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            """
            SELECT * FROM synchronization_metadata
            WHERE category_type IN ('Company', 'ProductFamily', 'Product', 'UpdateClassification')
            ORDER BY update_id, revision_number DESC
            """
        ).fetchall()
        latest: dict[str, dict[str, Any]] = {}
        for row in rows:
            update_id = str(row["update_id"]).lower()
            if update_id not in latest:
                latest[update_id] = _category_payload(row)
        return sorted(
            latest.values(),
            key=lambda item: (
                _category_type_order(item["type"]),
                item["name"].casefold(),
                item["id"],
            ),
        )

    def _sync_options_locked(self, categories: list[dict[str, Any]]) -> dict[str, Any]:
        row = self._conn.execute("SELECT * FROM sync_options WHERE id = 1").fetchone()
        if row is not None:
            return {
                "products": json.loads(row["products_json"] or "[]"),
                "classifications": json.loads(row["classifications_json"] or "[]"),
                "languages": json.loads(row["languages_json"] or '["all"]'),
                "download_mode": row["download_mode"],
                "default_update_selection": row["default_update_selection"],
                "content_store": json.loads(row["content_store_json"] or "{}"),
                "last_saved_at": row["last_saved_at"],
                "actor": row["actor"],
                "source": row["source"],
                "selection_origin": "persisted",
                "defaults": _documented_sync_defaults(),
            }
        windows_products = [
            item["id"]
            for item in categories
            if item["type"] == "ProductFamily"
            and item["name"].strip().casefold() in {"windows", "microsoft windows"}
        ]
        default_classifications = [
            item["id"]
            for item in categories
            if item["type"] == "UpdateClassification"
            and item["name"].strip().casefold() in {"critical updates", "security updates"}
        ]
        return {
            "products": sorted(windows_products),
            "classifications": sorted(default_classifications),
            "languages": ["all"],
            "download_mode": "download_selected",
            "default_update_selection": "all",
            "content_store": {
                "mode": "local",
                "defer_downloads": False,
                "verify_digests": True,
                "cache_retention_days": 30,
                "cache_max_bytes": 107374182400,
                "cache_max_file_bytes": 21474836480,
            },
            "last_saved_at": None,
            "actor": None,
            "source": "documented-wsus-defaults",
            "selection_origin": "documented-wsus-defaults",
            "defaults": _documented_sync_defaults(),
        }

    def _content_files_for_update_ids_locked(self, update_ids: set[str]) -> list[CompatRow]:
        if not update_ids:
            return []
        update_rows = self._conn.execute(
            "SELECT id, relationships_json FROM management_updates"
        ).fetchall()
        bundles = {
            str(row["id"]): set(
                json.loads(row["relationships_json"] or "{}").get("bundled_updates", [])
            )
            for row in update_rows
        }
        closure = set(update_ids)
        pending = list(update_ids)
        while pending:
            for child_id in bundles.get(pending.pop(), set()):
                if child_id not in closure:
                    closure.add(child_id)
                    pending.append(child_id)
        rows = self._conn.execute("SELECT * FROM update_content_files ORDER BY id").fetchall()
        return [row for row in rows if str(row["update_id"]) in closure]

    def _refresh_content_summaries_locked(
        self, affected_update_ids: set[str] | None = None
    ) -> None:
        if affected_update_ids == set():
            return
        updates = self._conn.execute(
            "SELECT id, update_type, relationships_json FROM management_updates"
        ).fetchall()
        files = self._conn.execute("SELECT * FROM update_content_files").fetchall()
        files_by_update: dict[str, list[CompatRow]] = {}
        for item in files:
            files_by_update.setdefault(str(item["update_id"]), []).append(item)
        bundles = {
            str(row["id"]): set(
                json.loads(row["relationships_json"] or "{}").get("bundled_updates", [])
            )
            for row in updates
        }
        if affected_update_ids is not None:
            reverse_bundles: dict[str, set[str]] = {}
            for parent_id, child_ids in bundles.items():
                for child_id in child_ids:
                    reverse_bundles.setdefault(_normalize_guid(child_id), set()).add(parent_id)
            affected = {_normalize_guid(item) for item in affected_update_ids}
            pending_ancestors = list(affected)
            while pending_ancestors:
                for parent_id in reverse_bundles.get(pending_ancestors.pop(), set()):
                    if parent_id not in affected:
                        affected.add(parent_id)
                        pending_ancestors.append(parent_id)
            updates = [row for row in updates if str(row["id"]) in affected]
        for update in updates:
            update_id = str(update["id"])
            if not _download_eligible(update):
                self._conn.execute(
                    """
                    UPDATE management_updates SET download_selected = 0,
                        download_status = 'not_applicable', download_bytes = 0,
                        downloaded_bytes = 0, content_file_count = 0,
                        content_ready = 0, download_error = NULL
                    WHERE id = ?
                    """,
                    (update_id,),
                )
                continue
            closure = {update_id}
            pending = [update_id]
            while pending:
                for child_id in bundles.get(pending.pop(), set()):
                    if child_id not in closure:
                        closure.add(child_id)
                        pending.append(child_id)
            relevant = {
                int(item["id"]): item
                for item_id in closure
                for item in files_by_update.get(item_id, [])
            }
            file_rows = list(relevant.values())
            if file_rows and all(bool(item["content_ready"]) for item in file_rows):
                status = "downloaded"
            elif any(item["status"] in {"missing", "failed", "quarantined"} for item in file_rows):
                status = "failed"
            elif any(item["status"] == "downloading" for item in file_rows):
                status = "downloading"
            elif any(item["status"] == "queued" for item in file_rows):
                status = "queued"
            else:
                status = "not_downloaded"
            errors = sorted({str(item["error_text"]) for item in file_rows if item["error_text"]})
            self._conn.execute(
                """
                UPDATE management_updates
                SET download_status = ?, download_bytes = ?, downloaded_bytes = ?,
                    content_file_count = ?, content_ready = ?, download_error = ?,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (
                    status,
                    sum(
                        int(item["expected_bytes"] or item["downloaded_bytes"] or 0)
                        for item in file_rows
                    ),
                    sum(int(item["downloaded_bytes"]) for item in file_rows),
                    len(file_rows),
                    int(bool(file_rows) and all(bool(item["content_ready"]) for item in file_rows)),
                    "; ".join(errors) if errors else None,
                    update_id,
                ),
            )

    def metadata_validation_summary(self) -> dict[str, Any]:
        with self._lock:
            total = int(
                self._conn.execute("SELECT COUNT(*) AS count FROM management_updates").fetchone()[
                    "count"
                ]
            )
            unresolved_rows = self._conn.execute(
                "SELECT id, unresolved_references_json FROM management_updates WHERE unresolved_references_json <> '[]'"
            ).fetchall()
            warning_rows = self._conn.execute(
                "SELECT id, parser_warnings_json FROM management_updates WHERE parser_warnings_json <> '[]'"
            ).fetchall()
        unresolved_count = sum(
            len(json.loads(row["unresolved_references_json"] or "[]")) for row in unresolved_rows
        )
        warning_count = sum(
            len(json.loads(row["parser_warnings_json"] or "[]")) for row in warning_rows
        )
        return {
            "valid": warning_count == 0,
            "update_count": total,
            "updates_with_unresolved_references": len(unresolved_rows),
            "unresolved_reference_count": unresolved_count,
            "updates_with_parser_warnings": len(warning_rows),
            "parser_warning_count": warning_count,
            "validation_scope": "loaded-management-projection",
        }

    def approval_impact(self, update_ids: list[str], group_ids: list[int]) -> dict[str, Any]:
        with self._lock:
            update_placeholders = ",".join("?" for _ in update_ids)
            group_placeholders = ",".join("?" for _ in group_ids)
            update_rows = self._conn.execute(
                f"""
                SELECT id, is_superseded, content_ready, download_bytes
                FROM management_updates WHERE id IN ({update_placeholders})
                """,
                update_ids,
            ).fetchall()
            found_updates = {str(row["id"]) for row in update_rows}
            group_rows = self._conn.execute(
                f"SELECT id, name, type, builtin_key, parent_id FROM test_groups WHERE id IN ({group_placeholders})",
                group_ids,
            ).fetchall()
            found_groups = {int(row["id"]): dict(row) for row in group_rows}
            all_groups = self._conn.execute(
                "SELECT id, parent_id, builtin_key FROM test_groups"
            ).fetchall()
            children: dict[int, list[int]] = {}
            for row in all_groups:
                if row["parent_id"] is not None:
                    children.setdefault(int(row["parent_id"]), []).append(int(row["id"]))
            effective_group_ids = set(group_ids)
            pending = list(group_ids)
            while pending:
                for child_id in children.get(pending.pop(), []):
                    if child_id not in effective_group_ids:
                        effective_group_ids.add(child_id)
                        pending.append(child_id)
            selected_builtin = {
                str(row["builtin_key"]) for row in group_rows if row["builtin_key"] is not None
            }
            if "all-computers" in selected_builtin:
                host_count = int(
                    self._conn.execute("SELECT COUNT(*) AS count FROM clients").fetchone()["count"]
                )
            else:
                effective_placeholders = ",".join("?" for _ in effective_group_ids)
                member_ids = {
                    int(row["client_id"])
                    for row in self._conn.execute(
                        f"SELECT DISTINCT client_id FROM client_group_memberships WHERE group_id IN ({effective_placeholders})",
                        sorted(effective_group_ids),
                    ).fetchall()
                }
                if "unassigned-computers" in selected_builtin:
                    member_ids.update(
                        int(row["id"])
                        for row in self._conn.execute(
                            """
                            SELECT c.id FROM clients c WHERE NOT EXISTS (
                              SELECT 1 FROM client_group_memberships m
                              JOIN test_groups g ON g.id = m.group_id
                              WHERE m.client_id = c.id AND g.builtin_key IS NULL
                            )
                            """
                        ).fetchall()
                    )
                host_count = len(member_ids)
        missing_updates = sorted(set(update_ids) - found_updates)
        missing_groups = sorted(set(group_ids) - set(found_groups))
        blocked_reasons = [
            *(f"update-not-found:{item}" for item in missing_updates),
            *(f"group-not-found:{item}" for item in missing_groups),
        ]
        warnings: list[str] = []
        if host_count == 0 and not missing_groups:
            warnings.append("selected groups currently contain no hosts")
        if any(item["type"] == "dynamic" for item in found_groups.values()):
            warnings.append(
                "dynamic group membership is evaluated from currently persisted members only"
            )
        superseded_count = sum(int(bool(row["is_superseded"])) for row in update_rows)
        content_not_ready_count = sum(int(not bool(row["content_ready"])) for row in update_rows)
        estimated_download_bytes = sum(int(row["download_bytes"] or 0) for row in update_rows)
        if superseded_count:
            warnings.append(f"{superseded_count} selected updates are superseded")
        if content_not_ready_count:
            warnings.append(f"content is not ready for {content_not_ready_count} selected updates")
        return {
            "affected_update_count": len(found_updates),
            "affected_group_count": len(found_groups),
            "affected_host_count": host_count,
            "estimated_download_bytes": estimated_download_bytes,
            "superseded_update_count": superseded_count,
            "content_not_ready_update_count": content_not_ready_count,
            "devices_likely_to_require_reboot": None,
            "reboot_impact_evidence_state": "unknown",
            "warnings": warnings,
            "blocked_reasons": blocked_reasons,
            "update_ids": sorted(found_updates),
            "groups": [found_groups[item] for item in sorted(found_groups)],
        }

    def approval_promotion_plan(
        self,
        source_group_id: int,
        target_group_ids: list[int],
        update_ids: list[str],
        *,
        override_conflicts: bool,
    ) -> dict[str, Any]:
        impact = self.approval_impact(update_ids, target_group_ids)
        update_placeholders = ",".join("?" for _ in update_ids)
        target_placeholders = ",".join("?" for _ in target_group_ids)
        with self._lock:
            source_group = self._conn.execute(
                "SELECT id, name, type FROM test_groups WHERE id = ?", (source_group_id,)
            ).fetchone()
            source_rows = []
            if source_group is not None:
                source_rows = self._conn.execute(
                    f"""
                    SELECT * FROM approvals
                    WHERE (group_id = ? OR (group_id IS NULL AND target_group = ?))
                      AND update_id IN ({update_placeholders})
                    ORDER BY update_id
                    """,
                    [source_group_id, source_group["name"], *update_ids],
                ).fetchall()
            target_rows = self._conn.execute(
                f"""
                SELECT a.* FROM approvals a
                WHERE a.group_id IN ({target_placeholders})
                  AND a.update_id IN ({update_placeholders})
                ORDER BY a.group_id, a.update_id
                """,
                [*target_group_ids, *update_ids],
            ).fetchall()

        blocked_reasons = list(impact["blocked_reasons"])
        warnings = list(impact["warnings"])
        if source_group is None:
            blocked_reasons.append(f"source-group-not-found:{source_group_id}")
        elif str(source_group["type"]) != "deployment_ring":
            blocked_reasons.append(f"source-group-not-deployment-ring:{source_group_id}")
        blocked_reasons.extend(
            f"target-group-not-deployment-ring:{item['id']}"
            for item in impact["groups"]
            if item["type"] != "deployment_ring"
        )

        source_by_update = {str(row["update_id"]): row for row in source_rows}
        source_approvals: list[dict[str, Any]] = []
        for update_id in update_ids:
            row = source_by_update.get(update_id)
            reason: str | None = None
            if row is None:
                reason = "missing"
            elif str(row["state"]) != "approved":
                reason = f"state-{row['state']}"
            elif row["expires_at"] and _timestamp_is_past(str(row["expires_at"])):
                reason = "expired"
            elif bool(row["requires_second_approval"]) and not row["second_approver"]:
                reason = "pending-second-approval"
            if reason is not None:
                blocked_reasons.append(f"source-approval-not-effective:{update_id}:{reason}")
                continue
            assert row is not None
            item = self._row_to_dict(row)
            item["group_id"] = (
                int(item["group_id"]) if item.get("group_id") is not None else source_group_id
            )
            item["emergency"] = bool(item["emergency"])
            item["requires_second_approval"] = bool(item["requires_second_approval"])
            source_approvals.append(item)
            if item["deadline_at"] and _timestamp_is_past(str(item["deadline_at"])):
                warnings.append(f"source approval deadline is already past:{update_id}")
            if item["requires_second_approval"]:
                warnings.append(
                    f"promoted approval requires a new independent second approval:{update_id}"
                )

        conflicts: list[dict[str, Any]] = []
        for row in target_rows:
            if str(row["state"]) == "approved":
                continue
            conflicts.append(
                {
                    "approval_id": int(row["id"]),
                    "update_id": row["update_id"],
                    "group_id": int(row["group_id"]),
                    "target_group": row["target_group"],
                    "existing_state": row["state"],
                }
            )
        if conflicts and not override_conflicts:
            blocked_reasons.extend(
                f"target-approval-conflict:{item['update_id']}:{item['group_id']}:{item['existing_state']}"
                for item in conflicts
            )
        elif conflicts:
            warnings.append(
                f"explicit override will replace {len(conflicts)} conflicting target approvals"
            )

        return {
            **impact,
            "source_group": dict(source_group) if source_group is not None else None,
            "source_approvals": source_approvals,
            "source_effective_approval_count": len(source_approvals),
            "approval_operation_count": len(source_approvals) * len(impact["groups"]),
            "conflicting_approval_count": len(conflicts),
            "conflicts": conflicts,
            "override_conflicts": override_conflicts,
            "warnings": sorted(set(warnings)),
            "blocked_reasons": sorted(set(blocked_reasons)),
        }

    def approval_undo_plan(self, approval_id: int) -> dict[str, Any]:
        with self._lock:
            approval = self._conn.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
            history = self._conn.execute(
                """
                SELECT * FROM approval_history
                WHERE approval_id = ? AND source <> 'second-approval'
                ORDER BY id DESC LIMIT 1
                """,
                (approval_id,),
            ).fetchone()
        blocked_reasons: list[str] = []
        if approval is None:
            blocked_reasons.append("approval-not-found")
        if history is None:
            blocked_reasons.append("approval-history-not-found")
        if approval is None or history is None:
            return {
                "approval_id": approval_id,
                "history_id": int(history["id"]) if history is not None else None,
                "before": self._row_to_dict(approval) if approval is not None else None,
                "after": None,
                "blocked_reasons": blocked_reasons,
                "warnings": [],
            }

        current = self._row_to_dict(approval)
        current["emergency"] = bool(current["emergency"])
        current["requires_second_approval"] = bool(current["requires_second_approval"])
        current_policy = _approval_policy_from_row(current)
        try:
            recorded_policy = json.loads(history["policy_json"] or "null")
        except (TypeError, ValueError):
            recorded_policy = None
        if str(current["state"]) != str(history["new_state"]):
            blocked_reasons.append("approval-state-does-not-match-latest-history")
        if recorded_policy != current_policy:
            blocked_reasons.append("approval-policy-does-not-match-latest-history")

        previous_state = history["previous_state"]
        previous_policy: dict[str, Any] | None = None
        if history["previous_policy_json"]:
            try:
                loaded = json.loads(history["previous_policy_json"])
                if isinstance(loaded, dict):
                    previous_policy = loaded
            except (TypeError, ValueError):
                previous_policy = None
        if previous_state is not None and previous_policy is None:
            blocked_reasons.append("previous-policy-unavailable")
        target_state = str(previous_state) if previous_state is not None else "not-approved"
        target_policy = previous_policy or {
            "justification": None,
            "deadline_at": None,
            "expires_at": None,
            "maintenance_window": None,
            "reboot_policy": "respect_client_policy",
            "emergency": False,
            "requires_second_approval": False,
            "template_name": None,
        }
        return {
            "approval_id": approval_id,
            "history_id": int(history["id"]),
            "before": {"state": current["state"], "policy": current_policy},
            "after": {"state": target_state, "policy": target_policy},
            "initial_approval_becomes_not_approved": previous_state is None,
            "blocked_reasons": sorted(set(blocked_reasons)),
            "warnings": [],
        }

    def create_approval_template(self, payload: dict[str, Any], actor: str) -> dict[str, Any]:
        with self._lock, self._conn:
            try:
                cur = self._conn.execute(
                    """
                    INSERT INTO approval_templates
                        (name, description, deadline_offset_days, expiry_offset_days,
                         maintenance_window, reboot_policy, emergency,
                         requires_second_approval, created_by, updated_by)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        payload["name"],
                        payload["description"],
                        payload.get("deadline_offset_days"),
                        payload.get("expiry_offset_days"),
                        payload.get("maintenance_window"),
                        payload["reboot_policy"],
                        int(payload["emergency"]),
                        int(payload["requires_second_approval"]),
                        actor,
                        actor,
                    ),
                )
            except INTEGRITY_ERRORS as exc:
                raise ValueError("approval template name already exists") from exc
            row = self._conn.execute(
                "SELECT * FROM approval_templates WHERE id = ?", (_last_insert_id(cur),)
            ).fetchone()
        assert row is not None
        return _approval_template_payload(self._row_to_dict(row))

    def get_approval_template(self, template_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM approval_templates WHERE id = ?", (template_id,)
            ).fetchone()
        return _approval_template_payload(self._row_to_dict(row)) if row is not None else None

    def get_approval_template_by_name(self, name: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM approval_templates WHERE name = ?", (name,)
            ).fetchone()
        return _approval_template_payload(self._row_to_dict(row)) if row is not None else None

    def query_approval_templates(
        self,
        page: int,
        page_size: int,
        search: str,
        sort: str,
        order: str,
        filters: dict[str, str],
    ) -> dict[str, Any]:
        return self._query_simple_collection(
            "approval_templates",
            page,
            page_size,
            search,
            sort,
            order,
            filters,
            search_columns={"name", "description", "maintenance_window", "reboot_policy"},
            filter_columns={"id", "name", "reboot_policy", "emergency", "requires_second_approval"},
            sort_columns={
                "id",
                "name",
                "created_at",
                "updated_at",
                "deadline_offset_days",
                "expiry_offset_days",
                "reboot_policy",
            },
            default_sort="name",
            payload=lambda row: _approval_template_payload(self._row_to_dict(row)),
        )

    def update_approval_template(
        self, template_id: int, changes: dict[str, Any], actor: str
    ) -> dict[str, Any] | None:
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT * FROM approval_templates WHERE id = ?", (template_id,)
            ).fetchone()
            if row is None:
                return None
            existing = self._row_to_dict(row)
            values = {
                key: changes.get(key, existing[key])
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
            try:
                self._conn.execute(
                    """
                    UPDATE approval_templates SET name = ?, description = ?,
                        deadline_offset_days = ?, expiry_offset_days = ?,
                        maintenance_window = ?, reboot_policy = ?, emergency = ?,
                        requires_second_approval = ?, updated_by = ?,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = ?
                    """,
                    (
                        values["name"],
                        values["description"],
                        values["deadline_offset_days"],
                        values["expiry_offset_days"],
                        values["maintenance_window"],
                        values["reboot_policy"],
                        int(values["emergency"]),
                        int(values["requires_second_approval"]),
                        actor,
                        template_id,
                    ),
                )
            except INTEGRITY_ERRORS as exc:
                raise ValueError("approval template name already exists") from exc
            updated = self._conn.execute(
                "SELECT * FROM approval_templates WHERE id = ?", (template_id,)
            ).fetchone()
        assert updated is not None
        return _approval_template_payload(self._row_to_dict(updated))

    def delete_approval_template(self, template_id: int) -> bool:
        with self._lock, self._conn:
            return (
                self._conn.execute(
                    "DELETE FROM approval_templates WHERE id = ?", (template_id,)
                ).rowcount
                > 0
            )

    def query_management_approvals(
        self,
        page: int,
        page_size: int,
        search: str,
        sort: str,
        order: str,
        filters: dict[str, str],
    ) -> dict[str, Any]:
        columns = {
            "id": "a.id",
            "update_id": "a.update_id",
            "group_id": "a.group_id",
            "target_group": "a.target_group",
            "state": "a.state",
            "actor": "a.actor",
            "source": "a.source",
            "deadline_at": "a.deadline_at",
            "expires_at": "a.expires_at",
            "reboot_policy": "a.reboot_policy",
            "emergency": "a.emergency",
            "requires_second_approval": "a.requires_second_approval",
            "second_approver": "a.second_approver",
            "created_at": "a.created_at",
            "updated_at": "a.updated_at",
        }
        clauses: list[str] = [
            "NOT (a.state = 'not-approved' AND a.source = 'autonomous-selection-policy')"
        ]
        values: list[Any] = []
        if search:
            token = f"%{search}%"
            clauses.append(
                "(a.update_id LIKE ? OR a.target_group LIKE ? OR a.actor LIKE ? OR a.source LIKE ?)"
            )
            values.extend([token] * 4)
        for key, value in filters.items():
            if key in columns:
                clauses.append(f"{columns[key]} = ?")
                values.append(_sql_filter_value(key, value))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        sort_column = columns.get(sort, columns["updated_at"])
        direction = "ASC" if order == "asc" else "DESC"
        with self._lock:
            total = int(
                self._conn.execute(
                    f"SELECT COUNT(*) AS count FROM approvals a{where}", values
                ).fetchone()["count"]
            )
            rows = self._conn.execute(
                f"SELECT a.* FROM approvals a{where} ORDER BY {sort_column} {direction}, a.id ASC LIMIT ? OFFSET ?",
                [*values, page_size, (page - 1) * page_size],
            ).fetchall()
        items = [self._row_to_dict(row) for row in rows]
        for item in items:
            item["group_id"] = int(item["group_id"]) if item.get("group_id") is not None else None
            item["emergency"] = bool(item["emergency"])
            item["requires_second_approval"] = bool(item["requires_second_approval"])
        return _collection_envelope(items, page, page_size, total, search, sort, order, filters)

    def approval_summary(self) -> dict[str, Any]:
        """Return approval assignment counts without conflating updates and groups."""
        with self._lock:
            state_rows = self._conn.execute(
                """
                SELECT state, COUNT(*) AS count FROM approvals
                WHERE NOT (state = 'not-approved' AND source = 'autonomous-selection-policy')
                GROUP BY state
                """
            ).fetchall()
            totals = self._conn.execute(
                """
                SELECT
                    COUNT(CASE WHEN state IN ('approved', 'uninstall') THEN 1 END)
                        AS assignment_count,
                    COUNT(DISTINCT CASE WHEN state IN ('approved', 'uninstall') THEN update_id END)
                        AS unique_update_count,
                    COUNT(DISTINCT CASE WHEN state IN ('approved', 'uninstall') THEN group_id END)
                        AS targeted_group_count,
                    COUNT(*) AS decision_record_count,
                    COUNT(DISTINCT CASE WHEN state = 'approved' THEN update_id END)
                        AS approved_unique_update_count
                FROM approvals
                WHERE NOT (state = 'not-approved' AND source = 'autonomous-selection-policy')
                """
            ).fetchone()
            approved_content = self._conn.execute(
                """
                SELECT
                    COUNT(DISTINCT CASE WHEN u.content_ready = 1 THEN a.update_id END)
                        AS ready_count,
                    COUNT(DISTINCT CASE WHEN COALESCE(u.content_ready, 0) = 0 THEN a.update_id END)
                        AS missing_count
                FROM approvals a
                LEFT JOIN management_updates u ON u.id = a.update_id
                WHERE a.state = 'approved'
                """
            ).fetchone()
        return {
            "approval_assignment_count": int(totals["assignment_count"]),
            "decision_record_count": int(totals["decision_record_count"]),
            "unique_update_count": int(totals["unique_update_count"]),
            "targeted_group_count": int(totals["targeted_group_count"]),
            "approved_unique_update_count": int(totals["approved_unique_update_count"]),
            "approved_content_ready_update_count": int(approved_content["ready_count"]),
            "approved_missing_content_update_count": int(approved_content["missing_count"]),
            "states": {str(row["state"]): int(row["count"]) for row in state_rows},
            "scope_model": "update-by-computer-group",
            "host_approvals_are_group_derived": True,
        }

    def approved_content_updates(self) -> list[dict[str, Any]]:
        """Return one content lifecycle row per uniquely approved update."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT u.*,
                       COUNT(a.id) AS approval_assignment_count,
                       COUNT(DISTINCT a.group_id) AS target_group_count
                FROM approvals a
                JOIN management_updates u ON u.id = a.update_id
                WHERE a.state = 'approved'
                GROUP BY u.id
                ORDER BY u.content_ready ASC, u.download_status ASC,
                         COALESCE(u.title, u.id) ASC
                """
            ).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            item = _management_update_payload(row)
            item["approval_assignment_count"] = int(row["approval_assignment_count"])
            item["target_group_count"] = int(row["target_group_count"])
            items.append(item)
        return items

    def get_approval(self, approval_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
        if row is None:
            return None
        item = self._row_to_dict(row)
        item["group_id"] = int(item["group_id"]) if item.get("group_id") is not None else None
        item["emergency"] = bool(item["emergency"])
        item["requires_second_approval"] = bool(item["requires_second_approval"])
        return item

    def approval_conflicts(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT a.*, u.action, u.is_assigned, u.is_declined,
                       g.id AS resolved_group_id
                FROM approvals a
                LEFT JOIN management_updates u ON u.id = a.update_id
                LEFT JOIN test_groups g
                  ON g.id = a.group_id OR (a.group_id IS NULL AND g.name = a.target_group)
                WHERE NOT (
                    a.state = 'not-approved'
                    AND a.source = 'autonomous-selection-policy'
                )
                ORDER BY a.id
                """
            ).fetchall()
        conflicts: list[dict[str, Any]] = []
        for row in rows:
            reasons: list[str] = []
            if row["expires_at"] and _timestamp_is_past(str(row["expires_at"])):
                reasons.append("approval-expired")
            if (
                row["state"] == "approved"
                and bool(row["requires_second_approval"])
                and not row["second_approver"]
            ):
                reasons.append("pending-second-approval")
            if row["action"] is None:
                reasons.append("update-not-in-current-catalog")
            elif row["state"] in {"declined", "not-approved"} and bool(row["is_assigned"]):
                reasons.append("approval-ledger-differs-from-loaded-assigned-catalog")
            elif row["state"] == "approved" and (
                bool(row["is_declined"]) or row["action"] == "Block"
            ):
                reasons.append("approval-ledger-differs-from-loaded-blocked-catalog")
            if row["resolved_group_id"] is None:
                reasons.append("target-group-not-in-management-groups")
            if reasons:
                conflicts.append(
                    {
                        "approval_id": int(row["id"]),
                        "update_id": row["update_id"],
                        "group_id": row["group_id"],
                        "target_group": row["target_group"],
                        "approval_state": row["state"],
                        "loaded_action": row["action"],
                        "reasons": reasons,
                        "requires_restart_or_configuration_reconciliation": True,
                    }
                )
        return conflicts

    def record_host_update_state(
        self,
        host_id: int,
        update_id: str,
        state: str,
        source: str,
        evidence_state: str,
        evidence_reference: str | None,
        observed_at: str | None,
        actor: str,
    ) -> dict[str, Any]:
        if state not in HOST_UPDATE_STATES:
            raise ValueError("unsupported host-update state")
        update_id = update_id.lower()
        with self._lock, self._conn:
            if (
                self._conn.execute("SELECT 1 FROM clients WHERE id = ?", (host_id,)).fetchone()
                is None
            ):
                raise KeyError("host")
            if (
                self._conn.execute(
                    "SELECT 1 FROM management_updates WHERE id = ?", (update_id,)
                ).fetchone()
                is None
            ):
                raise KeyError("update")
            self._conn.execute(
                """
                INSERT INTO host_update_states
                    (host_id, update_id, state, source, evidence_state,
                     evidence_reference, observed_at, actor, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, COALESCE(?, CURRENT_TIMESTAMP), ?, CURRENT_TIMESTAMP)
                ON CONFLICT(host_id, update_id) DO UPDATE SET
                    state = excluded.state,
                    source = excluded.source,
                    evidence_state = excluded.evidence_state,
                    evidence_reference = excluded.evidence_reference,
                    observed_at = excluded.observed_at,
                    actor = excluded.actor,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (
                    host_id,
                    update_id,
                    state,
                    source,
                    evidence_state,
                    evidence_reference,
                    observed_at,
                    actor,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM host_update_states WHERE host_id = ? AND update_id = ?",
                (host_id, update_id),
            ).fetchone()
        return self._row_to_dict(row)

    def record_client_reported_update_states(
        self,
        client_address: str,
        observations: list[dict[str, object]],
    ) -> int:
        """Translate WUA ReportEventBatch observations into the compliance ledger."""
        recorded = 0
        reboot_required = False
        with self._lock, self._conn:
            host = self._conn.execute(
                "SELECT id FROM clients WHERE client_address = ?", (client_address,)
            ).fetchone()
            if host is None:
                return 0
            host_id = int(host["id"])
            for observation in observations:
                update_id = str(observation.get("update_id", "")).strip().lower()
                state = str(observation.get("state", "")).strip().lower()
                if not update_id or state not in HOST_UPDATE_STATES:
                    continue
                if (
                    self._conn.execute(
                        "SELECT 1 FROM management_updates WHERE id = ?", (update_id,)
                    ).fetchone()
                    is None
                ):
                    continue
                evidence = str(observation.get("evidence", "ReportEventBatch"))[:512]
                observed_at_value = observation.get("observed_at")
                observed_at = str(observed_at_value).strip() if observed_at_value else None
                self._conn.execute(
                    """
                    INSERT INTO host_update_states
                        (host_id, update_id, state, source, evidence_state,
                         evidence_reference, observed_at, actor, updated_at)
                    VALUES (?, ?, ?, 'Windows Update Agent', 'client-reported', ?,
                            COALESCE(?, CURRENT_TIMESTAMP), 'ReportEventBatch', CURRENT_TIMESTAMP)
                    ON CONFLICT(host_id, update_id) DO UPDATE SET
                        state = excluded.state,
                        source = excluded.source,
                        evidence_state = excluded.evidence_state,
                        evidence_reference = excluded.evidence_reference,
                        observed_at = excluded.observed_at,
                        actor = excluded.actor,
                        updated_at = CURRENT_TIMESTAMP
                    """,
                    (host_id, update_id, state, evidence, observed_at),
                )
                recorded += 1
                reboot_required = reboot_required or state == "pending_reboot"
            self._conn.execute(
                """
                UPDATE clients
                SET last_scan_at = CURRENT_TIMESTAMP,
                    scan_status = 'reported-status',
                    reboot_required = CASE WHEN ? THEN 1 ELSE reboot_required END,
                    evidence_state = 'client-reported'
                WHERE id = ?
                """,
                (int(reboot_required), host_id),
            )
        return recorded

    def query_host_update_states(
        self,
        host_id: int,
        page: int,
        page_size: int,
        search: str,
        sort: str,
        order: str,
        filters: dict[str, str],
    ) -> dict[str, Any] | None:
        with self._lock:
            if (
                self._conn.execute("SELECT 1 FROM clients WHERE id = ?", (host_id,)).fetchone()
                is None
            ):
                return None
        return self._query_applicability(
            "host", host_id, page, page_size, search, sort, order, filters
        )

    def query_update_applicability(
        self,
        update_id: str,
        page: int,
        page_size: int,
        search: str,
        sort: str,
        order: str,
        filters: dict[str, str],
    ) -> dict[str, Any] | None:
        normalized = update_id.strip().strip("{}").lower()
        update = self.get_management_update(normalized)
        if update is None:
            return None
        return self._query_applicability(
            "update", normalized, page, page_size, search, sort, order, filters
        )

    def _query_applicability(
        self,
        mode: str,
        identity: int | str,
        page: int,
        page_size: int,
        search: str,
        sort: str,
        order: str,
        filters: dict[str, str],
    ) -> dict[str, Any]:
        clauses: list[str] = []
        values: list[Any] = []
        if mode == "host":
            from_sql = (
                "management_updates u LEFT JOIN host_update_states s "
                "ON s.update_id = u.id AND s.host_id = ?"
            )
            values.append(identity)
            search_columns = ["u.id", "u.title", "u.kb_ids_json"]
            filter_columns = {
                "state": "COALESCE(s.state, 'unknown')",
                "classification": "u.classification",
                "severity": "u.severity",
            }
            sort_columns = {
                "id": "u.id",
                "title": "u.title",
                "state": "COALESCE(s.state, 'unknown')",
                "arrival_date": "u.arrival_date",
            }
            select_sql = (
                "SELECT u.id AS update_id, u.revision_id, u.title, u.kb_ids_json, "
                "COALESCE(s.state, 'unknown') AS state, "
                "COALESCE(s.source, 'no-observation') AS source, "
                "COALESCE(s.evidence_state, 'unknown') AS evidence_state, "
                "s.evidence_reference, s.observed_at"
            )
        else:
            from_sql = (
                "clients c LEFT JOIN host_update_states s ON s.host_id = c.id AND s.update_id = ?"
            )
            values.append(identity)
            search_columns = ["c.display_name", "c.reported_hostname", "c.fqdn", "c.ip_address"]
            filter_columns = {
                "state": "COALESCE(s.state, 'unknown')",
                "scan_status": "c.scan_status",
                "group_id": "group_id",
            }
            sort_columns = {
                "id": "c.id",
                "display_name": "c.display_name",
                "state": "COALESCE(s.state, 'unknown')",
                "last_contacted_at": "c.last_seen_at",
            }
            select_sql = (
                "SELECT c.id AS host_id, c.display_name, c.reported_hostname, c.fqdn, "
                "c.ip_address, c.last_seen_at AS last_contacted_at, "
                "COALESCE(s.state, 'unknown') AS state, "
                "COALESCE(s.source, 'no-observation') AS source, "
                "COALESCE(s.evidence_state, 'unknown') AS evidence_state, "
                "s.evidence_reference, s.observed_at"
            )
        if search:
            token = f"%{search}%"
            clauses.append(
                "("
                + " OR ".join(f"COALESCE({column},'') LIKE ?" for column in search_columns)
                + ")"
            )
            values.extend([token] * len(search_columns))
        for key, value in filters.items():
            if mode == "update" and key == "group_id":
                with self._lock:
                    group_clause, group_values, _ = self._update_group_scope_locked(int(value))
                clauses.append(group_clause)
                values.extend(group_values)
            elif key in filter_columns:
                clauses.append(f"{filter_columns[key]} = ?")
                values.append(_sql_filter_value(key, value))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        sort_column = sort_columns.get(sort, sort_columns["state"])
        direction = "ASC" if order == "asc" else "DESC"
        with self._lock:
            total = int(
                self._conn.execute(
                    f"SELECT COUNT(*) AS count FROM {from_sql}{where}", values
                ).fetchone()["count"]
            )
            rows = self._conn.execute(
                f"{select_sql} FROM {from_sql}{where} ORDER BY {sort_column} {direction} LIMIT ? OFFSET ?",
                [*values, page_size, (page - 1) * page_size],
            ).fetchall()
        items = [self._row_to_dict(row) for row in rows]
        for item in items:
            if "kb_ids_json" in item:
                item["kb_ids"] = json.loads(item.pop("kb_ids_json"))
        return _collection_envelope(items, page, page_size, total, search, sort, order, filters)

    def compliance_summary(
        self, scope_type: str = "global", scope_id: str | None = None
    ) -> dict[str, Any]:
        if scope_type not in {"global", "group", "host", "update", "classification"}:
            raise ValueError("unsupported compliance scope")
        if scope_type == "global" and scope_id:
            raise ValueError("global compliance scope must not have an identifier")
        if scope_type != "global" and not scope_id:
            raise ValueError("compliance scope identifier is required")

        host_from = "clients c"
        host_where = ""
        host_values: list[Any] = []
        update_where = ""
        update_values: list[Any] = []
        state_clauses: list[str] = []
        state_values: list[Any] = []
        scope: dict[str, Any] = {"type": scope_type, "id": scope_id}
        with self._lock:
            if scope_type == "group":
                assert scope_id is not None
                group_id = int(scope_id)
                group = self._conn.execute(
                    "SELECT id, name, type FROM test_groups WHERE id = ?", (group_id,)
                ).fetchone()
                if group is None:
                    raise KeyError("group")
                host_from += " JOIN client_group_memberships gm ON gm.client_id = c.id"
                host_where = " WHERE gm.group_id = ?"
                host_values.append(group_id)
                state_clauses.append(
                    "EXISTS (SELECT 1 FROM client_group_memberships gm "
                    "WHERE gm.client_id = c.id AND gm.group_id = ?)"
                )
                state_values.append(group_id)
                scope.update({"name": group["name"], "group_type": group["type"]})
            elif scope_type == "host":
                assert scope_id is not None
                host_id = int(scope_id)
                host = self._conn.execute(
                    "SELECT id, display_name, reported_hostname FROM clients WHERE id = ?",
                    (host_id,),
                ).fetchone()
                if host is None:
                    raise KeyError("host")
                host_where = " WHERE c.id = ?"
                host_values.append(host_id)
                state_clauses.append("c.id = ?")
                state_values.append(host_id)
                scope.update(
                    {"name": host["display_name"] or host["reported_hostname"] or str(host_id)}
                )
            elif scope_type == "update":
                assert scope_id is not None
                normalized = scope_id.strip().strip("{}").lower()
                update = self._conn.execute(
                    "SELECT id, title FROM management_updates WHERE id = ?", (normalized,)
                ).fetchone()
                if update is None:
                    raise KeyError("update")
                scope_id = normalized
                scope["id"] = normalized
                scope["name"] = update["title"] or normalized
                update_where = " WHERE u.id = ?"
                update_values.append(normalized)
                state_clauses.append("u.id = ?")
                state_values.append(normalized)
            elif scope_type == "classification":
                assert scope_id is not None
                update_where = " WHERE COALESCE(u.classification, '') = ?"
                update_values.append(scope_id)
                state_clauses.append("COALESCE(u.classification, '') = ?")
                state_values.append(scope_id)
                scope["name"] = scope_id

            host_count = int(
                self._conn.execute(
                    f"SELECT COUNT(DISTINCT c.id) AS count FROM {host_from}{host_where}",
                    host_values,
                ).fetchone()["count"]
            )
            update_count = int(
                self._conn.execute(
                    f"SELECT COUNT(*) AS count FROM management_updates u{update_where}",
                    update_values,
                ).fetchone()["count"]
            )
            state_where = " WHERE " + " AND ".join(state_clauses) if state_clauses else ""
            state_from = (
                "host_update_states s JOIN clients c ON c.id = s.host_id "
                "JOIN management_updates u ON u.id = s.update_id"
            )
            rows = self._conn.execute(
                f"SELECT s.state, COUNT(*) AS count FROM {state_from}{state_where} "
                "GROUP BY s.state",
                state_values,
            ).fetchall()
            evidence_rows = self._conn.execute(
                f"SELECT s.source, s.evidence_state, COUNT(*) AS count FROM {state_from}"
                f"{state_where} GROUP BY s.source, s.evidence_state "
                "ORDER BY count DESC, s.source, s.evidence_state",
                state_values,
            ).fetchall()
            observed = self._conn.execute(
                f"SELECT MAX(s.observed_at) AS observed_at FROM {state_from}{state_where}",
                state_values,
            ).fetchone()
        counts = {state: 0 for state in HOST_UPDATE_STATES}
        known_total = 0
        for row in rows:
            state = str(row["state"])
            count = int(row["count"])
            if state in counts:
                counts[state] += count
                known_total += count
        total_pairs = host_count * update_count
        counts["unknown"] += max(0, total_pairs - known_total)
        return {
            "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "scope": scope,
            "host_count": host_count,
            "update_count": update_count,
            "host_update_pair_count": total_pairs,
            "states": counts,
            "known_evidence_count": known_total,
            "source_max_observed_at": observed["observed_at"] if observed else None,
            "evidence_sources": [
                {
                    "source": row["source"],
                    "evidence_state": row["evidence_state"],
                    "count": int(row["count"]),
                }
                for row in evidence_rows
            ],
            "evidence_state": "mixed-observed-and-unknown"
            if known_total
            else "no-applicability-evidence",
        }

    def create_compliance_snapshot(
        self,
        scope_type: str,
        scope_id: str | None,
        actor: str,
        source: str,
    ) -> dict[str, Any]:
        summary = self.compliance_summary(scope_type, scope_id)
        canonical = json.dumps(summary, sort_keys=True, separators=(",", ":")).encode("utf-8")
        scope = summary["scope"]
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                INSERT INTO compliance_snapshots
                    (scope_type, scope_id, host_count, update_count, host_update_pair_count,
                     known_evidence_count, states_json, evidence_sources_json, evidence_state,
                     source_max_observed_at, actor, source, payload_sha256)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scope["type"],
                    scope["id"],
                    summary["host_count"],
                    summary["update_count"],
                    summary["host_update_pair_count"],
                    summary["known_evidence_count"],
                    json.dumps(summary["states"], sort_keys=True),
                    json.dumps(summary["evidence_sources"], sort_keys=True),
                    summary["evidence_state"],
                    summary["source_max_observed_at"],
                    actor,
                    source,
                    hashlib.sha256(canonical).hexdigest(),
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM compliance_snapshots WHERE id = ?", (_last_insert_id(cur),)
            ).fetchone()
        assert row is not None
        result = self._row_to_dict(row)
        result["scope"] = scope
        return result

    def get_compliance_snapshot(self, snapshot_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM compliance_snapshots WHERE id = ?", (snapshot_id,)
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def query_compliance_snapshots(
        self,
        page: int,
        page_size: int,
        search: str,
        sort: str,
        order: str,
        filters: dict[str, str],
    ) -> dict[str, Any]:
        return self._query_simple_collection(
            "compliance_snapshots",
            page,
            page_size,
            search,
            sort,
            order,
            filters,
            search_columns={"scope_type", "scope_id", "actor", "source", "evidence_state"},
            filter_columns={"scope_type", "scope_id", "actor", "source", "evidence_state"},
            sort_columns={
                "id",
                "created_at",
                "scope_type",
                "scope_id",
                "host_count",
                "update_count",
                "host_update_pair_count",
                "known_evidence_count",
            },
            default_sort="created_at",
            payload=self._row_to_dict,
        )

    def begin_report_export(
        self,
        *,
        report_type: str,
        report_format: str,
        scope_type: str,
        scope_id: str | None,
        snapshot_id: int,
        actor: str,
        title: str | None,
        filters: dict[str, Any],
        schedule_id: int | None = None,
    ) -> dict[str, Any]:
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                INSERT INTO report_exports
                    (report_type, format, state, scope_type, scope_id, snapshot_id,
                     actor, title, filters_json, schedule_id)
                VALUES (?, ?, 'generating', ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report_type,
                    report_format,
                    scope_type,
                    scope_id,
                    snapshot_id,
                    actor,
                    title,
                    json.dumps(filters, sort_keys=True),
                    schedule_id,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM report_exports WHERE id = ?", (_last_insert_id(cur),)
            ).fetchone()
        assert row is not None
        return self._row_to_dict(row)

    def finish_report_export(
        self,
        export_id: int,
        *,
        state: str,
        file_name: str | None = None,
        file_path: str | None = None,
        content_type: str | None = None,
        byte_count: int | None = None,
        sha256: str | None = None,
        error_text: str | None = None,
    ) -> dict[str, Any]:
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE report_exports
                SET state = ?, completed_at = CURRENT_TIMESTAMP, file_name = ?, file_path = ?,
                    content_type = ?, byte_count = ?, sha256 = ?, error_text = ?
                WHERE id = ?
                """,
                (
                    state,
                    file_name,
                    file_path,
                    content_type,
                    byte_count,
                    sha256,
                    error_text,
                    export_id,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM report_exports WHERE id = ?", (export_id,)
            ).fetchone()
        if row is None:
            raise KeyError(export_id)
        return self._row_to_dict(row)

    def get_report_export(self, export_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM report_exports WHERE id = ?", (export_id,)
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def query_report_exports(
        self,
        page: int,
        page_size: int,
        search: str,
        sort: str,
        order: str,
        filters: dict[str, str],
    ) -> dict[str, Any]:
        return self._query_simple_collection(
            "report_exports",
            page,
            page_size,
            search,
            sort,
            order,
            filters,
            search_columns={"report_type", "format", "state", "actor", "title", "scope_id"},
            filter_columns={
                "report_type",
                "format",
                "state",
                "scope_type",
                "scope_id",
                "actor",
                "schedule_id",
            },
            sort_columns={
                "id",
                "created_at",
                "completed_at",
                "report_type",
                "format",
                "state",
                "scope_type",
                "byte_count",
                "schedule_id",
            },
            default_sort="created_at",
            payload=self._row_to_dict,
        )

    def compliance_trends(
        self,
        scope_type: str,
        scope_id: str | None,
        *,
        since: str | None,
        limit: int,
    ) -> dict[str, Any]:
        where = ["scope_type = ?"]
        values: list[Any] = [scope_type]
        if scope_id is None:
            where.append("scope_id IS NULL")
        else:
            where.append("scope_id = ?")
            values.append(scope_id)
        if since:
            where.append("created_at >= ?")
            values.append(since)
        values.append(limit)
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM compliance_snapshots WHERE "
                + " AND ".join(where)
                + " ORDER BY created_at DESC, id DESC LIMIT ?",
                values,
            ).fetchall()
        points = [self._row_to_dict(row) for row in reversed(rows)]
        previous: dict[str, int] | None = None
        for point in points:
            states = {key: int(value) for key, value in point["states"].items()}
            point["states"] = states
            point["state_deltas"] = (
                {key: states.get(key, 0) - previous.get(key, 0) for key in HOST_UPDATE_STATES}
                if previous is not None
                else None
            )
            previous = states
        return {
            "scope": {"type": scope_type, "id": scope_id},
            "since": since,
            "point_count": len(points),
            "points": points,
            "evidence_state": "immutable-compliance-snapshots",
        }

    def create_report_schedule(
        self,
        *,
        name: str,
        enabled: bool,
        report_type: str,
        formats: list[str],
        scope_type: str,
        scope_id: str | None,
        title: str | None,
        interval_minutes: int,
        next_run_at: str,
        retention_count: int,
        actor: str,
    ) -> dict[str, Any]:
        with self._lock, self._conn:
            try:
                cur = self._conn.execute(
                    """
                    INSERT INTO report_schedules
                        (name, enabled, report_type, formats_json, scope_type, scope_id,
                         title, interval_minutes, next_run_at, retention_count,
                         created_by, updated_by)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        name,
                        int(enabled),
                        report_type,
                        json.dumps(formats),
                        scope_type,
                        scope_id,
                        title,
                        interval_minutes,
                        next_run_at,
                        retention_count,
                        actor,
                        actor,
                    ),
                )
            except INTEGRITY_ERRORS as exc:
                raise ValueError("report schedule name already exists") from exc
            row = self._conn.execute(
                "SELECT * FROM report_schedules WHERE id = ?", (_last_insert_id(cur),)
            ).fetchone()
        assert row is not None
        return _report_schedule_payload(self._row_to_dict(row))

    def get_report_schedule(self, schedule_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM report_schedules WHERE id = ?", (schedule_id,)
            ).fetchone()
        return _report_schedule_payload(self._row_to_dict(row)) if row is not None else None

    def query_report_schedules(
        self,
        page: int,
        page_size: int,
        search: str,
        sort: str,
        order: str,
        filters: dict[str, str],
    ) -> dict[str, Any]:
        return self._query_simple_collection(
            "report_schedules",
            page,
            page_size,
            search,
            sort,
            order,
            filters,
            search_columns={"name", "report_type", "scope_type", "scope_id", "title"},
            filter_columns={"id", "enabled", "report_type", "scope_type", "scope_id", "last_state"},
            sort_columns={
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
            default_sort="next_run_at",
            payload=lambda row: _report_schedule_payload(self._row_to_dict(row)),
        )

    def update_report_schedule(
        self, schedule_id: int, changes: dict[str, Any], actor: str
    ) -> dict[str, Any] | None:
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT * FROM report_schedules WHERE id = ?", (schedule_id,)
            ).fetchone()
            if row is None:
                return None
            existing = self._row_to_dict(row)
            values = {
                "name": changes.get("name", existing["name"]),
                "enabled": int(changes.get("enabled", bool(existing["enabled"]))),
                "report_type": changes.get("report_type", existing["report_type"]),
                "formats": changes.get("formats", existing["formats"]),
                "scope_type": changes.get("scope_type", existing["scope_type"]),
                "scope_id": changes.get("scope_id", existing["scope_id"]),
                "title": changes.get("title", existing["title"]),
                "interval_minutes": changes.get("interval_minutes", existing["interval_minutes"]),
                "next_run_at": changes.get("next_run_at", existing["next_run_at"]),
                "retention_count": changes.get("retention_count", existing["retention_count"]),
            }
            try:
                self._conn.execute(
                    """
                    UPDATE report_schedules SET
                        name = ?, enabled = ?, report_type = ?, formats_json = ?,
                        scope_type = ?, scope_id = ?, title = ?, interval_minutes = ?,
                        next_run_at = ?, retention_count = ?, updated_by = ?,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = ?
                    """,
                    (
                        values["name"],
                        values["enabled"],
                        values["report_type"],
                        json.dumps(values["formats"]),
                        values["scope_type"],
                        values["scope_id"],
                        values["title"],
                        values["interval_minutes"],
                        values["next_run_at"],
                        values["retention_count"],
                        actor,
                        schedule_id,
                    ),
                )
            except INTEGRITY_ERRORS as exc:
                raise ValueError("report schedule name already exists") from exc
            updated = self._conn.execute(
                "SELECT * FROM report_schedules WHERE id = ?", (schedule_id,)
            ).fetchone()
        assert updated is not None
        return _report_schedule_payload(self._row_to_dict(updated))

    def delete_report_schedule(self, schedule_id: int) -> bool:
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT last_state FROM report_schedules WHERE id = ?", (schedule_id,)
            ).fetchone()
            if row is None:
                return False
            if row["last_state"] == "running":
                raise ValueError("a running report schedule cannot be deleted")
            return (
                self._conn.execute(
                    "DELETE FROM report_schedules WHERE id = ?", (schedule_id,)
                ).rowcount
                > 0
            )

    def due_report_schedules(self, now: datetime, limit: int = 25) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM report_schedules WHERE enabled = 1 ORDER BY next_run_at, id LIMIT ?",
                (limit * 4,),
            ).fetchall()
        due = []
        for row in rows:
            payload = _report_schedule_payload(self._row_to_dict(row))
            scheduled = _parse_timestamp(payload["next_run_at"])
            if scheduled is not None and scheduled <= now:
                due.append(payload)
                if len(due) >= limit:
                    break
        return due

    def claim_report_schedule(
        self,
        schedule_id: int,
        expected_next_run_at: str,
        now: datetime,
        *,
        force: bool = False,
    ) -> dict[str, Any] | None:
        enabled_clause = "" if force else " AND enabled = 1"
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT interval_minutes FROM report_schedules "
                f"WHERE id = ? AND next_run_at = ?{enabled_clause}",
                (schedule_id, expected_next_run_at),
            ).fetchone()
            if row is None:
                return None
            next_run = (
                (now + timedelta(minutes=int(row["interval_minutes"])))
                .isoformat()
                .replace("+00:00", "Z")
            )
            changed = self._conn.execute(
                f"""
                UPDATE report_schedules SET next_run_at = ?, last_run_at = ?,
                    last_state = 'running', last_error = NULL, updated_at = CURRENT_TIMESTAMP
                WHERE id = ? AND next_run_at = ?{enabled_clause}
                """,
                (
                    next_run,
                    now.isoformat().replace("+00:00", "Z"),
                    schedule_id,
                    expected_next_run_at,
                ),
            )
            if changed.rowcount != 1:
                return None
            claimed = self._conn.execute(
                "SELECT * FROM report_schedules WHERE id = ?", (schedule_id,)
            ).fetchone()
        assert claimed is not None
        return _report_schedule_payload(self._row_to_dict(claimed))

    def attach_report_schedule_job(self, schedule_id: int, job_id: int) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE report_schedules SET last_job_id = ? WHERE id = ?",
                (job_id, schedule_id),
            )

    def finish_report_schedule(
        self, schedule_id: int, state: str, error_text: str | None = None
    ) -> dict[str, Any]:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE report_schedules SET last_state = ?, last_error = ?, "
                "updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (state, error_text, schedule_id),
            )
            row = self._conn.execute(
                "SELECT * FROM report_schedules WHERE id = ?", (schedule_id,)
            ).fetchone()
        if row is None:
            raise KeyError(schedule_id)
        return _report_schedule_payload(self._row_to_dict(row))

    def report_exports_to_prune(
        self, schedule_id: int, retention_count: int
    ) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM report_exports WHERE schedule_id = ? AND state = 'completed' "
                "ORDER BY created_at DESC, id DESC",
                (schedule_id,),
            ).fetchall()
        return [self._row_to_dict(row) for row in rows[retention_count:]]

    def delete_report_export(self, export_id: int) -> bool:
        with self._lock, self._conn:
            return (
                self._conn.execute("DELETE FROM report_exports WHERE id = ?", (export_id,)).rowcount
                > 0
            )

    def create_directory_session(
        self, subject: str, display_name: str, roles: list[str], lifetime_minutes: int
    ) -> str:
        token = "wsusa_" + secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        expires = (datetime.now(timezone.utc) + timedelta(minutes=lifetime_minutes)).isoformat()
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO auth_directory_sessions (expires_at, token_hash, subject, display_name, roles_json) VALUES (?, ?, ?, ?, ?)",
                (expires, token_hash, subject, display_name, json.dumps(sorted(roles))),
            )
        return token

    def list_administrators(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM auth_administrators ORDER BY LOWER(display_name), LOWER(username)"
            ).fetchall()
        return [self._administrator_payload(row) for row in rows]

    def has_administrators(self) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM auth_administrators LIMIT 1"
            ).fetchone()
        return row is not None

    def initialize_local_administrator(self, data: dict[str, Any]) -> dict[str, Any] | None:
        username = str(data["username"]).strip().casefold()
        display_name = str(data["display_name"]).strip()
        if not username or not display_name:
            raise ValueError("administrator user name and display name are required")
        subject = f"local:{username}"
        password_hash = _hash_local_password(str(data["password"]))
        roles = ["Global Administrator"]
        try:
            with self._lock, self._conn:
                if self._conn.execute(
                    "SELECT 1 FROM auth_administrators LIMIT 1"
                ).fetchone() is not None:
                    return None
                self._conn.execute(
                    "INSERT INTO auth_setup_state (setup_key, completed_by) VALUES (?, ?)",
                    ("initial-administrator", subject),
                )
                self._conn.execute(
                    """INSERT INTO auth_administrators
                       (subject, identity_type, username, display_name, password_hash, roles_json, enabled, created_by)
                       VALUES (?, 'local', ?, ?, ?, ?, 1, ?)""",
                    (
                        subject,
                        username,
                        display_name,
                        password_hash,
                        json.dumps(roles),
                        "initial-setup",
                    ),
                )
                self._conn.execute(
                    """INSERT INTO auth_principals
                       (subject, display_name, auth_method, roles_json, disabled)
                       VALUES (?, ?, 'local-account', ?, 0)""",
                    (subject, display_name, json.dumps(roles)),
                )
                row = self._conn.execute(
                    "SELECT * FROM auth_administrators WHERE subject = ?", (subject,)
                ).fetchone()
        except INTEGRITY_ERRORS:
            return None
        assert row is not None
        return self._administrator_payload(row)

    def get_administrator(self, subject: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM auth_administrators WHERE subject = ?", (subject,)
            ).fetchone()
        return self._administrator_payload(row) if row is not None else None

    def create_administrator(self, data: dict[str, Any], actor: str) -> dict[str, Any]:
        identity_type = str(data["identity_type"])
        username = str(data["username"]).strip()
        if identity_type == "local":
            username = username.casefold()
        subject = (
            f"local:{username.casefold()}"
            if identity_type == "local"
            else str(data["principal_subject"])
        )
        password_hash = (
            _hash_local_password(str(data["password"])) if identity_type == "local" else None
        )
        roles = sorted(set(str(role) for role in data["roles"]))
        try:
            with self._lock, self._conn:
                self._conn.execute(
                    """INSERT INTO auth_administrators
                       (subject, identity_type, username, display_name, password_hash, roles_json, enabled, created_by)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        subject,
                        identity_type,
                        username,
                        str(data["display_name"]).strip(),
                        password_hash,
                        json.dumps(roles),
                        int(data.get("enabled", True)),
                        actor,
                    ),
                )
                self._conn.execute(
                    """INSERT INTO auth_principals (subject, display_name, auth_method, roles_json, disabled)
                       VALUES (?, ?, ?, ?, ?)
                       ON CONFLICT(subject) DO UPDATE SET display_name=excluded.display_name,
                       auth_method=excluded.auth_method, roles_json=excluded.roles_json,
                       disabled=excluded.disabled, last_seen_at=CURRENT_TIMESTAMP""",
                    (
                        subject,
                        str(data["display_name"]).strip(),
                        "local-account" if identity_type == "local" else "active-directory",
                        json.dumps(roles),
                        int(not data.get("enabled", True)),
                    ),
                )
                row = self._conn.execute(
                    "SELECT * FROM auth_administrators WHERE subject = ?", (subject,)
                ).fetchone()
        except INTEGRITY_ERRORS as exc:
            raise ValueError("an administrator with this identity already exists") from exc
        assert row is not None
        return self._administrator_payload(row)

    def update_administrator(self, subject: str, data: dict[str, Any]) -> dict[str, Any] | None:
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT * FROM auth_administrators WHERE subject = ?", (subject,)
            ).fetchone()
            if row is None:
                return None
            display_name = str(data.get("display_name", row["display_name"])).strip()
            roles = sorted(set(data.get("roles", json.loads(str(row["roles_json"])))))
            enabled = int(data.get("enabled", bool(row["enabled"])))
            password_hash = row["password_hash"]
            if data.get("password"):
                if row["identity_type"] != "local":
                    raise ValueError("passwords are managed by Active Directory for domain users")
                password_hash = _hash_local_password(str(data["password"]))
            self._conn.execute(
                """UPDATE auth_administrators SET display_name=?, password_hash=?, roles_json=?,
                   enabled=?, updated_at=CURRENT_TIMESTAMP WHERE subject=?""",
                (display_name, password_hash, json.dumps(roles), enabled, subject),
            )
            self._conn.execute(
                "UPDATE auth_principals SET display_name=?, roles_json=?, disabled=?, last_seen_at=CURRENT_TIMESTAMP WHERE subject=?",
                (display_name, json.dumps(roles), int(not enabled), subject),
            )
            self._conn.execute(
                "UPDATE auth_directory_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE subject=? AND revoked_at IS NULL",
                (subject,),
            )
            updated = self._conn.execute(
                "SELECT * FROM auth_administrators WHERE subject = ?", (subject,)
            ).fetchone()
        assert updated is not None
        return self._administrator_payload(updated)

    def authenticate_local_administrator(
        self, username: str, password: str
    ) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                """SELECT * FROM auth_administrators
                   WHERE identity_type='local' AND LOWER(username)=LOWER(?) AND enabled=1""",
                (username.strip(),),
            ).fetchone()
        if row is None or not row["password_hash"]:
            return None
        if not _verify_local_password(password, str(row["password_hash"])):
            return None
        return self._administrator_payload(row)

    def _administrator_payload(self, row: Mapping[str, Any]) -> dict[str, Any]:
        subject = str(row["subject"])
        scope = self.principal_scope(subject)
        return {
            "subject": subject,
            "identity_type": str(row["identity_type"]),
            "username": str(row["username"]),
            "display_name": str(row["display_name"]),
            "roles": json.loads(str(row["roles_json"])),
            "enabled": bool(row["enabled"]),
            "created_by": str(row["created_by"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "resource_scope": scope,
        }

    def authenticate_directory_session(self, token: str) -> dict[str, Any] | None:
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM auth_directory_sessions WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ?",
                (digest, now),
            ).fetchone()
        if row is None:
            return None
        result = self._row_to_dict(row)
        result["roles"] = json.loads(str(row["roles_json"]))
        result.pop("token_hash", None)
        return result

    def principal_scope(self, subject: str) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM admin_scope_assignments WHERE principal_subject = ? AND enabled = 1",
                (subject,),
            ).fetchall()
        return {
            "assignment_ids": [int(row["id"]) for row in rows],
            "ou_dns": sorted(
                {item for row in rows for item in json.loads(str(row["ou_dns_json"]))}
            ),
            "directory_groups": sorted(
                {item for row in rows for item in json.loads(str(row["directory_groups_json"]))}
            ),
            "wsus_group_ids": sorted(
                {int(item) for row in rows for item in json.loads(str(row["wsus_group_ids_json"]))}
            ),
        }

    def scoped_host_ids(self, scope: dict[str, Any]) -> set[int]:
        result: set[int] = set()
        with self._lock:
            for ou_dn in scope.get("ou_dns", ()):
                rows = self._conn.execute(
                    "SELECT managed_host_id FROM directory_computers WHERE managed_host_id IS NOT NULL AND (LOWER(distinguished_name) = LOWER(?) OR LOWER(distinguished_name) LIKE LOWER(?))",
                    (ou_dn, "%," + str(ou_dn)),
                ).fetchall()
                result.update(int(row[0]) for row in rows)
            for group in scope.get("directory_groups", ()):
                rows = self._conn.execute(
                    """SELECT dc.managed_host_id FROM directory_computers dc
                       JOIN directory_group_memberships dgm ON dgm.computer_id = dc.id
                       JOIN directory_groups dg ON dg.id = dgm.group_id
                       WHERE dc.managed_host_id IS NOT NULL AND (LOWER(dg.distinguished_name) = LOWER(?) OR dg.object_sid = ?)""",
                    (group, group),
                ).fetchall()
                result.update(int(row[0]) for row in rows)
            for group_id in scope.get("wsus_group_ids", ()):
                rows = self._conn.execute(
                    "SELECT client_id FROM client_group_memberships WHERE group_id = ?", (group_id,)
                ).fetchall()
                result.update(int(row[0]) for row in rows)
        return result

    def scoped_directory_computer_ids(self, scope: dict[str, Any]) -> set[int]:
        result: set[int] = set()
        with self._lock:
            for ou_dn in scope.get("ou_dns", ()):
                rows = self._conn.execute(
                    "SELECT id FROM directory_computers WHERE LOWER(distinguished_name) = LOWER(?) OR LOWER(distinguished_name) LIKE LOWER(?)",
                    (ou_dn, "%," + str(ou_dn)),
                ).fetchall()
                result.update(int(row[0]) for row in rows)
            for group in scope.get("directory_groups", ()):
                rows = self._conn.execute(
                    """SELECT dgm.computer_id FROM directory_group_memberships dgm JOIN directory_groups dg ON dg.id=dgm.group_id WHERE LOWER(dg.distinguished_name)=LOWER(?) OR dg.object_sid=?""",
                    (group, group),
                ).fetchall()
                result.update(int(row[0]) for row in rows)
            wsus_ids = set(int(item) for item in scope.get("wsus_group_ids", ()))
            if wsus_ids:
                placeholders = ",".join("?" for _ in wsus_ids)
                rows = self._conn.execute(
                    f"""SELECT dc.id FROM directory_computers dc JOIN client_group_memberships cgm ON cgm.client_id=dc.managed_host_id WHERE cgm.group_id IN ({placeholders})""",
                    sorted(wsus_ids),
                ).fetchall()
                result.update(int(row[0]) for row in rows)
        return result

    def query_admin_scopes(
        self, page: int, page_size: int, search: str, sort: str, order: str, filters: dict[str, str]
    ) -> dict[str, Any]:
        return self._query_simple_collection(
            "admin_scope_assignments",
            page,
            page_size,
            search,
            sort,
            order,
            filters,
            search_columns={"principal_subject", "name", "created_by"},
            filter_columns={"id", "principal_subject", "enabled", "created_by"},
            sort_columns={"id", "principal_subject", "name", "created_at", "updated_at"},
            default_sort="updated_at",
            payload=_admin_scope_payload,
        )

    def create_admin_scope(self, data: dict[str, Any], actor: str) -> dict[str, Any]:
        with self._lock, self._conn:
            cur = self._conn.execute(
                """INSERT INTO admin_scope_assignments
                   (principal_subject, name, ou_dns_json, directory_groups_json, wsus_group_ids_json, enabled, created_by)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    data["principal_subject"],
                    data["name"],
                    json.dumps(data.get("ou_dns", [])),
                    json.dumps(data.get("directory_groups", [])),
                    json.dumps(data.get("wsus_group_ids", [])),
                    int(data.get("enabled", True)),
                    actor,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM admin_scope_assignments WHERE id = ?", (_last_insert_id(cur),)
            ).fetchone()
        return _admin_scope_payload(row)

    def update_admin_scope(self, scope_id: int, data: dict[str, Any]) -> dict[str, Any] | None:
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT * FROM admin_scope_assignments WHERE id = ?", (scope_id,)
            ).fetchone()
            if row is None:
                return None
            values = {
                "principal_subject": data.get("principal_subject", row["principal_subject"]),
                "name": data.get("name", row["name"]),
                "ou_dns_json": json.dumps(data["ou_dns"])
                if "ou_dns" in data
                else row["ou_dns_json"],
                "directory_groups_json": json.dumps(data["directory_groups"])
                if "directory_groups" in data
                else row["directory_groups_json"],
                "wsus_group_ids_json": json.dumps(data["wsus_group_ids"])
                if "wsus_group_ids" in data
                else row["wsus_group_ids_json"],
                "enabled": int(data.get("enabled", bool(row["enabled"]))),
            }
            self._conn.execute(
                """UPDATE admin_scope_assignments SET principal_subject = ?, name = ?, ou_dns_json = ?, directory_groups_json = ?, wsus_group_ids_json = ?, enabled = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?""",
                (*values.values(), scope_id),
            )
            updated = self._conn.execute(
                "SELECT * FROM admin_scope_assignments WHERE id = ?", (scope_id,)
            ).fetchone()
        return _admin_scope_payload(updated)

    def delete_admin_scope(self, scope_id: int) -> dict[str, Any] | None:
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT * FROM admin_scope_assignments WHERE id = ?", (scope_id,)
            ).fetchone()
            if row is None:
                return None
            self._conn.execute("DELETE FROM admin_scope_assignments WHERE id = ?", (scope_id,))
        return _admin_scope_payload(row)

    def apply_directory_inventory(self, inventory: dict[str, Any], actor: str) -> dict[str, Any]:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO directory_sync_runs (state, actor) VALUES ('running', ?)", (actor,)
            )
            run_id = _last_insert_id(cur)
            matched = 0
            group_ids: dict[str, int] = {}
            for group in inventory.get("groups", []):
                dn = str(group["distinguished_name"])
                self._conn.execute(
                    """INSERT INTO directory_groups (object_guid, object_sid, sam_account_name, name, distinguished_name, raw_json)
                    VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(distinguished_name) DO UPDATE SET object_guid=excluded.object_guid, object_sid=excluded.object_sid, sam_account_name=excluded.sam_account_name, name=excluded.name, raw_json=excluded.raw_json, updated_at=CURRENT_TIMESTAMP""",
                    (
                        group.get("object_guid"),
                        group.get("object_sid"),
                        group.get("sam_account_name"),
                        group.get("name") or dn.split(",", 1)[0],
                        dn,
                        json.dumps(group.get("raw", {}), sort_keys=True),
                    ),
                )
                group_ids[dn.lower()] = int(
                    self._conn.execute(
                        "SELECT id FROM directory_groups WHERE distinguished_name = ?", (dn,)
                    ).fetchone()[0]
                )
            seen_computers: list[tuple[int, list[str]]] = []
            for computer in inventory.get("computers", []):
                host_id, method = self._match_directory_host_locked(computer)
                matched += int(host_id is not None)
                self._conn.execute(
                    """INSERT INTO directory_computers
                    (object_guid, object_sid, sam_account_name, dns_host_name, distinguished_name, operating_system, operating_system_version, enabled, managed_host_id, source, evidence_state, raw_json, last_synced_at, match_method)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active-directory-ldap', 'directory-observed', ?, CURRENT_TIMESTAMP, ?)
                    ON CONFLICT(object_guid) DO UPDATE SET object_sid=excluded.object_sid, sam_account_name=excluded.sam_account_name, dns_host_name=excluded.dns_host_name, distinguished_name=excluded.distinguished_name, operating_system=excluded.operating_system, operating_system_version=excluded.operating_system_version, enabled=excluded.enabled, managed_host_id=excluded.managed_host_id, raw_json=excluded.raw_json, last_synced_at=CURRENT_TIMESTAMP, match_method=excluded.match_method, updated_at=CURRENT_TIMESTAMP""",
                    (
                        computer["object_guid"],
                        computer.get("object_sid"),
                        computer.get("sam_account_name"),
                        computer.get("dns_host_name"),
                        computer["distinguished_name"],
                        computer.get("operating_system"),
                        computer.get("operating_system_version"),
                        int(computer.get("enabled", True)),
                        host_id,
                        json.dumps(computer.get("raw", {}), sort_keys=True),
                        method,
                    ),
                )
                computer_id = int(
                    self._conn.execute(
                        "SELECT id FROM directory_computers WHERE object_guid = ?",
                        (computer["object_guid"],),
                    ).fetchone()[0]
                )
                seen_computers.append((computer_id, list(computer.get("group_dns", []))))
            for computer_id, dns in seen_computers:
                self._conn.execute(
                    "DELETE FROM directory_group_memberships WHERE computer_id = ?", (computer_id,)
                )
                for dn in dns:
                    group_id = group_ids.get(dn.lower())
                    if group_id:
                        self._conn.execute(
                            "INSERT INTO directory_group_memberships (group_id, computer_id) VALUES (?, ?) ON CONFLICT DO NOTHING",
                            (group_id, computer_id),
                        )
            self._conn.execute(
                "UPDATE directory_sync_runs SET state='completed', completed_at=CURRENT_TIMESTAMP, computer_count=?, matched_count=?, group_count=?, metadata_json=? WHERE id=?",
                (
                    len(inventory.get("computers", [])),
                    matched,
                    len(inventory.get("groups", [])),
                    json.dumps({"source": "ldaps"}),
                    run_id,
                ),
            )
        return {
            "sync_run_id": run_id,
            "state": "completed",
            "computer_count": len(inventory.get("computers", [])),
            "matched_count": matched,
            "group_count": len(inventory.get("groups", [])),
        }

    def _match_directory_host_locked(
        self, computer: dict[str, Any]
    ) -> tuple[int | None, str | None]:
        existing = self._conn.execute(
            "SELECT managed_host_id FROM directory_computers WHERE object_guid = ?",
            (computer.get("object_guid"),),
        ).fetchone()
        if existing is not None and existing["managed_host_id"] is not None:
            return int(existing["managed_host_id"]), "object-guid-preserved"
        dns = str(computer.get("dns_host_name") or "").lower()
        sam = str(computer.get("sam_account_name") or "").rstrip("$").lower()
        if dns:
            row = self._conn.execute(
                "SELECT id FROM clients WHERE LOWER(fqdn)=? OR LOWER(reported_hostname)=?",
                (dns, dns),
            ).fetchone()
            if row:
                return int(row[0]), "dns-host-name"
        if sam:
            rows = self._conn.execute(
                "SELECT id FROM clients WHERE LOWER(reported_hostname)=? OR LOWER(display_name)=?",
                (sam, sam),
            ).fetchall()
            if len(rows) == 1:
                return int(rows[0][0]), "hostname"
        ip_address = str(computer.get("ip_address") or "").strip()
        if ip_address:
            rows = self._conn.execute(
                "SELECT id FROM clients WHERE ip_address = ?", (ip_address,)
            ).fetchall()
            if len(rows) == 1:
                return int(rows[0][0]), "ip-address-weak"
        return None, None

    def record_directory_sync_failure(self, actor: str, error: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO directory_sync_runs (state, actor, completed_at, error_text) VALUES ('failed', ?, CURRENT_TIMESTAMP, ?)",
                (actor, error[:2000]),
            )

    def directory_status(self, enabled: bool, interval: int) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM directory_sync_runs ORDER BY id DESC LIMIT 1"
            ).fetchone()
        return {
            "enabled": enabled,
            "sync_interval_minutes": interval,
            "last_sync": self._row_to_dict(row) if row else None,
        }

    def query_directory_computers(
        self,
        page: int,
        page_size: int,
        search: str,
        sort: str,
        order: str,
        filters: dict[str, str],
        allowed_computer_ids: set[int] | None = None,
    ) -> dict[str, Any]:
        if allowed_computer_ids is not None:
            filters = dict(filters)
            filters["id"] = (
                ",".join(str(item) for item in sorted(allowed_computer_ids))
                if allowed_computer_ids
                else "-1"
            )
        result = self._query_simple_collection(
            "directory_computers",
            page,
            page_size,
            search,
            sort,
            order,
            filters,
            search_columns={
                "sam_account_name",
                "dns_host_name",
                "distinguished_name",
                "operating_system",
            },
            filter_columns={"id", "enabled", "managed_host_id", "source", "evidence_state"},
            sort_columns={
                "id",
                "sam_account_name",
                "dns_host_name",
                "distinguished_name",
                "operating_system",
                "updated_at",
            },
            default_sort="distinguished_name",
            payload=self._directory_computer_payload,
        )
        return result

    def get_directory_computer(self, computer_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM directory_computers WHERE id = ?", (computer_id,)
            ).fetchone()
        return self._directory_computer_payload(row) if row else None

    def _directory_computer_payload(self, row: Any) -> dict[str, Any]:
        result = self._row_to_dict(row)
        result["enabled"] = bool(row["enabled"]) if row["enabled"] is not None else None
        result["raw_evidence"] = json.loads(str(row["raw_json"]))
        result.pop("raw_json", None)
        raw = result["raw_evidence"]
        uac_value = _raw_value(raw, "userAccountControl")
        try:
            user_account_control = int(uac_value) if uac_value not in (None, "") else None
        except (TypeError, ValueError):
            user_account_control = None
        os_name = str(result.get("operating_system") or "")
        if user_account_control is not None and user_account_control & 0x2000:
            computer_type = "domain_controller"
        elif "windows server" in os_name.lower():
            computer_type = "server"
        elif os_name:
            computer_type = "workstation"
        else:
            computer_type = "unknown"
        result.update(
            {
                "object_type": "computer",
                "computer_type": computer_type,
                "parent_id": _parent_distinguished_name(str(result["distinguished_name"])),
                "primary_group_id": _raw_value(raw, "primaryGroupID"),
                "user_account_control": user_account_control,
                "domain_controller": (
                    bool(user_account_control & 0x2000)
                    if user_account_control is not None
                    else None
                ),
                "selectable": True,
                "has_children": False,
                "selection_id": f"directory-computer:{result['id']}",
            }
        )
        return result

    def non_domain_clients(self, allowed_host_ids: set[int] | None = None) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM clients c WHERE NOT EXISTS (SELECT 1 FROM directory_computers d WHERE d.managed_host_id = c.id) ORDER BY c.display_name"
            ).fetchall()
            values = [self._host_payload_locked(row) for row in rows]
        return [
            item
            for item in values
            if allowed_host_ids is None or int(item["id"]) in allowed_host_ids
        ]

    def directory_tree(
        self, allowed_computer_ids: set[int] | None = None, allowed_host_ids: set[int] | None = None
    ) -> dict[str, Any]:
        computers = self.query_directory_computers(
            1, 100000, "", "distinguished_name", "asc", {}, allowed_computer_ids
        )["items"]
        return {
            "domainJoined": _directory_ou_tree(computers),
            "nonDomainJoined": {
                "name": "Non-domain joined",
                "computers": self.non_domain_clients(allowed_host_ids),
            },
        }

    def list_directory_groups(self, search: str = "", limit: int = 500) -> list[dict[str, Any]]:
        needle = f"%{search.strip().casefold()}%"
        with self._lock:
            rows = self._conn.execute(
                """SELECT id, name, sam_account_name, distinguished_name, object_sid, raw_json
                   FROM directory_groups
                   WHERE ? = '%%' OR LOWER(name) LIKE ? OR LOWER(COALESCE(sam_account_name, '')) LIKE ?
                      OR LOWER(distinguished_name) LIKE ?
                   ORDER BY LOWER(name), LOWER(distinguished_name) LIMIT ?""",
                (needle, needle, needle, needle, max(1, min(int(limit), 1000))),
            ).fetchall()
        items = []
        for row in rows:
            try:
                raw = json.loads(str(row["raw_json"] or "{}"))
            except (TypeError, ValueError):
                raw = {}
            group_type = _raw_value(raw, "groupType")
            try:
                security_enabled = (
                    bool(int(group_type) & 0x80000000) if group_type is not None else None
                )
            except (TypeError, ValueError):
                security_enabled = None
            if security_enabled is False:
                continue
            items.append(
                {
                    "id": int(row["id"]),
                    "name": str(row["name"]),
                    "sam_account_name": row["sam_account_name"],
                    "distinguished_name": str(row["distinguished_name"]),
                    "object_sid": row["object_sid"],
                    "security_enabled": security_enabled,
                }
            )
        return items

    def directory_tree_root(
        self,
        allowed_computer_ids: set[int] | None = None,
        allowed_host_ids: set[int] | None = None,
    ) -> dict[str, Any]:
        computers = self.query_directory_computers(
            1, 100000, "", "distinguished_name", "asc", {}, allowed_computer_ids
        )["items"]
        root, nodes, _ = _directory_lazy_index(computers)
        non_domain_count = len(self.non_domain_clients(allowed_host_ids))
        domain = {**root, "has_children": bool(nodes or computers)}
        non_domain = {
            "id": "non-domain-root",
            "parent_id": None,
            "name": "Non-domain joined",
            "distinguished_name": None,
            "object_guid": None,
            "object_type": "virtualContainer",
            "selectable": False,
            "has_children": non_domain_count > 0,
            "child_count": non_domain_count,
            "evidence_state": "observed-wsus-client",
        }
        return {
            "items": [domain, non_domain],
            "total": 2,
            "directory_object_count": len(computers),
            "non_domain_client_count": non_domain_count,
        }

    def directory_tree_children(
        self,
        parent_id: str,
        page: int,
        page_size: int,
        sort: str,
        order: str,
        allowed_computer_ids: set[int] | None = None,
        allowed_host_ids: set[int] | None = None,
    ) -> dict[str, Any]:
        if parent_id == "non-domain-root":
            items = [
                _non_domain_tree_payload(item) for item in self.non_domain_clients(allowed_host_ids)
            ]
        else:
            computers = self.query_directory_computers(
                1, 100000, "", "distinguished_name", "asc", {}, allowed_computer_ids
            )["items"]
            root, nodes, computer_nodes = _directory_lazy_index(computers)
            resolved_parent = root["id"] if parent_id == "domain-root" else parent_id
            known_ids = {root["id"], *(node["id"] for node in nodes)}
            if resolved_parent not in known_ids:
                raise KeyError(parent_id)
            items = [
                item
                for item in [*nodes, *computer_nodes]
                if item.get("parent_id") == resolved_parent
            ]
        reverse = order == "desc"
        items.sort(key=lambda item: str(item.get(sort) or "").lower(), reverse=reverse)
        total = len(items)
        offset = (page - 1) * page_size
        return _collection_envelope(
            items[offset : offset + page_size], page, page_size, total, "", sort, order, {}
        )

    def directory_search(
        self,
        search: str,
        page: int,
        page_size: int,
        allowed_computer_ids: set[int] | None = None,
        allowed_host_ids: set[int] | None = None,
    ) -> dict[str, Any]:
        computers = self.query_directory_computers(
            1, 100000, "", "distinguished_name", "asc", {}, allowed_computer_ids
        )["items"]
        root, nodes, computer_nodes = _directory_lazy_index(computers)
        all_nodes = [root, *nodes]
        by_id = {str(item["id"]): item for item in all_nodes}
        candidates = [*nodes, *computer_nodes]
        candidates.extend(
            _non_domain_tree_payload(item) for item in self.non_domain_clients(allowed_host_ids)
        )
        needle = search.casefold()
        matched = []
        for item in candidates:
            searchable = " ".join(
                str(item.get(key) or "")
                for key in ("name", "dns_host_name", "distinguished_name", "operating_system")
            ).casefold()
            if needle not in searchable:
                continue
            path: list[dict[str, Any]] = []
            parent_id = item.get("parent_id")
            while parent_id and parent_id in by_id:
                ancestor = by_id[parent_id]
                path.append(
                    {
                        "id": ancestor["id"],
                        "name": ancestor["name"],
                        "object_type": ancestor["object_type"],
                        "distinguished_name": ancestor["distinguished_name"],
                    }
                )
                parent_id = ancestor.get("parent_id")
            item = {**item, "ancestor_path": list(reversed(path))}
            matched.append(item)
        matched.sort(key=lambda item: (str(item.get("name") or "").lower(), str(item["id"])))
        total = len(matched)
        offset = (page - 1) * page_size
        return _collection_envelope(
            matched[offset : offset + page_size], page, page_size, total, search, "name", "asc", {}
        )

    def create_onboarding_plan(
        self,
        targets: list[dict[str, Any]],
        strategy: str,
        actor: str,
        server_url: str,
        justification: str,
        script: str | None,
    ) -> dict[str, Any]:
        with self._lock, self._conn:
            job_cur = self._conn.execute(
                "INSERT INTO jobs (job_type, state, progress_total, actor, metadata_json) VALUES ('client-onboarding', 'queued', ?, ?, ?)",
                (
                    len(targets),
                    actor,
                    json.dumps(
                        {"strategy": strategy, "target_ids": [item["id"] for item in targets]},
                        sort_keys=True,
                    ),
                ),
            )
            job_id = _last_insert_id(job_cur)
            digest = hashlib.sha256(script.encode("utf-8")).hexdigest() if script else None
            cur = self._conn.execute(
                """INSERT INTO client_onboarding_plans (actor, strategy, state, target_json, parameters_json, script_text, script_sha256, approval_state, justification, job_id) VALUES (?, ?, 'planned', ?, ?, ?, ?, 'approved-by-actor', ?, ?)""",
                (
                    actor,
                    strategy,
                    json.dumps(targets, sort_keys=True),
                    json.dumps({"server_url": server_url}),
                    script,
                    digest,
                    justification,
                    job_id,
                ),
            )
            plan_id = _last_insert_id(cur)
        return {
            "id": plan_id,
            "job_id": job_id,
            "state": "planned",
            "strategy": strategy,
            "script_sha256": digest,
        }

    def import_group_policy_inventory(self, payload: dict[str, Any]) -> dict[str, Any]:
        source = str(payload["source"])
        evidence_state = str(payload["evidence_state"])
        domain_name = str(payload["domain_name"])
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        counts = {
            key: len(payload.get(key, []))
            for key in ("computers", "gpos", "links", "settings", "effective_policy")
        }
        with self._lock, self._conn:
            for item in payload.get("gpos", []):
                gpo_id = _normalize_guid(str(item["id"]))
                self._conn.execute(
                    """
                    INSERT INTO group_policy_objects
                        (id, display_name, domain_name, owner, status, creation_time,
                         modification_time, wmi_filter, source, evidence_state, raw_json,
                         updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                    ON CONFLICT(id) DO UPDATE SET
                        display_name = excluded.display_name,
                        domain_name = excluded.domain_name,
                        owner = excluded.owner,
                        status = excluded.status,
                        creation_time = excluded.creation_time,
                        modification_time = excluded.modification_time,
                        wmi_filter = excluded.wmi_filter,
                        source = excluded.source,
                        evidence_state = excluded.evidence_state,
                        raw_json = excluded.raw_json,
                        updated_at = CURRENT_TIMESTAMP
                    """,
                    (
                        gpo_id,
                        item["display_name"],
                        domain_name,
                        item.get("owner"),
                        item.get("status"),
                        item.get("creation_time"),
                        item.get("modification_time"),
                        item.get("wmi_filter"),
                        source,
                        evidence_state,
                        json.dumps(item.get("raw", {}), sort_keys=True),
                    ),
                )
            for item in payload.get("computers", []):
                object_guid = _normalize_guid(str(item["object_guid"]))
                dns_name = item.get("dns_host_name")
                sam_name = str(item.get("sam_account_name") or "").removesuffix("$")
                managed = self._conn.execute(
                    """
                    SELECT id FROM clients
                    WHERE LOWER(COALESCE(fqdn,'')) = LOWER(?)
                       OR LOWER(COALESCE(reported_hostname,'')) = LOWER(?)
                       OR LOWER(COALESCE(display_name,'')) = LOWER(?)
                    ORDER BY id LIMIT 1
                    """,
                    (dns_name or "", sam_name, sam_name),
                ).fetchone()
                managed_host_id = int(managed["id"]) if managed else None
                self._conn.execute(
                    """
                    INSERT INTO directory_computers
                        (object_guid, sam_account_name, dns_host_name, distinguished_name,
                         operating_system, operating_system_version, enabled,
                         managed_host_id, source, evidence_state, raw_json, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                    ON CONFLICT(object_guid) DO UPDATE SET
                        sam_account_name = excluded.sam_account_name,
                        dns_host_name = excluded.dns_host_name,
                        distinguished_name = excluded.distinguished_name,
                        operating_system = excluded.operating_system,
                        operating_system_version = excluded.operating_system_version,
                        enabled = excluded.enabled,
                        managed_host_id = COALESCE(excluded.managed_host_id,
                                                   directory_computers.managed_host_id),
                        source = excluded.source,
                        evidence_state = excluded.evidence_state,
                        raw_json = excluded.raw_json,
                        updated_at = CURRENT_TIMESTAMP
                    """,
                    (
                        object_guid,
                        item.get("sam_account_name"),
                        dns_name,
                        item["distinguished_name"],
                        item.get("operating_system"),
                        item.get("operating_system_version"),
                        _optional_bool_int(item.get("enabled")),
                        managed_host_id,
                        source,
                        evidence_state,
                        json.dumps(item.get("raw", {}), sort_keys=True),
                    ),
                )
            try:
                for item in payload.get("links", []):
                    self._conn.execute(
                        """
                        INSERT INTO group_policy_links
                            (gpo_id, scope_dn, link_order, enabled, enforced,
                             block_inheritance, source, evidence_state, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                        ON CONFLICT(gpo_id, scope_dn) DO UPDATE SET
                            link_order = excluded.link_order,
                            enabled = excluded.enabled,
                            enforced = excluded.enforced,
                            block_inheritance = excluded.block_inheritance,
                            source = excluded.source,
                            evidence_state = excluded.evidence_state,
                            updated_at = CURRENT_TIMESTAMP
                        """,
                        (
                            _normalize_guid(str(item["gpo_id"])),
                            item["scope_dn"],
                            item.get("link_order"),
                            int(bool(item["enabled"])),
                            int(bool(item["enforced"])),
                            int(bool(item["block_inheritance"])),
                            source,
                            evidence_state,
                        ),
                    )
                for item in payload.get("settings", []):
                    self._conn.execute(
                        """
                        INSERT INTO group_policy_settings
                            (gpo_id, policy_name, registry_hive, registry_key,
                             value_name, value_type, value_json, source,
                             evidence_state, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                        ON CONFLICT(gpo_id, registry_hive, registry_key, value_name)
                        DO UPDATE SET
                            policy_name = excluded.policy_name,
                            value_type = excluded.value_type,
                            value_json = excluded.value_json,
                            source = excluded.source,
                            evidence_state = excluded.evidence_state,
                            updated_at = CURRENT_TIMESTAMP
                        """,
                        (
                            _normalize_guid(str(item["gpo_id"])),
                            item.get("policy_name"),
                            item["registry_hive"],
                            item["registry_key"],
                            item["value_name"],
                            item.get("value_type"),
                            json.dumps(item.get("value"), sort_keys=True),
                            source,
                            evidence_state,
                        ),
                    )
                for item in payload.get("effective_policy", []):
                    self._conn.execute(
                        """
                        INSERT INTO effective_policy_values
                            (computer_guid, setting_key, value_json, source_gpo_id,
                             precedence, source, evidence_state, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                        ON CONFLICT(computer_guid, setting_key) DO UPDATE SET
                            value_json = excluded.value_json,
                            source_gpo_id = excluded.source_gpo_id,
                            precedence = excluded.precedence,
                            source = excluded.source,
                            evidence_state = excluded.evidence_state,
                            updated_at = CURRENT_TIMESTAMP
                        """,
                        (
                            _normalize_guid(str(item["computer_guid"])),
                            _normalize_policy_setting_key(str(item["setting_key"])),
                            json.dumps(item.get("value"), sort_keys=True),
                            _normalize_guid(str(item["source_gpo_id"]))
                            if item.get("source_gpo_id")
                            else None,
                            item.get("precedence"),
                            source,
                            evidence_state,
                        ),
                    )
            except INTEGRITY_ERRORS as exc:
                raise ValueError("Group Policy inventory contains an unresolved reference") from exc
            self._reconcile_group_policy_drift_locked()
            cursor = self._conn.execute(
                """
                INSERT INTO group_policy_imports
                    (schema_version, collected_at, domain_name, collector, actor,
                     source_sha256, counts_json, warnings_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    payload["schema_version"],
                    payload["collected_at"],
                    domain_name,
                    payload["collector"],
                    payload["actor"],
                    hashlib.sha256(canonical).hexdigest(),
                    json.dumps(counts, sort_keys=True),
                    json.dumps(payload.get("warnings", []), sort_keys=True),
                ),
            )
            import_id = _last_insert_id(cursor)
        return {
            "id": import_id,
            "counts": counts,
            "source_sha256": hashlib.sha256(canonical).hexdigest(),
        }

    def import_client_policy_observations(self, payload: dict[str, Any]) -> dict[str, Any]:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        with self._lock, self._conn:
            if (
                self._conn.execute(
                    "SELECT 1 FROM clients WHERE id = ?", (payload["host_id"],)
                ).fetchone()
                is None
            ):
                raise KeyError("host")
            if payload.get("replace_existing", True):
                self._conn.execute(
                    "DELETE FROM client_policy_observations WHERE host_id = ?",
                    (payload["host_id"],),
                )
            for setting_key, value in payload["settings"].items():
                setting_key = _normalize_policy_setting_key(str(setting_key))
                self._conn.execute(
                    """
                    INSERT INTO client_policy_observations
                        (host_id, setting_key, value_json, source, evidence_state,
                         evidence_reference, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                    ON CONFLICT(host_id, setting_key) DO UPDATE SET
                        value_json = excluded.value_json,
                        source = excluded.source,
                        evidence_state = excluded.evidence_state,
                        evidence_reference = excluded.evidence_reference,
                        updated_at = CURRENT_TIMESTAMP
                    """,
                    (
                        payload["host_id"],
                        setting_key,
                        json.dumps(value, sort_keys=True),
                        payload["source"],
                        payload["evidence_state"],
                        payload.get("evidence_reference"),
                    ),
                )
            cursor = self._conn.execute(
                """
                INSERT INTO client_policy_observation_imports
                    (host_id, replace_existing, setting_count, source, evidence_state,
                     evidence_reference, actor, payload_sha256)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    payload["host_id"],
                    bool(payload.get("replace_existing", True)),
                    len(payload["settings"]),
                    payload["source"],
                    payload["evidence_state"],
                    payload.get("evidence_reference"),
                    payload["actor"],
                    hashlib.sha256(canonical).hexdigest(),
                ),
            )
            import_id = _last_insert_id(cursor)
            self._reconcile_group_policy_drift_locked()
        return {
            "id": import_id,
            "host_id": payload["host_id"],
            "imported_setting_count": len(payload["settings"]),
            "payload_sha256": hashlib.sha256(canonical).hexdigest(),
        }

    def _reconcile_group_policy_drift_locked(self) -> None:
        self._conn.execute("DELETE FROM group_policy_drift")
        computers = self._conn.execute(
            "SELECT object_guid, managed_host_id FROM directory_computers WHERE managed_host_id IS NOT NULL"
        ).fetchall()
        for computer in computers:
            intended_rows = self._conn.execute(
                "SELECT setting_key, value_json FROM effective_policy_values WHERE computer_guid = ?",
                (computer["object_guid"],),
            ).fetchall()
            observed_rows = self._conn.execute(
                "SELECT setting_key, value_json FROM client_policy_observations WHERE host_id = ?",
                (computer["managed_host_id"],),
            ).fetchall()
            intended = {str(row["setting_key"]): row["value_json"] for row in intended_rows}
            observed = {str(row["setting_key"]): row["value_json"] for row in observed_rows}
            for key in sorted(set(intended) | set(observed)):
                if key not in intended:
                    status = "unmanaged-observed-setting"
                elif key not in observed:
                    status = "client-evidence-missing"
                elif _canonical_json_text(intended[key]) == _canonical_json_text(observed[key]):
                    status = "match"
                else:
                    status = "drift"
                self._conn.execute(
                    """
                    INSERT INTO group_policy_drift
                        (host_id, computer_guid, setting_key, intended_value_json,
                         observed_value_json, status, evidence_state)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        computer["managed_host_id"],
                        computer["object_guid"],
                        key,
                        intended.get(key),
                        observed.get(key),
                        status,
                        "effective-and-client-observed"
                        if key in intended and key in observed
                        else "incomplete-evidence",
                    ),
                )

    def begin_group_policy_change_transaction(
        self,
        *,
        actor: str,
        action: str,
        target: str,
        reason: str,
        changes: dict[str, Any],
        provider_id: str,
        correlation_id: str | None,
        source_ip: str,
        preview_hash: str,
        preview: dict[str, Any],
        idempotency_key: str,
    ) -> dict[str, Any]:
        with self._lock, self._conn:
            existing = self._conn.execute(
                "SELECT * FROM group_policy_change_transactions WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if existing is not None:
                return self._row_to_dict(existing)
            cur = self._conn.execute(
                """
                INSERT INTO group_policy_change_transactions
                    (actor, action, target, reason, changes_json, state, provider_id,
                     correlation_id, source_ip, preview_hash, preview_json, idempotency_key)
                VALUES (?, ?, ?, ?, ?, 'planned', ?, ?, ?, ?, ?, ?)
                """,
                (
                    actor,
                    action,
                    target,
                    reason,
                    json.dumps(changes, sort_keys=True),
                    provider_id,
                    correlation_id,
                    source_ip,
                    preview_hash,
                    json.dumps(preview, sort_keys=True),
                    idempotency_key,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM group_policy_change_transactions WHERE id = ?",
                (_last_insert_id(cur),),
            ).fetchone()
        assert row is not None
        return self._row_to_dict(row)

    def get_group_policy_change_by_idempotency_key(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM group_policy_change_transactions WHERE idempotency_key = ?",
                (key,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def register_group_policy_action(
        self,
        *,
        transaction_id: int,
        action: str,
        actor: str,
        reason: str,
        idempotency_key: str,
        correlation_id: str,
    ) -> bool:
        with self._lock, self._conn:
            existing = self._conn.execute(
                "SELECT transaction_id, action FROM group_policy_action_requests "
                "WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if existing is not None:
                if (
                    int(existing["transaction_id"]) != transaction_id
                    or existing["action"] != action
                ):
                    raise ValueError("idempotency key was already used for a different action")
                return False
            self._conn.execute(
                """
                INSERT INTO group_policy_action_requests
                    (transaction_id, action, actor, reason, idempotency_key, correlation_id)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (transaction_id, action, actor, reason, idempotency_key, correlation_id),
            )
            return True

    def group_policy_change_impact(self, target: str) -> dict[str, Any]:
        normalized = target.strip().strip("{}").lower()
        with self._lock:
            gpo = self._conn.execute(
                "SELECT * FROM group_policy_objects WHERE LOWER(id) = ?", (normalized,)
            ).fetchone()
            if gpo is None:
                return {
                    "inventory_state": "target-not-in-inventory",
                    "affected_scopes": [],
                    "affected_computer_ids": [],
                    "affected_computer_count": None,
                    "gpo": None,
                }
            links = self._conn.execute(
                "SELECT * FROM group_policy_links WHERE gpo_id = ? AND enabled = 1 ORDER BY link_order, id",
                (gpo["id"],),
            ).fetchall()
            computers = self._conn.execute(
                "SELECT id, distinguished_name FROM directory_computers ORDER BY id"
            ).fetchall()
        scopes = [str(link["scope_dn"]) for link in links]
        computer_ids = sorted(
            {
                int(computer["id"])
                for computer in computers
                if any(
                    str(computer["distinguished_name"]).lower() == scope.lower()
                    or str(computer["distinguished_name"]).lower().endswith("," + scope.lower())
                    for scope in scopes
                )
            }
        )
        return {
            "inventory_state": "inventory-resolved",
            "affected_scopes": scopes,
            "affected_computer_ids": computer_ids,
            "affected_computer_count": len(computer_ids),
            "gpo": self._row_to_dict(gpo),
        }

    def update_group_policy_change_transaction(
        self,
        transaction_id: int,
        *,
        state: str,
        backup_reference: str | None = None,
        apply_result: dict[str, Any] | None = None,
        rollback_result: dict[str, Any] | None = None,
        error_text: str | None = None,
        completed: bool = False,
    ) -> dict[str, Any]:
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE group_policy_change_transactions
                SET state = ?, updated_at = CURRENT_TIMESTAMP,
                    completed_at = CASE WHEN ? = 1 THEN CURRENT_TIMESTAMP ELSE completed_at END,
                    backup_reference = COALESCE(?, backup_reference),
                    apply_result_json = COALESCE(?, apply_result_json),
                    rollback_result_json = COALESCE(?, rollback_result_json),
                    error_text = ?
                WHERE id = ?
                """,
                (
                    state,
                    int(completed),
                    backup_reference,
                    json.dumps(apply_result, sort_keys=True) if apply_result is not None else None,
                    json.dumps(rollback_result, sort_keys=True)
                    if rollback_result is not None
                    else None,
                    error_text,
                    transaction_id,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM group_policy_change_transactions WHERE id = ?",
                (transaction_id,),
            ).fetchone()
        if row is None:
            raise KeyError(transaction_id)
        return self._row_to_dict(row)

    def get_group_policy_change_transaction(self, transaction_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM group_policy_change_transactions WHERE id = ?",
                (transaction_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def query_group_policy_change_transactions(
        self,
        page: int,
        page_size: int,
        search: str,
        sort: str,
        order: str,
        filters: dict[str, str],
    ) -> dict[str, Any]:
        return self._query_simple_collection(
            "group_policy_change_transactions",
            page,
            page_size,
            search,
            sort,
            order,
            filters,
            search_columns={"actor", "action", "target", "reason", "provider_id", "error_text"},
            filter_columns={"actor", "action", "target", "state", "provider_id", "source_ip"},
            sort_columns={
                "id",
                "created_at",
                "updated_at",
                "completed_at",
                "actor",
                "action",
                "target",
                "state",
            },
            default_sort="created_at",
            payload=self._row_to_dict,
        )

    def group_policy_status(
        self, *, write_enabled: bool = False, provider_id: str = "disabled-group-policy-write-v1"
    ) -> dict[str, Any]:
        tables = (
            "directory_computers",
            "group_policy_objects",
            "group_policy_links",
            "group_policy_settings",
            "effective_policy_values",
            "client_policy_observations",
            "client_policy_observation_imports",
            "group_policy_drift",
            "group_policy_imports",
            "group_policy_change_transactions",
        )
        with self._lock:
            counts = {
                table: int(
                    self._conn.execute(f"SELECT COUNT(*) AS count FROM {table}").fetchone()["count"]
                )
                for table in tables
            }
        return {
            "enabled": True,
            "mode": "managed-write" if write_enabled else "read-only",
            "write_enabled": write_enabled,
            "write_provider": provider_id,
            "schema_version": "group-policy-inventory-v1",
            "counts": counts,
            "safety": "changes require external provider, explicit authorization, backup, and dry-run",
        }

    def query_group_policy_resource(
        self,
        resource: str,
        page: int,
        page_size: int,
        search: str,
        sort: str,
        order: str,
        filters: dict[str, str],
    ) -> dict[str, Any]:
        resources: dict[str, dict[str, Any]] = {
            "gpos": {
                "table": "group_policy_objects",
                "search": {"id", "display_name", "domain_name", "owner", "wmi_filter"},
                "filter": {"id", "display_name", "domain_name", "status", "evidence_state"},
                "sort": {
                    "id",
                    "display_name",
                    "domain_name",
                    "creation_time",
                    "modification_time",
                    "updated_at",
                },
                "default": "display_name",
            },
            "computers": {
                "table": "directory_computers",
                "search": {
                    "object_guid",
                    "sam_account_name",
                    "dns_host_name",
                    "distinguished_name",
                    "operating_system",
                },
                "filter": {"object_guid", "enabled", "managed_host_id", "evidence_state"},
                "sort": {
                    "id",
                    "sam_account_name",
                    "dns_host_name",
                    "operating_system",
                    "updated_at",
                },
                "default": "sam_account_name",
            },
            "links": {
                "table": "group_policy_links",
                "search": {"gpo_id", "scope_dn"},
                "filter": {"gpo_id", "scope_dn", "enabled", "enforced", "block_inheritance"},
                "sort": {"id", "gpo_id", "scope_dn", "link_order", "updated_at"},
                "default": "scope_dn",
            },
            "settings": {
                "table": "group_policy_settings",
                "search": {"gpo_id", "policy_name", "registry_key", "value_name", "value_json"},
                "filter": {"gpo_id", "registry_hive", "value_name", "evidence_state"},
                "sort": {"id", "gpo_id", "policy_name", "registry_key", "value_name", "updated_at"},
                "default": "registry_key",
            },
            "effective-policy": {
                "table": "effective_policy_values",
                "search": {"computer_guid", "setting_key", "value_json", "source_gpo_id"},
                "filter": {"computer_guid", "setting_key", "source_gpo_id", "evidence_state"},
                "sort": {"id", "computer_guid", "setting_key", "precedence", "updated_at"},
                "default": "setting_key",
            },
            "drift": {
                "table": "group_policy_drift",
                "search": {"computer_guid", "setting_key", "status"},
                "filter": {"host_id", "computer_guid", "setting_key", "status", "evidence_state"},
                "sort": {"id", "host_id", "computer_guid", "setting_key", "status", "updated_at"},
                "default": "status",
            },
            "imports": {
                "table": "group_policy_imports",
                "search": {"domain_name", "collector", "actor", "source_sha256"},
                "filter": {"schema_version", "domain_name", "collector", "actor"},
                "sort": {"id", "created_at", "collected_at", "domain_name", "collector"},
                "default": "created_at",
            },
            "client-observation-imports": {
                "table": "client_policy_observation_imports",
                "search": {"source", "evidence_state", "evidence_reference", "actor"},
                "filter": {"host_id", "setting_count", "source", "evidence_state", "actor"},
                "sort": {"id", "created_at", "host_id", "setting_count", "source"},
                "default": "created_at",
            },
        }
        config = resources[resource]
        return self._query_simple_collection(
            config["table"],
            page,
            page_size,
            search,
            sort,
            order,
            filters,
            search_columns=config["search"],
            filter_columns=config["filter"],
            sort_columns=config["sort"],
            default_sort=config["default"],
            payload=self._row_to_dict,
        )

    def create_saved_view(
        self,
        name: str,
        resource: str,
        table_state: dict[str, Any],
        actor: str,
        is_default: bool,
    ) -> dict[str, Any]:
        with self._lock, self._conn:
            if is_default:
                self._conn.execute(
                    "UPDATE saved_views SET is_default = 0, updated_at = CURRENT_TIMESTAMP WHERE resource = ?",
                    (resource,),
                )
            try:
                cur = self._conn.execute(
                    """
                    INSERT INTO saved_views (name, resource, table_state_json, actor, is_default)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        name,
                        resource,
                        json.dumps(table_state, sort_keys=True),
                        actor,
                        int(is_default),
                    ),
                )
            except INTEGRITY_ERRORS as exc:
                raise ValueError("saved view name already exists for this resource") from exc
            row = self._conn.execute(
                "SELECT * FROM saved_views WHERE id = ?", (_last_insert_id(cur),)
            ).fetchone()
        return _saved_view_payload(row)

    def update_saved_view(self, view_id: int, changes: dict[str, Any]) -> dict[str, Any] | None:
        with self._lock, self._conn:
            existing = self._conn.execute(
                "SELECT * FROM saved_views WHERE id = ?", (view_id,)
            ).fetchone()
            if existing is None:
                return None
            resource = changes.get("resource", existing["resource"])
            if changes.get("is_default") is True:
                self._conn.execute(
                    "UPDATE saved_views SET is_default = 0, updated_at = CURRENT_TIMESTAMP WHERE resource = ? AND id <> ?",
                    (resource, view_id),
                )
            values = {
                "name": changes.get("name", existing["name"]),
                "resource": resource,
                "table_state_json": json.dumps(changes["table_state"], sort_keys=True)
                if changes.get("table_state") is not None
                else existing["table_state_json"],
                "actor": changes["actor"],
                "is_default": int(changes.get("is_default", bool(existing["is_default"]))),
            }
            try:
                self._conn.execute(
                    """
                    UPDATE saved_views SET name = ?, resource = ?, table_state_json = ?,
                        actor = ?, is_default = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE id = ?
                    """,
                    (*values.values(), view_id),
                )
            except INTEGRITY_ERRORS as exc:
                raise ValueError("saved view name already exists for this resource") from exc
            row = self._conn.execute(
                "SELECT * FROM saved_views WHERE id = ?", (view_id,)
            ).fetchone()
        return _saved_view_payload(row)

    def delete_saved_view(self, view_id: int) -> bool:
        with self._lock, self._conn:
            return (
                self._conn.execute("DELETE FROM saved_views WHERE id = ?", (view_id,)).rowcount > 0
            )

    def query_saved_views(
        self, page: int, page_size: int, search: str, sort: str, order: str, filters: dict[str, str]
    ) -> dict[str, Any]:
        return self._query_simple_collection(
            "saved_views",
            page,
            page_size,
            search,
            sort,
            order,
            filters,
            search_columns={"name", "resource", "actor"},
            filter_columns={"id", "name", "resource", "actor", "is_default"},
            sort_columns={"id", "name", "resource", "created_at", "updated_at", "is_default"},
            default_sort="updated_at",
            payload=_saved_view_payload,
        )

    def create_job(
        self, job_type: str, actor: str, progress_total: int, metadata: dict[str, Any]
    ) -> int:
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                INSERT INTO jobs
                    (job_type, state, progress_total, actor, metadata_json)
                VALUES (?, 'queued', ?, ?, ?)
                """,
                (job_type, progress_total, actor, json.dumps(metadata, sort_keys=True)),
            )
            return _last_insert_id(cur)

    def update_job(
        self,
        job_id: int,
        state: str,
        progress_current: int,
        result: dict[str, Any] | None = None,
        error_text: str | None = None,
    ) -> dict[str, Any]:
        if state not in {"queued", "running", "completed", "failed", "cancelled", "blocked"}:
            raise ValueError("unsupported job state")
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE jobs SET state = ?, progress_current = ?,
                    started_at = CASE WHEN ? = 'running' AND started_at IS NULL THEN CURRENT_TIMESTAMP ELSE started_at END,
                    completed_at = CASE WHEN ? IN ('completed','failed','cancelled','blocked') THEN CURRENT_TIMESTAMP ELSE completed_at END,
                    result_json = ?, error_text = ?
                WHERE id = ?
                """,
                (
                    state,
                    progress_current,
                    state,
                    state,
                    json.dumps(result, sort_keys=True) if result is not None else None,
                    error_text,
                    job_id,
                ),
            )
            row = self._conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
        if row is None:
            raise KeyError(job_id)
        return self._row_to_dict(row)

    def query_jobs(
        self, page: int, page_size: int, search: str, sort: str, order: str, filters: dict[str, str]
    ) -> dict[str, Any]:
        return self._query_simple_collection(
            "jobs",
            page,
            page_size,
            search,
            sort,
            order,
            filters,
            search_columns={"job_type", "state", "actor", "error_text"},
            filter_columns={"id", "job_type", "state", "actor"},
            sort_columns={"id", "created_at", "started_at", "completed_at", "job_type", "state"},
            default_sort="created_at",
            payload=self._row_to_dict,
        )

    def get_job(self, job_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
        return self._row_to_dict(row) if row else None

    def list_deployment_task_templates(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT t.* FROM deployment_task_templates t
                WHERE t.enabled = 1 AND t.revision = (
                    SELECT MAX(current.revision) FROM deployment_task_templates current
                    WHERE current.id = t.id AND current.enabled = 1
                )
                ORDER BY t.name, t.id
                """
            ).fetchall()
        return [self._deployment_template_payload(row, include_script=False) for row in rows]

    def get_deployment_task_template(
        self, template_id: str, revision: int | None = None, *, include_script: bool = False
    ) -> dict[str, Any] | None:
        clause = "id = ?" if revision is None else "id = ? AND revision = ?"
        values: tuple[Any, ...] = (template_id,) if revision is None else (template_id, revision)
        order = " ORDER BY revision DESC" if revision is None else ""
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM deployment_task_templates WHERE {clause}{order} LIMIT 1", values
            ).fetchone()
        return (
            self._deployment_template_payload(row, include_script=include_script) if row else None
        )

    def _deployment_template_payload(
        self, row: Mapping[str, Any], *, include_script: bool
    ) -> dict[str, Any]:
        result = self._row_to_dict(row)
        result["enabled"] = bool(result["enabled"])
        result["builtin"] = bool(result["builtin"])
        if not include_script:
            result.pop("script_text", None)
        return result

    def create_deployment(
        self,
        *,
        template: dict[str, Any],
        targets: list[dict[str, Any]],
        actor: str,
        justification: str,
        parameters: dict[str, Any],
        preview_hash: str,
        idempotency_key: str,
        correlation_id: str,
        source_ip: str,
    ) -> dict[str, Any]:
        with self._lock, self._conn:
            existing = self._conn.execute(
                "SELECT id FROM deployments WHERE idempotency_key = ?", (idempotency_key,)
            ).fetchone()
            if existing:
                deployment_id = int(existing["id"])
                return self._get_deployment_locked(deployment_id)
            job = self._conn.execute(
                """
                INSERT INTO jobs (job_type, state, progress_total, actor, metadata_json)
                VALUES ('direct-deployment', 'queued', ?, ?, ?)
                """,
                (
                    len(targets),
                    actor,
                    json.dumps(
                        {
                            "template_id": template["id"],
                            "template_revision": template["revision"],
                            "correlation_id": correlation_id,
                        },
                        sort_keys=True,
                    ),
                ),
            )
            job_id = _last_insert_id(job)
            created = self._conn.execute(
                """
                INSERT INTO deployments
                    (job_id, template_id, template_revision, method, state, actor,
                     justification, parameters_json, preview_hash, idempotency_key,
                     correlation_id, source_ip)
                VALUES (?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    template["id"],
                    template["revision"],
                    template["method"],
                    actor,
                    justification,
                    json.dumps(parameters, sort_keys=True),
                    preview_hash,
                    idempotency_key,
                    correlation_id,
                    source_ip,
                ),
            )
            deployment_id = _last_insert_id(created)
            for target in targets:
                name = str(
                    target.get("sam_account_name") or target.get("dns_host_name") or target["id"]
                )
                if name.endswith("$"):
                    name = name[:-1]
                self._conn.execute(
                    """
                    INSERT INTO deployment_targets
                        (deployment_id, computer_id, managed_host_id, computer_name,
                         fqdn, method, state, correlation_id)
                    VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)
                    """,
                    (
                        deployment_id,
                        target["id"],
                        target.get("managed_host_id"),
                        name,
                        target.get("dns_host_name"),
                        template["method"],
                        correlation_id,
                    ),
                )
            return self._get_deployment_locked(deployment_id)

    def get_deployment(self, deployment_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT id FROM deployments WHERE id = ?", (deployment_id,)
            ).fetchone()
            return self._get_deployment_locked(deployment_id) if row else None

    def get_deployment_by_job(self, job_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT id FROM deployments WHERE job_id=?", (job_id,)
            ).fetchone()
            return self._get_deployment_locked(int(row["id"])) if row else None

    def get_deployment_by_idempotency_key(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT id FROM deployments WHERE idempotency_key=?", (key,)
            ).fetchone()
            return self._get_deployment_locked(int(row["id"])) if row else None

    def _get_deployment_locked(self, deployment_id: int) -> dict[str, Any]:
        row = self._conn.execute(
            "SELECT * FROM deployments WHERE id = ?", (deployment_id,)
        ).fetchone()
        if row is None:
            raise KeyError(deployment_id)
        result = self._row_to_dict(row)
        counts = self._conn.execute(
            "SELECT state, COUNT(*) AS count FROM deployment_targets WHERE deployment_id = ? GROUP BY state",
            (deployment_id,),
        ).fetchall()
        result["target_state_counts"] = {str(item["state"]): int(item["count"]) for item in counts}
        result["target_count"] = sum(result["target_state_counts"].values())
        return result

    def deployment_targets(self, deployment_id: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM deployment_targets WHERE deployment_id = ? ORDER BY id",
                (deployment_id,),
            ).fetchall()
            return [self._deployment_target_payload_locked(row) for row in rows]

    def _deployment_target_payload_locked(self, row: Mapping[str, Any]) -> dict[str, Any]:
        result = self._row_to_dict(row)
        attempts = self._conn.execute(
            "SELECT * FROM deployment_attempts WHERE target_id = ? ORDER BY attempt",
            (row["id"],),
        ).fetchall()
        result["attempts"] = [self._row_to_dict(item) for item in attempts]
        result["computer_id"] = str(result["computer_id"])
        result["job_id"] = self._conn.execute(
            "SELECT job_id FROM deployments WHERE id = ?", (row["deployment_id"],)
        ).fetchone()["job_id"]
        result["error"] = result.pop("error_text", None)
        output = result.get("stdout_excerpt") or result.get("stderr_excerpt")
        result["output_excerpt"] = output
        return result

    def start_deployment_target(self, target_id: int) -> dict[str, Any]:
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT * FROM deployment_targets WHERE id = ?", (target_id,)
            ).fetchone()
            if row is None:
                raise KeyError(target_id)
            attempt = int(row["attempt_count"]) + 1
            self._conn.execute(
                """
                UPDATE deployment_targets SET state='running', attempt_count=?,
                    started_at=CURRENT_TIMESTAMP, completed_at=NULL, updated_at=CURRENT_TIMESTAMP,
                    exit_code=NULL, error_text=NULL, stdout_excerpt=NULL, stderr_excerpt=NULL
                WHERE id=?
                """,
                (attempt, target_id),
            )
            self._conn.execute(
                "INSERT INTO deployment_attempts (target_id, attempt, state) VALUES (?, ?, 'running')",
                (target_id, attempt),
            )
            return self._deployment_target_payload_locked(
                self._conn.execute(
                    "SELECT * FROM deployment_targets WHERE id=?", (target_id,)
                ).fetchone()
            )

    def finish_deployment_target(
        self,
        target_id: int,
        *,
        state: str,
        exit_code: int | None,
        error: str | None,
        stdout: str | None,
        stderr: str | None,
        duration_ms: float,
    ) -> dict[str, Any]:
        if state not in {"successful", "failed", "cancelled", "unreachable"}:
            raise ValueError("unsupported deployment target terminal state")
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT * FROM deployment_targets WHERE id=?", (target_id,)
            ).fetchone()
            if row is None:
                raise KeyError(target_id)
            attempt = int(row["attempt_count"])
            self._conn.execute(
                """
                UPDATE deployment_targets SET state=?, completed_at=CURRENT_TIMESTAMP,
                    updated_at=CURRENT_TIMESTAMP, exit_code=?, error_text=?,
                    stdout_excerpt=?, stderr_excerpt=? WHERE id=?
                """,
                (state, exit_code, error, stdout, stderr, target_id),
            )
            self._conn.execute(
                """
                UPDATE deployment_attempts SET state=?, completed_at=CURRENT_TIMESTAMP,
                    exit_code=?, error_text=?, stdout_excerpt=?, stderr_excerpt=?, duration_ms=?
                WHERE target_id=? AND attempt=?
                """,
                (state, exit_code, error, stdout, stderr, duration_ms, target_id, attempt),
            )
            deployment_id = int(row["deployment_id"])
            self._recalculate_deployment_locked(deployment_id)
            current = self._conn.execute(
                "SELECT * FROM deployment_targets WHERE id=?", (target_id,)
            ).fetchone()
            return self._deployment_target_payload_locked(current)

    def _recalculate_deployment_locked(self, deployment_id: int) -> None:
        rows = self._conn.execute(
            "SELECT state, COUNT(*) AS count FROM deployment_targets WHERE deployment_id=? GROUP BY state",
            (deployment_id,),
        ).fetchall()
        counts = {str(row["state"]): int(row["count"]) for row in rows}
        total = sum(counts.values())
        finished = sum(
            counts.get(state, 0) for state in ("successful", "failed", "cancelled", "unreachable")
        )
        if finished < total:
            state = "running" if counts.get("running") else "queued"
        elif counts.get("failed") or counts.get("unreachable"):
            state = "partial" if counts.get("successful") else "failed"
        elif counts.get("cancelled"):
            state = "cancelled" if not counts.get("successful") else "partial"
        else:
            state = "successful"
        terminal = state in {"successful", "failed", "partial", "cancelled"}
        self._conn.execute(
            """
            UPDATE deployments SET state=?, updated_at=CURRENT_TIMESTAMP,
                started_at=CASE WHEN ? IN ('running','successful','failed','partial','cancelled')
                    AND started_at IS NULL THEN CURRENT_TIMESTAMP ELSE started_at END,
                completed_at=CASE WHEN ? = 1 THEN CURRENT_TIMESTAMP ELSE NULL END
            WHERE id=?
            """,
            (state, state, int(terminal), deployment_id),
        )
        deployment = self._conn.execute(
            "SELECT job_id FROM deployments WHERE id=?", (deployment_id,)
        ).fetchone()
        job_state = {
            "queued": "queued",
            "running": "running",
            "successful": "completed",
            "failed": "failed",
            "partial": "failed",
            "cancelled": "cancelled",
        }[state]
        self._conn.execute(
            """
            UPDATE jobs SET state=?, progress_current=?,
                started_at=CASE WHEN ?='running' AND started_at IS NULL THEN CURRENT_TIMESTAMP ELSE started_at END,
                completed_at=CASE WHEN ? IN ('completed','failed','cancelled') THEN CURRENT_TIMESTAMP ELSE NULL END,
                result_json=? WHERE id=?
            """,
            (
                job_state,
                finished,
                job_state,
                job_state,
                json.dumps(
                    {
                        "deployment_id": deployment_id,
                        "deployment_state": state,
                        "target_state_counts": counts,
                    },
                    sort_keys=True,
                ),
                deployment["job_id"],
            ),
        )

    def request_deployment_cancellation(self, deployment_id: int) -> dict[str, Any] | None:
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT * FROM deployments WHERE id=?", (deployment_id,)
            ).fetchone()
            if row is None:
                return None
            self._conn.execute(
                "UPDATE deployments SET cancellation_requested_at=CURRENT_TIMESTAMP, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                (deployment_id,),
            )
            self._conn.execute(
                "UPDATE deployment_targets SET state='cancelled', completed_at=CURRENT_TIMESTAMP, updated_at=CURRENT_TIMESTAMP WHERE deployment_id=? AND state IN ('pending','queued')",
                (deployment_id,),
            )
            self._recalculate_deployment_locked(deployment_id)
            return self._get_deployment_locked(deployment_id)

    def register_deployment_action(
        self,
        *,
        deployment_id: int,
        action: str,
        actor: str,
        justification: str,
        idempotency_key: str,
        correlation_id: str,
    ) -> bool:
        with self._lock, self._conn:
            existing = self._conn.execute(
                "SELECT deployment_id, action FROM deployment_action_requests WHERE idempotency_key=?",
                (idempotency_key,),
            ).fetchone()
            if existing:
                if (
                    int(existing["deployment_id"]) != deployment_id
                    or str(existing["action"]) != action
                ):
                    raise ValueError("idempotency key was already used for a different action")
                return False
            self._conn.execute(
                """
                INSERT INTO deployment_action_requests
                    (deployment_id, action, actor, justification, idempotency_key, correlation_id)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (deployment_id, action, actor, justification, idempotency_key, correlation_id),
            )
            return True

    def retry_deployment_targets(self, deployment_id: int) -> list[int]:
        with self._lock, self._conn:
            rows = self._conn.execute(
                "SELECT id FROM deployment_targets WHERE deployment_id=? AND state IN ('failed','unreachable') ORDER BY id",
                (deployment_id,),
            ).fetchall()
            ids = [int(row["id"]) for row in rows]
            if ids:
                placeholders = ",".join("?" for _ in ids)
                self._conn.execute(
                    f"UPDATE deployment_targets SET state='pending', completed_at=NULL, updated_at=CURRENT_TIMESTAMP WHERE id IN ({placeholders})",
                    ids,
                )
                self._conn.execute(
                    "UPDATE deployments SET state='queued', completed_at=NULL, cancellation_requested_at=NULL, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                    (deployment_id,),
                )
                deployment = self._conn.execute(
                    "SELECT job_id FROM deployments WHERE id=?", (deployment_id,)
                ).fetchone()
                self._conn.execute(
                    "UPDATE jobs SET state='queued', completed_at=NULL, error_text=NULL WHERE id=?",
                    (deployment["job_id"],),
                )
            return ids

    def recover_interrupted_deployments(self) -> list[int]:
        with self._lock, self._conn:
            rows = self._conn.execute(
                "SELECT id FROM deployments WHERE state IN ('queued','running') ORDER BY id"
            ).fetchall()
            ids = [int(row["id"]) for row in rows]
            for deployment_id in ids:
                self._conn.execute(
                    "UPDATE deployment_targets SET state='pending', started_at=NULL, updated_at=CURRENT_TIMESTAMP WHERE deployment_id=? AND state='running'",
                    (deployment_id,),
                )
                self._conn.execute(
                    "UPDATE deployments SET state='queued', updated_at=CURRENT_TIMESTAMP WHERE id=?",
                    (deployment_id,),
                )
                job = self._conn.execute(
                    "SELECT job_id FROM deployments WHERE id=?", (deployment_id,)
                ).fetchone()
                self._conn.execute("UPDATE jobs SET state='queued' WHERE id=?", (job["job_id"],))
            return ids

    def _query_simple_collection(
        self,
        table: str,
        page: int,
        page_size: int,
        search: str,
        sort: str,
        order: str,
        filters: dict[str, str],
        search_columns: set[str],
        filter_columns: set[str],
        sort_columns: set[str],
        default_sort: str,
        payload,
    ) -> dict[str, Any]:
        clauses: list[str] = []
        values: list[Any] = []
        if search:
            clauses.append(
                "("
                + " OR ".join(f"COALESCE({column},'') LIKE ?" for column in sorted(search_columns))
                + ")"
            )
            values.extend([f"%{search}%"] * len(search_columns))
        for key, value in filters.items():
            if key in filter_columns:
                if key == "id" and "," in str(value):
                    ids = [int(item) for item in str(value).split(",") if item]
                    clauses.append("id IN (" + ",".join("?" for _ in ids) + ")")
                    values.extend(ids)
                else:
                    clauses.append(f"{key} = ?")
                    values.append(_sql_filter_value(key, value))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        sort_column = sort if sort in sort_columns else default_sort
        direction = "ASC" if order == "asc" else "DESC"
        with self._lock:
            total = int(
                self._conn.execute(
                    f"SELECT COUNT(*) AS count FROM {table}{where}", values
                ).fetchone()["count"]
            )
            rows = self._conn.execute(
                f"SELECT * FROM {table}{where} ORDER BY {sort_column} {direction}, id ASC LIMIT ? OFFSET ?",
                [*values, page_size, (page - 1) * page_size],
            ).fetchall()
        items = [payload(row) for row in rows]
        return _collection_envelope(items, page, page_size, total, search, sort, order, filters)

    def create_compliance_exception(
        self,
        *,
        scope_type: str,
        host_id: int | None,
        update_id: str | None,
        group_id: int | None,
        reason: str,
        justification: str,
        expires_at: str,
        evidence_reference: str | None,
        actor: str,
    ) -> dict[str, Any]:
        expires = _parse_timestamp(expires_at)
        if expires is None or expires <= datetime.now(timezone.utc):
            raise ValueError("compliance exception expires_at must be in the future")
        with self._lock, self._conn:
            if (
                host_id is not None
                and self._conn.execute("SELECT 1 FROM clients WHERE id = ?", (host_id,)).fetchone()
                is None
            ):
                raise KeyError("host")
            if (
                update_id is not None
                and self._conn.execute(
                    "SELECT 1 FROM management_updates WHERE id = ?", (update_id,)
                ).fetchone()
                is None
            ):
                raise KeyError("update")
            if (
                group_id is not None
                and self._conn.execute(
                    "SELECT 1 FROM test_groups WHERE id = ?", (group_id,)
                ).fetchone()
                is None
            ):
                raise KeyError("group")
            cur = self._conn.execute(
                """
                INSERT INTO compliance_exceptions
                    (expires_at, scope_type, host_id, update_id, group_id,
                     reason, justification, state, created_by, evidence_reference)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)
                """,
                (
                    expires.isoformat().replace("+00:00", "Z"),
                    scope_type,
                    host_id,
                    update_id,
                    group_id,
                    reason,
                    justification,
                    actor,
                    evidence_reference,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM compliance_exceptions WHERE id = ?", (_last_insert_id(cur),)
            ).fetchone()
        return _compliance_exception_payload(row)

    def get_compliance_exception(self, exception_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM compliance_exceptions WHERE id = ?", (exception_id,)
            ).fetchone()
        return _compliance_exception_payload(row) if row else None

    def query_compliance_exceptions(
        self,
        page: int,
        page_size: int,
        search: str,
        sort: str,
        order: str,
        filters: dict[str, str],
    ) -> dict[str, Any]:
        columns = {
            "id": "id",
            "created_at": "created_at",
            "updated_at": "updated_at",
            "expires_at": "expires_at",
            "scope_type": "scope_type",
            "host_id": "host_id",
            "update_id": "update_id",
            "group_id": "group_id",
            "reason": "reason",
            "state": "state",
            "created_by": "created_by",
        }
        clauses: list[str] = []
        values: list[Any] = []
        if search:
            token = f"%{search}%"
            clauses.append(
                "(reason LIKE ? OR justification LIKE ? OR COALESCE(update_id,'') LIKE ? "
                "OR created_by LIKE ?)"
            )
            values.extend([token] * 4)
        for key, value in filters.items():
            if key == "effective_state":
                if value == "expired":
                    clauses.append("state = 'active' AND expires_at <= CURRENT_TIMESTAMP")
                elif value == "active":
                    clauses.append("state = 'active' AND expires_at > CURRENT_TIMESTAMP")
                elif value == "revoked":
                    clauses.append("state = 'revoked'")
            elif key in columns:
                clauses.append(f"{columns[key]} = ?")
                values.append(_sql_filter_value(key, value))
        where = " WHERE " + " AND ".join(f"({item})" for item in clauses) if clauses else ""
        sort_column = columns.get(sort, columns["created_at"])
        direction = "ASC" if order == "asc" else "DESC"
        with self._lock:
            total = int(
                self._conn.execute(
                    f"SELECT COUNT(*) AS count FROM compliance_exceptions{where}", values
                ).fetchone()["count"]
            )
            rows = self._conn.execute(
                f"SELECT * FROM compliance_exceptions{where} "
                f"ORDER BY {sort_column} {direction}, id DESC LIMIT ? OFFSET ?",
                [*values, page_size, (page - 1) * page_size],
            ).fetchall()
        return _collection_envelope(
            [_compliance_exception_payload(row) for row in rows],
            page,
            page_size,
            total,
            search,
            sort,
            order,
            filters,
        )

    def revoke_compliance_exception(
        self, exception_id: int, actor: str, reason: str
    ) -> dict[str, Any]:
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT * FROM compliance_exceptions WHERE id = ?", (exception_id,)
            ).fetchone()
            if row is None:
                raise KeyError("exception")
            if row["state"] == "revoked":
                return _compliance_exception_payload(row)
            self._conn.execute(
                """
                UPDATE compliance_exceptions
                SET state = 'revoked', revoked_at = CURRENT_TIMESTAMP,
                    revoked_by = ?, revocation_reason = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (actor, reason, exception_id),
            )
            updated = self._conn.execute(
                "SELECT * FROM compliance_exceptions WHERE id = ?", (exception_id,)
            ).fetchone()
        return _compliance_exception_payload(updated)

    def create_remediation_item(
        self,
        *,
        kind: str,
        object_type: str,
        object_id: str,
        severity: str,
        summary: str,
        details: dict[str, Any],
        owner: str | None,
        actor: str,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        with self._lock, self._conn:
            row, _ = self._create_remediation_locked(
                kind=kind,
                object_type=object_type,
                object_id=object_id,
                severity=severity,
                summary=summary,
                details=details,
                owner=owner,
                actor=actor,
                correlation_id=correlation_id,
            )
        return _remediation_payload(row)

    def discover_remediations(
        self, stale_after_days: int, max_items: int, actor: str, correlation_id: str | None
    ) -> dict[str, Any]:
        cutoff = datetime.now(timezone.utc) - timedelta(days=stale_after_days)
        candidates: list[dict[str, Any]] = []
        with self._lock, self._conn:
            for row in self._conn.execute(
                """
                SELECT host_id, COUNT(*) AS failure_count
                FROM host_update_states WHERE state = 'failed'
                GROUP BY host_id ORDER BY failure_count DESC, host_id
                """
            ).fetchall():
                candidates.append(
                    {
                        "kind": "failed_client",
                        "object_type": "host",
                        "object_id": str(row["host_id"]),
                        "severity": "high",
                        "summary": f"Host {row['host_id']} has failed update states",
                        "details": {"failed_update_count": int(row["failure_count"])},
                    }
                )
            for row in self._conn.execute(
                "SELECT id, display_name, client_address, last_seen_at FROM clients ORDER BY id"
            ).fetchall():
                last_seen = _parse_timestamp(row["last_seen_at"])
                if last_seen is not None and last_seen < cutoff:
                    candidates.append(
                        {
                            "kind": "stale_client",
                            "object_type": "host",
                            "object_id": str(row["id"]),
                            "severity": "medium",
                            "summary": f"Host {row['display_name'] or row['client_address']} is stale",
                            "details": {
                                "last_seen_at": row["last_seen_at"],
                                "stale_after_days": stale_after_days,
                            },
                        }
                    )
            duplicate_rows = self._conn.execute(
                """
                SELECT wsus_client_id, COUNT(*) AS host_count
                FROM clients
                WHERE wsus_client_id IS NOT NULL AND wsus_client_id <> ''
                GROUP BY wsus_client_id HAVING COUNT(*) > 1
                ORDER BY host_count DESC, wsus_client_id
                """
            ).fetchall()
            for row in duplicate_rows:
                host_ids = [
                    int(item["id"])
                    for item in self._conn.execute(
                        "SELECT id FROM clients WHERE wsus_client_id = ? ORDER BY id",
                        (row["wsus_client_id"],),
                    ).fetchall()
                ]
                candidates.append(
                    {
                        "kind": "duplicate_client_id",
                        "object_type": "client_identity",
                        "object_id": str(row["wsus_client_id"]),
                        "severity": "high",
                        "summary": "Multiple hosts report the same WSUS client ID",
                        "details": {"host_ids": host_ids},
                    }
                )
            for row in self._conn.execute(
                """
                SELECT DISTINCT u.id, u.title, u.download_status
                FROM management_updates u
                JOIN approvals a ON a.update_id = u.id
                WHERE a.state = 'approved' AND u.content_ready = 0
                  AND (a.expires_at IS NULL OR a.expires_at > CURRENT_TIMESTAMP)
                ORDER BY u.id LIMIT ?
                """,
                (max_items,),
            ).fetchall():
                candidates.append(
                    {
                        "kind": "missing_content",
                        "object_type": "update",
                        "object_id": str(row["id"]),
                        "severity": "high",
                        "summary": f"Approved update content is not ready: {row['title'] or row['id']}",
                        "details": {"download_status": row["download_status"]},
                    }
                )
            for row in self._conn.execute(
                """
                SELECT id, phase, error_text, started_at
                FROM synchronization_runs WHERE state = 'failed'
                ORDER BY id DESC LIMIT 100
                """
            ).fetchall():
                candidates.append(
                    {
                        "kind": "sync_failure",
                        "object_type": "synchronization",
                        "object_id": str(row["id"]),
                        "severity": "high",
                        "summary": f"Synchronization run {row['id']} failed",
                        "details": {
                            "phase": row["phase"],
                            "started_at": row["started_at"],
                            "error": row["error_text"],
                        },
                    }
                )
            for row in self._conn.execute(
                """
                SELECT c.id, c.display_name, c.client_address, c.last_seen_at
                FROM clients c
                WHERE NOT EXISTS (
                    SELECT 1 FROM reports r WHERE r.client_address = c.client_address
                )
                ORDER BY c.id LIMIT ?
                """,
                (max_items,),
            ).fetchall():
                candidates.append(
                    {
                        "kind": "reporting_failure",
                        "object_type": "reporting",
                        "object_id": str(row["id"]),
                        "severity": "medium",
                        "summary": f"Host {row['display_name'] or row['client_address']} has no reporting events",
                        "details": {"last_seen_at": row["last_seen_at"]},
                    }
                )
            created: list[int] = []
            existing: list[int] = []
            for candidate in candidates[:max_items]:
                item, was_created = self._create_remediation_locked(
                    **candidate,
                    owner=None,
                    actor=actor,
                    correlation_id=correlation_id,
                )
                (created if was_created else existing).append(int(item["id"]))
        return {
            "candidate_count": min(len(candidates), max_items),
            "created_count": len(created),
            "existing_count": len(existing),
            "created_ids": created,
            "existing_ids": existing,
            "truncated": len(candidates) > max_items,
            "stale_after_days": stale_after_days,
        }

    def _create_remediation_locked(
        self,
        *,
        kind: str,
        object_type: str,
        object_id: str,
        severity: str,
        summary: str,
        details: dict[str, Any],
        owner: str | None,
        actor: str,
        correlation_id: str | None,
    ) -> tuple[CompatRow, bool]:
        existing = self._conn.execute(
            """
            SELECT * FROM remediation_items
            WHERE kind = ? AND object_type = ? AND object_id = ?
              AND (
                state IN ('open', 'in_progress') OR
                (state = 'suppressed' AND suppression_expires_at > CURRENT_TIMESTAMP)
              )
            ORDER BY id DESC LIMIT 1
            """,
            (kind, object_type, object_id),
        ).fetchone()
        if existing is not None:
            return existing, False
        cur = self._conn.execute(
            """
            INSERT INTO remediation_items
                (kind, state, severity, object_type, object_id, summary,
                 details_json, owner, created_by, updated_by, correlation_id)
            VALUES (?, 'open', ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                kind,
                severity,
                object_type,
                object_id,
                summary,
                json.dumps(details, sort_keys=True),
                owner,
                actor,
                actor,
                correlation_id,
            ),
        )
        created = self._conn.execute(
            "SELECT * FROM remediation_items WHERE id = ?", (_last_insert_id(cur),)
        ).fetchone()
        return created, True

    def get_remediation_item(self, item_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM remediation_items WHERE id = ?", (item_id,)
            ).fetchone()
        return _remediation_payload(row) if row else None

    def query_remediation_items(
        self,
        page: int,
        page_size: int,
        search: str,
        sort: str,
        order: str,
        filters: dict[str, str],
    ) -> dict[str, Any]:
        columns = {
            "id": "id",
            "created_at": "created_at",
            "updated_at": "updated_at",
            "kind": "kind",
            "state": "state",
            "severity": "severity",
            "object_type": "object_type",
            "object_id": "object_id",
            "owner": "owner",
        }
        clauses: list[str] = []
        values: list[Any] = []
        if search:
            token = f"%{search}%"
            clauses.append(
                "(summary LIKE ? OR object_id LIKE ? OR COALESCE(owner,'') LIKE ? "
                "OR details_json LIKE ?)"
            )
            values.extend([token] * 4)
        for key, value in filters.items():
            if key in columns:
                clauses.append(f"{columns[key]} = ?")
                values.append(_sql_filter_value(key, value))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        sort_column = columns.get(sort, columns["updated_at"])
        direction = "ASC" if order == "asc" else "DESC"
        with self._lock:
            total = int(
                self._conn.execute(
                    f"SELECT COUNT(*) AS count FROM remediation_items{where}", values
                ).fetchone()["count"]
            )
            rows = self._conn.execute(
                f"SELECT * FROM remediation_items{where} "
                f"ORDER BY {sort_column} {direction}, id DESC LIMIT ? OFFSET ?",
                [*values, page_size, (page - 1) * page_size],
            ).fetchall()
        return _collection_envelope(
            [_remediation_payload(row) for row in rows],
            page,
            page_size,
            total,
            search,
            sort,
            order,
            filters,
        )

    def update_remediation_item(
        self,
        item_id: int,
        *,
        state: str | None,
        severity: str | None,
        owner: str | None,
        reason: str | None,
        suppression_expires_at: str | None,
        actor: str,
    ) -> dict[str, Any]:
        with self._lock, self._conn:
            existing = self._conn.execute(
                "SELECT * FROM remediation_items WHERE id = ?", (item_id,)
            ).fetchone()
            if existing is None:
                raise KeyError("remediation")
            next_state = state or str(existing["state"])
            if next_state == "suppressed":
                expires = _parse_timestamp(suppression_expires_at)
                if expires is None or expires <= datetime.now(timezone.utc):
                    raise ValueError("suppression_expires_at must be in the future")
                suppression_expires_at = expires.isoformat().replace("+00:00", "Z")
            elif state is not None:
                suppression_expires_at = None
            else:
                suppression_expires_at = existing["suppression_expires_at"]
            completed_at = (
                datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                if next_state == "resolved"
                else None
            )
            self._conn.execute(
                """
                UPDATE remediation_items
                SET state = ?, severity = ?, owner = ?, reason = ?,
                    suppression_expires_at = ?, completed_at = ?,
                    updated_by = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (
                    next_state,
                    severity or existing["severity"],
                    owner if owner is not None else existing["owner"],
                    reason if reason is not None else existing["reason"],
                    suppression_expires_at,
                    completed_at,
                    actor,
                    item_id,
                ),
            )
            updated = self._conn.execute(
                "SELECT * FROM remediation_items WHERE id = ?", (item_id,)
            ).fetchone()
        return _remediation_payload(updated)

    def health(self) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS count FROM request_logs").fetchone()
            capture_row = self._conn.execute("SELECT COUNT(*) AS count FROM captures").fetchone()
            migration_revision: str | None = STORE_MIGRATION_REVISION
            if self._conn.backend == "postgresql":
                migration = self._conn.execute("SELECT version_num FROM alembic_version").fetchone()
                migration_revision = migration["version_num"] if migration else None
        return {
            "schema_version": STORE_SCHEMA_VERSION,
            "database_path": self.database_path,
            "database_backend": self._conn.backend,
            "migration_revision": migration_revision,
            "request_log_count": row["count"],
            "capture_count": capture_row["count"],
            "max_capture_rows": self.max_capture_rows,
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _row_to_dict(self, row: Mapping[str, Any]) -> dict[str, Any]:
        data = dict(row)
        for key in (
            "headers_json",
            "response_headers_json",
            "payload_json",
            "parsed_json",
            "redaction_json",
            "record_json",
            "metadata_json",
            "manifest_json",
            "detail_json",
            "actor_roles_json",
            "before_json",
            "after_json",
            "match_config_json",
            "transformations_json",
            "evidence_references_json",
            "input_json",
            "result_json",
            "kb_ids_json",
            "products_json",
            "category_ids_json",
            "languages_json",
            "relationships_json",
            "unresolved_references_json",
            "parser_warnings_json",
            "raw_reference_json",
            "table_state_json",
            "raw_json",
            "value_json",
            "intended_value_json",
            "observed_value_json",
            "counts_json",
            "warnings_json",
            "policy_json",
            "changes_json",
            "apply_result_json",
            "rollback_result_json",
            "states_json",
            "evidence_sources_json",
            "filters_json",
            "formats_json",
            "parameters_json",
        ):
            if key in data and data[key]:
                try:
                    data[key.removesuffix("_json")] = json.loads(data[key])
                    del data[key]
                except json.JSONDecodeError:
                    pass
        return data


def _category_payload(row: Mapping[str, Any]) -> dict[str, Any]:
    payload = str(row["payload_xml"])
    if "<!doctype" in payload.casefold() or "<!entity" in payload.casefold():
        raise ValueError("unsafe XML in synchronization category metadata")
    root = ElementTree.fromstring(payload)
    parent_ids: set[str] = set()
    for element in root.iter():
        if _xml_local_name(element.tag) != "AtLeastOne":
            continue
        if element.attrib.get("IsCategory", "").casefold() != "true":
            continue
        for identity in element.iter():
            if _xml_local_name(identity.tag) != "UpdateIdentity":
                continue
            update_id = identity.attrib.get("UpdateID") or next(
                (
                    child.text
                    for child in identity
                    if _xml_local_name(child.tag) == "UpdateID" and child.text
                ),
                None,
            )
            if update_id:
                parent_ids.add(_normalize_guid(update_id))
    information = next(
        (
            element
            for element in root.iter()
            if _xml_local_name(element.tag) == "CategoryInformation"
        ),
        None,
    )
    attributes = information.attrib if information is not None else {}
    return {
        "id": _normalize_guid(str(row["update_id"])),
        "name": row["title"] or row["update_id"],
        "type": row["category_type"],
        "description": row["description"],
        "parent_ids": sorted(parent_ids),
        "prohibits_subcategories": attributes.get("ProhibitsSubcategories", "false").casefold()
        == "true",
        "excluded_by_default": attributes.get("ExcludedByDefault", "false").casefold() == "true",
        "revision_number": int(row["revision_number"]),
        "source": row["source"],
        "evidence_state": row["evidence_state"],
    }


def _xml_local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _category_type_order(category_type: str) -> int:
    return {"Company": 0, "ProductFamily": 1, "Product": 2, "UpdateClassification": 3}.get(
        category_type, 99
    )


def _metadata_relationship_ids_from_root(root: ElementTree.Element, relation: str) -> list[str]:
    identifiers: set[str] = set()
    for relationship in root.iter():
        if _xml_local_name(relationship.tag) != relation:
            continue
        for identity in relationship.iter():
            if _xml_local_name(identity.tag) != "UpdateIdentity":
                continue
            update_id = identity.attrib.get("UpdateID") or next(
                (
                    child.text
                    for child in identity
                    if _xml_local_name(child.tag) == "UpdateID" and child.text
                ),
                None,
            )
            if update_id:
                identifiers.add(_normalize_guid(update_id))
    return sorted(identifiers)


def _metadata_category_ids_from_root(root: ElementTree.Element) -> list[str]:
    identifiers: set[str] = set()
    for clause in root.iter():
        if _xml_local_name(clause.tag) != "AtLeastOne":
            continue
        if clause.attrib.get("IsCategory", "false").casefold() != "true":
            continue
        for identity in clause.iter():
            if _xml_local_name(identity.tag) != "UpdateIdentity":
                continue
            update_id = identity.attrib.get("UpdateID") or next(
                (
                    child.text
                    for child in identity
                    if _xml_local_name(child.tag) == "UpdateID" and child.text
                ),
                None,
            )
            if update_id:
                identifiers.add(_normalize_guid(update_id))
    return sorted(identifiers)


def _stream_metadata_relationships(
    payload: str,
) -> tuple[list[str], dict[str, list[str]]]:
    relation_names = {
        "Prerequisites": "prerequisites",
        "BundledUpdates": "bundled_updates",
        "SupersededUpdates": "superseded_updates",
        "Dependencies": "dependencies",
    }
    relationships: dict[str, set[str]] = {value: set() for value in relation_names.values()}
    category_ids: set[str] = set()
    active_relations: list[tuple[int, str]] = []
    active_categories: list[int] = []
    identities: list[dict[str, Any]] = []
    parser: ElementTree.XMLPullParser[ElementTree.Element] = ElementTree.XMLPullParser(
        events=("start", "end")
    )
    depth = 0

    def consume_events() -> None:
        nonlocal depth
        for raw_event in parser.read_events():
            event, element = cast(tuple[str, ElementTree.Element], raw_event)
            name = _xml_local_name(element.tag)
            if event == "start":
                relation = relation_names.get(name)
                if relation is not None:
                    active_relations.append((depth, relation))
                if (
                    name == "AtLeastOne"
                    and element.attrib.get("IsCategory", "false").casefold() == "true"
                ):
                    active_categories.append(depth)
                if name == "UpdateIdentity":
                    identities.append(
                        {
                            "depth": depth,
                            "update_id": element.attrib.get("UpdateID"),
                            "relations": tuple(item[1] for item in active_relations),
                            "is_category": bool(active_categories),
                        }
                    )
                depth += 1
                continue

            depth -= 1
            if name == "UpdateID" and identities and depth > int(identities[-1]["depth"]):
                if not identities[-1]["update_id"] and element.text:
                    identities[-1]["update_id"] = element.text.strip()
            elif name == "UpdateIdentity" and identities:
                identity = identities.pop()
                update_id = identity["update_id"]
                if update_id:
                    normalized = _normalize_guid(str(update_id))
                    if identity["is_category"]:
                        category_ids.add(normalized)
                    for relation in identity["relations"]:
                        relationships[str(relation)].add(normalized)
            if active_relations and active_relations[-1][0] == depth:
                active_relations.pop()
            if active_categories and active_categories[-1] == depth:
                active_categories.pop()
            element.clear()

    chunk_size = 1024 * 1024
    for offset in range(0, len(payload), chunk_size):
        parser.feed(payload[offset : offset + chunk_size])
        consume_events()
    parser.close()
    consume_events()
    return sorted(category_ids), {
        relation: sorted(identifiers) for relation, identifiers in relationships.items()
    }


def _synchronization_revision_id(update_id: str, revision_number: int) -> int:
    identity = f"ms-wsusss:{_normalize_guid(update_id)}:{revision_number}".encode("ascii")
    # MS-WUSP carries revision identifiers as signed 32-bit integers.
    available = 2_147_483_647 - 100_000 + 1
    return 100_000 + (int.from_bytes(hashlib.sha256(identity).digest()[:4], "big") % available)


def _timestamp_is_past(value: str) -> bool:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return True
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed <= datetime.now(timezone.utc)


def _documented_sync_defaults() -> dict[str, Any]:
    return {
        "products": "all Windows products",
        "classifications": ["Critical Updates", "Security Updates"],
        "languages": "all",
        "update_download_selection": "all",
        "evidence": "Microsoft WSUS synchronization documentation",
    }


def _expand_category_descendants(selected: set[str], children: dict[str, list[str]]) -> set[str]:
    expanded = set(selected)
    pending = list(selected)
    while pending:
        for child_id in children.get(pending.pop(), []):
            if child_id not in expanded:
                expanded.add(child_id)
                pending.append(child_id)
    return expanded


def _download_eligible(row: Mapping[str, Any]) -> bool:
    return row["update_type"] not in {"Category", "Detectoid"}


def _language_matches(update_languages: list[str], selected_languages: list[str]) -> bool:
    if selected_languages == ["all"]:
        return True
    normalized = {item.casefold() for item in update_languages}
    selected = {item.casefold() for item in selected_languages}
    return not normalized or bool(normalized & selected)


def _update_matches_download_filters(row: Mapping[str, Any], filters: dict[str, str]) -> bool:
    categories = set(json.loads(row["category_ids_json"] or "[]"))
    products = {item.casefold() for item in json.loads(row["products_json"] or "[]")}
    for key, value in filters.items():
        normalized = value.strip().casefold()
        if key == "product":
            if normalized not in products and _normalize_guid(value) not in categories:
                return False
        elif key == "classification":
            if (
                normalized != str(row["classification"] or "").casefold()
                and _normalize_guid(value) not in categories
            ):
                return False
        elif key in {"is_declined", "is_superseded", "content_ready"}:
            expected = normalized in {"1", "true", "yes"}
            if bool(row[key]) != expected:
                return False
        elif str(row[key] or "").casefold() != normalized:
            return False
    return True


def _hash_file(path: Path, algorithm: str) -> str:
    digest = hashlib.new(algorithm)
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _friendly_os_name_from_build(build: object) -> str | None:
    value = str(build or "").strip().split(".", 1)[0]
    names = {
        "9600": "Windows Server 2012 R2 or Windows 8.1",
        "14393": "Windows Server 2016 or Windows 10 version 1607",
        "17763": "Windows Server 2019 or Windows 10 version 1809",
        "19044": "Windows 10 version 21H2",
        "19045": "Windows 10 version 22H2",
        "20348": "Windows Server 2022",
        "26100": "Windows Server 2025 or Windows 11 version 24H2",
        "26200": "Windows 11 version 25H2",
    }
    return names.get(value)


def _verify_platform_signature(path: Path) -> dict[str, str | None]:
    checked_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    signable_extensions = {
        ".cab",
        ".cat",
        ".dll",
        ".exe",
        ".msi",
        ".msp",
        ".msu",
        ".ps1",
        ".sys",
    }
    if path.suffix.casefold() not in signable_extensions:
        return {
            "status": "not_applicable",
            "subject": None,
            "thumbprint": None,
            "checked_at": checked_at,
            "method": "digest-only-non-signable-format",
        }
    if os.name != "nt":
        return {
            "status": "platform_unavailable",
            "subject": None,
            "thumbprint": None,
            "checked_at": checked_at,
            "method": "windows-authenticode-unavailable",
        }
    executable = shutil.which("powershell.exe") or shutil.which("pwsh")
    if executable is None:
        return {
            "status": "platform_unavailable",
            "subject": None,
            "thumbprint": None,
            "checked_at": checked_at,
            "method": "windows-authenticode-unavailable",
        }
    script = (
        "$ErrorActionPreference='Stop';"
        "Import-Module (Join-Path $PSHOME "
        "'Modules\\Microsoft.PowerShell.Security\\Microsoft.PowerShell.Security.psd1') -Force;"
        "$s=Get-AuthenticodeSignature -LiteralPath $env:WSUS_SIGNATURE_PATH;"
        "[ordered]@{status=$s.Status.ToString().ToLowerInvariant();"
        "subject=$s.SignerCertificate.Subject;"
        "thumbprint=$s.SignerCertificate.Thumbprint}|ConvertTo-Json -Compress"
    )
    try:
        completed = subprocess.run(
            [
                executable,
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ],
            capture_output=True,
            check=False,
            env={**os.environ, "WSUS_SIGNATURE_PATH": str(path)},
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {
            "status": "verification_error",
            "subject": None,
            "thumbprint": None,
            "checked_at": checked_at,
            "method": "windows-authenticode",
        }
    if completed.returncode:
        return {
            "status": "verification_error",
            "subject": None,
            "thumbprint": None,
            "checked_at": checked_at,
            "method": "windows-authenticode",
        }
    try:
        result = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return {
            "status": "verification_error",
            "subject": None,
            "thumbprint": None,
            "checked_at": checked_at,
            "method": "windows-authenticode",
        }
    return {
        "status": str(result.get("status") or "verification_error").casefold(),
        "subject": str(result["subject"]) if result.get("subject") else None,
        "thumbprint": str(result["thumbprint"]) if result.get("thumbprint") else None,
        "checked_at": checked_at,
        "method": "windows-authenticode",
    }


def _download_content_file(
    url: str,
    destination: Path,
    byte_limit: int,
    job_id: int,
    digest_algorithm: str,
    digest_hex: str,
    sha256_hex: str | None,
    expected_bytes: int | None,
    proxy_url: str | None = None,
) -> int:
    _validate_microsoft_content_url(url)
    if byte_limit <= 0:
        raise ValueError("content job byte limit was exhausted")
    temporary = destination.with_name(f"{destination.name}.part-{job_id}")
    try:
        request = Request(url, headers={"User-Agent": "WSUS-Research-Server/0.2"})
        with _open_content_request(request, timeout=60, proxy_url=proxy_url) as response:
            _validate_microsoft_content_url(response.geturl())
            content_length = response.headers.get("Content-Length")
            if content_length and int(content_length) > byte_limit:
                raise ValueError(
                    f"content length {content_length} exceeds remaining job limit {byte_limit}"
                )
            total = 0
            with temporary.open("wb") as handle:
                while True:
                    chunk = response.read(min(1024 * 1024, byte_limit - total + 1))
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > byte_limit:
                        raise ValueError(f"content download exceeded job limit {byte_limit}")
                    handle.write(chunk)
        if expected_bytes is not None and total != expected_bytes:
            raise ValueError(
                f"downloaded size mismatch: expected {expected_bytes}, observed {total}"
            )
        if _hash_file(temporary, digest_algorithm) != digest_hex.casefold():
            raise ValueError(f"downloaded {digest_algorithm.upper()} digest mismatch")
        if sha256_hex and _hash_file(temporary, "sha256") != sha256_hex.casefold():
            raise ValueError("downloaded SHA-256 digest mismatch")
        temporary.replace(destination)
        return total
    finally:
        temporary.unlink(missing_ok=True)


def _validate_microsoft_content_url(url: str) -> None:
    parsed = urlsplit(url)
    host = (parsed.hostname or "").casefold()
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("content URL must use HTTP or HTTPS")
    if parsed.username or parsed.password:
        raise ValueError("content URL cannot contain credentials")
    if host != "download.windowsupdate.com" and not host.endswith(".download.windowsupdate.com"):
        raise ValueError("content URL host is not an allowlisted Microsoft Update domain")


class _ValidatedContentRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _validate_microsoft_content_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open_content_request(request: Request, timeout: int, proxy_url: str | None = None):
    handlers: list[Any] = [_ValidatedContentRedirectHandler()]
    if proxy_url:
        parsed = urlsplit(proxy_url)
        if (
            parsed.scheme != "http"
            or not parsed.hostname
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("content proxy URL must be a path-free HTTP URL")
        handlers.insert(0, ProxyHandler({"http": proxy_url, "https": proxy_url}))
    return build_opener(*handlers).open(request, timeout=timeout)


def _language_to_lcid(value: str) -> int:
    if value.isdigit() and int(value) > 0:
        return int(value)
    normalized = value.casefold().replace("-", "_")
    matches = sorted(
        key
        for key, name in locale.windows_locale.items()
        if name.casefold() == normalized
        or ("_" not in normalized and name.casefold().split("_", 1)[0] == normalized)
    )
    if not matches:
        raise ValueError(f"language has no Windows LCID mapping: {value}")
    if normalized == "en" and 1033 in matches:
        return 1033
    return matches[0]


def _redact_headers(
    headers: dict[str, str], sensitive_headers: set[str]
) -> tuple[dict[str, str], list[str]]:
    safe: dict[str, str] = {}
    redacted: list[str] = []
    for key, value in headers.items():
        if key.lower() in sensitive_headers:
            safe[key] = "[REDACTED]"
            redacted.append(key)
        else:
            safe[key] = value
    return safe, sorted(redacted, key=str.lower)


def _extract_agent_version(user_agent: str | None) -> str | None:
    if not user_agent:
        return None
    match = re.search(r"(?:Windows-Update-Agent|WindowsUpdateAgent)[/ ]([0-9.]+)", user_agent, re.I)
    return match.group(1) if match else None


def _last_insert_id(cursor: BufferedResult) -> int:
    if cursor.lastrowid is None:
        raise RuntimeError("Database insert did not return a row ID")
    return int(cursor.lastrowid)


def _sql_filter_value(key: str, value: str) -> Any:
    if key in {
        "id",
        "revision_id",
        "group_id",
        "source_session_id",
        "scenario_id",
        "host_id",
        "managed_host_id",
        "link_order",
        "precedence",
    }:
        try:
            return int(value)
        except ValueError:
            return -1
    if key in {
        "reboot_required",
        "is_declined",
        "is_superseded",
        "is_assigned",
        "is_leaf",
        "download_selected",
        "content_ready",
        "is_default",
        "cancel_requested",
        "enabled",
        "enforced",
        "block_inheritance",
        "emergency",
        "requires_second_approval",
    }:
        return int(value.strip().lower() in {"1", "true", "yes"})
    return value


def _normalize_guid(value: str) -> str:
    return value.strip().strip("{}").lower()


def _normalize_policy_setting_key(value: str) -> str:
    return value.strip().replace("\\", "/").lower()


def _optional_bool_int(value: Any) -> int | None:
    return None if value is None else int(bool(value))


def _canonical_json_text(value: Any) -> str:
    try:
        parsed = json.loads(str(value))
    except (json.JSONDecodeError, TypeError):
        parsed = value
    return json.dumps(parsed, sort_keys=True, separators=(",", ":"))


def _collection_envelope(
    items: list[dict[str, Any]],
    page: int,
    page_size: int,
    total: int,
    search: str,
    sort: str,
    order: str,
    filters: dict[str, str],
) -> dict[str, Any]:
    return {
        "items": items,
        "page": page,
        "page_size": page_size,
        "total": total,
        "page_count": (total + page_size - 1) // page_size if total else 0,
        "query": {
            "search": search,
            "sort": sort,
            "order": order,
            "filters": filters,
        },
    }


def _group_payload(row: CompatRow) -> dict[str, Any]:
    rule_json = row["rule_json"] if "rule_json" in row else None
    result = {
        "id": int(row["id"]),
        "name": row["name"],
        "type": row["type"] or "wsus",
        "parent_id": int(row["parent_id"]) if row["parent_id"] is not None else None,
        "builtin_key": row["builtin_key"],
        "is_builtin": bool(row["builtin_key"]),
        "inherit_approvals": bool(row["inherit_approvals"]),
        "description": row["description"],
        "member_count": int(row["member_count"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"] or row["created_at"],
    }
    if result["type"] == "dynamic":
        result["rule"] = json.loads(rule_json) if rule_json else None
        result["last_evaluated_at"] = (
            row["last_evaluated_at"] if "last_evaluated_at" in row else None
        )
        result["last_evaluation_count"] = int(
            (row["last_evaluation_count"] if "last_evaluation_count" in row else 0) or 0
        )
        result["last_error"] = row["last_error"] if "last_error" in row else None
    return result


def _group_hierarchy_depths(rows: list[CompatRow]) -> dict[int, int]:
    parents: dict[int, int | None] = {
        int(row["id"]): int(row["parent_id"]) if row["parent_id"] is not None else None
        for row in rows
    }
    result: dict[int, int] = {}
    for group_id in parents:
        depth = 0
        current = group_id
        seen: set[int] = set()
        parent = parents.get(current)
        while parent is not None and current not in seen:
            seen.add(current)
            depth += 1
            current = parent
            parent = parents.get(current)
        result[group_id] = depth
    return result


def _dynamic_host_facts(
    host: CompatRow,
    tags: list[str],
    distinguished_names: list[str],
    compliance_states: list[str],
) -> dict[str, Any]:
    fqdn = str(host["fqdn"] or "")
    os_name = str(host["os_name"] or "")
    last_seen = _parse_timestamp(host["last_seen_at"])
    now = datetime.now(timezone.utc)
    return {
        "os_name": os_name,
        "os_build": str(host["os_build"] or ""),
        "architecture": str(host["architecture"] or ""),
        "device_type": "server" if "server" in os_name.lower() else "workstation",
        "reported_hostname": str(host["reported_hostname"] or ""),
        "fqdn": fqdn,
        "domain": fqdn.split(".", 1)[1] if "." in fqdn else "",
        "ad_ou": distinguished_names,
        "tag": tags,
        "scan_status": str(host["scan_status"] or "unknown"),
        "reboot_required": None
        if host["reboot_required"] is None
        else bool(host["reboot_required"]),
        "last_contact_days": None if last_seen is None else max(0, (now - last_seen).days),
        "compliance_state": compliance_states,
        "source": str(host["source"] or ""),
        "evidence_state": str(host["evidence_state"] or ""),
    }


def _dynamic_rule_matches(rule: dict[str, Any], facts: dict[str, Any]) -> bool:
    match = str(rule.get("match", "all"))
    conditions = rule.get("conditions")
    if match not in {"all", "any"} or not isinstance(conditions, list) or not conditions:
        raise ValueError("dynamic group rule is invalid")
    results = [_dynamic_condition_matches(item, facts) for item in conditions]
    return all(results) if match == "all" else any(results)


def _dynamic_condition_matches(condition: Any, facts: dict[str, Any]) -> bool:
    if not isinstance(condition, dict):
        raise ValueError("dynamic group condition is invalid")
    field = str(condition.get("field", ""))
    operator = str(condition.get("operator", ""))
    if field not in facts:
        raise ValueError(f"unsupported dynamic group field: {field}")
    actual = facts[field]
    expected = condition.get("value")
    if operator == "is_true":
        return actual is True
    if operator == "is_false":
        return actual is False
    if operator in {"greater_than", "less_than"}:
        if actual is None or isinstance(actual, bool) or not isinstance(expected, int):
            return False
        return actual > expected if operator == "greater_than" else actual < expected
    actual_values = actual if isinstance(actual, list) else [actual]
    normalized_actual = [str(item).casefold() for item in actual_values if item is not None]
    if operator in {"in", "not_in"}:
        if not isinstance(expected, list):
            raise ValueError(f"{operator} requires a list")
        choices = {str(item).casefold() for item in expected}
        matched = any(item in choices for item in normalized_actual)
        return not matched if operator == "not_in" else matched
    expected_text = str(expected).casefold()
    if operator in {"equals", "not_equals"}:
        matched = any(item == expected_text for item in normalized_actual)
        return not matched if operator == "not_equals" else matched
    if operator == "contains":
        return any(expected_text in item for item in normalized_actual)
    if operator == "starts_with":
        return any(item.startswith(expected_text) for item in normalized_actual)
    if operator == "ends_with":
        return any(item.endswith(expected_text) for item in normalized_actual)
    raise ValueError(f"unsupported dynamic group operator: {operator}")


def _parse_timestamp(value: Any) -> datetime | None:
    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _report_schedule_payload(row: dict[str, Any]) -> dict[str, Any]:
    result = dict(row)
    result["enabled"] = bool(result.get("enabled"))
    return result


def _approval_template_payload(row: dict[str, Any]) -> dict[str, Any]:
    result = dict(row)
    result["emergency"] = bool(result.get("emergency"))
    result["requires_second_approval"] = bool(result.get("requires_second_approval"))
    return result


def _automatic_approval_rule_payload(row: dict[str, Any]) -> dict[str, Any]:
    result = dict(row)
    result["enabled"] = bool(result.get("enabled"))
    result["classifications"] = json.loads(result.pop("classifications_json", "[]") or "[]")
    result["products"] = json.loads(result.pop("products_json", "[]") or "[]")
    result["group_ids"] = [
        int(value) for value in json.loads(result.pop("group_ids_json", "[]") or "[]")
    ]
    return result


def _approval_policy_from_row(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "justification": row.get("justification"),
        "deadline_at": row.get("deadline_at"),
        "expires_at": row.get("expires_at"),
        "maintenance_window": row.get("maintenance_window"),
        "reboot_policy": row.get("reboot_policy") or "respect_client_policy",
        "emergency": bool(row.get("emergency")),
        "requires_second_approval": bool(row.get("requires_second_approval")),
        "template_name": row.get("template_name"),
    }


def _compliance_exception_payload(row: CompatRow) -> dict[str, Any]:
    expires_at = _parse_timestamp(row["expires_at"])
    effective_state = str(row["state"])
    if effective_state == "active" and expires_at is not None:
        if expires_at <= datetime.now(timezone.utc):
            effective_state = "expired"
    return {
        "id": int(row["id"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "expires_at": row["expires_at"],
        "revoked_at": row["revoked_at"],
        "scope_type": row["scope_type"],
        "host_id": int(row["host_id"]) if row["host_id"] is not None else None,
        "update_id": row["update_id"],
        "group_id": int(row["group_id"]) if row["group_id"] is not None else None,
        "reason": row["reason"],
        "justification": row["justification"],
        "state": row["state"],
        "effective_state": effective_state,
        "created_by": row["created_by"],
        "revoked_by": row["revoked_by"],
        "revocation_reason": row["revocation_reason"],
        "evidence_reference": row["evidence_reference"],
        "alters_compliance_evidence": False,
    }


def _remediation_payload(row: CompatRow) -> dict[str, Any]:
    state = str(row["state"])
    effective_state = state
    if state == "suppressed":
        expires = _parse_timestamp(row["suppression_expires_at"])
        if expires is not None and expires <= datetime.now(timezone.utc):
            effective_state = "open"
    return {
        "id": int(row["id"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "completed_at": row["completed_at"],
        "kind": row["kind"],
        "state": state,
        "effective_state": effective_state,
        "severity": row["severity"],
        "object_type": row["object_type"],
        "object_id": row["object_id"],
        "summary": row["summary"],
        "details": json.loads(row["details_json"] or "{}"),
        "owner": row["owner"],
        "reason": row["reason"],
        "suppression_expires_at": row["suppression_expires_at"],
        "created_by": row["created_by"],
        "updated_by": row["updated_by"],
        "correlation_id": row["correlation_id"],
    }


def _management_update_payload(row: CompatRow) -> dict[str, Any]:
    return {
        "id": row["id"],
        "update_id": row["id"],
        "revision_id": int(row["revision_id"]),
        "revision_number": int(row["revision_number"]),
        "kb_ids": json.loads(row["kb_ids_json"] or "[]"),
        "title": row["title"],
        "classification": row["classification"],
        "products": json.loads(row["products_json"] or "[]"),
        "severity": row["severity"],
        "arrival_date": row["arrival_date"],
        "is_declined": bool(row["is_declined"]),
        "is_superseded": bool(row["is_superseded"]),
        "source": row["source"],
        "evidence_state": row["evidence_state"],
        "update_type": row["update_type"],
        "action": row["action"],
        "is_assigned": bool(row["is_assigned"]),
        "is_leaf": bool(row["is_leaf"]),
        "category_ids": json.loads(row["category_ids_json"] or "[]"),
        "languages": json.loads(row["languages_json"] or "[]"),
        "relationships": json.loads(row["relationships_json"] or "{}"),
        "unresolved_references": json.loads(row["unresolved_references_json"] or "[]"),
        "parser_warnings": json.loads(row["parser_warnings_json"] or "[]"),
        "raw_reference": json.loads(row["raw_reference_json"] or "{}"),
        "download_selected": bool(row["download_selected"]),
        "download_status": row["download_status"],
        "download_bytes": int(row["download_bytes"]),
        "downloaded_bytes": int(row["downloaded_bytes"]),
        "content_file_count": int(row["content_file_count"]),
        "content_ready": bool(row["content_ready"]),
        "download_error": row["download_error"],
        "provenance": {
            "core_extended_localized": row["source"],
            "evidence_state": row["evidence_state"],
            "deployment_action_and_assignment": "prototype-owned-configuration",
        },
    }


def _saved_view_payload(row: CompatRow) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "name": row["name"],
        "resource": row["resource"],
        "table_state": json.loads(row["table_state_json"] or "{}"),
        "actor": row["actor"],
        "is_default": bool(row["is_default"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _admin_scope_payload(row: CompatRow) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "principal_subject": row["principal_subject"],
        "name": row["name"],
        "ou_dns": json.loads(row["ou_dns_json"] or "[]"),
        "directory_groups": json.loads(row["directory_groups_json"] or "[]"),
        "wsus_group_ids": json.loads(row["wsus_group_ids_json"] or "[]"),
        "enabled": bool(row["enabled"]),
        "created_by": row["created_by"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _directory_ou_tree(computers: list[dict[str, Any]]) -> dict[str, Any]:
    root: dict[str, Any] = {
        "id": "domain-root",
        "name": "Domain joined",
        "distinguished_name": "",
        "object_type": "domain",
        "children": [],
        "computers": [],
    }
    for computer in computers:
        dn_parts = _split_distinguished_name(str(computer["distinguished_name"]))
        domain_parts = [part for part in dn_parts if part.upper().startswith("DC=")]
        if domain_parts and not root["distinguished_name"]:
            root["distinguished_name"] = ",".join(domain_parts)
            root["name"] = ".".join(part[3:] for part in domain_parts)
            root["id"] = root["distinguished_name"]
        containers = []
        for part in dn_parts[1:]:
            upper = part.upper()
            if upper.startswith(("OU=", "CN=")):
                containers.append(part)
        node = root
        for index, part in enumerate(reversed(containers)):
            prefix, _, value = part.partition("=")
            child_dn = ",".join(list(reversed(containers))[index:] + domain_parts)
            object_type = "organizationalUnit" if prefix.upper() == "OU" else "container"
            child = next(
                (
                    item
                    for item in node["children"]
                    if str(item.get("distinguished_name", "")).lower() == child_dn.lower()
                ),
                None,
            )
            if child is None:
                child = {
                    "id": child_dn,
                    "name": value,
                    "distinguished_name": child_dn,
                    "object_type": object_type,
                    "children": [],
                    "computers": [],
                }
                node["children"].append(child)
            node = child
        node["computers"].append(computer)
    return root


def _directory_lazy_index(
    computers: list[dict[str, Any]],
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    tree = _directory_ou_tree(computers)
    container_nodes: list[dict[str, Any]] = []
    computer_nodes: list[dict[str, Any]] = []

    def visit(node: dict[str, Any], parent_id: str | None) -> None:
        node_id = str(node["id"])
        payload = {
            "id": node_id,
            "parent_id": parent_id,
            "name": node["name"],
            "distinguished_name": node.get("distinguished_name") or None,
            "object_guid": None,
            "object_type": node["object_type"],
            "selectable": node["object_type"] != "domain",
            "has_children": bool(node["children"] or node["computers"]),
            "child_count": len(node["children"]) + len(node["computers"]),
            "evidence_state": "dn-derived-container",
        }
        if parent_id is None:
            root_payload.update(payload)
        else:
            container_nodes.append(payload)
        for child in node["children"]:
            visit(child, node_id)
        for computer in node["computers"]:
            computer_nodes.append(
                {
                    **computer,
                    "id": computer["selection_id"],
                    "computer_id": int(computer["id"]),
                    "parent_id": node_id,
                    "name": str(
                        computer.get("sam_account_name")
                        or computer.get("dns_host_name")
                        or computer["id"]
                    ).removesuffix("$"),
                    "node_type": "directoryComputer",
                }
            )

    root_payload: dict[str, Any] = {}
    visit(tree, None)
    return root_payload, container_nodes, computer_nodes


def _non_domain_tree_payload(host: dict[str, Any]) -> dict[str, Any]:
    return {
        **host,
        "id": f"wsus-host:{host['id']}",
        "host_id": int(host["id"]),
        "parent_id": "non-domain-root",
        "name": host.get("display_name") or host.get("reported_hostname") or host["id"],
        "distinguished_name": None,
        "object_guid": None,
        "object_type": "nonDomainComputer",
        "computer_type": "unknown",
        "domain_controller": None,
        "selectable": True,
        "has_children": False,
        "evidence_state": host.get("evidence_state") or "transport-observed",
    }


def _parent_distinguished_name(value: str) -> str | None:
    parts = _split_distinguished_name(value)
    return ",".join(parts[1:]) if len(parts) > 1 else None


def _raw_value(raw: Any, key: str) -> Any:
    if not isinstance(raw, dict):
        return None
    value = next(
        (value for name, value in raw.items() if str(name).casefold() == key.casefold()), None
    )
    if isinstance(value, (list, tuple)):
        return value[0] if value else None
    return value


def _guid_values(value: Any) -> set[str]:
    """Collect update GUIDs from nested relationship metadata."""
    found: set[str] = set()
    if isinstance(value, Mapping):
        for item in value.values():
            found.update(_guid_values(item))
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            found.update(_guid_values(item))
    elif isinstance(value, str) and re.fullmatch(
        r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", value
    ):
        found.add(value)
    return found


def _split_distinguished_name(value: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    escaped = False
    for char in value:
        if escaped:
            current.append(char)
            escaped = False
            continue
        if char == "\\":
            current.append(char)
            escaped = True
            continue
        if char == ",":
            part = "".join(current).strip()
            if part:
                parts.append(part)
            current = []
            continue
        current.append(char)
    part = "".join(current).strip()
    if part:
        parts.append(part)
    return parts


def _hash_local_password(password: str) -> str:
    iterations = 600_000
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def _verify_local_password(password: str, encoded: str) -> bool:
    try:
        algorithm, iterations_text, salt_text, expected_text = encoded.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        iterations = int(iterations_text)
        if iterations < 100_000 or iterations > 2_000_000:
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_text), iterations
        )
        return hmac.compare_digest(digest, bytes.fromhex(expected_text))
    except (ValueError, TypeError):
        return False
