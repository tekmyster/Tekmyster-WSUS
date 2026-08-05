from __future__ import annotations

import argparse
import json
import os
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic.dataclasses import dataclass

from .directory_config import load_directory_config


@dataclass(frozen=True)
class Settings:
    deployment_mode: str = "lab"
    host: str = "127.0.0.1"
    port: int = 8080
    admin_host: str = "127.0.0.1"
    admin_port: int = 8081
    admin_token: str | None = None
    initial_admin_setup_token: str | None = None
    auth_mode: str = "bootstrap"
    oidc_issuer: str | None = None
    oidc_audience: str | None = None
    oidc_jwks_uri: str | None = None
    oidc_username_claim: str = "preferred_username"
    oidc_groups_claim: str = "groups"
    oidc_roles_claim: str = "roles"
    oidc_group_role_mappings: tuple[str, ...] = ()
    directory_enabled: bool = False
    directory_url: str | None = None
    directory_domain: str | None = None
    directory_base_dn: str | None = None
    directory_bind_dn: str | None = None
    directory_bind_password: str | None = None
    directory_validate_tls: bool = True
    directory_ca_file: str | None = None
    directory_computer_search_base: str | None = None
    directory_user_search_base: str | None = None
    directory_group_search_base: str | None = None
    directory_sync_interval_minutes: int = 60
    directory_group_role_mappings: tuple[str, ...] = ()
    directory_session_minutes: int = 60
    directory_config_path: str = "work/directory-config.json"
    direct_deployment_enabled: bool = False
    direct_deployment_powershell_executable: str = (
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    )
    direct_deployment_winrm_port: int = 5986
    direct_deployment_allowed_dns_suffixes: tuple[str, ...] = ()
    direct_deployment_max_timeout_seconds: int = 900
    direct_deployment_max_output_bytes: int = 262_144
    api_token_pepper: str | None = None
    disable_admin: bool = False
    allow_non_loopback_admin: bool = False
    allowed_client_addresses: tuple[str, ...] = ("127.0.0.1", "::1")
    database_path: str = "data/wsus_research.sqlite3"
    content_dir: str = "content"
    report_dir: str = "reports"
    log_raw_payloads: bool = True
    tls_cert: str | None = None
    tls_key: str | None = None
    admin_tls_cert: str | None = None
    admin_tls_key: str | None = None
    max_request_body_bytes: int = 10 * 1024 * 1024
    max_admin_request_body_bytes: int = 1024 * 1024
    wsus_requests_per_minute: int = 1200
    admin_requests_per_minute: int = 600
    max_capture_rows: int = 10_000
    redacted_headers: tuple[str, ...] = (
        "authorization",
        "cookie",
        "proxy-authorization",
        "set-cookie",
        "x-admin-token",
    )
    metadata_fixture_path: str | None = None
    approved_update_ids: tuple[str, ...] = ()
    serve_fixture_content: bool = False
    plugin_modules: tuple[str, ...] = ()
    required_plugin_modules: tuple[str, ...] = ()
    synchronization_enabled: bool = False
    synchronization_upstream_url: str = "https://sws.update.microsoft.com"
    synchronization_account_name: str = "wsus-research"
    synchronization_account_guid: str = "10000000-0000-0000-0000-000000000001"
    synchronization_protocol_version: str = "1.20"
    synchronization_interval_minutes: int = 360
    synchronization_on_startup: bool = True
    synchronization_max_revisions: int = 150_000
    synchronization_timeout_seconds: int = 300
    synchronization_evidence_dir: str = "work/synchronization"
    synchronization_proxy_url: str | None = None
    automatic_approval_enabled: bool = False
    automatic_approval_group: str = "controlled-lab-default"
    automatic_content_download: bool = False
    automatic_content_max_bytes: int = 1024 * 1024 * 1024
    group_policy_write_enabled: bool = False
    group_policy_domain: str | None = None
    group_policy_server: str | None = None
    group_policy_backup_dir: str | None = None
    group_policy_authorized_targets: tuple[str, ...] = ()
    group_policy_powershell_executable: str = (
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    )


def _bool(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _load_file(path: str | None) -> dict[str, Any]:
    if not path:
        return {}
    config_path = Path(path)
    if not config_path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")
    with config_path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("Config file must contain a JSON object")
    return data


def load_settings(argv: list[str] | None = None) -> Settings:
    parser = argparse.ArgumentParser(description="Tekmyster WSUS Windows-compatible server")
    parser.add_argument("--deployment-mode", choices=("lab", "production"))
    parser.add_argument("--host")
    parser.add_argument("--port", type=int)
    parser.add_argument("--admin-host")
    parser.add_argument("--admin-port", type=int)
    parser.add_argument("--admin-token")
    parser.add_argument("--auth-mode", choices=("bootstrap", "local", "oidc", "ad"))
    parser.add_argument("--oidc-issuer")
    parser.add_argument("--oidc-audience")
    parser.add_argument("--oidc-jwks-uri")
    parser.add_argument("--oidc-group-role", action="append", default=[])
    parser.add_argument("--api-token-pepper")
    parser.add_argument("--disable-admin", action="store_true")
    parser.add_argument("--allow-non-loopback-admin", action="store_true")
    parser.add_argument("--allowed-client", action="append", default=[])
    parser.add_argument("--db")
    parser.add_argument("--content-dir")
    parser.add_argument("--report-dir")
    parser.add_argument("--no-raw-payloads", action="store_true")
    parser.add_argument("--tls-cert")
    parser.add_argument("--tls-key")
    parser.add_argument("--admin-tls-cert")
    parser.add_argument("--admin-tls-key")
    parser.add_argument("--max-request-body-bytes", type=int)
    parser.add_argument("--max-admin-request-body-bytes", type=int)
    parser.add_argument("--wsus-requests-per-minute", type=int)
    parser.add_argument("--admin-requests-per-minute", type=int)
    parser.add_argument("--max-capture-rows", type=int)
    parser.add_argument("--redact-header", action="append", default=[])
    parser.add_argument("--metadata-fixture")
    parser.add_argument("--approve-update-id", action="append", default=[])
    parser.add_argument("--serve-fixture-content", action="store_true")
    parser.add_argument("--plugin", action="append", default=[])
    parser.add_argument("--required-plugin", action="append", default=[])
    parser.add_argument("--enable-synchronization", action="store_true")
    parser.add_argument("--no-synchronization-on-startup", action="store_true")
    parser.add_argument("--synchronization-upstream-url")
    parser.add_argument("--synchronization-account-name")
    parser.add_argument("--synchronization-account-guid")
    parser.add_argument("--synchronization-interval-minutes", type=int)
    parser.add_argument("--synchronization-max-revisions", type=int)
    parser.add_argument("--synchronization-timeout-seconds", type=int)
    parser.add_argument("--synchronization-evidence-dir")
    parser.add_argument("--enable-automatic-approval", action="store_true")
    parser.add_argument("--automatic-content-download", action="store_true")
    parser.add_argument("--automatic-content-max-bytes", type=int)
    parser.add_argument("--enable-group-policy-write", action="store_true")
    parser.add_argument("--group-policy-domain")
    parser.add_argument("--group-policy-server")
    parser.add_argument("--group-policy-backup-dir")
    parser.add_argument("--group-policy-authorized-target", action="append", default=[])
    parser.add_argument("--group-policy-powershell-executable")
    args = parser.parse_args(argv)

    settings = Settings()
    file_values = _load_file(os.environ.get("WSUS_RESEARCH_CONFIG"))
    if file_values:
        settings = replace(settings, **file_values)
    directory_config_path = os.environ.get(
        "WSUS_RESEARCH_DIRECTORY_CONFIG", settings.directory_config_path
    )
    directory_values = load_directory_config(directory_config_path)
    if directory_values:
        settings = replace(settings, **directory_values)
    settings = replace(settings, directory_config_path=directory_config_path)

    env_updates: dict[str, Any] = {}
    if os.environ.get("WSUS_RESEARCH_DEPLOYMENT_MODE"):
        env_updates["deployment_mode"] = os.environ["WSUS_RESEARCH_DEPLOYMENT_MODE"]
    if os.environ.get("WSUS_RESEARCH_HOST"):
        env_updates["host"] = os.environ["WSUS_RESEARCH_HOST"]
    if os.environ.get("WSUS_RESEARCH_PORT"):
        env_updates["port"] = int(os.environ["WSUS_RESEARCH_PORT"])
    if os.environ.get("WSUS_RESEARCH_ADMIN_HOST"):
        env_updates["admin_host"] = os.environ["WSUS_RESEARCH_ADMIN_HOST"]
    if os.environ.get("WSUS_RESEARCH_ADMIN_PORT"):
        env_updates["admin_port"] = int(os.environ["WSUS_RESEARCH_ADMIN_PORT"])
    if os.environ.get("WSUS_RESEARCH_ADMIN_TOKEN"):
        env_updates["admin_token"] = os.environ["WSUS_RESEARCH_ADMIN_TOKEN"]
    setup_token = os.environ.get("WSUS_RESEARCH_INITIAL_ADMIN_SETUP_TOKEN")
    setup_token_file = os.environ.get("WSUS_RESEARCH_INITIAL_ADMIN_SETUP_TOKEN_FILE")
    if setup_token and setup_token_file:
        raise ValueError(
            "configure only one of WSUS_RESEARCH_INITIAL_ADMIN_SETUP_TOKEN or "
            "WSUS_RESEARCH_INITIAL_ADMIN_SETUP_TOKEN_FILE"
        )
    if setup_token_file:
        secret_path = Path(setup_token_file)
        if not secret_path.is_file():
            raise ValueError("initial administrator setup token file does not exist")
        if secret_path.stat().st_size > 4096:
            raise ValueError("initial administrator setup token file is too large")
        setup_token = secret_path.read_text(encoding="utf-8").strip()
    if setup_token:
        env_updates["initial_admin_setup_token"] = setup_token
    if os.environ.get("WSUS_RESEARCH_AUTH_MODE"):
        env_updates["auth_mode"] = os.environ["WSUS_RESEARCH_AUTH_MODE"]
    if os.environ.get("WSUS_RESEARCH_OIDC_ISSUER"):
        env_updates["oidc_issuer"] = os.environ["WSUS_RESEARCH_OIDC_ISSUER"]
    if os.environ.get("WSUS_RESEARCH_OIDC_AUDIENCE"):
        env_updates["oidc_audience"] = os.environ["WSUS_RESEARCH_OIDC_AUDIENCE"]
    if os.environ.get("WSUS_RESEARCH_OIDC_JWKS_URI"):
        env_updates["oidc_jwks_uri"] = os.environ["WSUS_RESEARCH_OIDC_JWKS_URI"]
    if os.environ.get("WSUS_RESEARCH_OIDC_GROUP_ROLE_MAPPINGS"):
        env_updates["oidc_group_role_mappings"] = tuple(
            item.strip()
            for item in os.environ["WSUS_RESEARCH_OIDC_GROUP_ROLE_MAPPINGS"].split(",")
            if item.strip()
        )
    if os.environ.get("WSUS_RESEARCH_API_TOKEN_PEPPER"):
        env_updates["api_token_pepper"] = os.environ["WSUS_RESEARCH_API_TOKEN_PEPPER"]
    directory_env = {
        "WSUS_RESEARCH_DIRECTORY_URL": "directory_url",
        "WSUS_RESEARCH_DIRECTORY_DOMAIN": "directory_domain",
        "WSUS_RESEARCH_DIRECTORY_BASE_DN": "directory_base_dn",
        "WSUS_RESEARCH_DIRECTORY_BIND_DN": "directory_bind_dn",
        "WSUS_RESEARCH_DIRECTORY_BIND_PASSWORD": "directory_bind_password",
        "WSUS_RESEARCH_DIRECTORY_CA_FILE": "directory_ca_file",
        "WSUS_RESEARCH_DIRECTORY_COMPUTER_SEARCH_BASE": "directory_computer_search_base",
        "WSUS_RESEARCH_DIRECTORY_USER_SEARCH_BASE": "directory_user_search_base",
        "WSUS_RESEARCH_DIRECTORY_GROUP_SEARCH_BASE": "directory_group_search_base",
    }
    for env_name, field_name in directory_env.items():
        if os.environ.get(env_name):
            env_updates[field_name] = os.environ[env_name]
    if os.environ.get("WSUS_RESEARCH_DIRECTORY_ENABLED"):
        env_updates["directory_enabled"] = _bool(os.environ["WSUS_RESEARCH_DIRECTORY_ENABLED"])
    if os.environ.get("WSUS_RESEARCH_DIRECTORY_VALIDATE_TLS"):
        env_updates["directory_validate_tls"] = _bool(
            os.environ["WSUS_RESEARCH_DIRECTORY_VALIDATE_TLS"]
        )
    if os.environ.get("WSUS_RESEARCH_DIRECTORY_SYNC_INTERVAL_MINUTES"):
        env_updates["directory_sync_interval_minutes"] = int(
            os.environ["WSUS_RESEARCH_DIRECTORY_SYNC_INTERVAL_MINUTES"]
        )
    if os.environ.get("WSUS_RESEARCH_DIRECTORY_SESSION_MINUTES"):
        env_updates["directory_session_minutes"] = int(
            os.environ["WSUS_RESEARCH_DIRECTORY_SESSION_MINUTES"]
        )
    if os.environ.get("WSUS_RESEARCH_DIRECTORY_GROUP_ROLE_MAPPINGS"):
        env_updates["directory_group_role_mappings"] = tuple(
            item.strip()
            for item in os.environ["WSUS_RESEARCH_DIRECTORY_GROUP_ROLE_MAPPINGS"].split(";")
            if item.strip()
        )
    if os.environ.get("WSUS_RESEARCH_DIRECT_DEPLOYMENT_ENABLED"):
        env_updates["direct_deployment_enabled"] = _bool(
            os.environ["WSUS_RESEARCH_DIRECT_DEPLOYMENT_ENABLED"]
        )
    if os.environ.get("WSUS_RESEARCH_DIRECT_DEPLOYMENT_POWERSHELL_EXECUTABLE"):
        env_updates["direct_deployment_powershell_executable"] = os.environ[
            "WSUS_RESEARCH_DIRECT_DEPLOYMENT_POWERSHELL_EXECUTABLE"
        ]
    if os.environ.get("WSUS_RESEARCH_DIRECT_DEPLOYMENT_WINRM_PORT"):
        env_updates["direct_deployment_winrm_port"] = int(
            os.environ["WSUS_RESEARCH_DIRECT_DEPLOYMENT_WINRM_PORT"]
        )
    if os.environ.get("WSUS_RESEARCH_DIRECT_DEPLOYMENT_ALLOWED_DNS_SUFFIXES"):
        env_updates["direct_deployment_allowed_dns_suffixes"] = tuple(
            item.strip().lower()
            for item in os.environ["WSUS_RESEARCH_DIRECT_DEPLOYMENT_ALLOWED_DNS_SUFFIXES"].split(
                ","
            )
            if item.strip()
        )
    if os.environ.get("WSUS_RESEARCH_DIRECT_DEPLOYMENT_MAX_TIMEOUT_SECONDS"):
        env_updates["direct_deployment_max_timeout_seconds"] = int(
            os.environ["WSUS_RESEARCH_DIRECT_DEPLOYMENT_MAX_TIMEOUT_SECONDS"]
        )
    if os.environ.get("WSUS_RESEARCH_DIRECT_DEPLOYMENT_MAX_OUTPUT_BYTES"):
        env_updates["direct_deployment_max_output_bytes"] = int(
            os.environ["WSUS_RESEARCH_DIRECT_DEPLOYMENT_MAX_OUTPUT_BYTES"]
        )
    if os.environ.get("WSUS_RESEARCH_DISABLE_ADMIN"):
        env_updates["disable_admin"] = _bool(os.environ["WSUS_RESEARCH_DISABLE_ADMIN"])
    if os.environ.get("WSUS_RESEARCH_ALLOW_NON_LOOPBACK_ADMIN"):
        env_updates["allow_non_loopback_admin"] = _bool(
            os.environ["WSUS_RESEARCH_ALLOW_NON_LOOPBACK_ADMIN"]
        )
    if os.environ.get("WSUS_RESEARCH_ALLOWED_CLIENTS"):
        env_updates["allowed_client_addresses"] = tuple(
            item.strip()
            for item in os.environ["WSUS_RESEARCH_ALLOWED_CLIENTS"].split(",")
            if item.strip()
        )
    if os.environ.get("WSUS_RESEARCH_DB"):
        env_updates["database_path"] = os.environ["WSUS_RESEARCH_DB"]
    if os.environ.get("WSUS_RESEARCH_CONTENT_DIR"):
        env_updates["content_dir"] = os.environ["WSUS_RESEARCH_CONTENT_DIR"]
    if os.environ.get("WSUS_RESEARCH_REPORT_DIR"):
        env_updates["report_dir"] = os.environ["WSUS_RESEARCH_REPORT_DIR"]
    if os.environ.get("WSUS_RESEARCH_LOG_RAW_PAYLOADS"):
        env_updates["log_raw_payloads"] = _bool(os.environ["WSUS_RESEARCH_LOG_RAW_PAYLOADS"])
    if os.environ.get("WSUS_RESEARCH_TLS_CERT"):
        env_updates["tls_cert"] = os.environ["WSUS_RESEARCH_TLS_CERT"]
    if os.environ.get("WSUS_RESEARCH_TLS_KEY"):
        env_updates["tls_key"] = os.environ["WSUS_RESEARCH_TLS_KEY"]
    if os.environ.get("WSUS_RESEARCH_ADMIN_TLS_CERT"):
        env_updates["admin_tls_cert"] = os.environ["WSUS_RESEARCH_ADMIN_TLS_CERT"]
    if os.environ.get("WSUS_RESEARCH_ADMIN_TLS_KEY"):
        env_updates["admin_tls_key"] = os.environ["WSUS_RESEARCH_ADMIN_TLS_KEY"]
    if os.environ.get("WSUS_RESEARCH_MAX_REQUEST_BODY_BYTES"):
        env_updates["max_request_body_bytes"] = int(
            os.environ["WSUS_RESEARCH_MAX_REQUEST_BODY_BYTES"]
        )
    if os.environ.get("WSUS_RESEARCH_MAX_ADMIN_REQUEST_BODY_BYTES"):
        env_updates["max_admin_request_body_bytes"] = int(
            os.environ["WSUS_RESEARCH_MAX_ADMIN_REQUEST_BODY_BYTES"]
        )
    if os.environ.get("WSUS_RESEARCH_WSUS_REQUESTS_PER_MINUTE"):
        env_updates["wsus_requests_per_minute"] = int(
            os.environ["WSUS_RESEARCH_WSUS_REQUESTS_PER_MINUTE"]
        )
    if os.environ.get("WSUS_RESEARCH_ADMIN_REQUESTS_PER_MINUTE"):
        env_updates["admin_requests_per_minute"] = int(
            os.environ["WSUS_RESEARCH_ADMIN_REQUESTS_PER_MINUTE"]
        )
    if os.environ.get("WSUS_RESEARCH_MAX_CAPTURE_ROWS"):
        env_updates["max_capture_rows"] = int(os.environ["WSUS_RESEARCH_MAX_CAPTURE_ROWS"])
    if os.environ.get("WSUS_RESEARCH_REDACTED_HEADERS"):
        env_updates["redacted_headers"] = tuple(
            item.strip().lower()
            for item in os.environ["WSUS_RESEARCH_REDACTED_HEADERS"].split(",")
            if item.strip()
        )
    if os.environ.get("WSUS_RESEARCH_METADATA_FIXTURE"):
        env_updates["metadata_fixture_path"] = os.environ["WSUS_RESEARCH_METADATA_FIXTURE"]
    if os.environ.get("WSUS_RESEARCH_APPROVED_UPDATE_IDS"):
        env_updates["approved_update_ids"] = tuple(
            item.strip()
            for item in os.environ["WSUS_RESEARCH_APPROVED_UPDATE_IDS"].split(",")
            if item.strip()
        )
    if os.environ.get("WSUS_RESEARCH_SERVE_FIXTURE_CONTENT"):
        env_updates["serve_fixture_content"] = _bool(
            os.environ["WSUS_RESEARCH_SERVE_FIXTURE_CONTENT"]
        )
    if os.environ.get("WSUS_RESEARCH_PLUGINS"):
        env_updates["plugin_modules"] = tuple(
            item.strip() for item in os.environ["WSUS_RESEARCH_PLUGINS"].split(",") if item.strip()
        )
    if os.environ.get("WSUS_RESEARCH_REQUIRED_PLUGINS"):
        env_updates["required_plugin_modules"] = tuple(
            item.strip()
            for item in os.environ["WSUS_RESEARCH_REQUIRED_PLUGINS"].split(",")
            if item.strip()
        )
    if os.environ.get("WSUS_RESEARCH_SYNCHRONIZATION_ENABLED"):
        env_updates["synchronization_enabled"] = _bool(
            os.environ["WSUS_RESEARCH_SYNCHRONIZATION_ENABLED"]
        )
    if os.environ.get("WSUS_RESEARCH_SYNCHRONIZATION_ON_STARTUP"):
        env_updates["synchronization_on_startup"] = _bool(
            os.environ["WSUS_RESEARCH_SYNCHRONIZATION_ON_STARTUP"]
        )
    if os.environ.get("WSUS_RESEARCH_SYNCHRONIZATION_UPSTREAM_URL"):
        env_updates["synchronization_upstream_url"] = os.environ[
            "WSUS_RESEARCH_SYNCHRONIZATION_UPSTREAM_URL"
        ]
    if os.environ.get("WSUS_RESEARCH_SYNCHRONIZATION_ACCOUNT_NAME"):
        env_updates["synchronization_account_name"] = os.environ[
            "WSUS_RESEARCH_SYNCHRONIZATION_ACCOUNT_NAME"
        ]
    if os.environ.get("WSUS_RESEARCH_SYNCHRONIZATION_ACCOUNT_GUID"):
        env_updates["synchronization_account_guid"] = os.environ[
            "WSUS_RESEARCH_SYNCHRONIZATION_ACCOUNT_GUID"
        ]
    if os.environ.get("WSUS_RESEARCH_SYNCHRONIZATION_INTERVAL_MINUTES"):
        env_updates["synchronization_interval_minutes"] = int(
            os.environ["WSUS_RESEARCH_SYNCHRONIZATION_INTERVAL_MINUTES"]
        )
    if os.environ.get("WSUS_RESEARCH_SYNCHRONIZATION_MAX_REVISIONS"):
        env_updates["synchronization_max_revisions"] = int(
            os.environ["WSUS_RESEARCH_SYNCHRONIZATION_MAX_REVISIONS"]
        )
    if os.environ.get("WSUS_RESEARCH_SYNCHRONIZATION_TIMEOUT_SECONDS"):
        env_updates["synchronization_timeout_seconds"] = int(
            os.environ["WSUS_RESEARCH_SYNCHRONIZATION_TIMEOUT_SECONDS"]
        )
    if os.environ.get("WSUS_RESEARCH_SYNCHRONIZATION_EVIDENCE_DIR"):
        env_updates["synchronization_evidence_dir"] = os.environ[
            "WSUS_RESEARCH_SYNCHRONIZATION_EVIDENCE_DIR"
        ]
    if os.environ.get("WSUS_RESEARCH_SYNCHRONIZATION_PROXY_URL"):
        env_updates["synchronization_proxy_url"] = os.environ[
            "WSUS_RESEARCH_SYNCHRONIZATION_PROXY_URL"
        ]
    if os.environ.get("WSUS_RESEARCH_AUTOMATIC_APPROVAL_ENABLED"):
        env_updates["automatic_approval_enabled"] = _bool(
            os.environ["WSUS_RESEARCH_AUTOMATIC_APPROVAL_ENABLED"]
        )
    if os.environ.get("WSUS_RESEARCH_AUTOMATIC_APPROVAL_GROUP"):
        env_updates["automatic_approval_group"] = os.environ[
            "WSUS_RESEARCH_AUTOMATIC_APPROVAL_GROUP"
        ]
    if os.environ.get("WSUS_RESEARCH_AUTOMATIC_CONTENT_DOWNLOAD"):
        env_updates["automatic_content_download"] = _bool(
            os.environ["WSUS_RESEARCH_AUTOMATIC_CONTENT_DOWNLOAD"]
        )
    if os.environ.get("WSUS_RESEARCH_AUTOMATIC_CONTENT_MAX_BYTES"):
        env_updates["automatic_content_max_bytes"] = int(
            os.environ["WSUS_RESEARCH_AUTOMATIC_CONTENT_MAX_BYTES"]
        )
    if os.environ.get("WSUS_RESEARCH_GROUP_POLICY_WRITE_ENABLED"):
        env_updates["group_policy_write_enabled"] = _bool(
            os.environ["WSUS_RESEARCH_GROUP_POLICY_WRITE_ENABLED"]
        )
    if os.environ.get("WSUS_RESEARCH_GROUP_POLICY_DOMAIN"):
        env_updates["group_policy_domain"] = os.environ["WSUS_RESEARCH_GROUP_POLICY_DOMAIN"]
    if os.environ.get("WSUS_RESEARCH_GROUP_POLICY_SERVER"):
        env_updates["group_policy_server"] = os.environ["WSUS_RESEARCH_GROUP_POLICY_SERVER"]
    if os.environ.get("WSUS_RESEARCH_GROUP_POLICY_BACKUP_DIR"):
        env_updates["group_policy_backup_dir"] = os.environ["WSUS_RESEARCH_GROUP_POLICY_BACKUP_DIR"]
    if os.environ.get("WSUS_RESEARCH_GROUP_POLICY_AUTHORIZED_TARGETS"):
        env_updates["group_policy_authorized_targets"] = tuple(
            item.strip()
            for item in os.environ["WSUS_RESEARCH_GROUP_POLICY_AUTHORIZED_TARGETS"].split(",")
            if item.strip()
        )
    if os.environ.get("WSUS_RESEARCH_GROUP_POLICY_POWERSHELL_EXECUTABLE"):
        env_updates["group_policy_powershell_executable"] = os.environ[
            "WSUS_RESEARCH_GROUP_POLICY_POWERSHELL_EXECUTABLE"
        ]
    if env_updates:
        settings = replace(settings, **env_updates)

    cli_updates: dict[str, Any] = {}
    if args.deployment_mode:
        cli_updates["deployment_mode"] = args.deployment_mode
    if args.host:
        cli_updates["host"] = args.host
    if args.port is not None:
        cli_updates["port"] = args.port
    if args.admin_host:
        cli_updates["admin_host"] = args.admin_host
    if args.admin_port is not None:
        cli_updates["admin_port"] = args.admin_port
    if args.admin_token:
        cli_updates["admin_token"] = args.admin_token
    if args.auth_mode:
        cli_updates["auth_mode"] = args.auth_mode
    if args.oidc_issuer:
        cli_updates["oidc_issuer"] = args.oidc_issuer
    if args.oidc_audience:
        cli_updates["oidc_audience"] = args.oidc_audience
    if args.oidc_jwks_uri:
        cli_updates["oidc_jwks_uri"] = args.oidc_jwks_uri
    if args.oidc_group_role:
        cli_updates["oidc_group_role_mappings"] = tuple(args.oidc_group_role)
    if args.api_token_pepper:
        cli_updates["api_token_pepper"] = args.api_token_pepper
    if args.disable_admin:
        cli_updates["disable_admin"] = True
    if args.allow_non_loopback_admin:
        cli_updates["allow_non_loopback_admin"] = True
    if args.allowed_client:
        cli_updates["allowed_client_addresses"] = tuple(args.allowed_client)
    if args.db:
        cli_updates["database_path"] = args.db
    if args.content_dir:
        cli_updates["content_dir"] = args.content_dir
    if args.report_dir:
        cli_updates["report_dir"] = args.report_dir
    if args.no_raw_payloads:
        cli_updates["log_raw_payloads"] = False
    if args.tls_cert:
        cli_updates["tls_cert"] = args.tls_cert
    if args.tls_key:
        cli_updates["tls_key"] = args.tls_key
    if args.admin_tls_cert:
        cli_updates["admin_tls_cert"] = args.admin_tls_cert
    if args.admin_tls_key:
        cli_updates["admin_tls_key"] = args.admin_tls_key
    if args.max_request_body_bytes is not None:
        cli_updates["max_request_body_bytes"] = args.max_request_body_bytes
    if args.max_admin_request_body_bytes is not None:
        cli_updates["max_admin_request_body_bytes"] = args.max_admin_request_body_bytes
    if args.wsus_requests_per_minute is not None:
        cli_updates["wsus_requests_per_minute"] = args.wsus_requests_per_minute
    if args.admin_requests_per_minute is not None:
        cli_updates["admin_requests_per_minute"] = args.admin_requests_per_minute
    if args.max_capture_rows is not None:
        cli_updates["max_capture_rows"] = args.max_capture_rows
    if args.redact_header:
        cli_updates["redacted_headers"] = tuple(
            item.strip().lower() for item in args.redact_header if item.strip()
        )
    if args.metadata_fixture:
        cli_updates["metadata_fixture_path"] = args.metadata_fixture
    if args.approve_update_id:
        cli_updates["approved_update_ids"] = tuple(args.approve_update_id)
    if args.serve_fixture_content:
        cli_updates["serve_fixture_content"] = True
    if args.plugin:
        cli_updates["plugin_modules"] = tuple(args.plugin)
    if args.required_plugin:
        cli_updates["required_plugin_modules"] = tuple(args.required_plugin)
    if args.enable_synchronization:
        cli_updates["synchronization_enabled"] = True
    if args.no_synchronization_on_startup:
        cli_updates["synchronization_on_startup"] = False
    if args.synchronization_upstream_url:
        cli_updates["synchronization_upstream_url"] = args.synchronization_upstream_url
    if args.synchronization_account_name:
        cli_updates["synchronization_account_name"] = args.synchronization_account_name
    if args.synchronization_account_guid:
        cli_updates["synchronization_account_guid"] = args.synchronization_account_guid
    if args.synchronization_interval_minutes is not None:
        cli_updates["synchronization_interval_minutes"] = args.synchronization_interval_minutes
    if args.synchronization_max_revisions is not None:
        cli_updates["synchronization_max_revisions"] = args.synchronization_max_revisions
    if args.synchronization_timeout_seconds is not None:
        cli_updates["synchronization_timeout_seconds"] = args.synchronization_timeout_seconds
    if args.synchronization_evidence_dir:
        cli_updates["synchronization_evidence_dir"] = args.synchronization_evidence_dir
    if args.enable_automatic_approval:
        cli_updates["automatic_approval_enabled"] = True
    if args.automatic_content_download:
        cli_updates["automatic_content_download"] = True
    if args.automatic_content_max_bytes is not None:
        cli_updates["automatic_content_max_bytes"] = args.automatic_content_max_bytes
    if args.enable_group_policy_write:
        cli_updates["group_policy_write_enabled"] = True
    if args.group_policy_domain:
        cli_updates["group_policy_domain"] = args.group_policy_domain
    if args.group_policy_server:
        cli_updates["group_policy_server"] = args.group_policy_server
    if args.group_policy_backup_dir:
        cli_updates["group_policy_backup_dir"] = args.group_policy_backup_dir
    if args.group_policy_authorized_target:
        cli_updates["group_policy_authorized_targets"] = tuple(args.group_policy_authorized_target)
    if args.group_policy_powershell_executable:
        cli_updates["group_policy_powershell_executable"] = args.group_policy_powershell_executable
    if cli_updates:
        settings = replace(settings, **cli_updates)
    _validate(settings)
    return settings


def _validate(settings: Settings) -> None:
    if settings.auth_mode not in {"bootstrap", "local", "oidc", "ad"}:
        raise ValueError("auth_mode must be bootstrap, local, oidc, or ad")
    if (
        settings.initial_admin_setup_token
        and len(settings.initial_admin_setup_token) < 32
    ):
        raise ValueError("initial administrator setup token must be at least 32 characters")
    if settings.directory_sync_interval_minutes < 5:
        raise ValueError("directory_sync_interval_minutes must be at least 5")
    if settings.directory_session_minutes < 5:
        raise ValueError("directory_session_minutes must be at least 5")
    if settings.direct_deployment_winrm_port < 1 or settings.direct_deployment_winrm_port > 65535:
        raise ValueError("direct_deployment_winrm_port must be between 1 and 65535")
    if settings.direct_deployment_max_timeout_seconds < 30:
        raise ValueError("direct_deployment_max_timeout_seconds must be at least 30")
    if settings.direct_deployment_max_output_bytes < 1024:
        raise ValueError("direct_deployment_max_output_bytes must be at least 1024")
    if settings.direct_deployment_enabled and not settings.direct_deployment_allowed_dns_suffixes:
        raise ValueError("direct deployment requires an explicit DNS suffix allowlist")
    if settings.directory_enabled or settings.auth_mode == "ad":
        if not settings.directory_url or not settings.directory_base_dn:
            raise ValueError("directory_url and directory_base_dn are required for AD integration")
        if not settings.directory_url.lower().startswith("ldaps://"):
            raise ValueError("AD integration requires an ldaps:// URL")
        parsed_directory_url = urlsplit(settings.directory_url)
        if (
            not parsed_directory_url.hostname
            or parsed_directory_url.username
            or parsed_directory_url.password
        ):
            raise ValueError("directory_url must be an LDAPS host URL without embedded credentials")
        if settings.deployment_mode == "production" and not settings.directory_validate_tls:
            raise ValueError("production AD integration requires TLS certificate validation")
        if settings.auth_mode == "ad" and not settings.directory_group_role_mappings:
            raise ValueError("AD authentication requires at least one group-to-role mapping")
    if settings.deployment_mode not in {"lab", "production"}:
        raise ValueError("deployment_mode must be lab or production")
    if settings.auth_mode == "oidc":
        for auth_name, auth_value in (
            ("oidc_issuer", settings.oidc_issuer),
            ("oidc_jwks_uri", settings.oidc_jwks_uri),
        ):
            if auth_value and not auth_value.lower().startswith("https://"):
                raise ValueError(f"{auth_name} must use HTTPS")
    for port_name, port_value in (("port", settings.port), ("admin_port", settings.admin_port)):
        if port_value < 0 or port_value > 65535:
            raise ValueError(f"{port_name} must be between 0 and 65535")
    if settings.max_request_body_bytes < 1:
        raise ValueError("max_request_body_bytes must be positive")
    if settings.max_admin_request_body_bytes < 1:
        raise ValueError("max_admin_request_body_bytes must be positive")
    if settings.wsus_requests_per_minute < 1 or settings.admin_requests_per_minute < 1:
        raise ValueError("request rate limits must be positive")
    if settings.max_capture_rows < 1:
        raise ValueError("max_capture_rows must be positive")
    if not settings.redacted_headers:
        raise ValueError("At least one sensitive header must be configured for redaction")
    if not settings.allowed_client_addresses:
        raise ValueError("At least one WSUS client address must be allowlisted")
    if not settings.disable_admin and not settings.admin_token:
        if settings.auth_mode == "bootstrap":
            raise ValueError(
                "Administrative API is deny-by-default; provide --admin-token, "
                "WSUS_RESEARCH_ADMIN_TOKEN, configure OIDC, or --disable-admin"
            )
    if (
        not settings.disable_admin
        and settings.host == settings.admin_host
        and settings.port == settings.admin_port
        and settings.port != 0
    ):
        raise ValueError("WSUS and administrative listeners must use different addresses or ports")
    if (
        not settings.disable_admin
        and not settings.allow_non_loopback_admin
        and settings.admin_host
        not in {
            "127.0.0.1",
            "::1",
            "localhost",
        }
    ):
        raise ValueError(
            "Administrative listener must bind to loopback unless "
            "--allow-non-loopback-admin is explicitly set"
        )
    if bool(settings.tls_cert) != bool(settings.tls_key):
        raise ValueError("tls_cert and tls_key must be configured together")
    if bool(settings.admin_tls_cert) != bool(settings.admin_tls_key):
        raise ValueError("admin_tls_cert and admin_tls_key must be configured together")
    if settings.synchronization_interval_minutes < 15:
        raise ValueError("synchronization_interval_minutes must be at least 15")
    if not 1 <= settings.synchronization_max_revisions <= 250_000:
        raise ValueError("synchronization_max_revisions must be between 1 and 250000")
    if not 10 <= settings.synchronization_timeout_seconds <= 900:
        raise ValueError("synchronization_timeout_seconds must be between 10 and 900")
    if settings.automatic_content_max_bytes < 1:
        raise ValueError("automatic_content_max_bytes must be positive")
    if settings.group_policy_write_enabled:
        if not settings.group_policy_domain or "." not in settings.group_policy_domain:
            raise ValueError("Group Policy write mode requires a domain FQDN")
        if not settings.group_policy_backup_dir:
            raise ValueError("Group Policy write mode requires a backup directory")
        if not settings.group_policy_authorized_targets:
            raise ValueError("Group Policy write mode requires at least one authorized GPO GUID")
        if Path(settings.group_policy_powershell_executable).name.lower() != "powershell.exe":
            raise ValueError("Group Policy write mode requires Windows PowerShell")
        import uuid

        try:
            for target in settings.group_policy_authorized_targets:
                uuid.UUID(target.strip().strip("{}"))
        except (AttributeError, ValueError) as exc:
            raise ValueError("Group Policy authorized targets must be GPO GUIDs") from exc
    if settings.deployment_mode == "production":
        if settings.auth_mode == "oidc" and (
            not settings.oidc_issuer or not settings.oidc_audience
        ):
            raise ValueError("production OIDC mode requires issuer and audience")
        if settings.auth_mode not in {"local", "oidc", "ad"}:
            raise ValueError("production mode requires local, OIDC, or AD authentication")
        if settings.admin_token:
            raise ValueError("bootstrap admin token is forbidden in production mode")
        if not settings.api_token_pepper or len(settings.api_token_pepper) < 32:
            raise ValueError(
                "production mode requires an API token pepper of at least 32 characters"
            )
        if not settings.database_path.lower().startswith(
            ("postgresql://", "postgresql+psycopg://")
        ):
            raise ValueError("production mode requires PostgreSQL")
        if not settings.tls_cert or not settings.admin_tls_cert:
            raise ValueError("production mode requires TLS on WSUS and administrative listeners")
        if not settings.synchronization_enabled:
            raise ValueError("production mode requires scheduled synchronization")
