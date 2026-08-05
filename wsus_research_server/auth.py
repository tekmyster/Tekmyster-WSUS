from __future__ import annotations

import hmac
import json
from dataclasses import dataclass, replace
from threading import Lock
from typing import Any
from urllib.parse import urljoin, urlsplit
from urllib.request import Request, urlopen

import jwt

from .config import Settings
from .directory import DirectoryAuthenticationError, DirectoryProvider, DisabledDirectoryProvider
from .store import Store


class AuthenticationError(RuntimeError):
    pass


class AuthorizationError(RuntimeError):
    pass


ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "Global Administrator": frozenset({"*"}),
    "Patch Administrator": frozenset(
        {
            "system:read",
            "updates:read",
            "updates:manage",
            "approvals:read",
            "devices:read",
            "devices:manage",
            "compliance:read",
            "compliance:manage",
            "reports:read",
            "reports:manage",
            "directory:read",
            "client-onboarding:manage",
        }
    ),
    "Approval Manager": frozenset(
        {
            "system:read",
            "updates:read",
            "approvals:read",
            "approvals:manage",
            "devices:read",
            "compliance:read",
            "compliance:manage",
            "reports:read",
        }
    ),
    "Compliance Viewer": frozenset(
        {
            "system:read",
            "updates:read",
            "devices:read",
            "compliance:read",
            "reports:read",
        }
    ),
    "Audit Viewer": frozenset({"system:read", "audit:read"}),
    "Helpdesk Operator": frozenset(
        {
            "system:read",
            "updates:read",
            "devices:read",
            "devices:manage",
            "compliance:read",
            "troubleshooting:read",
            "troubleshooting:manage",
            "policy:read",
            "directory:read",
            "client-onboarding:manage",
        }
    ),
    "System Operator": frozenset(
        {
            "system:read",
            "system:operate",
            "updates:read",
            "updates:manage",
            "devices:read",
            "troubleshooting:read",
            "troubleshooting:manage",
            "policy:read",
            "reports:read",
            "reports:manage",
            "directory:read",
            "directory:manage",
            "devices:scope-manage",
            "client-onboarding:manage",
        }
    ),
    "Read-only Viewer": frozenset(
        {
            "system:read",
            "updates:read",
            "approvals:read",
            "devices:read",
            "compliance:read",
            "reports:read",
            "policy:read",
            "directory:read",
        }
    ),
}

ROLE_DESCRIPTIONS: dict[str, str] = {
    "Global Administrator": "Full Update Services control, including administrators, roles, and API tokens.",
    "Patch Administrator": "Manage update metadata, content, computers, directory onboarding, compliance, and reports.",
    "Approval Manager": "Approve or decline updates and manage approval-driven compliance workflows.",
    "Compliance Viewer": "Read update, computer, compliance, and report information without making changes.",
    "Audit Viewer": "Read server and administrative audit evidence.",
    "Helpdesk Operator": "Troubleshoot clients, manage computer operations, and perform approved onboarding tasks.",
    "System Operator": "Operate synchronization, directory, computer scope, troubleshooting, and reports.",
    "Read-only Viewer": "Read update, approval, computer, policy, directory, compliance, and report information.",
}


@dataclass(frozen=True)
class Principal:
    subject: str
    display_name: str
    roles: frozenset[str]
    scopes: frozenset[str]
    auth_method: str
    token_id: str | None = None
    scope_assignment_ids: frozenset[int] = frozenset()
    allowed_ou_dns: frozenset[str] = frozenset()
    allowed_directory_groups: frozenset[str] = frozenset()
    allowed_wsus_group_ids: frozenset[int] = frozenset()

    @property
    def permissions(self) -> frozenset[str]:
        permissions = set(self.scopes)
        for role in self.roles:
            permissions.update(ROLE_PERMISSIONS.get(role, ()))
        return frozenset(permissions)

    def allows(self, permission: str) -> bool:
        permissions = self.permissions
        return "*" in permissions or permission in permissions


class AuthenticationService:
    def __init__(
        self, settings: Settings, store: Store, directory: DirectoryProvider | None = None
    ):
        self.settings = settings
        self.store = store
        self._jwks_client: jwt.PyJWKClient | None = None
        self._jwks_lock = Lock()
        self.directory = directory or DisabledDirectoryProvider()

    def authenticate(self, token: str) -> Principal:
        if not token:
            raise AuthenticationError("bearer token is required")
        if token.startswith("wsusr_"):
            principal = self._authenticate_api_token(token)
        elif token.startswith("wsusa_"):
            principal = self._authenticate_directory_session(token)
        elif self.settings.auth_mode == "bootstrap":
            principal = self._authenticate_bootstrap(token)
        elif self.settings.auth_mode == "oidc":
            principal = self._authenticate_oidc(token)
        else:
            raise AuthenticationError("invalid bearer token")
        principal = self._apply_resource_scope(principal)
        self.store.record_authenticated_principal(
            principal.subject,
            principal.display_name,
            principal.auth_method,
            sorted(principal.roles),
        )
        return principal

    def authenticate_ad_credentials(self, username: str, password: str) -> tuple[Principal, str]:
        if not self.settings.directory_enabled or self.settings.auth_mode != "ad":
            raise AuthenticationError("Active Directory authentication is disabled")
        try:
            identity = self.directory.authenticate(username, password)
        except DirectoryAuthenticationError as exc:
            raise AuthenticationError(str(exc)) from exc
        mappings = {
            key.lower(): roles
            for key, roles in _group_role_mappings(
                self.settings.directory_group_role_mappings
            ).items()
        }
        roles: set[str] = set()
        for group in identity.groups:
            roles.update(mappings.get(group.lower(), ()))
        assigned = self.store.get_administrator(identity.subject)
        if assigned is not None:
            if not assigned["enabled"]:
                raise AuthenticationError("administrator account is disabled")
            roles.update(assigned["roles"])
        if not roles:
            raise AuthenticationError("authenticated principal has no mapped application role")
        principal = Principal(
            identity.subject,
            identity.display_name,
            frozenset(roles),
            frozenset(),
            "active-directory",
        )
        principal = self._apply_resource_scope(principal)
        token = self.store.create_directory_session(
            principal.subject,
            principal.display_name,
            sorted(principal.roles),
            self.settings.directory_session_minutes,
        )
        self.store.record_authenticated_principal(
            principal.subject,
            principal.display_name,
            principal.auth_method,
            sorted(principal.roles),
        )
        return principal, token

    def authenticate_local_credentials(self, username: str, password: str) -> tuple[Principal, str]:
        account = self.store.authenticate_local_administrator(username, password)
        if account is None:
            raise AuthenticationError("invalid local administrator credentials")
        principal = Principal(
            str(account["subject"]),
            str(account["display_name"]),
            frozenset(account["roles"]),
            frozenset(),
            "local-account",
        )
        principal = self._apply_resource_scope(principal)
        token = self.store.create_directory_session(
            principal.subject,
            principal.display_name,
            sorted(principal.roles),
            self.settings.directory_session_minutes,
        )
        self.store.record_authenticated_principal(
            principal.subject,
            principal.display_name,
            principal.auth_method,
            sorted(principal.roles),
        )
        return principal, token

    def _authenticate_directory_session(self, token: str) -> Principal:
        record = self.store.authenticate_directory_session(token)
        if record is None:
            raise AuthenticationError("invalid, expired, or revoked directory session")
        account = self.store.get_administrator(str(record["subject"]))
        if account is not None and not account["enabled"]:
            raise AuthenticationError("administrator account is disabled")
        if str(record["subject"]).startswith("local:") and account is None:
            raise AuthenticationError("local administrator account no longer exists")
        roles = account["roles"] if account is not None else record["roles"]
        display_name = account["display_name"] if account is not None else record["display_name"]
        auth_method = (
            "local-account-session"
            if str(record["subject"]).startswith("local:")
            else "active-directory-session"
        )
        return Principal(
            str(record["subject"]),
            str(display_name),
            frozenset(roles),
            frozenset(),
            auth_method,
            token_id=str(record["id"]),
        )

    def _apply_resource_scope(self, principal: Principal) -> Principal:
        if "Global Administrator" in principal.roles:
            return principal
        scope = self.store.principal_scope(principal.subject)
        return replace(
            principal,
            scope_assignment_ids=frozenset(scope["assignment_ids"]),
            allowed_ou_dns=frozenset(scope["ou_dns"]),
            allowed_directory_groups=frozenset(scope["directory_groups"]),
            allowed_wsus_group_ids=frozenset(scope["wsus_group_ids"]),
        )

    def authorize(self, principal: Principal, method: str, path: str) -> str:
        permission = permission_for_request(method, path)
        if not principal.allows(permission):
            raise AuthorizationError(f"permission required: {permission}")
        return permission

    def _authenticate_bootstrap(self, token: str) -> Principal:
        expected = self.settings.admin_token or ""
        if (
            self.settings.deployment_mode != "lab"
            or not expected
            or not hmac.compare_digest(token, expected)
        ):
            raise AuthenticationError("invalid bearer token")
        return Principal(
            subject="lab:bootstrap-administrator",
            display_name="Lab Bootstrap Administrator",
            roles=frozenset({"Global Administrator"}),
            scopes=frozenset(),
            auth_method="bootstrap",
        )

    def _authenticate_api_token(self, token: str) -> Principal:
        pepper = self.settings.api_token_pepper
        if not pepper:
            raise AuthenticationError("automation tokens are not configured")
        record = self.store.authenticate_api_token(token, pepper)
        if record is None:
            raise AuthenticationError("invalid, expired, or revoked API token")
        roles = frozenset(str(item) for item in record["roles"] if item in ROLE_PERMISSIONS)
        scopes = frozenset(str(item) for item in record["scopes"])
        return Principal(
            subject=str(record["subject"]),
            display_name=str(record["name"]),
            roles=roles,
            scopes=scopes,
            auth_method="api-token",
            token_id=str(record["token_id"]),
        )

    def _authenticate_oidc(self, token: str) -> Principal:
        settings = self.settings
        assert settings.oidc_issuer is not None
        assert settings.oidc_audience is not None
        try:
            signing_key = self._get_jwks_client().get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=("RS256", "RS384", "RS512", "ES256", "ES384", "ES512"),
                audience=settings.oidc_audience,
                issuer=settings.oidc_issuer.rstrip("/"),
                options={"require": ["exp", "iat", "iss", "sub", "aud"]},
            )
        except jwt.PyJWTError as exc:
            raise AuthenticationError("OIDC token validation failed") from exc
        subject = _claim_text(claims, "sub")
        display_name = (
            _optional_claim_text(claims, settings.oidc_username_claim)
            or _optional_claim_text(claims, "name")
            or subject
        )
        roles = {
            role
            for role in _claim_values(claims, settings.oidc_roles_claim)
            if role in ROLE_PERMISSIONS
        }
        group_mappings = _group_role_mappings(settings.oidc_group_role_mappings)
        for group in _claim_values(claims, settings.oidc_groups_claim):
            roles.update(group_mappings.get(group, ()))
        if not roles:
            raise AuthenticationError("authenticated principal has no mapped application role")
        return Principal(
            subject=f"oidc:{settings.oidc_issuer.rstrip('/')}:{subject}",
            display_name=display_name,
            roles=frozenset(roles),
            scopes=frozenset(),
            auth_method="oidc",
        )

    def _get_jwks_client(self) -> jwt.PyJWKClient:
        with self._jwks_lock:
            if self._jwks_client is None:
                uri = self.settings.oidc_jwks_uri or _discover_jwks_uri(
                    self.settings.oidc_issuer or ""
                )
                self._jwks_client = jwt.PyJWKClient(
                    uri,
                    cache_keys=True,
                    lifespan=300,
                    timeout=10,
                )
            return self._jwks_client


def permission_for_request(method: str, path: str) -> str:
    normalized = path
    if normalized.startswith("/ui-api/"):
        normalized = "/api/" + normalized.removeprefix("/ui-api/")
    write = method.upper() not in {"GET", "HEAD", "OPTIONS"}
    if normalized in {"/api/v1/auth/me", "/api/v1/auth/roles"}:
        return "system:read"
    if normalized.startswith("/api/v1/auth/"):
        return "rbac:manage"
    if normalized.startswith("/api/v1/admin/scopes"):
        return "devices:scope-manage"
    if normalized.startswith("/api/v1/directory/onboarding"):
        return "client-onboarding:manage"
    if normalized.startswith("/api/v1/directory"):
        return "directory:manage" if write else "directory:read"
    if normalized.startswith("/api/v1/deployment"):
        return "devices:manage" if write else "devices:read"
    if normalized.startswith("/api/v1/audit") or normalized.startswith("/api/v1/traffic"):
        return "audit:read"
    if any(
        normalized.startswith(prefix)
        for prefix in (
            "/api/v1/captures",
            "/api/v1/sessions",
            "/api/v1/capture-bundles",
            "/api/v1/replay",
            "/api/v1/experiments",
            "/api/v1/evidence",
        )
    ):
        if "/raw" in normalized or "/export" in normalized:
            return "captures:raw"
        return "captures:manage" if write else "captures:read"
    if normalized.startswith("/api/v1/troubleshooting"):
        return "troubleshooting:read"
    if normalized.startswith("/api/v1/remediations"):
        return "troubleshooting:manage" if write else "troubleshooting:read"
    if normalized.startswith("/api/v1/group-policy"):
        return "policy:manage" if write else "policy:read"
    if normalized.startswith("/api/v1/approvals"):
        return "approvals:manage" if write else "approvals:read"
    if normalized.startswith("/api/v1/approval-templates"):
        return "approvals:manage" if write else "approvals:read"
    if any(
        normalized.startswith(prefix)
        for prefix in (
            "/api/v1/hosts",
            "/api/v1/clients",
            "/api/v1/groups",
            "/api/v1/test-groups",
        )
    ):
        return "devices:manage" if write else "devices:read"
    if normalized.startswith("/api/v1/compliance"):
        return "compliance:manage" if write else "compliance:read"
    if normalized.startswith("/api/v1/reports"):
        return "reports:manage" if write else "reports:read"
    if any(
        normalized.startswith(prefix)
        for prefix in (
            "/api/v1/updates",
            "/api/v1/metadata",
            "/api/v1/sync",
            "/api/v1/update-categories",
            "/api/v1/content",
            "/api/v1/synchronization",
        )
    ):
        return "updates:manage" if write else "updates:read"
    return "system:operate" if write else "system:read"


def _discover_jwks_uri(issuer: str) -> str:
    parsed = urlsplit(issuer)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise AuthenticationError("OIDC issuer must be an HTTPS URL without credentials")
    discovery_url = urljoin(issuer.rstrip("/") + "/", ".well-known/openid-configuration")
    request = Request(discovery_url, headers={"Accept": "application/json"})
    try:
        with urlopen(request, timeout=10) as response:
            if response.status != 200:
                raise AuthenticationError("OIDC discovery failed")
            payload = response.read(1024 * 1024 + 1)
    except OSError as exc:
        raise AuthenticationError("OIDC discovery failed") from exc
    if len(payload) > 1024 * 1024:
        raise AuthenticationError("OIDC discovery document is too large")
    try:
        document = json.loads(payload)
        uri = str(document["jwks_uri"])
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise AuthenticationError("OIDC discovery document is invalid") from exc
    parsed_uri = urlsplit(uri)
    if parsed_uri.scheme != "https" or not parsed_uri.hostname:
        raise AuthenticationError("OIDC JWKS URI must use HTTPS")
    return uri


def _claim_text(claims: dict[str, Any], name: str) -> str:
    value = _optional_claim_text(claims, name)
    if value is None:
        raise AuthenticationError(f"OIDC token is missing {name}")
    return value


def _optional_claim_text(claims: dict[str, Any], name: str) -> str | None:
    value = claims.get(name)
    return value if isinstance(value, str) and value else None


def _claim_values(claims: dict[str, Any], name: str) -> tuple[str, ...]:
    value = claims.get(name, ())
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list):
        return tuple(item for item in value if isinstance(item, str) and item)
    return ()


def _group_role_mappings(entries: tuple[str, ...]) -> dict[str, frozenset[str]]:
    mappings: dict[str, set[str]] = {}
    for entry in entries:
        group, separator, roles_text = entry.rpartition("=")
        if not separator or not group.strip():
            raise AuthenticationError("group-role mappings must use group=role|role")
        roles = {item.strip() for item in roles_text.split("|") if item.strip()}
        unknown = roles - ROLE_PERMISSIONS.keys()
        if unknown:
            raise AuthenticationError("unknown mapped role: " + ", ".join(sorted(unknown)))
        mappings.setdefault(group.strip(), set()).update(roles)
    return {group: frozenset(roles) for group, roles in mappings.items()}
