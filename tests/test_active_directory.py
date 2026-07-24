from __future__ import annotations

import json
from dataclasses import replace
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from wsus_research_server import rest_api
from wsus_research_server.admin_asgi import build_admin_app
from wsus_research_server.app import build_services
from wsus_research_server.auth import AuthenticationError, AuthenticationService, Principal
from wsus_research_server.config import Settings, _validate
from wsus_research_server.directory import DirectoryAuthenticationError, DirectoryIdentity
from wsus_research_server.directory_config import load_directory_config
from wsus_research_server.http_types import RequestContext
from wsus_research_server.store import Store

OU_SERVERS = "OU=Servers,DC=example,DC=test"
PATCH_GROUP = "CN=Patch Admins,OU=Groups,DC=example,DC=test"


class StaticDirectory:
    def __init__(self, *, password: str = "correct", groups: frozenset[str] | None = None):
        self.password = password
        self.groups = groups if groups is not None else frozenset({PATCH_GROUP})

    def authenticate(self, username: str, password: str) -> DirectoryIdentity:
        if password != self.password:
            raise DirectoryAuthenticationError("invalid directory credentials")
        return DirectoryIdentity(
            subject="ad:example.test:S-1-5-21-1000",
            display_name="Patch Admin",
            distinguished_name="CN=Patch Admin,OU=Users,DC=example,DC=test",
            sam_account_name=username,
            groups=self.groups,
        )

    def inventory(self) -> dict[str, object]:
        return _inventory()

    def search_users(self, search: str, limit: int = 25) -> list[dict[str, object]]:
        if search.casefold() not in {"patch", "patch.admin", "patch admin"}:
            return []
        return [
            {
                "subject": "ad:example.test:S-1-5-21-1000",
                "username": "patch.admin",
                "user_principal_name": "patch.admin@example.test",
                "display_name": "Patch Admin",
                "distinguished_name": "CN=Patch Admin,OU=Users,DC=example,DC=test",
                "enabled": True,
            }
        ][:limit]


def _settings(**changes: object) -> Settings:
    values = dict(
        auth_mode="ad",
        directory_enabled=True,
        directory_url="ldaps://dc01.example.test:636",
        directory_domain="example.test",
        directory_base_dn="DC=example,DC=test",
        directory_bind_dn="CN=svc,OU=Service,DC=example,DC=test",
        directory_bind_password="directory-secret",
        directory_group_role_mappings=(f"{PATCH_GROUP}=Patch Administrator",),
    )
    values.update(changes)
    return Settings(**values)


def _inventory() -> dict[str, object]:
    return {
        "groups": [
            {
                "distinguished_name": PATCH_GROUP,
                "name": "Patch Admins",
                "object_sid": "S-1-5-21-2000",
            }
        ],
        "computers": [
            {
                "object_guid": "11111111-1111-1111-1111-111111111111",
                "object_sid": "S-1-5-21-3000",
                "sam_account_name": "SERVER01$",
                "dns_host_name": "server01.example.test",
                "distinguished_name": f"CN=SERVER01,{OU_SERVERS}",
                "operating_system": "Windows Server 2022 Standard",
                "operating_system_version": "10.0 (20348)",
                "enabled": True,
                "group_dns": [PATCH_GROUP],
                "raw": {"source": "test-fixture"},
            },
            {
                "object_guid": "22222222-2222-2222-2222-222222222222",
                "sam_account_name": "NEVERSEEN$",
                "dns_host_name": "neverseen.example.test",
                "distinguished_name": f"CN=NEVERSEEN,{OU_SERVERS}",
                "enabled": True,
                "group_dns": [],
                "raw": {},
            },
        ],
    }


def _context(
    store: Store,
    principal: Principal,
    path: str,
    body: dict[str, object] | None = None,
    query: dict[str, list[str]] | None = None,
) -> RequestContext:
    services = SimpleNamespace(
        settings=_settings(),
        store=store,
        directory=StaticDirectory(),
        authentication=AuthenticationService(_settings(), store, StaticDirectory()),
    )
    return RequestContext(
        "POST" if body is not None else "GET",
        path,
        query or {},
        {},
        json.dumps(body or {}).encode(),
        "10.0.0.10",
        services,
        "test-correlation",
        principal=principal,
    )


def test_ad_login_success_failure_disabled_unmapped_and_group_mapping(tmp_path) -> None:
    store = Store(str(tmp_path / "ad-auth.sqlite3"))
    auth = AuthenticationService(_settings(), store, StaticDirectory())
    principal, token = auth.authenticate_ad_credentials("patch.admin", "correct")
    assert principal.roles == frozenset({"Patch Administrator"})
    assert auth.authenticate(token).subject == principal.subject
    with pytest.raises(AuthenticationError):
        auth.authenticate_ad_credentials("patch.admin", "wrong")
    with pytest.raises(AuthenticationError):
        AuthenticationService(Settings(), store, StaticDirectory()).authenticate_ad_credentials(
            "patch.admin", "correct"
        )
    with pytest.raises(AuthenticationError, match="no mapped"):
        AuthenticationService(
            _settings(), store, StaticDirectory(groups=frozenset({"CN=Other,DC=example,DC=test"}))
        ).authenticate_ad_credentials("patch.admin", "correct")
    store.close()


def test_directory_sync_reconciles_and_preserves_unmatched_objects(tmp_path) -> None:
    store = Store(str(tmp_path / "sync.sqlite3"))
    store.record_client(
        "10.0.0.5", "Windows-Update-Agent/10.0.20348.1", "/ClientWebService/client.asmx"
    )
    store.add_client_identifier_by_address(
        "10.0.0.5", "dns-name", "server01.example.test", "fixture", "strong"
    )
    result = store.apply_directory_inventory(_inventory(), "test-admin")
    assert result == {
        "sync_run_id": 1,
        "state": "completed",
        "computer_count": 2,
        "matched_count": 1,
        "group_count": 1,
    }
    records = store.query_directory_computers(1, 50, "", "distinguished_name", "asc", {})["items"]
    assert len(records) == 2
    assert (
        next(item for item in records if item["sam_account_name"] == "SERVER01$")["match_method"]
        == "dns-host-name"
    )
    assert (
        next(item for item in records if item["sam_account_name"] == "NEVERSEEN$")[
            "managed_host_id"
        ]
        is None
    )
    store.close()


def test_scoped_tree_and_host_query_are_backend_filtered(tmp_path) -> None:
    store = Store(str(tmp_path / "scope.sqlite3"))
    store.record_client(
        "10.0.0.5", "Windows-Update-Agent/10.0.20348.1", "/ClientWebService/client.asmx"
    )
    store.add_client_identifier_by_address(
        "10.0.0.5", "dns-name", "server01.example.test", "fixture", "strong"
    )
    store.record_client(
        "10.0.0.6", "Windows-Update-Agent/10.0.20348.1", "/ClientWebService/client.asmx"
    )
    store.apply_directory_inventory(_inventory(), "test-admin")
    store.create_admin_scope(
        {
            "principal_subject": "ad:example.test:S-1-5-21-1000",
            "name": "Server OU",
            "ou_dns": [OU_SERVERS],
            "directory_groups": [],
            "wsus_group_ids": [],
            "enabled": True,
        },
        "global-admin",
    )
    auth = AuthenticationService(_settings(), store, StaticDirectory())
    principal, _ = auth.authenticate_ad_credentials("patch.admin", "correct")
    host_ids, computer_ids = rest_api._resource_scope(
        _context(store, principal, "/api/v1/directory/tree")
    )
    assert len(host_ids or ()) == 1
    assert len(computer_ids or ()) == 2
    hosts = store.query_hosts(1, 50, "", "display_name", "asc", {}, allowed_host_ids=host_ids)
    assert hosts["total"] == 1
    tree = store.directory_tree(computer_ids, host_ids)
    assert len(tree["domainJoined"]["children"][0]["computers"]) == 2
    assert tree["nonDomainJoined"]["computers"] == []
    store.close()


def test_scoped_patch_administrator_only_sees_assigned_wsus_groups(tmp_path) -> None:
    store = Store(str(tmp_path / "wsus-group-scope.sqlite3"))
    assigned = store.create_test_group("Server 2016", "Assigned scope", "global-admin")
    store.create_test_group("Windows XP", "Outside assigned scope", "global-admin")
    store.create_admin_scope(
        {
            "principal_subject": "ad:example.test:S-1-5-21-1000",
            "name": "Server 2016 patch scope",
            "ou_dns": [],
            "directory_groups": [],
            "wsus_group_ids": [assigned["id"]],
            "enabled": True,
        },
        "global-admin",
    )
    auth = AuthenticationService(_settings(), store, StaticDirectory())
    principal, _ = auth.authenticate_ad_credentials("patch.admin", "correct")
    response = rest_api.groups(
        _context(
            store,
            principal,
            "/api/v1/groups",
            query={"include_builtin": ["true"], "page_size": ["50"]},
        )
    )
    payload = json.loads(response.body)
    assert payload["total"] == 1
    assert payload["items"][0]["id"] == assigned["id"]
    assert rest_api._allowed_wsus_group_ids(_context(store, principal, "/api/v1/groups")) == {
        assigned["id"]
    }
    store.close()


def test_directory_tree_preserves_domain_ous_and_containers(tmp_path) -> None:
    store = Store(str(tmp_path / "tree.sqlite3"))
    inventory = _inventory()
    inventory["computers"].append(
        {
            "object_guid": "33333333-3333-3333-3333-333333333333",
            "sam_account_name": "PC01$",
            "dns_host_name": "pc01.example.test",
            "distinguished_name": "CN=PC01,CN=Computers,DC=example,DC=test",
            "operating_system": "Windows 11 Pro",
            "enabled": True,
            "group_dns": [],
            "raw": {},
        }
    )
    store.apply_directory_inventory(inventory, "test-admin")
    tree = store.directory_tree()
    assert tree["domainJoined"]["name"] == "example.test"
    assert tree["domainJoined"]["object_type"] == "domain"
    child_names = {item["name"]: item for item in tree["domainJoined"]["children"]}
    assert child_names["Servers"]["object_type"] == "organizationalUnit"
    assert child_names["Computers"]["object_type"] == "container"
    assert child_names["Computers"]["computers"][0]["sam_account_name"] == "PC01$"
    store.close()


def test_lazy_directory_tree_pages_children_and_searches_with_ancestor_paths(tmp_path) -> None:
    store = Store(str(tmp_path / "lazy-tree.sqlite3"))
    store.apply_directory_inventory(_inventory(), "test-admin")

    root = store.directory_tree_root()
    assert [item["id"] for item in root["items"]] == [
        "DC=example,DC=test",
        "non-domain-root",
    ]
    assert root["items"][0]["has_children"] is True

    domain_children = store.directory_tree_children("DC=example,DC=test", 1, 50, "name", "asc")
    assert domain_children["total"] == 1
    assert domain_children["items"][0]["id"] == OU_SERVERS
    assert domain_children["items"][0]["object_type"] == "organizationalUnit"

    server_children = store.directory_tree_children(OU_SERVERS, 1, 1, "name", "asc")
    assert server_children["total"] == 2
    assert server_children["page_count"] == 2
    assert server_children["items"][0]["id"].startswith("directory-computer:")
    assert server_children["items"][0]["computer_id"] in {1, 2}
    assert server_children["items"][0]["has_children"] is False

    search = store.directory_search("server01", 1, 50)
    assert search["total"] == 1
    result = search["items"][0]
    assert result["object_guid"] == "11111111-1111-1111-1111-111111111111"
    assert [item["name"] for item in result["ancestor_path"]] == [
        "example.test",
        "Servers",
    ]
    assert result["computer_type"] == "server"
    assert result["domain_controller"] is None

    unknown = store.directory_search("neverseen", 1, 50)["items"][0]
    assert unknown["computer_type"] == "unknown"
    store.close()


def test_onboarding_dry_run_and_create_are_safe_and_audited(tmp_path) -> None:
    store = Store(str(tmp_path / "onboarding.sqlite3"))
    store.apply_directory_inventory(_inventory(), "test-admin")
    principal = Principal(
        "lab:admin", "Admin", frozenset({"Global Administrator"}), frozenset(), "test"
    )
    payload = {
        "directory_computer_ids": [1],
        "strategy": "script",
        "server_url": "https://wsus.example.test:8531",
        "justification": "Pilot enrollment",
    }
    preview = rest_api.onboarding_dry_run(
        _context(store, principal, "/api/v1/directory/onboarding/dry-run", payload)
    )
    assert preview.status == 200
    preview_body = json.loads(preview.body)
    assert (
        "WUServer" in preview_body["script"] and "Invoke-Expression" not in preview_body["script"]
    )
    created = rest_api.onboarding_create(
        _context(store, principal, "/api/v1/directory/onboarding", payload)
    )
    assert created.status == 202
    assert json.loads(created.body)["job_id"] == 1
    store.close()


def test_directory_config_requires_ldaps_and_never_exposes_secret(tmp_path) -> None:
    with pytest.raises(ValueError, match="ldaps"):
        _validate(_settings(directory_url="ldap://dc01.example.test"))
    store = Store(str(tmp_path / "config.sqlite3"))
    principal = Principal(
        "lab:admin", "Admin", frozenset({"Global Administrator"}), frozenset(), "test"
    )
    response = rest_api.config(_context(store, principal, "/api/v1/config"))
    body = response.body.decode()
    assert "directory-secret" not in body
    assert json.loads(body)["directory"]["bind_secret_configured"] is True
    store.close()


def test_public_ad_login_boundary_and_openapi_paths(tmp_path) -> None:
    services = build_services(
        [
            "--admin-token",
            "bootstrap-secret",
            "--db",
            str(tmp_path / "api.sqlite3"),
            "--port",
            "0",
            "--admin-port",
            "0",
        ]
    )
    services.settings = replace(services.settings, **_settings().__dict__)
    services.directory = StaticDirectory()
    services.authentication = AuthenticationService(
        services.settings, services.store, services.directory
    )
    client = TestClient(build_admin_app(services))
    response = client.post(
        "/api/v1/auth/ad/login",
        json={"username": "patch.admin", "password": "correct"},
    )
    assert response.status_code == 200
    token = response.json()["access_token"]
    assert (
        client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code
        == 200
    )
    developer_routes_response = client.get(
        "/api/v1/developer/routes", headers={"Authorization": f"Bearer {token}"}
    )
    assert developer_routes_response.status_code == 200
    developer_routes = developer_routes_response.json()
    assert developer_routes["canonical_prefix"] == "/api/v1"
    assert developer_routes["openapi_path"] == "/api/openapi.json"
    assert developer_routes["total"] == len(developer_routes["items"])
    assert any(
        item["method"] == "GET"
        and item["path"] == "/api/v1/auth/me"
        and item["permission"] == "system:read"
        and item["family"] == "Identity and access"
        for item in developer_routes["items"]
    )
    downloadable_openapi = client.get(
        "/api/v1/developer/openapi", headers={"Authorization": f"Bearer {token}"}
    )
    assert downloadable_openapi.status_code == 200
    assert downloadable_openapi.json()["openapi"].startswith("3.")
    paths = client.get("/api/openapi.json", headers={"Authorization": f"Bearer {token}"}).json()[
        "paths"
    ]
    for path in (
        "/api/v1/directory/status",
        "/api/v1/directory/settings",
        "/api/v1/directory/tree",
        "/api/v1/directory/tree/root",
        "/api/v1/directory/tree/children",
        "/api/v1/directory/search",
        "/api/v1/directory/groups",
        "/api/v1/directory/computers",
        "/api/v1/admin/scopes",
        "/api/v1/directory/onboarding/dry-run",
        "/api/v1/developer/routes",
        "/api/v1/developer/openapi",
    ):
        assert path in paths
    services.store.close()


def test_web_admin_can_create_local_and_validated_domain_administrators(tmp_path) -> None:
    services = build_services(
        [
            "--admin-token",
            "bootstrap-secret",
            "--db",
            str(tmp_path / "administrators.sqlite3"),
            "--port",
            "0",
            "--admin-port",
            "0",
        ]
    )
    services.settings = replace(
        services.settings,
        **_settings(auth_mode="bootstrap", admin_token="bootstrap-secret").__dict__,
    )
    services.directory = StaticDirectory()
    services.authentication = AuthenticationService(
        services.settings, services.store, services.directory
    )
    services.store.apply_directory_inventory(_inventory(), "test-fixture")
    client = TestClient(build_admin_app(services))
    headers = {"Authorization": "Bearer bootstrap-secret"}

    local = client.post(
        "/api/v1/auth/administrators",
        headers=headers,
        json={
            "identity_type": "local",
            "username": "wsusadmin",
            "display_name": "Local WSUS Admin",
            "password": "A-long-test-password-123!",
            "roles": ["Patch Administrator"],
            "enabled": True,
            "justification": "Delegate patch administration",
        },
    )
    assert local.status_code == 201
    assert local.json()["subject"] == "local:wsusadmin"
    assert "password" not in json.dumps(local.json()).lower()

    login = client.post(
        "/api/v1/auth/local/login",
        json={"username": "WSUSADMIN", "password": "A-long-test-password-123!"},
    )
    assert login.status_code == 200
    local_token = login.json()["access_token"]
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {local_token}"})
    assert me.status_code == 200
    assert me.json()["roles"] == ["Patch Administrator"]

    users = client.get("/api/v1/directory/users?search=patch", headers=headers)
    assert users.status_code == 200
    directory_groups = client.get("/api/v1/directory/groups", headers=headers)
    assert directory_groups.status_code == 200
    assert directory_groups.json()["items"][0]["distinguished_name"] == PATCH_GROUP
    domain = client.post(
        "/api/v1/auth/administrators",
        headers=headers,
        json={
            "identity_type": "active-directory",
            "username": "patch.admin",
            "display_name": "ignored client value",
            "principal_subject": users.json()["items"][0]["subject"],
            "roles": ["Approval Manager"],
            "enabled": True,
            "justification": "Delegate approval management",
        },
    )
    assert domain.status_code == 201
    assert domain.json()["display_name"] == "Patch Admin"

    listing = client.get("/api/v1/auth/administrators", headers=headers)
    assert listing.status_code == 200
    assert {item["identity_type"] for item in listing.json()["items"]} == {
        "local",
        "active-directory",
    }

    disabled = client.put(
        "/api/v1/auth/administrators/local%3Awsusadmin",
        headers=headers,
        json={"enabled": False, "justification": "End temporary delegation"},
    )
    assert disabled.status_code == 200
    assert disabled.json()["enabled"] is False
    assert (
        client.get(
            "/api/v1/auth/me", headers={"Authorization": f"Bearer {local_token}"}
        ).status_code
        == 401
    )
    services.store.close()


def test_directory_settings_api_persists_dpapi_secret_and_applies_live(
    tmp_path, monkeypatch
) -> None:
    config_path = tmp_path / "directory-config.json"
    monkeypatch.setenv("WSUS_RESEARCH_DIRECTORY_CONFIG", str(config_path))
    services = build_services(
        [
            "--admin-token",
            "bootstrap-secret",
            "--db",
            str(tmp_path / "settings-api.sqlite3"),
            "--port",
            "0",
            "--admin-port",
            "0",
        ]
    )
    client = TestClient(build_admin_app(services))
    headers = {"Authorization": "Bearer bootstrap-secret"}
    response = client.put(
        "/api/v1/directory/settings",
        headers=headers,
        json={
            "enabled": True,
            "url": "ldaps://dc01.example.test:636",
            "domain": "example.test",
            "base_dn": "DC=example,DC=test",
            "bind_dn": "CN=svc,OU=Service,DC=example,DC=test",
            "bind_password": "directory-secret-value",
            "validate_tls": True,
            "ca_file": str(tmp_path / "domain-ca.pem"),
            "computer_search_base": "DC=example,DC=test",
            "user_search_base": "DC=example,DC=test",
            "group_search_base": "DC=example,DC=test",
            "sync_interval_minutes": 30,
            "session_minutes": 60,
            "group_role_mappings": [],
            "justification": "Configure production directory inventory",
        },
    )
    assert response.status_code == 200
    assert response.json()["bind_secret_configured"] is True
    assert response.json()["applied"] is True
    assert "directory-secret-value" not in config_path.read_text(encoding="utf-8")
    assert load_directory_config(config_path)["directory_bind_password"] == (
        "directory-secret-value"
    )
    read = client.get("/api/v1/directory/settings", headers=headers)
    assert read.status_code == 200
    assert "directory-secret-value" not in read.text
    assert services.settings.directory_enabled is True
    services.store.close()
