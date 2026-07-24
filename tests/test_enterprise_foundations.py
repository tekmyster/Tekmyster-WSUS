from __future__ import annotations

import hashlib
import time
from dataclasses import replace
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from wsus_research_server.admin_asgi import build_admin_app
from wsus_research_server.app import build_services
from wsus_research_server.auth import AuthenticationService
from wsus_research_server.autonomous_sync import AutonomousSynchronizationProvider
from wsus_research_server.config import Settings, _validate
from wsus_research_server.store import Store, _stream_metadata_relationships
from wsus_research_server.synchronization import (
    SynchronizationCancelledError,
    SynchronizationExchange,
)

PRODUCT_ID = "10000000-0000-0000-0000-000000000001"
CLASSIFICATION_ID = "10000000-0000-0000-0000-000000000002"
SOFTWARE_ID = "20000000-0000-0000-0000-000000000001"


def test_streaming_relationship_parser_handles_chunked_metadata_without_full_tree() -> None:
    bundle_id = "20000000-0000-0000-0000-000000000010"
    superseded_id = "20000000-0000-0000-0000-000000000011"
    dependency_id = "20000000-0000-0000-0000-000000000012"
    payload = (
        "<Update><Relationships><Prerequisites>"
        '<AtLeastOne IsCategory="true">'
        f'<UpdateIdentity UpdateID="{PRODUCT_ID}" />'
        f"<UpdateIdentity><UpdateID>{CLASSIFICATION_ID}</UpdateID></UpdateIdentity>"
        "</AtLeastOne></Prerequisites><BundledUpdates>"
        f'<UpdateIdentity UpdateID="{bundle_id}" />'
        "</BundledUpdates><SupersededUpdates>"
        f'<UpdateIdentity UpdateID="{superseded_id}" />'
        "</SupersededUpdates><Dependencies>"
        f"<UpdateIdentity><UpdateID>{dependency_id}</UpdateID></UpdateIdentity>"
        "</Dependencies></Relationships><ApplicabilityRules>"
        + ("<Rule><False /></Rule>" * 60_000)
        + "</ApplicabilityRules></Update>"
    )

    categories, relationships = _stream_metadata_relationships(payload)

    assert categories == sorted([PRODUCT_ID, CLASSIFICATION_ID])
    assert relationships == {
        "prerequisites": sorted([PRODUCT_ID, CLASSIFICATION_ID]),
        "bundled_updates": [bundle_id],
        "superseded_updates": [superseded_id],
        "dependencies": [dependency_id],
    }


def test_production_mode_rejects_lab_bootstrap_and_sqlite() -> None:
    assert Settings().automatic_approval_enabled is False
    try:
        _validate(
            Settings(
                deployment_mode="production",
                admin_token="shared-secret",
                auth_mode="bootstrap",
                database_path="test.sqlite3",
                synchronization_enabled=False,
            )
        )
    except ValueError as exc:
        assert "production mode" in str(exc)
    else:
        raise AssertionError("unsafe production configuration was accepted")


def test_production_mode_accepts_oidc_postgresql_tls_and_scheduled_sync() -> None:
    _validate(
        Settings(
            deployment_mode="production",
            auth_mode="oidc",
            oidc_issuer="https://identity.example.test",
            oidc_audience="api://wsus-research",
            api_token_pepper="p" * 32,
            database_path="postgresql+psycopg://app:secret@database/wsus",
            tls_cert="wsus.crt",
            tls_key="wsus.key",
            admin_tls_cert="admin.crt",
            admin_tls_key="admin.key",
            synchronization_enabled=True,
        )
    )


def test_group_policy_write_opt_in_requires_domain_backup_and_exact_guids() -> None:
    for settings, expected in (
        (Settings(admin_token="test", group_policy_write_enabled=True), "domain FQDN"),
        (
            Settings(
                group_policy_write_enabled=True,
                admin_token="test",
                group_policy_domain="example.test",
            ),
            "backup directory",
        ),
        (
            Settings(
                group_policy_write_enabled=True,
                admin_token="test",
                group_policy_domain="example.test",
                group_policy_backup_dir="gpo-backups",
            ),
            "authorized GPO GUID",
        ),
        (
            Settings(
                group_policy_write_enabled=True,
                admin_token="test",
                group_policy_domain="example.test",
                group_policy_backup_dir="gpo-backups",
                group_policy_authorized_targets=("not-a-guid",),
            ),
            "must be GPO GUIDs",
        ),
    ):
        try:
            _validate(settings)
        except ValueError as exc:
            assert expected in str(exc)
        else:
            raise AssertionError("unsafe Group Policy write configuration was accepted")


def test_oidc_signature_audience_issuer_and_group_role_mapping(tmp_path: Path) -> None:
    store = Store(str(tmp_path / "oidc.sqlite3"))
    settings = Settings(
        auth_mode="oidc",
        oidc_issuer="https://identity.example.test",
        oidc_audience="api://wsus-research",
        oidc_group_role_mappings=("patch-admins=Patch Administrator",),
    )
    auth = AuthenticationService(settings, store)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    class StaticKeyClient:
        def get_signing_key_from_jwt(self, _token: str) -> SimpleNamespace:
            return SimpleNamespace(key=private_key.public_key())

    auth._jwks_client = StaticKeyClient()  # type: ignore[assignment]
    now = int(time.time())
    token = jwt.encode(
        {
            "sub": "user-1",
            "preferred_username": "patch.admin@example.test",
            "iss": settings.oidc_issuer,
            "aud": settings.oidc_audience,
            "iat": now,
            "exp": now + 300,
            "groups": ["patch-admins"],
        },
        private_key,
        algorithm="RS256",
        headers={"kid": "test-key"},
    )

    principal = auth.authenticate(token)

    assert principal.display_name == "patch.admin@example.test"
    assert principal.roles == frozenset({"Patch Administrator"})
    assert principal.allows("updates:manage")
    store.close()


def test_named_rbac_and_revocable_scoped_tokens(tmp_path: Path) -> None:
    services = build_services(
        [
            "--admin-token",
            "bootstrap-secret",
            "--api-token-pepper",
            "p" * 32,
            "--db",
            str(tmp_path / "auth.sqlite3"),
            "--port",
            "0",
            "--admin-port",
            "0",
        ]
    )
    client = TestClient(build_admin_app(services))
    bootstrap_headers = {"Authorization": "Bearer bootstrap-secret"}

    me = client.get("/api/v1/auth/me", headers=bootstrap_headers)
    assert me.status_code == 200
    assert me.json()["subject"] == "lab:bootstrap-administrator"

    created = client.post(
        "/api/v1/auth/tokens",
        headers=bootstrap_headers,
        json={
            "name": "compliance-automation",
            "roles": ["Compliance Viewer"],
            "scopes": [],
            "justification": "Regression-test least-privilege automation",
        },
    )
    assert created.status_code == 201
    token = created.json()["token"]
    token_id = created.json()["token_id"]
    scoped_headers = {"Authorization": f"Bearer {token}"}

    assert client.get("/api/v1/hosts", headers=scoped_headers).status_code == 200
    assert client.get("/api/v1/auth/me", headers=scoped_headers).status_code == 200
    denied = client.post(
        "/api/v1/groups",
        headers=scoped_headers,
        json={"name": "should-not-exist", "type": "wsus", "description": "", "actor": "x"},
    )
    assert denied.status_code == 403

    revoked = client.request(
        "DELETE",
        f"/api/v1/auth/tokens/{token_id}",
        headers=bootstrap_headers,
        json={"reason": "End regression test"},
    )
    assert revoked.status_code == 200
    assert client.get("/api/v1/hosts", headers=scoped_headers).status_code == 401

    audit = services.store.list_rows("audit_events", 100)
    chained = [item for item in audit if item.get("event_hash")]
    assert chained
    assert all(len(str(item["event_hash"])) == 64 for item in chained)
    assert services.store.verify_audit_chain()["valid"] is True
    services.store.close()


def test_audit_chain_detects_persisted_tampering(tmp_path: Path) -> None:
    store = Store(str(tmp_path / "audit.sqlite3"))
    event_id = store.audit("test-event", "allowed", "127.0.0.1", {"value": 1})
    assert store.verify_audit_chain()["valid"] is True
    with store._lock, store._conn:
        store._conn.execute(
            "UPDATE audit_events SET detail_json = ? WHERE id = ?",
            ('{"value": 2}', event_id),
        )
    result = store.verify_audit_chain()
    assert result["valid"] is False
    assert result["first_invalid_event_id"] == event_id
    store.close()


def test_api_token_hash_is_not_plaintext(tmp_path: Path) -> None:
    store = Store(str(tmp_path / "tokens.sqlite3"))
    settings = Settings(admin_token="secret", api_token_pepper="p" * 32)
    auth = AuthenticationService(settings, store)
    principal = auth.authenticate("secret")
    token = store.create_api_token(
        name="operator",
        subject=principal.subject,
        roles=["System Operator"],
        scopes=[],
        created_by=principal.subject,
        expires_at=None,
        pepper=settings.api_token_pepper or "",
    )
    assert store.authenticate_api_token(token["token"], settings.api_token_pepper or "")
    listed = store.list_api_tokens()
    assert "token" not in listed[0]
    assert "token_hash" not in listed[0]
    store.close()


def test_autonomous_sync_streams_metadata_and_reconciles_approval(tmp_path: Path) -> None:
    store = Store(str(tmp_path / "sync.sqlite3"))
    settings = Settings(
        admin_token="secret",
        synchronization_enabled=True,
        synchronization_on_startup=False,
        synchronization_evidence_dir=str(tmp_path / "evidence"),
        automatic_approval_enabled=True,
        automatic_content_download=False,
    )
    provider = AutonomousSynchronizationProvider(
        settings,
        store,
        probe_factory=_FakeProbe,
        sleep=lambda _seconds: None,
    )

    result = provider.synchronize()

    assert result["config"]["metadata_count"] == 2  # type: ignore[index]
    assert result["software"]["metadata_count"] == 1  # type: ignore[index]
    status = store.synchronization_status()
    assert status["metadata_count"] == 3
    update = store.get_management_update(SOFTWARE_ID)
    assert update is not None
    approvals = store.effective_approval_states("127.0.0.1")
    assert approvals == {}
    stored = store.list_rows("approvals", 10)
    assert stored[0]["state"] == "approved"
    assert stored[0]["actor"] == "system:automatic-approval-policy"

    resumed = provider.synchronize()
    assert resumed["config"]["fetched_metadata_count"] == 0  # type: ignore[index]
    assert resumed["config"]["reused_metadata_count"] == 2  # type: ignore[index]
    assert resumed["software"]["fetched_metadata_count"] == 0  # type: ignore[index]
    assert resumed["software"]["reused_metadata_count"] == 1  # type: ignore[index]
    latest_run = store.synchronization_status()["last_run"]
    assert latest_run["metadata_count"] == 1
    assert latest_run["reused_metadata_count"] == 1
    withdrawal = store.withdraw_automatic_approvals(
        "system:default-hardening-test",
        "automatic approval must require explicit administrator opt-in",
    )
    assert withdrawal["approvals_withdrawn"] == 1
    withdrawn = store.list_rows("approvals", 10)[0]
    assert withdrawn["state"] == "not-approved"
    audit = store.list_rows("audit_events", 20)
    event = next(item for item in audit if item["action"] == "automatic-approval-safety-withdrawal")
    assert event["actor"] == "system:default-hardening-test"
    assert event["justification"] == (
        "automatic approval must require explicit administrator opt-in"
    )
    store.close()


def test_queued_synchronization_can_be_cancelled_without_starting_a_run(tmp_path: Path) -> None:
    store = Store(str(tmp_path / "queued-cancel.sqlite3"))
    settings = Settings(admin_token="secret", synchronization_enabled=True)
    provider = AutonomousSynchronizationProvider(settings, store, probe_factory=_FakeProbe)
    queued = provider.trigger("system-operator")
    result = provider.cancel(int(queued["job_id"]), "system-operator", "window ended")
    assert result["state"] == "cancelled"
    assert store.get_job(int(queued["job_id"]))["state"] == "cancelled"
    assert store.synchronization_status()["run_count"] == 0
    store.close()


class _CancellableProbe:
    started = Event()

    def __init__(self, **kwargs: object):
        self.cancel_check = kwargs["cancel_check"]

    def probe(self, **_kwargs: object) -> list[object]:
        self.started.set()
        while not self.cancel_check():  # type: ignore[operator]
            time.sleep(0.01)
        raise SynchronizationCancelledError("synchronization cancellation requested")


def test_active_synchronization_cancellation_marks_job_and_run(tmp_path: Path) -> None:
    _CancellableProbe.started.clear()
    store = Store(str(tmp_path / "active-cancel.sqlite3"))
    settings = Settings(
        admin_token="secret",
        synchronization_enabled=True,
        synchronization_on_startup=False,
        synchronization_evidence_dir=str(tmp_path / "evidence"),
    )
    provider = AutonomousSynchronizationProvider(settings, store, probe_factory=_CancellableProbe)
    provider.start()
    try:
        queued = provider.trigger("system-operator")
        assert _CancellableProbe.started.wait(5)
        result = provider.cancel(
            int(queued["job_id"]), "system-operator", "operator requested stop"
        )
        assert result["cancellation_requested"] is True
        deadline = time.time() + 5
        job = store.get_job(int(queued["job_id"]))
        while job["state"] == "running" and time.time() < deadline:
            time.sleep(0.02)
            job = store.get_job(int(queued["job_id"]))
        assert job["state"] == "cancelled"
        run = store.synchronization_status()["last_run"]
        assert run["state"] == "cancelled"
    finally:
        provider.stop()
        store.close()


def test_two_person_and_expiring_approvals_control_effective_wua_policy(
    tmp_path: Path,
) -> None:
    store = Store(str(tmp_path / "approval-policy.sqlite3"))
    address = "192.0.2.50"
    update_id = "30000000-0000-0000-0000-000000000001"
    store.record_client(address, "Windows-Update-Agent/10.0.17763.1", "/ClientWebService")
    host = store.query_hosts(1, 10, "", "id", "asc", {})["items"][0]
    group = store.create_test_group(
        "Pilot Ring", "Two-person policy test", "approver-one", "deployment_ring"
    )
    store.assign_client_group(host["id"], group["name"], "approver-one")

    approval = store.set_approval(
        update_id,
        group["name"],
        "approved",
        "approver-one",
        "regression-test",
        group_id=group["id"],
        justification="Pilot security update",
        requires_second_approval=True,
    )
    assert store.effective_approval_states(address)[update_id] == "not-approved"

    try:
        store.second_approve(approval["id"], "approver-one", "Self approval is forbidden")
    except ValueError as exc:
        assert "different" in str(exc)
    else:
        raise AssertionError("the original approver was allowed to self-approve")

    signed = store.second_approve(
        approval["id"], "approver-two", "Independent pilot risk review completed"
    )
    assert signed["second_approver"] == "approver-two"
    assert store.effective_approval_states(address)[update_id] == "approved"

    expired = store.set_approval(
        update_id,
        group["name"],
        "approved",
        "approver-one",
        "regression-test",
        group_id=group["id"],
        justification="Time-bounded exception",
        expires_at="2020-01-01T00:00:00+00:00",
    )
    assert expired["changed"] is True
    assert store.effective_approval_states(address)[update_id] == "not-approved"
    history = store.list_rows("approval_history", 10)
    assert len(history) == 3
    assert history[1]["policy"]["second_approver"] == "approver-two"
    store.close()


def test_second_approval_api_uses_authenticated_actor_and_production_requires_reason(
    tmp_path: Path,
) -> None:
    services = build_services(
        [
            "--admin-token",
            "bootstrap-secret",
            "--api-token-pepper",
            "p" * 32,
            "--db",
            str(tmp_path / "approval-api.sqlite3"),
            "--port",
            "0",
            "--admin-port",
            "0",
        ]
    )
    client = TestClient(build_admin_app(services))
    headers = {"Authorization": "Bearer bootstrap-secret"}
    approval = services.store.set_approval(
        "30000000-0000-0000-0000-000000000002",
        "Pilot Ring",
        "approved",
        "approver-one",
        "regression-test",
        justification="Independent review required",
        requires_second_approval=True,
    )

    response = client.post(
        f"/api/v1/approvals/{approval['id']}/second-approval",
        headers=headers,
        json={"justification": "Bootstrap administrator performed independent review"},
    )
    assert response.status_code == 201
    assert response.json()["second_approver"] == "lab:bootstrap-administrator"
    assert response.json()["protocol_effect_immediate"] is True

    services.settings = replace(services.settings, deployment_mode="production")
    missing_reason = client.post(
        "/api/v1/approvals",
        headers=headers,
        json={
            "update_ids": ["30000000-0000-0000-0000-000000000002"],
            "group_ids": [1],
            "state": "approved",
            "actor": "spoofed-actor",
        },
    )
    assert missing_reason.status_code == 422
    assert "justification" in missing_reason.json()["error"]
    audit = services.store.list_rows("audit_events", 10)
    second_event = next(item for item in audit if item["action"] == "approval-second-approval")
    assert second_event["actor"] == "lab:bootstrap-administrator"
    services.store.close()


def test_persisted_microsoft_relationship_graph_is_reconciled_before_approval(
    tmp_path: Path,
) -> None:
    store = Store(str(tmp_path / "relationships.sqlite3"))
    product_id = "10000000-0000-0000-0000-000000000010"
    classification_id = "10000000-0000-0000-0000-000000000011"
    superseded_id = "20000000-0000-0000-0000-000000000010"
    replacement_id = "20000000-0000-0000-0000-000000000011"

    def record(
        update_id: str,
        update_type: str,
        payload: str,
        *,
        revision_number: int = 1,
        category_type: str | None = None,
        title: str | None = None,
    ) -> dict[str, object]:
        return {
            "update_id": update_id,
            "revision_number": revision_number,
            "update_type": update_type,
            "category_type": category_type,
            "title": title,
            "description": None,
            "languages": ["en"],
            "category_ids": [],
            "files": [],
            "creation_date": "2026-07-16T00:00:00Z",
            "payload_xml": payload,
            "payload_sha256": hashlib.sha256(payload.encode()).hexdigest(),
            "evidence_state": "synthetic-relationship-evidence",
        }

    category_payloads = [
        record(
            product_id,
            "Category",
            f'<Update><UpdateIdentity UpdateID="{product_id}" RevisionNumber="1" />'
            '<Properties UpdateType="Category" /><CategoryInformation CategoryType="Product" />'
            "</Update>",
            category_type="Product",
            title="Windows Server 2025",
        ),
        record(
            classification_id,
            "Category",
            f'<Update><UpdateIdentity UpdateID="{classification_id}" RevisionNumber="1" />'
            '<Properties UpdateType="Category" />'
            '<CategoryInformation CategoryType="UpdateClassification" /></Update>',
            category_type="UpdateClassification",
            title="Security Updates",
        ),
    ]
    old_payload = (
        f'<Update><UpdateIdentity UpdateID="{superseded_id}" RevisionNumber="1" />'
        '<Properties UpdateType="Software" /></Update>'
    )
    stale_replacement_payload = (
        f'<Update><UpdateIdentity UpdateID="{replacement_id}" RevisionNumber="1" />'
        '<Properties UpdateType="Software" /></Update>'
    )
    replacement_payload = (
        f'<Update><UpdateIdentity UpdateID="{replacement_id}" RevisionNumber="2" />'
        '<Properties UpdateType="Software" /><Relationships><Prerequisites>'
        f'<AtLeastOne IsCategory="true"><UpdateIdentity UpdateID="{product_id}" />'
        f'<UpdateIdentity UpdateID="{classification_id}" /></AtLeastOne>'
        f'</Prerequisites><SupersededUpdates><UpdateIdentity UpdateID="{superseded_id}" />'
        "</SupersededUpdates></Relationships></Update>"
    )
    store.import_synchronization_metadata(
        provider="microsoft-update",
        upstream="https://sws.update.microsoft.com",
        account_name="test",
        protocol_version="1.20",
        config_anchor=None,
        sync_anchor="test-anchor",
        deployment_anchor=None,
        exchange_count=1,
        revision_count=4,
        evidence_path=str(tmp_path),
        summary_sha256="a" * 64,
        source="microsoft-update",
        records=[
            *category_payloads,
            record(superseded_id, "Software", old_payload, title="Old update"),
            record(
                replacement_id,
                "Software",
                stale_replacement_payload,
                title="Stale replacement",
            ),
            record(
                replacement_id,
                "Software",
                replacement_payload,
                revision_number=2,
                title="Replacement",
            ),
        ],
    )

    payload_batch_limits: list[int] = []
    cancel_check_count = 0
    original_execute = store._conn.execute

    def tracked_execute(statement, parameters=()):
        if "current.payload_xml" in statement:
            assert "LIMIT ?" in statement
            payload_batch_limits.append(int(parameters[-1]))
        return original_execute(statement, parameters)

    def cancellation_checkpoint() -> None:
        nonlocal cancel_check_count
        cancel_check_count += 1

    store._conn.execute = tracked_execute
    result = store.reconcile_synchronization_relationships(cancel_check=cancellation_checkpoint)
    old_update = store.get_management_update(superseded_id)
    replacement = store.get_management_update(replacement_id)
    assert result["superseded_update_count"] == 1
    assert old_update is not None and old_update["is_superseded"] is True
    assert replacement is not None
    assert replacement["classification"] == "Security Updates"
    assert replacement["products"] == ["Windows Server 2025"]
    assert replacement["relationships"]["superseded_updates"] == [superseded_id]
    assert payload_batch_limits and set(payload_batch_limits) == {25}
    assert cancel_check_count >= 3
    store.close()


def test_resume_anchor_requires_a_complete_phase_import(tmp_path: Path) -> None:
    store = Store(str(tmp_path / "resume.sqlite3"))
    upstream = "https://sws.update.microsoft.com"
    common = {
        "provider": "microsoft-update",
        "upstream": upstream,
        "account_name": "test",
        "protocol_version": "1.0",
        "phase": "software",
        "evidence_path": str(tmp_path),
        "source": "microsoft-update",
    }

    incomplete = store.begin_synchronization_run(**common)
    store.finish_synchronization_run(
        run_id=incomplete,
        upstream=upstream,
        protocol_version="1.0",
        config_anchor=None,
        sync_anchor="software-anchor",
        deployment_anchor=None,
        exchange_count=3,
        revision_count=2,
        summary_sha256="a" * 64,
    )
    assert store.get_synchronization_resume_anchor(upstream, "software") is None

    complete = store.begin_synchronization_run(**common)
    store.finish_synchronization_run(
        run_id=complete,
        upstream=upstream,
        protocol_version="1.0",
        config_anchor=None,
        sync_anchor="software-anchor",
        deployment_anchor=None,
        exchange_count=2,
        revision_count=0,
        summary_sha256="b" * 64,
    )
    assert store.get_synchronization_resume_anchor(upstream, "software") == "software-anchor"
    store.close()


def test_protocol_catalog_materializes_only_approved_dependency_closure(
    tmp_path: Path,
) -> None:
    store = Store(str(tmp_path / "protocol-catalog.sqlite3"))
    approved_id = "40000000-0000-0000-0000-000000000001"
    dependency_id = "40000000-0000-0000-0000-000000000002"
    unrelated_id = "40000000-0000-0000-0000-000000000003"

    def metadata(update_id: str, prerequisites: list[str]) -> dict[str, object]:
        relationships = "".join(f'<UpdateIdentity UpdateID="{item}" />' for item in prerequisites)
        payload = (
            f'<Update><UpdateIdentity UpdateID="{update_id}" RevisionNumber="1" />'
            '<Properties UpdateType="Software" />'
            f"<Relationships><Prerequisites>{relationships}</Prerequisites></Relationships>"
            "</Update>"
        )
        return {
            "update_id": update_id,
            "revision_number": 1,
            "update_type": "Software",
            "category_type": None,
            "title": update_id,
            "description": None,
            "languages": ["en"],
            "category_ids": [],
            "prerequisite_ids": prerequisites,
            "bundled_update_ids": [],
            "superseded_update_ids": [],
            "dependency_ids": [],
            "files": [],
            "creation_date": "2026-07-16T00:00:00Z",
            "explicitly_deployable": True,
            "payload_xml": payload,
            "payload_sha256": hashlib.sha256(payload.encode()).hexdigest(),
            "evidence_state": "microsoft-update-observed",
        }

    store.import_synchronization_metadata(
        provider="microsoft-update",
        upstream="https://sws.update.microsoft.com",
        account_name="test",
        protocol_version="1.20",
        config_anchor=None,
        sync_anchor="selection-test",
        deployment_anchor=None,
        exchange_count=1,
        revision_count=3,
        evidence_path=str(tmp_path),
        summary_sha256="a" * 64,
        source="microsoft-update",
        records=[
            metadata(approved_id, [dependency_id]),
            metadata(dependency_id, []),
            metadata(unrelated_id, []),
        ],
    )
    store.set_approval(
        update_id=approved_id,
        target_group="Pilot",
        state="approved",
        actor="pytest",
        source="pytest",
        justification="Protocol catalog selection test",
    )

    selected = store.synchronization_catalog_records(selected_only=True)

    assert {item["update_id"] for item in selected} == {approved_id, dependency_id}
    store.close()


def test_compact_revision_allocator_resolves_collision_and_is_stable(
    tmp_path: Path, monkeypatch
) -> None:
    database = tmp_path / "revision-ids.sqlite3"
    store = Store(str(database))
    monkeypatch.setattr(
        "wsus_research_server.store._synchronization_revision_id",
        lambda _update_id, _revision_number: 123_456,
    )
    first = "30000000-0000-0000-0000-000000000001"
    second = "30000000-0000-0000-0000-000000000002"
    allocated = store._allocate_compact_revision_ids([(first, 1), (second, 1)])
    assert allocated[(first, 1)] == 123_456
    assert allocated[(second, 1)] == 123_457
    store.close()

    reopened = Store(str(database))
    stable = reopened._allocate_compact_revision_ids([(second, 1), (first, 1)])
    assert stable == {(second, 1): 123_457, (first, 1): 123_456}
    reopened.close()


class _FakeProbe:
    def __init__(self, **kwargs: object):
        self.sink = kwargs["exchange_sink"]

    def probe(self, *, get_config: bool, **kwargs: object) -> list[object]:
        self._emit(
            "GetConfigData",
            _soap(
                "<GetConfigDataResponse><NewConfigAnchor>2</NewConfigAnchor></GetConfigDataResponse>"
            ),
        )
        update_ids = (PRODUCT_ID, CLASSIFICATION_ID) if get_config else (SOFTWARE_ID,)
        identities = "".join(
            f"<UpdateIdentity><UpdateID>{item}</UpdateID><RevisionNumber>1</RevisionNumber></UpdateIdentity>"
            for item in update_ids
        )
        self._emit(
            "GetRevisionIdList",
            _soap(
                f"<GetRevisionIdListResponse><Anchor>{'c' if get_config else 's'}2</Anchor>{identities}</GetRevisionIdListResponse>"
            ),
        )
        payloads = _configuration_updates() if get_config else [_software_update()]
        skipped = kwargs.get("skip_update_identities", frozenset())
        assert isinstance(skipped, frozenset)
        payloads = [item for item in payloads if (item[0].lower(), 1) not in skipped]
        updates = "".join(
            "<ServerSyncUpdateData><Id>"
            f"<UpdateID>{update_id}</UpdateID><RevisionNumber>1</RevisionNumber>"
            f"</Id><XmlUpdateBlob>{payload}</XmlUpdateBlob></ServerSyncUpdateData>"
            for update_id, payload in payloads
        )
        if updates:
            self._emit(
                "GetUpdateData",
                _soap(
                    f"<GetUpdateDataResponse><updates>{updates}</updates></GetUpdateDataResponse>"
                ),
            )
        return []

    def _emit(self, operation: str, response: bytes) -> None:
        exchange = SynchronizationExchange(
            operation=operation,
            service_path="/ServerSyncWebService/ServerSyncWebService.asmx",
            soap_action=operation,
            status=200,
            request_body=_soap(f"<{operation}/>"),
            response_body=response,
        )
        self.sink(exchange)  # type: ignore[operator]


def _configuration_updates() -> list[tuple[str, str]]:
    return [
        (
            PRODUCT_ID,
            '<Update xmlns="urn:test"><UpdateIdentity UpdateID="'
            + PRODUCT_ID
            + '" RevisionNumber="1"/><Properties UpdateType="Category"/>'
            '<CategoryInformation CategoryType="ProductFamily"/><LocalizedProperties>'
            "<Language>en</Language><Title>Windows</Title></LocalizedProperties></Update>",
        ),
        (
            CLASSIFICATION_ID,
            '<Update xmlns="urn:test"><UpdateIdentity UpdateID="'
            + CLASSIFICATION_ID
            + '" RevisionNumber="1"/><Properties UpdateType="Category"/>'
            '<CategoryInformation CategoryType="UpdateClassification"/><LocalizedProperties>'
            "<Language>en</Language><Title>Security Updates</Title>"
            "</LocalizedProperties></Update>",
        ),
    ]


def _software_update() -> tuple[str, str]:
    payload = (
        '<Update xmlns="urn:test"><UpdateIdentity UpdateID="'
        + SOFTWARE_ID
        + '" RevisionNumber="1"/><Properties UpdateType="Software" '
        'CreationDate="2026-07-16T00:00:00Z" ExplicitlyDeployable="true"/>'
        '<Relationships><Prerequisites><UpdateIdentity UpdateID="'
        + PRODUCT_ID
        + '"/><UpdateIdentity UpdateID="'
        + CLASSIFICATION_ID
        + '"/></Prerequisites></Relationships><LocalizedProperties><Language>en</Language>'
        "<Title>Enterprise security update</Title></LocalizedProperties></Update>"
    )
    return SOFTWARE_ID, payload


def _soap(body: str) -> bytes:
    payload = (
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
        f"<s:Body>{body}</s:Body></s:Envelope>"
    ).encode()
    assert hashlib.sha256(payload).hexdigest()
    return payload
