from __future__ import annotations

import base64
import hashlib
import io
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from wsus_research_server.admin_asgi import build_admin_app
from wsus_research_server.app import build_services
from wsus_research_server.config import Settings
from wsus_research_server.http_types import RequestContext
from wsus_research_server.offline_catalog import CatalogFile
from wsus_research_server.plugins_builtin.content_stub import serve_content
from wsus_research_server.plugins_builtin.soap_scaffold import local_content_url
from wsus_research_server.store import (
    Store,
    _download_content_file,
    _ValidatedContentRedirectHandler,
)

WINDOWS_FAMILY = "10000000-0000-0000-0000-000000000001"
WINDOWS_SERVER_2019 = "10000000-0000-0000-0000-000000000002"
CRITICAL_UPDATES = "10000000-0000-0000-0000-000000000003"
SECURITY_UPDATES = "10000000-0000-0000-0000-000000000004"
SOFTWARE_UPDATE = "20000000-0000-0000-0000-000000000001"
SOFTWARE_BUNDLE = "20000000-0000-0000-0000-000000000002"
UNRELATED_UPDATE = "20000000-0000-0000-0000-000000000003"


def _category_xml(
    update_id: str,
    category_type: str,
    title: str,
    parent_id: str | None = None,
) -> str:
    prerequisite = (
        '<Relationships><Prerequisites><AtLeastOne IsCategory="true">'
        f'<UpdateIdentity UpdateID="{parent_id}" />'
        "</AtLeastOne></Prerequisites></Relationships>"
        if parent_id
        else ""
    )
    return (
        '<Update xmlns="urn:test">'
        f'<UpdateIdentity UpdateID="{update_id}" RevisionNumber="1" />'
        '<Properties UpdateType="Category" />'
        f"{prerequisite}"
        f'<CategoryInformation CategoryType="{category_type}" />'
        "<LocalizedProperties><Language>en</Language>"
        f"<Title>{title}</Title></LocalizedProperties>"
        "</Update>"
    )


def _seed_categories(store: Store) -> None:
    specifications = [
        (WINDOWS_FAMILY, "ProductFamily", "Windows", None),
        (WINDOWS_SERVER_2019, "Product", "Windows Server 2019", WINDOWS_FAMILY),
        (CRITICAL_UPDATES, "UpdateClassification", "Critical Updates", None),
        (SECURITY_UPDATES, "UpdateClassification", "Security Updates", None),
    ]
    records = []
    for update_id, category_type, title, parent_id in specifications:
        payload = _category_xml(update_id, category_type, title, parent_id)
        records.append(
            {
                "update_id": update_id,
                "revision_number": 1,
                "update_type": "Category",
                "category_type": category_type,
                "title": title,
                "description": f"Test category for {title}",
                "languages": ["en"],
                "payload_xml": payload,
                "payload_sha256": hashlib.sha256(payload.encode()).hexdigest(),
                "evidence_state": "reference-observed",
            }
        )
    store.import_synchronization_metadata(
        provider="reference-wsus-probe",
        upstream="https://sws.update.microsoft.com",
        account_name="test.example",
        protocol_version="1.20",
        config_anchor="1,config",
        sync_anchor=None,
        deployment_anchor=None,
        exchange_count=5,
        revision_count=len(records),
        evidence_path="test-evidence",
        summary_sha256="a" * 64,
        source="controlled-microsoft-update",
        records=records,
    )


def _seed_update(store: Store, content: bytes) -> str:
    digest = hashlib.sha1(content).hexdigest()
    store.sync_management_catalog(
        [
            {
                "id": SOFTWARE_UPDATE,
                "revision_id": 9001,
                "revision_number": 1,
                "kb_ids": ["KB5000001"],
                "title": "Security Update for Windows Server 2019 (KB5000001)",
                "classification": "Security Updates",
                "products": ["Windows Server 2019"],
                "severity": "Critical",
                "arrival_date": "2026-07-16T00:00:00Z",
                "is_declined": False,
                "is_superseded": False,
                "source": "controlled-test-catalog",
                "evidence_state": "reference-observed",
                "update_type": "Software",
                "action": "Install",
                "is_assigned": True,
                "is_leaf": True,
                "category_ids": [WINDOWS_SERVER_2019, SECURITY_UPDATES],
                "languages": ["en"],
                "relationships": {
                    "prerequisites": [],
                    "bundled_updates": [],
                    "superseded_updates": [],
                    "dependencies": [],
                },
                "unresolved_references": [],
                "parser_warnings": [],
                "content_files": [
                    {
                        "digest_algorithm": "sha1",
                        "digest_hex": digest,
                        "sha256_hex": hashlib.sha256(content).hexdigest(),
                        "file_name": "KB5000001.cab",
                        "source_url": "https://download.windowsupdate.com/test/KB5000001.cab",
                        "expected_bytes": len(content),
                        "staged_name": f"{digest}.cab",
                        "source": "controlled-test-catalog",
                        "evidence_state": "reference-observed",
                    }
                ],
                "raw_reference": {"fixture": "sync-options-content-test"},
            }
        ]
    )
    return digest


def _delivery_options(mode: str) -> dict[str, object]:
    return {
        "products": [WINDOWS_FAMILY],
        "classifications": [SECURITY_UPDATES],
        "languages": ["en"],
        "download_mode": "metadata_only" if mode != "local" else "download_selected",
        "default_update_selection": "all",
        "content_store": {
            "mode": mode,
            "defer_downloads": mode != "local",
            "verify_digests": True,
            "cache_retention_days": 30,
            "cache_max_bytes": 1024**3,
            "cache_max_file_bytes": 1024**3,
        },
        "actor": "pytest",
        "source": "delivery-mode-test",
    }


def test_direct_microsoft_mode_returns_approved_microsoft_file_location(tmp_path: Path) -> None:
    store = Store(str(tmp_path / "direct.sqlite3"))
    content = b"direct-content"
    _seed_categories(store)
    digest_hex = _seed_update(store, content)
    store.set_approval(SOFTWARE_UPDATE, "All Computers", "approved", "pytest", "delivery-mode-test")
    store.save_sync_options(_delivery_options("microsoft_update"))
    item = CatalogFile(
        digest=base64.b64encode(bytes.fromhex(digest_hex)).decode(),
        file_name="KB5000001.cab",
        source_url="https://download.windowsupdate.com/test/KB5000001.cab",
        size=len(content),
    )
    services = SimpleNamespace(
        settings=Settings(content_dir=str(tmp_path / "content")), store=store
    )
    ctx = RequestContext(
        "POST",
        "/ClientWebService/client.asmx",
        {},
        {"Host": "wsus.test:8443"},
        b"",
        "10.0.0.5",
        services,
    )
    assert local_content_url(ctx, item) == item.source_url
    store.close()


def test_on_demand_relay_streams_verifies_and_caches(tmp_path: Path, monkeypatch) -> None:
    store = Store(str(tmp_path / "relay.sqlite3"))
    content = b"relay-content" * 1024
    _seed_categories(store)
    digest_hex = _seed_update(store, content)
    store.set_approval(SOFTWARE_UPDATE, "All Computers", "approved", "pytest", "delivery-mode-test")
    store.save_sync_options(_delivery_options("on_demand_cache"))
    content_dir = tmp_path / "content"
    content_dir.mkdir()

    class Upstream(io.BytesIO):
        headers = {"Content-Length": str(len(content))}

        def geturl(self) -> str:
            return "https://download.windowsupdate.com/test/KB5000001.cab"

    monkeypatch.setattr(
        "wsus_research_server.plugins_builtin.content_stub._open_content_request",
        lambda request, timeout, proxy_url: Upstream(content),
    )
    services = SimpleNamespace(settings=Settings(content_dir=str(content_dir)), store=store)
    ctx = RequestContext(
        "GET", f"/Content/{digest_hex}.cab", {}, {}, b"", "10.0.0.5", services, "relay-test"
    )
    response = serve_content(ctx)
    output = io.BytesIO()
    assert response.status == 200 and response.stream is not None
    response.stream(output)
    assert output.getvalue() == content
    assert (content_dir / f"{digest_hex}.cab").read_bytes() == content
    assert store.content_file_by_staged_name(f"{digest_hex}.cab")["cache_managed"] == 1
    store.close()


def _management_record(
    update_id: str,
    content: bytes,
    *,
    bundled_updates: list[str] | None = None,
) -> dict[str, object]:
    digest = hashlib.sha1(content).hexdigest()
    return {
        "id": update_id,
        "revision_id": int(update_id[-1]) + 9100,
        "revision_number": 1,
        "kb_ids": [],
        "title": f"Content summary contract {update_id}",
        "classification": "Security Updates",
        "products": ["Windows Server 2019"],
        "severity": "Important",
        "arrival_date": "2026-07-16T00:00:00Z",
        "is_declined": False,
        "is_superseded": False,
        "source": "controlled-test-catalog",
        "evidence_state": "synthetic-contract-fixture",
        "update_type": "Software",
        "action": "Install",
        "is_assigned": True,
        "is_leaf": not bundled_updates,
        "category_ids": [],
        "languages": ["en"],
        "relationships": {
            "prerequisites": [],
            "bundled_updates": bundled_updates or [],
            "superseded_updates": [],
            "dependencies": [],
        },
        "unresolved_references": [],
        "parser_warnings": [],
        "content_files": (
            []
            if bundled_updates
            else [
                {
                    "digest_algorithm": "sha1",
                    "digest_hex": digest,
                    "sha256_hex": hashlib.sha256(content).hexdigest(),
                    "file_name": f"{update_id}.cab",
                    "source_url": f"https://download.windowsupdate.com/test/{update_id}.cab",
                    "expected_bytes": len(content),
                    "staged_name": f"{digest}.cab",
                }
            ]
        ),
        "raw_reference": {"fixture": "scoped-content-summary-test"},
    }


def test_catalog_projection_refreshes_changed_update_and_bundle_ancestors_only(
    tmp_path: Path,
) -> None:
    store = Store(str(tmp_path / "scoped-summary.sqlite3"))
    child = _management_record(SOFTWARE_UPDATE, b"child-content")
    parent = _management_record(
        SOFTWARE_BUNDLE,
        b"unused-parent-content",
        bundled_updates=[SOFTWARE_UPDATE],
    )
    unrelated = _management_record(UNRELATED_UPDATE, b"unrelated-content")
    try:
        store.sync_management_catalog([child, parent, unrelated])
        with store._lock, store._conn:
            store._conn.execute(
                """
                UPDATE update_content_files
                SET status = 'downloaded', content_ready = 1,
                    downloaded_bytes = expected_bytes
                WHERE update_id = ?
                """,
                (SOFTWARE_UPDATE,),
            )
            store._conn.execute(
                """
                UPDATE management_updates
                SET download_status = 'failed', updated_at = '2000-01-01 00:00:00'
                WHERE id = ?
                """,
                (UNRELATED_UPDATE,),
            )

        store.sync_management_catalog([child])

        changed = store.get_management_update(SOFTWARE_UPDATE)
        bundle = store.get_management_update(SOFTWARE_BUNDLE)
        unaffected = store.get_management_update(UNRELATED_UPDATE)
        assert changed is not None
        assert bundle is not None
        assert unaffected is not None
        assert changed["download_status"] == "downloaded"
        assert bundle["download_status"] == "downloaded"
        assert bundle["download_bytes"] == len(b"child-content")
        assert unaffected["download_status"] == "failed"
        with store._lock:
            unaffected_timestamp = store._conn.execute(
                "SELECT updated_at FROM management_updates WHERE id = ?",
                (UNRELATED_UPDATE,),
            ).fetchone()["updated_at"]
        assert unaffected_timestamp == "2000-01-01 00:00:00"
    finally:
        store.close()


def test_wsus_style_options_selection_and_verified_content_survive_restart(tmp_path: Path) -> None:
    database = tmp_path / "wsus.sqlite3"
    content_dir = tmp_path / "content"
    services = build_services(
        [
            "--db",
            str(database),
            "--content-dir",
            str(content_dir),
            "--admin-token",
            "test-token",
        ]
    )
    content = b"authentic-test-content"
    _seed_categories(services.store)
    digest = _seed_update(services.store, content)
    headers = {"Authorization": "Bearer test-token"}

    with TestClient(build_admin_app(services)) as client:
        defaults = client.get("/api/v1/sync/options", headers=headers)
        assert defaults.status_code == 200
        assert defaults.json()["products"] == [WINDOWS_FAMILY]
        assert set(defaults.json()["classifications"]) == {
            CRITICAL_UPDATES,
            SECURITY_UPDATES,
        }
        assert defaults.json()["languages"] == ["all"]
        assert defaults.json()["default_update_selection"] == "all"

        categories = client.get("/api/v1/update-categories", headers=headers).json()
        server_2019 = next(
            item for item in categories["products"] if item["id"] == WINDOWS_SERVER_2019
        )
        assert server_2019["selected"] is True
        assert server_2019["selected_explicitly"] is False
        assert server_2019["selection_reason"] == "inherited"
        assert server_2019["parent_id"] == WINDOWS_FAMILY
        assert server_2019["update_count"] == 1

        request = {
            "products": [WINDOWS_FAMILY],
            "classifications": [SECURITY_UPDATES],
            "languages": ["en"],
            "download_mode": "download_selected",
            "default_update_selection": "all",
            "content_store": {
                "mode": "local",
                "defer_downloads": False,
                "verify_digests": True,
            },
        }
        preview = client.post("/api/v1/sync/options/preview", headers=headers, json=request)
        assert preview.status_code == 200
        assert preview.json()["matched_update_count"] == 1
        assert preview.json()["matched_content_file_count"] == 1
        assert preview.json()["estimated_download_bytes"] == len(content)
        assert preview.json()["blocked_reasons"] == []

        saved = client.put(
            "/api/v1/sync/options",
            headers=headers,
            json={**request, "actor": "pytest", "source": "contract-test"},
        )
        assert saved.status_code == 200
        assert saved.json()["selection_origin"] == "persisted"
        assert saved.json()["last_saved_at"] is not None

        updates = client.get("/api/v1/updates", headers=headers).json()
        assert updates["items"][0]["download_selected"] is True
        assert updates["items"][0]["download_status"] == "not_downloaded"
        assert updates["items"][0]["download_bytes"] == len(content)
        assert updates["items"][0]["content_ready"] is False
        product_scoped = client.get(
            f"/api/v1/updates?product={WINDOWS_SERVER_2019}", headers=headers
        ).json()
        assert product_scoped["total"] == 1
        assert product_scoped["items"][0]["id"] == SOFTWARE_UPDATE

        selection_preview = client.post(
            "/api/v1/updates/download-selection/preview",
            headers=headers,
            json={
                "mode": "all_matching",
                "filters": {"classification": "Security Updates"},
                "exclude_update_ids": [SOFTWARE_UPDATE],
            },
        )
        assert selection_preview.status_code == 200
        assert selection_preview.json()["selected_update_count"] == 0
        assert selection_preview.json()["deselected_update_count"] == 1

        committed = client.post(
            "/api/v1/updates/download-selection",
            headers=headers,
            json={
                "mode": "all_matching",
                "filters": {"classification": "Security Updates"},
                "exclude_update_ids": [SOFTWARE_UPDATE],
                "actor": "pytest",
            },
        )
        assert committed.status_code == 201
        assert committed.json()["job_state"] == "completed"

        content_dir.mkdir(parents=True, exist_ok=True)
        (content_dir / f"{digest}.cab").write_bytes(content)
        job = client.post(
            "/api/v1/content/download-jobs",
            headers=headers,
            json={"update_ids": [SOFTWARE_UPDATE], "actor": "pytest"},
        )
        assert job.status_code == 202
        assert job.json()["state"] == "completed"
        assert job.json()["result"]["verified_file_count"] == 1

        status = client.get("/api/v1/content/status", headers=headers).json()
        assert status["updates"]["downloaded"] == 1
        assert status["files"]["downloaded"] == 1
        assert status["downloaded_bytes"] == len(content)
        downloaded = client.get(
            "/api/v1/updates?download_status=downloaded", headers=headers
        ).json()
        assert downloaded["total"] == 1
        assert downloaded["items"][0]["content_ready"] is True

        audit = client.get("/api/v1/audit", headers=headers).json()
        actions = {item["action"] for item in audit}
        assert {
            "sync-options-write",
            "download-selection-write",
            "content-download-job",
        } <= actions

    services.store.close()
    reopened = Store(str(database))
    try:
        assert reopened.get_sync_options()["classifications"] == [SECURITY_UPDATES]
        assert reopened.get_sync_options()["selection_origin"] == "persisted"
        assert reopened.get_management_update(SOFTWARE_UPDATE)["content_ready"] is True
        sync_filter = reopened.get_synchronization_filter()
        assert WINDOWS_SERVER_2019 in sync_filter["category_ids"]
        assert sync_filter["classification_ids"] == [SECURITY_UPDATES]
        assert sync_filter["language_lcids"] == [1033]
    finally:
        reopened.close()


def test_production_signature_failure_quarantines_content(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = Store(str(tmp_path / "quarantine.sqlite3"))
    content_dir = tmp_path / "content"
    content_dir.mkdir()
    content = b"digest-valid-but-unsigned-content"
    _seed_categories(store)
    digest = _seed_update(store, content)
    candidate = content_dir / f"{digest}.cab"
    candidate.write_bytes(content)
    monkeypatch.setattr(
        "wsus_research_server.store._verify_platform_signature",
        lambda _path: {
            "status": "notsigned",
            "subject": None,
            "thumbprint": None,
            "checked_at": "2026-07-16T00:00:00Z",
            "method": "windows-authenticode",
        },
    )

    job = store.create_content_download_job(
        [SOFTWARE_UPDATE],
        actor="production-test",
        source="regression-test",
        content_dir=str(content_dir),
        require_platform_signature=True,
    )

    assert job["state"] == "failed"
    assert job["result"]["verified_file_count"] == 0
    assert job["result"]["quarantined_file_count"] == 1
    assert candidate.exists() is False
    quarantined = list((content_dir / ".quarantine").glob("*.quarantine"))
    assert len(quarantined) == 1
    assert quarantined[0].read_bytes() == content
    status = store.content_status()
    assert status["files"]["quarantined"] == 1
    assert status["updates"]["failed"] == 1
    assert status["signature_states"]["notsigned"] == 1
    store.close()


def test_sync_option_commit_rejects_unknown_category_without_persisting(tmp_path: Path) -> None:
    store = Store(str(tmp_path / "blocked.sqlite3"))
    try:
        _seed_categories(store)
        payload = {
            "products": ["ffffffff-ffff-ffff-ffff-ffffffffffff"],
            "classifications": [SECURITY_UPDATES],
            "languages": ["all"],
            "download_mode": "download_selected",
            "default_update_selection": "all",
            "content_store": {
                "mode": "local",
                "defer_downloads": False,
                "verify_digests": True,
            },
            "actor": "pytest",
            "source": "contract-test",
        }
        try:
            store.save_sync_options(payload)
        except ValueError as exc:
            assert "product-not-found" in str(exc)
        else:
            raise AssertionError("unknown product was accepted")
        with store._lock:
            count = store._conn.execute("SELECT COUNT(*) AS count FROM sync_options").fetchone()[
                "count"
            ]
        assert count == 0
    finally:
        store.close()


def test_service_startup_recovers_only_interrupted_content_jobs(tmp_path: Path) -> None:
    database = tmp_path / "recovery.sqlite3"
    store = Store(str(database))
    content_job = store.create_job("content-download", "pytest", 1, {})
    store.update_job(content_job, "running", 0)
    unrelated_job = store.create_job("report-export", "pytest", 1, {})
    store.update_job(unrelated_job, "running", 0)
    store.close()

    services = build_services(
        [
            "--db",
            str(database),
            "--content-dir",
            str(tmp_path / "content"),
            "--admin-token",
            "test-token",
        ]
    )
    try:
        recovered = services.store.get_job(content_job)
        assert recovered is not None
        assert recovered["state"] == "failed"
        assert recovered["error_text"] == "service restarted while job was queued or running"

        unrelated = services.store.get_job(unrelated_job)
        assert unrelated is not None and unrelated["state"] == "running"

        audit = services.store.list_rows("audit_events", 100)
        event = next(item for item in audit if item["action"] == "content-job-recovery")
        assert event["actor"] == "system:content-service"
        assert event["object_id"] == "content-download"
        assert event["detail"]["interrupted_jobs_marked_failed"] == 1
        assert services.store.verify_audit_chain()["valid"] is True
    finally:
        services.store.close()


def test_network_content_stage_is_bounded_allowlisted_and_atomic(
    tmp_path: Path, monkeypatch
) -> None:
    content = b"bounded-microsoft-content"
    digest = hashlib.sha1(content).hexdigest()

    class FakeResponse:
        headers = {"Content-Length": str(len(content))}

        def __init__(self) -> None:
            self.offset = 0

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def geturl(self) -> str:
            return "https://download.windowsupdate.com/content/test.cab"

        def read(self, size: int) -> bytes:
            chunk = content[self.offset : self.offset + size]
            self.offset += len(chunk)
            return chunk

    monkeypatch.setattr(
        "wsus_research_server.store._open_content_request",
        lambda *_args, **_kwargs: FakeResponse(),
    )
    destination = tmp_path / "verified.cab"
    downloaded = _download_content_file(
        "https://download.windowsupdate.com/content/test.cab",
        destination,
        len(content),
        1,
        "sha1",
        digest,
        hashlib.sha256(content).hexdigest(),
        len(content),
    )
    assert downloaded == len(content)
    assert destination.read_bytes() == content

    rejected = tmp_path / "rejected.cab"
    try:
        _download_content_file(
            "https://example.invalid/content.cab",
            rejected,
            len(content),
            2,
            "sha1",
            digest,
            None,
            len(content),
        )
    except ValueError as exc:
        assert "not an allowlisted" in str(exc)
    else:
        raise AssertionError("non-Microsoft content URL was accepted")
    assert not rejected.exists()

    with pytest.raises(ValueError, match="not an allowlisted"):
        _ValidatedContentRedirectHandler().redirect_request(
            None,
            None,
            302,
            "Found",
            {},
            "http://127.0.0.1/internal",
        )
