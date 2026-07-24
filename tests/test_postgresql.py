from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import create_engine, text

from wsus_research_server.store import STORE_MIGRATION_REVISION, Store


@unittest.skipUnless(
    os.environ.get("WSUS_RESEARCH_TEST_POSTGRES_URL"),
    "WSUS_RESEARCH_TEST_POSTGRES_URL is required for PostgreSQL integration tests",
)
class PostgreSQLStoreIntegrationTests(unittest.TestCase):
    database_url = os.environ.get("WSUS_RESEARCH_TEST_POSTGRES_URL", "")

    def setUp(self) -> None:
        engine = create_engine(self.database_url)
        try:
            with engine.begin() as connection:
                connection.execute(text("DROP SCHEMA IF EXISTS public CASCADE"))
                connection.execute(text("CREATE SCHEMA public"))
        finally:
            engine.dispose()

    def test_complete_store_contract_and_migration_idempotence(self) -> None:
        update_id = "11111111-2222-3333-4444-555555555555"
        product_id = "22222222-2222-3333-4444-555555555555"
        classification_id = "33333333-2222-3333-4444-555555555555"
        content = b"postgresql-content-contract"
        content_digest = hashlib.sha1(content).hexdigest()
        content_directory = tempfile.TemporaryDirectory()
        store = Store(self.database_url)
        try:
            self.assertNotIn("@", store.health()["database_path"])
            store.record_client(
                "10.99.0.10",
                "Windows-Update-Agent/10.0.26100.1",
                "/ClientWebService/client.asmx",
            )
            host = store.query_hosts(
                page=1,
                page_size=10,
                search="10.99",
                sort="display_name",
                order="asc",
                filters={},
            )["items"][0]
            group = store.create_test_group(
                "PostgreSQL Ring", "Integration contract", "postgres-test", "deployment_ring"
            )
            self.assertTrue(store.assign_client_group(host["id"], group["name"], "postgres-test"))
            dynamic_group = store.create_test_group(
                "PostgreSQL Dynamic",
                "Dynamic group contract",
                "postgres-test",
                "dynamic",
                {
                    "match": "all",
                    "conditions": [
                        {
                            "field": "source",
                            "operator": "equals",
                            "value": "observed-client",
                        }
                    ],
                },
            )
            dynamic_result = store.refresh_dynamic_group(int(dynamic_group["id"]), "postgres-test")
            self.assertEqual(dynamic_result["matched_host_count"], 1)

            category_records = []
            for category_id, category_type, title in (
                (product_id, "ProductFamily", "Windows"),
                (classification_id, "UpdateClassification", "Security Updates"),
            ):
                payload = (
                    '<Update xmlns="urn:postgres-contract">'
                    f'<UpdateIdentity UpdateID="{category_id}" RevisionNumber="1" />'
                    '<Properties UpdateType="Category" />'
                    f'<CategoryInformation CategoryType="{category_type}" />'
                    "</Update>"
                )
                category_records.append(
                    {
                        "update_id": category_id,
                        "revision_number": 1,
                        "update_type": "Category",
                        "category_type": category_type,
                        "title": title,
                        "description": "PostgreSQL category contract",
                        "languages": ["en"],
                        "payload_xml": payload,
                        "payload_sha256": hashlib.sha256(payload.encode()).hexdigest(),
                        "evidence_state": "synthetic-contract-fixture",
                    }
                )
            software_payload = (
                '<Update xmlns="urn:postgres-contract">'
                f'<UpdateIdentity UpdateID="{update_id}" RevisionNumber="3" />'
                '<Properties UpdateType="Software" /><Relationships><Prerequisites>'
                '<AtLeastOne IsCategory="true">'
                f'<UpdateIdentity UpdateID="{product_id}" />'
                f'<UpdateIdentity UpdateID="{classification_id}" />'
                "</AtLeastOne></Prerequisites></Relationships></Update>"
            )
            category_records.append(
                {
                    "update_id": update_id,
                    "revision_number": 3,
                    "update_type": "Software",
                    "category_type": None,
                    "title": "PostgreSQL contract update",
                    "description": "Streaming relationship parser contract",
                    "languages": ["en"],
                    "category_ids": [product_id, classification_id],
                    "prerequisite_ids": [],
                    "bundled_update_ids": [],
                    "superseded_update_ids": [],
                    "dependency_ids": [],
                    "files": [],
                    "creation_date": "2026-07-16T00:00:00Z",
                    "payload_xml": software_payload,
                    "payload_sha256": hashlib.sha256(software_payload.encode()).hexdigest(),
                    "evidence_state": "synthetic-contract-fixture",
                }
            )
            store.import_synchronization_metadata(
                provider="postgres-integration-test",
                upstream="https://upstream.example.test",
                account_name="postgres.example.test",
                protocol_version="1.20",
                config_anchor="1,config",
                sync_anchor=None,
                deployment_anchor=None,
                exchange_count=1,
                revision_count=3,
                evidence_path="tests/test_postgresql.py",
                summary_sha256="a" * 64,
                source="postgres-integration-test",
                records=category_records,
            )
            reconciliation = store.reconcile_synchronization_relationships()
            self.assertEqual(reconciliation["metadata_records"], 3)
            self.assertEqual(reconciliation["software_records"], 1)

            store.sync_management_catalog(
                [
                    {
                        "id": update_id,
                        "revision_id": 9001,
                        "revision_number": 3,
                        "kb_ids": ["KB9000001"],
                        "title": "PostgreSQL contract update",
                        "classification": "Security Updates",
                        "products": ["Windows"],
                        "severity": "Important",
                        "arrival_date": "2026-07-16",
                        "is_declined": False,
                        "is_superseded": False,
                        "source": "postgres-integration-test",
                        "evidence_state": "synthetic-contract-fixture",
                        "update_type": "Software",
                        "action": "Install",
                        "is_assigned": True,
                        "category_ids": [product_id, classification_id],
                        "languages": ["en"],
                        "relationships": {},
                        "unresolved_references": [],
                        "parser_warnings": [],
                        "content_files": [
                            {
                                "digest_algorithm": "sha1",
                                "digest_hex": content_digest,
                                "sha256_hex": hashlib.sha256(content).hexdigest(),
                                "file_name": "postgres-contract.cab",
                                "source_url": "https://download.windowsupdate.com/test.cab",
                                "expected_bytes": len(content),
                                "staged_name": f"{content_digest}.cab",
                                "source": "postgres-integration-test",
                                "evidence_state": "synthetic-contract-fixture",
                            }
                        ],
                        "raw_reference": {"fixture": True},
                    }
                ]
            )
            sync_options = {
                "products": [product_id],
                "classifications": [classification_id],
                "languages": ["all"],
                "download_mode": "download_selected",
                "default_update_selection": "all",
                "content_store": {
                    "mode": "local",
                    "defer_downloads": False,
                    "verify_digests": True,
                },
                "actor": "postgres-test",
                "source": "postgres-integration-test",
            }
            preview = store.preview_sync_options(sync_options)
            self.assertEqual(preview["matched_update_count"], 1)
            self.assertEqual(preview["blocked_reasons"], [])
            self.assertEqual(store.save_sync_options(sync_options)["selection_origin"], "persisted")
            selection = store.commit_download_selection(
                {
                    "mode": "all_matching",
                    "filters": {},
                    "include_update_ids": [],
                    "exclude_update_ids": [],
                    "actor": "postgres-test",
                    "source": "postgres-integration-test",
                }
            )
            self.assertEqual(selection["selected_update_count"], 1)
            content_path = Path(content_directory.name) / f"{content_digest}.cab"
            content_path.write_bytes(content)
            content_job = store.create_content_download_job(
                [update_id],
                "postgres-test",
                "postgres-integration-test",
                content_directory.name,
            )
            self.assertEqual(content_job["state"], "completed")
            self.assertTrue(store.get_management_update(update_id)["content_ready"])
            state = store.record_host_update_state(
                host["id"],
                update_id,
                "needed",
                "postgres-integration-test",
                "synthetic-contract-fixture",
                "tests/test_postgresql.py",
                None,
                "postgres-test",
            )
            self.assertEqual(state["state"], "needed")
            impact = store.approval_impact([update_id], [group["id"]])
            self.assertEqual(impact["affected_host_count"], 1)
            self.assertEqual(impact["blocked_reasons"], [])
            approval = store.set_approval(
                update_id,
                group["name"],
                "approved",
                "postgres-test",
                "postgres-integration-test",
                group_id=group["id"],
            )
            self.assertTrue(approval["changed"])
            promotion_target = store.create_test_group(
                "PostgreSQL Production Ring",
                "Approval promotion target",
                "postgres-test",
                "deployment_ring",
            )
            promotion = store.approval_promotion_plan(
                int(group["id"]),
                [int(promotion_target["id"])],
                [update_id],
                override_conflicts=False,
            )
            self.assertEqual(promotion["approval_operation_count"], 1)
            self.assertEqual(promotion["blocked_reasons"], [])
            store.set_approval(
                update_id,
                group["name"],
                "declined",
                "postgres-test",
                "postgres-integration-test",
                group_id=group["id"],
                justification="PostgreSQL guarded undo contract",
            )
            undo_plan = store.approval_undo_plan(int(approval["id"]))
            self.assertEqual(undo_plan["blocked_reasons"], [])
            self.assertEqual(undo_plan["after"]["state"], "approved")
            undo_policy = undo_plan["after"]["policy"]
            restored_approval = store.set_approval(
                update_id,
                group["name"],
                undo_plan["after"]["state"],
                "postgres-test",
                "approval-undo",
                group_id=group["id"],
                justification=undo_policy["justification"],
                deadline_at=undo_policy["deadline_at"],
                expires_at=undo_policy["expires_at"],
                maintenance_window=undo_policy["maintenance_window"],
                reboot_policy=undo_policy["reboot_policy"],
                emergency=undo_policy["emergency"],
                requires_second_approval=undo_policy["requires_second_approval"],
                template_name=undo_policy["template_name"],
                expected_history_id=undo_plan["history_id"],
            )
            self.assertEqual(restored_approval["state"], "approved")
            group_policy_change = store.begin_group_policy_change_transaction(
                actor="postgres-test",
                action="set_registry_value",
                target="44444444-2222-3333-4444-555555555555",
                reason="PostgreSQL Group Policy transaction contract",
                changes={"registry_values": []},
                provider_id="postgres-integration-test",
                correlation_id="postgres-contract",
                source_ip="127.0.0.1",
                preview_hash="b" * 64,
                preview={"target": "44444444-2222-3333-4444-555555555555"},
                idempotency_key="postgres-gpo-contract",
            )
            group_policy_change = store.update_group_policy_change_transaction(
                int(group_policy_change["id"]),
                state="completed",
                backup_reference="gpo-backup:postgres-contract",
                apply_result={"applied_count": 0},
                completed=True,
            )
            self.assertEqual(group_policy_change["state"], "completed")
            snapshot = store.create_compliance_snapshot(
                "global", None, "postgres-test", "postgres-integration-test"
            )
            report_export = store.begin_report_export(
                report_type="compliance_summary",
                report_format="json",
                scope_type="global",
                scope_id=None,
                snapshot_id=int(snapshot["id"]),
                actor="postgres-test",
                title="PostgreSQL report contract",
                filters={},
            )
            report_export = store.finish_report_export(
                int(report_export["id"]),
                state="completed",
                file_name="postgres-contract.json",
                file_path="reports/postgres-contract.json",
                content_type="application/json",
                byte_count=2,
                sha256=hashlib.sha256(b"{}").hexdigest(),
            )
            self.assertEqual(report_export["state"], "completed")
            compliance_exception = store.create_compliance_exception(
                scope_type="host",
                host_id=int(host["id"]),
                update_id=None,
                group_id=None,
                reason="postgres-contract",
                justification="PostgreSQL exception persistence contract",
                expires_at=(datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
                evidence_reference="tests/test_postgresql.py",
                actor="postgres-test",
            )
            self.assertEqual(compliance_exception["effective_state"], "active")
            remediation = store.create_remediation_item(
                kind="failed_client",
                object_type="host",
                object_id=str(host["id"]),
                severity="high",
                summary="PostgreSQL remediation contract",
                details={"fixture": True},
                owner="postgres-test",
                actor="postgres-test",
            )
            self.assertEqual(remediation["state"], "open")

            request_id = store.record_request(
                "POST",
                "/ClientWebService/client.asmx",
                host["ip_address"],
                200,
                "client-web-service",
                '"http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/SyncUpdates"',
            )
            capture_id = store.record_capture(
                request_id,
                {"Authorization": "secret", "Content-Type": "text/xml"},
                b"<request />",
                b"<response />",
                True,
                {"Set-Cookie": "secret"},
            )
            capture = store.get_capture(capture_id)
            self.assertEqual(capture["headers"]["Authorization"], "[REDACTED]")
            self.assertEqual(capture["response_headers"]["Set-Cookie"], "[REDACTED]")

            view = store.create_saved_view(
                "Needed Updates", "updates", {"filters": {"state": "needed"}}, "postgres-test", True
            )
            self.assertTrue(view["is_default"])
            job_id = store.create_job("postgres-contract", "postgres-test", 1, {"fixture": True})
            job = store.update_job(job_id, "completed", 1, {"ok": True})
            self.assertEqual(job["state"], "completed")
            store.apply_directory_inventory(
                {
                    "groups": [],
                    "computers": [
                        {
                            "object_guid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                            "sam_account_name": "PGCLIENT$",
                            "dns_host_name": "pgclient.example.test",
                            "distinguished_name": "CN=PGCLIENT,OU=Test,DC=example,DC=test",
                            "enabled": True,
                            "group_dns": [],
                            "raw": {},
                        }
                    ],
                },
                "postgres-test",
            )
            deployment_template = store.get_deployment_task_template("wsus-client-health")
            self.assertIsNotNone(deployment_template)
            deployment_target = store.get_directory_computer(1)
            self.assertIsNotNone(deployment_target)
            deployment = store.create_deployment(
                template=deployment_template,
                targets=[deployment_target],
                actor="postgres-test",
                justification="PostgreSQL deployment persistence contract",
                parameters={},
                preview_hash="d" * 64,
                idempotency_key="postgres-deployment-contract",
                correlation_id="postgres-deployment-correlation",
                source_ip="127.0.0.1",
            )
            deployment_id = int(deployment["id"])
            deployment_result = store.deployment_targets(deployment_id)[0]
            store.start_deployment_target(int(deployment_result["id"]))
            store.finish_deployment_target(
                int(deployment_result["id"]),
                state="successful",
                exit_code=0,
                error=None,
                stdout="postgres deployment complete",
                stderr=None,
                duration_ms=10,
            )
            self.assertEqual(store.get_deployment(deployment_id)["state"], "successful")
            schedule = store.create_report_schedule(
                name="PostgreSQL compliance evidence",
                enabled=True,
                report_type="compliance_summary",
                formats=["json"],
                scope_type="global",
                scope_id=None,
                title="PostgreSQL contract",
                interval_minutes=1440,
                next_run_at=(datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
                retention_count=30,
                actor="postgres-test",
            )
            self.assertEqual(schedule["formats"], ["json"])
            approval_template = store.create_approval_template(
                {
                    "name": "PostgreSQL staged rollout",
                    "description": "Production-backend approval template contract",
                    "deadline_offset_days": 7,
                    "expiry_offset_days": 30,
                    "maintenance_window": "Saturday 02:00-05:00 UTC",
                    "reboot_policy": "suppress_restart",
                    "emergency": False,
                    "requires_second_approval": True,
                },
                "postgres-test",
            )
            self.assertTrue(approval_template["requires_second_approval"])
            self.assertEqual(store.compliance_summary()["states"]["needed"], 1)
        finally:
            store.close()
            content_directory.cleanup()

        reopened = Store(self.database_url)
        try:
            self.assertEqual(reopened.query_jobs(1, 10, "", "id", "asc", {})["total"], 4)
            self.assertEqual(reopened.get_deployment(deployment_id)["state"], "successful")
            self.assertEqual(reopened.deployment_targets(deployment_id)[0]["state"], "successful")
            self.assertEqual(reopened.get_sync_options()["products"], [product_id])
            self.assertEqual(reopened.content_status()["files"]["downloaded"], 1)
            self.assertEqual(
                reopened.query_group_policy_change_transactions(
                    1, 10, "", "id", "asc", {"state": "completed"}
                )["total"],
                1,
            )
            self.assertEqual(
                reopened.query_compliance_snapshots(
                    1, 10, "", "id", "asc", {"scope_type": "global"}
                )["total"],
                1,
            )
            self.assertEqual(
                reopened.query_report_exports(1, 10, "", "id", "asc", {"state": "completed"})[
                    "total"
                ],
                1,
            )
            self.assertEqual(
                reopened.query_compliance_exceptions(
                    1, 10, "", "id", "asc", {"effective_state": "active"}
                )["total"],
                1,
            )
            self.assertEqual(
                reopened.query_remediation_items(1, 10, "", "id", "asc", {"state": "open"})[
                    "total"
                ],
                1,
            )
            self.assertEqual(
                reopened.query_report_schedules(1, 10, "", "id", "asc", {"enabled": "true"})[
                    "total"
                ],
                1,
            )
            self.assertEqual(
                reopened.query_approval_templates(1, 10, "PostgreSQL staged", "id", "asc", {})[
                    "total"
                ],
                1,
            )
            self.assertEqual(
                reopened.compliance_trends("global", None, since=None, limit=10)["point_count"],
                1,
            )
            with reopened._lock:
                revision = reopened._conn.execute(
                    "SELECT version_num FROM alembic_version"
                ).fetchone()["version_num"]
            self.assertEqual(revision, STORE_MIGRATION_REVISION)
        finally:
            reopened.close()
