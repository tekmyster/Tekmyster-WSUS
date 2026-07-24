from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from wsus_research_server.store import Store


class StoreMigrationTests(unittest.TestCase):
    def test_legacy_client_table_is_upgraded_in_place(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "legacy.sqlite3"
            connection = sqlite3.connect(database)
            connection.executescript(
                """
                CREATE TABLE clients (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    first_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    last_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    client_address TEXT NOT NULL UNIQUE,
                    user_agent TEXT,
                    last_path TEXT
                );
                INSERT INTO clients (client_address, user_agent, last_path)
                VALUES ('10.0.0.50', 'Windows-Update-Agent/10.0.1.2', '/legacy');
                """
            )
            connection.close()

            store = Store(str(database))
            try:
                health = store.health()
                self.assertEqual(health["schema_version"], 22)
                self.assertEqual(health["migration_revision"], "0022_group_policy_guards")
                page = store.query_hosts(
                    page=1,
                    page_size=50,
                    search="",
                    sort="last_contacted_at",
                    order="desc",
                    filters={},
                )
                self.assertEqual(page["total"], 1)
                self.assertEqual(page["items"][0]["ip_address"], "10.0.0.50")
                self.assertEqual(page["items"][0]["source"], "observed-client")
            finally:
                store.close()

    def test_synchronization_staging_is_transactionally_imported(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = Store(str(Path(directory) / "sync.sqlite3"))
            try:
                result = store.import_synchronization_metadata(
                    provider="reference-wsus-probe",
                    upstream="http://reference.example:8530",
                    account_name="downstream.example",
                    protocol_version="1.20",
                    config_anchor="10,config",
                    sync_anchor="20,sync",
                    deployment_anchor="20,sync",
                    exchange_count=7,
                    revision_count=1,
                    evidence_path="work/reference/probe",
                    summary_sha256="a" * 64,
                    source="controlled-reference-wsus",
                    records=[
                        {
                            "update_id": "10000000-0000-0000-0000-000000000001",
                            "revision_number": 1,
                            "update_type": "Category",
                            "category_type": "Product",
                            "title": "Test Product",
                            "description": "Bounded metadata",
                            "languages": ["en"],
                            "payload_xml": "<Update />",
                            "payload_sha256": hashlib.sha256(b"<Update />").hexdigest(),
                            "evidence_state": "reference-observed",
                        }
                    ],
                )
                self.assertEqual(result["state"], "completed")
                self.assertEqual(result["metadata_count"], 1)
                self.assertEqual(store.health()["schema_version"], 22)
            finally:
                store.close()
