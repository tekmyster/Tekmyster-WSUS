from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

from sqlalchemy import MetaData, create_engine, delete, func, insert, select, text

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wsus_research_server.store import Store

TABLE_ORDER = (
    "capture_sessions",
    "request_logs",
    "captures",
    "metadata",
    "clients",
    "client_identifiers",
    "client_tags",
    "test_groups",
    "client_group_memberships",
    "reports",
    "experiments",
    "evidence_records",
    "imported_bundles",
    "audit_events",
    "approvals",
    "approval_history",
    "replay_scenarios",
    "replay_runs",
    "management_updates",
    "update_content_files",
    "sync_options",
    "host_update_states",
    "saved_views",
    "jobs",
    "client_identity_actions",
    "service_errors",
    "directory_computers",
    "group_policy_objects",
    "group_policy_links",
    "group_policy_settings",
    "effective_policy_values",
    "client_policy_observations",
    "group_policy_drift",
    "group_policy_imports",
    "client_policy_observation_imports",
    "synchronization_runs",
    "synchronization_metadata",
    "synchronization_state",
)


def migrate_database(
    source_path: str, destination_url: str, replace: bool = False
) -> dict[str, Any]:
    source = Path(source_path).expanduser().resolve()
    if not source.is_file():
        raise FileNotFoundError(source)
    if not destination_url.startswith("postgresql+"):
        raise ValueError("destination must be an explicit PostgreSQL SQLAlchemy URL")

    destination_store = Store(destination_url)
    destination_store.close()
    source_engine = create_engine(f"sqlite:///{source.as_posix()}")
    destination_engine = create_engine(destination_url, pool_pre_ping=True)
    try:
        source_metadata = MetaData()
        destination_metadata = MetaData()
        source_metadata.reflect(bind=source_engine)
        destination_metadata.reflect(bind=destination_engine)
        common_tables = [
            name
            for name in TABLE_ORDER
            if name in source_metadata.tables and name in destination_metadata.tables
        ]
        with source_engine.connect() as source_connection, destination_engine.begin() as target:
            destination_counts = {
                name: int(
                    target.execute(
                        select(func.count()).select_from(destination_metadata.tables[name])
                    ).scalar_one()
                )
                for name in common_tables
            }
            if any(destination_counts.values()) and not replace:
                populated = {key: value for key, value in destination_counts.items() if value}
                raise RuntimeError(
                    "destination contains data; use --replace only after verifying the target: "
                    + json.dumps(populated, sort_keys=True)
                )
            if replace:
                for name in reversed(common_tables):
                    target.execute(delete(destination_metadata.tables[name]))

            table_results: dict[str, dict[str, Any]] = {}
            for name in common_tables:
                source_table = source_metadata.tables[name]
                target_table = destination_metadata.tables[name]
                query = select(source_table)
                if "id" in source_table.c:
                    query = query.order_by(source_table.c.id)
                rows = [dict(row) for row in source_connection.execute(query).mappings()]
                if rows:
                    target.execute(insert(target_table), rows)
                table_results[name] = {
                    "rows": len(rows),
                    "sha256": _rows_sha256(rows),
                }
                if "id" in target_table.c and target_table.c.id.type.python_type is int:
                    target.execute(
                        text(
                            "SELECT setval(pg_get_serial_sequence(:table_name, 'id'), "
                            "COALESCE(MAX(id), 1), COUNT(*) > 0) FROM " + name
                        ),
                        {"table_name": name},
                    )

        verification = verify_database_copy(source_engine, destination_engine, common_tables)
        mismatches = {name: result for name, result in verification.items() if not result["match"]}
        if mismatches:
            raise RuntimeError(
                "database verification failed: " + json.dumps(mismatches, sort_keys=True)
            )
        return {
            "source": str(source),
            "destination": _sanitize_url(destination_url),
            "replace": replace,
            "tables": table_results,
            "table_count": len(table_results),
            "row_count": sum(item["rows"] for item in table_results.values()),
            "verified": True,
        }
    finally:
        source_engine.dispose()
        destination_engine.dispose()


def verify_database_copy(
    source_engine: Any, destination_engine: Any, tables: list[str]
) -> dict[str, Any]:
    source_metadata = MetaData()
    destination_metadata = MetaData()
    source_metadata.reflect(bind=source_engine)
    destination_metadata.reflect(bind=destination_engine)
    results: dict[str, Any] = {}
    with source_engine.connect() as source, destination_engine.connect() as destination:
        for name in tables:
            source_table = source_metadata.tables[name]
            destination_table = destination_metadata.tables[name]
            source_query = select(source_table)
            destination_query = select(destination_table)
            if "id" in source_table.c:
                source_query = source_query.order_by(source_table.c.id)
                destination_query = destination_query.order_by(destination_table.c.id)
            source_rows = [dict(row) for row in source.execute(source_query).mappings()]
            destination_rows = [
                dict(row) for row in destination.execute(destination_query).mappings()
            ]
            source_hash = _rows_sha256(source_rows)
            destination_hash = _rows_sha256(destination_rows)
            results[name] = {
                "source_rows": len(source_rows),
                "destination_rows": len(destination_rows),
                "source_sha256": source_hash,
                "destination_sha256": destination_hash,
                "match": len(source_rows) == len(destination_rows)
                and source_hash == destination_hash,
            }
    return results


def _rows_sha256(rows: list[dict[str, Any]]) -> str:
    encoded = json.dumps(
        rows,
        sort_keys=True,
        separators=(",", ":"),
        default=_json_default,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _json_default(value: Any) -> Any:
    if isinstance(value, bytes):
        return {"base64": base64.b64encode(value).decode("ascii")}
    if hasattr(value, "isoformat"):
        return value.isoformat()
    raise TypeError(type(value).__name__)


def _sanitize_url(url: str) -> str:
    from sqlalchemy.engine import make_url

    parsed = make_url(url)
    return parsed.render_as_string(hide_password=True)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Migrate and verify a WSUS Research SQLite database into PostgreSQL"
    )
    parser.add_argument("--source", required=True)
    parser.add_argument(
        "--destination-env",
        default="WSUS_RESEARCH_DATABASE_URL",
        help="Environment variable containing the destination SQLAlchemy URL",
    )
    parser.add_argument("--replace", action="store_true")
    parser.add_argument("--output")
    arguments = parser.parse_args()
    destination = os.environ.get(arguments.destination_env)
    if not destination:
        raise SystemExit(f"{arguments.destination_env} is required")
    result = migrate_database(arguments.source, destination, arguments.replace)
    rendered = json.dumps(result, indent=2, sort_keys=True)
    if arguments.output:
        Path(arguments.output).write_text(rendered + "\n", encoding="utf-8")
    print(rendered)


if __name__ == "__main__":
    main()
