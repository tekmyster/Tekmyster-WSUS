from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from xml.etree import ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wsus_research_server.store import Store
from wsus_research_server.synchronization import (
    ReferenceSynchronizationProbe,
    SynchronizationError,
)


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _response_details(payload: bytes) -> dict[str, object]:
    root = ET.fromstring(payload)
    values: dict[str, object] = {}
    for element in root.iter():
        name = _local_name(element.tag)
        if name in {
            "CatalogOnlySync",
            "LazySync",
            "ServerHostsPsfFiles",
            "MaxNumberOfUpdatesPerRequest",
            "NewConfigAnchor",
            "Anchor",
        } and element.text:
            values[name] = element.text.strip()
    values["revision_count"] = sum(
        1 for element in root.iter() if _local_name(element.tag) == "UpdateIdentity"
    )
    values["update_data_count"] = sum(
        1 for element in root.iter() if _local_name(element.tag) == "ServerSyncUpdateData"
    )
    values["file_url_count"] = sum(
        1 for element in root.iter() if _local_name(element.tag) == "ServerSyncUrlData"
    )
    values["deployment_count"] = sum(
        1 for element in root.iter() if _local_name(element.tag) == "ServerSyncDeployment"
    )
    return values


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Probe an explicitly allowlisted reference WSUS using MS-WSUSSS"
    )
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--allow-host", action="append", required=True)
    parser.add_argument(
        "--allow-port",
        action="append",
        type=int,
        help="Explicit upstream port; defaults to the WSUS ports 8530 and 8531",
    )
    parser.add_argument("--account-name", required=True)
    parser.add_argument("--account-guid", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--include-revision-ids", action="store_true")
    parser.add_argument(
        "--software",
        action="store_true",
        help="Request software revisions (GetConfig=false) instead of configuration metadata",
    )
    parser.add_argument("--category-id", action="append", default=[])
    parser.add_argument("--classification-id", action="append", default=[])
    parser.add_argument("--language-lcid", action="append", type=int, default=[])
    parser.add_argument(
        "--sync-options-database",
        help="Load expanded product, classification, and language selections from this app database",
    )
    parser.add_argument("--get-update-data-limit", type=int, default=0)
    parser.add_argument("--get-all-update-data", action="store_true")
    parser.add_argument("--max-total-revisions", type=int, default=5_000)
    parser.add_argument("--include-deployments", action="store_true")
    args = parser.parse_args()

    persisted_filter = None
    if args.sync_options_database and not args.software:
        parser.error("--sync-options-database requires --software")
    if args.sync_options_database:
        store = Store(args.sync_options_database)
        try:
            persisted_filter = store.get_synchronization_filter()
        finally:
            store.close()
    category_ids = tuple(
        args.category_id or (persisted_filter or {}).get("category_ids", [])
    )
    classification_ids = tuple(
        args.classification_id or (persisted_filter or {}).get("classification_ids", [])
    )
    language_lcids = tuple(
        args.language_lcid or (persisted_filter or {}).get("language_lcids", [])
    )

    args.output_dir.mkdir(parents=True, exist_ok=True)
    summaries: list[dict[str, object]] = []

    def retain(exchange) -> None:
        index = len(summaries) + 1
        stem = f"{index:03d}-{exchange.operation}"
        (args.output_dir / f"{stem}-request.xml").write_bytes(exchange.request_body)
        (args.output_dir / f"{stem}-response.xml").write_bytes(exchange.response_body)
        summary = exchange.summary()
        try:
            summary["response_details"] = _response_details(exchange.response_body)
        except Exception as exc:
            summary["response_details_error"] = str(exc)
        summaries.append(summary)

    probe = ReferenceSynchronizationProbe(
        base_url=args.base_url,
        account_name=args.account_name,
        account_guid=args.account_guid,
        allowed_hosts=frozenset(args.allow_host),
        allowed_ports=frozenset(args.allow_port or {8530, 8531}),
        exchange_sink=retain,
    )
    error = None
    try:
        probe.probe(
            include_revision_ids=args.include_revision_ids,
            get_config=not args.software,
            category_ids=category_ids,
            classification_ids=classification_ids,
            language_lcids=language_lcids,
            update_data_limit=args.get_update_data_limit,
            fetch_all_update_data=args.get_all_update_data,
            max_total_revisions=args.max_total_revisions,
            include_deployments=args.include_deployments,
        )
    except SynchronizationError as exc:
        error = str(exc)

    document = {
        "schema_version": "wsus-research-reference-probe-v1",
        "provider": probe.status(),
        "exchange_count": len(summaries),
        "state": "failed" if error else "completed",
        "error": error,
        "server_sync_filter": {
            "get_config": not args.software,
            "category_ids": list(category_ids),
            "classification_ids": list(classification_ids),
            "language_lcids": list(language_lcids),
            "selection_origin": (persisted_filter or {}).get("selection_origin"),
        },
        "exchanges": summaries,
    }
    summary_path = args.output_dir / "summary.json"
    summary_path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    print(summary_path.resolve())
    if error:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
