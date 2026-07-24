from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wsus_research_server.store import Store
from wsus_research_server.synchronization import extract_synchronization_metadata


def _exchange(summary: dict[str, object], operation: str) -> dict[str, object] | None:
    exchanges = summary.get("exchanges", [])
    if not isinstance(exchanges, list):
        return None
    return next(
        (
            item
            for item in exchanges
            if isinstance(item, dict) and item.get("operation") == operation
        ),
        None,
    )


def _detail(exchange: dict[str, object] | None, name: str) -> str | None:
    if not exchange:
        return None
    details = exchange.get("response_details")
    if not isinstance(details, dict):
        return None
    value = details.get(name)
    return str(value) if value is not None else None


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Import decoded metadata from a reference WSUS probe evidence directory"
    )
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--database", action="append", required=True)
    parser.add_argument("--upstream", required=True)
    parser.add_argument("--account-name", required=True)
    parser.add_argument("--source", default="controlled-reference-wsus")
    parser.add_argument("--evidence-state", default="reference-observed")
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()
    if not 1 <= args.workers <= 16:
        parser.error("--workers must be between 1 and 16")

    summary_path = args.input_dir / "summary.json"
    summary_bytes = summary_path.read_bytes()
    summary = json.loads(summary_bytes)
    metadata = []
    seen: set[tuple[str, int]] = set()
    response_paths = sorted(args.input_dir.glob("*-GetUpdateData-response.xml"))
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
        decoded_batches = executor.map(
            lambda path: extract_synchronization_metadata(path.read_bytes()),
            response_paths,
        )
        for batch in decoded_batches:
            for record in batch:
                key = (record.update_id, record.revision_number)
                if key in seen:
                    continue
                seen.add(key)
                payload = dataclasses.asdict(record)
                payload["languages"] = list(record.languages)
                payload["category_ids"] = list(record.category_ids)
                payload["files"] = [dataclasses.asdict(item) for item in record.files]
                payload["evidence_state"] = args.evidence_state
                metadata.append(payload)

    config = _exchange(summary, "GetConfigData")
    revisions = _exchange(summary, "GetRevisionIdList")
    deployments = _exchange(summary, "GetDeployments")
    provider = summary.get("provider", {})
    if not isinstance(provider, dict):
        raise ValueError("Probe summary omitted provider details")

    results = []
    for database in args.database:
        store = Store(database)
        try:
            results.append(
                store.import_synchronization_metadata(
                    provider=str(provider.get("provider", "reference-wsus-probe")),
                    upstream=args.upstream,
                    account_name=args.account_name,
                    protocol_version=str(provider.get("protocol_version", "unknown")),
                    config_anchor=_detail(config, "NewConfigAnchor"),
                    sync_anchor=_detail(revisions, "Anchor"),
                    deployment_anchor=_detail(deployments, "Anchor"),
                    exchange_count=int(summary.get("exchange_count", 0)),
                    revision_count=int(_detail(revisions, "revision_count") or 0),
                    evidence_path=str(args.input_dir.resolve()),
                    summary_sha256=hashlib.sha256(summary_bytes).hexdigest(),
                    source=args.source,
                    records=metadata,
                )
            )
        finally:
            store.close()
    print(json.dumps(results[0] if len(results) == 1 else results, indent=2))


if __name__ == "__main__":
    main()
