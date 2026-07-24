from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any

PROTOCOL = re.compile(r"Client-Protocol/([^\s]+)")


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _ids(raw: str) -> list[int]:
    return [int(item) for item in raw.split(",") if item.strip()]


def _operation(exchange: dict[str, Any]) -> str:
    action = str(exchange.get("soap_action") or "").strip('"')
    return action.rsplit("/", 1)[-1]


def main() -> None:
    parser = argparse.ArgumentParser(description="Build a compact live WUA compatibility contract")
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--protocol-run", type=Path, required=True)
    parser.add_argument("--capture-bundle", type=Path, required=True)
    parser.add_argument("--cold-capture-ids", required=True)
    parser.add_argument("--warm-capture-ids", required=True)
    parser.add_argument("--operating-system")
    parser.add_argument("--omit-duration", action="store_true")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    inventory_document = _load(args.inventory)
    inventory = inventory_document["results"][0]["inventory"]
    run = _load(args.protocol_run)
    bundle = _load(args.capture_bundle)
    exchanges = bundle["manifest"].get("exchanges", [])
    exchange_by_id = {int(item["capture_id"]): item for item in exchanges}
    cold_ids = _ids(args.cold_capture_ids)
    warm_ids = _ids(args.warm_capture_ids)
    requested_ids = cold_ids + warm_ids
    missing = [capture_id for capture_id in requested_ids if capture_id not in exchange_by_id]
    if missing:
        raise SystemExit(f"capture bundle does not contain IDs: {missing}")
    selected = [exchange_by_id[capture_id] for capture_id in requested_ids]
    user_agents = {
        str(item.get("headers", {}).get("User-Agent"))
        for item in selected
        if item.get("headers", {}).get("User-Agent")
    }
    if len(user_agents) != 1:
        raise SystemExit(f"expected one WUA user agent, found: {sorted(user_agents)}")
    user_agent = user_agents.pop()
    protocol_match = PROTOCOL.search(user_agent)
    if not protocol_match:
        raise SystemExit("WUA user agent does not contain Client-Protocol")
    if not run.get("rollback", {}).get("verified"):
        raise SystemExit("protocol run does not contain verified rollback evidence")
    if any(int(item["status"]) != 200 for item in selected):
        raise SystemExit("selected compatibility exchange did not return HTTP 200")

    bundle_bytes = args.capture_bundle.read_bytes()

    def scan(name: str, capture_ids: list[int]) -> dict[str, Any]:
        details = run.get(name) or {}
        items = [exchange_by_id[capture_id] for capture_id in capture_ids]
        return {
            "result_code": details.get("result_code", 2),
            "applicable_update_count": details.get("update_count", 0),
            "duration_seconds": None if args.omit_duration else details.get("duration_seconds"),
            "capture_ids": capture_ids,
            "operations": [_operation(item) for item in items],
            "http_statuses": [int(item["status"]) for item in items],
        }

    os_build = str(inventory["os_build"])
    if inventory.get("os_ubr") is not None:
        os_build += f".{inventory['os_ubr']}"
    document = {
        "schema_version": "wsus-research-compatibility-evidence-v1",
        "generated_from": {
            "inventory": str(args.inventory).replace("\\", "/"),
            "protocol_run": str(args.protocol_run).replace("\\", "/"),
            "capture_bundle": str(args.capture_bundle).replace("\\", "/"),
        },
        "client": {
            "name": run["computer_name"],
            "address": run["client_address"],
            "operating_system": args.operating_system or inventory["os_product_name"],
            "os_build": os_build,
            "architecture": inventory["architecture"],
            "wua_version": inventory["wua_com_version"],
            "user_agent": user_agent,
            "client_protocol": protocol_match.group(1),
        },
        "cold_scan": scan("cold", cold_ids),
        "warm_scan": scan("warm", warm_ids),
        "capture_bundle": {
            "bundle_id": bundle["manifest"]["bundle_id"],
            "session_id": bundle["manifest"]["session"]["id"],
            "sha256": hashlib.sha256(bundle_bytes).hexdigest(),
            "size": len(bundle_bytes),
        },
        "rollback": {
            "verified": True,
            "experiment_status": run["rollback"]["experiment_status"],
            "policy_values_absent": all(
                run["rollback"].get(name) is None
                for name in ("wu_server", "status_server", "use_wu_server")
            ),
            "hosts_mapping_absent": not run["rollback"]["host_mapping_present"],
            "temporary_certificate_absent": not run["rollback"][
                "experiment_certificate_present"
            ],
        },
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    print(args.output.resolve())


if __name__ == "__main__":
    main()
