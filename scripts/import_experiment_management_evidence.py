from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wsus_research_server.store import Store

DEFAULT_EXPERIMENT = Path("docs/experiments/20260716-kb4589208-end-to-end.json")
DEFAULT_UPDATE_ID = "6ff42e10-9088-4141-af0e-826fa7eee8c5"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Import a completed controlled experiment into the management read model."
    )
    parser.add_argument("--database", required=True)
    parser.add_argument("--experiment", type=Path, default=DEFAULT_EXPERIMENT)
    parser.add_argument("--update-id", default=DEFAULT_UPDATE_ID)
    args = parser.parse_args()

    record = json.loads(args.experiment.read_text(encoding="utf-8"))
    if record.get("status") != "completed" or record.get("confidence") != "high":
        raise SystemExit("experiment must be completed with high confidence")
    client = record.get("client") or {}
    address = str(client.get("address", "")).strip()
    name = str(client.get("name", "")).strip()
    if not address or not name:
        raise SystemExit("experiment client name and address are required")
    user_agent = str(client.get("observed_user_agent", "")) or None
    match = re.search(r"Windows-Update-Agent/([0-9.]+)", user_agent or "")
    agent_version = match.group(1) if match else None
    experiment_id = str(record["experiment_id"])
    source = f"experiment:{experiment_id}"
    evidence_state = "controlled-experiment-high-confidence"

    store = Store(args.database)
    try:
        host_id = store.import_host_evidence(
            display_name=name,
            reported_hostname=name,
            fqdn=None,
            wsus_client_id=None,
            ip_address=address,
            os_name=client.get("operating_system"),
            os_build=client.get("build"),
            architecture=client.get("architecture"),
            agent_version=agent_version,
            observed_user_agent=user_agent,
            last_scan_at=record.get("completed_at"),
            scan_status="completed-zero-applicable-post-install",
            reboot_required=False,
            source=source,
            evidence_state=evidence_state,
        )
        update_state = store.record_host_update_state(
            host_id=host_id,
            update_id=args.update_id,
            state="installed",
            source=source,
            evidence_state=evidence_state,
            evidence_reference=str(args.experiment).replace("\\", "/"),
            observed_at=record.get("completed_at"),
            actor="experiment-evidence-import",
        )
        store.audit(
            "experiment-management-evidence-import",
            "completed",
            "local-operator",
            {
                "experiment_id": experiment_id,
                "host_id": host_id,
                "update_id": args.update_id,
            },
        )
    finally:
        store.close()

    print(
        json.dumps(
            {
                "experiment_id": experiment_id,
                "host_id": host_id,
                "update_id": update_state["update_id"],
                "state": update_state["state"],
                "evidence_state": evidence_state,
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
