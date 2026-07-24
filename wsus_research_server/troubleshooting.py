from __future__ import annotations

import hashlib
import json
import platform
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .services import Services


def build_troubleshooting_bundle(
    services: Services, limit: int = 100, profile: str = "standard"
) -> dict[str, Any]:
    if profile not in {"minimal", "standard"}:
        raise ValueError("redaction profile must be minimal or standard")
    limit = max(1, min(limit, 200))
    settings = services.settings
    protocol_path = Path(__file__).resolve().parent.parent / "docs" / "protocol_status.json"
    protocol_status = (
        json.loads(protocol_path.read_text(encoding="utf-8"))
        if protocol_path.is_file()
        else {"error": "protocol status unavailable"}
    )
    sections: dict[str, Any] = {
        "service": {
            "name": "wsus-research-server",
            "version": __version__,
            "created_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        },
        "configuration": {
            "wsus_host": settings.host,
            "wsus_port": settings.port,
            "admin_host": settings.admin_host,
            "admin_port": settings.admin_port,
            "database_name": Path(settings.database_path).name,
            "content_directory_name": Path(settings.content_dir).name,
            "tls_enabled": bool(settings.tls_cert and settings.tls_key),
            "admin_token_configured": bool(settings.admin_token),
            "allowed_client_addresses": list(settings.allowed_client_addresses),
            "raw_payload_logging": settings.log_raw_payloads,
            "redacted_headers": list(settings.redacted_headers),
            "max_request_body_bytes": settings.max_request_body_bytes,
            "max_admin_request_body_bytes": settings.max_admin_request_body_bytes,
            "max_capture_rows": settings.max_capture_rows,
        },
        "plugins": services.plugin_inventory(),
        "health": services.store.health(),
        "database": {
            "schema_version": services.store.health().get("schema_version"),
            "backend": "sqlite",
        },
        "environment": {
            "python": platform.python_version(),
            "implementation": platform.python_implementation(),
            "operating_system": platform.platform(),
        },
        "protocol_status": protocol_status,
        "experiments": services.store.list_rows("experiments", limit),
        "evidence": services.store.list_rows("evidence_records", limit),
        "exclusions": [
            "admin bearer token",
            "TLS private key and full certificate paths",
            "raw capture bodies",
            "update binaries",
            "database file contents",
        ],
        "redaction_profile": profile,
    }
    if profile == "standard":
        sections["logs"] = services.store.list_rows("request_logs", limit)
        sections["captures"] = services.store.list_captures(limit)
    checksums = {
        name: hashlib.sha256(
            json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        for name, value in sections.items()
    }
    return {
        "schema_version": "wsus-research-troubleshooting-bundle-v1",
        "sections": sections,
        "section_sha256": checksums,
    }
