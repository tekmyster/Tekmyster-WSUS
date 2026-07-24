from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TASK_SPECIFICATION_SHA256 = "40cc839936727eebabb15c36e4514d86630f24d10f48aa72f2223c14b9afd95c"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_evidence_manifest(path: Path, errors: list[str]) -> None:
    try:
        manifest = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"invalid evidence manifest {path.relative_to(ROOT)}: {exc}")
        return

    if manifest.get("schema_version") != "wsus-research-evidence-manifest-v1":
        errors.append("unsupported evidence manifest schema_version")
    if manifest.get("algorithm") != "SHA-256":
        errors.append("unsupported evidence manifest algorithm")

    entries = manifest.get("entries")
    if not isinstance(entries, list):
        errors.append("evidence manifest entries must be a list")
        return
    if manifest.get("entry_count") != len(entries):
        errors.append("evidence manifest entry_count does not match entries")

    artifact_root = (ROOT / "artifacts").resolve()
    seen_paths: set[str] = set()
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"evidence manifest entry {index} must be an object")
            continue
        relative = entry.get("path")
        if not isinstance(relative, str) or not relative:
            errors.append(f"evidence manifest entry {index} has no valid path")
            continue
        if relative in seen_paths:
            errors.append(f"duplicate evidence manifest path {relative}")
            continue
        seen_paths.add(relative)

        candidate = (ROOT / relative).resolve()
        if not candidate.is_relative_to(artifact_root):
            errors.append(f"evidence manifest path escapes artifacts: {relative}")
            continue
        if not candidate.is_file():
            errors.append(f"missing evidence artifact {relative}")
            continue

        expected_size = entry.get("size")
        if not isinstance(expected_size, int) or expected_size < 0:
            errors.append(f"invalid evidence artifact size for {relative}")
        elif candidate.stat().st_size != expected_size:
            errors.append(f"evidence artifact size mismatch for {relative}")

        expected_sha256 = entry.get("sha256")
        if not isinstance(expected_sha256, str) or len(expected_sha256) != 64:
            errors.append(f"invalid evidence artifact SHA-256 for {relative}")
        elif sha256_file(candidate) != expected_sha256.lower():
            errors.append(f"evidence artifact SHA-256 mismatch for {relative}")


def main() -> int:
    errors: list[str] = []
    json_files = sorted((ROOT / "docs").rglob("*.json")) + sorted(
        (ROOT / "fixtures").rglob("*.json")
    )
    for path in json_files:
        try:
            json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"invalid JSON {path.relative_to(ROOT)}: {exc}")

    status_path = ROOT / "docs" / "protocol_status.json"
    if status_path.is_file():
        status = json.loads(status_path.read_text(encoding="utf-8"))
        for operation in status.get("operations", []):
            for reference in operation.get("evidence", []):
                # Public protocol status uses opaque withheld: references for
                # controlled-lab artifacts that cannot be published safely.
                if isinstance(reference, str) and reference.startswith("withheld:"):
                    if len(reference) <= len("withheld:"):
                        errors.append(
                            f"empty withheld evidence reference for {operation.get('operation')}"
                        )
                    continue
                if not (ROOT / reference).is_file():
                    errors.append(
                        f"missing protocol evidence {reference} for {operation.get('operation')}"
                    )

    for experiment_path in sorted((ROOT / "docs" / "experiments").glob("*.json")):
        record = json.loads(experiment_path.read_text(encoding="utf-8"))
        for reference in record.get("evidence", []):
            if not (ROOT / reference).is_file():
                errors.append(f"missing experiment evidence {reference} in {experiment_path.name}")
        manifest = record.get("artifact_checksum_manifest")
        if manifest and not (ROOT / manifest).is_file():
            errors.append(f"missing evidence manifest {manifest}")

    evidence_manifest = ROOT / "artifacts" / "evidence-manifest-20260716.json"
    if evidence_manifest.is_file():
        validate_evidence_manifest(evidence_manifest, errors)

    required_docs = [
        "README.md",
        "ARCHITECTURE.md",
        "TASK_LIST.md",
        "TASK_SPECIFICATION.md",
        "docs/SECURITY.md",
        "docs/COMPATIBILITY.md",
        "docs/DIFFERENTIAL_COMPARISON.md",
        "docs/KNOWN_LIMITATIONS.md",
        "docs/PROTOCOL_STATUS.md",
        "docs/RESEARCH_LOG.md",
        "docs/SYNCHRONIZATION_RESEARCH.md",
        "docs/WEBUI_MANAGEMENT_API_HANDOFF.md",
    ]
    for relative in required_docs:
        if not (ROOT / relative).is_file():
            errors.append(f"missing required document {relative}")

    task_specification = ROOT / "TASK_SPECIFICATION.md"
    if (
        task_specification.is_file()
        and sha256_file(task_specification) != TASK_SPECIFICATION_SHA256
    ):
        errors.append("TASK_SPECIFICATION.md does not match the attached source specification")

    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(f"repository_validation=passed json_files={len(json_files)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
