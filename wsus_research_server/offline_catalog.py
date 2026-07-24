from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

MAX_PACKAGE_XML_BYTES = 8 * 1024 * 1024
MAX_FRAGMENT_BYTES = 8 * 1024 * 1024
MAX_REVISIONS = 50_000
ALLOWED_DEPLOYMENT_ACTIONS = {
    "OptionalInstall",
    "Install",
    "Uninstall",
    "PreDeploymentCheck",
    "Block",
    "Evaluate",
    "Bundle",
}
ASSIGNED_ACTIONS = {"OptionalInstall", "Install", "Bundle"}
GUID_RE = re.compile(r"^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")


@dataclass(frozen=True)
class CatalogFile:
    digest: str
    file_name: str | None
    source_url: str | None
    size: int | None = None
    sha256_hex: str | None = None

    @property
    def digest_hex(self) -> str:
        return base64.b64decode(self.digest, validate=True).hex()

    @property
    def staged_name(self) -> str:
        suffix = Path(self.file_name or "content.bin").suffix.lower() or ".bin"
        if not re.fullmatch(r"\.[a-z0-9]{1,10}", suffix):
            suffix = ".bin"
        return f"{self.digest_hex}{suffix}"


@dataclass(frozen=True)
class CatalogRevision:
    revision_id: int
    source_update_id: str
    update_id: str
    revision_number: int
    core_xml: str
    extended_xml: str | None
    localized_xml: dict[str, str]
    is_leaf: bool
    action: str
    is_assigned: bool
    last_change_time: str
    files: tuple[CatalogFile, ...]
    dependency_update_ids: tuple[str, ...]

    def localized_for(self, requested_locales: list[str]) -> list[str]:
        if not self.localized_xml:
            return []
        candidates: list[str] = []
        for locale in requested_locales:
            normalized = locale.lower()
            candidates.extend([normalized, normalized.split("-", 1)[0]])
        candidates.extend(["en", "en-us"])
        selected: list[str] = []
        for candidate in candidates:
            fragment = self.localized_xml.get(candidate)
            if fragment and fragment not in selected:
                selected.append(fragment)
                break
        return selected


class OfflineCatalog:
    def __init__(
        self,
        root: Path,
        revisions: list[CatalogRevision],
        catalog_id: str,
        provenance: dict[str, object],
    ):
        self.root = root
        self.revisions = tuple(sorted(revisions, key=lambda item: item.revision_id))
        self.catalog_id = catalog_id
        self.provenance = provenance
        self.by_revision_id = {item.revision_id: item for item in self.revisions}
        self.by_identity = {
            (item.update_id.lower(), item.revision_number): item for item in self.revisions
        }
        self.by_update_id = {item.update_id.lower(): item for item in self.revisions}
        self.files_by_digest = {
            item.digest: item for revision in self.revisions for item in revision.files
        }

    @classmethod
    def load(
        cls, directory: str, approved_update_ids: tuple[str, ...] | list[str]
    ) -> "OfflineCatalog":
        root = Path(directory).resolve()
        if not root.is_dir():
            raise ValueError(f"Metadata fixture directory not found: {root}")
        package_path = root / "package.xml"
        package_bytes = _read_bounded(package_path, MAX_PACKAGE_XML_BYTES)
        _reject_dtd(package_bytes, package_path)
        package_sha256 = hashlib.sha256(package_bytes).hexdigest()
        provenance = _load_and_verify_manifest(root, package_sha256)

        package_root = ElementTree.fromstring(package_bytes)
        if _local_name(package_root.tag) != "OfflineSyncPackage":
            raise ValueError("Metadata fixture package.xml must use OfflineSyncPackage as its root")

        updates_element = _child(package_root, "Updates")
        update_elements = list(updates_element) if updates_element is not None else []
        if not update_elements:
            raise ValueError("Metadata fixture contains no updates")
        if len(update_elements) > MAX_REVISIONS:
            raise ValueError(f"Metadata fixture exceeds the {MAX_REVISIONS} revision limit")

        approved = {_normalize_guid(item) for item in approved_update_ids}
        localized = _load_localized_fragments(root / "localized")
        source_locations = _load_source_file_locations(package_root)
        revisions: list[CatalogRevision] = []
        seen_revision_ids: set[int] = set()

        for update in update_elements:
            revision_id = _positive_int(update.attrib.get("RevisionId"), "RevisionId")
            if revision_id in seen_revision_ids:
                raise ValueError(f"Duplicate compact revision ID: {revision_id}")
            seen_revision_ids.add(revision_id)

            core_xml = _read_fragment(root / "core" / str(revision_id))
            update_id, revision_number = _extract_core_identity(core_xml)
            source_update_id = _normalize_guid(update.attrib.get("UpdateId", update_id))
            action = update.attrib.get("DeploymentAction")
            if not action:
                action = "Install" if update_id in approved else "Evaluate"
            if action not in ALLOWED_DEPLOYMENT_ACTIONS:
                raise ValueError(
                    f"Unsupported deployment action {action!r} for revision {revision_id}"
                )

            extended_path = root / "extended" / str(revision_id)
            extended_xml = _read_fragment(extended_path) if extended_path.is_file() else None
            files = _files_for_fragment(extended_xml, source_locations)
            revision_localized = localized.get(revision_id, {})

            revisions.append(
                CatalogRevision(
                    revision_id=revision_id,
                    source_update_id=source_update_id,
                    update_id=update_id,
                    revision_number=revision_number,
                    core_xml=core_xml,
                    extended_xml=extended_xml,
                    localized_xml=revision_localized,
                    is_leaf=update.attrib.get("IsLeaf", "false").lower() == "true",
                    action=action,
                    is_assigned=action in ASSIGNED_ACTIONS,
                    last_change_time=update.attrib.get("CreationDate", "2000-01-01T00:00:00Z"),
                    files=files,
                    dependency_update_ids=_dependency_update_ids(
                        ElementTree.fromstring(f"<Fragment>{core_xml}</Fragment>")
                    ),
                )
            )

        catalog_id = f"offline-sync:{package_sha256}"
        return cls(root=root, revisions=revisions, catalog_id=catalog_id, provenance=provenance)

    @classmethod
    def merge_synchronization_records(
        cls,
        records: list[dict[str, Any]],
        base: "OfflineCatalog | None" = None,
    ) -> "OfflineCatalog | None":
        if not records:
            return base
        prerequisite_ids: set[str] = set()
        used_revision_ids = {item.revision_id for item in base.revisions} if base else set()
        dynamic: list[CatalogRevision] = []
        for record in records:
            payload = str(record["payload_xml"])
            _reject_dtd(payload.encode("utf-8"), Path("synchronization-metadata.xml"))
            root = ElementTree.fromstring(payload)
            if _local_name(root.tag) != "Update":
                raise ValueError("Synchronized metadata root must be Update")
            prerequisite_ids.update(_synchronized_prerequisite_ids(root))
            update_id = _normalize_guid(str(record["update_id"]))
            revision_number = int(record["revision_number"])
            revision_id = int(record["revision_id"])
            while revision_id in used_revision_ids:
                revision_id += 1
                if revision_id > 2_147_483_647:
                    revision_id = 100_000
            used_revision_ids.add(revision_id)
            core_fragments: list[str] = []
            extended_fragments: list[str] = []
            localized: dict[str, str] = {}
            properties: ElementTree.Element | None = None
            for child in list(root):
                name = _local_name(child.tag)
                if name in {"UpdateIdentity", "Properties", "Relationships", "ApplicabilityRules"}:
                    core_fragments.append(ElementTree.tostring(child, encoding="unicode"))
                if name == "Properties":
                    properties = child
                elif name in {"Files", "HandlerSpecificData"}:
                    extended_fragments.append(ElementTree.tostring(child, encoding="unicode"))
                elif name == "LocalizedPropertiesCollection":
                    for entry in child.iter():
                        if _local_name(entry.tag) != "LocalizedProperties":
                            continue
                        language = next(
                            (
                                (item.text or "").strip().lower()
                                for item in list(entry)
                                if _local_name(item.tag) == "Language" and (item.text or "").strip()
                            ),
                            "",
                        )
                        if language:
                            localized[language] = ElementTree.tostring(entry, encoding="unicode")
            if properties is not None:
                extended = ElementTree.Element("ExtendedProperties", dict(properties.attrib))
                for child in list(properties):
                    if _local_name(child.tag) == "InstallationBehavior":
                        extended.append(copy.deepcopy(child))
                extended_fragments.insert(0, ElementTree.tostring(extended, encoding="unicode"))
            files: list[CatalogFile] = []
            for item in record.get("content_files", []):
                digest_hex = str(item.get("digest_hex") or "")
                if not re.fullmatch(r"[0-9a-fA-F]{40}", digest_hex):
                    continue
                files.append(
                    CatalogFile(
                        digest=base64.b64encode(bytes.fromhex(digest_hex)).decode("ascii"),
                        file_name=item.get("file_name"),
                        source_url=item.get("source_url"),
                        size=item.get("expected_bytes"),
                        sha256_hex=item.get("sha256_hex"),
                    )
                )
            properties_date = (
                properties.attrib.get("CreationDate") if properties is not None else None
            )
            dynamic.append(
                CatalogRevision(
                    revision_id=revision_id,
                    source_update_id=update_id,
                    update_id=update_id,
                    revision_number=revision_number,
                    core_xml="".join(core_fragments),
                    extended_xml="".join(extended_fragments) or None,
                    localized_xml=localized,
                    is_leaf=True,
                    action="Evaluate",
                    is_assigned=False,
                    last_change_time=properties_date or "2000-01-01T00:00:00Z",
                    files=tuple(files),
                    dependency_update_ids=_dependency_update_ids(root),
                )
            )
        dynamic = [
            replace(item, is_leaf=item.update_id not in prerequisite_ids) for item in dynamic
        ]
        dynamic_ids = {item.update_id for item in dynamic}
        revisions = [
            item for item in (base.revisions if base else ()) if item.update_id not in dynamic_ids
        ]
        revisions.extend(dynamic)
        identity_material = "\n".join(
            f"{item.update_id}:{item.revision_number}:{item.revision_id}"
            for item in sorted(revisions, key=lambda value: value.update_id)
        ).encode("ascii")
        return cls(
            root=base.root if base else Path("synchronization-catalog"),
            revisions=revisions,
            catalog_id=f"managed-sync:{hashlib.sha256(identity_material).hexdigest()}",
            provenance={
                "state": "microsoft-synchronization-observed",
                "base_catalog_id": base.catalog_id if base else None,
                "synchronized_revision_count": len(dynamic),
            },
        )

    def status(self) -> dict[str, object]:
        assigned = [item for item in self.revisions if item.is_assigned]
        return {
            "enabled": True,
            "catalog_id": self.catalog_id,
            "fixture_directory": str(self.root),
            "revision_count": len(self.revisions),
            "assigned_revision_count": len(assigned),
            "assigned_update_ids": [item.update_id for item in assigned],
            "file_digest_count": len(self.files_by_digest),
            "provenance": self.provenance,
        }

    def match_identity(self, update_id: str, revision_number: int) -> CatalogRevision | None:
        try:
            normalized = _normalize_guid(update_id)
        except ValueError:
            return None
        return self.by_identity.get((normalized, revision_number))

    def management_records(self) -> list[dict[str, Any]]:
        known_update_ids = {item.update_id for item in self.revisions}
        category_names: dict[str, tuple[str, str]] = {}
        parsed: dict[int, tuple[ElementTree.Element, ElementTree.Element | None]] = {}
        for revision in self.revisions:
            core = _fragment_root(revision.core_xml)
            extended = _fragment_root(revision.extended_xml) if revision.extended_xml else None
            parsed[revision.revision_id] = (core, extended)
            category_type = _first_attribute(extended, "CategoryInformation", "CategoryType")
            if category_type:
                title = _localized_text(revision.localized_xml, "Title") or revision.update_id
                category_names[revision.update_id] = (category_type, title)

        superseded_ids: set[str] = set()
        for core, _extended in parsed.values():
            for relationship in _relationship_identities(core, "SupersededUpdates"):
                superseded_ids.add(relationship)

        records: list[dict[str, Any]] = []
        for revision in self.revisions:
            core, extended = parsed[revision.revision_id]
            properties = _first_element(core, "Properties")
            update_type = properties.attrib.get("UpdateType") if properties is not None else None
            classification: str | None = None
            products: list[str] = []
            category_ids: list[str] = []
            for category_id in _category_prerequisites(core):
                category_ids.append(category_id)
                category = category_names.get(category_id)
                if category is None:
                    continue
                category_type, title = category
                if category_type == "UpdateClassification" and classification is None:
                    classification = title
                elif category_type in {"Product", "ProductFamily"} and title not in products:
                    products.append(title)
            kb_ids = _all_text(extended, "KBArticleID")
            severity = _first_attribute(extended, "ExtendedProperties", "MsrcSeverity")
            provenance_state = str(self.provenance.get("state", "local-unverified"))
            relationships = {
                "prerequisites": _relationship_identities(core, "Prerequisites"),
                "bundled_updates": _relationship_identities(core, "BundledUpdates"),
                "superseded_updates": _relationship_identities(core, "SupersededUpdates"),
                "dependencies": _relationship_identities(core, "Dependencies"),
            }
            unresolved = sorted(
                {
                    item
                    for values in relationships.values()
                    for item in values
                    if item not in known_update_ids
                }
            )
            records.append(
                {
                    "id": revision.update_id,
                    "revision_id": revision.revision_id,
                    "revision_number": revision.revision_number,
                    "kb_ids": kb_ids,
                    "title": _localized_text(revision.localized_xml, "Title"),
                    "classification": classification or update_type,
                    "products": sorted(products),
                    "severity": severity,
                    "arrival_date": revision.last_change_time,
                    "is_declined": revision.action == "Block",
                    "is_superseded": revision.update_id in superseded_ids,
                    "source": "microsoft-offline-sync-fixture",
                    "evidence_state": provenance_state,
                    "update_type": update_type,
                    "action": revision.action,
                    "is_assigned": revision.is_assigned,
                    "is_leaf": revision.is_leaf,
                    "category_ids": category_ids,
                    "languages": sorted(revision.localized_xml),
                    "relationships": relationships,
                    "unresolved_references": unresolved,
                    "parser_warnings": [],
                    "content_files": [
                        {
                            "digest_algorithm": "sha1",
                            "digest_hex": item.digest_hex,
                            "sha256_hex": item.sha256_hex,
                            "file_name": item.file_name,
                            "source_url": item.source_url,
                            "expected_bytes": item.size,
                            "staged_name": item.staged_name,
                            "source": "microsoft-offline-sync-fixture",
                            "evidence_state": provenance_state,
                        }
                        for item in revision.files
                    ],
                    "raw_reference": {
                        "catalog_id": self.catalog_id,
                        "compact_revision_id": revision.revision_id,
                    },
                }
            )
        return records


def _read_bounded(path: Path, limit: int) -> bytes:
    if not path.is_file():
        raise ValueError(f"Required metadata fixture file not found: {path}")
    size = path.stat().st_size
    if size > limit:
        raise ValueError(f"Metadata fixture file exceeds {limit} bytes: {path}")
    return path.read_bytes()


def _read_fragment(path: Path) -> str:
    data = _read_bounded(path, MAX_FRAGMENT_BYTES)
    _reject_dtd(data, path)
    return data.decode("utf-8")


def _reject_dtd(data: bytes, path: Path) -> None:
    upper = data.upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        raise ValueError(f"DTD/entity declarations are not allowed in metadata fixtures: {path}")


def _load_and_verify_manifest(root: Path, package_sha256: str) -> dict[str, object]:
    manifest_path = root / "fixture-manifest.json"
    if not manifest_path.is_file():
        return {"state": "local-unverified", "manifest": None}
    manifest_data = _read_bounded(manifest_path, 1024 * 1024)
    manifest = json.loads(manifest_data)
    if not isinstance(manifest, dict):
        raise ValueError("fixture-manifest.json must contain a JSON object")
    expected = str(manifest.get("package_xml_sha256", "")).lower()
    if expected != package_sha256:
        raise ValueError("fixture-manifest.json package_xml_sha256 does not match package.xml")
    return {"state": "manifest-verified", "manifest": manifest}


def _load_localized_fragments(root: Path) -> dict[int, dict[str, str]]:
    result: dict[int, dict[str, str]] = {}
    if not root.is_dir():
        return result
    for locale_dir in sorted(root.iterdir()):
        if not locale_dir.is_dir() or not re.fullmatch(r"[A-Za-z0-9-]{1,20}", locale_dir.name):
            continue
        locale = locale_dir.name.lower()
        for fragment_path in locale_dir.iterdir():
            if not fragment_path.is_file() or not fragment_path.name.isdigit():
                continue
            revision_id = int(fragment_path.name)
            result.setdefault(revision_id, {})[locale] = _read_fragment(fragment_path)
    return result


def _load_source_file_locations(root: ElementTree.Element) -> dict[str, str]:
    result: dict[str, str] = {}
    locations = _child(root, "FileLocations")
    if locations is None:
        return result
    for item in locations:
        if _local_name(item.tag) != "FileLocation":
            continue
        digest = item.attrib.get("Id")
        url = item.attrib.get("Url")
        if digest:
            _validate_sha1_digest(digest)
            result[digest] = url or ""
    return result


def _files_for_fragment(
    extended_xml: str | None, source_locations: dict[str, str]
) -> tuple[CatalogFile, ...]:
    if not extended_xml:
        return ()
    root = _fragment_root(extended_xml)
    files: list[CatalogFile] = []
    for element in root.iter():
        if _local_name(element.tag) != "File":
            continue
        digest = element.attrib.get("Digest")
        if not digest:
            continue
        _validate_sha1_digest(digest)
        file_name = (
            Path(element.attrib["FileName"]).name if element.attrib.get("FileName") else None
        )
        size_text = element.attrib.get("Size")
        size = int(size_text) if size_text and size_text.isdigit() else None
        sha256_hex = None
        for child in element.iter():
            if _local_name(child.tag) != "AdditionalDigest":
                continue
            if child.attrib.get("Algorithm", "").upper().replace("-", "") != "SHA256":
                continue
            encoded = child.attrib.get("Digest") or (child.text or "").strip()
            if not encoded:
                continue
            try:
                decoded = base64.b64decode(encoded, validate=True)
            except ValueError as exc:
                raise ValueError("Invalid base64 SHA-256 file digest") from exc
            if len(decoded) != 32:
                raise ValueError("Additional SHA-256 file digest must be 32 bytes")
            sha256_hex = decoded.hex()
            break
        files.append(
            CatalogFile(
                digest=digest,
                file_name=file_name,
                source_url=source_locations.get(digest),
                size=size,
                sha256_hex=sha256_hex,
            )
        )
    return tuple(files)


def _extract_core_identity(core_xml: str) -> tuple[str, int]:
    end = core_xml.find("/>")
    if end < 0:
        raise ValueError("Core fragment does not begin with a self-closing UpdateIdentity")
    identity = ElementTree.fromstring(core_xml[: end + 2])
    if _local_name(identity.tag) != "UpdateIdentity":
        raise ValueError("Core fragment does not begin with UpdateIdentity")
    update_id = _normalize_guid(identity.attrib.get("UpdateID", ""))
    revision_number = _positive_int(identity.attrib.get("RevisionNumber"), "RevisionNumber")
    return update_id, revision_number


def _validate_sha1_digest(value: str) -> None:
    try:
        decoded = base64.b64decode(value, validate=True)
    except ValueError as exc:
        raise ValueError(f"Invalid base64 file digest: {value!r}") from exc
    if len(decoded) != 20:
        raise ValueError("Fixture file digest must be a SHA-1 value")


def _positive_int(value: str | None, name: str) -> int:
    try:
        parsed = int(value or "")
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if parsed <= 0:
        raise ValueError(f"{name} must be positive")
    return parsed


def _normalize_guid(value: str) -> str:
    normalized = value.strip().strip("{}").lower()
    if not GUID_RE.fullmatch(normalized):
        raise ValueError(f"Invalid update GUID: {value!r}")
    return normalized


def _child(element: ElementTree.Element, name: str) -> ElementTree.Element | None:
    for item in element:
        if _local_name(item.tag) == name:
            return item
    return None


def _fragment_root(fragment: str | None) -> ElementTree.Element:
    return ElementTree.fromstring(f"<Fragment>{fragment or ''}</Fragment>")


def _first_element(root: ElementTree.Element | None, name: str) -> ElementTree.Element | None:
    if root is None:
        return None
    return next((item for item in root.iter() if _local_name(item.tag) == name), None)


def _first_attribute(
    root: ElementTree.Element | None, element_name: str, attribute_name: str
) -> str | None:
    element = _first_element(root, element_name)
    return element.attrib.get(attribute_name) if element is not None else None


def _all_text(root: ElementTree.Element | None, name: str) -> list[str]:
    if root is None:
        return []
    values: list[str] = []
    for element in root.iter():
        if _local_name(element.tag) == name and element.text:
            value = element.text.strip()
            if value and value not in values:
                values.append(value)
    return values


def _localized_text(localized: dict[str, str], name: str) -> str | None:
    for locale in ("en", "en-us", *sorted(localized)):
        fragment = localized.get(locale)
        if not fragment:
            continue
        value = _all_text(_fragment_root(fragment), name)
        if value:
            return value[0]
    return None


def _category_prerequisites(root: ElementTree.Element) -> list[str]:
    result: list[str] = []
    for element in root.iter():
        if _local_name(element.tag) != "AtLeastOne":
            continue
        if element.attrib.get("IsCategory", "false").lower() != "true":
            continue
        for child in element.iter():
            if _local_name(child.tag) != "UpdateIdentity":
                continue
            value = child.attrib.get("UpdateID", "").strip().strip("{}").lower()
            if value and value not in result:
                result.append(value)
    return result


def _relationship_identities(root: ElementTree.Element, relation: str) -> list[str]:
    result: list[str] = []
    for element in root.iter():
        if _local_name(element.tag) != relation:
            continue
        for child in element.iter():
            if _local_name(child.tag) != "UpdateIdentity":
                continue
            value = child.attrib.get("UpdateID", "").strip().strip("{}").lower()
            if value and value not in result:
                result.append(value)
    return result


def _dependency_update_ids(root: ElementTree.Element) -> tuple[str, ...]:
    values = _relationship_identities(root, "Prerequisites")
    values.extend(_relationship_identities(root, "BundledUpdates"))
    values.extend(_relationship_identities(root, "Dependencies"))
    return tuple(dict.fromkeys(values))


def _synchronized_prerequisite_ids(root: ElementTree.Element) -> set[str]:
    values: set[str] = set()
    for relationship in root.iter():
        if _local_name(relationship.tag) not in {
            "Prerequisites",
            "BundledUpdates",
            "Dependencies",
        }:
            continue
        for identity in relationship.iter():
            if _local_name(identity.tag) != "UpdateIdentity":
                continue
            update_id = identity.attrib.get("UpdateID")
            if update_id and GUID_RE.fullmatch(update_id):
                values.add(_normalize_guid(update_id))
    return values


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]
