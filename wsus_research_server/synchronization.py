from __future__ import annotations

import base64
import hashlib
import http.client
import os
import re
import shutil
import ssl
import struct
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Protocol
from urllib.parse import SplitResult, unquote, urlsplit
from xml.etree import ElementTree as ET

SOAP_NAMESPACE = "http://schemas.xmlsoap.org/soap/envelope/"
DISTRIBUTION_NAMESPACE = "http://www.microsoft.com/SoftwareDistribution"
DSS_AUTH_NAMESPACE = "http://www.microsoft.com/SoftwareDistribution/Server/DssAuthWebService"
ET.register_namespace("soap", SOAP_NAMESPACE)

MAX_COMPRESSED_METADATA_CABINET_BYTES = 4 * 1024 * 1024
MAX_UNCOMPRESSED_METADATA_BYTES = 256 * 1024 * 1024


class SynchronizationProvider(Protocol):
    name: str

    def status(self) -> dict[str, object]: ...

    def synchronize(self) -> object: ...


class SynchronizationError(RuntimeError):
    pass


class SynchronizationCancelledError(SynchronizationError):
    pass


@dataclass(frozen=True)
class SynchronizationExchange:
    operation: str
    service_path: str
    soap_action: str
    status: int
    request_body: bytes
    response_body: bytes

    def summary(self) -> dict[str, object]:
        return {
            "operation": self.operation,
            "service_path": self.service_path,
            "soap_action": self.soap_action,
            "status": self.status,
            "request_bytes": len(self.request_body),
            "response_bytes": len(self.response_body),
            "response_sha256": hashlib.sha256(self.response_body).hexdigest(),
        }


@dataclass(frozen=True)
class SynchronizationFile:
    digest_algorithm: str
    digest_hex: str
    sha256_hex: str | None
    file_name: str | None
    source_url: str | None
    expected_bytes: int | None
    staged_name: str


@dataclass(frozen=True)
class SynchronizationMetadata:
    update_id: str
    revision_number: int
    update_type: str | None
    category_type: str | None
    title: str | None
    description: str | None
    languages: tuple[str, ...]
    category_ids: tuple[str, ...]
    prerequisite_ids: tuple[str, ...]
    bundled_update_ids: tuple[str, ...]
    superseded_update_ids: tuple[str, ...]
    dependency_ids: tuple[str, ...]
    files: tuple[SynchronizationFile, ...]
    creation_date: str | None
    explicitly_deployable: bool | None
    payload_xml: str
    payload_sha256: str


@dataclass(frozen=True)
class ReferenceSynchronizationProbe:
    base_url: str
    account_name: str
    account_guid: str
    allowed_hosts: frozenset[str]
    allowed_ports: frozenset[int] = frozenset({8530, 8531})
    protocol_version: str = "1.20"
    timeout_seconds: float = 30.0
    max_response_bytes: int = 64 * 1024 * 1024
    proxy_url: str | None = None
    exchange_sink: Callable[[SynchronizationExchange], None] | None = None
    retain_update_data_exchanges: bool = True
    cancel_check: Callable[[], bool] | None = None
    name: str = "reference-wsus-probe"

    def status(self) -> dict[str, object]:
        endpoint = self._endpoint()
        proxy = self._proxy_endpoint()
        return {
            "provider": self.name,
            "enabled": True,
            "outbound_fetching": True,
            "state": "controlled-reference-probe",
            "protocol": "MS-WSUSSS",
            "protocol_version": self.protocol_version,
            "upstream_host": endpoint.hostname,
            "upstream_port": endpoint.port,
            "proxy": f"{proxy.hostname}:{proxy.port}" if proxy else None,
            "content_synchronization": False,
            "deployment_mutation": False,
        }

    def synchronize(self) -> list[SynchronizationExchange]:
        return self.probe(include_revision_ids=False)

    def probe(
        self,
        *,
        include_revision_ids: bool,
        get_config: bool = True,
        category_ids: tuple[str, ...] = (),
        classification_ids: tuple[str, ...] = (),
        language_lcids: tuple[int, ...] = (),
        update_data_limit: int = 0,
        fetch_all_update_data: bool = False,
        max_total_revisions: int = 5_000,
        include_deployments: bool = False,
        revision_anchor: str | None = None,
        skip_update_identities: frozenset[tuple[str, int]] = frozenset(),
    ) -> list[SynchronizationExchange]:
        self._raise_if_cancelled()
        if not 0 <= update_data_limit <= 100:
            raise SynchronizationError("Update-data limit must be between 0 and 100")
        if fetch_all_update_data and update_data_limit:
            raise SynchronizationError(
                "Use either an update-data limit or full bounded retrieval, not both"
            )
        if not 1 <= max_total_revisions <= 250_000:
            raise SynchronizationError("Maximum total revisions must be between 1 and 250000")
        guid_pattern = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
        if any(not guid_pattern.fullmatch(item) for item in category_ids + classification_ids):
            raise SynchronizationError("Category and classification filters must be GUIDs")
        if len(set(category_ids)) != len(category_ids) or len(set(classification_ids)) != len(
            classification_ids
        ):
            raise SynchronizationError("Category and classification filters must be unique")
        if get_config and (category_ids or classification_ids or language_lcids):
            raise SynchronizationError("Software filters cannot be sent when GetConfig is true")
        if not get_config and bool(category_ids) != bool(classification_ids):
            raise SynchronizationError(
                "Filtered software synchronization requires both categories and classifications"
            )
        if any(item <= 0 for item in language_lcids) or len(set(language_lcids)) != len(
            language_lcids
        ):
            raise SynchronizationError("Language LCIDs must be unique positive integers")
        protocol_parts = tuple(int(item) for item in self.protocol_version.split(".", 1))
        if language_lcids and protocol_parts < (1, 3):
            raise SynchronizationError("Language filters require MS-WSUSSS protocol 1.3 or later")
        exchanges: list[SynchronizationExchange] = []

        auth_config = self._post(
            operation="GetAuthConfig",
            service_path="/ServerSyncWebService/ServerSyncWebService.asmx",
            namespace=DISTRIBUTION_NAMESPACE,
        )
        exchanges.append(auth_config)

        authorization = self._post(
            operation="GetAuthorizationCookie",
            service_path="/DssAuthWebService/DssAuthWebService.asmx",
            namespace=DSS_AUTH_NAMESPACE,
            fields={"accountName": self.account_name, "accountGuid": self.account_guid},
        )
        exchanges.append(authorization)
        authorization_root = _parse_xml(authorization.response_body)
        plugin_id = _required_text(authorization_root, "PlugInId")
        cookie_data = _required_text(authorization_root, "CookieData")

        get_cookie_operation = ET.Element(_tag(DISTRIBUTION_NAMESPACE, "GetCookie"))
        auth_cookies = ET.SubElement(
            get_cookie_operation, _tag(DISTRIBUTION_NAMESPACE, "authCookies")
        )
        auth_cookie = ET.SubElement(
            auth_cookies, _tag(DISTRIBUTION_NAMESPACE, "AuthorizationCookie")
        )
        ET.SubElement(auth_cookie, _tag(DISTRIBUTION_NAMESPACE, "PlugInId")).text = plugin_id
        ET.SubElement(auth_cookie, _tag(DISTRIBUTION_NAMESPACE, "CookieData")).text = cookie_data
        ET.SubElement(
            get_cookie_operation, _tag(DISTRIBUTION_NAMESPACE, "protocolVersion")
        ).text = self.protocol_version
        cookie_exchange = self._post_element(
            operation="GetCookie",
            service_path="/ServerSyncWebService/ServerSyncWebService.asmx",
            operation_element=get_cookie_operation,
            soap_action=f"{DISTRIBUTION_NAMESPACE}/GetCookie",
        )
        exchanges.append(cookie_exchange)
        cookie_root = _parse_xml(cookie_exchange.response_body)
        expiration = _required_text(cookie_root, "Expiration")
        encrypted_data = _required_text(cookie_root, "EncryptedData")

        config_operation = ET.Element(_tag(DISTRIBUTION_NAMESPACE, "GetConfigData"))
        _append_cookie(config_operation, expiration, encrypted_data)
        config_exchange = self._post_element(
            operation="GetConfigData",
            service_path="/ServerSyncWebService/ServerSyncWebService.asmx",
            operation_element=config_operation,
            soap_action=f"{DISTRIBUTION_NAMESPACE}/GetConfigData",
        )
        exchanges.append(config_exchange)
        config_root = _parse_xml(config_exchange.response_body)
        server_batch_limit = int(_required_text(config_root, "MaxNumberOfUpdatesPerRequest"))
        if update_data_limit > server_batch_limit:
            raise SynchronizationError(
                f"Update-data limit {update_data_limit} exceeds upstream limit {server_batch_limit}"
            )

        if (
            include_revision_ids
            or not get_config
            or update_data_limit
            or fetch_all_update_data
            or include_deployments
        ):
            revision_operation = ET.Element(_tag(DISTRIBUTION_NAMESPACE, "GetRevisionIdList"))
            _append_cookie(revision_operation, expiration, encrypted_data)
            revision_filter = ET.SubElement(
                revision_operation, _tag(DISTRIBUTION_NAMESPACE, "filter")
            )
            if revision_anchor:
                ET.SubElement(
                    revision_filter, _tag(DISTRIBUTION_NAMESPACE, "Anchor")
                ).text = revision_anchor
            ET.SubElement(revision_filter, _tag(DISTRIBUTION_NAMESPACE, "GetConfig")).text = (
                "true" if get_config else "false"
            )
            ET.SubElement(
                revision_filter, _tag(DISTRIBUTION_NAMESPACE, "Get63LanguageOnly")
            ).text = "false"
            if category_ids:
                _append_id_and_delta(revision_filter, "Categories", category_ids)
                _append_id_and_delta(revision_filter, "Classifications", classification_ids)
            if language_lcids:
                languages = ET.SubElement(
                    revision_filter, _tag(DISTRIBUTION_NAMESPACE, "Languages")
                )
                for language_lcid in language_lcids:
                    item = ET.SubElement(
                        languages, _tag(DISTRIBUTION_NAMESPACE, "LanguageAndDelta")
                    )
                    ET.SubElement(item, _tag(DISTRIBUTION_NAMESPACE, "Id")).text = str(
                        language_lcid
                    )
                    ET.SubElement(item, _tag(DISTRIBUTION_NAMESPACE, "Delta")).text = "false"
            revision_exchange = self._post_element(
                operation="GetRevisionIdList",
                service_path="/ServerSyncWebService/ServerSyncWebService.asmx",
                operation_element=revision_operation,
                soap_action=f"{DISTRIBUTION_NAMESPACE}/GetRevisionIdList",
            )
            exchanges.append(revision_exchange)
            revision_root = _parse_xml(revision_exchange.response_body)

            if update_data_limit or fetch_all_update_data:
                all_identities = _revision_identities(revision_root)
                if not all_identities and not revision_anchor:
                    raise SynchronizationError("Revision list did not contain update identities")
                if fetch_all_update_data and len(all_identities) > max_total_revisions:
                    raise SynchronizationError(
                        f"Revision list contained {len(all_identities)} entries, exceeding "
                        f"the configured ceiling of {max_total_revisions}"
                    )
                selected = (
                    all_identities if fetch_all_update_data else all_identities[:update_data_limit]
                )
                if skip_update_identities:
                    selected = [
                        identity
                        for identity in selected
                        if (identity[0].lower(), int(identity[1])) not in skip_update_identities
                    ]
                batch_size = server_batch_limit if fetch_all_update_data else update_data_limit
                for offset in range(0, len(selected), batch_size):
                    self._raise_if_cancelled()
                    update_operation = ET.Element(_tag(DISTRIBUTION_NAMESPACE, "GetUpdateData"))
                    _append_cookie(update_operation, expiration, encrypted_data)
                    update_ids = ET.SubElement(
                        update_operation, _tag(DISTRIBUTION_NAMESPACE, "updateIds")
                    )
                    for update_id, revision_number in selected[offset : offset + batch_size]:
                        identity = ET.SubElement(
                            update_ids, _tag(DISTRIBUTION_NAMESPACE, "UpdateIdentity")
                        )
                        ET.SubElement(
                            identity, _tag(DISTRIBUTION_NAMESPACE, "UpdateID")
                        ).text = update_id
                        ET.SubElement(
                            identity, _tag(DISTRIBUTION_NAMESPACE, "RevisionNumber")
                        ).text = revision_number
                    update_exchange = self._post_element(
                        operation="GetUpdateData",
                        service_path="/ServerSyncWebService/ServerSyncWebService.asmx",
                        operation_element=update_operation,
                        soap_action=f"{DISTRIBUTION_NAMESPACE}/GetUpdateData",
                    )
                    if self.retain_update_data_exchanges:
                        exchanges.append(update_exchange)

            if include_deployments:
                deployment_operation = ET.Element(_tag(DISTRIBUTION_NAMESPACE, "GetDeployments"))
                _append_cookie(deployment_operation, expiration, encrypted_data)
                ET.SubElement(
                    deployment_operation, _tag(DISTRIBUTION_NAMESPACE, "syncAnchor")
                ).text = _required_text(revision_root, "Anchor")
                exchanges.append(
                    self._post_element(
                        operation="GetDeployments",
                        service_path="/ServerSyncWebService/ServerSyncWebService.asmx",
                        operation_element=deployment_operation,
                        soap_action=f"{DISTRIBUTION_NAMESPACE}/GetDeployments",
                    )
                )

        return exchanges

    def _post(
        self,
        *,
        operation: str,
        service_path: str,
        namespace: str,
        fields: dict[str, str] | None = None,
    ) -> SynchronizationExchange:
        operation_element = ET.Element(_tag(namespace, operation))
        for name, value in (fields or {}).items():
            ET.SubElement(operation_element, _tag(namespace, name)).text = value
        action_namespace = namespace if namespace == DSS_AUTH_NAMESPACE else DISTRIBUTION_NAMESPACE
        return self._post_element(
            operation=operation,
            service_path=service_path,
            operation_element=operation_element,
            soap_action=f"{action_namespace}/{operation}",
        )

    def _post_element(
        self,
        *,
        operation: str,
        service_path: str,
        operation_element: ET.Element,
        soap_action: str,
    ) -> SynchronizationExchange:
        self._raise_if_cancelled()
        endpoint = self._endpoint()
        envelope = ET.Element(_tag(SOAP_NAMESPACE, "Envelope"))
        body = ET.SubElement(envelope, _tag(SOAP_NAMESPACE, "Body"))
        body.append(operation_element)
        request_body = ET.tostring(envelope, encoding="utf-8", xml_declaration=True)

        assert endpoint.hostname is not None
        assert endpoint.port is not None
        proxy = self._proxy_endpoint()
        headers = {
            "Content-Type": "text/xml; charset=utf-8",
            "SOAPAction": f'"{soap_action}"',
            "User-Agent": "wsus-research-reference-probe/0.2",
        }
        request_target = service_path
        connection: http.client.HTTPConnection
        if proxy is not None and endpoint.scheme == "https":
            assert proxy.hostname is not None
            connection = http.client.HTTPSConnection(
                proxy.hostname,
                proxy.port,
                timeout=self.timeout_seconds,
                context=ssl.create_default_context(),
            )
            tunnel_headers: dict[str, str] = {}
            proxy_authorization = _proxy_authorization(proxy)
            if proxy_authorization:
                tunnel_headers["Proxy-Authorization"] = proxy_authorization
            connection.set_tunnel(endpoint.hostname, endpoint.port, headers=tunnel_headers)
        elif proxy is not None:
            assert proxy.hostname is not None
            connection = http.client.HTTPConnection(
                proxy.hostname,
                proxy.port,
                timeout=self.timeout_seconds,
            )
            request_target = (
                f"{endpoint.scheme}://{endpoint.hostname}:{endpoint.port}{service_path}"
            )
            proxy_authorization = _proxy_authorization(proxy)
            if proxy_authorization:
                headers["Proxy-Authorization"] = proxy_authorization
        elif endpoint.scheme == "https":
            connection = http.client.HTTPSConnection(
                endpoint.hostname,
                endpoint.port,
                timeout=self.timeout_seconds,
                context=ssl.create_default_context(),
            )
        else:
            connection = http.client.HTTPConnection(
                endpoint.hostname,
                endpoint.port,
                timeout=self.timeout_seconds,
            )
        try:
            connection.request(
                "POST",
                request_target,
                body=request_body,
                headers=headers,
            )
            response = connection.getresponse()
            response_body = response.read(self.max_response_bytes + 1)
        finally:
            connection.close()
        if len(response_body) > self.max_response_bytes:
            raise SynchronizationError(
                f"{operation} response exceeded {self.max_response_bytes} bytes"
            )
        exchange = SynchronizationExchange(
            operation=operation,
            service_path=service_path,
            soap_action=soap_action,
            status=response.status,
            request_body=request_body,
            response_body=response_body,
        )
        if self.exchange_sink:
            self.exchange_sink(exchange)
        if response.status != 200:
            raise SynchronizationError(
                f"{operation} returned HTTP {response.status}; response was retained by the evidence sink"
            )
        _parse_xml(response_body)
        return exchange

    def _raise_if_cancelled(self) -> None:
        if self.cancel_check is not None and self.cancel_check():
            raise SynchronizationCancelledError("synchronization cancellation requested")

    def _endpoint(self) -> SplitResult:
        endpoint = urlsplit(self.base_url)
        if endpoint.scheme not in {"http", "https"}:
            raise SynchronizationError("Reference WSUS URL must use HTTP or HTTPS")
        if endpoint.username or endpoint.password or endpoint.query or endpoint.fragment:
            raise SynchronizationError(
                "Reference WSUS URL cannot contain credentials or query data"
            )
        if endpoint.path not in {"", "/"}:
            raise SynchronizationError("Reference WSUS URL cannot contain a path")
        if not endpoint.hostname or endpoint.hostname.lower() not in {
            host.lower() for host in self.allowed_hosts
        }:
            raise SynchronizationError("Reference WSUS host is not explicitly allowlisted")
        default_port = 443 if endpoint.scheme == "https" else 80
        port = endpoint.port or default_port
        if port not in self.allowed_ports:
            raise SynchronizationError("Reference WSUS port is not explicitly allowlisted")
        return endpoint._replace(netloc=f"{endpoint.hostname}:{port}")

    def _proxy_endpoint(self) -> SplitResult | None:
        if not self.proxy_url:
            return None
        endpoint = urlsplit(self.proxy_url)
        if endpoint.scheme != "http":
            raise SynchronizationError("Synchronization proxy URL must use HTTP")
        if not endpoint.hostname or endpoint.query or endpoint.fragment:
            raise SynchronizationError("Synchronization proxy URL is invalid")
        if endpoint.path not in {"", "/"}:
            raise SynchronizationError("Synchronization proxy URL cannot contain a path")
        port = endpoint.port or 8080
        return endpoint._replace(netloc=f"{endpoint.hostname}:{port}")


def _append_cookie(parent: ET.Element, expiration: str, encrypted_data: str) -> None:
    cookie = ET.SubElement(parent, _tag(DISTRIBUTION_NAMESPACE, "cookie"))
    ET.SubElement(cookie, _tag(DISTRIBUTION_NAMESPACE, "Expiration")).text = expiration
    ET.SubElement(cookie, _tag(DISTRIBUTION_NAMESPACE, "EncryptedData")).text = encrypted_data


def _proxy_authorization(proxy: SplitResult) -> str | None:
    if proxy.username is None:
        return None
    credentials = f"{unquote(proxy.username)}:{unquote(proxy.password or '')}".encode("utf-8")
    return "Basic " + base64.b64encode(credentials).decode("ascii")


def _append_id_and_delta(parent: ET.Element, name: str, identifiers: tuple[str, ...]) -> None:
    container = ET.SubElement(parent, _tag(DISTRIBUTION_NAMESPACE, name))
    for identifier in identifiers:
        item = ET.SubElement(container, _tag(DISTRIBUTION_NAMESPACE, "IdAndDelta"))
        ET.SubElement(item, _tag(DISTRIBUTION_NAMESPACE, "Id")).text = identifier
        ET.SubElement(item, _tag(DISTRIBUTION_NAMESPACE, "Delta")).text = "false"


def _tag(namespace: str, local_name: str) -> str:
    return f"{{{namespace}}}{local_name}"


def _parse_xml(payload: bytes) -> ET.Element:
    lowered = payload.lower()
    if b"<!doctype" in lowered or b"<!entity" in lowered:
        raise SynchronizationError("Unsafe XML declaration in synchronization response")
    try:
        return ET.fromstring(payload)
    except ET.ParseError as exc:
        raise SynchronizationError("Invalid XML in synchronization response") from exc


def _required_text(root: ET.Element, local_name: str) -> str:
    for element in root.iter():
        if element.tag.rsplit("}", 1)[-1] == local_name and element.text:
            return element.text.strip()
    raise SynchronizationError(f"Synchronization response omitted {local_name}")


def _revision_identities(root: ET.Element) -> list[tuple[str, str]]:
    identities: list[tuple[str, str]] = []
    for element in root.iter():
        if element.tag.rsplit("}", 1)[-1] != "UpdateIdentity":
            continue
        update_id = None
        revision_number = None
        for child in element:
            name = child.tag.rsplit("}", 1)[-1]
            if name == "UpdateID" and child.text:
                update_id = child.text.strip()
            elif name == "RevisionNumber" and child.text:
                revision_number = child.text.strip()
        if update_id and revision_number:
            identities.append((update_id, revision_number))
    return identities


def extract_synchronization_metadata(response_body: bytes) -> list[SynchronizationMetadata]:
    response_root = _parse_xml(response_body)
    file_urls: dict[str, str] = {}
    for item in response_root.iter():
        if item.tag.rsplit("}", 1)[-1] != "ServerSyncUrlData":
            continue
        digest = _direct_child(item, "FileDigest")
        url = _direct_child(item, "MUUrl")
        if digest is not None and digest.text and url is not None and url.text:
            file_urls[digest.text.strip()] = url.text.strip()
    records: list[SynchronizationMetadata] = []
    for item in response_root.iter():
        if item.tag.rsplit("}", 1)[-1] != "ServerSyncUpdateData":
            continue
        identity = _direct_child(item, "Id")
        if identity is None:
            raise SynchronizationError("ServerSyncUpdateData omitted Id")
        update_id = _required_text(identity, "UpdateID").lower()
        revision_number = int(_required_text(identity, "RevisionNumber"))
        uncompressed = _direct_child(item, "XmlUpdateBlob")
        compressed = _direct_child(item, "XmlUpdateBlobCompressed")
        if uncompressed is not None and list(uncompressed):
            payload = ET.tostring(list(uncompressed)[0], encoding="utf-8")
        elif uncompressed is not None and uncompressed.text and uncompressed.text.strip():
            payload = uncompressed.text.strip().encode("utf-8")
        elif compressed is not None and compressed.text:
            try:
                cabinet = base64.b64decode(compressed.text, validate=True)
            except ValueError as exc:
                raise SynchronizationError("Invalid base64 synchronization cabinet") from exc
            declared_size = _cabinet_declared_uncompressed_size(cabinet)
            try:
                payload = decode_synchronization_cabinet(cabinet)
            except SynchronizationError as exc:
                raise SynchronizationError(
                    f"Update {update_id} revision {revision_number} metadata cabinet "
                    f"({len(cabinet)} compressed bytes; {declared_size} declared "
                    f"uncompressed bytes) was rejected: {exc}"
                ) from exc
        else:
            raise SynchronizationError("ServerSyncUpdateData omitted update metadata")

        metadata_root = _parse_xml(payload)
        metadata_identity = next(
            (
                element
                for element in metadata_root.iter()
                if element.tag.rsplit("}", 1)[-1] == "UpdateIdentity"
            ),
            None,
        )
        if metadata_identity is None:
            raise SynchronizationError("Update metadata omitted UpdateIdentity")
        if metadata_identity.attrib.get("UpdateID", "").lower() != update_id:
            raise SynchronizationError("Update metadata identity did not match response identity")
        if int(metadata_identity.attrib.get("RevisionNumber", "0")) != revision_number:
            raise SynchronizationError("Update metadata revision did not match response revision")

        properties = next(
            (
                element
                for element in metadata_root.iter()
                if element.tag.rsplit("}", 1)[-1] == "Properties"
            ),
            None,
        )
        category_information = next(
            (
                element
                for element in metadata_root.iter()
                if element.tag.rsplit("}", 1)[-1] == "CategoryInformation"
            ),
            None,
        )
        localized = _localized_properties(metadata_root)
        english = next((entry for entry in localized if entry[0].lower() == "en"), None)
        preferred = english or (localized[0] if localized else ("", None, None))
        normalized_xml = ET.tostring(metadata_root, encoding="unicode")
        category_ids = _metadata_category_ids(metadata_root)
        prerequisite_ids = _metadata_relationship_ids(metadata_root, "Prerequisites")
        bundled_update_ids = _metadata_relationship_ids(metadata_root, "BundledUpdates")
        superseded_update_ids = _metadata_relationship_ids(metadata_root, "SupersededUpdates")
        dependency_ids = _metadata_relationship_ids(metadata_root, "Dependencies")
        files: list[SynchronizationFile] = []
        for element in metadata_root.iter():
            if element.tag.rsplit("}", 1)[-1] != "File":
                continue
            encoded_digest = element.attrib.get("Digest")
            if not encoded_digest:
                continue
            try:
                digest_bytes = base64.b64decode(encoded_digest, validate=True)
            except ValueError as exc:
                raise SynchronizationError("Invalid base64 update file digest") from exc
            algorithm = element.attrib.get("DigestAlgorithm", "SHA1").replace("-", "").lower()
            if algorithm != "sha1" or len(digest_bytes) != 20:
                raise SynchronizationError("Only SHA-1 primary update file digests are supported")
            file_name = (
                Path(element.attrib["FileName"]).name if element.attrib.get("FileName") else None
            )
            size_text = element.attrib.get("Size")
            size = int(size_text) if size_text and size_text.isdigit() else None
            sha256_hex = None
            for child in element.iter():
                if child.tag.rsplit("}", 1)[-1] != "AdditionalDigest":
                    continue
                if child.attrib.get("Algorithm", "").replace("-", "").upper() != "SHA256":
                    continue
                encoded = child.attrib.get("Digest") or (child.text or "").strip()
                try:
                    decoded = base64.b64decode(encoded, validate=True)
                except ValueError as exc:
                    raise SynchronizationError("Invalid base64 SHA-256 update file digest") from exc
                if len(decoded) != 32:
                    raise SynchronizationError("Update file SHA-256 digest must be 32 bytes")
                sha256_hex = decoded.hex()
                break
            digest_hex = digest_bytes.hex()
            suffix = Path(file_name or "content.bin").suffix.lower() or ".bin"
            if not re.fullmatch(r"\.[a-z0-9]{1,10}", suffix):
                suffix = ".bin"
            files.append(
                SynchronizationFile(
                    digest_algorithm=algorithm,
                    digest_hex=digest_hex,
                    sha256_hex=sha256_hex,
                    file_name=file_name,
                    source_url=file_urls.get(encoded_digest),
                    expected_bytes=size,
                    staged_name=f"{digest_hex}{suffix}",
                )
            )
        records.append(
            SynchronizationMetadata(
                update_id=update_id,
                revision_number=revision_number,
                update_type=properties.attrib.get("UpdateType") if properties is not None else None,
                category_type=(
                    category_information.attrib.get("CategoryType")
                    if category_information is not None
                    else None
                ),
                title=preferred[1],
                description=preferred[2],
                languages=tuple(sorted({entry[0] for entry in localized if entry[0]})),
                category_ids=category_ids,
                prerequisite_ids=prerequisite_ids,
                bundled_update_ids=bundled_update_ids,
                superseded_update_ids=superseded_update_ids,
                dependency_ids=dependency_ids,
                files=tuple(files),
                creation_date=(
                    properties.attrib.get("CreationDate") if properties is not None else None
                ),
                explicitly_deployable=(
                    properties.attrib.get("ExplicitlyDeployable", "").lower() == "true"
                    if properties is not None and "ExplicitlyDeployable" in properties.attrib
                    else None
                ),
                payload_xml=normalized_xml,
                payload_sha256=hashlib.sha256(payload).hexdigest(),
            )
        )
    return records


def extract_revision_identities(response_body: bytes) -> frozenset[tuple[str, int]]:
    return frozenset(
        (update_id.lower(), int(revision_number))
        for update_id, revision_number in _revision_identities(_parse_xml(response_body))
    )


def decode_synchronization_cabinet(
    cabinet: bytes,
    *,
    max_compressed_bytes: int = MAX_COMPRESSED_METADATA_CABINET_BYTES,
    max_uncompressed_bytes: int = MAX_UNCOMPRESSED_METADATA_BYTES,
) -> bytes:
    if not cabinet.startswith(b"MSCF"):
        raise SynchronizationError("Synchronization metadata is not a Microsoft Cabinet")
    if len(cabinet) > max_compressed_bytes:
        raise SynchronizationError("Synchronization cabinet exceeded compressed-size limit")
    declared_size = _cabinet_declared_uncompressed_size(cabinet)
    if declared_size > max_uncompressed_bytes:
        raise SynchronizationError("Synchronization metadata exceeded uncompressed-size limit")
    with tempfile.TemporaryDirectory(prefix="wsus-sync-cab-") as temporary:
        root = Path(temporary)
        cabinet_path = root / "input.cab"
        output_path = root / "output"
        output_path.mkdir()
        cabinet_path.write_bytes(cabinet)
        if os.name == "nt":
            executable = shutil.which("expand.exe") or shutil.which("expand")
            command = (
                [executable, "-F:*", str(cabinet_path), str(output_path)] if executable else []
            )
        else:
            executable = shutil.which("cabextract")
            command = (
                [executable, "-q", "-d", str(output_path), str(cabinet_path)] if executable else []
            )
        if not command:
            raise SynchronizationError("No supported Microsoft Cabinet extractor is installed")
        completed = subprocess.run(
            command,
            capture_output=True,
            check=False,
            timeout=30,
        )
        if completed.returncode:
            raise SynchronizationError("Microsoft Cabinet metadata extraction failed")
        files = [path for path in output_path.rglob("*") if path.is_file()]
        if len(files) != 1:
            raise SynchronizationError("Synchronization cabinet must contain exactly one file")
        extracted = files[0].resolve()
        try:
            extracted.relative_to(output_path.resolve())
        except ValueError as exc:
            raise SynchronizationError(
                "Synchronization cabinet escaped its extraction directory"
            ) from exc
        if extracted.stat().st_size > max_uncompressed_bytes:
            raise SynchronizationError("Synchronization metadata exceeded uncompressed-size limit")
        if extracted.stat().st_size != declared_size:
            raise SynchronizationError(
                "Synchronization metadata size did not match its cabinet declaration"
            )
        payload = extracted.read_bytes()
    _parse_xml(payload)
    return payload


def _cabinet_declared_uncompressed_size(cabinet: bytes) -> int:
    if len(cabinet) < 36:
        raise SynchronizationError("Synchronization cabinet header is truncated")
    cabinet_size = struct.unpack_from("<I", cabinet, 8)[0]
    file_table_offset = struct.unpack_from("<I", cabinet, 16)[0]
    file_count = struct.unpack_from("<H", cabinet, 28)[0]
    if cabinet_size != len(cabinet):
        raise SynchronizationError("Synchronization cabinet length did not match its header")
    if file_count != 1:
        raise SynchronizationError("Synchronization cabinet must contain exactly one file")
    if file_table_offset < 36 or file_table_offset + 17 > len(cabinet):
        raise SynchronizationError("Synchronization cabinet file table is invalid")
    if cabinet.find(b"\x00", file_table_offset + 16) < 0:
        raise SynchronizationError("Synchronization cabinet file name is unterminated")
    return struct.unpack_from("<I", cabinet, file_table_offset)[0]


def _direct_child(parent: ET.Element, local_name: str) -> ET.Element | None:
    return next(
        (child for child in parent if child.tag.rsplit("}", 1)[-1] == local_name),
        None,
    )


def _localized_properties(root: ET.Element) -> list[tuple[str, str | None, str | None]]:
    entries: list[tuple[str, str | None, str | None]] = []
    for element in root.iter():
        if element.tag.rsplit("}", 1)[-1] != "LocalizedProperties":
            continue
        values: dict[str, str] = {}
        for child in element:
            name = child.tag.rsplit("}", 1)[-1]
            if child.text:
                values[name] = child.text.strip()
        entries.append((values.get("Language", ""), values.get("Title"), values.get("Description")))
    return entries


def _metadata_relationship_ids(root: ET.Element, relation: str) -> tuple[str, ...]:
    identifiers: set[str] = set()
    for relationship in root.iter():
        if relationship.tag.rsplit("}", 1)[-1] != relation:
            continue
        for identity in relationship.iter():
            if identity.tag.rsplit("}", 1)[-1] != "UpdateIdentity":
                continue
            update_id = identity.attrib.get("UpdateID") or next(
                (
                    child.text
                    for child in identity
                    if child.tag.rsplit("}", 1)[-1] == "UpdateID" and child.text
                ),
                None,
            )
            if update_id:
                identifiers.add(update_id.strip().strip("{}").lower())
    return tuple(sorted(identifiers))


def _metadata_category_ids(root: ET.Element) -> tuple[str, ...]:
    identifiers: set[str] = set()
    for clause in root.iter():
        if clause.tag.rsplit("}", 1)[-1] != "AtLeastOne":
            continue
        if clause.attrib.get("IsCategory", "false").casefold() != "true":
            continue
        for identity in clause.iter():
            if identity.tag.rsplit("}", 1)[-1] != "UpdateIdentity":
                continue
            update_id = identity.attrib.get("UpdateID") or next(
                (
                    child.text
                    for child in identity
                    if child.tag.rsplit("}", 1)[-1] == "UpdateID" and child.text
                ),
                None,
            )
            if update_id:
                identifiers.add(update_id.strip().strip("{}").lower())
    return tuple(sorted(identifiers))


@dataclass(frozen=True)
class DisabledSynchronizationProvider:
    name: str = "disabled"

    def status(self) -> dict[str, object]:
        return {
            "provider": self.name,
            "enabled": False,
            "outbound_fetching": False,
            "state": "explicit-probe-and-import-only",
            "protocol": "MS-WSUSSS",
            "offline_import_adapter": "manifest-verified OfflineCatalog and MS-WSUSSS evidence importer",
            "research_document": "docs/WSUS_PROTOCOL_IMPLEMENTATION.md",
            "reason": "Controlled reference and direct Microsoft metadata probes are implemented; unattended scheduling remains disabled by default.",
            "required_evidence": [
                "Incremental-anchor recovery and retry/backoff validation",
                "Operator-approved category and language selection policy",
                "Scheduler locking, cancellation, and production alerting",
            ],
        }

    def synchronize(self) -> None:
        raise RuntimeError(
            "Synchronization is disabled for unattended runs; use the explicit allowlisted probe and importer"
        )
