from __future__ import annotations

import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from xml.etree import ElementTree as ET

import pytest

from wsus_research_server.synchronization import (
    MAX_COMPRESSED_METADATA_CABINET_BYTES,
    MAX_UNCOMPRESSED_METADATA_BYTES,
    ReferenceSynchronizationProbe,
    SynchronizationError,
    _cabinet_declared_uncompressed_size,
    decode_synchronization_cabinet,
    extract_synchronization_metadata,
)

SOAP_PREFIX = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
    "<soap:Body>"
)
SOAP_SUFFIX = "</soap:Body></soap:Envelope>"


def _soap(body: str) -> bytes:
    return (SOAP_PREFIX + body + SOAP_SUFFIX).encode()


RESPONSES = {
    "GetAuthConfig": _soap(
        '<GetAuthConfigResponse xmlns="http://www.microsoft.com/SoftwareDistribution">'
        "<GetAuthConfigResult><AuthInfo><AuthPlugInInfo>"
        "<PlugInID>DssTargeting</PlugInID>"
        "<ServiceUrl>DssAuthWebService/DssAuthWebService.asmx</ServiceUrl>"
        "</AuthPlugInInfo></AuthInfo></GetAuthConfigResult></GetAuthConfigResponse>"
    ),
    "GetAuthorizationCookie": _soap(
        '<GetAuthorizationCookieResponse xmlns="http://www.microsoft.com/SoftwareDistribution/Server/DssAuthWebService">'
        "<GetAuthorizationCookieResult><PlugInId>DssTargeting</PlugInId>"
        "<CookieData>Y29va2ll</CookieData></GetAuthorizationCookieResult>"
        "</GetAuthorizationCookieResponse>"
    ),
    "GetCookie": _soap(
        '<GetCookieResponse xmlns="http://www.microsoft.com/SoftwareDistribution">'
        "<GetCookieResult><Expiration>2030-01-01T00:00:00Z</Expiration>"
        "<EncryptedData>ZW5jcnlwdGVk</EncryptedData></GetCookieResult>"
        "</GetCookieResponse>"
    ),
    "GetConfigData": _soap(
        '<GetConfigDataResponse xmlns="http://www.microsoft.com/SoftwareDistribution">'
        "<GetConfigDataResult><CatalogOnlySync>true</CatalogOnlySync>"
        "<MaxNumberOfUpdatesPerRequest>100</MaxNumberOfUpdatesPerRequest>"
        "<NewConfigAnchor>1,test</NewConfigAnchor></GetConfigDataResult>"
        "</GetConfigDataResponse>"
    ),
    "GetRevisionIdList": _soap(
        '<GetRevisionIdListResponse xmlns="http://www.microsoft.com/SoftwareDistribution">'
        "<GetRevisionIdListResult><Anchor>2,test</Anchor><NewRevisions>"
        "<UpdateIdentity><UpdateID>10000000-0000-0000-0000-000000000001</UpdateID>"
        "<RevisionNumber>1</RevisionNumber></UpdateIdentity>"
        "</NewRevisions></GetRevisionIdListResult></GetRevisionIdListResponse>"
    ),
    "GetUpdateData": _soap(
        '<GetUpdateDataResponse xmlns="http://www.microsoft.com/SoftwareDistribution">'
        "<GetUpdateDataResult><updates><ServerSyncUpdateData><Id>"
        "<UpdateID>10000000-0000-0000-0000-000000000001</UpdateID>"
        "<RevisionNumber>1</RevisionNumber></Id><XmlUpdateBlob>sample</XmlUpdateBlob>"
        "</ServerSyncUpdateData></updates><fileUrls /></GetUpdateDataResult>"
        "</GetUpdateDataResponse>"
    ),
    "GetDeployments": _soap(
        '<GetDeploymentsResponse xmlns="http://www.microsoft.com/SoftwareDistribution">'
        "<GetDeploymentsResult><Anchor>2,test</Anchor><Groups /><Deployments />"
        "</GetDeploymentsResult></GetDeploymentsResponse>"
    ),
}


class _ReferenceHandler(BaseHTTPRequestHandler):
    actions: list[str] = []
    requests: list[bytes] = []
    oversized = False
    response_status = 200

    def do_POST(self) -> None:
        action = self.headers["SOAPAction"].strip('"').rsplit("/", 1)[-1]
        self.__class__.actions.append(action)
        length = int(self.headers["Content-Length"])
        request_body = self.rfile.read(length)
        self.__class__.requests.append(request_body)
        assert b"soap:Envelope" in request_body
        assert action.encode() in request_body
        payload = b"x" * 4096 if self.__class__.oversized else RESPONSES[action]
        self.send_response(self.__class__.response_status)
        self.send_header("Content-Type", "text/xml; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: object) -> None:
        return


@pytest.fixture
def reference_server():
    _ReferenceHandler.actions = []
    _ReferenceHandler.requests = []
    _ReferenceHandler.oversized = False
    _ReferenceHandler.response_status = 200
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ReferenceHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _probe(port: int, **overrides: object) -> ReferenceSynchronizationProbe:
    options: dict[str, object] = {
        "base_url": f"http://127.0.0.1:{port}",
        "account_name": "probe.example.test",
        "account_guid": "10000000-0000-0000-0000-000000000001",
        "allowed_hosts": frozenset({"127.0.0.1"}),
        "allowed_ports": frozenset({port}),
    }
    options.update(overrides)
    return ReferenceSynchronizationProbe(**options)


def test_reference_probe_runs_documented_metadata_sequence(reference_server) -> None:
    probe = _probe(reference_server.server_port)
    exchanges = probe.probe(
        include_revision_ids=True,
        update_data_limit=1,
        include_deployments=True,
    )

    expected = [
        "GetAuthConfig",
        "GetAuthorizationCookie",
        "GetCookie",
        "GetConfigData",
        "GetRevisionIdList",
        "GetUpdateData",
        "GetDeployments",
    ]
    assert [exchange.operation for exchange in exchanges] == expected
    assert _ReferenceHandler.actions == expected
    assert {exchange.status for exchange in exchanges} == {200}
    assert probe.status()["content_synchronization"] is False


def test_reference_probe_skips_exact_durable_update_identity(reference_server) -> None:
    probe = _probe(reference_server.server_port)

    exchanges = probe.probe(
        include_revision_ids=True,
        fetch_all_update_data=True,
        skip_update_identities=frozenset({("10000000-0000-0000-0000-000000000001", 1)}),
    )

    assert [exchange.operation for exchange in exchanges] == [
        "GetAuthConfig",
        "GetAuthorizationCookie",
        "GetCookie",
        "GetConfigData",
        "GetRevisionIdList",
    ]
    assert "GetUpdateData" not in _ReferenceHandler.actions


def test_reference_probe_emits_documented_software_filter(reference_server) -> None:
    category_id = "10000000-0000-0000-0000-000000000010"
    classification_id = "10000000-0000-0000-0000-000000000020"
    probe = _probe(reference_server.server_port)

    probe.probe(
        include_revision_ids=True,
        get_config=False,
        category_ids=(category_id,),
        classification_ids=(classification_id,),
        language_lcids=(1033,),
    )

    request = next(
        body
        for action, body in zip(_ReferenceHandler.actions, _ReferenceHandler.requests)
        if action == "GetRevisionIdList"
    )
    root = ET.fromstring(request)
    values = {
        element.tag.rsplit("}", 1)[-1]: (element.text or "").strip()
        for element in root.iter()
        if element.tag.rsplit("}", 1)[-1] in {"GetConfig", "Get63LanguageOnly"}
    }
    assert values == {"GetConfig": "false", "Get63LanguageOnly": "false"}
    assert category_id.encode() in request
    assert classification_id.encode() in request
    ids = [
        (element.text or "").strip()
        for element in root.iter()
        if element.tag.rsplit("}", 1)[-1] == "Id"
    ]
    deltas = [
        (element.text or "").strip()
        for element in root.iter()
        if element.tag.rsplit("}", 1)[-1] == "Delta"
    ]
    assert "1033" in ids
    assert deltas.count("false") == 3


def test_reference_probe_requires_both_category_and_classification_filters(
    reference_server,
) -> None:
    probe = _probe(reference_server.server_port)

    with pytest.raises(SynchronizationError, match="requires both"):
        probe.probe(
            include_revision_ids=True,
            get_config=False,
            category_ids=("10000000-0000-0000-0000-000000000010",),
        )

    assert _ReferenceHandler.actions == []


def test_reference_probe_rejects_non_allowlisted_host(reference_server) -> None:
    probe = _probe(reference_server.server_port, allowed_hosts=frozenset({"example.test"}))

    with pytest.raises(SynchronizationError, match="not explicitly allowlisted"):
        probe.synchronize()
    assert _ReferenceHandler.actions == []


def test_reference_probe_supports_redacted_http_proxy(reference_server) -> None:
    proxy_url = f"http://proxy-user:proxy-secret@127.0.0.1:{reference_server.server_port}"
    probe = _probe(reference_server.server_port, proxy_url=proxy_url)

    exchanges = probe.synchronize()

    assert exchanges
    assert probe.status()["proxy"] == f"127.0.0.1:{reference_server.server_port}"
    assert "proxy-secret" not in str(probe.status())


def test_reference_probe_rejects_non_http_proxy(reference_server) -> None:
    probe = _probe(reference_server.server_port, proxy_url="socks5://127.0.0.1:1080")

    with pytest.raises(SynchronizationError, match="proxy URL must use HTTP"):
        probe.status()


def test_reference_probe_rejects_oversized_response(reference_server) -> None:
    _ReferenceHandler.oversized = True
    probe = _probe(reference_server.server_port, max_response_bytes=128)

    with pytest.raises(SynchronizationError, match="exceeded 128 bytes"):
        probe.synchronize()


def test_reference_probe_retains_non_success_response_before_raising(reference_server) -> None:
    retained = []
    _ReferenceHandler.response_status = 500
    probe = _probe(reference_server.server_port, exchange_sink=retained.append)

    with pytest.raises(SynchronizationError, match="retained by the evidence sink"):
        probe.synchronize()

    assert len(retained) == 1
    assert retained[0].operation == "GetAuthConfig"
    assert retained[0].status == 500


def test_cabinet_size_is_bounded_from_header_before_extraction() -> None:
    cabinet = bytearray(54)
    cabinet[:4] = b"MSCF"
    struct.pack_into("<I", cabinet, 8, len(cabinet))
    struct.pack_into("<I", cabinet, 16, 36)
    struct.pack_into("<H", cabinet, 26, 1)
    struct.pack_into("<H", cabinet, 28, 1)
    struct.pack_into("<I", cabinet, 36, 70_589_006)
    cabinet[52:] = b"x\x00"

    assert _cabinet_declared_uncompressed_size(bytes(cabinet)) == 70_589_006
    assert MAX_UNCOMPRESSED_METADATA_BYTES >= 136_222_678
    with pytest.raises(SynchronizationError, match="uncompressed-size limit"):
        decode_synchronization_cabinet(
            bytes(cabinet), max_compressed_bytes=100, max_uncompressed_bytes=1024
        )


def test_compressed_metadata_boundary_covers_observed_microsoft_record() -> None:
    assert MAX_COMPRESSED_METADATA_CABINET_BYTES >= 2_115_205
    with pytest.raises(SynchronizationError, match="compressed-size limit"):
        decode_synchronization_cabinet(b"MSCF" + bytes(MAX_COMPRESSED_METADATA_CABINET_BYTES))


def test_authentic_metadata_size_boundary_passes_header_guard_and_overage_fails() -> None:
    def cabinet_with_declared_size(size: int) -> bytes:
        cabinet = bytearray(54)
        cabinet[:4] = b"MSCF"
        struct.pack_into("<I", cabinet, 8, len(cabinet))
        struct.pack_into("<I", cabinet, 16, 36)
        struct.pack_into("<H", cabinet, 26, 1)
        struct.pack_into("<H", cabinet, 28, 1)
        struct.pack_into("<I", cabinet, 36, size)
        cabinet[52:] = b"x\x00"
        return bytes(cabinet)

    with pytest.raises(SynchronizationError, match="did not match its cabinet declaration"):
        decode_synchronization_cabinet(
            cabinet_with_declared_size(136_222_678), max_compressed_bytes=100
        )
    with pytest.raises(SynchronizationError, match="uncompressed-size limit"):
        decode_synchronization_cabinet(
            cabinet_with_declared_size(MAX_UNCOMPRESSED_METADATA_BYTES + 1),
            max_compressed_bytes=100,
        )


def test_uncompressed_synchronization_metadata_is_parsed() -> None:
    payload = _soap(
        '<GetUpdateDataResponse xmlns="http://www.microsoft.com/SoftwareDistribution">'
        "<GetUpdateDataResult><updates><ServerSyncUpdateData><Id>"
        "<UpdateID>10000000-0000-0000-0000-000000000001</UpdateID>"
        "<RevisionNumber>7</RevisionNumber></Id><XmlUpdateBlob>"
        '<upd:Update xmlns:upd="http://schemas.microsoft.com/msus/2002/12/Update" '
        'xmlns:cat="http://schemas.microsoft.com/msus/2002/12/UpdateHandlers/Category">'
        '<upd:UpdateIdentity UpdateID="10000000-0000-0000-0000-000000000001" '
        'RevisionNumber="7" /><upd:Properties UpdateType="Category" />'
        "<upd:LocalizedPropertiesCollection><upd:LocalizedProperties>"
        "<upd:Language>en</upd:Language><upd:Title>Security Updates</upd:Title>"
        "<upd:Description>Security fixes.</upd:Description>"
        "</upd:LocalizedProperties></upd:LocalizedPropertiesCollection>"
        '<upd:HandlerSpecificData><cat:CategoryInformation CategoryType="UpdateClassification" />'
        "</upd:HandlerSpecificData></upd:Update>"
        "</XmlUpdateBlob></ServerSyncUpdateData></updates></GetUpdateDataResult>"
        "</GetUpdateDataResponse>"
    )

    records = extract_synchronization_metadata(payload)

    assert len(records) == 1
    assert records[0].revision_number == 7
    assert records[0].update_type == "Category"
    assert records[0].category_type == "UpdateClassification"
    assert records[0].title == "Security Updates"
    assert records[0].languages == ("en",)


def test_software_metadata_preserves_prerequisites_files_and_microsoft_url() -> None:
    digest = "1WCrF+1RfMWfKA1p4Q3S2OPh6wI="
    payload = _soap(
        '<GetUpdateDataResponse xmlns="http://www.microsoft.com/SoftwareDistribution">'
        "<GetUpdateDataResult><updates><ServerSyncUpdateData><Id>"
        "<UpdateID>10000000-0000-0000-0000-000000000001</UpdateID>"
        "<RevisionNumber>9</RevisionNumber></Id><XmlUpdateBlob>"
        '<upd:Update xmlns:upd="http://schemas.microsoft.com/msus/2002/12/Update">'
        '<upd:UpdateIdentity UpdateID="10000000-0000-0000-0000-000000000001" '
        'RevisionNumber="9" /><upd:Properties UpdateType="Software" '
        'CreationDate="2026-07-16T00:00:00Z" ExplicitlyDeployable="true" />'
        "<upd:LocalizedProperties><upd:Language>en</upd:Language>"
        "<upd:Title>Test software update</upd:Title></upd:LocalizedProperties>"
        '<upd:Relationships><upd:Prerequisites><upd:AtLeastOne IsCategory="true">'
        '<upd:UpdateIdentity UpdateID="20000000-0000-0000-0000-000000000001" />'
        '</upd:AtLeastOne><upd:AtLeastOne><upd:UpdateIdentity UpdateID="'
        '30000000-0000-0000-0000-000000000001" /></upd:AtLeastOne>'
        '</upd:Prerequisites><upd:BundledUpdates><upd:UpdateIdentity UpdateID="'
        '40000000-0000-0000-0000-000000000001" /></upd:BundledUpdates>'
        '<upd:SupersededUpdates><upd:UpdateIdentity UpdateID="'
        '50000000-0000-0000-0000-000000000001" /></upd:SupersededUpdates>'
        '<upd:Dependencies><upd:UpdateIdentity UpdateID="'
        '60000000-0000-0000-0000-000000000001" /></upd:Dependencies>'
        "</upd:Relationships>"
        f'<upd:Files><upd:File Digest="{digest}" DigestAlgorithm="SHA1" '
        'FileName="Q309521_x86.exe" Size="2039400" /></upd:Files>'
        "</upd:Update></XmlUpdateBlob></ServerSyncUpdateData></updates><fileUrls>"
        f"<ServerSyncUrlData><FileDigest>{digest}</FileDigest>"
        "<MUUrl>http://www.download.windowsupdate.com/test.exe</MUUrl>"
        "</ServerSyncUrlData></fileUrls></GetUpdateDataResult></GetUpdateDataResponse>"
    )

    record = extract_synchronization_metadata(payload)[0]

    assert record.update_type == "Software"
    assert record.creation_date == "2026-07-16T00:00:00Z"
    assert record.explicitly_deployable is True
    assert record.category_ids == ("20000000-0000-0000-0000-000000000001",)
    assert record.prerequisite_ids == (
        "20000000-0000-0000-0000-000000000001",
        "30000000-0000-0000-0000-000000000001",
    )
    assert record.bundled_update_ids == ("40000000-0000-0000-0000-000000000001",)
    assert record.superseded_update_ids == ("50000000-0000-0000-0000-000000000001",)
    assert record.dependency_ids == ("60000000-0000-0000-0000-000000000001",)
    assert len(record.files) == 1
    assert record.files[0].digest_hex == "d560ab17ed517cc59f280d69e10dd2d8e3e1eb02"
    assert record.files[0].expected_bytes == 2039400
    assert record.files[0].source_url == "http://www.download.windowsupdate.com/test.exe"


def test_escaped_xml_synchronization_metadata_is_parsed() -> None:
    update = (
        '<upd:Update xmlns:upd="http://schemas.microsoft.com/msus/2002/12/Update">'
        '<upd:UpdateIdentity UpdateID="10000000-0000-0000-0000-000000000001" '
        'RevisionNumber="8" /><upd:Properties UpdateType="Detectoid" />'
        "</upd:Update>"
    )
    escaped = update.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    payload = _soap(
        '<GetUpdateDataResponse xmlns="http://www.microsoft.com/SoftwareDistribution">'
        "<GetUpdateDataResult><updates><ServerSyncUpdateData><Id>"
        "<UpdateID>10000000-0000-0000-0000-000000000001</UpdateID>"
        f"<RevisionNumber>8</RevisionNumber></Id><XmlUpdateBlob>{escaped}</XmlUpdateBlob>"
        "</ServerSyncUpdateData></updates></GetUpdateDataResult></GetUpdateDataResponse>"
    )

    records = extract_synchronization_metadata(payload)

    assert records[0].revision_number == 8
    assert records[0].update_type == "Detectoid"
