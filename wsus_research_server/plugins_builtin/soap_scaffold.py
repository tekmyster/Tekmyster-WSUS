from __future__ import annotations

import base64
import hashlib
import html
import json
import re
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from xml.etree import ElementTree

from ..http_types import RequestContext, Response
from ..offline_catalog import CatalogFile, CatalogRevision, OfflineCatalog

SOAP_ENDPOINTS = {
    "/ClientWebService/client.asmx": "client-web-service",
    "/SimpleAuthWebService/SimpleAuth.asmx": "simple-auth",
    "/ServerSyncWebService/ServerSyncWebService.asmx": "server-sync",
    "/DssAuthWebService/DssAuthWebService.asmx": "downstream-server-auth",
    "/ReportingWebService/ReportingWebService.asmx": "reporting",
}
SOAP_RESPONSE_HEADERS = {"Content-Type": "text/xml; charset=utf-8"}
MAX_SYNC_UPDATE_INFOS = 200


def register(registry) -> None:
    registry.add_plugin("soap_scaffold", "Likely WSUS SOAP endpoint scaffolding with raw capture")
    for path in SOAP_ENDPOINTS:
        registry.add_route("POST", path, handle_soap, "soap_scaffold")


def handle_soap(ctx: RequestContext) -> Response:
    soap_action = ctx.headers.get("SOAPAction") or ctx.headers.get("Soapaction")
    protocol_area = SOAP_ENDPOINTS.get(ctx.path, "unknown-soap")
    if parse_request_xml(ctx.body) is None:
        response_body = soap_fault(
            code="Client.InvalidXml",
            reason="SOAP request XML is malformed or contains a prohibited DTD/entity declaration.",
            soap_action=soap_action,
        )
        log_id = ctx.services.store.record_request(
            ctx.method,
            ctx.path,
            ctx.client_address,
            400,
            protocol_area,
            soap_action,
            "Rejected malformed or unsafe SOAP XML before action processing.",
        )
        ctx.services.store.record_capture(
            log_id,
            ctx.headers,
            ctx.body,
            response_body,
            ctx.services.settings.log_raw_payloads,
            SOAP_RESPONSE_HEADERS,
        )
        return Response(status=400, body=response_body, headers=SOAP_RESPONSE_HEADERS)
    if is_action(soap_action, "ClientWebService/GetConfig"):
        return handle_get_config(ctx, soap_action, protocol_area)
    if is_action(soap_action, "ClientWebService/GetCookie"):
        return handle_get_cookie(ctx, soap_action, protocol_area)
    if is_action(soap_action, "ClientWebService/SyncUpdates"):
        return handle_sync_updates(ctx, soap_action, protocol_area)
    if is_action(soap_action, "ClientWebService/RefreshCache"):
        return handle_refresh_cache(ctx, soap_action, protocol_area)
    if is_action(soap_action, "ClientWebService/GetExtendedUpdateInfo"):
        return handle_get_extended_update_info(ctx, soap_action, protocol_area)
    if is_action(soap_action, "ClientWebService/GetFileLocations"):
        return handle_get_file_locations(ctx, soap_action, protocol_area)
    if is_action(soap_action, "SimpleAuthWebService/GetAuthorizationCookie"):
        return handle_get_authorization_cookie(ctx, soap_action, protocol_area)
    if is_action(soap_action, "ReportEventBatch"):
        return handle_report_event_batch(ctx, soap_action, protocol_area)
    notes = "Captured SOAP request. Action-specific protocol details are unknown/not implemented."
    response_body = soap_fault(
        code="Server.NotImplemented",
        reason="This Tekmyster WSUS server captured the request but does not yet implement this SOAP action.",
        soap_action=soap_action,
    )
    status = 501
    log_id = ctx.services.store.record_request(
        method=ctx.method,
        path=ctx.path,
        client_address=ctx.client_address,
        status=status,
        protocol_area=protocol_area,
        soap_action=soap_action,
        notes=notes,
    )
    ctx.services.store.record_capture(
        request_log_id=log_id,
        headers=ctx.headers,
        body=ctx.body,
        response_body=response_body,
        log_raw_payloads=ctx.services.settings.log_raw_payloads,
        response_headers=SOAP_RESPONSE_HEADERS,
    )
    if protocol_area == "reporting":
        ctx.services.store.add_report(ctx.client_address, soap_action, ctx.text)
    return Response(
        status=status,
        body=response_body,
        headers=SOAP_RESPONSE_HEADERS,
    )


def is_action(soap_action: str | None, suffix: str) -> bool:
    return bool(soap_action and soap_action.strip('"').endswith(suffix))


def handle_get_config(ctx: RequestContext, soap_action: str | None, protocol_area: str) -> Response:
    response_body = get_config_response(ctx)
    log_id = ctx.services.store.record_request(
        method=ctx.method,
        path=ctx.path,
        client_address=ctx.client_address,
        status=200,
        protocol_area=protocol_area,
        soap_action=soap_action,
        notes="Experimental documented GetConfig response based on MS-WUSP; no update metadata compatibility is claimed.",
    )
    ctx.services.store.record_capture(
        request_log_id=log_id,
        headers=ctx.headers,
        body=ctx.body,
        response_body=response_body,
        log_raw_payloads=ctx.services.settings.log_raw_payloads,
        response_headers=SOAP_RESPONSE_HEADERS,
    )
    return Response(status=200, body=response_body, headers=SOAP_RESPONSE_HEADERS)


def handle_get_authorization_cookie(
    ctx: RequestContext, soap_action: str | None, protocol_area: str
) -> Response:
    request_fields = extract_simple_auth_request_fields(ctx.body)
    ctx.services.store.add_client_identifier_by_address(
        ctx.client_address,
        "wua-client-id",
        request_fields.get("clientId", ""),
        "GetAuthorizationCookie",
        "client-reported",
    )
    targeting = ctx.services.store.apply_client_side_targeting(
        ctx.client_address, request_fields.get("targetGroupName", "")
    )
    ctx.services.store.add_client_identifier_by_address(
        ctx.client_address,
        "dns-name",
        request_fields.get("dnsName", ""),
        "GetAuthorizationCookie",
        "client-reported",
    )
    response_body = get_authorization_cookie_response(request_fields)
    notes = (
        "Experimental GetAuthorizationCookie response based on MS-WUSP AuthorizationCookie shape; "
        "CookieData is prototype-owned opaque data and not a Microsoft-origin token. "
        f"Client-side targeting groups: {', '.join(targeting['groups']) or 'Unassigned Computers'}."
    )
    log_id = ctx.services.store.record_request(
        method=ctx.method,
        path=ctx.path,
        client_address=ctx.client_address,
        status=200,
        protocol_area=protocol_area,
        soap_action=soap_action,
        notes=notes,
    )
    ctx.services.store.record_capture(
        request_log_id=log_id,
        headers=ctx.headers,
        body=ctx.body,
        response_body=response_body,
        log_raw_payloads=ctx.services.settings.log_raw_payloads,
        response_headers=SOAP_RESPONSE_HEADERS,
    )
    return Response(status=200, body=response_body, headers=SOAP_RESPONSE_HEADERS)


def handle_get_cookie(ctx: RequestContext, soap_action: str | None, protocol_area: str) -> Response:
    request_fields = extract_request_fields(
        ctx.body, {"protocolVersion", "lastChange", "currentTime"}
    )
    response_body = get_cookie_response(request_fields)
    notes = (
        "Experimental GetCookie response based on MS-WUSP Cookie shape; "
        "EncryptedData is prototype-owned opaque data and not a Microsoft-origin token."
    )
    log_id = ctx.services.store.record_request(
        method=ctx.method,
        path=ctx.path,
        client_address=ctx.client_address,
        status=200,
        protocol_area=protocol_area,
        soap_action=soap_action,
        notes=notes,
    )
    ctx.services.store.record_capture(
        request_log_id=log_id,
        headers=ctx.headers,
        body=ctx.body,
        response_body=response_body,
        log_raw_payloads=ctx.services.settings.log_raw_payloads,
        response_headers=SOAP_RESPONSE_HEADERS,
    )
    return Response(status=200, body=response_body, headers=SOAP_RESPONSE_HEADERS)


def handle_sync_updates(
    ctx: RequestContext, soap_action: str | None, protocol_area: str
) -> Response:
    response_body, delivered_count = sync_updates_response(ctx)
    if delivered_count:
        notes = (
            f"Experimental SyncUpdates returned {delivered_count} revisions from a configured offline fixture. "
            "Core metadata is fixture-sourced; deployment fields are prototype-owned research configuration."
        )
    else:
        notes = (
            "Experimental SyncUpdates empty-metadata response based on MS-WUSP SyncInfo shape; "
            "no update metadata, deployment, applicability, download, or install success is claimed."
        )
    log_id = ctx.services.store.record_request(
        method=ctx.method,
        path=ctx.path,
        client_address=ctx.client_address,
        status=200,
        protocol_area=protocol_area,
        soap_action=soap_action,
        notes=notes,
    )
    ctx.services.store.record_capture(
        request_log_id=log_id,
        headers=ctx.headers,
        body=ctx.body,
        response_body=response_body,
        log_raw_payloads=ctx.services.settings.log_raw_payloads,
        response_headers=SOAP_RESPONSE_HEADERS,
    )
    return Response(status=200, body=response_body, headers=SOAP_RESPONSE_HEADERS)


def handle_refresh_cache(
    ctx: RequestContext, soap_action: str | None, protocol_area: str
) -> Response:
    response_body, matched_count = refresh_cache_response(ctx)
    notes = f"RefreshCache resolved {matched_count} fixture identity mappings."
    return record_soap_response(ctx, soap_action, protocol_area, response_body, notes)


def handle_get_extended_update_info(
    ctx: RequestContext, soap_action: str | None, protocol_area: str
) -> Response:
    response_body, fragment_count = get_extended_update_info_response(ctx)
    notes = (
        f"GetExtendedUpdateInfo returned {fragment_count} fixture fragments; "
        "no download or installation result is claimed."
    )
    return record_soap_response(ctx, soap_action, protocol_area, response_body, notes)


def handle_get_file_locations(
    ctx: RequestContext, soap_action: str | None, protocol_area: str
) -> Response:
    response_body, location_count = get_file_locations_response(ctx)
    notes = (
        f"GetFileLocations returned {location_count} explicitly staged local content locations; "
        "unstaged fixture files were omitted."
    )
    return record_soap_response(ctx, soap_action, protocol_area, response_body, notes)


def record_soap_response(
    ctx: RequestContext,
    soap_action: str | None,
    protocol_area: str,
    response_body: bytes,
    notes: str,
) -> Response:
    log_id = ctx.services.store.record_request(
        method=ctx.method,
        path=ctx.path,
        client_address=ctx.client_address,
        status=200,
        protocol_area=protocol_area,
        soap_action=soap_action,
        notes=notes,
    )
    ctx.services.store.record_capture(
        request_log_id=log_id,
        headers=ctx.headers,
        body=ctx.body,
        response_body=response_body,
        log_raw_payloads=ctx.services.settings.log_raw_payloads,
        response_headers=SOAP_RESPONSE_HEADERS,
    )
    return Response(status=200, body=response_body, headers=SOAP_RESPONSE_HEADERS)


def handle_report_event_batch(
    ctx: RequestContext, soap_action: str | None, protocol_area: str
) -> Response:
    response_body = report_event_batch_response()
    report_fields = extract_request_fields(ctx.body, {"ComputerID"})
    parsed_report = extract_reporting_evidence(ctx.body)
    ctx.services.store.add_client_identifier_by_address(
        ctx.client_address,
        "reporting-computer-id",
        report_fields.get("ComputerID", ""),
        "ReportEventBatch",
        "client-reported",
    )
    inventory_value = parsed_report.get("inventory", {})
    inventory = inventory_value if isinstance(inventory_value, dict) else {}
    os_build = inventory.get("os_build")
    architecture = inventory.get("processor_architecture")
    ctx.services.store.update_client_inventory_by_address(
        ctx.client_address,
        os_build=os_build if isinstance(os_build, str) else None,
        architecture=architecture if isinstance(architecture, str) else None,
        reboot_required=True if parsed_report.get("reboot_required_success") else None,
    )
    observations_value = parsed_report.get("client_update_states", [])
    observations = observations_value if isinstance(observations_value, list) else []
    recorded_states = ctx.services.store.record_client_reported_update_states(
        ctx.client_address,
        [item for item in observations if isinstance(item, dict)],
    )
    notes = (
        "Captured and acknowledged ReportEventBatch; "
        f"translated {recorded_states} recognized update status report(s) into compliance."
    )
    log_id = ctx.services.store.record_request(
        method=ctx.method,
        path=ctx.path,
        client_address=ctx.client_address,
        status=200,
        protocol_area=protocol_area,
        soap_action=soap_action,
        notes=notes,
    )
    ctx.services.store.record_capture(
        request_log_id=log_id,
        headers=ctx.headers,
        body=ctx.body,
        response_body=response_body,
        log_raw_payloads=ctx.services.settings.log_raw_payloads,
        response_headers=SOAP_RESPONSE_HEADERS,
    )
    ctx.services.store.add_report(ctx.client_address, soap_action, ctx.text, parsed=parsed_report)
    return Response(status=200, body=response_body, headers=SOAP_RESPONSE_HEADERS)


def get_config_response(ctx: RequestContext) -> bytes:
    host = html.escape(ctx.headers.get("Host", "localhost"))
    simple_auth_url = f"https://{host}/SimpleAuthWebService/SimpleAuth.asmx"
    last_change = (
        datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    )
    body = f"""<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
  <s:Body>
    <GetConfigResponse xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService">
      <GetConfigResult>
        <LastChange>{last_change}</LastChange>
        <IsRegistrationRequired>false</IsRegistrationRequired>
        <AuthInfo>
          <AuthPlugInInfo>
            <PlugInID>SimpleTargeting</PlugInID>
            <ServiceUrl>{simple_auth_url}</ServiceUrl>
          </AuthPlugInInfo>
        </AuthInfo>
        <AllowedEventIds />
        <Properties>
          <ConfigurationProperty>
            <Name>MaxExtendedUpdatesPerRequest</Name>
            <Value>100</Value>
          </ConfigurationProperty>
          <ConfigurationProperty>
            <Name>ProtocolVersion</Name>
            <Value>3.2</Value>
          </ConfigurationProperty>
          <ConfigurationProperty>
            <Name>IsInventoryRequired</Name>
            <Value>0</Value>
          </ConfigurationProperty>
          <ConfigurationProperty>
            <Name>ClientReportingLevel</Name>
            <Value>2</Value>
          </ConfigurationProperty>
        </Properties>
      </GetConfigResult>
    </GetConfigResponse>
  </s:Body>
</s:Envelope>
"""
    return body.encode("utf-8")


def extract_simple_auth_request_fields(body: bytes) -> dict[str, str]:
    return extract_request_fields(body, {"clientId", "targetGroupName", "dnsName"})


def extract_request_fields(body: bytes, names: set[str]) -> dict[str, str]:
    fields: dict[str, str] = {}
    root = parse_request_xml(body)
    if root is None:
        return fields
    for element in root.iter():
        name = element.tag.rsplit("}", 1)[-1]
        if name in names and element.text is not None:
            fields[name] = element.text
    return fields


def parse_request_xml(body: bytes) -> ElementTree.Element | None:
    upper = body.upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        return None
    try:
        return ElementTree.fromstring(body)
    except ElementTree.ParseError:
        return None


def extract_reporting_evidence(body: bytes) -> dict[str, object]:
    root = parse_request_xml(body)
    if root is None:
        return {"inventory": {}, "events": [], "warnings": ["report XML was not parsed"]}

    def first_text(element: ElementTree.Element, name: str) -> str | None:
        for child in element.iter():
            if child.tag.rsplit("}", 1)[-1] == name and child.text:
                return child.text.strip()
        return None

    inventory: dict[str, object] = {}
    os_version = next(
        (item for item in root.iter() if item.tag.rsplit("}", 1)[-1] == "OSVersion"),
        None,
    )
    if os_version is not None:
        components = {
            name: first_text(os_version, name)
            for name in (
                "Major",
                "Minor",
                "Build",
                "Revision",
                "ServicePackMajor",
                "ServicePackMinor",
            )
        }
        inventory["os_version"] = components
        inventory["os_build"] = components.get("Build")
    for xml_name, result_name in (
        ("ProcessorArchitecture", "processor_architecture"),
        ("ComputerBrand", "computer_brand"),
        ("ComputerModel", "computer_model"),
        ("BiosRevision", "bios_revision"),
        ("OSLocaleID", "os_locale_id"),
    ):
        value = first_text(root, xml_name)
        if value:
            inventory[result_name] = value

    events: list[dict[str, object]] = []
    observations: dict[str, dict[str, object]] = {}
    reboot_required_success = False
    failed_install_events = {182, 187, 192, 195, 198, 200, 203, 204}
    successful_install_events = {183, 190, 197}
    reboot_install_events = {184, 191, 199, 201}

    def remember_state(
        update_id: str | None,
        state: str,
        event_id: int | None,
        observed_at: str | None,
        evidence: str,
    ) -> None:
        if not update_id or update_id == "00000000-0000-0000-0000-000000000000":
            return
        observations[update_id] = {
            "update_id": update_id,
            "state": state,
            "event_id": event_id,
            "observed_at": observed_at,
            "evidence": evidence,
        }

    status_tag_states = {
        "U": "needed",
        "V": "installed",
        "W": "pending_reboot",
        "g": "failed",
        "h": "pending_install",
    }
    for event in root.iter():
        if event.tag.rsplit("}", 1)[-1] != "ReportingEvent":
            continue
        update_ids = [
            (item.text or "").strip().strip("{}").lower()
            for item in event.iter()
            if item.tag.rsplit("}", 1)[-1] == "UpdateID" and item.text
        ]
        update_id = next(
            (
                item
                for item in reversed(update_ids)
                if item != "00000000-0000-0000-0000-000000000000"
            ),
            update_ids[-1] if update_ids else None,
        )
        event_id_text = first_text(event, "EventID")
        try:
            event_id = int(event_id_text) if event_id_text is not None else None
        except ValueError:
            event_id = None
        hresult_text = first_text(event, "Win32HResult")
        try:
            hresult = int(hresult_text) if hresult_text is not None else None
        except ValueError:
            hresult = None
        if hresult == 0x00240005:
            reboot_required_success = True
        observed_at = first_text(event, "TimeAtTarget")
        inferred_state: str | None = None
        if event_id == 161:
            inferred_state = "failed"
        elif event_id in {162, 164}:
            inferred_state = "pending_install"
        elif event_id in failed_install_events:
            inferred_state = "failed"
        elif event_id in successful_install_events:
            inferred_state = "installed"
        elif event_id in reboot_install_events or hresult == 0x00240005:
            inferred_state = "pending_reboot"
            reboot_required_success = True
        elif event_id == 222:
            inferred_state = "needed"
        if inferred_state:
            remember_state(
                update_id,
                inferred_state,
                event_id,
                observed_at,
                f"ReportEventBatch EventID {event_id}",
            )

        # Status events 153 and 156 carry compact update lists in MiscData.
        # Microsoft identifies these with U/V/W/g/h prefixes for needed,
        # installed, installed-pending-restart, failed, and downloaded updates.
        if event_id in {153, 156}:
            for item in event.iter():
                if item.tag.rsplit("}", 1)[-1] not in {"MiscData", "string"} or not item.text:
                    continue
                value = item.text.strip()
                match = re.match(r"^([UVWgh])\s*[=:]\s*(.*)$", value)
                if not match:
                    continue
                state = status_tag_states[match.group(1)]
                for guid in re.findall(
                    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
                    match.group(2),
                ):
                    remember_state(
                        guid.lower(),
                        state,
                        event_id,
                        observed_at,
                        f"ReportEventBatch EventID {event_id} MiscData {match.group(1)}",
                    )
        events.append(
            {
                "event_id": event_id_text,
                "update_id": update_id,
                "revision_number": first_text(event, "RevisionNumber"),
                "win32_hresult": hresult,
                "time_at_target": observed_at,
                "interpretation": (
                    f"client-reported {inferred_state}"
                    if inferred_state
                    else "recognized event; no per-update state inferred"
                ),
            }
        )
    return {
        "inventory": inventory,
        "events": events,
        "client_update_states": list(observations.values()),
        "reboot_required_success": reboot_required_success,
        "warnings": [],
    }


def extract_bool(root: ElementTree.Element | None, name: str) -> bool:
    if root is None:
        return False
    for element in root.iter():
        if element.tag.rsplit("}", 1)[-1] == name:
            return (element.text or "").strip().lower() == "true"
    return False


def extract_int_values(root: ElementTree.Element | None, container_name: str) -> list[int]:
    values: list[int] = []
    if root is None:
        return values
    for container in root.iter():
        if container.tag.rsplit("}", 1)[-1] != container_name:
            continue
        for element in container.iter():
            if element.tag.rsplit("}", 1)[-1] != "int" or not element.text:
                continue
            try:
                value = int(element.text)
            except ValueError:
                continue
            if value > 0:
                values.append(value)
    return values


def extract_text_values(
    root: ElementTree.Element | None, container_name: str, item_name: str
) -> list[str]:
    values: list[str] = []
    if root is None:
        return values
    for container in root.iter():
        if container.tag.rsplit("}", 1)[-1] != container_name:
            continue
        for element in container.iter():
            if element.tag.rsplit("}", 1)[-1] == item_name and element.text:
                values.append(element.text.strip())
    return values


def extract_update_identities(root: ElementTree.Element | None) -> list[tuple[str, int]]:
    identities: list[tuple[str, int]] = []
    if root is None:
        return identities
    for identity in root.iter():
        if identity.tag.rsplit("}", 1)[-1] != "UpdateIdentity":
            continue
        update_id = None
        revision_number = None
        for child in identity:
            name = child.tag.rsplit("}", 1)[-1]
            if name == "UpdateID":
                update_id = (child.text or "").strip()
            elif name == "RevisionNumber":
                try:
                    revision_number = int(child.text or "")
                except ValueError:
                    revision_number = None
        if update_id and revision_number and revision_number > 0:
            identities.append((update_id, revision_number))
    return identities


def extract_cookie_payload(root: ElementTree.Element | None) -> dict[str, object]:
    if root is None:
        return {}
    encoded = None
    for cookie in root.iter():
        if cookie.tag.rsplit("}", 1)[-1] != "cookie":
            continue
        for element in cookie.iter():
            if element.tag.rsplit("}", 1)[-1] == "EncryptedData" and element.text:
                encoded = element.text.strip()
                break
        if encoded:
            break
    if not encoded or len(encoded) > 128 * 1024:
        return {}
    try:
        decoded = base64.b64decode(encoded, validate=True)
        payload = json.loads(decoded)
    except (ValueError, json.JSONDecodeError):
        return {}
    if not isinstance(payload, dict) or payload.get("issuer") != "wsus-research-server":
        return {}
    return payload


def get_authorization_cookie_response(request_fields: dict[str, str]) -> bytes:
    issued_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    cookie_payload = {
        "clientId": request_fields.get("clientId", ""),
        "dnsName": request_fields.get("dnsName", ""),
        "issuedAt": issued_at,
        "issuer": "wsus-research-server",
        "targetGroupName": request_fields.get("targetGroupName", ""),
        "warning": "experimental-prototype-cookie",
    }
    cookie_data = base64.b64encode(
        json.dumps(cookie_payload, sort_keys=True).encode("utf-8")
    ).decode("ascii")
    body = f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"
  xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
  xmlns:xsd="http://www.w3.org/2001/XMLSchema">
  <soap:Body>
    <GetAuthorizationCookieResponse xmlns="http://www.microsoft.com/SoftwareDistribution/Server/SimpleAuthWebService">
      <GetAuthorizationCookieResult>
        <PlugInId>SimpleTargeting</PlugInId>
        <CookieData>{html.escape(cookie_data)}</CookieData>
      </GetAuthorizationCookieResult>
    </GetAuthorizationCookieResponse>
  </soap:Body>
</soap:Envelope>
"""
    return body.encode("utf-8")


def get_cookie_response(request_fields: dict[str, str]) -> bytes:
    issued_at = datetime.now(timezone.utc).replace(microsecond=0)
    expiration = issued_at.replace(hour=issued_at.hour).timestamp() + 3600
    expiration_text = (
        datetime.fromtimestamp(expiration, timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    cookie_payload = {
        "currentTime": request_fields.get("currentTime", ""),
        "expiration": expiration_text,
        "issuedAt": issued_at.isoformat().replace("+00:00", "Z"),
        "issuer": "wsus-research-server",
        "lastChange": request_fields.get("lastChange", ""),
        "protocolVersion": request_fields.get("protocolVersion", ""),
        "warning": "experimental-prototype-cookie",
    }
    encrypted_data = base64.b64encode(
        json.dumps(cookie_payload, sort_keys=True).encode("utf-8")
    ).decode("ascii")
    body = f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"
  xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
  xmlns:xsd="http://www.w3.org/2001/XMLSchema">
  <soap:Body>
    <GetCookieResponse xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService">
      <GetCookieResult>
        <Expiration>{expiration_text}</Expiration>
        <EncryptedData>{html.escape(encrypted_data)}</EncryptedData>
      </GetCookieResult>
    </GetCookieResponse>
  </soap:Body>
</soap:Envelope>
"""
    return body.encode("utf-8")


def sync_updates_response(ctx: RequestContext) -> tuple[bytes, int]:
    root = parse_request_xml(ctx.body)
    skip_software_sync = extract_bool(root, "SkipSoftwareSync")
    incoming_cookie = extract_cookie_payload(root)
    catalog = ctx.services.catalog
    revisions: list[CatalogRevision] = []
    changed_revisions: list[CatalogRevision] = []
    out_of_scope_revisions: list[int] = []
    truncated = False
    cookie_fields: dict[str, object] = {"operation": "SyncUpdates"}
    approval_decisions: dict[str, dict[str, Any]] = {}

    if catalog is not None:
        approval_decisions = ctx.services.store.effective_approval_decisions(ctx.client_address)
        approval_states = {
            update_id: str(decision["state"]) for update_id, decision in approval_decisions.items()
        }
        effective_revisions = _needed_revisions(catalog, approval_states)
        approval_digest = hashlib.sha256(
            json.dumps(approval_states, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:16]
        effective_catalog_id = f"{catalog.catalog_id}:{approval_digest}"
        cookie_fields["catalog_id"] = effective_catalog_id
        already_delivered = (
            incoming_cookie.get("catalog_id") == effective_catalog_id
            and incoming_cookie.get("catalog_delivered") is True
        )
        if not skip_software_sync and not already_delivered:
            cached_ids = set(extract_int_values(root, "InstalledNonLeafUpdateIDs"))
            cached_ids.update(extract_int_values(root, "OtherCachedUpdateIDs"))
            needed_ids = {item.revision_id for item in effective_revisions}
            out_of_scope_revisions = sorted(cached_ids - needed_ids)
            pending_revisions = [
                item for item in effective_revisions if item.revision_id not in cached_ids
            ]
            pending_changes = [
                item for item in effective_revisions if item.revision_id in cached_ids
            ]
            revisions = pending_revisions[:MAX_SYNC_UPDATE_INFOS]
            remaining = MAX_SYNC_UPDATE_INFOS - len(revisions)
            changed_revisions = pending_changes[:remaining]
            truncated = len(pending_revisions) + len(pending_changes) > MAX_SYNC_UPDATE_INFOS
            cookie_fields["catalog_delivered"] = not truncated
            cookie_fields["catalog_revision_count"] = len(revisions)
            cookie_fields["catalog_changed_count"] = len(changed_revisions)
            cookie_fields["catalog_pending_count"] = max(
                0,
                len(pending_revisions)
                + len(pending_changes)
                - len(revisions)
                - len(changed_revisions),
            )

    return (
        build_sync_updates_response(
            revisions,
            cookie_fields,
            changed_revisions,
            out_of_scope_revisions,
            deployment_deadlines={
                update_id: str(decision["deadline_at"])
                for update_id, decision in approval_decisions.items()
                if decision.get("deadline_at")
            },
            truncated=truncated,
        ),
        len(revisions) + len(changed_revisions),
    )


def sync_updates_empty_response() -> bytes:
    return build_sync_updates_response([], {"operation": "SyncUpdates"})


def build_sync_updates_response(
    revisions: list[CatalogRevision],
    cookie_fields: dict[str, object],
    changed_revisions: list[CatalogRevision] | None = None,
    out_of_scope_revisions: list[int] | None = None,
    *,
    deployment_deadlines: dict[str, str] | None = None,
    truncated: bool = False,
) -> bytes:
    expiration_text, encrypted_data = make_cookie_data(cookie_fields)
    deadlines = deployment_deadlines or {}
    updates = "".join(
        update_info_xml(revision, deadline=deadlines.get(revision.update_id.lower()))
        for revision in revisions
    )
    changed_updates = "".join(
        update_info_xml(
            revision,
            include_xml=False,
            deadline=deadlines.get(revision.update_id.lower()),
        )
        for revision in (changed_revisions or [])
    )
    out_of_scope = "".join(
        f"<int>{revision_id}</int>" for revision_id in (out_of_scope_revisions or [])
    )
    body = f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"
  xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
  xmlns:xsd="http://www.w3.org/2001/XMLSchema">
  <soap:Body>
    <SyncUpdatesResponse xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService">
      <SyncUpdatesResult>
        <NewUpdates>{updates}</NewUpdates>
        <OutOfScopeRevisionIDs>{out_of_scope}</OutOfScopeRevisionIDs>
        <ChangedUpdates>{changed_updates}</ChangedUpdates>
        <Truncated>{str(truncated).lower()}</Truncated>
        <NewCookie>
          <Expiration>{expiration_text}</Expiration>
          <EncryptedData>{html.escape(encrypted_data)}</EncryptedData>
        </NewCookie>
      </SyncUpdatesResult>
    </SyncUpdatesResponse>
  </soap:Body>
</soap:Envelope>
"""
    return body.encode("utf-8")


def update_info_xml(
    revision: CatalogRevision, include_xml: bool = True, deadline: str | None = None
) -> str:
    assigned = str(revision.is_assigned).lower()
    is_leaf = str(revision.is_leaf).lower()
    core_xml = f"<Xml>{html.escape(revision.core_xml, quote=False)}</Xml>" if include_xml else ""
    deployment_id = 1_000_000 + revision.revision_id
    deadline_xml = f"<Deadline>{html.escape(deadline)}</Deadline>" if deadline else ""
    return f"""
          <UpdateInfo>
            <ID>{revision.revision_id}</ID>
            <Deployment>
              <ID>{deployment_id}</ID>
              <Action>{revision.action}</Action>
              {deadline_xml}
              <IsAssigned>{assigned}</IsAssigned>
              <LastChangeTime>{html.escape(revision.last_change_time)}</LastChangeTime>
              <AutoSelect>0</AutoSelect>
              <AutoDownload>0</AutoDownload>
              <SupersedenceBehavior>0</SupersedenceBehavior>
              <FlagBitmask>0</FlagBitmask>
            </Deployment>
            <IsLeaf>{is_leaf}</IsLeaf>
            {core_xml}
          </UpdateInfo>"""


def refresh_cache_response(ctx: RequestContext) -> tuple[bytes, int]:
    root = parse_request_xml(ctx.body)
    results: list[str] = []
    catalog = ctx.services.catalog
    approval_decisions = ctx.services.store.effective_approval_decisions(ctx.client_address)
    approval_states = {
        update_id: str(decision["state"]) for update_id, decision in approval_decisions.items()
    }
    if catalog is not None:
        for update_id, revision_number in extract_update_identities(root):
            revision = catalog.match_identity(update_id, revision_number)
            if revision is None:
                continue
            revision = _with_effective_approval(
                revision, approval_states.get(revision.update_id.lower())
            )
            results.append(
                f"""
          <RefreshCacheResult>
            <RevisionID>{revision.revision_id}</RevisionID>
            <GlobalID>
              <UpdateID>{revision.update_id}</UpdateID>
              <RevisionNumber>{revision.revision_number}</RevisionNumber>
            </GlobalID>
            <IsLeaf>{str(revision.is_leaf).lower()}</IsLeaf>
            {deployment_xml(revision, approval_decisions.get(revision.update_id.lower(), {}).get("deadline_at"))}
          </RefreshCacheResult>"""
            )
    body = f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <RefreshCacheResponse xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService">
      <RefreshCacheResult>{"".join(results)}</RefreshCacheResult>
    </RefreshCacheResponse>
  </soap:Body>
</soap:Envelope>
"""
    return body.encode("utf-8"), len(results)


def _with_effective_approval(revision: CatalogRevision, state: str | None) -> CatalogRevision:
    if state == "approved":
        return replace(revision, action="Install", is_assigned=True)
    if state == "uninstall":
        return replace(revision, action="Uninstall", is_assigned=True)
    if state == "declined":
        return replace(revision, action="Block", is_assigned=False)
    if state == "not-approved":
        return replace(revision, action="Evaluate", is_assigned=False)
    if revision.action in {"Bundle", "Category"}:
        return replace(revision, is_assigned=False)
    return replace(revision, action="Evaluate", is_assigned=False)


def _needed_revisions(
    catalog: OfflineCatalog, approval_states: dict[str, str]
) -> list[CatalogRevision]:
    needed: dict[str, CatalogRevision] = {}
    pending = [
        item
        for item in catalog.revisions
        if approval_states.get(item.update_id.lower()) != "declined" and item.action != "Block"
    ]
    while pending:
        revision = pending.pop()
        update_id = revision.update_id.lower()
        if update_id in needed:
            continue
        state = approval_states.get(update_id)
        if state in {"declined", "not-approved"}:
            continue
        needed[update_id] = _with_effective_approval(revision, state)
        for dependency_id in revision.dependency_update_ids:
            dependency = catalog.by_update_id.get(dependency_id.lower())
            if dependency is not None and dependency.update_id.lower() not in needed:
                pending.append(dependency)
    return sorted(needed.values(), key=lambda item: item.revision_id)


def get_extended_update_info_response(ctx: RequestContext) -> tuple[bytes, int]:
    root = parse_request_xml(ctx.body)
    requested_ids = extract_int_values(root, "revisionIDs")[:1000]
    info_types = set(extract_text_values(root, "infoTypes", "XmlUpdateFragmentType"))
    locales = extract_text_values(root, "locales", "string") or ["en"]
    updates: list[str] = []
    locations: dict[str, str] = {}
    out_of_scope: list[int] = []
    catalog = ctx.services.catalog

    for revision_id in requested_ids:
        revision = catalog.by_revision_id.get(revision_id) if catalog is not None else None
        if revision is None:
            out_of_scope.append(revision_id)
            continue
        fragments: list[str] = []
        if not info_types or "Extended" in info_types:
            if revision.extended_xml:
                fragments.append(revision.extended_xml)
        if "Core" in info_types:
            fragments.append(revision.core_xml)
        if not info_types or "LocalizedProperties" in info_types:
            fragments.extend(revision.localized_for(locales))
        for fragment in fragments:
            updates.append(
                f"<Update><ID>{revision.revision_id}</ID>"
                f"<Xml>{html.escape(fragment, quote=False)}</Xml></Update>"
            )
        for item in revision.files:
            location = local_content_url(ctx, item)
            if location:
                locations[item.digest] = location

    update_xml = "".join(updates)
    location_xml = "".join(
        f"<FileLocation><FileDigest>{html.escape(digest)}</FileDigest>"
        f"<Url>{html.escape(url)}</Url></FileLocation>"
        for digest, url in locations.items()
    )
    out_of_scope_xml = "".join(f"<int>{value}</int>" for value in out_of_scope)
    body = f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <GetExtendedUpdateInfoResponse xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService">
      <GetExtendedUpdateInfoResult>
        <Updates>{update_xml}</Updates>
        <FileLocations>{location_xml}</FileLocations>
        <OutOfScopeRevisionIDs>{out_of_scope_xml}</OutOfScopeRevisionIDs>
      </GetExtendedUpdateInfoResult>
    </GetExtendedUpdateInfoResponse>
  </soap:Body>
</soap:Envelope>
"""
    return body.encode("utf-8"), len(updates)


def get_file_locations_response(ctx: RequestContext) -> tuple[bytes, int]:
    root = parse_request_xml(ctx.body)
    requested = extract_text_values(root, "fileDigests", "base64Binary")[:1000]
    locations: list[str] = []
    catalog = ctx.services.catalog
    if catalog is not None:
        for digest in requested:
            item = catalog.files_by_digest.get(digest)
            location = local_content_url(ctx, item) if item is not None else None
            if location:
                locations.append(
                    f"<FileLocation><FileDigest>{html.escape(digest)}</FileDigest>"
                    f"<Url>{html.escape(location)}</Url></FileLocation>"
                )
    cookie_fields: dict[str, object] = {"operation": "GetFileLocations"}
    if catalog is not None:
        cookie_fields["catalog_id"] = catalog.catalog_id
    expiration_text, encrypted_data = make_cookie_data(cookie_fields)
    body = f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <GetFileLocationsResponse xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService">
      <GetFileLocationsResult>
        <FileLocations>{"".join(locations)}</FileLocations>
        <NewCookie>
          <Expiration>{expiration_text}</Expiration>
          <EncryptedData>{html.escape(encrypted_data)}</EncryptedData>
        </NewCookie>
      </GetFileLocationsResult>
    </GetFileLocationsResponse>
  </soap:Body>
</soap:Envelope>
"""
    return body.encode("utf-8"), len(locations)


def deployment_xml(revision: CatalogRevision, deadline: str | None = None) -> str:
    deadline_xml = f"<Deadline>{html.escape(deadline)}</Deadline>" if deadline else ""
    return f"""<Deployment>
              <ID>{1_000_000 + revision.revision_id}</ID>
              <Action>{revision.action}</Action>
              {deadline_xml}
              <IsAssigned>{str(revision.is_assigned).lower()}</IsAssigned>
              <LastChangeTime>{html.escape(revision.last_change_time)}</LastChangeTime>
            </Deployment>"""


def local_content_url(ctx: RequestContext, item: CatalogFile) -> str | None:
    options = ctx.services.store.get_sync_options()
    mode = str(options.get("content_store", {}).get("mode", "microsoft_update"))
    if mode == "microsoft_update":
        if not _safe_microsoft_content_url(item.source_url):
            return None
        if not ctx.services.store.is_content_delivery_authorized(
            item.staged_name, ctx.client_address
        ):
            return None
        return item.source_url
    target = Path(ctx.services.settings.content_dir) / item.staged_name
    if mode == "local" and not target.is_file():
        return None
    authorized = (
        ctx.services.store.is_content_file_authorized(item.staged_name, ctx.client_address)
        if mode == "local"
        else mode == "on_demand_cache"
        and _safe_microsoft_content_url(item.source_url)
        and ctx.services.store.is_content_delivery_authorized(item.staged_name, ctx.client_address)
    )
    if not authorized:
        return None
    scheme = "https" if ctx.services.settings.tls_cert and ctx.services.settings.tls_key else "http"
    host = ctx.headers.get("Host", f"{ctx.services.settings.host}:{ctx.services.settings.port}")
    return f"{scheme}://{host}/Content/{item.staged_name}"


def _safe_microsoft_content_url(url: str | None) -> bool:
    if not url:
        return False
    parsed = urlsplit(url)
    host = (parsed.hostname or "").casefold()
    return (
        parsed.scheme in {"http", "https"}
        and not parsed.username
        and not parsed.password
        and (host == "download.windowsupdate.com" or host.endswith(".download.windowsupdate.com"))
    )


def report_event_batch_response() -> bytes:
    body = """<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"
  xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
  xmlns:xsd="http://www.w3.org/2001/XMLSchema">
  <soap:Body>
    <ReportEventBatchResponse xmlns="http://www.microsoft.com/SoftwareDistribution">
      <ReportEventBatchResult>true</ReportEventBatchResult>
    </ReportEventBatchResponse>
  </soap:Body>
</soap:Envelope>
"""
    return body.encode("utf-8")


def make_cookie_data(extra: dict[str, object]) -> tuple[str, str]:
    issued_at = datetime.now(timezone.utc).replace(microsecond=0)
    expiration = issued_at.timestamp() + 3600
    expiration_text = (
        datetime.fromtimestamp(expiration, timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    payload: dict[str, object] = {
        "expiration": expiration_text,
        "issuedAt": issued_at.isoformat().replace("+00:00", "Z"),
        "issuer": "wsus-research-server",
        "warning": "experimental-prototype-cookie",
    }
    payload.update(extra)
    encoded = base64.b64encode(json.dumps(payload, sort_keys=True).encode("utf-8")).decode("ascii")
    return expiration_text, encoded


def soap_fault(code: str, reason: str, soap_action: str | None) -> bytes:
    action = html.escape(soap_action or "unknown")
    fault = f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <soap:Fault>
      <faultcode>{html.escape(code)}</faultcode>
      <faultstring>{html.escape(reason)}</faultstring>
      <detail>
        <ResearchServerStatus>captured-not-implemented</ResearchServerStatus>
        <ObservedSoapAction>{action}</ObservedSoapAction>
      </detail>
    </soap:Fault>
  </soap:Body>
</soap:Envelope>
"""
    return fault.encode("utf-8")
