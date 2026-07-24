from __future__ import annotations

import base64
import hashlib
from typing import Any

from .store import Store

DEFAULT_MATCH_FIELDS = [
    "method",
    "path",
    "query_string",
    "headers",
    "body_sha256",
]


def run_replay_scenario(
    store: Store,
    scenario: dict[str, Any],
    run_request: dict[str, Any],
) -> dict[str, Any]:
    exchanges = store.get_session_exchanges(int(scenario["source_session_id"]))
    if not exchanges:
        raise ValueError("replay scenario source session has no exchanges")
    supplied = run_request.get("requests")
    if not isinstance(supplied, list):
        raise ValueError("replay run requests must be an array")

    match_config = scenario.get("match_config") or {}
    match_fields = match_config.get("fields") or DEFAULT_MATCH_FIELDS
    mode = str(scenario.get("mode", "strict"))
    if mode not in {"strict", "exploratory"}:
        raise ValueError("replay scenario mode is unsupported")

    comparisons: list[dict[str, Any]] = []
    mismatches: list[dict[str, Any]] = []
    if len(supplied) != len(exchanges):
        mismatches.append(
            {
                "field": "request_count",
                "expected": len(exchanges),
                "actual": len(supplied),
            }
        )
    for index, exchange in enumerate(exchanges):
        if index >= len(supplied):
            comparisons.append(
                {
                    "index": index,
                    "capture_id": exchange["id"],
                    "score": 0.0,
                    "differences": [{"field": "request", "error": "missing"}],
                }
            )
            continue
        actual = supplied[index]
        if not isinstance(actual, dict):
            differences = [{"field": "request", "error": "must be an object"}]
        else:
            differences = _compare_request(actual, exchange, match_fields)
        denominator = max(1, len(match_fields))
        score = round(max(0, denominator - len(differences)) / denominator, 6)
        comparison = {
            "index": index,
            "capture_id": exchange["id"],
            "score": score,
            "differences": differences,
        }
        comparisons.append(comparison)
        mismatches.extend(
            {"index": index, "capture_id": exchange["id"], **item} for item in differences
        )
    for index in range(len(exchanges), len(supplied)):
        comparisons.append(
            {
                "index": index,
                "capture_id": None,
                "score": 0.0,
                "differences": [{"field": "request", "error": "unexpected"}],
            }
        )

    matched = not mismatches
    base_result: dict[str, Any] = {
        "scenario_id": scenario["id"],
        "scenario_name": scenario["name"],
        "source_session_id": scenario["source_session_id"],
        "mode": mode,
        "match": matched,
        "match_fields": list(match_fields),
        "comparisons": comparisons,
        "mismatches": mismatches,
        "deterministic": True,
        "network_target": None,
    }
    if mode == "exploratory":
        base_result.update(
            {
                "response_disposition": "withheld-exploratory",
                "responses": [],
                "transformations": [],
            }
        )
        return base_result
    if not matched:
        base_result.update(
            {
                "response_disposition": "withheld-mismatch",
                "responses": [],
                "transformations": [],
            }
        )
        return base_result

    authorized = bool(scenario.get("response_authorized")) and bool(
        run_request.get("authorize_response")
    )
    if not authorized:
        base_result.update(
            {
                "response_disposition": "withheld-not-authorized",
                "responses": [
                    {
                        "capture_id": item["id"],
                        "status": item["status"],
                        "original_sha256": item["response_sha256"],
                    }
                    for item in exchanges
                ],
                "transformations": [],
            }
        )
        return base_result

    transformations = scenario.get("transformations") or []
    responses: list[dict[str, Any]] = []
    transformation_log: list[dict[str, Any]] = []
    for index, exchange in enumerate(exchanges):
        body = bytes(exchange["response_body"])
        headers = dict(exchange.get("response_headers") or {})
        for transformation in transformations:
            applies_to = transformation.get("exchange_index")
            if applies_to is not None and int(applies_to) != index:
                continue
            body, headers, log_entry = _apply_transformation(index, body, headers, transformation)
            transformation_log.append(log_entry)
        responses.append(
            {
                "capture_id": exchange["id"],
                "status": exchange["status"],
                "headers": headers,
                "body_base64": base64.b64encode(body).decode("ascii"),
                "original_sha256": exchange["response_sha256"],
                "transformed_sha256": hashlib.sha256(body).hexdigest(),
            }
        )
    base_result.update(
        {
            "response_disposition": "authorized-offline-output",
            "responses": responses,
            "transformations": transformation_log,
        }
    )
    return base_result


def _compare_request(
    request: dict[str, Any],
    exchange: dict[str, Any],
    match_fields: list[str],
) -> list[dict[str, Any]]:
    actual: dict[str, Any] = {
        "method": str(request.get("method", "")),
        "path": str(request.get("path", "")),
        "query_string": str(request.get("query_string", "")),
        "headers": request.get("headers", {}),
    }
    body_encoded = request.get("body_base64", "")
    if isinstance(body_encoded, str):
        try:
            body = base64.b64decode(body_encoded, validate=True)
            actual["body_sha256"] = hashlib.sha256(body).hexdigest()
        except ValueError:
            actual["body_sha256"] = "invalid-base64"
    else:
        actual["body_sha256"] = "body_base64-is-not-a-string"
    expected = {
        "method": exchange["method"],
        "path": exchange["path"],
        "query_string": exchange.get("query_string") or "",
        "headers": exchange.get("headers", {}),
        "body_sha256": exchange["request_sha256"],
    }
    differences: list[dict[str, Any]] = []
    headers_redacted = "headers" in match_fields and bool(
        (exchange.get("redaction") or {}).get("request_headers")
    )
    if headers_redacted:
        differences.append(
            {"field": "headers", "error": "capture contains redacted request headers"}
        )
    for field in match_fields:
        if field == "headers" and headers_redacted:
            continue
        if actual.get(field) != expected.get(field):
            differences.append(
                {
                    "field": field,
                    "expected": expected.get(field),
                    "actual": actual.get(field),
                }
            )
    return differences


def _apply_transformation(
    exchange_index: int,
    body: bytes,
    headers: dict[str, str],
    transformation: dict[str, Any],
) -> tuple[bytes, dict[str, str], dict[str, Any]]:
    kind = transformation["kind"]
    log_entry: dict[str, Any] = {
        "exchange_index": exchange_index,
        "kind": kind,
        "source_evidence": transformation["source_evidence"],
        "applied": False,
    }
    if kind == "replace_text":
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(
                f"replace_text cannot transform non-UTF-8 response at exchange {exchange_index}"
            ) from exc
        search = str(transformation["search"])
        replacement = str(transformation["replacement"])
        replacements = text.count(search)
        if replacements:
            body = text.replace(search, replacement).encode("utf-8")
        log_entry.update({"applied": replacements > 0, "replacement_count": replacements})
        return body, headers, log_entry
    if kind == "set_header":
        header = str(transformation["header"])
        value = str(transformation["value"])
        headers = {key: item for key, item in headers.items() if key.lower() != header.lower()}
        headers[header] = value
        log_entry.update({"applied": True, "header": header})
        return body, headers, log_entry
    raise ValueError(f"unsupported replay transformation kind: {kind}")
