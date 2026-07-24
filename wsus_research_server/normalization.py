from __future__ import annotations

import base64
import hashlib
import json
from typing import Any
from xml.etree import ElementTree


def normalize_payload(payload: bytes) -> dict[str, Any]:
    result: dict[str, Any] = {
        "original_sha256": hashlib.sha256(payload).hexdigest(),
        "original_bytes": len(payload),
        "warnings": [],
    }
    if not payload:
        return {**result, "format": "empty", "normalized_text": ""}
    upper = payload.upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        return {
            **result,
            "format": "unsafe-xml-like",
            "normalized_text": None,
            "warnings": ["DTD or entity declaration present; normalization refused."],
        }
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        return {
            **result,
            "format": "binary",
            "normalized_base64": base64.b64encode(payload).decode("ascii"),
            "warnings": ["Payload is not valid UTF-8."],
        }
    stripped = text.lstrip()
    if stripped.startswith("<"):
        try:
            ElementTree.fromstring(text)
            normalized = ElementTree.canonicalize(text, with_comments=False)
            return {
                **result,
                "format": "xml-c14n2",
                "normalized_text": normalized,
                "normalized_sha256": hashlib.sha256(normalized.encode("utf-8")).hexdigest(),
            }
        except (ElementTree.ParseError, ValueError) as exc:
            result["warnings"].append(f"XML normalization failed: {type(exc).__name__}")
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            parsed = json.loads(text)
            normalized = json.dumps(parsed, sort_keys=True, separators=(",", ":"))
            return {
                **result,
                "format": "json",
                "normalized_text": normalized,
                "normalized_sha256": hashlib.sha256(normalized.encode("utf-8")).hexdigest(),
            }
        except json.JSONDecodeError as exc:
            result["warnings"].append(f"JSON normalization failed at offset {exc.pos}.")
    return {
        **result,
        "format": "text",
        "normalized_text": text.replace("\r\n", "\n").replace("\r", "\n"),
    }


def compare_exchanges(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    fields = ["method", "path", "query_string", "status", "protocol_area", "soap_action"]
    differences = [
        {"field": field, "left": left.get(field), "right": right.get(field)}
        for field in fields
        if left.get(field) != right.get(field)
    ]
    left_request = normalize_payload(left["body"])
    right_request = normalize_payload(right["body"])
    left_response = normalize_payload(left["response_body"])
    right_response = normalize_payload(right["response_body"])
    for field, left_value, right_value in (
        ("request_sha256", left["request_sha256"], right["request_sha256"]),
        ("response_sha256", left["response_sha256"], right["response_sha256"]),
        (
            "request_normalized",
            _normalized_identity(left_request),
            _normalized_identity(right_request),
        ),
        (
            "response_normalized",
            _normalized_identity(left_response),
            _normalized_identity(right_response),
        ),
    ):
        if left_value != right_value:
            differences.append({"field": field, "left": left_value, "right": right_value})
    return {
        "equal": not differences,
        "left_capture_id": left["id"],
        "right_capture_id": right["id"],
        "differences": differences,
        "warnings": {
            "left_request": left_request["warnings"],
            "right_request": right_request["warnings"],
            "left_response": left_response["warnings"],
            "right_response": right_response["warnings"],
        },
    }


def _normalized_identity(value: dict[str, Any]) -> str:
    return str(value.get("normalized_sha256") or value.get("original_sha256"))
