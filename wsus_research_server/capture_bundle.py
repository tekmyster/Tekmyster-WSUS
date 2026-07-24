from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import re
import sys
import zlib
from datetime import datetime, timezone
from typing import Any

from . import __version__
from .store import Store

BUNDLE_FORMAT = "wsus-research-capture-bundle-v1"
MAX_OBJECTS = 200
MAX_OBJECT_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024
MAX_COMPRESSED_OBJECT_BYTES = 16 * 1024 * 1024
MAX_SIGNATURES = 8
MAX_SIGNATURE_BYTES = 4096
SAFE_OBJECT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class BundleValidationError(ValueError):
    pass


def export_capture_bundle(store: Store, capture_id: int) -> dict[str, Any]:
    exchange = store.get_exchange(capture_id)
    if exchange is None:
        raise KeyError(capture_id)
    objects = {
        "request.bin": _encode_object(exchange["body"]),
        "response.bin": _encode_object(exchange["response_body"]),
    }
    identity = hashlib.sha256(
        (str(capture_id) + exchange["request_sha256"] + exchange["response_sha256"]).encode("ascii")
    ).hexdigest()[:24]
    manifest = {
        "format": BUNDLE_FORMAT,
        "bundle_id": f"capture-{capture_id}-{identity}",
        "created_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "origin": {
            "service": "wsus-research-server",
            "service_version": __version__,
            "capture_id": capture_id,
            "trusted": True,
        },
        "session": {
            "id": exchange.get("session_id"),
            "client_address": exchange.get("client_address"),
        },
        "parser_versions": {
            "python": sys.version.split()[0],
            "xml": "xml.etree.ElementTree",
            "bundle": BUNDLE_FORMAT,
        },
        "experiment_references": [],
        "signatures": [],
        "exchange": {
            "method": exchange["method"],
            "path": exchange["path"],
            "query_string": exchange.get("query_string") or "",
            "headers": exchange.get("headers", {}),
            "response_headers": exchange.get("response_headers", {}),
            "status": exchange["status"],
            "soap_action": exchange.get("soap_action"),
            "correlation_id": exchange.get("correlation_id"),
            "request_object": "request.bin",
            "response_object": "response.bin",
            "redaction": exchange.get("redaction", {}),
        },
        "objects": {
            name: {"size": item["size"], "sha256": item["sha256"]} for name, item in objects.items()
        },
    }
    return {"manifest": manifest, "objects": objects}


def export_session_bundle(store: Store, session_id: int) -> dict[str, Any]:
    session = store.get_session(session_id)
    exchanges = store.get_session_exchanges(session_id)
    if session is None or not exchanges:
        raise KeyError(session_id)
    objects: dict[str, dict[str, Any]] = {}
    exchange_manifests: list[dict[str, Any]] = []
    for exchange in exchanges:
        capture_id = int(exchange["id"])
        request_name = f"request-{capture_id}.bin"
        response_name = f"response-{capture_id}.bin"
        objects[request_name] = _encode_object(exchange["body"])
        objects[response_name] = _encode_object(exchange["response_body"])
        exchange_manifests.append(
            {
                "capture_id": capture_id,
                "method": exchange["method"],
                "path": exchange["path"],
                "query_string": exchange.get("query_string") or "",
                "headers": exchange.get("headers", {}),
                "response_headers": exchange.get("response_headers", {}),
                "status": exchange["status"],
                "soap_action": exchange.get("soap_action"),
                "correlation_id": exchange.get("correlation_id"),
                "request_object": request_name,
                "response_object": response_name,
                "redaction": exchange.get("redaction", {}),
            }
        )
    identity_input = "".join(item["request_sha256"] + item["response_sha256"] for item in exchanges)
    identity = hashlib.sha256(identity_input.encode("ascii")).hexdigest()[:24]
    manifest = {
        "format": BUNDLE_FORMAT,
        "bundle_id": f"session-{session_id}-{identity}",
        "created_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "origin": {
            "service": "wsus-research-server",
            "service_version": __version__,
            "session_id": session_id,
            "trusted": True,
        },
        "session": {
            "id": session_id,
            "created_at": session["created_at"],
            "last_seen_at": session["last_seen_at"],
            "process_instance_id": session["process_instance_id"],
            "client_address": session["client_address"],
            "exchange_count": len(exchanges),
        },
        "parser_versions": {
            "python": sys.version.split()[0],
            "xml": "xml.etree.ElementTree",
            "bundle": BUNDLE_FORMAT,
        },
        "experiment_references": [],
        "signatures": [],
        "exchanges": exchange_manifests,
        "objects": {
            name: {"size": item["size"], "sha256": item["sha256"]} for name, item in objects.items()
        },
    }
    return {"manifest": manifest, "objects": objects}


def validate_capture_bundle(bundle: Any) -> dict[str, Any]:
    if not isinstance(bundle, dict):
        raise BundleValidationError("bundle must be a JSON object")
    manifest = bundle.get("manifest")
    objects = bundle.get("objects")
    if not isinstance(manifest, dict) or not isinstance(objects, dict):
        raise BundleValidationError("bundle requires manifest and objects JSON objects")
    if manifest.get("format") != BUNDLE_FORMAT:
        raise BundleValidationError("unsupported capture bundle format")
    bundle_id = manifest.get("bundle_id")
    if not isinstance(bundle_id, str) or not SAFE_OBJECT_NAME.fullmatch(bundle_id):
        raise BundleValidationError("bundle_id is missing or unsafe")
    object_manifest = manifest.get("objects")
    if not isinstance(object_manifest, dict):
        raise BundleValidationError("manifest.objects must be a JSON object")
    if set(object_manifest) != set(objects):
        raise BundleValidationError("manifest object references do not match objects")
    if len(objects) > MAX_OBJECTS:
        raise BundleValidationError("capture bundle has too many objects")

    total = 0
    for name, encoded in objects.items():
        if not isinstance(name, str) or not SAFE_OBJECT_NAME.fullmatch(name):
            raise BundleValidationError(f"unsafe object name: {name!r}")
        if not isinstance(encoded, dict):
            raise BundleValidationError(f"object {name!r} must be a JSON object")
        decoded = _decode_object(name, encoded)
        if len(decoded) > MAX_OBJECT_BYTES:
            raise BundleValidationError(f"object {name!r} exceeds the size limit")
        total += len(decoded)
        if total > MAX_TOTAL_BYTES:
            raise BundleValidationError("capture bundle exceeds the total size limit")
        expected = object_manifest.get(name)
        if not isinstance(expected, dict):
            raise BundleValidationError(f"object manifest missing for {name!r}")
        if expected.get("size") != len(decoded):
            raise BundleValidationError(f"object {name!r} size mismatch")
        digest = hashlib.sha256(decoded).hexdigest()
        if expected.get("sha256") != digest or encoded.get("sha256") != digest:
            raise BundleValidationError(f"object {name!r} checksum mismatch")

    signatures = manifest.get("signatures", [])
    if not isinstance(signatures, list) or len(signatures) > MAX_SIGNATURES:
        raise BundleValidationError("manifest signatures must be a bounded array")
    for signature in signatures:
        if not isinstance(signature, dict):
            raise BundleValidationError("every signature must be a JSON object")
        if signature.get("algorithm") not in {"hmac-sha256", "ed25519"}:
            raise BundleValidationError("signature algorithm is unsupported")
        key_id = signature.get("key_id")
        if not isinstance(key_id, str) or not SAFE_OBJECT_NAME.fullmatch(key_id):
            raise BundleValidationError("signature key_id is missing or unsafe")
        encoded_signature = signature.get("value")
        if not isinstance(encoded_signature, str):
            raise BundleValidationError("signature value is missing")
        try:
            signature_bytes = base64.b64decode(encoded_signature, validate=True)
        except ValueError as exc:
            raise BundleValidationError("signature value is invalid base64") from exc
        if not signature_bytes or len(signature_bytes) > MAX_SIGNATURE_BYTES:
            raise BundleValidationError("signature value exceeds its size limit")

    single_exchange = manifest.get("exchange")
    session_exchanges = manifest.get("exchanges")
    if isinstance(single_exchange, dict) == isinstance(session_exchanges, list):
        raise BundleValidationError("manifest requires exactly one of exchange or exchanges")
    exchanges = [single_exchange] if isinstance(single_exchange, dict) else session_exchanges
    if not exchanges or len(exchanges) > MAX_OBJECTS // 2:
        raise BundleValidationError("bundle exchange count is invalid")
    for exchange in exchanges:
        if not isinstance(exchange, dict):
            raise BundleValidationError("every exchange must be a JSON object")
        for reference in ("request_object", "response_object"):
            if exchange.get(reference) not in objects:
                raise BundleValidationError(f"exchange {reference} is unresolved")
    return manifest


def manifest_sha256(manifest: dict[str, Any]) -> str:
    encoded = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def add_hmac_signature(bundle: dict[str, Any], key: bytes, key_id: str) -> dict[str, Any]:
    if not key:
        raise ValueError("HMAC key must not be empty")
    if not SAFE_OBJECT_NAME.fullmatch(key_id):
        raise ValueError("key_id is unsafe")
    signed = copy.deepcopy(bundle)
    manifest = validate_capture_bundle(signed)
    signature = hmac.new(key, _signature_payload(manifest), hashlib.sha256).digest()
    manifest.setdefault("signatures", []).append(
        {
            "algorithm": "hmac-sha256",
            "key_id": key_id,
            "value": base64.b64encode(signature).decode("ascii"),
        }
    )
    validate_capture_bundle(signed)
    return signed


def verify_hmac_signatures(
    bundle: dict[str, Any], keys: dict[str, bytes]
) -> list[dict[str, object]]:
    manifest = validate_capture_bundle(bundle)
    payload = _signature_payload(manifest)
    results: list[dict[str, object]] = []
    for signature in manifest.get("signatures", []):
        if signature["algorithm"] != "hmac-sha256":
            results.append(
                {
                    "key_id": signature["key_id"],
                    "algorithm": signature["algorithm"],
                    "verified": False,
                    "reason": "verification-provider-unavailable",
                }
            )
            continue
        key = keys.get(signature["key_id"])
        if key is None:
            results.append(
                {
                    "key_id": signature["key_id"],
                    "algorithm": signature["algorithm"],
                    "verified": False,
                    "reason": "key-unavailable",
                }
            )
            continue
        expected = hmac.new(key, payload, hashlib.sha256).digest()
        actual = base64.b64decode(signature["value"], validate=True)
        verified = hmac.compare_digest(actual, expected)
        results.append(
            {
                "key_id": signature["key_id"],
                "algorithm": signature["algorithm"],
                "verified": verified,
                "reason": "verified" if verified else "signature-mismatch",
            }
        )
    return results


def decode_bundle_object(bundle: dict[str, Any], name: str) -> bytes:
    validate_capture_bundle(bundle)
    encoded = bundle["objects"].get(name)
    if not isinstance(encoded, dict):
        raise BundleValidationError(f"bundle object not found: {name!r}")
    return _decode_object(name, encoded)


def strict_replay(store: Store, request: dict[str, Any]) -> dict[str, Any]:
    capture_value = request.get("capture_id")
    if capture_value is None:
        raise ValueError("capture_id must be an integer")
    try:
        capture_id = int(capture_value)
    except (TypeError, ValueError) as exc:
        raise ValueError("capture_id must be an integer") from exc
    exchange = store.get_exchange(capture_id)
    if exchange is None:
        raise KeyError(capture_id)
    redaction = exchange.get("redaction", {})
    if redaction.get("request_headers"):
        raise ValueError("capture has redacted request headers and is not strict-replay eligible")

    body_encoded = request.get("body_base64", "")
    if not isinstance(body_encoded, str):
        raise ValueError("body_base64 must be a string")
    try:
        body = base64.b64decode(body_encoded, validate=True)
    except ValueError as exc:
        raise ValueError("body_base64 is invalid") from exc
    supplied_headers = request.get("headers", {})
    if not isinstance(supplied_headers, dict) or not all(
        isinstance(key, str) and isinstance(value, str) for key, value in supplied_headers.items()
    ):
        raise ValueError("headers must be a string-to-string object")

    comparisons = {
        "method": (str(request.get("method", "")), exchange["method"]),
        "path": (str(request.get("path", "")), exchange["path"]),
        "query_string": (
            str(request.get("query_string", "")),
            exchange.get("query_string") or "",
        ),
        "headers": (supplied_headers, exchange.get("headers", {})),
        "body_sha256": (
            hashlib.sha256(body).hexdigest(),
            exchange["request_sha256"],
        ),
    }
    mismatches = [
        {"field": field, "expected": expected, "actual": actual}
        for field, (actual, expected) in comparisons.items()
        if actual != expected
    ]
    if mismatches:
        return {"match": False, "capture_id": capture_id, "mismatches": mismatches}
    return {
        "match": True,
        "capture_id": capture_id,
        "response": {
            "status": exchange["status"],
            "headers": exchange.get("response_headers", {}),
            "body_base64": base64.b64encode(exchange["response_body"]).decode("ascii"),
            "sha256": exchange["response_sha256"],
        },
    }


def strict_replay_session(store: Store, request: dict[str, Any]) -> dict[str, Any]:
    session_value = request.get("session_id")
    if session_value is None:
        raise ValueError("session_id must be an integer")
    try:
        session_id = int(session_value)
    except (TypeError, ValueError) as exc:
        raise ValueError("session_id must be an integer") from exc
    exchanges = store.get_session_exchanges(session_id)
    if not exchanges:
        raise KeyError(session_id)
    supplied = request.get("requests")
    if not isinstance(supplied, list):
        raise ValueError("requests must be an array")
    if len(supplied) != len(exchanges):
        return {
            "match": False,
            "session_id": session_id,
            "mismatches": [
                {
                    "field": "request_count",
                    "expected": len(exchanges),
                    "actual": len(supplied),
                }
            ],
        }
    responses: list[dict[str, Any]] = []
    mismatches: list[dict[str, Any]] = []
    for index, (actual, exchange) in enumerate(zip(supplied, exchanges, strict=True)):
        if not isinstance(actual, dict):
            mismatches.append({"index": index, "field": "request", "error": "must be object"})
            continue
        result = _strict_compare_exchange(actual, exchange)
        for mismatch in result:
            mismatches.append({"index": index, "capture_id": exchange["id"], **mismatch})
        responses.append(
            {
                "capture_id": exchange["id"],
                "status": exchange["status"],
                "headers": exchange.get("response_headers", {}),
                "body_base64": base64.b64encode(exchange["response_body"]).decode("ascii"),
                "sha256": exchange["response_sha256"],
            }
        )
    if mismatches:
        return {"match": False, "session_id": session_id, "mismatches": mismatches}
    return {"match": True, "session_id": session_id, "responses": responses}


def _strict_compare_exchange(
    request: dict[str, Any], exchange: dict[str, Any]
) -> list[dict[str, Any]]:
    redaction = exchange.get("redaction", {})
    if redaction.get("request_headers"):
        return [{"field": "headers", "error": "capture contains redacted request headers"}]
    body_encoded = request.get("body_base64", "")
    if not isinstance(body_encoded, str):
        return [{"field": "body_base64", "error": "must be a string"}]
    try:
        body = base64.b64decode(body_encoded, validate=True)
    except ValueError:
        return [{"field": "body_base64", "error": "invalid base64"}]
    headers = request.get("headers", {})
    comparisons = {
        "method": (str(request.get("method", "")), exchange["method"]),
        "path": (str(request.get("path", "")), exchange["path"]),
        "query_string": (str(request.get("query_string", "")), exchange.get("query_string") or ""),
        "headers": (headers, exchange.get("headers", {})),
        "body_sha256": (hashlib.sha256(body).hexdigest(), exchange["request_sha256"]),
    }
    return [
        {"field": field, "expected": expected, "actual": actual}
        for field, (actual, expected) in comparisons.items()
        if actual != expected
    ]


def _encode_object(payload: bytes) -> dict[str, Any]:
    return {
        "encoding": "base64",
        "size": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
        "data": base64.b64encode(payload).decode("ascii"),
    }


def _decode_object(name: str, encoded: dict[str, Any]) -> bytes:
    encoding = encoded.get("encoding")
    if encoding not in {"base64", "base64+gzip"}:
        raise BundleValidationError(f"object {name!r} uses an unsupported encoding")
    value = encoded.get("data")
    if not isinstance(value, str):
        raise BundleValidationError(f"object {name!r} is missing data")
    try:
        wire_bytes = base64.b64decode(value, validate=True)
    except ValueError as exc:
        raise BundleValidationError(f"object {name!r} has invalid base64") from exc
    if encoding == "base64":
        return wire_bytes
    if len(wire_bytes) > MAX_COMPRESSED_OBJECT_BYTES:
        raise BundleValidationError(f"compressed object {name!r} exceeds the size limit")
    try:
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        decoded = decompressor.decompress(wire_bytes, MAX_OBJECT_BYTES + 1)
        if len(decoded) > MAX_OBJECT_BYTES or decompressor.unconsumed_tail:
            raise BundleValidationError(f"object {name!r} exceeds the decompressed size limit")
        decoded += decompressor.flush()
    except zlib.error as exc:
        raise BundleValidationError(f"object {name!r} has invalid gzip data") from exc
    if len(decoded) > MAX_OBJECT_BYTES:
        raise BundleValidationError(f"object {name!r} exceeds the decompressed size limit")
    if not decompressor.eof or decompressor.unused_data:
        raise BundleValidationError(f"object {name!r} has incomplete or trailing gzip data")
    return decoded


def _signature_payload(manifest: dict[str, Any]) -> bytes:
    unsigned = copy.deepcopy(manifest)
    unsigned["signatures"] = []
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
