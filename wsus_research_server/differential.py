from __future__ import annotations

from collections import defaultdict, deque
from typing import Any

from .capture_bundle import decode_bundle_object, validate_capture_bundle
from .normalization import normalize_payload

DEFAULT_VOLATILE_HEADERS = {"date", "x-correlation-id"}


def compare_capture_bundles(
    left_bundle: dict[str, Any],
    right_bundle: dict[str, Any],
    volatile_headers: set[str] | None = None,
) -> dict[str, Any]:
    left_manifest = validate_capture_bundle(left_bundle)
    right_manifest = validate_capture_bundle(right_bundle)
    volatile = {item.lower() for item in (volatile_headers or DEFAULT_VOLATILE_HEADERS)}
    left_exchanges = _exchanges(left_manifest)
    right_exchanges = _exchanges(right_manifest)
    right_by_key: dict[tuple[str, str, str], deque[tuple[int, dict[str, Any]]]] = defaultdict(deque)
    for index, exchange in enumerate(right_exchanges):
        right_by_key[_exchange_key(exchange)].append((index, exchange))

    pairs: list[dict[str, Any]] = []
    unpaired_left: list[dict[str, Any]] = []
    used_right: set[int] = set()
    for left_index, left in enumerate(left_exchanges):
        candidates = right_by_key.get(_exchange_key(left))
        if not candidates:
            unpaired_left.append(_exchange_identity(left_index, left))
            continue
        right_index, right = candidates.popleft()
        used_right.add(right_index)
        pairs.append(
            _compare_pair(
                left_index,
                left,
                left_bundle,
                right_index,
                right,
                right_bundle,
                volatile,
            )
        )
    unpaired_right = [
        _exchange_identity(index, exchange)
        for index, exchange in enumerate(right_exchanges)
        if index not in used_right
    ]
    sequence_left = [_exchange_key(item) for item in left_exchanges]
    sequence_right = [_exchange_key(item) for item in right_exchanges]
    equal = (
        not unpaired_left
        and not unpaired_right
        and sequence_left == sequence_right
        and all(item["equal"] for item in pairs)
    )
    result = {
        "schema_version": "wsus-research-differential-v1",
        "equal": equal,
        "left_origin": left_manifest.get("origin", {}),
        "right_origin": right_manifest.get("origin", {}),
        "normalization_rules": {
            "payload": "XML C14N2, canonical JSON, newline-normalized text, or exact binary SHA-256",
            "volatile_headers_ignored": sorted(volatile),
        },
        "sequence_equal": sequence_left == sequence_right,
        "left_sequence": [list(item) for item in sequence_left],
        "right_sequence": [list(item) for item in sequence_right],
        "paired_exchange_count": len(pairs),
        "pairs": pairs,
        "unpaired_left": unpaired_left,
        "unpaired_right": unpaired_right,
        "timing_comparison": {
            "available": False,
            "reason": "capture bundle v1 does not preserve per-exchange timing",
        },
    }
    result["human_report"] = render_differential_report(result)
    return result


def render_differential_report(result: dict[str, Any]) -> str:
    lines = [
        "WSUS Research Differential Report",
        f"equal: {str(result['equal']).lower()}",
        f"sequence_equal: {str(result['sequence_equal']).lower()}",
        f"paired_exchanges: {result['paired_exchange_count']}",
        f"unpaired_left: {len(result['unpaired_left'])}",
        f"unpaired_right: {len(result['unpaired_right'])}",
    ]
    for pair in result["pairs"]:
        label = f"{pair['method']} {pair['path']} [{pair['soap_action'] or 'no SOAP action'}]"
        lines.append(
            f"pair {pair['left_index']}:{pair['right_index']} {label}: {'equal' if pair['equal'] else 'different'}"
        )
        for difference in pair["differences"]:
            lines.append(
                f"  - {difference['field']}: {difference['left']!r} != {difference['right']!r}"
            )
    return "\n".join(lines) + "\n"


def _compare_pair(
    left_index: int,
    left: dict[str, Any],
    left_bundle: dict[str, Any],
    right_index: int,
    right: dict[str, Any],
    right_bundle: dict[str, Any],
    volatile_headers: set[str],
) -> dict[str, Any]:
    left_request = _object_bytes(left_bundle, left["request_object"])
    right_request = _object_bytes(right_bundle, right["request_object"])
    left_response = _object_bytes(left_bundle, left["response_object"])
    right_response = _object_bytes(right_bundle, right["response_object"])
    differences: list[dict[str, Any]] = []
    for field in ("status", "query_string"):
        if left.get(field) != right.get(field):
            differences.append({"field": field, "left": left.get(field), "right": right.get(field)})
    left_headers = left.get("headers", {})
    right_headers = right.get("headers", {})
    if left_headers != right_headers:
        differences.append(
            {"field": "request_headers_raw", "left": left_headers, "right": right_headers}
        )
    left_response_headers = left.get("response_headers", {})
    right_response_headers = right.get("response_headers", {})
    if left_response_headers != right_response_headers:
        differences.append(
            {
                "field": "response_headers_raw",
                "left": left_response_headers,
                "right": right_response_headers,
            }
        )
    normalized_header_pairs = (
        (
            "request_headers_normalized",
            _normalize_headers(left_headers, volatile_headers),
            _normalize_headers(right_headers, volatile_headers),
        ),
        (
            "response_headers_normalized",
            _normalize_headers(left_response_headers, volatile_headers),
            _normalize_headers(right_response_headers, volatile_headers),
        ),
    )
    for field, left_value, right_value in normalized_header_pairs:
        if left_value != right_value:
            differences.append({"field": field, "left": left_value, "right": right_value})
    for field, left_payload, right_payload in (
        ("request_payload", left_request, right_request),
        ("response_payload", left_response, right_response),
    ):
        left_normalized = normalize_payload(left_payload)
        right_normalized = normalize_payload(right_payload)
        left_identity = (
            left_normalized.get("normalized_sha256") or left_normalized["original_sha256"]
        )
        right_identity = (
            right_normalized.get("normalized_sha256") or right_normalized["original_sha256"]
        )
        if left_identity != right_identity:
            differences.append(
                {
                    "field": field,
                    "left": {"bytes": len(left_payload), "identity": left_identity},
                    "right": {"bytes": len(right_payload), "identity": right_identity},
                }
            )
    return {
        "equal": not differences,
        "left_index": left_index,
        "right_index": right_index,
        "method": left["method"],
        "path": left["path"],
        "soap_action": left.get("soap_action"),
        "differences": differences,
    }


def _exchanges(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    exchange = manifest.get("exchange")
    return [exchange] if isinstance(exchange, dict) else list(manifest["exchanges"])


def _exchange_key(exchange: dict[str, Any]) -> tuple[str, str, str]:
    return (
        str(exchange.get("method", "")),
        str(exchange.get("path", "")),
        str(exchange.get("soap_action") or "").strip('"'),
    )


def _exchange_identity(index: int, exchange: dict[str, Any]) -> dict[str, Any]:
    return {"index": index, "key": list(_exchange_key(exchange))}


def _object_bytes(bundle: dict[str, Any], name: str) -> bytes:
    return decode_bundle_object(bundle, name)


def _normalize_headers(headers: dict[str, Any], volatile: set[str]) -> dict[str, str]:
    return {
        str(key).lower(): str(value).strip()
        for key, value in headers.items()
        if str(key).lower() not in volatile
    }
