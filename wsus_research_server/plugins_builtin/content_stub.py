from __future__ import annotations

import hashlib
import os
import re
import time
import uuid
from pathlib import Path
from urllib.parse import unquote
from urllib.request import Request

from ..http_types import RequestContext, Response
from ..rest_api import encode_json
from ..store import _open_content_request, _validate_microsoft_content_url


def register(registry) -> None:
    registry.add_plugin("content_stub", "Static content/update package serving stub")
    registry.add_prefix_route("GET", "/Content/", serve_content, "content_stub")
    registry.add_prefix_route("GET", "/content/", serve_content, "content_stub")
    registry.add_prefix_route("HEAD", "/Content/", serve_content, "content_stub")
    registry.add_prefix_route("HEAD", "/content/", serve_content, "content_stub")


def serve_content(ctx: RequestContext) -> Response:
    relative = unquote(ctx.path.split("/", 2)[-1])
    relative = relative.replace("\\", "/").lstrip("/")
    if ".." in Path(relative).parts:
        return encode_json({"error": "invalid content path"}, status=400)
    root = Path(ctx.services.settings.content_dir).resolve()
    target = (root / relative).resolve()
    if not target.is_relative_to(root):
        return encode_json({"error": "invalid content path"}, status=400)
    options = ctx.services.store.get_sync_options().get("content_store", {})
    mode = str(options.get("mode", "microsoft_update"))
    if mode == "on_demand_cache":
        _prune_cache(
            ctx,
            root,
            retention_days=int(options.get("cache_retention_days", 30)),
            max_bytes=int(options.get("cache_max_bytes", 100 * 1024**3)),
            required_bytes=0,
            exclude="",
        )
    if (not target.exists() or not target.is_file()) and mode == "on_demand_cache":
        return _relay_and_cache(ctx, relative, root, target, options)
    if not target.exists() or not target.is_file():
        response = encode_json(
            {"error": "content not found", "path": relative, "mode": "stub"}, status=404
        )
        log_id = ctx.services.store.record_request(
            ctx.method,
            ctx.path,
            ctx.client_address,
            404,
            "content",
            notes="Content stub miss. Place files in content_dir to serve them.",
        )
        ctx.services.store.record_capture(
            log_id,
            ctx.headers,
            ctx.body,
            response.body,
            ctx.services.settings.log_raw_payloads,
            response.headers,
        )
        return response
    if not ctx.services.store.is_content_file_authorized(relative, ctx.client_address):
        response = encode_json({"error": "content is not authorized for this client"}, status=403)
        ctx.services.store.audit(
            "content-authorization",
            "denied",
            ctx.client_address,
            {"path": relative},
            ctx.correlation_id,
        )
        return response
    size = target.stat().st_size
    ctx.services.store.touch_cached_content(relative)
    status = 200
    start = 0
    end = size - 1
    range_header = ctx.headers.get("Range") or ctx.headers.get("range")
    if range_header:
        match = re.fullmatch(r"bytes=(\d*)-(\d*)", range_header.strip())
        if not match or (not match.group(1) and not match.group(2)):
            return _range_not_satisfiable(size)
        if match.group(1):
            start = int(match.group(1))
            end = int(match.group(2)) if match.group(2) else size - 1
        else:
            suffix_length = int(match.group(2))
            if suffix_length <= 0:
                return _range_not_satisfiable(size)
            start = max(0, size - suffix_length)
            end = size - 1
        if start >= size or end < start:
            return _range_not_satisfiable(size)
        end = min(end, size - 1)
        status = 206

    length = max(0, end - start + 1)
    body = b""
    if ctx.method != "HEAD" and length:
        with target.open("rb") as handle:
            handle.seek(start)
            body = handle.read(length)
    headers = {
        "Accept-Ranges": "bytes",
        "Content-Length": str(length),
        "Content-Type": "application/octet-stream",
    }
    if mode == "on_demand_cache":
        headers["X-WSUS-Content-Delivery"] = "on-demand-cache"
        headers["X-WSUS-Cache"] = "HIT"
    if status == 206:
        headers["Content-Range"] = f"bytes {start}-{end}/{size}"
    log_id = ctx.services.store.record_request(
        ctx.method,
        ctx.path,
        ctx.client_address,
        status,
        "content",
        notes=f"Served static content file bytes {start}-{end} of {size} from configured content_dir.",
    )
    ctx.services.store.record_capture(
        log_id,
        ctx.headers,
        ctx.body,
        body,
        ctx.services.settings.log_raw_payloads,
        headers,
    )
    return Response(status=status, body=body, headers=headers)


def _relay_and_cache(
    ctx: RequestContext,
    relative: str,
    root: Path,
    target: Path,
    options: dict[str, object],
) -> Response:
    record = ctx.services.store.content_file_by_staged_name(relative)
    if record is None or not ctx.services.store.is_content_delivery_authorized(
        relative, ctx.client_address
    ):
        return encode_json({"error": "content is not authorized for this client"}, status=403)
    source_url = str(record.get("source_url") or "")
    try:
        _validate_microsoft_content_url(source_url)
    except ValueError as exc:
        return encode_json({"error": str(exc)}, status=502)
    expected = int(record["expected_bytes"]) if record.get("expected_bytes") is not None else None
    max_file = int(str(options.get("cache_max_file_bytes", 20 * 1024**3)))
    if expected is not None and expected > max_file:
        return encode_json(
            {"error": "content exceeds the configured relay-cache per-file limit"}, status=507
        )
    remaining = _prune_cache(
        ctx,
        root,
        retention_days=int(str(options.get("cache_retention_days", 30))),
        max_bytes=int(str(options.get("cache_max_bytes", 100 * 1024**3))),
        required_bytes=expected or 0,
        exclude=relative,
    )
    if expected is not None and remaining + expected > int(
        str(options.get("cache_max_bytes", 100 * 1024**3))
    ):
        return encode_json(
            {"error": "relay cache has insufficient configured capacity"}, status=507
        )
    try:
        hashlib.new(str(record.get("digest_algorithm") or "sha1").replace("-", "").lower())
    except ValueError:
        return encode_json({"error": "unsupported Microsoft content digest algorithm"}, status=502)
    request = Request(source_url, headers={"User-Agent": "wsus-research-content-relay/1.0"})
    try:
        upstream = _open_content_request(request, timeout=60, proxy_url=None)
        _validate_microsoft_content_url(upstream.geturl())
    except Exception as exc:
        ctx.services.store.record_cache_download(
            relative, downloaded_bytes=0, ready=False, error=f"{type(exc).__name__}: {exc}"
        )
        return encode_json({"error": "Microsoft content fetch failed"}, status=502)
    upstream_length = upstream.headers.get("Content-Length")
    size = expected or (
        int(upstream_length) if upstream_length and upstream_length.isdigit() else 0
    )
    if size <= 0:
        upstream.close()
        return encode_json({"error": "Microsoft content length is unknown"}, status=502)
    range_result = _parse_range(ctx.headers.get("Range") or ctx.headers.get("range"), size)
    if isinstance(range_result, Response):
        upstream.close()
        return range_result
    start, end, status = range_result
    length = end - start + 1
    headers = {
        "Accept-Ranges": "bytes",
        "Content-Length": str(length),
        "Content-Type": "application/octet-stream",
        "X-WSUS-Content-Delivery": "on-demand-cache",
        "X-WSUS-Cache": "MISS",
    }
    if status == 206:
        headers["Content-Range"] = f"bytes {start}-{end}/{size}"
    if ctx.method == "HEAD":
        upstream.close()
        return Response(status=status, headers=headers)

    inflight = root / ".cache-inflight"
    inflight.mkdir(parents=True, exist_ok=True)
    temporary = inflight / f"{relative}.{uuid.uuid4().hex}.part"

    def stream(output) -> None:
        digest_name = str(record.get("digest_algorithm") or "sha1").replace("-", "").lower()
        digest = hashlib.new(digest_name)
        downloaded = 0
        client_connected = True
        try:
            with temporary.open("xb") as cache:
                while True:
                    chunk = upstream.read(1024 * 1024)
                    if not chunk:
                        break
                    chunk_start = downloaded
                    chunk_end = downloaded + len(chunk) - 1
                    cache.write(chunk)
                    digest.update(chunk)
                    if client_connected and chunk_end >= start and chunk_start <= end:
                        left = max(start, chunk_start) - chunk_start
                        right = min(end, chunk_end) - chunk_start + 1
                        try:
                            output.write(chunk[left:right])
                            output.flush()
                        except (BrokenPipeError, ConnectionResetError, OSError):
                            client_connected = False
                    downloaded += len(chunk)
            expected_digest = str(record.get("digest_hex") or "").lower()
            if downloaded != size or digest.hexdigest().lower() != expected_digest:
                raise ValueError("relayed content size or digest did not match Microsoft metadata")
            os.replace(temporary, target)
            ctx.services.store.record_cache_download(
                relative, downloaded_bytes=downloaded, ready=True
            )
            ctx.services.store.audit(
                "content-relay-cache-fill",
                "completed",
                ctx.client_address,
                {"staged_name": relative, "bytes": downloaded},
                ctx.correlation_id,
            )
        except Exception as exc:
            temporary.unlink(missing_ok=True)
            ctx.services.store.record_cache_download(
                relative,
                downloaded_bytes=downloaded,
                ready=False,
                error=f"{type(exc).__name__}: {exc}",
            )
        finally:
            upstream.close()

    return Response(status=status, headers=headers, stream=stream)


def _parse_range(value: str | None, size: int) -> tuple[int, int, int] | Response:
    if not value:
        return 0, size - 1, 200
    match = re.fullmatch(r"bytes=(\d*)-(\d*)", value.strip())
    if not match or (not match.group(1) and not match.group(2)):
        return _range_not_satisfiable(size)
    if match.group(1):
        start = int(match.group(1))
        end = int(match.group(2)) if match.group(2) else size - 1
    else:
        suffix = int(match.group(2))
        if suffix <= 0:
            return _range_not_satisfiable(size)
        start, end = max(0, size - suffix), size - 1
    if start >= size or end < start:
        return _range_not_satisfiable(size)
    return start, min(end, size - 1), 206


def _prune_cache(
    ctx: RequestContext,
    root: Path,
    *,
    retention_days: int,
    max_bytes: int,
    required_bytes: int,
    exclude: str,
) -> int:
    entries = []
    now = time.time()
    for record in ctx.services.store.cache_managed_files():
        name = str(record["staged_name"])
        path = (root / name).resolve()
        if name == exclude or not path.is_relative_to(root) or not path.is_file():
            continue
        entries.append((path.stat().st_mtime, name, path, path.stat().st_size))
    usage = sum(item[3] for item in entries)
    for modified, name, path, size in sorted(entries):
        expired = modified < now - retention_days * 86400
        over_limit = usage + required_bytes > max_bytes
        if not expired and not over_limit:
            continue
        path.unlink(missing_ok=True)
        ctx.services.store.record_cache_eviction(name)
        usage -= size
    return usage


def _range_not_satisfiable(size: int) -> Response:
    return Response(
        status=416,
        body=b"",
        headers={
            "Accept-Ranges": "bytes",
            "Content-Length": "0",
            "Content-Range": f"bytes */{size}",
            "Content-Type": "application/octet-stream",
        },
    )
