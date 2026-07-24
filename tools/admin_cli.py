from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def main() -> int:
    parser = argparse.ArgumentParser(description="Authenticated WSUS research admin API client")
    parser.add_argument("method", choices=("get", "post"))
    parser.add_argument("path")
    parser.add_argument("--file", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    token = os.environ.get("WSUS_RESEARCH_ADMIN_TOKEN")
    if not token:
        raise SystemExit("WSUS_RESEARCH_ADMIN_TOKEN is required")
    base_url = os.environ.get("WSUS_RESEARCH_ADMIN_URL", "http://127.0.0.1:8081")
    url = base_url.rstrip("/") + "/" + args.path.lstrip("/")
    body = args.file.read_bytes() if args.file else None
    if args.method == "post" and body is None:
        body = b"{}"
    request = Request(
        url,
        data=body,
        method=args.method.upper(),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    try:
        with urlopen(request, timeout=30) as response:
            payload = response.read()
    except HTTPError as exc:
        sys.stderr.buffer.write(exc.read())
        return 1
    if args.output:
        args.output.write_bytes(payload)
    else:
        sys.stdout.buffer.write(payload)
        sys.stdout.buffer.write(b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
