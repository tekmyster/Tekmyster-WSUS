from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wsus_research_server.differential import compare_capture_bundles


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare two WSUS research capture bundles")
    parser.add_argument("left", type=Path)
    parser.add_argument("right", type=Path)
    parser.add_argument("--json-output", type=Path)
    parser.add_argument("--report-output", type=Path)
    args = parser.parse_args()
    left = json.loads(args.left.read_text(encoding="utf-8-sig"))
    right = json.loads(args.right.read_text(encoding="utf-8-sig"))
    result = compare_capture_bundles(left, right)
    json_text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.json_output:
        args.json_output.write_text(json_text, encoding="utf-8")
    else:
        sys.stdout.write(json_text)
    if args.report_output:
        args.report_output.write_text(result["human_report"], encoding="utf-8")
    return 0 if result["equal"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
