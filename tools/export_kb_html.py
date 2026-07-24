from __future__ import annotations

import argparse
import base64
import mimetypes
import re
from pathlib import Path

RESPONSIVE_STYLE = """
<style id="python-wsus-web-help">
@media screen {
  html { background: #eef1f5; }
  body { margin: 0; padding: 24px; background: #eef1f5; }
  .WordSection1 {
    box-sizing: border-box;
    max-width: 920px;
    margin: 0 auto;
    padding: 56px 64px;
    background: #fff;
    box-shadow: 0 1px 8px rgba(0, 0, 0, .14);
  }
  img { max-width: 100%; height: auto; }
  table { max-width: 100%; }
}
@media screen and (max-width: 760px) {
  body { padding: 0; }
  .WordSection1 { padding: 28px 22px; box-shadow: none; }
}
</style>
"""

SECTION_ANCHORS = {
    "How to use this KB": "using-the-kb",
    "1. Operating model and architecture": "operating-model",
    "1.3 Guided Update Services workflow": "guided-workflow",
    "2. Start, stop, connect, and verify health": "start-stop-health",
    "3. Configure update scope and delivery": "update-scope-delivery",
    "4. Synchronize Microsoft Update metadata": "synchronization",
    "5. Onboard Windows clients": "windows-clients",
    "6. Create groups and manage membership": "computer-groups",
    "7. Review updates and select content": "review-updates",
    "8. Approve, decline, uninstall, or use Same as Parent": "approvals",
    "8.1 Automatic Approvals": "automatic-approvals",
    "9. Acquire and deliver update content": "update-content",
    "10. Scan clients, validate deployment, and report": "deployment-reporting",
    "11. Monitoring, reports, and routine operations": "monitoring-reports",
    "12. Administration and security": "administration-security",
    "13. Backup and restore": "backup-restore",
    "14. Troubleshooting": "troubleshooting",
    "15. Known limitations and escalation criteria": "known-limitations",
}


def embed_images(html: str, asset_dir: Path) -> str:
    folder_name = asset_dir.name
    for asset in sorted(asset_dir.iterdir()):
        if not asset.is_file():
            continue
        media_type = mimetypes.guess_type(asset.name)[0]
        if not media_type or not media_type.startswith("image/"):
            continue
        payload = base64.b64encode(asset.read_bytes()).decode("ascii")
        data_uri = f"data:{media_type};base64,{payload}"
        for separator in ("/", "\\"):
            html = html.replace(f"{folder_name}{separator}{asset.name}", data_uri)
    return html


def add_section_anchors(html: str) -> str:
    for heading, anchor in SECTION_ANCHORS.items():
        for level in ("h1", "h2"):
            original = f"<{level}>{heading}</{level}>"
            if original in html:
                html = html.replace(original, f'<{level} id="{anchor}">{heading}</{level}>', 1)
                break
    return html


def convert(source: Path, asset_dir: Path, destinations: list[Path]) -> None:
    html = source.read_text(encoding="windows-1252")
    html = embed_images(html, asset_dir)
    html = add_section_anchors(html)
    html = re.sub(
        r'<meta\s+http-equiv=Content-Type\s+content="[^"]+">',
        '<meta charset="utf-8">',
        html,
        count=1,
        flags=re.IGNORECASE,
    )
    html = re.sub(
        r'<meta\s+name=Generator\s+content="[^"]+">\s*',
        "",
        html,
        count=1,
        flags=re.IGNORECASE,
    )
    html = html.replace("</head>", f"{RESPONSIVE_STYLE}</head>", 1)
    html = "<!doctype html>\n" + html

    for destination in destinations:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(html, encoding="utf-8", newline="\n")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Create a self-contained UTF-8 HTML KB from Microsoft Word filtered HTML."
    )
    parser.add_argument("source", type=Path)
    parser.add_argument("asset_dir", type=Path)
    parser.add_argument("destinations", nargs="+", type=Path)
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    convert(args.source, args.asset_dir, args.destinations)
