from __future__ import annotations

import base64
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KB_PATH = ROOT / "wsus_research_server" / "web_help" / "kb.html"
SCREENSHOT_DIR = ROOT / "docs" / "screenshots"

# The Word-exported KB embeds eleven figures. Figure 3 is the intentionally
# isolated loading animation and remains unchanged; all application-shell
# figures are regenerated from the sanitized browser captures below.
FIGURE_SCREENSHOTS = {
    1: "overview.png",
    2: "overview.png",
    4: "options.png",
    5: "content.png",
    6: "synchronizations.png",
    7: "options.png",
    8: "computer-groups.png",
    9: "updates.png",
    10: "administration.png",
    11: "troubleshooting.png",
}

IMAGE_PATTERN = re.compile(
    r'(?P<prefix><img[^>]+src=")data:image/[^;]+;base64,(?P<data>[^"]+)(?P<suffix>"[^>]*>)'
)


def main() -> None:
    html = KB_PATH.read_text(encoding="utf-8")
    seen = 0

    def replace_figure(match: re.Match[str]) -> str:
        nonlocal seen
        seen += 1
        filename = FIGURE_SCREENSHOTS.get(seen)
        if filename is None:
            return match.group(0)
        screenshot = SCREENSHOT_DIR / filename
        encoded = base64.b64encode(screenshot.read_bytes()).decode("ascii")
        return f"{match.group('prefix')}data:image/png;base64,{encoded}{match.group('suffix')}"

    updated = IMAGE_PATTERN.sub(replace_figure, html)
    if seen != 11:
        raise RuntimeError(f"Expected 11 embedded KB figures, found {seen}")
    KB_PATH.write_text(updated, encoding="utf-8")
    print(f"Updated {len(FIGURE_SCREENSHOTS)} KB figures in {KB_PATH}")


if __name__ == "__main__":
    main()
