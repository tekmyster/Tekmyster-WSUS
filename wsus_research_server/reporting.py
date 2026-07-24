from __future__ import annotations

import csv
import hashlib
import io
import json
from html import escape
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

REPORT_CONTENT_TYPES = {
    "json": "application/json",
    "csv": "text/csv; charset=utf-8",
    "pdf": "application/pdf",
}
MAX_REPORT_EXPORT_BYTES = 64 * 1024 * 1024


class ReportGenerationError(RuntimeError):
    def __init__(self, message: str, export: dict[str, Any]):
        super().__init__(message)
        self.export = export


def generate_compliance_export(
    store: Any,
    report_dir: str,
    *,
    report_type: str,
    report_format: str,
    scope_type: str,
    scope_id: str | None,
    actor: str,
    title: str | None,
    source: str,
    schedule_id: int | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    requested_scope_type = scope_type
    requested_scope_id = scope_id
    if report_type == "security_compliance" and scope_type == "global":
        scope_type = "classification"
        scope_id = "Security Updates"
    snapshot = store.create_compliance_snapshot(scope_type, scope_id, actor, source)
    export = store.begin_report_export(
        report_type=report_type,
        report_format=report_format,
        scope_type=scope_type,
        scope_id=scope_id,
        snapshot_id=int(snapshot["id"]),
        actor=actor,
        title=title,
        filters={
            "requested_scope_type": requested_scope_type,
            "requested_scope_id": requested_scope_id,
            "schedule_id": schedule_id,
        },
        schedule_id=schedule_id,
    )
    export_id = int(export["id"])
    report_root = Path(report_dir).resolve()
    report_root.mkdir(parents=True, exist_ok=True)
    file_name = f"compliance-{snapshot['id']}-{export_id}.{report_format}"
    final_path = (report_root / file_name).resolve()
    temporary_path = report_root / f".{file_name}.tmp"
    if final_path.parent != report_root:
        raise ReportGenerationError("invalid report export path", export)
    try:
        content = render_compliance_report(snapshot, report_format, title)
        if not content or len(content) > MAX_REPORT_EXPORT_BYTES:
            raise ValueError("report export size is outside the allowed range")
        temporary_path.write_bytes(content)
        temporary_path.replace(final_path)
        export = store.finish_report_export(
            export_id,
            state="completed",
            file_name=file_name,
            file_path=str(final_path),
            content_type=REPORT_CONTENT_TYPES[report_format],
            byte_count=len(content),
            sha256=hashlib.sha256(content).hexdigest(),
        )
    except (OSError, ValueError) as exc:
        temporary_path.unlink(missing_ok=True)
        export = store.finish_report_export(
            export_id,
            state="failed",
            error_text=f"{type(exc).__name__}: {str(exc)[:2000]}",
        )
        raise ReportGenerationError(str(exc), export) from exc
    return snapshot, export


def render_compliance_report(
    snapshot: dict[str, Any], report_format: str, title: str | None = None
) -> bytes:
    if report_format == "json":
        return _render_json(snapshot, title)
    if report_format == "csv":
        return _render_csv(snapshot, title)
    if report_format == "pdf":
        return _render_pdf(snapshot, title)
    raise ValueError("unsupported report format")


def _render_json(snapshot: dict[str, Any], title: str | None) -> bytes:
    payload = {
        "schema_version": "wsus-research-compliance-report-v1",
        "title": title or "Compliance Summary",
        "snapshot": snapshot,
    }
    return (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _render_csv(snapshot: dict[str, Any], title: str | None) -> bytes:
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(["schema_version", "wsus-research-compliance-report-v1"])
    writer.writerow(["title", title or "Compliance Summary"])
    writer.writerow(["snapshot_id", snapshot["id"]])
    writer.writerow(["created_at", snapshot["created_at"]])
    writer.writerow(["scope_type", snapshot["scope_type"]])
    writer.writerow(["scope_id", snapshot.get("scope_id") or ""])
    writer.writerow(["host_count", snapshot["host_count"]])
    writer.writerow(["update_count", snapshot["update_count"]])
    writer.writerow(["host_update_pair_count", snapshot["host_update_pair_count"]])
    writer.writerow(["known_evidence_count", snapshot["known_evidence_count"]])
    writer.writerow(["evidence_state", snapshot["evidence_state"]])
    writer.writerow([])
    writer.writerow(["state", "count", "percent_of_pairs"])
    total = int(snapshot["host_update_pair_count"])
    for state, count in snapshot["states"].items():
        percentage = (int(count) * 100 / total) if total else 0
        writer.writerow([state, count, f"{percentage:.4f}"])
    return output.getvalue().encode("utf-8")


def _render_pdf(snapshot: dict[str, Any], title: str | None) -> bytes:
    output = io.BytesIO()
    document = SimpleDocTemplate(
        output,
        pagesize=letter,
        rightMargin=0.55 * inch,
        leftMargin=0.55 * inch,
        topMargin=0.55 * inch,
        bottomMargin=0.55 * inch,
        title=title or "Compliance Summary",
        author="WSUS Research Service",
    )
    styles = getSampleStyleSheet()
    heading = ParagraphStyle(
        "ReportHeading",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=17,
        leading=21,
        alignment=TA_LEFT,
        textColor=colors.HexColor("#1B1B1B"),
        spaceAfter=10,
    )
    small = ParagraphStyle(
        "ReportSmall",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#404040"),
    )
    story: list[Any] = [Paragraph(escape(title or "Compliance Summary"), heading)]
    scope_label = f"{snapshot['scope_type']}: {snapshot.get('scope_id') or 'all'}"
    story.append(
        Paragraph(
            f"Snapshot {snapshot['id']} | {escape(scope_label)} | {escape(str(snapshot['created_at']))}",
            small,
        )
    )
    story.append(Spacer(1, 0.18 * inch))

    metrics = [
        ["Hosts", "Updates", "Host/update pairs", "Known evidence"],
        [
            str(snapshot["host_count"]),
            str(snapshot["update_count"]),
            str(snapshot["host_update_pair_count"]),
            str(snapshot["known_evidence_count"]),
        ],
    ]
    metrics_table = Table(metrics, colWidths=[1.55 * inch] * 4)
    metrics_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8EDF2")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#202020")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTNAME", (0, 1), (-1, 1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#AAB3BC")),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.extend([metrics_table, Spacer(1, 0.2 * inch)])

    total = int(snapshot["host_update_pair_count"])
    state_rows = [["State", "Count", "Percent"]]
    for state, count in snapshot["states"].items():
        percentage = (int(count) * 100 / total) if total else 0
        state_rows.append([state.replace("_", " ").title(), str(count), f"{percentage:.2f}%"])
    state_table = Table(state_rows, colWidths=[3.8 * inch, 1.2 * inch, 1.2 * inch], repeatRows=1)
    state_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263746")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("ALIGN", (1, 1), (-1, -1), "RIGHT"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F4F6F8")]),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#B7C0C8")),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.extend([state_table, Spacer(1, 0.18 * inch)])
    story.append(
        Paragraph(
            "Unknown values are retained as explicit host/update pairs. "
            f"Evidence state: {escape(str(snapshot['evidence_state']))}. "
            f"Latest observed evidence: {escape(str(snapshot.get('source_max_observed_at') or 'none'))}.",
            small,
        )
    )
    document.build(story)
    return output.getvalue()
