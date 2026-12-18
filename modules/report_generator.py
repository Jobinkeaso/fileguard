"""ReportLab PDF security assessment report generator for FileGuard Module 6."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from database.models import (
    list_audit_logs,
    list_monitored_directories,
    list_monitored_files,
    list_security_events,
    verify_audit_chain,
)
from modules.statistics import compute_statistics_from_db

SAFE_REPORT_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+\.pdf$")


@dataclass(frozen=True)
class GeneratedReport:
    """Metadata describing a generated PDF security report."""

    report_id: str
    filename: str
    file_path: str
    generated_at: str
    generated_by: str
    size_bytes: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_id": self.report_id,
            "filename": self.filename,
            "file_path": self.file_path,
            "generated_at": self.generated_at,
            "generated_by": self.generated_by,
            "size_bytes": self.size_bytes,
        }


class SecurityReportGenerator:
    """Generates downloadable ReportLab PDF security reports from live FileGuard data."""

    def __init__(self, db_path: str | Path, reports_dir: str | Path) -> None:
        self.db_path = Path(db_path).resolve(strict=False)
        self.reports_dir = Path(reports_dir).resolve(strict=False)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def get_report_path(self, filename: str) -> Path:
        """Validate report filename safely and ensure containment inside reports_dir."""
        cleaned = str(filename or "").strip()
        if not SAFE_REPORT_NAME_RE.match(cleaned) or ".." in cleaned:
            raise ValueError("Invalid report filename.")
        candidate = (self.reports_dir / cleaned).resolve(strict=False)
        if candidate.parent != self.reports_dir:
            raise ValueError("Report path escapes authorized reports directory.")
        if not candidate.exists() or not candidate.is_file():
            raise FileNotFoundError(f"Report '{cleaned}' not found.")
        return candidate

    def list_reports(self) -> List[Dict[str, Any]]:
        """List available generated PDF reports ordered newest first."""
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        items: List[Dict[str, Any]] = []
        for entry in self.reports_dir.iterdir():
            if entry.is_file() and entry.suffix.lower() == ".pdf":
                stat = entry.stat()
                items.append(
                    {
                        "filename": entry.name,
                        "size_bytes": int(stat.st_size),
                        "created_at": datetime.fromtimestamp(
                            stat.st_mtime, tz=timezone.utc
                        ).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                )
        items.sort(key=lambda r: r["created_at"], reverse=True)
        return items

    def generate_pdf_report(
        self,
        generated_by: str = "admin",
        monitoring_running: bool = False,
        title: str = "FileGuard – File Integrity Security Assessment Report",
    ) -> GeneratedReport:
        """Render a comprehensive ReportLab PDF report and save it under reports_dir."""
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        now_dt = datetime.now(timezone.utc)
        generated_at = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        report_id = uuid.uuid4().hex[:8].upper()
        filename = f"fileguard_report_{now_dt.strftime('%Y%m%d_%H%M%S')}_{report_id}.pdf"
        out_path = self.reports_dir / filename

        stats = compute_statistics_from_db(self.db_path)
        kpis = stats["kpis"]
        directories = list_monitored_directories(self.db_path)
        files = list_monitored_files(self.db_path, limit=250)
        events = list_security_events(self.db_path, limit=200)
        audit_logs = list_audit_logs(self.db_path, limit=100)
        audit_chain = verify_audit_chain(self.db_path)

        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            "FGTitle",
            parent=styles["Heading1"],
            fontSize=18,
            textColor=colors.HexColor("#0f172a"),
            spaceAfter=4,
        )
        subtitle_style = ParagraphStyle(
            "FGSubtitle",
            parent=styles["Normal"],
            fontSize=9.5,
            textColor=colors.HexColor("#475569"),
            spaceAfter=14,
        )
        section_style = ParagraphStyle(
            "FGSection",
            parent=styles["Heading2"],
            fontSize=12.5,
            textColor=colors.HexColor("#0369a1"),
            spaceBefore=12,
            spaceAfter=6,
        )
        cell_style = ParagraphStyle(
            "FGCell",
            parent=styles["Normal"],
            fontSize=7.8,
            leading=9.6,
            textColor=colors.HexColor("#0f172a"),
        )
        cell_bold = ParagraphStyle(
            "FGCellBold",
            parent=cell_style,
            fontName="Helvetica-Bold",
        )

        doc = SimpleDocTemplate(
            str(out_path),
            pagesize=letter,
            leftMargin=0.55 * inch,
            rightMargin=0.55 * inch,
            topMargin=0.55 * inch,
            bottomMargin=0.55 * inch,
            title=title,
            author="FileGuard FIM",
        )

        story: List[Any] = [
            Paragraph(title, title_style),
            Paragraph(
                f"Report ID: <b>{report_id}</b> &nbsp;|&nbsp; "
                f"Generated At: <b>{generated_at}</b> &nbsp;|&nbsp; "
                f"Generated By: <b>{generated_by}</b>",
                subtitle_style,
            ),
        ]

        # 1. Monitoring Summary
        story.append(Paragraph("1. Monitoring & Integrity Summary", section_style))
        summary_data = [
            ["Metric", "Value", "Metric", "Value"],
            [
                "Monitoring Service",
                "ACTIVE" if monitoring_running else "STOPPED",
                "Overall Integrity",
                str(kpis["integrity_verification_status"]).upper(),
            ],
            [
                "Monitored Folders",
                str(kpis["total_monitored_folders"]),
                "Monitored Files",
                str(kpis["total_monitored_files"]),
            ],
            [
                "Verified Files",
                str(kpis["verified_files"]),
                "Integrity Violations (Modified)",
                str(kpis["modified_files"]),
            ],
            [
                "Newly Created (Unbaselined)",
                str(kpis["newly_created_files"]),
                "Deleted / Missing Files",
                str(kpis["deleted_files"]),
            ],
            [
                "Total Security Alerts",
                str(kpis["total_security_alerts"]),
                "Audit Hash Chain",
                "INTACT" if audit_chain["valid"] else "TAMPERED",
            ],
        ]
        summary_tbl = Table(summary_data, colWidths=[1.85 * inch, 1.55 * inch, 2.0 * inch, 1.8 * inch])
        summary_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(summary_tbl)
        story.append(Spacer(1, 8))

        # 2. Severity Distribution
        story.append(Paragraph("2. Alert Severity Distribution", section_style))
        total_alerts = max(1, kpis["total_security_alerts"])
        sev_rows = [
            ["Severity", "Alert Count", "Share of Total"],
            [
                "Critical",
                str(kpis["critical_alerts"]),
                f"{(kpis['critical_alerts'] / total_alerts) * 100:.1f}%" if kpis["total_security_alerts"] else "0.0%",
            ],
            [
                "High",
                str(kpis["high_alerts"]),
                f"{(kpis['high_alerts'] / total_alerts) * 100:.1f}%" if kpis["total_security_alerts"] else "0.0%",
            ],
            [
                "Medium",
                str(kpis["medium_alerts"]),
                f"{(kpis['medium_alerts'] / total_alerts) * 100:.1f}%" if kpis["total_security_alerts"] else "0.0%",
            ],
            [
                "Low",
                str(kpis["low_alerts"]),
                f"{(kpis['low_alerts'] / total_alerts) * 100:.1f}%" if kpis["total_security_alerts"] else "0.0%",
            ],
        ]
        sev_tbl = Table(sev_rows, colWidths=[2.4 * inch, 2.4 * inch, 2.4 * inch])
        sev_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(sev_tbl)

        # 3. Monitored Directories
        story.append(Paragraph("3. Monitored Directories", section_style))
        if directories:
            dir_rows = [["Label", "Directory Path", "Recursive", "Files", "Active"]]
            for d in directories[:50]:
                dir_rows.append(
                    [
                        Paragraph(str(d.get("label") or "-"), cell_style),
                        Paragraph(str(d.get("path", "")), cell_style),
                        "Yes" if d.get("recursive") else "No",
                        str(d.get("file_count", 0)),
                        "Yes" if d.get("is_active") else "No",
                    ]
                )
            dir_tbl = Table(
                dir_rows,
                colWidths=[1.3 * inch, 3.8 * inch, 0.7 * inch, 0.65 * inch, 0.75 * inch],
                repeatRows=1,
            )
            dir_tbl.setStyle(self._grid_table_style())
            story.append(dir_tbl)
        else:
            story.append(Paragraph("No monitored directories registered.", cell_style))

        # 4. Monitored Files & Integrity Verification Results
        story.append(
            Paragraph("4. Monitored Files & Integrity Verification Results", section_style)
        )
        if files:
            file_rows = [["File Name", "Path", "Size (B)", "Status", "Current / Baseline SHA-256"]]
            for f in files[:100]:
                cur_h = (f.get("current_hash") or "N/A")[:20]
                base_h = (f.get("baseline_hash") or "N/A")[:20]
                hash_txt = f"Cur: {cur_h}...<br/>Base: {base_h}..."
                file_rows.append(
                    [
                        Paragraph(str(f.get("file_name", "")), cell_bold),
                        Paragraph(str(f.get("file_path", "")), cell_style),
                        str(f.get("file_size", 0)),
                        Paragraph(str(f.get("integrity_status", "")).upper(), cell_bold),
                        Paragraph(hash_txt, cell_style),
                    ]
                )
            file_tbl = Table(
                file_rows,
                colWidths=[1.15 * inch, 2.55 * inch, 0.65 * inch, 0.9 * inch, 1.95 * inch],
                repeatRows=1,
            )
            file_tbl.setStyle(self._grid_table_style())
            story.append(file_tbl)
        else:
            story.append(Paragraph("No monitored files recorded.", cell_style))

        # 5. Security Alerts & File Modification Events
        story.append(
            Paragraph("5. Security Alerts & File Modification Events", section_style)
        )
        if events:
            ev_rows = [["ID", "Timestamp", "Severity", "Event Type", "Target / Details"]]
            for e in events[:100]:
                ev_rows.append(
                    [
                        f"#{e.get('id')}",
                        Paragraph(str(e.get("created_at", ""))[:19], cell_style),
                        Paragraph(str(e.get("severity", "")), cell_bold),
                        Paragraph(str(e.get("event_type", "")), cell_style),
                        Paragraph(
                            f"<b>{e.get('file_name', '')}</b> ({e.get('status', 'open')}): "
                            f"{e.get('details', '')}",
                            cell_style,
                        ),
                    ]
                )
            ev_tbl = Table(
                ev_rows,
                colWidths=[0.45 * inch, 1.15 * inch, 0.75 * inch, 1.25 * inch, 3.6 * inch],
                repeatRows=1,
            )
            ev_tbl.setStyle(self._grid_table_style())
            story.append(ev_tbl)
        else:
            story.append(Paragraph("No security alerts recorded.", cell_style))

        # 6. Audit Activity Summary
        story.append(Paragraph("6. Audit Activity Summary", section_style))
        story.append(
            Paragraph(
                f"Chain Verification: <b>{'VALID' if audit_chain['valid'] else 'BROKEN'}</b> "
                f"({audit_chain['reason']})",
                cell_style,
            )
        )
        story.append(Spacer(1, 4))
        if audit_logs:
            aud_rows = [["ID", "Timestamp", "User", "Activity", "Details"]]
            for log in audit_logs[:60]:
                aud_rows.append(
                    [
                        f"#{log.get('id')}",
                        Paragraph(str(log.get("created_at", ""))[:19], cell_style),
                        Paragraph(str(log.get("actor_username", "")), cell_style),
                        Paragraph(str(log.get("action", "")), cell_bold),
                        Paragraph(str(log.get("details", "")), cell_style),
                    ]
                )
            aud_tbl = Table(
                aud_rows,
                colWidths=[0.45 * inch, 1.15 * inch, 0.9 * inch, 1.45 * inch, 3.25 * inch],
                repeatRows=1,
            )
            aud_tbl.setStyle(self._grid_table_style())
            story.append(aud_tbl)

        doc.build(story)
        return GeneratedReport(
            report_id=report_id,
            filename=filename,
            file_path=str(out_path),
            generated_at=generated_at,
            generated_by=generated_by,
            size_bytes=int(out_path.stat().st_size),
        )

    @staticmethod
    def _grid_table_style() -> TableStyle:
        return TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]
        )
