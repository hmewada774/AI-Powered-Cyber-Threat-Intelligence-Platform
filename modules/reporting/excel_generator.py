import io
import logging
from datetime import datetime
from typing import Any, Dict, List, Optional

from openpyxl import Workbook
from openpyxl.styles import (
    Alignment,
    Border,
    Font,
    PatternFill,
    Side,
    numbers,
)
from openpyxl.utils import get_column_letter

logger = logging.getLogger("modules.reporting.excel")

HEADER_FONT = Font(bold=True, color="FFFFFF", size=11, name="Calibri")
HEADER_FILL = PatternFill(start_color="1E3A5F", end_color="1E3A5F", fill_type="solid")
TITLE_FONT = Font(bold=True, size=14, color="1E3A5F", name="Calibri")
BODY_FONT = Font(size=10, color="1E293B", name="Calibri")
BODY_FONT_LIGHT = Font(size=10, color="475569", name="Calibri")

THIN_BORDER = Border(
    left=Side(style="thin", color="CBD5E1"),
    right=Side(style="thin", color="CBD5E1"),
    top=Side(style="thin", color="CBD5E1"),
    bottom=Side(style="thin", color="CBD5E1"),
)

ALT_FILL = PatternFill(start_color="F1F5F9", end_color="F1F5F9", fill_type="solid")
WHITE_FILL = PatternFill(start_color="FFFFFF", end_color="FFFFFF", fill_type="solid")


def _style_header_row(ws, row: int, num_cols: int):
    for col in range(1, num_cols + 1):
        cell = ws.cell(row=row, column=col)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="left", vertical="center", wrap_text=True)
        cell.border = THIN_BORDER


def _style_data_rows(ws, start_row: int, end_row: int, num_cols: int):
    for r in range(start_row, end_row + 1):
        fill = ALT_FILL if (r - start_row) % 2 == 0 else WHITE_FILL
        for c in range(1, num_cols + 1):
            cell = ws.cell(row=r, column=c)
            cell.font = BODY_FONT
            cell.fill = fill
            cell.alignment = Alignment(horizontal="left", vertical="center", wrap_text=True)
            cell.border = THIN_BORDER


def _auto_width(ws, min_width: int = 10, max_width: int = 50):
    for col_cells in ws.columns:
        col_letter = get_column_letter(col_cells[0].column)
        lengths = []
        for cell in col_cells:
            if cell.value:
                lengths.append(len(str(cell.value)))
        best = max(lengths) + 2 if lengths else min_width
        ws.column_dimensions[col_letter].width = max(min_width, min(best, max_width))


def _make_title_section(ws, target: str, data: Dict[str, Any], start_row: int = 1):
    ws.cell(row=start_row, column=1, value=f"IOC Intelligence Report - {target}").font = TITLE_FONT
    ws.merge_cells(start_row=start_row, start_column=1, end_row=start_row, end_column=4)
    ws.cell(row=start_row + 1, column=1,
            value=f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC").font = BODY_FONT_LIGHT
    ws.merge_cells(start_row=start_row + 1, start_column=1, end_row=start_row + 1, end_column=4)


class ExcelReportGenerator:
    """Professional Excel workbook generator for threat intelligence data using openpyxl."""

    def generate_single_target(self, target: str, data: Dict[str, Any]) -> bytes:
        wb = Workbook()
        self._build_ioc_intelligence(wb.active, target, data)
        ws2 = wb.create_sheet("Risk Scores")
        self._build_risk_scores(ws2, data)
        ws1 = wb["IOC Intelligence"]
        ws1.sheet_properties.tabColor = "1E3A5F"
        ws2.sheet_properties.tabColor = "EF4444"
        buf = io.BytesIO()
        wb.save(buf)
        return buf.getvalue()

    def generate_multi_target(self, entries: List[Dict[str, Any]]) -> bytes:
        wb = Workbook()
        self._build_search_history(wb.active, entries)
        buf = io.BytesIO()
        wb.save(buf)
        return buf.getvalue()

    def generate_full(
        self,
        target: str,
        analysis_data: Dict[str, Any],
        history_entries: Optional[List[Dict[str, Any]]] = None,
    ) -> bytes:
        wb = Workbook()
        self._build_ioc_intelligence(wb.active, target, analysis_data)
        ws2 = wb.create_sheet("Risk Scores")
        self._build_risk_scores(ws2, analysis_data)
        ws3 = wb.create_sheet("Search History")
        self._build_search_history(ws3, history_entries or [])
        wb.active = 0
        buf = io.BytesIO()
        wb.save(buf)
        return buf.getvalue()

    # ==========================================
    # SHEETS
    # ==========================================

    def _build_search_history(self, ws, entries: List[Dict[str, Any]]):
        ws.title = "Search History"
        _make_title_section(ws, "Search History", {}, 1)

        headers = ["Target", "Type", "User", "Timestamp"]
        header_row = 4
        for c, h in enumerate(headers, 1):
            ws.cell(row=header_row, column=c, value=h)
        _style_header_row(ws, header_row, len(headers))

        if entries:
            for i, entry in enumerate(entries):
                r = header_row + 1 + i
                ws.cell(row=r, column=1, value=entry.get("query_target", ""))
                ws.cell(row=r, column=2, value=entry.get("query_type", ""))
                ws.cell(row=r, column=3, value=entry.get("username", "admin"))
                ts = str(entry.get("queried_at", ""))[:19]
                ws.cell(row=r, column=4, value=ts)
            _style_data_rows(ws, header_row + 1, header_row + len(entries), len(headers))
        else:
            ws.cell(row=header_row + 1, column=1, value="No history records found.").font = BODY_FONT_LIGHT

        _auto_width(ws)

    def _build_ioc_intelligence(self, ws, target: str, data: Dict[str, Any]):
        ws.title = "IOC Intelligence"
        _make_title_section(ws, target, data, 1)

        row = 4
        is_ip = bool(data.get("ip_address"))

        summary_headers = ["Field", "Value"]
        ws.cell(row=row, column=1, value="Summary").font = TITLE_FONT
        ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=2)
        row += 1

        summary_data = [
            ("Threat Score", f"{data.get('threat_score', 0)}/100"),
            ("Classification", data.get("classification", "Safe")),
            ("Cached", "Yes" if data.get("cached") else "No"),
            ("Analyzed At", str(data.get("analyzed_at", ""))[:19]),
        ]

        for c, h in enumerate(summary_headers, 1):
            ws.cell(row=row, column=c, value=h)
        _style_header_row(ws, row, 2)
        row += 1

        for i, (field, value) in enumerate(summary_data):
            ws.cell(row=row + i, column=1, value=field)
            ws.cell(row=row + i, column=2, value=value)
        _style_data_rows(ws, row, row + len(summary_data) - 1, 2)
        row += len(summary_data) + 1

        if is_ip:
            row = self._write_ip_intel(ws, data, row)
        else:
            row = self._write_domain_intel(ws, data, row)

        ws.cell(row=row, column=1, value="AI Analysis").font = TITLE_FONT
        ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=4)
        row += 1

        ai_sections = [
            ("Executive Summary", "ai_executive_summary"),
            ("Threat Assessment", "ai_threat_assessment"),
            ("SOC Analyst Notes", "ai_soc_notes"),
        ]
        for label, key in ai_sections:
            val = data.get(key, "")
            if val:
                ws.cell(row=row, column=1, value=label).font = Font(bold=True, size=10, color="1E3A5F")
                ws.cell(row=row, column=2, value=val)
                ws.cell(row=row, column=2).alignment = Alignment(wrap_text=True, vertical="top")
                ws.merge_cells(start_row=row, start_column=2, end_row=row, end_column=4)
                row += 1

        risk_factors = data.get("ai_risk_factors", [])
        if risk_factors:
            ws.cell(row=row, column=1, value="Risk Factors").font = Font(bold=True, size=10, color="1E3A5F")
            ws.cell(row=row, column=2, value="; ".join(risk_factors))
            ws.cell(row=row, column=2).alignment = Alignment(wrap_text=True, vertical="top")
            ws.merge_cells(start_row=row, start_column=2, end_row=row, end_column=4)
            row += 1

        actions = data.get("ai_recommended_actions", [])
        if actions:
            ws.cell(row=row, column=1, value="Recommended Actions").font = Font(bold=True, size=10, color="1E3A5F")
            ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=1)
            action_text = "\n".join(f"{i+1}. {a}" for i, a in enumerate(actions))
            ws.cell(row=row, column=2, value=action_text)
            ws.cell(row=row, column=2).alignment = Alignment(wrap_text=True, vertical="top")
            ws.merge_cells(start_row=row, start_column=2, end_row=row, end_column=4)
            row += 1

        mitre = data.get("ai_mitre_attack_mapping", [])
        if mitre:
            row += 1
            mitre_headers = ["Tactic", "Technique ID", "Technique Name", "Description"]
            for c, h in enumerate(mitre_headers, 1):
                ws.cell(row=row, column=c, value=h)
            _style_header_row(ws, row, 4)
            row += 1
            for m in mitre:
                ws.cell(row=row, column=1, value=m.get("tactic", ""))
                ws.cell(row=row, column=2, value=m.get("technique_id", ""))
                ws.cell(row=row, column=3, value=m.get("technique_name", ""))
                ws.cell(row=row, column=4, value=m.get("description", ""))
                ws.cell(row=row, column=4).alignment = Alignment(wrap_text=True, vertical="top")
                row += 1
            _style_data_rows(ws, row - len(mitre), row - 1, 4)

        _auto_width(ws)

    def _write_ip_intel(self, ws, data: Dict[str, Any], row: int) -> int:
        ws.cell(row=row, column=1, value="IP Intelligence").font = TITLE_FONT
        ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=4)
        row += 1

        ip_fields = [
            ("IP Address", "ip_address"),
            ("Abuse Confidence Score", "abuse_confidence_score", lambda v: f"{v}%"),
            ("Total Reports", "total_reports"),
            ("Country", "country"),
            ("Region", "region"),
            ("City", "city"),
            ("ISP", "isp"),
            ("ASN", "asn"),
            ("Organization", "organization"),
        ]
        for c, h in enumerate(["Field", "Value"], 1):
            ws.cell(row=row, column=c, value=h)
        _style_header_row(ws, row, 2)
        row += 1

        for field_def in ip_fields:
            key = field_def[1]
            val = data.get(key)
            display_val = val if val is not None else "N/A"
            if len(field_def) > 2:
                display_val = field_def[2](val) if val is not None else "N/A"
            ws.cell(row=row, column=1, value=field_def[0])
            ws.cell(row=row, column=2, value=str(display_val))
            row += 1

        _style_data_rows(ws, row - len(ip_fields), row - 1, 2)

        lat, lon = data.get("latitude"), data.get("longitude")
        if lat is not None and lon is not None:
            ws.cell(row=row, column=1, value="Coordinates")
            ws.cell(row=row, column=2, value=f"{lat}, {lon}")
            old_start = row - len(ip_fields)
            _style_data_rows(ws, row, row, 2)
            row += 1

        row += 1
        return row

    def _write_domain_intel(self, ws, data: Dict[str, Any], row: int) -> int:
        ws.cell(row=row, column=1, value="Domain Intelligence").font = TITLE_FONT
        ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=4)
        row += 1

        dom_fields = [
            ("Domain Name", "domain_name"),
            ("Registrar", "registrar"),
            ("Age (days)", "domain_age_days"),
            ("Creation Date", "creation_date"),
            ("Expiration Date", "expiration_date"),
        ]
        for c, h in enumerate(["Field", "Value"], 1):
            ws.cell(row=row, column=c, value=h)
        _style_header_row(ws, row, 2)
        row += 1
        for field_def in dom_fields:
            key = field_def[1]
            val = data.get(key)
            display = str(val)[:19] if val else "N/A"
            ws.cell(row=row, column=1, value=field_def[0])
            ws.cell(row=row, column=2, value=display)
            row += 1
        _style_data_rows(ws, row - len(dom_fields), row - 1, 2)
        row += 1

        ws.cell(row=row, column=1, value="DNS Records").font = TITLE_FONT
        ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=4)
        row += 1

        dns_categories = [
            ("A Records", "a_records"),
            ("MX Records", "mx_records"),
            ("NS Records", "ns_records"),
            ("TXT Records", "txt_records"),
        ]
        for cat_label, cat_key in dns_categories:
            recs = data.get(cat_key, [])
            value = ", ".join(recs) if recs else "None"
            ws.cell(row=row, column=1, value=cat_label).font = Font(bold=True, size=10)
            ws.cell(row=row, column=2, value=value)
            ws.merge_cells(start_row=row, start_column=2, end_row=row, end_column=4)
            ws.cell(row=row, column=2).alignment = Alignment(wrap_text=True, vertical="top")
            row += 1

        risk_indicators = data.get("risk_indicators", [])
        if risk_indicators:
            row += 1
            ws.cell(row=row, column=1, value="Risk Indicators").font = TITLE_FONT
            ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=4)
            row += 1
            for ri in risk_indicators:
                ws.cell(row=row, column=1, value="⚠")
                ws.cell(row=row, column=2, value=ri)
                ws.merge_cells(start_row=row, start_column=2, end_row=row, end_column=4)
                row += 1

        row += 1
        return row

    def _build_risk_scores(self, ws, data: Dict[str, Any]):
        ws.title = "Risk Scores"
        _make_title_section(ws, data.get("ip_address") or data.get("domain_name", "Unknown"), data, 1)

        row = 4
        ws.cell(row=row, column=1, value="Overall Score").font = TITLE_FONT
        ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=4)
        row += 1

        for c, h in enumerate(["Metric", "Value"], 1):
            ws.cell(row=row, column=c, value=h)
        _style_header_row(ws, row, 2)
        row += 1

        overall = [
            ("Threat Score", f"{data.get('threat_score', 0)}/100"),
            ("Classification", data.get("classification", "Safe")),
            ("Cached", "Yes" if data.get("cached") else "No"),
        ]
        for i, (field, value) in enumerate(overall):
            ws.cell(row=row + i, column=1, value=field)
            ws.cell(row=row + i, column=2, value=value)
        _style_data_rows(ws, row, row + len(overall) - 1, 2)
        row += len(overall) + 1

        breakdown = data.get("scoring_breakdown", {})
        if breakdown:
            ws.cell(row=row, column=1, value="Scoring Breakdown").font = TITLE_FONT
            ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=4)
            row += 1

            bd_headers = ["Component", "Raw Score", "Weight (%)", "Contribution"]
            for c, h in enumerate(bd_headers, 1):
                ws.cell(row=row, column=c, value=h)
            _style_header_row(ws, row, 4)
            row += 1

            for comp_name, comp_info in breakdown.items():
                ws.cell(row=row, column=1, value=comp_name)
                ws.cell(row=row, column=2, value=comp_info.get("raw_score", 0))
                ws.cell(row=row, column=3, value=comp_info.get("relative_weight_percent", 0))
                ws.cell(row=row, column=4, value=round(comp_info.get("contribution", 0), 2))
                row += 1
            _style_data_rows(ws, row - len(breakdown), row - 1, 4)
            row += 1

        ws.cell(row=row, column=1, value="AI Analysis Summary").font = TITLE_FONT
        ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=4)
        row += 1

        summary = data.get("ai_executive_summary", "")
        if summary:
            ws.cell(row=row, column=1, value="Executive Summary").font = Font(bold=True, size=10, color="1E3A5F")
            ws.cell(row=row, column=2, value=summary)
            ws.cell(row=row, column=2).alignment = Alignment(wrap_text=True, vertical="top")
            ws.merge_cells(start_row=row, start_column=2, end_row=row + 2, end_column=4)
            row += 3

        _auto_width(ws)
