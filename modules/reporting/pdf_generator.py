import io
import logging
from datetime import datetime
from typing import Any, Dict, List, Optional

from reportlab.lib import colors
from reportlab.lib.colors import HexColor
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch, mm
from reportlab.platypus import (
    Flowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

logger = logging.getLogger("modules.reporting.pdf")


class SeverityBar(Flowable):
    """Custom flowable that draws a horizontal severity bar (green→amber→red) with indicator."""

    def __init__(self, score: int, width: float = 400, height: float = 24):
        super().__init__()
        self.score = max(0, min(100, score))
        self.bar_width = width
        self.bar_height = height
        self.width = width + 60
        self.height = height + 20

    def draw(self):
        c = self.canv
        x = 30
        y = 10
        w = self.bar_width
        h = self.bar_height

        segments = [
            (0, 30, HexColor("#22c55e")),
            (30, 60, HexColor("#eab308")),
            (60, 100, HexColor("#ef4444")),
        ]

        for start, end, color in segments:
            frac_start = start / 100.0
            frac_end = end / 100.0
            sw = (frac_end - frac_start) * w
            sx = x + frac_start * w
            c.setFillColor(color)
            c.roundRect(sx, y, sw, h, 2, fill=1, stroke=0)

        indicator_x = x + (self.score / 100.0) * w
        c.setFillColor(HexColor("#0f172a"))
        c.setStrokeColor(colors.white)
        c.setLineWidth(2)
        c.circle(indicator_x, y + h / 2, 8, fill=1, stroke=1)

        c.setFillColor(colors.white)
        c.setFont("Helvetica-Bold", 9)
        c.drawCentredString(indicator_x, y + h / 2 - 3.5, str(self.score))


class PDFReportGenerator:
    """Professional PDF threat report generator using reportlab."""

    PAGE_WIDTH, PAGE_HEIGHT = A4
    MARGIN = 50

    SEVERITY_COLORS = {
        "safe": HexColor("#22c55e"),
        "low": HexColor("#22c55e"),
        "suspicious": HexColor("#eab308"),
        "medium": HexColor("#f97316"),
        "high": HexColor("#ef4444"),
        "malicious": HexColor("#dc2626"),
        "critical": HexColor("#7c3aed"),
    }

    def __init__(self):
        self.styles = getSampleStyleSheet()
        self._build_styles()

    def _build_styles(self):
        self.style_title = ParagraphStyle(
            "ReportTitle", parent=self.styles["Title"],
            fontSize=26, leading=32, textColor=HexColor("#f1f5f9"),
            spaceAfter=4, alignment=TA_CENTER, fontName="Helvetica-Bold",
        )
        self.style_subtitle = ParagraphStyle(
            "ReportSubtitle", parent=self.styles["Normal"],
            fontSize=12, leading=16, textColor=HexColor("#94a3b8"),
            alignment=TA_CENTER, spaceAfter=20,
        )
        self.style_h1 = ParagraphStyle(
            "H1", parent=self.styles["Heading1"],
            fontSize=18, leading=24, textColor=HexColor("#3b82f6"),
            spaceBefore=16, spaceAfter=8, fontName="Helvetica-Bold",
        )
        self.style_h2 = ParagraphStyle(
            "H2", parent=self.styles["Heading2"],
            fontSize=14, leading=18, textColor=HexColor("#e2e8f0"),
            spaceBefore=12, spaceAfter=6, fontName="Helvetica-Bold",
        )
        self.style_body = ParagraphStyle(
            "Body", parent=self.styles["Normal"],
            fontSize=10, leading=15, textColor=HexColor("#cbd5e1"),
            spaceAfter=6,
        )
        self.style_body_small = ParagraphStyle(
            "BodySmall", parent=self.styles["Normal"],
            fontSize=8, leading=11, textColor=HexColor("#94a3b8"),
        )
        self.style_score = ParagraphStyle(
            "Score", parent=self.styles["Normal"],
            fontSize=36, leading=42, textColor=HexColor("#f1f5f9"),
            alignment=TA_CENTER, fontName="Helvetica-Bold",
        )
        self.style_score_label = ParagraphStyle(
            "ScoreLabel", parent=self.styles["Normal"],
            fontSize=12, leading=16, textColor=HexColor("#94a3b8"),
            alignment=TA_CENTER,
        )
        self.style_footer = ParagraphStyle(
            "Footer", parent=self.styles["Normal"],
            fontSize=7, leading=9, textColor=HexColor("#475569"),
            alignment=TA_CENTER,
        )

    def generate(self, target: str, data: Dict[str, Any]) -> bytes:
        buf = io.BytesIO()
        doc = SimpleDocTemplate(
            buf, pagesize=A4,
            leftMargin=self.MARGIN, rightMargin=self.MARGIN,
            topMargin=40, bottomMargin=40,
            title=f"Threat Report - {target}",
            author="Threat Intelligence Platform",
        )

        story = []
        self._build_cover(story, target, data)
        story.append(PageBreak())
        self._build_executive_summary(story, data)
        story.append(PageBreak())
        self._build_ioc_details(story, data)
        story.append(PageBreak())
        self._build_threat_score(story, data)
        story.append(PageBreak())
        self._build_ai_analysis(story, data)

        doc.build(
            story,
            onFirstPage=self._header_footer,
            onLaterPages=self._header_footer,
        )
        return buf.getvalue()

    # ==========================================
    # SECTIONS
    # ==========================================

    def _build_cover(self, story: List[Flowable], target: str, data: Dict[str, Any]):
        classification = data.get("classification", "Safe")
        score = data.get("threat_score", 0)
        severity_color = self.SEVERITY_COLORS.get(classification.lower(), HexColor("#6b7280"))

        story.append(Spacer(1, 80))
        story.append(Paragraph("🛡️", self.style_title))
        story.append(Spacer(1, 8))
        story.append(Paragraph("Threat Intelligence Report", self.style_title))
        story.append(Spacer(1, 4))
        story.append(Paragraph(f"Target: <b>{target}</b>", self.style_subtitle))
        story.append(Spacer(1, 6))

        severity_style = ParagraphStyle(
            "Sev", parent=self.styles["Normal"],
            fontSize=16, leading=22, textColor=severity_color,
            alignment=TA_CENTER, fontName="Helvetica-Bold",
            backColor=HexColor("#1e293b"),
            borderPadding=8, borderWidth=1, borderColor=severity_color,
        )
        story.append(Paragraph(f"{classification.upper()}  |  Score: {score}/100", severity_style))
        story.append(Spacer(1, 12))

        is_ip = bool(data.get("ip_address"))
        ioc_type = "IP Address" if is_ip else "Domain Name"
        ioc_value = data.get("ip_address") or data.get("domain_name", target)

        details = [
            ["Report Type", "Threat Intelligence Analysis"],
            ["IOC Type", ioc_type],
            ["IOC Value", ioc_value],
            ["Risk Score", f"{score}/100"],
            ["Classification", classification.upper()],
            ["Generated", datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")],
            ["Data Sources", "AbuseIPDB, IPinfo, WHOIS, DNS, Gemini AI"],
        ]
        t = self._make_table(details, col_widths=[140, 320])
        story.append(t)
        story.append(Spacer(1, 30))

        story.append(SeverityBar(score, width=420, height=20))

    def _build_executive_summary(self, story: List[Flowable], data: Dict[str, Any]):
        story.append(Paragraph("1. Executive Summary", self.style_h1))
        story.append(Spacer(1, 6))

        summary = data.get("ai_executive_summary", "")
        if summary:
            story.append(Paragraph(summary, self.style_body))
        else:
            story.append(Paragraph("No executive summary available from AI analysis.", self.style_body))
        story.append(Spacer(1, 12))

        threat_assessment = data.get("ai_threat_assessment", "")
        if threat_assessment:
            story.append(Paragraph("Threat Assessment", self.style_h2))
            story.append(Paragraph(threat_assessment, self.style_body))

        risk_factors = data.get("ai_risk_factors", [])
        if risk_factors:
            story.append(Paragraph("Key Risk Factors", self.style_h2))
            for i, rf in enumerate(risk_factors, 1):
                story.append(Paragraph(f"<b>{i}.</b> {rf}", self.style_body))

    def _build_ioc_details(self, story: List[Flowable], data: Dict[str, Any]):
        story.append(Paragraph("2. IOC Details", self.style_h1))
        story.append(Spacer(1, 6))

        ip = data.get("ip_address")
        if ip:
            self._build_ip_details(story, data)
        else:
            self._build_domain_details(story, data)

    def _build_ip_details(self, story: List[Flowable], data: Dict[str, Any]):
        story.append(Paragraph("IP Intelligence", self.style_h2))
        rows = [
            ["IP Address", data.get("ip_address", "")],
            ["Abuse Confidence Score", f'{data.get("abuse_confidence_score", 0)}%'],
            ["Total Reports", str(data.get("total_reports", 0))],
            ["Country", data.get("country") or "N/A"],
            ["Region", data.get("region") or "N/A"],
            ["City", data.get("city") or "N/A"],
            ["ISP", data.get("isp") or "N/A"],
            ["ASN", data.get("asn") or "N/A"],
            ["Organization", data.get("organization") or "N/A"],
        ]
        lat, lon = data.get("latitude"), data.get("longitude")
        if lat is not None and lon is not None:
            rows.append(["Coordinates", f"{lat}, {lon}"])
        t = self._make_table(rows)
        story.append(t)

    def _build_domain_details(self, story: List[Flowable], data: Dict[str, Any]):
        story.append(Paragraph("Domain Intelligence", self.style_h2))
        rows = [
            ["Domain Name", data.get("domain_name", "")],
            ["Registrar", data.get("registrar") or "N/A"],
            ["Age (days)", str(data.get("domain_age_days") or "N/A")],
            ["Creation Date", str(data.get("creation_date") or "N/A")[:19]],
            ["Expiration Date", str(data.get("expiration_date") or "N/A")[:19]],
        ]
        t = self._make_table(rows)
        story.append(t)
        story.append(Spacer(1, 10))

        story.append(Paragraph("DNS Records", self.style_h2))
        for label, key in [("A Records", "a_records"), ("MX Records", "mx_records"),
                           ("NS Records", "ns_records"), ("TXT Records", "txt_records")]:
            records = data.get(key, [])
            value = ", ".join(records) if records else "None"
            story.append(Paragraph(f"<b>{label}:</b> {value}", self.style_body))

        risk_indicators = data.get("risk_indicators", [])
        if risk_indicators:
            story.append(Spacer(1, 6))
            story.append(Paragraph("Risk Indicators", self.style_h2))
            for ri in risk_indicators:
                story.append(Paragraph(f"⚠️ {ri}", self.style_body))

    def _build_threat_score(self, story: List[Flowable], data: Dict[str, Any]):
        story.append(Paragraph("3. Threat Score Analysis", self.style_h1))
        story.append(Spacer(1, 6))

        score = data.get("threat_score", 0)
        classification = data.get("classification", "Safe")

        score_color = self.SEVERITY_COLORS.get(classification.lower(), HexColor("#6b7280"))
        score_style = ParagraphStyle(
            "BigScore", parent=self.style_score,
            textColor=score_color,
        )
        story.append(Paragraph(f"{score}/100", score_style))
        story.append(Paragraph(f"Classification: {classification.upper()}", self.style_score_label))
        story.append(Spacer(1, 8))

        story.append(SeverityBar(score, width=420, height=20))
        story.append(Spacer(1, 16))

        breakdown = data.get("scoring_breakdown", {})
        if breakdown:
            story.append(Paragraph("Scoring Breakdown", self.style_h2))
            bd_rows = [["Component", "Raw Score", "Weight", "Contribution"]]
            for comp_name, comp_info in breakdown.items():
                bd_rows.append([
                    comp_name,
                    str(comp_info.get("raw_score", 0)),
                    f'{comp_info.get("relative_weight_percent", 0)}%',
                    f'{comp_info.get("contribution", 0):.2f}',
                ])
            t = self._make_table(bd_rows, col_widths=[140, 100, 100, 120])
            story.append(t)

    def _build_ai_analysis(self, story: List[Flowable], data: Dict[str, Any]):
        story.append(Paragraph("4. AI Analysis", self.style_h1))
        story.append(Spacer(1, 6))

        mitre = data.get("ai_mitre_attack_mapping", [])
        if mitre:
            story.append(Paragraph("MITRE ATT&CK Mapping", self.style_h2))
            mitre_rows = [["Tactic", "Technique ID", "Technique Name", "Description"]]
            for m in mitre:
                desc = m.get("description", "")
                mitre_rows.append([
                    m.get("tactic", ""),
                    m.get("technique_id", ""),
                    m.get("technique_name", ""),
                    desc[:80] + "..." if len(desc) > 80 else desc,
                ])
            t = self._make_table(mitre_rows, col_widths=[90, 80, 100, 190])
            story.append(t)
            story.append(Spacer(1, 12))

        actions = data.get("ai_recommended_actions", [])
        if actions:
            story.append(Paragraph("Recommended Actions", self.style_h2))
            for i, action in enumerate(actions, 1):
                story.append(
                    Paragraph(
                        f'<font color="#86efac"><b>{i}.</b></font> {action}',
                        self.style_body,
                    )
                )
            story.append(Spacer(1, 12))

        soc_notes = data.get("ai_soc_notes", "")
        if soc_notes:
            story.append(Paragraph("SOC Analyst Notes", self.style_h2))
            notes_style = ParagraphStyle(
                "Notes", parent=self.style_body,
                textColor=HexColor("#c4b5fd"),
                backColor=HexColor("#1e1b4b"),
                borderPadding=8, borderWidth=1, borderColor=HexColor("#4c1d95"),
            )
            story.append(Paragraph(soc_notes, notes_style))

        risk_factors = data.get("ai_risk_factors", [])
        if risk_factors:
            story.append(Spacer(1, 8))
            story.append(Paragraph("Risk Factors Detail", self.style_h2))
            for i, rf in enumerate(risk_factors, 1):
                story.append(
                    Paragraph(
                        f'<font color="#fca5a5">⚠️</font>  {rf}',
                        self.style_body,
                    )
                )

    # ==========================================
    # HELPERS
    # ==========================================

    def _make_table(self, data: List[List[str]], col_widths: Optional[List[float]] = None) -> Table:
        if col_widths is None:
            usable = A4[0] - self.MARGIN * 2
            col_widths = [usable * 0.3, usable * 0.7]

        t = Table(data, colWidths=col_widths, repeatRows=1)
        style_cmds = [
            ("BACKGROUND", (0, 0), (-1, 0), HexColor("#1e3a5f")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, HexColor("#334155")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ]
        for i in range(1, len(data)):
            bg = HexColor("#0f172a") if i % 2 == 1 else HexColor("#1a2332")
            style_cmds.append(("BACKGROUND", (0, i), (-1, i), bg))
            style_cmds.append(("TEXTCOLOR", (0, i), (-1, i), HexColor("#cbd5e1")))

        t.setStyle(TableStyle(style_cmds))
        return t

    def _header_footer(self, canvas, doc):
        canvas.saveState()
        canvas.setFillColor(HexColor("#1e293b"))
        canvas.setFont("Helvetica", 7)
        canvas.drawCentredString(
            A4[0] / 2, 15,
            f"Threat Intelligence Platform  |  Page {doc.page}  |  "
            f"Generated {datetime.utcnow().strftime('%Y-%m-%d %H:%M')} UTC",
        )
        canvas.setStrokeColor(HexColor("#334155"))
        canvas.setLineWidth(0.5)
        canvas.line(self.MARGIN, 25, A4[0] - self.MARGIN, 25)
        canvas.restoreState()
