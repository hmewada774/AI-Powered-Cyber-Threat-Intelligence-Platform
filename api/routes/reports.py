import io
import logging
import re
from datetime import datetime

from fastapi import APIRouter, HTTPException, Query, Depends
from fastapi.responses import StreamingResponse

from modules.reporting.pdf_generator import PDFReportGenerator
from modules.reporting.excel_generator import ExcelReportGenerator
from api.orchestrator import ThreatOrchestrator

logger = logging.getLogger("platform.api.routes.reports")
router = APIRouter(tags=["Reports"])

IP_PATTERN = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
DOMAIN_PATTERN = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.[a-z0-9-]{2,}$", re.IGNORECASE)

pdf_gen = PDFReportGenerator()
excel_gen = ExcelReportGenerator()


def get_orchestrator() -> ThreatOrchestrator:
    from api.main import orchestrator_instance
    return orchestrator_instance


def _resolve_target_data(target: str, orchestrator: ThreatOrchestrator) -> dict:
    cleaned = target.strip()
    if IP_PATTERN.match(cleaned):
        return orchestrator.analyze_ip(cleaned)
    elif DOMAIN_PATTERN.match(cleaned.lower()):
        return orchestrator.analyze_domain(cleaned)
    raise ValueError(f"Target '{target}' is neither a valid IP nor domain")


@router.get(
    "/report/pdf",
    summary="Generate PDF report",
    description="Generates a professional PDF threat analysis report with Executive Summary, "
                "IOC Details, Threat Score visualization, and AI Analysis via reportlab.",
)
async def generate_pdf_report(
    target: str = Query(..., description="IP address or domain to generate a report for"),
    orchestrator: ThreatOrchestrator = Depends(get_orchestrator),
):
    try:
        data = _resolve_target_data(target, orchestrator)
        pdf_bytes = pdf_gen.generate(target, data)
        filename = f"threat_report_{target}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf"
        return StreamingResponse(
            io.BytesIO(pdf_bytes),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ImportError as e:
        logger.error(f"reportlab import error: {e}")
        raise HTTPException(status_code=500, detail="PDF library (reportlab) not installed.")
    except Exception as e:
        logger.error(f"PDF generation failed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"PDF generation failed: {str(e)[:200]}")


@router.get(
    "/report/excel",
    summary="Generate Excel report",
    description="Generates a structured Excel (.xlsx) threat report with IOC Intelligence, "
                "Risk Scores breakdown, and AI Analysis via openpyxl.",
)
async def generate_excel_report(
    target: str = Query(..., description="IP address or domain to generate a report for"),
    orchestrator: ThreatOrchestrator = Depends(get_orchestrator),
):
    try:
        data = _resolve_target_data(target, orchestrator)
        excel_bytes = excel_gen.generate_single_target(target, data)
        filename = f"threat_report_{target}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.xlsx"
        return StreamingResponse(
            io.BytesIO(excel_bytes),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ImportError as e:
        logger.error(f"openpyxl import error: {e}")
        raise HTTPException(status_code=500, detail="Excel library (openpyxl) not installed.")
    except Exception as e:
        logger.error(f"Excel generation failed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Excel generation failed: {str(e)[:200]}")
