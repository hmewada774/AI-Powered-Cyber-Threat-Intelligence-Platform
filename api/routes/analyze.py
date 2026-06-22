import logging
from fastapi import APIRouter, HTTPException, Depends
from api.schemas import AnalysisRequest, IPAnalysisResponse, DomainAnalysisResponse, ErrorResponse
from api.orchestrator import ThreatOrchestrator

logger = logging.getLogger("platform.api.routes.analyze")
router = APIRouter(tags=["Analysis"])


def get_orchestrator() -> ThreatOrchestrator:
    from api.main import orchestrator_instance
    return orchestrator_instance


@router.post(
    "/analyze/ip",
    response_model=IPAnalysisResponse,
    responses={400: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
    summary="Analyze an IP address",
    description="Performs multi-source OSINT analysis on an IP address using AbuseIPDB, IPinfo, "
                "threat scoring, and Gemini AI. Results are cached for 24 hours."
)
async def analyze_ip(
    request: AnalysisRequest,
    orchestrator: ThreatOrchestrator = Depends(get_orchestrator)
):
    target = request.target.strip()
    if not target:
        raise HTTPException(status_code=400, detail="IP address is required")

    try:
        result = orchestrator.analyze_ip(
            target=target,
            force_refresh=request.force_refresh
        )
        return result
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"IP analysis failed for {target}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)[:200]}")


@router.post(
    "/analyze/domain",
    response_model=DomainAnalysisResponse,
    responses={400: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
    summary="Analyze a domain name",
    description="Performs multi-source OSINT analysis on a domain using WHOIS, DNS resolution, "
                "threat scoring, and Gemini AI. Results are cached for 24 hours."
)
async def analyze_domain(
    request: AnalysisRequest,
    orchestrator: ThreatOrchestrator = Depends(get_orchestrator)
):
    target = request.target.strip().lower()
    if not target:
        raise HTTPException(status_code=400, detail="Domain name is required")

    try:
        result = orchestrator.analyze_domain(
            target=target,
            force_refresh=request.force_refresh
        )
        return result
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Domain analysis failed for {target}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)[:200]}")
