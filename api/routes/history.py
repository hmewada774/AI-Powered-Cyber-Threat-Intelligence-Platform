import logging
from fastapi import APIRouter, Query, HTTPException, Depends
from api.schemas import HistoryResponse, HistoryEntry
from api.orchestrator import ThreatOrchestrator

logger = logging.getLogger("platform.api.routes.history")
router = APIRouter(tags=["History"])


def get_orchestrator() -> ThreatOrchestrator:
    from api.main import orchestrator_instance
    return orchestrator_instance


@router.get(
    "/history",
    response_model=HistoryResponse,
    summary="Get analysis history",
    description="Returns paginated search/analysis history with usernames."
)
async def get_history(
    limit: int = Query(default=50, ge=1, le=200, description="Number of records to return"),
    offset: int = Query(default=0, ge=0, description="Number of records to skip"),
    orchestrator: ThreatOrchestrator = Depends(get_orchestrator)
):
    try:
        entries, total = orchestrator.get_history(limit=limit, offset=offset)
        history_entries = [
            HistoryEntry(
                id=e.get("id"),
                user_id=e.get("user_id"),
                username=e.get("username"),
                query_target=e.get("query_target"),
                query_type=e.get("query_type"),
                queried_at=str(e.get("queried_at", ""))
            )
            for e in entries
        ]
        return HistoryResponse(total=total, entries=history_entries)
    except Exception as e:
        logger.error(f"Failed to fetch history: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Failed to fetch history: {str(e)[:200]}")
