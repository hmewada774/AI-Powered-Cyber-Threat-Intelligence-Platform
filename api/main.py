import logging
import os
from contextlib import asynccontextmanager

from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.orchestrator import ThreatOrchestrator
from api.routes.analyze import router as analyze_router
from api.routes.history import router as history_router
from api.routes.reports import router as report_router

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)s [%(name)s]: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("platform.api")

orchestrator_instance: ThreatOrchestrator = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global orchestrator_instance
    logger.info("Initializing Threat Intelligence Platform API...")
    try:
        orchestrator_instance = ThreatOrchestrator()
        logger.info("Orchestrator initialized. Database ready.")
    except Exception as e:
        logger.critical(f"Failed to initialize orchestrator: {e}", exc_info=True)
        raise
    logger.info("API ready to accept requests.")
    yield
    logger.info("Shutting down Threat Intelligence Platform API...")


app = FastAPI(
    title="AI-Powered Threat Intelligence Platform API",
    description="Production-grade REST API for multi-source OSINT correlation, "
                "threat scoring, Gemini AI analysis, and report generation.",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(analyze_router, prefix="/api/v1")
app.include_router(history_router, prefix="/api/v1")
app.include_router(report_router, prefix="/api/v1")


@app.get("/health", tags=["System"])
async def health_check():
    statuses = {}
    if orchestrator_instance:
        try:
            statuses["database"] = "connected"
        except Exception:
            statuses["database"] = "error"
    else:
        statuses["orchestrator"] = "not_initialized"

    return {
        "status": "healthy",
        "version": "1.0.0",
        "services": statuses
    }
