#!/usr/bin/env python3
"""
Entry point for the AI-Powered Threat Intelligence Platform API.

Usage:
    python run.py                          # Start on default 127.0.0.1:8000
    python run.py --host 0.0.0.0 --port 9000
"""

import uvicorn
from api.main import app

if __name__ == "__main__":
    uvicorn.run(
        "api.main:app",
        host="127.0.0.1",
        port=8000,
        reload=True,
        log_level="info"
    )
