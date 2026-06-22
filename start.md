# Quick Start

## 1. Setup
```bash
cp .env.example .env
# Edit .env and add your API keys:
#   GEMINI_API_KEY, ABUSEIPDB_API_KEY, IPINFO_API_KEY, OTX_API_KEY
pip install -r requirements.txt
```

## 2. Start the Backend (FastAPI)
```bash
python run.py
# or: uvicorn api.main:app --reload
```
Runs on `http://127.0.0.1:8000`

## 3. Start the Frontend (Streamlit)
```bash
streamlit run frontend/app.py
```
Runs on `http://127.0.0.1:8501`

Open the frontend URL in your browser. The backend must be running for the frontend to work.
