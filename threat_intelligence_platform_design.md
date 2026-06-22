# AI-Powered Threat Intelligence Platform (TIP)
## System Architecture & Technical Design Document

This document defines the complete architectural blueprint, system components, database schemas, and integration designs for the **AI-Powered Threat Intelligence Platform (TIP)**. 

---

## 1. System Overview & Tech Stack

The AI-Powered Threat Intelligence Platform is a modular, high-performance security operations utility designed to ingest indicators of compromise (IoCs)—specifically IPs and Domains—perform multi-source OSINT correlation, compute a unified threat score, analyze the data using Generative AI (Gemini), store results locally, and generate executive reports.

### Tech Stack Details
* **Frontend**: Streamlit Dashboard (responsive UI for lookup, analytics, historical auditing, and report generation).
* **Backend**: FastAPI (asynchronous RESTful API layer exposing analysis services and report endpoints).
* **Database**: SQLite (local, fast relational database for caching, auditing, and analytics).
* **Threat Intel APIs**: AbuseIPDB, IPinfo, AlienVault OTX.
* **AI Engine**: Google Gemini API (structured analysis, summarization, and action recommendation).
* **OSINT Utilities**: `python-whois` (whois records), `dnspython` (DNS records lookup).
* **Reporting**: `reportlab` (PDF reporting engine), `openpyxl` (Excel auditing exporter).

---

## 2. Complete Folder Structure

Below is the production-ready directory structure for the platform. It separates frontend and backend logic while sharing data schemes, utility helper structures, and configuration files.

```text
ai_threat_intel_platform/
├── config/
│   ├── __init__.py
│   └── settings.py             # Configuration loader, API keys validation (Pydantic Settings)
├── database/
│   ├── __init__.py
│   ├── connection.py           # SQLite connection pool and context manager
│   ├── schema.sql              # Initial database schema DDL
│   └── repository.py           # SQLite CRUD queries (IPs, Domains, Reports, Audit Logs)
├── modules/
│   ├── __init__.py
│   ├── ip_intel/
│   │   ├── __init__.py
│   │   ├── client_abuseipdb.py # AbuseIPDB integration wrapper
│   │   ├── client_ipinfo.py    # IPinfo integration wrapper
│   │   ├── client_otx.py       # AlienVault OTX IP reputation client
│   │   └── ip_service.py       # Orchestrator for IP intelligence gathering
│   ├── domain_intel/
│   │   ├── __init__.py
│   │   ├── client_whois.py     # python-whois execution and normalization
│   │   ├── client_dns.py       # dnspython record resolving (A, MX, TXT, NS)
│   │   ├── client_otx_dom.py   # AlienVault OTX Domain reputation client
│   │   └── domain_service.py   # Orchestrator for Domain intelligence gathering
│   ├── threat_scoring/
│   │   ├── __init__.py
│   │   └── scoring_engine.py   # Multi-factor threat scoring calculation algorithm
│   ├── ai_analyst/
│   │   ├── __init__.py
│   │   ├── prompt_templates.py # System prompts and structures for Gemini
│   │   └── gemini_client.py    # Google Gemini API connector with structured output
│   └── reporting/
│       ├── __init__.py
│       ├── pdf_generator.py    # reportlab-based PDF styling and compile engine
│       └── excel_generator.py  # openpyxl-based Excel grid data layout exporter
├── api/
│   ├── __init__.py
│   ├── main.py                 # FastAPI application entry point
│   ├── routes/
│   │   ├── __init__.py
│   │   ├── ip.py               # IP lookup routes
│   │   ├── domain.py           # Domain lookup routes
│   │   ├── reports.py          # Report export routes (PDF, Excel)
│   │   └── audit.py            # Historical queries and analytical dashboard endpoints
│   └── schemas/
│       ├── __init__.py
│       ├── request.py          # Pydantic input validation models
│       └── response.py         # Pydantic response models
├── frontend/
│   ├── app.py                  # Streamlit application main layout
│   ├── components/
│   │   ├── __init__.py
│   │   ├── charts.py           # Metrics and visualization UI components
│   │   └── tables.py           # Historical grid displays
│   └── pages/
│       ├── 1_Dashboard.py      # Main dashboard with graphs and summary KPIs
│       ├── 2_IP_Lookup.py      # IP inspection and threat scoring UI
│       ├── 3_Domain_Lookup.py  # Domain inspection and WHOIS/DNS UI
│       └── 4_Audit_Logs.py     # Searchable search history and export actions
├── tests/
│   ├── __init__.py
│   ├── test_scoring.py
│   ├── test_whois.py
│   └── test_api.py
├── .env.example                # Template for environment variables and API keys
├── requirements.txt            # Python dependency declarations
└── README.md                   # Platform setup and user guide
```

---

## 3. Database Schema

The SQLite schema utilizes index-optimized tables. External API responses are saved as raw JSON strings to minimize schema updates while allowing retro-active reprocessing.

```sql
-- SQLite Database Schema (database/schema.sql)

-- 1. Table to trace user queries and lookup metadata
CREATE TABLE IF NOT EXISTS threat_queries (
    query_id TEXT PRIMARY KEY,
    query_target TEXT NOT NULL,         -- IP address or domain name
    query_type TEXT NOT NULL,           -- 'IP' or 'DOMAIN'
    queried_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    user_id TEXT DEFAULT 'admin'        -- Multi-user support structure
);

-- 2. IP Threat Intelligence Cache Table
CREATE TABLE IF NOT EXISTS ip_intelligence (
    ip_address TEXT PRIMARY KEY,
    abuse_score INTEGER NOT NULL,       -- AbuseIPDB Abuse Confidence Score (0-100)
    country TEXT,
    region TEXT,
    city TEXT,
    isp TEXT,
    is_hosting INTEGER DEFAULT 0,       -- Boolean (0 or 1)
    is_vpn INTEGER DEFAULT 0,           -- Boolean (0 or 1)
    is_tor INTEGER DEFAULT 0,           -- Boolean (0 or 1)
    otx_pulse_count INTEGER DEFAULT 0,  -- AlienVault OTX threat indicator count
    raw_abuseipdb JSON,                 -- Complete payload
    raw_ipinfo JSON,                    -- Complete payload
    raw_otx JSON,                       -- Complete payload
    last_updated DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 3. Domain Threat Intelligence Cache Table
CREATE TABLE IF NOT EXISTS domain_intelligence (
    domain_name TEXT PRIMARY KEY,
    registrar TEXT,
    creation_date DATETIME,
    expiration_date DATETIME,
    name_servers TEXT,                  -- Comma-separated name servers
    dns_a_records TEXT,                 -- Comma-separated list of resolved IPs
    dns_mx_records TEXT,                -- Comma-separated list of MX hosts
    otx_pulse_count INTEGER DEFAULT 0,  -- AlienVault OTX threat indicator count
    raw_whois JSON,                     -- Complete WHOIS parser data
    raw_dns JSON,                       -- Extracted DNS records
    raw_otx JSON,                       -- Complete OTX domain data
    last_updated DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 4. Calculated Threat Scores Table
CREATE TABLE IF NOT EXISTS threat_scores (
    query_id TEXT PRIMARY KEY,
    overall_score REAL NOT NULL,        -- Computed normalized score (0-100)
    severity_level TEXT NOT NULL,       -- 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'
    scoring_breakdown JSON NOT NULL,    -- Detailed weights and component score metrics
    calculated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (query_id) REFERENCES threat_queries(query_id) ON DELETE CASCADE
);

-- 5. AI Threat Analyst Reports Table
CREATE TABLE IF NOT EXISTS ai_analyses (
    query_id TEXT PRIMARY KEY,
    executive_summary TEXT NOT NULL,
    threat_attribution TEXT,
    recommended_mitigation TEXT NOT NULL,
    raw_gemini_response TEXT NOT NULL,  -- Model generation parameters and raw output
    analyzed_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (query_id) REFERENCES threat_queries(query_id) ON DELETE CASCADE
);

-- Indexes for performance optimizations
CREATE INDEX IF NOT EXISTS idx_queries_target ON threat_queries(query_target);
CREATE INDEX IF NOT EXISTS idx_queries_type ON threat_queries(query_type);
CREATE INDEX IF NOT EXISTS idx_queries_time ON threat_queries(queried_at);
```

---

## 4. API Architecture

The backend REST API is built on **FastAPI** to enable asynchronous execution of multiple external API calls (concurrency). It serves as the single source of truth for both the Streamlit frontend and any external integration workflows (e.g., SIEM/SOAR triggers).

### FastAPI Endpoint Configurations

| Endpoint | Method | Parameters | Request Body | Response Class / Schema | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `/api/v1/analyze` | `POST` | None | `AnalysisRequest` | `AnalysisResponse` | Processes an IP/Domain. Checks cache first; if missing or expired, triggers concurrent OSINT collections, computes threat score, requests AI summary, writes to SQLite, and returns consolidated results. |
| `/api/v1/intel/ip/{ip}` | `GET` | `ip` (path) | None | `IPIntelSchema` | Returns current database cached intelligence for the specified IP. |
| `/api/v1/intel/domain/{domain}` | `GET` | `domain` (path) | None | `DomainIntelSchema` | Returns current database cached intelligence for the specified Domain. |
| `/api/v1/reports/pdf/{query_id}` | `GET` | `query_id` (path) | None | `FileStream (PDF)` | Dynamically fetches database analysis entities and streams a generated PDF report (`reportlab`). |
| `/api/v1/reports/excel/{query_id}` | `GET` | `query_id` (path) | None | `FileStream (Excel)` | Dynamically fetches data and generates a structured Excel spreadsheet report (`openpyxl`). |
| `/api/v1/history` | `GET` | `limit` (query), `offset` (query) | None | `List[AuditLogSchema]` | Fetches chronological logs of queries, including calculations and AI summaries, to display in frontend dashboard. |

### API Protection & Key Management
API keys are never hardcoded or stored inside the DB. They are loaded dynamically into FastAPI startup context using Pydantic's `BaseSettings`:
- `GEMINI_API_KEY`: Google Generative AI Token
- `ABUSEIPDB_API_KEY`: AbuseIPDB verification Token
- `IPINFO_API_KEY`: IPinfo Token
- `OTX_API_KEY`: AlienVault OTX integration Token

---

## 5. Data Flow Diagram

The diagram below outlines the ingestion, cache evaluation, external queries, calculation, and generation phases:

```mermaid
graph TD
    User([Security Analyst / UI]) -->|1. Inputs target IP/Domain| Streamlit[Streamlit UI Engine]
    Streamlit -->|2. Asynchronous HTTP POST /api/v1/analyze| FastAPI[FastAPI Backend Server]
    
    FastAPI -->|3. Query Cache Check| DB[(SQLite Database)]
    DB -->|4a. Cache Hit & Valid <24h| CacheHandler[Cache Controller]
    DB -->|4b. Cache Miss or Stale| APIQueryWorker[OSINT Query Worker]
    
    subgraph External OSINT & AI Ingestion
        APIQueryWorker -->|Query IP/Domain| AbuseIPDB[AbuseIPDB API Client]
        APIQueryWorker -->|Query ISP & Geo| IPinfo[IPinfo API Client]
        APIQueryWorker -->|Query Threat Pulses| OTX[AlienVault OTX Client]
        APIQueryWorker -->|DNS / WHOIS resolution| PythonOSINT[dnspython & python-whois]
    end
    
    AbuseIPDB -.-> APIQueryWorker
    IPinfo -.-> APIQueryWorker
    OTX -.-> APIQueryWorker
    PythonOSINT -.-> APIQueryWorker
    
    APIQueryWorker -->|5. Aggregate JSON Data| CacheStore[Update Cache Tables]
    CacheStore --> DB
    
    CacheHandler --> ScoringEngine[Threat Scoring Engine]
    APIQueryWorker --> ScoringEngine
    
    ScoringEngine -->|6. Calculate Score 0-100| ScoringEngine
    
    ScoringEngine -->|7. Send Intel & Scores| GeminiClient[Google Gemini API]
    GeminiClient -->|8. Generate Executive Threat Analysis| FastAPI
    
    FastAPI -->|9. Persist Query Results| DB
    FastAPI -->|10. Return Consolidated JSON| Streamlit
    
    Streamlit -->|11. Render Dashboard Widgets & Plots| User
```

---

## 6. Backend Architecture

The backend implements a **Layered Architecture Pattern** to separate data parsing, business logic, scoring algorithms, and endpoint routing.

```
       +---------------------------------------------+
       |             FastAPI Route Layer             |
       |       (ip.py, domain.py, reports.py)       |
       +----------------------++----------------------+
                              ||
                              \/
       +---------------------------------------------+
       |             Service Layer (Orchestration)   |
       |   (IPService, DomainService, ReportService) |
       +----------------------++----------------------+
                              ||
        +---------------------+---------------------+
        |                                           |
        \/                                          \/
+-----------------------+                   +-----------------------+
|  Scoring Engine Layer |                   |   AI Analyst Layer    |
| (scoring_engine.py)   |                   |  (gemini_client.py)   |
+-----------++----------+                   +-----------++----------+
            ||                                          ||
            \/                                          \/
+-----------------------+                   +-----------------------+
| External Gateway API  |                   | Data Repository Layer |
| (AbuseIPDB, OTX, etc) |                   |  (repository.py DB)   |
+-----------------------+                   +-----------------------+
```

### Modules Architecture Details

#### A. IP Intelligence Module
* Consolidates multi-source IP analysis asynchronously.
* Formulates concurrent HTTP clients utilizing `httpx` to ping:
  * **AbuseIPDB API**: Fetches `abuseConfidenceScore`, report volume, and categories.
  * **IPinfo API**: Fetches geolocation, ISP, and ASN metadata, parsing if the IP belongs to cloud providers, Tor nodes, or VPN endpoints.
  * **AlienVault OTX API**: Fetches community-identified pulses associated with the IP address.

#### B. Domain Intelligence Module
* Runs sub-processors to investigate domain attributes:
  * **dnspython**: Performs iterative name server lookup mapping A, MX, NS, and TXT records.
  * **python-whois**: Performs parsing on WHOIS registries to evaluate registration date, age, registry status, and expiration times.
  * **AlienVault OTX API**: Scrapes community threat database for malware distribution points or phishing reports linked to the domain.

#### C. Threat Scoring Engine
Computes a normalized Threat Score (0 - 100) using weighted multi-factor evaluations.

##### IP Score Algorithm
$$Score_{IP} = (W_{abuse} \times S_{abuse}) + (W_{otx} \times S_{otx}) + (W_{rep} \times S_{rep})$$
* $S_{abuse}$: AbuseIPDB confidence rating ($0 - 100$). Weight $W_{abuse} = 0.45$.
* $S_{otx}$: Normalized OTX score (Min-Max scaled pulse count, $0 - 100$). Weight $W_{otx} = 0.35$.
* $S_{rep}$: Reputation penalty ($0$ or $100$ if IP flagged as active Tor node, VPN, or hosting gateway). Weight $W_{rep} = 0.20$.

##### Domain Score Algorithm
$$Score_{Domain} = (W_{age} \times S_{age}) + (W_{dns} \times S_{dns}) + (W_{otx\_dom} \times S_{otx\_dom})$$
* $S_{age}$: Domain Age score ($100$ if age $< 30\text{ days}$; $50$ if age $< 180\text{ days}$; $0$ otherwise). Weight $W_{age} = 0.30$.
* $S_{dns}$: Mail exchanger (MX) and Name Server anomaly score ($100$ if missing MX record or configured with toxic dynamic DNS NS). Weight $W_{dns} = 0.30$.
* $S_{otx\_dom}$: Normalized OTX indicator matches. Weight $W_{otx\_dom} = 0.40$.

#### D. AI Threat Analyst Module
* Structured input formatting: Builds system context for the Google Gemini API:
  * Pass raw network parameters, Geo-location, active reputation scores, OTX indicators, and DNS configurations.
  * System prompts guide Gemini to return a structured analysis.
* Output formats requested from Gemini:
  * **Summary**: Executive technical analysis.
  * **Attribution**: Likely threat actor or campaign (APT groups, spam engines, coin-miners).
  * **Actionable Countermeasures**: Firewall blocking rules, DNS blacklisting, endpoint isolation.

#### E. PDF & Excel Report Generator
* **PDF (`reportlab`)**: Styled as an executive report featuring color-coded headers (Red for CRITICAL, Green for LOW), details of the threat scoring, WHOIS tables, DNS maps, and Gemini AI's executive commentary.
* **Excel (`openpyxl`)**: Structured spreadsheet compiling raw OSINT values, IP addresses, geolocations, threat indicators, and computed threat levels, designed for bulk upload or auditing.

---

## 7. Frontend Architecture (Streamlit Dashboard)

The UI uses a dark-themed responsive design consisting of four primary modules:

```
+-------------------------------------------------------------------------+
| [TIP LOGO]  AI-Powered Threat Intelligence Platform    (API Online: OK) |
+-------------------------------------------------------------------------+
|  Sidebar         |  Main Panel: Multi-source Threat Intelligence        |
|                  |                                                      |
|  ( ) Dashboard   |  [Target Input: 198.51.100.42 / malicious.com ] [Run] |
|  (*) IP Lookup   |                                                      |
|  ( ) Domain Lkp  |  +--------------------+  +-------------------------+ |
|  ( ) Audit Logs  |  | THREAT SCORE       |  | IP METADATA SUMMARY     | |
|                  |  |      85 / 100      |  | Country: US             | |
|  [Filter Period] |  |   [CRITICAL RISK]  |  | ISP: Cloud Hosting Provider| |
|                  |  +--------------------+  +-------------------------+ |
|  [Admin Keys]    |  +-------------------------------------------------+ |
|                  |  | GEMINI AI THREAT REPORT ANALYST                 | |
|                  |  | - Summary: Active botnet controller node...     | |
|                  |  | - Mitigation: Block traffic to port 80/443...   | |
|                  |  +-------------------------------------------------+ |
|                  |  | [Download PDF Report]    [Download Excel Sheet] | |
+------------------+------------------------------------------------------+
```

### Streamlit Layout Components
1. **Interactive Metrics Gauge**: Displays the threat score with color indicators:
   * **Safe**: Green
   * **Suspicious**: Amber
   * **High**: Red
   * **Critical**: Deep Purple
2. **Interactive Map Panel**: Displays geographical source coordinates for IP lookups using Streamlit's native map overlays.
3. **Tabbed Insight View**:
   * **Tab 1: AI Summary**: Explains Gemini's findings, actors, and mitigations.
   * **Tab 2: Network Intel**: AbuseIPDB confidence score, port logs, ISP details, and WHOIS fields.
   * **Tab 3: DNS Records**: Domain MX targets, TTL values, and SPF/DKIM flags.
   * **Tab 4: External Pulses**: Linked AlienVault OTX feeds.
4. **Historical Audit Table**: Filterable by time, classification, and type. Includes instant CSV/Excel export buttons.

---

## 8. Sequence Diagrams

### IoC Analysis Flow (IP / Domain Analysis)

The following diagram illustrates how the system processes a query, including checking the cache, running parallel API lookups, and generating the threat report:

```mermaid
sequenceDiagram
    autonumber
    actor User as Security Analyst
    participant UI as Streamlit Frontend
    participant API as FastAPI Backend
    participant DB as SQLite DB
    participant Engine as Scoring Engine
    participant OSINT as OSINT APIs (AbuseIPDB/IPinfo/OTX)
    participant Gemini as Google Gemini API

    User->>UI: Enter Target IP/Domain & Click "Analyze"
    UI->>API: POST /api/v1/analyze {target, type}
    
    API->>DB: Check Cache (ip_intelligence / domain_intelligence)
    
    alt Cache Hit (Valid < 24 Hours)
        DB-->>API: Return Cached Intelligence JSON
    else Cache Miss / Expired
        API->>OSINT: Concurrent Get Requests (HTTPX Async Client)
        OSINT-->>API: Raw API JSON Payloads
        API->>DB: Write Raw & Formatted Data to Cache Tables
    end

    API->>Engine: Send Aggregated OSINT Data
    Engine->>Engine: Run scoring algorithms
    Engine-->>API: Return Threat Score & Metrics Breakdown
    
    API->>Gemini: POST Prompt (Data Payload + Rules)
    Gemini-->>API: Return Structured AI Analyst Insights JSON
    
    API->>DB: Insert into threat_queries, threat_scores & ai_analyses
    DB-->>API: Success Confirmation
    
    API-->>UI: Return 200 OK + Payload
    UI-->>User: Render Dashboard gauges, maps, tables & download buttons
```

### Report Generation Flow (PDF / Excel Export)

```mermaid
sequenceDiagram
    autonumber
    actor User as Security Analyst
    participant UI as Streamlit Frontend
    participant API as FastAPI Backend
    participant DB as SQLite DB
    participant PDF as PDF/Excel Generators

    User->>UI: Click "Download PDF Report"
    UI->>API: GET /api/v1/reports/pdf/{query_id}
    
    API->>DB: Fetch Threat Query, Score, Cache & AI Analysis
    DB-->>API: Return Joined Query Record Row
    
    API->>PDF: Pass Data Struct to Report Engine
    PDF->>PDF: Generate Styled Document Layout
    PDF-->>API: Return Temporary File Stream
    
    API-->>UI: Stream Binary Octet Stream
    UI-->>User: Trigger browser PDF/Excel file download
```

---

## 9. Class Diagrams

The backend classes use dependency injection to isolate networking, data serialization, database interaction, and business logic.

```mermaid
classDiagram
    class BaseSettings {
        <<Pydantic>>
        +GEMINI_API_KEY: str
        +ABUSEIPDB_API_KEY: str
        +IPINFO_API_KEY: str
        +OTX_API_KEY: str
    }
    
    class DatabaseConnection {
        +db_path: str
        +get_db_connection() sqlite3.Connection
        +initialize_database() void
    }

    class ThreatRepository {
        -conn: sqlite3.Connection
        +get_ip_cache(ip: str) Optional[dict]
        +update_ip_cache(ip: str, data: dict) void
        +get_domain_cache(domain: str) Optional[dict]
        +update_domain_cache(domain: str, data: dict) void
        +insert_query(query: dict) str
        +save_analysis(query_id: str, analysis: dict) void
    }

    class IPIntelService {
        -abuseipdb_key: str
        -ipinfo_key: str
        -otx_key: str
        +fetch_all_intel(ip: str) dict
        -fetch_abuseipdb(ip: str) dict
        -fetch_ipinfo(ip: str) dict
        -fetch_otx_ip(ip: str) dict
    }

    class DomainIntelService {
        -otx_key: str
        +fetch_all_intel(domain: str) dict
        -resolve_dns(domain: str) dict
        -query_whois(domain: str) dict
        -fetch_otx_domain(domain: str) dict
    }

    class ThreatScoringEngine {
        +calculate_ip_score(ip_data: dict) dict
        +calculate_domain_score(domain_data: dict) dict
    }

    class AIAnalystService {
        -gemini_key: str
        +generate_intel_analysis(target: str, data: dict, score: dict) dict
    }

    class ReportService {
        +generate_pdf(query_id: str, data: dict) bytes
        +generate_excel(query_id: str, data: dict) bytes
    }

    IPIntelService --> ThreatRepository : queries cache
    DomainIntelService --> ThreatRepository : queries cache
    AIAnalystService --> BaseSettings : uses keys
    IPIntelService --> BaseSettings : uses keys
    DomainIntelService --> BaseSettings : uses keys
    
    ThreatRepository --> DatabaseConnection : uses connection
    
    ReportService --> ThreatRepository : retrieves query data
```

---

## 10. Key Verification & Error Resilience Strategies

To prepare for implementation, the system design uses the following resilience guidelines:

### A. API Error Handling & Fallbacks
1. **Partial Failures**: If the AbuseIPDB API key fails or meets rate limits, the system does not fail the lookup. The scoring engine recalculates based on remaining available inputs (e.g. DNS intelligence and OTX feeds) and adds a warning indicator to the frontend.
2. **Generative AI Graceful Degradation**: If the Gemini API experiences service latency or rate limits, the backend returns a structured rule-based analysis (e.g. template-based mitigation matching based on threat level) rather than failing the core API response.

### B. Caching Strategy
* Query responses are cached in SQLite with a **24-hour Time-to-Live (TTL)**. 
* Any repeat query within 24 hours reads straight from SQLite.
* Analysts can trigger a **"Force Refresh"** in the Streamlit UI, which bypasses the TTL check and queries the external APIs again.
