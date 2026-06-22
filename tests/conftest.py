import os
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from database.connection import DatabaseConnectionManager
from database.repository import ThreatRepository


@pytest.fixture
def temp_db():
    """Creates a temporary SQLite database for testing."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
        db_path = f.name
    mgr = DatabaseConnectionManager(db_path)
    mgr.initialize_database()
    repo = ThreatRepository(mgr)
    yield mgr, repo
    os.unlink(db_path)


@pytest.fixture
def sample_ip_data():
    return {
        "ip_address": "198.51.100.42",
        "abuse_confidence_score": 85,
        "total_reports": 127,
        "country": "RU",
        "region": "Central Federal District",
        "city": "Moscow",
        "isp": "Rostelecom",
        "asn": "AS12345",
        "organization": "Rostelecom Networks",
        "latitude": 55.7558,
        "longitude": 37.6173,
        "threat_score": 78,
        "classification": "Malicious",
        "scoring_breakdown": {
            "AbuseIPDB Score": {
                "raw_score": 85, "weight_allocated": 40.0,
                "relative_weight_percent": 72.7, "contribution": 61.82,
            },
            "Country Risk": {
                "raw_score": 100, "weight_allocated": 15.0,
                "relative_weight_percent": 27.3, "contribution": 27.27,
            },
        },
        "ai_executive_summary": "High-risk IP in Russia with 85% abuse confidence.",
        "ai_threat_assessment": "Likely botnet infrastructure.",
        "ai_risk_factors": ["High abuse confidence", "High-risk country"],
        "ai_mitre_attack_mapping": [
            {"tactic": "Reconnaissance", "technique_id": "T1595",
             "technique_name": "Active Scanning", "description": "Port scanning."},
        ],
        "ai_recommended_actions": ["Block IP at firewall."],
        "ai_soc_notes": "Correlate with internal logs.",
        "cached": False,
        "analyzed_at": "2026-06-18T22:00:00",
    }


@pytest.fixture
def sample_domain_data():
    return {
        "domain_name": "suspicious-domain.xyz",
        "registrar": "Porkbun",
        "domain_age_days": 15,
        "creation_date": "2026-06-03T00:00:00",
        "expiration_date": "2027-06-03T00:00:00",
        "a_records": ["203.0.113.5", "203.0.113.6"],
        "mx_records": [],
        "ns_records": ["ns1.duckdns.org"],
        "txt_records": [],
        "risk_indicators": [
            "Domain is very young (15 days)",
            "Domain is missing MX records",
        ],
        "threat_score": 82,
        "classification": "Malicious",
        "scoring_breakdown": {
            "Domain Age": {
                "raw_score": 100, "weight_allocated": 25.0,
                "relative_weight_percent": 55.6, "contribution": 55.56,
            },
        },
        "ai_executive_summary": "Recently registered domain with DNS anomalies.",
        "ai_threat_assessment": "Potential phishing infrastructure.",
        "ai_risk_factors": ["Very young domain", "Missing MX records"],
        "ai_mitre_attack_mapping": [
            {"tactic": "Initial Access", "technique_id": "T1566",
             "technique_name": "Phishing", "description": "Phishing domain."},
        ],
        "ai_recommended_actions": ["Block domain at DNS sinkhole."],
        "ai_soc_notes": "Check CT logs.",
        "cached": False,
        "analyzed_at": "2026-06-18T22:05:00",
    }
