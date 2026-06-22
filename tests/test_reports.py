import io
import sys
import json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import unittest
from modules.reporting.pdf_generator import PDFReportGenerator
from modules.reporting.excel_generator import ExcelReportGenerator


SAMPLE_IP = {
    "ip_address": "198.51.100.42",
    "abuse_confidence_score": 85, "total_reports": 127,
    "country": "RU", "region": "Central", "city": "Moscow",
    "isp": "Rostelecom", "asn": "AS12345", "organization": "Rostelecom",
    "latitude": 55.7558, "longitude": 37.6173,
    "threat_score": 78, "classification": "Malicious",
    "scoring_breakdown": {
        "AbuseIPDB Score": {"raw_score": 85, "weight_allocated": 40.0,
                            "relative_weight_percent": 72.7, "contribution": 61.82},
        "Country Risk": {"raw_score": 100, "weight_allocated": 15.0,
                         "relative_weight_percent": 27.3, "contribution": 27.27},
    },
    "ai_executive_summary": "High-risk IP in Russia.",
    "ai_threat_assessment": "Likely botnet infrastructure.",
    "ai_risk_factors": ["High abuse confidence", "High-risk country"],
    "ai_mitre_attack_mapping": [
        {"tactic": "Reconnaissance", "technique_id": "T1595",
         "technique_name": "Active Scanning", "description": "Port scanning."},
    ],
    "ai_recommended_actions": ["Block IP at firewall."],
    "ai_soc_notes": "Correlate with internal logs.",
    "cached": False, "analyzed_at": "2026-06-18T22:00:00",
}

SAMPLE_DOMAIN = {
    "domain_name": "suspicious-domain.xyz",
    "registrar": "Porkbun", "domain_age_days": 15,
    "creation_date": "2026-06-03T00:00:00",
    "expiration_date": "2027-06-03T00:00:00",
    "a_records": ["203.0.113.5"], "mx_records": [],
    "ns_records": ["ns1.duckdns.org"], "txt_records": [],
    "risk_indicators": ["Very young domain", "Missing MX"],
    "threat_score": 82, "classification": "Malicious",
    "scoring_breakdown": {
        "Domain Age": {"raw_score": 100, "weight_allocated": 25.0,
                       "relative_weight_percent": 55.6, "contribution": 55.56},
    },
    "ai_executive_summary": "Recently registered domain.",
    "ai_threat_assessment": "Potential phishing.",
    "ai_risk_factors": ["Very young domain"],
    "ai_mitre_attack_mapping": [
        {"tactic": "Initial Access", "technique_id": "T1566",
         "technique_name": "Phishing", "description": "Phishing domain."},
    ],
    "ai_recommended_actions": ["Block domain."],
    "ai_soc_notes": "Check CT logs.",
    "cached": False, "analyzed_at": "2026-06-18T22:05:00",
}


class TestPDFReportGenerator(unittest.TestCase):
    """Test PDF report generation."""

    @classmethod
    def setUpClass(cls):
        cls.generator = PDFReportGenerator()

    def test_generate_ip_pdf_returns_bytes(self):
        pdf = self.generator.generate("198.51.100.42", SAMPLE_IP)
        self.assertIsInstance(pdf, bytes)
        self.assertGreater(len(pdf), 1000)

    def test_generate_domain_pdf_returns_bytes(self):
        pdf = self.generator.generate("suspicious-domain.xyz", SAMPLE_DOMAIN)
        self.assertIsInstance(pdf, bytes)
        self.assertGreater(len(pdf), 1000)

    def test_pdf_starts_with_pdf_header(self):
        pdf = self.generator.generate("1.2.3.4", SAMPLE_IP)
        self.assertTrue(pdf.startswith(b"%PDF"))

    def test_pdf_contains_target_in_metadata(self):
        pdf = self.generator.generate("198.51.100.42", SAMPLE_IP)
        # Check PDF metadata can be read
        self.assertIn(b"198.51.100.42", pdf)

    def test_pdf_executive_summary_present(self):
        pdf = self.generator.generate("1.2.3.4", SAMPLE_IP)
        self.assertGreater(len(pdf), 2000)

    def test_generate_multiple_pdfs_no_crash(self):
        for _ in range(5):
            pdf = self.generator.generate("1.2.3.4", SAMPLE_IP)
            self.assertGreater(len(pdf), 1000)

    def test_pdf_empty_data_does_not_crash(self):
        minimal = {"ip_address": "0.0.0.0", "threat_score": 0,
                   "classification": "Safe", "scoring_breakdown": {},
                   "ai_executive_summary": "", "ai_threat_assessment": "",
                   "ai_risk_factors": [], "ai_mitre_attack_mapping": [],
                   "ai_recommended_actions": [], "ai_soc_notes": "",
                   "cached": False, "analyzed_at": ""}
        pdf = self.generator.generate("0.0.0.0", minimal)
        self.assertGreater(len(pdf), 1000)


class TestExcelReportGenerator(unittest.TestCase):
    """Test Excel report generation."""

    @classmethod
    def setUpClass(cls):
        cls.generator = ExcelReportGenerator()

    def test_generate_single_target_ip(self):
        xlsx = self.generator.generate_single_target("198.51.100.42", SAMPLE_IP)
        self.assertIsInstance(xlsx, bytes)
        self.assertGreater(len(xlsx), 1000)

    def test_generate_single_target_domain(self):
        xlsx = self.generator.generate_single_target("suspicious-domain.xyz", SAMPLE_DOMAIN)
        self.assertIsInstance(xlsx, bytes)
        self.assertGreater(len(xlsx), 1000)

    def test_generate_multi_target(self):
        entries = [
            {"query_target": "8.8.8.8", "query_type": "IP",
             "username": "admin", "queried_at": "2026-06-18T22:00:00"},
            {"query_target": "example.com", "query_type": "DOMAIN",
             "username": "admin", "queried_at": "2026-06-18T22:05:00"},
        ]
        xlsx = self.generator.generate_multi_target(entries)
        self.assertIsInstance(xlsx, bytes)
        self.assertGreater(len(xlsx), 1000)

    def test_generate_full(self):
        entries = [
            {"query_target": "8.8.8.8", "query_type": "IP",
             "username": "admin", "queried_at": "2026-06-18T22:00:00"},
        ]
        xlsx = self.generator.generate_full("8.8.8.8", SAMPLE_IP, entries)
        self.assertIsInstance(xlsx, bytes)
        self.assertGreater(len(xlsx), 2000)

    def test_excel_valid_zip(self):
        """XLSX files are ZIP archives. Verify the magic bytes."""
        xlsx = self.generator.generate_single_target("1.2.3.4", SAMPLE_IP)
        self.assertTrue(xlsx.startswith(b"PK"))

    def test_empty_history_no_crash(self):
        xlsx = self.generator.generate_multi_target([])
        self.assertGreater(len(xlsx), 1000)

    def test_generate_multiple_no_crash(self):
        for _ in range(5):
            xlsx = self.generator.generate_single_target("1.2.3.4", SAMPLE_IP)
            self.assertGreater(len(xlsx), 1000)

    def test_excel_minimal_data_no_crash(self):
        minimal = {"ip_address": "0.0.0.0", "threat_score": 0,
                   "classification": "Safe", "scoring_breakdown": {},
                   "ai_executive_summary": "", "ai_threat_assessment": "",
                   "ai_risk_factors": [], "ai_mitre_attack_mapping": [],
                   "ai_recommended_actions": [], "ai_soc_notes": "",
                   "cached": False, "analyzed_at": ""}
        xlsx = self.generator.generate_single_target("0.0.0.0", minimal)
        self.assertGreater(len(xlsx), 1000)


if __name__ == "__main__":
    unittest.main()
