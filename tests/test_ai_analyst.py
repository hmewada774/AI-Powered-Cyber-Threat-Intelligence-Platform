import json
import sys
import os
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import unittest
from unittest.mock import patch, MagicMock
from ai_analyst import (
    AIAnalystService,
    IPThreatContext,
    DomainThreatContext,
    GeminiAnalysisReport,
    MITREMapping,
    InvalidInputError,
    APIKeyMissingError,
)


class TestIPThreatContext(unittest.TestCase):
    """Test IPThreatContext validation and parsing."""

    def test_valid_context(self):
        data = {"ip": "1.2.3.4", "country": "US", "asn": "AS15169",
                "abuse_score": 85, "total_reports": 100, "risk_score": 78}
        ctx = IPThreatContext.from_dict(data)
        self.assertEqual(ctx.ip, "1.2.3.4")
        self.assertEqual(ctx.abuse_score, 85)

    def test_missing_field_raises(self):
        with self.assertRaises(InvalidInputError):
            IPThreatContext.from_dict({"ip": "1.2.3.4"})

    def test_invalid_type_raises(self):
        with self.assertRaises(InvalidInputError):
            IPThreatContext.from_dict(
                {"ip": "1.2.3.4", "country": "US", "asn": "AS1",
                 "abuse_score": "bad", "total_reports": 10, "risk_score": 5}
            )


class TestDomainThreatContext(unittest.TestCase):
    """Test DomainThreatContext validation."""

    def test_valid_domain_context(self):
        data = {
            "domain": "evil.com", "registrar": "GoDaddy", "age_days": 15,
            "risk_score": 70, "a_records": ["1.2.3.4"], "mx_records": [],
            "ns_records": ["ns1.dns.com"], "dns_indicators": ["Missing MX"],
        }
        ctx = DomainThreatContext.from_dict(data)
        self.assertEqual(ctx.domain, "evil.com")
        self.assertEqual(ctx.age_days, 15)

    def test_missing_domain_field_raises(self):
        with self.assertRaises(InvalidInputError):
            DomainThreatContext.from_dict({"domain": "evil.com"})


class TestGeminiAnalysisReport(unittest.TestCase):
    """Test GeminiAnalysisReport resilient parsing."""

    def test_standard_keys(self):
        data = {
            "executive_summary": "Summary text",
            "threat_assessment": "Assessment text",
            "risk_factors": ["Risk 1", "Risk 2"],
            "mitre_attack_mapping": [],
            "recommended_actions": ["Action 1"],
            "soc_analyst_notes": "Notes text",
        }
        report = GeminiAnalysisReport.from_dict(data)
        self.assertEqual(report.executive_summary, "Summary text")
        self.assertEqual(len(report.risk_factors), 2)

    def test_variant_capitalization_keys(self):
        data = {
            "Executive Summary": "Summary",
            "Threat Assessment": "Assessment",
            "Risk Factors": ["Risk A"],
            "mitre_attack": [],
            "Recommended Actions": ["Act 1"],
            "SOC Analyst Notes": "Notes",
        }
        report = GeminiAnalysisReport.from_dict(data)
        self.assertEqual(report.executive_summary, "Summary")
        self.assertEqual(report.soc_analyst_notes, "Notes")

    def test_mitre_mapping_parsing(self):
        data = {
            "executive_summary": "", "threat_assessment": "",
            "risk_factors": [],
            "mitre_attack_mapping": [
                {"tactic": "Recon", "technique_id": "T1595",
                 "technique_name": "Scanning", "description": "Desc 1"},
                {"Tactic": "Access", "Technique ID": "T1110",
                 "technique": "Brute Force", "Description": "Desc 2"},
            ],
            "recommended_actions": [],
            "soc_analyst_notes": "",
        }
        report = GeminiAnalysisReport.from_dict(data)
        self.assertEqual(len(report.mitre_attack_mapping), 2)

    def test_risk_factors_string_fallback(self):
        data = {
            "executive_summary": "", "threat_assessment": "",
            "risk_factors": "Single risk string",
            "mitre_attack_mapping": [],
            "recommended_actions": "Single action",
            "soc_analyst_notes": "",
        }
        report = GeminiAnalysisReport.from_dict(data)
        self.assertEqual(len(report.risk_factors), 1)
        self.assertEqual(len(report.recommended_actions), 1)


class TestAIAnalystService(unittest.TestCase):
    """Test AIAnalystService with fallback and error handling."""

    def setUp(self):
        # Remove any API key to test fallback
        self.orig_key = os.environ.pop("GEMINI_API_KEY", None)
        self.service = AIAnalystService()

    def tearDown(self):
        if self.orig_key:
            os.environ["GEMINI_API_KEY"] = self.orig_key

    def test_fallback_on_missing_key(self):
        result = self.service.analyze_threat(
            {"ip": "1.2.3.4", "country": "US", "asn": "AS123",
             "abuse_score": 85, "total_reports": 10, "risk_score": 78},
            use_fallback=True,
        )
        self.assertIn("executive_summary", result)
        self.assertIn("[RULE-BASED FALLBACK]", result["executive_summary"])
        self.assertIn("threat_assessment", result)
        self.assertIn("mitre_attack_mapping", result)
        self.assertIn("recommended_actions", result)

    def test_fallback_high_risk_mapping(self):
        result = self.service.analyze_threat(
            {"ip": "1.2.3.4", "country": "RU", "asn": "AS123",
             "abuse_score": 85, "total_reports": 100, "risk_score": 85},
            use_fallback=True,
        )
        self.assertGreaterEqual(len(result["mitre_attack_mapping"]), 1)
        self.assertGreaterEqual(len(result["recommended_actions"]), 1)

    def test_fallback_low_risk(self):
        result = self.service.analyze_threat(
            {"ip": "1.2.3.4", "country": "US", "asn": "AS123",
             "abuse_score": 0, "total_reports": 0, "risk_score": 0},
            use_fallback=True,
        )
        text = result["executive_summary"].upper() + result["threat_assessment"].upper()
        self.assertTrue("LOW" in text or "SAFE" in text)

    def test_raises_on_missing_key_no_fallback(self):
        with self.assertRaises(APIKeyMissingError):
            self.service.analyze_threat(
                {"ip": "1.2.3.4", "country": "US", "asn": "AS123",
                 "abuse_score": 0, "total_reports": 0, "risk_score": 0},
                use_fallback=False,
            )

    def test_domain_fallback_on_missing_key(self):
        result = self.service.analyze_domain(
            {"domain": "evil.com", "registrar": "GoDaddy", "age_days": 15,
             "risk_score": 80, "a_records": [], "mx_records": [],
             "ns_records": [], "dns_indicators": ["Missing MX"]},
            use_fallback=True,
        )
        self.assertIn("executive_summary", result)
        self.assertIn("[RULE-BASED FALLBACK]", result["executive_summary"])

    def test_domain_fallback_raises_on_no_fallback(self):
        with self.assertRaises(APIKeyMissingError):
            self.service.analyze_domain(
                {"domain": "evil.com", "registrar": "GoDaddy", "age_days": 15,
                 "risk_score": 80, "a_records": [], "mx_records": [],
                 "ns_records": [], "dns_indicators": []},
                use_fallback=False,
            )

    def test_json_parsing_strips_markdown(self):
        raw = '```json\n{"executive_summary": "Test", "threat_assessment": "", "risk_factors": [], "mitre_attack_mapping": [], "recommended_actions": [], "soc_analyst_notes": ""}\n```'
        parsed = self.service._parse_json_response(raw)
        self.assertEqual(parsed["executive_summary"], "Test")

    def test_json_parsing_clean_string(self):
        raw = '{"executive_summary": "Clean", "threat_assessment": "", "risk_factors": [], "mitre_attack_mapping": [], "recommended_actions": [], "soc_analyst_notes": ""}'
        parsed = self.service._parse_json_response(raw)
        self.assertEqual(parsed["executive_summary"], "Clean")

    def test_json_parsing_invalid_raises(self):
        with self.assertRaises(Exception):
            self.service._parse_json_response("not json at all {{{")


if __name__ == "__main__":
    unittest.main()
