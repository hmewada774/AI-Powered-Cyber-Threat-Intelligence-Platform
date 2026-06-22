"""Comprehensive IP and Domain intelligence integration tests.

Tests: abuseipdb_service, ipinfo_service, domain_intelligence,
      scoring_engine, ai_analyst (fallback mode).
"""

import sys
import os
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import unittest
from unittest.mock import patch, MagicMock
from datetime import datetime


# =============================================================================
# IP Analysis Integration (abuseipdb + ipinfo + scoring + AI fallback)
# =============================================================================

class TestIPAnalysisIntegration(unittest.TestCase):
    """End-to-end IP analysis data flow."""

    maxDiff = None

    def setUp(self):
        self.mock_abuseipdb_response = {
            "data": {
                "ipAddress": "198.51.100.42",
                "abuseConfidenceScore": 85,
                "totalReports": 127,
                "countryCode": "RU",
                "isp": "Rostelecom",
                "domain": "isp.example.com",
                "hostnames": ["host.isp.example.com"],
                "lastReportedAt": "2026-06-17T12:00:00Z",
            }
        }
        self.mock_ipinfo_response = {
            "ip": "198.51.100.42",
            "city": "Moscow",
            "region": "Central",
            "country": "RU",
            "loc": "55.7558,37.6173",
            "org": "AS12345 Rostelecom",
            "asn": {"asn": "AS12345", "name": "Rostelecom", "domain": "", "route": "", "type": "isp"},
            "postal": "101000",
            "timezone": "Europe/Moscow",
        }

    def test_ip_analysis_pipeline(self):
        from abuseipdb_service import AbuseIPDBService, AbuseIPDBReport
        from ipinfo_service import IPinfoService, IPinfoReport
        from scoring_engine import ThreatScoringEngine
        from ai_analyst import AIAnalystService

        abuse_result = AbuseIPDBReport.from_raw_response(self.mock_abuseipdb_response).to_dict()
        self.assertEqual(abuse_result["country"], "RU")
        self.assertEqual(abuse_result["abuse_confidence_score"], 85)

        abuse_score = abuse_result["abuse_confidence_score"]
        total_reports = abuse_result["total_reports"]

        ipinfo_result = IPinfoReport.from_raw_response(self.mock_ipinfo_response).to_dict()
        self.assertEqual(ipinfo_result["country"], "RU")

        engine = ThreatScoringEngine()
        score_result = engine.calculate_score(
            abuse_score=abuse_score,
            country_code=abuse_result.get("country", ""),
            has_domain=False,
        )
        self.assertIn(score_result["classification"], {"Safe", "Suspicious", "Malicious"})

        ai = AIAnalystService()
        ai_result = ai.analyze_threat(
            {
                "ip": "198.51.100.42",
                "country": abuse_result.get("country", ""),
                "asn": ipinfo_result.get("org", ""),
                "abuse_score": abuse_score,
                "total_reports": total_reports,
                "risk_score": score_result["risk_score"],
            },
            use_fallback=True,
        )
        self.assertIn("executive_summary", ai_result)
        self.assertIn("recommended_actions", ai_result)

    @patch("abuseipdb_service.requests.get")
    def test_abuseipdb_empty_data_raises(self, mock_get):
        from abuseipdb_service import AbuseIPDBService, AbuseIPDBException
        mock_get.return_value.status_code = 200
        mock_get.return_value.json.return_value = {"data": {}}
        with self.assertRaises(AbuseIPDBException):
            AbuseIPDBService(api_key="test").lookup_ip("1.2.3.4")

    @patch("abuseipdb_service.requests.get")
    def test_abuseipdb_error_response_raises(self, mock_get):
        from abuseipdb_service import AbuseIPDBService, AbuseIPDBHTTPError
        mock_get.return_value.status_code = 429
        with self.assertRaises(AbuseIPDBHTTPError):
            AbuseIPDBService(api_key="test").lookup_ip("1.2.3.4")

    @patch("ipinfo_service.requests.get")
    def test_ipinfo_empty_response(self, mock_get):
        from ipinfo_service import IPinfoService
        mock_get.return_value.status_code = 200
        mock_get.return_value.json.return_value = {}
        result = IPinfoService(api_key="test").lookup_ip("1.2.3.4").to_dict()
        self.assertIsNotNone(result)

    @patch("ipinfo_service.requests.get")
    def test_ipinfo_error_response_raises(self, mock_get):
        from ipinfo_service import IPinfoService, IPinfoHTTPError
        mock_get.return_value.status_code = 403
        with self.assertRaises(IPinfoHTTPError):
            IPinfoService(api_key="test").lookup_ip("1.2.3.4")


# =============================================================================
# Domain Intelligence Integration
# =============================================================================

class TestDomainIntelligenceIntegration(unittest.TestCase):
    """End-to-end domain analysis data flow."""

    @patch("domain_intelligence.dns.resolver.resolve")
    @patch("domain_intelligence.whois.whois")
    def test_domain_analysis_pipeline(self, mock_whois, mock_dns):
        from domain_intelligence import DomainIntelligenceService
        from scoring_engine import ThreatScoringEngine
        from ai_analyst import AIAnalystService

        mock_whois.return_value = MagicMock(
            domain_name="suspicious-domain.xyz",
            registrar="Porkbun",
            creation_date=datetime(2026, 6, 1),
            expiration_date=datetime(2027, 6, 1),
            name_servers=["ns1.duckdns.org"],
            emails=["admin@example.com"],
            org="",
            country="RU",
            city="",
            state="",
            status=["clientTransferProhibited"],
        )
        mock_dns.side_effect = Exception("DNS resolution failed")

        service = DomainIntelligenceService()
        domain_result = service.perform_analysis("suspicious-domain.xyz").to_dict()
        self.assertIsNotNone(domain_result)
        self.assertIn("domain_name", domain_result)

        engine = ThreatScoringEngine()
        score_result = engine.calculate_score(
            abuse_score=0,
            domain_age=domain_result.get("domain_age_days"),
            dns_indicators=domain_result.get("risk_indicators", []),
            country_code="RU",
            has_domain=True,
        )
        self.assertIn(score_result["classification"], {"Safe", "Suspicious", "Malicious"})

        ai = AIAnalystService()
        ai_result = ai.analyze_domain(
            {
                "domain": domain_result.get("domain_name", ""),
                "registrar": domain_result.get("registrar", ""),
                "age_days": domain_result.get("domain_age_days") or 0,
                "risk_score": score_result["risk_score"],
                "a_records": domain_result.get("a_records", []),
                "mx_records": domain_result.get("mx_records", []),
                "ns_records": domain_result.get("ns_records", []),
                "dns_indicators": domain_result.get("risk_indicators", []),
            },
            use_fallback=True,
        )
        self.assertIn("executive_summary", ai_result)

    @patch("domain_intelligence.dns.resolver.resolve")
    @patch("domain_intelligence.whois.whois")
    def test_domain_whois_failure_raises(self, mock_whois, mock_dns):
        from domain_intelligence import DomainIntelligenceService, WHOISLookupError
        mock_whois.side_effect = Exception("WHOIS timeout")
        mock_dns.side_effect = Exception("DNS timeout")
        service = DomainIntelligenceService()
        with self.assertRaises(WHOISLookupError):
            service.perform_analysis("test.example.com")


# =============================================================================
# Scoring Engine Full Integration
# =============================================================================

class TestScoringIntegration(unittest.TestCase):
    """Scoring engine with all parameters."""

    def test_full_param_combination(self):
        from scoring_engine import ThreatScoringEngine
        engine = ThreatScoringEngine()
        result = engine.calculate_score(
            abuse_score=50, domain_age=100, dns_indicators=["Missing MX", "No A record"],
            country_code="RU", has_domain=True,
        )
        self.assertIn(result["classification"], {"Safe", "Suspicious", "Malicious"})
        self.assertGreaterEqual(result["risk_score"], 0)
        self.assertLessEqual(result["risk_score"], 100)
        self.assertIn("AbuseIPDB Score", result["breakdown"])
        self.assertIn("Domain Age", result["breakdown"])
        self.assertIn("DNS Risk Indicators", result["breakdown"])
        self.assertIn("Country Risk", result["breakdown"])

    def test_domain_without_abuse(self):
        from scoring_engine import ThreatScoringEngine
        engine = ThreatScoringEngine()
        result = engine.calculate_score(
            domain_age=5, dns_indicators=["Missing MX", "Dynamic DNS"],
            country_code="", has_domain=True,
        )
        # Age=25*100, DNS=20*80 = 2500+1600 = 4100/45 = 91.11 -> 91
        self.assertEqual(result["risk_score"], 91)

    def test_custom_risk_country_weights(self):
        from scoring_engine import ThreatScoringEngine
        engine = ThreatScoringEngine(
            high_risk_countries=["CN"], medium_risk_countries=["DE"]
        )
        r1 = engine.calculate_score(abuse_score=0, country_code="CN", has_domain=False)
        r2 = engine.calculate_score(abuse_score=0, country_code="DE", has_domain=False)
        r3 = engine.calculate_score(abuse_score=0, country_code="US", has_domain=False)
        self.assertGreater(r1["risk_score"], r2["risk_score"])
        self.assertGreater(r2["risk_score"], r3["risk_score"])


if __name__ == "__main__":
    unittest.main()
