# Unit Tests for Threat Scoring Engine
# Location: tests/test_scoring.py

import sys
import unittest
from pathlib import Path

# Add workspace to path to import the module
workspace_path = str(Path(__file__).resolve().parents[2])
if workspace_path not in sys.path:
    sys.path.insert(0, workspace_path)

from scoring_engine import ThreatScoringEngine


class TestThreatScoringEngine(unittest.TestCase):
    """Unit test cases for validating the ThreatScoringEngine scoring math and classification."""

    def setUp(self):
        self.engine = ThreatScoringEngine()

    def test_default_safe_no_inputs(self):
        """No inputs supplied should default to score 0 (Safe)."""
        result = self.engine.calculate_score()
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["classification"], "Safe")
        self.assertEqual(result["breakdown"], {})

    def test_single_input_abuse_score(self):
        """If only AbuseIPDB score is available, the final score should equal the normalized AbuseIPDB score."""
        result = self.engine.calculate_score(abuse_score=50, has_domain=False)
        self.assertEqual(result["risk_score"], 50)
        self.assertEqual(result["classification"], "Suspicious")
        
        # Test full scale
        result_max = self.engine.calculate_score(abuse_score=100, has_domain=False)
        self.assertEqual(result_max["risk_score"], 100)
        self.assertEqual(result_max["classification"], "Malicious")
        
        result_min = self.engine.calculate_score(abuse_score=0, has_domain=False)
        self.assertEqual(result_min["risk_score"], 0)
        self.assertEqual(result_min["classification"], "Safe")

    def test_high_risk_country_ip_only(self):
        """Malicious IP from a high-risk country (RU) should be malicious."""
        # Weight allocation: AbuseIPDB (40), Country (15) = 55
        # Scores: Abuse = 80, Country = 100
        # Expected score: (40*80 + 15*100) / 55 = (3200 + 1500) / 55 = 4700 / 55 = 85.45 -> 85 (Malicious)
        result = self.engine.calculate_score(abuse_score=80, country_code="RU", has_domain=False)
        self.assertEqual(result["risk_score"], 85)
        self.assertEqual(result["classification"], "Malicious")

    def test_new_domain_with_multiple_dns_anomalies(self):
        """Newly registered domain (< 30 days) from safe country with multiple DNS anomalies."""
        # Weights: Age=25, DNS=20, Country=15 -> Total=60 (no IP score)
        # Scores: Age=100, DNS=80 (2 indicators), Country=0 (US)
        # Expected: (25*100 + 20*80 + 15*0) / 60 = (2500 + 1600) / 60 = 4100 / 60 = 68.33 -> 68 (Malicious)
        result = self.engine.calculate_score(
            domain_age=15,
            dns_indicators=["Missing MX record", "Dynamic DNS Provider"],
            country_code="US",
            has_domain=True
        )
        self.assertEqual(result["risk_score"], 68)
        self.assertEqual(result["classification"], "Malicious")

    def test_legacy_domain_completely_safe(self):
        """Old domain, safe country, no DNS indicators, 0 abuse score."""
        # Expected score: 0 (Safe)
        result = self.engine.calculate_score(
            abuse_score=0,
            domain_age=4000,
            dns_indicators=[],
            country_code="CH",
            has_domain=True
        )
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["classification"], "Safe")

    def test_boundary_classification(self):
        """Verifies boundary classifications at 30, 31, 60, and 61 points."""
        # 1. Score = 30 -> Should be Safe
        # We want to engineer a score of exactly 30.
        # If has_domain=False, and only abuse_score is provided, risk_score = abuse_score.
        res_30 = self.engine.calculate_score(abuse_score=30, has_domain=False)
        self.assertEqual(res_30["risk_score"], 30)
        self.assertEqual(res_30["classification"], "Safe")

        # 2. Score = 31 -> Should be Suspicious
        res_31 = self.engine.calculate_score(abuse_score=31, has_domain=False)
        self.assertEqual(res_31["risk_score"], 31)
        self.assertEqual(res_31["classification"], "Suspicious")

        # 3. Score = 60 -> Should be Suspicious
        res_60 = self.engine.calculate_score(abuse_score=60, has_domain=False)
        self.assertEqual(res_60["risk_score"], 60)
        self.assertEqual(res_60["classification"], "Suspicious")

        # 4. Score = 61 -> Should be Malicious
        res_61 = self.engine.calculate_score(abuse_score=61, has_domain=False)
        self.assertEqual(res_61["risk_score"], 61)
        self.assertEqual(res_61["classification"], "Malicious")

    def test_hidden_domain_age_penalty(self):
        """Verifies that missing/hidden domain age when domain query is true penalizes the score."""
        # If has_domain=True, domain_age=None -> Age score = 80
        # If all other parameters are clean:
        # Weights: Abuse=40 (score 0), Age=25 (score 80), DNS=20 (score 0), Country=15 (score 0)
        # Expected: (25 * 80) / 100 = 2000 / 100 = 20 (Safe)
        result = self.engine.calculate_score(
            abuse_score=0,
            domain_age=None,
            dns_indicators=[],
            country_code="US",
            has_domain=True
        )
        self.assertEqual(result["risk_score"], 20)
        self.assertEqual(result["classification"], "Safe")


if __name__ == "__main__":
    unittest.main()
