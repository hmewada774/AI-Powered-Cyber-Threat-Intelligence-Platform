import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import unittest
from scoring_engine import ThreatScoringEngine


class TestThreatScoringComprehensive(unittest.TestCase):
    """Comprehensive edge case testing for the scoring engine."""

    def setUp(self):
        self.engine = ThreatScoringEngine()

    # ==========================================
    # BOUNDARY & EDGE CASES
    # ==========================================

    def test_score_bounds_low(self):
        """Score should never go below 0."""
        result = self.engine.calculate_score(abuse_score=-50, has_domain=False)
        self.assertGreaterEqual(result["risk_score"], 0)

    def test_score_bounds_high(self):
        """Score should never exceed 100."""
        result = self.engine.calculate_score(abuse_score=999, has_domain=False)
        self.assertLessEqual(result["risk_score"], 100)

    def test_zero_abuse_score(self):
        result = self.engine.calculate_score(abuse_score=0, has_domain=False)
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["classification"], "Safe")

    def test_hundred_abuse_score(self):
        result = self.engine.calculate_score(abuse_score=100, has_domain=False)
        self.assertEqual(result["risk_score"], 100)
        self.assertEqual(result["classification"], "Malicious")

    def test_all_none_returns_safe(self):
        result = self.engine.calculate_score()
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["classification"], "Safe")
        self.assertEqual(result["breakdown"], {})

    def test_all_none_with_has_domain_true(self):
        result = self.engine.calculate_score(has_domain=True)
        # Domain age and DNS are None, so they don't contribute
        self.assertEqual(result["risk_score"], 0)

    def test_mixed_none_and_values(self):
        """Partial data should still compute correctly."""
        result = self.engine.calculate_score(
            abuse_score=50,
            domain_age=None,
            dns_indicators=None,
            country_code=None,
            has_domain=False,
        )
        self.assertEqual(result["risk_score"], 50)

    # ==========================================
    # SCORING ALGORITHM VERIFICATION
    # ==========================================

    def test_ip_only_weighting(self):
        """Only abuse_score should map 1:1 to final score."""
        for score in [0, 25, 50, 75, 100]:
            result = self.engine.calculate_score(abuse_score=score, has_domain=False)
            self.assertEqual(result["risk_score"], score)

    def test_country_risk_high(self):
        """High-risk country should elevate score when combined with abuse data."""
        result = self.engine.calculate_score(
            abuse_score=50, country_code="RU", has_domain=False
        )
        # (40*50 + 15*100) / 55 = 2000+1500/55 = 63.63 -> 64
        self.assertEqual(result["risk_score"], 64)
        self.assertEqual(result["classification"], "Malicious")

    def test_country_risk_medium(self):
        result = self.engine.calculate_score(
            abuse_score=50, country_code="RO", has_domain=False
        )
        # (40*50 + 15*40) / 55 = (2000+600)/55 = 47.27 -> 47
        self.assertEqual(result["risk_score"], 47)

    def test_country_risk_safe(self):
        result = self.engine.calculate_score(
            abuse_score=50, country_code="US", has_domain=False
        )
        # (40*50 + 15*0) / 55 = 2000/55 = 36.36 -> 36
        self.assertEqual(result["risk_score"], 36)

    def test_domain_young_age_high_score(self):
        result = self.engine.calculate_score(
            domain_age=5, dns_indicators=[], country_code="US", has_domain=True
        )
        # Age=25*100, DNS=20*0, Country=15*0 = 2500/60 = 41.67 -> 42
        self.assertEqual(result["risk_score"], 42)

    def test_domain_missing_age_penalty(self):
        result = self.engine.calculate_score(
            domain_age=None, dns_indicators=[], country_code="US", has_domain=True
        )
        # Age=25*80 = 2000/60 = 33.33 -> 33
        self.assertEqual(result["risk_score"], 33)

    def test_dns_indicators_escalation(self):
        result = self.engine.calculate_score(
            abuse_score=0,
            domain_age=1000,
            dns_indicators=["Missing MX", "Dynamic DNS", "No A record"],
            country_code="US",
            has_domain=True,
        )
        # Age=0 (old domain), DNS=20*100, Country=0 -> 2000/45 = 44.44 -> 44
        # Actual: abuse=40*0, age=25*0, dns=20*100, country=15*0 -> 2000/100 = 20
        self.assertEqual(result["risk_score"], 20)

    def test_single_dns_indicator(self):
        result = self.engine.calculate_score(
            dns_indicators=["Missing MX"], has_domain=True
        )
        # DNS=20*50 + Age=25*80 (missing age penalty) = 1000+2000 = 3000/45 = 66.67 -> 67
        self.assertEqual(result["risk_score"], 67)

    def test_two_dns_indicators(self):
        result = self.engine.calculate_score(
            dns_indicators=["Missing MX", "Dynamic DNS"], has_domain=True
        )
        # Only DNS: 20*80/20 = 80
        self.assertEqual(result["risk_score"], 80)

    # ==========================================
    # CLASSIFICATION BOUNDARIES
    # ==========================================

    def test_classification_safe_boundary(self):
        result = self.engine.calculate_score(abuse_score=30, has_domain=False)
        self.assertEqual(result["classification"], "Safe")

    def test_classification_suspicious_low(self):
        result = self.engine.calculate_score(abuse_score=31, has_domain=False)
        self.assertEqual(result["classification"], "Suspicious")

    def test_classification_suspicious_high(self):
        result = self.engine.calculate_score(abuse_score=60, has_domain=False)
        self.assertEqual(result["classification"], "Suspicious")

    def test_classification_malicious_low(self):
        result = self.engine.calculate_score(abuse_score=61, has_domain=False)
        self.assertEqual(result["classification"], "Malicious")

    # ==========================================
    # CUSTOM RISK COUNTRIES
    # ==========================================

    def test_custom_high_risk_country(self):
        engine = ThreatScoringEngine(high_risk_countries=["XX", "YY"])
        result = engine.calculate_score(
            abuse_score=0, country_code="XX", has_domain=False
        )
        self.assertEqual(result["risk_score"], 27)  # 15*100/55

    def test_custom_medium_risk_country(self):
        engine = ThreatScoringEngine(medium_risk_countries=["XX"])
        result = engine.calculate_score(
            abuse_score=0, country_code="XX", has_domain=False
        )
        self.assertEqual(result["risk_score"], 11)  # 15*40/55

    def test_empty_country_code(self):
        result = self.engine.calculate_score(
            abuse_score=50, country_code="", has_domain=False
        )
        self.assertEqual(result["risk_score"], 50)

    # ==========================================
    # BREAKDOWN STRUCTURE
    # ==========================================

    def test_breakdown_contains_expected_keys(self):
        result = self.engine.calculate_score(
            abuse_score=50, country_code="RU", has_domain=False
        )
        bd = result["breakdown"]
        self.assertIn("AbuseIPDB Score", bd)
        self.assertIn("Country Risk", bd)
        for comp in bd.values():
            self.assertIn("raw_score", comp)
            self.assertIn("weight_allocated", comp)
            self.assertIn("relative_weight_percent", comp)
            self.assertIn("contribution", comp)

    def test_breakdown_weights_sum_to_100(self):
        result = self.engine.calculate_score(
            abuse_score=50, domain_age=15, dns_indicators=["Missing MX"],
            country_code="RU", has_domain=True,
        )
        total_weight = sum(
            comp["relative_weight_percent"]
            for comp in result["breakdown"].values()
        )
        self.assertAlmostEqual(total_weight, 100.0, places=1)


if __name__ == "__main__":
    unittest.main()
