# Threat Scoring Engine Module
# Location: scoring_engine.py

import logging
from typing import Dict, Any, List, Optional

# Configure logger for scoring engine
logger = logging.getLogger("platform.modules.scoring_engine")
if not logger.hasHandlers():
    handler = logging.StreamHandler()
    formatter = logging.Formatter('[%(asctime)s] %(levelname)s [%(name)s]: %(message)s')
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


class ThreatScoringEngine:
    """
    Threat Scoring Engine that computes a normalized risk score (0-100)
    and classifies it as Safe, Suspicious, or Malicious based on multi-factor inputs.
    Supports dynamic scaling when some metrics are missing.
    """

    # Weights for each threat indicator category
    WEIGHT_ABUSEIPDB = 40.0
    WEIGHT_DOMAIN_AGE = 25.0
    WEIGHT_DNS_INDICATORS = 20.0
    WEIGHT_COUNTRY_RISK = 15.0

    # Default high and medium risk countries (ISO 3166-1 alpha-2 codes)
    DEFAULT_HIGH_RISK_COUNTRIES = {"RU", "CN", "KP", "IR", "BY", "SY"}
    DEFAULT_MEDIUM_RISK_COUNTRIES = {"UA", "VN", "RO", "BR"}

    def __init__(
        self,
        high_risk_countries: Optional[List[str]] = None,
        medium_risk_countries: Optional[List[str]] = None
    ):
        """
        Initializes the scoring engine with custom risk country configurations.
        """
        self.high_risk_countries = set(high_risk_countries) if high_risk_countries is not None else self.DEFAULT_HIGH_RISK_COUNTRIES
        self.medium_risk_countries = set(medium_risk_countries) if medium_risk_countries is not None else self.DEFAULT_MEDIUM_RISK_COUNTRIES
        
        logger.debug("ThreatScoringEngine initialized.")

    def _get_abuseipdb_score(self, raw_score: Optional[int]) -> Optional[float]:
        """
        Processes and normalizes raw AbuseIPDB score.
        """
        if raw_score is None:
            return None
        # Clamp between 0 and 100
        return float(max(0, min(100, raw_score)))

    def _get_domain_age_score(self, age_days: Optional[int], has_domain: bool) -> Optional[float]:
        """
        Maps domain age in days to a 0-100 risk score.
        If a domain lookup was attempted (has_domain=True) but age is missing, returns a default penalty.
        If no domain is associated with the entity, returns None.
        """
        if not has_domain:
            return None
            
        if age_days is None:
            return 80.0  # Hidden/missing domain age is high risk
            
        age = int(age_days)
        if age < 30:
            return 100.0
        elif age < 180:
            return 60.0
        elif age < 365:
            return 30.0
        else:
            return 0.0

    def _get_dns_indicators_score(self, indicators: Optional[List[str]], has_domain: bool) -> Optional[float]:
        """
        Maps the count of DNS risk indicators to a 0-100 score.
        """
        if not has_domain:
            return None
            
        if indicators is None:
            return 0.0
            
        count = len(indicators)
        if count == 0:
            return 0.0
        elif count == 1:
            return 50.0
        elif count == 2:
            return 80.0
        else:
            return 100.0

    def _get_country_risk_score(self, country_code: Optional[str]) -> Optional[float]:
        """
        Maps country codes to 0-100 risk score.
        """
        if not country_code:
            return None
            
        code = country_code.strip().upper()
        if code in self.high_risk_countries:
            return 100.0
        elif code in self.medium_risk_countries:
            return 40.0
        else:
            return 0.0

    def calculate_score(
        self,
        abuse_score: Optional[int] = None,
        domain_age: Optional[int] = None,
        dns_indicators: Optional[List[str]] = None,
        country_code: Optional[str] = None,
        has_domain: bool = True
    ) -> Dict[str, Any]:
        """
        Computes the normalized threat score and classification.

        Args:
            abuse_score: Raw AbuseIPDB confidence score (0-100).
            domain_age: Domain age in days (None if missing/hidden).
            dns_indicators: List of identified DNS risk indicators/warnings.
            country_code: 2-letter country code (ISO 3166-1 alpha-2).
            has_domain: Boolean flag indicating if domain lookup was performed/applicable.

        Returns:
            Dictionary containing:
                - risk_score: Rounded integer (0-100)
                - classification: 'Safe', 'Suspicious', or 'Malicious'
                - breakdown: Dict containing individual component scores and weights used.
        """
        logger.info("Executing threat scoring calculation...")
        
        # If all indicator parameters are None, return a default safe score
        if (
            abuse_score is None and 
            domain_age is None and 
            dns_indicators is None and 
            country_code is None
        ):
            logger.warning("No scoring indicators provided. Defaulting risk score to 0 (Safe).")
            return {
                "risk_score": 0,
                "classification": "Safe",
                "breakdown": {}
            }
        
        # Calculate component scores (on a 0-100 basis)
        s_abuse = self._get_abuseipdb_score(abuse_score)
        s_age = self._get_domain_age_score(domain_age, has_domain)
        s_dns = self._get_dns_indicators_score(dns_indicators, has_domain)
        s_country = self._get_country_risk_score(country_code)

        # Collect available components and their corresponding weights
        components = []
        
        if s_abuse is not None:
            components.append((self.WEIGHT_ABUSEIPDB, s_abuse, "AbuseIPDB Score"))
        if s_age is not None:
            components.append((self.WEIGHT_DOMAIN_AGE, s_age, "Domain Age"))
        if s_dns is not None:
            components.append((self.WEIGHT_DNS_INDICATORS, s_dns, "DNS Risk Indicators"))
        if s_country is not None:
            components.append((self.WEIGHT_COUNTRY_RISK, s_country, "Country Risk"))

        # Fallback if no components are available
        if not components:
            logger.warning("No active components mapped. Defaulting risk score to 0 (Safe).")
            return {
                "risk_score": 0,
                "classification": "Safe",
                "breakdown": {}
            }

        # Calculate normalized weighted score
        total_weight = sum(item[0] for item in components)
        weighted_sum = sum(item[0] * item[1] for item in components)
        
        final_score = weighted_sum / total_weight
        # Round to nearest integer and ensure limits [0, 100]
        risk_score = max(0, min(100, int(round(final_score))))

        # Classify risk score
        if risk_score <= 30:
            classification = "Safe"
        elif risk_score <= 60:
            classification = "Suspicious"
        else:
            classification = "Malicious"

        # Generate detailed breakdown representation
        breakdown = {}
        for weight, score, name in components:
            breakdown[name] = {
                "raw_score": score,
                "weight_allocated": weight,
                "relative_weight_percent": round((weight / total_weight) * 100, 1),
                "contribution": round((weight * score) / total_weight, 2)
            }

        logger.info(f"Scoring finalized: Score={risk_score}, Class={classification}")

        return {
            "risk_score": risk_score,
            "classification": classification,
            "breakdown": breakdown
        }


# ==========================================
# STANDALONE CLI TEST ROUTINE
# ==========================================

if __name__ == "__main__":
    import json
    
    # Simple interactive lookup demonstration
    engine = ThreatScoringEngine()
    
    print("=========================================================")
    print(" Threat Scoring Engine CLI Demonstration")
    print("=========================================================")
    
    # Scenario A: Malicious IP with high abuse score from RU
    print("\n[Scenario A: High Abuse IP in Russia]")
    res_a = engine.calculate_score(abuse_score=85, country_code="RU", has_domain=False)
    print(json.dumps(res_a, indent=2))
    
    # Scenario B: Clean IP with young domain with 2 DNS warnings
    print("\n[Scenario B: Newly registered Domain (15 days old) with DNS anomalies]")
    res_b = engine.calculate_score(
        abuse_score=0, 
        domain_age=15, 
        dns_indicators=["Missing MX records", "Dynamic DNS Provider"], 
        country_code="US",
        has_domain=True
    )
    print(json.dumps(res_b, indent=2))
    
    # Scenario C: Clean, old domain from safe country
    print("\n[Scenario C: Legacy Safe Domain]")
    res_c = engine.calculate_score(
        abuse_score=0, 
        domain_age=3500, 
        dns_indicators=[], 
        country_code="CH",
        has_domain=True
    )
    print(json.dumps(res_c, indent=2))
