# Domain Intelligence OSINT Module
# Location: domain_intelligence.py

import logging
import re
from datetime import datetime
from typing import Dict, Any, List, Optional
from dataclasses import dataclass, field
import whois
import dns.resolver
import dns.exception

# Configure module logger
logger = logging.getLogger("platform.modules.domain_intelligence")
if not logger.hasHandlers():
    handler = logging.StreamHandler()
    formatter = logging.Formatter('[%(asctime)s] %(levelname)s [%(name)s]: %(message)s')
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


# ==========================================
# CUSTOM EXCEPTIONS
# ==========================================

class DomainIntelException(Exception):
    """Base exception class for domain intelligence errors."""
    pass


class InvalidDomainError(DomainIntelException):
    """Raised when the domain name is invalid or empty."""
    pass


class WHOISLookupError(DomainIntelException):
    """Raised when WHOIS query fails or returns invalid data."""
    pass


class DNSLookupError(DomainIntelException):
    """Raised when DNS query fails."""


# ==========================================
# DATA MODELS
# ==========================================

@dataclass(frozen=True)
class DomainReport:
    """
    Data model representing a structured Domain threat intelligence report.
    """
    domain_name: str
    registrar: Optional[str]
    creation_date: Optional[datetime]
    expiration_date: Optional[datetime]
    a_records: List[str] = field(default_factory=list)
    mx_records: List[str] = field(default_factory=list)
    ns_records: List[str] = field(default_factory=list)
    txt_records: List[str] = field(default_factory=list)
    domain_age_days: Optional[int] = None
    risk_indicators: List[str] = field(default_factory=list)
    risk_score: int = 0
    risk_level: str = "LOW"
    raw_whois: Dict[str, Any] = field(default_factory=dict, repr=False)
    raw_dns: Dict[str, Any] = field(default_factory=dict, repr=False)

    def to_dict(self) -> Dict[str, Any]:
        """
        Converts the report structure into a standard dictionary.
        
        Returns:
            Dictionary containing the structured report parameters.
        """
        return {
            "domain_name": self.domain_name,
            "registrar": self.registrar,
            "creation_date": self.creation_date.isoformat() if self.creation_date else None,
            "expiration_date": self.expiration_date.isoformat() if self.expiration_date else None,
            "a_records": self.a_records,
            "mx_records": self.mx_records,
            "ns_records": self.ns_records,
            "txt_records": self.txt_records,
            "domain_age_days": self.domain_age_days,
            "risk_indicators": self.risk_indicators,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level
        }


# ==========================================
# SERVICE CLIENT
# ==========================================

class DomainIntelligenceService:
    """
    Service client for performing WHOIS and DNS lookups, calculating domain age,
    and assessing threat indicators and risk scores.
    """
    
    # Toxic or dynamic DNS nameserver keywords
    TOXIC_NS_KEYWORDS = [
        "duckdns", "no-ip", "changeip", "ddns", "freedns", "afraid.org", 
        "dynu", "hopto.org", "zapto.org", "dnsdynamic", "dyn.com", "ngrok"
    ]

    @staticmethod
    def validate_domain(domain_name: str) -> None:
        """
        Validates the structure of a domain name using a standard regex pattern.

        Args:
            domain_name: The domain name string.

        Raises:
            InvalidDomainError: If the domain structure is invalid.
        """
        if not domain_name:
            raise InvalidDomainError("Domain name cannot be empty or None.")

        cleaned = domain_name.strip().lower()
        # Basic domain regex matching common labels
        pattern = r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$"
        if not re.match(pattern, cleaned):
            raise InvalidDomainError(f"Malformed domain name structure: '{domain_name}'")

    def _normalize_date(self, date_val: Any) -> Optional[datetime]:
        """
        Converts whois raw dates (which can be list, str, datetime or None) to a single datetime object.
        """
        if date_val is None:
            return None
        if isinstance(date_val, list):
            if not date_val:
                return None
            date_val = date_val[0]
        if isinstance(date_val, datetime):
            return date_val
        if isinstance(date_val, str):
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%d-%b-%Y", "%Y-%m-%d"):
                try:
                    return datetime.strptime(date_val.split(".")[0].strip(), fmt)
                except ValueError:
                    continue
        return None

    def _get_dns_resolver(self) -> Any:
        """
        Returns the appropriate resolution function, supporting legacy dnspython environments.
        """
        resolver = getattr(dns.resolver, "resolve", getattr(dns.resolver, "query", None))
        if not resolver:
            raise DNSLookupError("Neither dns.resolver.resolve nor dns.resolver.query is available.")
        return resolver

    def _query_dns_record(self, resolver: Any, domain: str, rdtype: str) -> List[str]:
        """
        Queries a specific DNS record type and returns the string representations.
        """
        try:
            answers = resolver(domain, rdtype)
            records = []
            for rdata in answers:
                if rdtype == "MX":
                    records.append(str(rdata.exchange).rstrip(".").lower())
                else:
                    records.append(str(rdata).rstrip(".").lower())
            return records
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout, dns.resolver.NoNameservers):
            return []
        except Exception as e:
            logger.debug(f"DNS resolving encountered an error for {domain} ({rdtype}): {e}")
            return []

    def perform_analysis(self, domain_name: str) -> DomainReport:
        """
        Performs full intelligence collection on a domain. Retrieves WHOIS details,
        performs DNS lookups, calculates domain age, and computes a risk profile.

        Args:
            domain_name: Target domain name to analyze.

        Returns:
            A DomainReport containing parsed metrics and risk indications.

        Raises:
            InvalidDomainError: If the domain format is invalid.
            WHOISLookupError: If the registry lookup fails completely.
            DNSLookupError: If DNS resolving fails due to configuration/system issues.
        """
        cleaned_domain = domain_name.strip().lower()
        self.validate_domain(cleaned_domain)

        logger.info(f"Initiating domain intelligence analysis for: {cleaned_domain}")

        # 1. Gather WHOIS data
        raw_whois_data = {}
        registrar = None
        creation_date = None
        expiration_date = None
        
        try:
            logger.debug(f"Querying WHOIS records for {cleaned_domain}")
            whois_info = whois.whois(cleaned_domain)
            if whois_info:
                # Store full dictionary safely
                raw_whois_data = dict(whois_info)
                registrar = whois_info.get("registrar")
                creation_date = self._normalize_date(whois_info.get("creation_date"))
                expiration_date = self._normalize_date(whois_info.get("expiration_date"))
        except Exception as e:
            # We log and propagate WHOIS errors as they are critical for OSINT
            err_msg = f"WHOIS collection failed for domain {cleaned_domain}: {e}"
            logger.error(err_msg, exc_info=True)
            raise WHOISLookupError(err_msg) from e

        # 2. Gather DNS data
        raw_dns_data = {}
        a_records = []
        mx_records = []
        ns_records = []
        txt_records = []

        try:
            logger.debug(f"Querying DNS records for {cleaned_domain}")
            resolver = self._get_dns_resolver()
            
            a_records = self._query_dns_record(resolver, cleaned_domain, "A")
            mx_records = self._query_dns_record(resolver, cleaned_domain, "MX")
            ns_records = self._query_dns_record(resolver, cleaned_domain, "NS")
            txt_records = self._query_dns_record(resolver, cleaned_domain, "TXT")

            raw_dns_data = {
                "A": a_records,
                "MX": mx_records,
                "NS": ns_records,
                "TXT": txt_records
            }
        except Exception as e:
            err_msg = f"DNS collection system failure for domain {cleaned_domain}: {e}"
            logger.error(err_msg, exc_info=True)
            raise DNSLookupError(err_msg) from e

        # 3. Calculations (Age & Risk)
        domain_age_days = None
        risk_score = 0
        risk_indicators = []

        if creation_date:
            delta = datetime.now() - creation_date
            domain_age_days = max(0, delta.days)

            # Age Scoring
            if domain_age_days < 30:
                risk_score += 30
                risk_indicators.append(f"Domain is very young ({domain_age_days} days old)")
            elif domain_age_days < 180:
                risk_score += 15
                risk_indicators.append(f"Domain is relatively young ({domain_age_days} days old)")
        else:
            # Missing creation date is suspicious
            risk_score += 10
            risk_indicators.append("Creation date is missing or hidden in WHOIS")

        # Expiration date scoring
        if expiration_date:
            exp_delta = expiration_date - datetime.now()
            exp_days = exp_delta.days
            if exp_days < 30:
                risk_score += 20
                risk_indicators.append(f"Domain expires soon ({exp_days} days remaining)")

        # DNS anomalies scoring
        if not a_records:
            risk_score += 15
            risk_indicators.append("Domain has no resolving A (IPv4) records")

        if not mx_records:
            risk_score += 25
            risk_indicators.append("Domain is missing MX (Mail Exchanger) records")

        # Toxic NS provider checks
        toxic_ns_found = False
        for ns in ns_records:
            for kw in self.TOXIC_NS_KEYWORDS:
                if kw in ns:
                    toxic_ns_found = True
                    break
            if toxic_ns_found:
                break

        if toxic_ns_found:
            risk_score += 40
            risk_indicators.append("Domain is using a dynamic/free DNS provider for Name Servers")

        # Cap risk score at 100
        risk_score = min(100, risk_score)

        # Classify risk level
        if risk_score <= 20:
            risk_level = "LOW"
        elif risk_score <= 50:
            risk_level = "MEDIUM"
        elif risk_score <= 75:
            risk_level = "HIGH"
        else:
            risk_level = "CRITICAL"

        logger.info(
            f"Analysis complete for {cleaned_domain}. "
            f"Age: {domain_age_days} days, Risk: {risk_score}/100 ({risk_level})"
        )

        return DomainReport(
            domain_name=cleaned_domain,
            registrar=registrar,
            creation_date=creation_date,
            expiration_date=expiration_date,
            a_records=a_records,
            mx_records=mx_records,
            ns_records=ns_records,
            txt_records=txt_records,
            domain_age_days=domain_age_days,
            risk_indicators=risk_indicators,
            risk_score=risk_score,
            risk_level=risk_level,
            raw_whois=raw_whois_data,
            raw_dns=raw_dns_data
        )


# ==========================================
# STANDALONE CLI TEST ROUTINE
# ==========================================

if __name__ == "__main__":
    import sys
    import json

    logger.setLevel(logging.DEBUG)

    test_domain = "google.com"
    if len(sys.argv) > 1:
        test_domain = sys.argv[1]

    print("=========================================================")
    print(" Domain Intelligence Standalone CLI Client")
    print("=========================================================")
    print(f"Target Domain: {test_domain}")
    print("=========================================================")

    try:
        service = DomainIntelligenceService()
        report = service.perform_analysis(test_domain)
        
        print("\n[+] SUCCESS: Domain intelligence analysis completed.\n")
        print(f"Domain Name:     {report.domain_name}")
        print(f"Registrar:       {report.registrar}")
        print(f"Creation Date:   {report.creation_date}")
        print(f"Expiration Date: {report.expiration_date}")
        print(f"Domain Age:      {report.domain_age_days} days")
        print(f"Risk Score:      {report.risk_score}/100 ({report.risk_level})")
        print("\nDNS Records:")
        print(f"  A Records:   {', '.join(report.a_records) if report.a_records else 'None'}")
        print(f"  MX Records:  {', '.join(report.mx_records) if report.mx_records else 'None'}")
        print(f"  NS Records:  {', '.join(report.ns_records) if report.ns_records else 'None'}")
        print(f"  TXT Records: {report.txt_records}")
        
        print("\nRisk Indicators Identified:")
        if report.risk_indicators:
            for ind in report.risk_indicators:
                print(f"  [-] {ind}")
        else:
            print("  [+] No risk indicators detected.")
            
    except InvalidDomainError as e:
        print(f"\n[-] VALIDATION ERROR: {e}")
        sys.exit(1)
    except WHOISLookupError as e:
        print(f"\n[-] WHOIS LOOKUP ERROR: {e}")
        sys.exit(1)
    except DNSLookupError as e:
        print(f"\n[-] DNS RESOLVING ERROR: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"\n[-] UNEXPECTED ERROR: {e}")
        sys.exit(1)
