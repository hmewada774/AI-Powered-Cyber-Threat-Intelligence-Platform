# AbuseIPDB Service Integration Module
# Location: abuseipdb_service.py

import os
import logging
import ipaddress
from typing import Dict, Any, Optional
from dataclasses import dataclass
import requests

# Try to load environment variables from a .env file using python-dotenv
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    # Resilient manual fallback parser if python-dotenv is not available
    from pathlib import Path
    dotenv_path = Path(__file__).resolve().parent / ".env"
    if dotenv_path.exists():
        with open(dotenv_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" in line:
                    key, val = line.split("=", 1)
                    key = key.strip()
                    val = val.strip().strip("'\"")
                    if key and key not in os.environ:
                        os.environ[key] = val

# Configure module-specific logger
logger = logging.getLogger("platform.modules.abuseipdb_service")
if not logger.hasHandlers():
    handler = logging.StreamHandler()
    formatter = logging.Formatter('[%(asctime)s] %(levelname)s [%(name)s]: %(message)s')
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


# ==========================================
# CUSTOM EXCEPTIONS
# ==========================================

class AbuseIPDBException(Exception):
    """Base exception class for AbuseIPDB service errors."""
    pass


class APIKeyMissingError(AbuseIPDBException):
    """Raised when the AbuseIPDB API key is missing or not configured."""
    pass


class InvalidIPAddressError(AbuseIPDBException):
    """Raised when the IP address format is invalid."""
    pass


class AbuseIPDBNetworkError(AbuseIPDBException):
    """Raised when a network timeout or connection issue occurs."""
    pass


class AbuseIPDBHTTPError(AbuseIPDBException):
    """Raised when the AbuseIPDB API returns a non-200 HTTP status code."""
    
    def __init__(self, message: str, status_code: int, response_text: str):
        super().__init__(message)
        self.status_code = status_code
        self.response_text = response_text


# ==========================================
# DATA MODELS
# ==========================================

@dataclass(frozen=True)
class AbuseIPDBReport:
    """
    Data model representing a structured and validated AbuseIPDB reputation report.
    """
    ip_address: str
    abuse_confidence_score: int
    total_reports: int
    country: Optional[str]
    isp: Optional[str]
    domain: Optional[str]
    last_reported: Optional[str]
    raw_response: Dict[str, Any]

    @classmethod
    def from_raw_response(cls, raw: Dict[str, Any]) -> "AbuseIPDBReport":
        """
        Creates an AbuseIPDBReport instance from the raw JSON response payload.

        Args:
            raw: The raw response dictionary from the AbuseIPDB API.

        Returns:
            An AbuseIPDBReport dataclass instance.

        Raises:
            KeyError: If the expected 'data' block is missing from the response payload.
        """
        data = raw.get("data")
        if not data:
            raise KeyError("Invalid API response structure: missing 'data' root field.")

        ip_address = data.get("ipAddress", "")
        abuse_confidence_score = data.get("abuseConfidenceScore", 0)
        total_reports = data.get("totalReports", 0)
        
        # Capture country name, falling back to country code if name is empty
        country = data.get("countryName") or data.get("countryCode")
        
        isp = data.get("isp")
        domain = data.get("domain")
        last_reported = data.get("lastReportedAt")

        return cls(
            ip_address=ip_address,
            abuse_confidence_score=abuse_confidence_score,
            total_reports=total_reports,
            country=country,
            isp=isp,
            domain=domain,
            last_reported=last_reported,
            raw_response=raw
        )

    def to_dict(self) -> Dict[str, Any]:
        """
        Converts the report structure into a standard dictionary.
        
        Returns:
            Dictionary containing the structured report parameters.
        """
        return {
            "ip_address": self.ip_address,
            "abuse_confidence_score": self.abuse_confidence_score,
            "total_reports": self.total_reports,
            "country": self.country,
            "isp": self.isp,
            "domain": self.domain,
            "last_reported": self.last_reported
        }


# ==========================================
# SERVICE CLIENT
# ==========================================

class AbuseIPDBService:
    """
    Service client for interacting with the AbuseIPDB v2 API check endpoint.
    Supports API key injection, automatic dotenv resolution, and validation.
    """
    API_URL = "https://api.abuseipdb.com/api/v2/check"

    def __init__(self, api_key: Optional[str] = None):
        """
        Initializes the service client.

        Args:
            api_key: Optional API key. If not provided, falls back to the ABUSEIPDB_API_KEY env var.
        """
        self.api_key = api_key or os.getenv("ABUSEIPDB_API_KEY")
        if not self.api_key:
            logger.warning("AbuseIPDB API key is not configured. Service requests will fail until a key is set.")

    @staticmethod
    def validate_ip(ip_address: str) -> None:
        """
        Validates if the provided string is a valid IPv4 or IPv6 address.

        Args:
            ip_address: The IP address string.

        Raises:
            InvalidIPAddressError: If the IP address structure is invalid.
        """
        if not ip_address:
            raise InvalidIPAddressError("IP address cannot be empty or None.")

        cleaned = ip_address.strip()
        try:
            ipaddress.ip_address(cleaned)
        except ValueError as e:
            raise InvalidIPAddressError(f"Malformed IP address format '{ip_address}': {e}") from e

    def lookup_ip(self, ip_address: str, max_age_in_days: int = 90) -> AbuseIPDBReport:
        """
        Queries the AbuseIPDB API check endpoint for the given IP address.

        Args:
            ip_address: The target IP address to check.
            max_age_in_days: Retrieve reports submitted within this timeframe (default is 90 days).

        Returns:
            An AbuseIPDBReport instance representing the parsed data.

        Raises:
            APIKeyMissingError: If no API key is available.
            InvalidIPAddressError: If the IP address is malformed.
            AbuseIPDBNetworkError: If a connection error or timeout occurs.
            AbuseIPDBHTTPError: If the API returns a non-200 status code.
            AbuseIPDBException: For general processing/parsing exceptions.
        """
        if not self.api_key:
            raise APIKeyMissingError(
                "AbuseIPDB API key is missing. Set the ABUSEIPDB_API_KEY environment variable "
                "or pass it to the constructor."
            )

        cleaned_ip = ip_address.strip()
        self.validate_ip(cleaned_ip)

        headers = {
            "Key": self.api_key,
            "Accept": "application/json"
        }
        params = {
            "ipAddress": cleaned_ip,
            "maxAgeInDays": max_age_in_days,
            "verbose": True
        }

        logger.info(f"Initiating AbuseIPDB reputation lookup for IP: {cleaned_ip}")

        try:
            response = requests.get(
                self.API_URL,
                headers=headers,
                params=params,
                timeout=12.0
            )
        except requests.exceptions.Timeout as e:
            err_msg = f"Timeout reached while querying AbuseIPDB for IP: {cleaned_ip}"
            logger.error(err_msg, exc_info=True)
            raise AbuseIPDBNetworkError(err_msg) from e
        except requests.exceptions.RequestException as e:
            err_msg = f"Network transport error querying AbuseIPDB for IP {cleaned_ip}: {e}"
            logger.error(err_msg, exc_info=True)
            raise AbuseIPDBNetworkError(err_msg) from e

        # Check for success
        if response.status_code == 200:
            try:
                response_json = response.json()
                report = AbuseIPDBReport.from_raw_response(response_json)
                logger.info(
                    f"Successfully parsed AbuseIPDB report for {cleaned_ip}. "
                    f"Score: {report.abuse_confidence_score}%, Reports: {report.total_reports}"
                )
                return report
            except (ValueError, KeyError) as e:
                err_msg = f"Failed to parse JSON response body from AbuseIPDB for IP {cleaned_ip}: {e}"
                logger.error(err_msg, exc_info=True)
                raise AbuseIPDBException(err_msg) from e
        else:
            err_msg = (
                f"AbuseIPDB check API returned non-200 status code: {response.status_code}. "
                f"Response body: {response.text}"
            )
            logger.error(err_msg)
            raise AbuseIPDBHTTPError(
                message=err_msg,
                status_code=response.status_code,
                response_text=response.text
            )


# ==========================================
# STANDALONE CLI TEST ROUTINE
# ==========================================

if __name__ == "__main__":
    import sys
    import json

    # Set logger to DEBUG for detailed validation CLI feedback
    logger.setLevel(logging.DEBUG)

    test_ip = "8.8.8.8"
    if len(sys.argv) > 1:
        test_ip = sys.argv[1]

    print("=========================================================")
    print(" AbuseIPDB Service Standalone CLI Client")
    print("=========================================================")
    print(f"Target IP Address: {test_ip}")
    print("=========================================================")

    try:
        service = AbuseIPDBService()
        report = service.lookup_ip(test_ip)
        
        print("\n[+] SUCCESS: Reputation report retrieved.\n")
        print(f"IP Address:             {report.ip_address}")
        print(f"Abuse Confidence Score: {report.abuse_confidence_score}%")
        print(f"Total Reports:          {report.total_reports}")
        print(f"Country:                {report.country}")
        print(f"ISP:                    {report.isp}")
        print(f"Domain:                 {report.domain}")
        print(f"Last Reported:          {report.last_reported}")
        print("\nFull JSON Response (data block):")
        print(json.dumps(report.raw_response.get("data", {}), indent=2))
        
    except APIKeyMissingError as e:
        print(f"\n[-] CONFIGURATION ERROR: {e}")
        print("Please ensure ABUSEIPDB_API_KEY is configured in your environment or .env file.")
        sys.exit(1)
    except InvalidIPAddressError as e:
        print(f"\n[-] VALIDATION ERROR: {e}")
        sys.exit(1)
    except AbuseIPDBHTTPError as e:
        print(f"\n[-] API HTTP ERROR ({e.status_code}): {e}")
        print(f"Details: {e.response_text}")
        sys.exit(1)
    except AbuseIPDBNetworkError as e:
        print(f"\n[-] NETWORK ERROR: {e}")
        sys.exit(1)
    except AbuseIPDBException as e:
        print(f"\n[-] GENERAL SERVICE ERROR: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"\n[-] UNEXPECTED SYSTEM ERROR: {e}")
        sys.exit(1)
