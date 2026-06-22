# IPinfo Geolocation & ASN Service Integration Module
# Location: ipinfo_service.py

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
logger = logging.getLogger("platform.modules.ipinfo_service")
if not logger.hasHandlers():
    handler = logging.StreamHandler()
    formatter = logging.Formatter('[%(asctime)s] %(levelname)s [%(name)s]: %(message)s')
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


# ==========================================
# CUSTOM EXCEPTIONS
# ==========================================

class IPinfoException(Exception):
    """Base exception class for IPinfo service errors."""
    pass


class APIKeyMissingError(IPinfoException):
    """Raised when the IPinfo API key is missing or not configured."""
    pass


class InvalidIPAddressError(IPinfoException):
    """Raised when the IP address format is invalid."""
    pass


class IPinfoNetworkError(IPinfoException):
    """Raised when a network timeout or connection issue occurs."""
    pass


class IPinfoHTTPError(IPinfoException):
    """Raised when the IPinfo API returns a non-200 HTTP status code."""
    
    def __init__(self, message: str, status_code: int, response_text: str):
        super().__init__(message)
        self.status_code = status_code
        self.response_text = response_text


# ==========================================
# DATA MODELS
# ==========================================

@dataclass(frozen=True)
class IPinfoReport:
    """
    Data model representing a structured and parsed IPinfo IP metadata report.
    """
    ip_address: str
    asn: Optional[str]
    organization: Optional[str]
    city: Optional[str]
    region: Optional[str]
    country: Optional[str]
    latitude: Optional[float]
    longitude: Optional[float]
    raw_response: Dict[str, Any]

    @classmethod
    def from_raw_response(cls, raw: Dict[str, Any]) -> "IPinfoReport":
        """
        Creates an IPinfoReport instance from the raw JSON response payload,
        extracting and parsing latitude, longitude, ASN, and organization name.

        Args:
            raw: The raw response dictionary from the IPinfo API.

        Returns:
            An IPinfoReport dataclass instance.
        """
        ip_address = raw.get("ip", "")
        city = raw.get("city")
        region = raw.get("region")
        country = raw.get("country")

        # Parse coordinates (e.g. "37.4056,-122.0775")
        loc = raw.get("loc", "")
        latitude: Optional[float] = None
        longitude: Optional[float] = None
        if loc:
            try:
                coords = loc.split(",")
                if len(coords) == 2:
                    latitude = float(coords[0].strip())
                    longitude = float(coords[1].strip())
            except (ValueError, IndexError):
                logger.warning(f"Failed to parse location coordinates from '{loc}' for IP '{ip_address}'")

        # Parse ASN and Organization from the 'org' string (e.g., "AS15169 Google LLC")
        # Or check nested fields if available
        asn = raw.get("asn")
        organization = raw.get("company", {}).get("name") or raw.get("carrier", {}).get("name")

        if not asn or not organization:
            org_str = raw.get("org", "").strip()
            if org_str:
                parts = org_str.split(" ", 1)
                # Check if first part matches ASxxxx structure
                if parts[0].upper().startswith("AS") and parts[0][2:].isdigit():
                    if not asn:
                        asn = parts[0]
                    if not organization and len(parts) > 1:
                        organization = parts[1].strip()
                elif not organization:
                    organization = org_str

        return cls(
            ip_address=ip_address,
            asn=asn,
            organization=organization,
            city=city,
            region=region,
            country=country,
            latitude=latitude,
            longitude=longitude,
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
            "asn": self.asn,
            "organization": self.organization,
            "city": self.city,
            "region": self.region,
            "country": self.country,
            "latitude": self.latitude,
            "longitude": self.longitude
        }


# ==========================================
# SERVICE CLIENT
# ==========================================

class IPinfoService:
    """
    Service client for interacting with the IPinfo v1 API.
    Supports API key injection, automatic dotenv resolution, and validation.
    """
    BASE_URL = "https://ipinfo.io"

    def __init__(self, api_key: Optional[str] = None):
        """
        Initializes the service client.

        Args:
            api_key: Optional API key. If not provided, falls back to the IPINFO_API_KEY env var.
        """
        self.api_key = api_key or os.getenv("IPINFO_API_KEY")
        if not self.api_key:
            logger.warning("IPinfo API key is not configured. Service requests will fail until a key is set.")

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

    def lookup_ip(self, ip_address: str) -> IPinfoReport:
        """
        Queries the IPinfo API for geolocation and network metadata of the given IP address.

        Args:
            ip_address: The target IP address to check.

        Returns:
            An IPinfoReport instance representing the parsed data.

        Raises:
            APIKeyMissingError: If no API key is available.
            InvalidIPAddressError: If the IP address is malformed.
            IPinfoNetworkError: If a connection error or timeout occurs.
            IPinfoHTTPError: If the API returns a non-200 status code.
            IPinfoException: For general processing/parsing exceptions.
        """
        if not self.api_key:
            raise APIKeyMissingError(
                "IPinfo API key is missing. Set the IPINFO_API_KEY environment variable "
                "or pass it to the constructor."
            )

        cleaned_ip = ip_address.strip()
        self.validate_ip(cleaned_ip)

        url = f"{self.BASE_URL}/{cleaned_ip}/json"
        
        # Token authentication in headers or params
        headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {self.api_key}"
        }

        logger.info(f"Initiating IPinfo geolocation lookup for IP: {cleaned_ip}")

        try:
            response = requests.get(
                url,
                headers=headers,
                timeout=10.0
            )
        except requests.exceptions.Timeout as e:
            err_msg = f"Timeout reached while querying IPinfo for IP: {cleaned_ip}"
            logger.error(err_msg, exc_info=True)
            raise IPinfoNetworkError(err_msg) from e
        except requests.exceptions.RequestException as e:
            err_msg = f"Network transport error querying IPinfo for IP {cleaned_ip}: {e}"
            logger.error(err_msg, exc_info=True)
            raise IPinfoNetworkError(err_msg) from e

        # Check for success
        if response.status_code == 200:
            try:
                response_json = response.json()
                # IPinfo returns an error block on some requests if IP isn't valid, check for that
                if "error" in response_json:
                    err_details = response_json["error"].get("title", "Unknown IPinfo error")
                    raise IPinfoException(f"IPinfo API returned an error block: {err_details}")
                
                report = IPinfoReport.from_raw_response(response_json)
                logger.info(
                    f"Successfully parsed IPinfo report for {cleaned_ip}. "
                    f"Org: {report.organization}, Country: {report.country}"
                )
                return report
            except (ValueError, KeyError) as e:
                err_msg = f"Failed to parse JSON response body from IPinfo for IP {cleaned_ip}: {e}"
                logger.error(err_msg, exc_info=True)
                raise IPinfoException(err_msg) from e
        else:
            err_msg = (
                f"IPinfo API returned non-200 status code: {response.status_code}. "
                f"Response body: {response.text}"
            )
            logger.error(err_msg)
            raise IPinfoHTTPError(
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
    print(" IPinfo Service Standalone CLI Client")
    print("=========================================================")
    print(f"Target IP Address: {test_ip}")
    print("=========================================================")

    try:
        service = IPinfoService()
        report = service.lookup_ip(test_ip)
        
        print("\n[+] SUCCESS: Geolocation report retrieved.\n")
        print(f"IP Address:   {report.ip_address}")
        print(f"ASN:          {report.asn}")
        print(f"Organization: {report.organization}")
        print(f"City:         {report.city}")
        print(f"Region:       {report.region}")
        print(f"Country:      {report.country}")
        print(f"Latitude:     {report.latitude}")
        print(f"Longitude:    {report.longitude}")
        print("\nFull JSON Response:")
        print(json.dumps(report.raw_response, indent=2))
        
    except APIKeyMissingError as e:
        print(f"\n[-] CONFIGURATION ERROR: {e}")
        print("Please ensure IPINFO_API_KEY is configured in your environment or .env file.")
        sys.exit(1)
    except InvalidIPAddressError as e:
        print(f"\n[-] VALIDATION ERROR: {e}")
        sys.exit(1)
    except IPinfoHTTPError as e:
        print(f"\n[-] API HTTP ERROR ({e.status_code}): {e}")
        print(f"Details: {e.response_text}")
        sys.exit(1)
    except IPinfoNetworkError as e:
        print(f"\n[-] NETWORK ERROR: {e}")
        sys.exit(1)
    except IPinfoException as e:
        print(f"\n[-] GENERAL SERVICE ERROR: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"\n[-] UNEXPECTED SYSTEM ERROR: {e}")
        sys.exit(1)
