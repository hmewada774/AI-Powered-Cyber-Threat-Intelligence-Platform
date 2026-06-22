import os
import json
import logging
from typing import Any, Dict, Optional, List

import requests
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger("frontend.api_client")

API_BASE_URL = os.getenv("API_BASE_URL", "http://127.0.0.1:8000")


class APIClientError(Exception):
    pass


class APIClient:
    def __init__(self, base_url: str = None):
        self.base_url = (base_url or API_BASE_URL).rstrip("/")

    def _request(self, method: str, path: str, **kwargs) -> Any:
        url = f"{self.base_url}{path}"
        try:
            resp = requests.request(method, url, timeout=60, **kwargs)
            resp.raise_for_status()
            return resp.json()
        except requests.exceptions.ConnectionError:
            raise APIClientError(
                f"Cannot connect to backend at {self.base_url}. "
                "Ensure the API server is running."
            )
        except requests.exceptions.Timeout:
            raise APIClientError("Backend request timed out. Try again later.")
        except requests.exceptions.HTTPError as e:
            detail = "Unknown error"
            try:
                detail = resp.json().get("detail", str(e))
            except Exception:
                detail = resp.text[:250] if resp.text else str(e)
            raise APIClientError(detail)
        except requests.exceptions.RequestException as e:
            raise APIClientError(str(e))

    def health_check(self) -> Dict[str, Any]:
        return self._request("GET", "/health")

    def analyze_ip(self, ip: str, force_refresh: bool = False) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/api/v1/analyze/ip",
            json={"target": ip, "force_refresh": force_refresh},
        )

    def analyze_domain(self, domain: str, force_refresh: bool = False) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/api/v1/analyze/domain",
            json={"target": domain, "force_refresh": force_refresh},
        )

    def get_history(self, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        return self._request(
            "GET",
            "/api/v1/history",
            params={"limit": limit, "offset": offset},
        )

    def get_report_pdf(self, target: str) -> bytes:
        url = f"{self.base_url}/api/v1/report/pdf?target={target}"
        try:
            resp = requests.get(url, timeout=60)
            resp.raise_for_status()
            return resp.content
        except requests.exceptions.RequestException as e:
            raise APIClientError(f"PDF download failed: {e}")

    def get_report_excel(self, target: str) -> bytes:
        url = f"{self.base_url}/api/v1/report/excel?target={target}"
        try:
            resp = requests.get(url, timeout=60)
            resp.raise_for_status()
            return resp.content
        except requests.exceptions.RequestException as e:
            raise APIClientError(f"Excel download failed: {e}")


client = APIClient()
