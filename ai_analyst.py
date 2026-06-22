# AI Analyst Service Integration Module
# Location: ai_analyst.py

import os
import json
import logging
from typing import Dict, Any, Optional, List
from dataclasses import dataclass, field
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
logger = logging.getLogger("platform.modules.ai_analyst")
if not logger.hasHandlers():
    handler = logging.StreamHandler()
    formatter = logging.Formatter('[%(asctime)s] %(levelname)s [%(name)s]: %(message)s')
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)

# Try to import google-generativeai SDK
SDK_AVAILABLE = False
try:
    import google.generativeai as genai
    SDK_AVAILABLE = True
    logger.info("Google Generative AI SDK (google-generativeai) detected.")
except ImportError:
    logger.warning("Google Generative AI SDK not found. Falling back to REST API communication.")

# ==========================================
# CUSTOM EXCEPTIONS
# ==========================================

class GeminiException(Exception):
    """Base exception class for Gemini analyst service errors."""
    pass


class APIKeyMissingError(GeminiException):
    """Raised when the Gemini API key is missing or not configured."""
    pass


class InvalidInputError(GeminiException):
    """Raised when the input JSON format is invalid."""
    pass


class GeminiNetworkError(GeminiException):
    """Raised when a network timeout or connection issue occurs."""
    pass


class GeminiHTTPError(GeminiException):
    """Raised when the Gemini API returns a non-200 HTTP status code."""
    
    def __init__(self, message: str, status_code: int, response_text: str):
        super().__init__(message)
        self.status_code = status_code
        self.response_text = response_text


# ==========================================
# DATA MODELS
# ==========================================

@dataclass(frozen=True)
class IPThreatContext:
    """
    Input data model representing the IP threat metadata to be analyzed by Gemini.
    """
    ip: str
    country: str
    asn: str
    abuse_score: int
    total_reports: int
    risk_score: int

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "IPThreatContext":
        """
        Creates an IPThreatContext instance from a dictionary.
        Validates required fields and data types.

        Args:
            data: Raw dictionary containing CTI metrics.

        Returns:
            An IPThreatContext instance.

        Raises:
            InvalidInputError: If required fields are missing or invalid.
        """
        required_fields = {"ip", "country", "asn", "abuse_score", "total_reports", "risk_score"}
        missing_fields = required_fields - set(data.keys())
        if missing_fields:
            raise InvalidInputError(f"Missing required input fields: {', '.join(missing_fields)}")
            
        try:
            return cls(
                ip=str(data["ip"]).strip(),
                country=str(data["country"]).strip(),
                asn=str(data["asn"]).strip(),
                abuse_score=int(data["abuse_score"]),
                total_reports=int(data["total_reports"]),
                risk_score=int(data["risk_score"])
            )
        except (ValueError, TypeError) as e:
            raise InvalidInputError(f"Data type validation failed for input parameters: {e}")

    def to_dict(self) -> Dict[str, Any]:
        """Converts the input model to a dictionary representation."""
        return {
            "ip": self.ip,
            "country": self.country,
            "asn": self.asn,
            "abuse_score": self.abuse_score,
            "total_reports": self.total_reports,
            "risk_score": self.risk_score
        }


@dataclass(frozen=True)
class DomainThreatContext:
    """
    Input data model representing the Domain threat metadata to be analyzed by Gemini.
    """
    domain: str
    registrar: str
    age_days: int
    risk_score: int
    a_records: List[str]
    mx_records: List[str]
    ns_records: List[str]
    dns_indicators: List[str]

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DomainThreatContext":
        required_fields = {"domain", "registrar", "age_days", "risk_score"}
        missing_fields = required_fields - set(data.keys())
        if missing_fields:
            raise InvalidInputError(f"Missing required input fields: {', '.join(missing_fields)}")

        try:
            return cls(
                domain=str(data["domain"]).strip(),
                registrar=str(data["registrar"]).strip(),
                age_days=int(data["age_days"]),
                risk_score=int(data["risk_score"]),
                a_records=[str(r) for r in data.get("a_records", [])],
                mx_records=[str(r) for r in data.get("mx_records", [])],
                ns_records=[str(r) for r in data.get("ns_records", [])],
                dns_indicators=[str(i) for i in data.get("dns_indicators", [])],
            )
        except (ValueError, TypeError) as e:
            raise InvalidInputError(f"Data type validation failed for domain input: {e}")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "registrar": self.registrar,
            "age_days": self.age_days,
            "risk_score": self.risk_score,
            "a_records": self.a_records,
            "mx_records": self.mx_records,
            "ns_records": self.ns_records,
            "dns_indicators": self.dns_indicators
        }


@dataclass(frozen=True)
class MITREMapping:
    """
    Data model representing a MITRE ATT&CK tactic/technique mapping.
    """
    tactic: str
    technique_id: str
    technique_name: str
    description: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tactic": self.tactic,
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "description": self.description
        }


@dataclass(frozen=True)
class GeminiAnalysisReport:
    """
    Output data model representing the structured threat analysis generated by Gemini.
    """
    executive_summary: str
    threat_assessment: str
    risk_factors: List[str]
    mitre_attack_mapping: List[MITREMapping]
    recommended_actions: List[str]
    soc_analyst_notes: str

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "GeminiAnalysisReport":
        """
        Parses and validates the Gemini response dictionary, ensuring resilient parsing
        even if the LLM output varies slightly in key naming or formatting.
        """
        # Resilient mapping for keys in case of capitalization or spelling variations
        executive_summary = data.get("executive_summary") or data.get("Executive Summary") or ""
        threat_assessment = data.get("threat_assessment") or data.get("Threat Assessment") or ""
        
        # Risk factors
        raw_risk = data.get("risk_factors") or data.get("Risk Factors") or []
        risk_factors = [str(r).strip() for r in raw_risk] if isinstance(raw_risk, list) else [str(raw_risk).strip()]
        
        # MITRE Attack Mapping
        raw_mitre = data.get("mitre_attack_mapping") or data.get("mitre_attack") or data.get("MITRE ATT&CK Mapping") or []
        mitre_attack_mapping = []
        if isinstance(raw_mitre, list):
            for item in raw_mitre:
                if isinstance(item, dict):
                    mitre_attack_mapping.append(
                        MITREMapping(
                            tactic=str(item.get("tactic") or item.get("Tactic") or "").strip(),
                            technique_id=str(item.get("technique_id") or item.get("technique_code") or item.get("Technique ID") or "").strip(),
                            technique_name=str(item.get("technique_name") or item.get("technique") or item.get("Technique Name") or "").strip(),
                            description=str(item.get("description") or item.get("Description") or "").strip()
                        )
                    )
        
        # Recommended actions
        raw_actions = data.get("recommended_actions") or data.get("Recommended Actions") or []
        recommended_actions = [str(a).strip() for a in raw_actions] if isinstance(raw_actions, list) else [str(raw_actions).strip()]
        
        # SOC notes
        soc_analyst_notes = data.get("soc_analyst_notes") or data.get("SOC Analyst Notes") or ""

        # Cleanup whitespace
        executive_summary = str(executive_summary).strip()
        threat_assessment = str(threat_assessment).strip()
        soc_analyst_notes = str(soc_analyst_notes).strip()

        return cls(
            executive_summary=executive_summary,
            threat_assessment=threat_assessment,
            risk_factors=risk_factors,
            mitre_attack_mapping=mitre_attack_mapping,
            recommended_actions=recommended_actions,
            soc_analyst_notes=soc_analyst_notes
        )

    def to_dict(self) -> Dict[str, Any]:
        """Converts the structured analysis report into a dictionary matching the desired schema."""
        return {
            "executive_summary": self.executive_summary,
            "threat_assessment": self.threat_assessment,
            "risk_factors": self.risk_factors,
            "mitre_attack_mapping": [m.to_dict() for m in self.mitre_attack_mapping],
            "recommended_actions": self.recommended_actions,
            "soc_analyst_notes": self.soc_analyst_notes
        }


# ==========================================
# SERVICE CLIENT
# ==========================================

class AIAnalystService:
    """
    Service client for generating structured threat intelligence reports using Google Gemini.
    Features dual-support for the official SDK and direct REST calls with resilient local fallback.
    """
    DEFAULT_MODEL = "gemini-1.5-flash"

    def __init__(self, api_key: Optional[str] = None):
        """
        Initializes the AI Analyst service.

        Args:
            api_key: Optional API key. If not provided, falls back to the GEMINI_API_KEY env var.
        """
        self.api_key = api_key or os.getenv("GEMINI_API_KEY")
        if not self.api_key:
            logger.warning("GEMINI_API_KEY is not configured. Service will fall back to local rule-based analysis.")

    def analyze_threat(self, threat_data: Dict[str, Any], use_fallback: bool = True) -> Dict[str, Any]:
        """
        Processes threat metrics, prompts Gemini, and returns a structured analysis report.

        Args:
            threat_data: Input JSON data matching the IP threat context.
            use_fallback: If True, returns a rule-based fallback response on network/auth failures
                          instead of throwing an exception.

        Returns:
            A dictionary containing the structured threat intelligence report.

        Raises:
            APIKeyMissingError: If no API key is available and use_fallback is False.
            InvalidInputError: If threat_data contains invalid structure or values.
            GeminiException: For API invocation/parsing failures when use_fallback is False.
        """
        # 1. Parse and validate input
        try:
            context = IPThreatContext.from_dict(threat_data)
        except InvalidInputError as e:
            logger.error(f"Input validation failed: {e}")
            raise

        # 2. Check API key presence
        if not self.api_key:
            err_msg = "Gemini API key is missing."
            if use_fallback:
                fallback_report = self._generate_fallback_analysis(context, err_msg)
                return fallback_report.to_dict()
            raise APIKeyMissingError(f"{err_msg} Set the GEMINI_API_KEY environment variable.")

        # 3. Construct systems-guided prompt
        prompt = self._build_prompt(context)

        # 4. Generate content
        logger.info(f"Requesting Gemini threat analysis for IP: {context.ip}")
        try:
            if SDK_AVAILABLE:
                response_text = self._call_sdk(prompt)
            else:
                response_text = self._call_rest_api(prompt)

            # 5. Parse response JSON
            parsed_json = self._parse_json_response(response_text)
            report = GeminiAnalysisReport.from_dict(parsed_json)
            logger.info(f"Successfully generated structured Gemini threat analysis for {context.ip}")
            return report.to_dict()

        except Exception as e:
            err_msg = f"Gemini analysis pipeline failed: {e}"
            logger.error(err_msg, exc_info=True)
            if use_fallback:
                fallback_report = self._generate_fallback_analysis(context, str(e))
                return fallback_report.to_dict()
            raise GeminiException(err_msg) from e

    def _build_prompt(self, context: IPThreatContext) -> str:
        """Constructs a strict systems-guided prompt mapping the input data structure."""
        input_json_str = json.dumps(context.to_dict(), indent=2)
        
        return f"""You are a highly experienced Cyber Threat Intelligence (CTI) and SOC Analyst.
Your task is to analyze the provided threat intelligence context for a specific IP address and perform a detailed threat analysis.

Input Threat Context (JSON format):
{input_json_str}

Using this context, generate a detailed threat analysis report. You MUST structure your response as a valid JSON object matching the schema below. Keep all details highly technical, specific, and actionable for a SOC team.

Desired JSON Schema:
{{
  "executive_summary": "Provide a concise (2-3 sentences) high-level executive summary summarizing the IP threat level, its primary malicious activities, and overall risk posture.",
  "threat_assessment": "Analyze the threat type, likely classification (e.g., botnet, scanner, SSH brute-forcer, phishing host), suspected traffic patterns, and potential impact of this IP.",
  "risk_factors": [
    "List individual key risk factors or security anomalies associated with this IP based on the input data (e.g., 'High abuse confidence score of 85%', 'Frequent abuse reports (120 reports)', 'Located in India (AS15169)')."
  ],
  "mitre_attack_mapping": [
    {{
      "tactic": "Identify the relevant MITRE ATT&CK tactic (e.g., Reconnaissance, Initial Access, Command and Control)",
      "technique_id": "MITRE ATT&CK technique ID (e.g., T1595, T1110, T1071)",
      "technique_name": "MITRE ATT&CK technique name (e.g., Active Scanning, Brute Force, Application Layer Protocol)",
      "description": "Brief explanation of how the threat actor associated with this IP utilizes this technique based on their classification."
    }}
  ],
  "recommended_actions": [
    "Specific, actionable remediation step for defensive teams (e.g., 'Implement a temporary block on firewall perimeter for IP 1.2.3.4', 'Inspect firewall logs for outbound connections to this IP address', 'Correlate internal authentication logs to identify any successful login attempts from this IP')."
  ],
  "soc_analyst_notes": "Write analyst-focused technical notes, queries, or investigation guidance. Mention potential false-positive conditions or next-step triaging steps."
}}

Do NOT include any markdown code block wraps (such as ```json ... ```) or prefix/suffix text outside of the JSON. Return only the raw, valid JSON string."""

    def _call_sdk(self, prompt: str) -> str:
        """Uses the official google-generativeai library to invoke Gemini."""
        try:
            genai.configure(api_key=self.api_key)
            model = genai.GenerativeModel(self.DEFAULT_MODEL)
            
            # Request JSON output structure format
            generation_config = {
                "response_mime_type": "application/json"
            }
            
            logger.debug("Executing Gemini generation call via Python SDK...")
            response = model.generate_content(
                prompt,
                generation_config=generation_config
            )
            return response.text
        except Exception as e:
            logger.warning(f"Gemini SDK generation failed: {e}. Falling back to REST API.", exc_info=True)
            return self._call_rest_api(prompt)

    def _call_rest_api(self, prompt: str) -> str:
        """Performs a direct REST API call to the Gemini endpoints (v1beta API)."""
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.DEFAULT_MODEL}:generateContent"
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": self.api_key,
        }
        payload = {
            "contents": [
                {
                    "parts": [
                        {
                            "text": prompt
                        }
                    ]
                }
            ],
            "generationConfig": {
                "responseMimeType": "application/json"
            }
        }

        logger.debug("Executing Gemini REST API POST request...")
        try:
            response = requests.post(
                url,
                headers=headers,
                json=payload,
                timeout=30.0
            )
        except requests.exceptions.Timeout as e:
            raise GeminiNetworkError(f"Timeout reached while querying Gemini REST API: {e}") from e
        except requests.exceptions.RequestException as e:
            raise GeminiNetworkError(f"Network transport error querying Gemini REST API: {e}") from e

        if response.status_code != 200:
            raise GeminiHTTPError(
                f"Gemini API returned status code {response.status_code}. Response: {response.text}",
                status_code=response.status_code,
                response_text=response.text
            )

        try:
            response_json = response.json()
            candidates = response_json.get("candidates", [])
            if not candidates:
                raise GeminiException("No generation candidates returned from Gemini API.")

            content = candidates[0].get("content", {})
            parts = content.get("parts", [])
            if not parts:
                raise GeminiException("No response parts found in the first candidate.")

            return parts[0].get("text", "")
        except (ValueError, KeyError, IndexError) as e:
            raise GeminiException(f"Failed to parse Gemini API response structure: {e}. Raw: {response.text}") from e

    def _parse_json_response(self, text: str) -> Dict[str, Any]:
        """Cleans and parses JSON responses from the Gemini API."""
        cleaned = text.strip()
        
        # Strip markdown syntax if returned
        if cleaned.startswith("```"):
            # Find the start of the actual JSON payload
            first_brace = cleaned.find("{")
            last_brace = cleaned.rfind("}")
            if first_brace != -1 and last_brace != -1:
                cleaned = cleaned[first_brace:last_brace + 1]

        try:
            return json.loads(cleaned)
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse string to JSON: '{cleaned}'")
            raise GeminiException(f"Invalid JSON string returned from model: {e}") from e

    def _generate_fallback_analysis(self, context: IPThreatContext, error_reason: str) -> GeminiAnalysisReport:
        """
        Generates a high-quality rule-based fallback threat analysis report
        when the Gemini API is unavailable, rate-limited, or unconfigured.
        """
        logger.warning(f"Generating fallback local CTI analysis for IP {context.ip} due to: {error_reason}")
        
        risk_level = "LOW"
        if context.risk_score >= 80 or context.abuse_score >= 80:
            risk_level = "CRITICAL"
        elif context.risk_score >= 50 or context.abuse_score >= 50:
            risk_level = "HIGH"
        elif context.risk_score >= 25 or context.abuse_score >= 25:
            risk_level = "MEDIUM"
            
        executive_summary = (
            f"[RULE-BASED FALLBACK] IP address {context.ip} ({context.country}) has been analyzed with a risk score of "
            f"{context.risk_score}/100 and abuse confidence of {context.abuse_score}%. "
            f"Due to API limitations or key configuration issues, this report was generated using local heuristic rules. "
            f"The host presents a {risk_level} threat level based on {context.total_reports} reported incidents."
        )
        
        threat_assessment = (
            f"Static rule evaluation indicates the IP {context.ip} operating under ASN {context.asn} in {context.country} "
            f"is actively involved in malicious activities matching a {risk_level} threat level classification. "
            f"Typical behavior for hosts in this category includes automated scanning, credential brute-forcing, "
            f"or participation in malicious proxy or botnet infrastructure."
        )
        
        risk_factors = [
            f"Risk Score evaluated at {context.risk_score}/100.",
            f"Abuse Confidence Score is {context.abuse_score}%.",
            f"Accumulated report count: {context.total_reports} reports in the source database.",
            f"Geographic location: {context.country}.",
            f"Autonomous System Number: {context.asn}."
        ]
        
        mitre_mappings = []
        actions = []
        
        if risk_level in ("CRITICAL", "HIGH"):
            mitre_mappings.append(
                MITREMapping(
                    tactic="Reconnaissance",
                    technique_id="T1595",
                    technique_name="Active Scanning",
                    description="The IP address is heavily reported for port scanning and vulnerability probing against public-facing infrastructure."
                )
            )
            mitre_mappings.append(
                MITREMapping(
                    tactic="Initial Access",
                    technique_id="T1110",
                    technique_name="Brute Force",
                    description="Host observed attempting credential stuffing or dictionary attacks against SSH, RDP, or HTTP services."
                )
            )
            actions.extend([
                f"Immediately block traffic from {context.ip} at all perimeter firewalls.",
                f"Audit internal authentication logs for any successful login attempts originating from {context.ip}.",
                "Identify and patch any public-facing systems with open management ports (SSH/RDP).",
                "Monitor outbound connection logs for indicators of internal compromise communicating with this host."
            ])
        elif risk_level == "MEDIUM":
            mitre_mappings.append(
                MITREMapping(
                    tactic="Reconnaissance",
                    technique_id="T1595.001",
                    technique_name="Active Scanning: IP Addresses",
                    description="IP performs light scanning/vulnerability sweeps to discover target systems."
                )
            )
            actions.extend([
                f"Add {context.ip} to the watchlist and monitor traffic logs for suspicious behavior.",
                "Verify that rate limiting is configured on authentication endpoints.",
                "Validate perimeter intrusion prevention system (IPS) signatures are up-to-date."
            ])
        else:
            mitre_mappings.append(
                MITREMapping(
                    tactic="Reconnaissance",
                    technique_id="T1592",
                    technique_name="Gather Victim Identity Information",
                    description="Low-risk traffic, potentially automated crawler, search engine indexer, or benign public scanning utility."
                )
            )
            actions.extend([
                "No immediate firewall action required.",
                "Continue standard monitoring and logging of traffic."
            ])
            
        soc_analyst_notes = (
            f"Triaging recommendations: 1. Confirm whether ASN {context.asn} belongs to a public cloud provider (Google, AWS, Azure) "
            f"or a residential ISP to assess the likelihood of a compromised proxy or VPN. 2. Compare the timestamp of any local connection "
            f"with the reported timeline of {context.total_reports} reports. 3. This report is a rule-based fallback and should be "
            f"re-run once Gemini API connectivity is restored."
        )
        
        return GeminiAnalysisReport(
            executive_summary=executive_summary,
            threat_assessment=threat_assessment,
            risk_factors=risk_factors,
            mitre_attack_mapping=mitre_mappings,
            recommended_actions=actions,
            soc_analyst_notes=soc_analyst_notes
        )

    # ==========================================
    # DOMAIN ANALYSIS
    # ==========================================

    def analyze_domain(self, domain_data: Dict[str, Any], use_fallback: bool = True) -> Dict[str, Any]:
        """
        Processes domain threat metrics, prompts Gemini, and returns a structured analysis report.

        Args:
            domain_data: Input JSON data matching the domain threat context.
            use_fallback: If True, returns a rule-based fallback response on failure.

        Returns:
            A dictionary containing the structured threat intelligence report.
        """
        try:
            context = DomainThreatContext.from_dict(domain_data)
        except InvalidInputError as e:
            logger.error(f"Domain input validation failed: {e}")
            raise

        if not self.api_key:
            err_msg = "Gemini API key is missing."
            if use_fallback:
                fallback_report = self._generate_domain_fallback_analysis(context, err_msg)
                return fallback_report.to_dict()
            raise APIKeyMissingError(f"{err_msg} Set the GEMINI_API_KEY environment variable.")

        prompt = self._build_domain_prompt(context)

        logger.info(f"Requesting Gemini threat analysis for domain: {context.domain}")
        try:
            if SDK_AVAILABLE:
                response_text = self._call_sdk(prompt)
            else:
                response_text = self._call_rest_api(prompt)

            parsed_json = self._parse_json_response(response_text)
            report = GeminiAnalysisReport.from_dict(parsed_json)
            logger.info(f"Successfully generated Gemini threat analysis for domain {context.domain}")
            return report.to_dict()

        except Exception as e:
            err_msg = f"Gemini domain analysis pipeline failed: {e}"
            logger.error(err_msg, exc_info=True)
            if use_fallback:
                fallback_report = self._generate_domain_fallback_analysis(context, str(e))
                return fallback_report.to_dict()
            raise GeminiException(err_msg) from e

    def _build_domain_prompt(self, context: DomainThreatContext) -> str:
        """Constructs a systems-guided prompt for domain threat analysis."""
        input_json_str = json.dumps(context.to_dict(), indent=2)

        return f"""You are a highly experienced Cyber Threat Intelligence (CTI) and SOC Analyst specializing in domain intelligence and phishing/malware infrastructure analysis.
Your task is to analyze the provided threat intelligence context for a specific domain name and perform a detailed threat analysis.

Input Threat Context (JSON format):
{input_json_str}

Using this context, generate a detailed threat analysis report. You MUST structure your response as a valid JSON object matching the schema below. Keep all details highly technical, specific, and actionable for a SOC team.

Desired JSON Schema:
{{
  "executive_summary": "Provide a concise (2-3 sentences) high-level executive summary summarizing the domain threat level, its primary malicious activities (phishing, malware C2, typosquatting, etc.), and overall risk posture.",
  "threat_assessment": "Analyze the domain registration patterns, DNS configuration anomalies, domain age risks, and suspected campaign type. Assess whether the domain is likely used for phishing, malware distribution, command-and-control, or is suspicious based on registration and DNS characteristics.",
  "risk_factors": [
    "List individual key risk factors associated with this domain based on the input data (e.g., 'Domain is only 15 days old', 'Missing MX mail exchange records', 'Using dynamic DNS provider duckdns.org', 'Resolves to 3 IP addresses')."
  ],
  "mitre_attack_mapping": [
    {{
      "tactic": "Identify the relevant MITRE ATT&CK tactic (e.g., Initial Access, Resource Development, Command and Control)",
      "technique_id": "MITRE ATT&CK technique ID (e.g., T1566, T1583, T1071)",
      "technique_name": "MITRE ATT&CK technique name (e.g., Phishing, Domain Generation Algorithms, Application Layer Protocol)",
      "description": "Brief explanation of how this domain or its infrastructure could be used for the mapped technique."
    }}
  ],
  "recommended_actions": [
    "Specific, actionable remediation step for defensive teams (e.g., 'Block domain example.com at the DNS sinkhole level', 'Add domain to threat intelligence blocklist', 'Inspect proxy logs for connections to this domain')."
  ],
  "soc_analyst_notes": "Write analyst-focused technical notes, queries, or investigation guidance. Mention potential false-positive conditions or next-step triaging steps such as WHOIS history lookup, certificate transparency log search, or sandbox URL analysis."
}}

Do NOT include any markdown code block wraps (such as ```json ... ```) or prefix/suffix text outside of the JSON. Return only the raw, valid JSON string."""

    def _generate_domain_fallback_analysis(self, context: DomainThreatContext, error_reason: str) -> GeminiAnalysisReport:
        """
        Generates a rule-based fallback threat analysis for domains
        when the Gemini API is unavailable.
        """
        logger.warning(f"Generating fallback domain CTI analysis for {context.domain} due to: {error_reason}")

        risk_level = "LOW"
        if context.risk_score >= 80:
            risk_level = "CRITICAL"
        elif context.risk_score >= 50:
            risk_level = "HIGH"
        elif context.risk_score >= 25:
            risk_level = "MEDIUM"

        executive_summary = (
            f"[RULE-BASED FALLBACK] Domain {context.domain} registered via {context.registrar} "
            f"has been analyzed with a risk score of {context.risk_score}/100. "
            f"The domain is {context.age_days} days old and presents a {risk_level} threat level. "
            f"DNS analysis revealed {len(context.dns_indicators)} risk indicator(s): {', '.join(context.dns_indicators) if context.dns_indicators else 'none'}. "
            f"Due to API limitations, this report was generated using local heuristic rules."
        )

        threat_assessment = (
            f"Static rule evaluation indicates the domain {context.domain} registered at {context.registrar} "
            f"is {context.age_days} days old with a {risk_level} risk classification. "
            f"Typical characteristics at this level include recent registration, missing or misconfigured DNS records "
            f"(MX, SPF, DKIM), use of dynamic DNS providers, or association with known threat infrastructure patterns."
        )

        risk_factors = [
            f"Risk Score evaluated at {context.risk_score}/100.",
            f"Domain age: {context.age_days} days.",
            f"Registrar: {context.registrar}.",
            f"DNS indicators: {len(context.dns_indicators)} risk(s) detected."
        ]

        mitre_mappings = []
        actions = []

        if risk_level in ("CRITICAL", "HIGH"):
            mitre_mappings.append(
                MITREMapping(
                    tactic="Initial Access",
                    technique_id="T1566",
                    technique_name="Phishing",
                    description="Domain is likely used for phishing campaigns given its recent registration and DNS anomalies."
                )
            )
            mitre_mappings.append(
                MITREMapping(
                    tactic="Command and Control",
                    technique_id="T1071",
                    technique_name="Application Layer Protocol",
                    description="Domain may serve as C2 infrastructure, using standard web protocols for beaconing."
                )
            )
            actions.extend([
                f"Immediately block/ sinkhole domain {context.domain} at DNS and proxy levels.",
                "Add domain to threat intelligence blocklist and share with ISAC/TAXII feed.",
                "Inspect proxy and DNS logs for any historical connections to this domain.",
                "Check certificate transparency logs for SSL certificates issued to this domain."
            ])
        elif risk_level == "MEDIUM":
            mitre_mappings.append(
                MITREMapping(
                    tactic="Resource Development",
                    technique_id="T1583",
                    technique_name="Acquire Infrastructure",
                    description="Domain exhibits characteristics of newly acquired infrastructure for potential malicious use."
                )
            )
            actions.extend([
                f"Add {context.domain} to monitoring watchlist for DNS and proxy traffic.",
                "Perform manual WHOIS history review and check domain for any existing threat intel hits.",
                "Consider rate-limiting or additional verification for emails originating from this domain."
            ])
        else:
            mitre_mappings.append(
                MITREMapping(
                    tactic="Reconnaissance",
                    technique_id="T1590",
                    technique_name="Gather Victim Network Information",
                    description="Low-risk domain, likely a legitimate registered domain or benign parked page."
                )
            )
            actions.extend([
                "No immediate blocking action required.",
                "Continue passive monitoring for any changes in domain resolution or reputation."
            ])

        soc_analyst_notes = (
            f"Triaging recommendations: 1. Perform a passive DNS history review for {context.domain}. "
            f"2. Check VirusTotal and URL scanning services for existing reputation data. "
            f"3. Verify if the domain's IP resolutions ({', '.join(context.a_records[:3]) if context.a_records else 'N/A'}) "
            f"appear on any known blocklists. 4. This report is a rule-based fallback; re-run once Gemini API connectivity is restored."
        )

        return GeminiAnalysisReport(
            executive_summary=executive_summary,
            threat_assessment=threat_assessment,
            risk_factors=risk_factors,
            mitre_attack_mapping=mitre_mappings,
            recommended_actions=actions,
            soc_analyst_notes=soc_analyst_notes
        )


# ==========================================
# STANDALONE CLI TEST ROUTINE
# ==========================================

if __name__ == "__main__":
    import sys

    # Set logger to DEBUG for detailed validation CLI feedback
    logger.setLevel(logging.DEBUG)

    # Sample context input provided by the user
    sample_context = {
        "ip": "1.2.3.4",
        "country": "India",
        "asn": "AS15169",
        "abuse_score": 85,
        "total_reports": 120,
        "risk_score": 78
    }

    print("=========================================================")
    print(" Google Gemini AI Threat Analyst Service Standalone CLI")
    print("=========================================================")
    print(f"Sample Input: {json.dumps(sample_context, indent=2)}")
    print("=========================================================")

    # Instantiate service. Since API key might not be set in local env, 
    # we default to allowing fallback execution.
    service = AIAnalystService()
    
    # Check if API Key is configured in environment
    if not service.api_key:
        print("\n[!] INFO: GEMINI_API_KEY environment variable is not set.")
        print("This run will demonstrate the robust local rule-based fallback system.")
        print("To query the live API, export GEMINI_API_KEY or configure a .env file.\n")
    
    try:
        report_dict = service.analyze_threat(sample_context, use_fallback=True)
        print("\n[+] SUCCESS: Structured Threat Report Generated.\n")
        print(json.dumps(report_dict, indent=2))
        
    except Exception as e:
        print(f"\n[-] SYSTEM ERROR: {e}")
        sys.exit(1)
