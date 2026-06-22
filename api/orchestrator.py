import json
import logging
import uuid
from datetime import datetime, timedelta
from typing import Any, Dict, Optional, Tuple

from abuseipdb_service import AbuseIPDBService, AbuseIPDBException
from ipinfo_service import IPinfoService, IPinfoException
from domain_intelligence import DomainIntelligenceService, DomainIntelException
from scoring_engine import ThreatScoringEngine
from ai_analyst import AIAnalystService
from database.connection import DatabaseConnectionManager
from database.repository import ThreatRepository

logger = logging.getLogger("platform.api.orchestrator")


class ThreatOrchestrator:
    CACHE_TTL_HOURS = 24

    def __init__(self):
        self.abuseipdb = AbuseIPDBService()
        self.ipinfo = IPinfoService()
        self.domain_intel = DomainIntelligenceService()
        self.scoring = ThreatScoringEngine()
        self.ai_analyst = AIAnalystService()
        self.db_manager = DatabaseConnectionManager()
        self.repository = ThreatRepository(self.db_manager)
        self.db_manager.initialize_database()

    # ==========================================
    # IP ANALYSIS
    # ==========================================

    def analyze_ip(self, target: str, user_id: int = 1, force_refresh: bool = False) -> Dict[str, Any]:
        cleaned = target.strip()

        if not force_refresh:
            cached = self.repository.get_ip_analysis(cleaned)
            if cached and self._is_cache_valid(cached.get("analyzed_at")):
                logger.info(f"Returning cached IP analysis for {cleaned}")
                return self._build_ip_response_from_cache(cached, query_id=str(uuid.uuid4()))

        abuseipdb_data = None
        ipinfo_data = None
        warnings = []

        try:
            abuseipdb_data = self.abuseipdb.lookup_ip(cleaned)
        except AbuseIPDBException as e:
            logger.warning(f"AbuseIPDB lookup failed: {e}")
            warnings.append(f"AbuseIPDB: {str(e)[:100]}")
        except Exception as e:
            logger.error(f"Unexpected AbuseIPDB error: {e}")
            warnings.append("AbuseIPDB: unexpected error")

        try:
            ipinfo_data = self.ipinfo.lookup_ip(cleaned)
        except IPinfoException as e:
            logger.warning(f"IPinfo lookup failed: {e}")
            warnings.append(f"IPinfo: {str(e)[:100]}")
        except Exception as e:
            logger.error(f"Unexpected IPinfo error: {e}")
            warnings.append("IPinfo: unexpected error")

        abuse_score = abuseipdb_data.abuse_confidence_score if abuseipdb_data else None
        total_reports = abuseipdb_data.total_reports if abuseipdb_data else 0
        country_code = (abuseipdb_data.country or ipinfo_data.country) if (abuseipdb_data or ipinfo_data) else None
        isp = abuseipdb_data.isp if abuseipdb_data else None
        asn_val = ipinfo_data.asn if ipinfo_data else None
        org = ipinfo_data.organization if ipinfo_data else None
        city = ipinfo_data.city if ipinfo_data else None
        region = ipinfo_data.region if ipinfo_data else None
        lat = ipinfo_data.latitude if ipinfo_data else None
        lon = ipinfo_data.longitude if ipinfo_data else None

        score_result = self.scoring.calculate_score(
            abuse_score=abuse_score,
            country_code=country_code,
            has_domain=False
        )

        ai_context = {
            "ip": cleaned,
            "country": country_code or "Unknown",
            "asn": asn_val or "Unknown",
            "abuse_score": abuse_score if abuse_score is not None else 0,
            "total_reports": total_reports,
            "risk_score": score_result["risk_score"]
        }

        ai_report = self._run_ai_analysis(ai_context)

        query_id = str(uuid.uuid4())
        now_str = datetime.utcnow().isoformat()

        raw_data = {
            "abuseipdb": abuseipdb_data.raw_response if abuseipdb_data else {},
            "ipinfo": ipinfo_data.raw_response if ipinfo_data else {},
            "warnings": warnings,
            "ai_report": ai_report
        }

        self.repository.save_ip_analysis(
            ip_address=cleaned,
            abuse_score=abuse_score if abuse_score is not None else 0,
            country=country_code,
            isp=isp,
            threat_score=score_result["risk_score"],
            severity=score_result["classification"],
            raw_data=raw_data,
            ai_summary=ai_report.get("executive_summary", "")
        )

        self.repository.add_history_entry(user_id, cleaned, "IP")

        return self._build_ip_response(
            query_id=query_id,
            ip=cleaned,
            abuse_score=abuse_score if abuse_score is not None else 0,
            total_reports=total_reports,
            country=country_code,
            isp=isp,
            asn_val=asn_val,
            org=org,
            city=city,
            region=region,
            lat=lat,
            lon=lon,
            score_result=score_result,
            ai_report=ai_report,
            warnings=warnings,
            analyzed_at=now_str
        )

    # ==========================================
    # DOMAIN ANALYSIS
    # ==========================================

    def analyze_domain(self, target: str, user_id: int = 1, force_refresh: bool = False) -> Dict[str, Any]:
        cleaned = target.strip().lower()

        if not force_refresh:
            cached = self.repository.get_domain_analysis(cleaned)
            if cached and self._is_cache_valid(cached.get("analyzed_at")):
                logger.info(f"Returning cached domain analysis for {cleaned}")
                return self._build_domain_response_from_cache(cached, query_id=str(uuid.uuid4()))

        domain_report = None
        warnings = []

        try:
            domain_report = self.domain_intel.perform_analysis(cleaned)
        except DomainIntelException as e:
            logger.warning(f"Domain intelligence lookup failed: {e}")
            warnings.append(f"DomainIntel: {str(e)[:100]}")
        except Exception as e:
            logger.error(f"Unexpected domain intel error: {e}")
            warnings.append("DomainIntel: unexpected error")

        registrar = domain_report.registrar if domain_report else None
        creation_date = domain_report.creation_date.isoformat() if domain_report and domain_report.creation_date else None
        expiration_date = domain_report.expiration_date.isoformat() if domain_report and domain_report.expiration_date else None
        age_days = domain_report.domain_age_days if domain_report else None
        a_records = domain_report.a_records if domain_report else []
        mx_records = domain_report.mx_records if domain_report else []
        ns_records = domain_report.ns_records if domain_report else []
        txt_records = domain_report.txt_records if domain_report else []
        risk_indicators = domain_report.risk_indicators if domain_report else []

        score_result = self.scoring.calculate_score(
            domain_age=age_days,
            dns_indicators=risk_indicators,
            has_domain=True
        )

        ai_context = {
            "domain": cleaned,
            "registrar": registrar or "Unknown",
            "age_days": age_days if age_days is not None else 0,
            "risk_score": score_result["risk_score"],
            "a_records": a_records,
            "mx_records": mx_records,
            "ns_records": ns_records,
            "dns_indicators": risk_indicators
        }
        ai_report = self._run_domain_ai_analysis(ai_context)

        query_id = str(uuid.uuid4())
        now_str = datetime.utcnow().isoformat()

        raw_data = {
            "whois": domain_report.raw_whois if domain_report else {},
            "dns": domain_report.raw_dns if domain_report else {},
            "warnings": warnings,
            "ai_report": ai_report
        }

        self.repository.save_domain_analysis(
            domain_name=cleaned,
            registrar=registrar,
            age_days=age_days,
            threat_score=score_result["risk_score"],
            severity=score_result["classification"],
            raw_data=raw_data,
            ai_summary=ai_report.get("executive_summary", "")
        )

        self.repository.add_history_entry(user_id, cleaned, "DOMAIN")

        return {
            "query_id": query_id,
            "domain_name": cleaned,
            "registrar": registrar,
            "creation_date": creation_date,
            "expiration_date": expiration_date,
            "domain_age_days": age_days,
            "a_records": a_records,
            "mx_records": mx_records,
            "ns_records": ns_records,
            "txt_records": txt_records,
            "otx_pulse_count": 0,
            "risk_indicators": risk_indicators,
            "threat_score": score_result["risk_score"],
            "classification": score_result["classification"],
            "scoring_breakdown": score_result["breakdown"],
            "ai_executive_summary": ai_report.get("executive_summary", ""),
            "ai_threat_assessment": ai_report.get("threat_assessment", ""),
            "ai_risk_factors": ai_report.get("risk_factors", []),
            "ai_mitre_attack_mapping": ai_report.get("mitre_attack_mapping", []),
            "ai_recommended_actions": ai_report.get("recommended_actions", []),
            "ai_soc_notes": ai_report.get("soc_analyst_notes", ""),
            "warnings": warnings,
            "cached": False,
            "analyzed_at": now_str
        }

    # ==========================================
    # HISTORY
    # ==========================================

    def get_history(self, limit: int = 50, offset: int = 0) -> Tuple[list, int]:
        entries = self.repository.get_all_history(limit=limit, offset=offset)
        total = self.repository.count_all_history()
        return entries, total

    # ==========================================
    # HELPERS
    # ==========================================

    def _is_cache_valid(self, analyzed_at_str: Optional[str]) -> bool:
        if not analyzed_at_str:
            return False
        try:
            analyzed_at = datetime.fromisoformat(analyzed_at_str)
            age = datetime.utcnow() - analyzed_at
            return age < timedelta(hours=self.CACHE_TTL_HOURS)
        except (ValueError, TypeError):
            return False

    def _run_ai_analysis(self, context: Dict[str, Any]) -> Dict[str, Any]:
        try:
            return self.ai_analyst.analyze_threat(context, use_fallback=True)
        except Exception as e:
            logger.error(f"AI analysis pipeline failed: {e}")
            return {
                "executive_summary": f"[ERROR] AI analysis unavailable: {str(e)[:200]}",
                "threat_assessment": "Analysis could not be completed due to an internal error.",
                "risk_factors": [],
                "mitre_attack_mapping": [],
                "recommended_actions": ["Retry analysis or check system logs."],
                "soc_analyst_notes": "AI service encountered an unrecoverable error."
            }

    def _run_domain_ai_analysis(self, context: Dict[str, Any]) -> Dict[str, Any]:
        try:
            return self.ai_analyst.analyze_domain(context, use_fallback=True)
        except Exception as e:
            logger.error(f"Domain AI analysis pipeline failed: {e}")
            return {
                "executive_summary": f"[ERROR] AI analysis unavailable: {str(e)[:200]}",
                "threat_assessment": "Analysis could not be completed due to an internal error.",
                "risk_factors": [],
                "mitre_attack_mapping": [],
                "recommended_actions": ["Retry analysis or check system logs."],
                "soc_analyst_notes": "AI service encountered an unrecoverable error."
            }

    def _build_ip_response(
        self, query_id: str, ip: str, abuse_score: int, total_reports: int,
        country: Optional[str], isp: Optional[str], asn_val: Optional[str],
        org: Optional[str], city: Optional[str], region: Optional[str],
        lat: Optional[float], lon: Optional[float],
        score_result: dict, ai_report: dict, warnings: list, analyzed_at: str
    ) -> Dict[str, Any]:
        return {
            "query_id": query_id,
            "ip_address": ip,
            "abuse_confidence_score": abuse_score,
            "total_reports": total_reports,
            "country": country,
            "isp": isp,
            "asn": asn_val,
            "organization": org,
            "city": city,
            "region": region,
            "latitude": lat,
            "longitude": lon,
            "is_hosting": None,
            "is_vpn": None,
            "is_tor": None,
            "threat_score": score_result["risk_score"],
            "classification": score_result["classification"],
            "scoring_breakdown": score_result["breakdown"],
            "ai_executive_summary": ai_report.get("executive_summary", ""),
            "ai_threat_assessment": ai_report.get("threat_assessment", ""),
            "ai_risk_factors": ai_report.get("risk_factors", []),
            "ai_mitre_attack_mapping": ai_report.get("mitre_attack_mapping", []),
            "ai_recommended_actions": ai_report.get("recommended_actions", []),
            "ai_soc_notes": ai_report.get("soc_analyst_notes", ""),
            "warnings": warnings,
            "cached": False,
            "analyzed_at": analyzed_at
        }

    def _build_ip_response_from_cache(self, cached: dict, query_id: str) -> Dict[str, Any]:
        raw = cached.get("raw_data", {})
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except (json.JSONDecodeError, TypeError):
                raw = {}
        ai_report = raw.get("ai_report", {})
        return {
            "query_id": query_id,
            "ip_address": cached.get("ip_address", ""),
            "abuse_confidence_score": cached.get("abuse_score", 0),
            "total_reports": 0,
            "country": cached.get("country"),
            "isp": cached.get("isp"),
            "asn": None,
            "organization": None,
            "city": None,
            "region": None,
            "latitude": None,
            "longitude": None,
            "is_hosting": None,
            "is_vpn": None,
            "is_tor": None,
            "threat_score": cached.get("threat_score", 0),
            "classification": cached.get("severity", "Safe"),
            "scoring_breakdown": {},
            "ai_executive_summary": cached.get("ai_summary") or ai_report.get("executive_summary", ""),
            "ai_threat_assessment": ai_report.get("threat_assessment", ""),
            "ai_risk_factors": ai_report.get("risk_factors", []),
            "ai_mitre_attack_mapping": ai_report.get("mitre_attack_mapping", []),
            "ai_recommended_actions": ai_report.get("recommended_actions", []),
            "ai_soc_notes": ai_report.get("soc_analyst_notes", ""),
            "warnings": [],
            "cached": True,
            "analyzed_at": cached.get("analyzed_at")
        }

    def _build_domain_response_from_cache(self, cached: dict, query_id: str) -> Dict[str, Any]:
        raw = cached.get("raw_data", {})
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except (json.JSONDecodeError, TypeError):
                raw = {}
        ai_report = raw.get("ai_report", {})
        return {
            "query_id": query_id,
            "domain_name": cached.get("domain_name", ""),
            "registrar": cached.get("registrar"),
            "creation_date": None,
            "expiration_date": None,
            "domain_age_days": cached.get("age_days"),
            "a_records": [],
            "mx_records": [],
            "ns_records": [],
            "txt_records": [],
            "otx_pulse_count": 0,
            "risk_indicators": [],
            "threat_score": cached.get("threat_score", 0),
            "classification": cached.get("severity", "Safe"),
            "scoring_breakdown": {},
            "ai_executive_summary": cached.get("ai_summary") or ai_report.get("executive_summary", ""),
            "ai_threat_assessment": ai_report.get("threat_assessment", ""),
            "ai_risk_factors": ai_report.get("risk_factors", []),
            "ai_mitre_attack_mapping": ai_report.get("mitre_attack_mapping", []),
            "ai_recommended_actions": ai_report.get("recommended_actions", []),
            "ai_soc_notes": ai_report.get("soc_analyst_notes", ""),
            "warnings": [],
            "cached": True,
            "analyzed_at": cached.get("analyzed_at")
        }
