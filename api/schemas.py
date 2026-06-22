from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class AnalysisRequest(BaseModel):
    target: str = Field(..., description="IP address or domain name to analyze")
    force_refresh: bool = Field(default=False, description="Bypass cache and force fresh OSINT queries")


class IPAnalysisResponse(BaseModel):
    query_id: str
    ip_address: str
    abuse_confidence_score: int
    total_reports: int
    country: Optional[str] = None
    isp: Optional[str] = None
    asn: Optional[str] = None
    organization: Optional[str] = None
    city: Optional[str] = None
    region: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    is_hosting: Optional[bool] = None
    is_vpn: Optional[bool] = None
    is_tor: Optional[bool] = None
    threat_score: int
    classification: str
    scoring_breakdown: Dict[str, Any] = Field(default_factory=dict)
    ai_executive_summary: str = ""
    ai_threat_assessment: str = ""
    ai_risk_factors: List[str] = Field(default_factory=list)
    ai_mitre_attack_mapping: List[Dict[str, str]] = Field(default_factory=list)
    ai_recommended_actions: List[str] = Field(default_factory=list)
    ai_soc_notes: str = ""
    cached: bool = False
    analyzed_at: Optional[str] = None


class DomainAnalysisResponse(BaseModel):
    query_id: str
    domain_name: str
    registrar: Optional[str] = None
    creation_date: Optional[str] = None
    expiration_date: Optional[str] = None
    domain_age_days: Optional[int] = None
    a_records: List[str] = Field(default_factory=list)
    mx_records: List[str] = Field(default_factory=list)
    ns_records: List[str] = Field(default_factory=list)
    txt_records: List[str] = Field(default_factory=list)
    otx_pulse_count: int = 0
    risk_indicators: List[str] = Field(default_factory=list)
    threat_score: int
    classification: str
    scoring_breakdown: Dict[str, Any] = Field(default_factory=dict)
    ai_executive_summary: str = ""
    ai_threat_assessment: str = ""
    ai_risk_factors: List[str] = Field(default_factory=list)
    ai_mitre_attack_mapping: List[Dict[str, str]] = Field(default_factory=list)
    ai_recommended_actions: List[str] = Field(default_factory=list)
    ai_soc_notes: str = ""
    cached: bool = False
    analyzed_at: Optional[str] = None


class HistoryEntry(BaseModel):
    id: int
    user_id: int
    username: Optional[str] = None
    query_target: str
    query_type: str
    queried_at: str


class HistoryResponse(BaseModel):
    total: int
    entries: List[HistoryEntry]


class ErrorResponse(BaseModel):
    detail: str
    error_code: str = "UNKNOWN_ERROR"


class HealthResponse(BaseModel):
    status: str = "healthy"
    version: str = "1.0.0"
    services: Dict[str, str] = Field(default_factory=dict)
