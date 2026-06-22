import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import streamlit as st
import re

from frontend.api_client import client, APIClientError
from frontend.components import (
    render_threat_gauge,
    render_severity_badge,
    render_info_table,
    render_section_header,
    render_risk_breakdown,
    render_ai_section,
    render_warning_banner,
)

st.set_page_config(page_title="Domain Analysis", page_icon="🌐", layout="wide")

st.markdown(
    """
    <style>
    .stApp { background: #0f172a; }
    h1, h2, h3, h4, h5, h6, p, label, div, span { color: #e2e8f0 !important; }
    .stTextInput input { background: #1e293b !important; border: 1px solid #334155 !important; color: #e2e8f0 !important; border-radius: 8px !important; }
    .stButton button { background: linear-gradient(135deg, #3b82f6 0%, #2563eb 100%) !important; color: white !important; border: none !important; border-radius: 8px !important; font-weight: 600 !important; }
    .stSpinner > div { border-color: #3b82f6 !important; }
    .stAlert { background: #1e293b !important; border: 1px solid #334155 !important; border-radius: 8px !important; }
    footer { display: none; }
    #MainMenu { visibility: hidden; }
    </style>
    """,
    unsafe_allow_html=True,
)

DOMAIN_PATTERN = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.[a-z0-9-]{2,}$", re.IGNORECASE)


def main():
    st.markdown(
        "<h1 style='font-size:28px;font-weight:700;margin-bottom:4px;'>🌐 Domain Analysis</h1>"
        "<p style='color:#64748b;font-size:15px;margin-bottom:16px;'>"
        "Look up a domain for WHOIS, DNS intelligence, threat scoring, and AI analysis.</p>",
        unsafe_allow_html=True,
    )

    col1, col2 = st.columns([4, 1])
    with col1:
        domain_input = st.text_input(
            "Domain",
            placeholder="e.g. google.com or suspicious-domain.xyz",
            label_visibility="collapsed",
        )
    with col2:
        force_refresh = st.checkbox("Force refresh", help="Bypass cache")

    analyze_clicked = st.button("🚀 Analyze Domain", type="primary", use_container_width=True)

    if analyze_clicked or (domain_input and st.session_state.get("last_domain") != domain_input):
        if not domain_input:
            st.error("Please enter a domain name.")
            return

        domain_input = domain_input.strip().lower()
        if not DOMAIN_PATTERN.match(domain_input):
            st.error("Invalid domain format. Please enter a valid domain (e.g. example.com).")
            return

        st.session_state["last_domain"] = domain_input
        analyze_domain(domain_input, force_refresh)

    elif "last_domain_result" in st.session_state:
        display_result(st.session_state["last_domain_result"])


def analyze_domain(domain: str, force_refresh: bool):
    with st.spinner(f"🌐 Gathering domain intelligence for {domain}..."):
        try:
            result = client.analyze_domain(domain, force_refresh=force_refresh)
            st.session_state["last_domain_result"] = result
            display_result(result)
        except APIClientError as e:
            st.error(f"Analysis failed: {e}")
        except Exception as e:
            st.error(f"Unexpected error: {e}")


def display_result(result: dict):
    is_cached = result.get("cached", False)
    if is_cached:
        st.info("📦 Results served from cache (last updated: " + str(result.get("analyzed_at", "unknown"))[:19] + ")", icon="📦")

    warnings = result.get("warnings", [])
    render_warning_banner(warnings)

    gauge_col, info_col = st.columns([1, 1])

    with gauge_col:
        render_threat_gauge(
            result.get("threat_score", 0),
            result.get("classification", "Safe"),
        )

    with info_col:
        st.markdown(
            f"<div style='background:#1e293b;border-radius:12px;padding:20px;"
            f"border:1px solid #334155;'>",
            unsafe_allow_html=True,
        )
        st.markdown(
            f"<div style='font-size:20px;font-weight:700;margin-bottom:8px;'>"
            f"{result.get('domain_name', '')}</div>",
            unsafe_allow_html=True,
        )
        render_severity_badge(result.get("classification", "Safe"))
        st.markdown(
            f"<div style='margin-top:4px;color:#94a3b8;font-size:12px;'>"
            f"Cached: {'Yes' if result.get('cached') else 'No'} | "
            f"Analyzed: {str(result.get('analyzed_at', ''))[:19]}</div>",
            unsafe_allow_html=True,
        )
        st.markdown("</div>", unsafe_allow_html=True)

        detail_rows = [
            ["Registrar", result.get("registrar") or "N/A"],
            ["Age (days)", str(result.get("domain_age_days") or "N/A")],
            ["Creation Date", str(result.get("creation_date") or "N/A")[:19]],
            ["Expiration Date", str(result.get("expiration_date") or "N/A")[:19]],
        ]
        render_info_table(detail_rows, headers=["Field", "Value"])

    render_section_header("DNS Records", icon="🌐")
    dns_tab1, dns_tab2, dns_tab3, dns_tab4 = st.tabs(["A Records", "MX Records", "NS Records", "TXT Records"])

    with dns_tab1:
        a_recs = result.get("a_records", [])
        if a_recs:
            render_info_table([[ip] for ip in a_recs], headers=["IP Address"])
        else:
            st.info("No A records found.")
    with dns_tab2:
        mx_recs = result.get("mx_records", [])
        if mx_recs:
            render_info_table([[mx] for mx in mx_recs], headers=["Mail Exchange"])
        else:
            st.info("No MX records found.")
    with dns_tab3:
        ns_recs = result.get("ns_records", [])
        if ns_recs:
            render_info_table([[ns] for ns in ns_recs], headers=["Name Server"])
        else:
            st.info("No NS records found.")
    with dns_tab4:
        txt_recs = result.get("txt_records", [])
        if txt_recs:
            render_info_table([[txt] for txt in txt_recs], headers=["TXT Value"])
        else:
            st.info("No TXT records found.")

    risk_indicators = result.get("risk_indicators", [])
    if risk_indicators:
        render_section_header("Risk Indicators", icon="⚠️")
        for ri in risk_indicators:
            st.markdown(
                f"<div style='background:#1e293b;border-radius:8px;padding:10px 14px;"
                f"margin:4px 0;border-left:3px solid #ef4444;color:#fca5a5;font-size:14px;'>"
                f"⚠️ {ri}</div>",
                unsafe_allow_html=True,
            )

    breakdown = result.get("scoring_breakdown", {})
    if breakdown:
        render_section_header("Scoring Breakdown", icon="📊")
        render_risk_breakdown(breakdown)

    render_ai_section(
        executive_summary=result.get("ai_executive_summary", ""),
        threat_assessment=result.get("ai_threat_assessment", ""),
        risk_factors=result.get("ai_risk_factors", []),
        mitre_mapping=result.get("ai_mitre_attack_mapping", []),
        recommended_actions=result.get("ai_recommended_actions", []),
        soc_notes=result.get("ai_soc_notes", ""),
    )

    with st.expander("View Raw API Response"):
        import json
        st.json(result)


if __name__ == "__main__":
    main()
