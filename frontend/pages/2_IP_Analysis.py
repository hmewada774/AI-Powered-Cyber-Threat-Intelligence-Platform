import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import streamlit as st
import re

from frontend.api_client import client, APIClientError
from frontend.components import (
    render_threat_gauge,
    render_metric_card,
    render_severity_badge,
    render_info_table,
    render_section_header,
    render_risk_breakdown,
    render_ai_section,
    render_warning_banner,
    get_severity_color,
)

st.set_page_config(page_title="IP Analysis", page_icon="🔍", layout="wide")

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

IP_PATTERN = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")


def main():
    st.markdown(
        "<h1 style='font-size:28px;font-weight:700;margin-bottom:4px;'>🔍 IP Analysis</h1>"
        "<p style='color:#64748b;font-size:15px;margin-bottom:16px;'>"
        "Look up an IP address for threat intelligence, reputation, and AI analysis.</p>",
        unsafe_allow_html=True,
    )

    col1, col2 = st.columns([4, 1])
    with col1:
        ip_input = st.text_input(
            "IP Address",
            placeholder="e.g. 8.8.8.8 or 198.51.100.42",
            label_visibility="collapsed",
        )
    with col2:
        force_refresh = st.checkbox("Force refresh", help="Bypass cache")

    analyze_clicked = st.button("🚀 Analyze IP", type="primary", use_container_width=True)

    if analyze_clicked or (ip_input and st.session_state.get("last_ip") != ip_input):
        if not ip_input:
            st.error("Please enter an IP address.")
            return

        ip_input = ip_input.strip()
        if not IP_PATTERN.match(ip_input):
            st.error("Invalid IP address format. Please enter a valid IPv4 address.")
            return

        st.session_state["last_ip"] = ip_input
        analyze_ip(ip_input, force_refresh)

    elif "last_ip_result" in st.session_state:
        display_result(st.session_state["last_ip_result"])


def analyze_ip(ip: str, force_refresh: bool):
    with st.spinner(f"🔍 Gathering threat intelligence for {ip}..."):
        try:
            result = client.analyze_ip(ip, force_refresh=force_refresh)
            st.session_state["last_ip_result"] = result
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
            f"{result.get('ip_address', '')}</div>",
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
            ["Abuse Confidence", f"{result.get('abuse_confidence_score', 0)}%"],
            ["Total Reports", str(result.get("total_reports", 0))],
            ["Country", result.get("country") or "N/A"],
            ["ISP", result.get("isp") or "N/A"],
            ["ASN", result.get("asn") or "N/A"],
            ["Organization", result.get("organization") or "N/A"],
            ["City", result.get("city") or "N/A"],
            ["Region", result.get("region") or "N/A"],
        ]
        if result.get("latitude") is not None and result.get("longitude") is not None:
            detail_rows.append([
                "Coordinates",
                f"{result['latitude']}, {result['longitude']}",
            ])

        render_info_table(detail_rows, headers=["Field", "Value"])

    breakdown = result.get("scoring_breakdown", {})
    if breakdown:
        render_section_header("Scoring Breakdown", icon="📊")
        render_risk_breakdown(breakdown)

    render_section_header("Threat Intelligence Details", icon="📋")
    ip_details = [
        ["IP Address", result.get("ip_address", "")],
        ["Abuse Confidence Score", f"{result.get('abuse_confidence_score', 0)} / 100"],
        ["Total Reports", str(result.get("total_reports", 0))],
        ["Country", result.get("country") or "N/A"],
        ["Region", result.get("region") or "N/A"],
        ["City", result.get("city") or "N/A"],
        ["ISP", result.get("isp") or "N/A"],
        ["ASN", result.get("asn") or "N/A"],
        ["Organization", result.get("organization") or "N/A"],
        ["Latitude", str(result.get("latitude") or "N/A")],
        ["Longitude", str(result.get("longitude") or "N/A")],
        ["Threat Score", f"{result.get('threat_score', 0)} / 100"],
        ["Classification", result.get("classification", "Safe")],
        ["Cached", "Yes" if result.get("cached") else "No"],
    ]
    render_info_table(ip_details, headers=["Field", "Value"])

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
