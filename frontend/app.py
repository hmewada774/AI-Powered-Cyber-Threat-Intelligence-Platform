import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import streamlit as st
from frontend.api_client import client, APIClientError
from frontend.components import (
    render_metric_card,
    render_section_header,
    render_threat_gauge,
    get_severity_color,
)

st.set_page_config(
    page_title="Threat Intelligence Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    .stApp {
        background: #0f172a;
    }
    .stSidebar {
        background: linear-gradient(180deg, #0f172a 0%, #1e293b 100%);
        border-right: 1px solid #1e293b;
    }
    .stSidebar [data-testid="stSidebarNav"] {
        background: transparent;
    }
    .stSidebar [data-testid="stSidebarNav"] li {
        border-radius: 8px;
        margin: 2px 0;
    }
    .stSidebar [data-testid="stSidebarNav"] li:hover {
        background: #1e293b;
    }
    h1, h2, h3, h4, h5, h6, p, label, div, span {
        color: #e2e8f0 !important;
    }
    .stTextInput input, .stTextInput textarea {
        background: #1e293b !important;
        border: 1px solid #334155 !important;
        color: #e2e8f0 !important;
        border-radius: 8px !important;
    }
    .stButton button {
        background: linear-gradient(135deg, #3b82f6 0%, #2563eb 100%) !important;
        color: white !important;
        border: none !important;
        border-radius: 8px !important;
        font-weight: 600 !important;
        padding: 8px 24px !important;
        transition: all 0.2s !important;
    }
    .stButton button:hover {
        background: linear-gradient(135deg, #60a5fa 0%, #3b82f6 100%) !important;
        box-shadow: 0 4px 20px rgba(59,130,246,0.3) !important;
    }
    .stDataFrame, .stTable {
        background: transparent !important;
    }
    div[data-testid="stMetricValue"] {
        color: #f1f5f9 !important;
        font-weight: 700 !important;
    }
    div[data-testid="stMetricDelta"] {
        color: #22c55e !important;
    }
    .stProgress > div > div {
        background: #1e293b !important;
    }
    .stSpinner > div {
        border-color: #3b82f6 !important;
    }
    .stAlert {
        background: #1e293b !important;
        border: 1px solid #334155 !important;
        border-radius: 8px !important;
    }
    .stExpander {
        background: #1e293b !important;
        border: 1px solid #334155 !important;
        border-radius: 8px !important;
    }
    footer { display: none; }
    #MainMenu { visibility: hidden; }
    </style>
    """,
    unsafe_allow_html=True,
)


def main():
    st.sidebar.markdown(
        """
        <div style="text-align:center;padding:20px 10px;">
            <div style="font-size:36px;margin-bottom:8px;">🛡️</div>
            <div style="font-size:18px;font-weight:700;color:#f1f5f9;">Threat Intel</div>
            <div style="font-size:11px;color:#64748b;margin-top:2px;">AI-Powered Platform</div>
        </div>
        <hr style="border-color:#1e293b;margin:8px 0;">
        """,
        unsafe_allow_html=True,
    )

    st.sidebar.markdown("### System Status")
    try:
        health = client.health_check()
        st.sidebar.success("✅ API Online", icon="✅")
        st.sidebar.caption(f"v{health.get('version', '?')}")
    except APIClientError:
        st.sidebar.error("🔴 API Offline", icon="🔴")
        st.sidebar.caption("Start the backend server")
    except Exception:
        st.sidebar.warning("⚠️ Unknown", icon="⚠️")

    st.sidebar.markdown("<hr style='border-color:#1e293b;'>", unsafe_allow_html=True)
    st.sidebar.markdown("### Quick Actions")
    if st.sidebar.button("🔍 New IP Lookup", use_container_width=True):
        st.switch_page("pages/2_IP_Analysis.py")
    if st.sidebar.button("🌐 New Domain Lookup", use_container_width=True):
        st.switch_page("pages/3_Domain_Analysis.py")

    st.sidebar.markdown("<hr style='border-color:#1e293b;margin-top:30px;'>", unsafe_allow_html=True)
    st.sidebar.markdown(
        "<div style='text-align:center;color:#475569;font-size:11px;padding:10px;'>"
        "Threat Intelligence Platform v1.0</div>",
        unsafe_allow_html=True,
    )

    render_dashboard()


def render_dashboard():
    st.markdown(
        "<h1 style='font-size:32px;font-weight:700;margin-bottom:4px;'>🛡️ Dashboard</h1>"
        "<p style='color:#64748b;font-size:15px;margin-bottom:24px;'>"
        "AI-Powered Threat Intelligence Overview</p>",
        unsafe_allow_html=True,
    )

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        render_metric_card("Total Analyses", "—", "Start a lookup")
    with col2:
        render_metric_card("Threats Found", "—")
    with col3:
        render_metric_card("Safe Targets", "—")
    with col4:
        render_metric_card("AI Reports", "—")

    render_section_header("System Overview", icon="📊")
    overview_col1, overview_col2 = st.columns([3, 2])

    with overview_col1:
        st.markdown(
            """
            <div style="background:#1e293b;border-radius:12px;padding:20px;border:1px solid #334155;">
                <h3 style="font-size:16px;margin-bottom:12px;color:#f1f5f9;">Quickstart Guide</h3>
                <ol style="color:#94a3b8;line-height:1.8;font-size:14px;">
                    <li><b style="color:#e2e8f0;">IP Analysis</b> — Enter an IP address to check AbuseIPDB, IPinfo, and get a Gemini AI threat report.</li>
                    <li><b style="color:#e2e8f0;">Domain Analysis</b> — Enter a domain to perform WHOIS lookups, DNS resolution, and threat scoring.</li>
                    <li><b style="color:#e2e8f0;">History</b> — Browse past analyses with filtering and export to CSV.</li>
                    <li><b style="color:#e2e8f0;">Reports</b> — Generate downloadable PDF and Excel threat reports.</li>
                </ol>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with overview_col2:
        st.markdown(
            """
            <div style="background:#1e293b;border-radius:12px;padding:20px;border:1px solid #334155;">
                <h3 style="font-size:16px;margin-bottom:12px;color:#f1f5f9;">Data Sources</h3>
                <div style="display:flex;flex-direction:column;gap:8px;">
            """,
            unsafe_allow_html=True,
        )
        sources = [
            ("AbuseIPDB", "IP reputation & abuse reports"),
            ("IPinfo", "Geolocation & ASN data"),
            ("WHOIS", "Domain registration records"),
            ("DNS", "A, MX, NS, TXT resolution"),
            ("Gemini AI", "LLM-powered threat analysis"),
            ("OTX (future)", "AlienVault threat pulses"),
        ]
        for name, desc in sources:
            st.markdown(
                f"<div style='display:flex;align-items:center;gap:10px;padding:6px 0;'>"
                f"<span style='color:#3b82f6;font-size:18px;'>•</span>"
                f"<div><div style='color:#e2e8f0;font-size:13px;font-weight:500;'>{name}</div>"
                f"<div style='color:#64748b;font-size:11px;'>{desc}</div></div></div>",
                unsafe_allow_html=True,
            )
        st.markdown("</div></div>", unsafe_allow_html=True)

    render_section_header("Recent Activity", icon="🕐")
    try:
        history = client.get_history(limit=10)
        entries = history.get("entries", [])
        if entries:
            activity_data = []
            for e in entries:
                qtype = e.get("query_type", "")
                icon = "🌐" if qtype == "DOMAIN" else "🔍"
                activity_data.append([
                    icon,
                    e.get("query_target", ""),
                    qtype,
                    e.get("username", "admin"),
                    str(e.get("queried_at", ""))[:19],
                ])
            from frontend.components import render_info_table
            render_info_table(
                activity_data,
                headers=["", "Target", "Type", "User", "Timestamp"],
            )
        else:
            st.info("No analysis history yet. Run an IP or Domain lookup to get started.")
    except APIClientError as e:
        st.warning(f"Could not load history: {e}")
    except Exception:
        pass


if __name__ == "__main__":
    main()
