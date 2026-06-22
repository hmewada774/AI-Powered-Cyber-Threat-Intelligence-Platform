import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import streamlit as st
import re

from frontend.api_client import client, APIClientError
from frontend.components import (
    render_section_header,
    get_severity_color,
)

st.set_page_config(page_title="Reports", page_icon="📄", layout="wide")

st.markdown(
    """
    <style>
    .stApp { background: #0f172a; }
    h1, h2, h3, h4, h5, h6, p, label, div, span { color: #e2e8f0 !important; }
    .stTextInput input { background: #1e293b !important; border: 1px solid #334155 !important; color: #e2e8f0 !important; border-radius: 8px !important; }
    .stButton button { background: linear-gradient(135deg, #3b82f6 0%, #2563eb 100%) !important; color: white !important; border: none !important; border-radius: 8px !important; font-weight: 600 !important; }
    .stSpinner > div { border-color: #3b82f6 !important; }
    footer { display: none; }
    #MainMenu { visibility: hidden; }
    </style>
    """,
    unsafe_allow_html=True,
)

IP_PATTERN = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
DOMAIN_PATTERN = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.[a-z0-9-]{2,}$", re.IGNORECASE)


def main():
    st.markdown(
        "<h1 style='font-size:28px;font-weight:700;margin-bottom:4px;'>📄 Report Generator</h1>"
        "<p style='color:#64748b;font-size:15px;margin-bottom:16px;'>"
        "Generate downloadable PDF and Excel threat analysis reports.</p>",
        unsafe_allow_html=True,
    )

    render_section_header("Select Target", icon="🎯")

    target = st.text_input(
        "Target IP or Domain",
        placeholder="e.g. 8.8.8.8 or example.com",
        label_visibility="visible",
    )

    if not target:
        st.info("Enter an IP address or domain name to generate reports.")
        st.markdown("</div>", unsafe_allow_html=True)
        return

    target = target.strip()

    is_ip = bool(IP_PATTERN.match(target))
    is_domain = bool(DOMAIN_PATTERN.match(target))

    if not is_ip and not is_domain:
        st.error("Please enter a valid IP address or domain name.")
        return

    target_type = "IP" if is_ip else "DOMAIN"
    st.markdown(
        f"<div style='background:#1e293b;border-radius:10px;padding:12px 16px;"
        f"border:1px solid #334155;margin-bottom:16px;'>"
        f"<span style='color:#94a3b8;'>Target type:</span> "
        f"<span style='color:#3b82f6;font-weight:600;'>{target_type}</span> | "
        f"<span style='color:#94a3b8;'>Target:</span> "
        f"<span style='color:#f1f5f9;font-weight:600;'>{target}</span>"
        f"</div>",
        unsafe_allow_html=True,
    )

    render_section_header("Available Reports", icon="📊")
    report_col1, report_col2 = st.columns(2)

    with report_col1:
        st.markdown(
            """
            <div style="background:#1e293b;border-radius:12px;padding:20px;border:1px solid #334155;
                        text-align:center;height:180px;display:flex;flex-direction:column;
                        justify-content:center;align-items:center;">
                <div style="font-size:48px;margin-bottom:10px;">📄</div>
                <div style="font-size:16px;font-weight:600;color:#f1f5f9;">PDF Report</div>
                <div style="font-size:12px;color:#64748b;margin-top:4px;">
                    Executive threat report with score, OSINT data, and AI analysis
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if st.button("📥 Generate PDF Report", use_container_width=True, key="pdf_btn"):
            with st.spinner("Generating PDF report..."):
                try:
                    pdf_bytes = client.get_report_pdf(target)
                    st.download_button(
                        label="📥 Download PDF",
                        data=pdf_bytes,
                        file_name=f"threat_report_{target}.pdf",
                        mime="application/pdf",
                        use_container_width=True,
                    )
                    st.success(f"PDF report for {target} generated successfully!")
                except APIClientError as e:
                    st.error(f"PDF generation failed: {e}")
                except Exception as e:
                    st.error(f"Unexpected error: {e}")

    with report_col2:
        st.markdown(
            """
            <div style="background:#1e293b;border-radius:12px;padding:20px;border:1px solid #334155;
                        text-align:center;height:180px;display:flex;flex-direction:column;
                        justify-content:center;align-items:center;">
                <div style="font-size:48px;margin-bottom:10px;">📊</div>
                <div style="font-size:16px;font-weight:600;color:#f1f5f9;">Excel Report</div>
                <div style="font-size:12px;color:#64748b;margin-top:4px;">
                    Structured spreadsheet with all OSINT fields and scoring breakdown
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if st.button("📥 Generate Excel Report", use_container_width=True, key="xlsx_btn"):
            with st.spinner("Generating Excel report..."):
                try:
                    excel_bytes = client.get_report_excel(target)
                    st.download_button(
                        label="📥 Download Excel",
                        data=excel_bytes,
                        file_name=f"threat_report_{target}.xlsx",
                        mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        use_container_width=True,
                    )
                    st.success(f"Excel report for {target} generated successfully!")
                except APIClientError as e:
                    st.error(f"Excel generation failed: {e}")
                except Exception as e:
                    st.error(f"Unexpected error: {e}")

    render_section_header("Report Preview", icon="👁️")
    st.markdown(
        """
        <div style="background:#1e293b;border-radius:12px;padding:20px;border:1px solid #334155;">
            <p style="color:#94a3b8;font-size:14px;">
            The generated report includes:
            </p>
            <ul style="color:#cbd5e1;font-size:13px;line-height:1.8;">
                <li><b style="color:#f1f5f9;">Risk Score</b> — Normalized 0-100 threat score with severity classification</li>
                <li><b style="color:#f1f5f9;">IP Intelligence</b> — AbuseIPDB confidence, total reports, geolocation, ISP/ASN data</li>
                <li><b style="color:#f1f5f9;">Domain Intelligence</b> — WHOIS records, DNS resolution (A, MX, NS, TXT)</li>
                <li><b style="color:#f1f5f9;">Scoring Breakdown</b> — Per-component score, weight allocation, and contribution</li>
                <li><b style="color:#f1f5f9;">AI Analysis</b> — Gemini-generated executive summary, threat assessment, MITRE mapping, and SOC guidance</li>
            </ul>
        </div>
        """,
        unsafe_allow_html=True,
    )


if __name__ == "__main__":
    main()
