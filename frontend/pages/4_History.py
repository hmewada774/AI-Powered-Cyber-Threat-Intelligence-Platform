import sys
import csv
import io
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import streamlit as st
import pandas as pd

from frontend.api_client import client, APIClientError
from frontend.components import (
    render_info_table,
    render_section_header,
    get_severity_color,
)

st.set_page_config(page_title="History", page_icon="🕐", layout="wide")

st.markdown(
    """
    <style>
    .stApp { background: #0f172a; }
    h1, h2, h3, h4, h5, h6, p, label, div, span { color: #e2e8f0 !important; }
    .stTextInput input { background: #1e293b !important; border: 1px solid #334155 !important; color: #e2e8f0 !important; border-radius: 8px !important; }
    .stButton button { background: linear-gradient(135deg, #3b82f6 0%, #2563eb 100%) !important; color: white !important; border: none !important; border-radius: 8px !important; font-weight: 600 !important; }
    .stSelectbox div, .stSelectbox select { background: #1e293b !important; color: #e2e8f0 !important; border-radius: 8px !important; }
    .stSpinner > div { border-color: #3b82f6 !important; }
    footer { display: none; }
    #MainMenu { visibility: hidden; }
    </style>
    """,
    unsafe_allow_html=True,
)


def main():
    st.markdown(
        "<h1 style='font-size:28px;font-weight:700;margin-bottom:4px;'>🕐 Analysis History</h1>"
        "<p style='color:#64748b;font-size:15px;margin-bottom:16px;'>"
        "Browse and export past threat intelligence lookups.</p>",
        unsafe_allow_html=True,
    )

    filter_col1, filter_col2, filter_col3 = st.columns([2, 1, 1])

    with filter_col1:
        search_term = st.text_input(
            "Search", placeholder="Filter by IP or domain...", label_visibility="collapsed"
        )

    with filter_col2:
        type_filter = st.selectbox(
            "Type", options=["All", "IP", "DOMAIN"], label_visibility="collapsed"
        )

    with filter_col3:
        limit = st.selectbox("Show", options=[25, 50, 100, 200], index=1, label_visibility="collapsed")

    st.markdown("<br>", unsafe_allow_html=True)

    try:
        history = client.get_history(limit=limit)
        entries = history.get("entries", [])
    except APIClientError as e:
        st.error(f"Failed to load history: {e}")
        return
    except Exception as e:
        st.error(f"Unexpected error: {e}")
        return

    if not entries:
        st.info("No analysis history found. Run an IP or Domain lookup to populate history.")
        return

    rows = []
    for e in entries:
        qtype = e.get("query_type", "")
        target = e.get("query_target", "")
        username = e.get("username", "admin")
        timestamp = str(e.get("queried_at", ""))[:19]

        if type_filter != "All" and qtype != type_filter:
            continue
        if search_term and search_term.lower() not in target.lower():
            continue

        rows.append({
            "icon": "🌐" if qtype == "DOMAIN" else "🔍",
            "Target": target,
            "Type": qtype,
            "User": username,
            "Timestamp": timestamp,
        })

    total = len(rows)

    render_section_header(
        f"Results ({total} entries)" if not search_term else f"Results ({total} matching '{search_term}')",
        icon="📋",
    )

    if rows:
        table_data = [[r["icon"], r["Target"], r["Type"], r["User"], r["Timestamp"]] for r in rows]
        render_info_table(
            table_data,
            headers=["", "Target", "Type", "User", "Timestamp"],
        )

        export_col1, export_col2, _ = st.columns([1, 1, 4])
        with export_col1:
            csv_buffer = io.StringIO()
            writer = csv.writer(csv_buffer)
            writer.writerow(["Target", "Type", "User", "Timestamp"])
            for r in rows:
                writer.writerow([r["Target"], r["Type"], r["User"], r["Timestamp"]])
            st.download_button(
                label="📥 Download CSV",
                data=csv_buffer.getvalue(),
                file_name="threat_history.csv",
                mime="text/csv",
                use_container_width=True,
            )

        with export_col2:
            df = pd.DataFrame(rows)
            excel_buffer = io.BytesIO()
            with pd.ExcelWriter(excel_buffer, engine="openpyxl") as writer:
                df.to_excel(writer, index=False, sheet_name="History")
            st.download_button(
                label="📥 Download Excel",
                data=excel_buffer.getvalue(),
                file_name="threat_history.xlsx",
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                use_container_width=True,
            )
    else:
        st.info("No entries match your filters.")


if __name__ == "__main__":
    main()
