import streamlit as st
from typing import List, Dict, Any, Optional


def get_severity_color(classification: str) -> str:
    mapping = {
        "safe": "#22c55e",
        "low": "#22c55e",
        "suspicious": "#eab308",
        "medium": "#f97316",
        "high": "#ef4444",
        "malicious": "#dc2626",
        "critical": "#7c3aed",
    }
    return mapping.get(classification.strip().lower(), "#6b7280")


def render_threat_gauge(score: int, classification: str, height: int = 200):
    import plotly.graph_objects as go

    color = get_severity_color(classification)

    fig = go.Figure(go.Indicator(
        mode="gauge+number+delta",
        value=score,
        domain={"x": [0, 1], "y": [0, 1]},
        number={"font": {"size": 48, "color": color, "family": "monospace"}},
        title={
            "text": f"<b>{classification}</b>",
            "font": {"size": 20, "color": color, "family": "sans-serif"},
        },
        gauge={
            "axis": {"range": [0, 100], "tickwidth": 1, "tickcolor": "#94a3b8"},
            "bar": {"color": color, "thickness": 0.6},
            "bgcolor": "rgba(0,0,0,0)",
            "borderwidth": 0,
            "steps": [
                {"range": [0, 30], "color": "rgba(34,197,94,0.15)"},
                {"range": [30, 60], "color": "rgba(234,179,8,0.15)"},
                {"range": [60, 100], "color": "rgba(239,68,68,0.15)"},
            ],
            "threshold": {
                "line": {"color": color, "width": 4},
                "thickness": 0.75,
                "value": score,
            },
        },
    ))

    fig.update_layout(
        height=height,
        margin={"l": 20, "r": 20, "t": 60, "b": 0},
        paper_bgcolor="rgba(0,0,0,0)",
        font={"color": "#e2e8f0"},
    )

    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})


def render_metric_card(label: str, value: str, delta: Optional[str] = None):
    st.markdown(
        f"""
        <div style="
            background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
            border: 1px solid #334155;
            border-radius: 12px;
            padding: 20px;
            margin-bottom: 10px;
        ">
            <div style="color: #94a3b8; font-size: 13px; font-weight: 500; text-transform: uppercase; letter-spacing: 0.5px;">
                {label}
            </div>
            <div style="color: #f1f5f9; font-size: 28px; font-weight: 700; margin-top: 4px;">
                {value}
            </div>
            {f'<div style="color: #22c55e; font-size: 13px; margin-top: 2px;">{delta}</div>' if delta else ''}
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_severity_badge(classification: str):
    color = get_severity_color(classification)
    st.markdown(
        f"""
        <span style="
            display: inline-block;
            background: {color}22;
            color: {color};
            border: 1px solid {color}44;
            border-radius: 20px;
            padding: 4px 16px;
            font-size: 14px;
            font-weight: 600;
        ">{classification.upper()}</span>
        """,
        unsafe_allow_html=True,
    )


def render_info_table(data: List[List[str]], headers: Optional[List[str]] = None):
    if headers:
        table_data = [headers] + data
    else:
        table_data = data

    header_html = ""
    if headers:
        header_html = (
            "<thead><tr>" + "".join(
                f"<th style='padding:10px 16px;text-align:left;font-weight:600;"
                f"color:#f1f5f9;background:#1e293b;border-bottom:2px solid #334155;"
                f"font-size:13px;'>{h}</th>" for h in headers
            ) + "</tr></thead>"
        )

    rows_html = ""
    for i, row in enumerate(data):
        bg = "#0f172a" if i % 2 == 0 else "#1a2332"
        rows_html += "<tr>" + "".join(
            f"<td style='padding:8px 16px;color:#cbd5e1;background:{bg};"
            f"border-bottom:1px solid #1e293b;font-size:13px;'>{c}</td>" for c in row
        ) + "</tr>"

    st.markdown(
        f"""
        <div style="overflow-x:auto;border:1px solid #334155;border-radius:10px;">
            <table style="width:100%;border-collapse:collapse;font-family:monospace;">
                {header_html}
                <tbody>{rows_html}</tbody>
            </table>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_section_header(title: str, icon: str = "📋"):
    st.markdown(
        f"""
        <div style="
            background: linear-gradient(90deg, #1e293b 0%, transparent 100%);
            border-left: 4px solid #3b82f6;
            padding: 12px 20px;
            margin: 20px 0 12px 0;
            border-radius: 0 8px 8px 0;
        ">
            <span style="font-size: 18px; font-weight: 600; color: #f1f5f9;">
                {icon} {title}
            </span>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_risk_breakdown(breakdown: Dict[str, Any]):
    if not breakdown:
        st.info("No scoring breakdown available.")
        return

    chart_data = []
    for comp_name, comp_info in breakdown.items():
        chart_data.append({
            "component": comp_name,
            "score": comp_info.get("raw_score", 0),
            "weight": comp_info.get("relative_weight_percent", 0),
            "contribution": comp_info.get("contribution", 0),
        })

    import plotly.graph_objects as go

    names = [c["component"] for c in chart_data]
    scores = [c["score"] for c in chart_data]
    weights = [c["weight"] for c in chart_data]
    contributions = [c["contribution"] for c in chart_data]

    fig = go.Figure(data=[
        go.Bar(name="Raw Score", x=names, y=scores, marker_color="#3b82f6",
               text=scores, textposition="outside", textfont={"color": "#3b82f6"}),
        go.Bar(name="Weight (%)", x=names, y=weights, marker_color="#8b5cf6",
               text=weights, textposition="outside", textfont={"color": "#8b5cf6"}),
        go.Bar(name="Contribution", x=names, y=contributions, marker_color="#22c55e",
               text=[f"{c:.1f}" for c in contributions], textposition="outside",
               textfont={"color": "#22c55e"}),
    ])

    fig.update_layout(
        barmode="group",
        height=300,
        margin={"l": 40, "r": 20, "t": 20, "b": 40},
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": "#94a3b8", "size": 11},
        xaxis={"gridcolor": "#1e293b"},
        yaxis={"gridcolor": "#1e293b"},
        legend={"font": {"color": "#cbd5e1"}},
    )

    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})


def render_ai_section(
    executive_summary: str,
    threat_assessment: str,
    risk_factors: List[str],
    mitre_mapping: List[Dict[str, str]],
    recommended_actions: List[str],
    soc_notes: str,
):
    render_section_header("AI Threat Analysis", icon="🤖")

    if executive_summary:
        st.markdown("### Executive Summary")
        st.markdown(
            f"<div style='background:#1e293b;border-radius:10px;padding:16px;"
            f"border-left:4px solid #3b82f6;color:#e2e8f0;line-height:1.6;'>"
            f"{executive_summary}</div>",
            unsafe_allow_html=True,
        )

    if threat_assessment:
        st.markdown("### Threat Assessment")
        st.markdown(
            f"<div style='background:#1e293b;border-radius:10px;padding:16px;"
            f"border-left:4px solid #f97316;color:#e2e8f0;line-height:1.6;'>"
            f"{threat_assessment}</div>",
            unsafe_allow_html=True,
        )

    if risk_factors:
        st.markdown("### Risk Factors")
        for rf in risk_factors:
            st.markdown(
                f"<div style='background:#1e293b;border-radius:8px;padding:10px 14px;"
                f"margin:4px 0;border-left:3px solid #ef4444;color:#fca5a5;font-size:14px;'>"
                f"⚠️ {rf}</div>",
                unsafe_allow_html=True,
            )

    if mitre_mapping:
        st.markdown("### MITRE ATT&CK Mapping")
        mitre_data = []
        for m in mitre_mapping:
            mitre_data.append([
                m.get("tactic", ""),
                m.get("technique_id", ""),
                m.get("technique_name", ""),
                m.get("description", "")[:80] + "..." if len(m.get("description", "")) > 80 else m.get("description", ""),
            ])
        render_info_table(
            mitre_data,
            headers=["Tactic", "Technique ID", "Technique Name", "Description"],
        )

    if recommended_actions:
        st.markdown("### Recommended Actions")
        for i, action in enumerate(recommended_actions, 1):
            st.markdown(
                f"<div style='background:#0f172a;border-radius:8px;padding:10px 14px;"
                f"margin:4px 0;border-left:3px solid #22c55e;color:#86efac;font-size:14px;'>"
                f"<b>{i}.</b> {action}</div>",
                unsafe_allow_html=True,
            )

    if soc_notes:
        st.markdown("### SOC Analyst Notes")
        st.markdown(
            f"<div style='background:#1e293b;border-radius:10px;padding:16px;"
            f"border-left:4px solid #8b5cf6;color:#c4b5fd;line-height:1.6;font-size:13px;'>"
            f"📝 {soc_notes}</div>",
            unsafe_allow_html=True,
        )


def render_warning_banner(warnings: List[str]):
    if not warnings:
        return
    for w in warnings:
        st.warning(w, icon="⚠️")
