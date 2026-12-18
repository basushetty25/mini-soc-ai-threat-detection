
import sqlite3
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

# --------------------------------------------------
# 1. PROJECT CONFIGURATION
# --------------------------------------------------

SRC_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SRC_DIR.parent
DATA_DIR = PROJECT_ROOT / "data"

DATABASE_FILE = DATA_DIR / "minisoc.db"
MITRE_FILE = DATA_DIR / "mitre_techniques.json"

sys.path.insert(0, str(SRC_DIR))

from ai_analyzer import analyze_alert


from database import create_database
from mitre_mapper import enrich_alerts


# --------------------------------------------------
# 2. PAGE CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="Mini SOC Dashboard",
    page_icon="ðŸ›¡ï¸",
    layout="wide",
    initial_sidebar_state="expanded"
)


# --------------------------------------------------
# 3. CUSTOM CSS
# --------------------------------------------------

st.markdown("""
<style>
    .main-title {
        font-size: 32px;
        font-weight: 700;
        margin-bottom: 0;
    }

    .subtitle {
        color: #9CA3AF;
        font-size: 14px;
        margin-top: 4px;
    }

    .section-title {
        font-size: 21px;
        font-weight: 600;
        margin-top: 20px;
    }

    div[data-testid="stMetric"] {
        background-color: rgba(128, 128, 128, 0.08);
        border: 1px solid rgba(128, 128, 128, 0.2);
        padding: 15px;
        border-radius: 10px;
    }
</style>
""", unsafe_allow_html=True)


# --------------------------------------------------
# 4. DATABASE LOADING
# --------------------------------------------------

@st.cache_data(ttl=10)
def load_alerts():
    create_database()

    if not DATABASE_FILE.exists():
        return pd.DataFrame()

    with sqlite3.connect(DATABASE_FILE) as connection:
        query = """
            SELECT
                id,
                timestamp,
                rule_id,
                severity,
                description,
                agent,
                process,
                command_line,
                mitre_id
            FROM alerts
            ORDER BY id DESC
        """

        return pd.read_sql_query(query, connection)


# --------------------------------------------------
# 5. HEADER
# --------------------------------------------------

st.markdown(
    '<p class="main-title">ðŸ›¡ï¸ Mini SOC Dashboard</p>',
    unsafe_allow_html=True
)

st.markdown(
    '<p class="subtitle">'
    'AI-Assisted Threat Detection and Incident Response'
    '</p>',
    unsafe_allow_html=True
)

st.divider()

# --------------------------------------------------
# 6. SIDEBAR
# --------------------------------------------------

st.sidebar.title("Mini SOC Navigation")

st.sidebar.info(
    "Security monitoring dashboard for Wazuh alerts."
)

if st.sidebar.button("Refresh Dashboard", use_container_width=True):
    st.cache_data.clear()
    st.rerun()

st.sidebar.markdown("---")

st.sidebar.caption("Project: Mini SOC")
st.sidebar.caption("Detection Engine: Wazuh")
st.sidebar.caption("Database: SQLite")
st.sidebar.caption("Dashboard: Streamlit")


# --------------------------------------------------
# 7. LOAD DATA
# --------------------------------------------------

try:
    alerts = load_alerts()

except Exception as error:
    st.error(f"Database error: {error}")
    st.stop()


if alerts.empty:
    st.warning(
        "No security alerts found. "
        "Run your alert processor before opening the dashboard."
    )
    st.stop()


# --------------------------------------------------
# 8. DATA CLEANING
# --------------------------------------------------

alerts["severity"] = pd.to_numeric(
    alerts["severity"],
    errors="coerce"
).fillna(0).astype(int)

for column in [
    "timestamp",
    "rule_id",
    "description",
    "agent",
    "process",
    "command_line",
    "mitre_id"
]:
    alerts[column] = alerts[column].fillna("")


# --------------------------------------------------
# 9. MITRE ATT&CK ENRICHMENT
# --------------------------------------------------

try:
    alerts = enrich_alerts(alerts)

except FileNotFoundError:
    st.error(
        "MITRE reference file not found: "
        "data/mitre_techniques.json"
    )
    st.stop()

except Exception as error:
    st.error(f"MITRE mapping error: {error}")
    st.stop()


# --------------------------------------------------
# 10. SECURITY METRICS
# --------------------------------------------------

total_alerts = len(alerts)

high_alerts = int(
    (alerts["severity"] >= 12).sum()
)

medium_alerts = int(
    alerts["severity"].between(7, 11).sum()
)

low_alerts = int(
    (alerts["severity"] <= 6).sum()
)

mapped_alerts = int(
    alerts["technique_id"].notna().sum()
)

unique_agents = alerts["agent"].nunique()


st.markdown(
    '<p class="section-title">Security Overview</p>',
    unsafe_allow_html=True
)

col1, col2, col3, col4, col5 = st.columns(5)

col1.metric("Total Alerts", total_alerts)
col2.metric("High Severity", high_alerts)
col3.metric("Medium Severity", medium_alerts)
col4.metric("Low Severity", low_alerts)
col5.metric("MITRE Mapped", mapped_alerts)

st.caption(f"Monitored agents represented in alerts: {unique_agents}")

st.divider()


# --------------------------------------------------
# 11. SEVERITY DISTRIBUTION
# --------------------------------------------------

st.markdown(
    '<p class="section-title">Alert Severity Distribution</p>',
    unsafe_allow_html=True
)

severity_counts = (
    alerts["severity"]
    .value_counts()
    .sort_index()
)

severity_chart = pd.DataFrame({
    "Severity Level": severity_counts.index.astype(str),
    "Alert Count": severity_counts.values
})

chart_col, summary_col = st.columns([2, 1])

with chart_col:
    st.bar_chart(
        severity_chart,
        x="Severity Level",
        y="Alert Count"
    )

with summary_col:
    st.markdown("**Severity classification**")
    st.write("High: 12 and above")
    st.write("Medium: 7â€“11")
    st.write("Low: 0â€“6")

    st.metric(
        "Average Severity",
        f"{alerts['severity'].mean():.2f}"
    )

st.divider()


# --------------------------------------------------
# 12. MITRE ATT&CK ANALYSIS
# --------------------------------------------------

st.markdown(
    '<p class="section-title">MITRE ATT&CK Analysis</p>',
    unsafe_allow_html=True
)

mitre_alerts = alerts[
    alerts["technique_id"].notna()
].copy()

if mitre_alerts.empty:
    st.info(
        "No mapped MITRE techniques found in stored alerts."
    )

else:
    tactic_counts = (
        mitre_alerts["tactic"]
        .value_counts()
        .rename_axis("Tactic")
        .reset_index(name="Alert Count")
    )

    mitre_col1, mitre_col2 = st.columns(2)

    with mitre_col1:
        st.markdown("**Alerts by MITRE tactic**")

        st.bar_chart(
            tactic_counts,
            x="Tactic",
            y="Alert Count"
        )

    with mitre_col2:
        st.markdown("**Detected MITRE techniques**")

        st.dataframe(
            mitre_alerts[
                [
                    "technique_id",
                    "technique_name",
                    "tactic",
                    "rule_id",
                    "severity"
                ]
            ],
            use_container_width=True,
            hide_index=True
        )

st.divider()


# --------------------------------------------------
# 13. ALERT SEARCH AND FILTERS
# --------------------------------------------------

st.markdown(
    '<p class="section-title">Alert Investigation</p>',
    unsafe_allow_html=True
)

filter_col1, filter_col2, filter_col3, filter_col4 = st.columns(4)

with filter_col1:
    severity_options = sorted(
        alerts["severity"].unique().tolist()
    )

    selected_severity = st.selectbox(
        "Severity",
        ["All"] + severity_options
    )

with filter_col2:
    rule_options = sorted(
        alerts["rule_id"].astype(str).unique().tolist()
    )

    selected_rule = st.selectbox(
        "Wazuh Rule ID",
        ["All"] + rule_options
    )

with filter_col3:
    agent_options = sorted(
        alerts["agent"].astype(str).unique().tolist()
    )

    selected_agent = st.selectbox(
        "Agent",
        ["All"] + agent_options
    )

with filter_col4:
    technique_options = sorted(
        mitre_alerts["technique_id"].dropna().unique().tolist()
    )

    selected_technique = st.selectbox(
        "MITRE Technique",
        ["All"] + technique_options
    )


# --------------------------------------------------
# 14. APPLY FILTERS
# --------------------------------------------------

filtered = alerts.copy()

if selected_severity != "All":
    filtered = filtered[
        filtered["severity"] == selected_severity
    ]

if selected_rule != "All":
    filtered = filtered[
        filtered["rule_id"].astype(str) == selected_rule
    ]

if selected_agent != "All":
    filtered = filtered[
        filtered["agent"].astype(str) == selected_agent
    ]

if selected_technique != "All":
    filtered = filtered[
        filtered["technique_id"] == selected_technique
    ]


st.markdown(
    f"**Matching security alerts: {len(filtered)}**"
)

display_columns = [
    "id",
    "timestamp",
    "rule_id",
    "severity",
    "description",
    "agent",
    "process",
    "mitre_id",
    "technique_name",
    "tactic"
]

st.dataframe(
    filtered[display_columns],
    use_container_width=True,
    hide_index=True
)

st.divider()


# --------------------------------------------------
# 15. RECENT SECURITY EVENTS
# --------------------------------------------------

st.markdown(
    '<p class="section-title">Recent Security Events</p>',
    unsafe_allow_html=True
)

st.dataframe(
    alerts.head(10)[display_columns],
    use_container_width=True,
    hide_index=True
)


# --------------------------------------------------
# 16. ALERT DETAILS
# --------------------------------------------------

st.divider()

st.markdown(
    '<p class="section-title">Alert Details</p>',
    unsafe_allow_html=True
)

if not filtered.empty:

    alert_ids = filtered["id"].tolist()

    selected_alert_id = st.selectbox(
        "Select database alert ID",
        alert_ids
    )

    selected_alert = filtered[
        filtered["id"] == selected_alert_id
    ].iloc[0]

    detail_col1, detail_col2 = st.columns(2)

    with detail_col1:
        st.write("**Wazuh Rule ID:**", selected_alert["rule_id"])
        st.write("**Severity:**", selected_alert["severity"])
        st.write("**Agent:**", selected_alert["agent"])
        st.write("**Process:**", selected_alert["process"])

    with detail_col2:
        st.write("**MITRE ID:**", selected_alert["mitre_id"])
        st.write(
            "**Technique:**",
            selected_alert["technique_name"]
        )
        st.write("**Tactic:**", selected_alert["tactic"])

    st.write("**Description:**")
    st.write(selected_alert["description"])

    st.write("**Command Line:**")
    st.code(
        selected_alert["command_line"] or "Not available",
        language="text"
    )

else:
    st.info("No alert details available for the selected filters.")


# --------------------------------------------------
# 17. AI-ASSISTED ALERT ANALYSIS
# --------------------------------------------------

if not filtered.empty:
    st.divider()
    st.subheader("AI-Assisted Alert Analysis")
    st.warning(
        "AI analysis is advisory. Verify findings using "
        "Wazuh logs and other investigation evidence."
    )

    if st.button("Analyze Selected Alert with Local AI", type="primary"):
        with st.spinner("Ollama is analyzing the selected security alert..."):
            analysis = analyze_alert(selected_alert.to_dict())

        st.markdown("### AI Analysis")
        st.markdown(analysis)

# --------------------------------------------------
# 17. FOOTER
# --------------------------------------------------

st.divider()

st.caption(
    "Mini SOC | Wazuh + Python + SQLite + Streamlit + MITRE ATT&CK"
)

st.caption(
    "Educational cybersecurity monitoring project. "
    "Alert data is displayed from the local SQLite database."
)



