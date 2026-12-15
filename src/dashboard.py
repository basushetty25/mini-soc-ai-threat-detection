
import sqlite3
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

# Allow Python to import database.py from the src folder
SRC_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SRC_DIR.parent
sys.path.insert(0, str(SRC_DIR))

from database import create_database, DATABASE_FILE


st.set_page_config(
    page_title="Mini SOC Dashboard",
    page_icon="🛡️",
    layout="wide"
)


@st.cache_data
def load_alerts():
    create_database()

    with sqlite3.connect(DATABASE_FILE) as connection:
        query = """
            SELECT id, timestamp, rule_id, severity,
                   description, agent, process,
                   command_line, mitre_id
            FROM alerts
            ORDER BY id DESC
        """
        return pd.read_sql_query(query, connection)


st.title("Mini SOC — Security Operations Dashboard")
st.caption("AI-Assisted Threat Detection and Incident Response")

if st.sidebar.button("Refresh dashboard"):
    st.cache_data.clear()

try:
    alerts = load_alerts()
except Exception as error:
    st.error(f"Could not load the database: {error}")
    st.stop()


if alerts.empty:
    st.warning("No alerts found. Run your alert processor first.")
    st.stop()


# Clean severity values for calculations and filtering
alerts["severity"] = pd.to_numeric(
    alerts["severity"], errors="coerce"
).fillna(0).astype(int)

total_alerts = len(alerts)
high_alerts = int((alerts["severity"] >= 12).sum())
medium_alerts = int(
    alerts["severity"].between(7, 11).sum()
)
low_alerts = int((alerts["severity"] <= 6).sum())


# Metrics
st.subheader("Security Overview")

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Alerts", total_alerts)
col2.metric("High Severity", high_alerts)
col3.metric("Medium Severity", medium_alerts)
col4.metric("Low Severity", low_alerts)

st.divider()


# Severity chart
st.subheader("Alert Distribution by Severity")

severity_counts = (
    alerts["severity"]
    .value_counts()
    .sort_index()
)

chart_data = pd.DataFrame({
    "Severity Level": severity_counts.index.astype(str),
    "Alert Count": severity_counts.values
})

st.bar_chart(
    chart_data,
    x="Severity Level",
    y="Alert Count"
)

st.divider()


# Filters
st.subheader("Search and Filter Alerts")

filter_col1, filter_col2, filter_col3 = st.columns(3)

with filter_col1:
    selected_severity = st.selectbox(
        "Filter by severity",
        ["All"] + sorted(
            alerts["severity"].unique().tolist()
        )
    )

with filter_col2:
    rule_options = sorted(
        alerts["rule_id"].dropna().astype(str).unique().tolist()
    )
    selected_rule = st.selectbox(
        "Filter by Wazuh rule ID",
        ["All"] + rule_options
    )

with filter_col3:
    agent_options = sorted(
        alerts["agent"].dropna().astype(str).unique().tolist()
    )
    selected_agent = st.selectbox(
        "Filter by agent",
        ["All"] + agent_options
    )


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


st.subheader(f"Security Alerts ({len(filtered)})")

st.dataframe(
    filtered,
    use_container_width=True,
    hide_index=True
)

st.caption(
    "Severity grouping used here: High = 12+, "
    "Medium = 7–11, Low = 0–6."
)

st.divider()

st.subheader("Recent Security Events")
st.dataframe(
    alerts.head(10),
    use_container_width=True,
    hide_index=True
)

st.caption("Mini SOC | Local SQLite database")
