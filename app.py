import streamlit as st
import pandas as pd
import plotly.express as px
from analyzer import analyze_logs

st.set_page_config(
    page_title="Mini SOC Log Analyzer",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Mini SOC Log Analyzer & Alert Dashboard")
st.caption("Supports both Linux SSH auth logs and Wi-Fi/Router MAC logs.")

# --- Sidebar Controls ---
st.sidebar.header("Upload & Filters")
uploaded_file = st.sidebar.file_uploader(
    "Upload a log file (.log or .txt)",
    type=["log", "txt"]
)

if uploaded_file is not None:
    log_text = uploaded_file.read().decode("utf-8", errors="ignore")
else:
    st.info("Upload a `.log` or `.txt` file from the sidebar to start analyzing.")
    st.stop()

# Run multi-format analyzer
events_df, alerts_df = analyze_logs(log_text)

if events_df.empty and alerts_df.empty:
    st.warning("No matching SSH or Wi-Fi log entries found in the uploaded file.")
    st.stop()

# Source filter
available_sources = sorted(events_df["source"].unique().tolist()) if not events_df.empty else []
source_options = ["All"] + available_sources
selected_source = st.sidebar.selectbox("Filter by Log Source", source_options)

# Severity filter
available_severities = (
    sorted(alerts_df["severity"].unique().tolist())
    if not alerts_df.empty else []
)
selected_severities = st.sidebar.multiselect(
    "Filter by Alert Severity",
    options=available_severities,
    default=available_severities
)

# Apply filters
filtered_events = events_df.copy()
filtered_alerts = alerts_df.copy()

if selected_source != "All":
    if not filtered_events.empty:
        filtered_events = filtered_events[filtered_events["source"] == selected_source]
    if not filtered_alerts.empty:
        filtered_alerts = filtered_alerts[filtered_alerts["source"] == selected_source]

if not filtered_alerts.empty and selected_severities:
    filtered_alerts = filtered_alerts[filtered_alerts["severity"].isin(selected_severities)]
elif not filtered_alerts.empty and not selected_severities:
    filtered_alerts = filtered_alerts.iloc[0:0]

# --- KPI Metrics ---
col1, col2, col3, col4 = st.columns(4)
col1.metric("Total Events", len(filtered_events))
col2.metric("Total Alerts", len(filtered_alerts))

high_crit_count = 0
if not filtered_alerts.empty:
    high_crit_count = filtered_alerts["severity"].isin(["CRITICAL", "HIGH"]).sum()
col3.metric("Critical / High Alerts", int(high_crit_count))
col4.metric("Active Sources", len(available_sources))

st.divider()

# --- Alerts Section ---
st.subheader("🚨 Detected Alerts")
if not filtered_alerts.empty:
    col_table, col_chart = st.columns([3, 2])
    with col_table:
        st.dataframe(filtered_alerts, use_container_width=True, hide_index=True)

    with col_chart:
        chart_data = (
            filtered_alerts.groupby(["source", "severity"])
            .size()
            .reset_index(name="count")
        )
        fig = px.bar(
            chart_data,
            x="source",
            y="count",
            color="severity",
            barmode="group",
            title="Alerts by Source & Severity",
            color_discrete_map={
                "CRITICAL": "#FF4B4B",
                "HIGH": "#FF8C00",
                "MEDIUM": "#FFD700",
                "LOW": "#4DA6FF"
            }
        )
        st.plotly_chart(fig, use_container_width=True)
else:
    st.success("No alerts match the current filter selection.")
# --- Wi-Fi User Connection / Disconnection Summary ---
if not filtered_events.empty:
    wifi_events = filtered_events[filtered_events["source"] == "Wi-Fi"].copy()
    if not wifi_events.empty:
        st.subheader("📶 Wi-Fi Device Activity (Connect / Disconnect Count)")

        # Categorize each event as Connect or Disconnect
        wifi_events["status"] = wifi_events["event"].apply(
            lambda x: "Connected" if ("Add" in x or "Associated" in x) else "Disconnected"
        )

        # Group by MAC address (entity) and count
        summary_df = (
            wifi_events.groupby(["entity", "status"])
            .size()
            .unstack(fill_value=0)
            .reset_index()
        )

        # Ensure both columns always exist even if one type isn't in the log
        for col in ["Connected", "Disconnected"]:
            if col not in summary_df.columns:
                summary_df[col] = 0

        summary_df["Total Events"] = summary_df["Connected"] + summary_df["Disconnected"]
        summary_df = summary_df.rename(columns={"entity": "MAC Address"})
        summary_df = summary_df[["MAC Address", "Connected", "Disconnected", "Total Events"]]
        summary_df = summary_df.sort_values(by="Total Events", ascending=False)

        st.dataframe(summary_df, use_container_width=True, hide_index=True)
# --- Parsed Events Table ---
st.subheader("📄 Parsed Log Events")
if not filtered_events.empty:
    st.dataframe(filtered_events, use_container_width=True, hide_index=True)
else:
    st.write("No events match the selected source filter.")

# --- Raw Log Preview ---
with st.expander("View Raw Uploaded Log"):
    st.code(log_text, language="text")