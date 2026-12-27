import streamlit as st
from collections import Counter
from analyzer import parse_logs, parse_log_lines
import csv
import io

st.set_page_config(page_title="Mini SOC Dashboard", page_icon="🛡️", layout="wide")

st.title("🛡️ Mini SOC Log Analyzer & Alert Dashboard")
st.caption("Real-time SSH Authentication Log Analysis & Threat Detection")

# Sidebar File Upload
st.sidebar.header("📂 Log Source")
uploaded_file = st.sidebar.file_uploader("Upload SSH auth log (.log / .txt)", type=["log", "txt"])

if uploaded_file is not None:
    lines = uploaded_file.read().decode("utf-8", errors="ignore").splitlines()
    events, alerts = parse_log_lines(lines)
    st.sidebar.success(f"Analyzing: {uploaded_file.name}")
else:
    events, alerts = parse_logs("sample_auth.log")
    st.sidebar.info("Using default: sample_auth.log")

# Top Metrics
col1, col2, col3, col4 = st.columns(4)
col1.metric("Total Events Parsed", len(events))
col2.metric("Total Security Alerts", len(alerts))
col3.metric("Critical Threats", sum(1 for a in alerts if a["severity"] == "CRITICAL"))
col4.metric("Failed Logins", sum(1 for e in events if e["status"] == "FAILED"))

st.divider()

# Simple Fast Breakdown
chart_col1, chart_col2 = st.columns(2)

with chart_col1:
    st.subheader("Alerts by Severity")
    sev_counts = Counter(a["severity"] for a in alerts)
    if sev_counts:
        for sev, count in sev_counts.items():
            st.write(f"**{sev}**: {count}")
            st.progress(count / len(alerts))
    else:
        st.info("No alerts detected.")

with chart_col2:
    st.subheader("Login Events by Status")
    stat_counts = Counter(e["status"] for e in events)
    if stat_counts:
        for stat, count in stat_counts.items():
            st.write(f"**{stat}**: {count}")
            st.progress(count / len(events))
    else:
        st.info("No events parsed.")

st.divider()

# Top Attacker IPs
st.subheader("🎯 Top Attacker IPs (Failed Logins)")
failed_ips = Counter(e["ip"] for e in events if e["status"] == "FAILED")
if failed_ips:
    st.table([{"IP Address": ip, "Failed Attempts": count} for ip, count in failed_ips.most_common(5)])
else:
    st.info("No failed login IPs found.")

st.divider()

# Alerts Table + CSV Download Button
st.subheader("🚨 Security Alerts")
if alerts:
    st.table(alerts)

    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=["severity", "type", "ip", "time", "details"])
    writer.writeheader()
    writer.writerows(alerts)

    st.download_button(
        label="📥 Export Alerts as CSV",
        data=output.getvalue(),
        file_name="soc_security_alerts.csv",
        mime="text/csv"
    )
else:
    st.info("No suspicious activity found in this log.")

with st.expander("View All Parsed Log Events"):
    if events:
        st.table(events)
    else:
        st.info("No valid SSH login events found.")