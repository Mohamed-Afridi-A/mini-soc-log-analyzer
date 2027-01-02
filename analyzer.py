import re
from collections import defaultdict
import pandas as pd

# Regex patterns
SSH_FAILED_RE = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)")
SSH_INVALID_RE = re.compile(r"Invalid user (\S+) from (\d+\.\d+\.\d+\.\d+)")
SSH_ACCEPTED_RE = re.compile(r"Accepted \S+ for (\S+) from (\d+\.\d+\.\d+\.\d+)")
WIFI_EVENT_RE = re.compile(
    r"(Del Client|Add Client|Associated|Disassociated)\s*:\s*MAC\s*:\s*([0-9A-Fa-f:]{17})",
    re.IGNORECASE,
)


def analyze_logs(log_text: str) -> tuple[pd.DataFrame, pd.DataFrame]:
    """
    Analyzes both Linux SSH auth logs and Wi-Fi/Router MAC logs.
    Returns (events_df, alerts_df).
    """
    events = []
    alerts = []

    ssh_failed_counts = defaultdict(int)
    wifi_del_counts = defaultdict(int)

    for line_no, raw_line in enumerate(log_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue

        # --- 1. Linux SSH Log Checks ---
        if m := SSH_FAILED_RE.search(line):
            user, ip = m.groups()
            ssh_failed_counts[ip] += 1
            events.append({
                "line": line_no, "source": "SSH", "event": "Failed Password",
                "entity": f"{user} ({ip})", "raw": line
            })
            continue

        if m := SSH_INVALID_RE.search(line):
            user, ip = m.groups()
            events.append({
                "line": line_no, "source": "SSH", "event": "Invalid User",
                "entity": f"{user} ({ip})", "raw": line
            })
            alerts.append({
                "severity": "MEDIUM",
                "source": "SSH",
                "type": "Invalid User Probe",
                "entity": ip,
                "details": f"Attempted login with invalid user '{user}'."
            })
            continue

        if m := SSH_ACCEPTED_RE.search(line):
            user, ip = m.groups()
            events.append({
                "line": line_no, "source": "SSH", "event": "Accepted Login",
                "entity": f"{user} ({ip})", "raw": line
            })
            if user == "root":
                alerts.append({
                    "severity": "HIGH",
                    "source": "SSH",
                    "type": "Root Login Success",
                    "entity": ip,
                    "details": f"Direct root login accepted from {ip}."
                })
            continue

        # --- 2. Wi-Fi / Router Log Checks ---
        if m := WIFI_EVENT_RE.search(line):
            action, mac = m.group(1).title(), m.group(2).upper()
            events.append({
                "line": line_no, "source": "Wi-Fi", "event": action,
                "entity": mac, "raw": line
            })

            if "Del Client" in action or "Disassociated" in action:
                wifi_del_counts[mac] += 1
            elif "Add Client" in action or "Associated" in action:
                alerts.append({
                    "severity": "MEDIUM",
                    "source": "Wi-Fi",
                    "type": "New Device Connected",
                    "entity": mac,
                    "details": f"Device {mac} connected ({action}). Verify if authorized."
                })

    # --- 3. Aggregated / Threshold Alerts ---
    for ip, count in ssh_failed_counts.items():
        if count >= 3:
            alerts.append({
                "severity": "CRITICAL",
                "source": "SSH",
                "type": "SSH Brute Force",
                "entity": ip,
                "details": f"{count} failed SSH login attempts from {ip}."
            })

    for mac, count in wifi_del_counts.items():
        if count >= 3:
            alerts.append({
                "severity": "HIGH",
                "source": "Wi-Fi",
                "type": "Frequent Disconnect / Deauth",
                "entity": mac,
                "details": f"Device {mac} disconnected {count} times. Possible deauth or weak signal."
            })
        else:
            alerts.append({
                "severity": "LOW",
                "source": "Wi-Fi",
                "type": "Client Disconnected",
                "entity": mac,
                "details": f"Device {mac} disconnected {count} time(s)."
            })

    return pd.DataFrame(events), pd.DataFrame(alerts)