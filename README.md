# 🛡️ Mini SOC Log Analyzer & Alert Dashboard

A lightweight Python & Streamlit dashboard for analyzing Linux SSH authentication logs and detecting suspicious activity.

## Features
- Parses SSH `auth.log` entries (Accepted & Failed logins)
- Detects **SSH Brute-Force attacks**, **Invalid User Probes**, and **Root Logins**
- Shows **Top Attacker IPs** and severity breakdown
- Supports custom `.log` / `.txt` file uploads
- Exports generated security alerts as a **CSV report**
"Note: Because this standalone .exe is unsigned,
 Windows Smart App Control / Defender may show a warning on launch.
 You can also use the Live Web Demo or run it directly from source via streamlit run app.py."
## Run Locally
```bash
pip install -r requirements.txt
python -m streamlit run app.py
