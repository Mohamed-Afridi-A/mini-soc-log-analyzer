import re
from collections import defaultdict

LOG_FILE = "sample_auth.log"

def parse_log_lines(lines):
    events = []
    alerts = []
    failed_attempts = defaultdict(list)

    failed_pattern = re.compile(
        r"^(?P<time>\w+\s+\d+\s+\d+:\d+:\d+).*Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
    )
    accepted_pattern = re.compile(
        r"^(?P<time>\w+\s+\d+\s+\d+:\d+:\d+).*Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
    )

    for line in lines:
        line = line.strip()
        if not line:
            continue

        # 1. Check failed logins
        fail_match = failed_pattern.search(line)
        if fail_match:
            time = fail_match.group("time")
            user = fail_match.group("user")
            ip = fail_match.group("ip")
            is_invalid = "invalid user" in line

            events.append({
                "time": time,
                "status": "FAILED",
                "user": user,
                "ip": ip,
                "raw": line
            })

            failed_attempts[ip].append(user)

            if is_invalid:
                alerts.append({
                    "severity": "MEDIUM",
                    "type": "Invalid User Probe",
                    "ip": ip,
                    "time": time,
                    "details": f"Attempted login with non-existent user '{user}'"
                })
            continue

        # 2. Check accepted logins
        acc_match = accepted_pattern.search(line)
        if acc_match:
            time = acc_match.group("time")
            user = acc_match.group("user")
            ip = acc_match.group("ip")

            events.append({
                "time": time,
                "status": "ACCEPTED",
                "user": user,
                "ip": ip,
                "raw": line
            })

            if user == "root":
                alerts.append({
                    "severity": "HIGH",
                    "type": "Root Login Success",
                    "ip": ip,
                    "time": time,
                    "details": f"Successful privileged login as 'root' from {ip}"
                })

    # 3. Brute-Force Detection (3 or more failed attempts from same IP)
    for ip, users in failed_attempts.items():
        if len(users) >= 3:
            alerts.append({
                "severity": "CRITICAL",
                "type": "SSH Brute-Force",
                "ip": ip,
                "time": "Multiple",
                "details": f"{len(users)} failed login attempts (users: {', '.join(set(users))})"
            })

    return events, alerts


def parse_logs(file_path=LOG_FILE):
    with open(file_path, "r") as f:
        return parse_log_lines(f)


if __name__ == "__main__":
    events, alerts = parse_logs()
    print(f"Total Events Parsed: {len(events)}")
    print(f"Total Alerts Generated: {len(alerts)}\n")
    print("=== SECURITY ALERTS ===")
    for alert in alerts:
        print(f"[{alert['severity']}] {alert['type']} | IP: {alert['ip']} | {alert['details']}")