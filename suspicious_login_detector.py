from collections import Counter, defaultdict
from pathlib import Path

LOG_FILE = Path("sample_login_events.log")
REPORT_FILE = Path("detection_report.txt")
FAILED_THRESHOLD = 4
MULTI_ACCOUNT_THRESHOLD = 3

def parse_event(line):
    parts = line.strip().split()
    if len(parts) < 4:
        return None
    timestamp = parts[0]
    event_type = parts[1]
    fields = {}
    for item in parts[2:]:
        if "=" in item:
            key, value = item.split("=", 1)
            fields[key] = value
    return {
        "timestamp": timestamp,
        "event": event_type,
        "user": fields.get("user", "unknown"),
        "ip": fields.get("ip", "unknown"),
    }

def load_events():
    events = []
    with LOG_FILE.open("r", encoding="utf-8") as file:
        for line in file:
            if not line.strip() or line.startswith("#"):
                continue
            event = parse_event(line)
            if event:
                events.append(event)
    return events

def detect(events):
    failed_by_ip = Counter()
    users_by_ip = defaultdict(set)
    alerts = []

    for event in events:
        ip = event["ip"]
        user = event["user"]

        if event["event"] == "LOGIN_FAILED":
            failed_by_ip[ip] += 1
            users_by_ip[ip].add(user)

        elif event["event"] == "LOGIN_SUCCESS":
            if failed_by_ip[ip] >= FAILED_THRESHOLD:
                alerts.append({
                    "severity": "HIGH",
                    "rule": "Success After Repeated Failures",
                    "ip": ip,
                    "user": user,
                    "details": f"Successful login occurred after {failed_by_ip[ip]} failed attempts from the same IP.",
                })

    for ip, count in failed_by_ip.items():
        if count >= FAILED_THRESHOLD:
            alerts.append({
                "severity": "MEDIUM",
                "rule": "Repeated Failed Logins",
                "ip": ip,
                "user": "-",
                "details": f"{count} failed login attempts observed.",
            })

    for ip, users in users_by_ip.items():
        if len(users) >= MULTI_ACCOUNT_THRESHOLD:
            alerts.append({
                "severity": "HIGH",
                "rule": "Multi-Account Targeting",
                "ip": ip,
                "user": ", ".join(sorted(users)),
                "details": f"Authentication failures targeted {len(users)} distinct accounts.",
            })

    return alerts

def build_report(events, alerts):
    lines = [
        "PYTHON SUSPICIOUS LOGIN DETECTOR",
        "=" * 38,
        "",
        f"Events analyzed: {len(events)}",
        f"Alerts generated: {len(alerts)}",
        "",
    ]

    if not alerts:
        lines.append("No suspicious patterns met the configured thresholds.")
    else:
        for index, alert in enumerate(alerts, start=1):
            lines.extend([
                f"Alert {index}",
                f"Severity: {alert['severity']}",
                f"Rule:     {alert['rule']}",
                f"IP:       {alert['ip']}",
                f"User(s):  {alert['user']}",
                f"Details:  {alert['details']}",
                "-" * 38,
            ])

    lines.extend([
        "",
        "Analyst note: Detection rules identify activity for review. An alert does not by itself prove malicious behavior."
    ])
    return "\n".join(lines)

def main():
    if not LOG_FILE.exists():
        print(f"Log file not found: {LOG_FILE}")
        return
    events = load_events()
    alerts = detect(events)
    report = build_report(events, alerts)
    REPORT_FILE.write_text(report, encoding="utf-8")
    print(report)

if __name__ == "__main__":
    main()
