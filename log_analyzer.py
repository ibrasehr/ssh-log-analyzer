import argparse
import csv
import json
import re
from collections import Counter
from pathlib import Path

FAIL_RE = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")
ACCEPT_RE = re.compile(r"Accepted \S+ for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")


def parse_args():
    parser = argparse.ArgumentParser(description="Analyze OpenSSH auth.log files.")
    parser.add_argument("logfile", help="Path to auth.log")
    parser.add_argument("--threshold", type=int, default=5, help="Failed attempts to flag an IP (default: 5)")
    parser.add_argument("--top", type=int, default=5, help="Top targeted usernames to display (default: 5)")
    parser.add_argument("--export", help="Optional output path (.json or .csv)")
    return parser.parse_args()


def export_report(path_str: str, suspected_ips: dict, top_users: list, alerts: list):
    path = Path(path_str)
    if path.suffix.lower() == ".json":
        payload = {
            "suspected_ips": suspected_ips,
            "top_usernames": [{"user": u, "count": c} for u, c in top_users],
            "compromise_alerts": alerts,
        }
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    elif path.suffix.lower() == ".csv":
        with path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["ip", "failed_attempts", "compromise_alert"])
            writer.writeheader()
            alert_ips = {a["ip"] for a in alerts}
            for ip, count in suspected_ips.items():
                writer.writerow({
                    "ip": ip,
                    "failed_attempts": count,
                    "compromise_alert": ip in alert_ips,
                })
    else:
        raise ValueError("Unsupported --export format. Use .json or .csv")


def main():
    args = parse_args()

    fail_counts = Counter()
    user_counts = Counter()
    alerts = []

    with open(args.logfile, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if m := FAIL_RE.search(line):
                ip = m.group("ip")
                user = m.group("user")
                fail_counts[ip] += 1
                user_counts[user] += 1
            elif m := ACCEPT_RE.search(line):
                ip = m.group("ip")
                user = m.group("user")
                if fail_counts[ip] >= args.threshold:
                    alerts.append({"user": user, "ip": ip})

    suspected_ips = {ip: count for ip, count in fail_counts.items() if count >= args.threshold}
    top_users = user_counts.most_common(args.top)

    print("Suspected brute-force IPs:")
    for ip, count in suspected_ips.items():
        print(f"  {ip}: {count} failed attempts")
    print("Most targeted usernames:", top_users)
    for alert in alerts:
        print(f"ALERT: successful login as '{alert['user']}' from {alert['ip']} after many failures")

    if args.export:
        export_report(args.export, suspected_ips, top_users, alerts)


if __name__ == "__main__":
    main()