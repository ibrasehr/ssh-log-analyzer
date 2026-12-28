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
    parser.add_argument(
        "--window",
        type=int,
        default=60,
        help="Sliding time window in seconds for brute-force detection (default: 60)",
    )
    parser.add_argument("--top", type=int, default=5, help="Top targeted usernames to display (default: 5)")
    parser.add_argument("--export", help="Optional output path (.json or .csv)")
    return parser.parse_args()


def export_report(path, window_seconds, suspected_ips, top_users, alerts):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)

    if p.suffix.lower() == ".json":
        payload = {
            "window_seconds": window_seconds,
            "suspected_ips": [
                {"ip": ip, "peak_window_failures": count}
                for ip, count in suspected_ips.items()
            ],
            "top_usernames": [
                {"username": user, "attempts": count}
                for user, count in top_users
            ],
            "compromise_alerts": alerts,
        }
        p.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    elif p.suffix.lower() == ".csv":
        with p.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["record_type", "ip", "username", "window_seconds", "count"])
            for ip, count in suspected_ips.items():
                writer.writerow(["suspected_ip", ip, "", window_seconds, count])
            for user, count in top_users:
                writer.writerow(["top_username", "", user, window_seconds, count])
            for alert in alerts:
                writer.writerow([
                    "compromise_alert",
                    alert["ip"],
                    alert["user"],
                    window_seconds,
                    alert["window_failures"],
                ])

    else:
        raise ValueError(f"Unsupported export extension: {p.suffix}; use .json or .csv")

from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta

TS_RE = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")


def parse_syslog_ts(line: str, ref_year: int = 2026):
    m = TS_RE.search(line)
    if not m:
        return None
    raw = re.sub(r"\s+", " ", m.group("ts").strip())
    dt = datetime.strptime(f"{ref_year} {raw}", "%Y %b %d %H:%M:%S")
    if dt > datetime.now() + timedelta(days=1):
        dt = dt.replace(year=ref_year - 1)
    return dt


def detect_windows(events, threshold: int, window_seconds: int):
    window = timedelta(seconds=window_seconds)
    timed = sorted(ts for ts, _ in events if ts is not None)
    untimed_count = sum(1 for ts, _ in events if ts is None)

    if not timed:
        return untimed_count, untimed_count >= threshold

    q = deque()
    peak = 0
    flagged = False

    for ts in timed:
        q.append(ts)
        while q and (ts - q[0]) > window:
            q.popleft()
        if len(q) > peak:
            peak = len(q)
        if len(q) >= threshold:
            flagged = True

    return peak, flagged

def main():
    args = parse_args()
    log_path = Path(args.log_file)
    events = parse_log_file(log_path)
    events.sort(key=lambda item: item[0])

    window = timedelta(seconds=args.window)
    fail_windows_ip = defaultdict(deque)
    fail_windows_ip_user = defaultdict(deque)
    suspected_ips = {}
    user_attempts = Counter()
    alerts = []
    seen_alerts = set()

    for ts, event_type, user, ip in events:
        if user:
            user_attempts[user] += 1

        if event_type == "fail":
            dq_ip = fail_windows_ip[ip]
            dq_ip.append(ts)
            while dq_ip and (ts - dq_ip[0]) > window:
                dq_ip.popleft()
            if len(dq_ip) >= args.threshold:
                suspected_ips[ip] = max(suspected_ips.get(ip, 0), len(dq_ip))

            dq_pair = fail_windows_ip_user[(ip, user)]
            dq_pair.append(ts)
            while dq_pair and (ts - dq_pair[0]) > window:
                dq_pair.popleft()

        elif event_type == "accept":
            dq_pair = fail_windows_ip_user[(ip, user)]
            while dq_pair and (ts - dq_pair[0]) > window:
                dq_pair.popleft()

            if len(dq_pair) >= args.threshold:
                alert_key = (ip, user)
                if alert_key not in seen_alerts:
                    seen_alerts.add(alert_key)
                    alerts.append({
                        "ip": ip,
                        "user": user,
                        "window_failures": len(dq_pair),
                    })

    top_users = user_attempts.most_common(args.top)

    print(f"Suspected brute-force IPs (window={args.window}s, threshold={args.threshold}):")
    for ip, count in suspected_ips.items():
        print(f"  {ip}: {count} peak failed attempts in window")

    print(f"Most targeted usernames: {top_users}")
    for alert in alerts:
        print(
            f"ALERT: successful login as '{alert['user']}' from {alert['ip']} "
            f"({alert['window_failures']} failures within {args.window}s)"
        )

    if args.export:
        export_report(args.export, args.window, suspected_ips, top_users, alerts)