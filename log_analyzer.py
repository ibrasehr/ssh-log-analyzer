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

    failures_by_ip = defaultdict(list)
    accepts_by_ip = defaultdict(list)
    user_counts = Counter()

    # Pass 1: ingest all events without order-dependent alerting
    with open(args.logfile, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            ts = parse_syslog_ts(line)
            if m := FAIL_RE.search(line):
                ip, user = m.group("ip"), m.group("user")
                failures_by_ip[ip].append((ts, user))
                user_counts[user] += 1
            elif m := ACCEPT_RE.search(line):
                ip, user = m.group("ip"), m.group("user")
                accepts_by_ip[ip].append((ts, user))

    # Pass 2: sliding-window detection + compromise correlation
    window = timedelta(seconds=args.window)
    suspected_ips = {}
    alerts = []

    for ip, fail_events in failures_by_ip.items():
        peak, flagged = detect_windows(fail_events, args.threshold, args.window)
        if flagged:
            suspected_ips[ip] = peak

        fail_times = [ts for ts, _ in fail_events if ts is not None]
        for acc_ts, user in accepts_by_ip.get(ip, []):
            if acc_ts is None:
                if len(fail_events) >= args.threshold:
                    alerts.append({"user": user, "ip": ip, "window_failures": len(fail_events)})
            else:
                recent_fails = sum(
                    1 for t in fail_times if timedelta(0) <= (acc_ts - t) <= window
                )
                if recent_fails >= args.threshold:
                    alerts.append({"user": user, "ip": ip, "window_failures": recent_fails})

    top_users = user_counts.most_common(args.top)

    print(f"Suspected brute-force IPs (window={args.window}s, threshold={args.threshold}):")
    for ip, count in suspected_ips.items():
        print(f"  {ip}: {count} peak failed attempts in window")
    print("Most targeted usernames:", top_users)
    for alert in alerts:
        print(
            f"ALERT: successful login as '{alert['user']}' from {alert['ip']} "
            f"({alert['window_failures']} failures within {args.window}s)"
        )

    if args.export:
        export_report(args.export, suspected_ips, top_users, alerts)