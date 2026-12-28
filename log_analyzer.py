import re
import sys
from collections import Counter

FAILED = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"
)
ACCEPTED = re.compile(
    r"Accepted \w+ for (\S+) from (\d+\.\d+\.\d+\.\d+)"
)
THRESHOLD = 5


def analyze(path):
    fails = Counter()
    users = Counter()
    compromised = set()

    with open(path, errors="ignore") as f:
        for line in f:
            if m := FAILED.search(line):
                user, ip = m.groups()
                fails[ip] += 1
                users[user] += 1
            elif m := ACCEPTED.search(line):
                user, ip = m.groups()
                if fails[ip] >= THRESHOLD:
                    compromised.add((ip, user))

    return fails, users, compromised


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python log_analyzer.py <path-to-auth.log>")
        sys.exit(1)

    fails, users, compromised = analyze(sys.argv[1])

    print("Suspected brute-force IPs:")
    for ip, n in fails.most_common():
        if n >= THRESHOLD:
            print(f"  {ip}: {n} failed attempts")

    print("Most targeted usernames:", users.most_common(5))

    for ip, user in compromised:
        print(f"ALERT: successful login as '{user}' from {ip} after many failures")