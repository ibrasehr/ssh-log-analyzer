SSH Log Analyzer

A lightweight Python CLI tool that parses OpenSSH auth.log entries to detect brute-force IPs, rank targeted usernames, and flag successful logins after repeated failures. Built with the Python standard library as part of a cybersecurity home lab alongside Wazuh SIEM analysis.

Features
- Regex log parsing: Extracts usernames and IPv4 addresses from Failed password (including invalid user) and Accepted entries.
- Attack profiling: Tallies failed logins per IP and ranks the top 5 targeted usernames.
- Brute-force detection: Flags IPs with at least 5 failed attempts (THRESHOLD = 5).
- Compromise alerts: Flags successful logins from an IP that has already crossed the failure threshold.

Requirements
- Python 3.8+ (standard library only: re, sys, collections.Counter).

Usage
```text
python log_analyzer.py <path-to-auth.log>
python log_analyzer.py sample_auth.log
```

Sample Output
```text
Suspected brute-force IPs:
  203.0.113.5: 5 failed attempts
Most targeted usernames: [('admin', 2), ('root', 2), ('ubuntu', 2), ('guest', 1)]
ALERT: successful login as 'root' from 203.0.113.5 after many failures
```

![Sample Output](assets/output.png)

Project Structure
```text
ssh-log-analyzer/
├── assets/
│   └── output.png        Terminal output screenshot
├── .gitignore
├── log_analyzer.py     Main analyzer script
├── README.md
└── sample_auth.log     Synthetic SSH log for testing
```

Current Limitations & Roadmap
- File-wide counts: Failures are summed across the whole file rather than inside a sliding time window (for example, 5 in 60 seconds).
- Log order dependency: Compromise alerts only fire when an Accepted line appears after the IP hits the threshold.
- Roadmap: Sliding-window detection, --threshold and --top CLI flags, JSON/CSV export, and side-by-side Wazuh auth.log comparisons.
