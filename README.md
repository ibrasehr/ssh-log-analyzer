SSH Log Analyzer

A lightweight Python CLI tool that parses OpenSSH auth.log entries to detect brute-force IPs, rank targeted usernames, and flag successful logins after repeated failures. Built with the Python standard library.

Features
- Regex log parsing: Extracts usernames and IPv4 addresses from Failed password (including invalid user) and Accepted entries.
- Two-pass sliding-window detection: Parses and sorts events before evaluation using a deque window to handle out-of-order timestamps.
- Per-user compromise correlation: Correlates failure bursts against (ip, username) pairs with deduplication so alerts only fire for the same user that crossed the threshold.
- Attack profiling: Tracks peak failed attempts per IP within the window and ranks targeted usernames.
- Exports: Writes JSON and CSV reports with window_seconds, peak_window_failures, and compromise alert details.

Requirements
- Python 3.8+ (standard library only: re, sys, argparse, csv, json, pathlib, collections, datetime).

Usage
```text
python log_analyzer.py sample_auth.log --threshold 3 --window 60 --top 3
python log_analyzer.py sample_auth.log --threshold 3 --window 60 --top 3 --export report.json
python log_analyzer.py sample_auth.log --threshold 3 --window 60 --top 3 --export report.csv
```

Sample Output
```text
Suspected brute-force IPs (window=60s, threshold=3):
  203.0.113.5: 4 peak failed attempts in window
Most targeted usernames: [('admin', 2), ('root', 2), ('ubuntu', 2)]
ALERT: successful login as 'root' from 203.0.113.5 (4 failures within 60s)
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

Limitations
- Regex and timestamps: IPv6 addresses, pam_unix variants, and ISO-8601 or journalctl timestamps need broader parser coverage.
- Testing: Edge cases are still checked manually against sample_auth.log rather than automated unit tests.
