SSH Log Analyzer

A lightweight Python CLI tool that parses OpenSSH auth.log files to detect brute-force sources, rank the most targeted usernames, and flag successful logins that follow repeated failures. Built as part of a cybersecurity home lab (alongside Wazuh SIEM analysis) using only the Python standard library.

Features
- Regex log parsing: Extracts usernames and source IPv4 addresses from both Failed password (including invalid user) and Accepted OpenSSH log entries.
- Attack profiling: Counts failed attempts per source IP and ranks the top 5 most targeted usernames.
- Brute-force detection: Flags any IP with 5 or more failed login attempts (THRESHOLD = 5).
- Compromise alert: Correlates failed attempts with subsequent successful logins and raises an alert when an IP succeeds after crossing the threshold.

Requirements
- Python 3.8+ (no external dependencies; uses re, sys, and collections.Counter).

Usage
  python log_analyzer.py <path-to-auth.log>

Example using the included synthetic log:
  python log_analyzer.py sample_auth.log

Sample Output
  Suspected brute-force IPs:
    203.0.113.5: 5 failed attempts
  Most targeted usernames: [('admin', 2), ('root', 2), ('ubuntu', 2), ('guest', 1)]
  ALERT: successful login as 'root' from 203.0.113.5 after many failures

Screenshot: assets/output.png

Project Structure
  ssh-log-analyzer/
  ├── assets/
  │   └── output.png        Terminal output screenshot
  ├── .gitignore
  ├── log_analyzer.py       Main analyzer script
  ├── README.md
  └── sample_auth.log       Synthetic SSH log for testing

Current Limitations & Roadmap
- File-wide counting: Failures are currently tallied across the entire log file rather than inside a sliding time window (e.g., 5 failures in 60 seconds).
- Log ordering: A compromise alert only triggers if the Accepted line appears after the IP has already reached the failure threshold in the file.
- Planned upgrades: Add time-windowed detection, CLI arguments for --threshold and --top, JSON/CSV report export, and side-by-side comparison with Wazuh auth.log alerts.
