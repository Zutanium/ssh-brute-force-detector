# SSH Brute Force & Intrusion Detector

A Python-based SSH authentication log analyzer supporting both batch scanning and real-time `tail`-style monitoring, alert deduplication, severity classification, MITRE ATT&CK mapping, and JSON/CSV reporting.

## Detection Rules

| Alert Type | Trigger Logic | Severity | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
| SSH Brute Force | Multiple failed password attempts from one IP within the sliding time window | High | T1110.001 |
| Password Spraying | Failed attempts from one IP across multiple unique usernames | Medium | T1110.003 |
| Distributed Brute Force | Failed attempts against one username from multiple unique IPs | High | T1110.001 |
| Account Compromise | Successful login (`Accepted password`) from an IP with prior failed attempts | Critical | T1078.003 |

## Configuration (`config.json`)

```json
{
    "attempts": 3,
    "window_seconds": 60,
    "spray_threshold": 2,
    "distributed_threshold": 2
}
```

## Usage

```bash
python3 ssh_detector.py
```

The script scans `sample_auth.log`, prints summary metrics, writes `alerts_report.json` and `alerts_report.csv`, and continues watching for appended lines in real time (`Ctrl + C` to stop).

## Known Limitations

- Log timestamps lack a year field, so `2026` is hardcoded (year-end rollover is not handled).
- Regex matches password-based OpenSSH events only (key-based logins and PAM messages are ignored).
- Modern Linux hosts using `systemd-journald` or ISO-8601 timestamps require format adaptation or `rsyslog`.
- Live mode re-evaluates `live_logs` on each new event and does not handle `logrotate`.
