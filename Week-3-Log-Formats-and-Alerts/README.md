# Week 3 – Real Log Formats and Alert Reports

## Features
- Supports custom and Linux SSH authentication logs.
- Detects repeated failed logins.
- Exports alerts in CSV and JSON formats.
- Handles malformed and invalid log entries.

## Files
- Logsentry.py
- sample_auth.log
- sample_linux.log
- alerts.csv
- alerts.json

## Run
```bash
python Logsentry.py sample_auth.log --format custom
python Logsentry.py sample_linux.log --format linux
