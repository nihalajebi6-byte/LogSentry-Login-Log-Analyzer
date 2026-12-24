# Week 2 – Detecting Repeated Failed Logins

## Objective
Detect repeated failed login attempts using a threshold-based detection rule.

## Files
- `Logsentry.py`
- `sample_auth.log`

## Detection Rule
- 5 or more failed attempts.
- Within a 2-minute time window.
- Identify suspicious IP addresses and usernames.

## Run
```bash
python Logsentry.py sample_auth.log
