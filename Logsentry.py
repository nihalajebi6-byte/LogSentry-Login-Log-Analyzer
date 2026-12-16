import re
import argparse
import csv
import json

from datetime import datetime, timedelta
from collections import Counter, defaultdict

# ==========================================
# LOGSENTRY - WEEK 3
# Real Log Formats and Alert Reports
# ==========================================

THRESHOLD = 5
TIME_WINDOW = timedelta(minutes=2)

# Step 1: Command-line arguments

parser = argparse.ArgumentParser(
    description="LogSentry - Login Log Analyzer"
)

parser.add_argument(
    "logfile",
    nargs="?",
    default="sample_auth.log",
    help="Path to authentication log file"
)

parser.add_argument(
    "--format",
    choices=["custom", "linux"],
    default="custom",
    help="Log format: custom or linux"
)

args = parser.parse_args()


# Step 2: Define log patterns

custom_pattern = re.compile(
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"user=(?P<username>\S+)\s+"
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"status=(?P<status>SUCCESS|FAILED)"
)

linux_pattern = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+"
    r"\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+"
    r"(?P<message>.*)$"
)

failed_pattern = re.compile(
    r"Failed password for (?:invalid user )?"
    r"(?P<username>\S+) from "
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

success_pattern = re.compile(
    r"Accepted (?:password|publickey) for "
    r"(?P<username>\S+) from "
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)


# Step 3: Parse custom log format

def parse_custom(line):

    match = custom_pattern.fullmatch(line)

    if not match:
        return None

    data = match.groupdict()

    data["timestamp"] = datetime.strptime(
        data["timestamp"],
        "%Y-%m-%d %H:%M:%S"
    )

    return data


# Step 4: Parse Linux auth.log format

def parse_linux(line):

    match = linux_pattern.match(line)

    if not match:
        return None

    message = match.group("message")

    failed = failed_pattern.search(message)
    success = success_pattern.search(message)

    if failed:
        details = failed.groupdict()
        status = "FAILED"

    elif success:
        details = success.groupdict()
        status = "SUCCESS"

    else:
        return None

    # Linux syslog timestamps do not normally contain a year.
    timestamp = datetime.strptime(
        str(datetime.now().year) + " " + match.group("timestamp"),
        "%Y %b %d %H:%M:%S"
    )

    return {
        "timestamp": timestamp,
        "username": details["username"],
        "ip": details["ip"],
        "status": status
    }


# Step 5: Select parser

log_parser = (
    parse_custom if args.format == "custom"
    else parse_linux
)


# Step 6: Read and parse log file

parsed_logs = []
malformed_lines = 0
total_lines = 0

try:

    with open(args.logfile, "r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            total_lines += 1

            if not line.strip():
                continue

            try:
                log_data = log_parser(line.strip())

            except ValueError:
                log_data = None

            if log_data:
                parsed_logs.append(log_data)

            else:
                malformed_lines += 1
                print("Skipped unreadable line:", line_number)

except FileNotFoundError:
    print("Error: Log file not found:", args.logfile)
    raise SystemExit(1)

except PermissionError:
    print("Error: Permission denied. Check file permissions.")
    raise SystemExit(1)

except IsADirectoryError:
    print("Error: The provided path is a directory, not a file.")
    raise SystemExit(1)

except UnicodeDecodeError:
    print("Error: File contains unreadable text encoding.")
    raise SystemExit(1)


# Step 7: Handle empty files

if total_lines == 0:
    print("Error: The log file is empty.")
    raise SystemExit(1)


# Step 8: Calculate login statistics

total_logs = len(parsed_logs)

successful_logins = sum(
    log["status"] == "SUCCESS"
    for log in parsed_logs
)

failed_entries = [
    log for log in parsed_logs
    if log["status"] == "FAILED"
]

failed_logins = len(failed_entries)

ip_counts = Counter(
    log["ip"] for log in failed_entries
)

user_counts = Counter(
    log["username"] for log in failed_entries
)


# Step 9: Detect repeated failed logins

def detect_bursts(events, rule_name, alert_type):

    alerts = []

    for identifier, logs in events.items():

        logs.sort(key=lambda x: x["timestamp"])

        left = 0

        for right in range(len(logs)):

            while (
                logs[right]["timestamp"] -
                logs[left]["timestamp"] > TIME_WINDOW
            ):
                left += 1

            count = right - left + 1

            if count >= THRESHOLD:

                alert = {
                    "time": logs[right]["timestamp"].strftime(
                        "%Y-%m-%d %H:%M:%S"
                    ),
                    "ip": identifier if alert_type == "ip" else "Multiple",
                    "user": identifier if alert_type == "user" else "Multiple",
                    "count": count,
                    "rule": rule_name
                }

                alerts.append(alert)

                # Keep Week 2 behavior: one alert per identifier.
                break

    return alerts


# Group failed logins by IP and username

ip_events = defaultdict(list)
user_events = defaultdict(list)

for log in failed_entries:

    ip_events[log["ip"]].append(log)
    user_events[log["username"]].append(log)


# Generate alerts

alerts = []

alerts.extend(
    detect_bursts(
        ip_events,
        "Repeated failed logins by IP",
        "ip"
    )
)

alerts.extend(
    detect_bursts(
        user_events,
        "Repeated failed logins by username",
        "user"
    )
)


# Step 10: Export alerts to CSV

csv_fields = ["time", "ip", "user", "count", "rule"]

try:

    with open(
        "alerts.csv",
        "w",
        newline="",
        encoding="utf-8"
    ) as csv_file:

        writer = csv.DictWriter(
            csv_file,
            fieldnames=csv_fields
        )

        writer.writeheader()
        writer.writerows(alerts)

except OSError as error:
    print("CSV export error:", error)


# Step 11: Export alerts to JSON

try:

    with open(
        "alerts.json",
        "w",
        encoding="utf-8"
    ) as json_file:

        json.dump(
            alerts,
            json_file,
            indent=4
        )

except OSError as error:
    print("JSON export error:", error)


# Step 12: Display terminal summary

print("\n========== LOGSENTRY WEEK 3 ==========")

print("Log format:", args.format)
print("Total lines:", total_lines)
print("Valid log entries:", total_logs)
print("Successful logins:", successful_logins)
print("Failed logins:", failed_logins)
print("Malformed lines:", malformed_lines)


print("\n========== TOP 5 FAILED IPs ==========")

for ip, count in ip_counts.most_common(5):
    print(f"{ip:<20} {count} failures")


print("\n========== ALERT REPORT ==========")

if alerts:

    print(
        f"{'TIME':<20} {'IP':<18} "
        f"{'USER':<15} {'COUNT':<8} RULE"
    )

    print("-" * 100)

    for alert in alerts:

        print(
            f"{alert['time']:<20} "
            f"{alert['ip']:<18} "
            f"{alert['user']:<15} "
            f"{alert['count']:<8} "
            f"{alert['rule']}"
        )

else:
    print("No suspicious activity detected.")


print("\nReports generated:")
print("1. alerts.csv")
print("2. alerts.json")

print("\n======================================")