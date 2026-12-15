import re
import argparse
from datetime import datetime, timedelta
from collections import Counter, defaultdict

# Week 2 Configuration
THRESHOLD = 5
TIME_WINDOW = timedelta(minutes=2)

# Step 1: Get the log file path
parser = argparse.ArgumentParser(
    description="LogSentry - Login Log Analyzer"
)

parser.add_argument(
    "logfile",
    nargs="?",
    default="sample_auth.log",
    help="Path to the authentication log file"
)

args = parser.parse_args()

# Step 2: Create a regular expression pattern
pattern = re.compile(
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"user=(?P<username>\S+)\s+"
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"status=(?P<status>SUCCESS|FAILED)"
)

# Step 3: Store parsed logs
parsed_logs = []
malformed_lines = 0

# Step 4: Read the log file
try:
    with open(args.logfile, "r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            match = pattern.fullmatch(line.strip())

            if match:
                log_data = match.groupdict()

                # Convert timestamp into datetime
                log_data["timestamp"] = datetime.strptime(
                    log_data["timestamp"],
                    "%Y-%m-%d %H:%M:%S"
                )

                parsed_logs.append(log_data)

            else:
                malformed_lines += 1
                print("Malformed line:", line_number)

except FileNotFoundError:
    print("Error: Log file not found!")
    raise SystemExit(1)

# Step 5: Count successful and failed logins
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

# Step 6: Count failed logins per IP and username
ip_counts = Counter(
    log["ip"] for log in failed_entries
)

user_counts = Counter(
    log["username"] for log in failed_entries
)

print("\n========== LOGSENTRY SUMMARY ==========")

print("Total valid log entries:", total_logs)
print("Successful logins:", successful_logins)
print("Failed logins:", failed_logins)
print("Malformed lines:", malformed_lines)

# Step 7: Display top 5 failed-login IPs
print("\n========== TOP 5 FAILED IPs ==========")

for ip, count in ip_counts.most_common(5):
    print(ip, ":", count, "failures")

# Step 8: Detect repeated failures within time window
def detect_bursts(events):

    suspicious = []

    for identifier, timestamps in events.items():

        timestamps.sort()

        left = 0

        for right in range(len(timestamps)):

            while (
                timestamps[right] - timestamps[left]
                > TIME_WINDOW
            ):
                left += 1

            count = right - left + 1

            if count >= THRESHOLD:

                suspicious.append(
                    (identifier, count)
                )
                break

    return suspicious


# Group failed login timestamps by IP
ip_events = defaultdict(list)

# Group failed login timestamps by username
user_events = defaultdict(list)

for log in failed_entries:

    ip_events[log["ip"]].append(log["timestamp"])

    user_events[log["username"]].append(log["timestamp"])


# Step 9: Check suspicious IP addresses
suspicious_ips = detect_bursts(ip_events)

print("\n========== BRUTE FORCE DETECTION ==========")

if suspicious_ips:

    for ip, count in suspicious_ips:
        print(
            "ALERT! Suspicious IP:",
            ip,
            "-",
            count,
            "failures within 2 minutes"
        )

else:
    print("No suspicious IP activity detected.")


# Step 10: Check suspicious usernames
suspicious_users = detect_bursts(user_events)

print("\n========== USER FAILURE DETECTION ==========")

if suspicious_users:

    for username, count in suspicious_users:
        print(
            "ALERT! Suspicious username:",
            username,
            "-",
            count,
            "failures within 2 minutes"
        )

else:
    print("No suspicious username activity detected.")

print("\n=======================================")