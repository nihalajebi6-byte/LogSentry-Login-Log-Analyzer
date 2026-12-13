import re
import argparse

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

# Step 4: Read the log file line by line
try:
    with open(args.logfile, "r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            print("Reading:", line.strip())

            match = pattern.fullmatch(line.strip())

            if match:
                log_data = match.groupdict()
                parsed_logs.append(log_data)
                print("Parsed:", log_data)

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

failed_logins = sum(
    log["status"] == "FAILED"
    for log in parsed_logs
)

# Step 6: Display summary
print("\n========== LOGSENTRY SUMMARY ==========")

print("Total valid log entries:", total_logs)
print("Successful logins:", successful_logins)
print("Failed logins:", failed_logins)
print("Malformed lines:", malformed_lines)

print("=======================================")