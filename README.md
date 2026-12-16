LogSentry – Login Log Analyzer

About the Project

LogSentry is a Python-based cybersecurity project that analyzes authentication log files, detects suspicious login activities, and identifies potential brute-force attacks.

This project was developed as part of my cybersecurity internship weekly tasks.

Features

Week 1 – Reading and Parsing Log Files

- Reads authentication log files line by line.
- Extracts timestamps, usernames, IP addresses, and login status.
- Identifies successful and failed login attempts.
- Counts malformed log entries.
- Displays a login activity summary.

Week 2 – Detecting Repeated Failed Logins

- Detects repeated failed login attempts.
- Identifies suspicious IP addresses.
- Identifies usernames involved in repeated failures.
- Uses a threshold of 5 failed attempts within 2 minutes.
- Displays the top 5 IP addresses with failed login attempts.

Week 3 – Real Log Formats and Alert Reports

- Supports custom authentication logs and Linux SSH authentication logs.
- Uses "--format" to select the log parser.
- Detects repeated failed login attempts by IP address and username.
- Handles missing files, empty files, permission errors, and malformed entries.
- Exports security alerts into CSV and JSON formats.
- Displays a clean summary in the terminal.

Technologies Used

- Python 3
- Regular Expressions (re)
- Argparse
- CSV
- JSON
- Datetime
- Collections

Project Structure

LogSentry/
│
├── Logsentry.py
├── sample_auth.log
├── sample_linux.log
├── alerts.csv
├── alerts.json
├── README.md
└── .gitignore

How to Run

1. Clone the Repository

git clone https://github.com/nihalajebi6-byte/LogSentry-Login-Log-Analyzer.git

2. Open the Project Folder

cd LogSentry-Login-Log-Analyzer

3. Run Custom Log Analysis

python Logsentry.py sample_auth.log --format custom

4. Run Linux Log Analysis

python Logsentry.py sample_linux.log --format linux

Brute-Force Detection Rule

LogSentry identifies suspicious activity when:

- 5 or more failed login attempts occur.
- Attempts happen within a 2-minute time window.
- Detection is performed based on IP addresses and usernames.

Alert Reports

The project automatically generates:

alerts.csv

- Time
- IP address
- Username
- Failed attempt count
- Rule name

alerts.json

- Structured security alert information.
- IP-based brute-force alerts.
- Username-based brute-force alerts.

Testing Results

Custom Authentication Log

Metric| Result
Total log entries| 55
Successful logins| 31
Failed logins| 24
Malformed lines| 0

Linux Authentication Log

Metric| Result
Total log entries| 6
Valid log entries| 6
Successful logins| 1
Failed logins| 5
Malformed lines| 0
IP-based alert| Detected
Username-based alert| Detected

Error Handling

LogSentry handles:

- Missing log files
- Empty log files
- Permission errors
- Unreadable file encoding
- Malformed log entries

Ethical Considerations

This project is developed for educational and cybersecurity learning purposes.

Only authorized log files and fictional sample data are used for testing. Real usernames, IP addresses, passwords, and sensitive authentication information should never be exposed in public repositories.

Author

Nihala Jabin V.T.

B.Tech Computer Science and Engineering – Cyber Security

GitHub: https://github.com/nihalajebi6-byte/LogSentry-Login-Log-Analyzer

---

LogSentry – Python-based Authentication Log Analysis and Brute-Force Detection Tool.
