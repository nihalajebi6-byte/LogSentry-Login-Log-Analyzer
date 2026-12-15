LogSentry – Login Log Analyzer

About the Project

LogSentry is a Python-based cybersecurity project that analyzes authentication log files and detects suspicious login activities.

It extracts timestamps, usernames, IP addresses, and login status using regular expressions.

Week 1 – Reading and Parsing Log Files

Features

- Reads authentication logs line by line.
- Extracts usernames, timestamps, and IP addresses.
- Identifies successful and failed login attempts.
- Detects malformed log entries.
- Generates a login summary report.

Week 1 Results

- Total valid log entries: 50
- Successful logins: 31
- Failed logins: 19
- Malformed lines: 0

Week 2 – Detecting Repeated Failed Logins

Features

- Counts failed login attempts per IP address.
- Tracks failed login attempts per username.
- Uses a sliding time window to detect suspicious activity.
- Flags IP addresses with 5 or more failed attempts within 2 minutes.
- Displays suspicious IP addresses.

Week 2 Sample Detection

- Suspicious IP: 192.168.1.50
- Failed attempts: 5
- Time window: 2 minutes
- Detection: Suspicious login activity detected.

Technologies Used

- Python 3.13
- Regular Expressions
- File Handling
- argparse
- datetime
- collections
- pytest

Project Structure

- Logsentry.py – Main Python program
- sample_auth.log – Sample authentication log file
- test_logsentry.py – Test cases
- README.md – Project documentation

How to Run

1. Install Python 3.
2. Open the project folder in VS Code.
3. Run the program:

"python Logsentry.py"

4. Run tests:

"python -m pytest -v"

Learning Outcomes

- Python log file analysis
- Authentication monitoring
- Brute-force login detection fundamentals
- IP-based suspicious activity detection
- Basic software testing using Pytest

Legal and Ethical Note

This project uses generated sample logs and fictional user information. It is intended only for educational and authorized cybersecurity learning.

Author

Nihala Jabin V.T.
B.Tech Computer Science and Engineering – Cyber Security
