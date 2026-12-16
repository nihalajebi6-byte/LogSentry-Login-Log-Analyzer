🔐 LogSentry – Login Log Analyzer

Python-Based Cybersecurity Log Analysis & Threat Detection Tool

📌 About the Project

LogSentry is a Python-based cybersecurity project designed to analyze authentication log files, identify suspicious login activities, detect repeated failed login attempts, and generate security alerts.

The project helps understand login patterns and identify potential brute-force attacks through command-line analysis and an interactive Streamlit dashboard.

🎯 Project Objectives

- Analyze authentication log files.
- Identify successful and failed login attempts.
- Detect repeated failed login attempts.
- Identify suspicious IP addresses and usernames.
- Generate CSV and JSON security reports.
- Visualize login activity using a dashboard.
- Prepare basic incident reports with security recommendations.

✨ Features

Week 1 – Reading and Parsing Log Files

- Read authentication log files line by line.
- Extract timestamps, usernames, IP addresses and login status.
- Parse log entries using Python Regular Expressions.
- Count successful and failed login attempts.
- Identify malformed log entries.

Week 2 – Detecting Repeated Failed Logins

- Detect repeated failed login attempts.
- Identify suspicious IP addresses.
- Monitor repeated login failures by username.
- Apply a threshold of 5 failed attempts within 2 minutes.

Week 3 – Real Log Formats and Alert Reports

- Support custom authentication log format.
- Support Linux SSH authentication log format.
- Generate security alerts based on suspicious login patterns.
- Export alerts into CSV and JSON files.
- Handle missing files and invalid log entries.
- Display security summaries in the terminal.

Week 4 – Dashboard and Incident Summary

- Interactive Streamlit security dashboard.
- Upload authentication log files.
- Display total, successful and failed login statistics.
- Visualize failed logins over time.
- Display flagged IP addresses.
- Show top failed-login IP addresses.
- Generate a basic incident summary.
- Download security alerts in CSV and JSON formats.

🛠️ Technologies Used

- Python 3
- Regular Expressions
- Argparse
- CSV and JSON
- Pandas
- Streamlit
- Matplotlib
- Git and GitHub

📂 Project Structure

LogSentry-Login-Log-Analyzer/
│
├── Logsentry.py
├── logsentry.py
├── app.py
├── INCIDENT.md
├── README.md
├── requirements.txt
│
├── sample_auth.log
├── sample_linux.log
│
├── alerts.csv
├── alerts.json
│
└── tests/

⚙️ Installation and Setup

1. Clone the Repository

git clone https://github.com/nihalajebi6-byte/LogSentry-Login-Log-Analyzer.git

2. Open the Project Folder

cd LogSentry-Login-Log-Analyzer

3. Install Dependencies

pip install -r requirements.txt

4. Run Command-Line Analyzer

For custom logs:

python logsentry.py sample_auth.log --format custom

For Linux authentication logs:

python logsentry.py sample_linux.log --format linux

5. Run Streamlit Dashboard

streamlit run app.py

Open the local URL displayed in your terminal to access the dashboard.

📊 Dashboard

The LogSentry dashboard provides:

- Login Activity Summary
- Failed Logins Over Time
- Flagged IP Addresses
- Top Failed Login IPs
- Incident Summary
- Downloadable CSV and JSON Reports

Dashboard Screenshot

<img width="1906" height="898" alt="Screenshot 2026-12-16 155620" src="https://github.com/user-attachments/assets/600176f0-54da-4147-9277-4212952e2146" />
<img width="1906" height="898" alt="Screenshot 2026-12-16 155620" src="https://github.com/user-attachments/assets/183f110f-f177-4c57-bf6d-72dd899e16ce" />
<img width="823" height="748" alt="Screenshot 2026-12-16 155635" src="https://github.com/user-attachments/assets/85a0d651-d82b-41d1-a615-7b2a298692af" />


🚨 Alert Detection Logic

LogSentry identifies suspicious login patterns using a threshold-based detection mechanism.

- Threshold: 5 failed login attempts.
- Time Window: 2 minutes.
- Detection: Repeated failed attempts by IP address and username.

These alerts indicate potentially suspicious activity and require further investigation.

📄 Incident Report

The project includes "INCIDENT.md", which documents:

- Incident overview.
- Login activity timeline.
- Potential security impact.
- Security recommendations.
- Incident conclusion.

🔒 Ethical Considerations

This project is developed strictly for educational and cybersecurity learning purposes.

Only sample logs or logs that the user is authorized to analyze should be used.

LogSentry must not be used for unauthorized access, surveillance, or malicious activities.

🚀 Learning Outcomes

Through this project, I gained practical experience in:

- Python programming and file handling.
- Regular Expression-based log parsing.
- Authentication log analysis.
- Basic brute-force detection.
- Security alert generation.
- Data visualization using Streamlit.
- Incident reporting and security recommendations.

👩‍💻 Developer

Nihala Jabin V.T.

B.Tech Computer Science and Engineering – Cyber Security

GitHub: https://github.com/nihalajebi6-byte

---

Project: LogSentry – Login Log Analyzer

Domain: Cybersecurity | Python | Log Analysis | Threat Detection
