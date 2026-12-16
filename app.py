import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt
import re
import json

from datetime import datetime
from collections import Counter, defaultdict

# ==========================================
# LOGSENTRY - WEEK 4
# Security Dashboard and Incident Summary
# ==========================================

THRESHOLD = 5

st.set_page_config(
    page_title="LogSentry Dashboard",
    page_icon="🔐",
    layout="wide"
)

st.title("🔐 LogSentry - Security Dashboard")
st.caption("Login Activity Monitoring and Threat Detection")

st.sidebar.header("Log Upload")

uploaded_file = st.sidebar.file_uploader(
    "Upload authentication log",
    type=["log", "txt"]
)

log_format = st.sidebar.selectbox(
    "Select Log Format",
    ["custom", "linux"]
)

# ==========================================
# LOG PATTERNS
# ==========================================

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

# ==========================================
# PARSING FUNCTIONS
# ==========================================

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


# ==========================================
# FILE UPLOAD AND ANALYSIS
# ==========================================

if uploaded_file is None:

    st.info("Upload a sample authentication log to start analysis.")

else:

    try:

        content = uploaded_file.getvalue().decode("utf-8")

        parsed_logs = []
        malformed = 0

        for line in content.splitlines():

            if not line.strip():
                continue

            try:

                if log_format == "custom":
                    result = parse_custom(line.strip())

                else:
                    result = parse_linux(line.strip())

            except ValueError:
                result = None

            if result:
                parsed_logs.append(result)

            else:
                malformed += 1

        if not parsed_logs:

            st.warning("No valid login entries found.")

        else:

            df = pd.DataFrame(parsed_logs)

            total = len(df)

            successful = int(
                (df["status"] == "SUCCESS").sum()
            )

            failed_df = df[
                df["status"] == "FAILED"
            ].copy()

            failed = len(failed_df)

            # ==================================
            # ALERT DETECTION
            # ==================================

            alerts = []

            for ip, group in failed_df.groupby("ip"):

                group = group.sort_values("timestamp")

                times = list(group["timestamp"])

                left = 0

                for right in range(len(times)):

                    while (
                        times[right] - times[left]
                    ).total_seconds() > 120:

                        left += 1

                    count = right - left + 1

                    if count >= THRESHOLD:

                        alerts.append({
                            "time": times[right],
                            "ip": ip,
                            "user": "Multiple",
                            "count": count,
                            "rule": "Repeated failed logins by IP"
                        })

                        break

            for username, group in failed_df.groupby("username"):

                group = group.sort_values("timestamp")

                times = list(group["timestamp"])

                left = 0

                for right in range(len(times)):

                    while (
                        times[right] - times[left]
                    ).total_seconds() > 120:

                        left += 1

                    count = right - left + 1

                    if count >= THRESHOLD:

                        alerts.append({
                            "time": times[right],
                            "ip": "Multiple",
                            "user": username,
                            "count": count,
                            "rule": "Repeated failed logins by username"
                        })

                        break

            # ==================================
            # SUMMARY NUMBERS
            # ==================================

            st.subheader("📊 Login Activity Summary")

            col1, col2, col3, col4 = st.columns(4)

            col1.metric("Total Logins", total)
            col2.metric("Successful", successful)
            col3.metric("Failed", failed)
            col4.metric("Security Alerts", len(alerts))

            st.caption(f"Malformed lines: {malformed}")

            # ==================================
            # FAILED LOGIN CHART
            # ==================================

            st.subheader("📈 Failed Logins Over Time")

            if not failed_df.empty:

                chart_data = (
                    failed_df
                    .set_index("timestamp")
                    .resample("1min")
                    .size()
                )

                st.line_chart(
                    chart_data,
                    x_label="Time",
                    y_label="Failed Logins"
                )

            else:

                st.success("No failed login activity found.")

            # ==================================
            # FLAGGED IP TABLE
            # ==================================

            st.subheader("🚨 Flagged IP Addresses")

            if alerts:

                alert_df = pd.DataFrame(alerts)

                st.dataframe(
                    alert_df,
                    use_container_width=True
                )

            else:

                st.success("No suspicious activity detected.")

            # ==================================
            # TOP FAILED IPs
            # ==================================

            st.subheader("🌐 Top Failed Login IPs")

            if not failed_df.empty:

                ip_counts = (
                    failed_df["ip"]
                    .value_counts()
                    .reset_index()
                )

                ip_counts.columns = ["IP Address", "Failures"]

                st.dataframe(
                    ip_counts,
                    use_container_width=True
                )

            # ==================================
            # INCIDENT SUMMARY
            # ==================================

            st.subheader("📄 Incident Summary")

            if alerts:

                st.warning(
                    f"{len(alerts)} security alert(s) detected."
                )

                st.write(
                    "Repeated failed login attempts indicate "
                    "possible brute-force activity."
                )

                st.write("**Recommended Defences:**")

                st.markdown("""
                - Implement account lockout policies.
                - Configure rate limiting.
                - Enable multi-factor authentication (MFA).
                - Monitor suspicious IP addresses.
                - Use firewall rules to restrict abusive traffic.
                """)

            else:

                st.success(
                    "No repeated login attack pattern detected."
                )

            # ==================================
            # DOWNLOAD ALERT REPORT
            # ==================================

            st.subheader("⬇️ Download Reports")

            report_json = json.dumps(
                [
                    {
                        **alert,
                        "time": alert["time"].strftime(
                            "%Y-%m-%d %H:%M:%S"
                        )
                    }
                    for alert in alerts
                ],
                indent=4
            )

            st.download_button(
                "Download Alerts JSON",
                report_json,
                file_name="alerts.json",
                mime="application/json"
            )

            st.download_button(
                "Download Alerts CSV",
                pd.DataFrame(alerts).to_csv(index=False),
                file_name="alerts.csv",
                mime="text/csv"
            )

    except UnicodeDecodeError:

        st.error("The uploaded file must use UTF-8 encoding.")