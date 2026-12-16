LogSentry – Security Incident Report

1. Incident Overview

LogSentry analysed a sample authentication log containing 55 login events.

The analysis identified repeated failed login attempts, indicating a possible brute-force login attack.

2. Login Activity Summary

- Total Login Events: 55
- Successful Logins: 31
- Failed Logins: 24
- Security Alerts: 1
- Malformed Lines: 0

3. Incident Timeline

The sample authentication logs recorded login activity between approximately 09:05 and 09:45.

- 09:05 – Authentication activity recorded.
- 09:13 – Login attempts continued.
- 09:20 – Failed login activity observed.
- 09:25 – Further authentication attempts recorded.
- 09:30–09:45 – Login activity continued.
- During analysis – LogSentry detected one security alert for repeated failed login attempts.

Note: These are approximate timeline intervals based on the dashboard chart. The exact alert timestamp should be verified from alerts.json.

4. Potential Impact

Repeated failed login attempts may indicate an attempt to gain unauthorised access to a user account.

Potential risks include:

- Account compromise.
- Unauthorised access to sensitive information.
- Service disruption due to repeated authentication requests.

No successful compromise has been established from the sample logs.

5. Security Recommendations

1. Account Lockout: Temporarily lock accounts after repeated failed login attempts.
2. Rate Limiting: Restrict excessive authentication requests within a short time.
3. Multi-Factor Authentication (MFA): Add another verification layer to user accounts.
4. IP Monitoring: Monitor suspicious IP addresses and investigate repeated failures.
5. Firewall Protection: Apply firewall rules to restrict abusive traffic.

6. Conclusion

LogSentry successfully analysed 55 authentication events and detected one security alert.

The project demonstrates how Python-based log analysis can identify suspicious login patterns and generate useful security reports.

Early detection, continuous monitoring and appropriate security controls can help reduce the risk of brute-force attacks.

7. Tools Used

- Python
- Regular Expressions
- Pandas
- Streamlit
- Matplotlib
- CSV and JSON