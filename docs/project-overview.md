\# Mini SOC Project Synopsis



\## Project Title



Mini SOC: AI-Assisted Threat Detection and Incident Response



\## Introduction



A Security Operations Center (SOC) monitors security

events and investigates suspicious activities.



This project creates a miniature SOC environment using

Wazuh SIEM and Windows endpoint monitoring.



\## Problem Statement



Organizations generate large amounts of security events.

Manually identifying suspicious activities can be difficult.



The proposed Mini SOC helps collect, monitor and analyze

security events through centralized monitoring.



\## Objectives



\- Monitor endpoint activities.

\- Collect security events.

\- Detect suspicious activities.

\- Generate security alerts.

\- Investigate incidents.

\- Explore AI-assisted alert analysis.



\## Proposed System



A physical Windows computer acts as the monitored endpoint.

Sysmon collects system activity and the Wazuh Agent forwards

events to the Ubuntu Server running Wazuh.



The Wazuh Dashboard displays detected security alerts.



\## Technology Stack



\- Windows

\- Ubuntu Server

\- VirtualBox

\- Wazuh

\- Sysmon

\- Python

\- SQLite

\- Streamlit

\- MITRE ATT\&CK



\## Expected Outcome



A working Mini SOC lab capable of monitoring Windows

endpoint activity and generating security alerts.



\## Disclaimer



For educational and authorized laboratory use only.

