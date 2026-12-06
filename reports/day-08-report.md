# Day 8 – Wazuh Alert Verification

## Objective
Verify end-to-end security event collection and alert generation using Wazuh.

## Implementation
- Generated a Windows process creation event using Sysmon.
- Collected the event through the Wazuh Windows agent.
- Used custom Wazuh detection rule `100501`.
- Verified the generated alert in `alerts.json`.
- Confirmed that the alert was indexed and displayed in the Wazuh Dashboard.

## Detection Details

| Parameter | Result |
|---|---|
| Custom Rule ID | 100501 |
| Rule Level | 5 |
| Windows Agent | windows-host |
| Agent Status | Active |
| Alert in alerts.json | Verified |
| Alert in Dashboard | Verified |

## Result
Successfully verified the complete alert pipeline:

Windows Endpoint → Wazuh Agent → Wazuh Manager → Wazuh Indexer → Wazuh Dashboard.

## Evidence
Refer to the `screenshots/` directory for Day 8 verification screenshots.

## Status
Completed.
