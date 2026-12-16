
# Day 13 - MITRE ATT&CK Integration

## Objective
Integrate MITRE ATT&CK technique information into Mini SOC.

## Implementation
- Created a local MITRE technique reference.
- Created a Python MITRE mapper.
- Extracted technique IDs from stored alerts.
- Mapped technique IDs to names and tactics.
- Integrated MITRE information into Streamlit.
- Added MITRE technique filtering and analysis.

## Confirmed Detection Mapping
Wazuh Rule: 100501
Technique: T1059.003
Technique Name: Windows Command Shell
Tactic: Execution

## Technologies
- Python
- SQLite
- Streamlit
- Pandas
- MITRE ATT&CK

## Testing
- MITRE reference loading: Pending
- Technique extraction: Pending
- Database mapping: Pending
- Dashboard integration: Pending
- Technique filtering: Pending

## Conclusion
MITRE ATT&CK integration adds context to Mini SOC
alerts by associating detected activity with known
adversary techniques and tactics.
