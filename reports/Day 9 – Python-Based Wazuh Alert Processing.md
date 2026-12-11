# MINI SOC: AI-ASSISTED THREAT DETECTION AND INCIDENT RESPONSE

## Day 9 – Python-Based Wazuh Alert Processing

**Team Members:**
- Basavaraj K
- Ritanya A

**Project Domain:** Cybersecurity – Security Operations Centre (SOC)

### 1. Objective

The objective of Day 9 was to develop a Python-based alert processing module that reads Wazuh security alerts in JSONL format, extracts important information, and presents it in a structured format for further analysis.

### 2. Work Planned and Implementation

The following implementation tasks were covered:

1. Prepared the Python development environment on Windows.
2. Created a Python virtual environment using `venv`.
3. Prepared a sample Wazuh alert file named `sample_alerts.jsonl`.
4. Developed `alert_processor.py` inside the `src` directory.
5. Implemented JSON parsing using Python's built-in `json` module.
6. Extracted important security information from Wazuh alerts.
7. Prepared the processor to handle actual Wazuh alert records.

### 3. Technical Implementation

**Technology used:**
- Python 3
- JSON and JSONL
- Python pathlib
- PowerShell
- Git and GitHub

**Main source file:**

`src/alert_processor.py`

**Sample input file:**

`data/sample_alerts.jsonl`

The Python program was designed to extract the following information:

| Field | Description |
|---|---|
| Timestamp | Date and time of the alert |
| Rule ID | Wazuh detection rule identifier |
| Severity | Alert severity level |
| Description | Alert description |
| Agent | Monitored endpoint name |
| Process | Detected process image |
| Command Line | Process execution command |
| MITRE ID | Associated MITRE ATT&CK technique |

### 4. Processing Workflow

1. Wazuh generates security alerts.
2. Alerts are stored in JSON format.
3. Python reads the JSONL alert file.
4. The program parses each JSON record.
5. Important alert fields are extracted.
6. Structured alert information is displayed.
7. The processed information is prepared for database storage.

### 5. Sample Detection Scenario

The project uses the previously configured Wazuh custom detection rule:

- Rule ID: 100501
- Rule Level: 5
- Detected Process: `cmd.exe`
- MITRE ATT&CK Technique: T1059.003 – Windows Command Shell

The sample alert is used to demonstrate how Python can extract and organize security event information.

### 6. Project File Structure

```text
mini-soc-ai-threat-detection/
│
├── src/
│   └── alert_processor.py
│
├── data/
│   └── sample_alerts.jsonl
│
├── docs/
├── tests/
├── screenshots/
└── README.md
```

### 7. Current Progress and Verification

| Activity | Status |
|---|---|
| Python environment setup instructions | Provided |
| Virtual environment setup | Completion pending verification |
| Sample JSONL preparation | Instructions provided |
| Python alert processor implementation | Instructions provided |
| Sample alert processing | Pending verification |
| Actual Wazuh alert processing | Pending verification |
| GitHub commit and push | Pending verification |

### 8. Challenges and Solutions

**Challenge:** Understanding how the Python program accesses the sample alert file.

**Solution:** Used Python's `pathlib` module to construct the project-relative file path.

**Challenge:** Managing project dependencies and avoiding unnecessary installation.

**Solution:** Used Python's built-in libraries and a virtual environment.

**Challenge:** Preventing unnecessary files from being uploaded to GitHub.

**Solution:** Updated `.gitignore` to exclude virtual environments, Python cache files, and sensitive alert records.

### 9. Future Scope

The next development activities include:

- Integrating SQLite for persistent alert storage.
- Creating database tables for processed alerts.
- Retrieving and filtering stored security alerts.
- Developing a Streamlit-based SOC dashboard.
- Adding AI-assisted alert analysis.
- Mapping alerts to MITRE ATT&CK techniques.
- Testing and evaluating the complete Mini SOC system.

### 10. Conclusion

Day 9 focused on the development of the Python alert processing component of the Mini SOC project. The planned implementation provides a foundation for converting raw Wazuh alert records into structured security information. This component will subsequently be integrated with SQLite and a Streamlit dashboard to support centralized alert management and analysis.

**Note:** The implementation instructions and source code were prepared during Day 9. Final execution and GitHub verification are pending confirmation.