
# Day 8 - Wazuh Detection Rule Study

## 1. Objective
Understand and document the custom Wazuh detection rule used in the Mini SOC project.

## 2. Custom Rule Details

- Rule ID: 100501
- Rule Level: 5
- Parent Rule: 61603
- Detection Source: Sysmon Event ID 1
- Detected Process: cmd.exe
- MITRE ATT&CK: T1059.003
- Technique: Windows Command Shell

## 3. Detection Workflow

1. A process is launched on the Windows endpoint.
2. Sysmon records the process creation event.
3. The Wazuh agent collects the Sysmon event.
4. The event is forwarded to the Wazuh manager.
5. Wazuh evaluates the event against its rules.
6. Custom rule 100501 matches the cmd.exe process.
7. Wazuh generates a security alert.
8. The alert becomes visible in the Wazuh Dashboard.

## 4. Rule Purpose

The custom rule identifies Command Prompt process creation events.
It helps demonstrate endpoint process monitoring and custom
security detection in a small SOC environment.

## 5. MITRE ATT&CK Mapping

Technique ID: T1059.003

Technique Name: Windows Command Shell

## 6. Verification

- Rule configuration checked: Pending
- Configuration validation: Pending
- Dashboard alert inspected: Pending

## 7. Conclusion

The custom Wazuh rule demonstrates how Sysmon telemetry can
be used to detect selected process creation activity and
generate alerts for security monitoring.
