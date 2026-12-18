
from ai_analyzer import analyze_alert

sample_alert = {
    "timestamp": "2026-12-16T10:30:00",
    "rule_id": "100501",
    "severity": 5,
    "description": "MiniSOC: Command Prompt process launched",
    "agent": "windows-endpoint",
    "process": "cmd.exe",
    "command_line": "cmd.exe /c echo MiniSOC-Test",
    "mitre_id": "T1059.003",
    "technique_name": "Windows Command Shell",
    "tactic": "Execution"
}

print("Starting Mini SOC AI analysis...\n")

analysis = analyze_alert(sample_alert)

print("=" * 60)
print("AI SECURITY ALERT ANALYSIS")
print("=" * 60)
print(analysis)
