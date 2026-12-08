
import json
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
ALERT_FILE = PROJECT_ROOT / "data" / "sample_alerts.jsonl"


def extract_alert(alert):
    """Extract useful information from a Wazuh alert."""

    rule = alert.get("rule", {})
    agent = alert.get("agent", {})

    win = alert.get("data", {}).get("win", {})
    eventdata = win.get("eventdata", {})

    mitre = rule.get("mitre", {})

    return {
        "timestamp": alert.get("timestamp", "Unknown"),
        "rule_id": rule.get("id", "Unknown"),
        "severity": rule.get("level", "Unknown"),
        "description": rule.get("description", "Unknown"),
        "agent": agent.get("name", "Unknown"),
        "process": eventdata.get("image", "Unknown"),
        "command_line": eventdata.get("commandLine", "Unknown"),
        "mitre_id": ", ".join(mitre.get("id", []))
    }


def process_alerts(file_path):
    """Read JSONL alerts and display extracted information."""

    if not file_path.exists():
        print(f"Alert file not found: {file_path}")
        return

    processed_count = 0

    with file_path.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):

            if not line.strip():
                continue

            try:
                alert = json.loads(line)
                result = extract_alert(alert)

                print("\n========== WAZUH ALERT ==========")

                for key, value in result.items():
                    print(f"{key}: {value}")

                processed_count += 1

            except json.JSONDecodeError:
                print(f"Invalid JSON at line {line_number}")

    print("\n=================================")
    print(f"Total alerts processed: {processed_count}")


if __name__ == "__main__":
    process_alerts(ALERT_FILE)
