

import json
import re
from pathlib import Path




PROJECT_ROOT = Path(__file__).resolve().parent.parent
MITRE_FILE = PROJECT_ROOT / "data" / "mitre_techniques.json"


def load_mitre_reference():
    """Load the local MITRE ATT&CK reference."""

    with open(MITRE_FILE, "r", encoding="utf-8") as file:
        records = json.load(file)

    return {
        item["technique_id"]: item
        for item in records
    }


def extract_technique_id(value):
    """Extract a MITRE technique ID from stored alert data."""

    if not value:
        return None

    match = re.search(
        r"T\d{4}(?:\.\d{3})?",
        str(value).upper()
    )

    return match.group(0) if match else None


def enrich_alerts(alerts):
    """Add MITRE technique names and tactics to alert records."""

    reference = load_mitre_reference()
    result = alerts.copy()

    if "mitre_id" not in result.columns:
        result["mitre_id"] = None

    result["technique_id"] = result["mitre_id"].apply(
        extract_technique_id
    )

    result["technique_name"] = result["technique_id"].apply(
        lambda technique_id: (
            reference.get(technique_id, {}).get(
                "technique_name", "Unmapped technique"
            )
            if technique_id else "No MITRE ID"
        )
    )

    result["tactic"] = result["technique_id"].apply(
        lambda technique_id: (
            reference.get(technique_id, {}).get(
                "tactic", "Unknown"
            )
            if technique_id else "Unknown"
        )
    )

    return result

