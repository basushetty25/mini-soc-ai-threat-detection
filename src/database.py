
import sqlite3
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_FILE = PROJECT_ROOT / "data" / "minisoc.db"


def create_database():
    """Create the Mini SOC database and alerts table."""

    DATABASE_FILE.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DATABASE_FILE)

    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            rule_id TEXT,
            severity INTEGER,
            description TEXT,
            agent TEXT,
            process TEXT,
            command_line TEXT,
            mitre_id TEXT
        )
    """)

    connection.commit()
    connection.close()

    print("Mini SOC database created successfully.")


def insert_alert(alert):
    """Insert one processed alert into SQLite."""

    connection = sqlite3.connect(DATABASE_FILE)

    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO alerts (
            timestamp,
            rule_id,
            severity,
            description,
            agent,
            process,
            command_line,
            mitre_id
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        alert.get("timestamp"),
        str(alert.get("rule_id")),
        int(alert["severity"]) if str(alert.get("severity", "")).isdigit() else None,
        alert.get("description"),
        alert.get("agent"),
        alert.get("process"),
        alert.get("command_line"),
        alert.get("mitre_id")
    ))

    connection.commit()
    connection.close()

    print("Alert inserted successfully.")


def get_all_alerts():
    """Retrieve all stored alerts."""

    connection = sqlite3.connect(DATABASE_FILE)

    cursor = connection.cursor()

    cursor.execute("""
        SELECT * FROM alerts
        ORDER BY id DESC
    """)

    records = cursor.fetchall()

    connection.close()

    return records


if __name__ == "__main__":
    create_database()
