
import sqlite3
import hashlib
import json
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_FILE = PROJECT_ROOT / "data" / "minisoc.db"


def get_connection():
    DATABASE_FILE.parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(DATABASE_FILE)


def create_database():
    with get_connection() as connection:
        connection.execute("""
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

        columns = [
            row[1] for row in
            connection.execute("PRAGMA table_info(alerts)").fetchall()
        ]

        if "event_hash" not in columns:
            connection.execute(
                "ALTER TABLE alerts ADD COLUMN event_hash TEXT"
            )

        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
            idx_alerts_event_hash
            ON alerts(event_hash)
            WHERE event_hash IS NOT NULL
        """)

    print("Mini SOC database ready.")


def insert_alert(alert):
    """Insert an alert only if its fingerprint is not already stored."""

    fingerprint_fields = {
        key: alert.get(key)
        for key in (
            "timestamp", "rule_id", "severity", "description",
            "agent", "process", "command_line", "mitre_id"
        )
    }

    canonical_data = json.dumps(
        fingerprint_fields,
        sort_keys=True,
        separators=(",", ":")
    )

    event_hash = hashlib.sha256(
        canonical_data.encode("utf-8")
    ).hexdigest()

    severity = alert.get("severity")
    severity = int(severity) if str(severity).isdigit() else None

    with get_connection() as connection:
        cursor = connection.execute("""
            INSERT OR IGNORE INTO alerts (
                timestamp, rule_id, severity, description,
                agent, process, command_line, mitre_id, event_hash
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            alert.get("timestamp"),
            str(alert.get("rule_id", "")),
            severity,
            alert.get("description"),
            alert.get("agent"),
            alert.get("process"),
            alert.get("command_line"),
            alert.get("mitre_id"),
            event_hash
        ))

        if cursor.rowcount == 1:
            print("New alert inserted.")
            return True

        print("Duplicate alert skipped.")
        return False


def get_all_alerts():
    with get_connection() as connection:
        return connection.execute("""
            SELECT id, timestamp, rule_id, severity,
                   description, agent, process,
                   command_line, mitre_id
            FROM alerts
            ORDER BY id DESC
        """).fetchall()


def get_alerts_by_severity(level):
    with get_connection() as connection:
        return connection.execute("""
            SELECT id, timestamp, rule_id, severity,
                   description, agent, process,
                   command_line, mitre_id
            FROM alerts
            WHERE severity = ?
            ORDER BY id DESC
        """, (level,)).fetchall()


def search_alerts_by_rule(rule_id):
    with get_connection() as connection:
        return connection.execute("""
            SELECT id, timestamp, rule_id, severity,
                   description, agent, process,
                   command_line, mitre_id
            FROM alerts
            WHERE rule_id = ?
            ORDER BY id DESC
        """, (str(rule_id),)).fetchall()


def get_recent_alerts(limit=10):
    limit = max(1, min(int(limit), 100))

    with get_connection() as connection:
        return connection.execute("""
            SELECT id, timestamp, rule_id, severity,
                   description, agent, process,
                   command_line, mitre_id
            FROM alerts
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()


def get_alert_count():
    with get_connection() as connection:
        result = connection.execute(
            "SELECT COUNT(*) FROM alerts"
        ).fetchone()

    return result[0]


if __name__ == "__main__":
    create_database()
