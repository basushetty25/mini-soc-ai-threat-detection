
# Day 10 - SQLite Database Integration

## Objective
Integrate SQLite with the Python Wazuh alert processor.

## Implementation
- Created database.py.
- Created SQLite database minisoc.db.
- Created alerts table.
- Implemented insert_alert().
- Implemented get_all_alerts().
- Connected alert_processor.py to SQLite.
- Created view_alerts.py to retrieve stored alerts.

## Database Table

| Column      | Data Type |
|---          |---|
| id          | INTEGER |
| timestamp   | TEXT |
| rule_id     | TEXT |
| severity    | INTEGER |
| description | TEXT |
| agent       | TEXT |
| process     | TEXT |
| command_line | TEXT |
| mitre_id    | TEXT |

## Verification
- Database created: Yes
- Alert inserted:  Yes
- Alert retrieved: Yes

## Conclusion
The Mini SOC system can now process sample Wazuh alerts
and store structured alert records in a local SQLite database.
