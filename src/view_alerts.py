
from database import get_all_alerts

alerts = get_all_alerts()

print("\n========== STORED MINI SOC ALERTS ==========")

for alert in alerts:
    print(f"""
Database ID: {alert[0]}
Timestamp:   {alert[1]}
Rule ID:     {alert[2]}
Severity:    {alert[3]}
Description: {alert[4]}
Agent:       {alert[5]}
Process:     {alert[6]}
MITRE ID:    {alert[8]}
---------------------------------------------
""")

print(f"Total records in database: {len(alerts)}")
