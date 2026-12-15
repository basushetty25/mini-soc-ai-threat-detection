
from database import (
    create_database,
    get_all_alerts,
    get_alerts_by_severity,
    search_alerts_by_rule,
    get_recent_alerts,
    get_alert_count
)


def display_alerts(alerts):
    if not alerts:
        print("No matching alerts found.")
        return

    for alert in alerts:
        print("-" * 45)
        print(f"Database ID: {alert[0]}")
        print(f"Timestamp:   {alert[1]}")
        print(f"Rule ID:     {alert[2]}")
        print(f"Severity:    {alert[3]}")
        print(f"Description: {alert[4]}")
        print(f"Agent:       {alert[5]}")
        print(f"Process:     {alert[6]}")
        print(f"MITRE ID:    {alert[8]}")


if __name__ == "__main__":
    create_database()

    print("\nMINI SOC ALERT MANAGEMENT")
    print("1. View all alerts")
    print("2. Filter by severity")
    print("3. Search by rule ID")
    print("4. View recent alerts")
    print("5. Count all alerts")

    choice = input("\nEnter your choice: ").strip()

    if choice == "1":
        display_alerts(get_all_alerts())

    elif choice == "2":
        try:
            level = int(input("Enter severity level: "))
            display_alerts(get_alerts_by_severity(level))
        except ValueError:
            print("Enter a valid number.")

    elif choice == "3":
        rule_id = input("Enter Wazuh rule ID: ").strip()
        display_alerts(search_alerts_by_rule(rule_id))

    elif choice == "4":
        display_alerts(get_recent_alerts(10))

    elif choice == "5":
        print(f"Total alerts: {get_alert_count()}")

    else:
        print("Invalid choice.")
