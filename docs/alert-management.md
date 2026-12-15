
# Day 11 - Advanced SQLite Alert Management

## Objective
Improve Mini SOC alert storage and retrieval.

## Implementation
- Added SHA-256 alert fingerprinting.
- Implemented duplicate-alert prevention.
- Added severity-based filtering.
- Added Wazuh rule ID search.
- Added recent-alert retrieval.
- Added total alert counting.

## Files Created or Updated
- src/database.py
- src/search_alerts.py
- src/alert_processor.py

## Testing
- Database connection: done
- Duplicate prevention: done
- Severity filtering: done
- Rule ID search: done
- Recent alerts: done
- Alert count: done

## Conclusion
The database now supports more reliable alert storage
and basic security event retrieval. These functions will
support the upcoming Mini SOC dashboard.
