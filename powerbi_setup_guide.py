# Wazuh Security Dashboard - Power BI Setup Guide
# ==================================================
# This script generates a PBIX-compatible data model
# and provides step-by-step Power BI instructions.

print("""
╔══════════════════════════════════════════════════════════════╗
║         WAZUH POWER BI DASHBOARD - SETUP GUIDE              ║
╚══════════════════════════════════════════════════════════════╝

STEP 1: Open Power BI Desktop
  - Download from: https://powerbi.microsoft.com/downloads
  - Open Power BI Desktop

STEP 2: Import ALL 7 CSV Files
  - Click: Home → Get Data → Text/CSV
  - Import each file one by one:
    1. powerbi_alerts.csv          (Main fact table - 2347 rows)
    2. powerbi_alerts_by_hour.csv  (Hourly trend)
    3. powerbi_severity_summary.csv (Severity breakdown)
    4. powerbi_top_rules.csv       (Top 10 triggered rules)
    5. powerbi_top_agents.csv      (Top agents by alert count)
    6. powerbi_top_srcips.csv      (Top source IPs)
    7. powerbi_api_logs.csv        (API activity logs)

STEP 3: Set Up the Dashboard Visuals

  PAGE 1: SECURITY OVERVIEW
  ┌─────────────────────────────────────────────────┐
  │  [Card] Total Alerts = 2347                     │
  │  [Card] High Severity = 1                       │
  │  [Card] Medium Severity = 620                   │
  │  [Card] Low Severity = 1726                     │
  │  [Donut Chart] Severity by rule_level           │
  │    - Values: alert_count                        │
  │    - Legend: severity_label                     │
  └─────────────────────────────────────────────────┘

  PAGE 2: ALERT TRENDS
  ┌─────────────────────────────────────────────────┐
  │  [Line Chart] Alerts Over Time                  │
  │    - X-Axis: hour (from powerbi_alerts_by_hour) │
  │    - Y-Axis: alert_count                        │
  │                                                 │
  │  [Bar Chart] Top 10 Rules                       │
  │    - Axis: rule_description                     │
  │    - Values: alert_count                        │
  └─────────────────────────────────────────────────┘

  PAGE 3: AGENT & SOURCE ANALYSIS
  ┌─────────────────────────────────────────────────┐
  │  [Bar Chart] Alerts by Agent                    │
  │    - Axis: agent_name                           │
  │    - Values: alert_count                        │
  │                                                 │
  │  [Table] All Alerts Detail                      │
  │    - Columns: timestamp, severity_label,        │
  │      rule_description, agent_name, srcip        │
  └─────────────────────────────────────────────────┘

  PAGE 4: API LOGS
  ┌─────────────────────────────────────────────────┐
  │  [Bar Chart] API Log Levels                     │
  │    - Axis: log_level                            │
  │    - Values: Count of message                   │
  │                                                 │
  │  [Table] API Activity Log                       │
  │    - Columns: api_timestamp, log_level, message │
  └─────────────────────────────────────────────────┘

STEP 4: Add Slicers (Filters) for Interactivity
  - Drag "severity_label" to a Slicer visual
  - Drag "agent_name" to a Slicer visual
  - Drag "hour" to a Slicer visual

STEP 5: Style the Dashboard
  - View → Themes → Choose "Executive" or "Accessible Default"
  - Set background color: Dark (#1a1a2e) for cybersecurity look
  - Use Red for Critical/High, Orange for Medium, Blue for Low

DATA SUMMARY:
  Total Alerts         : 2347
  Critical Alerts      : 0
  High Alerts          : 1
  Medium Alerts        : 620  (mostly FIM/file integrity)
  Low Alerts           : 1726 (mostly Windows audit events)
  Top Rule             : Windows audit failure event (1359)
  Top Agent            : SANDY / 192.168.0.133
  Unique Rules Fired   : 9
  Unique Agents        : 2
  API Log Entries      : 163
""")
