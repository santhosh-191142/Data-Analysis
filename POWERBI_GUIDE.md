# Wazuh Security Dashboard - Power BI Setup Guide

## Today's Analysis Summary (2026-08-04)

| Metric | Value |
|--------|-------|
| Total Alerts | **2,347** |
| Critical | 0 |
| High | **1** |
| Medium | **620** |
| Low | **1,726** |
| Unique Rules Triggered | **9** |
| Top Rule | Windows audit failure event (1,359 hits) |
| Top Agent | SANDY (192.168.0.133) - 2,144 alerts |
| API Log Entries | **163** |

---

## Files Ready for Power BI

| File | Purpose | Rows |
|------|---------|------|
| `powerbi_alerts.csv` | Main fact table (all alerts enriched) | 2,347 |
| `powerbi_alerts_by_hour.csv` | Hourly alert trend | 24 |
| `powerbi_severity_summary.csv` | Severity counts | 5 |
| `powerbi_top_rules.csv` | Top 10 triggered rules | 10 |
| `powerbi_top_agents.csv` | Top agents by alert count | 2 |
| `powerbi_top_srcips.csv` | Top attacking source IPs | varies |
| `powerbi_api_logs.csv` | API activity logs enriched | 163 |

---

## Step-by-Step Power BI Dashboard Build

### Step 1: Open Power BI Desktop
- Download from: https://powerbi.microsoft.com/downloads
- Open **Power BI Desktop**

### Step 2: Import All 7 CSV Files
1. Click **Home → Get Data → Text/CSV**
2. Import each file in the list above
3. Click **Transform Data → Close & Apply**

### Step 3: Build the Dashboard Pages

#### Page 1 — Security Overview
| Visual | Type | Fields |
|--------|------|--------|
| Total Alerts | Card | Count of timestamp |
| High Alerts | Card | Filter severity_label = High |
| Medium Alerts | Card | Filter severity_label = Medium |
| Severity Breakdown | Donut Chart | Legend: severity_label, Values: count |
| Alerts by Agent | Bar Chart | Axis: agent_name, Values: count |

#### Page 2 — Alert Trends (Time)
| Visual | Type | Fields |
|--------|------|--------|
| Alerts Over Time | Line Chart | X: hour, Y: alert_count |
| Top 10 Rules | Horizontal Bar | Axis: rule_description, Values: alert_count |

#### Page 3 — Rule Detail Table
| Visual | Type | Fields |
|--------|------|--------|
| All Alerts | Table | timestamp, severity_label, rule_description, agent_name, srcip |
| Source IPs | Bar Chart | Axis: srcip, Values: alert_count |

#### Page 4 — API Activity
| Visual | Type | Fields |
|--------|------|--------|
| API Log Levels | Bar Chart | Axis: log_level, Values: count |
| API Log Detail | Table | api_timestamp, log_level, message |

### Step 4: Add Slicers (Filters)
Add these slicers to make the dashboard interactive:
- **severity_label** (filter by Critical/High/Medium/Low)
- **agent_name** (filter by computer/server)
- **hour** (filter by time of day)

### Step 5: Apply Cybersecurity Theme
- **View → Themes → Executive** (or Accessible Default)
- Background: Dark (`#0a0d14`)
- Critical/High: Red (`#ef4444`)
- Medium: Orange (`#f59e0b`)
- Low: Blue (`#3b82f6`)
- Font: Segoe UI

---

## Key Security Findings

1. **Windows audit failure events** are the most triggered rule (1,359 alerts) — these are the failed SSH login attempts you simulated
2. **SANDY (192.168.0.133)** is the most active agent generating 2,144 of 2,347 total alerts
3. **File Integrity Monitoring (FIM)** alerts are appearing from the wazuh-server node showing filesystem changes
4. **1 High severity alert** detected — worth investigating in the dashboard
5. All alerts are from today (2026-08-04), confirming real-time collection is working
