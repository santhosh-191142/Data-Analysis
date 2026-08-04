import paramiko
import json
import csv
import os
import re
from datetime import datetime
from collections import Counter

host = "192.168.0.159"
user = "wazuh-user"
password = "wazuh"
workspace = r"d:\Data Analysis\Dashboard"
today_iso = "2026-08-04"

print("=" * 60)
print(" Wazuh Data Analysis & Power BI Export Script")
print(f" Date: {today_iso}")
print("=" * 60)

# ── Load Alerts CSV ───────────────────────────────────────────
alerts_csv_path = os.path.join(workspace, "wazuh_alerts_today.csv")
api_csv_path    = os.path.join(workspace, "wazuh_api_logs_today.csv")

alerts = []
with open(alerts_csv_path, newline='', encoding='utf-8') as f:
    reader = csv.DictReader(f)
    for row in reader:
        alerts.append(row)

api_logs = []
with open(api_csv_path, newline='', encoding='utf-8') as f:
    reader = csv.DictReader(f)
    for row in reader:
        api_logs.append(row)

print(f"\n[1] Loaded {len(alerts)} alerts and {len(api_logs)} API log entries.")

# ── Enrich Alerts with Hour & Severity Label ───────────────────
severity_labels = {
    "0": "Info", "1": "Info", "2": "Info", "3": "Low",
    "4": "Low", "5": "Low", "6": "Medium", "7": "Medium",
    "8": "Medium", "9": "High", "10": "High", "11": "High",
    "12": "Critical", "13": "Critical", "14": "Critical", "15": "Critical"
}

for a in alerts:
    ts = a.get("timestamp", "")
    try:
        dt = datetime.fromisoformat(ts.replace("+0000", "+00:00"))
        a["hour"]   = dt.strftime("%H:00")
        a["date"]   = dt.strftime("%Y-%m-%d")
        a["time"]   = dt.strftime("%H:%M:%S")
    except:
        a["hour"] = ""
        a["date"] = ""
        a["time"] = ""
    level = str(a.get("rule_level", "0"))
    a["severity_label"] = severity_labels.get(level, "Unknown")

# ── Analysis Summary ───────────────────────────────────────────
rule_counts      = Counter(a["rule_description"] for a in alerts)
agent_counts     = Counter(a["agent_name"] for a in alerts)
severity_counts  = Counter(a["severity_label"] for a in alerts)
hour_counts      = Counter(a["hour"] for a in alerts)
srcip_counts     = Counter(a["srcip"] for a in alerts if a["srcip"])
top_rules        = rule_counts.most_common(10)
top_agents       = agent_counts.most_common(10)
top_src_ips      = srcip_counts.most_common(10)

print(f"\n[2] Analysis Complete:")
print(f"    - Unique rules triggered   : {len(rule_counts)}")
print(f"    - Unique agents            : {len(agent_counts)}")
print(f"    - Severity breakdown       : {dict(severity_counts)}")
print(f"    - Top rule                 : {top_rules[0] if top_rules else 'N/A'}")
print(f"    - Top agent                : {top_agents[0] if top_agents else 'N/A'}")

# ── 1. Enriched Alerts CSV (for Power BI) ─────────────────────
enriched_path = os.path.join(workspace, "powerbi_alerts.csv")
with open(enriched_path, 'w', newline='', encoding='utf-8') as f:
    fieldnames = ["timestamp","date","time","hour","rule_id","rule_level",
                  "severity_label","rule_description","agent_id","agent_name",
                  "agent_ip","srcip","dstuser","full_log"]
    writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
    writer.writeheader()
    writer.writerows(alerts)
print(f"\n[3] Saved enriched alerts: powerbi_alerts.csv")

# ── 2. Alerts by Hour CSV ──────────────────────────────────────
hourly_path = os.path.join(workspace, "powerbi_alerts_by_hour.csv")
with open(hourly_path, 'w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    writer.writerow(["hour", "alert_count"])
    for h in sorted(hour_counts.keys()):
        writer.writerow([h, hour_counts[h]])
print(f"[4] Saved hourly trend     : powerbi_alerts_by_hour.csv")

# ── 3. Severity Summary CSV ────────────────────────────────────
severity_path = os.path.join(workspace, "powerbi_severity_summary.csv")
with open(severity_path, 'w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    writer.writerow(["severity_label", "alert_count"])
    for sev in ["Info", "Low", "Medium", "High", "Critical"]:
        writer.writerow([sev, severity_counts.get(sev, 0)])
print(f"[5] Saved severity summary : powerbi_severity_summary.csv")

# ── 4. Top 10 Rules CSV ────────────────────────────────────────
rules_path = os.path.join(workspace, "powerbi_top_rules.csv")
with open(rules_path, 'w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    writer.writerow(["rule_description", "alert_count"])
    for rule, count in top_rules:
        writer.writerow([rule, count])
print(f"[6] Saved top 10 rules     : powerbi_top_rules.csv")

# ── 5. Top Agents CSV ─────────────────────────────────────────
agents_path = os.path.join(workspace, "powerbi_top_agents.csv")
with open(agents_path, 'w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    writer.writerow(["agent_name", "alert_count"])
    for agent, count in top_agents:
        writer.writerow([agent, count])
print(f"[7] Saved top agents       : powerbi_top_agents.csv")

# ── 6. Top Source IPs CSV ─────────────────────────────────────
ips_path = os.path.join(workspace, "powerbi_top_srcips.csv")
with open(ips_path, 'w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    writer.writerow(["srcip", "alert_count"])
    for ip, count in top_src_ips:
        writer.writerow([ip, count])
print(f"[8] Saved top source IPs   : powerbi_top_srcips.csv")

# ── 7. API Logs Enriched CSV ──────────────────────────────────
api_enriched = []
for row in api_logs:
    msg = row.get("API_Log_Message", "")
    log_level = "INFO"
    if "ERROR" in msg:   log_level = "ERROR"
    elif "WARNING" in msg: log_level = "WARNING"
    # Extract time from message
    match = re.match(r"(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})", msg)
    api_time = match.group(1) if match else ""
    api_enriched.append({
        "api_timestamp": api_time or row.get("Timestamp",""),
        "log_level": log_level,
        "message": msg
    })

api_enriched_path = os.path.join(workspace, "powerbi_api_logs.csv")
with open(api_enriched_path, 'w', newline='', encoding='utf-8') as f:
    writer = csv.DictWriter(f, fieldnames=["api_timestamp","log_level","message"])
    writer.writeheader()
    writer.writerows(api_enriched)
print(f"[9] Saved enriched API logs: powerbi_api_logs.csv")

# ── Print Summary Table ────────────────────────────────────────
print("\n" + "=" * 60)
print(" FINAL SUMMARY - TODAY's Security Posture")
print("=" * 60)
print(f"  Total Alerts    : {len(alerts)}")
for sev in ["Critical","High","Medium","Low","Info"]:
    print(f"  {sev:<10}      : {severity_counts.get(sev,0)}")
print(f"\n  Top Alert Rule  : {top_rules[0][0] if top_rules else 'N/A'}")
print(f"  Top Agent       : {top_agents[0][0] if top_agents else 'N/A'}")
print(f"  Top Source IP   : {top_src_ips[0][0] if top_src_ips else 'N/A'}")
print("=" * 60)
print("\nAll Power BI CSV files are ready in:", workspace)
