import json
import csv
import os
from datetime import datetime
from collections import Counter

workspace = r"d:\Data Analysis\Dashboard"
today_iso = "2026-08-04"

json_path = os.path.join(workspace, "wazuh_alerts_today.json")

severity_labels = {
    0: "Info", 1: "Info", 2: "Info", 3: "Low",
    4: "Low", 5: "Low", 6: "Medium", 7: "Medium",
    8: "Medium", 9: "High", 10: "High", 11: "High",
    12: "Critical", 13: "Critical", 14: "Critical", 15: "Critical"
}

print("=" * 60)
print(" Wazuh JSON Alerts - Full Deep Analysis & Power BI Export")
print(f" Source: wazuh_alerts_today.json")
print("=" * 60)

# ── Load JSON ──────────────────────────────────────────────────
print("\n[1] Loading JSON alerts file...")
with open(json_path, encoding="utf-8") as f:
    alerts = json.load(f)
print(f"    Loaded {len(alerts)} total alerts from JSON.")

# ── Flatten each alert into a rich flat dict ───────────────────
print("[2] Flattening and enriching alert records...")
flat = []
for a in alerts:
    ts = a.get("timestamp", "")
    try:
        dt = datetime.fromisoformat(ts.replace("+0000", "+00:00"))
        hour   = dt.strftime("%H:00")
        date   = dt.strftime("%Y-%m-%d")
        time   = dt.strftime("%H:%M:%S")
    except:
        hour = date = time = ""

    rule       = a.get("rule", {})
    agent      = a.get("agent", {})
    manager    = a.get("manager", {})
    decoder    = a.get("decoder", {})
    data       = a.get("data", {})
    syscheck   = a.get("syscheck", {})
    location   = a.get("location", "")

    level = rule.get("level", 0)
    severity = severity_labels.get(level, "Unknown")

    # Compliance frameworks
    pci_dss    = "|".join(rule.get("pci_dss", []))
    gdpr       = "|".join(rule.get("gdpr", []))
    hipaa      = "|".join(rule.get("hipaa", []))
    nist       = "|".join(rule.get("nist_800_53", []))
    groups     = "|".join(rule.get("groups", []))

    # Syscheck (FIM) fields
    fim_path   = syscheck.get("path", "")
    fim_event  = syscheck.get("event", "")
    fim_md5    = syscheck.get("md5_after", syscheck.get("md5_before", ""))

    flat.append({
        "timestamp"        : ts,
        "date"             : date,
        "time"             : time,
        "hour"             : hour,
        "alert_id"         : a.get("id", ""),
        "rule_id"          : rule.get("id", ""),
        "rule_level"       : level,
        "severity_label"   : severity,
        "rule_description" : rule.get("description", ""),
        "rule_groups"      : groups,
        "pci_dss"          : pci_dss,
        "gdpr"             : gdpr,
        "hipaa"            : hipaa,
        "nist_800_53"      : nist,
        "firedtimes"       : rule.get("firedtimes", ""),
        "agent_id"         : agent.get("id", ""),
        "agent_name"       : agent.get("name", ""),
        "agent_ip"         : agent.get("ip", ""),
        "manager_name"     : manager.get("name", ""),
        "decoder_name"     : decoder.get("name", ""),
        "location"         : location,
        "srcip"            : data.get("srcip", ""),
        "dstuser"          : data.get("dstuser", data.get("srcuser", "")),
        "fim_path"         : fim_path,
        "fim_event"        : fim_event,
        "fim_md5"          : fim_md5,
        "full_log"         : a.get("full_log", "")[:300]
    })

print(f"    Enriched {len(flat)} records with compliance, FIM, and severity fields.")

# ── 1. Full Enriched Alerts CSV ────────────────────────────────
full_csv = os.path.join(workspace, "powerbi_json_alerts_full.csv")
with open(full_csv, 'w', newline='', encoding='utf-8') as f:
    writer = csv.DictWriter(f, fieldnames=list(flat[0].keys()))
    writer.writeheader()
    writer.writerows(flat)
print(f"\n[3] Saved full enriched CSV       : powerbi_json_alerts_full.csv  ({len(flat)} rows)")

# ── 2. Severity Summary ────────────────────────────────────────
sev_counts = Counter(r["severity_label"] for r in flat)
sev_csv = os.path.join(workspace, "powerbi_json_severity.csv")
with open(sev_csv, 'w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    writer.writerow(["severity_label", "alert_count"])
    for sev in ["Critical","High","Medium","Low","Info"]:
        writer.writerow([sev, sev_counts.get(sev, 0)])
print(f"[4] Saved severity summary        : powerbi_json_severity.csv")

# ── 3. Hourly Trend ────────────────────────────────────────────
hour_counts = Counter(r["hour"] for r in flat)
hour_csv = os.path.join(workspace, "powerbi_json_hourly.csv")
with open(hour_csv, 'w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    writer.writerow(["hour", "alert_count"])
    for h in sorted(hour_counts.keys()):
        writer.writerow([h, hour_counts[h]])
print(f"[5] Saved hourly trend            : powerbi_json_hourly.csv")

# ── 4. Top Rules ───────────────────────────────────────────────
rule_counts = Counter(r["rule_description"] for r in flat)
rules_csv = os.path.join(workspace, "powerbi_json_top_rules.csv")
with open(rules_csv, 'w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    writer.writerow(["rule_description","rule_id","alert_count"])
    for rule, count in rule_counts.most_common(10):
        rule_id = next((r["rule_id"] for r in flat if r["rule_description"]==rule), "")
        writer.writerow([rule, rule_id, count])
print(f"[6] Saved top 10 rules            : powerbi_json_top_rules.csv")

# ── 5. Rule Groups ─────────────────────────────────────────────
group_counts = Counter()
for r in flat:
    for g in r["rule_groups"].split("|"):
        if g: group_counts[g] += 1
groups_csv = os.path.join(workspace, "powerbi_json_rule_groups.csv")
with open(groups_csv, 'w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    writer.writerow(["rule_group","alert_count"])
    for g, c in group_counts.most_common(15):
        writer.writerow([g, c])
print(f"[7] Saved rule groups             : powerbi_json_rule_groups.csv")

# ── 6. Agent Summary ───────────────────────────────────────────
agent_counts = Counter(r["agent_name"] for r in flat)
agents_csv = os.path.join(workspace, "powerbi_json_agents.csv")
with open(agents_csv, 'w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    writer.writerow(["agent_name","agent_ip","alert_count"])
    for agent, count in agent_counts.most_common():
        ip = next((r["agent_ip"] for r in flat if r["agent_name"]==agent), "")
        writer.writerow([agent, ip, count])
print(f"[8] Saved agent summary           : powerbi_json_agents.csv")

# ── 7. Compliance Coverage ─────────────────────────────────────
comp_csv = os.path.join(workspace, "powerbi_json_compliance.csv")
with open(comp_csv, 'w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    writer.writerow(["framework","control","alert_count"])
    pci_counts  = Counter(c for r in flat for c in r["pci_dss"].split("|") if c)
    gdpr_counts = Counter(c for r in flat for c in r["gdpr"].split("|") if c)
    hipaa_counts= Counter(c for r in flat for c in r["hipaa"].split("|") if c)
    nist_counts = Counter(c for r in flat for c in r["nist_800_53"].split("|") if c)
    for c, n in pci_counts.most_common(10):  writer.writerow(["PCI-DSS", c, n])
    for c, n in gdpr_counts.most_common(10): writer.writerow(["GDPR", c, n])
    for c, n in hipaa_counts.most_common(10):writer.writerow(["HIPAA", c, n])
    for c, n in nist_counts.most_common(10): writer.writerow(["NIST 800-53", c, n])
print(f"[9] Saved compliance coverage     : powerbi_json_compliance.csv")

# ── 8. FIM (File Integrity) Alerts ────────────────────────────
fim_alerts = [r for r in flat if r["fim_path"]]
fim_csv = os.path.join(workspace, "powerbi_json_fim.csv")
with open(fim_csv, 'w', newline='', encoding='utf-8') as f:
    fieldnames = ["timestamp","agent_name","fim_event","fim_path","fim_md5","severity_label","full_log"]
    writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
    writer.writeheader()
    writer.writerows(fim_alerts)
print(f"[10] Saved FIM/File Integrity alerts: powerbi_json_fim.csv  ({len(fim_alerts)} rows)")

# ── Final Summary ──────────────────────────────────────────────
print("\n" + "=" * 60)
print(" DEEP ANALYSIS RESULTS - wazuh_alerts_today.json")
print("=" * 60)
print(f"  Total Alerts          : {len(flat)}")
for sev in ["Critical","High","Medium","Low","Info"]:
    print(f"  {sev:<12}          : {sev_counts.get(sev,0)}")
print(f"\n  FIM Alerts            : {len(fim_alerts)}")
print(f"\n  Top Rule              : {rule_counts.most_common(1)[0]}")
print(f"  Top Agent             : {agent_counts.most_common(1)[0]}")
print(f"\n  PCI-DSS Controls Hit  : {len(pci_counts)}")
print(f"  GDPR Articles Hit     : {len(gdpr_counts)}")
print(f"  HIPAA Controls Hit    : {len(hipaa_counts)}")
print(f"  NIST Controls Hit     : {len(nist_counts)}")
print("=" * 60)
print("\nAll Power BI JSON-based CSV files saved to:", workspace)
