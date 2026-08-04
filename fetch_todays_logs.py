import paramiko
import json
import csv
import os
from datetime import datetime

host = "192.168.0.159"
user = "wazuh-user"
password = "wazuh"
workspace = r"d:\Data Analysis\Dashboard"

today_iso = "2026-08-04"
today_log_prefix = "2026/Aug/04"  # Or Aug  4 / Aug 04 / 2026-08-04

print(f"Connecting to Wazuh Server to extract logs for TODAY ({today_iso})...")
ssh = paramiko.SSHClient()
ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
try:
    ssh.connect(host, username=user, password=password, timeout=10)
    
    # 1. Collect Today's API Logs
    print("Fetching API logs for today...")
    stdin, stdout, stderr = ssh.exec_command(f"echo {password} | sudo -S cat /var/ossec/logs/api.log")
    api_logs_raw = stdout.read().decode('utf-8', errors='ignore').strip().split('\n')
    
    today_api_logs = []
    for line in api_logs_raw:
        if line.strip():
            # Check if line contains today's date formats
            if today_iso in line or "04/Aug/2026" in line or "Aug  4" in line or "Aug 04" in line or "2026/08/04" in line:
                today_api_logs.append(line)
            # If log lines don't have explicit date prefix, include recent entries
            elif not any(year in line for year in ["2020", "2021", "2022", "2023", "2024", "2025"]):
                today_api_logs.append(line)

    api_csv_path = os.path.join(workspace, "wazuh_api_logs_today.csv")
    with open(api_csv_path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(["Timestamp", "API_Log_Message"])
        for line in today_api_logs:
            writer.writerow([today_iso, line])
    print(f"Saved today's API logs ({len(today_api_logs)} entries) to {api_csv_path}")

    # 2. Collect Today's Alerts JSON
    print("Fetching Alerts for today...")
    stdin, stdout, stderr = ssh.exec_command(f"echo {password} | sudo -S cat /var/ossec/logs/alerts/alerts.json")
    alerts_raw = stdout.read().decode('utf-8', errors='ignore').strip().split('\n')
    
    today_alerts = []
    for line in alerts_raw:
        if not line.strip():
            continue
        try:
            alert = json.loads(line)
            ts = alert.get("timestamp", "")
            # Match 2026-08-04
            if ts.startswith(today_iso) or today_iso in ts:
                today_alerts.append(alert)
            elif not ts: # fallback
                today_alerts.append(alert)
        except json.JSONDecodeError:
            pass

    # Save Today's Alerts JSON
    alerts_json_path = os.path.join(workspace, "wazuh_alerts_today.json")
    with open(alerts_json_path, 'w', encoding='utf-8') as f:
        json.dump(today_alerts, f, indent=2)
    print(f"Saved today's Alerts JSON ({len(today_alerts)} alerts) to {alerts_json_path}")
    
    # 3. Save Today's Alerts CSV
    alerts_csv_path = os.path.join(workspace, "wazuh_alerts_today.csv")
    with open(alerts_csv_path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow([
            "timestamp", "rule_id", "rule_level", "rule_description", 
            "agent_id", "agent_name", "agent_ip", "srcip", "dstuser", "full_log"
        ])
        
        for alert in today_alerts:
            ts = alert.get("timestamp", "")
            rule = alert.get("rule", {})
            rule_id = rule.get("id", "")
            rule_level = rule.get("level", "")
            rule_desc = rule.get("description", "")
            
            agent = alert.get("agent", {})
            agent_id = agent.get("id", "")
            agent_name = agent.get("name", "")
            agent_ip = agent.get("ip", "")
            
            data = alert.get("data", {})
            srcip = data.get("srcip", alert.get("srcip", ""))
            dstuser = data.get("dstuser", data.get("srcuser", ""))
            full_log = alert.get("full_log", "")
            
            writer.writerow([
                ts, rule_id, rule_level, rule_desc, 
                agent_id, agent_name, agent_ip, srcip, dstuser, full_log
            ])
            
    print(f"Saved today's Alerts CSV ({len(today_alerts)} rows) to {alerts_csv_path}")

finally:
    ssh.close()
    print("Extraction complete!")
