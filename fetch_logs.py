import paramiko
import json
import csv
import os

host = "192.168.0.159"
user = "wazuh-user"
password = "wazuh"
workspace = r"d:\Data Analysis\Dashboard"

print("Connecting to Wazuh Server...")
ssh = paramiko.SSHClient()
ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
try:
    ssh.connect(host, username=user, password=password, timeout=10)
    
    # 1. Collect API Logs
    print("Collecting API logs...")
    stdin, stdout, stderr = ssh.exec_command(f"echo {password} | sudo -S cat /var/ossec/logs/api.log")
    api_logs = stdout.read().decode('utf-8').strip().split('\n')
    
    api_csv_path = os.path.join(workspace, "wazuh_api_logs.csv")
    with open(api_csv_path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(["Raw_Log_Entry"])
        for line in api_logs:
            if line.strip():
                writer.writerow([line])
    print(f"Saved API logs to {api_csv_path}")

    # 2. Collect Alerts JSON
    print("Collecting Alerts (JSON)...")
    stdin, stdout, stderr = ssh.exec_command(f"echo {password} | sudo -S cat /var/ossec/logs/alerts/alerts.json")
    alerts_json_str = stdout.read().decode('utf-8').strip()
    alerts_lines = alerts_json_str.split('\n')
    
    alerts_json_path = os.path.join(workspace, "wazuh_alerts.json")
    with open(alerts_json_path, 'w', encoding='utf-8') as f:
        f.write("[\n")
        f.write(",\n".join([line for line in alerts_lines if line.strip()]))
        f.write("\n]")
    print(f"Saved Alerts JSON to {alerts_json_path}")
    
    # 3. Convert Alerts to CSV
    print("Converting Alerts to CSV...")
    alerts_csv_path = os.path.join(workspace, "wazuh_alerts.csv")
    with open(alerts_csv_path, 'w', newline='', encoding='utf-8') as f:
        headers = ["timestamp", "rule_id", "rule_level", "rule_description", "agent_name", "decoder_name"]
        writer = csv.writer(f)
        writer.writerow(headers)
        
        for line in alerts_lines:
            if not line.strip(): continue
            try:
                alert = json.loads(line)
                timestamp = alert.get("timestamp", "")
                rule = alert.get("rule", {})
                rule_id = rule.get("id", "")
                rule_level = rule.get("level", "")
                rule_desc = rule.get("description", "")
                agent = alert.get("agent", {})
                agent_name = agent.get("name", "")
                decoder = alert.get("decoder", {})
                decoder_name = decoder.get("name", "")
                writer.writerow([timestamp, rule_id, rule_level, rule_desc, agent_name, decoder_name])
            except json.JSONDecodeError:
                pass
    print(f"Saved Alerts CSV to {alerts_csv_path}")
    
finally:
    ssh.close()
    print("Finished collecting logs!")
