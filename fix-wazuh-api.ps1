# PowerShell Script to Restart Wazuh Manager API on 192.168.0.159
param (
    [string]$User = "root",
    [string]$HostIP = "192.168.0.159"
)

Write-Host "=========================================" -ForegroundColor Cyan
Write-Host " Wazuh API Auto-Fixer for $HostIP" -ForegroundColor Cyan
Write-Host "=========================================" -ForegroundColor Cyan

$command = "systemctl restart wazuh-manager && sleep 3 && /var/ossec/bin/wazuh-control status"

Write-Host "`nConnecting to $User@$HostIP to restart wazuh-manager..." -ForegroundColor Yellow
ssh -t -o StrictHostKeyChecking=no "$User@$HostIP" $command

Write-Host "`nDone! Now check your browser at https://192.168.0.159/ and click 'Check connection'." -ForegroundColor Green
