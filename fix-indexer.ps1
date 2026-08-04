param (
    [string]$User = "wazuh-user",
    [string]$HostIP = "192.168.0.159"
)

Write-Host "=========================================" -ForegroundColor Cyan
Write-Host " Wazuh Indexer Fix for $HostIP" -ForegroundColor Cyan
Write-Host "=========================================" -ForegroundColor Cyan

$command = "sudo sysctl -w vm.max_map_count=262144 && echo 'vm.max_map_count=262144' | sudo tee -a /etc/sysctl.conf && sudo systemctl restart wazuh-indexer && sleep 10 && sudo systemctl status wazuh-indexer"

Write-Host "`nConnecting to $User@$HostIP to restart wazuh-indexer..." -ForegroundColor Yellow
Write-Host "(Please enter the password 'wazuh' when prompted!)" -ForegroundColor Magenta

ssh -t -o StrictHostKeyChecking=no "$User@$HostIP" $command

Write-Host "`nDone! Now run your manual SSH failures again and check the dashboard." -ForegroundColor Green
