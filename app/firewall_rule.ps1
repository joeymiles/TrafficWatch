param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('block', 'unblock', 'list', 'apply', 'clear')]
    [string]$Action,
    [string]$Name = '',
    [string]$RemoteAddress = '',
    [ValidateSet('Inbound', 'Outbound')]
    [string]$Direction = 'Outbound',
    [string]$Prefix = 'TrafficWatch-block-',
    [string]$Description = 'TrafficWatch one-click block (user confirmed)',
    [ValidateRange(0, 1440)]
    [int]$Minutes = 0,
    [switch]$OutboundOnly
)
$ErrorActionPreference = 'Stop'
if ($Action -eq 'list') {
    $rules = Get-NetFirewallRule -DisplayName ($Prefix + '*') -ErrorAction SilentlyContinue
    if (-not $rules) { Write-Output '[]'; exit 0 }
    $out = @()
    foreach ($r in @($rules)) {
        $addr = (Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $r).RemoteAddress
        $out += [pscustomobject]@{
            name = $r.DisplayName
            enabled = [bool]$r.Enabled
            direction = [string]$r.Direction
            action = [string]$r.Action
            remote = ($addr -join ',')
            description = [string]$r.Description
        }
    }
    $out | ConvertTo-Json -Compress -Depth 3
    exit 0
}
if ($Action -eq 'block') {
    if (-not $Name -or -not $RemoteAddress) { throw 'Name and RemoteAddress required' }
    if (Get-NetFirewallRule -DisplayName $Name -ErrorAction SilentlyContinue) {
        Write-Output 'exists'
        exit 0
    }
    New-NetFirewallRule -DisplayName $Name -Direction $Direction -Action Block -RemoteAddress $RemoteAddress -Profile Any -Description $Description | Out-Null
    Write-Output 'created'
    exit 0
}
if ($Action -eq 'unblock') {
    if (-not $Name) { throw 'Name required' }
    $r = Get-NetFirewallRule -DisplayName $Name -ErrorAction SilentlyContinue
    if (-not $r) { Write-Output 'missing'; exit 0 }
    Remove-NetFirewallRule -DisplayName $Name
    Write-Output 'removed'
    exit 0
}
if ($Action -eq 'apply' -or $Action -eq 'clear') {
    # This part may run as administrator, so it checks the address again and
    # works out every name itself.
    $addr = $null
    if ($RemoteAddress -match '%' -or -not [System.Net.IPAddress]::TryParse($RemoteAddress, [ref]$addr)) { throw 'invalid address' }
    $ip = $addr.ToString()
    $safe = $ip.Replace(':', '_')
    if ($safe -notmatch '^[0-9a-fA-F._]+$') { throw 'invalid address' }
    $outName = "TrafficWatch-block-out-$safe"
    $inName = "TrafficWatch-block-in-$safe"
    $task = "TrafficWatch-unblock-$safe"
    foreach ($n in @($outName, $inName)) {
        Get-NetFirewallRule -DisplayName $n -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    }
    Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
    if ($Action -eq 'clear') { Write-Output 'removed'; exit 0 }

    $desc = $Description
    if ($Minutes -gt 0) {
        $until = (Get-Date).AddMinutes($Minutes)
        $desc = 'TrafficWatch timed block; expires=' + $until.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        # Windows ends the block, so it ends on time even if TrafficWatch is closed or
        # the PC restarts. The command is fixed text and points at no file a user can edit.
        $cmd = "Remove-NetFirewallRule -DisplayName '$outName','$inName' -ErrorAction SilentlyContinue"
        $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $act = New-ScheduledTaskAction -Execute $exe -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -Command "' + $cmd + '"')
        $trg = New-ScheduledTaskTrigger -Once -At $until
        $trg.EndBoundary = $until.AddDays(30).ToString('yyyy-MM-ddTHH:mm:ss')
        $set = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -DeleteExpiredTaskAfter (New-TimeSpan -Days 1)
        $who = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        Register-ScheduledTask -TaskName $task -Action $act -Trigger $trg -Settings $set -Principal $who -Description 'Ends a timed TrafficWatch block.' -Force | Out-Null
    }
    New-NetFirewallRule -DisplayName $outName -Direction Outbound -Action Block -RemoteAddress $ip -Profile Any -Description $desc | Out-Null
    if (-not $OutboundOnly) {
        New-NetFirewallRule -DisplayName $inName -Direction Inbound -Action Block -RemoteAddress $ip -Profile Any -Description $desc | Out-Null
    }
    Write-Output 'created'
    exit 0
}
