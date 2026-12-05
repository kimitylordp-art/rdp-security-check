# Check-RdpSecurity.ps1
# Read-only check of Remote Desktop security settings. It changes nothing.

$results = New-Object System.Collections.Generic.List[object]

function Add-Result($Check, $Status, $Detail) {
    $results.Add([pscustomobject]@{ Check = $Check; Status = $Status; Detail = $Detail })
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

$ts  = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$tcp = "$ts\WinStations\RDP-Tcp"

# 1. Is Remote Desktop enabled?
try {
    $deny = (Get-ItemProperty $ts -ErrorAction Stop).fDenyTSConnections
    if ($deny -eq 0) { Add-Result 'Remote Desktop' 'INFO' 'Enabled' }
    else { Add-Result 'Remote Desktop' 'INFO' 'Disabled' }
} catch { Add-Result 'Remote Desktop' 'UNKNOWN' 'Could not read the setting' }

# 2. Network Level Authentication and port
try {
    $p = Get-ItemProperty $tcp -ErrorAction Stop
    if ($p.UserAuthentication -eq 1) { Add-Result 'Network Level Authentication' 'OK' 'Required' }
    else { Add-Result 'Network Level Authentication' 'WARN' 'Not required' }
    Add-Result 'RDP port' 'INFO' "$($p.PortNumber)"
} catch { Add-Result 'Network Level Authentication' 'UNKNOWN' 'Could not read the setting' }

# 3. Account lockout policy (text output is English-only)
$line = net accounts | Where-Object { $_ -match '^Lockout threshold' }
if (-not $line) { Add-Result 'Account lockout' 'UNKNOWN' 'Check secpol.msc' }
elseif ($line -match 'Never') { Add-Result 'Account lockout' 'WARN' 'No lockout threshold set' }
else { Add-Result 'Account lockout' 'OK' ("Locks after {0} failed attempts" -f ($line -replace '\D', '')) }

# 4. Firewall scope of the built-in Remote Desktop rules
try {
    $rules = Get-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -ErrorAction Stop |
        Where-Object { "$($_.Enabled)" -eq 'True' -and "$($_.Direction)" -eq 'Inbound' }
    if (-not $rules) { Add-Result 'Firewall scope' 'INFO' 'No enabled built-in RDP rule' }
    else {
        $addresses = $rules | Get-NetFirewallAddressFilter | ForEach-Object { $_.RemoteAddress }
        if ($addresses -contains 'Any') { Add-Result 'Firewall scope' 'WARN' 'RDP rule accepts any address' }
        else { Add-Result 'Firewall scope' 'OK' 'RDP rules are limited to set addresses' }
    }
} catch {
    if ($_.FullyQualifiedErrorId -like 'CmdletizationQuery_NotFound*') { Add-Result 'Firewall scope' 'INFO' 'No built-in RDP rule found' }
    else { Add-Result 'Firewall scope' 'UNKNOWN' 'Could not read firewall rules' }
}

# 5. Failed sign-ins in the last 24 hours (needs administrator rights)
if (-not $isAdmin) { Add-Result 'Failed sign-ins (24h)' 'UNKNOWN' 'Run as administrator' }
else {
    try {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = (Get-Date).AddDays(-1) } -ErrorAction Stop)
        $status = if ($events.Count -gt 20) { 'WARN' } else { 'INFO' }
        Add-Result 'Failed sign-ins (24h)' $status "$($events.Count) events (ID 4625)"
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { Add-Result 'Failed sign-ins (24h)' 'OK' 'None found' }
        else { Add-Result 'Failed sign-ins (24h)' 'UNKNOWN' 'Could not read the Security log' }
    }
}

# 6. Most recent installed update
$update = Get-HotFix -ErrorAction SilentlyContinue | Where-Object InstalledOn |
    Sort-Object InstalledOn -Descending | Select-Object -First 1
if (-not $update) { Add-Result 'Windows updates' 'UNKNOWN' 'Check Windows Update' }
else {
    $age = [int]((Get-Date) - $update.InstalledOn).TotalDays
    $status = if ($age -gt 45) { 'WARN' } else { 'OK' }
    Add-Result 'Windows updates' $status "Last update installed $age days ago"
}

$results | Format-Table -AutoSize -Wrap
Write-Host 'This script is read-only. WARN means "review this", not proof of a breach.'
