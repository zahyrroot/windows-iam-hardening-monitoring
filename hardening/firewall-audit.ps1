[CmdletBinding()]
param(
    [Parameter()]
    [string]$OutputDirectory = (Join-Path $env:USERPROFILE 'Documents\IAM-Hardening-Reports')
)

$ErrorActionPreference = 'Stop'

function Join-FilterValue {
    param($Value)
    if ($null -eq $Value) { return $null }
    return (@($Value) -join ';')
}

try {
    if (-not (Test-Path -LiteralPath $OutputDirectory)) {
        New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
    }

    foreach ($commandName in @('Get-NetFirewallProfile', 'Get-NetFirewallRule')) {
        if (-not (Get-Command $commandName -ErrorAction SilentlyContinue)) {
            throw ("Required cmdlet is unavailable: {0}" -f $commandName)
        }
    }

    $computer = Get-CimInstance -ClassName Win32_ComputerSystem
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name, Enabled,
        DefaultInboundAction, DefaultOutboundAction, AllowInboundRules,
        AllowLocalFirewallRules, NotifyOnListen, LogAllowed, LogBlocked,
        LogFileName, LogMaxSizeKilobytes)

    $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True -Action Allow -ErrorAction Stop)
    $ruleDetails = @()

    foreach ($rule in $rules) {
        $port = $null
        $address = $null
        $application = $null
        $service = $null

        try { $port = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop } catch { }
        try { $address = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop } catch { }
        try { $application = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop } catch { }
        try { $service = Get-NetFirewallServiceFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop } catch { }

        $ruleDetails += [pscustomobject]@{
            Name = $rule.Name
            DisplayName = $rule.DisplayName
            Group = $rule.Group
            Profile = Join-FilterValue $rule.Profile
            Direction = $rule.Direction
            Action = $rule.Action
            Enabled = $rule.Enabled
            Protocol = if ($port) { Join-FilterValue $port.Protocol } else { $null }
            LocalPort = if ($port) { Join-FilterValue $port.LocalPort } else { $null }
            RemotePort = if ($port) { Join-FilterValue $port.RemotePort } else { $null }
            LocalAddress = if ($address) { Join-FilterValue $address.LocalAddress } else { $null }
            RemoteAddress = if ($address) { Join-FilterValue $address.RemoteAddress } else { $null }
            Program = if ($application) { $application.Program } else { $null }
            Service = if ($service) { $service.Service } else { $null }
        }
    }

    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $safeHost = $computer.Name -replace '[^A-Za-z0-9_.-]', '_'
    $profilePath = Join-Path $OutputDirectory ("firewall-profiles-{0}-{1}.csv" -f $safeHost, $stamp)
    $rulesPath = Join-Path $OutputDirectory ("firewall-inbound-allow-rules-{0}-{1}.csv" -f $safeHost, $stamp)
    $summaryPath = Join-Path $OutputDirectory ("firewall-summary-{0}-{1}.json" -f $safeHost, $stamp)

    $profiles | Export-Csv -LiteralPath $profilePath -NoTypeInformation -Encoding UTF8
    if ($ruleDetails.Count -gt 0) {
        $ruleDetails | Export-Csv -LiteralPath $rulesPath -NoTypeInformation -Encoding UTF8
    }

    $summary = [pscustomobject]@{
        GeneratedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
        ComputerName = $computer.Name
        ProfilesReturned = $profiles.Count
        EnabledInboundAllowRulesReturned = $ruleDetails.Count
        ProfileReport = $profilePath
        InboundAllowRuleReport = if ($ruleDetails.Count -gt 0) { $rulesPath } else { $null }
        Note = 'Enabled inbound allow rules are an inventory for review. This report does not establish network reachability or prove that a rule is exploitable.'
    }
    $summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $summaryPath -Encoding UTF8

    Write-Output 'Firewall audit completed. No firewall settings or rules were changed.'
    Write-Output ("Profiles: {0}" -f $profiles.Count)
    Write-Output ("Enabled inbound allow rules: {0}" -f $ruleDetails.Count)
    Write-Output ("Profile report: {0}" -f $profilePath)
    if ($ruleDetails.Count -gt 0) { Write-Output ("Rule report: {0}" -f $rulesPath) }
    Write-Output ("Summary: {0}" -f $summaryPath)
}
catch {
    Write-Error ("Firewall audit failed: {0}" -f $_.Exception.Message)
    exit 1
}
