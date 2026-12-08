[CmdletBinding()]
param(
    [Parameter()]
    [ValidateSet('Auto', 'ActiveDirectory', 'Local')]
    [string]$Mode = 'Auto',

    [Parameter()]
    [string[]]$ADPrivilegedGroupNames = @(
        'Domain Admins', 'Enterprise Admins', 'Schema Admins',
        'Administrators', 'Account Operators', 'Backup Operators',
        'Server Operators', 'Group Policy Creator Owners'
    ),

    [Parameter()]
    [string[]]$LocalPrivilegedGroupNames = @(
        'Administrators', 'Remote Desktop Users', 'Backup Operators',
        'Remote Management Users', 'Hyper-V Administrators'
    ),

    [Parameter()]
    [string]$OutputDirectory = (Join-Path $env:USERPROFILE 'Documents\IAM-Hardening-Reports')
)

$ErrorActionPreference = 'Stop'

try {
    if (-not (Test-Path -LiteralPath $OutputDirectory)) {
        New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
    }

    $computer = Get-CimInstance -ClassName Win32_ComputerSystem
    $adModuleAvailable = [bool](Get-Module -ListAvailable -Name ActiveDirectory)
    $selectedMode = $Mode

    if ($Mode -eq 'Auto') {
        if ($computer.PartOfDomain -and $adModuleAvailable) {
            $selectedMode = 'ActiveDirectory'
        }
        else {
            $selectedMode = 'Local'
        }
    }

    $results = @()
    $errors = @()

    if ($selectedMode -eq 'ActiveDirectory') {
        if (-not $computer.PartOfDomain) {
            throw 'Active Directory mode was requested, but this computer is not domain-joined.'
        }
        if (-not $adModuleAvailable) {
            throw 'Active Directory mode was requested, but the ActiveDirectory module is not available.'
        }

        Import-Module ActiveDirectory -ErrorAction Stop
        $domain = Get-ADDomain -ErrorAction Stop

        foreach ($groupName in $ADPrivilegedGroupNames) {
            try {
                $group = Get-ADGroup -Identity $groupName -Properties GroupScope, GroupCategory, SID -ErrorAction Stop
                $members = @(Get-ADGroupMember -Identity $group.DistinguishedName -Recursive -ErrorAction Stop)

                if ($members.Count -eq 0) {
                    $results += [pscustomobject]@{
                        AuditMode = 'ActiveDirectory'
                        Domain = $domain.DNSRoot
                        GroupName = $group.Name
                        GroupScope = [string]$group.GroupScope
                        MemberName = $null
                        SamAccountName = $null
                        ObjectClass = $null
                        MemberSID = $null
                        MembershipDetail = 'No members returned by query'
                    }
                }
                else {
                    foreach ($member in $members) {
                        $results += [pscustomobject]@{
                            AuditMode = 'ActiveDirectory'
                            Domain = $domain.DNSRoot
                            GroupName = $group.Name
                            GroupScope = [string]$group.GroupScope
                            MemberName = $member.Name
                            SamAccountName = $member.SamAccountName
                            ObjectClass = $member.objectClass
                            MemberSID = [string]$member.SID
                            MembershipDetail = 'Recursive membership result'
                        }
                    }
                }
            }
            catch {
                $errors += [pscustomobject]@{
                    AuditMode = 'ActiveDirectory'
                    GroupName = $groupName
                    Error = $_.Exception.Message
                }
            }
        }
    }
    else {
        if (-not (Get-Command Get-LocalGroup -ErrorAction SilentlyContinue)) {
            throw 'LocalAccounts cmdlets are unavailable. Run 64-bit Windows PowerShell on a supported Windows host.'
        }

        $availableGroups = @(Get-LocalGroup)
        foreach ($groupName in $LocalPrivilegedGroupNames) {
            $group = $availableGroups | Where-Object { $_.Name -eq $groupName } | Select-Object -First 1
            if (-not $group) {
                $errors += [pscustomobject]@{
                    AuditMode = 'Local'
                    GroupName = $groupName
                    Error = 'Group not found by this name. Localized Windows installations may use a different group name.'
                }
                continue
            }

            try {
                $members = @(Get-LocalGroupMember -Group $group.Name -ErrorAction Stop)
                if ($members.Count -eq 0) {
                    $results += [pscustomobject]@{
                        AuditMode = 'Local'
                        Domain = $computer.Domain
                        GroupName = $group.Name
                        GroupScope = 'Local'
                        MemberName = $null
                        SamAccountName = $null
                        ObjectClass = $null
                        MemberSID = $null
                        MembershipDetail = 'No members returned by query'
                    }
                }
                else {
                    foreach ($member in $members) {
                        $results += [pscustomobject]@{
                            AuditMode = 'Local'
                            Domain = $computer.Domain
                            GroupName = $group.Name
                            GroupScope = 'Local'
                            MemberName = $member.Name
                            SamAccountName = $member.Name
                            ObjectClass = $member.ObjectClass
                            MemberSID = [string]$member.SID
                            MembershipDetail = 'Direct local group membership'
                        }
                    }
                }
            }
            catch {
                $errors += [pscustomobject]@{
                    AuditMode = 'Local'
                    GroupName = $group.Name
                    Error = $_.Exception.Message
                }
            }
        }
    }

    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $safeHost = $computer.Name -replace '[^A-Za-z0-9_.-]', '_'
    $memberPath = Join-Path $OutputDirectory ("privileged-access-{0}-{1}.csv" -f $safeHost, $stamp)
    $errorPath = Join-Path $OutputDirectory ("privileged-access-errors-{0}-{1}.csv" -f $safeHost, $stamp)
    $metaPath = Join-Path $OutputDirectory ("privileged-access-summary-{0}-{1}.json" -f $safeHost, $stamp)

    if ($results.Count -gt 0) {
        $results | Export-Csv -LiteralPath $memberPath -NoTypeInformation -Encoding UTF8
    }
    if ($errors.Count -gt 0) {
        $errors | Export-Csv -LiteralPath $errorPath -NoTypeInformation -Encoding UTF8
    }

    $summary = [pscustomobject]@{
        GeneratedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
        ComputerName = $computer.Name
        DomainJoined = [bool]$computer.PartOfDomain
        RequestedMode = $Mode
        SelectedMode = $selectedMode
        RowsReturned = $results.Count
        QueryErrors = $errors.Count
        ResultFile = if ($results.Count -gt 0) { $memberPath } else { $null }
        ErrorFile = if ($errors.Count -gt 0) { $errorPath } else { $null }
        Interpretation = 'Membership inventory only. Validate nested membership, delegated rights, application permissions, local rights assignments, and effective access separately.'
    }
    $summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $metaPath -Encoding UTF8

    Write-Output 'Privileged access audit completed. No accounts or group memberships were changed.'
    Write-Output ("Selected mode: {0}" -f $selectedMode)
    Write-Output ("Membership rows: {0}" -f $results.Count)
    Write-Output ("Query errors: {0}" -f $errors.Count)
    Write-Output ("Summary: {0}" -f $metaPath)
    if ($results.Count -gt 0) { Write-Output ("Membership report: {0}" -f $memberPath) }
    if ($errors.Count -gt 0) { Write-Warning ("Review query errors: {0}" -f $errorPath) }
}
catch {
    Write-Error ("Privileged access audit failed: {0}" -f $_.Exception.Message)
    exit 1
}
