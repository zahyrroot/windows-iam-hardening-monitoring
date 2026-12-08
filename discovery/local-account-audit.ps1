[CmdletBinding()]
param(
    [Parameter()]
    [string]$OutputDirectory = (Join-Path $env:USERPROFILE 'Documents\IAM-Hardening-Reports')
)

$ErrorActionPreference = 'Stop'

try {
    if (-not (Test-Path -LiteralPath $OutputDirectory)) {
        New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
    }

    $computer = Get-CimInstance -ClassName Win32_ComputerSystem
    $users = @()
    $groups = @()
    $membership = @()
    $errors = @()

    if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
        $users = @(Get-LocalUser | Select-Object @(
            'Name', 'Enabled', 'LastLogon', 'PasswordLastSet',
            'PasswordRequired', 'PasswordExpires', 'UserMayChangePassword',
            'SID', 'Description', 'PrincipalSource'
        ))
    }
    else {
        $users = @(Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True' |
            Select-Object @{Name='Name';Expression={$_.Name}},
                @{Name='Enabled';Expression={-not [bool]$_.Disabled}},
                @{Name='LastLogon';Expression={$null}},
                @{Name='PasswordLastSet';Expression={$null}},
                PasswordRequired, PasswordExpires,
                @{Name='UserMayChangePassword';Expression={$null}},
                SID, Description,
                @{Name='PrincipalSource';Expression={'CIM fallback'}})
    }

    if (Get-Command Get-LocalGroup -ErrorAction SilentlyContinue) {
        $localGroups = @(Get-LocalGroup)
        $groups = @($localGroups | Select-Object Name, Description, SID)

        foreach ($group in $localGroups) {
            try {
                $members = @(Get-LocalGroupMember -Group $group.Name -ErrorAction Stop)
                foreach ($member in $members) {
                    $membership += [pscustomobject]@{
                        ComputerName = $computer.Name
                        GroupName = $group.Name
                        MemberName = $member.Name
                        ObjectClass = $member.ObjectClass
                        PrincipalSource = $member.PrincipalSource
                        SID = [string]$member.SID
                    }
                }
            }
            catch {
                $errors += [pscustomobject]@{
                    Area = 'Local group membership'
                    Object = $group.Name
                    Error = $_.Exception.Message
                }
            }
        }
    }
    else {
        $errors += [pscustomobject]@{
            Area = 'Local group membership'
            Object = 'Get-LocalGroup cmdlets'
            Error = 'LocalAccounts module cmdlets are unavailable in this PowerShell session.'
        }
    }

    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $userPath = Join-Path $OutputDirectory ("local-users-{0}-{1}.csv" -f $computer.Name, $stamp)
    $groupPath = Join-Path $OutputDirectory ("local-groups-{0}-{1}.csv" -f $computer.Name, $stamp)
    $memberPath = Join-Path $OutputDirectory ("local-group-membership-{0}-{1}.csv" -f $computer.Name, $stamp)
    $errorPath = Join-Path $OutputDirectory ("local-account-audit-errors-{0}-{1}.csv" -f $computer.Name, $stamp)

    $users | Export-Csv -LiteralPath $userPath -NoTypeInformation -Encoding UTF8
    if ($groups.Count -gt 0) { $groups | Export-Csv -LiteralPath $groupPath -NoTypeInformation -Encoding UTF8 }
    if ($membership.Count -gt 0) { $membership | Export-Csv -LiteralPath $memberPath -NoTypeInformation -Encoding UTF8 }
    if ($errors.Count -gt 0) { $errors | Export-Csv -LiteralPath $errorPath -NoTypeInformation -Encoding UTF8 }

    Write-Output 'Local account audit completed. No configuration changes were made.'
    Write-Output ("Computer: {0}" -f $computer.Name)
    Write-Output ("Domain joined: {0}" -f [bool]$computer.PartOfDomain)
    Write-Output ("Local accounts: {0}" -f $users.Count)
    Write-Output ("Local groups: {0}" -f $groups.Count)
    Write-Output ("Membership rows: {0}" -f $membership.Count)
    Write-Output ("Users: {0}" -f $userPath)
    if ($groups.Count -gt 0) { Write-Output ("Groups: {0}" -f $groupPath) }
    if ($membership.Count -gt 0) { Write-Output ("Membership: {0}" -f $memberPath) }
    if ($errors.Count -gt 0) { Write-Warning ("Some queries were incomplete. Review: {0}" -f $errorPath) }
}
catch {
    Write-Error ("Local account audit failed: {0}" -f $_.Exception.Message)
    exit 1
}
