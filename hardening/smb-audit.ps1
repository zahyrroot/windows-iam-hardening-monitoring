[CmdletBinding()]
param(
    [Parameter()]
    [string]$OutputDirectory = (Join-Path $env:USERPROFILE 'Documents\IAM-Hardening-Reports')
)

$ErrorActionPreference = 'Stop'

function Get-SelectedProperties {
    param(
        [Parameter(Mandatory=$true)]$InputObject,
        [Parameter(Mandatory=$true)][string[]]$PropertyNames
    )
    $result = [ordered]@{}
    foreach ($name in $PropertyNames) {
        $property = $InputObject.PSObject.Properties[$name]
        if ($null -ne $property) { $result[$name] = $property.Value }
    }
    return [pscustomobject]$result
}

try {
    if (-not (Test-Path -LiteralPath $OutputDirectory)) {
        New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
    }

    foreach ($commandName in @('Get-SmbServerConfiguration', 'Get-SmbClientConfiguration', 'Get-SmbShare')) {
        if (-not (Get-Command $commandName -ErrorAction SilentlyContinue)) {
            throw ("Required SMB cmdlet is unavailable: {0}" -f $commandName)
        }
    }

    $computer = Get-CimInstance -ClassName Win32_ComputerSystem
    $serverConfig = Get-SmbServerConfiguration
    $clientConfig = Get-SmbClientConfiguration
    $serverFields = @(
        'EnableSMB1Protocol', 'EnableSMB2Protocol', 'EnableSecuritySignature',
        'RequireSecuritySignature', 'EncryptData', 'RejectUnencryptedAccess',
        'EnableAuthenticateUserSharing', 'EnableForcedLogoff', 'EnableLeasing'
    )
    $clientFields = @(
        'EnableSecuritySignature', 'RequireSecuritySignature',
        'EnableInsecureGuestLogons', 'EnableMultiChannel', 'DirectoryCacheLifetime',
        'FileInfoCacheLifetime', 'FileNotFoundCacheLifetime'
    )

    $shareRows = @()
    $accessRows = @()
    $errors = @()
    $shares = @(Get-SmbShare)

    foreach ($share in $shares) {
        $shareRows += [pscustomobject]@{
            Name = $share.Name
            Path = $share.Path
            Description = $share.Description
            ScopeName = $share.ScopeName
            Special = $share.Special
            EncryptData = $share.EncryptData
            ContinuouslyAvailable = $share.ContinuouslyAvailable
            FolderEnumerationMode = [string]$share.FolderEnumerationMode
            CurrentUsers = $share.CurrentUsers
        }

        try {
            $permissions = @(Get-SmbShareAccess -Name $share.Name -ErrorAction Stop)
            foreach ($permission in $permissions) {
                $accessRows += [pscustomobject]@{
                    ShareName = $share.Name
                    AccountName = $permission.AccountName
                    AccessControlType = [string]$permission.AccessControlType
                    AccessRight = [string]$permission.AccessRight
                }
            }
        }
        catch {
            $errors += [pscustomobject]@{
                Area = 'Share permissions'
                Object = $share.Name
                Error = $_.Exception.Message
            }
        }
    }

    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $safeHost = $computer.Name -replace '[^A-Za-z0-9_.-]', '_'
    $serverPath = Join-Path $OutputDirectory ("smb-server-config-{0}-{1}.json" -f $safeHost, $stamp)
    $clientPath = Join-Path $OutputDirectory ("smb-client-config-{0}-{1}.json" -f $safeHost, $stamp)
    $sharePath = Join-Path $OutputDirectory ("smb-shares-{0}-{1}.csv" -f $safeHost, $stamp)
    $accessPath = Join-Path $OutputDirectory ("smb-share-access-{0}-{1}.csv" -f $safeHost, $stamp)
    $errorPath = Join-Path $OutputDirectory ("smb-audit-errors-{0}-{1}.csv" -f $safeHost, $stamp)

    (Get-SelectedProperties -InputObject $serverConfig -PropertyNames $serverFields) |
        ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $serverPath -Encoding UTF8
    (Get-SelectedProperties -InputObject $clientConfig -PropertyNames $clientFields) |
        ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $clientPath -Encoding UTF8
    if ($shareRows.Count -gt 0) { $shareRows | Export-Csv -LiteralPath $sharePath -NoTypeInformation -Encoding UTF8 }
    if ($accessRows.Count -gt 0) { $accessRows | Export-Csv -LiteralPath $accessPath -NoTypeInformation -Encoding UTF8 }
    if ($errors.Count -gt 0) { $errors | Export-Csv -LiteralPath $errorPath -NoTypeInformation -Encoding UTF8 }

    Write-Output 'SMB audit completed. No SMB settings, shares, or permissions were changed.'
    Write-Output ("Shares returned: {0}" -f $shareRows.Count)
    Write-Output ("Share permission rows: {0}" -f $accessRows.Count)
    Write-Output ("Server configuration: {0}" -f $serverPath)
    Write-Output ("Client configuration: {0}" -f $clientPath)
    if ($shareRows.Count -gt 0) { Write-Output ("Shares: {0}" -f $sharePath) }
    if ($accessRows.Count -gt 0) { Write-Output ("Share permissions: {0}" -f $accessPath) }
    if ($errors.Count -gt 0) { Write-Warning ("Some share queries failed. Review: {0}" -f $errorPath) }
    Write-Warning 'Share permissions are not the same as NTFS permissions. Review both before concluding effective access.'
    Write-Warning 'Do not disable SMB protocols or change signing/encryption settings until dependencies and compatibility have been tested.'
}
catch {
    Write-Error ("SMB audit failed: {0}" -f $_.Exception.Message)
    exit 1
}
