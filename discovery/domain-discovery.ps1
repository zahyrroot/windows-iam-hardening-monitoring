[CmdletBinding()]
param(
    [Parameter()]
    [string]$OutputDirectory = (Join-Path $env:USERPROFILE 'Documents\IAM-Hardening-Reports')
)

$ErrorActionPreference = 'Stop'

function Get-RoleName {
    param([int]$Role)
    switch ($Role) {
        0 { 'Standalone Workstation' }
        1 { 'Member Workstation' }
        2 { 'Standalone Server' }
        3 { 'Member Server' }
        4 { 'Backup Domain Controller' }
        5 { 'Primary Domain Controller' }
        default { 'Unknown' }
    }
}

try {
    if (-not (Test-Path -LiteralPath $OutputDirectory)) {
        New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
    }

    $computer = Get-CimInstance -ClassName Win32_ComputerSystem
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $bios = Get-CimInstance -ClassName Win32_BIOS
    $processors = @(Get-CimInstance -ClassName Win32_Processor | Select-Object -ExpandProperty Name -Unique)
    $network = @()

    if (Get-Command Get-NetIPConfiguration -ErrorAction SilentlyContinue) {
        $network = @(Get-NetIPConfiguration | ForEach-Object {
            [pscustomobject]@{
                InterfaceAlias = $_.InterfaceAlias
                InterfaceIndex = $_.InterfaceIndex
                IPv4Address = (@($_.IPv4Address | ForEach-Object { $_.IPAddress }) -join ';')
                IPv6Address = (@($_.IPv6Address | ForEach-Object { $_.IPAddress }) -join ';')
                IPv4DefaultGateway = (@($_.IPv4DefaultGateway | ForEach-Object { $_.NextHop }) -join ';')
                DNSServer = (@($_.DNSServer | ForEach-Object { $_.ServerAddresses }) -join ';')
            }
        })
    }

    $domainDetails = $null
    $domainControllers = @()
    $adModuleAvailable = [bool](Get-Module -ListAvailable -Name ActiveDirectory)

    if ($computer.PartOfDomain -and $adModuleAvailable) {
        try {
            Import-Module ActiveDirectory -ErrorAction Stop
            $adDomain = Get-ADDomain -ErrorAction Stop
            $adForest = Get-ADForest -ErrorAction Stop
            $domainDetails = [pscustomobject]@{
                DNSRoot = $adDomain.DNSRoot
                NetBIOSName = $adDomain.NetBIOSName
                DomainMode = [string]$adDomain.DomainMode
                PDCEmulator = $adDomain.PDCEmulator
                RIDMaster = $adDomain.RIDMaster
                InfrastructureMaster = $adDomain.InfrastructureMaster
                ForestName = $adForest.Name
                ForestMode = [string]$adForest.ForestMode
            }
            $domainControllers = @(Get-ADDomainController -Filter * -ErrorAction Stop |
                Select-Object HostName, IPv4Address, Site, IsGlobalCatalog, OperatingSystem)
        }
        catch {
            Write-Warning ('Active Directory discovery was not completed: ' + $_.Exception.Message)
        }
    }

    $snapshot = [pscustomobject]@{
        GeneratedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
        Computer = [pscustomobject]@{
            Name = $computer.Name
            Manufacturer = $computer.Manufacturer
            Model = $computer.Model
            Domain = $computer.Domain
            PartOfDomain = [bool]$computer.PartOfDomain
            DomainRole = [int]$computer.DomainRole
            DomainRoleName = Get-RoleName -Role ([int]$computer.DomainRole)
            Workgroup = $computer.Workgroup
            TotalPhysicalMemoryBytes = [int64]$computer.TotalPhysicalMemory
            SystemType = $computer.SystemType
            ProcessorNames = $processors
            BIOSSerialNumber = $bios.SerialNumber
        }
        OperatingSystem = [pscustomobject]@{
            Caption = $os.Caption
            Version = $os.Version
            BuildNumber = $os.BuildNumber
            OSArchitecture = $os.OSArchitecture
            InstallDate = $os.InstallDate
            LastBootUpTime = $os.LastBootUpTime
        }
        ActiveDirectoryModuleAvailable = $adModuleAvailable
        ActiveDirectory = $domainDetails
        DomainControllers = $domainControllers
        NetworkInterfaces = $network
        PowerShellVersion = $PSVersionTable.PSVersion.ToString()
    }

    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $jsonPath = Join-Path $OutputDirectory ("domain-discovery-{0}-{1}.json" -f $computer.Name, $stamp)
    $networkPath = Join-Path $OutputDirectory ("network-interfaces-{0}-{1}.csv" -f $computer.Name, $stamp)

    $snapshot | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $jsonPath -Encoding UTF8
    if ($network.Count -gt 0) {
        $network | Export-Csv -LiteralPath $networkPath -NoTypeInformation -Encoding UTF8
    }

    Write-Output 'Discovery completed. No configuration changes were made.'
    Write-Output ("Host: {0}" -f $computer.Name)
    Write-Output ("Domain joined: {0}" -f [bool]$computer.PartOfDomain)
    Write-Output ("Operating system: {0} {1}" -f $os.Caption, $os.Version)
    Write-Output ("JSON report: {0}" -f $jsonPath)
    if ($network.Count -gt 0) {
        Write-Output ("Network report: {0}" -f $networkPath)
    }
}
catch {
    Write-Error ("Domain discovery failed: {0}" -f $_.Exception.Message)
    exit 1
}
