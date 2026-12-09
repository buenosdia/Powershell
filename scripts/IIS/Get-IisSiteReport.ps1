#requires -Version 5.1

<#
.SYNOPSIS
Reports every IIS site with its state, bindings, application pool, folder and https certificates.
.DESCRIPTION
Read-only report of the IIS sites on the local server. Returns one object per site with
its state, bindings, root application pool (state and identity), physical folder, the
certificate behind each https binding (expiry, host-name coverage), a Status of OK,
Attention, Error or NotChecked, and the list of Problems found. Problems are also written
as warnings, as are stopped IIS services. A site that cannot be read is skipped with a warning.

Run as administrator: reading the IIS configuration requires it. Works with Windows
PowerShell 5.1 and PowerShell 7; it does not need the WebAdministration module. If IIS is
not installed, the script throws. Certificates that come from the Central Certificate
Store are not checked.
.PARAMETER CertWarnDays
Flag an https certificate that expires within this many days. Default 30.
.EXAMPLE
.\Get-IisSiteReport.ps1 | Format-Table Name, State, Status, AppPool, NextCertExpiry
.EXAMPLE
.\Get-IisSiteReport.ps1 -CertWarnDays 60 | Where-Object Status -ne 'OK' | Select-Object Name, Problems
.EXAMPLE
.\Get-IisSiteReport.ps1 | ConvertTo-Json -Depth 4 | Set-Content -Path .\iis-sites.json
#>
[CmdletBinding()]
[OutputType([pscustomobject])]
param(
    [ValidateRange(1, 3650)]
    [int]$CertWarnDays = 30
)

$ErrorActionPreference = 'Stop'

function Write-VerboseLog {
    # Verbose text with the date and computer name, so logs from several servers can be merged.
    param([string]$Message)
    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
}

function Assert-Administrator {
    # Throws unless this session is elevated.
    $Principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Run this script as administrator (elevated) on $env:COMPUTERNAME."
    }
}

function Import-IisAdministration {
    # Loads Microsoft.Web.Administration from the IIS folder; throws when IIS is not installed.
    if ('Microsoft.Web.Administration.ServerManager' -as [type]) { return }
    $AssemblyPath = Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll'
    if (-not (Test-Path -LiteralPath $AssemblyPath)) {
        throw "IIS is not installed on $env:COMPUTERNAME ($AssemblyPath not found)."
    }
    Add-Type -Path $AssemblyPath
}

function Get-ObjectState {
    param([object]$InputObject)
    # State throws for objects whose service is not running (e.g. FTP sites, stopped WAS).
    # PowerShell can turn that failure into $null, so an empty state also means Unknown.
    $StateText = ''
    try {
        $StateText = "$($InputObject.State)"
    }
    catch {
        Write-VerboseLog "Could not read state: $($_.Exception.Message)"
    }
    if (-not $StateText) { $StateText = 'Unknown' }
    return $StateText
}

function Test-HostCovered {
    param([string]$HostName, [string[]]$DnsNames)
    foreach ($DnsName in $DnsNames) {
        if ($DnsName -ieq $HostName) {
            return $true
        }
        if ($DnsName.StartsWith('*.') -and
            $HostName.EndsWith($DnsName.Substring(1), [StringComparison]::OrdinalIgnoreCase) -and
            $HostName.Split('.').Count -eq $DnsName.Split('.').Count) {
            return $true
        }
    }
    return $false
}

function Get-CommonName {
    param([string]$DistinguishedName)
    if ($DistinguishedName -match '(?:^|,\s*)CN=([^,]+)') {
        return $Matches[1]
    }
    return $DistinguishedName
}

function Get-SiteRecord {
    # One report row for a site. Marks the pools it uses in $UsedPools.
    param($Site, [hashtable]$PoolInfo, [hashtable]$UsedPools, [datetime]$Now, [int]$WarnDays)

    $Problems = New-Object System.Collections.Generic.List[string]
    $Level = 2
    $SiteState = Get-ObjectState $Site

    $RootApp = $Site.Applications['/']
    $RootPool = if ($RootApp) { $RootApp.ApplicationPoolName } else { '' }
    $PhysicalPath = ''
    if ($RootApp -and $RootApp.VirtualDirectories['/']) {
        $PhysicalPath = [Environment]::ExpandEnvironmentVariables($RootApp.VirtualDirectories['/'].PhysicalPath)
    }

    # Every pool used by any application of the site.
    $SitePools = @($Site.Applications | ForEach-Object { $_.ApplicationPoolName } | Where-Object { $_ } | Select-Object -Unique)
    foreach ($PoolName in $SitePools) {
        $UsedPools[$PoolName] = $true
        $Info = $PoolInfo[$PoolName]
        if (-not $Info) {
            $Problems.Add("application pool $PoolName does not exist")
            $Level = 0
        }
        elseif ($Info.State -ne 'Started') {
            $Problems.Add("application pool $PoolName is $($Info.State)")
            $Level = 0
        }
        elseif ($Info.IdentityType -eq 'LocalSystem') {
            $Problems.Add("application pool $PoolName runs as LocalSystem")
            $Level = [math]::Min($Level, 1)
        }
    }

    $BindingTexts = New-Object System.Collections.Generic.List[string]
    $Certificates = New-Object System.Collections.Generic.List[object]
    foreach ($Binding in $Site.Bindings) {
        $BindingTexts.Add("$($Binding.Protocol) $($Binding.BindingInformation)")
        if ($Binding.Protocol -ne 'https') {
            continue
        }
        $HostName = "$($Binding.Host)"
        $SslFlags = 0
        try {
            $SslFlags = [int]$Binding.SslFlags
        }
        catch {
            Write-VerboseLog "SslFlags not available for $($Site.Name) $($Binding.BindingInformation) (IIS 7.5 or older); assuming no SNI."
        }
        $CertRecord = [ordered]@{
            Binding    = "$($Binding.BindingInformation)"
            Subject    = ''
            DnsNames   = @()
            NotAfter   = $null
            DaysLeft   = $null
            Thumbprint = ''
            Store      = ''
            Sni        = [bool]($SslFlags -band 1)
            Problem    = ''
        }
        $Label = if ($HostName) { "${HostName}:$($Binding.EndPoint.Port)" } else { "$($Site.Name) https $($Binding.BindingInformation)" }

        if ($SslFlags -band 2) {
            $CertRecord.Subject = '(Central Certificate Store)'
            $CertRecord.Problem = 'not checked: certificate comes from the Central Certificate Store'
        }
        elseif (-not $Binding.CertificateHash) {
            $CertRecord.Problem = 'no certificate bound'
            $Problems.Add("$Label has no certificate bound")
            $Level = 0
        }
        else {
            $Thumbprint = (@($Binding.CertificateHash | ForEach-Object { $_.ToString('X2') })) -join ''
            $StoreName = if ($Binding.CertificateStoreName) { "$($Binding.CertificateStoreName)" } else { 'My' }
            $CertRecord.Thumbprint = $Thumbprint
            $CertRecord.Store = "LocalMachine\$StoreName"
            $Cert = Get-Item -LiteralPath "Cert:\LocalMachine\$StoreName\$Thumbprint" -ErrorAction SilentlyContinue
            if (-not $Cert) {
                $CertRecord.Problem = "certificate not found in LocalMachine\$StoreName"
                $Problems.Add("${Label}: bound certificate $Thumbprint is not in LocalMachine\$StoreName")
                $Level = 0
            }
            else {
                $DnsNames = @($Cert.DnsNameList | ForEach-Object { "$($_.Unicode)" } | Where-Object { $_ })
                $DaysLeft = [int][math]::Floor(($Cert.NotAfter - $Now).TotalDays)
                $CertRecord.Subject = Get-CommonName $Cert.Subject
                $CertRecord.DnsNames = $DnsNames
                $CertRecord.NotAfter = $Cert.NotAfter
                $CertRecord.DaysLeft = $DaysLeft
                $CertProblems = New-Object System.Collections.Generic.List[string]
                if ($Cert.NotAfter -lt $Now) {
                    $CertProblems.Add('expired')
                    $Problems.Add("certificate for $Label expired $($Cert.NotAfter.ToString('yyyy-MM-dd'))")
                    $Level = 0
                }
                elseif ($DaysLeft -lt $WarnDays) {
                    $CertProblems.Add("expires in $DaysLeft days")
                    $Problems.Add("certificate for $Label expires in $DaysLeft days ($($Cert.NotAfter.ToString('yyyy-MM-dd')))")
                    $Level = [math]::Min($Level, 1)
                }
                if ($HostName -and $DnsNames.Count -and -not (Test-HostCovered -HostName $HostName -DnsNames $DnsNames)) {
                    $CertProblems.Add("does not cover $HostName")
                    $Problems.Add("certificate on $Label does not cover the host name $HostName")
                    $Level = [math]::Min($Level, 1)
                }
                $CertRecord.Problem = $CertProblems -join '; '
                if ($Cert -is [System.IDisposable]) { $Cert.Dispose() }
            }
        }
        $Certificates.Add([pscustomobject]$CertRecord)
    }

    $FtpOnly = @($Site.Bindings).Count -gt 0 -and @($Site.Bindings | Where-Object { $_.Protocol -ne 'ftp' }).Count -eq 0
    if ($FtpOnly -and $SiteState -eq 'Unknown') {
        $SiteState = 'FTP (not checked)'
        if ($Level -eq 2) {
            $Level = 3
        }
    }
    elseif ($SiteState -ne 'Started') {
        $Problems.Add("site $($Site.Name) is $SiteState")
        $Level = [math]::Min($Level, 1)
    }
    if ($PhysicalPath -and -not $PhysicalPath.StartsWith('\\') -and -not (Test-Path -LiteralPath $PhysicalPath)) {
        $Problems.Add("site $($Site.Name) folder $PhysicalPath does not exist")
        $Level = 0
    }

    $NextCert = $Certificates | Where-Object { $null -ne $_.NotAfter } | Sort-Object -Property NotAfter | Select-Object -First 1
    $RootPoolInfo = if ($RootPool) { $PoolInfo[$RootPool] } else { $null }
    [pscustomobject]@{
        Date            = $ReportDate
        ComputerName    = $env:COMPUTERNAME
        Name            = $Site.Name
        Id              = [long]$Site.Id
        State           = $SiteState
        Status          = $LevelNames[$Level]
        AppPool         = $RootPool
        AppPoolState    = if ($RootPoolInfo) { $RootPoolInfo.State } else { '' }
        AppPoolIdentity = if ($RootPoolInfo) { $RootPoolInfo.Identity } else { '' }
        PhysicalPath    = $PhysicalPath
        Bindings        = $BindingTexts.ToArray()
        Certificates    = $Certificates.ToArray()
        NextCertExpiry  = if ($NextCert) { $NextCert.NotAfter } else { $null }
        Problems        = $Problems.ToArray()
    }
}

Import-IisAdministration
Assert-Administrator

foreach ($ServiceName in 'W3SVC', 'WAS') {
    $Service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'" -Verbose:$false
    if ($Service -and $Service.State -ne 'Running') {
        Write-Warning "Service $($Service.Name) ($($Service.DisplayName)) is $($Service.State): no site answers requests."
    }
}

$LevelNames = @('Error', 'Attention', 'OK', 'NotChecked')
$ReportDate = "$(Get-Date)"
$PoolInfo = @{}
$UsedPools = @{}

$Manager = New-Object Microsoft.Web.Administration.ServerManager
try {
    foreach ($Pool in $Manager.ApplicationPools) {
        $IdentityType = "$($Pool.ProcessModel.IdentityType)"
        $PoolInfo[$Pool.Name] = [pscustomobject]@{
            State        = Get-ObjectState $Pool
            IdentityType = $IdentityType
            Identity     = if ($IdentityType -eq 'SpecificUser') { "$($Pool.ProcessModel.UserName)" } else { $IdentityType }
        }
    }

    $SiteRecords = foreach ($Site in $Manager.Sites) {
        try {
            Get-SiteRecord -Site $Site -PoolInfo $PoolInfo -UsedPools $UsedPools -Now (Get-Date) -WarnDays $CertWarnDays
        }
        catch {
            Write-Warning "Skipped site '$($Site.Name)': $($_.Exception.Message)"
        }
    }
}
finally {
    $Manager.Dispose()
}

foreach ($PoolName in @($PoolInfo.Keys | Sort-Object)) {
    if (-not $UsedPools.ContainsKey($PoolName)) {
        Write-VerboseLog "Application pool $PoolName ($($PoolInfo[$PoolName].State)) is not used by any site."
    }
}

$SiteRecords = @($SiteRecords | Sort-Object -Property @{ Expression = { [array]::IndexOf($LevelNames, $_.Status) } }, Name)
foreach ($ProblemText in @($SiteRecords | ForEach-Object { $_.Problems } | Select-Object -Unique)) {
    Write-Warning $ProblemText
}
$SiteRecords
