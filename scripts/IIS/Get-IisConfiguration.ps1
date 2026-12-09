#requires -Version 5.1

<#
.SYNOPSIS
Reports the IIS configuration of the local machine: sites, bindings, applications and app pools.
.DESCRIPTION
Reads IIS through Microsoft.Web.Administration (the WebAdministration module is not needed)
and returns one object with Sites (each with Bindings and Applications) and AppPools.
HTTPS bindings include details of the bound certificate from the LocalMachine store.
Read-only. Run as administrator; IIS configuration cannot be read otherwise. If IIS is not
installed, the script throws. Items that cannot be read are skipped with a warning.

-IncludeWebConfig and -IncludeApplicationHost put the files' text in the output, including any
connection strings, machine keys and encrypted passwords in them. Treat that output as secret.
.PARAMETER IncludeWebConfig
Also return the text of each application's web.config (up to -MaxConfigBytes).
.PARAMETER IncludeApplicationHost
Also return the text of applicationHost.config (up to -MaxConfigBytes).
.PARAMETER MaxConfigBytes
Largest number of bytes read from a config file; larger files are truncated and flagged.
.PARAMETER SkipCertificateLookup
Do not look up the certificates bound to HTTPS bindings.
.PARAMETER CheckRevocation
Check revocation online when validating certificate chains. Without it, revocation is not
checked and ChainValid only reflects trust, validity period and chain building.
.EXAMPLE
.\Get-IisConfiguration.ps1 | Select-Object -ExpandProperty Sites | Format-Table Name, State, PhysicalPath
.EXAMPLE
(.\Get-IisConfiguration.ps1).Sites.Bindings | Where-Object Protocol -eq 'https' |
    Select-Object SiteName, BindingInformation, @{ n = 'Expires'; e = { $_.Certificate.NotAfter } }
.EXAMPLE
.\Get-IisConfiguration.ps1 -IncludeWebConfig | ConvertTo-Json -Depth 8 | Set-Content .\iis.json
#>
[CmdletBinding()]
[OutputType([pscustomobject])]
param(
    [switch]$IncludeWebConfig,

    [switch]$IncludeApplicationHost,

    [ValidateRange(1024, 67108864)]
    [int]$MaxConfigBytes = 262144,

    [switch]$SkipCertificateLookup,

    [switch]$CheckRevocation
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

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

function Get-SafeValue {
    # Returns the getter's value, or Default when it is null or throws (optional/unsupported properties).
    param([scriptblock]$Getter, $Default = $null)
    try {
        $Value = & $Getter
        if ($null -eq $Value) { return $Default }
        return $Value
    }
    catch {
        Write-VerboseLog "Value not available: $($_.Exception.Message)"
        return $Default
    }
}

function Read-TextFile {
    param([string]$Path, [int]$MaxBytes)

    $FileInfo = [pscustomobject]@{ Exists = $false; Size = 0L; Text = $null; Truncated = $false }
    if (-not $Path) { return $FileInfo }

    try {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $FileInfo }
        $Item = Get-Item -LiteralPath $Path -Force
        $FileInfo.Exists = $true
        $FileInfo.Size = [long]$Item.Length

        $ReadLength = [int][math]::Min([long]$MaxBytes, $FileInfo.Size)
        $Buffer = New-Object byte[] $ReadLength
        $Stream = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        try {
            $Total = 0
            while ($Total -lt $ReadLength) {
                $Count = $Stream.Read($Buffer, $Total, $ReadLength - $Total)
                if ($Count -le 0) { break }
                $Total += $Count
            }
        }
        finally {
            $Stream.Dispose()
        }

        # StreamReader detects and strips a UTF-8/UTF-16/UTF-32 byte order mark; defaults to UTF-8.
        $Memory = New-Object System.IO.MemoryStream -ArgumentList $Buffer, 0, $Total
        $Reader = New-Object System.IO.StreamReader -ArgumentList $Memory, ([System.Text.Encoding]::UTF8), $true
        try {
            $FileInfo.Text = $Reader.ReadToEnd()
        }
        finally {
            $Reader.Dispose()
        }
        $FileInfo.Truncated = ($FileInfo.Size -gt $Total)
    }
    catch {
        Write-Warning "Could not read '$Path': $($_.Exception.Message)"
    }
    return $FileInfo
}

function Get-CertificateKeySize {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)

    # PublicKey.Key throws for ECC keys on .NET Framework, so use the algorithm-specific accessors.
    $Oid = $Certificate.PublicKey.Oid.Value
    $Key = $null
    try {
        switch ($Oid) {
            '1.2.840.113549.1.1.1' {
                $Key = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Certificate)
            }
            '1.2.840.10045.2.1' {
                $Key = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Certificate)
            }
            default {
                $Key = $Certificate.PublicKey.Key
            }
        }
        if ($null -ne $Key) { return [int]$Key.KeySize }
    }
    catch {
        Write-Warning "Could not read key size of certificate $($Certificate.Thumbprint): $($_.Exception.Message)"
    }
    finally {
        if ($Key -is [System.IDisposable]) { $Key.Dispose() }
    }
    return $null
}

function ConvertTo-CertificateInfo {
    param(
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
        [string]$StoreName,
        [switch]$OnlineRevocation
    )

    $AltNames = New-Object System.Collections.Generic.List[string]
    $KeyUsages = New-Object System.Collections.Generic.List[string]

    foreach ($Extension in $Certificate.Extensions) {
        try {
            if ($Extension.Oid.Value -eq '2.5.29.17') {
                foreach ($Line in ($Extension.Format($true) -split "`r?`n")) {
                    $Trimmed = $Line.Trim()
                    if ($Trimmed) { $AltNames.Add($Trimmed) }
                }
            }
            elseif ($Extension.Oid.Value -eq '2.5.29.37') {
                $Eku = $Extension -as [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]
                if ($Eku) {
                    foreach ($UsageOid in $Eku.EnhancedKeyUsages) {
                        if ($UsageOid.FriendlyName) { $KeyUsages.Add($UsageOid.FriendlyName) } else { $KeyUsages.Add($UsageOid.Value) }
                    }
                }
            }
        }
        catch {
            Write-Warning "Could not decode extension $($Extension.Oid.Value) of certificate $($Certificate.Thumbprint): $($_.Exception.Message)"
        }
    }

    $ChainValid = $false
    $ChainStatus = @()
    $Chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    try {
        if ($OnlineRevocation) {
            $Chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::Online
        }
        else {
            $Chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
        }
        $ChainValid = $Chain.Build($Certificate)
        $ChainStatus = @($Chain.ChainStatus | ForEach-Object { "$($_.Status): $($_.StatusInformation.Trim())" })
    }
    catch {
        Write-Warning "Could not build the chain for certificate $($Certificate.Thumbprint): $($_.Exception.Message)"
    }
    finally {
        if ($Chain -is [System.IDisposable]) { $Chain.Dispose() }
    }

    [pscustomobject]@{
        PSTypeName              = 'IisConfiguration.Certificate'
        Thumbprint              = $Certificate.Thumbprint
        Subject                 = $Certificate.Subject
        Issuer                  = $Certificate.Issuer
        FriendlyName            = $Certificate.FriendlyName
        SerialNumber            = $Certificate.SerialNumber
        NotBefore               = $Certificate.NotBefore
        NotAfter                = $Certificate.NotAfter
        HasPrivateKey           = [bool]$Certificate.HasPrivateKey
        SignatureAlgorithm      = $Certificate.SignatureAlgorithm.FriendlyName
        KeyAlgorithm            = $Certificate.PublicKey.Oid.FriendlyName
        KeySize                 = Get-CertificateKeySize -Certificate $Certificate
        StoreName               = $StoreName
        StoreLocation           = 'LocalMachine'
        IsSelfSigned            = ($Certificate.Subject -eq $Certificate.Issuer)
        ChainValid              = [bool]$ChainValid
        ChainStatus             = $ChainStatus
        SubjectAlternativeNames = $AltNames.ToArray()
        EnhancedKeyUsages       = $KeyUsages.ToArray()
    }
}

$CertificateCache = @{}

function Get-BoundCertificate {
    param([string]$StoreName, [string]$Thumbprint, [switch]$Skip, [switch]$OnlineRevocation)

    if ($Skip -or -not $Thumbprint) { return $null }
    if (-not $StoreName) { $StoreName = 'My' }

    $CacheKey = "$StoreName|$Thumbprint"
    if ($CertificateCache.ContainsKey($CacheKey)) { return $CertificateCache[$CacheKey] }

    $Found = $null
    $Matched = @()
    $Store = New-Object System.Security.Cryptography.X509Certificates.X509Store -ArgumentList $StoreName, 'LocalMachine'
    try {
        $Store.Open('ReadOnly, OpenExistingOnly')
        $Matched = @($Store.Certificates.Find('FindByThumbprint', $Thumbprint, $false))
        if ($Matched.Count -gt 0) {
            $Found = ConvertTo-CertificateInfo -Certificate $Matched[0] -StoreName $StoreName -OnlineRevocation:$OnlineRevocation
        }
        else {
            Write-Warning "Certificate $Thumbprint was not found in LocalMachine\$StoreName."
        }
    }
    catch {
        Write-Warning "Certificate lookup failed for $Thumbprint in LocalMachine\$StoreName : $($_.Exception.Message)"
    }
    finally {
        foreach ($MatchedCertificate in $Matched) {
            if ($MatchedCertificate -is [System.IDisposable]) { $MatchedCertificate.Dispose() }
        }
        $Store.Close()
    }

    $CertificateCache[$CacheKey] = $Found
    return $Found
}

# ------------------------------------------------------------------- probe
Import-IisAdministration
Assert-Administrator

$IisVersion = Get-SafeValue { (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\InetStp').VersionString }
$OsCaption = Get-SafeValue { (Get-CimInstance -ClassName Win32_OperatingSystem).Caption }

$ServerManager = New-Object Microsoft.Web.Administration.ServerManager
try {
    try {
        $AllPools = @($ServerManager.ApplicationPools)
        $AllSites = @($ServerManager.Sites)
    }
    catch {
        throw "Could not read the IIS configuration: $($_.Exception.Message)"
    }

    # --------------------------------------------------------------- app pools
    $PoolList = New-Object System.Collections.Generic.List[object]
    foreach ($Pool in $AllPools) {
        try {
            $ProcessModel = $Pool.ProcessModel
            $Restart = $Pool.Recycling.PeriodicRestart
            $Cpu = $Pool.Cpu

            $Schedule = @()
            try {
                $Schedule = @($Restart.Schedule | ForEach-Object { $_.Time.ToString() })
            }
            catch {
                Write-Warning "Could not read the recycling schedule of app pool '$($Pool.Name)': $($_.Exception.Message)"
            }

            $PoolList.Add([pscustomobject]@{
                    PSTypeName                   = 'IisConfiguration.AppPool'
                    Name                         = $Pool.Name
                    State                        = Get-SafeValue { $Pool.State.ToString() } 'Unknown'
                    ManagedRuntimeVersion        = $Pool.ManagedRuntimeVersion
                    ManagedPipelineMode          = Get-SafeValue { $Pool.ManagedPipelineMode.ToString() }
                    Enable32BitAppOnWin64        = [bool]$Pool.Enable32BitAppOnWin64
                    AutoStart                    = [bool]$Pool.AutoStart
                    StartMode                    = Get-SafeValue { $Pool.StartMode.ToString() }
                    IdentityType                 = Get-SafeValue { $ProcessModel.IdentityType.ToString() }
                    UserName                     = $ProcessModel.UserName
                    QueueLength                  = [long]$Pool.QueueLength
                    MaxProcesses                 = [long]$ProcessModel.MaxProcesses
                    IdleTimeout                  = Get-SafeValue { $ProcessModel.IdleTimeout }
                    IdleTimeoutAction            = Get-SafeValue { $ProcessModel.IdleTimeoutAction.ToString() }
                    PeriodicRestartTime          = Get-SafeValue { $Restart.Time }
                    PeriodicRestartRequests      = [long]$Restart.Requests
                    PeriodicRestartMemory        = [long]$Restart.Memory
                    PeriodicRestartPrivateMemory = [long]$Restart.PrivateMemory
                    PeriodicRestartSchedule      = $Schedule
                    RapidFailProtection          = [bool]$Pool.Failure.RapidFailProtection
                    CpuLimitPercent              = [math]::Round(([long]$Cpu.Limit) / 1000, 3)
                    CpuLimitAction               = Get-SafeValue { $Cpu.Action.ToString() }
                })
        }
        catch {
            Write-Warning "Skipped app pool '$(Get-SafeValue { $Pool.Name } '<unknown>')': $($_.Exception.Message)"
        }
    }

    # ------------------------------------------------------------------- sites
    $SiteList = New-Object System.Collections.Generic.List[object]
    foreach ($Site in $AllSites) {
        $SiteName = Get-SafeValue { $Site.Name } '<unknown>'
        try {
            $BindingList = New-Object System.Collections.Generic.List[object]
            foreach ($Binding in $Site.Bindings) {
                try {
                    $IpAddress = $null
                    $Port = 0
                    $HostName = $null
                    # BindingInformation is "ip:port:host"; IPv6 addresses are bracketed, so split from the ends.
                    $Info = [string]$Binding.BindingInformation
                    $LastColon = $Info.LastIndexOf(':')
                    $PortColon = if ($LastColon -gt 0) { $Info.LastIndexOf(':', $LastColon - 1) } else { -1 }
                    if ($PortColon -ge 0) {
                        $IpAddress = $Info.Substring(0, $PortColon)
                        [void][int]::TryParse($Info.Substring($PortColon + 1, $LastColon - $PortColon - 1), [ref]$Port)
                        $HostName = $Info.Substring($LastColon + 1)
                    }

                    $SslFlags = Get-SafeValue { [int]$Binding['sslFlags'] } 0
                    $Hash = Get-SafeValue { $Binding.CertificateHash }
                    $StoreName = Get-SafeValue { $Binding.CertificateStoreName }
                    $Thumbprint = $null
                    if ($Hash -and $Hash.Length -gt 0) {
                        $Thumbprint = ($Hash | ForEach-Object { $_.ToString('X2') }) -join ''
                    }

                    $BindingList.Add([pscustomobject]@{
                            PSTypeName           = 'IisConfiguration.Binding'
                            SiteName             = $SiteName
                            Protocol             = $Binding.Protocol
                            BindingInformation   = $Info
                            IpAddress            = $IpAddress
                            Port                 = $Port
                            HostName             = $HostName
                            SslFlags             = $SslFlags
                            CertificateHash      = $Thumbprint
                            CertificateStoreName = $StoreName
                            Certificate          = Get-BoundCertificate -StoreName $StoreName -Thumbprint $Thumbprint -Skip:$SkipCertificateLookup -OnlineRevocation:$CheckRevocation
                        })
                }
                catch {
                    Write-Warning "Skipped a binding on site '$SiteName': $($_.Exception.Message)"
                }
            }

            $AppList = New-Object System.Collections.Generic.List[object]
            $SitePhysicalPath = $null
            foreach ($App in $Site.Applications) {
                $VdirList = New-Object System.Collections.Generic.List[object]
                $AppPhysicalPath = $null
                foreach ($Vdir in $App.VirtualDirectories) {
                    $Expanded = [System.Environment]::ExpandEnvironmentVariables([string]$Vdir.PhysicalPath)
                    if ($Vdir.Path -eq '/') { $AppPhysicalPath = $Expanded }
                    $VdirList.Add([pscustomobject]@{
                            PSTypeName   = 'IisConfiguration.VirtualDirectory'
                            Path         = $Vdir.Path
                            PhysicalPath = $Expanded
                            LogonMethod  = Get-SafeValue { $Vdir.LogonMethod.ToString() }
                            UserName     = $Vdir.UserName
                        })
                }
                if ($App.Path -eq '/') { $SitePhysicalPath = $AppPhysicalPath }

                $ConfigPath = $null
                $ConfigFile = [pscustomobject]@{ Exists = $false; Size = 0L; Text = $null; Truncated = $false }
                if ($AppPhysicalPath) {
                    $ConfigPath = Join-Path $AppPhysicalPath 'web.config'
                    if ($IncludeWebConfig) {
                        $ConfigFile = Read-TextFile -Path $ConfigPath -MaxBytes $MaxConfigBytes
                    }
                    elseif (Test-Path -LiteralPath $ConfigPath -PathType Leaf) {
                        $ConfigFile.Exists = $true
                        $ConfigFile.Size = (Get-Item -LiteralPath $ConfigPath -Force).Length
                    }
                }

                $AppList.Add([pscustomobject]@{
                        PSTypeName         = 'IisConfiguration.Application'
                        SiteName           = $SiteName
                        Path               = $App.Path
                        ApplicationPool    = $App.ApplicationPoolName
                        PhysicalPath       = $AppPhysicalPath
                        EnabledProtocols   = $App.EnabledProtocols
                        WebConfigPath      = $ConfigPath
                        WebConfigExists    = [bool]$ConfigFile.Exists
                        WebConfigSizeBytes = [long]$ConfigFile.Size
                        WebConfig          = $ConfigFile.Text
                        WebConfigTruncated = [bool]$ConfigFile.Truncated
                        VirtualDirectories = $VdirList.ToArray()
                    })
            }

            $SiteList.Add([pscustomobject]@{
                    PSTypeName      = 'IisConfiguration.Site'
                    Name            = $SiteName
                    Id              = [long]$Site.Id
                    State           = Get-SafeValue { $Site.State.ToString() } 'Unknown'
                    PhysicalPath    = $SitePhysicalPath
                    ServerAutoStart = [bool]$Site.ServerAutoStart
                    LogDirectory    = Get-SafeValue { [System.Environment]::ExpandEnvironmentVariables($Site.LogFile.Directory) }
                    LogFormat       = Get-SafeValue { $Site.LogFile.LogFormat.ToString() }
                    Bindings        = $BindingList.ToArray()
                    Applications    = $AppList.ToArray()
                })
        }
        catch {
            Write-Warning "Skipped site '$SiteName': $($_.Exception.Message)"
        }
    }

    # -------------------------------------------------- applicationHost.config
    $AppHostPath = Join-Path $env:windir 'system32\inetsrv\config\applicationHost.config'
    $AppHost = [pscustomobject]@{ Text = $null; Truncated = $false }
    if ($IncludeApplicationHost) {
        $AppHost = Read-TextFile -Path $AppHostPath -MaxBytes $MaxConfigBytes
    }

    [pscustomobject]@{
        PSTypeName                     = 'IisConfiguration'
        Date                           = "$(Get-Date)"
        ComputerName                   = $env:COMPUTERNAME
        IisVersion                     = $IisVersion
        OsCaption                      = $OsCaption
        Sites                          = $SiteList.ToArray()
        AppPools                       = $PoolList.ToArray()
        ApplicationHostConfigPath      = $AppHostPath
        ApplicationHostConfig          = $AppHost.Text
        ApplicationHostConfigTruncated = [bool]$AppHost.Truncated
    }
}
finally {
    $ServerManager.Dispose()
}
