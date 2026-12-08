#requires -Version 5.1

<#
.SYNOPSIS
Checks the local TLS settings against a secure baseline without changing anything.
.DESCRIPTION
Read-only. Reads the settings with Get-TlsConfiguration.ps1 (which must be in the same
folder) and returns one object per check: Check, Name, Side, Expected, Actual, Compliant
and Detail.

The baseline matches what Set-TlsConfiguration.ps1 enforces:
  - SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1 and DTLS 1.0 explicitly disabled (client and server);
  - TLS 1.2 enabled, and TLS 1.3 enabled from Server 2022 / Windows 11 (build 20348);
  - NULL, DES, RC4 and Triple DES ciphers explicitly disabled;
  - the ECDH key exchange not disabled;
  - every enabled cipher suite secure and forward-secret (TLS 1.3 or ECDHE/DHE);
  - .NET Framework SchUseStrongCrypto and SystemDefaultTlsVersions set to 1.
A setting that isn't configured counts as non-compliant when the baseline needs it set
explicitly, because the OS default differs between Windows versions. Settings changed
since the last restart may not be in effect yet; the script warns when a reboot is pending.
.PARAMETER FrameworkVersion
Registry versions of the .NET Framework to check. Versions that aren't installed are
reported as compliant with the detail "not installed".
.EXAMPLE
.\Test-TlsConfiguration.ps1 | Where-Object { -not $_.Compliant } | Format-Table Check, Name, Side, Expected, Actual, Detail
.EXAMPLE
(.\Test-TlsConfiguration.ps1 | Where-Object { -not $_.Compliant }).Count -eq 0
#>
[CmdletBinding()]
[OutputType([pscustomobject])]
param(
    [ValidatePattern('^v\d+\.\d+\.\d+$')]
    [string[]]$FrameworkVersion = @('v4.0.30319', 'v2.0.50727')
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$GetScript = Join-Path $PSScriptRoot 'Get-TlsConfiguration.ps1'
if (-not (Test-Path -LiteralPath $GetScript)) {
    throw "Get-TlsConfiguration.ps1 was not found next to this script ($GetScript)."
}
$Settings = @(& $GetScript -FrameworkVersion $FrameworkVersion)
$ComputerName = [System.Environment]::MachineName

$DisabledProtocols = @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'DTLS 1.0')
$DisabledCiphers = @('NULL', 'DES 56/56', 'RC4 40/128', 'RC4 56/128', 'RC4 64/128', 'RC4 128/128', 'Triple DES 168')
$InsecureSuitePattern = '_(NULL|anon|EXPORT\d*|RC4|DES|3DES)_|_MD5$|_DES40_|_NULL$'
$Tls13MinimumBuild = 20348

function ConvertTo-CheckResult {
    param([string]$Check, [string]$Name, $Side, [string]$Expected, $Actual, [bool]$Compliant, [string]$Detail)

    [pscustomobject]@{
        ComputerName = $ComputerName
        Check        = $Check
        Name         = $Name
        Side         = $Side
        Expected     = $Expected
        Actual       = $Actual
        Compliant    = $Compliant
        Detail       = $Detail
    }
}

function Get-SettingRow {
    param([string]$CategoryName, [string]$SettingName, $SideName, [string]$Setting)

    @($Settings | Where-Object {
            $_.Category -eq $CategoryName -and $_.Name -eq $SettingName -and $_.Side -eq $SideName -and $_.Setting -eq $Setting
        }) | Select-Object -First 1
}

$OsBuildRow = $Settings | Where-Object { $_.Category -eq 'System' -and $_.Name -eq 'OSBuild' } | Select-Object -First 1
$OsBuild = [int]$OsBuildRow.Value
$RebootRow = $Settings | Where-Object { $_.Category -eq 'System' -and $_.Name -eq 'PendingReboot' } | Select-Object -First 1
if ($null -ne $RebootRow -and $RebootRow.Value -eq $true) {
    Write-Warning 'A reboot is pending; some settings may not be in effect yet.'
}

# Protocols.
foreach ($ProtocolName in @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'DTLS 1.0', 'TLS 1.2', 'TLS 1.3')) {
    foreach ($SideName in @('Client', 'Server')) {
        $EnabledRow = Get-SettingRow -CategoryName 'Protocol' -SettingName $ProtocolName -SideName $SideName -Setting 'Enabled'
        $State = [string]$EnabledRow.EffectiveState
        $IsOff = $State -eq 'Disabled' -or $State -eq 'DisabledByDefault'

        if ($DisabledProtocols -contains $ProtocolName) {
            $Detail = ''
            if ($State -eq 'OSDefault' -or $State -eq 'EnabledByDefault') {
                $Detail = 'Not configured; relies on the OS default. Disable it explicitly.'
            }
            elseif ($State -eq 'DisabledByDefault') {
                $Detail = 'Only disabled by default; applications can still ask for it. Set Enabled to 0.'
            }
            ConvertTo-CheckResult 'Protocol' $ProtocolName $SideName 'Disabled' $State ($State -eq 'Disabled') $Detail
        }
        elseif ($ProtocolName -eq 'TLS 1.3' -and $OsBuild -lt $Tls13MinimumBuild) {
            ConvertTo-CheckResult 'Protocol' $ProtocolName $SideName 'NotSupported' $State $true "Windows build $OsBuild doesn't support TLS 1.3."
        }
        else {
            $Detail = ''
            if ($IsOff) {
                $Detail = "$ProtocolName is turned off; enable it."
            }
            ConvertTo-CheckResult 'Protocol' $ProtocolName $SideName 'Enabled' $State (-not $IsOff) $Detail
        }
    }
}

# SChannel ciphers that must be disabled explicitly.
foreach ($CipherName in $DisabledCiphers) {
    $Row = Get-SettingRow -CategoryName 'Cipher' -SettingName $CipherName -SideName $null -Setting 'Enabled'
    $State = 'OSDefault'
    if ($null -ne $Row) {
        $State = [string]$Row.EffectiveState
    }
    $Detail = ''
    if ($State -eq 'OSDefault') {
        $Detail = 'Not configured; relies on the OS default. Disable it explicitly.'
    }
    ConvertTo-CheckResult 'Cipher' $CipherName $null 'Disabled' $State ($State -eq 'Disabled') $Detail
}

# ECDH is needed for forward secrecy and TLS 1.3.
$EcdhRow = Get-SettingRow -CategoryName 'KeyExchange' -SettingName 'ECDH' -SideName $null -Setting 'Enabled'
$EcdhState = 'OSDefault'
if ($null -ne $EcdhRow) {
    $EcdhState = [string]$EcdhRow.EffectiveState
}
$EcdhDetail = ''
if ($EcdhState -eq 'Disabled') {
    $EcdhDetail = 'Forward secrecy and TLS 1.3 need ECDH.'
}
ConvertTo-CheckResult 'KeyExchange' 'ECDH' $null 'NotDisabled' $EcdhState ($EcdhState -ne 'Disabled') $EcdhDetail

# Enabled cipher suites, in the active order.
$SuiteRows = @($Settings | Where-Object { $_.Category -eq 'EffectiveCipherSuite' })
if ($SuiteRows.Count -eq 0) {
    ConvertTo-CheckResult 'CipherSuite' '(all)' $null 'SecureAndForwardSecret' 'Unknown' $false 'Get-TlsCipherSuite is not available, so the enabled suites could not be read.'
}
foreach ($Row in $SuiteRows) {
    $IsInsecure = [string]$Row.Name -match $InsecureSuitePattern
    $Detail = ''
    if ($IsInsecure) {
        $Detail = 'Insecure suite; remove it from the order.'
    }
    elseif (-not $Row.ForwardSecrecy) {
        $Detail = 'No forward secrecy; Set-TlsConfiguration.ps1 -CipherSuitePreset ForwardSecrecy removes it.'
    }
    $Actual = 'ForwardSecret'
    if ($IsInsecure) {
        $Actual = 'Insecure'
    }
    elseif (-not $Row.ForwardSecrecy) {
        $Actual = 'NotForwardSecret'
    }
    ConvertTo-CheckResult 'CipherSuite' $Row.Name $null 'SecureAndForwardSecret' $Actual ((-not $IsInsecure) -and [bool]$Row.ForwardSecrecy) $Detail
}

# .NET Framework strong crypto.
foreach ($Row in @($Settings | Where-Object { $_.Category -eq 'DotNet' })) {
    $Side = "$($Row.RegistryView)-bit"
    if ($Row.EffectiveState -eq 'FrameworkKeyMissing') {
        ConvertTo-CheckResult 'DotNet' "$($Row.Name) $($Row.Setting)" $Side 'Enabled' 'NotInstalled' $true 'This .NET Framework version is not installed.'
        continue
    }
    $Detail = ''
    if ($Row.EffectiveState -ne 'Enabled') {
        $Detail = 'Set to 1 so .NET applications use the OS TLS defaults and strong crypto.'
    }
    ConvertTo-CheckResult 'DotNet' "$($Row.Name) $($Row.Setting)" $Side 'Enabled' $Row.EffectiveState ($Row.EffectiveState -eq 'Enabled') $Detail
}
