#requires -Version 5.1

<#
.SYNOPSIS
Checks the local TLS settings against a secure baseline without changing anything.
.DESCRIPTION
Read-only. Reads the settings with Get-TlsConfiguration.ps1 and the baseline from
TlsBaseline.psd1 (both must be in the same folder) and returns one object per check:
Date, ComputerName, Check, Name, Side, Expected, Actual, Compliant and Detail.

The baseline, which Set-TlsConfiguration.ps1 reads from the same file:
  - SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1 and DTLS 1.0 explicitly disabled (client and server);
  - TLS 1.2 enabled, and TLS 1.3 enabled from Server 2022 / Windows 11 (build 20348);
  - NULL, DES, RC2, RC4 and Triple DES ciphers explicitly disabled;
  - the AES ciphers, the SHA256 and SHA384 hashes and the ECDH key exchange not disabled;
  - every enabled cipher suite one that -CipherSuitePreset ForwardSecrecy can produce:
    TLS 1.3, or TLS 1.2 ECDHE with AES-GCM, ChaCha20, or AES-CBC with SHA-256/384;
  - .NET Framework SchUseStrongCrypto and SystemDefaultTlsVersions set to 1.
This is stricter than what Set-TlsConfiguration.ps1 refuses: an explicit -CipherSuiteOrder
may hold other secure suites (TLS_RSA_*, DHE, CBC with SHA-1), which are reported here as
non-compliant. A setting that isn't configured counts as non-compliant when the baseline
needs it set explicitly, because the OS default differs between Windows versions. Settings
changed since the last restart may not be in effect yet; the script warns when a reboot is
pending.
.PARAMETER FrameworkVersion
Registry versions of the .NET Framework to check (default v4.0.30319 and v2.0.50727).
Versions that aren't installed are reported as compliant with the detail "not installed".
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

function Write-VerboseLog {
    # Verbose text with the date and computer name, so logs from several servers can be merged.
    param([string]$Message)
    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
}

$GetScript = Join-Path $PSScriptRoot 'Get-TlsConfiguration.ps1'
if (-not (Test-Path -LiteralPath $GetScript)) {
    throw "Get-TlsConfiguration.ps1 was not found next to this script ($GetScript)."
}
$BaselinePath = Join-Path $PSScriptRoot 'TlsBaseline.psd1'
if (-not (Test-Path -LiteralPath $BaselinePath)) {
    throw "TlsBaseline.psd1 was not found next to this script ($BaselinePath)."
}
$Baseline = Import-PowerShellDataFile -LiteralPath $BaselinePath
$Settings = @(& $GetScript -FrameworkVersion $FrameworkVersion)
Write-VerboseLog "Read $($Settings.Count) settings."

function ConvertTo-CheckResult {
    param([string]$Check, [string]$Name, $Side, [string]$Expected, $Actual, [bool]$Compliant, [string]$Detail)

    [pscustomobject]@{
        Date         = "$(Get-Date)"
        ComputerName = $env:COMPUTERNAME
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

function Get-AlgorithmState {
    # State of one SCHANNEL cipher, hash or key exchange key; 'OSDefault' when the key doesn't exist.
    param([string]$CategoryName, [string]$AlgorithmName)

    $Row = Get-SettingRow -CategoryName $CategoryName -SettingName $AlgorithmName -SideName $null -Setting 'Enabled'
    if ($null -ne $Row) {
        return [string]$Row.EffectiveState
    }
    'OSDefault'
}

$OsBuildRow = $Settings | Where-Object { $_.Category -eq 'System' -and $_.Name -eq 'OSBuild' } | Select-Object -First 1
$OsBuild = [int]$OsBuildRow.Value
$RebootRow = $Settings | Where-Object { $_.Category -eq 'System' -and $_.Name -eq 'PendingReboot' } | Select-Object -First 1
if ($null -ne $RebootRow -and $RebootRow.Value -eq $true) {
    Write-Warning 'A reboot is pending; some settings may not be in effect yet.'
}

# Protocols.
foreach ($ProtocolName in (@($Baseline.InsecureProtocols) + @('TLS 1.2', 'TLS 1.3'))) {
    foreach ($SideName in @('Client', 'Server')) {
        $EnabledRow = Get-SettingRow -CategoryName 'Protocol' -SettingName $ProtocolName -SideName $SideName -Setting 'Enabled'
        $State = [string]$EnabledRow.EffectiveState
        $IsOff = $State -eq 'Disabled' -or $State -eq 'DisabledByDefault'

        if ($Baseline.InsecureProtocols -contains $ProtocolName) {
            $Detail = ''
            if ($State -eq 'OSDefault' -or $State -eq 'EnabledByDefault') {
                $Detail = 'Not configured; relies on the OS default. Disable it explicitly.'
            }
            elseif ($State -eq 'DisabledByDefault') {
                $Detail = 'Only disabled by default; applications can still ask for it. Set Enabled to 0.'
            }
            elseif ($State -eq 'Invalid') {
                $Detail = 'The Enabled value is not a DWORD, so Windows ignores it. Disable the protocol explicitly.'
            }
            ConvertTo-CheckResult 'Protocol' $ProtocolName $SideName 'Disabled' $State ($State -eq 'Disabled') $Detail
        }
        elseif ($ProtocolName -eq 'TLS 1.3' -and $OsBuild -lt $Baseline.Tls13MinimumBuild) {
            ConvertTo-CheckResult 'Protocol' $ProtocolName $SideName 'NotSupported' $State $true "Windows build $OsBuild doesn't support TLS 1.3."
        }
        else {
            $Detail = ''
            if ($IsOff) {
                $Detail = "$ProtocolName is turned off; enable it."
            }
            elseif ($State -eq 'Invalid') {
                $Detail = 'The Enabled value is not a DWORD, so the state is unknown. Enable the protocol explicitly.'
            }
            ConvertTo-CheckResult 'Protocol' $ProtocolName $SideName 'Enabled' $State ((-not $IsOff) -and $State -ne 'Invalid') $Detail
        }
    }
}

# SChannel ciphers that must be disabled explicitly.
foreach ($CipherName in @($Baseline.InsecureCiphers)) {
    $State = Get-AlgorithmState -CategoryName 'Cipher' -AlgorithmName $CipherName
    $Detail = ''
    if ($State -eq 'OSDefault') {
        $Detail = 'Not configured; relies on the OS default. Disable it explicitly.'
    }
    elseif ($State -ne 'Disabled') {
        $Detail = 'Disable it.'
    }
    ConvertTo-CheckResult 'Cipher' $CipherName $null 'Disabled' $State ($State -eq 'Disabled') $Detail
}

# Ciphers, hashes and the key exchange that TLS 1.2 and TLS 1.3 suites need.
$RequiredGroups = @(
    @{ Check = 'Cipher'; Names = @($Baseline.ProtectedCiphers) },
    @{ Check = 'Hash'; Names = @($Baseline.ProtectedHashes) },
    @{ Check = 'KeyExchange'; Names = @($Baseline.ProtectedKeyExchanges) }
)
foreach ($Group in $RequiredGroups) {
    foreach ($AlgorithmName in $Group.Names) {
        $State = Get-AlgorithmState -CategoryName $Group.Check -AlgorithmName $AlgorithmName
        $Detail = ''
        if ($State -eq 'Disabled') {
            $Detail = 'TLS 1.2 and TLS 1.3 suites need it; enable it.'
        }
        ConvertTo-CheckResult $Group.Check $AlgorithmName $null 'NotDisabled' $State ($State -ne 'Disabled') $Detail
    }
}

# Enabled cipher suites, in the active order.
$SuiteRows = @($Settings | Where-Object { $_.Category -eq 'EffectiveCipherSuite' })
if ($SuiteRows.Count -eq 0) {
    ConvertTo-CheckResult 'CipherSuite' '(all)' $null 'SecureAndForwardSecret' 'Unknown' $false 'Get-TlsCipherSuite is not available, so the enabled suites could not be read.'
}
foreach ($Row in $SuiteRows) {
    $SuiteName = [string]$Row.Name
    $InBaseline = ($SuiteName -match $Baseline.Tls13SuitePattern) -or ($SuiteName -match $Baseline.AeadSuitePattern) -or ($SuiteName -match $Baseline.CbcSuitePattern)
    $Actual = 'ForwardSecret'
    $Detail = ''
    if ($SuiteName -match $Baseline.InsecureSuitePattern) {
        $Actual = 'Insecure'
        $Detail = 'Insecure suite; remove it from the order.'
    }
    elseif (-not $Row.ForwardSecrecy) {
        $Actual = 'NotForwardSecret'
        $Detail = 'No forward secrecy; Set-TlsConfiguration.ps1 -CipherSuitePreset ForwardSecrecy removes it.'
    }
    elseif (-not $InBaseline) {
        $Actual = 'NotInBaseline'
        $Detail = 'Forward-secret, but DHE and CBC with SHA-1 are not in the baseline; the ForwardSecrecy preset removes it.'
    }
    if ($Row.EffectiveState -eq 'Unusable') {
        $Detail = ("$Detail Listed but can't be used: $($Row.Detail).").Trim()
    }
    ConvertTo-CheckResult 'CipherSuite' $SuiteName $null 'SecureAndForwardSecret' $Actual ($Actual -eq 'ForwardSecret') $Detail
}
if ($SuiteRows.Count -gt 0) {
    # At least one TLS 1.2 suite must really be usable, or TLS 1.2 clients can't connect at all.
    $UsableTls12 = @($SuiteRows | Where-Object {
            $_.EffectiveState -eq 'Enabled' -and $_.Name -match '^TLS_(ECDHE|DHE)?_?(RSA|ECDSA)_.*WITH_' -and $_.Name -notmatch $Baseline.InsecureSuitePattern
        })
    $Detail = ''
    if ($UsableTls12.Count -eq 0) {
        $Detail = 'No listed TLS 1.2 suite with certificate authentication has its protocol, cipher, hash and key exchange enabled.'
    }
    ConvertTo-CheckResult 'CipherSuite' '(usable TLS 1.2 suite)' $null 'AtLeastOne' $UsableTls12.Count ($UsableTls12.Count -gt 0) $Detail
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
