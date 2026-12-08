#requires -Version 5.1

<#
.SYNOPSIS
Reports the SChannel, cipher suite and .NET Framework TLS settings of the local machine.
.DESCRIPTION
Read-only. Returns one object per setting with Category, Name, Side, Setting, Value,
EffectiveState, ForwardSecrecy, RegistryView and RegistryPath. Categories are Protocol, Cipher, Hash,
KeyExchange, CipherSuiteOrder, EffectiveCipherSuite, DotNet and System (pending reboot).

A Value of $null means the registry value is not set, so the operating system default
applies (EffectiveState 'OSDefault' or 'NotConfigured'). Protocol rows show the combined
state of Enabled and DisabledByDefault for that protocol side. Cipher, hash and key
exchange rows are only returned for keys that exist under SCHANNEL. EffectiveCipherSuite
rows (Value = position in the active order) need the Get-TlsCipherSuite cmdlet
(Windows 10 / Server 2016 and later). ForwardSecrecy is $true for TLS 1.3 and ECDHE/DHE
suites, $false for other suites (such as TLS_RSA_*), and $null on rows that aren't suites.
The System category also reports the Windows build and whether it supports TLS 1.3
(Server 2022 / Windows 11, build 20348, and later).
Settings changed since the last restart may not be in effect yet.
.PARAMETER Category
Limits the output to these categories. Default: all.
.PARAMETER Protocol
Protocols to report. Default: all known SSL, TLS and DTLS versions.
.PARAMETER FrameworkVersion
Registry versions of the .NET Framework to report, for example v4.0.30319.
.EXAMPLE
.\Get-TlsConfiguration.ps1 | Format-Table Category, Name, Side, Setting, Value, EffectiveState
.EXAMPLE
.\Get-TlsConfiguration.ps1 -Category Protocol, DotNet | Where-Object EffectiveState -ne 'OSDefault'
.EXAMPLE
.\Get-TlsConfiguration.ps1 -Category EffectiveCipherSuite | Where-Object ForwardSecrecy -eq $false
.EXAMPLE
.\Get-TlsConfiguration.ps1 | ConvertTo-Json -Depth 3 | Set-Content .\tls.json
#>
[CmdletBinding()]
[OutputType([pscustomobject])]
param(
    [ValidateSet('Protocol', 'Cipher', 'Hash', 'KeyExchange', 'CipherSuiteOrder', 'EffectiveCipherSuite', 'DotNet', 'System')]
    [string[]]$Category = @('Protocol', 'Cipher', 'Hash', 'KeyExchange', 'CipherSuiteOrder', 'EffectiveCipherSuite', 'DotNet', 'System'),

    [ValidateSet('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3', 'DTLS 1.0', 'DTLS 1.2')]
    [string[]]$Protocol = @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3', 'DTLS 1.0', 'DTLS 1.2'),

    [ValidatePattern('^v\d+\.\d+\.\d+$')]
    [string[]]$FrameworkVersion = @('v4.0.30319', 'v2.0.50727')
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

# The .NET registry API is used instead of the registry provider because SChannel cipher key
# names contain '/' (for example 'RC4 128/128') and the 64-bit and 32-bit views must be explicit.
$SchannelRoot = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
$PolicySslPath = 'SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002'
$LocalSslPath = 'SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002'
$ComputerName = [System.Environment]::MachineName

function Open-HklmView {
    param([ValidateSet('64', '32')][string]$View)

    $RegistryView = [Microsoft.Win32.RegistryView]::Registry64
    if ($View -eq '32') {
        $RegistryView = [Microsoft.Win32.RegistryView]::Registry32
    }
    [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $RegistryView)
}

function Get-RegistryPathText {
    param([string]$View, [string]$SubKey)

    if ($View -eq '32' -and $SubKey -like 'SOFTWARE\*') {
        return 'HKLM:\SOFTWARE\WOW6432Node\' + $SubKey.Substring(9)
    }
    'HKLM:\' + $SubKey
}

function Read-RegistryValue {
    # Returns KeyExists and Value. DWORDs are normalised to unsigned [long].
    param($BaseKey, [string]$SubKey, [string]$ValueName)

    $ReadResult = [pscustomobject]@{ KeyExists = $false; Value = $null }
    $Key = $null
    try {
        $Key = $BaseKey.OpenSubKey($SubKey, $false)
        if ($null -ne $Key) {
            $ReadResult.KeyExists = $true
            $Raw = $Key.GetValue($ValueName, $null)
            if ($Raw -is [int]) {
                $Number = [long]$Raw
                if ($Number -lt 0) {
                    $Number += 4294967296
                }
                $ReadResult.Value = $Number
            }
            else {
                $ReadResult.Value = $Raw
            }
        }
    }
    catch {
        Write-Warning "Could not read $SubKey\$ValueName : $($_.Exception.Message)"
    }
    finally {
        if ($null -ne $Key) {
            $Key.Dispose()
        }
    }
    $ReadResult
}

function Get-RegistrySubKeyName {
    param($BaseKey, [string]$SubKey)

    $Key = $null
    try {
        $Key = $BaseKey.OpenSubKey($SubKey, $false)
        if ($null -eq $Key) {
            return @()
        }
        return , $Key.GetSubKeyNames()
    }
    catch {
        Write-Warning "Could not list $SubKey : $($_.Exception.Message)"
        return @()
    }
    finally {
        if ($null -ne $Key) {
            $Key.Dispose()
        }
    }
}

function Test-ForwardSecrecy {
    # TLS 1.3 suites always use an ephemeral key exchange; TLS 1.2 suites only with ECDHE or DHE.
    param([string]$SuiteName)

    ($SuiteName -match '^TLS_(AES|CHACHA20)_') -or ($SuiteName -match '^TLS_(ECDHE|DHE)_')
}

function ConvertTo-SettingObject {
    param($CategoryName, $SettingName, $SideName, $Setting, $Value, $EffectiveState, $View, $Path, $ForwardSecrecy = $null)

    [pscustomobject]@{
        ComputerName   = $ComputerName
        Category       = $CategoryName
        Name           = $SettingName
        Side           = $SideName
        Setting        = $Setting
        Value          = $Value
        EffectiveState = $EffectiveState
        ForwardSecrecy = $ForwardSecrecy
        RegistryView   = $View
        RegistryPath   = $Path
    }
}

function Get-EnabledState {
    param($Value)

    if ($null -eq $Value) {
        return 'OSDefault'
    }
    if ($Value -is [long] -and $Value -eq 0) {
        return 'Disabled'
    }
    if ($Value -is [long]) {
        return 'Enabled'
    }
    'Invalid'
}

$Hklm64 = Open-HklmView -View '64'
try {
    if ($Category -contains 'Protocol') {
        foreach ($ProtocolName in $Protocol) {
            foreach ($SideName in @('Client', 'Server')) {
                $SubKey = "$SchannelRoot\Protocols\$ProtocolName\$SideName"
                $Enabled = Read-RegistryValue -BaseKey $Hklm64 -SubKey $SubKey -ValueName 'Enabled'
                $DisabledByDefault = Read-RegistryValue -BaseKey $Hklm64 -SubKey $SubKey -ValueName 'DisabledByDefault'

                $State = Get-EnabledState -Value $Enabled.Value
                if ($State -ne 'Disabled' -and $State -ne 'Invalid' -and $DisabledByDefault.Value -is [long] -and $DisabledByDefault.Value -ne 0) {
                    $State = 'DisabledByDefault'
                }
                elseif ($State -eq 'OSDefault' -and $DisabledByDefault.Value -is [long]) {
                    $State = 'EnabledByDefault'
                }

                $Path = Get-RegistryPathText -View '64' -SubKey $SubKey
                ConvertTo-SettingObject 'Protocol' $ProtocolName $SideName 'Enabled' $Enabled.Value $State '64' $Path
                ConvertTo-SettingObject 'Protocol' $ProtocolName $SideName 'DisabledByDefault' $DisabledByDefault.Value $State '64' $Path
            }
        }
    }

    $AlgorithmGroups = @(
        @{ Category = 'Cipher'; Key = 'Ciphers' },
        @{ Category = 'Hash'; Key = 'Hashes' },
        @{ Category = 'KeyExchange'; Key = 'KeyExchangeAlgorithms' }
    )
    foreach ($Group in $AlgorithmGroups) {
        if ($Category -notcontains $Group.Category) {
            continue
        }
        $GroupKey = "$SchannelRoot\$($Group.Key)"
        foreach ($AlgorithmName in (Get-RegistrySubKeyName -BaseKey $Hklm64 -SubKey $GroupKey)) {
            $SubKey = "$GroupKey\$AlgorithmName"
            $Enabled = Read-RegistryValue -BaseKey $Hklm64 -SubKey $SubKey -ValueName 'Enabled'
            $State = Get-EnabledState -Value $Enabled.Value
            ConvertTo-SettingObject $Group.Category $AlgorithmName $null 'Enabled' $Enabled.Value $State '64' (Get-RegistryPathText -View '64' -SubKey $SubKey)
        }
    }

    if ($Category -contains 'CipherSuiteOrder') {
        $PolicyConfigured = $false
        foreach ($Scope in @('Policy', 'Local')) {
            $SubKey = $LocalSslPath
            if ($Scope -eq 'Policy') {
                $SubKey = $PolicySslPath
            }
            $Functions = (Read-RegistryValue -BaseKey $Hklm64 -SubKey $SubKey -ValueName 'Functions').Value
            $Suites = $null
            if ($Functions -is [string[]]) {
                $Suites = [string[]]$Functions
            }
            elseif ($Functions -is [string] -and $Functions) {
                $Suites = [string[]]@($Functions -split '[,\s]+' | Where-Object { $_ })
            }

            $State = 'NotConfigured'
            if ($null -ne $Suites -and $Suites.Count -gt 0) {
                $State = 'Configured'
                if ($Scope -eq 'Policy') {
                    $PolicyConfigured = $true
                }
                elseif ($PolicyConfigured) {
                    $State = 'OverriddenByPolicy'
                }
            }
            ConvertTo-SettingObject 'CipherSuiteOrder' $Scope $null 'Functions' $Suites $State '64' (Get-RegistryPathText -View '64' -SubKey $SubKey)
        }
    }

    if ($Category -contains 'EffectiveCipherSuite') {
        if (Get-Command -Name Get-TlsCipherSuite -ErrorAction SilentlyContinue) {
            $Position = 0
            # Get-TlsCipherSuite returns a single list object; foreach enumerates it.
            foreach ($Suite in (Get-TlsCipherSuite)) {
                $Position++
                ConvertTo-SettingObject 'EffectiveCipherSuite' $Suite.Name $null 'Order' $Position 'Enabled' $null $null (Test-ForwardSecrecy -SuiteName $Suite.Name)
            }
        }
        else {
            Write-Warning 'Get-TlsCipherSuite is not available on this OS; EffectiveCipherSuite rows were skipped.'
        }
    }

    if ($Category -contains 'System') {
        $PendingReboot = $false
        foreach ($RebootKey in @(
                'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
                'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
            )) {
            if ((Read-RegistryValue -BaseKey $Hklm64 -SubKey $RebootKey -ValueName '(none)').KeyExists) {
                $PendingReboot = $true
            }
        }
        $SessionManagerKey = 'SYSTEM\CurrentControlSet\Control\Session Manager'
        if ($null -ne (Read-RegistryValue -BaseKey $Hklm64 -SubKey $SessionManagerKey -ValueName 'PendingFileRenameOperations').Value) {
            $PendingReboot = $true
        }
        $RebootState = 'NoRebootPending'
        if ($PendingReboot) {
            $RebootState = 'RebootPending'
        }
        ConvertTo-SettingObject 'System' 'PendingReboot' $null 'PendingReboot' $PendingReboot $RebootState $null $null

        $OsBuild = [System.Environment]::OSVersion.Version.Build
        $Tls13State = 'Tls13NotSupported'
        if ($OsBuild -ge 20348) {
            $Tls13State = 'Tls13Supported'
        }
        ConvertTo-SettingObject 'System' 'OSBuild' $null 'Build' $OsBuild $Tls13State $null $null
    }
}
finally {
    $Hklm64.Dispose()
}

if ($Category -contains 'DotNet') {
    foreach ($View in @('64', '32')) {
        $BaseKey = Open-HklmView -View $View
        try {
            foreach ($Version in $FrameworkVersion) {
                # In the 32-bit view this path resolves under WOW6432Node.
                $SubKey = "SOFTWARE\Microsoft\.NETFramework\$Version"
                $Path = Get-RegistryPathText -View $View -SubKey $SubKey
                foreach ($ValueName in @('SchUseStrongCrypto', 'SystemDefaultTlsVersions')) {
                    $Read = Read-RegistryValue -BaseKey $BaseKey -SubKey $SubKey -ValueName $ValueName
                    $State = 'NotConfigured'
                    if (-not $Read.KeyExists) {
                        $State = 'FrameworkKeyMissing'
                    }
                    elseif ($Read.Value -is [long] -and $Read.Value -eq 1) {
                        $State = 'Enabled'
                    }
                    elseif ($Read.Value -is [long] -and $Read.Value -eq 0) {
                        $State = 'Disabled'
                    }
                    elseif ($null -ne $Read.Value) {
                        $State = 'Invalid'
                    }
                    ConvertTo-SettingObject 'DotNet' $Version $null $ValueName $Read.Value $State $View $Path
                }
            }
        }
        finally {
            $BaseKey.Dispose()
        }
    }
}
