#requires -Version 5.1

<#
.SYNOPSIS
Enables or disables SChannel protocols, ciphers, hashes and key exchanges, sets the TLS cipher suite order, or sets .NET Framework strong crypto.
.DESCRIPTION
Changes local machine registry settings. Run as administrator. Use one parameter set per
call, or pass action objects through -InputObject for a batch.

Returns one object per registry value checked: Target, RegistryView, PreviousValue,
NewValue, Changed, RebootRequired and Status (NoChange, Changed or Skipped). Values that
already match are left alone. SChannel and cipher suite order changes need a reboot;
changes to the .NET Framework settings need the affected applications (for example IIS)
to be restarted.

Safety: the script always refuses, with no override, to:
  - disable TLS 1.2, or leave a side with neither TLS 1.2 nor TLS 1.3 enabled;
  - enable TLS 1.3 before Windows Server 2022 / Windows 11 (build 20348);
  - disable the ECDH key exchange, which forward secrecy and TLS 1.3 depend on;
  - enable SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1 or DTLS 1.0;
  - enable NULL, RC4, DES or Triple DES ciphers;
  - set a cipher suite order that is empty, has names this machine doesn't list in
    Get-TlsCipherSuite, has no TLS 1.2/1.3 suite, or has NULL, anonymous, export, RC4,
    DES, 3DES or MD5 suites.
To check the current settings without changing anything, use Test-TlsConfiguration.ps1.
To use a supported suite
that is currently disabled, enable it first with Enable-TlsCipherSuite. All checks run
before anything is written, also with -WhatIf. Use -Confirm:$false to skip the prompt.

-CipherSuitePreset ForwardSecrecy builds the order from the suites Get-TlsCipherSuite lists
on this machine: TLS 1.3 suites first (Server 2022 / Windows 11 and later), then TLS 1.2
ECDHE suites with AES-GCM or ChaCha20. TLS_RSA_* and DHE suites are left out, so clients
that only support those (for example unpatched Windows 7, old Java, or tools that decrypt
traffic with the server's private key) can no longer connect. Check with -WhatIf first.

Input objects (hashtables or objects) use these shapes; State is always required:
  @{ Type='Protocol';    Name='TLS 1.0'; Side='Both'; State='Disabled' }
  @{ Type='Cipher';      Name='RC4 128/128'; State='Disabled' }      (also Hash, KeyExchange)
  @{ Type='CipherOrder'; Suites=@('TLS_AES_256_GCM_SHA384', ...); Scope='Local' }
  @{ Type='CipherOrder'; Preset='ForwardSecrecy'; IncludeCbc=$false; Scope='Local' }
  @{ Type='DotNet';      Name='SchUseStrongCrypto'; State='Enabled'; Frameworks=@('v4.0.30319'); Bitness=@('64','32') }
.PARAMETER Protocol
SChannel protocols to change, with -Side and -State.
.PARAMETER Side
Client, Server or Both (default Both).
.PARAMETER State
Enabled or Disabled. Required; there is no default.
.PARAMETER Cipher
SChannel cipher key names, for example 'RC4 128/128' or 'Triple DES 168'.
.PARAMETER Hash
SChannel hash key names, for example 'MD5'.
.PARAMETER KeyExchange
SChannel key exchange key names, for example 'PKCS' or 'Diffie-Hellman'.
.PARAMETER CipherSuiteOrder
Complete ordered list of cipher suites to allow. Suites not listed are not offered.
.PARAMETER CipherSuitePreset
ForwardSecrecy: sets an order with only forward-secret suites; see the description.
.PARAMETER IncludeCbc
With -CipherSuitePreset, also keeps ECDHE suites that use AES-CBC with SHA-256 or SHA-384,
after the AEAD suites, for older clients. CBC suites with SHA-1 are never included.
.PARAMETER Scope
Local (default) writes the local SSL configuration; Policy writes the Group Policy location,
which overrides Local and may be replaced by the next Group Policy refresh.
.PARAMETER DotNetStrongCrypto
Enabled or Disabled for the .NET Framework values named in -DotNetSetting.
.PARAMETER DotNetSetting
SchUseStrongCrypto, SystemDefaultTlsVersions, or both (default).
.PARAMETER FrameworkVersion
Registry versions of the .NET Framework to change (default v4.0.30319).
.PARAMETER Bitness
Registry views to change for .NET: 64, 32, or both (default).
.PARAMETER InputObject
Action objects for batch use; see the description for their shape.
.EXAMPLE
.\Set-TlsConfiguration.ps1 -Protocol 'SSL 3.0', 'TLS 1.0', 'TLS 1.1' -State Disabled -WhatIf
.EXAMPLE
.\Set-TlsConfiguration.ps1 -Cipher 'RC4 128/128', 'RC4 64/128', 'Triple DES 168' -State Disabled -Confirm:$false
.EXAMPLE
.\Set-TlsConfiguration.ps1 -DotNetStrongCrypto Enabled -WhatIf
.EXAMPLE
.\Set-TlsConfiguration.ps1 -CipherSuitePreset ForwardSecrecy -WhatIf
.EXAMPLE
$Actions = @(
    @{ Type = 'Protocol'; Name = 'TLS 1.0'; Side = 'Both'; State = 'Disabled' }
    @{ Type = 'Hash'; Name = 'MD5'; State = 'Disabled' }
)
$Actions | .\Set-TlsConfiguration.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'Protocol')]
[OutputType([pscustomobject])]
param(
    [Parameter(Mandatory, ParameterSetName = 'Protocol')]
    [ValidateSet('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3', 'DTLS 1.0', 'DTLS 1.2')]
    [string[]]$Protocol,

    [Parameter(ParameterSetName = 'Protocol')]
    [ValidateSet('Client', 'Server', 'Both')]
    [string]$Side = 'Both',

    [Parameter(Mandatory, ParameterSetName = 'Protocol')]
    [Parameter(Mandatory, ParameterSetName = 'Cipher')]
    [Parameter(Mandatory, ParameterSetName = 'Hash')]
    [Parameter(Mandatory, ParameterSetName = 'KeyExchange')]
    [ValidateSet('Enabled', 'Disabled')]
    [string]$State,

    [Parameter(Mandatory, ParameterSetName = 'Cipher')]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9 ./_-]*$')]
    [string[]]$Cipher,

    [Parameter(Mandatory, ParameterSetName = 'Hash')]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9 ./_-]*$')]
    [string[]]$Hash,

    [Parameter(Mandatory, ParameterSetName = 'KeyExchange')]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9 ./_-]*$')]
    [string[]]$KeyExchange,

    [Parameter(Mandatory, ParameterSetName = 'CipherSuiteOrder')]
    [ValidateNotNullOrEmpty()]
    [string[]]$CipherSuiteOrder,

    [Parameter(Mandatory, ParameterSetName = 'CipherSuitePreset')]
    [ValidateSet('ForwardSecrecy')]
    [string]$CipherSuitePreset,

    [Parameter(ParameterSetName = 'CipherSuitePreset')]
    [switch]$IncludeCbc,

    [Parameter(ParameterSetName = 'CipherSuiteOrder')]
    [Parameter(ParameterSetName = 'CipherSuitePreset')]
    [ValidateSet('Local', 'Policy')]
    [string]$Scope = 'Local',

    [Parameter(Mandatory, ParameterSetName = 'DotNet')]
    [ValidateSet('Enabled', 'Disabled')]
    [string]$DotNetStrongCrypto,

    [Parameter(ParameterSetName = 'DotNet')]
    [ValidateSet('SchUseStrongCrypto', 'SystemDefaultTlsVersions')]
    [string[]]$DotNetSetting = @('SchUseStrongCrypto', 'SystemDefaultTlsVersions'),

    [Parameter(ParameterSetName = 'DotNet')]
    [ValidatePattern('^v\d+\.\d+\.\d+$')]
    [string[]]$FrameworkVersion = @('v4.0.30319'),

    [Parameter(ParameterSetName = 'DotNet')]
    [ValidateSet('64', '32')]
    [string[]]$Bitness = @('64', '32'),

    [Parameter(Mandatory, ParameterSetName = 'InputObject', ValueFromPipeline)]
    [ValidateNotNull()]
    [object[]]$InputObject
)

begin {
    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Version 2.0

    # The .NET registry API is used instead of the registry provider because SChannel cipher key
    # names contain '/' (for example 'RC4 128/128') and the 64-bit and 32-bit views must be explicit.
    $SchannelRoot = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
    $PolicySslPath = 'SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002'
    $LocalSslPath = 'SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002'
    $ProtocolNames = @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3', 'DTLS 1.0', 'DTLS 1.2')
    $AlgorithmNamePattern = '^[A-Za-z0-9][A-Za-z0-9 ./_-]*$'
    $SuiteNamePattern = '^(TLS|SSL)_[A-Za-z0-9_]+$'

    $Plan = New-Object System.Collections.Generic.List[object]
    $ProtocolRequests = New-Object System.Collections.Generic.List[object]
    $SuiteRequests = New-Object System.Collections.Generic.List[object]
    $AlgorithmRequests = New-Object System.Collections.Generic.List[object]
    # Never allowed to be enabled or offered.
    # Deprecated protocols (RFC 8996) and broken or weak ciphers (Sweet32 for Triple DES).
    $InsecureProtocols = @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'DTLS 1.0')
    $InsecureCipherPattern = '^(NULL|RC4|DES|Triple DES)'
    $InsecureSuitePattern = '_(NULL|anon|EXPORT\d*|RC4|DES|3DES)_|_MD5$|_DES40_|_NULL$'
    # TLS 1.3 is supported from Windows Server 2022 / Windows 11.
    $Tls13MinimumBuild = 20348
    $EcdhSubKey = "$SchannelRoot\KeyExchangeAlgorithms\ECDH"

    function Get-OsBuildNumber {
        [System.Environment]::OSVersion.Version.Build
    }

    function Get-ForwardSecrecySuiteList {
        # Picks forward-secret suites from what this OS lists, keeping the OS order within each group.
        param([bool]$AllowCbc)

        if (-not (Get-Command -Name Get-TlsCipherSuite -ErrorAction SilentlyContinue)) {
            throw 'Get-TlsCipherSuite is not available, so the ForwardSecrecy preset cannot be built on this machine.'
        }
        $Tls13Suites = New-Object System.Collections.Generic.List[string]
        $AeadSuites = New-Object System.Collections.Generic.List[string]
        $CbcSuites = New-Object System.Collections.Generic.List[string]
        $SeenSuites = @{}
        foreach ($Suite in (Get-TlsCipherSuite)) {
            $SuiteName = [string]$Suite.Name
            if ($SeenSuites.ContainsKey($SuiteName) -or $SuiteName -match $InsecureSuitePattern) {
                continue
            }
            $SeenSuites[$SuiteName] = $true
            if ($SuiteName -match '^TLS_(AES_(128|256)_GCM|CHACHA20_POLY1305)_SHA(256|384)$') {
                $Tls13Suites.Add($SuiteName)
            }
            elseif ($SuiteName -match '^TLS_ECDHE_(ECDSA|RSA)_WITH_(AES_(128|256)_GCM_SHA(256|384)|CHACHA20_POLY1305_SHA256)$') {
                $AeadSuites.Add($SuiteName)
            }
            elseif ($AllowCbc -and $SuiteName -match '^TLS_ECDHE_(ECDSA|RSA)_WITH_AES_(128|256)_CBC_SHA(256|384)$') {
                $CbcSuites.Add($SuiteName)
            }
        }
        if ($AeadSuites.Count + $CbcSuites.Count -eq 0) {
            throw 'This machine lists no TLS 1.2 ECDHE suite, so the ForwardSecrecy preset would leave TLS 1.2 clients without a suite. Enable one with Enable-TlsCipherSuite first.'
        }
        $SuiteList = [string[]](@($Tls13Suites) + @($AeadSuites) + @($CbcSuites))
        Write-Verbose "ForwardSecrecy suite order: $($SuiteList -join ', ')"
        , $SuiteList
    }

    function Read-TlsRegistryValue {
        # Returns Exists, Kind and Value (DWORDs as unsigned [long]) for one HKLM value.
        param([string]$View, [string]$SubKey, [string]$ValueName)

        $RegistryView = [Microsoft.Win32.RegistryView]::Registry64
        if ($View -eq '32') {
            $RegistryView = [Microsoft.Win32.RegistryView]::Registry32
        }
        $BaseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $RegistryView)
        $Key = $null
        try {
            $Key = $BaseKey.OpenSubKey($SubKey, $false)
            if ($null -eq $Key -or $Key.GetValueNames() -notcontains $ValueName) {
                return [pscustomobject]@{ Exists = $false; Kind = $null; Value = $null }
            }
            $Kind = [string]$Key.GetValueKind($ValueName)
            $Raw = $Key.GetValue($ValueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($Raw -is [int]) {
                $Raw = [long]$Raw
                if ($Raw -lt 0) {
                    $Raw += 4294967296
                }
            }
            return [pscustomobject]@{ Exists = $true; Kind = $Kind; Value = $Raw }
        }
        finally {
            if ($null -ne $Key) {
                $Key.Dispose()
            }
            $BaseKey.Dispose()
        }
    }

    function Write-TlsRegistryValue {
        # Creates the key if needed and writes one HKLM value. Kind is DWord, String or MultiString.
        param([string]$View, [string]$SubKey, [string]$ValueName, [string]$Kind, $Value)

        $RegistryView = [Microsoft.Win32.RegistryView]::Registry64
        if ($View -eq '32') {
            $RegistryView = [Microsoft.Win32.RegistryView]::Registry32
        }
        $BaseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $RegistryView)
        $Key = $null
        try {
            $Key = $BaseKey.CreateSubKey($SubKey, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree)
            if ($null -eq $Key) {
                throw "Could not open HKLM\$SubKey for writing."
            }
            switch ($Kind) {
                'DWord' {
                    $Number = [long]$Value
                    if ($Number -gt 2147483647) {
                        $Number -= 4294967296
                    }
                    $Key.SetValue($ValueName, [int]$Number, [Microsoft.Win32.RegistryValueKind]::DWord)
                }
                'MultiString' {
                    $Key.SetValue($ValueName, [string[]]$Value, [Microsoft.Win32.RegistryValueKind]::MultiString)
                }
                default {
                    $Key.SetValue($ValueName, [string]$Value, [Microsoft.Win32.RegistryValueKind]::String)
                }
            }
        }
        finally {
            if ($null -ne $Key) {
                $Key.Dispose()
            }
            $BaseKey.Dispose()
        }
    }

    function Get-RegistryPathText {
        param([string]$View, [string]$SubKey)

        if ($View -eq '32' -and $SubKey -like 'SOFTWARE\*') {
            return 'HKLM:\SOFTWARE\WOW6432Node\' + $SubKey.Substring(9)
        }
        'HKLM:\' + $SubKey
    }

    function Add-PlanItem {
        param([string]$View, [string]$SubKey, [string]$ValueName, [string]$Kind, $Desired, [bool]$NeedsReboot)

        $Plan.Add([pscustomobject]@{
                Id             = "$View|$SubKey|$ValueName".ToUpperInvariant()
                View           = $View
                SubKey         = $SubKey
                ValueName      = $ValueName
                Kind           = $Kind
                Desired        = $Desired
                NeedsReboot    = $NeedsReboot
                Target         = (Get-RegistryPathText -View $View -SubKey $SubKey) + "\$ValueName"
            })
    }

    function Assert-AlgorithmName {
        param([string]$AlgorithmName)

        if ([string]::IsNullOrWhiteSpace($AlgorithmName) -or $AlgorithmName -notmatch $AlgorithmNamePattern) {
            throw "Invalid SChannel algorithm name '$AlgorithmName'. Use the key name only, for example 'RC4 128/128' (no '\')."
        }
    }

    function Add-ProtocolAction {
        param([string]$ProtocolName, [string]$SideName, [string]$DesiredState)

        if ($ProtocolNames -notcontains $ProtocolName) {
            throw "Unknown protocol '$ProtocolName'. Valid: $($ProtocolNames -join ', ')."
        }
        if (@('Client', 'Server', 'Both') -notcontains $SideName) {
            throw "Invalid Side '$SideName'. Valid: Client, Server, Both."
        }
        $Sides = @($SideName)
        if ($SideName -eq 'Both') {
            $Sides = @('Client', 'Server')
        }
        $EnabledValue = [long]1
        $DisabledByDefaultValue = [long]0
        if ($DesiredState -eq 'Disabled') {
            $EnabledValue = [long]0
            $DisabledByDefaultValue = [long]1
        }
        foreach ($SideItem in $Sides) {
            $SubKey = "$SchannelRoot\Protocols\$ProtocolName\$SideItem"
            Add-PlanItem -View '64' -SubKey $SubKey -ValueName 'Enabled' -Kind 'DWord' -Desired $EnabledValue -NeedsReboot $true
            Add-PlanItem -View '64' -SubKey $SubKey -ValueName 'DisabledByDefault' -Kind 'DWord' -Desired $DisabledByDefaultValue -NeedsReboot $true
            $ProtocolRequests.Add([pscustomobject]@{ Protocol = $ProtocolName; Side = $SideItem; State = $DesiredState })
        }
    }

    function Add-AlgorithmAction {
        param([string]$GroupKey, [string]$AlgorithmName, [string]$DesiredState)

        Assert-AlgorithmName -AlgorithmName $AlgorithmName
        $EnabledValue = [long]4294967295
        if ($DesiredState -eq 'Disabled') {
            $EnabledValue = [long]0
        }
        Add-PlanItem -View '64' -SubKey "$SchannelRoot\$GroupKey\$AlgorithmName" -ValueName 'Enabled' -Kind 'DWord' -Desired $EnabledValue -NeedsReboot $true
        $AlgorithmRequests.Add([pscustomobject]@{ Group = $GroupKey; Name = $AlgorithmName; State = $DesiredState })
    }

    function Add-SuiteOrderAction {
        param([string[]]$Suites, [string]$SuiteScope, [string]$PresetName = '')

        $SuiteList = @($Suites | ForEach-Object { if ($null -ne $_) { $_.Trim() } })
        if ($SuiteList.Count -eq 0 -or @($SuiteList | Where-Object { -not $_ }).Count -gt 0) {
            throw 'The cipher suite order must contain at least one suite and no empty names.'
        }
        foreach ($Suite in $SuiteList) {
            if ($Suite -notmatch $SuiteNamePattern) {
                throw "Invalid cipher suite name '$Suite'. Expected a name such as TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384."
            }
        }
        $Duplicates = @($SuiteList | Group-Object | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
        if ($Duplicates.Count -gt 0) {
            throw "Duplicate cipher suite names: $($Duplicates -join ', ')."
        }
        if (@('Local', 'Policy') -notcontains $SuiteScope) {
            throw "Invalid Scope '$SuiteScope'. Valid: Local, Policy."
        }
        if ($SuiteScope -eq 'Policy') {
            # Group Policy stores the list as one comma-separated REG_SZ.
            $Text = $SuiteList -join ','
            if ($Text.Length -gt 1023) {
                Write-Warning 'The policy cipher suite list is longer than 1023 characters; Windows may ignore the extra suites.'
            }
            Add-PlanItem -View '64' -SubKey $PolicySslPath -ValueName 'Functions' -Kind 'String' -Desired $Text -NeedsReboot $true
        }
        else {
            Add-PlanItem -View '64' -SubKey $LocalSslPath -ValueName 'Functions' -Kind 'MultiString' -Desired ([string[]]$SuiteList) -NeedsReboot $true
        }
        $SuiteRequests.Add([pscustomobject]@{ Scope = $SuiteScope; Suites = [string[]]$SuiteList; Preset = $PresetName })
    }

    function Add-DotNetAction {
        param([string[]]$Settings, [string]$DesiredState, [string[]]$Versions, [string[]]$Views)

        $Value = [long]1
        if ($DesiredState -eq 'Disabled') {
            $Value = [long]0
        }
        foreach ($ViewItem in $Views) {
            if (@('64', '32') -notcontains $ViewItem) {
                throw "Invalid Bitness '$ViewItem'. Valid: 64, 32."
            }
            foreach ($Version in $Versions) {
                if ($Version -notmatch '^v\d+\.\d+\.\d+$') {
                    throw "Invalid framework version '$Version'. Expected a name such as v4.0.30319."
                }
                foreach ($Setting in $Settings) {
                    if (@('SchUseStrongCrypto', 'SystemDefaultTlsVersions') -notcontains $Setting) {
                        throw "Invalid .NET setting '$Setting'. Valid: SchUseStrongCrypto, SystemDefaultTlsVersions."
                    }
                    Add-PlanItem -View $ViewItem -SubKey "SOFTWARE\Microsoft\.NETFramework\$Version" -ValueName $Setting -Kind 'DWord' -Desired $Value -NeedsReboot $false
                }
            }
        }
    }

    function Get-ActionField {
        param($Action, [string]$FieldName)

        if ($Action -is [System.Collections.IDictionary]) {
            if ($Action.Contains($FieldName)) {
                return $Action[$FieldName]
            }
            return $null
        }
        $Property = $Action.PSObject.Properties[$FieldName]
        if ($null -ne $Property) {
            return $Property.Value
        }
        $null
    }

    function Add-InputAction {
        param($Action)

        if ($Action -is [System.Collections.IDictionary]) {
            $FieldNames = @($Action.Keys | ForEach-Object { [string]$_ })
        }
        else {
            $FieldNames = @($Action.PSObject.Properties | ForEach-Object { $_.Name })
        }
        $KnownFields = @('Type', 'Name', 'Side', 'State', 'Suites', 'Preset', 'IncludeCbc', 'Scope', 'Frameworks', 'Bitness')
        $UnknownFields = @($FieldNames | Where-Object { $KnownFields -notcontains $_ })
        if ($UnknownFields.Count -gt 0) {
            throw "Unsupported action field(s): $($UnknownFields -join ', '). Use State = 'Enabled' or 'Disabled' instead of Value or DisabledByDefault."
        }

        $ActionType = [string](Get-ActionField $Action 'Type')
        $ActionName = [string](Get-ActionField $Action 'Name')
        $ActionState = [string](Get-ActionField $Action 'State')
        if ($ActionType -ne 'CipherOrder' -and @('Enabled', 'Disabled') -notcontains $ActionState) {
            throw "Action '$ActionType' '$ActionName' needs State = 'Enabled' or 'Disabled'."
        }

        switch ($ActionType) {
            'Protocol' {
                $ActionSide = [string](Get-ActionField $Action 'Side')
                if (-not $ActionSide) {
                    $ActionSide = 'Both'
                }
                Add-ProtocolAction -ProtocolName $ActionName -SideName $ActionSide -DesiredState $ActionState
            }
            'Cipher' {
                Add-AlgorithmAction -GroupKey 'Ciphers' -AlgorithmName $ActionName -DesiredState $ActionState
            }
            'Hash' {
                Add-AlgorithmAction -GroupKey 'Hashes' -AlgorithmName $ActionName -DesiredState $ActionState
            }
            'KeyExchange' {
                Add-AlgorithmAction -GroupKey 'KeyExchangeAlgorithms' -AlgorithmName $ActionName -DesiredState $ActionState
            }
            'CipherOrder' {
                $ActionScope = [string](Get-ActionField $Action 'Scope')
                if (-not $ActionScope) {
                    $ActionScope = 'Local'
                }
                $ActionPreset = [string](Get-ActionField $Action 'Preset')
                if ($ActionPreset) {
                    if ($null -ne (Get-ActionField $Action 'Suites')) {
                        throw 'A CipherOrder action takes either Suites or Preset, not both.'
                    }
                    if ($ActionPreset -ne 'ForwardSecrecy') {
                        throw "Unknown cipher suite preset '$ActionPreset'. Valid: ForwardSecrecy."
                    }
                    $PresetSuites = Get-ForwardSecrecySuiteList -AllowCbc ([bool](Get-ActionField $Action 'IncludeCbc'))
                    Add-SuiteOrderAction -Suites $PresetSuites -SuiteScope $ActionScope -PresetName $ActionPreset
                }
                else {
                    Add-SuiteOrderAction -Suites ([string[]]@(Get-ActionField $Action 'Suites')) -SuiteScope $ActionScope
                }
            }
            'DotNet' {
                $Versions = [string[]]@(Get-ActionField $Action 'Frameworks')
                if ($null -eq (Get-ActionField $Action 'Frameworks')) {
                    $Versions = @('v4.0.30319')
                }
                $Views = [string[]]@(Get-ActionField $Action 'Bitness')
                if ($null -eq (Get-ActionField $Action 'Bitness')) {
                    $Views = @('64', '32')
                }
                Add-DotNetAction -Settings @($ActionName) -DesiredState $ActionState -Versions $Versions -Views $Views
            }
            default {
                throw "Unsupported action Type '$ActionType'. Valid: Protocol, Cipher, Hash, KeyExchange, CipherOrder, DotNet."
            }
        }
    }

    function Format-RegistryValue {
        param($Value)

        if ($null -eq $Value) {
            return $null
        }
        if ($Value -is [array]) {
            return ($Value -join ',')
        }
        $Value
    }

    function Test-ProtocolUsable {
        # Projected state of one protocol side after the plan is applied.
        param([string]$ProtocolName, [string]$SideName, [hashtable]$Projected)

        $SubKey = "$SchannelRoot\Protocols\$ProtocolName\$SideName"
        $Enabled = $Projected["64|$SubKey|Enabled".ToUpperInvariant()]
        $DisabledByDefault = $Projected["64|$SubKey|DisabledByDefault".ToUpperInvariant()]
        if ($Enabled -is [long] -and $Enabled -eq 0) {
            return $false
        }
        if ($DisabledByDefault -is [long] -and $DisabledByDefault -ne 0) {
            return $false
        }
        if ($Enabled -is [long]) {
            return $true
        }
        # Not configured: TLS 1.2 is on by default; TLS 1.3 from Windows 11 / Server 2022.
        if ($ProtocolName -eq 'TLS 1.2') {
            return $true
        }
        (Get-OsBuildNumber) -ge $Tls13MinimumBuild
    }
}

process {
    if ($PSCmdlet.ParameterSetName -eq 'InputObject') {
        foreach ($Action in $InputObject) {
            Add-InputAction -Action $Action
        }
        return
    }

    switch ($PSCmdlet.ParameterSetName) {
        'Protocol' {
            foreach ($ProtocolName in $Protocol) {
                Add-ProtocolAction -ProtocolName $ProtocolName -SideName $Side -DesiredState $State
            }
        }
        'Cipher' {
            foreach ($AlgorithmName in $Cipher) {
                Add-AlgorithmAction -GroupKey 'Ciphers' -AlgorithmName $AlgorithmName -DesiredState $State
            }
        }
        'Hash' {
            foreach ($AlgorithmName in $Hash) {
                Add-AlgorithmAction -GroupKey 'Hashes' -AlgorithmName $AlgorithmName -DesiredState $State
            }
        }
        'KeyExchange' {
            foreach ($AlgorithmName in $KeyExchange) {
                Add-AlgorithmAction -GroupKey 'KeyExchangeAlgorithms' -AlgorithmName $AlgorithmName -DesiredState $State
            }
        }
        'CipherSuiteOrder' {
            Add-SuiteOrderAction -Suites $CipherSuiteOrder -SuiteScope $Scope
        }
        'CipherSuitePreset' {
            $PresetSuites = Get-ForwardSecrecySuiteList -AllowCbc $IncludeCbc.IsPresent
            Add-SuiteOrderAction -Suites $PresetSuites -SuiteScope $Scope -PresetName $CipherSuitePreset
        }
        'DotNet' {
            Add-DotNetAction -Settings $DotNetSetting -DesiredState $DotNetStrongCrypto -Versions $FrameworkVersion -Views $Bitness
        }
    }
}

end {
    if ($Plan.Count -eq 0) {
        return
    }

    # Merge duplicate targets; conflicting requests for the same value are an error.
    $UniquePlan = New-Object System.Collections.Generic.List[object]
    $SeenItems = @{}
    foreach ($Item in $Plan) {
        if ($SeenItems.ContainsKey($Item.Id)) {
            if ((Format-RegistryValue $SeenItems[$Item.Id].Desired) -cne (Format-RegistryValue $Item.Desired)) {
                throw "Conflicting values requested for $($Item.Target)."
            }
            continue
        }
        $SeenItems[$Item.Id] = $Item
        $UniquePlan.Add($Item)
    }

    # Read current values and build the projected state.
    $Projected = @{}
    foreach ($Item in $UniquePlan) {
        $Current = Read-TlsRegistryValue -View $Item.View -SubKey $Item.SubKey -ValueName $Item.ValueName
        $Item | Add-Member -NotePropertyName Current -NotePropertyValue $Current
        $Projected[$Item.Id] = $Item.Desired
    }
    foreach ($SideName in @('Client', 'Server')) {
        foreach ($ProtocolName in @('TLS 1.2', 'TLS 1.3')) {
            foreach ($ValueName in @('Enabled', 'DisabledByDefault')) {
                $SubKey = "$SchannelRoot\Protocols\$ProtocolName\$SideName"
                $Id = "64|$SubKey|$ValueName".ToUpperInvariant()
                if (-not $Projected.ContainsKey($Id)) {
                    $Projected[$Id] = (Read-TlsRegistryValue -View '64' -SubKey $SubKey -ValueName $ValueName).Value
                }
            }
        }
    }
    $EcdhId = "64|$EcdhSubKey|Enabled".ToUpperInvariant()
    if (-not $Projected.ContainsKey($EcdhId)) {
        $Projected[$EcdhId] = (Read-TlsRegistryValue -View '64' -SubKey $EcdhSubKey -ValueName 'Enabled').Value
    }
    $OsBuild = Get-OsBuildNumber

    # Security checks. These have no override: security takes priority over convenience.
    $Violations = New-Object System.Collections.Generic.List[string]
    foreach ($Request in $ProtocolRequests) {
        if ($Request.Protocol -eq 'TLS 1.2' -and $Request.State -eq 'Disabled') {
            $Violations.Add("Disabling TLS 1.2 on the $($Request.Side) side.")
        }
        if ($Request.Protocol -eq 'TLS 1.3' -and $Request.State -eq 'Enabled' -and $OsBuild -lt $Tls13MinimumBuild) {
            $Violations.Add("Enabling TLS 1.3 on the $($Request.Side) side of Windows build $OsBuild; TLS 1.3 needs Windows Server 2022 / Windows 11 (build $Tls13MinimumBuild) or later.")
        }
        if ($Request.State -eq 'Enabled' -and $InsecureProtocols -contains $Request.Protocol) {
            $Violations.Add("Enabling the insecure protocol $($Request.Protocol) on the $($Request.Side) side.")
        }
    }
    foreach ($Request in $AlgorithmRequests) {
        if ($Request.State -eq 'Enabled' -and $Request.Group -eq 'Ciphers' -and $Request.Name -match $InsecureCipherPattern) {
            $Violations.Add("Enabling the insecure cipher '$($Request.Name)'.")
        }
        if ($Request.State -eq 'Disabled' -and $Request.Group -eq 'KeyExchangeAlgorithms' -and $Request.Name -eq 'ECDH') {
            $Violations.Add('Disabling the ECDH key exchange removes forward secrecy and TLS 1.3.')
        }
    }
    foreach ($Request in $SuiteRequests) {
        $Insecure = @($Request.Suites | Where-Object { $_ -match $InsecureSuitePattern })
        if ($Insecure.Count -gt 0) {
            $Violations.Add("The $($Request.Scope) cipher suite order contains insecure suites: $($Insecure -join ', ').")
        }
        if ($Request.Preset -and $Projected[$EcdhId] -is [long] -and $Projected[$EcdhId] -eq 0) {
            $Violations.Add("The ECDH key exchange is disabled, so no suite in the $($Request.Preset) preset could be used. Enable it first: -KeyExchange ECDH -State Enabled.")
        }
    }
    foreach ($SideName in @($ProtocolRequests | ForEach-Object { $_.Side } | Sort-Object -Unique)) {
        $Usable = (Test-ProtocolUsable -ProtocolName 'TLS 1.2' -SideName $SideName -Projected $Projected) -or
        (Test-ProtocolUsable -ProtocolName 'TLS 1.3' -SideName $SideName -Projected $Projected)
        if (-not $Usable) {
            $Violations.Add("No TLS 1.2 or TLS 1.3 protocol would remain enabled on the $SideName side.")
        }
    }
    if ($SuiteRequests.Count -gt 0) {
        if (Get-Command -Name Get-TlsCipherSuite -ErrorAction SilentlyContinue) {
            $KnownSuites = @{}
            foreach ($Suite in (Get-TlsCipherSuite)) {
                $KnownSuites[[string]$Suite.Name] = @($Suite.Protocols | ForEach-Object { [int]$_ })
            }
            foreach ($Request in $SuiteRequests) {
                $Unknown = @($Request.Suites | Where-Object { -not $KnownSuites.ContainsKey($_) })
                if ($Unknown.Count -gt 0) {
                    $Violations.Add("Cipher suites not enabled or not known on this machine ($($Request.Scope)): $($Unknown -join ', ').")
                }
                # 0x0303 = TLS 1.2, 0x0304 = TLS 1.3.
                $Modern = @($Request.Suites | Where-Object {
                        $KnownSuites.ContainsKey($_) -and
                        (@($KnownSuites[$_] | Where-Object { $_ -eq 0x0303 -or $_ -eq 0x0304 }).Count -gt 0)
                    })
                if ($Modern.Count -eq 0) {
                    $Violations.Add("The $($Request.Scope) cipher suite order contains no known TLS 1.2 or TLS 1.3 suite.")
                }
            }
        }
        else {
            $Violations.Add('Get-TlsCipherSuite is not available, so the cipher suite names cannot be verified.')
        }
    }
    if ($Violations.Count -gt 0) {
        throw ("Refusing to change TLS settings; nothing was changed:`n - " + ($Violations -join "`n - "))
    }

    # Apply.
    foreach ($Item in $UniquePlan) {
        $PreviousText = Format-RegistryValue $Item.Current.Value
        $NewText = Format-RegistryValue $Item.Desired
        $IsSame = $Item.Current.Exists -and $Item.Current.Kind -eq $Item.Kind -and ([string]$PreviousText -ceq [string]$NewText)

        $Status = 'NoChange'
        if (-not $IsSame) {
            $Status = 'Skipped'
            $PreviousLabel = '<not set>'
            if ($Item.Current.Exists) {
                $PreviousLabel = $PreviousText
            }
            if ($PSCmdlet.ShouldProcess($Item.Target, "Set to $NewText (currently $PreviousLabel)")) {
                Write-TlsRegistryValue -View $Item.View -SubKey $Item.SubKey -ValueName $Item.ValueName -Kind $Item.Kind -Value $Item.Desired
                $Status = 'Changed'
            }
        }

        [pscustomobject]@{
            Target         = $Item.Target
            RegistryView   = $Item.View
            PreviousValue  = $PreviousText
            NewValue       = $NewText
            Changed        = ($Status -eq 'Changed')
            RebootRequired = ($Status -eq 'Changed' -and $Item.NeedsReboot)
            Status         = $Status
        }
    }
}
