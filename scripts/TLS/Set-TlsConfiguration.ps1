#requires -Version 5.1

<#
.SYNOPSIS
Enables or disables SChannel protocols, ciphers, hashes and key exchanges, sets the TLS cipher suite order, or sets .NET Framework strong crypto.
.DESCRIPTION
Changes local machine registry settings. Run as administrator (-WhatIf works without).
Use one parameter set per call, or pass action objects through -InputObject for a batch.
TlsBaseline.psd1 must be in the same folder; it holds the baseline that
Get-TlsConfiguration.ps1 and Test-TlsConfiguration.ps1 also use.

Returns one object per registry value: Date, ComputerName, Action, Target, RegistryView,
PreviousValue, NewValue, Changed, RebootRequired, Status (NoChange, Changed or Skipped)
and Message. Values that already match are left alone. Each protocol side, algorithm or
suite order is confirmed and written as one unit. SChannel and cipher suite order changes
need a restart of Windows; the .NET Framework settings need the affected applications
(for example IIS) to be restarted. A .NET Framework version that isn't installed is skipped.

Safety: all checks run before anything is written, also with -WhatIf, and there is no
override. The script always refuses to:
  - disable TLS 1.2, or leave a side with neither TLS 1.2 nor TLS 1.3 enabled;
  - enable TLS 1.3 before Windows Server 2022 / Windows 11 (build 20348);
  - enable SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1 or DTLS 1.0;
  - enable NULL, DES, RC2, RC4 or Triple DES ciphers;
  - disable the AES 128/128 or AES 256/256 cipher, the SHA256 or SHA384 hash, or the
    ECDH key exchange;
  - use a cipher, hash or key exchange name that isn't an SChannel key name;
  - set a cipher suite order that is empty, has duplicates or names this Windows version
    doesn't know, has no certificate-authenticated TLS 1.2 suite, has NULL, anonymous,
    export, RC2, RC4, DES, 3DES or MD5 suites, or (Policy) is longer than 1023 characters;
  - make any change after which no TLS 1.2 suite in the effective order would still have
    its cipher, hash and key exchange enabled;
  - set a .NET Framework strong crypto value to Disabled.
An order without an RSA-authenticated TLS 1.2 suite is allowed for servers that only use
ECDSA certificates, but gives a warning: TLS 1.2 connections that involve an RSA
certificate (RDP, WinRM over HTTPS, most web servers) would fail.

-CipherSuitePreset ForwardSecrecy builds the order from the suites that are enabled now
(Get-TlsCipherSuite): TLS 1.3 suites first, then TLS 1.2 ECDHE suites with AES-GCM, each
group followed by its ChaCha20-Poly1305 suites. ChaCha20 suites that this Windows version
knows are added even when they are off (Windows ships them off; Server 2022 has only the
TLS 1.3 one). Apart from those, the preset only narrows the list: any other suite that is
off stays off (name it in -CipherSuiteOrder to use it). So -IncludeCbc has no effect once an
earlier preset removed the CBC suites. TLS_RSA_* and DHE suites are left out, so clients that only support those (for example
unpatched Windows 7, old Java, or tools that decrypt traffic with the server's private
key) can no longer connect. Check with -WhatIf first. An explicit -CipherSuiteOrder may
contain secure suites without forward secrecy (TLS_RSA_*), which Test-TlsConfiguration.ps1
reports as non-compliant.

Rollback: save the output. PreviousValue of the Functions row is the old order; restore it with
  -CipherSuiteOrder ($Old.PreviousValue -split ',') -Scope <same scope>
after removing any suite the script refuses (default Windows orders contain NULL suites).
If PreviousValue of a Policy order was empty, use -RemovePolicyCipherSuiteOrder instead.
Names are accepted in any casing and written the way Windows spells them.
.PARAMETER Protocol
SChannel protocols to change, with -Side and -State.
.PARAMETER Side
Client, Server or Both (default Both).
.PARAMETER State
Enabled or Disabled. Required; there is no default.
.PARAMETER Cipher
SChannel cipher key names, for example 'RC4 128/128' or 'Triple DES 168'.
.PARAMETER Hash
SChannel hash key names: MD5, SHA, SHA256, SHA384 or SHA512.
.PARAMETER KeyExchange
SChannel key exchange key names: PKCS, Diffie-Hellman or ECDH.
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
.PARAMETER RemovePolicyCipherSuiteOrder
Deletes the Policy cipher suite order, so the Local order applies again. Refused if the
Local order has no usable TLS 1.2 suite.
.PARAMETER DotNetStrongCrypto
Enabled, for the .NET Framework values named in -DotNetSetting. Disabled is refused.
.PARAMETER DotNetSetting
SchUseStrongCrypto, SystemDefaultTlsVersions, or both (default).
.PARAMETER FrameworkVersion
Registry versions of the .NET Framework to change (default v4.0.30319 and v2.0.50727).
.PARAMETER Bitness
Registry views to change for .NET: 64, 32, or both (default).
.PARAMETER InputObject
Action objects (hashtables or objects) for batch use. State is required except for CipherOrder:
  @{ Type='Protocol';    Name='TLS 1.0'; Side='Both'; State='Disabled' }
  @{ Type='Cipher';      Name='RC4 128/128'; State='Disabled' }      (also Hash, KeyExchange)
  @{ Type='CipherOrder'; Suites=@('TLS_AES_256_GCM_SHA384', ...); Scope='Local' }
  @{ Type='CipherOrder'; Preset='ForwardSecrecy'; IncludeCbc=$false; Scope='Local' }
  @{ Type='DotNet';      Name='SchUseStrongCrypto'; State='Enabled'; Frameworks=@('v4.0.30319'); Bitness=@('64','32') }
.PARAMETER ComputerName
Runs the script on these computers instead of this one, over PowerShell remoting, all at
once; this computer's own names run here. Values and paths are those on each server.
A computer that can't be reached or fails returns a row holding the error message;
after every row, one error lists the computers that failed.
.PARAMETER Credential
Account for the remote connections. Default: the current account. To pass one from
powershell.exe, use -Command, not -File.
.PARAMETER UseSSL
Connects to the servers over HTTPS (WinRM port 5986).
.PARAMETER ConfigurationName
Remoting endpoint on the servers, e.g. PowerShell.7 (administrators only). Default: the
server's default endpoint, Windows PowerShell 5.1.
.PARAMETER SessionOption
Options for the remote connections, from New-PSSessionOption. Default: no operation
time-out, so long installs aren't cut off.
.EXAMPLE
.\Set-TlsConfiguration.ps1 -Protocol 'SSL 3.0', 'TLS 1.0', 'TLS 1.1' -State Disabled -WhatIf
.EXAMPLE
.\Set-TlsConfiguration.ps1 -Cipher 'RC4 128/128', 'RC4 64/128', 'Triple DES 168' -State Disabled -Confirm:$false
.EXAMPLE
.\Set-TlsConfiguration.ps1 -DotNetStrongCrypto Enabled -WhatIf
.EXAMPLE
$Result = .\Set-TlsConfiguration.ps1 -CipherSuitePreset ForwardSecrecy -Confirm:$false
$Result | Export-Clixml .\tls-before.xml    # PreviousValue is needed for a rollback
.EXAMPLE
$Actions = @(
    @{ Type = 'Protocol'; Name = 'TLS 1.0'; Side = 'Both'; State = 'Disabled' }
    @{ Type = 'Hash'; Name = 'MD5'; State = 'Disabled' }
)
$Actions | .\Set-TlsConfiguration.ps1 -WhatIf
.EXAMPLE
.\Set-TlsConfiguration.ps1 -CipherSuitePreset ForwardSecrecy -ComputerName web01, web02 -UseSSL -WhatIf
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
    [ValidateNotNullOrEmpty()]
    [string[]]$Cipher,

    [Parameter(Mandatory, ParameterSetName = 'Hash')]
    [ValidateNotNullOrEmpty()]
    [string[]]$Hash,

    [Parameter(Mandatory, ParameterSetName = 'KeyExchange')]
    [ValidateNotNullOrEmpty()]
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

    [Parameter(Mandatory, ParameterSetName = 'RemovePolicyOrder')]
    [switch]$RemovePolicyCipherSuiteOrder,

    [Parameter(Mandatory, ParameterSetName = 'DotNet')]
    [ValidateSet('Enabled', 'Disabled')]
    [string]$DotNetStrongCrypto,

    [Parameter(ParameterSetName = 'DotNet')]
    [ValidateSet('SchUseStrongCrypto', 'SystemDefaultTlsVersions')]
    [string[]]$DotNetSetting = @('SchUseStrongCrypto', 'SystemDefaultTlsVersions'),

    [Parameter(ParameterSetName = 'DotNet')]
    [ValidatePattern('^v\d+\.\d+\.\d+$')]
    [string[]]$FrameworkVersion = @('v4.0.30319', 'v2.0.50727'),

    [Parameter(ParameterSetName = 'DotNet')]
    [ValidateSet('64', '32')]
    [string[]]$Bitness = @('64', '32'),

    [Parameter(Mandatory, ParameterSetName = 'InputObject', ValueFromPipeline)]
    [ValidateNotNull()]
    [object[]]$InputObject,

    [string[]]$ComputerName,

    [pscredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [System.Management.Automation.Remoting.PSSessionOption]$SessionOption
)

begin {
    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Version 2.0

    function Write-VerboseLog {
        # Verbose text with the date and computer name, so logs from several servers can be merged.
        param([string]$Message)
        Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
    }

    function Invoke-ScriptOnServer {
        # Runs this script on the computers in -ComputerName and returns their rows: this computer's own
        # names here, all other servers at once over PowerShell remoting. Every variable starts with
        # Remoting, so the script run here can't read one of them in place of its own (dynamic scoping).
        param(
            [System.Management.Automation.InvocationInfo]$RemotingInvocation,
            [System.Collections.IDictionary]$RemotingBound
        )

        $RemotingScript = $RemotingInvocation.MyCommand
        $RemotingFailures = New-Object System.Collections.Generic.List[string]
        $RemotingFailedComputers = New-Object System.Collections.Generic.List[string]

        # A computer that fails still gets a row with the script's usual columns, read from the first
        # [pscustomobject]@{ Date = ...; ComputerName = ... } in the script: the error goes in Message
        # (or Detail or Problems when the rows have no Message; else a Message column is added),
        # Changed and Success are $false, and the other columns are empty.
        $RemotingHelper = $RemotingScript.ScriptBlock.Ast.Find({ param($Node) $Node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $Node.Name -eq 'Invoke-ScriptOnServer' }, $true)
        $RemotingColumns = @('Date', 'ComputerName')
        $RemotingTypeName = ''
        $RemotingLiterals = $RemotingScript.ScriptBlock.Ast.FindAll({ param($Node) $Node -is [System.Management.Automation.Language.ConvertExpressionAst] -and $Node.Type.TypeName.Name -eq 'pscustomobject' -and $Node.Child -is [System.Management.Automation.Language.HashtableAst] }, $true)
        foreach ($RemotingLiteral in $RemotingLiterals) {
            if ($RemotingHelper -and $RemotingLiteral.Extent.StartOffset -ge $RemotingHelper.Extent.StartOffset -and $RemotingLiteral.Extent.EndOffset -le $RemotingHelper.Extent.EndOffset) {
                continue
            }
            $RemotingKeys = @($RemotingLiteral.Child.KeyValuePairs | ForEach-Object { $_.Item1.Extent.Text.Trim("'", '"') })
            $RemotingNames = @($RemotingKeys | Where-Object { $_ -ne 'PSTypeName' })
            if ($RemotingNames.Count -ge 2 -and $RemotingNames[0] -eq 'Date' -and $RemotingNames[1] -eq 'ComputerName') {
                $RemotingColumns = $RemotingNames
                foreach ($RemotingPair in $RemotingLiteral.Child.KeyValuePairs) {
                    if ($RemotingPair.Item1.Extent.Text.Trim("'", '"') -eq 'PSTypeName') {
                        $RemotingTypeName = $RemotingPair.Item2.Extent.Text.Trim("'", '"')
                    }
                }
                break
            }
        }
        $RemotingErrorColumn = @(@('Message', 'Detail', 'Problems') | Where-Object { $RemotingColumns -contains $_ }) + @('Message') | Select-Object -First 1
        if ($RemotingColumns -notcontains $RemotingErrorColumn) {
            $RemotingColumns += $RemotingErrorColumn
        }
        $RemotingFail = {
            param($RemotingComputer, $RemotingText)
            $RemotingFailures.Add("${RemotingComputer}: $RemotingText")
            $RemotingFailedComputers.Add([string]$RemotingComputer)
            $RemotingRow = [ordered]@{}
            if ($RemotingTypeName) {
                $RemotingRow['PSTypeName'] = $RemotingTypeName
            }
            foreach ($RemotingColumn in $RemotingColumns) {
                $RemotingRow[$RemotingColumn] = $null
            }
            $RemotingRow['Date'] = "$(Get-Date)"
            $RemotingRow['ComputerName'] = $RemotingComputer
            foreach ($RemotingColumn in 'Changed', 'Success') {
                if ($RemotingRow.Contains($RemotingColumn)) {
                    $RemotingRow[$RemotingColumn] = $false
                }
            }
            $RemotingRow[$RemotingErrorColumn] = $RemotingText
            [pscustomobject]$RemotingRow
        }

        # powershell.exe -File passes "-ComputerName a,b" as one string.
        $RemotingNetwork = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
        $RemotingSelf = @('.', 'localhost', '127.0.0.1', '::1', $env:COMPUTERNAME, $RemotingNetwork.HostName)
        if ($RemotingNetwork.DomainName) {
            $RemotingSelf += "$($RemotingNetwork.HostName).$($RemotingNetwork.DomainName)"
        }
        $RemotingRunHere = $false
        $RemotingServers = New-Object System.Collections.Generic.List[string]
        foreach ($RemotingEntry in @($RemotingBound['ComputerName'])) {
            foreach ($RemotingName in @("$RemotingEntry" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
                if ($RemotingSelf -contains $RemotingName) {
                    $RemotingRunHere = $true
                }
                elseif ($RemotingServers -notcontains $RemotingName) {
                    $RemotingServers.Add($RemotingName)
                }
            }
        }
        if (-not $RemotingRunHere -and $RemotingServers.Count -eq 0) {
            throw '-ComputerName holds no computer name.'
        }

        # The script's own parameters, without the remoting ones and those that only mean something here.
        # A switch becomes a boolean: the switch object doesn't survive the trip to the server.
        # ProgressAction (PowerShell 7.4+) is unknown to a Windows PowerShell 5.1 endpoint.
        $RemotingSkip = @('ComputerName', 'Credential', 'UseSSL', 'ConfigurationName', 'SessionOption', 'OutVariable', 'OutBuffer', 'PipelineVariable', 'ErrorVariable', 'WarningVariable', 'InformationVariable', 'ProgressAction')
        $RemotingForward = @{}
        foreach ($RemotingKey in @($RemotingBound.Keys)) {
            if ($RemotingSkip -notcontains $RemotingKey) {
                $RemotingValue = $RemotingBound[$RemotingKey]
                if ($RemotingValue -is [System.Management.Automation.SwitchParameter]) {
                    $RemotingValue = $RemotingValue.IsPresent
                }
                $RemotingForward[$RemotingKey] = $RemotingValue
            }
        }
        # -WhatIf inherited from a calling script isn't among the bound parameters.
        if ($WhatIfPreference -and $RemotingScript.Parameters.ContainsKey('WhatIf')) {
            $RemotingForward['WhatIf'] = $true
        }
        # Whether the script prompts depends on this session's $ConfirmPreference, which the servers
        # don't share, so it goes as -Confirm when -Confirm wasn't given.
        $RemotingBinding = @($RemotingScript.ScriptBlock.Attributes | Where-Object { $_ -is [System.Management.Automation.CmdletBindingAttribute] })
        $RemotingPrompts = $RemotingBinding.Count -gt 0 -and $RemotingBinding[0].SupportsShouldProcess
        if ($RemotingPrompts -and -not $RemotingForward.ContainsKey('Confirm') -and -not $RemotingForward['WhatIf']) {
            if ($ConfirmPreference -eq 'None') {
                $RemotingForward['Confirm'] = $false
            }
            elseif ($RemotingBinding[0].ConfirmImpact -ge $ConfirmPreference) {
                $RemotingForward['Confirm'] = $true
            }
        }

        if ($RemotingRunHere) {
            $RemotingIgnored = @(@('Credential', 'UseSSL', 'ConfigurationName', 'SessionOption') | Where-Object { $RemotingBound.ContainsKey($_) })
            if ($RemotingIgnored.Count -gt 0) {
                Write-VerboseLog "This computer's own names run here in this session, without -$($RemotingIgnored -join ', -')."
            }
            if ($RemotingServers.Count -eq 0) {
                # Only this computer: run as usual, so an error keeps its original form.
                & $RemotingScript.Path @RemotingForward
                return
            }
            try {
                & $RemotingScript.Path @RemotingForward
            }
            catch {
                & $RemotingFail $env:COMPUTERNAME $_.Exception.Message
            }
        }

        $RemotingSessionParameters = @{ ErrorAction = 'Stop' }
        foreach ($RemotingKey in 'Credential', 'UseSSL', 'ConfigurationName', 'SessionOption') {
            if ($RemotingBound.ContainsKey($RemotingKey)) {
                $RemotingSessionParameters[$RemotingKey] = $RemotingBound[$RemotingKey]
            }
        }
        if (-not $RemotingSessionParameters.ContainsKey('SessionOption')) {
            # Installs can run for hours; the scripts' own time-outs limit them, not WinRM's 3 minutes.
            $RemotingSessionParameters['SessionOption'] = New-PSSessionOption -OperationTimeout 0
        }

        # A script that loads files next to it ($PSScriptRoot), or uses $Script: variables (which need a
        # real script scope), gets its folder copied to the server's temp folder (also under -WhatIf);
        # any other script is sent as text, so nothing is written to the server.
        $RemotingFolder = ''
        $RemotingText = ''
        if ($null -ne $RemotingScript.ScriptBlock.Ast.Find({ param($Node) $Node -is [System.Management.Automation.Language.VariableExpressionAst] -and ($Node.VariablePath.UserPath -eq 'PSScriptRoot' -or $Node.VariablePath.IsScript) }, $true)) {
            $RemotingFolder = [System.IO.Path]::GetFileNameWithoutExtension($RemotingScript.Name) + '-' + [guid]::NewGuid().ToString('N')
        }
        else {
            $RemotingText = $RemotingScript.ScriptContents
        }
        $RemotingHostName = {
            $env:COMPUTERNAME
        }
        $RemotingNewFolder = {
            param($FolderName)
            $Folder = Join-Path $env:TEMP $FolderName
            New-Item -ItemType Directory -Path $Folder -Force | Out-Null
            $Folder
        }
        $RemotingRun = {
            param($FolderName, $Leaf, $ScriptText, $Arguments)
            # A throw would end Invoke-Command for every server, so it comes back as a marker, and so do
            # errors and warnings (remoting would show them without the server's name). Rows go back as
            # CliXml text, because remoting keeps only one level of nested properties.
            try {
                if ($FolderName) {
                    $Command = Join-Path (Join-Path $env:TEMP $FolderName) $Leaf
                }
                else {
                    $Command = [scriptblock]::Create($ScriptText)
                }
                & $Command @Arguments 2>&1 3>&1 | ForEach-Object {
                    if ($_ -is [System.Management.Automation.ErrorRecord]) {
                        [pscustomobject]@{ RemotingFailure = $_.Exception.Message }
                    }
                    elseif ($_ -is [System.Management.Automation.WarningRecord]) {
                        [pscustomobject]@{ RemotingWarning = $_.Message }
                    }
                    else {
                        [System.Management.Automation.PSSerializer]::Serialize($_, 5)
                    }
                }
            }
            catch {
                [pscustomobject]@{ RemotingFailure = $_.Exception.Message }
            }
        }
        $RemotingRemoveFolder = {
            param($FolderName)
            $Folder = Join-Path $env:TEMP $FolderName
            if (Test-Path -LiteralPath $Folder) {
                Remove-Item -LiteralPath $Folder -Recurse -Force -ErrorAction SilentlyContinue
            }
        }

        $RemotingSessions = New-Object System.Collections.Generic.List[object]
        $RemotingCleanup = New-Object System.Collections.Generic.List[object]
        $RemotingReady = New-Object System.Collections.Generic.List[object]
        $RemotingHosts = @()
        $RemotingHostOf = @{}
        if ($RemotingRunHere) {
            $RemotingHosts += $env:COMPUTERNAME
        }
        try {
            foreach ($RemotingName in $RemotingServers) {
                # The name given, until the server's own name is known.
                $RemotingHost = $RemotingName
                try {
                    Write-VerboseLog "Connecting to $RemotingName"
                    $RemotingSession = New-PSSession -ComputerName $RemotingName @RemotingSessionParameters
                    $RemotingSessions.Add($RemotingSession)
                    $RemotingHost = "$(Invoke-Command -Session $RemotingSession -ScriptBlock $RemotingHostName)"
                    if ($RemotingHosts -contains $RemotingHost) {
                        Write-Warning "$RemotingName is $RemotingHost, which -ComputerName already names; the script runs there once."
                        continue
                    }
                    $RemotingHosts += $RemotingHost
                    $RemotingHostOf[$RemotingSession.ComputerName] = $RemotingHost
                    if ($RemotingFolder) {
                        $RemotingPath = Invoke-Command -Session $RemotingSession -ScriptBlock $RemotingNewFolder -ArgumentList $RemotingFolder
                        $RemotingCleanup.Add($RemotingSession)
                        $RemotingFiles = @(Get-ChildItem -LiteralPath (Split-Path -Parent $RemotingScript.Path) -File | ForEach-Object { $_.FullName })
                        Write-VerboseLog "Copying $($RemotingFiles.Count) file(s) to $RemotingHost ($RemotingPath)"
                        Copy-Item -LiteralPath $RemotingFiles -Destination $RemotingPath -ToSession $RemotingSession -Force -WhatIf:$false -Confirm:$false
                    }
                    $RemotingReady.Add($RemotingSession)
                }
                catch {
                    & $RemotingFail $RemotingHost $_.Exception.Message
                }
            }

            # Confirmation prompts from several servers at once would mix, so then they run one by one.
            $RemotingOneByOne = $false
            if ($RemotingReady.Count -gt 1 -and -not $RemotingForward['WhatIf'] -and $RemotingForward.ContainsKey('Confirm')) {
                $RemotingOneByOne = [bool]$RemotingForward['Confirm']
            }
            $RemotingGroups = New-Object System.Collections.Generic.List[object]
            if ($RemotingOneByOne) {
                foreach ($RemotingSession in $RemotingReady) {
                    $RemotingGroups.Add(@($RemotingSession))
                }
            }
            elseif ($RemotingReady.Count -gt 0) {
                $RemotingGroups.Add($RemotingReady.ToArray())
            }

            foreach ($RemotingGroup in $RemotingGroups) {
                Write-VerboseLog "Running $($RemotingScript.Name) on $(@($RemotingGroup | ForEach-Object { $_.ComputerName }) -join ', ')"
                $RemotingErrors = $null
                Invoke-Command -Session $RemotingGroup -ScriptBlock $RemotingRun -ArgumentList $RemotingFolder, $RemotingScript.Name, $RemotingText, $RemotingForward -ErrorAction SilentlyContinue -ErrorVariable RemotingErrors |
                    ForEach-Object {
                        if ($_ -is [string]) {
                            [System.Management.Automation.PSSerializer]::Deserialize([string]$_)
                        }
                        else {
                            $RemotingOrigin = $_.PSComputerName
                            if ($RemotingHostOf[$RemotingOrigin]) {
                                $RemotingOrigin = $RemotingHostOf[$RemotingOrigin]
                            }
                            if ($_.PSObject.Properties['RemotingWarning']) {
                                Write-Warning "${RemotingOrigin}: $($_.RemotingWarning)"
                            }
                            elseif ($_.PSObject.Properties['RemotingFailure']) {
                                & $RemotingFail $RemotingOrigin $_.RemotingFailure
                            }
                        }
                    }
                foreach ($RemotingError in $RemotingErrors) {
                    $RemotingOrigin = 'unknown server'
                    if ($RemotingError.PSObject.Properties['OriginInfo'] -and $RemotingError.OriginInfo) {
                        $RemotingOrigin = $RemotingError.OriginInfo.PSComputerName
                        if ($RemotingHostOf[$RemotingOrigin]) {
                            $RemotingOrigin = $RemotingHostOf[$RemotingOrigin]
                        }
                    }
                    & $RemotingFail $RemotingOrigin $RemotingError.Exception.Message
                }
            }
        }
        finally {
            foreach ($RemotingSession in $RemotingCleanup) {
                if ($RemotingSession.State -eq 'Opened') {
                    Invoke-Command -Session $RemotingSession -ScriptBlock $RemotingRemoveFolder -ArgumentList $RemotingFolder -ErrorAction SilentlyContinue
                }
            }
            foreach ($RemotingSession in $RemotingSessions) {
                Remove-PSSession -Session $RemotingSession -WhatIf:$false -Confirm:$false -ErrorAction SilentlyContinue
            }
        }

        if ($RemotingFailures.Count -gt 0) {
            throw "$($RemotingScript.Name) failed on $(@($RemotingFailedComputers | Sort-Object -Unique).Count) computer(s):`n - $($RemotingFailures -join "`n - ")"
        }
    }

    function Assert-Administrator {
        $Principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
        if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Run this script as administrator: it writes TLS settings under HKEY_LOCAL_MACHINE. Nothing was changed.'
        }
    }

    # With -ComputerName, the script runs on those computers instead (see Invoke-ScriptOnServer):
    # begin and process only collect pipeline input, and end sends it.
    if ($PSBoundParameters.ContainsKey('ComputerName')) {
        $RemotingInput = New-Object System.Collections.Generic.List[object]
        return
    }

    $BaselinePath = Join-Path $PSScriptRoot 'TlsBaseline.psd1'
    if (-not (Test-Path -LiteralPath $BaselinePath)) {
        throw "TlsBaseline.psd1 was not found next to this script ($BaselinePath)."
    }
    $Baseline = Import-PowerShellDataFile -LiteralPath $BaselinePath

    # The .NET registry API is used instead of the registry provider because SChannel cipher key
    # names contain '/' (for example 'RC4 128/128') and the 64-bit and 32-bit views must be explicit.
    $SchannelRoot = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
    $PolicySslPath = 'SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002'
    $LocalSslPath = 'SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002'
    # Every cipher suite the SChannel provider of this Windows version implements, enabled or not.
    $ProviderSslPath = 'SYSTEM\CurrentControlSet\Control\Cryptography\Providers\Microsoft SSL Protocol Provider\UM\00010002'
    $SuiteNamePattern = '^(TLS|SSL)_[A-Za-z0-9_]+$'
    $KnownAlgorithms = @{
        Ciphers               = @($Baseline.KnownCiphers)
        Hashes                = @($Baseline.KnownHashes)
        KeyExchangeAlgorithms = @($Baseline.KnownKeyExchanges)
    }
    $ProtectedAlgorithms = @{
        Ciphers               = @($Baseline.ProtectedCiphers)
        Hashes                = @($Baseline.ProtectedHashes)
        KeyExchangeAlgorithms = @($Baseline.ProtectedKeyExchanges)
    }
    $AlgorithmLabels = @{ Ciphers = 'cipher'; Hashes = 'hash'; KeyExchangeAlgorithms = 'key exchange' }

    $PlanActions = New-Object System.Collections.Generic.List[object]
    $ProtocolRequests = New-Object System.Collections.Generic.List[object]
    $SuiteRequests = New-Object System.Collections.Generic.List[object]
    $AlgorithmRequests = New-Object System.Collections.Generic.List[object]
    $DotNetRequests = New-Object System.Collections.Generic.List[object]
    $PolicyRemovalRequests = New-Object System.Collections.Generic.List[object]
    $SuiteCatalog = $null
    $AdministratorChecked = $false

    function Get-OsBuildNumber {
        [System.Environment]::OSVersion.Version.Build
    }

    function Open-TlsBaseKey {
        param([string]$View)

        $RegistryView = [Microsoft.Win32.RegistryView]::Registry64
        if ($View -eq '32') {
            $RegistryView = [Microsoft.Win32.RegistryView]::Registry32
        }
        [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $RegistryView)
    }

    function Read-TlsRegistryValue {
        # Returns KeyExists, Exists, Kind, Value (DWORDs as unsigned [long]) and Raw for one HKLM value.
        param([string]$View, [string]$SubKey, [string]$ValueName)

        $BaseKey = Open-TlsBaseKey -View $View
        $Key = $null
        try {
            $Key = $BaseKey.OpenSubKey($SubKey, $false)
            if ($null -eq $Key) {
                return [pscustomobject]@{ KeyExists = $false; Exists = $false; Kind = $null; Value = $null; Raw = $null }
            }
            if ($Key.GetValueNames() -notcontains $ValueName) {
                return [pscustomobject]@{ KeyExists = $true; Exists = $false; Kind = $null; Value = $null; Raw = $null }
            }
            $Kind = [string]$Key.GetValueKind($ValueName)
            $Raw = $Key.GetValue($ValueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $Value = $Raw
            if ($Raw -is [int]) {
                $Value = [long]$Raw
                if ($Value -lt 0) {
                    $Value += 4294967296
                }
            }
            return [pscustomobject]@{ KeyExists = $true; Exists = $true; Kind = $Kind; Value = $Value; Raw = $Raw }
        }
        finally {
            if ($null -ne $Key) {
                $Key.Dispose()
            }
            $BaseKey.Dispose()
        }
    }

    function Write-TlsRegistryValue {
        # Writes one HKLM value, creating the key if needed. Kind is DWord, String, MultiString or
        # Delete (removes the value).
        param([string]$View, [string]$SubKey, [string]$ValueName, [string]$Kind, $Value)

        $BaseKey = Open-TlsBaseKey -View $View
        $Key = $null
        try {
            if ($Kind -eq 'Delete') {
                $Key = $BaseKey.OpenSubKey($SubKey, $true)
                if ($null -ne $Key) {
                    $Key.DeleteValue($ValueName, $false)
                }
                return
            }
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

    function Restore-TlsRegistryValue {
        # Puts back what Read-TlsRegistryValue saw, after a later write in the same action failed.
        param($Item)

        if (-not $Item.Current.Exists) {
            Write-TlsRegistryValue -View $Item.View -SubKey $Item.SubKey -ValueName $Item.ValueName -Kind 'Delete' -Value $null
            return
        }
        $BaseKey = Open-TlsBaseKey -View $Item.View
        $Key = $null
        try {
            $Key = $BaseKey.CreateSubKey($Item.SubKey, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree)
            $Key.SetValue($Item.ValueName, $Item.Current.Raw, [Microsoft.Win32.RegistryValueKind]$Item.Current.Kind)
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

    function ConvertTo-PlanItem {
        param([string]$View, [string]$SubKey, [string]$ValueName, [string]$Kind, $Desired, [bool]$RequireKey = $false)

        [pscustomobject]@{
            Id         = "$View|$SubKey|$ValueName".ToUpperInvariant()
            View       = $View
            SubKey     = $SubKey
            ValueName  = $ValueName
            Kind       = $Kind
            Desired    = $Desired
            RequireKey = $RequireKey
            Target     = (Get-RegistryPathText -View $View -SubKey $SubKey) + "\$ValueName"
            Current    = $null
        }
    }

    function Add-PlanAction {
        # One action is confirmed and written as a unit.
        param([string]$Label, [object[]]$Items, [bool]$NeedsReboot)

        $PlanActions.Add([pscustomobject]@{ Label = $Label; Items = @($Items); NeedsReboot = $NeedsReboot })
    }

    function ConvertTo-SuiteList {
        # Turns a Functions registry value (REG_MULTI_SZ, or one comma-separated string) into names.
        param($Value)

        if ($null -eq $Value) {
            return
        }
        @($Value) | ForEach-Object { ([string]$_) -split '[,\s]+' } | Where-Object { $_ }
    }

    function Get-SuiteCatalog {
        # Suite names this machine knows, keyed without regard to case, with the Windows spelling as
        # the value: the provider's list, the enabled list, and the current Local and Policy orders.
        if ($null -ne $Script:SuiteCatalog) {
            return $Script:SuiteCatalog
        }
        $Catalog = New-Object System.Collections.Specialized.OrderedDictionary -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
        $Names = New-Object System.Collections.Generic.List[string]
        foreach ($Name in @(ConvertTo-SuiteList (Read-TlsRegistryValue -View '64' -SubKey $ProviderSslPath -ValueName 'Functions').Value)) {
            $Names.Add($Name)
        }
        if (Get-Command -Name Get-TlsCipherSuite -ErrorAction SilentlyContinue) {
            foreach ($EnabledSuite in (Get-TlsCipherSuite)) {
                $Names.Add([string]$EnabledSuite.Name)
            }
        }
        foreach ($SubKey in @($LocalSslPath, $PolicySslPath)) {
            foreach ($Name in @(ConvertTo-SuiteList (Read-TlsRegistryValue -View '64' -SubKey $SubKey -ValueName 'Functions').Value)) {
                $Names.Add($Name)
            }
        }
        foreach ($Name in $Names) {
            if ($Name -match $SuiteNamePattern -and -not $Catalog.Contains($Name)) {
                $Catalog.Add($Name, $Name)
            }
        }
        Write-VerboseLog "Cipher suites known on this machine: $($Catalog.Count)"
        $Script:SuiteCatalog = $Catalog
        $Catalog
    }

    function Get-SuiteInfo {
        # What a suite needs, from its name: protocol, certificate type and the SCHANNEL keys it uses.
        param([string]$SuiteName)

        $IsTls13 = ($SuiteName -match '^TLS_(AES|CHACHA20)_') -and ($SuiteName -notmatch '_WITH_')
        $Authentication = 'Other'
        if ($IsTls13) {
            $Authentication = 'Any'
        }
        elseif ($SuiteName -match '^TLS_(ECDHE_|DHE_)?RSA_') {
            $Authentication = 'RSA'
        }
        elseif ($SuiteName -match '^TLS_ECDHE_ECDSA_') {
            $Authentication = 'ECDSA'
        }
        $Keys = New-Object System.Collections.Generic.List[string]
        foreach ($GroupKey in @('KeyExchangeAlgorithms', 'Ciphers', 'Hashes')) {
            foreach ($Entry in @($Baseline.SuiteKeyMap[$GroupKey])) {
                if ($SuiteName -match $Entry.Pattern) {
                    if ($Entry.Key) {
                        $Keys.Add("$GroupKey\$($Entry.Key)")
                    }
                    break
                }
            }
        }
        [pscustomobject]@{
            Name           = $SuiteName
            IsTls13        = $IsTls13
            IsTls12        = (-not $IsTls13) -and ($SuiteName -match '^TLS_.+_WITH_')
            Authentication = $Authentication
            IsInsecure     = ($SuiteName -match $Baseline.InsecureSuitePattern)
            SchannelKeys   = $Keys.ToArray()
        }
    }

    function Get-ForwardSecrecySuiteList {
        # Picks the baseline suites from the suites that are enabled now (Get-TlsCipherSuite), keeping
        # their order within each group. The one exception to "only narrows": ChaCha20-Poly1305 suites
        # that this Windows version knows are added after the AES-GCM suites of their group, even when
        # they are off (Windows ships TLS_CHACHA20_POLY1305_SHA256 disabled). Nothing else is switched on.
        param([bool]$AllowCbc)

        if (-not (Get-Command -Name Get-TlsCipherSuite -ErrorAction SilentlyContinue)) {
            throw 'Get-TlsCipherSuite is not available, so the ForwardSecrecy preset cannot be built on this machine.'
        }
        $Candidates = @(foreach ($EnabledSuite in (Get-TlsCipherSuite)) { [string]$EnabledSuite.Name })
        $Tls13Suites = New-Object System.Collections.Generic.List[string]
        $AeadSuites = New-Object System.Collections.Generic.List[string]
        $CbcSuites = New-Object System.Collections.Generic.List[string]
        $SeenSuites = @{}
        foreach ($SuiteName in $Candidates) {
            if ($SeenSuites.ContainsKey($SuiteName) -or $SuiteName -match $Baseline.InsecureSuitePattern) {
                continue
            }
            $SeenSuites[$SuiteName] = $true
            if ($SuiteName -match $Baseline.Tls13SuitePattern) {
                $Tls13Suites.Add($SuiteName)
            }
            elseif ($SuiteName -match $Baseline.AeadSuitePattern) {
                $AeadSuites.Add($SuiteName)
            }
            elseif ($AllowCbc -and $SuiteName -match $Baseline.CbcSuitePattern) {
                $CbcSuites.Add($SuiteName)
            }
        }
        $Catalog = Get-SuiteCatalog
        foreach ($SuiteName in @($Catalog.Values)) {
            if ($SuiteName -notmatch '_CHACHA20_POLY1305_' -or $SeenSuites.ContainsKey($SuiteName)) {
                continue
            }
            $SeenSuites[$SuiteName] = $true
            if ($SuiteName -match $Baseline.Tls13SuitePattern) {
                $Tls13Suites.Add($SuiteName)
                Write-VerboseLog "ForwardSecrecy preset adds $SuiteName, which is known to this Windows version but not enabled."
            }
            elseif ($SuiteName -match $Baseline.AeadSuitePattern) {
                $AeadSuites.Add($SuiteName)
                Write-VerboseLog "ForwardSecrecy preset adds $SuiteName, which is known to this Windows version but not enabled."
            }
        }
        if ($AeadSuites.Count + $CbcSuites.Count -eq 0) {
            throw 'No TLS 1.2 ECDHE suite is enabled, so the ForwardSecrecy preset would leave TLS 1.2 clients without a suite. Enable one with Enable-TlsCipherSuite first.'
        }
        $SuiteList = [string[]](@($Tls13Suites) + @($AeadSuites) + @($CbcSuites))
        Write-VerboseLog "ForwardSecrecy suite order: $($SuiteList -join ', ')"
        , $SuiteList
    }

    function Resolve-AlgorithmName {
        # Trims the name and returns the SChannel key name as Windows spells it. Windows ignores any
        # other key name, so an unknown name would report a change that does nothing.
        param([string]$GroupKey, [string]$AlgorithmName)

        $Trimmed = ([string]$AlgorithmName).Trim()
        $Match = @($KnownAlgorithms[$GroupKey] | Where-Object { $_ -eq $Trimmed }) | Select-Object -First 1
        if (-not $Match) {
            throw "Unknown SChannel $($AlgorithmLabels[$GroupKey]) name '$AlgorithmName'. Valid: $($KnownAlgorithms[$GroupKey] -join ', ')."
        }
        [string]$Match
    }

    function ConvertTo-StrictBoolean {
        # Accepts a real boolean or switch, or the text true/false. Anything else is an error, because
        # PowerShell would turn any non-empty text, including 'False', into $true.
        param($Value, [string]$FieldName)

        if ($null -eq $Value) {
            return $false
        }
        if ($Value -is [bool]) {
            return $Value
        }
        if ($Value -is [switch]) {
            return $Value.IsPresent
        }
        $Text = ([string]$Value).Trim()
        if ($Text -eq 'true') {
            return $true
        }
        if ($Text -eq 'false' -or $Text -eq '') {
            return $false
        }
        throw "$FieldName must be `$true or `$false (or the text true/false); got '$Value'."
    }

    function Add-ProtocolAction {
        param([string]$ProtocolName, [string]$SideName, [string]$DesiredState)

        $CanonicalProtocol = @($Baseline.ProtocolNames | Where-Object { $_ -eq $ProtocolName.Trim() }) | Select-Object -First 1
        if (-not $CanonicalProtocol) {
            throw "Unknown protocol '$ProtocolName'. Valid: $($Baseline.ProtocolNames -join ', ')."
        }
        $CanonicalSide = @(@('Client', 'Server', 'Both') | Where-Object { $_ -eq $SideName.Trim() }) | Select-Object -First 1
        if (-not $CanonicalSide) {
            throw "Invalid Side '$SideName'. Valid: Client, Server, Both."
        }
        $Sides = @($CanonicalSide)
        if ($CanonicalSide -eq 'Both') {
            $Sides = @('Client', 'Server')
        }
        $EnabledValue = [long]1
        $DisabledByDefaultValue = [long]0
        $StateName = 'Enabled'
        if ($DesiredState -eq 'Disabled') {
            $EnabledValue = [long]0
            $DisabledByDefaultValue = [long]1
            $StateName = 'Disabled'
        }
        foreach ($SideItem in $Sides) {
            $SubKey = "$SchannelRoot\Protocols\$CanonicalProtocol\$SideItem"
            $Items = @(
                (ConvertTo-PlanItem -View '64' -SubKey $SubKey -ValueName 'Enabled' -Kind 'DWord' -Desired $EnabledValue),
                (ConvertTo-PlanItem -View '64' -SubKey $SubKey -ValueName 'DisabledByDefault' -Kind 'DWord' -Desired $DisabledByDefaultValue)
            )
            Add-PlanAction -Label "SChannel protocol $CanonicalProtocol $SideItem -> $StateName" -Items $Items -NeedsReboot $true
            $ProtocolRequests.Add([pscustomobject]@{ Protocol = [string]$CanonicalProtocol; Side = $SideItem; State = $StateName })
        }
    }

    function Add-AlgorithmAction {
        param([string]$GroupKey, [string]$AlgorithmName, [string]$DesiredState)

        $CanonicalName = Resolve-AlgorithmName -GroupKey $GroupKey -AlgorithmName $AlgorithmName
        $EnabledValue = [long]4294967295
        $StateName = 'Enabled'
        if ($DesiredState -eq 'Disabled') {
            $EnabledValue = [long]0
            $StateName = 'Disabled'
        }
        $Item = ConvertTo-PlanItem -View '64' -SubKey "$SchannelRoot\$GroupKey\$CanonicalName" -ValueName 'Enabled' -Kind 'DWord' -Desired $EnabledValue
        Add-PlanAction -Label "SChannel $($AlgorithmLabels[$GroupKey]) $CanonicalName -> $StateName" -Items @($Item) -NeedsReboot $true
        $AlgorithmRequests.Add([pscustomobject]@{ Group = $GroupKey; Name = $CanonicalName; State = $StateName })
    }

    function Add-SuiteOrderAction {
        param([string[]]$Suites, [string]$SuiteScope, [string]$PresetName = '')

        $Requested = @($Suites | ForEach-Object { if ($null -ne $_) { $_.Trim() } })
        if ($Requested.Count -eq 0 -or @($Requested | Where-Object { -not $_ }).Count -gt 0) {
            throw 'The cipher suite order must contain at least one suite and no empty names.'
        }
        $Catalog = Get-SuiteCatalog
        $SuiteList = New-Object System.Collections.Generic.List[string]
        $UnknownSuites = New-Object System.Collections.Generic.List[string]
        foreach ($Suite in $Requested) {
            if ($Suite -notmatch $SuiteNamePattern) {
                throw "Invalid cipher suite name '$Suite'. Expected a name such as TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384."
            }
            if ($Catalog.Contains($Suite)) {
                # Written the way Windows spells it, whatever casing was typed.
                $SuiteList.Add([string]$Catalog[$Suite])
            }
            else {
                $SuiteList.Add($Suite)
                $UnknownSuites.Add($Suite)
            }
        }
        $Duplicates = @($SuiteList | Group-Object | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
        if ($Duplicates.Count -gt 0) {
            throw "Duplicate cipher suite names: $($Duplicates -join ', ')."
        }
        $CanonicalScope = @(@('Local', 'Policy') | Where-Object { $_ -eq $SuiteScope.Trim() }) | Select-Object -First 1
        if (-not $CanonicalScope) {
            throw "Invalid Scope '$SuiteScope'. Valid: Local, Policy."
        }
        $Text = $SuiteList -join ','
        if ($CanonicalScope -eq 'Policy') {
            # Group Policy stores the list as one comma-separated REG_SZ.
            $Item = ConvertTo-PlanItem -View '64' -SubKey $PolicySslPath -ValueName 'Functions' -Kind 'String' -Desired $Text
        }
        else {
            $Item = ConvertTo-PlanItem -View '64' -SubKey $LocalSslPath -ValueName 'Functions' -Kind 'MultiString' -Desired ([string[]]$SuiteList.ToArray())
        }
        Add-PlanAction -Label "Cipher suite order ($CanonicalScope)" -Items @($Item) -NeedsReboot $true
        $SuiteRequests.Add([pscustomobject]@{
                Scope      = [string]$CanonicalScope
                Suites     = [string[]]$SuiteList.ToArray()
                Unknown    = [string[]]$UnknownSuites.ToArray()
                Preset     = $PresetName
                TextLength = $Text.Length
            })
    }

    function Add-PolicyRemovalAction {
        $Item = ConvertTo-PlanItem -View '64' -SubKey $PolicySslPath -ValueName 'Functions' -Kind 'Delete' -Desired $null
        Add-PlanAction -Label 'Cipher suite order (Policy) -> removed' -Items @($Item) -NeedsReboot $true
        $PolicyRemovalRequests.Add($Item)
    }

    function Add-DotNetAction {
        param([string[]]$Settings, [string]$DesiredState, [string[]]$Versions, [string[]]$Views)

        $Value = [long]1
        $StateName = 'Enabled'
        if ($DesiredState -eq 'Disabled') {
            $Value = [long]0
            $StateName = 'Disabled'
        }
        foreach ($ViewItem in $Views) {
            if (@('64', '32') -notcontains $ViewItem) {
                throw "Invalid Bitness '$ViewItem'. Valid: 64, 32."
            }
            foreach ($Version in $Versions) {
                if ($Version -notmatch '^v\d+\.\d+\.\d+$') {
                    throw "Invalid framework version '$Version'. Expected a name such as v4.0.30319."
                }
                $Items = New-Object System.Collections.Generic.List[object]
                foreach ($Setting in $Settings) {
                    $CanonicalSetting = @($Baseline.DotNetSettings | Where-Object { $_ -eq ([string]$Setting).Trim() }) | Select-Object -First 1
                    if (-not $CanonicalSetting) {
                        throw "Invalid .NET setting '$Setting'. Valid: $($Baseline.DotNetSettings -join ', ')."
                    }
                    $Items.Add((ConvertTo-PlanItem -View $ViewItem -SubKey "SOFTWARE\Microsoft\.NETFramework\$Version" -ValueName $CanonicalSetting -Kind 'DWord' -Desired $Value -RequireKey $true))
                    $DotNetRequests.Add([pscustomobject]@{ Setting = [string]$CanonicalSetting; Version = $Version; View = $ViewItem; State = $StateName })
                }
                Add-PlanAction -Label ".NET Framework $Version strong crypto ($ViewItem-bit) -> $StateName" -Items $Items.ToArray() -NeedsReboot $false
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

        $ActionType = ([string](Get-ActionField $Action 'Type')).Trim()
        $ActionName = ([string](Get-ActionField $Action 'Name')).Trim()
        $ActionState = ([string](Get-ActionField $Action 'State')).Trim()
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
                $ActionPreset = ([string](Get-ActionField $Action 'Preset')).Trim()
                if ($ActionPreset) {
                    if ($null -ne (Get-ActionField $Action 'Suites')) {
                        throw 'A CipherOrder action takes either Suites or Preset, not both.'
                    }
                    if ($ActionPreset -ne 'ForwardSecrecy') {
                        throw "Unknown cipher suite preset '$ActionPreset'. Valid: ForwardSecrecy."
                    }
                    $AllowCbc = ConvertTo-StrictBoolean -Value (Get-ActionField $Action 'IncludeCbc') -FieldName 'IncludeCbc'
                    $PresetSuites = Get-ForwardSecrecySuiteList -AllowCbc $AllowCbc
                    Add-SuiteOrderAction -Suites $PresetSuites -SuiteScope $ActionScope -PresetName 'ForwardSecrecy'
                }
                else {
                    if ($null -ne (Get-ActionField $Action 'IncludeCbc')) {
                        throw 'IncludeCbc is only valid together with Preset.'
                    }
                    Add-SuiteOrderAction -Suites ([string[]]@(Get-ActionField $Action 'Suites')) -SuiteScope $ActionScope
                }
            }
            'DotNet' {
                $Versions = [string[]]@(Get-ActionField $Action 'Frameworks')
                if ($null -eq (Get-ActionField $Action 'Frameworks')) {
                    $Versions = [string[]]@($Baseline.DotNetFrameworkVersions)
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

    function Get-ProjectedValue {
        # The value a registry entry will have after the plan: the planned value, else the current one.
        param([hashtable]$Projected, [string]$View, [string]$SubKey, [string]$ValueName)

        $Id = "$View|$SubKey|$ValueName".ToUpperInvariant()
        if (-not $Projected.ContainsKey($Id)) {
            $Projected[$Id] = (Read-TlsRegistryValue -View $View -SubKey $SubKey -ValueName $ValueName).Value
        }
        $Projected[$Id]
    }

    function Test-ProtocolUsable {
        # Projected state of one protocol side after the plan is applied.
        param([string]$ProtocolName, [string]$SideName, [hashtable]$Projected)

        $SubKey = "$SchannelRoot\Protocols\$ProtocolName\$SideName"
        $Enabled = Get-ProjectedValue -Projected $Projected -View '64' -SubKey $SubKey -ValueName 'Enabled'
        $DisabledByDefault = Get-ProjectedValue -Projected $Projected -View '64' -SubKey $SubKey -ValueName 'DisabledByDefault'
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
        (Get-OsBuildNumber) -ge $Baseline.Tls13MinimumBuild
    }

    function Get-DisabledSuiteKey {
        # The SCHANNEL cipher, hash and key exchange keys of a suite that will be disabled after the plan.
        param($SuiteInfo, [hashtable]$Projected)

        foreach ($KeyPath in $SuiteInfo.SchannelKeys) {
            $Enabled = Get-ProjectedValue -Projected $Projected -View '64' -SubKey "$SchannelRoot\$KeyPath" -ValueName 'Enabled'
            if ($Enabled -is [long] -and $Enabled -eq 0) {
                $KeyPath
            }
        }
    }
}

process {
    if ($PSBoundParameters.ContainsKey('ComputerName')) {
        if ($PSCmdlet.ParameterSetName -eq 'InputObject') {
            foreach ($Action in $InputObject) {
                $RemotingInput.Add($Action)
            }
        }
        return
    }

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
        'RemovePolicyOrder' {
            if ($RemovePolicyCipherSuiteOrder) {
                Add-PolicyRemovalAction
            }
        }
        'DotNet' {
            Add-DotNetAction -Settings $DotNetSetting -DesiredState $DotNetStrongCrypto -Versions $FrameworkVersion -Views $Bitness
        }
    }
}

end {
    if ($PSBoundParameters.ContainsKey('ComputerName')) {
        $RemotingCall = @{}
        foreach ($RemotingKey in $PSBoundParameters.Keys) {
            $RemotingCall[$RemotingKey] = $PSBoundParameters[$RemotingKey]
        }
        if ($PSCmdlet.ParameterSetName -eq 'InputObject') {
            if ($RemotingInput.Count -eq 0) {
                return
            }
            $RemotingCall['InputObject'] = $RemotingInput.ToArray()
        }
        Invoke-ScriptOnServer -RemotingInvocation $MyInvocation -RemotingBound $RemotingCall
        return
    }

    if ($PlanActions.Count -eq 0) {
        return
    }

    # Merge duplicate targets; conflicting requests for the same value are an error.
    $UniqueActions = New-Object System.Collections.Generic.List[object]
    $SeenItems = @{}
    foreach ($PlanAction in $PlanActions) {
        $KeptItems = New-Object System.Collections.Generic.List[object]
        foreach ($Item in $PlanAction.Items) {
            if ($SeenItems.ContainsKey($Item.Id)) {
                $Earlier = $SeenItems[$Item.Id]
                if ($Earlier.Kind -ne $Item.Kind -or ([string](Format-RegistryValue $Earlier.Desired)) -cne ([string](Format-RegistryValue $Item.Desired))) {
                    throw "Conflicting values requested for $($Item.Target). Nothing was changed."
                }
                continue
            }
            $SeenItems[$Item.Id] = $Item
            $KeptItems.Add($Item)
        }
        if ($KeptItems.Count -gt 0) {
            $UniqueActions.Add([pscustomobject]@{ Label = $PlanAction.Label; Items = $KeptItems.ToArray(); NeedsReboot = $PlanAction.NeedsReboot })
        }
    }

    # Read current values and build the projected state.
    $Projected = @{}
    foreach ($PlanAction in $UniqueActions) {
        foreach ($Item in $PlanAction.Items) {
            $Item.Current = Read-TlsRegistryValue -View $Item.View -SubKey $Item.SubKey -ValueName $Item.ValueName
            $Projected[$Item.Id] = $Item.Desired
        }
    }
    $OsBuild = Get-OsBuildNumber

    # Security checks. These have no override: security takes priority over convenience.
    $Violations = New-Object System.Collections.Generic.List[string]
    foreach ($Request in $ProtocolRequests) {
        if ($Request.Protocol -eq 'TLS 1.2' -and $Request.State -eq 'Disabled') {
            $Violations.Add("Disabling TLS 1.2 on the $($Request.Side) side.")
        }
        if ($Request.Protocol -eq 'TLS 1.3' -and $Request.State -eq 'Enabled' -and $OsBuild -lt $Baseline.Tls13MinimumBuild) {
            $Violations.Add("Enabling TLS 1.3 on the $($Request.Side) side of Windows build $OsBuild; TLS 1.3 needs Windows Server 2022 / Windows 11 (build $($Baseline.Tls13MinimumBuild)) or later.")
        }
        if ($Request.State -eq 'Enabled' -and $Baseline.InsecureProtocols -contains $Request.Protocol) {
            $Violations.Add("Enabling the insecure protocol $($Request.Protocol) on the $($Request.Side) side.")
        }
    }
    foreach ($Request in $AlgorithmRequests) {
        if ($Request.State -eq 'Enabled' -and $Request.Group -eq 'Ciphers' -and $Request.Name -match $Baseline.InsecureCipherPattern) {
            $Violations.Add("Enabling the insecure cipher '$($Request.Name)'.")
        }
        if ($Request.State -eq 'Disabled' -and $ProtectedAlgorithms[$Request.Group] -contains $Request.Name) {
            $Violations.Add("Disabling the $($AlgorithmLabels[$Request.Group]) '$($Request.Name)': TLS 1.2 and TLS 1.3 suites depend on it.")
        }
    }
    $DisabledDotNet = @($DotNetRequests | Where-Object { $_.State -eq 'Disabled' } | ForEach-Object { $_.Setting } | Sort-Object -Unique)
    if ($DisabledDotNet.Count -gt 0) {
        $Violations.Add("Setting the .NET Framework value(s) $($DisabledDotNet -join ', ') to Disabled lets applications fall back to SSL 3.0 and TLS 1.0.")
    }
    foreach ($SideName in @($ProtocolRequests | ForEach-Object { $_.Side } | Sort-Object -Unique)) {
        $Usable = (Test-ProtocolUsable -ProtocolName 'TLS 1.2' -SideName $SideName -Projected $Projected) -or
        (Test-ProtocolUsable -ProtocolName 'TLS 1.3' -SideName $SideName -Projected $Projected)
        if (-not $Usable) {
            $Violations.Add("No TLS 1.2 or TLS 1.3 protocol would remain enabled on the $SideName side.")
        }
    }
    $EcdhEnabled = Get-ProjectedValue -Projected $Projected -View '64' -SubKey "$SchannelRoot\KeyExchangeAlgorithms\ECDH" -ValueName 'Enabled'
    foreach ($Request in $SuiteRequests) {
        if ($Request.Unknown.Count -gt 0) {
            $Violations.Add("Cipher suites this Windows version doesn't know ($($Request.Scope)): $($Request.Unknown -join ', ').")
        }
        $SuiteInfos = @($Request.Suites | ForEach-Object { Get-SuiteInfo -SuiteName $_ })
        $Insecure = @($SuiteInfos | Where-Object { $_.IsInsecure } | ForEach-Object { $_.Name })
        if ($Insecure.Count -gt 0) {
            $Violations.Add("The $($Request.Scope) cipher suite order contains insecure suites: $($Insecure -join ', ').")
        }
        if ($Request.Scope -eq 'Policy' -and $Request.TextLength -gt $Baseline.PolicySuiteListMaxLength) {
            $Violations.Add("The Policy cipher suite order is $($Request.TextLength) characters; Windows reads at most $($Baseline.PolicySuiteListMaxLength) and would cut the list off. Use fewer suites.")
        }
        $Tls12Suites = @($SuiteInfos | Where-Object { $_.IsTls12 -and -not $_.IsInsecure -and @('RSA', 'ECDSA') -contains $_.Authentication })
        if ($Tls12Suites.Count -eq 0) {
            $Violations.Add("The $($Request.Scope) cipher suite order has no certificate-authenticated TLS 1.2 suite, so TLS 1.2 clients and servers (RDP, WinRM, .NET Framework applications) could not connect.")
        }
        elseif (@($Tls12Suites | Where-Object { $_.Authentication -eq 'RSA' }).Count -eq 0) {
            Write-Warning "The $($Request.Scope) cipher suite order has no RSA-authenticated TLS 1.2 suite. After the restart, TLS 1.2 connections to or from anything with an RSA certificate will fail: RDP, WinRM over HTTPS, IIS sites with RSA certificates, and outbound calls to most servers. Continue only if every certificate involved is ECDSA."
        }
        if ($Request.Preset -and $EcdhEnabled -is [long] -and $EcdhEnabled -eq 0) {
            $Violations.Add("The ECDH key exchange is disabled, so no suite in the $($Request.Preset) preset could be used. Enable it first: -KeyExchange ECDH -State Enabled.")
        }
    }

    # After the plan, at least one TLS 1.2 suite in the effective order must still be usable.
    if ($AlgorithmRequests.Count + $SuiteRequests.Count + $PolicyRemovalRequests.Count -gt 0) {
        $PolicyOrder = @(ConvertTo-SuiteList (Get-ProjectedValue -Projected $Projected -View '64' -SubKey $PolicySslPath -ValueName 'Functions'))
        $LocalOrder = @(ConvertTo-SuiteList (Get-ProjectedValue -Projected $Projected -View '64' -SubKey $LocalSslPath -ValueName 'Functions'))
        $EffectiveOrder = $PolicyOrder
        $EffectiveSource = 'Policy'
        if ($PolicyOrder.Count -eq 0) {
            $EffectiveOrder = $LocalOrder
            $EffectiveSource = 'Local'
        }
        if ($EffectiveOrder.Count -eq 0 -and (Get-Command -Name Get-TlsCipherSuite -ErrorAction SilentlyContinue)) {
            $EffectiveOrder = @(foreach ($EnabledSuite in (Get-TlsCipherSuite)) { [string]$EnabledSuite.Name })
            $EffectiveSource = 'enabled'
        }
        if ($PolicyOrder.Count -gt 0 -and @($SuiteRequests | Where-Object { $_.Scope -eq 'Local' }).Count -gt 0) {
            Write-Warning 'A Policy cipher suite order is set and overrides the Local order, so the Local order written now has no effect until the policy is removed (-RemovePolicyCipherSuiteOrder, or the Group Policy setting).'
        }
        if ($EffectiveOrder.Count -gt 0) {
            $UsableSuites = New-Object System.Collections.Generic.List[object]
            $BlockedText = New-Object System.Collections.Generic.List[string]
            foreach ($SuiteName in $EffectiveOrder) {
                $SuiteInfo = Get-SuiteInfo -SuiteName $SuiteName
                if (-not $SuiteInfo.IsTls12 -or $SuiteInfo.IsInsecure -or @('RSA', 'ECDSA') -notcontains $SuiteInfo.Authentication) {
                    continue
                }
                $DisabledKeys = @(Get-DisabledSuiteKey -SuiteInfo $SuiteInfo -Projected $Projected)
                if ($DisabledKeys.Count -eq 0) {
                    $UsableSuites.Add($SuiteInfo)
                }
                else {
                    $BlockedText.Add("$SuiteName (disabled: $($DisabledKeys -join ', '))")
                }
            }
            if ($UsableSuites.Count -eq 0) {
                $Reason = 'it contains no secure, certificate-authenticated TLS 1.2 suite'
                if ($BlockedText.Count -gt 0) {
                    $Reason = ($BlockedText | Select-Object -First 4) -join '; '
                }
                $Violations.Add("No TLS 1.2 cipher suite in the effective ($EffectiveSource) order would be usable: $Reason. RDP, WinRM and HTTPS would stop working after the restart.")
            }
            elseif ($SuiteRequests.Count -eq 0 -and @($UsableSuites | Where-Object { $_.Authentication -eq 'RSA' }).Count -eq 0) {
                Write-Warning "After this change no RSA-authenticated TLS 1.2 suite in the effective ($EffectiveSource) order would be usable. TLS 1.2 connections that involve an RSA certificate (RDP, WinRM over HTTPS, most web servers) will fail after the restart."
            }
        }
    }

    if ($Violations.Count -gt 0) {
        throw ("Refusing to change TLS settings; nothing was changed:`n - " + ($Violations -join "`n - "))
    }

    # Apply: one confirmation and one write per action, so related values are never half-written.
    foreach ($PlanAction in $UniqueActions) {
        $Rows = New-Object System.Collections.Generic.List[object]
        $Pending = New-Object System.Collections.Generic.List[object]
        foreach ($Item in $PlanAction.Items) {
            $PreviousText = Format-RegistryValue $Item.Current.Value
            $NewText = Format-RegistryValue $Item.Desired
            $PreviousLabel = '<not set>'
            if ($Item.Current.Exists) {
                $PreviousLabel = [string]$PreviousText
                if ($Item.ValueName -eq 'Functions') {
                    # The old order is long; it is in PreviousValue of the output.
                    $PreviousLabel = "$(@(ConvertTo-SuiteList $Item.Current.Value).Count) suites, see PreviousValue"
                }
            }
            $NewLabel = '<not set>'
            if ($Item.Kind -ne 'Delete') {
                $NewLabel = [string]$NewText
            }
            $Row = [pscustomobject]@{
                Item          = $Item
                PreviousText  = $PreviousText
                NewText       = $NewText
                PreviousLabel = $PreviousLabel
                NewLabel      = $NewLabel
                Status        = 'NoChange'
                Message       = 'Already set; nothing to do.'
            }
            if ($Item.RequireKey -and -not $Item.Current.KeyExists) {
                $Row.Status = 'Skipped'
                $Row.Message = "Skipped: this .NET Framework version is not installed ($($Item.View)-bit key not found)."
            }
            elseif ($Item.Kind -eq 'Delete') {
                $Row.Message = 'Not set; nothing to do.'
                if ($Item.Current.Exists) {
                    $Pending.Add($Row)
                }
            }
            elseif (-not ($Item.Current.Exists -and $Item.Current.Kind -eq $Item.Kind -and ([string]$PreviousText -ceq [string]$NewText))) {
                $Pending.Add($Row)
            }
            $Rows.Add($Row)
        }

        if ($Pending.Count -gt 0) {
            $Description = 'Set ' + (@($Pending | ForEach-Object { "$($_.Item.ValueName) to $($_.NewLabel) (currently $($_.PreviousLabel))" }) -join '; ')
            if ($PSCmdlet.ShouldProcess($PlanAction.Label, $Description)) {
                if (-not $AdministratorChecked) {
                    Assert-Administrator
                    $AdministratorChecked = $true
                }
                $Written = New-Object System.Collections.Generic.List[object]
                try {
                    foreach ($Row in $Pending) {
                        Write-TlsRegistryValue -View $Row.Item.View -SubKey $Row.Item.SubKey -ValueName $Row.Item.ValueName -Kind $Row.Item.Kind -Value $Row.Item.Desired
                        $Written.Add($Row)
                    }
                }
                catch {
                    $WriteError = $_
                    foreach ($Row in $Written) {
                        try {
                            Restore-TlsRegistryValue -Item $Row.Item
                        }
                        catch {
                            Write-Warning "Could not restore $($Row.Item.Target) to $($Row.PreviousLabel): $($_.Exception.Message)"
                        }
                    }
                    throw "Could not write '$($PlanAction.Label)': $($WriteError.Exception.Message) The values of this action were put back; actions reported before it stay applied."
                }
                $AfterText = 'Restart the affected applications (for example IIS) for this to take effect.'
                if ($PlanAction.NeedsReboot) {
                    $AfterText = 'Restart Windows for this to take effect.'
                }
                foreach ($Row in $Pending) {
                    $Row.Status = 'Changed'
                    $Row.Message = "Set to $($Row.NewLabel) (was $($Row.PreviousLabel)). $AfterText"
                    Write-VerboseLog "$($Row.Item.Target): $($Row.PreviousLabel) -> $($Row.NewLabel)"
                }
            }
            else {
                foreach ($Row in $Pending) {
                    $Row.Status = 'Skipped'
                    $Row.Message = 'Skipped: not confirmed.'
                    if ($WhatIfPreference) {
                        $Row.Message = "WhatIf: would set $($Row.Item.ValueName) to $($Row.NewLabel) (currently $($Row.PreviousLabel))."
                    }
                }
            }
        }

        foreach ($Row in $Rows) {
            [pscustomobject]@{
                Date           = "$(Get-Date)"
                ComputerName   = $env:COMPUTERNAME
                Action         = $PlanAction.Label
                Target         = $Row.Item.Target
                RegistryView   = $Row.Item.View
                PreviousValue  = $Row.PreviousText
                NewValue       = $Row.NewText
                Changed        = ($Row.Status -eq 'Changed')
                RebootRequired = ($Row.Status -eq 'Changed' -and $PlanAction.NeedsReboot)
                Status         = $Row.Status
                Message        = $Row.Message
            }
        }
    }
}
