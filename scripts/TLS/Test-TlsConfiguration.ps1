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
.\Test-TlsConfiguration.ps1 | Where-Object { -not $_.Compliant } | Format-Table Check, Name, Side, Expected, Actual, Detail
.EXAMPLE
(.\Test-TlsConfiguration.ps1 | Where-Object { -not $_.Compliant }).Count -eq 0
.EXAMPLE
.\Test-TlsConfiguration.ps1 -ComputerName web01, web02 -UseSSL | Where-Object { -not $_.Compliant }
#>
[CmdletBinding()]
[OutputType([pscustomobject])]
param(
    [ValidatePattern('^v\d+\.\d+\.\d+$')]
    [string[]]$FrameworkVersion = @('v4.0.30319', 'v2.0.50727'),

    [string[]]$ComputerName,

    [pscredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [System.Management.Automation.Remoting.PSSessionOption]$SessionOption
)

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

# With -ComputerName, the script runs on those computers instead (see Invoke-ScriptOnServer).
if ($PSBoundParameters.ContainsKey('ComputerName')) {
    Invoke-ScriptOnServer -RemotingInvocation $MyInvocation -RemotingBound $PSBoundParameters
    return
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
