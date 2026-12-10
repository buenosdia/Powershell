#requires -Version 5.1

<#
.SYNOPSIS
Reports the SChannel, cipher suite and .NET Framework TLS settings of the local machine.
.DESCRIPTION
Read-only. Returns one object per setting with Date, ComputerName, Category, Name, Side,
Setting, Value, EffectiveState, ForwardSecrecy, Detail, RegistryView and RegistryPath.
Categories are Protocol, Cipher, Hash, KeyExchange, CipherSuiteOrder, EffectiveCipherSuite,
DotNet and System (pending reboot, Windows build). TlsBaseline.psd1 must be in the same folder.

A Value of $null means the registry value is not set, so the operating system default
applies (EffectiveState 'OSDefault' or 'NotConfigured'). Protocol rows show the combined
state of Enabled and DisabledByDefault for that protocol side. Cipher, hash and key
exchange rows are only returned for keys that exist under SCHANNEL.

CipherSuiteOrder: Windows itself keeps a list in the Local row, so 'Active' there doesn't
mean an administrator set it; it means that list is the one in use. The Local row is
'OverriddenByPolicy' when the Policy row is 'Configured'.

EffectiveCipherSuite rows (Value = position in the active order) need the
Get-TlsCipherSuite cmdlet (Windows 10 / Server 2016 and later). EffectiveState is 'Enabled',
or 'Unusable' when the suite is listed but its protocol, cipher, hash or key exchange is
disabled; Detail says which. ForwardSecrecy is $true for TLS 1.3 and ECDHE/DHE suites,
$false for other suites (such as TLS_RSA_*), and $null on rows that aren't suites.
Settings changed since the last restart may not be in effect yet.
.PARAMETER Category
Limits the output to these categories. Default: all.
.PARAMETER Protocol
Protocols to report. Default: all known SSL, TLS and DTLS versions.
.PARAMETER FrameworkVersion
Registry versions of the .NET Framework to report (default v4.0.30319 and v2.0.50727).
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
.\Get-TlsConfiguration.ps1 | Format-Table Category, Name, Side, Setting, Value, EffectiveState
.EXAMPLE
.\Get-TlsConfiguration.ps1 -Category Protocol, DotNet | Where-Object EffectiveState -ne 'OSDefault'
.EXAMPLE
.\Get-TlsConfiguration.ps1 -Category EffectiveCipherSuite | Where-Object ForwardSecrecy -eq $false
.EXAMPLE
.\Get-TlsConfiguration.ps1 | ConvertTo-Json -Depth 3 | Set-Content .\tls.json
.EXAMPLE
.\Get-TlsConfiguration.ps1 -ComputerName web01, web02 -UseSSL
#>
[CmdletBinding()]
[OutputType([pscustomobject])]
param(
    [ValidateSet('Protocol', 'Cipher', 'Hash', 'KeyExchange', 'CipherSuiteOrder', 'EffectiveCipherSuite', 'DotNet', 'System')]
    [string[]]$Category = @('Protocol', 'Cipher', 'Hash', 'KeyExchange', 'CipherSuiteOrder', 'EffectiveCipherSuite', 'DotNet', 'System'),

    [ValidateSet('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3', 'DTLS 1.0', 'DTLS 1.2')]
    [string[]]$Protocol = @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3', 'DTLS 1.0', 'DTLS 1.2'),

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
$OsBuild = [System.Environment]::OSVersion.Version.Build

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

function ConvertTo-SettingObject {
    param($CategoryName, $SettingName, $SideName, $Setting, $Value, $EffectiveState, $View, $Path, $ForwardSecrecy = $null, [string]$Detail = '')

    [pscustomobject]@{
        Date           = "$(Get-Date)"
        ComputerName   = $env:COMPUTERNAME
        Category       = $CategoryName
        Name           = $SettingName
        Side           = $SideName
        Setting        = $Setting
        Value          = $Value
        EffectiveState = $EffectiveState
        ForwardSecrecy = $ForwardSecrecy
        Detail         = $Detail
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

function Get-ProtocolSideState {
    # Combined state of Enabled and DisabledByDefault for one protocol side.
    param($BaseKey, [string]$ProtocolName, [string]$SideName)

    $SubKey = "$SchannelRoot\Protocols\$ProtocolName\$SideName"
    $Enabled = Read-RegistryValue -BaseKey $BaseKey -SubKey $SubKey -ValueName 'Enabled'
    $DisabledByDefault = Read-RegistryValue -BaseKey $BaseKey -SubKey $SubKey -ValueName 'DisabledByDefault'

    $State = Get-EnabledState -Value $Enabled.Value
    if ($State -ne 'Disabled' -and $State -ne 'Invalid' -and $DisabledByDefault.Value -is [long] -and $DisabledByDefault.Value -ne 0) {
        $State = 'DisabledByDefault'
    }
    elseif ($State -eq 'OSDefault' -and $DisabledByDefault.Value -is [long]) {
        $State = 'EnabledByDefault'
    }
    [pscustomobject]@{
        SubKey            = $SubKey
        Enabled           = $Enabled.Value
        DisabledByDefault = $DisabledByDefault.Value
        State             = $State
    }
}

function Get-SuiteBlocker {
    # Reasons why a listed suite can't be negotiated: a disabled protocol, or a disabled SCHANNEL
    # cipher, hash or key exchange key that the suite name maps to in the baseline.
    param($BaseKey, [string]$SuiteName)

    $IsTls13 = ($SuiteName -match '^TLS_(AES|CHACHA20)_') -and ($SuiteName -notmatch '_WITH_')
    if ($IsTls13 -and $OsBuild -lt $Baseline.Tls13MinimumBuild) {
        "Windows build $OsBuild doesn't support TLS 1.3"
    }
    $ProtocolName = 'TLS 1.2'
    if ($IsTls13) {
        $ProtocolName = 'TLS 1.3'
    }
    $OffSides = @(foreach ($SideName in @('Client', 'Server')) {
            $SideState = (Get-ProtocolSideState -BaseKey $BaseKey -ProtocolName $ProtocolName -SideName $SideName).State
            if ($SideState -eq 'Disabled' -or $SideState -eq 'DisabledByDefault') {
                $SideName
            }
        })
    if ($OffSides.Count -eq 2 -and ($IsTls13 -or $SuiteName -match '^TLS_.+_WITH_')) {
        "$ProtocolName is disabled"
    }
    foreach ($GroupKey in @('KeyExchangeAlgorithms', 'Ciphers', 'Hashes')) {
        foreach ($Entry in @($Baseline.SuiteKeyMap[$GroupKey])) {
            if ($SuiteName -match $Entry.Pattern) {
                if ($Entry.Key) {
                    $Enabled = (Read-RegistryValue -BaseKey $BaseKey -SubKey "$SchannelRoot\$GroupKey\$($Entry.Key)" -ValueName 'Enabled').Value
                    if ($Enabled -is [long] -and $Enabled -eq 0) {
                        "SCHANNEL\$GroupKey\$($Entry.Key) is disabled"
                    }
                }
                break
            }
        }
    }
}

$Hklm64 = Open-HklmView -View '64'
try {
    if ($Category -contains 'Protocol') {
        foreach ($ProtocolName in $Protocol) {
            foreach ($SideName in @('Client', 'Server')) {
                $SideState = Get-ProtocolSideState -BaseKey $Hklm64 -ProtocolName $ProtocolName -SideName $SideName
                $Path = Get-RegistryPathText -View '64' -SubKey $SideState.SubKey
                ConvertTo-SettingObject 'Protocol' $ProtocolName $SideName 'Enabled' $SideState.Enabled $SideState.State '64' $Path
                ConvertTo-SettingObject 'Protocol' $ProtocolName $SideName 'DisabledByDefault' $SideState.DisabledByDefault $SideState.State '64' $Path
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
        foreach ($OrderScope in @('Policy', 'Local')) {
            $SubKey = $LocalSslPath
            if ($OrderScope -eq 'Policy') {
                $SubKey = $PolicySslPath
            }
            $Functions = (Read-RegistryValue -BaseKey $Hklm64 -SubKey $SubKey -ValueName 'Functions').Value
            $Suites = $null
            if ($Functions -is [string[]]) {
                $Suites = [string[]]@($Functions | Where-Object { $_ })
            }
            elseif ($Functions -is [string] -and $Functions) {
                $Suites = [string[]]@($Functions -split '[,\s]+' | Where-Object { $_ })
            }

            $State = 'NotConfigured'
            $Detail = ''
            if ($null -ne $Suites -and $Suites.Count -gt 0) {
                if ($OrderScope -eq 'Policy') {
                    $State = 'Configured'
                    $PolicyConfigured = $true
                    $Detail = 'Set by Group Policy or by Set-TlsConfiguration.ps1 -Scope Policy; overrides the Local order.'
                }
                elseif ($PolicyConfigured) {
                    $State = 'OverriddenByPolicy'
                    $Detail = 'Not in use: the Policy order overrides it.'
                }
                else {
                    $State = 'Active'
                    $Detail = 'The order in use. Windows keeps this list itself, so it may be the Windows default.'
                }
            }
            ConvertTo-SettingObject 'CipherSuiteOrder' $OrderScope $null 'Functions' $Suites $State '64' (Get-RegistryPathText -View '64' -SubKey $SubKey) $null $Detail
        }
    }

    if ($Category -contains 'EffectiveCipherSuite') {
        if (Get-Command -Name Get-TlsCipherSuite -ErrorAction SilentlyContinue) {
            $Position = 0
            # Get-TlsCipherSuite returns a single list object; foreach enumerates it.
            foreach ($Suite in (Get-TlsCipherSuite)) {
                $Position++
                $SuiteName = [string]$Suite.Name
                $Blockers = @(Get-SuiteBlocker -BaseKey $Hklm64 -SuiteName $SuiteName)
                $State = 'Enabled'
                if ($Blockers.Count -gt 0) {
                    $State = 'Unusable'
                }
                ConvertTo-SettingObject 'EffectiveCipherSuite' $SuiteName $null 'Order' $Position $State $null $null ($SuiteName -match $Baseline.ForwardSecrecyPattern) ($Blockers -join '; ')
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
        ConvertTo-SettingObject 'System' 'PendingReboot' $null 'PendingReboot' $PendingReboot $RebootState $null $null $null 'From Windows servicing; a TLS change made since the last restart is not detected here.'

        $Tls13State = 'Tls13NotSupported'
        if ($OsBuild -ge $Baseline.Tls13MinimumBuild) {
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
                foreach ($ValueName in @($Baseline.DotNetSettings)) {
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
Write-VerboseLog 'TLS configuration read.'
