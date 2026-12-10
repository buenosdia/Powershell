#requires -Version 5.1

<#
.SYNOPSIS
Removes installed Windows Server roles or features.
.DESCRIPTION
Removes the named Windows Server roles, role services or features (Name column of
Get-WindowsFeature, not the display name). Role services and features that depend on them
are removed too. The feature files stay on disk, so they can be reinstalled. Features that
are not installed, or whose removal already waits for a restart, are reported and left alone.

Before anything is removed, the script asks Windows what the removal would take with it
(Uninstall-WindowsFeature -WhatIf, run without a console so its "What if:" lines don't
appear). The confirmation text lists the result.

Protected features are never removed, whether named directly or pulled in as a dependent:
PowerShellRoot, PowerShell, WoW64-Support, NET-Framework-45-Core, NET-Framework-45-Features,
AD-Domain-Services, AD-Certificate, ADCS-Cert-Authority, Hyper-V, Failover-Clustering,
FileAndStorage-Services, Storage-Services, Windows-Defender, Windows-Defender-Features,
Server-Gui-*, and DNS on a domain controller. There is no override: if such a removal is
intended, use Uninstall-WindowsFeature directly.

Windows Server only (uses the ServerManager module); on Windows client use
Disable-WindowsOptionalFeature instead. Needs an elevated session, also for -WhatIf: the
ServerManager cmdlets can't read the feature list without it. Asks for
confirmation unless -Confirm:$false is given. Never restarts the server: RebootRequired says
when a restart is needed.

Returns one row per requested feature, plus any dependent feature removed with it, with
Changed, RebootRequired and Message. -WhatIf returns the same rows with Changed = False.
.PARAMETER FeatureName
One or more feature names, e.g. Web-Server. A single comma-separated string is also accepted
(useful with powershell.exe -File).
.PARAMETER IncludeManagementTools
Also remove the management tools that were installed with the features.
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
.\Uninstall-WindowsServerFeature.ps1 -FeatureName Web-Server -WhatIf
.EXAMPLE
.\Uninstall-WindowsServerFeature.ps1 -FeatureName Telnet-Client, SNMP-Service -Confirm:$false
.EXAMPLE
.\Uninstall-WindowsServerFeature.ps1 -FeatureName Web-Ftp-Server -ComputerName web01, web02 -UseSSL -WhatIf
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
[OutputType([pscustomobject])]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^\s*[A-Za-z0-9-]{1,128}(\s*,\s*[A-Za-z0-9-]{1,128})*\s*$')]
    [string[]]$FeatureName,

    [switch]$IncludeManagementTools,

    [string[]]$ComputerName,

    [pscredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [System.Management.Automation.Remoting.PSSessionOption]$SessionOption
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$ThisComputer = $env:COMPUTERNAME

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

function Assert-Administrator {
    $Principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script as administrator, also with -WhatIf: the ServerManager cmdlets need it even to read the features.'
    }
}

function ConvertTo-FeatureRecord {
    param([object]$Feature, [string]$Result, [bool]$Changed, [bool]$RebootRequired, [string]$Message)
    [pscustomobject]@{
        Date           = "$(Get-Date)"
        ComputerName   = $ThisComputer
        Name           = $Feature.Name
        DisplayName    = $Feature.DisplayName
        Result         = $Result
        Changed        = $Changed
        RebootRequired = $RebootRequired
        Message        = $Message
    }
}

# Features whose removal takes away the server's management stack, identity, storage, clustering,
# virtualization or antimalware. DNS is added on a domain controller.
$ProtectedNames = @(
    'PowerShellRoot', 'PowerShell', 'WoW64-Support', 'NET-Framework-45-Core', 'NET-Framework-45-Features',
    'AD-Domain-Services', 'AD-Certificate', 'ADCS-Cert-Authority', 'Hyper-V', 'Failover-Clustering',
    'FileAndStorage-Services', 'Storage-Services', 'Windows-Defender', 'Windows-Defender-Features'
)
$ProtectedPatterns = @('Server-Gui-*')

function Test-ProtectedFeature {
    param([string]$Name, [bool]$IsDomainController)
    if ($ProtectedNames -contains $Name) {
        return $true
    }
    if ($IsDomainController -and $Name -eq 'DNS') {
        return $true
    }
    foreach ($Pattern in $ProtectedPatterns) {
        if ($Name -like $Pattern) {
            return $true
        }
    }
    return $false
}

function Get-RemovalPreviewName {
    # Names of the features Windows would remove, from its own -WhatIf pass, which changes nothing.
    # In PowerShell 7 the ServerManager module runs in a Windows PowerShell compatibility session and
    # the list comes back as text without names, so there the names are read inside that session.
    param([string[]]$Name, [bool]$WithManagementTools)
    $ReadNames = {
        param([string[]]$Name, [bool]$WithManagementTools)
        # A pipeline without a host, so the preview's "What if:" lines are dropped instead of shown.
        $Shell = [powershell]::Create()
        try {
            $null = $Shell.AddCommand('Uninstall-WindowsFeature').AddParameter('Name', $Name).AddParameter('IncludeManagementTools', $WithManagementTools).AddParameter('WhatIf', $true)
            $Preview = $Shell.Invoke()
            if ($Shell.Streams.Error.Count -gt 0) {
                throw $Shell.Streams.Error[0].Exception
            }
            $Preview | ForEach-Object { $_.FeatureResult } | Where-Object { $_ -and $_.Name } | ForEach-Object { [string]$_.Name }
        }
        finally {
            $Shell.Dispose()
        }
    }
    $CompatSession = Get-PSSession -Name WinPSCompatSession -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($CompatSession) {
        return @(Invoke-Command -Session $CompatSession -ScriptBlock $ReadNames -ArgumentList (, $Name), $WithManagementTools)
    }
    return @(& $ReadNames -Name $Name -WithManagementTools $WithManagementTools)
}

# Elevation first: loading ServerManager and Get-WindowsFeature fail with a bare "Access denied" without it.
Assert-Administrator

# Load modules up front with -WhatIf/-Confirm off: auto-loading them later prints their alias
# setup as "What if" lines (or confirmation prompts).
& {
    $WhatIfPreference = $false
    $ConfirmPreference = 'None'
    Import-Module CimCmdlets -Verbose:$false
    # PowerShell 7 loads ServerManager through a Windows PowerShell compatibility session and warns about it.
    Import-Module ServerManager -Verbose:$false -ErrorAction SilentlyContinue -WarningAction SilentlyContinue
}

# ProductType: 1 = client, 2 = domain controller, 3 = member or standalone server.
$ProductType = (Get-CimInstance -ClassName Win32_OperatingSystem -Verbose:$false).ProductType
if ($ProductType -eq 1) {
    throw "This script is for Windows Server only (ServerManager module). On Windows client use Disable-WindowsOptionalFeature."
}
$IsDomainController = $ProductType -eq 2
$RefusalHint = 'Nothing was removed. If this removal is intended, use Uninstall-WindowsFeature directly.'

$Names = @($FeatureName -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
$Blocked = @($Names | Where-Object { Test-ProtectedFeature -Name $_ -IsDomainController $IsDomainController })
if ($Blocked) {
    throw "Refusing to remove protected feature(s): $($Blocked -join ', '). $RefusalHint"
}
if (-not (Get-Command -Name Uninstall-WindowsFeature -ErrorAction SilentlyContinue)) {
    throw "Uninstall-WindowsFeature is not available on $ThisComputer (ServerManager module missing). This script is for Windows Server."
}

$AllFeatures = @(Get-WindowsFeature -Verbose:$false)
$Features = @($AllFeatures | Where-Object { $Names -contains $_.Name })
$Unknown = @($Names | Where-Object { $Features.Name -notcontains $_ })
if ($Unknown) {
    throw "Unknown feature(s): $($Unknown -join ', '). Use the Name column of Get-WindowsFeature, not the display name."
}

$ToRemove = New-Object System.Collections.Generic.List[object]
foreach ($Feature in $Features) {
    $State = [string]$Feature.InstallState
    if ($State -eq 'UninstallPending') {
        ConvertTo-FeatureRecord -Feature $Feature -Result 'RemovedPendingRestart' -RebootRequired $true -Message 'Already removed; a restart is needed to finish.'
    }
    elseif ($Feature.Installed) {
        $ToRemove.Add($Feature)
    }
    else {
        ConvertTo-FeatureRecord -Feature $Feature -Result 'NotInstalled' -Message 'Not installed.'
    }
}
if ($ToRemove.Count -eq 0) {
    return
}
$RemoveNames = @($ToRemove | ForEach-Object { $_.Name })

# What goes with the removal, from two sources. First the feature tree: installed sub-features and
# features that depend on the removal set, transitively.
$RemovalSet = @{}
foreach ($RemoveName in $RemoveNames) {
    $RemovalSet[$RemoveName] = $true
}
$Installed = @($AllFeatures | Where-Object { $_.Installed -and [string]$_.InstallState -ne 'UninstallPending' })
do {
    $Added = $false
    foreach ($Candidate in $Installed) {
        if ($RemovalSet.ContainsKey($Candidate.Name)) {
            continue
        }
        $Links = @($Candidate.DependsOn) + @($Candidate.Parent) | Where-Object { $_ }
        if (@($Links | Where-Object { $RemovalSet.ContainsKey($_) }).Count) {
            $RemovalSet[$Candidate.Name] = $true
            $Added = $true
        }
    }
}
while ($Added)

# Then Windows itself: its -WhatIf pass returns the features it would remove and changes nothing.
$PreviewOk = $false
try {
    foreach ($PreviewName in @(Get-RemovalPreviewName -Name $RemoveNames -WithManagementTools ([bool]$IncludeManagementTools))) {
        $RemovalSet[$PreviewName] = $true
        $PreviewOk = $true
    }
}
catch {
    Write-Warning "Could not get the list of affected features from Uninstall-WindowsFeature -WhatIf: $($_.Exception.Message)"
}
if (-not $PreviewOk) {
    Write-Warning 'Windows did not list the features this removal affects; the dependent features below come from the feature tree and may be incomplete.'
}

$Dependents = @($RemovalSet.Keys | Where-Object { $RemoveNames -notcontains $_ } | Sort-Object)
$BlockedDependents = @($Dependents | Where-Object { Test-ProtectedFeature -Name $_ -IsDomainController $IsDomainController })
if ($BlockedDependents) {
    throw "Removing $($RemoveNames -join ', ') would also remove protected feature(s): $($BlockedDependents -join ', '). $RefusalHint"
}
$DependentFeatures = @($AllFeatures | Where-Object { $Dependents -contains $_.Name })

$Action = 'Remove Windows feature(s)'
if ($IncludeManagementTools) {
    $Action += ' and their management tools'
}
if ($Dependents) {
    $Action += "; this also removes: $($Dependents -join ', ')"
}
if (-not $PreviewOk) {
    $Action += '; other dependent role services or features may be removed too'
}
if (-not $PSCmdlet.ShouldProcess("$($RemoveNames -join ', ') on $ThisComputer", $Action)) {
    $Skipped = 'Skipped: not confirmed.'
    $SkippedDependent = 'Skipped: not confirmed.'
    if ($WhatIfPreference) {
        $Skipped = 'WhatIf: would remove the feature'
        if ($IncludeManagementTools) {
            $Skipped += ' and its management tools'
        }
        $Skipped += '.'
        $SkippedDependent = "WhatIf: would remove the feature, because it depends on $($RemoveNames -join ', ')."
    }
    foreach ($Feature in $ToRemove) {
        ConvertTo-FeatureRecord -Feature $Feature -Result 'Installed' -Message $Skipped
    }
    foreach ($Feature in $DependentFeatures) {
        ConvertTo-FeatureRecord -Feature $Feature -Result 'Installed' -Message $SkippedDependent
    }
    return
}

Write-VerboseLog "Removing $($RemoveNames -join ', ')."
try {
    $OperationResult = Uninstall-WindowsFeature -Name $RemoveNames -IncludeManagementTools:$IncludeManagementTools
}
catch {
    throw "Uninstall-WindowsFeature failed: $($_.Exception.Message) (see $env:SystemRoot\Logs\DISM\dism.log and the Setup event log)"
}
if (-not $OperationResult.Success) {
    throw "Uninstall-WindowsFeature failed (exit code $($OperationResult.ExitCode)). See $env:SystemRoot\Logs\DISM\dism.log and the Setup event log."
}

$RestartNeeded = [string]$OperationResult.RestartNeeded
$RebootRequired = $RestartNeeded -ne 'No'
$RestartText = ''
if ($RestartNeeded -eq 'Yes') {
    $RestartText = ' A restart is needed to finish.'
    Write-Warning "A restart is needed to finish removing $($RemoveNames -join ', ')."
}
elseif ($RebootRequired) {
    $RestartText = ' Windows reports that a restart may be needed to finish.'
    Write-Warning 'Windows reports that a restart may be needed to finish the removal.'
}

# What was removed is read from the feature states before and after, not from the result object:
# in PowerShell 7 its FeatureResult list arrives as text without names (see Get-RemovalPreviewName).
# This also shows every dependent feature that went with the removal.
$InstalledStates = @('Installed', 'InstallPending')
$StateBefore = @{}
foreach ($Feature in $AllFeatures) {
    $StateBefore[$Feature.Name] = [string]$Feature.InstallState
}
$Confirmed = @(Get-WindowsFeature -Verbose:$false | Where-Object {
        $InstalledStates -contains $StateBefore[$_.Name] -and $InstalledStates -notcontains [string]$_.InstallState
    })
$ConfirmedNames = @($Confirmed | ForEach-Object { $_.Name })
foreach ($Item in $Confirmed) {
    ConvertTo-FeatureRecord -Feature $Item -Result 'Removed' -Changed $true -RebootRequired $RebootRequired -Message "Removed.$RestartText"
}

# A requested feature that is still installed is reported as it is, never as Removed.
$Unconfirmed = @($ToRemove | Where-Object { $ConfirmedNames -notcontains $_.Name })
$NotDone = @()
if ($Unconfirmed) {
    foreach ($Feature in @(Get-WindowsFeature -Name @($Unconfirmed | ForEach-Object { $_.Name }) -Verbose:$false)) {
        $State = [string]$Feature.InstallState
        $NotDone += "$($Feature.Name) ($State)"
        ConvertTo-FeatureRecord -Feature $Feature -Result 'Installed' -RebootRequired $RebootRequired -Message "Not removed: Windows reported success but the feature's state is $State."
    }
}
if ($NotDone) {
    throw "Uninstall-WindowsFeature reported success, but these features are still installed: $($NotDone -join ', '). See $env:SystemRoot\Logs\DISM\dism.log."
}
