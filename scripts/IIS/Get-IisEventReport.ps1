#requires -Version 5.1

<#
.SYNOPSIS
Returns IIS-related events (ASP.NET, WAS, Schannel, HTTP.sys, W3SVC) from the local event logs.
.DESCRIPTION
Queries the Application and System logs for events from IIS-related providers in a time window
and returns one object per event, newest first within each source. Providers that are not
registered on the computer are skipped; a source with none at all is skipped with a warning.
Run as administrator to read all events.
.PARAMETER Source
Event sources to query. Default: all of them.
AspNet   = ASP.NET, .NET Runtime and the ASP.NET Core Module (Application log).
WAS      = Windows Process Activation Service (System log).
Schannel = TLS/SSL (System log).
HttpSys  = HTTP.sys (System log).
IIS      = W3SVC, iisreset and the Application Host Helper Service (System log), plus worker
           process events and w3wp.exe crashes (Application log).
.PARAMETER StartTime
Start of the time window. Default: 24 hours ago.
.PARAMETER EndTime
End of the time window. Default: now.
.PARAMETER MaxEvents
Most events returned per source.
.PARAMETER Level
Event levels to include. Default: Critical, Error, Warning.
.PARAMETER MessageLength
Messages longer than this many characters are truncated and end with '...'.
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
.\Get-IisEventReport.ps1 | Format-Table TimeCreated, Source, EventId, LevelName, Message -Wrap
.EXAMPLE
.\Get-IisEventReport.ps1 -Source WAS, Schannel -StartTime (Get-Date).AddDays(-7) -Level Error
.EXAMPLE
.\Get-IisEventReport.ps1 -StartTime '2026-01-01 08:00' -EndTime '2026-01-01 12:00' | Export-Csv .\iis-events.csv -NoTypeInformation
.EXAMPLE
.\Get-IisEventReport.ps1 -Level Error -ComputerName web01, web02 -UseSSL
#>
[CmdletBinding()]
[OutputType([pscustomobject])]
param(
    [ValidateSet('AspNet', 'WAS', 'Schannel', 'HttpSys', 'IIS')]
    [string[]]$Source = @('AspNet', 'WAS', 'Schannel', 'HttpSys', 'IIS'),

    [datetime]$StartTime = (Get-Date).AddDays(-1),

    [datetime]$EndTime = (Get-Date),

    [ValidateRange(1, 100000)]
    [int]$MaxEvents = 200,

    [ValidateSet('Critical', 'Error', 'Warning', 'Information', 'Verbose')]
    [string[]]$Level = @('Critical', 'Error', 'Warning'),

    [ValidateRange(1, 1000000)]
    [int]$MessageLength = 2000,

    [string[]]$ComputerName,

    [pscredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [System.Management.Automation.Remoting.PSSessionOption]$SessionOption
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

function Write-VerboseLog {
    param([string]$Message)
    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
}

function Invoke-ScriptOnServer {
    # Runs this script on the -ComputerName servers over PowerShell remoting and returns their rows.
    # Every variable starts with Remoting so it cannot clash with the script's own (dynamic scoping).
    param(
        [System.Management.Automation.InvocationInfo]$RemotingInvocation,
        [System.Collections.IDictionary]$RemotingBound
    )

    $RemotingScript = $RemotingInvocation.MyCommand
    $RemotingFailures = New-Object System.Collections.Generic.List[string]
    $RemotingFailedComputers = New-Object System.Collections.Generic.List[string]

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
    if ($WhatIfPreference -and $RemotingScript.Parameters.ContainsKey('WhatIf')) {
        $RemotingForward['WhatIf'] = $true
    }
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

    $RemotingThrottle = 64
    $RemotingSessionParameters = @{}
    foreach ($RemotingKey in 'Credential', 'UseSSL', 'ConfigurationName', 'SessionOption') {
        if ($RemotingBound.ContainsKey($RemotingKey)) {
            $RemotingSessionParameters[$RemotingKey] = $RemotingBound[$RemotingKey]
        }
    }
    if (-not $RemotingSessionParameters.ContainsKey('SessionOption')) {
        $RemotingSessionParameters['SessionOption'] = New-PSSessionOption -OperationTimeout 0
    }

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
        $RemotingOpened = @()
        $RemotingOpenErrors = @()
        $RemotingNameOf = @{}
        if ($RemotingServers.Count -gt 0) {
            Write-VerboseLog "Connecting to $($RemotingServers -join ', ')"
            try {
                $RemotingOpened = @(New-PSSession -ComputerName $RemotingServers.ToArray() -ThrottleLimit $RemotingThrottle @RemotingSessionParameters -ErrorAction SilentlyContinue -ErrorVariable RemotingOpenErrors)
            }
            catch {
                $RemotingOpenErrors = @($_)
            }
            foreach ($RemotingSession in $RemotingOpened) {
                $RemotingSessions.Add($RemotingSession)
            }
        }
        if ($RemotingOpened.Count -gt 0) {
            Invoke-Command -Session $RemotingOpened -ScriptBlock $RemotingHostName -ThrottleLimit $RemotingThrottle -ErrorAction SilentlyContinue |
                ForEach-Object { $RemotingNameOf[$_.PSComputerName] = "$_" }
        }
        foreach ($RemotingName in $RemotingServers) {
            $RemotingHost = $RemotingName
            try {
                $RemotingSession = $RemotingOpened | Where-Object { $_.ComputerName -eq $RemotingName } | Select-Object -First 1
                if (-not $RemotingSession) {
                    $RemotingReason = "Could not connect to $RemotingName."
                    foreach ($RemotingError in @($RemotingOpenErrors)) {
                        $RemotingTarget = $RemotingError.TargetObject
                        if ($RemotingTarget -and $RemotingTarget.PSObject.Properties['ConnectionInfo']) {
                            $RemotingTarget = $RemotingTarget.ConnectionInfo.ComputerName
                        }
                        if ("$RemotingTarget" -eq $RemotingName -or @($RemotingOpenErrors).Count -eq 1) {
                            $RemotingReason = $RemotingError.Exception.Message
                            break
                        }
                    }
                    throw $RemotingReason
                }
                if (-not $RemotingNameOf[$RemotingName]) {
                    throw "$RemotingName did not return its computer name."
                }
                $RemotingHost = $RemotingNameOf[$RemotingName]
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
            Invoke-Command -Session $RemotingGroup -ScriptBlock $RemotingRun -ArgumentList $RemotingFolder, $RemotingScript.Name, $RemotingText, $RemotingForward -ThrottleLimit $RemotingThrottle -ErrorAction SilentlyContinue -ErrorVariable RemotingErrors |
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

if ($StartTime -ge $EndTime) {
    throw "StartTime ($StartTime) must be earlier than EndTime ($EndTime)."
}

# Information events are logged as level 4 or 0 (LogAlways).
$LevelMap = @{ Critical = @(1); Error = @(2); Warning = @(3); Information = @(0, 4); Verbose = @(5) }
$LevelValues = @($Level | ForEach-Object { $LevelMap[$_] } | Sort-Object -Unique)

# Each source is one or more queries: a log, the providers to look for in it (wildcards are
# resolved below) and, optionally, a value that one of the event's data fields must equal.
$SourceMap = @{
    AspNet   = @(
        @{ LogName = 'Application'; Providers = @('ASP.NET*', '.NET Runtime', 'IIS AspNetCore Module*'); Data = $null }
    )
    WAS      = @(
        @{ LogName = 'System'; Providers = @('Microsoft-Windows-WAS'); Data = $null }
    )
    Schannel = @(
        @{ LogName = 'System'; Providers = @('Schannel'); Data = $null }
    )
    HttpSys  = @(
        @{ LogName = 'System'; Providers = @('Microsoft-Windows-HttpEvent', 'Microsoft-Windows-HttpService'); Data = $null }
    )
    IIS      = @(
        @{ LogName = 'System'; Providers = @('Microsoft-Windows-IIS-W3SVC', 'Microsoft-Windows-IIS-IISReset', 'Microsoft-Windows-IIS-APPHOSTSVC'); Data = $null }
        @{ LogName = 'Application'; Providers = @('Microsoft-Windows-IIS-W3SVC-WP'); Data = $null }
        # Worker process crashes: Application Error events whose application name is w3wp.exe.
        @{ LogName = 'Application'; Providers = @('Application Error'); Data = 'w3wp.exe' }
    )
}

$ReportDate = "$(Get-Date)"

foreach ($SourceName in ($Source | Select-Object -Unique)) {
    $Records = New-Object System.Collections.Generic.List[object]
    $ProviderCount = 0

    foreach ($Query in $SourceMap[$SourceName]) {
        # FilterHashtable does not accept wildcards in ProviderName, and naming an unregistered
        # provider fails the whole query, so resolve candidates against registered providers first.
        $Providers = New-Object System.Collections.Generic.List[string]
        foreach ($Candidate in $Query.Providers) {
            $Found = @(Get-WinEvent -ListProvider $Candidate -ErrorAction SilentlyContinue -Verbose:$false)
            if ($Found.Count -eq 0) { Write-VerboseLog "Provider '$Candidate' is not registered; skipped." }
            foreach ($Provider in $Found) {
                if ($Provider.Name -and -not $Providers.Contains($Provider.Name)) { $Providers.Add($Provider.Name) }
            }
        }
        if ($Providers.Count -eq 0) { continue }
        $ProviderCount += $Providers.Count

        $Filter = @{
            LogName      = $Query.LogName
            ProviderName = $Providers.ToArray()
            StartTime    = $StartTime
            EndTime      = $EndTime
            Level        = $LevelValues
        }
        if ($Query.Data) { $Filter.Data = $Query.Data }

        try {
            foreach ($Record in @(Get-WinEvent -FilterHashtable $Filter -MaxEvents $MaxEvents -ErrorAction Stop -Verbose:$false)) {
                $Records.Add($Record)
            }
        }
        catch {
            # "No events found" is reported as an error; match its id, not its (localized) message.
            if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
                Write-VerboseLog "No events for source '$SourceName' in the $($Query.LogName) log ($($Providers -join ', '))."
            }
            else {
                Write-Warning "Query for source '$SourceName' in the $($Query.LogName) log failed: $($_.Exception.Message)"
            }
        }
    }

    if ($ProviderCount -eq 0) {
        Write-Warning "No registered event providers matched source '$SourceName'; skipped."
        continue
    }

    $Newest = @($Records | Sort-Object -Property TimeCreated -Descending | Select-Object -First $MaxEvents)
    foreach ($Record in $Newest) {
        $Message = $Record.Message
        if ($Message -and $Message.Length -gt $MessageLength) {
            $Message = $Message.Substring(0, $MessageLength) + '...'
        }

        $UserId = $null
        if ($Record.UserId) { $UserId = $Record.UserId.Value }

        [pscustomobject]@{
            PSTypeName   = 'IisEventReport.Event'
            Date         = $ReportDate
            ComputerName = $env:COMPUTERNAME
            Source       = $SourceName
            TimeCreated  = $Record.TimeCreated
            LogName      = $Record.LogName
            ProviderName = $Record.ProviderName
            EventId      = [int]$Record.Id
            Level        = [int]$Record.Level
            LevelName    = $Record.LevelDisplayName
            UserId       = $UserId
            Task         = $Record.TaskDisplayName
            Message      = $Message
        }
    }
}
