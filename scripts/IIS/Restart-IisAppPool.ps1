#requires -Version 5.1

<#
.SYNOPSIS
Recycles an IIS application pool (or starts it with -Start) and optionally checks a URL.
.DESCRIPTION
Recycles an IIS application pool on the local server. The recycle is overlapped: new requests
go to a fresh worker process while the old one finishes, so in-flight requests are not dropped.
If the pool had a worker process, the script waits up to -WaitSeconds for a new one and warns
if none appears.

A stopped pool is left alone and reported with Changed = False, because it was stopped by hand
or by rapid-fail protection (look for WAS event 5002 in the System log). Pass -Start to start
it. A pool that is Starting or Stopping is waited on for up to -WaitSeconds; if it does not
settle the script throws without changing anything.

The health check is off unless you pass -HealthUri or -HealthPath. It sends one GET, does not
follow redirects, and passes only on HTTP 200; otherwise the script returns the result and then
throws. The request goes to whichever site answers that address, so give a URL that an
application in this pool serves.

Returns one object: Date, ComputerName, AppPool, Action, PreviousState, State, Changed, Message,
the worker process ids before and after, and the health check result. Asks for confirmation;
use -Confirm:$false in automation. Run as administrator.
.PARAMETER AppPoolName
Name of the application pool, e.g. DefaultAppPool.
.PARAMETER Start
Start the pool when it is stopped. Without it a stopped pool is not changed.
.PARAMETER HealthUri
Full http or https URL to request after the recycle, e.g. https://www.example.com/healthz.
.PARAMETER HealthPath
Shortcut for -HealthUri http://localhost:<HealthPort><HealthPath>, e.g. / or /healthz.
.PARAMETER HealthPort
Port used with -HealthPath. Default 80.
.PARAMETER HealthTimeoutSeconds
How long to wait for the health check to answer. Default 30.
.PARAMETER WaitSeconds
How long to wait for the pool to reach Started, for a Starting/Stopping pool to settle, and
for the new worker process. Default 10.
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
.\Restart-IisAppPool.ps1 -AppPoolName DefaultAppPool -WhatIf
.EXAMPLE
.\Restart-IisAppPool.ps1 -AppPoolName ContosoApi -HealthUri https://api.example.com/healthz -Confirm:$false
.EXAMPLE
.\Restart-IisAppPool.ps1 -AppPoolName ContosoApi -HealthPath /healthz -HealthPort 8080 -Start
.EXAMPLE
.\Restart-IisAppPool.ps1 -AppPoolName ContosoApi -ComputerName web01, web02 -UseSSL
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
[OutputType([pscustomobject])]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$AppPoolName,

    [switch]$Start,

    [uri]$HealthUri,

    [AllowEmptyString()]
    [ValidatePattern('^(/[A-Za-z0-9/._~%?=&-]*)?$')]
    [string]$HealthPath = '',

    [ValidateRange(1, 65535)]
    [int]$HealthPort = 80,

    [ValidateRange(1, 600)]
    [int]$HealthTimeoutSeconds = 30,

    [ValidateRange(1, 300)]
    [int]$WaitSeconds = 10,

    [string[]]$ComputerName,

    [pscredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [System.Management.Automation.Remoting.PSSessionOption]$SessionOption
)

$ErrorActionPreference = 'Stop'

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

function Get-PoolStatus {
    # A new ServerManager each time, so the state is read fresh from IIS; it is disposed before returning.
    $Manager = New-Object Microsoft.Web.Administration.ServerManager
    try {
        $Pool = $Manager.ApplicationPools[$AppPoolName]
        if ($null -eq $Pool) {
            return [pscustomobject]@{
                Exists           = $false
                State            = 'Unknown'
                WorkerProcessIds = @()
                PoolNames        = @($Manager.ApplicationPools | ForEach-Object { $_.Name })
            }
        }
        # Reading State fails while the Windows Process Activation Service is not running. PowerShell
        # can turn that failure into $null instead of an error, so an empty state also means Unknown.
        $StateText = ''
        try {
            $StateText = [string]$Pool.State
        }
        catch {
            Write-VerboseLog "Could not read the state of $AppPoolName : $($_.Exception.Message)"
        }
        if (-not $StateText) { $StateText = 'Unknown' }

        $ProcessIds = @()
        try {
            $ProcessIds = @($Pool.WorkerProcesses | ForEach-Object { [int]$_.ProcessId })
        }
        catch {
            Write-VerboseLog "Could not read the worker processes of $AppPoolName : $($_.Exception.Message)"
        }
        [pscustomobject]@{
            Exists           = $true
            State            = $StateText
            WorkerProcessIds = $ProcessIds
            PoolNames        = @()
        }
    }
    finally {
        $Manager.Dispose()
    }
}

function Wait-PoolState {
    param([string[]]$UntilState, [int]$Seconds)
    $Deadline = (Get-Date).AddSeconds($Seconds)
    $LastState = (Get-PoolStatus).State
    while ($UntilState -notcontains $LastState -and (Get-Date) -lt $Deadline) {
        Start-Sleep -Milliseconds 500
        $LastState = (Get-PoolStatus).State
    }
    $LastState
}

function Wait-NewWorkerProcess {
    # Returns the pool's worker process ids once one of them is not in $KnownIds, or after $Seconds.
    param([int[]]$KnownIds, [int]$Seconds)
    $Deadline = (Get-Date).AddSeconds($Seconds)
    $CurrentIds = @((Get-PoolStatus).WorkerProcessIds)
    while (@($CurrentIds | Where-Object { $KnownIds -notcontains $_ }).Count -eq 0 -and (Get-Date) -lt $Deadline) {
        Start-Sleep -Milliseconds 500
        $CurrentIds = @((Get-PoolStatus).WorkerProcessIds)
    }
    $CurrentIds
}

function Invoke-PoolMethod {
    param([ValidateSet('Recycle', 'Start')][string]$Method)
    $Manager = New-Object Microsoft.Web.Administration.ServerManager
    try {
        $Pool = $Manager.ApplicationPools[$AppPoolName]
        if ($null -eq $Pool) { throw "Application pool '$AppPoolName' no longer exists." }
        if ($Method -eq 'Recycle') { [void]$Pool.Recycle() } else { [void]$Pool.Start() }
    }
    finally {
        $Manager.Dispose()
    }
}

function Invoke-HealthRequest {
    # One GET without following redirects. Returns StatusCode (0 when the server did not answer) and Failure.
    param([uri]$Uri, [int]$TimeoutSeconds)
    $Check = [pscustomobject]@{ StatusCode = 0; Failure = '' }
    $Response = $null
    try {
        $Request = [System.Net.WebRequest]::Create($Uri)
        $Request.Method = 'GET'
        $Request.AllowAutoRedirect = $false
        $Request.Timeout = $TimeoutSeconds * 1000
        $Response = $Request.GetResponse()
        $Check.StatusCode = [int]$Response.StatusCode
    }
    catch {
        # GetResponse throws a WebException for 4xx/5xx answers; it carries the response.
        $Failure = $_.Exception
        while ($null -ne $Failure.InnerException -and $Failure -isnot [System.Net.WebException]) {
            $Failure = $Failure.InnerException
        }
        if ($Failure -is [System.Net.WebException] -and $null -ne $Failure.Response) {
            $Response = $Failure.Response
            $Check.StatusCode = [int]$Response.StatusCode
        }
        else {
            $Check.Failure = $Failure.Message
        }
    }
    finally {
        if ($null -ne $Response) { $Response.Close() }
    }
    $Check
}

# ------------------------------------------------------------------ checks
if ($HealthUri -and $HealthPath) {
    throw 'Pass -HealthUri or -HealthPath, not both.'
}
if ($HealthUri -and (-not $HealthUri.IsAbsoluteUri -or $HealthUri.Scheme -notin 'http', 'https')) {
    throw "-HealthUri must be a full http or https URL (got '$HealthUri')."
}
$HealthUrl = ''
if ($HealthUri) { $HealthUrl = $HealthUri.AbsoluteUri }
elseif ($HealthPath) { $HealthUrl = "http://localhost:$HealthPort$HealthPath" }

Import-IisAdministration
Assert-Administrator

$Before = Get-PoolStatus
if (-not $Before.Exists) {
    throw "Application pool '$AppPoolName' does not exist on $env:COMPUTERNAME. Pools here: $($Before.PoolNames -join ', ')."
}
$PreviousState = $Before.State
if ($PreviousState -eq 'Unknown') {
    throw "Could not read the state of application pool $AppPoolName; nothing was changed. Check that the Windows Process Activation Service (WAS) and W3SVC are running."
}
if ($PreviousState -eq 'Starting' -or $PreviousState -eq 'Stopping') {
    Write-VerboseLog "Application pool $AppPoolName is $PreviousState; waiting up to $WaitSeconds s for it to settle."
    $PreviousState = Wait-PoolState -UntilState 'Started', 'Stopped' -Seconds $WaitSeconds
    if ($PreviousState -ne 'Started' -and $PreviousState -ne 'Stopped') {
        throw "Application pool $AppPoolName is still $PreviousState after $WaitSeconds s; nothing was changed. Check the System log for WAS events."
    }
    $Before = Get-PoolStatus
}
$PreviousIds = @($Before.WorkerProcessIds)

$Result = [pscustomobject]@{
    Date                     = "$(Get-Date)"
    ComputerName             = $env:COMPUTERNAME
    AppPool                  = $AppPoolName
    Action                   = 'None'
    PreviousState            = $PreviousState
    State                    = $PreviousState
    Changed                  = $false
    Message                  = ''
    PreviousWorkerProcessIds = $PreviousIds
    WorkerProcessIds         = $PreviousIds
    NewWorkerProcess         = $null
    HealthUrl                = $HealthUrl
    HealthStatusCode         = $null
    HealthMs                 = $null
    HealthPassed             = $null
}

# ------------------------------------------------------------------ action
$Method = 'Recycle'
if ($PreviousState -ne 'Started') {
    if (-not $Start) {
        $Result.Message = "Application pool is $PreviousState; nothing to recycle. Use -Start to start it."
        return $Result
    }
    $Method = 'Start'
}
$ActionText = if ($Method -eq 'Recycle') { 'Recycle (overlapped)' } else { "Start (currently $PreviousState)" }

if (-not $PSCmdlet.ShouldProcess("application pool $AppPoolName on $env:COMPUTERNAME", $ActionText)) {
    if ($WhatIfPreference) {
        $Result.Message = "WhatIf: would $($Method.ToLowerInvariant()) the application pool"
        if ($HealthUrl) { $Result.Message += " and check $HealthUrl" }
        $Result.Message += '.'
    }
    else {
        $Result.Message = 'Skipped: not confirmed.'
    }
    return $Result
}

if ($Method -eq 'Start') {
    Write-Warning "$AppPoolName was $PreviousState before this run (stopped by hand, or by rapid-fail protection: look for WAS event 5002 in the System log)."
}
Invoke-PoolMethod -Method $Method

$CurrentState = Wait-PoolState -UntilState 'Started' -Seconds $WaitSeconds
if ($CurrentState -ne 'Started') {
    throw "Application pool $AppPoolName is $CurrentState after $WaitSeconds s, not Started. Check the System log for WAS events and the application's event log."
}
$Result.State = $CurrentState
$Result.Changed = $true
$Result.Action = if ($Method -eq 'Recycle') { 'Recycled' } else { 'Started' }
$Result.Message = "$($Result.Action)."

if ($Method -eq 'Recycle') {
    if ($PreviousIds.Count -eq 0) {
        $Result.Message = 'Recycled. No worker process was running; one starts with the next request.'
    }
    else {
        $CurrentIds = @(Wait-NewWorkerProcess -KnownIds $PreviousIds -Seconds $WaitSeconds)
        $Result.NewWorkerProcess = @($CurrentIds | Where-Object { $PreviousIds -notcontains $_ }).Count -gt 0
        if (-not $Result.NewWorkerProcess) {
            $Result.Message = "Recycled, but no new worker process appeared within $WaitSeconds s."
            Write-Warning "Application pool ${AppPoolName}: no new worker process appeared within $WaitSeconds s after the recycle; the old one may still be answering."
        }
    }
}

if (-not $HealthUrl) {
    $Result.WorkerProcessIds = @((Get-PoolStatus).WorkerProcessIds)
    return $Result
}

# ------------------------------------------------------------ health check
$Stopwatch = [Diagnostics.Stopwatch]::StartNew()
$Check = Invoke-HealthRequest -Uri $HealthUrl -TimeoutSeconds $HealthTimeoutSeconds
$Result.HealthMs = [int]$Stopwatch.Elapsed.TotalMilliseconds
$Result.HealthStatusCode = $Check.StatusCode
$Result.HealthPassed = $Check.StatusCode -eq 200
$Result.WorkerProcessIds = @((Get-PoolStatus).WorkerProcessIds)
if ($null -ne $Result.NewWorkerProcess -and -not $Result.NewWorkerProcess) {
    $Result.NewWorkerProcess = @($Result.WorkerProcessIds | Where-Object { $PreviousIds -notcontains $_ }).Count -gt 0
}

$Verb = $Method.ToLowerInvariant()
$FailureMessage = ''
if ($Check.Failure) {
    $FailureMessage = "Health check of $HealthUrl failed after the $Verb ($($Check.Failure)). Check the site's bindings (host name, port, address) and that the application starts."
}
elseif ($Check.StatusCode -ne 200) {
    $FailureMessage = "Health check of $HealthUrl answered HTTP $($Check.StatusCode) after the $Verb, not 200. Check the application's logs; a 404 can mean the site's binding needs another host name, and redirects are not followed."
}

if ($FailureMessage) {
    $Result.Message = "$($Result.Action); health check failed."
    $Result
    throw $FailureMessage
}
$Result.Message = "$($Result.Action); health check passed (HTTP 200 in $($Result.HealthMs) ms)."
$Result
