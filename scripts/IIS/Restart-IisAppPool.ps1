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
.EXAMPLE
.\Restart-IisAppPool.ps1 -AppPoolName DefaultAppPool -WhatIf
.EXAMPLE
.\Restart-IisAppPool.ps1 -AppPoolName ContosoApi -HealthUri https://api.example.com/healthz -Confirm:$false
.EXAMPLE
.\Restart-IisAppPool.ps1 -AppPoolName ContosoApi -HealthPath /healthz -HealthPort 8080 -Start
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
    [int]$WaitSeconds = 10
)

$ErrorActionPreference = 'Stop'

function Write-VerboseLog {
    # Verbose text with the date and computer name, so logs from several servers can be merged.
    param([string]$Message)
    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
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
