#requires -Version 5.1

<#
.SYNOPSIS
Recycles an IIS application pool (or starts it if stopped) and optionally checks a local URL.
.DESCRIPTION
Recycles an IIS application pool on the local server. The recycle is overlapped: new requests
go to a fresh worker process while the old one finishes, so in-flight requests are not dropped.
A stopped pool is started instead (it was stopped by hand, or by rapid-fail protection: look
for WAS event 5002 in the System log). A pool that is Starting or Stopping is waited on for up
to -WaitSeconds; if it does not settle the script stops without changing anything.

After the pool is running the script requests http://localhost:<HealthPort><HealthPath> and
throws if it does not answer HTTP 200. Pass -HealthPath '' to skip the check. A 404 can mean
the site's binding needs a host name other than localhost.

Uses Microsoft.Web.Administration from IIS (the WebAdministration module is not needed), so it
runs in PowerShell 7 and Windows PowerShell 5.1. Must run as administrator.
Returns one object with the pool's previous and current state and the health check result.
.PARAMETER AppPoolName
Name of the application pool, e.g. DefaultAppPool.
.PARAMETER HealthPath
Local URL path to request after the recycle, e.g. / or /healthz. Empty string skips the check.
.PARAMETER HealthPort
Port the site listens on (http) for the health check.
.PARAMETER WaitSeconds
How long to wait for the pool to reach Started (and for a Starting/Stopping pool to settle first).
.EXAMPLE
.\Restart-IisAppPool.ps1 -AppPoolName DefaultAppPool -WhatIf
.EXAMPLE
.\Restart-IisAppPool.ps1 -AppPoolName ContosoApi -HealthPath /healthz -HealthPort 8080
.EXAMPLE
.\Restart-IisAppPool.ps1 -AppPoolName DefaultAppPool -HealthPath ''
#>
[CmdletBinding(SupportsShouldProcess)]
[OutputType([pscustomobject])]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9 ._-]{1,128}$')]
    [string]$AppPoolName,

    [AllowEmptyString()]
    [ValidatePattern('^(/[A-Za-z0-9/._~%?=&-]*)?$')]
    [string]$HealthPath = '/',

    [ValidateRange(1, 65535)]
    [int]$HealthPort = 80,

    [ValidateRange(1, 300)]
    [int]$WaitSeconds = 10
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$ComputerName = $env:COMPUTERNAME

$CurrentPrincipal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $CurrentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script as administrator: managing IIS application pools requires it.'
}
$MwaPath = Join-Path $env:SystemRoot 'System32\inetsrv\Microsoft.Web.Administration.dll'
if (-not ('Microsoft.Web.Administration.ServerManager' -as [type])) {
    if (-not (Test-Path -LiteralPath $MwaPath)) {
        throw "IIS is not installed on $ComputerName ($MwaPath was not found)."
    }
    Add-Type -Path $MwaPath
}

function Get-AppPoolObject {
    # A new ServerManager each time, so the state is read fresh from IIS.
    $Manager = New-Object Microsoft.Web.Administration.ServerManager
    $Manager.ApplicationPools[$AppPoolName]
}

if ($null -eq (Get-AppPoolObject)) {
    $Manager = New-Object Microsoft.Web.Administration.ServerManager
    $PoolNames = @($Manager.ApplicationPools | ForEach-Object { $_.Name })
    throw "Application pool '$AppPoolName' does not exist on $ComputerName. Pools here: $($PoolNames -join ', ')."
}

function Get-PoolState {
    # Reading State fails while the Windows Process Activation Service is not running. PowerShell
    # can turn that failure into $null instead of an error, so an empty state also means Unknown.
    $StateText = ''
    try {
        $StateText = [string](Get-AppPoolObject).State
    }
    catch {
        Write-Verbose "Could not read the state of $AppPoolName : $($_.Exception.Message)"
    }
    if (-not $StateText) {
        $StateText = 'Unknown'
    }
    $StateText
}

function Wait-PoolState {
    param([string[]]$UntilState, [int]$Seconds)
    $Deadline = (Get-Date).AddSeconds($Seconds)
    $LastState = Get-PoolState
    while ($UntilState -notcontains $LastState -and (Get-Date) -lt $Deadline) {
        Start-Sleep -Milliseconds 500
        $LastState = Get-PoolState
    }
    $LastState
}

$PreviousState = Get-PoolState
if ($PreviousState -eq 'Unknown') {
    throw "Could not read the state of application pool $AppPoolName; nothing was changed. Check that the Windows Process Activation Service (WAS) and W3SVC are running."
}
if ($PreviousState -eq 'Starting' -or $PreviousState -eq 'Stopping') {
    Write-Verbose "Application pool $AppPoolName is $PreviousState; waiting up to $WaitSeconds s for it to settle."
    $PreviousState = Wait-PoolState -UntilState 'Started', 'Stopped' -Seconds $WaitSeconds
    if ($PreviousState -ne 'Started' -and $PreviousState -ne 'Stopped') {
        throw "Application pool $AppPoolName is still $PreviousState after $WaitSeconds s; nothing was changed. Check the System log for WAS events."
    }
}

$HealthUrl = if ($HealthPath) { "http://localhost:$HealthPort$HealthPath" } else { '' }
$Action = if ($PreviousState -eq 'Started') { 'Recycle (overlapped)' } else { "Start (currently $PreviousState)" }
if (-not $PSCmdlet.ShouldProcess("application pool $AppPoolName on $ComputerName", $Action)) {
    return
}

if ($PreviousState -eq 'Started') {
    [void](Get-AppPoolObject).Recycle()
}
else {
    Write-Warning "$AppPoolName was $PreviousState before this run (stopped by hand, or by rapid-fail protection: look for WAS event 5002 in the System log)."
    [void](Get-AppPoolObject).Start()
}

$CurrentState = Wait-PoolState -UntilState 'Started' -Seconds $WaitSeconds
if ($CurrentState -ne 'Started') {
    throw "Application pool $AppPoolName is $CurrentState after $WaitSeconds s, not Started. Check the System log for WAS events and the application's event log."
}

$Result = [pscustomobject]@{
    ComputerName     = $ComputerName
    AppPool          = $AppPoolName
    Action           = if ($PreviousState -eq 'Started') { 'Recycled' } else { 'Started' }
    PreviousState    = $PreviousState
    State            = $CurrentState
    HealthUrl        = $HealthUrl
    HealthStatusCode = $null
    HealthMs         = $null
    HealthPassed     = $null
}
if (-not $HealthUrl) {
    return $Result
}

$Stopwatch = [Diagnostics.Stopwatch]::StartNew()
$StatusCode = 0
$FailureText = ''
try {
    $Response = Invoke-WebRequest -Uri $HealthUrl -UseBasicParsing -TimeoutSec 30 -MaximumRedirection 5
    $StatusCode = [int]$Response.StatusCode
}
catch {
    # WebException (5.1) and HttpResponseException (7) both carry the response when the server answered.
    $ErrorResponse = $_.Exception.Response
    if ($ErrorResponse -and $ErrorResponse.StatusCode) {
        $StatusCode = [int]$ErrorResponse.StatusCode
    }
    else {
        $FailureText = $_.Exception.Message
    }
}
$Verb = if ($PreviousState -eq 'Started') { 'recycle' } else { 'start' }
$Result.HealthMs = [int]$Stopwatch.Elapsed.TotalMilliseconds
$Result.HealthStatusCode = $StatusCode
$Result.HealthPassed = $StatusCode -eq 200
$Result

if ($FailureText) {
    throw "Health check of $HealthUrl failed after the $Verb ($FailureText). Check the site's bindings (host name, port) and that the application starts."
}
if ($StatusCode -ne 200) {
    throw "Health check of $HealthUrl answered HTTP $StatusCode after the $Verb, not 200. Check the application's logs; a 404 can mean the site's binding needs a host name other than localhost."
}
