#requires -Version 5.1

<#
.SYNOPSIS
Returns IIS-related events (ASP.NET, WAS, Schannel, HTTP.sys, W3SVC) from the local event logs.
.DESCRIPTION
Queries the Application and System logs for events from IIS-related providers in a time window
and returns one object per event, newest first within each source. Providers that are not
registered on the computer are skipped with a warning. Run as administrator to read all events.
.PARAMETER Source
Event sources to query. Default: all of them.
AspNet = ASP.NET and .NET Runtime (Application log); WAS = Windows Process Activation Service;
Schannel = TLS/SSL; HttpSys = HTTP.sys; IIS = W3SVC and worker processes (all System log).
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
.EXAMPLE
.\Get-IisEventReport.ps1 | Format-Table TimeCreated, Source, EventId, LevelName, Message -Wrap
.EXAMPLE
.\Get-IisEventReport.ps1 -Source WAS, Schannel -StartTime (Get-Date).AddDays(-7) -Level Error
.EXAMPLE
.\Get-IisEventReport.ps1 -StartTime '2026-01-01 08:00' -EndTime '2026-01-01 12:00' | Export-Csv .\iis-events.csv -NoTypeInformation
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
    [int]$MessageLength = 2000
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

if ($StartTime -ge $EndTime) {
    throw "StartTime ($StartTime) must be earlier than EndTime ($EndTime)."
}

# Information events are logged as level 4 or 0 (LogAlways).
$LevelMap = @{ Critical = @(1); Error = @(2); Warning = @(3); Information = @(0, 4); Verbose = @(5) }
$LevelValues = @($Level | ForEach-Object { $LevelMap[$_] } | Sort-Object -Unique)

# Provider names differ across Windows versions and roles; wildcards are resolved below.
$SourceMap = @{
    AspNet   = @{ LogName = 'Application'; Providers = @('ASP.NET*', '.NET Runtime') }
    WAS      = @{ LogName = 'System'; Providers = @('Microsoft-Windows-WAS') }
    Schannel = @{ LogName = 'System'; Providers = @('Schannel') }
    HttpSys  = @{ LogName = 'System'; Providers = @('Microsoft-Windows-HttpEvent', 'HTTP') }
    IIS      = @{ LogName = 'System'; Providers = @('Microsoft-Windows-IIS-W3SVC', 'W3SVC', 'IIS-W3SVC-WP') }
}

foreach ($SourceName in ($Source | Select-Object -Unique)) {
    $Spec = $SourceMap[$SourceName]

    # FilterHashtable does not accept wildcards in ProviderName, and naming an unregistered
    # provider fails the whole query, so resolve candidates against registered providers first.
    $Providers = New-Object System.Collections.Generic.List[string]
    foreach ($Candidate in $Spec.Providers) {
        $Found = @(Get-WinEvent -ListProvider $Candidate -ErrorAction SilentlyContinue -Verbose:$false)
        foreach ($Provider in $Found) {
            if ($Provider.Name -and -not $Providers.Contains($Provider.Name)) { $Providers.Add($Provider.Name) }
        }
    }

    if ($Providers.Count -eq 0) {
        Write-Warning "No registered event providers matched source '$SourceName'; skipped."
        continue
    }

    $Filter = @{
        LogName      = $Spec.LogName
        ProviderName = $Providers.ToArray()
        StartTime    = $StartTime
        EndTime      = $EndTime
        Level        = $LevelValues
    }

    try {
        $Records = @(Get-WinEvent -FilterHashtable $Filter -MaxEvents $MaxEvents -ErrorAction Stop -Verbose:$false)
    }
    catch {
        # "No events found" is reported as an error; match its id, not its (localized) message.
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
            Write-Verbose "No events for source '$SourceName'."
        }
        else {
            Write-Warning "Query for source '$SourceName' failed: $($_.Exception.Message)"
        }
        continue
    }

    foreach ($Record in $Records) {
        $Message = $Record.Message
        if ($Message -and $Message.Length -gt $MessageLength) {
            $Message = $Message.Substring(0, $MessageLength) + '...'
        }

        $UserId = $null
        if ($Record.UserId) { $UserId = $Record.UserId.Value }

        [pscustomobject]@{
            PSTypeName   = 'IisEventReport.Event'
            Source       = $SourceName
            TimeCreated  = $Record.TimeCreated
            LogName      = $Record.LogName
            ProviderName = $Record.ProviderName
            EventId      = [int]$Record.Id
            Level        = [int]$Record.Level
            LevelName    = $Record.LevelDisplayName
            MachineName  = $Record.MachineName
            UserId       = $UserId
            Task         = $Record.TaskDisplayName
            Message      = $Message
        }
    }
}
