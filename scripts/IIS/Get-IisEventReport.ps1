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

function Write-VerboseLog {
    # Verbose text with the date and computer name, so logs from several servers can be merged.
    param([string]$Message)
    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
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
