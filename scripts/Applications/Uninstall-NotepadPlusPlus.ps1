#requires -Version 5.1

<#
.SYNOPSIS
Silently uninstalls Notepad++ from the local machine.
.DESCRIPTION
Finds Notepad++ installations (64-bit and 32-bit) and runs each NSIS uninstaller with
/S _?=<InstallDir>, which waits until it has finished. Afterwards it removes the leftover
uninstall.exe and the install folder if it is empty. If notepad++.exe is still there (for
example because Notepad++ was running), the script fails and leaves the uninstaller in
place so that it can be run again. Run as administrator; -WhatIf works without elevation.
Asks for confirmation unless -Confirm:$false is given.

Returns one object: Date, ComputerName, Name, PreviousVersion, Installed (state after the
run), Action (Removed or None), Changed, RebootRequired, Message and Method.
.PARAMETER TimeoutMinutes
How long to wait for each uninstaller before failing. Default: 30.
.EXAMPLE
.\Uninstall-NotepadPlusPlus.ps1 -WhatIf
.EXAMPLE
.\Uninstall-NotepadPlusPlus.ps1 -Confirm:$false
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
[OutputType([pscustomobject])]
param(
    [ValidateRange(1, 1440)]
    [int]$TimeoutMinutes = 30
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version 2.0

function Write-VerboseLog {
    # Verbose text with the date and computer name, so logs from several servers can be merged.
    param([string]$Message)
    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
}

function Assert-Administrator {
    $Principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script as administrator: uninstalling Notepad++ requires it.'
    }
}

function Invoke-Installer {
    # Runs an installer, waits for it up to the timeout and returns its exit code. Retries while Windows Installer is busy (1618).
    param([string]$FilePath, [string]$ArgumentList, [int]$Minutes)

    $Attempt = 0
    while ($true) {
        $Attempt++
        Write-VerboseLog "Running $FilePath $ArgumentList"
        $Process = Start-Process -FilePath $FilePath -ArgumentList $ArgumentList -PassThru
        $null = $Process.Handle
        if (-not $Process.WaitForExit($Minutes * 60000)) {
            throw "$FilePath is still running after $Minutes minutes (process id $($Process.Id)). It was left running; check it before trying again."
        }
        $ExitCode = $Process.ExitCode
        Write-VerboseLog "$FilePath exited with code $ExitCode"
        if ($ExitCode -eq 1618 -and $Attempt -lt 5) {
            Write-Warning "Another installation is in progress (exit code 1618). Waiting 60 seconds; attempt $Attempt of 5."
            Start-Sleep -Seconds 60
            continue
        }
        return $ExitCode
    }
}

function Split-ExecutablePath {
    param([string]$CommandLine)

    if (-not $CommandLine) {
        return $null
    }
    $Trimmed = $CommandLine.Trim()
    if ($Trimmed -match '^"([^"]+)"') {
        return $Matches[1]
    }
    if ($Trimmed -match '^(\S+\.exe)\b') {
        return $Matches[1]
    }
    $Trimmed
}

function Get-UninstallEntry {
    # Returns the machine-wide uninstall registry entries (64-bit and 32-bit views) whose DisplayName matches a pattern.
    param([string]$Pattern)

    foreach ($View in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
        $BaseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $View)
        try {
            $UninstallKey = $BaseKey.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', $false)
            if ($null -eq $UninstallKey) {
                continue
            }
            try {
                foreach ($SubKeyName in $UninstallKey.GetSubKeyNames()) {
                    $Entry = $UninstallKey.OpenSubKey($SubKeyName, $false)
                    try {
                        $DisplayName = [string]$Entry.GetValue('DisplayName', '')
                        if ($DisplayName -match $Pattern) {
                            [pscustomobject]@{
                                KeyName         = $SubKeyName
                                DisplayName     = $DisplayName
                                DisplayVersion  = [string]$Entry.GetValue('DisplayVersion', '')
                                UninstallString = [string]$Entry.GetValue('UninstallString', '')
                                InstallLocation = [string]$Entry.GetValue('InstallLocation', '')
                            }
                        }
                    }
                    finally {
                        $Entry.Dispose()
                    }
                }
            }
            finally {
                $UninstallKey.Dispose()
            }
        }
        finally {
            $BaseKey.Dispose()
        }
    }
}

function Get-NotepadPlusPlusUninstallTarget {
    # Returns one object per Notepad++ uninstaller found: UninstallExe, InstallDir and Version.
    $SeenPaths = New-Object System.Collections.Generic.List[string]
    foreach ($Entry in @(Get-UninstallEntry -Pattern '^Notepad\+\+')) {
        $UninstallExe = Split-ExecutablePath -CommandLine $Entry.UninstallString
        if (-not $UninstallExe -and $Entry.InstallLocation) {
            $UninstallExe = Join-Path $Entry.InstallLocation 'uninstall.exe'
        }
        if ($UninstallExe -and (Test-Path -LiteralPath $UninstallExe) -and ($SeenPaths -notcontains $UninstallExe)) {
            $SeenPaths.Add($UninstallExe)
            [pscustomobject]@{
                UninstallExe = $UninstallExe
                InstallDir   = Split-Path -Parent $UninstallExe
                Version      = $Entry.DisplayVersion
            }
        }
    }
    if ($SeenPaths.Count -eq 0) {
        # No registry entry: look in the default folders. The version is not read from notepad++.exe,
        # which carries it in another format.
        foreach ($Root in @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ }) {
            $UninstallExe = Join-Path $Root 'Notepad++\uninstall.exe'
            if ((Test-Path -LiteralPath $UninstallExe) -and ($SeenPaths -notcontains $UninstallExe)) {
                $SeenPaths.Add($UninstallExe)
                [pscustomobject]@{
                    UninstallExe = $UninstallExe
                    InstallDir   = Split-Path -Parent $UninstallExe
                    Version      = ''
                }
            }
        }
    }
}

$Targets = @(Get-NotepadPlusPlusUninstallTarget)
$Installed = $Targets.Count -gt 0
$PreviousVersion = $Targets | ForEach-Object { $_.Version } | Where-Object { $_ } | Select-Object -First 1
$Action = 'None'
$Changed = $false
$RebootRequired = $false
$Method = if ($Installed) { 'NSIS' } else { $null }
$Message = 'Not installed.'

if ($Installed) {
    $Operation = if ($PreviousVersion) { "uninstall Notepad++ $PreviousVersion" } else { 'uninstall Notepad++' }
    if ($PSCmdlet.ShouldProcess("NotepadPlusPlus on $env:COMPUTERNAME", $Operation)) {
        Assert-Administrator
        foreach ($Target in $Targets) {
            if (-not (Test-Path -LiteralPath $Target.UninstallExe)) {
                Write-VerboseLog "Skipping $($Target.UninstallExe): it is already gone."
                continue
            }
            $ExitCode = Invoke-Installer -FilePath $Target.UninstallExe -ArgumentList "/S _?=$($Target.InstallDir)" -Minutes $TimeoutMinutes
            if ($ExitCode -ne 0) {
                throw "NotepadPlusPlus: the uninstaller failed with exit code $ExitCode."
            }
            $AppExe = Join-Path $Target.InstallDir 'notepad++.exe'
            if (Test-Path -LiteralPath $AppExe) {
                throw "NotepadPlusPlus: the uninstaller returned 0 but $AppExe is still there. Close Notepad++ and run this script again."
            }
            # NSIS with _?= waits synchronously but cannot delete its own uninstall.exe.
            if (Test-Path -LiteralPath $Target.UninstallExe) {
                Remove-Item -LiteralPath $Target.UninstallExe -Force -ErrorAction SilentlyContinue
            }
            if (Test-Path -LiteralPath $Target.InstallDir) {
                $Leftover = @(Get-ChildItem -LiteralPath $Target.InstallDir -Force -ErrorAction SilentlyContinue)
                if ($Leftover.Count -eq 0) {
                    Remove-Item -LiteralPath $Target.InstallDir -Force -ErrorAction SilentlyContinue
                }
            }
        }
        $Remaining = @(Get-NotepadPlusPlusUninstallTarget)
        if ($Remaining.Count -gt 0) {
            throw "NotepadPlusPlus: still detected after the uninstall ($($Remaining[0].UninstallExe))."
        }
        $Installed = $false
        $Action = 'Removed'
        $Changed = $true
        $Message = if ($PreviousVersion) { "Removed Notepad++ $PreviousVersion." } else { 'Removed Notepad++.' }
    }
    elseif ($WhatIfPreference) {
        $Message = "WhatIf: would $Operation."
    }
    else {
        $Message = 'Skipped: not confirmed.'
    }
}

[pscustomobject]@{
    Date            = "$(Get-Date)"
    ComputerName    = $env:COMPUTERNAME
    Name            = 'NotepadPlusPlus'
    PreviousVersion = $PreviousVersion
    Installed       = $Installed
    Action          = $Action
    Changed         = $Changed
    RebootRequired  = $RebootRequired
    Message         = $Message
    Method          = $Method
}
