#requires -Version 5.1

<#
.SYNOPSIS
Silently uninstalls SQL Server Management Studio (SSMS) via the Visual Studio Installer.
.DESCRIPTION
Asks vswhere.exe for SSMS instances of -MajorVersion (default 22) and removes each one with
the Visual Studio Installer: setup.exe uninstall --installPath <path> --quiet --norestart.
The script then checks that vswhere.exe no longer lists the instance and fails if it does.
Older SSMS versions (20 and earlier) are not Visual Studio Installer products: they are
left alone, with a warning. Run as administrator; -WhatIf works without elevation. Asks for
confirmation unless -Confirm:$false is given.

Returns one object: Date, ComputerName, Name, MajorVersion, PreviousVersion, Installed
(state after the run), Action (Removed or None), Changed, RebootRequired, Message and
Method.
.PARAMETER MajorVersion
Major release branch of SSMS to uninstall (21 or later). Default: 22.
.PARAMETER TimeoutMinutes
How long to wait for the Visual Studio Installer before failing. Default: 120.
.EXAMPLE
.\Uninstall-Ssms.ps1 -WhatIf
.EXAMPLE
.\Uninstall-Ssms.ps1 -MajorVersion 22 -Confirm:$false
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
[OutputType([pscustomobject])]
param(
    [ValidateRange(21, 99)]
    [int]$MajorVersion = 22,

    [ValidateRange(1, 1440)]
    [int]$TimeoutMinutes = 120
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
        throw 'Run this script as administrator: uninstalling SSMS requires it.'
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

function Invoke-VsInstaller {
    # Runs the Visual Studio Installer. Exit code 8006 means Visual Studio processes are running: right
    # after an install, its background native-image compile (VSNgenRunner, mscorsvw); otherwise an open
    # SSMS. Waits for them instead of forcing them closed, up to 10 attempts a minute apart.
    param([string]$FilePath, [string]$ArgumentList, [int]$Minutes)

    for ($Attempt = 1; $true; $Attempt++) {
        $ExitCode = Invoke-Installer -FilePath $FilePath -ArgumentList $ArgumentList -Minutes $Minutes
        if ($ExitCode -ne 8006) {
            return $ExitCode
        }
        if ($Attempt -ge 10) {
            throw "SSMS: Visual Studio processes are still running after $Attempt attempts (exit code 8006): close SSMS, or wait for the background compile after an install to finish, and run this again. The logs are in $env:TEMP (dd_*.log)."
        }
        Write-Warning "SSMS: Visual Studio processes are running (exit code 8006). Waiting 60 seconds; attempt $Attempt of 10."
        Start-Sleep -Seconds 60
    }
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

function Get-VsInstallerTool {
    param([string]$ToolName)

    $ProgramFilesX86 = ${env:ProgramFiles(x86)}
    if (-not $ProgramFilesX86) {
        return $null
    }
    $Candidate = Join-Path $ProgramFilesX86 "Microsoft Visual Studio\Installer\$ToolName"
    if (Test-Path -LiteralPath $Candidate) {
        return $Candidate
    }
    $null
}

function Get-SsmsInstance {
    # Returns the SSMS instances of one major branch that vswhere.exe lists (Version, InstallPath).
    param([int]$Major)

    $VsWhere = Get-VsInstallerTool -ToolName 'vswhere.exe'
    if (-not $VsWhere) {
        return
    }
    $Range = "[$Major.0,$($Major + 1).0)"
    # No stderr redirection: under Windows PowerShell 5.1 it turns native stderr text into terminating errors.
    $JsonText = (& $VsWhere -products Microsoft.VisualStudio.Product.Ssms -version $Range -format json) -join "`n"
    if (-not $JsonText -or -not $JsonText.Trim().StartsWith('[')) {
        return
    }
    # Windows PowerShell 5.1 emits a JSON array as one object; ForEach-Object unrolls it on both versions.
    foreach ($Instance in @($JsonText | ConvertFrom-Json | ForEach-Object { $_ })) {
        if ($null -ne $Instance -and $Instance.PSObject.Properties['installationPath']) {
            [pscustomobject]@{
                Version     = if ($Instance.PSObject.Properties['installationVersion']) { [string]$Instance.installationVersion } else { '' }
                InstallPath = [string]$Instance.installationPath
            }
        }
    }
}

$Instances = @(Get-SsmsInstance -Major $MajorVersion)
$Installed = $Instances.Count -gt 0
if (-not $Installed) {
    $LegacyNames = @(Get-UninstallEntry -Pattern '^Microsoft SQL Server Management Studio' | ForEach-Object { $_.DisplayName } | Select-Object -Unique)
    if ($LegacyNames.Count -gt 0) {
        Write-Warning "SSMS: found $($LegacyNames -join ', '), which is not a Visual Studio Installer SSMS $MajorVersion instance and was left alone."
    }
}

$PreviousVersion = $Instances | ForEach-Object { $_.Version } | Where-Object { $_ } | Select-Object -First 1
$Action = 'None'
$Changed = $false
$RebootRequired = $false
$Method = if ($Installed) { 'VsInstaller' } else { $null }
$Message = 'Not installed.'

if ($Installed) {
    $VsSetup = Get-VsInstallerTool -ToolName 'setup.exe'
    if (-not $VsSetup) {
        throw 'SSMS: the Visual Studio Installer setup.exe was not found, so SSMS cannot be uninstalled.'
    }
    $Operation = if ($PreviousVersion) { "uninstall SSMS $PreviousVersion" } else { "uninstall SSMS $MajorVersion" }
    if ($PSCmdlet.ShouldProcess("SSMS $MajorVersion on $env:COMPUTERNAME", $Operation)) {
        Assert-Administrator
        foreach ($Instance in $Instances) {
            $Arguments = "uninstall --installPath `"$($Instance.InstallPath)`" --quiet --norestart"
            $ExitCode = Invoke-VsInstaller -FilePath $VsSetup -ArgumentList $Arguments -Minutes $TimeoutMinutes
            if (@(0, 3010, 1641) -notcontains $ExitCode) {
                throw "SSMS: the uninstall failed with exit code $ExitCode. The Visual Studio Installer logs are in $env:TEMP (dd_*.log)."
            }
            if ($ExitCode -ne 0) {
                $RebootRequired = $true
            }
        }
        $Remaining = @(Get-SsmsInstance -Major $MajorVersion)
        if ($Remaining.Count -gt 0) {
            throw "SSMS: vswhere.exe still lists an SSMS $MajorVersion instance after the uninstall ($($Remaining[0].InstallPath))."
        }
        $Installed = $false
        $Action = 'Removed'
        $Changed = $true
        $Message = if ($PreviousVersion) { "Removed SSMS $PreviousVersion." } else { "Removed SSMS $MajorVersion." }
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
    Name            = 'SSMS'
    MajorVersion    = $MajorVersion
    PreviousVersion = $PreviousVersion
    Installed       = $Installed
    Action          = $Action
    Changed         = $Changed
    RebootRequired  = $RebootRequired
    Message         = $Message
    Method          = $Method
}
