#requires -Version 5.1

<#
.SYNOPSIS
Silently uninstalls Mozilla Firefox from the local machine.
.DESCRIPTION
Finds machine-wide Firefox installations (Release and ESR, 64-bit and 32-bit) in the
uninstall registry. MSI-registered installations are removed with msiexec.exe /x
<ProductCode> /qn /norestart, the others with uninstall\helper.exe /S. The script then
checks that Firefox is no longer detected and fails if it is. If Firefox was running, files
in use stay until the next restart (RebootRequired = $true). Run as administrator;
-WhatIf works without elevation. Asks for confirmation unless -Confirm:$false is given.

The Mozilla Maintenance Service is not removed (other Mozilla products may use it); a
warning says so when it is still installed. If msiexec fails, its log is kept in $env:TEMP
and named in the error.

Returns one object: Date, ComputerName, Name, PreviousVersion, Installed (state after the
run), Action (Removed or None), Changed, RebootRequired, Message and Method.
.PARAMETER TimeoutMinutes
How long to wait for each uninstaller before failing. Default: 30.
.EXAMPLE
.\Uninstall-Firefox.ps1 -WhatIf
.EXAMPLE
.\Uninstall-Firefox.ps1 -Confirm:$false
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
        throw 'Run this script as administrator: uninstalling Mozilla Firefox requires it.'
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

function Save-InstallerLog {
    # Moves an installer log to $env:TEMP so it survives the work folder cleanup; returns the new path.
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) {
        return '(no log was written)'
    }
    $KeptName = '{0}-{1:yyyyMMdd-HHmmss}.log' -f [System.IO.Path]::GetFileNameWithoutExtension($Path), (Get-Date)
    $KeptPath = Join-Path $env:TEMP $KeptName
    Move-Item -LiteralPath $Path -Destination $KeptPath -Force
    $KeptPath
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

function Get-FirefoxUninstallStep {
    # Returns one object per uninstall action needed: Method (Msi or Exe), ProductCode, FilePath, ArgumentList and Version.
    $GuidPattern = '\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}'
    $SeenCodes = New-Object System.Collections.Generic.List[string]
    $SeenHelpers = New-Object System.Collections.Generic.List[string]
    foreach ($Entry in @(Get-UninstallEntry -Pattern '^Mozilla Firefox')) {
        $ProductCode = $null
        if ($Entry.KeyName -match "^($GuidPattern)$") {
            $ProductCode = $Matches[1]
        }
        elseif ($Entry.UninstallString -match "(?i)msiexec(?:\.exe)?[^\{]*($GuidPattern)") {
            $ProductCode = $Matches[1]
        }

        if ($ProductCode) {
            if ($SeenCodes -notcontains $ProductCode) {
                $SeenCodes.Add($ProductCode)
                [pscustomobject]@{
                    Method       = 'Msi'
                    ProductCode  = $ProductCode
                    FilePath     = (Join-Path $env:SystemRoot 'System32\msiexec.exe')
                    ArgumentList = $null
                    Version      = $Entry.DisplayVersion
                }
            }
            continue
        }
        $HelperExe = Split-ExecutablePath -CommandLine $Entry.UninstallString
        if (-not $HelperExe -and $Entry.InstallLocation) {
            $HelperExe = Join-Path $Entry.InstallLocation 'uninstall\helper.exe'
        }
        if ($HelperExe -and (Test-Path -LiteralPath $HelperExe) -and ($SeenHelpers -notcontains $HelperExe)) {
            $SeenHelpers.Add($HelperExe)
            [pscustomobject]@{
                Method       = 'Exe'
                ProductCode  = $null
                FilePath     = $HelperExe
                ArgumentList = '/S'
                Version      = $Entry.DisplayVersion
            }
        }
    }
    if ($SeenCodes.Count -eq 0 -and $SeenHelpers.Count -eq 0) {
        # No registry entry: look in the default folders.
        foreach ($Root in @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ }) {
            $HelperExe = Join-Path $Root 'Mozilla Firefox\uninstall\helper.exe'
            if ((Test-Path -LiteralPath $HelperExe) -and ($SeenHelpers -notcontains $HelperExe)) {
                $SeenHelpers.Add($HelperExe)
                $AppExe = Join-Path $Root 'Mozilla Firefox\firefox.exe'
                [pscustomobject]@{
                    Method       = 'Exe'
                    ProductCode  = $null
                    FilePath     = $HelperExe
                    ArgumentList = '/S'
                    Version      = if (Test-Path -LiteralPath $AppExe) { [string](Get-Item -LiteralPath $AppExe).VersionInfo.ProductVersion } else { '' }
                }
            }
        }
    }
}

$Steps = @(Get-FirefoxUninstallStep)
$Installed = $Steps.Count -gt 0
$PreviousVersion = $Steps | ForEach-Object { $_.Version } | Where-Object { $_ } | Select-Object -First 1
$Action = 'None'
$Changed = $false
$RebootRequired = $false
$Method = if ($Installed) { @($Steps | ForEach-Object { $_.Method } | Select-Object -Unique) -join ',' } else { $null }
$Message = 'Not installed.'

if ($Installed) {
    $Operation = if ($PreviousVersion) { "uninstall Mozilla Firefox $PreviousVersion" } else { 'uninstall Mozilla Firefox' }
    if ($PSCmdlet.ShouldProcess("Firefox on $env:COMPUTERNAME", $Operation)) {
        Assert-Administrator
        $WorkFolder = Join-Path ([System.IO.Path]::GetTempPath()) ('FirefoxUninstall-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $WorkFolder | Out-Null
        try {
            $StepIndex = 0
            foreach ($Step in $Steps) {
                $StepIndex++
                $Arguments = $Step.ArgumentList
                $LogFile = Join-Path $WorkFolder "Firefox-uninstall-$StepIndex.log"
                if ($Step.Method -eq 'Msi') {
                    $Arguments = "/x $($Step.ProductCode) /qn /norestart /l*v `"$LogFile`""
                }
                elseif (-not (Test-Path -LiteralPath $Step.FilePath)) {
                    Write-VerboseLog "Skipping $($Step.FilePath): it is already gone."
                    continue
                }

                $ExitCode = Invoke-Installer -FilePath $Step.FilePath -ArgumentList $Arguments -Minutes $TimeoutMinutes
                if ($Step.Method -eq 'Msi' -and $ExitCode -eq 1605) {
                    Write-VerboseLog "Firefox: product $($Step.ProductCode) was already absent (exit code 1605)."
                    continue
                }
                if (@(0, 3010, 1641) -notcontains $ExitCode) {
                    $KeptLog = Save-InstallerLog -Path $LogFile
                    throw "Firefox: the uninstall failed with exit code $ExitCode. Log: $KeptLog"
                }
                if ($ExitCode -ne 0) {
                    $RebootRequired = $true
                }
            }
        }
        finally {
            Remove-Item -LiteralPath $WorkFolder -Recurse -Force -ErrorAction SilentlyContinue -WhatIf:$false
        }

        # helper.exe hands over to a copy of itself and returns early, so wait for Firefox to disappear.
        $Deadline = (Get-Date).AddMinutes(3)
        do {
            $Remaining = @(Get-FirefoxUninstallStep)
            if ($Remaining.Count -eq 0) {
                break
            }
            Start-Sleep -Seconds 3
        } while ((Get-Date) -lt $Deadline)
        if ($Remaining.Count -gt 0) {
            throw 'Firefox: still detected three minutes after the uninstaller returned. Close Firefox and run this script again.'
        }
        $Installed = $false
        $Action = 'Removed'
        $Changed = $true
        $Message = if ($PreviousVersion) { "Removed Mozilla Firefox $PreviousVersion." } else { 'Removed Mozilla Firefox.' }
        # When Firefox was running, the uninstaller parks the files in use in 'tobedeleted' until the next restart.
        foreach ($Step in $Steps) {
            if ($Step.Method -eq 'Exe' -and (Test-Path -LiteralPath (Join-Path (Split-Path -Parent (Split-Path -Parent $Step.FilePath)) 'tobedeleted'))) {
                $RebootRequired = $true
                $Message += ' Files that were in use are deleted at the next restart.'
            }
        }
        if (@(Get-UninstallEntry -Pattern '^Mozilla Maintenance Service').Count -gt 0) {
            Write-Warning 'Firefox: the Mozilla Maintenance Service is still installed; this script does not remove it.'
        }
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
    Name            = 'Firefox'
    PreviousVersion = $PreviousVersion
    Installed       = $Installed
    Action          = $Action
    Changed         = $Changed
    RebootRequired  = $RebootRequired
    Message         = $Message
    Method          = $Method
}
