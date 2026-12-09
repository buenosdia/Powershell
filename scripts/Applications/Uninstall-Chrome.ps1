#requires -Version 5.1

<#
.SYNOPSIS
Silently uninstalls Google Chrome from the local machine.
.DESCRIPTION
Finds machine-wide Google Chrome installations in the 64-bit and 32-bit uninstall
registry. MSI installations are removed with msiexec.exe /x <ProductCode> /qn /norestart,
EXE installations with setup.exe --uninstall --system-level --force-uninstall, which
closes a running Chrome. The script then checks that Chrome is no longer registered and
fails if it is. Run as administrator; -WhatIf works without elevation. Asks for
confirmation unless -Confirm:$false is given.

A per-user Chrome is not touched. If msiexec fails, its log is kept in $env:TEMP and named
in the error.

Returns one object: Date, ComputerName, Name, PreviousVersion, Installed (state after the
run), Action (Removed or None), Changed, RebootRequired, Message and Method.
.PARAMETER TimeoutMinutes
How long to wait for each uninstaller before failing. Default: 30.
.EXAMPLE
.\Uninstall-Chrome.ps1 -WhatIf
.EXAMPLE
.\Uninstall-Chrome.ps1 -Confirm:$false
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
        throw 'Run this script as administrator: uninstalling Google Chrome requires it.'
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

function Get-ChromeTrueVersion {
    # Google Update tracks the active browser version in pv; the MSI DisplayVersion is synthetic.
    $ChromeGuid = '{8A69D345-D564-463c-AFF1-A69D9E530f96}'
    foreach ($View in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
        $BaseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $View)
        try {
            $ClientKey = $BaseKey.OpenSubKey("SOFTWARE\Google\Update\Clients\$ChromeGuid", $false)
            if ($null -ne $ClientKey) {
                try {
                    $ProductVersion = [string]$ClientKey.GetValue('pv', '')
                    if ($ProductVersion) {
                        return $ProductVersion
                    }
                }
                finally {
                    $ClientKey.Dispose()
                }
            }
        }
        finally {
            $BaseKey.Dispose()
        }
    }
    foreach ($Root in @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ }) {
        $Exe = Join-Path $Root 'Google\Chrome\Application\chrome.exe'
        if (Test-Path -LiteralPath $Exe) {
            return (Get-Item -LiteralPath $Exe).VersionInfo.ProductVersion
        }
    }
    $null
}

function Get-ChromeUninstallStep {
    # Returns one object per uninstall action needed: Method (Msi or Exe), ProductCode, FilePath and ArgumentList.
    $GuidPattern = '\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}'
    $SeenCodes = New-Object System.Collections.Generic.List[string]
    $SeenSetups = New-Object System.Collections.Generic.List[string]
    foreach ($Entry in @(Get-UninstallEntry -Pattern '^Google Chrome$')) {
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
                }
            }
            continue
        }
        $SetupExe = Split-ExecutablePath -CommandLine $Entry.UninstallString
        if ($SetupExe -and (Test-Path -LiteralPath $SetupExe) -and ($SeenSetups -notcontains $SetupExe)) {
            $SeenSetups.Add($SetupExe)
            $ArgsText = '--uninstall --chrome --system-level --force-uninstall'
            if ($Entry.UninstallString -match '--multi-install') {
                $ArgsText = '--uninstall --multi-install --chrome --system-level --force-uninstall'
            }
            [pscustomobject]@{
                Method       = 'Exe'
                ProductCode  = $null
                FilePath     = $SetupExe
                ArgumentList = $ArgsText
            }
        }
    }
}

$Steps = @(Get-ChromeUninstallStep)
$Installed = $Steps.Count -gt 0
$TrueVersion = Get-ChromeTrueVersion
$PreviousVersion = if ($Installed) { $TrueVersion } else { $null }
$Action = 'None'
$Changed = $false
$RebootRequired = $false
$Method = if ($Installed) { @($Steps | ForEach-Object { $_.Method } | Select-Object -Unique) -join ',' } else { $null }
$Message = 'Not installed.'
if (-not $Installed -and $TrueVersion) {
    $Message = "Not registered as installed, but Chrome $TrueVersion files or Google Update data remain; there is nothing this script can uninstall."
    Write-Warning "Chrome: $Message"
}

if ($Installed) {
    $Operation = if ($PreviousVersion) { "uninstall Google Chrome $PreviousVersion" } else { 'uninstall Google Chrome' }
    if ($PSCmdlet.ShouldProcess("Chrome on $env:COMPUTERNAME", $Operation)) {
        Assert-Administrator
        $WorkFolder = Join-Path ([System.IO.Path]::GetTempPath()) ('ChromeUninstall-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $WorkFolder | Out-Null
        try {
            $StepIndex = 0
            foreach ($Step in $Steps) {
                $StepIndex++
                $Arguments = $Step.ArgumentList
                $LogFile = Join-Path $WorkFolder "Chrome-uninstall-$StepIndex.log"
                # setup.exe reports a successful uninstall as 19 (unverified; see the lab test plan).
                $SuccessCodes = @(0, 3010, 1641)
                if ($Step.Method -eq 'Msi') {
                    $Arguments = "/x $($Step.ProductCode) /qn /norestart /l*v `"$LogFile`""
                }
                elseif (-not (Test-Path -LiteralPath $Step.FilePath)) {
                    # An earlier step can remove the files this step would have run.
                    Write-VerboseLog "Skipping $($Step.FilePath): it is already gone."
                    continue
                }
                else {
                    $SuccessCodes = @(0, 19, 3010, 1641)
                }

                $ExitCode = Invoke-Installer -FilePath $Step.FilePath -ArgumentList $Arguments -Minutes $TimeoutMinutes
                if ($Step.Method -eq 'Msi' -and $ExitCode -eq 1605) {
                    Write-VerboseLog "Chrome: product $($Step.ProductCode) was already absent (exit code 1605)."
                    continue
                }
                if ($SuccessCodes -notcontains $ExitCode) {
                    $KeptLog = Save-InstallerLog -Path $LogFile
                    throw "Chrome: the uninstall ($($Step.Method)) failed with exit code $ExitCode. Log: $KeptLog"
                }
                if ($ExitCode -eq 3010 -or $ExitCode -eq 1641) {
                    $RebootRequired = $true
                }
            }
        }
        finally {
            Remove-Item -LiteralPath $WorkFolder -Recurse -Force -ErrorAction SilentlyContinue -WhatIf:$false
        }

        # setup.exe can finish its cleanup in a child process, so wait for the registration to disappear.
        $Deadline = (Get-Date).AddMinutes(3)
        do {
            $Remaining = @(Get-ChromeUninstallStep)
            if ($Remaining.Count -eq 0) {
                break
            }
            Start-Sleep -Seconds 3
        } while ((Get-Date) -lt $Deadline)
        if ($Remaining.Count -gt 0) {
            throw 'Chrome: still registered as installed three minutes after the uninstaller returned.'
        }
        $Installed = $false
        $Action = 'Removed'
        $Changed = $true
        $Message = if ($PreviousVersion) { "Removed Google Chrome $PreviousVersion." } else { 'Removed Google Chrome.' }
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
    Name            = 'Chrome'
    PreviousVersion = $PreviousVersion
    Installed       = $Installed
    Action          = $Action
    Changed         = $Changed
    RebootRequired  = $RebootRequired
    Message         = $Message
    Method          = $Method
}
