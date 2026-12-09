#requires -Version 5.1

<#
.SYNOPSIS
Installs Windows Server roles or features that are not installed yet.
.DESCRIPTION
Installs the named Windows Server roles, role services or features (Name column of
Get-WindowsFeature, not the display name). Features that are already installed, or installed
and waiting for a restart, are reported and left alone. A feature whose removal is still
waiting for a restart is not reinstalled: restart first, then run the script again.

Windows Server only (uses the ServerManager module); on Windows client use
Enable-WindowsOptionalFeature instead. Needs an elevated session, also for -WhatIf: the
ServerManager cmdlets can't read the feature list without it.
Never restarts the server: RebootRequired says when a restart is needed. A feature whose files
were removed from the server (InstallState Removed) needs Windows Update/WSUS access or -Source.

Returns one row per requested feature, plus any dependency that was installed with it, with
Changed, RebootRequired and Message. -WhatIf returns the same rows with Changed = False.
.PARAMETER FeatureName
One or more feature names, e.g. Web-Server, Telnet-Client. A single comma-separated string is
also accepted (useful with powershell.exe -File).
.PARAMETER IncludeManagementTools
Also install the management tools (consoles, PowerShell modules) of the features.
.PARAMETER Source
Folder with the feature files, e.g. D:\sources\sxs, or an image as wim:<path>:<index>, e.g.
wim:D:\sources\install.wim:4. For features whose files were removed (InstallState Removed).
The folder or WIM file must exist.
.EXAMPLE
.\Install-WindowsServerFeature.ps1 -FeatureName Web-Server -IncludeManagementTools -WhatIf
.EXAMPLE
.\Install-WindowsServerFeature.ps1 -FeatureName Web-Server, Web-Asp-Net45
.EXAMPLE
powershell.exe -File .\Install-WindowsServerFeature.ps1 -FeatureName "NET-Framework-Core" -Source D:\sources\sxs
#>
[CmdletBinding(SupportsShouldProcess)]
[OutputType([pscustomobject])]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^\s*[A-Za-z0-9-]{1,128}(\s*,\s*[A-Za-z0-9-]{1,128})*\s*$')]
    [string[]]$FeatureName,

    [switch]$IncludeManagementTools,

    [ValidateNotNullOrEmpty()]
    [string]$Source
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$ComputerName = $env:COMPUTERNAME

function Write-VerboseLog {
    # Verbose text with the date and computer name, so logs from several servers can be merged.
    param([string]$Message)
    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
}

function Assert-Administrator {
    $Principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script as administrator, also with -WhatIf: the ServerManager cmdlets need it even to read the features.'
    }
}

function ConvertTo-FeatureRecord {
    param([object]$Feature, [string]$Result, [bool]$Changed, [bool]$RebootRequired, [string]$Message)
    [pscustomobject]@{
        Date           = "$(Get-Date)"
        ComputerName   = $ComputerName
        Name           = $Feature.Name
        DisplayName    = $Feature.DisplayName
        Result         = $Result
        Changed        = $Changed
        RebootRequired = $RebootRequired
        Message        = $Message
    }
}

# Elevation first: loading ServerManager and Get-WindowsFeature fail with a bare "Access denied" without it.
Assert-Administrator

# Load modules up front with -WhatIf/-Confirm off: auto-loading them later prints their alias
# setup as "What if" lines (or confirmation prompts).
& {
    $WhatIfPreference = $false
    $ConfirmPreference = 'None'
    Import-Module CimCmdlets -Verbose:$false
    # PowerShell 7 loads ServerManager through a Windows PowerShell compatibility session and warns about it.
    Import-Module ServerManager -Verbose:$false -ErrorAction SilentlyContinue -WarningAction SilentlyContinue
}

if ((Get-CimInstance -ClassName Win32_OperatingSystem -Verbose:$false).ProductType -eq 1) {
    throw "This script is for Windows Server only (ServerManager module). On Windows client use Enable-WindowsOptionalFeature."
}
if (-not (Get-Command -Name Install-WindowsFeature -ErrorAction SilentlyContinue)) {
    throw "Install-WindowsFeature is not available on $ComputerName (ServerManager module missing). This script is for Windows Server."
}

# -Source is checked before anything is installed: a folder, or wim:<path>:<index>.
if ($Source) {
    $SourceFile = $Source
    if ($Source -match '^wim:(?<File>.+):\d+$') {
        $SourceFile = $Matches['File']
    }
    elseif ($Source -match '^wim:') {
        throw "-Source '$Source' is not valid. For an image use wim:<path>:<index>, e.g. wim:D:\sources\install.wim:4."
    }
    if (-not (Test-Path -LiteralPath $SourceFile)) {
        throw "-Source '$SourceFile' was not found on $ComputerName. Nothing was installed."
    }
}

$Names = @($FeatureName -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
$Features = @(Get-WindowsFeature -Name $Names -Verbose:$false)
$Unknown = @($Names | Where-Object { $Features.Name -notcontains $_ })
if ($Unknown) {
    throw "Unknown feature(s): $($Unknown -join ', '). Use the Name column of Get-WindowsFeature, not the display name."
}

$ToInstall = New-Object System.Collections.Generic.List[object]
foreach ($Feature in $Features) {
    switch ([string]$Feature.InstallState) {
        'Installed' {
            ConvertTo-FeatureRecord -Feature $Feature -Result 'AlreadyInstalled' -Message 'Already installed.'
        }
        'InstallPending' {
            ConvertTo-FeatureRecord -Feature $Feature -Result 'InstalledPendingRestart' -RebootRequired $true -Message 'Already installed; a restart is needed to finish.'
        }
        'UninstallPending' {
            Write-Warning "$($Feature.Name) is being removed and waits for a restart; restart the server, then run this script again to install it."
            ConvertTo-FeatureRecord -Feature $Feature -Result 'UninstallPendingRestart' -RebootRequired $true -Message 'Its removal waits for a restart: restart, then run this script again.'
        }
        default {
            $ToInstall.Add($Feature)
        }
    }
}
if ($ToInstall.Count -eq 0) {
    return
}

# InstallState Removed: the payload was deleted (Features on Demand), so the install needs a source.
$NoPayload = @($ToInstall | Where-Object { [string]$_.InstallState -eq 'Removed' } | ForEach-Object { $_.Name })
if ($NoPayload -and -not $Source) {
    Write-Warning "The files for $($NoPayload -join ', ') were removed from this server: the install needs Windows Update/WSUS access or -Source."
}

$InstallNames = @($ToInstall | ForEach-Object { $_.Name })
$Action = 'Install Windows feature(s)'
if ($IncludeManagementTools) {
    $Action += ' with management tools'
}
if (-not $PSCmdlet.ShouldProcess("$($InstallNames -join ', ') on $ComputerName", $Action)) {
    $Skipped = 'Skipped: not confirmed.'
    if ($WhatIfPreference) {
        $Skipped = 'WhatIf: would install the feature'
        if ($IncludeManagementTools) {
            $Skipped += ' with its management tools'
        }
        $Skipped += ' (and any feature it depends on).'
    }
    foreach ($Feature in $ToInstall) {
        ConvertTo-FeatureRecord -Feature $Feature -Result 'NotInstalled' -Message $Skipped
    }
    return
}

$InstalledStates = @('Installed', 'InstallPending')
$StateBefore = @{}
foreach ($Feature in @(Get-WindowsFeature -Verbose:$false)) {
    $StateBefore[$Feature.Name] = [string]$Feature.InstallState
}
$InstallParams = @{
    Name                   = $InstallNames
    IncludeManagementTools = $IncludeManagementTools
}
if ($Source) {
    $InstallParams.Source = $Source
}
Write-VerboseLog "Installing $($InstallNames -join ', ')."
try {
    $OperationResult = Install-WindowsFeature @InstallParams
}
catch {
    $Hint = if ($NoPayload) { " The files for $($NoPayload -join ', ') were removed from this server: it needs Windows Update/WSUS access or a valid -Source." } else { '' }
    throw "Install-WindowsFeature failed: $($_.Exception.Message)$Hint"
}
if (-not $OperationResult.Success) {
    throw "Install-WindowsFeature failed (exit code $($OperationResult.ExitCode)). See $env:SystemRoot\Logs\DISM\dism.log and the Setup event log."
}

$RestartNeeded = [string]$OperationResult.RestartNeeded
$RebootRequired = $RestartNeeded -ne 'No'
$RestartText = ''
if ($RestartNeeded -eq 'Yes') {
    $RestartText = ' A restart is needed to finish.'
    Write-Warning "A restart is needed to finish installing $($InstallNames -join ', ')."
}
elseif ($RebootRequired) {
    $RestartText = ' Windows reports that a restart may be needed to finish.'
    Write-Warning 'Windows reports that a restart may be needed to finish the install.'
}

# What was installed is read from the feature states before and after, not from the result object:
# in PowerShell 7 the ServerManager module runs in a Windows PowerShell compatibility session and
# its FeatureResult list arrives as text without names. This also shows every dependency that came along.
$Confirmed = @(Get-WindowsFeature -Verbose:$false | Where-Object {
        $InstalledStates -contains [string]$_.InstallState -and $InstalledStates -notcontains $StateBefore[$_.Name]
    })
$ConfirmedNames = @($Confirmed | ForEach-Object { $_.Name })
foreach ($Item in $Confirmed) {
    ConvertTo-FeatureRecord -Feature $Item -Result 'Installed' -Changed $true -RebootRequired $RebootRequired -Message "Installed.$RestartText"
}

# A requested feature that is still not installed is reported as it is, never as Installed.
$Unconfirmed = @($ToInstall | Where-Object { $ConfirmedNames -notcontains $_.Name })
$NotDone = @()
if ($Unconfirmed) {
    foreach ($Feature in @(Get-WindowsFeature -Name @($Unconfirmed | ForEach-Object { $_.Name }) -Verbose:$false)) {
        $State = [string]$Feature.InstallState
        $NotDone += "$($Feature.Name) ($State)"
        ConvertTo-FeatureRecord -Feature $Feature -Result 'NotInstalled' -RebootRequired $RebootRequired -Message "Not installed: Windows reported success but the feature's state is $State."
    }
}
if ($NotDone) {
    throw "Install-WindowsFeature reported success, but these features are not installed: $($NotDone -join ', '). See $env:SystemRoot\Logs\DISM\dism.log."
}
