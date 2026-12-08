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
Enable-WindowsOptionalFeature instead. Must run as administrator. Never restarts the server:
the RestartNeeded property says when a restart is needed. A feature whose files were removed
from the server (InstallState Removed) needs Windows Update/WSUS access or -Source.

Returns one object per requested feature plus any dependency that was installed with it.
.PARAMETER FeatureName
One or more feature names, e.g. Web-Server, Telnet-Client. A single comma-separated string is
also accepted (useful with powershell.exe -File).
.PARAMETER IncludeManagementTools
Also install the management tools (consoles, PowerShell modules) of the features.
.PARAMETER Source
Folder or WIM path with the feature files, for features whose files were removed (InstallState
Removed), e.g. D:\sources\sxs.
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

# Load modules up front with -WhatIf/-Confirm off: auto-loading them later prints their alias
# setup as "What if" lines (or confirmation prompts).
& {
    $WhatIfPreference = $false
    $ConfirmPreference = 'None'
    Import-Module CimCmdlets -Verbose:$false
    Import-Module ServerManager -Verbose:$false -ErrorAction SilentlyContinue
}

if ((Get-CimInstance -ClassName Win32_OperatingSystem).ProductType -eq 1) {
    throw "This script is for Windows Server only (ServerManager module). On Windows client use Enable-WindowsOptionalFeature."
}
$CurrentPrincipal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $CurrentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script as administrator: installing Windows features requires it.'
}
if (-not (Get-Command -Name Install-WindowsFeature -ErrorAction SilentlyContinue)) {
    throw "Install-WindowsFeature is not available on $ComputerName (ServerManager module missing). This script is for Windows Server."
}

$Names = @($FeatureName -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
$Features = @(Get-WindowsFeature -Name $Names)
$Unknown = @($Names | Where-Object { $Features.Name -notcontains $_ })
if ($Unknown) {
    throw "Unknown feature(s): $($Unknown -join ', '). Use the Name column of Get-WindowsFeature, not the display name."
}

function ConvertTo-FeatureRecord {
    param([object]$Feature, [string]$Result, [string]$RestartNeeded)
    [pscustomobject]@{
        ComputerName  = $ComputerName
        Name          = $Feature.Name
        DisplayName   = $Feature.DisplayName
        Result        = $Result
        RestartNeeded = $RestartNeeded
    }
}

$ToInstall = New-Object System.Collections.Generic.List[object]
foreach ($Feature in $Features) {
    switch ([string]$Feature.InstallState) {
        'Installed' {
            ConvertTo-FeatureRecord -Feature $Feature -Result 'AlreadyInstalled' -RestartNeeded 'No'
        }
        'InstallPending' {
            ConvertTo-FeatureRecord -Feature $Feature -Result 'InstalledPendingRestart' -RestartNeeded 'Yes'
        }
        'UninstallPending' {
            Write-Warning "$($Feature.Name) is being removed and waits for a restart; restart the server, then run this script again to install it."
            ConvertTo-FeatureRecord -Feature $Feature -Result 'UninstallPendingRestart' -RestartNeeded 'Yes'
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
    return
}

$InstallParams = @{
    Name                   = $InstallNames
    IncludeManagementTools = $IncludeManagementTools
}
if ($Source) {
    $InstallParams.Source = $Source
}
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
if ($RestartNeeded -eq 'Yes') {
    Write-Warning "A restart is needed to finish installing $($InstallNames -join ', ')."
}
elseif ($RestartNeeded -eq 'Maybe') {
    Write-Warning 'Windows reports that a restart may be needed to finish the install.'
}

# FeatureResult also lists role services and dependencies that came with the requested features.
$Installed = @($OperationResult.FeatureResult)
$InstalledNames = @($Installed | ForEach-Object { $_.Name })
foreach ($Item in $Installed) {
    ConvertTo-FeatureRecord -Feature $Item -Result 'Installed' -RestartNeeded $RestartNeeded
}
foreach ($Feature in $ToInstall | Where-Object { $InstalledNames -notcontains $_.Name }) {
    Write-Verbose "Windows reported nothing new to install for $($Feature.Name)."
    ConvertTo-FeatureRecord -Feature $Feature -Result 'Installed' -RestartNeeded $RestartNeeded
}
