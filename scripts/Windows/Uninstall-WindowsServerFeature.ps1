#requires -Version 5.1

<#
.SYNOPSIS
Removes installed Windows Server roles or features.
.DESCRIPTION
Removes the named Windows Server roles, role services or features (Name column of
Get-WindowsFeature, not the display name). Role services and features that depend on them
are removed too: -WhatIf and -Confirm list the ones that can be determined. The feature
files stay on disk, so they can be reinstalled. Features that are not installed, or whose
removal already waits for a restart, are reported and left alone.

PowerShell and .NET Framework 4.5 core features (PowerShellRoot, PowerShell, WoW64-Support,
NET-Framework-45-Core, NET-Framework-45-Features) are protected: the script refuses to remove
them, because the server could no longer be managed with PowerShell.

Windows Server only (uses the ServerManager module); on Windows client use
Disable-WindowsOptionalFeature instead. Must run as administrator. Asks for confirmation
unless -Confirm:$false is given. Never restarts the server: the RestartNeeded property says
when a restart is needed.

Returns one object per requested feature plus any dependent feature that was removed with it.
.PARAMETER FeatureName
One or more feature names, e.g. Web-Server. A single comma-separated string is also accepted
(useful with powershell.exe -File).
.PARAMETER IncludeManagementTools
Also remove the management tools that were installed with the features.
.EXAMPLE
.\Uninstall-WindowsServerFeature.ps1 -FeatureName Web-Server -WhatIf
.EXAMPLE
.\Uninstall-WindowsServerFeature.ps1 -FeatureName Telnet-Client, SNMP-Service -Confirm:$false
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
[OutputType([pscustomobject])]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^\s*[A-Za-z0-9-]{1,128}(\s*,\s*[A-Za-z0-9-]{1,128})*\s*$')]
    [string[]]$FeatureName,

    [switch]$IncludeManagementTools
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

$Names = @($FeatureName -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
$ProtectedNames = @('PowerShellRoot', 'PowerShell', 'WoW64-Support', 'NET-Framework-45-Core', 'NET-Framework-45-Features')
$Blocked = @($Names | Where-Object { $ProtectedNames -contains $_ })
if ($Blocked) {
    throw "Refusing to remove protected feature(s): $($Blocked -join ', '). Removing them breaks PowerShell/.NET management of the server. Nothing was removed."
}

if ((Get-CimInstance -ClassName Win32_OperatingSystem).ProductType -eq 1) {
    throw "This script is for Windows Server only (ServerManager module). On Windows client use Disable-WindowsOptionalFeature."
}
$CurrentPrincipal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $CurrentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script as administrator: removing Windows features requires it.'
}
if (-not (Get-Command -Name Uninstall-WindowsFeature -ErrorAction SilentlyContinue)) {
    throw "Uninstall-WindowsFeature is not available on $ComputerName (ServerManager module missing). This script is for Windows Server."
}

$AllFeatures = @(Get-WindowsFeature)
$Features = @($AllFeatures | Where-Object { $Names -contains $_.Name })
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

$ToRemove = New-Object System.Collections.Generic.List[object]
foreach ($Feature in $Features) {
    $State = [string]$Feature.InstallState
    if ($State -eq 'UninstallPending') {
        ConvertTo-FeatureRecord -Feature $Feature -Result 'RemovedPendingRestart' -RestartNeeded 'Yes'
    }
    elseif ($Feature.Installed) {
        $ToRemove.Add($Feature)
    }
    else {
        ConvertTo-FeatureRecord -Feature $Feature -Result 'NotInstalled' -RestartNeeded 'No'
    }
}
if ($ToRemove.Count -eq 0) {
    return
}
$RemoveNames = @($ToRemove | ForEach-Object { $_.Name })

# Installed sub-features and features that depend on the removal set (transitively) go with it.
$RemovalSet = @{}
foreach ($RemoveName in $RemoveNames) {
    $RemovalSet[$RemoveName] = $true
}
$Installed = @($AllFeatures | Where-Object { $_.Installed -and [string]$_.InstallState -ne 'UninstallPending' })
do {
    $Added = $false
    foreach ($Candidate in $Installed) {
        if ($RemovalSet.ContainsKey($Candidate.Name)) {
            continue
        }
        $Links = @($Candidate.DependsOn) + @($Candidate.Parent) | Where-Object { $_ }
        if (@($Links | Where-Object { $RemovalSet.ContainsKey($_) }).Count) {
            $RemovalSet[$Candidate.Name] = $true
            $Added = $true
        }
    }
}
while ($Added)
$Dependents = @($RemovalSet.Keys | Where-Object { $RemoveNames -notcontains $_ } | Sort-Object)
$BlockedDependents = @($Dependents | Where-Object { $ProtectedNames -contains $_ })
if ($BlockedDependents) {
    throw "Removing $($RemoveNames -join ', ') would also remove protected feature(s): $($BlockedDependents -join ', '). Nothing was removed."
}

$Action = 'Remove Windows feature(s)'
if ($IncludeManagementTools) {
    $Action += ' and their management tools'
}
if ($Dependents) {
    $Action += "; this also removes: $($Dependents -join ', ') (and any other dependent features)"
}
else {
    $Action += '; any dependent role services or features are removed too'
}
if (-not $PSCmdlet.ShouldProcess("$($RemoveNames -join ', ') on $ComputerName", $Action)) {
    if ($WhatIfPreference) {
        # Let Windows list exactly what it would remove; -WhatIf changes nothing.
        try {
            $null = Uninstall-WindowsFeature -Name $RemoveNames -IncludeManagementTools:$IncludeManagementTools -WhatIf
        }
        catch {
            Write-Warning "Could not get the full list of dependent features from Uninstall-WindowsFeature -WhatIf: $($_.Exception.Message)"
        }
    }
    return
}

try {
    $OperationResult = Uninstall-WindowsFeature -Name $RemoveNames -IncludeManagementTools:$IncludeManagementTools
}
catch {
    throw "Uninstall-WindowsFeature failed: $($_.Exception.Message) (see $env:SystemRoot\Logs\DISM\dism.log and the Setup event log)"
}
if (-not $OperationResult.Success) {
    throw "Uninstall-WindowsFeature failed (exit code $($OperationResult.ExitCode)). See $env:SystemRoot\Logs\DISM\dism.log and the Setup event log."
}

$RestartNeeded = [string]$OperationResult.RestartNeeded
if ($RestartNeeded -eq 'Yes') {
    Write-Warning "A restart is needed to finish removing $($RemoveNames -join ', ')."
}
elseif ($RestartNeeded -eq 'Maybe') {
    Write-Warning 'Windows reports that a restart may be needed to finish the removal.'
}

# FeatureResult also lists the role services and features that depended on the removed ones.
$Removed = @($OperationResult.FeatureResult)
$RemovedNames = @($Removed | ForEach-Object { $_.Name })
foreach ($Item in $Removed) {
    ConvertTo-FeatureRecord -Feature $Item -Result 'Removed' -RestartNeeded $RestartNeeded
}
foreach ($Feature in $ToRemove | Where-Object { $RemovedNames -notcontains $_.Name }) {
    ConvertTo-FeatureRecord -Feature $Feature -Result 'Removed' -RestartNeeded $RestartNeeded
}
