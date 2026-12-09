#requires -Version 5.1

<#
.SYNOPSIS
Removes installed Windows Server roles or features.
.DESCRIPTION
Removes the named Windows Server roles, role services or features (Name column of
Get-WindowsFeature, not the display name). Role services and features that depend on them
are removed too. The feature files stay on disk, so they can be reinstalled. Features that
are not installed, or whose removal already waits for a restart, are reported and left alone.

Before anything is removed, the script asks Windows what the removal would take with it
(Uninstall-WindowsFeature -WhatIf), so "What if:" lines from Windows appear even in a real
run: they are that preview, not the removal. The confirmation text lists the result.

Protected features are never removed, whether named directly or pulled in as a dependent:
PowerShellRoot, PowerShell, WoW64-Support, NET-Framework-45-Core, NET-Framework-45-Features,
AD-Domain-Services, AD-Certificate, ADCS-Cert-Authority, Hyper-V, Failover-Clustering,
FileAndStorage-Services, Storage-Services, Windows-Defender, Windows-Defender-Features,
Server-Gui-*, and DNS on a domain controller. There is no override: if such a removal is
intended, use Uninstall-WindowsFeature directly.

Windows Server only (uses the ServerManager module); on Windows client use
Disable-WindowsOptionalFeature instead. Needs an elevated session, also for -WhatIf: the
ServerManager cmdlets can't read the feature list without it. Asks for
confirmation unless -Confirm:$false is given. Never restarts the server: RebootRequired says
when a restart is needed.

Returns one row per requested feature, plus any dependent feature removed with it, with
Changed, RebootRequired and Message. -WhatIf returns the same rows with Changed = False.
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

# Features whose removal takes away the server's management stack, identity, storage, clustering,
# virtualization or antimalware. DNS is added on a domain controller.
$ProtectedNames = @(
    'PowerShellRoot', 'PowerShell', 'WoW64-Support', 'NET-Framework-45-Core', 'NET-Framework-45-Features',
    'AD-Domain-Services', 'AD-Certificate', 'ADCS-Cert-Authority', 'Hyper-V', 'Failover-Clustering',
    'FileAndStorage-Services', 'Storage-Services', 'Windows-Defender', 'Windows-Defender-Features'
)
$ProtectedPatterns = @('Server-Gui-*')

function Test-ProtectedFeature {
    param([string]$Name, [bool]$IsDomainController)
    if ($ProtectedNames -contains $Name) {
        return $true
    }
    if ($IsDomainController -and $Name -eq 'DNS') {
        return $true
    }
    foreach ($Pattern in $ProtectedPatterns) {
        if ($Name -like $Pattern) {
            return $true
        }
    }
    return $false
}

function Get-RemovalPreviewName {
    # Names of the features Windows would remove, from its own -WhatIf pass, which changes nothing.
    # In PowerShell 7 the ServerManager module runs in a Windows PowerShell compatibility session and
    # the list comes back as text without names, so there the names are read inside that session.
    param([string[]]$Name, [bool]$WithManagementTools)
    $ReadNames = {
        param([string[]]$Name, [bool]$WithManagementTools)
        $Preview = Uninstall-WindowsFeature -Name $Name -IncludeManagementTools:$WithManagementTools -WhatIf
        $Preview.FeatureResult | Where-Object { $_ -and $_.Name } | ForEach-Object { [string]$_.Name }
    }
    $CompatSession = Get-PSSession -Name WinPSCompatSession -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($CompatSession) {
        return @(Invoke-Command -Session $CompatSession -ScriptBlock $ReadNames -ArgumentList (, $Name), $WithManagementTools)
    }
    return @(& $ReadNames -Name $Name -WithManagementTools $WithManagementTools)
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

# ProductType: 1 = client, 2 = domain controller, 3 = member or standalone server.
$ProductType = (Get-CimInstance -ClassName Win32_OperatingSystem -Verbose:$false).ProductType
if ($ProductType -eq 1) {
    throw "This script is for Windows Server only (ServerManager module). On Windows client use Disable-WindowsOptionalFeature."
}
$IsDomainController = $ProductType -eq 2
$RefusalHint = 'Nothing was removed. If this removal is intended, use Uninstall-WindowsFeature directly.'

$Names = @($FeatureName -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
$Blocked = @($Names | Where-Object { Test-ProtectedFeature -Name $_ -IsDomainController $IsDomainController })
if ($Blocked) {
    throw "Refusing to remove protected feature(s): $($Blocked -join ', '). $RefusalHint"
}
if (-not (Get-Command -Name Uninstall-WindowsFeature -ErrorAction SilentlyContinue)) {
    throw "Uninstall-WindowsFeature is not available on $ComputerName (ServerManager module missing). This script is for Windows Server."
}

$AllFeatures = @(Get-WindowsFeature -Verbose:$false)
$Features = @($AllFeatures | Where-Object { $Names -contains $_.Name })
$Unknown = @($Names | Where-Object { $Features.Name -notcontains $_ })
if ($Unknown) {
    throw "Unknown feature(s): $($Unknown -join ', '). Use the Name column of Get-WindowsFeature, not the display name."
}

$ToRemove = New-Object System.Collections.Generic.List[object]
foreach ($Feature in $Features) {
    $State = [string]$Feature.InstallState
    if ($State -eq 'UninstallPending') {
        ConvertTo-FeatureRecord -Feature $Feature -Result 'RemovedPendingRestart' -RebootRequired $true -Message 'Already removed; a restart is needed to finish.'
    }
    elseif ($Feature.Installed) {
        $ToRemove.Add($Feature)
    }
    else {
        ConvertTo-FeatureRecord -Feature $Feature -Result 'NotInstalled' -Message 'Not installed.'
    }
}
if ($ToRemove.Count -eq 0) {
    return
}
$RemoveNames = @($ToRemove | ForEach-Object { $_.Name })

# What goes with the removal, from two sources. First the feature tree: installed sub-features and
# features that depend on the removal set, transitively.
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

# Then Windows itself: its -WhatIf pass returns the features it would remove and changes nothing.
$PreviewOk = $false
try {
    foreach ($PreviewName in @(Get-RemovalPreviewName -Name $RemoveNames -WithManagementTools ([bool]$IncludeManagementTools))) {
        $RemovalSet[$PreviewName] = $true
        $PreviewOk = $true
    }
}
catch {
    Write-Warning "Could not get the list of affected features from Uninstall-WindowsFeature -WhatIf: $($_.Exception.Message)"
}
if (-not $PreviewOk) {
    Write-Warning 'Windows did not list the features this removal affects; the dependent features below come from the feature tree and may be incomplete.'
}

$Dependents = @($RemovalSet.Keys | Where-Object { $RemoveNames -notcontains $_ } | Sort-Object)
$BlockedDependents = @($Dependents | Where-Object { Test-ProtectedFeature -Name $_ -IsDomainController $IsDomainController })
if ($BlockedDependents) {
    throw "Removing $($RemoveNames -join ', ') would also remove protected feature(s): $($BlockedDependents -join ', '). $RefusalHint"
}
$DependentFeatures = @($AllFeatures | Where-Object { $Dependents -contains $_.Name })

$Action = 'Remove Windows feature(s)'
if ($IncludeManagementTools) {
    $Action += ' and their management tools'
}
if ($Dependents) {
    $Action += "; this also removes: $($Dependents -join ', ')"
}
if (-not $PreviewOk) {
    $Action += '; other dependent role services or features may be removed too'
}
if (-not $PSCmdlet.ShouldProcess("$($RemoveNames -join ', ') on $ComputerName", $Action)) {
    $Skipped = 'Skipped: not confirmed.'
    $SkippedDependent = 'Skipped: not confirmed.'
    if ($WhatIfPreference) {
        $Skipped = 'WhatIf: would remove the feature'
        if ($IncludeManagementTools) {
            $Skipped += ' and its management tools'
        }
        $Skipped += '.'
        $SkippedDependent = "WhatIf: would remove the feature, because it depends on $($RemoveNames -join ', ')."
    }
    foreach ($Feature in $ToRemove) {
        ConvertTo-FeatureRecord -Feature $Feature -Result 'Installed' -Message $Skipped
    }
    foreach ($Feature in $DependentFeatures) {
        ConvertTo-FeatureRecord -Feature $Feature -Result 'Installed' -Message $SkippedDependent
    }
    return
}

Write-VerboseLog "Removing $($RemoveNames -join ', ')."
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
$RebootRequired = $RestartNeeded -ne 'No'
$RestartText = ''
if ($RestartNeeded -eq 'Yes') {
    $RestartText = ' A restart is needed to finish.'
    Write-Warning "A restart is needed to finish removing $($RemoveNames -join ', ')."
}
elseif ($RebootRequired) {
    $RestartText = ' Windows reports that a restart may be needed to finish.'
    Write-Warning 'Windows reports that a restart may be needed to finish the removal.'
}

# What was removed is read from the feature states before and after, not from the result object:
# in PowerShell 7 its FeatureResult list arrives as text without names (see Get-RemovalPreviewName).
# This also shows every dependent feature that went with the removal.
$InstalledStates = @('Installed', 'InstallPending')
$StateBefore = @{}
foreach ($Feature in $AllFeatures) {
    $StateBefore[$Feature.Name] = [string]$Feature.InstallState
}
$Confirmed = @(Get-WindowsFeature -Verbose:$false | Where-Object {
        $InstalledStates -contains $StateBefore[$_.Name] -and $InstalledStates -notcontains [string]$_.InstallState
    })
$ConfirmedNames = @($Confirmed | ForEach-Object { $_.Name })
foreach ($Item in $Confirmed) {
    ConvertTo-FeatureRecord -Feature $Item -Result 'Removed' -Changed $true -RebootRequired $RebootRequired -Message "Removed.$RestartText"
}

# A requested feature that is still installed is reported as it is, never as Removed.
$Unconfirmed = @($ToRemove | Where-Object { $ConfirmedNames -notcontains $_.Name })
$NotDone = @()
if ($Unconfirmed) {
    foreach ($Feature in @(Get-WindowsFeature -Name @($Unconfirmed | ForEach-Object { $_.Name }) -Verbose:$false)) {
        $State = [string]$Feature.InstallState
        $NotDone += "$($Feature.Name) ($State)"
        ConvertTo-FeatureRecord -Feature $Feature -Result 'Installed' -RebootRequired $RebootRequired -Message "Not removed: Windows reported success but the feature's state is $State."
    }
}
if ($NotDone) {
    throw "Uninstall-WindowsFeature reported success, but these features are still installed: $($NotDone -join ', '). See $env:SystemRoot\Logs\DISM\dism.log."
}
