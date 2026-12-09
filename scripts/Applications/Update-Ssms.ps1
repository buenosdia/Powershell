#requires -Version 5.1

<#
.SYNOPSIS
Upgrades an existing SQL Server Management Studio (SSMS) installation to the latest build.
.DESCRIPTION
Runs Install-Ssms.ps1 -UpgradeOnly from the same folder with every parameter given here,
including -WhatIf, -Confirm and -Verbose. SSMS is upgraded when it is installed and
older than the latest release; it is never installed when missing (Action = 'NotInstalled',
Changed = $false). See Install-Ssms.ps1 for the checks, the output object and the
parameters. Keep both scripts in the same folder.
.PARAMETER MajorVersion
Major release branch of SSMS to upgrade (21 or later). Default: 22.
.PARAMETER NoWeb
Pass --noWeb to the bootstrapper; use it with -InstallerPath pointing into an offline layout.
.PARAMETER InstallerPath
Path to an already downloaded vs_SSMS.exe bootstrapper (run in place).
.PARAMETER LayoutPath
Folder for an offline layout: it is refreshed first and the upgrade runs from it (see
Install-Ssms.ps1).
.PARAMETER LayoutLanguage
Languages of the layout. Default: en-US.
.PARAMETER Proxy
Proxy server URI for the release lookup and the download.
.PARAMETER ProxyCredential
Credential for -Proxy. Without it, your Windows credentials are offered to the proxy.
.PARAMETER TimeoutMinutes
How long to wait for the Visual Studio Installer before failing. Default: 180.
.EXAMPLE
.\Update-Ssms.ps1 -WhatIf
.EXAMPLE
.\Update-Ssms.ps1 -MajorVersion 22 -Verbose
#>
[CmdletBinding(SupportsShouldProcess)]
[OutputType([pscustomobject])]
param(
    [ValidateRange(21, 99)]
    [int]$MajorVersion = 22,

    [switch]$NoWeb,

    [ValidateNotNullOrEmpty()]
    [string]$InstallerPath,

    [ValidateNotNullOrEmpty()]
    [string]$LayoutPath,

    [ValidatePattern('^[A-Za-z]{2,3}-[A-Za-z0-9]{2,8}$')]
    [string[]]$LayoutLanguage = @('en-US'),

    [uri]$Proxy,

    [pscredential]$ProxyCredential,

    [ValidateRange(1, 1440)]
    [int]$TimeoutMinutes = 180
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

function Write-VerboseLog {
    # Verbose text with the date and computer name, so logs from several servers can be merged.
    param([string]$Message)
    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
}

$InstallScript = Join-Path $PSScriptRoot 'Install-Ssms.ps1'
if (-not (Test-Path -LiteralPath $InstallScript -PathType Leaf)) {
    throw "Install-Ssms.ps1 was not found next to this script ($PSScriptRoot)."
}

# Forward every bound parameter, including -WhatIf, -Confirm and -Verbose.
$Forward = @{}
foreach ($Key in $PSBoundParameters.Keys) {
    $Forward[$Key] = $PSBoundParameters[$Key]
}
Write-VerboseLog "Running $InstallScript -UpgradeOnly"
& $InstallScript @Forward -UpgradeOnly
