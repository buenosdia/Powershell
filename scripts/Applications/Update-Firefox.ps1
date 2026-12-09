#requires -Version 5.1

<#
.SYNOPSIS
Upgrades an existing Mozilla Firefox installation to the latest 64-bit release of its channel.
.DESCRIPTION
Runs Install-Firefox.ps1 -UpgradeOnly from the same folder with every parameter given here,
including -WhatIf, -Confirm and -Verbose. Firefox is upgraded when it is installed and
older than the latest release; it is never installed when missing (Action = 'NotInstalled',
Changed = $false). See Install-Firefox.ps1 for the checks, the output object and the
parameters. Keep both scripts in the same folder.
.PARAMETER Channel
Release or ESR. Default: the channel that is installed. A different channel is refused.
.PARAMETER Language
Firefox installer locale code, such as en-US (default).
.PARAMETER InstallerPath
Path to an already downloaded Firefox Setup <version>.msi of the same channel.
.PARAMETER Proxy
Proxy server URI for the release lookup and the download.
.PARAMETER ProxyCredential
Credential for -Proxy. Without it, your Windows credentials are offered to the proxy.
.PARAMETER TimeoutMinutes
How long to wait for msiexec before failing. Default: 60.
.EXAMPLE
.\Update-Firefox.ps1 -WhatIf
.EXAMPLE
.\Update-Firefox.ps1 -Channel ESR -Verbose
#>
[CmdletBinding(SupportsShouldProcess)]
[OutputType([pscustomobject])]
param(
    [ValidateSet('Release', 'ESR')]
    [string]$Channel,

    [ValidatePattern('^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*$')]
    [string]$Language = 'en-US',

    [ValidateNotNullOrEmpty()]
    [string]$InstallerPath,

    [uri]$Proxy,

    [pscredential]$ProxyCredential,

    [ValidateRange(1, 1440)]
    [int]$TimeoutMinutes = 60
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

function Write-VerboseLog {
    # Verbose text with the date and computer name, so logs from several servers can be merged.
    param([string]$Message)
    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
}

$InstallScript = Join-Path $PSScriptRoot 'Install-Firefox.ps1'
if (-not (Test-Path -LiteralPath $InstallScript -PathType Leaf)) {
    throw "Install-Firefox.ps1 was not found next to this script ($PSScriptRoot)."
}

# Forward every bound parameter, including -WhatIf, -Confirm and -Verbose.
$Forward = @{}
foreach ($Key in $PSBoundParameters.Keys) {
    $Forward[$Key] = $PSBoundParameters[$Key]
}
Write-VerboseLog "Running $InstallScript -UpgradeOnly"
& $InstallScript @Forward -UpgradeOnly
