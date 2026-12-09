#requires -Version 5.1

<#
.SYNOPSIS
Upgrades an existing Notepad++ installation to the latest 64-bit release.
.DESCRIPTION
Runs Install-NotepadPlusPlus.ps1 -UpgradeOnly from the same folder with every parameter given here,
including -WhatIf, -Confirm and -Verbose. Notepad++ is upgraded when it is installed and
older than the latest release; it is never installed when missing (Action = 'NotInstalled',
Changed = $false). See Install-NotepadPlusPlus.ps1 for the checks, the output object and the
parameters. Keep both scripts in the same folder.
.PARAMETER NoUpdater
Pass /noUpdater to the installer to disable the built-in WinGUp updater.
.PARAMETER InstallerPath
Path to an already downloaded npp.<version>.Installer.x64.exe.
.PARAMETER Proxy
Proxy server URI for the release lookup and the download.
.PARAMETER ProxyCredential
Credential for -Proxy. Without it, your Windows credentials are offered to the proxy.
.PARAMETER TimeoutMinutes
How long to wait for the installer before failing. Default: 30.
.EXAMPLE
.\Update-NotepadPlusPlus.ps1 -WhatIf
.EXAMPLE
.\Update-NotepadPlusPlus.ps1 -NoUpdater -Verbose
#>
[CmdletBinding(SupportsShouldProcess)]
[OutputType([pscustomobject])]
param(
    [switch]$NoUpdater,

    [ValidateNotNullOrEmpty()]
    [string]$InstallerPath,

    [uri]$Proxy,

    [pscredential]$ProxyCredential,

    [ValidateRange(1, 1440)]
    [int]$TimeoutMinutes = 30
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

function Write-VerboseLog {
    # Verbose text with the date and computer name, so logs from several servers can be merged.
    param([string]$Message)
    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
}

$InstallScript = Join-Path $PSScriptRoot 'Install-NotepadPlusPlus.ps1'
if (-not (Test-Path -LiteralPath $InstallScript -PathType Leaf)) {
    throw "Install-NotepadPlusPlus.ps1 was not found next to this script ($PSScriptRoot)."
}

# Forward every bound parameter, including -WhatIf, -Confirm and -Verbose.
$Forward = @{}
foreach ($Key in $PSBoundParameters.Keys) {
    $Forward[$Key] = $PSBoundParameters[$Key]
}
Write-VerboseLog "Running $InstallScript -UpgradeOnly"
& $InstallScript @Forward -UpgradeOnly
