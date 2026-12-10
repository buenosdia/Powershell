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
With -ComputerName, a path on each server; a share works only if the server's computer account can read it.
.PARAMETER LayoutPath
Folder for an offline layout: it is refreshed first and the upgrade runs from it (see
Install-Ssms.ps1).
With -ComputerName, a path on each server; a share works only if the server's computer account can read it.
.PARAMETER LayoutLanguage
Languages of the layout. Default: en-US.
.PARAMETER Proxy
Proxy server URI for the release lookup and the download.
.PARAMETER ProxyCredential
Credential for -Proxy. Without it, your Windows credentials are offered to the proxy.
With -ComputerName, give it: your Windows credentials can't be passed on from the server.
.PARAMETER TimeoutMinutes
How long to wait for the Visual Studio Installer before failing. Default: 180.
.PARAMETER ComputerName
Runs the script on these computers instead of this one, over PowerShell remoting, all at
once; this computer's own names run here. Values and paths are those on each server.
A computer that can't be reached or fails returns a row holding the error message;
after every row, one error lists the computers that failed.
.PARAMETER Credential
Account for the remote connections. Default: the current account. To pass one from
powershell.exe, use -Command, not -File.
.PARAMETER UseSSL
Connects to the servers over HTTPS (WinRM port 5986).
.PARAMETER ConfigurationName
Remoting endpoint on the servers, e.g. PowerShell.7 (administrators only). Default: the
server's default endpoint, Windows PowerShell 5.1.
.PARAMETER SessionOption
Options for the remote connections, from New-PSSessionOption. Default: no operation
time-out, so long installs aren't cut off.
.EXAMPLE
.\Update-Ssms.ps1 -WhatIf
.EXAMPLE
.\Update-Ssms.ps1 -MajorVersion 22 -Verbose
.EXAMPLE
.\Update-Ssms.ps1 -ComputerName sql01, sql02 -UseSSL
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
    [int]$TimeoutMinutes = 180,

    [string[]]$ComputerName,

    [pscredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [System.Management.Automation.Remoting.PSSessionOption]$SessionOption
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
