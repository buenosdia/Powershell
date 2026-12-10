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
With -ComputerName, a path on each server; a share works only if the server's computer account can read it.
.PARAMETER Proxy
Proxy server URI for the release lookup and the download.
.PARAMETER ProxyCredential
Credential for -Proxy. Without it, your Windows credentials are offered to the proxy.
With -ComputerName, give it: your Windows credentials can't be passed on from the server.
.PARAMETER RegisterDefaultAgent
Also register Firefox's default browser agent task (off by default; see Install-Firefox.ps1).
.PARAMETER TimeoutMinutes
How long to wait for msiexec before failing. Default: 60.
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
.\Update-Firefox.ps1 -WhatIf
.EXAMPLE
.\Update-Firefox.ps1 -Channel ESR -Verbose
.EXAMPLE
.\Update-Firefox.ps1 -ComputerName web01, web02 -UseSSL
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

    [switch]$RegisterDefaultAgent,

    [ValidateRange(1, 1440)]
    [int]$TimeoutMinutes = 60,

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
