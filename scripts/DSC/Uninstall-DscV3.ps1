#requires -Version 5.1

<#
.SYNOPSIS
Removes DSC v3 (dsc.exe) installed by Install-DscV3.ps1.
.DESCRIPTION
Deletes -InstallPath and removes it from the machine PATH. Run as administrator. The folder
is only deleted if it contains dsc.exe, so a wrong path can't remove something else. If DSC
is already gone, nothing changes (Changed = $false).

It doesn't remove an MSIX (winget/Store) copy; the script warns if it finds one. Remove that
with: winget uninstall --id Microsoft.DSC

Returns one object: PreviousVersion, InstallPath, FolderRemoved, PathUpdated and Changed.
.PARAMETER InstallPath
Folder DSC was installed to. Default: C:\Program Files\DSC.
.EXAMPLE
.\Uninstall-DscV3.ps1 -WhatIf
.EXAMPLE
.\Uninstall-DscV3.ps1 -Confirm:$false
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
[OutputType([pscustomobject])]
param(
    [ValidateNotNullOrEmpty()]
    [string]$InstallPath = (Join-Path $env:ProgramFiles 'DSC')
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$ComputerName = [System.Environment]::MachineName
$InstallPath = [System.IO.Path]::GetFullPath($InstallPath).TrimEnd('\')
$EnvironmentKeyPath = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'

function Assert-Administrator {
    $Principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script as administrator: it writes to Program Files and the machine PATH.'
    }
}

foreach ($Command in @(Get-Command -Name dsc -CommandType Application -All -ErrorAction SilentlyContinue)) {
    if ($Command.Source -like '*\WindowsApps\*') {
        Write-Warning "An MSIX (winget/Store) copy of dsc.exe is also installed at $($Command.Source); this script doesn't remove it. Use: winget uninstall --id Microsoft.DSC"
    }
}

$Exe = Join-Path $InstallPath 'dsc.exe'
$PreviousVersion = $null
if (Test-Path -LiteralPath $Exe) {
    $Text = (& $Exe --version 2>$null) -join ' '
    $PreviousVersion = 'Unknown'
    if ($Text -match '(\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?)') {
        $PreviousVersion = $Matches[1]
    }
}
elseif (Test-Path -LiteralPath $InstallPath) {
    Write-Warning "$InstallPath exists but contains no dsc.exe, so it was left alone."
}

$FolderRemoved = $false
if ($PreviousVersion -and $PSCmdlet.ShouldProcess($InstallPath, "Remove DSC $PreviousVersion")) {
    Assert-Administrator
    Remove-Item -LiteralPath $InstallPath -Recurse -Force
    $FolderRemoved = $true
}

# Read and write without expanding, so entries such as %SystemRoot% are kept as they are.
$Key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($EnvironmentKeyPath, $false)
try {
    $PathText = [string]$Key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
}
finally {
    $Key.Dispose()
}
$Entries = @($PathText -split ';')
$KeptEntries = @($Entries | Where-Object { $_.Trim().TrimEnd('\') -ine $InstallPath })

$PathChanged = $false
if ($KeptEntries.Count -ne $Entries.Count -and $PSCmdlet.ShouldProcess('machine PATH', "Remove $InstallPath")) {
    Assert-Administrator
    $WriteKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($EnvironmentKeyPath, $true)
    try {
        $WriteKey.SetValue('Path', ($KeptEntries -join ';'), [Microsoft.Win32.RegistryValueKind]::ExpandString)
    }
    finally {
        $WriteKey.Dispose()
    }
    $env:Path = (@($env:Path -split ';' | Where-Object { $_.Trim().TrimEnd('\') -ine $InstallPath }) -join ';')
    $PathChanged = $true
}

[pscustomobject]@{
    ComputerName    = $ComputerName
    PreviousVersion = $PreviousVersion
    InstallPath     = $InstallPath
    FolderRemoved   = $FolderRemoved
    PathUpdated     = $PathChanged
    Changed         = ($FolderRemoved -or $PathChanged)
}
