#requires -Version 5.1

<#
.SYNOPSIS
Installs or updates DSC v3 (dsc.exe) from the official GitHub release zip.
.DESCRIPTION
Installs dsc.exe into -InstallPath and adds that folder to the machine PATH. If an older
version is installed there, it is replaced; if the same version is installed, nothing
changes (Changed = $false). Run as administrator.

By default it asks GitHub for the latest stable release (no previews) of PowerShell/DSC and
downloads the zip for this CPU (x64 or ARM64). The download is refused unless its SHA256
matches the hash GitHub publishes for that file, or -Sha256 if you give one. For servers
without internet access, download the zip elsewhere and use -Path with -Sha256.

winget is not used, even when it is available: the winget/Microsoft Store (MSIX) build
can't run the DISM-based resources (Microsoft.Windows/WindowsFeatureList) that server
configurations need. If an MSIX copy is found, the script warns, because it may come
first on PATH for that user. Remove it with: winget uninstall --id Microsoft.DSC

Returns one object: Version, PreviousVersion, Action (Installed, Updated or None), Source,
Sha256, InstallPath, PathUpdated and Changed. Open a new session to pick up the PATH change.
.PARAMETER Version
Release to install, for example 3.3.0. Default: the latest stable release.
.PARAMETER Path
Local release zip to install instead of downloading, for example
DSC-3.3.0-x86_64-pc-windows-msvc.zip. Requires -Sha256.
.PARAMETER Sha256
Expected SHA256 of the zip. Required with -Path. When downloading, it must match the hash
GitHub publishes, and it is required if GitHub publishes none.
.PARAMETER InstallPath
Folder for dsc.exe and its resources. Default: C:\Program Files\DSC.
.EXAMPLE
.\Install-DscV3.ps1 -WhatIf
.EXAMPLE
.\Install-DscV3.ps1 -Version 3.3.0
.EXAMPLE
.\Install-DscV3.ps1 -Path .\DSC-3.3.0-x86_64-pc-windows-msvc.zip -Sha256 <hash from the release page>
#>
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Online')]
[OutputType([pscustomobject])]
param(
    [Parameter(ParameterSetName = 'Online')]
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$Version,

    [Parameter(Mandatory, ParameterSetName = 'Offline')]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$Path,

    [Parameter(ParameterSetName = 'Online')]
    [Parameter(Mandatory, ParameterSetName = 'Offline')]
    [ValidatePattern('^[A-Fa-f0-9]{64}$')]
    [string]$Sha256,

    [ValidateNotNullOrEmpty()]
    [string]$InstallPath = (Join-Path $env:ProgramFiles 'DSC')
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version 2.0

$ComputerName = [System.Environment]::MachineName
$InstallPath = [System.IO.Path]::GetFullPath($InstallPath).TrimEnd('\')
$EnvironmentKeyPath = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'

function Get-InstalledDscVersion {
    param([string]$Folder)

    $Exe = Join-Path $Folder 'dsc.exe'
    if (-not (Test-Path -LiteralPath $Exe)) {
        return $null
    }
    $Text = (& $Exe --version 2>$null) -join ' '
    if ($Text -match '(\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?)') {
        return $Matches[1]
    }
    'Unknown'
}

function Get-MachinePath {
    # Read without expanding, so entries such as %SystemRoot% are kept as they are.
    $Key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($EnvironmentKeyPath, $false)
    try {
        [string]$Key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    }
    finally {
        $Key.Dispose()
    }
}

function Test-PathEntry {
    param([string]$PathText, [string]$Folder)

    @($PathText -split ';' | Where-Object { $_.Trim().TrimEnd('\') -ieq $Folder }).Count -gt 0
}

function Assert-Administrator {
    $Principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script as administrator: it writes to Program Files and the machine PATH.'
    }
}

# CPU of the OS, also from a 32-bit PowerShell on 64-bit Windows.
$OsArchitecture = $env:PROCESSOR_ARCHITEW6432
if (-not $OsArchitecture) {
    $OsArchitecture = $env:PROCESSOR_ARCHITECTURE
}
$ReleaseArchitecture = switch ($OsArchitecture) {
    'AMD64' { 'x86_64' }
    'ARM64' { 'aarch64' }
    default { throw "DSC v3 has no Windows release for the $OsArchitecture processor architecture." }
}

foreach ($Command in @(Get-Command -Name dsc -CommandType Application -All -ErrorAction SilentlyContinue)) {
    if ($Command.Source -like '*\WindowsApps\*') {
        Write-Warning "An MSIX (winget/Store) copy of dsc.exe is installed at $($Command.Source). It can't run the DISM resources and may come first on PATH for that user. Remove it with: winget uninstall --id Microsoft.DSC"
    }
}

# Work out the target release, its zip and its expected hash.
$DownloadUrl = $null
if ($PSCmdlet.ParameterSetName -eq 'Offline') {
    $ZipPath = (Resolve-Path -LiteralPath $Path).ProviderPath
    $ZipName = Split-Path -Leaf $ZipPath
    if ($ZipName -notmatch '^DSC-(\d+\.\d+\.\d+)-(x86_64|aarch64)-pc-windows-msvc\.zip$') {
        throw "'$ZipName' doesn't look like a DSC Windows release zip (DSC-<version>-<arch>-pc-windows-msvc.zip)."
    }
    $TargetVersion = $Matches[1]
    if ($Matches[2] -ne $ReleaseArchitecture) {
        throw "'$ZipName' is for $($Matches[2]), but this machine needs $ReleaseArchitecture."
    }
    $ExpectedHash = $Sha256.ToUpperInvariant()
    $Source = $ZipPath
}
else {
    # Windows PowerShell 5.1 on older servers may not offer TLS 1.2 by default; GitHub requires it.
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $ApiUrl = 'https://api.github.com/repos/PowerShell/DSC/releases/latest'
    if ($Version) {
        $ApiUrl = "https://api.github.com/repos/PowerShell/DSC/releases/tags/v$Version"
    }
    try {
        $Release = Invoke-RestMethod -Uri $ApiUrl -Headers @{ Accept = 'application/vnd.github+json' } -UseBasicParsing
    }
    catch {
        throw "Could not read the DSC release from GitHub ($ApiUrl): $($_.Exception.Message). Without internet access, use -Path and -Sha256."
    }
    $TargetVersion = ([string]$Release.tag_name).TrimStart('v')
    if ($TargetVersion -notmatch '^\d+\.\d+\.\d+$') {
        throw "GitHub returned the release '$($Release.tag_name)', which isn't a stable version number."
    }
    $ZipName = "DSC-$TargetVersion-$ReleaseArchitecture-pc-windows-msvc.zip"
    $Asset = @($Release.assets | Where-Object { $_.name -eq $ZipName }) | Select-Object -First 1
    if ($null -eq $Asset) {
        throw "Release $TargetVersion has no $ZipName."
    }
    $DownloadUrl = [string]$Asset.browser_download_url
    if ($DownloadUrl -notmatch '^https://github\.com/PowerShell/DSC/releases/download/') {
        throw "Unexpected download URL for $ZipName : $DownloadUrl"
    }

    $PublishedHash = $null
    if ($Asset.PSObject.Properties['digest'] -and ([string]$Asset.digest) -match '^sha256:([A-Fa-f0-9]{64})$') {
        $PublishedHash = $Matches[1].ToUpperInvariant()
    }
    if ($Sha256 -and $PublishedHash -and $Sha256.ToUpperInvariant() -ne $PublishedHash) {
        throw "-Sha256 doesn't match the hash GitHub publishes for $ZipName ($PublishedHash)."
    }
    if (-not $PublishedHash -and -not $Sha256) {
        throw "GitHub publishes no SHA256 for $ZipName, so the download can't be verified. Pass -Sha256 with the hash from the release page."
    }
    $ExpectedHash = $PublishedHash
    if (-not $ExpectedHash) {
        $ExpectedHash = $Sha256.ToUpperInvariant()
    }
    $Source = $DownloadUrl
}

$PreviousVersion = Get-InstalledDscVersion -Folder $InstallPath
$PathText = Get-MachinePath
$NeedsBinaries = $PreviousVersion -ne $TargetVersion
$NeedsPath = -not (Test-PathEntry -PathText $PathText -Folder $InstallPath)

$Action = 'None'
if ($NeedsBinaries -and $PreviousVersion) {
    $Action = 'Updated'
}
elseif ($NeedsBinaries) {
    $Action = 'Installed'
}
if ($PreviousVersion -and $NeedsBinaries -and $PreviousVersion -ne 'Unknown' -and $PreviousVersion -notmatch '-') {
    if ([version]$PreviousVersion -gt [version]$TargetVersion) {
        Write-Warning "DSC $PreviousVersion is installed; this replaces it with the older $TargetVersion."
    }
}

$BinariesChanged = $false
$PathChanged = $false
if ($NeedsBinaries) {
    $Description = "Install DSC $TargetVersion from $Source"
    if ($PreviousVersion) {
        $Description = "Replace DSC $PreviousVersion with $TargetVersion from $Source"
    }
    if ($PSCmdlet.ShouldProcess($InstallPath, $Description)) {
        Assert-Administrator
        $WorkFolder = Join-Path ([System.IO.Path]::GetTempPath()) ("DscV3-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $WorkFolder | Out-Null
        try {
            if ($DownloadUrl) {
                $ZipPath = Join-Path $WorkFolder $ZipName
                Invoke-WebRequest -Uri $DownloadUrl -OutFile $ZipPath -UseBasicParsing
            }
            $ActualHash = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToUpperInvariant()
            if ($ActualHash -ne $ExpectedHash) {
                throw "SHA256 mismatch for $ZipName : expected $ExpectedHash, got $ActualHash. Nothing was installed."
            }
            $ExtractFolder = Join-Path $WorkFolder 'extract'
            Expand-Archive -LiteralPath $ZipPath -DestinationPath $ExtractFolder
            $ExtractedExe = Get-ChildItem -LiteralPath $ExtractFolder -Filter 'dsc.exe' -Recurse -File | Select-Object -First 1
            if ($null -eq $ExtractedExe) {
                throw "$ZipName contains no dsc.exe. Nothing was installed."
            }

            # Swap folders so a failed copy leaves the previous version in place.
            $ParentFolder = Split-Path -Parent $InstallPath
            if (-not (Test-Path -LiteralPath $ParentFolder)) {
                New-Item -ItemType Directory -Path $ParentFolder | Out-Null
            }
            $StagingFolder = "$InstallPath.new"
            $BackupFolder = "$InstallPath.old"
            foreach ($Folder in @($StagingFolder, $BackupFolder)) {
                if (Test-Path -LiteralPath $Folder) {
                    Remove-Item -LiteralPath $Folder -Recurse -Force
                }
            }
            Copy-Item -Path (Join-Path $ExtractedExe.DirectoryName '*') -Destination (New-Item -ItemType Directory -Path $StagingFolder).FullName -Recurse
            if (Test-Path -LiteralPath $InstallPath) {
                Move-Item -LiteralPath $InstallPath -Destination $BackupFolder
            }
            try {
                Move-Item -LiteralPath $StagingFolder -Destination $InstallPath
            }
            catch {
                if (Test-Path -LiteralPath $BackupFolder) {
                    Move-Item -LiteralPath $BackupFolder -Destination $InstallPath
                }
                throw
            }
            if (Test-Path -LiteralPath $BackupFolder) {
                Remove-Item -LiteralPath $BackupFolder -Recurse -Force
            }
            $BinariesChanged = $true
        }
        finally {
            Remove-Item -LiteralPath $WorkFolder -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

if ($NeedsPath -and $PSCmdlet.ShouldProcess('machine PATH', "Add $InstallPath")) {
    Assert-Administrator
    $Key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($EnvironmentKeyPath, $true)
    try {
        $NewPathText = $PathText.TrimEnd(';') + ';' + $InstallPath
        $Key.SetValue('Path', $NewPathText, [Microsoft.Win32.RegistryValueKind]::ExpandString)
    }
    finally {
        $Key.Dispose()
    }
    if (-not (Test-PathEntry -PathText $env:Path -Folder $InstallPath)) {
        $env:Path = $env:Path.TrimEnd(';') + ';' + $InstallPath
    }
    $PathChanged = $true
}

$CurrentVersion = $PreviousVersion
if ($BinariesChanged) {
    $CurrentVersion = Get-InstalledDscVersion -Folder $InstallPath
    if ($CurrentVersion -ne $TargetVersion) {
        throw "Installed DSC reports version '$CurrentVersion', expected $TargetVersion."
    }
}
if (-not $BinariesChanged) {
    # Up to date, or skipped by -WhatIf / -Confirm.
    $Action = 'None'
}

[pscustomobject]@{
    ComputerName    = $ComputerName
    Version         = $CurrentVersion
    TargetVersion   = $TargetVersion
    PreviousVersion = $PreviousVersion
    Action          = $Action
    Source          = $Source
    Sha256          = $ExpectedHash
    InstallPath     = $InstallPath
    PathUpdated     = $PathChanged
    Changed         = ($BinariesChanged -or $PathChanged)
}
