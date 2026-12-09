#requires -Version 5.1

<#
.SYNOPSIS
Installs or updates DSC v3 (dsc.exe) from the official GitHub release zip.
.DESCRIPTION
Installs dsc.exe into -InstallPath and adds that folder to the machine PATH. If an older
version is installed there, the whole folder is replaced; if the same version is installed,
nothing changes (Changed = $false). Run as administrator; -WhatIf works without.

By default it asks GitHub for the latest stable release (no previews) of PowerShell/DSC and
downloads the zip for this CPU (x64 or ARM64). The download is refused unless its SHA256
matches the hash GitHub publishes for that file, or -Sha256 if you give one. For servers
without internet access, download the zip elsewhere and use -Path with -Sha256.

Things that may surprise you:
  - -InstallPath must be missing, empty, or an existing DSC folder (dsc.exe with its
    *.dsc.resource.json files). Anything else is refused, and so are system folders, because
    an update replaces everything in the folder. Keep your own resources somewhere else.
  - A custom -InstallPath goes on the machine PATH: only administrators should be able to
    write to it.
  - GitHub allows 60 anonymous API requests per hour per IP address. Behind a shared address,
    use -GitHubToken, or -Path and -Sha256.
  - After a PATH change, already-running programs and services keep the old PATH until they
    are restarted. New consoles get the new one.
  - winget is not used, even when it is available: the winget/Microsoft Store (MSIX) build
    can't run the DISM-based resources that server configurations need. If an MSIX copy is
    found, the script warns. Remove it with: winget uninstall --id Microsoft.DSC

Returns one object: Date, ComputerName, Version, TargetVersion, PreviousVersion, Action
(Installed, Updated or None), Source, Sha256, InstallPath, PathUpdated, Changed and Message.
.PARAMETER Version
Release to install, for example 3.3.0. Default: the latest stable release.
.PARAMETER Path
Local release zip to install instead of downloading, for example
DSC-3.3.0-x86_64-pc-windows-msvc.zip. Requires -Sha256. The hash is checked under -WhatIf too.
.PARAMETER Sha256
Expected SHA256 of the zip. Required with -Path. When downloading, it must match the hash
GitHub publishes, and it is required if GitHub publishes none.
.PARAMETER InstallPath
Folder for dsc.exe and its resources. Default: DSC under the 64-bit Program Files folder.
.PARAMETER Proxy
Proxy server for the GitHub requests, for example http://proxy.contoso.com:8080. Without
-ProxyCredential, your Windows account is used to sign in to the proxy.
.PARAMETER ProxyCredential
Account for -Proxy.
.PARAMETER GitHubToken
GitHub token (a SecureString) sent with the release lookup only, to get a higher rate limit.
It needs no permissions.
.EXAMPLE
.\Install-DscV3.ps1 -WhatIf
.EXAMPLE
.\Install-DscV3.ps1 -Version 3.3.0 -Proxy http://proxy.contoso.com:8080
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
    [ValidateNotNullOrEmpty()]
    [string]$Path,

    [Parameter(ParameterSetName = 'Online')]
    [Parameter(Mandatory, ParameterSetName = 'Offline')]
    [ValidatePattern('^[A-Fa-f0-9]{64}$')]
    [string]$Sha256,

    [ValidateNotNullOrEmpty()]
    [string]$InstallPath,

    [Parameter(ParameterSetName = 'Online')]
    [uri]$Proxy,

    [Parameter(ParameterSetName = 'Online')]
    [System.Management.Automation.PSCredential]$ProxyCredential,

    [Parameter(ParameterSetName = 'Online')]
    [securestring]$GitHubToken
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version 2.0

function Write-VerboseLog {
    # Verbose text with the date and computer name, so logs from several servers can be merged.
    param([string]$Message)
    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
}

function Get-Sha256Hash {
    # Not Get-FileHash: in Windows PowerShell 5.1 on Server 2022 it returns nothing under -WhatIf.
    param([string]$LiteralPath)

    $Stream = [System.IO.File]::OpenRead($LiteralPath)
    try {
        $Algorithm = [System.Security.Cryptography.SHA256]::Create()
        try {
            [System.BitConverter]::ToString($Algorithm.ComputeHash($Stream)).Replace('-', '')
        }
        finally {
            $Algorithm.Dispose()
        }
    }
    finally {
        $Stream.Dispose()
    }
}

function Test-ProtectedFolder {
    # True for folders that must never be replaced or deleted: drive roots, the Windows folder
    # and everything in it, and the Program Files, ProgramData and profile folders themselves.
    param([string]$Folder)

    if ($Folder -ieq [System.IO.Path]::GetPathRoot($Folder).TrimEnd('\')) {
        return $true
    }
    $WindowsFolder = $env:SystemRoot.TrimEnd('\')
    if ($Folder.StartsWith("$WindowsFolder\", [System.StringComparison]::OrdinalIgnoreCase)) {
        return $true
    }
    $ProtectedFolders = @(
        $WindowsFolder, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432,
        $env:CommonProgramFiles, ${env:CommonProgramFiles(x86)}, $env:CommonProgramW6432,
        $env:ProgramData, $env:USERPROFILE, $env:PUBLIC, (Join-Path $env:SystemDrive 'Users')
    ) | Where-Object { $_ }
    foreach ($ProtectedFolder in $ProtectedFolders) {
        if ($Folder -ieq $ProtectedFolder.TrimEnd('\')) {
            return $true
        }
    }
    $false
}

function Test-DscInstallFolder {
    # A DSC install has dsc.exe and at least one resource manifest beside it.
    param([string]$Folder)

    if (-not (Test-Path -LiteralPath (Join-Path $Folder 'dsc.exe') -PathType Leaf)) {
        return $false
    }
    @(Get-ChildItem -LiteralPath $Folder -Filter '*.dsc.resource.json' -File | Select-Object -First 1).Count -gt 0
}

function Get-InstalledDscVersion {
    # $null when the folder holds no DSC install; 'Unknown' when dsc.exe can't report a version.
    param([string]$Folder)

    if (-not (Test-Path -LiteralPath $Folder -PathType Container) -or -not (Test-DscInstallFolder -Folder $Folder)) {
        return $null
    }
    # 'Continue' so text on stderr doesn't become a terminating error in Windows PowerShell 5.1.
    $ErrorActionPreference = 'Continue'
    try {
        $VersionText = (& (Join-Path $Folder 'dsc.exe') --version 2>$null) -join ' '
    }
    catch {
        Write-VerboseLog "dsc.exe in $Folder could not be run: $($_.Exception.Message)"
        return 'Unknown'
    }
    if ($VersionText -match '(\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?)') {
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
    # Compares one PATH entry with a folder, after expanding variables and removing quotes.
    param([string]$Entry, [string]$Folder)

    $EntryFolder = [System.Environment]::ExpandEnvironmentVariables($Entry).Trim().Trim('"').TrimEnd('\')
    $EntryFolder -ieq $Folder
}

function Send-EnvironmentChange {
    # Tells running programs (Explorer first of all) that the environment changed, so new
    # consoles get the new PATH without signing out.
    try {
        if (-not ('DscV3.NativeMethods' -as [type])) {
            Add-Type -Namespace DscV3 -Name NativeMethods -MemberDefinition @'
[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
'@
        }
        $BroadcastResult = [UIntPtr]::Zero
        # HWND_BROADCAST, WM_SETTINGCHANGE, SMTO_ABORTIFHUNG, 5 seconds per window.
        [void][DscV3.NativeMethods]::SendMessageTimeout([IntPtr]0xffff, 0x1A, [UIntPtr]::Zero, 'Environment', 2, 5000, [ref]$BroadcastResult)
    }
    catch {
        Write-Warning "The PATH was changed, but running programs could not be told about it: $($_.Exception.Message). Sign out and in to pick it up."
    }
}

function Assert-Administrator {
    $Principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script as administrator: it writes to Program Files and the machine PATH.'
    }
}

$EnvironmentKeyPath = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'

# The 64-bit Program Files folder, also from a 32-bit PowerShell on 64-bit Windows.
$ProgramFilesFolder = $env:ProgramW6432
if (-not $ProgramFilesFolder) {
    $ProgramFilesFolder = $env:ProgramFiles
}
if (-not $InstallPath) {
    $InstallPath = Join-Path $ProgramFilesFolder 'DSC'
}
$InstallPath = [System.IO.Path]::GetFullPath($InstallPath).TrimEnd('\')

# Refuse a target this script must not replace, before anything else happens.
if (Test-ProtectedFolder -Folder $InstallPath) {
    throw "-InstallPath '$InstallPath' is a drive root or a system folder. Choose a folder of its own for DSC, for example '$(Join-Path $ProgramFilesFolder 'DSC')'."
}
if (Test-Path -LiteralPath $InstallPath -PathType Leaf) {
    throw "-InstallPath '$InstallPath' is a file, not a folder."
}
if ((Test-Path -LiteralPath $InstallPath) -and -not (Test-DscInstallFolder -Folder $InstallPath)) {
    if (@(Get-ChildItem -LiteralPath $InstallPath -Force | Select-Object -First 1).Count -gt 0) {
        throw "-InstallPath '$InstallPath' already contains files that aren't a DSC install (no dsc.exe with *.dsc.resource.json files). An install replaces the whole folder, so it was refused. Choose an empty or new folder."
    }
}
if (-not $InstallPath.StartsWith("$ProgramFilesFolder\", [System.StringComparison]::OrdinalIgnoreCase)) {
    Write-Warning "$InstallPath is outside Program Files and goes on the machine PATH. Make sure only administrators can write to it."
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
        Write-Warning "An MSIX (winget/Store) copy of dsc.exe is installed at $($Command.Source). It can't run the DISM resources, and it is the one that runs wherever the machine PATH entry is missing. Remove it with: winget uninstall --id Microsoft.DSC"
    }
}

# Work out the target release, its zip and its expected hash.
$DownloadUrl = $null
$WebParameter = @{ UseBasicParsing = $true }
if ($PSCmdlet.ParameterSetName -eq 'Offline') {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Zip file not found: $Path"
    }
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
    # Checked here, so -WhatIf also finds a wrong hash.
    $ActualHash = Get-Sha256Hash -LiteralPath $ZipPath
    if ($ActualHash -ne $ExpectedHash) {
        throw "SHA256 mismatch for $ZipName : expected $ExpectedHash, got $ActualHash. Nothing was installed."
    }
    $Source = $ZipPath
}
else {
    if ($ProxyCredential -and -not $Proxy) {
        throw '-ProxyCredential needs -Proxy.'
    }
    if ($Proxy) {
        $WebParameter['Proxy'] = $Proxy
        if ($ProxyCredential) {
            $WebParameter['ProxyCredential'] = $ProxyCredential
        }
        else {
            $WebParameter['ProxyUseDefaultCredentials'] = $true
        }
    }
    # Windows PowerShell 5.1 on older servers may not offer TLS 1.2 by default; GitHub requires it.
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $ApiUrl = 'https://api.github.com/repos/PowerShell/DSC/releases/latest'
    if ($Version) {
        $ApiUrl = "https://api.github.com/repos/PowerShell/DSC/releases/tags/v$Version"
    }
    $ApiHeader = @{ Accept = 'application/vnd.github+json' }
    if ($GitHubToken) {
        $ApiHeader['Authorization'] = 'Bearer ' + (New-Object System.Net.NetworkCredential('', $GitHubToken)).Password
    }
    Write-VerboseLog "Reading $ApiUrl"
    try {
        $Release = Invoke-RestMethod -Uri $ApiUrl -Headers $ApiHeader @WebParameter
    }
    catch {
        throw "Could not read the DSC release from GitHub ($ApiUrl): $($_.Exception.Message). GitHub allows 60 anonymous requests per hour per IP address (use -GitHubToken for more); a proxy needs -Proxy; without internet access, use -Path and -Sha256."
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
$NeedsPath = @($PathText -split ';' | Where-Object { Test-PathEntry -Entry $_ -Folder $InstallPath }).Count -eq 0
Write-VerboseLog "Installed: '$PreviousVersion'; target: $TargetVersion; on the machine PATH: $(-not $NeedsPath)"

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
$DoneList = New-Object System.Collections.Generic.List[string]
$WouldList = New-Object System.Collections.Generic.List[string]
$SkippedList = New-Object System.Collections.Generic.List[string]

if ($NeedsBinaries) {
    $ActionText = "install DSC $TargetVersion in $InstallPath"
    if ($PreviousVersion) {
        $ActionText = "replace DSC $PreviousVersion with $TargetVersion in $InstallPath (everything in that folder is replaced)"
    }
    if ($PSCmdlet.ShouldProcess($InstallPath, "$ActionText, from $Source")) {
        Assert-Administrator
        $Suffix = [guid]::NewGuid().ToString('N').Substring(0, 8)
        $WorkFolder = Join-Path ([System.IO.Path]::GetTempPath()) "DscV3-$Suffix"
        $StagingFolder = "$InstallPath.new-$Suffix"
        $BackupFolder = "$InstallPath.old-$Suffix"
        New-Item -ItemType Directory -Path $WorkFolder | Out-Null
        try {
            if ($DownloadUrl) {
                $ZipPath = Join-Path $WorkFolder $ZipName
                Write-VerboseLog "Downloading $DownloadUrl"
                Invoke-WebRequest -Uri $DownloadUrl -OutFile $ZipPath @WebParameter
                $ActualHash = Get-Sha256Hash -LiteralPath $ZipPath
                if ($ActualHash -ne $ExpectedHash) {
                    throw "SHA256 mismatch for $ZipName : expected $ExpectedHash, got $ActualHash. Nothing was installed."
                }
            }
            $ExtractFolder = Join-Path $WorkFolder 'extract'
            # -Verbose:$false: one line per extracted file would bury this script's own messages.
            Expand-Archive -LiteralPath $ZipPath -DestinationPath $ExtractFolder -Verbose:$false
            $ExtractedExe = Get-ChildItem -LiteralPath $ExtractFolder -Filter 'dsc.exe' -Recurse -File | Select-Object -First 1
            if ($null -eq $ExtractedExe) {
                throw "$ZipName contains no dsc.exe. Nothing was installed."
            }

            # Stage next to the target (same volume, same inherited permissions), and check
            # the new dsc.exe there before the installed version is touched.
            $ParentFolder = Split-Path -Parent $InstallPath
            if (-not (Test-Path -LiteralPath $ParentFolder)) {
                New-Item -ItemType Directory -Path $ParentFolder | Out-Null
            }
            New-Item -ItemType Directory -Path $StagingFolder | Out-Null
            Copy-Item -Path (Join-Path $ExtractedExe.DirectoryName '*') -Destination $StagingFolder -Recurse
            $StagedVersion = Get-InstalledDscVersion -Folder $StagingFolder
            if ($StagedVersion -ne $TargetVersion) {
                throw "The dsc.exe in $ZipName reports version '$StagedVersion', expected $TargetVersion. Nothing was installed."
            }

            # Swap folders. The previous version is kept until the new one has been checked.
            $HadPrevious = Test-Path -LiteralPath $InstallPath
            if ($HadPrevious) {
                try {
                    Move-Item -LiteralPath $InstallPath -Destination $BackupFolder
                }
                catch {
                    throw "Could not move $InstallPath out of the way: $($_.Exception.Message) Close any running dsc.exe and any console whose current folder is in it, then run this again. Nothing was changed."
                }
            }
            $Swapped = $false
            try {
                Move-Item -LiteralPath $StagingFolder -Destination $InstallPath
                $Swapped = $true
                $InstalledVersion = Get-InstalledDscVersion -Folder $InstallPath
                if ($InstalledVersion -ne $TargetVersion) {
                    throw "Installed DSC reports version '$InstalledVersion', expected $TargetVersion."
                }
            }
            catch {
                # Roll back: remove only the copy this run made, then put the previous version back.
                if ($Swapped) {
                    Remove-Item -LiteralPath $InstallPath -Recurse -Force
                }
                if ($HadPrevious) {
                    Move-Item -LiteralPath $BackupFolder -Destination $InstallPath
                }
                throw "The install failed and the previous state was restored: $($_.Exception.Message)"
            }
            $BinariesChanged = $true
            $DoneList.Add("$($Action.ToLowerInvariant()) DSC $TargetVersion in $InstallPath")
            if ($HadPrevious) {
                try {
                    Remove-Item -LiteralPath $BackupFolder -Recurse -Force
                }
                catch {
                    Write-Warning "DSC $TargetVersion is installed, but the previous version could not be deleted from $BackupFolder : $($_.Exception.Message) Delete that folder by hand."
                }
            }
        }
        finally {
            Remove-Item -LiteralPath $WorkFolder -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $StagingFolder) {
                Remove-Item -LiteralPath $StagingFolder -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
    elseif ($WhatIfPreference) {
        $WouldList.Add($ActionText)
    }
    else {
        $SkippedList.Add('the install')
    }
}

if ($NeedsPath) {
    # No PATH entry for a folder without dsc.exe (for example when the install was declined).
    $DscPresent = Test-Path -LiteralPath (Join-Path $InstallPath 'dsc.exe') -PathType Leaf
    if (-not $DscPresent -and -not ($WhatIfPreference -and $NeedsBinaries)) {
        Write-VerboseLog "Machine PATH left alone: there is no dsc.exe in $InstallPath."
    }
    elseif ($PSCmdlet.ShouldProcess('machine PATH', "Add $InstallPath")) {
        Assert-Administrator
        $Key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($EnvironmentKeyPath, $true)
        try {
            $NewPathText = $PathText.TrimEnd(';') + ';' + $InstallPath
            $Key.SetValue('Path', $NewPathText.TrimStart(';'), [Microsoft.Win32.RegistryValueKind]::ExpandString)
        }
        finally {
            $Key.Dispose()
        }
        if (@($env:Path -split ';' | Where-Object { Test-PathEntry -Entry $_ -Folder $InstallPath }).Count -eq 0) {
            $env:Path = $env:Path.TrimEnd(';') + ';' + $InstallPath
        }
        Send-EnvironmentChange
        $PathChanged = $true
        $DoneList.Add("added $InstallPath to the machine PATH")
    }
    elseif ($WhatIfPreference) {
        $WouldList.Add("add $InstallPath to the machine PATH")
    }
    else {
        $SkippedList.Add('the PATH change')
    }
}

$CurrentVersion = $PreviousVersion
if ($BinariesChanged) {
    $CurrentVersion = $TargetVersion
}
else {
    # Up to date, or skipped by -WhatIf / -Confirm.
    $Action = 'None'
}

if ($WouldList.Count -gt 0) {
    $Message = 'WhatIf: would ' + ($WouldList -join ' and ') + '.'
}
elseif ($DoneList.Count -gt 0) {
    $Message = ($DoneList -join ' and ') + '.'
    $Message = $Message.Substring(0, 1).ToUpperInvariant() + $Message.Substring(1)
    if ($SkippedList.Count -gt 0) {
        $Message += " Skipped, not confirmed: $($SkippedList -join ' and ')."
    }
}
elseif ($SkippedList.Count -gt 0) {
    $Message = 'Skipped: not confirmed.'
}
elseif ($NeedsPath) {
    $Message = "No change: there is no dsc.exe in $InstallPath, so it was not added to the machine PATH."
}
else {
    $Message = "No change: DSC $TargetVersion is already installed in $InstallPath and on the machine PATH."
}

[pscustomobject]@{
    Date            = "$(Get-Date)"
    ComputerName    = $env:COMPUTERNAME
    Version         = $CurrentVersion
    TargetVersion   = $TargetVersion
    PreviousVersion = $PreviousVersion
    Action          = $Action
    Source          = $Source
    Sha256          = $ExpectedHash
    InstallPath     = $InstallPath
    PathUpdated     = $PathChanged
    Changed         = ($BinariesChanged -or $PathChanged)
    Message         = $Message
}
