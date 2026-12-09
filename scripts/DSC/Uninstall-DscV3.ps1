#requires -Version 5.1

<#
.SYNOPSIS
Removes DSC v3 (dsc.exe) installed by Install-DscV3.ps1.
.DESCRIPTION
Deletes -InstallPath and removes it from the machine PATH. Run as administrator; -WhatIf
works without. If DSC is already gone, nothing changes (Changed = $false).

Things that may surprise you:
  - The whole folder is deleted, including files you added to it. It is only deleted if it
    is a DSC install (dsc.exe with its *.dsc.resource.json files beside it). Any other
    existing folder, a drive root or a system folder is refused with an error, and its PATH
    entry is left alone.
  - The folder is renamed before it is deleted. If dsc.exe is running or a console has its
    current folder there, the rename fails and nothing is removed.
  - dsc.exe is not run. PreviousVersion comes from the file's properties, and the release
    builds have none, so it is normally 'Unknown'.
  - After a PATH change, already-running programs and services keep the old PATH until they
    are restarted.
  - It doesn't remove an MSIX (winget/Store) copy; the script warns if it finds one. Remove
    that with: winget uninstall --id Microsoft.DSC

Returns one object: Date, ComputerName, PreviousVersion, InstallPath, FolderRemoved,
PathUpdated, Changed and Message.
.PARAMETER InstallPath
Folder DSC was installed to. Default: DSC under the 64-bit Program Files folder.
.EXAMPLE
.\Uninstall-DscV3.ps1 -WhatIf
.EXAMPLE
.\Uninstall-DscV3.ps1 -Confirm:$false
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
[OutputType([pscustomobject])]
param(
    [ValidateNotNullOrEmpty()]
    [string]$InstallPath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

function Write-VerboseLog {
    # Verbose text with the date and computer name, so logs from several servers can be merged.
    param([string]$Message)
    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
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
if (-not $InstallPath) {
    $ProgramFilesFolder = $env:ProgramW6432
    if (-not $ProgramFilesFolder) {
        $ProgramFilesFolder = $env:ProgramFiles
    }
    $InstallPath = Join-Path $ProgramFilesFolder 'DSC'
}
$InstallPath = [System.IO.Path]::GetFullPath($InstallPath).TrimEnd('\')

# Refuse anything that isn't a DSC install, before anything else happens.
if (Test-ProtectedFolder -Folder $InstallPath) {
    throw "-InstallPath '$InstallPath' is a drive root or a system folder. It was refused."
}
if (Test-Path -LiteralPath $InstallPath -PathType Leaf) {
    throw "-InstallPath '$InstallPath' is a file, not a folder."
}
$FolderExists = Test-Path -LiteralPath $InstallPath
if ($FolderExists -and -not (Test-DscInstallFolder -Folder $InstallPath)) {
    throw "'$InstallPath' exists but isn't a DSC install (no dsc.exe with *.dsc.resource.json files beside it). Nothing was removed, and its PATH entry was left alone."
}

foreach ($Command in @(Get-Command -Name dsc -CommandType Application -All -ErrorAction SilentlyContinue)) {
    if ($Command.Source -like '*\WindowsApps\*') {
        Write-Warning "An MSIX (winget/Store) copy of dsc.exe is also installed at $($Command.Source); this script doesn't remove it. Use: winget uninstall --id Microsoft.DSC"
    }
}

# The version comes from the file's properties; dsc.exe is not run.
$PreviousVersion = $null
if ($FolderExists) {
    $PreviousVersion = 'Unknown'
    $FileVersionInfo = [System.Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $InstallPath 'dsc.exe'))
    foreach ($VersionText in @($FileVersionInfo.ProductVersion, $FileVersionInfo.FileVersion)) {
        if ($VersionText -and $VersionText -match '(\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?)') {
            $PreviousVersion = $Matches[1]
            break
        }
    }
    Write-VerboseLog "Found DSC (version: $PreviousVersion) in $InstallPath"
}
$VersionLabel = "DSC $PreviousVersion"
if ($PreviousVersion -eq 'Unknown') {
    # The release builds of dsc.exe carry no version in their file properties.
    $VersionLabel = 'DSC'
}

$DoneList = New-Object System.Collections.Generic.List[string]
$WouldList = New-Object System.Collections.Generic.List[string]
$SkippedList = New-Object System.Collections.Generic.List[string]

$FolderRemoved = $false
if ($FolderExists) {
    $ActionText = "remove $VersionLabel by deleting $InstallPath and everything in it"
    if ($PSCmdlet.ShouldProcess($InstallPath, $ActionText)) {
        Assert-Administrator
        # Rename first: it fails as a whole when a file is in use, so nothing is half-deleted.
        $RemovalFolder = "$InstallPath.removing-" + [guid]::NewGuid().ToString('N').Substring(0, 8)
        try {
            Move-Item -LiteralPath $InstallPath -Destination $RemovalFolder
        }
        catch {
            throw "Could not remove $InstallPath : $($_.Exception.Message) Close any running dsc.exe and any console whose current folder is in it, then run this again. Nothing was removed."
        }
        try {
            Remove-Item -LiteralPath $RemovalFolder -Recurse -Force
        }
        catch {
            throw "DSC was moved to $RemovalFolder but that folder could not be deleted: $($_.Exception.Message) Delete it by hand, then run this again to clean up the PATH."
        }
        $FolderRemoved = $true
        $DoneList.Add("removed $VersionLabel ($InstallPath)")
    }
    elseif ($WhatIfPreference) {
        $WouldList.Add($ActionText)
    }
    else {
        $SkippedList.Add('the folder')
    }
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
$KeptEntries = @($Entries | Where-Object { -not (Test-PathEntry -Entry $_ -Folder $InstallPath) })

$PathChanged = $false
if ($KeptEntries.Count -ne $Entries.Count) {
    # The PATH entry stays while the folder does (removal declined).
    $FolderRemains = Test-Path -LiteralPath $InstallPath
    if ($FolderRemains -and -not $WhatIfPreference) {
        Write-VerboseLog "Machine PATH left alone: $InstallPath still exists."
    }
    elseif ($PSCmdlet.ShouldProcess('machine PATH', "Remove $InstallPath")) {
        Assert-Administrator
        $WriteKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($EnvironmentKeyPath, $true)
        try {
            $WriteKey.SetValue('Path', ($KeptEntries -join ';'), [Microsoft.Win32.RegistryValueKind]::ExpandString)
        }
        finally {
            $WriteKey.Dispose()
        }
        $env:Path = (@($env:Path -split ';' | Where-Object { -not (Test-PathEntry -Entry $_ -Folder $InstallPath) }) -join ';')
        Send-EnvironmentChange
        $PathChanged = $true
        $DoneList.Add("removed $InstallPath from the machine PATH")
    }
    elseif ($WhatIfPreference) {
        $WouldList.Add("remove $InstallPath from the machine PATH")
    }
    else {
        $SkippedList.Add('the PATH change')
    }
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
else {
    $Message = "No change: there is no DSC in $InstallPath and it is not on the machine PATH."
}

[pscustomobject]@{
    Date            = "$(Get-Date)"
    ComputerName    = $env:COMPUTERNAME
    PreviousVersion = $PreviousVersion
    InstallPath     = $InstallPath
    FolderRemoved   = $FolderRemoved
    PathUpdated     = $PathChanged
    Changed         = ($FolderRemoved -or $PathChanged)
    Message         = $Message
}
