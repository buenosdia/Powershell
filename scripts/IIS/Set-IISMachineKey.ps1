#requires -Version 5.1
#requires -RunAsAdministrator

<#
.SYNOPSIS
Sets new ASP.NET machine keys (HMACSHA256 validation, AES-256 decryption) after backing up
the current configuration.
.DESCRIPTION
Targets one of:
  - Machine level (default): the .NET 4.x root web.config files
    (%windir%\Microsoft.NET\Framework[64]\v4.0.30319\Config\web.config), which every
    ASP.NET 4.x site on the server inherits.
  - An IIS site, optionally an application or folder path within it (-SiteName).
  - Explicit web.config files (-ConfigPath).

Before anything changes, every target file is copied to a timestamped backup folder that
only Administrators and SYSTEM can read (it holds the old keys), with a manifest.json. If
writing any file fails, the files already changed are rolled back. -RestoreFrom puts a
backup back.

Without -ValidationKey / -DecryptionKey, new keys are generated (64 and 32 random bytes),
so every run is a change. For a web farm, generate once with -ExportKeysTo, then pass the
same keys to every node; a target that already has those keys is left alone
(Changed = False).

Returns one object per file: Path, Action, PreviousValidation, PreviousDecryption,
PreviousKeys, Changed, BackupPath. Keys are never written to the output.

Things that may surprise you:
  - Saving a web.config restarts the affected ASP.NET applications, and anything protected
    with the old keys (forms-auth cookies, ViewState, anti-forgery tokens) becomes invalid:
    users sign in again.
  - Site mode needs IIS (Microsoft.Web.Administration). A path inside a site resolves to
    its physical folder through the site's applications and virtual directories.
.PARAMETER SiteName
IIS site whose web.config gets the keys.
.PARAMETER ApplicationPath
Path within the site, e.g. /app1. Default: the site root.
.PARAMETER ConfigPath
One or more web.config files. A file that doesn't exist is created.
.PARAMETER ValidationKey
128 hex characters (64 bytes). Give it together with -DecryptionKey to reuse keys.
.PARAMETER DecryptionKey
64 hex characters (32 bytes).
.PARAMETER ExportKeysTo
Writes the new <machineKey> element to this file, readable only by Administrators and SYSTEM.
.PARAMETER RestoreFrom
A backup folder created by this script; puts its files back.
.PARAMETER BackupRoot
Folder for backups. Default: %ProgramData%\IISMachineKey\Backups.
.EXAMPLE
.\Set-IISMachineKey.ps1 -WhatIf
.EXAMPLE
.\Set-IISMachineKey.ps1 -ExportKeysTo C:\Secure\machinekey.xml
.EXAMPLE
.\Set-IISMachineKey.ps1 -SiteName 'Default Web Site' -ApplicationPath '/app1'
.EXAMPLE
.\Set-IISMachineKey.ps1 -ValidationKey $ValidationKey -DecryptionKey $DecryptionKey -Confirm:$false
.EXAMPLE
.\Set-IISMachineKey.ps1 -RestoreFrom 'C:\ProgramData\IISMachineKey\Backups\20261205-142233'
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'Machine')]
[OutputType([pscustomobject])]
param(
    [Parameter(ParameterSetName = 'Site', Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$SiteName,

    [Parameter(ParameterSetName = 'Site')]
    [string]$ApplicationPath = '/',

    [Parameter(ParameterSetName = 'File', Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string[]]$ConfigPath,

    [Parameter(ParameterSetName = 'Machine')]
    [Parameter(ParameterSetName = 'Site')]
    [Parameter(ParameterSetName = 'File')]
    [ValidatePattern('^[0-9A-Fa-f]{128}$')]
    [string]$ValidationKey,

    [Parameter(ParameterSetName = 'Machine')]
    [Parameter(ParameterSetName = 'Site')]
    [Parameter(ParameterSetName = 'File')]
    [ValidatePattern('^[0-9A-Fa-f]{64}$')]
    [string]$DecryptionKey,

    [Parameter(ParameterSetName = 'Machine')]
    [Parameter(ParameterSetName = 'Site')]
    [Parameter(ParameterSetName = 'File')]
    [string]$ExportKeysTo,

    [Parameter(ParameterSetName = 'Restore', Mandatory)]
    [string]$RestoreFrom,

    [string]$BackupRoot = (Join-Path $env:ProgramData 'IISMachineKey\Backups')
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Get-RandomHexKey {
    param([int]$Bytes)
    $Buffer = New-Object byte[] $Bytes
    $Generator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $Generator.GetBytes($Buffer) } finally { $Generator.Dispose() }
    -join ($Buffer | ForEach-Object { $_.ToString('X2') })
}

function Protect-SecretPath {
    # Administrators + SYSTEM full control, inheritance from the parent removed.
    param([string]$Path)
    $Item = Get-Item -LiteralPath $Path
    if ($Item.PSIsContainer) {
        $Acl = New-Object System.Security.AccessControl.DirectorySecurity
        $Inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    }
    else {
        $Acl = New-Object System.Security.AccessControl.FileSecurity
        $Inherit = [System.Security.AccessControl.InheritanceFlags]::None
    }
    $Acl.SetAccessRuleProtection($true, $false)
    foreach ($Sid in 'S-1-5-32-544', 'S-1-5-18') {
        $Rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier $Sid),
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            $Inherit,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow)
        $Acl.AddAccessRule($Rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $Acl
}

function Get-ChildElement {
    # Namespace-agnostic (some web.configs declare xmlns on <configuration>).
    param([System.Xml.XmlNode]$Parent, [string]$Name)
    if (-not $Parent) { return $null }
    foreach ($Node in $Parent.ChildNodes) {
        if ($Node.NodeType -eq [System.Xml.XmlNodeType]::Element -and $Node.LocalName -eq $Name) { return $Node }
    }
    $null
}

function Get-PathWithin {
    # The entry (application or virtual directory) with the longest path containing $VirtualPath.
    param($Entry, [string]$VirtualPath)
    $Entry | Where-Object {
        $Prefix = $_.Path.TrimEnd('/')
        $VirtualPath -eq $_.Path -or $VirtualPath.StartsWith("$Prefix/", [System.StringComparison]::OrdinalIgnoreCase)
    } | Sort-Object { $_.Path.Length } -Descending | Select-Object -First 1
}

function Get-SiteConfigPath {
    param([string]$Site, [string]$Path)
    $Dll = Join-Path $env:SystemRoot 'System32\inetsrv\Microsoft.Web.Administration.dll'
    if (-not (Test-Path -LiteralPath $Dll)) { throw 'IIS is not installed (Microsoft.Web.Administration.dll not found).' }
    Add-Type -Path $Dll
    $Manager = New-Object Microsoft.Web.Administration.ServerManager
    try {
        $IisSite = $Manager.Sites[$Site]
        if (-not $IisSite) { throw "IIS site not found: $Site" }
        $VirtualPath = '/' + $Path.Trim().Trim('/')
        $Application = Get-PathWithin -Entry $IisSite.Applications -VirtualPath $VirtualPath
        $InApplication = $VirtualPath.Substring($Application.Path.TrimEnd('/').Length)
        if (-not $InApplication) { $InApplication = '/' }
        $Directory = Get-PathWithin -Entry $Application.VirtualDirectories -VirtualPath $InApplication
        $Rest = $InApplication.Substring($Directory.Path.TrimEnd('/').Length).Trim('/')
        $Physical = [System.Environment]::ExpandEnvironmentVariables($Directory.PhysicalPath)
        if ($Rest) { $Physical = Join-Path $Physical ($Rest -replace '/', '\') }
        if (-not (Test-Path -LiteralPath $Physical -PathType Container)) { throw "Folder for $Site$VirtualPath not found: $Physical" }
        Join-Path $Physical 'web.config'
    }
    finally {
        $Manager.Dispose()
    }
}

function Get-MachineKeyTarget {
    param([string]$SetName, [string]$Site, [string]$Path, [string[]]$File)
    switch ($SetName) {
        'Machine' {
            $Paths = @(foreach ($Framework in 'Framework', 'Framework64') {
                    $Candidate = Join-Path $env:windir "Microsoft.NET\$Framework\v4.0.30319\Config\web.config"
                    if (Test-Path -LiteralPath $Candidate) { $Candidate }
                })
            if ($Paths.Count -eq 0) { throw 'No .NET 4.x root web.config found. Is ASP.NET 4.x installed?' }
            $Paths
        }
        'Site' { Get-SiteConfigPath -Site $Site -Path $Path }
        'File' { $File | ForEach-Object { [System.IO.Path]::GetFullPath($_) } }
    }
}

function Read-MachineKeyState {
    param([string]$Path)
    $State = [ordered]@{
        Validation    = '(default)'
        Decryption    = '(default)'
        Keys          = 'AutoGenerate (default)'
        ValidationKey = ''
        DecryptionKey = ''
    }
    if (-not (Test-Path -LiteralPath $Path)) { return $State }
    $Xml = New-Object System.Xml.XmlDocument
    $Xml.Load($Path)
    $MachineKey = Get-ChildElement (Get-ChildElement $Xml.DocumentElement 'system.web') 'machineKey'
    if (-not $MachineKey) { return $State }
    if ($MachineKey.HasAttribute('validation')) { $State.Validation = $MachineKey.GetAttribute('validation') }
    if ($MachineKey.HasAttribute('decryption')) { $State.Decryption = $MachineKey.GetAttribute('decryption') }
    $State.ValidationKey = $MachineKey.GetAttribute('validationKey')
    $State.DecryptionKey = $MachineKey.GetAttribute('decryptionKey')
    if ($State.ValidationKey -and $State.ValidationKey -notlike 'AutoGenerate*') { $State.Keys = 'Explicit' }
    elseif ($State.ValidationKey) { $State.Keys = $State.ValidationKey }
    $State
}

function Write-MachineKey {
    param([string]$Path, [string]$NewValidationKey, [string]$NewDecryptionKey)

    $Xml = New-Object System.Xml.XmlDocument
    $Xml.PreserveWhitespace = $true
    if (Test-Path -LiteralPath $Path) {
        $Xml.Load($Path)
    }
    else {
        $Xml.LoadXml("<?xml version=`"1.0`" encoding=`"utf-8`"?>`r`n<configuration>`r`n</configuration>`r`n")
    }

    $Configuration = $Xml.DocumentElement
    if ($Configuration.LocalName -ne 'configuration') { throw "$Path : root element is not <configuration>." }
    $Namespace = $Configuration.NamespaceURI

    $SystemWeb = Get-ChildElement $Configuration 'system.web'
    if (-not $SystemWeb) {
        $SystemWeb = $Xml.CreateElement('system.web', $Namespace)
        [void]$Configuration.AppendChild($SystemWeb)
    }
    if ($SystemWeb.HasAttribute('configSource')) { throw "$Path : <system.web> uses configSource; edit '$($SystemWeb.GetAttribute('configSource'))' instead." }
    if ($SystemWeb.HasAttribute('configProtectionProvider')) { throw "$Path : <system.web> is encrypted; decrypt it first (aspnet_regiis -pdf)." }

    $MachineKey = Get-ChildElement $SystemWeb 'machineKey'
    if (-not $MachineKey) {
        $MachineKey = $Xml.CreateElement('machineKey', $Namespace)
        [void]$SystemWeb.AppendChild($MachineKey)
    }
    if ($MachineKey.HasAttribute('configSource')) { throw "$Path : <machineKey> uses configSource; edit '$($MachineKey.GetAttribute('configSource'))' instead." }
    if ($MachineKey.HasAttribute('configProtectionProvider') -or (Get-ChildElement $MachineKey 'EncryptedData')) {
        throw "$Path : <machineKey> is encrypted; decrypt it first (aspnet_regiis -pdf `"system.web/machineKey`")."
    }

    $MachineKey.SetAttribute('validationKey', $NewValidationKey)
    $MachineKey.SetAttribute('decryptionKey', $NewDecryptionKey)
    $MachineKey.SetAttribute('validation', 'HMACSHA256')
    $MachineKey.SetAttribute('decryption', 'AES')

    # Write to a temp file next to the target, then swap, so a failure never leaves a half-written config.
    $TempPath = "$Path.tmp-$([guid]::NewGuid().ToString('N'))"
    try {
        $Xml.Save($TempPath)
        $Check = New-Object System.Xml.XmlDocument
        $Check.Load($TempPath)
        $CheckKey = Get-ChildElement (Get-ChildElement $Check.DocumentElement 'system.web') 'machineKey'
        if ($CheckKey.GetAttribute('validationKey') -ne $NewValidationKey -or $CheckKey.GetAttribute('decryptionKey') -ne $NewDecryptionKey) {
            throw "$Path : verification of the written keys failed."
        }
        if (Test-Path -LiteralPath $Path) {
            # Copying over the original keeps its ACL and owner (a move would carry the temp file's).
            Copy-Item -LiteralPath $TempPath -Destination $Path -Force
        }
        else {
            Move-Item -LiteralPath $TempPath -Destination $Path
        }
    }
    finally {
        if (Test-Path -LiteralPath $TempPath) { Remove-Item -LiteralPath $TempPath -Force }
    }
}

function Get-ActionResult {
    param([string]$Path, [string]$Action, $Before, [bool]$Changed, [string]$BackupPath)
    [pscustomobject]@{
        Path               = $Path
        Action             = $Action
        PreviousValidation = if ($Before) { $Before.Validation } else { $null }
        PreviousDecryption = if ($Before) { $Before.Decryption } else { $null }
        PreviousKeys       = if ($Before) { $Before.Keys } else { $null }
        Changed            = $Changed
        BackupPath         = $BackupPath
    }
}

# Restore
if ($PSCmdlet.ParameterSetName -eq 'Restore') {
    $ManifestPath = Join-Path $RestoreFrom 'manifest.json'
    if (-not (Test-Path -LiteralPath $ManifestPath)) { throw "No manifest.json in $RestoreFrom" }
    $Manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
    foreach ($Entry in @($Manifest.Files | ForEach-Object { $_ })) {
        $Before = Read-MachineKeyState $Entry.Path
        if ($Entry.Existed) {
            $Source = Join-Path $RestoreFrom $Entry.BackupFile
            $Same = $false
            if (Test-Path -LiteralPath $Entry.Path) {
                $Same = (Get-FileHash -LiteralPath $Source).Hash -eq (Get-FileHash -LiteralPath $Entry.Path).Hash
            }
            $Changed = $false
            if (-not $Same -and $PSCmdlet.ShouldProcess($Entry.Path, "Restore from $Source")) {
                Copy-Item -LiteralPath $Source -Destination $Entry.Path -Force
                $Changed = $true
            }
            Get-ActionResult -Path $Entry.Path -Action 'Restore' -Before $Before -Changed $Changed -BackupPath $RestoreFrom
        }
        else {
            $Changed = $false
            if ((Test-Path -LiteralPath $Entry.Path) -and $PSCmdlet.ShouldProcess($Entry.Path, 'Remove the web.config this script created')) {
                Remove-Item -LiteralPath $Entry.Path -Force
                $Changed = $true
            }
            Get-ActionResult -Path $Entry.Path -Action 'Remove' -Before $Before -Changed $Changed -BackupPath $RestoreFrom
        }
    }
    return
}

# Generate and apply
if ([bool]$ValidationKey -ne [bool]$DecryptionKey) {
    throw 'Pass both -ValidationKey and -DecryptionKey, or neither (to generate new ones).'
}
if ($ValidationKey) {
    $NewValidationKey = $ValidationKey.ToUpperInvariant()
    $NewDecryptionKey = $DecryptionKey.ToUpperInvariant()
    Write-Verbose 'Using the keys passed on the command line.'
}
else {
    $NewValidationKey = Get-RandomHexKey -Bytes 64   # HMACSHA256 validation key
    $NewDecryptionKey = Get-RandomHexKey -Bytes 32   # AES-256 decryption key
    Write-Verbose 'Generated new keys.'
}

$Targets = @(Get-MachineKeyTarget -SetName $PSCmdlet.ParameterSetName -Site $SiteName -Path $ApplicationPath -File $ConfigPath)
$Plan = foreach ($Target in $Targets) {
    $Before = Read-MachineKeyState $Target
    $KeysMatch = $Before.ValidationKey -eq $NewValidationKey -and $Before.DecryptionKey -eq $NewDecryptionKey
    $Current = $KeysMatch -and $Before.Validation -eq 'HMACSHA256' -and $Before.Decryption -eq 'AES'
    Write-Verbose ("{0}: validation={1} decryption={2} keys={3}" -f $Target, $Before.Validation, $Before.Decryption, $Before.Keys)
    [pscustomobject]@{ Path = $Target; Before = $Before; Current = $Current }
}
$Pending = @($Plan | Where-Object { -not $_.Current })
foreach ($Item in @($Plan | Where-Object { $_.Current })) {
    Get-ActionResult -Path $Item.Path -Action 'Update' -Before $Item.Before -Changed $false -BackupPath $null
}
if ($Pending.Count -eq 0) {
    Write-Verbose 'Every target already has these keys.'
    return
}
if (-not $PSCmdlet.ShouldProcess(($Pending.Path -join ', '), 'Back up and replace machineKey (HMACSHA256 / AES); ASP.NET apps will restart')) {
    foreach ($Item in $Pending) { Get-ActionResult -Path $Item.Path -Action 'Update' -Before $Item.Before -Changed $false -BackupPath $null }
    return
}

# 1. Back up every target first.
$BackupPath = Join-Path $BackupRoot (Get-Date -Format 'yyyyMMdd-HHmmss')
$null = New-Item -ItemType Directory -Path $BackupPath -Force
Protect-SecretPath -Path $BackupPath

$Entries = for ($Index = 0; $Index -lt $Pending.Count; $Index++) {
    $Target = $Pending[$Index].Path
    $Existed = Test-Path -LiteralPath $Target
    $BackupName = '{0:D2}-{1}' -f $Index, ($Target -replace '[:\\/ ]+', '_')
    if ($Existed) { Copy-Item -LiteralPath $Target -Destination (Join-Path $BackupPath $BackupName) }
    [pscustomobject]@{ Path = $Target; Existed = $Existed; BackupFile = $BackupName; Before = $Pending[$Index].Before }
}
$Entries = @($Entries)
[pscustomobject]@{
    Created  = (Get-Date).ToString('o')
    Computer = $env:COMPUTERNAME
    Files    = @($Entries | Select-Object Path, Existed, BackupFile)
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $BackupPath 'manifest.json') -Encoding UTF8
Write-Verbose "Backup: $BackupPath"

# 2. Apply; roll back everything already written if one file fails.
$Done = New-Object System.Collections.Generic.List[object]
try {
    foreach ($Entry in $Entries) {
        Write-MachineKey -Path $Entry.Path -NewValidationKey $NewValidationKey -NewDecryptionKey $NewDecryptionKey
        $Done.Add($Entry)
    }
}
catch {
    Write-Warning "Failed: $($_.Exception.Message). Rolling back $($Done.Count) file(s)."
    foreach ($Entry in $Done) {
        if ($Entry.Existed) { Copy-Item -LiteralPath (Join-Path $BackupPath $Entry.BackupFile) -Destination $Entry.Path -Force }
        elseif (Test-Path -LiteralPath $Entry.Path) { Remove-Item -LiteralPath $Entry.Path -Force }
    }
    throw
}
foreach ($Entry in $Entries) {
    Get-ActionResult -Path $Entry.Path -Action 'Update' -Before $Entry.Before -Changed $true -BackupPath $BackupPath
}

# 3. Optional export for web-farm nodes.
if ($ExportKeysTo) {
    $ExportPath = [System.IO.Path]::GetFullPath($ExportKeysTo)
    $ExportFolder = Split-Path -Parent $ExportPath
    if (-not (Test-Path -LiteralPath $ExportFolder)) { $null = New-Item -ItemType Directory -Path $ExportFolder -Force }
    $null = New-Item -ItemType File -Path $ExportPath -Force
    Protect-SecretPath -Path $ExportPath   # restrict before the secret is written
    "<machineKey validationKey=`"$NewValidationKey`" decryptionKey=`"$NewDecryptionKey`" validation=`"HMACSHA256`" decryption=`"AES`" />" |
        Set-Content -LiteralPath $ExportPath -Encoding UTF8
    Get-ActionResult -Path $ExportPath -Action 'ExportKeys' -Before $null -Changed $true -BackupPath $null
}
Write-Verbose "Undo: .\Set-IISMachineKey.ps1 -RestoreFrom '$BackupPath'"
