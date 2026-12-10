#requires -Version 5.1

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

Without keys, new ones are generated (64 and 32 random bytes), so every run is a change.
For a web farm, generate once with -ExportKeysTo, copy that file to every node and apply it
there with -ImportKeysFrom; a target that already has those keys is left alone
(Changed = False). The export file is written before any web.config is changed.

Returns one object per file: Date, ComputerName, Path, Action, PreviousValidation,
PreviousDecryption, PreviousKeys, Changed, BackupPath, Message. Keys are never written to
the output.

Things that may surprise you:
  - Saving a web.config restarts the affected ASP.NET applications, and anything protected
    with the old keys (forms-auth cookies, ViewState, anti-forgery tokens) becomes invalid:
    users sign in again.
  - Site mode needs IIS (Microsoft.Web.Administration) and an elevated session, even with
    -WhatIf. A path inside a site resolves to its physical folder through the site's
    applications and virtual directories. Changing anything needs an elevated session.
  - The replaced web.config keeps its owner and permissions (a warning says so if they can't
    be restored).
.PARAMETER SiteName
IIS site whose web.config gets the keys.
.PARAMETER ApplicationPath
Path within the site, e.g. /app1. Default: the site root.
.PARAMETER ConfigPath
One or more web.config files. A file that doesn't exist is created.
With -ComputerName, a path on each server; a share works only if the server's computer account can read it.
.PARAMETER ImportKeysFrom
A file written by -ExportKeysTo; its keys are applied. Preferred over typing keys.
With -ComputerName, a path on each server; a share works only if the server's computer account can read it.
.PARAMETER ValidationKey
128 hex characters (64 bytes). Give it together with -DecryptionKey to reuse keys. Fallback
for -ImportKeysFrom: keys on a command line end up in history, transcripts and process logs.
.PARAMETER DecryptionKey
64 hex characters (32 bytes).
.PARAMETER ExportKeysTo
Writes the <machineKey> element to this file, readable only by Administrators and SYSTEM.
With -ComputerName, a path on each server; a share works only if the server's computer account can read it.
.PARAMETER RestoreFrom
A backup folder created by this script; puts its files back.
With -ComputerName, a path on each server; a share works only if the server's computer account can read it.
.PARAMETER BackupRoot
Folder for backups. Default: %ProgramData%\IISMachineKey\Backups.
With -ComputerName, a path on each server; a share works only if the server's computer account can read it.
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
.\Set-IisMachineKey.ps1 -WhatIf
.EXAMPLE
.\Set-IisMachineKey.ps1 -ExportKeysTo C:\Secure\machinekey.xml
.EXAMPLE
.\Set-IisMachineKey.ps1 -SiteName 'Default Web Site' -ApplicationPath '/app1'
.EXAMPLE
.\Set-IisMachineKey.ps1 -ImportKeysFrom C:\Secure\machinekey.xml -Confirm:$false
.EXAMPLE
.\Set-IisMachineKey.ps1 -RestoreFrom 'C:\ProgramData\IISMachineKey\Backups\20261205-142233'
.EXAMPLE
.\Set-IisMachineKey.ps1 -ImportKeysFrom C:\Keys\machinekey.xml -ComputerName web01, web02 -UseSSL -WhatIf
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
    [ValidateNotNullOrEmpty()]
    [string]$ImportKeysFrom,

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

    [string]$BackupRoot = (Join-Path $env:ProgramData 'IISMachineKey\Backups'),

    [string[]]$ComputerName,

    [pscredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [System.Management.Automation.Remoting.PSSessionOption]$SessionOption
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Write-VerboseLog {
    # Verbose text with the date and computer name, so logs from several servers can be merged.
    param([string]$Message)
    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
}

function Invoke-ScriptOnServer {
    # Runs this script on the computers in -ComputerName and returns their rows: this computer's own
    # names here, all other servers at once over PowerShell remoting. Every variable starts with
    # Remoting, so the script run here can't read one of them in place of its own (dynamic scoping).
    param(
        [System.Management.Automation.InvocationInfo]$RemotingInvocation,
        [System.Collections.IDictionary]$RemotingBound
    )

    $RemotingScript = $RemotingInvocation.MyCommand
    $RemotingFailures = New-Object System.Collections.Generic.List[string]
    $RemotingFailedComputers = New-Object System.Collections.Generic.List[string]

    # A computer that fails still gets a row with the script's usual columns, read from the first
    # [pscustomobject]@{ Date = ...; ComputerName = ... } in the script: the error goes in Message
    # (or Detail or Problems when the rows have no Message; else a Message column is added),
    # Changed and Success are $false, and the other columns are empty.
    $RemotingHelper = $RemotingScript.ScriptBlock.Ast.Find({ param($Node) $Node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $Node.Name -eq 'Invoke-ScriptOnServer' }, $true)
    $RemotingColumns = @('Date', 'ComputerName')
    $RemotingTypeName = ''
    $RemotingLiterals = $RemotingScript.ScriptBlock.Ast.FindAll({ param($Node) $Node -is [System.Management.Automation.Language.ConvertExpressionAst] -and $Node.Type.TypeName.Name -eq 'pscustomobject' -and $Node.Child -is [System.Management.Automation.Language.HashtableAst] }, $true)
    foreach ($RemotingLiteral in $RemotingLiterals) {
        if ($RemotingHelper -and $RemotingLiteral.Extent.StartOffset -ge $RemotingHelper.Extent.StartOffset -and $RemotingLiteral.Extent.EndOffset -le $RemotingHelper.Extent.EndOffset) {
            continue
        }
        $RemotingKeys = @($RemotingLiteral.Child.KeyValuePairs | ForEach-Object { $_.Item1.Extent.Text.Trim("'", '"') })
        $RemotingNames = @($RemotingKeys | Where-Object { $_ -ne 'PSTypeName' })
        if ($RemotingNames.Count -ge 2 -and $RemotingNames[0] -eq 'Date' -and $RemotingNames[1] -eq 'ComputerName') {
            $RemotingColumns = $RemotingNames
            foreach ($RemotingPair in $RemotingLiteral.Child.KeyValuePairs) {
                if ($RemotingPair.Item1.Extent.Text.Trim("'", '"') -eq 'PSTypeName') {
                    $RemotingTypeName = $RemotingPair.Item2.Extent.Text.Trim("'", '"')
                }
            }
            break
        }
    }
    $RemotingErrorColumn = @(@('Message', 'Detail', 'Problems') | Where-Object { $RemotingColumns -contains $_ }) + @('Message') | Select-Object -First 1
    if ($RemotingColumns -notcontains $RemotingErrorColumn) {
        $RemotingColumns += $RemotingErrorColumn
    }
    $RemotingFail = {
        param($RemotingComputer, $RemotingText)
        $RemotingFailures.Add("${RemotingComputer}: $RemotingText")
        $RemotingFailedComputers.Add([string]$RemotingComputer)
        $RemotingRow = [ordered]@{}
        if ($RemotingTypeName) {
            $RemotingRow['PSTypeName'] = $RemotingTypeName
        }
        foreach ($RemotingColumn in $RemotingColumns) {
            $RemotingRow[$RemotingColumn] = $null
        }
        $RemotingRow['Date'] = "$(Get-Date)"
        $RemotingRow['ComputerName'] = $RemotingComputer
        foreach ($RemotingColumn in 'Changed', 'Success') {
            if ($RemotingRow.Contains($RemotingColumn)) {
                $RemotingRow[$RemotingColumn] = $false
            }
        }
        $RemotingRow[$RemotingErrorColumn] = $RemotingText
        [pscustomobject]$RemotingRow
    }

    # powershell.exe -File passes "-ComputerName a,b" as one string.
    $RemotingNetwork = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    $RemotingSelf = @('.', 'localhost', '127.0.0.1', '::1', $env:COMPUTERNAME, $RemotingNetwork.HostName)
    if ($RemotingNetwork.DomainName) {
        $RemotingSelf += "$($RemotingNetwork.HostName).$($RemotingNetwork.DomainName)"
    }
    $RemotingRunHere = $false
    $RemotingServers = New-Object System.Collections.Generic.List[string]
    foreach ($RemotingEntry in @($RemotingBound['ComputerName'])) {
        foreach ($RemotingName in @("$RemotingEntry" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
            if ($RemotingSelf -contains $RemotingName) {
                $RemotingRunHere = $true
            }
            elseif ($RemotingServers -notcontains $RemotingName) {
                $RemotingServers.Add($RemotingName)
            }
        }
    }
    if (-not $RemotingRunHere -and $RemotingServers.Count -eq 0) {
        throw '-ComputerName holds no computer name.'
    }

    # The script's own parameters, without the remoting ones and those that only mean something here.
    # A switch becomes a boolean: the switch object doesn't survive the trip to the server.
    # ProgressAction (PowerShell 7.4+) is unknown to a Windows PowerShell 5.1 endpoint.
    $RemotingSkip = @('ComputerName', 'Credential', 'UseSSL', 'ConfigurationName', 'SessionOption', 'OutVariable', 'OutBuffer', 'PipelineVariable', 'ErrorVariable', 'WarningVariable', 'InformationVariable', 'ProgressAction')
    $RemotingForward = @{}
    foreach ($RemotingKey in @($RemotingBound.Keys)) {
        if ($RemotingSkip -notcontains $RemotingKey) {
            $RemotingValue = $RemotingBound[$RemotingKey]
            if ($RemotingValue -is [System.Management.Automation.SwitchParameter]) {
                $RemotingValue = $RemotingValue.IsPresent
            }
            $RemotingForward[$RemotingKey] = $RemotingValue
        }
    }
    # -WhatIf inherited from a calling script isn't among the bound parameters.
    if ($WhatIfPreference -and $RemotingScript.Parameters.ContainsKey('WhatIf')) {
        $RemotingForward['WhatIf'] = $true
    }
    # Whether the script prompts depends on this session's $ConfirmPreference, which the servers
    # don't share, so it goes as -Confirm when -Confirm wasn't given.
    $RemotingBinding = @($RemotingScript.ScriptBlock.Attributes | Where-Object { $_ -is [System.Management.Automation.CmdletBindingAttribute] })
    $RemotingPrompts = $RemotingBinding.Count -gt 0 -and $RemotingBinding[0].SupportsShouldProcess
    if ($RemotingPrompts -and -not $RemotingForward.ContainsKey('Confirm') -and -not $RemotingForward['WhatIf']) {
        if ($ConfirmPreference -eq 'None') {
            $RemotingForward['Confirm'] = $false
        }
        elseif ($RemotingBinding[0].ConfirmImpact -ge $ConfirmPreference) {
            $RemotingForward['Confirm'] = $true
        }
    }

    if ($RemotingRunHere) {
        $RemotingIgnored = @(@('Credential', 'UseSSL', 'ConfigurationName', 'SessionOption') | Where-Object { $RemotingBound.ContainsKey($_) })
        if ($RemotingIgnored.Count -gt 0) {
            Write-VerboseLog "This computer's own names run here in this session, without -$($RemotingIgnored -join ', -')."
        }
        if ($RemotingServers.Count -eq 0) {
            # Only this computer: run as usual, so an error keeps its original form.
            & $RemotingScript.Path @RemotingForward
            return
        }
        try {
            & $RemotingScript.Path @RemotingForward
        }
        catch {
            & $RemotingFail $env:COMPUTERNAME $_.Exception.Message
        }
    }

    $RemotingSessionParameters = @{ ErrorAction = 'Stop' }
    foreach ($RemotingKey in 'Credential', 'UseSSL', 'ConfigurationName', 'SessionOption') {
        if ($RemotingBound.ContainsKey($RemotingKey)) {
            $RemotingSessionParameters[$RemotingKey] = $RemotingBound[$RemotingKey]
        }
    }
    if (-not $RemotingSessionParameters.ContainsKey('SessionOption')) {
        # Installs can run for hours; the scripts' own time-outs limit them, not WinRM's 3 minutes.
        $RemotingSessionParameters['SessionOption'] = New-PSSessionOption -OperationTimeout 0
    }

    # A script that loads files next to it ($PSScriptRoot), or uses $Script: variables (which need a
    # real script scope), gets its folder copied to the server's temp folder (also under -WhatIf);
    # any other script is sent as text, so nothing is written to the server.
    $RemotingFolder = ''
    $RemotingText = ''
    if ($null -ne $RemotingScript.ScriptBlock.Ast.Find({ param($Node) $Node -is [System.Management.Automation.Language.VariableExpressionAst] -and ($Node.VariablePath.UserPath -eq 'PSScriptRoot' -or $Node.VariablePath.IsScript) }, $true)) {
        $RemotingFolder = [System.IO.Path]::GetFileNameWithoutExtension($RemotingScript.Name) + '-' + [guid]::NewGuid().ToString('N')
    }
    else {
        $RemotingText = $RemotingScript.ScriptContents
    }
    $RemotingHostName = {
        $env:COMPUTERNAME
    }
    $RemotingNewFolder = {
        param($FolderName)
        $Folder = Join-Path $env:TEMP $FolderName
        New-Item -ItemType Directory -Path $Folder -Force | Out-Null
        $Folder
    }
    $RemotingRun = {
        param($FolderName, $Leaf, $ScriptText, $Arguments)
        # A throw would end Invoke-Command for every server, so it comes back as a marker, and so do
        # errors and warnings (remoting would show them without the server's name). Rows go back as
        # CliXml text, because remoting keeps only one level of nested properties.
        try {
            if ($FolderName) {
                $Command = Join-Path (Join-Path $env:TEMP $FolderName) $Leaf
            }
            else {
                $Command = [scriptblock]::Create($ScriptText)
            }
            & $Command @Arguments 2>&1 3>&1 | ForEach-Object {
                if ($_ -is [System.Management.Automation.ErrorRecord]) {
                    [pscustomobject]@{ RemotingFailure = $_.Exception.Message }
                }
                elseif ($_ -is [System.Management.Automation.WarningRecord]) {
                    [pscustomobject]@{ RemotingWarning = $_.Message }
                }
                else {
                    [System.Management.Automation.PSSerializer]::Serialize($_, 5)
                }
            }
        }
        catch {
            [pscustomobject]@{ RemotingFailure = $_.Exception.Message }
        }
    }
    $RemotingRemoveFolder = {
        param($FolderName)
        $Folder = Join-Path $env:TEMP $FolderName
        if (Test-Path -LiteralPath $Folder) {
            Remove-Item -LiteralPath $Folder -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    $RemotingSessions = New-Object System.Collections.Generic.List[object]
    $RemotingCleanup = New-Object System.Collections.Generic.List[object]
    $RemotingReady = New-Object System.Collections.Generic.List[object]
    $RemotingHosts = @()
    $RemotingHostOf = @{}
    if ($RemotingRunHere) {
        $RemotingHosts += $env:COMPUTERNAME
    }
    try {
        foreach ($RemotingName in $RemotingServers) {
            # The name given, until the server's own name is known.
            $RemotingHost = $RemotingName
            try {
                Write-VerboseLog "Connecting to $RemotingName"
                $RemotingSession = New-PSSession -ComputerName $RemotingName @RemotingSessionParameters
                $RemotingSessions.Add($RemotingSession)
                $RemotingHost = "$(Invoke-Command -Session $RemotingSession -ScriptBlock $RemotingHostName)"
                if ($RemotingHosts -contains $RemotingHost) {
                    Write-Warning "$RemotingName is $RemotingHost, which -ComputerName already names; the script runs there once."
                    continue
                }
                $RemotingHosts += $RemotingHost
                $RemotingHostOf[$RemotingSession.ComputerName] = $RemotingHost
                if ($RemotingFolder) {
                    $RemotingPath = Invoke-Command -Session $RemotingSession -ScriptBlock $RemotingNewFolder -ArgumentList $RemotingFolder
                    $RemotingCleanup.Add($RemotingSession)
                    $RemotingFiles = @(Get-ChildItem -LiteralPath (Split-Path -Parent $RemotingScript.Path) -File | ForEach-Object { $_.FullName })
                    Write-VerboseLog "Copying $($RemotingFiles.Count) file(s) to $RemotingHost ($RemotingPath)"
                    Copy-Item -LiteralPath $RemotingFiles -Destination $RemotingPath -ToSession $RemotingSession -Force -WhatIf:$false -Confirm:$false
                }
                $RemotingReady.Add($RemotingSession)
            }
            catch {
                & $RemotingFail $RemotingHost $_.Exception.Message
            }
        }

        # Confirmation prompts from several servers at once would mix, so then they run one by one.
        $RemotingOneByOne = $false
        if ($RemotingReady.Count -gt 1 -and -not $RemotingForward['WhatIf'] -and $RemotingForward.ContainsKey('Confirm')) {
            $RemotingOneByOne = [bool]$RemotingForward['Confirm']
        }
        $RemotingGroups = New-Object System.Collections.Generic.List[object]
        if ($RemotingOneByOne) {
            foreach ($RemotingSession in $RemotingReady) {
                $RemotingGroups.Add(@($RemotingSession))
            }
        }
        elseif ($RemotingReady.Count -gt 0) {
            $RemotingGroups.Add($RemotingReady.ToArray())
        }

        foreach ($RemotingGroup in $RemotingGroups) {
            Write-VerboseLog "Running $($RemotingScript.Name) on $(@($RemotingGroup | ForEach-Object { $_.ComputerName }) -join ', ')"
            $RemotingErrors = $null
            Invoke-Command -Session $RemotingGroup -ScriptBlock $RemotingRun -ArgumentList $RemotingFolder, $RemotingScript.Name, $RemotingText, $RemotingForward -ErrorAction SilentlyContinue -ErrorVariable RemotingErrors |
                ForEach-Object {
                    if ($_ -is [string]) {
                        [System.Management.Automation.PSSerializer]::Deserialize([string]$_)
                    }
                    else {
                        $RemotingOrigin = $_.PSComputerName
                        if ($RemotingHostOf[$RemotingOrigin]) {
                            $RemotingOrigin = $RemotingHostOf[$RemotingOrigin]
                        }
                        if ($_.PSObject.Properties['RemotingWarning']) {
                            Write-Warning "${RemotingOrigin}: $($_.RemotingWarning)"
                        }
                        elseif ($_.PSObject.Properties['RemotingFailure']) {
                            & $RemotingFail $RemotingOrigin $_.RemotingFailure
                        }
                    }
                }
            foreach ($RemotingError in $RemotingErrors) {
                $RemotingOrigin = 'unknown server'
                if ($RemotingError.PSObject.Properties['OriginInfo'] -and $RemotingError.OriginInfo) {
                    $RemotingOrigin = $RemotingError.OriginInfo.PSComputerName
                    if ($RemotingHostOf[$RemotingOrigin]) {
                        $RemotingOrigin = $RemotingHostOf[$RemotingOrigin]
                    }
                }
                & $RemotingFail $RemotingOrigin $RemotingError.Exception.Message
            }
        }
    }
    finally {
        foreach ($RemotingSession in $RemotingCleanup) {
            if ($RemotingSession.State -eq 'Opened') {
                Invoke-Command -Session $RemotingSession -ScriptBlock $RemotingRemoveFolder -ArgumentList $RemotingFolder -ErrorAction SilentlyContinue
            }
        }
        foreach ($RemotingSession in $RemotingSessions) {
            Remove-PSSession -Session $RemotingSession -WhatIf:$false -Confirm:$false -ErrorAction SilentlyContinue
        }
    }

    if ($RemotingFailures.Count -gt 0) {
        throw "$($RemotingScript.Name) failed on $(@($RemotingFailedComputers | Sort-Object -Unique).Count) computer(s):`n - $($RemotingFailures -join "`n - ")"
    }
}

# With -ComputerName, the script runs on those computers instead (see Invoke-ScriptOnServer).
if ($PSBoundParameters.ContainsKey('ComputerName')) {
    Invoke-ScriptOnServer -RemotingInvocation $MyInvocation -RemotingBound $PSBoundParameters
    return
}

function Assert-Administrator {
    # Throws unless this session is elevated.
    $Principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Run this script as administrator (elevated) on $env:COMPUTERNAME."
    }
}

function Import-IisAdministration {
    # Loads Microsoft.Web.Administration from the IIS folder; throws when IIS is not installed.
    if ('Microsoft.Web.Administration.ServerManager' -as [type]) { return }
    $AssemblyPath = Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll'
    if (-not (Test-Path -LiteralPath $AssemblyPath)) {
        throw "IIS is not installed on $env:COMPUTERNAME ($AssemblyPath not found)."
    }
    Add-Type -Path $AssemblyPath
}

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
    Import-IisAdministration
    Assert-Administrator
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
        Move-FileIntoPlace -TempPath $TempPath -Path $Path
    }
    finally {
        if (Test-Path -LiteralPath $TempPath) { Remove-Item -LiteralPath $TempPath -Force }
    }
}

function Move-FileIntoPlace {
    # Swaps a finished temp file (same folder) in for $Path in one step, so readers see the old
    # file or the new one, never a partial one. Replace gives the file the temp file's owner and
    # an extra SYSTEM entry, so the original security descriptor is written back afterwards.
    param([string]$TempPath, [string]$Path)
    if (Test-Path -LiteralPath $Path) {
        $OriginalSddl = (Get-Acl -LiteralPath $Path).Sddl
        [System.IO.File]::Replace($TempPath, $Path, [NullString]::Value)
        try {
            $FileAcl = Get-Acl -LiteralPath $Path
            $FileAcl.SetSecurityDescriptorSddlForm($OriginalSddl)
            Set-Acl -LiteralPath $Path -AclObject $FileAcl
        }
        catch {
            Write-Warning "$Path : the new file is in place, but its original owner and permissions could not be restored: $($_.Exception.Message)"
        }
    }
    else {
        [System.IO.File]::Move($TempPath, $Path)
    }
}

function Copy-FileIntoPlace {
    # Copies $Source over $Path through a temp file next to $Path (see Move-FileIntoPlace).
    param([string]$Source, [string]$Path)
    $TempPath = "$Path.tmp-$([guid]::NewGuid().ToString('N'))"
    try {
        Copy-Item -LiteralPath $Source -Destination $TempPath
        Move-FileIntoPlace -TempPath $TempPath -Path $Path
    }
    finally {
        if (Test-Path -LiteralPath $TempPath) { Remove-Item -LiteralPath $TempPath -Force }
    }
}

function Read-KeyFile {
    # Reads the <machineKey> element that -ExportKeysTo writes. Returns ValidationKey and DecryptionKey.
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Key file not found: $Path" }
    $Xml = New-Object System.Xml.XmlDocument
    try {
        $Xml.Load($Path)
    }
    catch {
        throw "Key file $Path is not valid XML: $($_.Exception.Message)"
    }
    $Element = $Xml.DocumentElement
    if ($Element.LocalName -ne 'machineKey') { throw "Key file $Path : root element is not <machineKey>." }
    $Keys = [pscustomobject]@{
        ValidationKey = $Element.GetAttribute('validationKey').ToUpperInvariant()
        DecryptionKey = $Element.GetAttribute('decryptionKey').ToUpperInvariant()
    }
    if ($Keys.ValidationKey -notmatch '^[0-9A-F]{128}$' -or $Keys.DecryptionKey -notmatch '^[0-9A-F]{64}$') {
        throw "Key file $Path : validationKey must be 128 and decryptionKey 64 hexadecimal characters."
    }
    $Keys
}

function Test-KeyFileCurrent {
    # True when $Path already holds exactly these keys.
    param([string]$Path, [string]$NewValidationKey, [string]$NewDecryptionKey)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    try {
        $Existing = Read-KeyFile -Path $Path
        return ($Existing.ValidationKey -eq $NewValidationKey -and $Existing.DecryptionKey -eq $NewDecryptionKey)
    }
    catch {
        Write-VerboseLog "Existing file $Path is not a key file: $($_.Exception.Message)"
        return $false
    }
}

function Export-KeyFile {
    param([string]$Path, [string]$NewValidationKey, [string]$NewDecryptionKey)
    $Folder = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $Folder)) { $null = New-Item -ItemType Directory -Path $Folder -Force }
    $null = New-Item -ItemType File -Path $Path -Force
    Protect-SecretPath -Path $Path   # restrict before the secret is written
    "<machineKey validationKey=`"$NewValidationKey`" decryptionKey=`"$NewDecryptionKey`" validation=`"HMACSHA256`" decryption=`"AES`" />" |
        Set-Content -LiteralPath $Path -Encoding UTF8
}

function Get-ActionResult {
    param([string]$Path, [string]$Action, $Before, [bool]$Changed, [string]$BackupPath, [string]$Message)
    [pscustomobject]@{
        Date               = "$(Get-Date)"
        ComputerName       = $env:COMPUTERNAME
        Path               = $Path
        Action             = $Action
        PreviousValidation = if ($Before) { $Before.Validation } else { $null }
        PreviousDecryption = if ($Before) { $Before.Decryption } else { $null }
        PreviousKeys       = if ($Before) { $Before.Keys } else { $null }
        Changed            = $Changed
        BackupPath         = $BackupPath
        Message            = $Message
    }
}

function Get-SkipMessage {
    # Message for an item that ShouldProcess turned down: -WhatIf, or -Confirm answered No.
    param([string]$Would)
    if ($WhatIfPreference) { return "WhatIf: would $Would" }
    'Skipped: not confirmed.'
}

# Restore
if ($PSCmdlet.ParameterSetName -eq 'Restore') {
    $ManifestPath = Join-Path $RestoreFrom 'manifest.json'
    if (-not (Test-Path -LiteralPath $ManifestPath)) { throw "No manifest.json in $RestoreFrom" }
    $Manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
    foreach ($Entry in @($Manifest.Files | ForEach-Object { $_ })) {
        # The current file may be the broken one that the restore is meant to fix.
        $Before = $null
        try {
            $Before = Read-MachineKeyState $Entry.Path
        }
        catch {
            Write-Warning "$($Entry.Path) cannot be read as XML ($($_.Exception.Message)); it will be replaced from the backup."
        }
        $Changed = $false
        if ($Entry.Existed) {
            $Source = Join-Path $RestoreFrom $Entry.BackupFile
            if (-not (Test-Path -LiteralPath $Source -PathType Leaf)) { throw "Backup file not found: $Source" }
            $Same = $false
            if (Test-Path -LiteralPath $Entry.Path) {
                $Same = (Get-FileHash -LiteralPath $Source).Hash -eq (Get-FileHash -LiteralPath $Entry.Path).Hash
            }
            if ($Same) {
                $Message = 'Already identical to the backup.'
            }
            elseif ($PSCmdlet.ShouldProcess($Entry.Path, "Restore from $Source")) {
                Assert-Administrator
                Copy-FileIntoPlace -Source $Source -Path $Entry.Path
                $Changed = $true
                $Message = 'Restored from the backup.'
            }
            else {
                $Message = Get-SkipMessage -Would "restore the file from $Source."
            }
            Get-ActionResult -Path $Entry.Path -Action 'Restore' -Before $Before -Changed $Changed -BackupPath $RestoreFrom -Message $Message
        }
        else {
            if (-not (Test-Path -LiteralPath $Entry.Path)) {
                $Message = 'Already absent.'
            }
            elseif ($PSCmdlet.ShouldProcess($Entry.Path, 'Remove the web.config this script created')) {
                Assert-Administrator
                Remove-Item -LiteralPath $Entry.Path -Force
                $Changed = $true
                $Message = 'Removed; the file did not exist before the backup.'
            }
            else {
                $Message = Get-SkipMessage -Would 'remove the web.config this script created.'
            }
            Get-ActionResult -Path $Entry.Path -Action 'Remove' -Before $Before -Changed $Changed -BackupPath $RestoreFrom -Message $Message
        }
    }
    return
}

# Keys: imported, passed, or generated
if ($ImportKeysFrom -and ($ValidationKey -or $DecryptionKey)) {
    throw 'Pass -ImportKeysFrom or -ValidationKey / -DecryptionKey, not both.'
}
if ([bool]$ValidationKey -ne [bool]$DecryptionKey) {
    throw 'Pass both -ValidationKey and -DecryptionKey, or neither (to generate new ones).'
}
if ($ImportKeysFrom) {
    $ImportedKeys = Read-KeyFile -Path $ImportKeysFrom
    $NewValidationKey = $ImportedKeys.ValidationKey
    $NewDecryptionKey = $ImportedKeys.DecryptionKey
    Write-VerboseLog "Using the keys in $ImportKeysFrom."
}
elseif ($ValidationKey) {
    $NewValidationKey = $ValidationKey.ToUpperInvariant()
    $NewDecryptionKey = $DecryptionKey.ToUpperInvariant()
    Write-VerboseLog 'Using the keys passed on the command line.'
}
else {
    $NewValidationKey = Get-RandomHexKey -Bytes 64   # HMACSHA256 validation key
    $NewDecryptionKey = Get-RandomHexKey -Bytes 32   # AES-256 decryption key
    Write-VerboseLog 'Generated new keys.'
}

# Plan
$Targets = @(Get-MachineKeyTarget -SetName $PSCmdlet.ParameterSetName -Site $SiteName -Path $ApplicationPath -File $ConfigPath)
$Plan = foreach ($Target in $Targets) {
    $Before = Read-MachineKeyState $Target
    $KeysMatch = $Before.ValidationKey -eq $NewValidationKey -and $Before.DecryptionKey -eq $NewDecryptionKey
    $Current = $KeysMatch -and $Before.Validation -eq 'HMACSHA256' -and $Before.Decryption -eq 'AES'
    Write-VerboseLog ("{0}: validation={1} decryption={2} keys={3}" -f $Target, $Before.Validation, $Before.Decryption, $Before.Keys)
    [pscustomobject]@{ Path = $Target; Before = $Before; Current = $Current }
}
$Pending = @($Plan | Where-Object { -not $_.Current })
foreach ($Item in @($Plan | Where-Object { $_.Current })) {
    Get-ActionResult -Path $Item.Path -Action 'Update' -Before $Item.Before -Changed $false -BackupPath $null -Message 'Already has these keys.'
}

$ExportPath = ''
$ExportPending = $false
if ($ExportKeysTo) {
    $ExportPath = [System.IO.Path]::GetFullPath($ExportKeysTo)
    $ExportPending = -not (Test-KeyFileCurrent -Path $ExportPath -NewValidationKey $NewValidationKey -NewDecryptionKey $NewDecryptionKey)
    if (-not $ExportPending) {
        Get-ActionResult -Path $ExportPath -Action 'ExportKeys' -Before $null -Changed $false -BackupPath $null -Message 'Already holds these keys.'
    }
}

if ($Pending.Count -eq 0) {
    Write-VerboseLog 'Every target already has these keys.'
    if ($ExportPending) {
        if ($PSCmdlet.ShouldProcess($ExportPath, 'Write the machineKey element (the keys) to this file')) {
            Assert-Administrator
            Export-KeyFile -Path $ExportPath -NewValidationKey $NewValidationKey -NewDecryptionKey $NewDecryptionKey
            Get-ActionResult -Path $ExportPath -Action 'ExportKeys' -Before $null -Changed $true -BackupPath $null -Message 'Keys written; only Administrators and SYSTEM can read the file.'
        }
        else {
            Get-ActionResult -Path $ExportPath -Action 'ExportKeys' -Before $null -Changed $false -BackupPath $null -Message (Get-SkipMessage -Would 'write the keys to this file.')
        }
    }
    return
}

$ActionText = 'Back up and replace machineKey (HMACSHA256 / AES); ASP.NET apps will restart'
if ($ExportPending) { $ActionText += "; write the keys to $ExportPath first" }
if (-not $PSCmdlet.ShouldProcess(($Pending.Path -join ', '), $ActionText)) {
    if ($ExportPending) {
        Get-ActionResult -Path $ExportPath -Action 'ExportKeys' -Before $null -Changed $false -BackupPath $null -Message (Get-SkipMessage -Would 'write the keys to this file.')
    }
    foreach ($Item in $Pending) {
        Get-ActionResult -Path $Item.Path -Action 'Update' -Before $Item.Before -Changed $false -BackupPath $null -Message (Get-SkipMessage -Would 'back up the file and replace its machineKey (HMACSHA256 / AES); ASP.NET apps restart.')
    }
    return
}
Assert-Administrator

# 1. Export first, so the keys are safe before any web.config changes.
if ($ExportPending) {
    Export-KeyFile -Path $ExportPath -NewValidationKey $NewValidationKey -NewDecryptionKey $NewDecryptionKey
    Get-ActionResult -Path $ExportPath -Action 'ExportKeys' -Before $null -Changed $true -BackupPath $null -Message 'Keys written; only Administrators and SYSTEM can read the file.'
}

# 2. Back up every target.
# Two runs in the same second must not share a folder: the second manifest would replace the first.
$BackupStamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$BackupPath = Join-Path $BackupRoot $BackupStamp
$BackupSuffix = 1
while (Test-Path -LiteralPath $BackupPath) {
    $BackupSuffix++
    $BackupPath = Join-Path $BackupRoot "$BackupStamp-$BackupSuffix"
}
$null = New-Item -ItemType Directory -Path $BackupPath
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
Write-VerboseLog "Backup: $BackupPath"

# 3. Apply; roll back everything already written if one file fails.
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
        if ($Entry.Existed) { Copy-FileIntoPlace -Source (Join-Path $BackupPath $Entry.BackupFile) -Path $Entry.Path }
        elseif (Test-Path -LiteralPath $Entry.Path) { Remove-Item -LiteralPath $Entry.Path -Force }
    }
    throw
}
foreach ($Entry in $Entries) {
    Get-ActionResult -Path $Entry.Path -Action 'Update' -Before $Entry.Before -Changed $true -BackupPath $BackupPath -Message "machineKey replaced. Undo: -RestoreFrom '$BackupPath'"
}
