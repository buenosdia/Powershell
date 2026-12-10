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
.\Uninstall-DscV3.ps1 -WhatIf
.EXAMPLE
.\Uninstall-DscV3.ps1 -Confirm:$false
.EXAMPLE
.\Uninstall-DscV3.ps1 -ComputerName web01, web02 -UseSSL -WhatIf
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
[OutputType([pscustomobject])]
param(
    [ValidateNotNullOrEmpty()]
    [string]$InstallPath,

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
