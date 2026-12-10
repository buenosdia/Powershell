#requires -Version 5.1

<#
.SYNOPSIS
Silently uninstalls SQL Server Management Studio (SSMS) of one major version.
.DESCRIPTION
SSMS 21 and later: asks vswhere.exe for instances of -MajorVersion (default 22) and removes
each one with the Visual Studio Installer: setup.exe uninstall --installPath <path> --quiet
--norestart. SSMS 18 to 20 are setup bundles instead: the bundle registered as "Microsoft SQL
Server Management Studio - <version>" is run from the package cache with its own quiet
uninstall command plus /norestart. Either way the script then checks that the version is
gone and fails if it isn't. Without -MajorVersion 18-20, an older SSMS is left alone, with
a warning. The Visual Studio Installer itself stays installed (Visual Studio and other
products share it); remove it from Apps if nothing else uses it. Run as administrator; -WhatIf works without elevation. Asks for confirmation
unless -Confirm:$false is given.

Returns one object: Date, ComputerName, Name, MajorVersion, PreviousVersion, Installed
(state after the run), Action (Removed or None), Changed, RebootRequired, Message and
Method (VsInstaller or SetupBundle).
.PARAMETER MajorVersion
Major release branch of SSMS to uninstall (18 or later). Default: 22.
.PARAMETER TimeoutMinutes
How long to wait for the Visual Studio Installer before failing. Default: 120.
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
.\Uninstall-Ssms.ps1 -WhatIf
.EXAMPLE
.\Uninstall-Ssms.ps1 -MajorVersion 22 -Confirm:$false
.EXAMPLE
.\Uninstall-Ssms.ps1 -MajorVersion 20 -WhatIf
.EXAMPLE
.\Uninstall-Ssms.ps1 -ComputerName sql01, sql02 -UseSSL -WhatIf
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
[OutputType([pscustomobject])]
param(
    [ValidateRange(18, 99)]
    [int]$MajorVersion = 22,

    [ValidateRange(1, 1440)]
    [int]$TimeoutMinutes = 120,

    [string[]]$ComputerName,

    [pscredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [System.Management.Automation.Remoting.PSSessionOption]$SessionOption
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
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

function Assert-Administrator {
    $Principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script as administrator: uninstalling SSMS requires it.'
    }
}

function Invoke-Installer {
    # Runs an installer, waits for it up to the timeout and returns its exit code. Retries while Windows Installer is busy (1618).
    param([string]$FilePath, [string]$ArgumentList, [int]$Minutes)

    $Attempt = 0
    while ($true) {
        $Attempt++
        Write-VerboseLog "Running $FilePath $ArgumentList"
        $Process = Start-Process -FilePath $FilePath -ArgumentList $ArgumentList -PassThru
        $null = $Process.Handle
        if (-not $Process.WaitForExit($Minutes * 60000)) {
            throw "$FilePath is still running after $Minutes minutes (process id $($Process.Id)). It was left running; check it before trying again."
        }
        $ExitCode = $Process.ExitCode
        Write-VerboseLog "$FilePath exited with code $ExitCode"
        if ($ExitCode -eq 1618 -and $Attempt -lt 5) {
            Write-Warning "Another installation is in progress (exit code 1618). Waiting 60 seconds; attempt $Attempt of 5."
            Start-Sleep -Seconds 60
            continue
        }
        return $ExitCode
    }
}

function Invoke-VsInstaller {
    # Runs the Visual Studio Installer. Exit code 8006 means Visual Studio processes are running: right
    # after an install, its background native-image compile (VSNgenRunner, mscorsvw); otherwise an open
    # SSMS. Waits for them instead of forcing them closed, up to 10 attempts a minute apart.
    param([string]$FilePath, [string]$ArgumentList, [int]$Minutes)

    for ($Attempt = 1; $true; $Attempt++) {
        $ExitCode = Invoke-Installer -FilePath $FilePath -ArgumentList $ArgumentList -Minutes $Minutes
        if ($ExitCode -ne 8006) {
            return $ExitCode
        }
        if ($Attempt -ge 10) {
            throw "SSMS: Visual Studio processes are still running after $Attempt attempts (exit code 8006): close SSMS, or wait for the background compile after an install to finish, and run this again. The logs are in $env:TEMP (dd_*.log)."
        }
        Write-Warning "SSMS: Visual Studio processes are running (exit code 8006). Waiting 60 seconds; attempt $Attempt of 10."
        Start-Sleep -Seconds 60
    }
}
function Get-UninstallEntry {
    # Returns the machine-wide uninstall registry entries (64-bit and 32-bit views) whose DisplayName matches a pattern.
    param([string]$Pattern)

    foreach ($View in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
        $BaseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $View)
        try {
            $UninstallKey = $BaseKey.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', $false)
            if ($null -eq $UninstallKey) {
                continue
            }
            try {
                foreach ($SubKeyName in $UninstallKey.GetSubKeyNames()) {
                    $Entry = $UninstallKey.OpenSubKey($SubKeyName, $false)
                    try {
                        $DisplayName = [string]$Entry.GetValue('DisplayName', '')
                        if ($DisplayName -match $Pattern) {
                            [pscustomobject]@{
                                KeyName         = $SubKeyName
                                DisplayName     = $DisplayName
                                DisplayVersion  = [string]$Entry.GetValue('DisplayVersion', '')
                                UninstallString = [string]$Entry.GetValue('UninstallString', '')
                                QuietUninstallString = [string]$Entry.GetValue('QuietUninstallString', '')
                                InstallLocation = [string]$Entry.GetValue('InstallLocation', '')
                            }
                        }
                    }
                    finally {
                        $Entry.Dispose()
                    }
                }
            }
            finally {
                $UninstallKey.Dispose()
            }
        }
        finally {
            $BaseKey.Dispose()
        }
    }
}

function Get-VsInstallerTool {
    param([string]$ToolName)

    $ProgramFilesX86 = ${env:ProgramFiles(x86)}
    if (-not $ProgramFilesX86) {
        return $null
    }
    $Candidate = Join-Path $ProgramFilesX86 "Microsoft Visual Studio\Installer\$ToolName"
    if (Test-Path -LiteralPath $Candidate) {
        return $Candidate
    }
    $null
}

function Get-SsmsInstance {
    # Returns the SSMS instances of one major branch that vswhere.exe lists (Version, InstallPath).
    param([int]$Major)

    $VsWhere = Get-VsInstallerTool -ToolName 'vswhere.exe'
    if (-not $VsWhere) {
        return
    }
    $Range = "[$Major.0,$($Major + 1).0)"
    # No stderr redirection: under Windows PowerShell 5.1 it turns native stderr text into terminating errors.
    $JsonText = (& $VsWhere -products Microsoft.VisualStudio.Product.Ssms -version $Range -format json) -join "`n"
    if (-not $JsonText -or -not $JsonText.Trim().StartsWith('[')) {
        return
    }
    # Windows PowerShell 5.1 emits a JSON array as one object; ForEach-Object unrolls it on both versions.
    foreach ($Instance in @($JsonText | ConvertFrom-Json | ForEach-Object { $_ })) {
        if ($null -ne $Instance -and $Instance.PSObject.Properties['installationPath']) {
            [pscustomobject]@{
                Version     = if ($Instance.PSObject.Properties['installationVersion']) { [string]$Instance.installationVersion } else { '' }
                InstallPath = [string]$Instance.installationPath
            }
        }
    }
}

function Get-LegacySsmsBundle {
    # Returns the SSMS 18-20 setup bundles of one major version (Version from the display name,
    # the bundle's quiet uninstall command). Their DisplayVersion doesn't follow the SSMS number.
    param([int]$Major)

    $Seen = @{}
    foreach ($Entry in @(Get-UninstallEntry -Pattern '^Microsoft SQL Server Management Studio - \d+\.')) {
        if ($Entry.DisplayName -match ' - (\d+)\.(\S+)$' -and [int]$Matches[1] -eq $Major -and $Entry.QuietUninstallString -and -not $Seen.ContainsKey($Entry.KeyName)) {
            $Seen[$Entry.KeyName] = $true
            [pscustomobject]@{
                Version        = "$($Matches[1]).$($Matches[2])"
                KeyName        = $Entry.KeyName
                QuietUninstall = $Entry.QuietUninstallString
            }
        }
    }
}

function Get-SsmsTarget {
    # SSMS 21 and later are Visual Studio Installer instances; 18-20 are setup bundles.
    param([int]$Major)
    if ($Major -le 20) {
        Get-LegacySsmsBundle -Major $Major
    }
    else {
        Get-SsmsInstance -Major $Major
    }
}

$IsLegacy = $MajorVersion -le 20
$Instances = @(Get-SsmsTarget -Major $MajorVersion)
$Installed = $Instances.Count -gt 0
if (-not $Installed -and -not $IsLegacy) {
    $LegacyNames = @(Get-UninstallEntry -Pattern '^Microsoft SQL Server Management Studio - \d+\.' | ForEach-Object { $_.DisplayName } | Select-Object -Unique)
    if ($LegacyNames.Count -gt 0) {
        Write-Warning "SSMS: found $($LegacyNames -join ', '), which is not SSMS $MajorVersion and was left alone; to remove it, give its -MajorVersion (e.g. 20)."
    }
}

$PreviousVersion = $Instances | ForEach-Object { $_.Version } | Where-Object { $_ } | Select-Object -First 1
$Action = 'None'
$Changed = $false
$RebootRequired = $false
$Method = if (-not $Installed) { $null } elseif ($IsLegacy) { 'SetupBundle' } else { 'VsInstaller' }
$Message = 'Not installed.'

if ($Installed) {
    $VsSetup = $null
    if (-not $IsLegacy) {
        $VsSetup = Get-VsInstallerTool -ToolName 'setup.exe'
        if (-not $VsSetup) {
            throw 'SSMS: the Visual Studio Installer setup.exe was not found, so SSMS cannot be uninstalled.'
        }
    }
    $Operation = if ($PreviousVersion) { "uninstall SSMS $PreviousVersion" } else { "uninstall SSMS $MajorVersion" }
    if ($PSCmdlet.ShouldProcess("SSMS $MajorVersion on $env:COMPUTERNAME", $Operation)) {
        Assert-Administrator
        foreach ($Instance in $Instances) {
            if ($IsLegacy) {
                # The registered quiet uninstall command: "<Package Cache>\SSMS-Setup-ENU.exe" /uninstall /quiet
                if ($Instance.QuietUninstall -notmatch '^\s*"([^"]+)"\s*(.*)$') {
                    throw "SSMS: the uninstall command of SSMS $($Instance.Version) has an unexpected form: $($Instance.QuietUninstall)"
                }
                $BundlePath = $Matches[1]
                $Arguments = "$($Matches[2].Trim()) /norestart"
                if (-not (Test-Path -LiteralPath $BundlePath -PathType Leaf)) {
                    throw "SSMS: the setup bundle of SSMS $($Instance.Version) is missing from the package cache ($BundlePath), so it can't be uninstalled silently."
                }
                $ExitCode = Invoke-Installer -FilePath $BundlePath -ArgumentList $Arguments -Minutes $TimeoutMinutes
                if (@(0, 3010, 1641) -notcontains $ExitCode) {
                    throw "SSMS: the uninstall of SSMS $($Instance.Version) failed with exit code $ExitCode. The setup logs are in $env:TEMP (SSMS_*.log)."
                }
            }
            else {
                $Arguments = "uninstall --installPath `"$($Instance.InstallPath)`" --quiet --norestart"
                $ExitCode = Invoke-VsInstaller -FilePath $VsSetup -ArgumentList $Arguments -Minutes $TimeoutMinutes
                if (@(0, 3010, 1641) -notcontains $ExitCode) {
                    throw "SSMS: the uninstall failed with exit code $ExitCode. The Visual Studio Installer logs are in $env:TEMP (dd_*.log)."
                }
            }
            if ($ExitCode -ne 0) {
                $RebootRequired = $true
            }
        }
        $Remaining = @(Get-SsmsTarget -Major $MajorVersion)
        if ($Remaining.Count -gt 0) {
            throw "SSMS: SSMS $MajorVersion is still installed after the uninstall ($($Remaining[0].Version))."
        }
        $Installed = $false
        $Action = 'Removed'
        $Changed = $true
        $Message = if ($PreviousVersion) { "Removed SSMS $PreviousVersion." } else { "Removed SSMS $MajorVersion." }
        if (-not $IsLegacy) {
            Write-VerboseLog 'SSMS: the Visual Studio Installer stays installed; other products may use it.'
        }
    }
    elseif ($WhatIfPreference) {
        $Message = "WhatIf: would $Operation."
    }
    else {
        $Message = 'Skipped: not confirmed.'
    }
}

[pscustomobject]@{
    Date            = "$(Get-Date)"
    ComputerName    = $env:COMPUTERNAME
    Name            = 'SSMS'
    MajorVersion    = $MajorVersion
    PreviousVersion = $PreviousVersion
    Installed       = $Installed
    Action          = $Action
    Changed         = $Changed
    RebootRequired  = $RebootRequired
    Message         = $Message
    Method          = $Method
}
