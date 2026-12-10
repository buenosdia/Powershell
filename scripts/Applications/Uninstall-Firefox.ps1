#requires -Version 5.1

<#
.SYNOPSIS
Silently uninstalls Mozilla Firefox from the local machine.
.DESCRIPTION
Finds machine-wide Firefox installations (Release and ESR, 64-bit and 32-bit) in the
uninstall registry. MSI-registered installations are removed with msiexec.exe /x
<ProductCode> /qn /norestart, the others with uninstall\helper.exe /S. The script then
checks that Firefox is no longer detected and fails if it is. If Firefox was running, files
in use stay until the next restart (RebootRequired = $true). Run as administrator;
-WhatIf works without elevation. Asks for confirmation unless -Confirm:$false is given.

In a remote session (PowerShell remoting, a network logon) the uninstallers run as SYSTEM
through a one-time scheduled task: Firefox's uninstaller starts a firefox.exe background task,
which hangs in a network logon, and then gives up because Firefox seems to be in use.

The Mozilla Maintenance Service is not removed (other Mozilla products may use it); a
warning says so when it is still installed. If msiexec fails, its log is kept in $env:TEMP
and named in the error.

Returns one object: Date, ComputerName, Name, PreviousVersion, Installed (state after the
run), Action (Removed or None), Changed, RebootRequired, Message and Method.
.PARAMETER TimeoutMinutes
How long to wait for each uninstaller before failing. Default: 30.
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
.\Uninstall-Firefox.ps1 -WhatIf
.EXAMPLE
.\Uninstall-Firefox.ps1 -Confirm:$false
.EXAMPLE
.\Uninstall-Firefox.ps1 -ComputerName web01, web02 -UseSSL -WhatIf
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
[OutputType([pscustomobject])]
param(
    [ValidateRange(1, 1440)]
    [int]$TimeoutMinutes = 30,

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
        throw 'Run this script as administrator: uninstalling Mozilla Firefox requires it.'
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

function Test-NetworkLogon {
    # True in a network logon, such as a PowerShell remoting session (the NETWORK group, S-1-5-2, is in the token).
    @([System.Security.Principal.WindowsIdentity]::GetCurrent().Groups | Where-Object { $_.Value -eq 'S-1-5-2' }).Count -gt 0
}

function Invoke-InstallerAsSystem {
    # Runs an installer as SYSTEM through a one-time scheduled task, waits for it up to the timeout and
    # returns its exit code. Firefox's setup and uninstaller start firefox.exe background tasks, which
    # hang in a network logon (setup stalls, the uninstaller gives up); as SYSTEM they finish normally.
    param([string]$FilePath, [string]$ArgumentList, [int]$Minutes)

    $Attempt = 0
    while ($true) {
        $Attempt++
        $TaskName = 'Firefox-setup-' + [guid]::NewGuid().ToString('N')
        Write-VerboseLog "Running as SYSTEM (scheduled task $TaskName): $FilePath $ArgumentList"
        $TaskAction = New-ScheduledTaskAction -Execute $FilePath -Argument $ArgumentList
        $TaskSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes $Minutes) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        $null = Register-ScheduledTask -TaskName $TaskName -Action $TaskAction -Settings $TaskSettings -User 'SYSTEM' -RunLevel Highest -Force
        try {
            Start-ScheduledTask -TaskName $TaskName
            $Deadline = (Get-Date).AddMinutes($Minutes)
            do {
                Start-Sleep -Seconds 2
                $TaskState = (Get-ScheduledTask -TaskName $TaskName).State
                $ExitCode = (Get-ScheduledTaskInfo -TaskName $TaskName).LastTaskResult
                # 267009: still running; 267011: not started yet.
                $Finished = "$TaskState" -ne 'Running' -and @(267009, 267011) -notcontains $ExitCode
            } while (-not $Finished -and (Get-Date) -lt $Deadline)
            if (-not $Finished) {
                Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
                throw "$FilePath (run as SYSTEM) was still running after $Minutes minutes and was stopped."
            }
        }
        finally {
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        }
        Write-VerboseLog "$FilePath exited with code $ExitCode"
        if ($ExitCode -eq 1618 -and $Attempt -lt 5) {
            Write-Warning "Another installation is in progress (exit code 1618). Waiting 60 seconds; attempt $Attempt of 5."
            Start-Sleep -Seconds 60
            continue
        }
        return $ExitCode
    }
}

function Save-InstallerLog {
    # Moves an installer log to $env:TEMP so it survives the work folder cleanup; returns the new path.
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) {
        return '(no log was written)'
    }
    $KeptName = '{0}-{1:yyyyMMdd-HHmmss}.log' -f [System.IO.Path]::GetFileNameWithoutExtension($Path), (Get-Date)
    $KeptPath = Join-Path $env:TEMP $KeptName
    Move-Item -LiteralPath $Path -Destination $KeptPath -Force
    $KeptPath
}

function Split-ExecutablePath {
    param([string]$CommandLine)

    if (-not $CommandLine) {
        return $null
    }
    $Trimmed = $CommandLine.Trim()
    if ($Trimmed -match '^"([^"]+)"') {
        return $Matches[1]
    }
    if ($Trimmed -match '^(\S+\.exe)\b') {
        return $Matches[1]
    }
    $Trimmed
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

function Get-FirefoxUninstallStep {
    # Returns one object per uninstall action needed: Method (Msi or Exe), ProductCode, FilePath, ArgumentList and Version.
    $GuidPattern = '\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}'
    $SeenCodes = New-Object System.Collections.Generic.List[string]
    $SeenHelpers = New-Object System.Collections.Generic.List[string]
    foreach ($Entry in @(Get-UninstallEntry -Pattern '^Mozilla Firefox')) {
        $ProductCode = $null
        if ($Entry.KeyName -match "^($GuidPattern)$") {
            $ProductCode = $Matches[1]
        }
        elseif ($Entry.UninstallString -match "(?i)msiexec(?:\.exe)?[^\{]*($GuidPattern)") {
            $ProductCode = $Matches[1]
        }

        if ($ProductCode) {
            if ($SeenCodes -notcontains $ProductCode) {
                $SeenCodes.Add($ProductCode)
                [pscustomobject]@{
                    Method       = 'Msi'
                    ProductCode  = $ProductCode
                    FilePath     = (Join-Path $env:SystemRoot 'System32\msiexec.exe')
                    ArgumentList = $null
                    Version      = $Entry.DisplayVersion
                }
            }
            continue
        }
        $HelperExe = Split-ExecutablePath -CommandLine $Entry.UninstallString
        if (-not $HelperExe -and $Entry.InstallLocation) {
            $HelperExe = Join-Path $Entry.InstallLocation 'uninstall\helper.exe'
        }
        if ($HelperExe -and (Test-Path -LiteralPath $HelperExe) -and ($SeenHelpers -notcontains $HelperExe)) {
            $SeenHelpers.Add($HelperExe)
            [pscustomobject]@{
                Method       = 'Exe'
                ProductCode  = $null
                FilePath     = $HelperExe
                ArgumentList = '/S'
                Version      = $Entry.DisplayVersion
            }
        }
    }
    if ($SeenCodes.Count -eq 0 -and $SeenHelpers.Count -eq 0) {
        # No registry entry: look in the default folders.
        foreach ($Root in @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ }) {
            $HelperExe = Join-Path $Root 'Mozilla Firefox\uninstall\helper.exe'
            if ((Test-Path -LiteralPath $HelperExe) -and ($SeenHelpers -notcontains $HelperExe)) {
                $SeenHelpers.Add($HelperExe)
                $AppExe = Join-Path $Root 'Mozilla Firefox\firefox.exe'
                [pscustomobject]@{
                    Method       = 'Exe'
                    ProductCode  = $null
                    FilePath     = $HelperExe
                    ArgumentList = '/S'
                    Version      = if (Test-Path -LiteralPath $AppExe) { [string](Get-Item -LiteralPath $AppExe).VersionInfo.ProductVersion } else { '' }
                }
            }
        }
    }
}

$Steps = @(Get-FirefoxUninstallStep)
$Installed = $Steps.Count -gt 0
$PreviousVersion = $Steps | ForEach-Object { $_.Version } | Where-Object { $_ } | Select-Object -First 1
$Action = 'None'
$Changed = $false
$RebootRequired = $false
$Method = if ($Installed) { @($Steps | ForEach-Object { $_.Method } | Select-Object -Unique) -join ',' } else { $null }
$Message = 'Not installed.'

if ($Installed) {
    $Operation = if ($PreviousVersion) { "uninstall Mozilla Firefox $PreviousVersion" } else { 'uninstall Mozilla Firefox' }
    if ($PSCmdlet.ShouldProcess("Firefox on $env:COMPUTERNAME", $Operation)) {
        Assert-Administrator
        $WorkFolder = Join-Path ([System.IO.Path]::GetTempPath()) ('FirefoxUninstall-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $WorkFolder | Out-Null
        try {
            $StepIndex = 0
            foreach ($Step in $Steps) {
                $StepIndex++
                $Arguments = $Step.ArgumentList
                $LogFile = Join-Path $WorkFolder "Firefox-uninstall-$StepIndex.log"
                if ($Step.Method -eq 'Msi') {
                    $Arguments = "/x $($Step.ProductCode) /qn /norestart /l*v `"$LogFile`""
                }
                elseif (-not (Test-Path -LiteralPath $Step.FilePath)) {
                    Write-VerboseLog "Skipping $($Step.FilePath): it is already gone."
                    continue
                }

                $ExitCode = if (Test-NetworkLogon) {
                    Invoke-InstallerAsSystem -FilePath $Step.FilePath -ArgumentList $Arguments -Minutes $TimeoutMinutes
                }
                else {
                    Invoke-Installer -FilePath $Step.FilePath -ArgumentList $Arguments -Minutes $TimeoutMinutes
                }
                if ($Step.Method -eq 'Msi' -and $ExitCode -eq 1605) {
                    Write-VerboseLog "Firefox: product $($Step.ProductCode) was already absent (exit code 1605)."
                    continue
                }
                if (@(0, 3010, 1641) -notcontains $ExitCode) {
                    $KeptLog = Save-InstallerLog -Path $LogFile
                    throw "Firefox: the uninstall failed with exit code $ExitCode. Log: $KeptLog"
                }
                if ($ExitCode -ne 0) {
                    $RebootRequired = $true
                }
            }
        }
        finally {
            Remove-Item -LiteralPath $WorkFolder -Recurse -Force -ErrorAction SilentlyContinue -WhatIf:$false
        }

        # helper.exe hands over to a copy of itself and returns early, so wait for Firefox to disappear.
        $Deadline = (Get-Date).AddMinutes(3)
        do {
            $Remaining = @(Get-FirefoxUninstallStep)
            if ($Remaining.Count -eq 0) {
                break
            }
            Start-Sleep -Seconds 3
        } while ((Get-Date) -lt $Deadline)
        if ($Remaining.Count -gt 0) {
            throw 'Firefox: still detected three minutes after the uninstaller returned. Close Firefox and run this script again.'
        }
        $Installed = $false
        $Action = 'Removed'
        $Changed = $true
        $Message = if ($PreviousVersion) { "Removed Mozilla Firefox $PreviousVersion." } else { 'Removed Mozilla Firefox.' }
        # When Firefox was running, the uninstaller parks the files in use in 'tobedeleted' until the next restart.
        foreach ($Step in $Steps) {
            if ($Step.Method -eq 'Exe' -and (Test-Path -LiteralPath (Join-Path (Split-Path -Parent (Split-Path -Parent $Step.FilePath)) 'tobedeleted'))) {
                $RebootRequired = $true
                $Message += ' Files that were in use are deleted at the next restart.'
            }
        }
        if (@(Get-UninstallEntry -Pattern '^Mozilla Maintenance Service').Count -gt 0) {
            Write-Warning 'Firefox: the Mozilla Maintenance Service is still installed; this script does not remove it.'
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
    Name            = 'Firefox'
    PreviousVersion = $PreviousVersion
    Installed       = $Installed
    Action          = $Action
    Changed         = $Changed
    RebootRequired  = $RebootRequired
    Message         = $Message
    Method          = $Method
}
