#requires -Version 5.1

<#
.SYNOPSIS
Installs Mozilla Firefox (64-bit MSI) from Mozilla's official release server.
.DESCRIPTION
Installs the 64-bit Firefox MSI (Release or ESR) silently when Firefox is missing. An
existing installation is left alone unless -Upgrade or -UpgradeOnly is given. Run as
administrator on 64-bit (x64) Windows; -WhatIf works without elevation.

The channel is never switched. Without -Channel the script follows the installed channel
(Release when Firefox is missing); a -Channel that differs from the installed one is an
error. A 32-bit Firefox is never upgraded with the 64-bit MSI: uninstall it first.

The MSI must carry a valid Authenticode signature from Mozilla Corporation before msiexec
runs; that is the trust check. A download must also match Mozilla's SHA256SUMS, which only
proves the download is intact. Mozilla is queried only when an install or upgrade is
requested; under -WhatIf no installer is downloaded.

With -InstallerPath no version lookup is made, so -Upgrade always runs the MSI. If msiexec
fails, its log is kept in $env:TEMP and named in the error.

Firefox's default browser agent (a scheduled task that reports which browser is the default
to Mozilla) is not registered unless -RegisterDefaultAgent is given.

In a remote session (PowerShell remoting, a network logon) msiexec runs as SYSTEM through a
one-time scheduled task, because Firefox's setup starts firefox.exe background tasks that hang
in a network logon.

Returns one object: Date, ComputerName, Name, Channel, InstalledVersion (before),
Architecture, LatestVersion, Version (after), UpToDate, Action (Installed, Updated, None or
NotInstalled), Changed, RebootRequired, Message, Source and Verification. LatestVersion and
UpToDate are empty when the latest version was not looked up; Source and Verification are
empty when no installer was downloaded or copied (nothing to do, or -WhatIf).
.PARAMETER Channel
Release or ESR. Default: the installed channel, or Release when Firefox is not installed.
.PARAMETER Language
Firefox installer locale code, such as en-US (default).
.PARAMETER Upgrade
Also upgrade Firefox when an older version is already installed.
.PARAMETER UpgradeOnly
Upgrade an existing installation, but never install Firefox when it is missing.
.PARAMETER InstallerPath
Path to an already downloaded Firefox Setup <version>.msi of the same channel, for servers
without internet access. The same signature check applies.
With -ComputerName, a path on each server; a share works only if the server's computer account can read it.
.PARAMETER Proxy
Proxy server URI for the release lookup and the download.
.PARAMETER ProxyCredential
Credential for -Proxy. Without it, your Windows credentials are offered to the proxy.
With -ComputerName, give it: your Windows credentials can't be passed on from the server.
.PARAMETER RegisterDefaultAgent
Also register Firefox's default browser agent task (the MSI's REGISTER_DEFAULT_AGENT).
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
.\Install-Firefox.ps1 -WhatIf
.EXAMPLE
.\Install-Firefox.ps1 -Channel ESR -Language en-US
.EXAMPLE
.\Install-Firefox.ps1 -Upgrade -Proxy http://proxy.example.com:8080
.EXAMPLE
.\Install-Firefox.ps1 -Upgrade -ComputerName web01, web02 -UseSSL
#>
[CmdletBinding(SupportsShouldProcess)]
[OutputType([pscustomobject])]
param(
    [ValidateSet('Release', 'ESR')]
    [string]$Channel,

    [ValidatePattern('^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*$')]
    [string]$Language = 'en-US',

    [switch]$Upgrade,

    [switch]$UpgradeOnly,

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

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$OsArchitecture = $env:PROCESSOR_ARCHITEW6432
if (-not $OsArchitecture) {
    $OsArchitecture = $env:PROCESSOR_ARCHITECTURE
}
if ($OsArchitecture -ne 'AMD64') {
    throw "This script supports x64 Windows only (this machine is $OsArchitecture)."
}
if ($ProxyCredential -and -not $Proxy) {
    throw '-ProxyCredential requires -Proxy.'
}
if ($InstallerPath) {
    if (-not (Test-Path -LiteralPath $InstallerPath -PathType Leaf)) {
        throw "Firefox: -InstallerPath '$InstallerPath' was not found."
    }
    $InstallerPath = (Resolve-Path -LiteralPath $InstallerPath).ProviderPath
}

$WebParameters = @{ UseBasicParsing = $true }
if ($Proxy) {
    $WebParameters.Proxy = $Proxy
    if ($ProxyCredential) {
        $WebParameters.ProxyCredential = $ProxyCredential
    }
    else {
        # Most authenticating proxies accept the Windows logon (NTLM/Kerberos).
        $WebParameters.ProxyUseDefaultCredentials = $true
    }
}

function Assert-Administrator {
    $Principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script as administrator: installing Mozilla Firefox requires it.'
    }
}

function ConvertTo-NormalizedVersion {
    param([string]$Text)

    if (-not $Text) {
        return $null
    }
    if ($Text -match '(\d+)\.(\d+)(\.(\d+))?(\.(\d+))?') {
        $Major = [int]$Matches[1]
        $Minor = [int]$Matches[2]
        $Build = if ($Matches[4]) { [int]$Matches[4] } else { 0 }
        $Revision = if ($Matches[6]) { [int]$Matches[6] } else { 0 }
        return [version]::new($Major, $Minor, $Build, $Revision)
    }
    $null
}

function Compare-AppVersion {
    param([string]$Left, [string]$Right)

    $LeftVersion = ConvertTo-NormalizedVersion -Text $Left
    $RightVersion = ConvertTo-NormalizedVersion -Text $Right
    if ($null -eq $LeftVersion -or $null -eq $RightVersion) {
        return $null
    }
    $LeftVersion.CompareTo($RightVersion)
}

function Assert-InstallerSignature {
    # Throws unless the file has a valid Authenticode signature from the expected organization.
    param([string]$Path, [string]$Organization)

    $Signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($Signature.Status -ne 'Valid') {
        throw "The installer signature is $($Signature.Status) ($($Signature.StatusMessage)). Nothing was installed."
    }
    $Pattern = '(^|,\s*)O="?' + [regex]::Escape($Organization) + '"?(,|$)'
    if ($Signature.SignerCertificate.Subject -notmatch $Pattern) {
        throw "The installer is signed by '$($Signature.SignerCertificate.Subject)', expected $Organization. Nothing was installed."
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

function Get-InstalledFirefox {
    # Returns one object per registered Firefox in the given hive: Version, Channel (Release or ESR) and Architecture.
    param([Microsoft.Win32.RegistryHive]$Hive = [Microsoft.Win32.RegistryHive]::LocalMachine)

    foreach ($View in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
        $BaseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey($Hive, $View)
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
                        $DisplayVersion = [string]$Entry.GetValue('DisplayVersion', '')
                        if ($DisplayName -match '^Mozilla Firefox' -and $DisplayVersion) {
                            $EntryArchitecture = if ($DisplayName -match '\(x64') {
                                'x64'
                            }
                            elseif ($DisplayName -match '\(x86') {
                                'x86'
                            }
                            elseif ($View -eq [Microsoft.Win32.RegistryView]::Registry64) {
                                'x64'
                            }
                            else {
                                'x86'
                            }
                            [pscustomobject]@{
                                Version      = $DisplayVersion
                                Channel      = if ($DisplayName -match '\bESR\b') { 'ESR' } else { 'Release' }
                                Architecture = $EntryArchitecture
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

function Select-NewestFirefox {
    # Picks the newest entry of one channel from Get-InstalledFirefox output.
    param([object[]]$Entries, [string]$ReleaseChannel)

    $Newest = $null
    foreach ($Candidate in $Entries) {
        if ($Candidate.Channel -ne $ReleaseChannel) {
            continue
        }
        if ($null -eq $Newest -or (Compare-AppVersion -Left $Candidate.Version -Right $Newest.Version) -gt 0) {
            $Newest = $Candidate
        }
    }
    $Newest
}

function Resolve-FirefoxRelease {
    param([string]$ReleaseChannel, [string]$Locale)

    $VersionsUrl = 'https://product-details.mozilla.org/1.0/firefox_versions.json'
    $Versions = Invoke-RestMethod -Uri $VersionsUrl @WebParameters
    $RawVersion = if ($ReleaseChannel -eq 'ESR') { [string]$Versions.FIREFOX_ESR } else { [string]$Versions.LATEST_FIREFOX_VERSION }
    if (-not $RawVersion) {
        throw "could not read the $ReleaseChannel version from $VersionsUrl."
    }
    $RelativePath = "win64/$Locale/Firefox Setup $RawVersion.msi"
    $EncodedFile = [System.Uri]::EscapeDataString("Firefox Setup $RawVersion.msi")
    $DownloadUrl = "https://releases.mozilla.org/pub/firefox/releases/$RawVersion/win64/$Locale/$EncodedFile"
    $SumsUrl = "https://releases.mozilla.org/pub/firefox/releases/$RawVersion/SHA256SUMS"
    $SumsContent = (Invoke-WebRequest -Uri $SumsUrl @WebParameters).Content
    $ExpectedSha256 = $null
    foreach ($Line in ($SumsContent -split "`r?`n")) {
        if ($Line -match '^([A-Fa-f0-9]{64})\s+(.+)$' -and $Matches[2].Trim() -eq $RelativePath) {
            $ExpectedSha256 = $Matches[1].ToUpperInvariant()
            break
        }
    }
    if (-not $ExpectedSha256) {
        throw "could not find a SHA256 entry for '$RelativePath' in $SumsUrl."
    }
    [pscustomobject]@{
        LatestVersion  = ($RawVersion -replace 'esr$', '')
        Url            = $DownloadUrl
        ExpectedSha256 = $ExpectedSha256
    }
}

# Work out the channel first: it is never switched.
$Entries = @(Get-InstalledFirefox)
$InstalledChannels = @($Entries | ForEach-Object { $_.Channel } | Select-Object -Unique)
if ($PSBoundParameters.ContainsKey('Channel')) {
    if ($Entries.Count -gt 0 -and $InstalledChannels -notcontains $Channel) {
        throw "Firefox: the installed channel is $($InstalledChannels -join ' and '), but -Channel $Channel was given. This script never switches channels: use the installed channel, or uninstall Firefox first."
    }
}
elseif ($InstalledChannels.Count -gt 1) {
    throw 'Firefox: both the Release and the ESR channel are installed. Say which one to manage with -Channel.'
}
elseif ($InstalledChannels.Count -eq 1) {
    $Channel = $InstalledChannels[0]
}
else {
    $Channel = 'Release'
}
if ($InstallerPath) {
    $InstallerLeaf = Split-Path -Leaf $InstallerPath
    $InstallerChannel = if ($InstallerLeaf -match '\d+esr') { 'ESR' } elseif ($InstallerLeaf -match '^Firefox Setup \d') { 'Release' } else { $null }
    if ($InstallerChannel -and $InstallerChannel -ne $Channel) {
        throw "Firefox: '$InstallerLeaf' looks like a $InstallerChannel installer, but the channel is $Channel. This script never switches channels."
    }
}

$Current = Select-NewestFirefox -Entries $Entries -ReleaseChannel $Channel
$IsInstalled = $null -ne $Current
$InstalledVersion = if ($IsInstalled) { $Current.Version } else { $null }
$Architecture = if ($IsInstalled) { $Current.Architecture } else { $null }
$WantInstall = (-not $IsInstalled) -and (-not $UpgradeOnly)
$WantUpgrade = $IsInstalled -and ($Upgrade -or $UpgradeOnly)
if ($WantInstall -and @(Get-InstalledFirefox -Hive CurrentUser).Count -gt 0) {
    Write-Warning 'Firefox: the current user has a per-user Firefox installation. This script manages the machine-wide installation only.'
}

# The latest release is looked up only when an install or upgrade was asked for.
$Release = $null
$LatestVersion = $null
$LookupFailed = $false
if (($WantInstall -or $WantUpgrade) -and -not $InstallerPath) {
    try {
        $Release = Resolve-FirefoxRelease -ReleaseChannel $Channel -Locale $Language
        $LatestVersion = $Release.LatestVersion
    }
    catch {
        if ($WantInstall -and -not $WhatIfPreference) {
            throw "Firefox: the latest release could not be looked up, so nothing was installed: $($_.Exception.Message)"
        }
        $LookupFailed = $true
        Write-Warning "Firefox: the latest release could not be looked up: $($_.Exception.Message)"
    }
}

$UpToDate = $null
if ($IsInstalled -and $LatestVersion) {
    $Comparison = Compare-AppVersion -Left $InstalledVersion -Right $LatestVersion
    if ($null -ne $Comparison) {
        $UpToDate = $Comparison -ge 0
    }
}
$NeedsAction = $WantInstall -or ($WantUpgrade -and ([bool]$InstallerPath -or ($false -eq $UpToDate)))
if ($NeedsAction -and $Architecture -eq 'x86') {
    throw "Firefox: the 32-bit version $InstalledVersion is installed and this script installs the 64-bit version only. Uninstall it first (Uninstall-Firefox.ps1)."
}

$Action = if ($IsInstalled) { 'None' } else { 'NotInstalled' }
$Changed = $false
$RebootRequired = $false
$ResultVersion = $InstalledVersion
# Source and Verification are set only when an installer was actually copied or downloaded and checked.
$Source = $null
$Verification = $null
$Message = if (-not $IsInstalled) {
    'Not installed; -UpgradeOnly never installs.'
}
elseif (-not $WantUpgrade) {
    "Already installed ($InstalledVersion); the latest version was not checked."
}
elseif ($LookupFailed) {
    "Installed ($InstalledVersion); the latest release could not be looked up, so nothing changed."
}
else {
    "Already up to date ($InstalledVersion)."
}

if ($NeedsAction) {
    $Action = 'None'
    $TargetText = if ($LatestVersion) { "version $LatestVersion" } elseif ($InstallerPath) { "from $InstallerPath" } else { 'the latest version' }
    $UpgradeText = if ($InstallerPath) { "from $InstallerPath" } else { "to $TargetText" }
    $Operation = if ($IsInstalled) { "upgrade Firefox $Channel $InstalledVersion $UpgradeText" } else { "install Firefox $Channel $TargetText" }
    if ($PSCmdlet.ShouldProcess("Firefox on $env:COMPUTERNAME", $Operation)) {
        Assert-Administrator
        $WorkFolder = Join-Path ([System.IO.Path]::GetTempPath()) ('Firefox-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $WorkFolder | Out-Null
        try {
            $MsiPath = Join-Path $WorkFolder 'FirefoxSetup.msi'
            if ($InstallerPath) {
                Write-VerboseLog "Copying the Firefox MSI from $InstallerPath"
                Copy-Item -LiteralPath $InstallerPath -Destination $MsiPath
            }
            else {
                Write-VerboseLog "Downloading Firefox from $($Release.Url)"
                Invoke-WebRequest -Uri $Release.Url -OutFile $MsiPath @WebParameters
                $ActualHash = (Get-FileHash -LiteralPath $MsiPath -Algorithm SHA256).Hash.ToUpperInvariant()
                if ($ActualHash -ne $Release.ExpectedSha256) {
                    throw "Firefox: SHA256 mismatch (expected $($Release.ExpectedSha256), got $ActualHash). Nothing was installed."
                }
            }
            Assert-InstallerSignature -Path $MsiPath -Organization 'Mozilla Corporation'
            $Source = if ($InstallerPath) { $InstallerPath } elseif ($Release) { $Release.Url } else { $null }
            $Verification = if ($InstallerPath) { 'Signature' } else { 'SHA256+Signature' }

            $LogFile = Join-Path $WorkFolder 'Firefox-install.log'
            # REGISTER_DEFAULT_AGENT: the agent only reports the default browser; a server has no use for it.
            $AgentValue = if ($RegisterDefaultAgent) { 'true' } else { 'false' }
            $MsiArguments = "/i `"$MsiPath`" /qn /norestart REGISTER_DEFAULT_AGENT=$AgentValue /l*v `"$LogFile`""
            $MsiExec = Join-Path $env:SystemRoot 'System32\msiexec.exe'
            $ExitCode = if (Test-NetworkLogon) {
                Invoke-InstallerAsSystem -FilePath $MsiExec -ArgumentList $MsiArguments -Minutes $TimeoutMinutes
            }
            else {
                Invoke-Installer -FilePath $MsiExec -ArgumentList $MsiArguments -Minutes $TimeoutMinutes
            }
            if (@(0, 3010, 1641) -notcontains $ExitCode) {
                $KeptLog = Save-InstallerLog -Path $LogFile
                throw "Firefox: msiexec failed with exit code $ExitCode. Log: $KeptLog"
            }
            $RebootRequired = $ExitCode -ne 0
            $After = Select-NewestFirefox -Entries @(Get-InstalledFirefox) -ReleaseChannel $Channel
            if ($null -eq $After) {
                $KeptLog = Save-InstallerLog -Path $LogFile
                throw "Firefox: msiexec returned $ExitCode but Firefox $Channel was not detected afterwards. Log: $KeptLog"
            }
            $ResultVersion = $After.Version
            $Architecture = $After.Architecture
            $Changed = (-not $IsInstalled) -or ($ResultVersion -ne $InstalledVersion)
            if (-not $Changed) {
                $Message = "msiexec ran but the version is still $ResultVersion."
            }
            elseif ($IsInstalled) {
                $Action = 'Updated'
                $Message = "Upgraded from $InstalledVersion to $ResultVersion."
            }
            else {
                $Action = 'Installed'
                $Message = "Installed version $ResultVersion."
            }
        }
        finally {
            Remove-Item -LiteralPath $WorkFolder -Recurse -Force -ErrorAction SilentlyContinue -WhatIf:$false
        }
        if ($LatestVersion) {
            $PostComparison = Compare-AppVersion -Left $ResultVersion -Right $LatestVersion
            $UpToDate = if ($null -ne $PostComparison) { $PostComparison -ge 0 } else { $null }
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
    Date             = "$(Get-Date)"
    ComputerName     = $env:COMPUTERNAME
    Name             = 'Firefox'
    Channel          = $Channel
    InstalledVersion = $InstalledVersion
    Architecture     = $Architecture
    LatestVersion    = $LatestVersion
    Version          = $ResultVersion
    UpToDate         = $UpToDate
    Action           = $Action
    Changed          = $Changed
    RebootRequired   = $RebootRequired
    Message          = $Message
    Source           = $Source
    Verification     = $Verification
}
