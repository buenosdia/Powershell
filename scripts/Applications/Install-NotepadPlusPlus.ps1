#requires -Version 5.1

<#
.SYNOPSIS
Installs Notepad++ (64-bit) from the latest official GitHub release.
.DESCRIPTION
Installs the 64-bit Notepad++ installer silently when Notepad++ is missing. An existing
installation is left alone unless -Upgrade or -UpgradeOnly is given. Run as administrator
on 64-bit (x64) Windows; -WhatIf works without elevation.

The installer must carry a valid Authenticode signature from NOTEPAD++ before it runs; that
is the trust check. A download must also match the SHA256 that GitHub publishes for it,
which only proves the download is intact. GitHub is queried only when an install or upgrade
is requested (the anonymous API allows 60 requests an hour per address); under -WhatIf
nothing is downloaded.

With -InstallerPath no version lookup is made, so -Upgrade always runs the installer. A
32-bit Notepad++ is never upgraded with the 64-bit installer: the script stops and asks you
to uninstall it first.

Returns one object: Date, ComputerName, Name, InstalledVersion (before), Architecture,
LatestVersion, Version (after), UpToDate, Action (Installed, Updated, None or
NotInstalled), Changed, RebootRequired, Message, Source and Verification. LatestVersion and
UpToDate are empty when the latest version was not looked up; Source and Verification are
empty when no installer was downloaded or copied (nothing to do, or -WhatIf).
.PARAMETER Upgrade
Also upgrade Notepad++ when an older version is already installed.
.PARAMETER UpgradeOnly
Upgrade an existing installation, but never install Notepad++ when it is missing.
.PARAMETER NoUpdater
Pass /noUpdater to the installer to disable the built-in WinGUp updater.
.PARAMETER InstallerPath
Path to an already downloaded npp.<version>.Installer.x64.exe, for servers without internet
access. The same signature check applies.
With -ComputerName, a path on each server; a share works only if the server's computer account can read it.
.PARAMETER Proxy
Proxy server URI for the release lookup and the download.
.PARAMETER ProxyCredential
Credential for -Proxy. Without it, your Windows credentials are offered to the proxy.
With -ComputerName, give it: your Windows credentials can't be passed on from the server.
.PARAMETER TimeoutMinutes
How long to wait for the installer before failing. Default: 30.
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
.\Install-NotepadPlusPlus.ps1 -WhatIf
.EXAMPLE
.\Install-NotepadPlusPlus.ps1 -NoUpdater -Upgrade
.EXAMPLE
.\Install-NotepadPlusPlus.ps1 -InstallerPath D:\Media\npp.8.9.9.1.Installer.x64.exe
.EXAMPLE
.\Install-NotepadPlusPlus.ps1 -Upgrade -ComputerName web01, web02 -UseSSL
#>
[CmdletBinding(SupportsShouldProcess)]
[OutputType([pscustomobject])]
param(
    [switch]$Upgrade,

    [switch]$UpgradeOnly,

    [switch]$NoUpdater,

    [ValidateNotNullOrEmpty()]
    [string]$InstallerPath,

    [uri]$Proxy,

    [pscredential]$ProxyCredential,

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
        throw "NotepadPlusPlus: -InstallerPath '$InstallerPath' was not found."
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
        throw 'Run this script as administrator: installing Notepad++ requires it.'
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

function Get-InstalledNotepadPlusPlus {
    # Returns the newest registered Notepad++ (Version, Architecture), or nothing. Only the uninstall registry is
    # trusted: notepad++.exe carries its version in another format (8.991 for 8.9.9.1), so it can't be compared.
    $Best = $null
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
                        $DisplayVersion = [string]$Entry.GetValue('DisplayVersion', '')
                        if ($DisplayName -match '^Notepad\+\+' -and $DisplayVersion) {
                            if ($null -eq $Best -or (Compare-AppVersion -Left $DisplayVersion -Right $Best.Version) -gt 0) {
                                $Best = [pscustomobject]@{
                                    Version      = $DisplayVersion
                                    Architecture = if ($View -eq [Microsoft.Win32.RegistryView]::Registry64) { 'x64' } else { 'x86' }
                                }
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
    $Best
}

function Resolve-NotepadPlusPlusRelease {
    $ApiUrl = 'https://api.github.com/repos/notepad-plus-plus/notepad-plus-plus/releases/latest'
    $Release = Invoke-RestMethod -Uri $ApiUrl -Headers @{ Accept = 'application/vnd.github+json' } @WebParameters
    $VersionText = ([string]$Release.tag_name).TrimStart('v')
    if (-not (ConvertTo-NormalizedVersion -Text $VersionText)) {
        throw "GitHub returned an unrecognized release tag '$($Release.tag_name)'."
    }
    $InstallerAsset = @($Release.assets | Where-Object { $_.name -match '^npp\..*\.Installer\.x64\.exe$' }) | Select-Object -First 1
    if ($null -eq $InstallerAsset) {
        throw "release $VersionText has no x64 installer asset."
    }
    $DownloadUrl = [string]$InstallerAsset.browser_download_url
    if ($DownloadUrl -notmatch '^https://github\.com/notepad-plus-plus/notepad-plus-plus/releases/download/') {
        throw "unexpected download URL '$DownloadUrl'."
    }
    $ExpectedSha256 = $null
    if ($InstallerAsset.PSObject.Properties['digest'] -and ([string]$InstallerAsset.digest) -match '^sha256:([A-Fa-f0-9]{64})$') {
        $ExpectedSha256 = $Matches[1].ToUpperInvariant()
    }
    if (-not $ExpectedSha256) {
        $ChecksumAsset = @($Release.assets | Where-Object { $_.name -match '\.checksums\.sha256$' }) | Select-Object -First 1
        if ($null -ne $ChecksumAsset) {
            $ChecksumText = (Invoke-WebRequest -Uri $ChecksumAsset.browser_download_url @WebParameters).Content
            foreach ($Line in ($ChecksumText -split "`r?`n")) {
                if ($Line -match '^([A-Fa-f0-9]{64})\s+\*?(.+)$' -and $Matches[2].Trim() -eq $InstallerAsset.name) {
                    $ExpectedSha256 = $Matches[1].ToUpperInvariant()
                    break
                }
            }
        }
    }
    if (-not $ExpectedSha256) {
        throw "no SHA256 checksum was published for $($InstallerAsset.name)."
    }
    [pscustomobject]@{
        LatestVersion  = $VersionText
        Url            = $DownloadUrl
        FileName       = [string]$InstallerAsset.name
        ExpectedSha256 = $ExpectedSha256
    }
}

$Current = Get-InstalledNotepadPlusPlus
$IsInstalled = $null -ne $Current
$InstalledVersion = if ($IsInstalled) { $Current.Version } else { $null }
$Architecture = if ($IsInstalled) { $Current.Architecture } else { $null }
$WantInstall = (-not $IsInstalled) -and (-not $UpgradeOnly)
$WantUpgrade = $IsInstalled -and ($Upgrade -or $UpgradeOnly)

# The latest release is looked up only when an install or upgrade was asked for.
$Release = $null
$LatestVersion = $null
$LookupFailed = $false
if (($WantInstall -or $WantUpgrade) -and -not $InstallerPath) {
    try {
        $Release = Resolve-NotepadPlusPlusRelease
        $LatestVersion = $Release.LatestVersion
    }
    catch {
        if ($WantInstall -and -not $WhatIfPreference) {
            throw "NotepadPlusPlus: the latest release could not be looked up, so nothing was installed: $($_.Exception.Message)"
        }
        $LookupFailed = $true
        Write-Warning "NotepadPlusPlus: the latest release could not be looked up: $($_.Exception.Message)"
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
    throw "NotepadPlusPlus: the 32-bit version $InstalledVersion is installed and this script installs the 64-bit version only. Uninstall it first (Uninstall-NotepadPlusPlus.ps1)."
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
    $Operation = if ($IsInstalled) { "upgrade Notepad++ $InstalledVersion $UpgradeText" } else { "install Notepad++ $TargetText" }
    if ($PSCmdlet.ShouldProcess("NotepadPlusPlus on $env:COMPUTERNAME", $Operation)) {
        Assert-Administrator
        $WorkFolder = Join-Path ([System.IO.Path]::GetTempPath()) ('NotepadPlusPlus-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $WorkFolder | Out-Null
        try {
            if ($InstallerPath) {
                $SetupPath = Join-Path $WorkFolder (Split-Path -Leaf $InstallerPath)
                Write-VerboseLog "Copying the Notepad++ installer from $InstallerPath"
                Copy-Item -LiteralPath $InstallerPath -Destination $SetupPath
            }
            else {
                $SetupPath = Join-Path $WorkFolder $Release.FileName
                Write-VerboseLog "Downloading Notepad++ from $($Release.Url)"
                Invoke-WebRequest -Uri $Release.Url -OutFile $SetupPath @WebParameters
                $ActualHash = (Get-FileHash -LiteralPath $SetupPath -Algorithm SHA256).Hash.ToUpperInvariant()
                if ($ActualHash -ne $Release.ExpectedSha256) {
                    throw "NotepadPlusPlus: SHA256 mismatch (expected $($Release.ExpectedSha256), got $ActualHash). Nothing was installed."
                }
            }
            Assert-InstallerSignature -Path $SetupPath -Organization 'NOTEPAD++'
            $Source = if ($InstallerPath) { $InstallerPath } elseif ($Release) { $Release.Url } else { $null }
            $Verification = if ($InstallerPath) { 'Signature' } else { 'SHA256+Signature' }

            $Arguments = if ($NoUpdater) { '/S /noUpdater' } else { '/S' }
            $ExitCode = Invoke-Installer -FilePath $SetupPath -ArgumentList $Arguments -Minutes $TimeoutMinutes
            if ($ExitCode -ne 0) {
                throw "NotepadPlusPlus: the installer failed with exit code $ExitCode."
            }
            $After = Get-InstalledNotepadPlusPlus
            if ($null -eq $After) {
                throw 'NotepadPlusPlus: the installer returned 0 but Notepad++ was not detected afterwards.'
            }
            $ResultVersion = $After.Version
            $Architecture = $After.Architecture
            $Changed = (-not $IsInstalled) -or ($ResultVersion -ne $InstalledVersion)
            if (-not $Changed) {
                $Message = "The installer ran but the version is still $ResultVersion."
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
    Name             = 'NotepadPlusPlus'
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
