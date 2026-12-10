#requires -Version 5.1

<#
.SYNOPSIS
Installs SQL Server Management Studio (SSMS) via Microsoft's Visual Studio Installer bootstrapper.
.DESCRIPTION
Installs SSMS of -MajorVersion (default 22) silently with vs_SSMS.exe --quiet --norestart
--wait when vswhere.exe finds no instance of that branch. An existing instance is left
alone unless -Upgrade or -UpgradeOnly is given. Run as administrator on 64-bit (x64)
Windows; -WhatIf works without elevation.

The bootstrapper must carry a valid Authenticode signature from Microsoft Corporation
before it runs (a download must also match the SHA256 in its download URL, when present).
Microsoft is queried only when an install or upgrade is requested; under -WhatIf nothing is
downloaded.

Limitation: vs_SSMS.exe is only a bootstrapper. The Visual Studio Installer downloads SSMS
itself, with the system proxy settings: -Proxy applies to this script's own requests only,
and this script cannot verify that payload. With -LayoutPath the script first builds (or
refreshes) an offline layout in that folder and installs from it; about 3.5 GB for one
language. Servers without internet access then use -InstallerPath <layout>\vs_SSMS.exe
-NoWeb. With -InstallerPath no version lookup is made, so -Upgrade always runs the
bootstrapper. Installer logs are in $env:TEMP (dd_*.log).

Returns one object: Date, ComputerName, Name, MajorVersion, InstalledVersion (before),
LatestVersion, Version (after), UpToDate, Action (Installed, Updated, None or
NotInstalled), Changed, RebootRequired, Message, Source and Verification. LatestVersion and
UpToDate are empty when the latest version was not looked up; Source and Verification are
empty when no installer was downloaded or copied (nothing to do, or -WhatIf).
.PARAMETER MajorVersion
Major release branch of SSMS to install (21 or later). Default: 22.
.PARAMETER Upgrade
Also upgrade SSMS when an older build of -MajorVersion is already installed.
.PARAMETER UpgradeOnly
Upgrade an existing instance, but never install SSMS when it is missing.
.PARAMETER InstallerPath
Path to an already downloaded vs_SSMS.exe. It is run in place (not copied), so that a
bootstrapper inside an offline layout finds its layout. The same signature check applies.
With -ComputerName, a path on each server; a share works only if the server's computer account can read it.
.PARAMETER NoWeb
Pass --noWeb to the bootstrapper, so it installs from the offline layout only.
.PARAMETER LayoutPath
Folder (local or UNC) for an offline layout. When an install or upgrade is needed, the
downloaded bootstrapper builds the layout there (or adds what is new to an existing one) and
SSMS is installed from it with --noWeb. The layout's bootstrapper is run elevated on every
server that uses it, so the folder must be writable by administrators only. Not with
-InstallerPath.
With -ComputerName, a path on each server; a share works only if the server's computer account can read it.
.PARAMETER LayoutLanguage
Languages of the layout, e.g. en-US, de-DE. Default: en-US.
.PARAMETER Proxy
Proxy server URI for this script's release lookup and bootstrapper download.
.PARAMETER ProxyCredential
Credential for -Proxy. Without it, your Windows credentials are offered to the proxy.
With -ComputerName, give it: your Windows credentials can't be passed on from the server.
.PARAMETER TimeoutMinutes
How long to wait for the Visual Studio Installer before failing. Default: 180.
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
.\Install-Ssms.ps1 -WhatIf
.EXAMPLE
.\Install-Ssms.ps1 -MajorVersion 22 -Upgrade
.EXAMPLE
.\Install-Ssms.ps1 -InstallerPath D:\SsmsLayout\vs_SSMS.exe -NoWeb
.EXAMPLE
.\Install-Ssms.ps1 -Upgrade -LayoutPath \\fs01.example.com\Software\SsmsLayout
.EXAMPLE
.\Install-Ssms.ps1 -Upgrade -ComputerName sql01, sql02 -UseSSL
#>
[CmdletBinding(SupportsShouldProcess)]
[OutputType([pscustomobject])]
param(
    [ValidateRange(21, 99)]
    [int]$MajorVersion = 22,

    [switch]$Upgrade,

    [switch]$UpgradeOnly,

    [ValidateNotNullOrEmpty()]
    [string]$InstallerPath,

    [switch]$NoWeb,

    [ValidateNotNullOrEmpty()]
    [string]$LayoutPath,

    [ValidatePattern('^[A-Za-z]{2,3}-[A-Za-z0-9]{2,8}$')]
    [string[]]$LayoutLanguage = @('en-US'),

    [uri]$Proxy,

    [pscredential]$ProxyCredential,

    [ValidateRange(1, 1440)]
    [int]$TimeoutMinutes = 180,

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
        throw "SSMS: -InstallerPath '$InstallerPath' was not found."
    }
    $InstallerPath = (Resolve-Path -LiteralPath $InstallerPath).ProviderPath
}
if ($LayoutPath) {
    if ($InstallerPath) {
        throw '-LayoutPath and -InstallerPath can''t be combined: to install from an existing layout, use -InstallerPath <layout>\vs_SSMS.exe -NoWeb.'
    }
    if ($NoWeb) {
        throw '-NoWeb is implied by -LayoutPath (the layout is built first, then used offline); leave it out.'
    }
    if (-not [System.IO.Path]::IsPathRooted($LayoutPath)) {
        throw "-LayoutPath '$LayoutPath' must be a full local or UNC path."
    }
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
        throw 'Run this script as administrator: installing SSMS requires it.'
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
function Get-InstalledSsmsInstance {
    # Returns the newest SSMS instance of one major branch (Version, InstallPath) from vswhere.exe, or nothing.
    param([int]$Major)

    $ProgramFilesX86 = ${env:ProgramFiles(x86)}
    if (-not $ProgramFilesX86) {
        return
    }
    $VsWhere = Join-Path $ProgramFilesX86 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path -LiteralPath $VsWhere)) {
        return
    }
    $Range = "[$Major.0,$($Major + 1).0)"
    # No stderr redirection: under Windows PowerShell 5.1 it turns native stderr text into terminating errors.
    $JsonText = (& $VsWhere -products Microsoft.VisualStudio.Product.Ssms -version $Range -format json) -join "`n"
    if (-not $JsonText -or -not $JsonText.Trim().StartsWith('[')) {
        return
    }
    $Best = $null
    # Windows PowerShell 5.1 emits a JSON array as one object; ForEach-Object unrolls it on both versions.
    foreach ($Instance in @($JsonText | ConvertFrom-Json | ForEach-Object { $_ })) {
        if ($null -eq $Instance -or -not $Instance.PSObject.Properties['installationVersion']) {
            continue
        }
        if ($null -eq $Best -or (Compare-AppVersion -Left $Instance.installationVersion -Right $Best.Version) -gt 0) {
            $Best = [pscustomobject]@{
                Version     = [string]$Instance.installationVersion
                InstallPath = [string]$Instance.installationPath
            }
        }
    }
    $Best
}

function Resolve-RedirectUrl {
    param([string]$Url)

    $Response = Invoke-WebRequest -Uri $Url -Method Head -MaximumRedirection 5 @WebParameters
    if ($Response.BaseResponse.PSObject.Properties['RequestMessage'] -and $null -ne $Response.BaseResponse.RequestMessage) {
        return $Response.BaseResponse.RequestMessage.RequestUri.AbsoluteUri
    }
    if ($Response.BaseResponse.PSObject.Properties['ResponseUri'] -and $null -ne $Response.BaseResponse.ResponseUri) {
        return $Response.BaseResponse.ResponseUri.AbsoluteUri
    }
    $Url
}

function Resolve-SsmsRelease {
    param([int]$Major)

    $ChannelUrl = "https://aka.ms/ssms/$Major/release/channel"
    $ChannelData = Invoke-RestMethod -Uri $ChannelUrl @WebParameters
    $BuildVersion = [string]$ChannelData.info.buildVersion
    if (-not (ConvertTo-NormalizedVersion -Text $BuildVersion)) {
        throw "could not read buildVersion from $ChannelUrl."
    }
    $BootstrapperAlias = "https://aka.ms/ssms/$Major/release/vs_SSMS.exe"
    $ResolvedUrl = Resolve-RedirectUrl -Url $BootstrapperAlias
    if ($ResolvedUrl -notmatch '^https://download\.visualstudio\.microsoft\.com/') {
        throw "unexpected bootstrapper download URL '$ResolvedUrl'."
    }
    $ExpectedSha256 = $null
    if ($ResolvedUrl -match '/([A-Fa-f0-9]{64})/vs_SSMS\.exe$') {
        $ExpectedSha256 = $Matches[1].ToUpperInvariant()
    }
    [pscustomobject]@{
        LatestVersion  = $BuildVersion
        Url            = $ResolvedUrl
        ExpectedSha256 = $ExpectedSha256
    }
}

$Current = Get-InstalledSsmsInstance -Major $MajorVersion
$IsInstalled = $null -ne $Current
$InstalledVersion = if ($IsInstalled) { $Current.Version } else { $null }
$WantInstall = (-not $IsInstalled) -and (-not $UpgradeOnly)
$WantUpgrade = $IsInstalled -and ($Upgrade -or $UpgradeOnly)

if ($WantInstall) {
    # SSMS 18-20 are setup bundles that this script doesn't manage; a new SSMS installs beside them.
    $LegacyNames = @(foreach ($UninstallRoot in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
            Get-ChildItem -LiteralPath $UninstallRoot -ErrorAction SilentlyContinue | ForEach-Object {
                $LegacyName = [string]$_.GetValue('DisplayName', '')
                if ($LegacyName -match '^Microsoft SQL Server Management Studio - \d+\.') { $LegacyName }
            }
        }) | Select-Object -Unique
    if ($LegacyNames) {
        Write-Warning "SSMS: $($LegacyNames -join ', ') is installed; SSMS $MajorVersion installs beside it. To remove it, run Uninstall-Ssms.ps1 -MajorVersion <its major version>."
    }
}

# The latest release is looked up only when an install or upgrade was asked for.
$Release = $null
$LatestVersion = $null
$LookupFailed = $false
if (($WantInstall -or $WantUpgrade) -and -not $InstallerPath) {
    try {
        $Release = Resolve-SsmsRelease -Major $MajorVersion
        $LatestVersion = $Release.LatestVersion
    }
    catch {
        if ($WantInstall -and -not $WhatIfPreference) {
            throw "SSMS: the latest release could not be looked up, so nothing was installed: $($_.Exception.Message)"
        }
        $LookupFailed = $true
        Write-Warning "SSMS: the latest release could not be looked up: $($_.Exception.Message)"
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
    $Operation = if ($IsInstalled) { "upgrade SSMS $InstalledVersion $UpgradeText" } else { "install SSMS $MajorVersion $TargetText" }
    if ($LayoutPath) {
        $Operation += " through the offline layout in $LayoutPath ($($LayoutLanguage -join ', '))"
    }
    if ($PSCmdlet.ShouldProcess("SSMS $MajorVersion on $env:COMPUTERNAME", $Operation)) {
        Assert-Administrator
        if ($IsInstalled -and -not $Current.InstallPath) {
            throw 'SSMS: the path of the installed instance could not be determined, so it cannot be upgraded.'
        }
        $WorkFolder = $null
        try {
            if ($InstallerPath) {
                $SetupPath = $InstallerPath
            }
            else {
                $WorkFolder = Join-Path ([System.IO.Path]::GetTempPath()) ('Ssms-' + [guid]::NewGuid().ToString('N'))
                New-Item -ItemType Directory -Path $WorkFolder | Out-Null
                $SetupPath = Join-Path $WorkFolder 'vs_SSMS.exe'
                Write-VerboseLog "Downloading the SSMS bootstrapper from $($Release.Url)"
                Invoke-WebRequest -Uri $Release.Url -OutFile $SetupPath @WebParameters
                if ($Release.ExpectedSha256) {
                    $ActualHash = (Get-FileHash -LiteralPath $SetupPath -Algorithm SHA256).Hash.ToUpperInvariant()
                    if ($ActualHash -ne $Release.ExpectedSha256) {
                        throw "SSMS: SHA256 mismatch (expected $($Release.ExpectedSha256), got $ActualHash). Nothing was installed."
                    }
                }
            }
            Assert-InstallerSignature -Path $SetupPath -Organization 'Microsoft Corporation'
            $Source = if ($InstallerPath) { $InstallerPath } elseif ($LayoutPath -and $Release) { "$LayoutPath (layout from $($Release.Url))" } elseif ($Release) { $Release.Url } else { $null }
            $Verification = if (-not $InstallerPath -and $Release -and $Release.ExpectedSha256) { 'SHA256+Signature' } else { 'Signature' }

            if ($LayoutPath) {
                if (-not (Test-Path -LiteralPath $LayoutPath)) {
                    New-Item -ItemType Directory -Path $LayoutPath | Out-Null
                }
                # Running a newer bootstrapper against an existing layout adds only what changed.
                Write-VerboseLog "Building the SSMS layout in $LayoutPath ($($LayoutLanguage -join ', '))"
                $LayoutArguments = "--layout `"$LayoutPath`" --lang $($LayoutLanguage -join ' ') --quiet --wait"
                $LayoutExitCode = Invoke-Installer -FilePath $SetupPath -ArgumentList $LayoutArguments -Minutes $TimeoutMinutes
                if ($LayoutExitCode -ne 0) {
                    throw "SSMS: building the layout in $LayoutPath failed with exit code $LayoutExitCode; nothing was installed. Its logs are in $env:TEMP (dd_*.log)."
                }
                $SetupPath = Join-Path $LayoutPath 'vs_SSMS.exe'
                if (-not (Test-Path -LiteralPath $SetupPath -PathType Leaf)) {
                    throw "SSMS: the layout in $LayoutPath has no vs_SSMS.exe; nothing was installed."
                }
                Assert-InstallerSignature -Path $SetupPath -Organization 'Microsoft Corporation'
            }

            $Arguments = if ($IsInstalled) { "update --installPath `"$($Current.InstallPath)`" --quiet --norestart --wait" } else { '--quiet --norestart --wait' }
            if ($NoWeb -or $LayoutPath) {
                $Arguments += ' --noWeb'
            }
            $ExitCode = Invoke-VsInstaller -FilePath $SetupPath -ArgumentList $Arguments -Minutes $TimeoutMinutes
            if (@(0, 3010, 1641) -notcontains $ExitCode) {
                throw "SSMS: the Visual Studio Installer failed with exit code $ExitCode. Its logs are in $env:TEMP (dd_*.log)."
            }
            $RebootRequired = $ExitCode -ne 0
            $After = Get-InstalledSsmsInstance -Major $MajorVersion
            if ($null -eq $After) {
                if (-not $RebootRequired) {
                    throw "SSMS: the Visual Studio Installer returned $ExitCode but vswhere.exe finds no SSMS $MajorVersion instance. Its logs are in $env:TEMP (dd_*.log)."
                }
                # vswhere.exe hides an instance that still needs a restart to complete.
                $ResultVersion = $null
                $Changed = $true
                $Action = if ($IsInstalled) { 'Updated' } else { 'Installed' }
                $Message = 'The installer finished and needs a restart; the instance is not listed by vswhere.exe until then, so the version was not read.'
            }
            else {
                $ResultVersion = $After.Version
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
        }
        finally {
            if ($null -ne $WorkFolder) {
                Remove-Item -LiteralPath $WorkFolder -Recurse -Force -ErrorAction SilentlyContinue -WhatIf:$false
            }
        }
        $UpToDate = $null
        if ($LatestVersion -and $ResultVersion) {
            $PostComparison = Compare-AppVersion -Left $ResultVersion -Right $LatestVersion
            if ($null -ne $PostComparison) {
                $UpToDate = $PostComparison -ge 0
            }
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
    Name             = 'SSMS'
    MajorVersion     = $MajorVersion
    InstalledVersion = $InstalledVersion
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
