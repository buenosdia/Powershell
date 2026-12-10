#requires -Version 5.1

<#
.SYNOPSIS
Installs or updates web server prerequisites: Visual C++ Redistributable (x64 and x86),
IIS URL Rewrite, the ASP.NET Core Hosting Bundle and Microsoft OLE DB Driver 19 for SQL Server.
.DESCRIPTION
For each package in -Name, finds the latest version from Microsoft, downloads it, and
installs it if the installed version is older or missing. A package that is already up to
date is left alone (Changed = $false). Run as administrator on 64-bit (x64) Windows;
-WhatIf also works without elevation.

Every installer is checked before anything is installed: it must carry a valid Authenticode
signature from Microsoft Corporation that chains to a Microsoft root certificate. A
downloaded Hosting Bundle must also match the SHA512 that Microsoft publishes in the .NET
release metadata, and URL Rewrite must match a SHA256 pinned in this script. If any check
fails, nothing is installed. Packages are installed in this order: VcRedistX64, VcRedistX86,
UrlRewrite, DotNetHostingBundle, OleDbDriver19. The script stops at the first failure.

Where "latest" comes from:
  - Visual C++: https://aka.ms/vc14/vc_redist.x64.exe and .x86.exe (Visual C++ v14).
  - URL Rewrite: the 2.1 x64 MSI (no newer version exists).
  - Hosting Bundle: the .NET release metadata, for the channel in -DotNetChannel.
  - OLE DB Driver 19: the x64 link on Microsoft's download page, unless -OleDbDriverUrl
    is given (the link changes with every release).

Servers without internet access: download the installers elsewhere and give their folder
in -SourcePath. Nothing is then read from the internet, and "latest" means the version of
the file in that folder. The expected file names are vc_redist.x64.exe, vc_redist.x86.exe,
rewrite_amd64_en-US.msi, dotnet-hosting-<version>-win.exe and msoledbsql.msi.

Things that may surprise you:
  - -WhatIf still downloads (or copies) the installers to a temporary folder to read their
    versions, then deletes them. Nothing is installed or changed.
  - URL Rewrite and the Hosting Bundle need IIS. Without IIS, -WhatIf reports them as not
    up to date with a warning; an actual run refuses to start.
  - After the Hosting Bundle is installed or updated, IIS must be restarted to load it.
    Use -RestartIis (once, after the last Hosting Bundle), or restart it yourself
    (IisRestartRequired is then $true). Older Hosting Bundle versions stay installed;
    removing a channel from -DotNetChannel doesn't uninstall it.
  - OLE DB Driver 19 needs both Visual C++ packages: select them too or install them first.
  - With -SourcePath, the Hosting Bundle is checked by its signature only: the published
    SHA512 can't be read without internet access.
  - Installer logs are kept in -LogPath; they are not deleted.

Returns one object per package, and one per Hosting Bundle channel: Date, ComputerName,
Name, Channel (the .NET channel, such as 10.0; empty for the other packages),
InstalledVersion, LatestVersion, Version, UpToDate, Action (Installed, Updated or None),
Changed, RebootRequired, IisRestartRequired, Message, Source, Verification and LogFile.
.PARAMETER Name
Packages to install or update. Default: all five.
.PARAMETER DotNetChannel
Hosting Bundle channels, one or more: LatestLts (newest long-term support release,
default), Latest, or a channel number such as 10.0. Each channel gets its own row and is
kept current; the bundles install side by side. Entries that resolve to the same channel
(LatestLts and 10.0 while 10.0 is the newest LTS) are installed once. Latest is the newest
supported release of any kind: when Microsoft ships a new major version, Latest moves to
it, installs it next to the old one, and stops updating the old channel; list the old
channel as well (Latest, 10.0) to keep it patched. With -SourcePath, LatestLts means the
newest file with an even major version.
.PARAMETER OleDbDriverUrl
HTTPS download link for the OLE DB Driver 19 x64 MSI, instead of reading it from the
download page.
.PARAMETER SourcePath
Folder that already holds the installers. Nothing is downloaded; every selected package
must be in it.
With -ComputerName, a path on each server; a share works only if the server's computer account can read it.
.PARAMETER Proxy
Proxy server for the downloads, such as http://proxy.example.com:8080. Without
-ProxyCredential, your Windows credentials are offered to the proxy.
.PARAMETER ProxyCredential
Credential for -Proxy.
With -ComputerName, give it: your Windows credentials can't be passed on from the server.
.PARAMETER LogPath
Folder for the installer logs. Default: WebServerPrerequisite-Logs in your temp folder.
It is created when a package is installed.
With -ComputerName, a path on each server; a share works only if the server's computer account can read it.
.PARAMETER DownloadTimeoutSeconds
Seconds to wait for a download server to answer, or for a stalled download. Default: 300.
.PARAMETER InstallTimeoutMinutes
Minutes to wait for one installer. When it takes longer, the script stops with an error
and leaves the installer running. Default: 60.
.PARAMETER RestartIis
Restart IIS (WAS and the services that were running on it, such as W3SVC) after the
Hosting Bundle is installed or updated. A service that was stopped stays stopped.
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
.\Install-WebServerPrerequisite.ps1 -WhatIf | Format-Table Name, InstalledVersion, LatestVersion, UpToDate
.EXAMPLE
.\Install-WebServerPrerequisite.ps1 -RestartIis
.EXAMPLE
.\Install-WebServerPrerequisite.ps1 -Name DotNetHostingBundle -DotNetChannel 10.0 -RestartIis
.EXAMPLE
.\Install-WebServerPrerequisite.ps1 -Name DotNetHostingBundle -DotNetChannel 10.0, 11.0 -RestartIis

Keeps the .NET 10 and .NET 11 Hosting Bundles current; IIS is restarted once, after both.
.EXAMPLE
.\Install-WebServerPrerequisite.ps1 -SourcePath D:\Installers -LogPath D:\Logs
.EXAMPLE
.\Install-WebServerPrerequisite.ps1 -ComputerName web01, web02 -UseSSL -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
[OutputType([pscustomobject])]
param(
    [ValidateSet('VcRedistX64', 'VcRedistX86', 'UrlRewrite', 'DotNetHostingBundle', 'OleDbDriver19')]
    [string[]]$Name = @('VcRedistX64', 'VcRedistX86', 'UrlRewrite', 'DotNetHostingBundle', 'OleDbDriver19'),

    [ValidateNotNullOrEmpty()]
    [ValidatePattern('^(Latest|LatestLts|\d+\.\d+)$')]
    [string[]]$DotNetChannel = @('LatestLts'),

    [ValidatePattern('^https://')]
    [string]$OleDbDriverUrl,

    [ValidateNotNullOrEmpty()]
    [string]$SourcePath,

    [ValidateNotNull()]
    [uri]$Proxy,

    [ValidateNotNull()]
    [pscredential]$ProxyCredential,

    [ValidateNotNullOrEmpty()]
    [string]$LogPath = (Join-Path $env:TEMP 'WebServerPrerequisite-Logs'),

    [ValidateRange(10, 3600)]
    [int]$DownloadTimeoutSeconds = 300,

    [ValidateRange(1, 720)]
    [int]$InstallTimeoutMinutes = 60,

    [switch]$RestartIis,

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

$PackageOrder = @('VcRedistX64', 'VcRedistX86', 'UrlRewrite', 'DotNetHostingBundle', 'OleDbDriver19')
# Fixed-version MSIs: download URL, file name, pinned SHA256, and the installed program's display name.
$FixedMsi = @{
    UrlRewrite = @{
        Url         = 'https://download.microsoft.com/download/1/2/8/128E2E22-C1B9-44A4-BE2A-5859ED1D4592/rewrite_amd64_en-US.msi'
        FileName    = 'rewrite_amd64_en-US.msi'
        Sha256      = '37342FF2F585F263F34F48E9DE59EB1051D61015A8E967DBDE4075716230A32A'
        DisplayName = '^IIS URL Rewrite Module 2$'
    }
}
# Thumbprints of the Microsoft root certificates that an installer's signature may chain to:
# Microsoft Root Certificate Authority 2011, 2010 and the 2001 one.
$MicrosoftRootThumbprints = @(
    '8F43288AD272F3103B6FB1428485EA3014C0BCFE'
    '3B1EFD3A66EA28B16697394703A72CA340A05BD5'
    'CDD4EEAE6000AC7F40C3802C171E30148030C072'
)
$Selected = @($PackageOrder | Where-Object { $Name -contains $_ })
$OleDbDownloadPage = 'https://learn.microsoft.com/en-us/sql/connect/oledb/download-oledb-driver-for-sql-server'
$DotNetIndexUrl = 'https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json'
$IsWhatIf = [bool]$WhatIfPreference
$DotNetIndex = $null
$IsWindowsPowerShell = $PSVersionTable.PSVersion.Major -lt 6

if ($SourcePath) {
    if ($OleDbDriverUrl -or $Proxy) {
        throw '-SourcePath can''t be combined with -OleDbDriverUrl or -Proxy: with -SourcePath nothing is downloaded.'
    }
    if (-not (Test-Path -LiteralPath $SourcePath -PathType Container)) {
        throw "The -SourcePath folder '$SourcePath' doesn't exist."
    }
}
if ($ProxyCredential -and -not $Proxy) {
    throw '-ProxyCredential needs -Proxy.'
}

# Parameters shared by every web request. The cmdlets' own verbose lines are turned off: this
# script logs each download itself, and PowerShell 7's can fail with a Humanizer load error.
$WebParameters = @{
    UseBasicParsing = $true
    TimeoutSec      = $DownloadTimeoutSeconds
    Verbose         = $false
}
if ($PSVersionTable.PSVersion.Major -gt 7 -or ($PSVersionTable.PSVersion.Major -eq 7 -and $PSVersionTable.PSVersion.Minor -ge 4)) {
    # PowerShell 7.4 and later: -TimeoutSec covers the connection only; this one covers a stalled transfer.
    $WebParameters.OperationTimeoutSeconds = $DownloadTimeoutSeconds
}
if ($Proxy) {
    $WebParameters.Proxy = $Proxy
    if ($ProxyCredential) {
        $WebParameters.ProxyCredential = $ProxyCredential
    }
    else {
        $WebParameters.ProxyUseDefaultCredentials = $true
    }
}

$OsArchitecture = $env:PROCESSOR_ARCHITEW6432
if (-not $OsArchitecture) {
    $OsArchitecture = $env:PROCESSOR_ARCHITECTURE
}
if ($OsArchitecture -ne 'AMD64') {
    throw "This script supports x64 Windows only (this machine is $OsArchitecture)."
}

function Assert-Administrator {
    $Principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script as administrator: installing packages requires it. (-WhatIf works without.)'
    }
}

function ConvertTo-Version {
    # Returns a [version] from text such as 'v14.44.35211.00' or '19.4.4.0', or $null.
    param([string]$Text)

    if ($Text -match '(\d+)\.(\d+)(\.(\d+))?(\.(\d+))?') {
        $Parts = @($Matches[1], $Matches[2])
        if ($Matches[4]) {
            $Parts += $Matches[4]
        }
        if ($Matches[6]) {
            $Parts += $Matches[6]
        }
        return [version]($Parts -join '.')
    }
    $null
}

function Get-UninstallEntry {
    # Installed programs whose DisplayName matches, from the 64-bit and 32-bit views.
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
                    if ($null -eq $Entry) {
                        continue
                    }
                    try {
                        $DisplayName = [string]$Entry.GetValue('DisplayName', '')
                        if ($DisplayName -match $Pattern) {
                            [pscustomobject]@{
                                DisplayName    = $DisplayName
                                DisplayVersion = [string]$Entry.GetValue('DisplayVersion', '')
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

function Get-VcRuntimeVersion {
    # The Visual C++ v14 runtime records its version under VisualStudio\14.0\VC\Runtimes.
    param([string]$Architecture)

    $View = [Microsoft.Win32.RegistryView]::Registry64
    if ($Architecture -eq 'x86') {
        $View = [Microsoft.Win32.RegistryView]::Registry32
    }
    $BaseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $View)
    try {
        $Key = $BaseKey.OpenSubKey("SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\$Architecture", $false)
        if ($null -eq $Key) {
            return $null
        }
        try {
            if ([int]$Key.GetValue('Installed', 0) -ne 1) {
                return $null
            }
            return [version]('{0}.{1}.{2}.{3}' -f $Key.GetValue('Major', 0), $Key.GetValue('Minor', 0), $Key.GetValue('Bld', 0), $Key.GetValue('Rbld', 0))
        }
        finally {
            $Key.Dispose()
        }
    }
    finally {
        $BaseKey.Dispose()
    }
}

function Get-HighestVersion {
    param([object[]]$Versions)

    @($Versions | Where-Object { $null -ne $_ } | Sort-Object -Descending) | Select-Object -First 1
}

function Get-MsiProperty {
    # Reads one property from an MSI's Property table through the Windows Installer COM API.
    param([string]$Path, [string]$PropertyName)

    $Installer = New-Object -ComObject WindowsInstaller.Installer
    $Database = $null
    $View = $null
    try {
        $Database = $Installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $Installer, @($Path, 0))
        $Query = "SELECT ``Value`` FROM ``Property`` WHERE ``Property`` = '$PropertyName'"
        $View = $Database.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $Database, @($Query))
        [void]$View.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $View, $null)
        $Record = $View.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $View, $null)
        if ($null -eq $Record) {
            return $null
        }
        $Record.GetType().InvokeMember('StringData', 'GetProperty', $null, $Record, @(1))
    }
    finally {
        if ($null -ne $View) {
            [void]$View.GetType().InvokeMember('Close', 'InvokeMethod', $null, $View, $null)
            [void][Runtime.InteropServices.Marshal]::ReleaseComObject($View)
        }
        if ($null -ne $Database) {
            [void][Runtime.InteropServices.Marshal]::ReleaseComObject($Database)
        }
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($Installer)
    }
}

function Assert-MicrosoftSignature {
    # The file must have a valid signature by Microsoft Corporation that chains to a Microsoft root.
    param([string]$Path, [string]$PackageName)

    $Signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($Signature.Status -ne 'Valid') {
        throw "$PackageName : the installer's signature is $($Signature.Status) ($($Signature.StatusMessage)). Nothing was installed."
    }
    if ($Signature.SignerCertificate.Subject -notmatch '(^|,\s*)O=Microsoft Corporation(,|$)') {
        throw "$PackageName : the installer is signed by '$($Signature.SignerCertificate.Subject)', not Microsoft Corporation. Nothing was installed."
    }

    $Chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    try {
        # The signature's validity (including revocation and time) was checked above; this only finds the root.
        $Chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
        $Chain.ChainPolicy.UrlRetrievalTimeout = [timespan]::FromSeconds(15)
        try {
            # The intermediate certificates travel in the file's signature; a server without internet needs them.
            $Embedded = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
            $Embedded.Import($Path)
            $Chain.ChainPolicy.ExtraStore.AddRange($Embedded)
        }
        catch {
            Write-VerboseLog "$PackageName : could not read the certificates embedded in the signature ($($_.Exception.Message))."
        }
        [void]$Chain.Build($Signature.SignerCertificate)
        $Root = $null
        if ($Chain.ChainElements.Count -gt 0) {
            $Root = $Chain.ChainElements[$Chain.ChainElements.Count - 1].Certificate
        }
        if ($null -eq $Root -or $Root.Subject -ne $Root.Issuer -or $MicrosoftRootThumbprints -notcontains $Root.Thumbprint) {
            $RootName = 'no root certificate was found'
            if ($null -ne $Root) {
                $RootName = "'$($Root.Subject)' ($($Root.Thumbprint))"
            }
            throw "$PackageName : the installer's signature doesn't chain to a Microsoft root certificate this script knows: $RootName. Nothing was installed."
        }
    }
    finally {
        $Chain.Reset()
    }
}

function Find-SourceFile {
    # Files in -SourcePath that match a name or wildcard; fails when there is none.
    param([string]$PackageName, [string]$Filter)

    $Found = @(Get-ChildItem -LiteralPath $SourcePath -Filter $Filter -File)
    if ($Found.Count -eq 0) {
        throw "$PackageName : no file named '$Filter' in $SourcePath. Copy the installer there, or leave -SourcePath out to download it."
    }
    $Found
}

function Get-Installer {
    # Puts an installer in the work folder: copied from -SourcePath, or downloaded. Returns its path.
    param([string]$PackageName, [string]$Url, [string]$FileName, [string]$SourceFile)

    $Target = Join-Path $WorkFolder $FileName
    if ($SourceFile) {
        Write-VerboseLog "Copying $SourceFile"
        Copy-Item -LiteralPath $SourceFile -Destination $Target -WhatIf:$false -Confirm:$false
    }
    else {
        Write-VerboseLog "Downloading $Url"
        try {
            Invoke-WebRequest -Uri $Url -OutFile $Target @WebParameters
        }
        catch {
            throw "$PackageName : could not download $Url ($($_.Exception.Message)). Check internet access or use -Proxy; on a server without internet access, use -SourcePath."
        }
    }
    $Target
}

function Resolve-DotNetRelease {
    # Returns the latest Hosting Bundle file (channel, version, URL, SHA512) for the requested channel.
    param([string]$Channel)

    if ($null -eq $Script:DotNetIndex) {
        try {
            $Script:DotNetIndex = Invoke-RestMethod -Uri $DotNetIndexUrl @WebParameters
        }
        catch {
            throw "DotNetHostingBundle : could not read $DotNetIndexUrl ($($_.Exception.Message)). Check internet access or use -Proxy; on a server without internet access, use -SourcePath."
        }
    }
    $Index = $Script:DotNetIndex
    $Channels = @($Index.'releases-index' | Where-Object { $_.'support-phase' -eq 'active' -or $_.'support-phase' -eq 'maintenance' })
    switch -Regex ($Channel) {
        '^Latest$' {
            $Picked = $Channels | Sort-Object { [version]$_.'channel-version' } -Descending | Select-Object -First 1
        }
        '^LatestLts$' {
            $Picked = $Channels | Where-Object { $_.'release-type' -eq 'lts' } | Sort-Object { [version]$_.'channel-version' } -Descending | Select-Object -First 1
        }
        default {
            $Picked = @($Index.'releases-index' | Where-Object { $_.'channel-version' -eq $Channel }) | Select-Object -First 1
            if ($null -ne $Picked -and $Picked.'support-phase' -eq 'eol') {
                Write-Warning ".NET $Channel is out of support (end of life); it gets no security fixes."
            }
        }
    }
    if ($null -eq $Picked) {
        throw "No supported .NET channel matches '$Channel'."
    }
    $Releases = Invoke-RestMethod -Uri $Picked.'releases.json' @WebParameters
    $Release = @($Releases.releases | Where-Object { $_.'release-version' -eq $Releases.'latest-release' }) | Select-Object -First 1
    $File = $null
    if ($null -ne $Release -and $null -ne $Release.'aspnetcore-runtime') {
        $File = @($Release.'aspnetcore-runtime'.files | Where-Object { $_.name -eq 'dotnet-hosting-win.exe' }) | Select-Object -First 1
    }
    if ($null -eq $File -or -not $File.hash) {
        throw ".NET $($Picked.'channel-version') release $($Releases.'latest-release') lists no Hosting Bundle with a hash."
    }
    [pscustomobject]@{
        Channel = [string]$Picked.'channel-version'
        Version = [version]([string]$Release.'aspnetcore-runtime'.version -replace '-.*$', '')
        Url     = [string]$File.url
        Sha512  = ([string]$File.hash).ToUpperInvariant()
    }
}

function Find-DotNetSourceFile {
    # Picks the Hosting Bundle in -SourcePath for the requested channel. Returns its path and version.
    param([string]$Channel)

    $Candidates = @(Find-SourceFile -PackageName 'DotNetHostingBundle' -Filter 'dotnet-hosting-*.exe' | ForEach-Object {
            $BundleVersion = $null
            if ($_.Name -match '^dotnet-hosting-(\d+\.\d+\.\d+)') {
                $BundleVersion = [version]$Matches[1]
            }
            else {
                $FileVersion = ConvertTo-Version $_.VersionInfo.ProductVersion
                if ($null -ne $FileVersion -and $FileVersion.Build -ge 0) {
                    $BundleVersion = New-Object System.Version($FileVersion.Major, $FileVersion.Minor, $FileVersion.Build)
                }
            }
            if ($null -ne $BundleVersion) {
                [pscustomobject]@{
                    Channel = '{0}.{1}' -f $BundleVersion.Major, $BundleVersion.Minor
                    Path    = $_.FullName
                    Version = $BundleVersion
                }
            }
        })
    switch -Regex ($Channel) {
        '^Latest$' {
            $Matching = $Candidates
        }
        '^LatestLts$' {
            # Long-term support releases of .NET have an even major version (8, 10, 12).
            $Matching = @($Candidates | Where-Object { $_.Version.Major % 2 -eq 0 })
        }
        default {
            $Matching = @($Candidates | Where-Object { $_.Channel -eq $Channel })
        }
    }
    $Picked = @($Matching | Sort-Object Version -Descending) | Select-Object -First 1
    if ($null -eq $Picked) {
        throw "DotNetHostingBundle : no dotnet-hosting-<version>-win.exe for channel '$Channel' in $SourcePath."
    }
    $Picked
}

function Resolve-OleDbDriverUrl {
    try {
        $Page = (Invoke-WebRequest -Uri $OleDbDownloadPage @WebParameters).Content
    }
    catch {
        throw "OleDbDriver19 : could not read $OleDbDownloadPage ($($_.Exception.Message)). Check internet access or use -Proxy; on a server without internet access, use -SourcePath."
    }
    $Pattern = 'href="(https://go\.microsoft\.com/fwlink/\?linkid=\d+)"[^>]*>(\s*<[^>]+>)*\s*Download Microsoft OLE DB Driver 19 for SQL Server \(x64'
    if ($Page -notmatch $Pattern) {
        throw "Could not find the OLE DB Driver 19 x64 link on $OleDbDownloadPage. Pass -OleDbDriverUrl with the link from that page."
    }
    $Matches[1]
}

function Test-IisInstalled {
    Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\inetsrv\Microsoft.Web.Administration.dll')
}

function Wait-Installer {
    # Runs an installer and returns its exit code; fails when it runs longer than the time-out.
    param([string]$PackageName, [string]$FilePath, [string]$Arguments, [string]$LogFile, [int]$TimeoutMinutes)

    # The caller already asked ShouldProcess; don't let Start-Process (PowerShell 7) ask again under -Confirm.
    $ConfirmPreference = 'None'
    $Process = Start-Process -FilePath $FilePath -ArgumentList $Arguments -PassThru
    try {
        # Reading the handle now keeps it open, so that ExitCode can be read after the process ends.
        $null = $Process.Handle
        if (-not $Process.WaitForExit($TimeoutMinutes * 60000)) {
            throw "$PackageName : the installer is still running after $TimeoutMinutes minutes (process ID $($Process.Id)). It was left running; earlier packages in this run stay installed. Log: $LogFile"
        }
        $Process.ExitCode
    }
    finally {
        $Process.Dispose()
    }
}

if (-not $IsWhatIf) {
    Assert-Administrator
}

# Prerequisites of the packages themselves. -WhatIf only warns, so that it can still report.
$NeedsIis = @()
if (-not (Test-IisInstalled)) {
    $NeedsIis = @($Selected | Where-Object { $_ -eq 'UrlRewrite' -or $_ -eq 'DotNetHostingBundle' })
    if ($NeedsIis.Count -gt 0) {
        $IisProblem = "IIS is not installed on $env:COMPUTERNAME, but $($NeedsIis -join ' and ') need it. Install IIS first (for example with IisFeatures.dsc.config.yaml)."
        if (-not $IsWhatIf) {
            throw $IisProblem
        }
        Write-Warning $IisProblem
    }
}
$MissingVc = @()
if ($Selected -contains 'OleDbDriver19') {
    $MissingVc = @('x64', 'x86' | Where-Object { $null -eq (Get-VcRuntimeVersion -Architecture $_) -and $Selected -notcontains "VcRedist$($_.ToUpperInvariant())" })
    if ($MissingVc.Count -gt 0) {
        $VcProblem = "OLE DB Driver 19 needs the Visual C++ Redistributable ($($MissingVc -join ' and ')). Add VcRedistX64 and VcRedistX86 to -Name."
        if (-not $IsWhatIf) {
            throw $VcProblem
        }
        Write-Warning $VcProblem
    }
}

$OriginalSecurityProtocol = [Net.ServicePointManager]::SecurityProtocol
$WorkFolder = Join-Path ([System.IO.Path]::GetTempPath()) ('WebServerPrerequisite-' + [guid]::NewGuid().ToString('N'))
try {
    if ($IsWindowsPowerShell) {
        # Windows PowerShell 5.1 on older servers may not offer TLS 1.2 by default. Restored at the end.
        [Net.ServicePointManager]::SecurityProtocol = $OriginalSecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }

    # The temporary folder is created and deleted even under -WhatIf (see the description). Only
    # SYSTEM, Administrators and the current user get access, so nobody else can add or swap a file.
    $FolderSecurity = New-Object System.Security.AccessControl.DirectorySecurity
    $FolderSecurity.SetAccessRuleProtection($true, $false)
    $AllowedSids = @(
        (New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null))
        (New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null))
        [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    ) | Sort-Object Value -Unique
    foreach ($AllowedSid in $AllowedSids) {
        $FolderRule = New-Object System.Security.AccessControl.FileSystemAccessRule($AllowedSid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')
        $FolderSecurity.AddAccessRule($FolderRule)
    }
    if ($IsWindowsPowerShell) {
        [void][System.IO.Directory]::CreateDirectory($WorkFolder, $FolderSecurity)
    }
    else {
        [System.IO.FileSystemAclExtensions]::Create((New-Object System.IO.DirectoryInfo($WorkFolder)), $FolderSecurity)
    }

    # Phase 1: find, fetch and verify every package before installing anything.
    # One work item per package, and one per requested Hosting Bundle channel.
    $WorkItems = @(foreach ($PackageName in $Selected) {
            if ($PackageName -eq 'DotNetHostingBundle') {
                foreach ($RequestedChannel in $DotNetChannel) {
                    [pscustomobject]@{ Name = $PackageName; Channel = $RequestedChannel }
                }
            }
            else {
                [pscustomobject]@{ Name = $PackageName; Channel = '' }
            }
        })
    $PlannedChannels = @{}
    $Plans = New-Object System.Collections.Generic.List[object]
    foreach ($WorkItem in $WorkItems) {
        $PackageName = $WorkItem.Name
        $Verification = 'Signature'
        $SourceFile = ''
        $ExtraArguments = ''
        $ResolvedChannel = ''
        $IsDuplicate = $false
        switch ($PackageName) {
            { $_ -like 'VcRedist*' } {
                $Architecture = $PackageName.Substring(8).ToLowerInvariant()
                $Url = "https://aka.ms/vc14/vc_redist.$Architecture.exe"
                if ($SourcePath) {
                    $SourceFile = @(Find-SourceFile -PackageName $PackageName -Filter "vc_redist.$Architecture.exe")[0].FullName
                }
                $File = Get-Installer -PackageName $PackageName -Url $Url -FileName "vc_redist.$Architecture.exe" -SourceFile $SourceFile
                Assert-MicrosoftSignature -Path $File -PackageName $PackageName
                $Latest = ConvertTo-Version (Get-Item -LiteralPath $File).VersionInfo.ProductVersion
                $Installed = Get-VcRuntimeVersion -Architecture $Architecture
                $Type = 'Exe'
            }
            { $FixedMsi.ContainsKey($_) } {
                $Fixed = $FixedMsi[$PackageName]
                $Url = $Fixed.Url
                if ($SourcePath) {
                    $SourceFile = @(Find-SourceFile -PackageName $PackageName -Filter $Fixed.FileName)[0].FullName
                }
                $File = Get-Installer -PackageName $PackageName -Url $Url -FileName "$PackageName.msi" -SourceFile $SourceFile
                $ActualHash = (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToUpperInvariant()
                if ($ActualHash -ne $Fixed.Sha256) {
                    throw "$PackageName : SHA256 mismatch (expected $($Fixed.Sha256), got $ActualHash). Nothing was installed."
                }
                Assert-MicrosoftSignature -Path $File -PackageName $PackageName
                $Verification = 'SHA256+Signature'
                $Latest = ConvertTo-Version (Get-MsiProperty -Path $File -PropertyName 'ProductVersion')
                $Installed = Get-HighestVersion @(Get-UninstallEntry -Pattern $Fixed.DisplayName | ForEach-Object { ConvertTo-Version $_.DisplayVersion })
                $Type = 'Msi'
            }
            'DotNetHostingBundle' {
                if ($SourcePath) {
                    $DotNetFile = Find-DotNetSourceFile -Channel $WorkItem.Channel
                    $ResolvedChannel = $DotNetFile.Channel
                }
                else {
                    $DotNet = Resolve-DotNetRelease -Channel $WorkItem.Channel
                    $ResolvedChannel = $DotNet.Channel
                }
                if ($PlannedChannels.ContainsKey($ResolvedChannel)) {
                    $IsDuplicate = $true
                    break
                }
                $PlannedChannels[$ResolvedChannel] = $true
                $BundleFileName = "dotnet-hosting-$ResolvedChannel-win.exe"
                if ($SourcePath) {
                    $SourceFile = $DotNetFile.Path
                    $Url = ''
                    $Latest = $DotNetFile.Version
                    $File = Get-Installer -PackageName $PackageName -FileName $BundleFileName -SourceFile $SourceFile
                }
                else {
                    $Url = $DotNet.Url
                    $Latest = $DotNet.Version
                    $File = Get-Installer -PackageName $PackageName -Url $Url -FileName $BundleFileName
                    $ActualHash = (Get-FileHash -LiteralPath $File -Algorithm SHA512).Hash.ToUpperInvariant()
                    if ($ActualHash -ne $DotNet.Sha512) {
                        throw "DotNetHostingBundle : SHA512 mismatch for .NET $ResolvedChannel (expected $($DotNet.Sha512), got $ActualHash). Nothing was installed."
                    }
                    $Verification = 'SHA512+Signature'
                }
                Assert-MicrosoftSignature -Path $File -PackageName $PackageName
                # Display names look like 'Microsoft .NET 10.0.1 - Windows Server Hosting'.
                $Installed = Get-HighestVersion @(Get-UninstallEntry -Pattern '^Microsoft \.NET( Core)? \d+\.\d+\.\d+.* - Windows Server Hosting' |
                        ForEach-Object { ConvertTo-Version ($_.DisplayName -replace '^Microsoft \.NET( Core)? ', '') } |
                        Where-Object { $null -ne $_ -and $_.Major -eq $Latest.Major -and $_.Minor -eq $Latest.Minor })
                $Type = 'Exe'
            }
            'OleDbDriver19' {
                $Url = $OleDbDriverUrl
                if ($SourcePath) {
                    $SourceFile = @(Find-SourceFile -PackageName $PackageName -Filter 'msoledbsql.msi')[0].FullName
                }
                elseif (-not $Url) {
                    $Url = Resolve-OleDbDriverUrl
                }
                $File = Get-Installer -PackageName $PackageName -Url $Url -FileName 'msoledbsql.msi' -SourceFile $SourceFile
                Assert-MicrosoftSignature -Path $File -PackageName $PackageName
                $ProductName = [string](Get-MsiProperty -Path $File -PropertyName 'ProductName')
                if ($ProductName -notmatch 'OLE DB Driver 19 for SQL Server') {
                    throw "OleDbDriver19 : the installer is '$ProductName', not OLE DB Driver 19 for SQL Server. Nothing was installed."
                }
                $Latest = ConvertTo-Version (Get-MsiProperty -Path $File -PropertyName 'ProductVersion')
                $Installed = Get-HighestVersion @(Get-UninstallEntry -Pattern '^Microsoft OLE DB Driver 19 for SQL Server$' | ForEach-Object { ConvertTo-Version $_.DisplayVersion })
                $Type = 'Msi'
                $ExtraArguments = 'IACCEPTMSOLEDBSQLLICENSETERMS=YES'
            }
        }
        if ($IsDuplicate) {
            Write-VerboseLog "DotNetHostingBundle : channel '$($WorkItem.Channel)' is .NET $ResolvedChannel, which is already in the list; it is handled once."
            continue
        }
        $Origin = $Url
        if ($SourceFile) {
            $Origin = $SourceFile
        }
        if ($null -eq $Latest) {
            throw "$PackageName : could not read the version of the installer from $Origin."
        }
        $Plans.Add([pscustomobject]@{
                Name           = $PackageName
                Channel        = $ResolvedChannel
                Origin         = $Origin
                File           = $File
                Type           = $Type
                ExtraArguments = $ExtraArguments
                Installed      = $Installed
                Latest         = $Latest
                Verification   = $Verification
            })
    }

    # Phase 2: install what is missing or older, in order; stop at the first failure.
    $LogStamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    # Hosting Bundle rows wait until the last bundle is done, so IIS restarts once and every row
    # reports the outcome. If a later install fails, the finally below still emits them.
    $LastDotNetPlan = @($Plans | Where-Object { $_.Name -eq 'DotNetHostingBundle' }) | Select-Object -Last 1
    $DotNetRows = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($Plan in $Plans) {
            $PlanLabel = $Plan.Name
            $LogName = $Plan.Name
            if ($Plan.Channel) {
                $PlanLabel = "$($Plan.Name) $($Plan.Channel)"
                $LogName = "$($Plan.Name)-$($Plan.Channel)"
            }
            $Action = 'None'
            $Changed = $false
            $RebootRequired = $false
            $Current = $Plan.Installed
            $UpToDate = ($null -ne $Plan.Installed) -and ($Plan.Installed -ge $Plan.Latest)
            $Message = "Already up to date ($($Plan.Installed))."
            $LogFile = ''

            if (-not $UpToDate) {
                $Verb = 'Install'
                $Planned = "install $($Plan.Latest)"
                if ($null -ne $Plan.Installed) {
                    $Verb = "Update from $($Plan.Installed) to"
                    $Planned = "update from $($Plan.Installed) to $($Plan.Latest)"
                }
                if ($PSCmdlet.ShouldProcess("$PlanLabel on $env:COMPUTERNAME", "$Verb $($Plan.Latest)")) {
                    if (-not (Test-Path -LiteralPath $LogPath -PathType Container)) {
                        New-Item -ItemType Directory -Path $LogPath -Force -Confirm:$false | Out-Null
                    }
                    $LogFile = Join-Path $LogPath "$LogName-$LogStamp.log"
                    if ($Plan.Type -eq 'Msi') {
                        $InstallerPath = Join-Path $env:SystemRoot 'System32\msiexec.exe'
                        $InstallerArguments = "/i `"$($Plan.File)`" /qn /norestart /l*v `"$LogFile`" $($Plan.ExtraArguments)".Trim()
                    }
                    else {
                        $InstallerPath = $Plan.File
                        $InstallerArguments = "/install /quiet /norestart /log `"$LogFile`""
                    }
                    Write-VerboseLog "$PlanLabel : running the installer; log: $LogFile"
                    $ExitCode = Wait-Installer -PackageName $PlanLabel -FilePath $InstallerPath -Arguments $InstallerArguments -LogFile $LogFile -TimeoutMinutes $InstallTimeoutMinutes
                    if ($ExitCode -eq 1618) {
                        throw "$PlanLabel : another installation is in progress (exit code 1618). Try again later. Log: $LogFile"
                    }
                    if ($ExitCode -eq 1638) {
                        # The installer found a newer version than this script detected: nothing to do.
                        $UpToDate = $true
                        $Message = "The installer reports that a newer version than $($Plan.Latest) is already installed (exit code 1638); nothing was changed."
                        Write-Warning "$PlanLabel : $Message Log: $LogFile"
                    }
                    elseif (@(0, 3010, 1641) -notcontains $ExitCode) {
                        throw "$PlanLabel : the installer failed with exit code $ExitCode. Earlier packages in this run stay installed. Log: $LogFile"
                    }
                    else {
                        $Changed = $true
                        $UpToDate = $true
                        $RebootRequired = $ExitCode -ne 0
                        $Action = 'Installed'
                        $Message = "Installed $($Plan.Latest)."
                        if ($null -ne $Plan.Installed) {
                            $Action = 'Updated'
                            $Message = "Updated from $($Plan.Installed) to $($Plan.Latest)."
                        }
                        if ($RebootRequired) {
                            $Message += ' Restart Windows to finish.'
                        }
                        $Current = $Plan.Latest
                    }
                }
                elseif ($IsWhatIf) {
                    $Message = "WhatIf: would $Planned."
                    if ($NeedsIis -contains $Plan.Name) {
                        $Message = "WhatIf: would $Planned, but IIS is not installed: install IIS first."
                    }
                    elseif ($Plan.Name -eq 'OleDbDriver19' -and $MissingVc.Count -gt 0) {
                        $Message = "WhatIf: would $Planned, but the Visual C++ Redistributable ($($MissingVc -join ' and ')) must be installed first."
                    }
                }
                else {
                    $Message = 'Skipped: not confirmed.'
                }
            }

            $Row = [pscustomobject]@{
                Date               = "$(Get-Date)"
                ComputerName       = $env:COMPUTERNAME
                Name               = $Plan.Name
                Channel            = $Plan.Channel
                InstalledVersion   = $Plan.Installed
                LatestVersion      = $Plan.Latest
                Version            = $Current
                UpToDate           = $UpToDate
                Action             = $Action
                Changed            = $Changed
                RebootRequired     = $RebootRequired
                # IIS loads a new Hosting Bundle only after a restart.
                IisRestartRequired = ($Plan.Name -eq 'DotNetHostingBundle' -and $Changed)
                Message            = $Message
                Source             = $Plan.Origin
                Verification       = $Plan.Verification
                LogFile            = $LogFile
            }
            if ($Plan.Name -ne 'DotNetHostingBundle') {
                $Row
                continue
            }
            $DotNetRows.Add($Row)
            if (-not [object]::ReferenceEquals($Plan, $LastDotNetPlan)) {
                continue
            }

            # The last Hosting Bundle is done: restart IIS once if any bundle changed.
            $ChangedRows = @($DotNetRows | Where-Object { $_.Changed })
            if ($ChangedRows.Count -gt 0) {
                $Channels = ($ChangedRows | ForEach-Object { $_.Channel }) -join ', '
                if (-not $RestartIis) {
                    Write-Warning "The Hosting Bundle changed (.NET $Channels): restart IIS (net stop was /y, then net start w3svc) or use -RestartIis so sites load it."
                    foreach ($ChangedRow in $ChangedRows) { $ChangedRow.Message += ' Restart IIS to load it.' }
                }
                elseif ($PSCmdlet.ShouldProcess("IIS on $env:COMPUTERNAME", "Restart WAS and the services running on it, to load the Hosting Bundle (.NET $Channels)")) {
                    try {
                        $WasService = Get-Service -Name WAS
                        $RestartNote = ''
                        if ($WasService.Status -ne 'Running') {
                            # W3SVC can't run without WAS, so nothing has the old version loaded.
                            Write-VerboseLog 'WAS is not running: no IIS restart is needed.'
                        }
                        else {
                            $RunningDependents = @($WasService.DependentServices | Where-Object { $_.Status -eq 'Running' } | ForEach-Object { $_.Name })
                            Restart-Service -Name WAS -Force -Confirm:$false
                            foreach ($DependentName in $RunningDependents) {
                                if ((Get-Service -Name $DependentName).Status -ne 'Running') {
                                    Start-Service -Name $DependentName -Confirm:$false
                                }
                            }
                            $RestartNote = ' IIS was restarted.'
                        }
                        foreach ($ChangedRow in $ChangedRows) {
                            $ChangedRow.IisRestartRequired = $false
                            $ChangedRow.Message += $RestartNote
                        }
                    }
                    catch {
                        Write-Warning "The Hosting Bundle was installed, but restarting IIS failed: $($_.Exception.Message) Restart it yourself (net stop was /y, then net start w3svc)."
                        foreach ($ChangedRow in $ChangedRows) { $ChangedRow.Message += ' Restarting IIS failed: restart it yourself.' }
                    }
                }
                else {
                    foreach ($ChangedRow in $ChangedRows) { $ChangedRow.Message += ' IIS was not restarted: restart it to load the Hosting Bundle.' }
                }
            }
            $DotNetRows.ToArray()
            $DotNetRows.Clear()
        }
    }
    finally {
        # A later Hosting Bundle failed: report the ones that were done; IIS was not restarted.
        foreach ($PendingRow in $DotNetRows) {
            if ($PendingRow.IisRestartRequired) {
                $PendingRow.Message += ' Restart IIS to load it.'
            }
            $PendingRow
        }
    }
}
finally {
    if ($IsWindowsPowerShell) {
        [Net.ServicePointManager]::SecurityProtocol = $OriginalSecurityProtocol
    }
    if (Test-Path -LiteralPath $WorkFolder) {
        Remove-Item -LiteralPath $WorkFolder -Recurse -Force -ErrorAction SilentlyContinue -WhatIf:$false -Confirm:$false
    }
}
