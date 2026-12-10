#requires -Version 5.1

<#
.SYNOPSIS
Reports every IIS site with its state, bindings, application pool, folder and https certificates.
.DESCRIPTION
Read-only report of the IIS sites on the local server. Returns one object per site with
its state, bindings, root application pool (state and identity), physical folder, the
certificate behind each https binding (expiry, host-name coverage), a Status of OK,
Attention, Error or NotChecked, and the list of Problems found. Problems are also written
as warnings, as are stopped IIS services. A site that cannot be read is skipped with a warning.

Run as administrator: reading the IIS configuration requires it. Works with Windows
PowerShell 5.1 and PowerShell 7; it does not need the WebAdministration module. If IIS is
not installed, the script throws. Certificates that come from the Central Certificate
Store are not checked.
.PARAMETER CertWarnDays
Flag an https certificate that expires within this many days. Default 30.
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
.\Get-IisSiteReport.ps1 | Format-Table Name, State, Status, AppPool, NextCertExpiry
.EXAMPLE
.\Get-IisSiteReport.ps1 -CertWarnDays 60 | Where-Object Status -ne 'OK' | Select-Object Name, Problems
.EXAMPLE
.\Get-IisSiteReport.ps1 | ConvertTo-Json -Depth 4 | Set-Content -Path .\iis-sites.json
.EXAMPLE
.\Get-IisSiteReport.ps1 -ComputerName web01, web02 -UseSSL | Format-Table ComputerName, Name, State, Status
#>
[CmdletBinding()]
[OutputType([pscustomobject])]
param(
    [ValidateRange(1, 3650)]
    [int]$CertWarnDays = 30,

    [string[]]$ComputerName,

    [pscredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [System.Management.Automation.Remoting.PSSessionOption]$SessionOption
)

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

function Get-ObjectState {
    param([object]$InputObject)
    # State throws for objects whose service is not running (e.g. FTP sites, stopped WAS).
    # PowerShell can turn that failure into $null, so an empty state also means Unknown.
    $StateText = ''
    try {
        $StateText = "$($InputObject.State)"
    }
    catch {
        Write-VerboseLog "Could not read state: $($_.Exception.Message)"
    }
    if (-not $StateText) { $StateText = 'Unknown' }
    return $StateText
}

function Test-HostCovered {
    param([string]$HostName, [string[]]$DnsNames)
    foreach ($DnsName in $DnsNames) {
        if ($DnsName -ieq $HostName) {
            return $true
        }
        if ($DnsName.StartsWith('*.') -and
            $HostName.EndsWith($DnsName.Substring(1), [StringComparison]::OrdinalIgnoreCase) -and
            $HostName.Split('.').Count -eq $DnsName.Split('.').Count) {
            return $true
        }
    }
    return $false
}

function Get-CommonName {
    param([string]$DistinguishedName)
    if ($DistinguishedName -match '(?:^|,\s*)CN=([^,]+)') {
        return $Matches[1]
    }
    return $DistinguishedName
}

function Get-SiteRecord {
    # One report row for a site. Marks the pools it uses in $UsedPools.
    param($Site, [hashtable]$PoolInfo, [hashtable]$UsedPools, [datetime]$Now, [int]$WarnDays)

    $Problems = New-Object System.Collections.Generic.List[string]
    $Level = 2
    $SiteState = Get-ObjectState $Site

    $RootApp = $Site.Applications['/']
    $RootPool = if ($RootApp) { $RootApp.ApplicationPoolName } else { '' }
    $PhysicalPath = ''
    if ($RootApp -and $RootApp.VirtualDirectories['/']) {
        $PhysicalPath = [Environment]::ExpandEnvironmentVariables($RootApp.VirtualDirectories['/'].PhysicalPath)
    }

    # Every pool used by any application of the site.
    $SitePools = @($Site.Applications | ForEach-Object { $_.ApplicationPoolName } | Where-Object { $_ } | Select-Object -Unique)
    foreach ($PoolName in $SitePools) {
        $UsedPools[$PoolName] = $true
        $Info = $PoolInfo[$PoolName]
        if (-not $Info) {
            $Problems.Add("application pool $PoolName does not exist")
            $Level = 0
        }
        elseif ($Info.State -ne 'Started') {
            $Problems.Add("application pool $PoolName is $($Info.State)")
            $Level = 0
        }
        elseif ($Info.IdentityType -eq 'LocalSystem') {
            $Problems.Add("application pool $PoolName runs as LocalSystem")
            $Level = [math]::Min($Level, 1)
        }
    }

    $BindingTexts = New-Object System.Collections.Generic.List[string]
    $Certificates = New-Object System.Collections.Generic.List[object]
    foreach ($Binding in $Site.Bindings) {
        $BindingTexts.Add("$($Binding.Protocol) $($Binding.BindingInformation)")
        if ($Binding.Protocol -ne 'https') {
            continue
        }
        $HostName = "$($Binding.Host)"
        $SslFlags = 0
        try {
            $SslFlags = [int]$Binding.SslFlags
        }
        catch {
            Write-VerboseLog "SslFlags not available for $($Site.Name) $($Binding.BindingInformation) (IIS 7.5 or older); assuming no SNI."
        }
        $CertRecord = [ordered]@{
            Binding    = "$($Binding.BindingInformation)"
            Subject    = ''
            DnsNames   = @()
            NotAfter   = $null
            DaysLeft   = $null
            Thumbprint = ''
            Store      = ''
            Sni        = [bool]($SslFlags -band 1)
            Problem    = ''
        }
        $Label = if ($HostName) { "${HostName}:$($Binding.EndPoint.Port)" } else { "$($Site.Name) https $($Binding.BindingInformation)" }

        if ($SslFlags -band 2) {
            $CertRecord.Subject = '(Central Certificate Store)'
            $CertRecord.Problem = 'not checked: certificate comes from the Central Certificate Store'
        }
        elseif (-not $Binding.CertificateHash) {
            $CertRecord.Problem = 'no certificate bound'
            $Problems.Add("$Label has no certificate bound")
            $Level = 0
        }
        else {
            $Thumbprint = (@($Binding.CertificateHash | ForEach-Object { $_.ToString('X2') })) -join ''
            $StoreName = if ($Binding.CertificateStoreName) { "$($Binding.CertificateStoreName)" } else { 'My' }
            $CertRecord.Thumbprint = $Thumbprint
            $CertRecord.Store = "LocalMachine\$StoreName"
            $Cert = Get-Item -LiteralPath "Cert:\LocalMachine\$StoreName\$Thumbprint" -ErrorAction SilentlyContinue
            if (-not $Cert) {
                $CertRecord.Problem = "certificate not found in LocalMachine\$StoreName"
                $Problems.Add("${Label}: bound certificate $Thumbprint is not in LocalMachine\$StoreName")
                $Level = 0
            }
            else {
                $DnsNames = @($Cert.DnsNameList | ForEach-Object { "$($_.Unicode)" } | Where-Object { $_ })
                $DaysLeft = [int][math]::Floor(($Cert.NotAfter - $Now).TotalDays)
                $CertRecord.Subject = Get-CommonName $Cert.Subject
                $CertRecord.DnsNames = $DnsNames
                $CertRecord.NotAfter = $Cert.NotAfter
                $CertRecord.DaysLeft = $DaysLeft
                $CertProblems = New-Object System.Collections.Generic.List[string]
                if ($Cert.NotAfter -lt $Now) {
                    $CertProblems.Add('expired')
                    $Problems.Add("certificate for $Label expired $($Cert.NotAfter.ToString('yyyy-MM-dd'))")
                    $Level = 0
                }
                elseif ($DaysLeft -lt $WarnDays) {
                    $CertProblems.Add("expires in $DaysLeft days")
                    $Problems.Add("certificate for $Label expires in $DaysLeft days ($($Cert.NotAfter.ToString('yyyy-MM-dd')))")
                    $Level = [math]::Min($Level, 1)
                }
                if ($HostName -and $DnsNames.Count -and -not (Test-HostCovered -HostName $HostName -DnsNames $DnsNames)) {
                    $CertProblems.Add("does not cover $HostName")
                    $Problems.Add("certificate on $Label does not cover the host name $HostName")
                    $Level = [math]::Min($Level, 1)
                }
                $CertRecord.Problem = $CertProblems -join '; '
                if ($Cert -is [System.IDisposable]) { $Cert.Dispose() }
            }
        }
        $Certificates.Add([pscustomobject]$CertRecord)
    }

    $FtpOnly = @($Site.Bindings).Count -gt 0 -and @($Site.Bindings | Where-Object { $_.Protocol -ne 'ftp' }).Count -eq 0
    if ($FtpOnly -and $SiteState -eq 'Unknown') {
        $SiteState = 'FTP (not checked)'
        if ($Level -eq 2) {
            $Level = 3
        }
    }
    elseif ($SiteState -ne 'Started') {
        $Problems.Add("site $($Site.Name) is $SiteState")
        $Level = [math]::Min($Level, 1)
    }
    if ($PhysicalPath -and -not $PhysicalPath.StartsWith('\\') -and -not (Test-Path -LiteralPath $PhysicalPath)) {
        $Problems.Add("site $($Site.Name) folder $PhysicalPath does not exist")
        $Level = 0
    }

    $NextCert = $Certificates | Where-Object { $null -ne $_.NotAfter } | Sort-Object -Property NotAfter | Select-Object -First 1
    $RootPoolInfo = if ($RootPool) { $PoolInfo[$RootPool] } else { $null }
    [pscustomobject]@{
        Date            = $ReportDate
        ComputerName    = $env:COMPUTERNAME
        Name            = $Site.Name
        Id              = [long]$Site.Id
        State           = $SiteState
        Status          = $LevelNames[$Level]
        AppPool         = $RootPool
        AppPoolState    = if ($RootPoolInfo) { $RootPoolInfo.State } else { '' }
        AppPoolIdentity = if ($RootPoolInfo) { $RootPoolInfo.Identity } else { '' }
        PhysicalPath    = $PhysicalPath
        Bindings        = $BindingTexts.ToArray()
        Certificates    = $Certificates.ToArray()
        NextCertExpiry  = if ($NextCert) { $NextCert.NotAfter } else { $null }
        Problems        = $Problems.ToArray()
    }
}

Import-IisAdministration
Assert-Administrator

foreach ($ServiceName in 'W3SVC', 'WAS') {
    $Service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'" -Verbose:$false
    if ($Service -and $Service.State -ne 'Running') {
        Write-Warning "Service $($Service.Name) ($($Service.DisplayName)) is $($Service.State): no site answers requests."
    }
}

$LevelNames = @('Error', 'Attention', 'OK', 'NotChecked')
$ReportDate = "$(Get-Date)"
$PoolInfo = @{}
$UsedPools = @{}

$Manager = New-Object Microsoft.Web.Administration.ServerManager
try {
    foreach ($Pool in $Manager.ApplicationPools) {
        $IdentityType = "$($Pool.ProcessModel.IdentityType)"
        $PoolInfo[$Pool.Name] = [pscustomobject]@{
            State        = Get-ObjectState $Pool
            IdentityType = $IdentityType
            Identity     = if ($IdentityType -eq 'SpecificUser') { "$($Pool.ProcessModel.UserName)" } else { $IdentityType }
        }
    }

    $SiteRecords = foreach ($Site in $Manager.Sites) {
        try {
            Get-SiteRecord -Site $Site -PoolInfo $PoolInfo -UsedPools $UsedPools -Now (Get-Date) -WarnDays $CertWarnDays
        }
        catch {
            Write-Warning "Skipped site '$($Site.Name)': $($_.Exception.Message)"
        }
    }
}
finally {
    $Manager.Dispose()
}

foreach ($PoolName in @($PoolInfo.Keys | Sort-Object)) {
    if (-not $UsedPools.ContainsKey($PoolName)) {
        Write-VerboseLog "Application pool $PoolName ($($PoolInfo[$PoolName].State)) is not used by any site."
    }
}

$SiteRecords = @($SiteRecords | Sort-Object -Property @{ Expression = { [array]::IndexOf($LevelNames, $_.Status) } }, Name)
foreach ($ProblemText in @($SiteRecords | ForEach-Object { $_.Problems } | Select-Object -Unique)) {
    Write-Warning $ProblemText
}
$SiteRecords
