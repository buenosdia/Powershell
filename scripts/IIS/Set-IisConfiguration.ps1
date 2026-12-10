#requires -Version 5.1

<#
.SYNOPSIS
Changes IIS on the local machine: site and app pool state, bindings, certificates, properties, iisreset.
.DESCRIPTION
Applies one action given by parameters, or a batch of action objects given to -InputObject.
Returns one result per action: Date, ComputerName, Action, Target, PreviousValue, NewValue,
Changed, Success, Message. Actions that are already in the requested state report
Changed = False. If anything fails, the results are returned first and then the script throws;
an assignment ($Result = ...) is then left empty, so use the pipeline or -OutVariable to keep them.

How a batch runs:
- Every action is checked first, against the configuration as it is before the batch. If any
  check fails (missing site, bad thumbprint, certificate not found or without a private key,
  a binding another site already uses, ...), nothing is changed.
- A batch may hold only one action per site binding; put follow-up changes in a second run.
- Configuration changes (bindings, certificates, properties) are saved together in one commit.
  If the commit fails, or one of them is not confirmed, none is saved and the state actions
  are not run.
- Then site/app pool state actions and IisReset run in the order given.

Things that may surprise you:
- https bindings without SNI on the same address and port share one certificate in HTTP.sys.
  Setting a certificate on such a binding changes it for the other sites too (a warning names
  them). Removing one keeps the certificate in place while another binding still uses it.
- Values of properties whose name contains "Password" are shown as ***.

Uses Microsoft.Web.Administration (the WebAdministration module is not needed). Run as
administrator, also with -WhatIf: reading the IIS configuration requires it.
Every change asks for confirmation; use -Confirm:$false in automation and -WhatIf to preview.

Action objects for -InputObject are hashtables or objects with a Type property plus the fields of
that action, named like the parameters:
  @{ Type = 'SiteState';             SiteName = 'Default Web Site'; State = 'Start' | 'Stop' | 'Restart' }
  @{ Type = 'AppPoolState';          AppPoolName = 'DefaultAppPool'; State = 'Start' | 'Stop' | 'Recycle' }
  @{ Type = 'AddBinding';            SiteName = '...'; Protocol = 'https'; IpAddress = '*'; Port = 443;
                                     HostName = 'www.example.com'; Thumbprint = '...'; CertificateStoreName = 'My'; SslFlags = 1 }
  @{ Type = 'RemoveBinding';         SiteName = '...'; BindingInformation = '*:443:www.example.com'; Protocol = 'https' }
  @{ Type = 'SetBindingCertificate'; SiteName = '...'; BindingInformation = '*:443:'; Thumbprint = '...'; CertificateStoreName = 'My' }
  @{ Type = 'SetSiteProperty';       SiteName = '...'; Property = 'ServerAutoStart'; Value = $true }
  @{ Type = 'SetAppPoolProperty';    AppPoolName = '...'; Property = 'ProcessModel.IdleTimeout'; Value = '00:30:00' }
  @{ Type = 'IisReset' }
Name (site or app pool, by Type), Site and StoreName are accepted as aliases.
.PARAMETER IpAddress
* (all addresses), an IPv4 address or an IPv6 address.
.PARAMETER InputObject
Action objects (see the description). Accepts pipeline input.
.PARAMETER BindingInformation
Binding as "ip:port:hostname", for example "*:443:www.example.com".
.PARAMETER Thumbprint
Certificate thumbprint. The certificate must be in LocalMachine\<CertificateStoreName> and have a private key.
Required for an https binding unless SslFlags includes 2.
.PARAMETER SslFlags
IIS sslFlags value: 1 = SNI (requires a host name), 2 = central certificate store (the binding
takes no Thumbprint; add 1 for SNI, so 3 is usual). SetBindingCertificate does not apply to
central certificate store bindings.
.PARAMETER Property
Property name on the site or app pool object; use dots for nested properties, for example
ProcessModel.IdleTimeout or Recycling.PeriodicRestart.Time. The value is converted to the property's type.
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
.\Set-IisConfiguration.ps1 -SiteName 'Default Web Site' -SiteState Stop -WhatIf
.EXAMPLE
.\Set-IisConfiguration.ps1 -SiteName 'Default Web Site' -AddBinding -Protocol https -Port 443 -HostName www.example.com -Thumbprint 0123456789ABCDEF0123456789ABCDEF01234567 -SslFlags 1 -WhatIf
.EXAMPLE
.\Set-IisConfiguration.ps1 -AppPoolName DefaultAppPool -Property ManagedRuntimeVersion -Value '' -WhatIf
.EXAMPLE
$Actions = @(
    @{ Type = 'SetBindingCertificate'; SiteName = 'Default Web Site'; BindingInformation = '*:443:'; Thumbprint = '0123456789ABCDEF0123456789ABCDEF01234567' }
    @{ Type = 'AppPoolState'; AppPoolName = 'DefaultAppPool'; State = 'Recycle' }
)
$Actions | .\Set-IisConfiguration.ps1 -WhatIf
.EXAMPLE
.\Set-IisConfiguration.ps1 -AppPoolName ContosoApi -AppPoolState Recycle -ComputerName web01, web02 -UseSSL
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'InputObject')]
[OutputType([pscustomobject])]
param(
    [Parameter(Mandatory, ValueFromPipeline, ParameterSetName = 'InputObject')]
    [object[]]$InputObject,

    [Parameter(Mandatory, ParameterSetName = 'SiteState')]
    [Parameter(Mandatory, ParameterSetName = 'AddBinding')]
    [Parameter(Mandatory, ParameterSetName = 'RemoveBinding')]
    [Parameter(Mandatory, ParameterSetName = 'SetBindingCertificate')]
    [Parameter(Mandatory, ParameterSetName = 'SetSiteProperty')]
    [ValidateNotNullOrEmpty()]
    [string]$SiteName,

    [Parameter(Mandatory, ParameterSetName = 'SiteState')]
    [ValidateSet('Start', 'Stop', 'Restart')]
    [string]$SiteState,

    [Parameter(Mandatory, ParameterSetName = 'AppPoolState')]
    [Parameter(Mandatory, ParameterSetName = 'SetAppPoolProperty')]
    [ValidateNotNullOrEmpty()]
    [string]$AppPoolName,

    [Parameter(Mandatory, ParameterSetName = 'AppPoolState')]
    [ValidateSet('Start', 'Stop', 'Recycle')]
    [string]$AppPoolState,

    [Parameter(Mandatory, ParameterSetName = 'AddBinding')]
    [switch]$AddBinding,

    [Parameter(Mandatory, ParameterSetName = 'RemoveBinding')]
    [switch]$RemoveBinding,

    [Parameter(ParameterSetName = 'AddBinding')]
    [Parameter(ParameterSetName = 'RemoveBinding')]
    [ValidatePattern('^[A-Za-z][A-Za-z0-9.+-]*$')]
    [string]$Protocol,

    [Parameter(ParameterSetName = 'AddBinding')]
    [ValidateNotNullOrEmpty()]
    [string]$IpAddress = '*',

    [Parameter(Mandatory, ParameterSetName = 'AddBinding')]
    [ValidateRange(1, 65535)]
    [int]$Port,

    [Parameter(ParameterSetName = 'AddBinding')]
    [ValidatePattern('^[A-Za-z0-9.*-]*$')]
    [string]$HostName = '',

    [Parameter(Mandatory, ParameterSetName = 'RemoveBinding')]
    [Parameter(Mandatory, ParameterSetName = 'SetBindingCertificate')]
    [ValidateNotNullOrEmpty()]
    [string]$BindingInformation,

    [Parameter(ParameterSetName = 'AddBinding')]
    [Parameter(Mandatory, ParameterSetName = 'SetBindingCertificate')]
    [ValidateNotNullOrEmpty()]
    [string]$Thumbprint,

    [Parameter(ParameterSetName = 'AddBinding')]
    [Parameter(ParameterSetName = 'SetBindingCertificate')]
    [ValidateNotNullOrEmpty()]
    [string]$CertificateStoreName = 'My',

    [Parameter(ParameterSetName = 'AddBinding')]
    [Parameter(ParameterSetName = 'SetBindingCertificate')]
    [ValidateRange(0, 15)]
    [int]$SslFlags,

    [Parameter(Mandatory, ParameterSetName = 'SetSiteProperty')]
    [Parameter(Mandatory, ParameterSetName = 'SetAppPoolProperty')]
    [ValidateNotNullOrEmpty()]
    [string]$Property,

    [Parameter(Mandatory, ParameterSetName = 'SetSiteProperty')]
    [Parameter(Mandatory, ParameterSetName = 'SetAppPoolProperty')]
    [AllowNull()]
    [AllowEmptyString()]
    [object]$Value,

    [Parameter(Mandatory, ParameterSetName = 'IisReset')]
    [switch]$IisReset,

    [string[]]$ComputerName,

    [pscredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [System.Management.Automation.Remoting.PSSessionOption]$SessionOption
)

begin {
    Set-StrictMode -Version 2.0

    $ActionTypes = @('SiteState', 'AppPoolState', 'AddBinding', 'RemoveBinding', 'SetBindingCertificate', 'SetSiteProperty', 'SetAppPoolProperty', 'IisReset')
    $RuntimeTypes = @('SiteState', 'AppPoolState', 'IisReset')
    $RawActions = New-Object System.Collections.Generic.List[object]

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

    function ConvertTo-BindingAddress {
        # Returns '*', an IPv4 address or a bracketed IPv6 address; throws for anything else.
        param([string]$Text)
        $Clean = $Text.Trim()
        if ($Clean -eq '*') { return '*' }
        $Parsed = $null
        if ([System.Net.IPAddress]::TryParse($Clean.Trim('[', ']'), [ref]$Parsed)) {
            if ($Parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) { return "[$Parsed]" }
            # TryParse also accepts short forms such as '80'; require four parts.
            if ($Clean -match '^\d{1,3}(\.\d{1,3}){3}$') { return $Parsed.ToString() }
        }
        throw "IpAddress '$Text' is not *, an IPv4 address or an IPv6 address."
    }

    function Split-BindingInformation {
        # "ip:port:host" split from the ends, because IPv6 addresses contain colons.
        param([string]$Info)
        $Parts = @{ IpAddress = ''; Port = ''; HostName = '' }
        $LastColon = $Info.LastIndexOf(':')
        $PortColon = if ($LastColon -gt 0) { $Info.LastIndexOf(':', $LastColon - 1) } else { -1 }
        if ($PortColon -ge 0) {
            $Parts.IpAddress = $Info.Substring(0, $PortColon)
            $Parts.Port = $Info.Substring($PortColon + 1, $LastColon - $PortColon - 1)
            $Parts.HostName = $Info.Substring($LastColon + 1)
        }
        return $Parts
    }

    function Get-ActionField {
        # Returns @{ Found; Value } for the first key present on a hashtable or object.
        param($Raw, [string[]]$Keys)
        foreach ($Key in $Keys) {
            if ($Raw -is [System.Collections.IDictionary]) {
                if ($Raw.Contains($Key)) { return @{ Found = $true; Value = $Raw[$Key] } }
            }
            elseif ($null -ne $Raw.PSObject.Properties[$Key]) {
                return @{ Found = $true; Value = $Raw.PSObject.Properties[$Key].Value }
            }
        }
        return @{ Found = $false; Value = $null }
    }

    function Get-ActionText {
        param($Raw, [string[]]$Keys, $Default = $null)
        $Field = Get-ActionField -Raw $Raw -Keys $Keys
        if ($Field.Found -and $null -ne $Field.Value -and [string]$Field.Value -ne '') { return [string]$Field.Value }
        return $Default
    }

    function ConvertTo-NormalizedThumbprint {
        param([string]$Text)
        $Clean = ($Text -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
        if ($Clean.Length -ne 40) { throw "Thumbprint '$Text' is not 40 hexadecimal characters." }
        return $Clean
    }

    function ConvertTo-ThumbprintByteArray {
        param([string]$Hex)
        $Bytes = New-Object byte[] 20
        for ($Offset = 0; $Offset -lt 20; $Offset++) {
            $Bytes[$Offset] = [Convert]::ToByte($Hex.Substring($Offset * 2, 2), 16)
        }
        return , $Bytes
    }

    function ConvertTo-HexText {
        param($Bytes)
        if ($null -eq $Bytes -or @($Bytes).Count -eq 0) { return $null }
        return (@($Bytes) | ForEach-Object { ([byte]$_).ToString('X2') }) -join ''
    }

    function ConvertTo-ActionSpec {
        # Normalizes a hashtable/object action into a spec hashtable; throws when it is malformed.
        param($Raw)
        if ($null -eq $Raw) { throw 'Action is null.' }
        $TypeName = Get-ActionText -Raw $Raw -Keys 'Type'
        if (-not $TypeName) { throw 'Action has no Type.' }
        $TypeMatch = $ActionTypes | Where-Object { $_ -eq $TypeName }
        if (-not $TypeMatch) { throw "Unsupported action type '$TypeName'. Valid types: $($ActionTypes -join ', ')." }
        $TypeName = [string]$TypeMatch

        $Spec = @{ Type = $TypeName }
        if ($TypeName -in 'SiteState', 'AddBinding', 'RemoveBinding', 'SetBindingCertificate', 'SetSiteProperty') {
            $Spec.SiteName = Get-ActionText -Raw $Raw -Keys 'SiteName', 'Site', 'Name'
            if (-not $Spec.SiteName) { throw "$TypeName requires SiteName." }
        }
        if ($TypeName -in 'AppPoolState', 'SetAppPoolProperty') {
            $Spec.AppPoolName = Get-ActionText -Raw $Raw -Keys 'AppPoolName', 'Name'
            if (-not $Spec.AppPoolName) { throw "$TypeName requires AppPoolName." }
        }

        switch ($TypeName) {
            'SiteState' {
                $Spec.State = Get-ActionText -Raw $Raw -Keys 'State', 'SiteState'
                if ($Spec.State -notin 'Start', 'Stop', 'Restart') { throw "SiteState requires State Start, Stop or Restart (got '$($Spec.State)')." }
            }
            'AppPoolState' {
                $Spec.State = Get-ActionText -Raw $Raw -Keys 'State', 'AppPoolState'
                if ($Spec.State -notin 'Start', 'Stop', 'Recycle') { throw "AppPoolState requires State Start, Stop or Recycle (got '$($Spec.State)')." }
            }
            'AddBinding' {
                $Spec.Protocol = (Get-ActionText -Raw $Raw -Keys 'Protocol' -Default 'http').ToLowerInvariant()
                if ($Spec.Protocol -notin 'http', 'https') { throw "AddBinding supports Protocol http or https (got '$($Spec.Protocol)')." }
                $Spec.IpAddress = ConvertTo-BindingAddress -Text (Get-ActionText -Raw $Raw -Keys 'IpAddress' -Default '*')
                $PortText = Get-ActionText -Raw $Raw -Keys 'Port'
                $PortNumber = 0
                if (-not [int]::TryParse([string]$PortText, [ref]$PortNumber) -or $PortNumber -lt 1 -or $PortNumber -gt 65535) {
                    throw "AddBinding requires Port 1-65535 (got '$PortText')."
                }
                $Spec.Port = $PortNumber
                $Spec.HostName = Get-ActionText -Raw $Raw -Keys 'HostName' -Default ''
                if ($Spec.HostName -notmatch '^[A-Za-z0-9.*-]*$') { throw "HostName '$($Spec.HostName)' is not valid." }
                $Spec.BindingInformation = '{0}:{1}:{2}' -f $Spec.IpAddress, $Spec.Port, $Spec.HostName
            }
            { $_ -in 'RemoveBinding', 'SetBindingCertificate' } {
                $Spec.BindingInformation = Get-ActionText -Raw $Raw -Keys 'BindingInformation'
                if (-not $Spec.BindingInformation) { throw "$TypeName requires BindingInformation ('ip:port:hostname')." }
                $Spec.Protocol = Get-ActionText -Raw $Raw -Keys 'Protocol'
            }
            { $_ -in 'SetSiteProperty', 'SetAppPoolProperty' } {
                $Spec.Property = Get-ActionText -Raw $Raw -Keys 'Property'
                if (-not $Spec.Property) { throw "$TypeName requires Property." }
                $Field = Get-ActionField -Raw $Raw -Keys 'Value'
                if (-not $Field.Found) { throw "$TypeName requires Value." }
                $Spec.Value = $Field.Value
            }
        }

        if ($TypeName -in 'AddBinding', 'SetBindingCertificate') {
            $ThumbText = Get-ActionText -Raw $Raw -Keys 'Thumbprint'
            $Spec.Thumbprint = $null
            if ($ThumbText) { $Spec.Thumbprint = ConvertTo-NormalizedThumbprint -Text $ThumbText }
            $Spec.CertificateStoreName = Get-ActionText -Raw $Raw -Keys 'CertificateStoreName', 'StoreName' -Default 'My'
            $Spec.SslFlags = $null
            $FlagsText = Get-ActionText -Raw $Raw -Keys 'SslFlags'
            if ($null -ne $FlagsText) {
                $FlagsNumber = 0
                if (-not [int]::TryParse($FlagsText, [ref]$FlagsNumber) -or $FlagsNumber -lt 0 -or $FlagsNumber -gt 15) {
                    throw "SslFlags must be 0-15 (got '$FlagsText')."
                }
                $Spec.SslFlags = $FlagsNumber
            }

            $CentralStore = $null -ne $Spec.SslFlags -and ($Spec.SslFlags -band 2)
            if ($TypeName -eq 'SetBindingCertificate') {
                if (-not $Spec.Thumbprint) { throw 'SetBindingCertificate requires Thumbprint.' }
                if ($CentralStore) { throw 'SetBindingCertificate cannot set SslFlags 2: a central certificate store binding has no certificate of its own.' }
            }
            elseif ($Spec.Protocol -ne 'https') {
                if ($Spec.Thumbprint) { throw 'Thumbprint was given but Protocol is http; use Protocol https.' }
                if ($null -ne $Spec.SslFlags -and $Spec.SslFlags -ne 0) { throw 'SslFlags was given but Protocol is http; use Protocol https.' }
            }
            elseif ($CentralStore) {
                if ($Spec.Thumbprint) { throw 'SslFlags 2 (central certificate store) does not take a Thumbprint.' }
            }
            elseif (-not $Spec.Thumbprint) {
                throw 'An https binding requires Thumbprint (or SslFlags 2 for the central certificate store).'
            }
        }
        return $Spec
    }

    function Assert-BindingCertificate {
        # Throws unless the certificate exists in LocalMachine\<store> and has a private key.
        param([string]$Hex, [string]$Store)
        $X509Store = New-Object System.Security.Cryptography.X509Certificates.X509Store -ArgumentList $Store, 'LocalMachine'
        try {
            try {
                $X509Store.Open('ReadOnly, OpenExistingOnly')
            }
            catch {
                throw "Certificate store LocalMachine\$Store could not be opened: $($_.Exception.Message)"
            }
            $Found = $X509Store.Certificates.Find('FindByThumbprint', $Hex, $false)
            if ($Found.Count -eq 0) { throw "Certificate $Hex was not found in LocalMachine\$Store." }
            if (-not $Found[0].HasPrivateKey) { throw "Certificate $Hex in LocalMachine\$Store has no private key." }
            if ($Found[0].NotAfter -lt (Get-Date)) { Write-Warning "Certificate $Hex expired on $($Found[0].NotAfter)." }
        }
        finally {
            $X509Store.Close()
        }
    }

    function Get-ErrorText {
        # .NET method failures arrive wrapped in MethodInvocationException; report the real cause.
        param($ErrorRecord)
        $Exception = $ErrorRecord.Exception
        if ($Exception -is [System.Management.Automation.MethodInvocationException] -and $null -ne $Exception.InnerException) {
            return $Exception.InnerException.Message
        }
        return $Exception.Message
    }

    function Get-StateText {
        param($Item)
        try {
            return $Item.State.ToString()
        }
        catch {
            return 'Unknown'
        }
    }

    function Wait-ItemState {
        param($Item, [string]$Desired, [int]$TimeoutSeconds = 30)
        $Deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        while ((Get-StateText -Item $Item) -ne $Desired -and (Get-Date) -lt $Deadline) {
            Start-Sleep -Milliseconds 250
        }
        return (Get-StateText -Item $Item)
    }

    function Find-SiteBinding {
        param($Site, [string]$Info, [string]$ProtocolName)
        foreach ($Binding in $Site.Bindings) {
            if ($Binding.BindingInformation -eq $Info -and (-not $ProtocolName -or $Binding.Protocol -eq $ProtocolName)) {
                return $Binding
            }
        }
        return $null
    }

    function Get-BindingFlag {
        param($Binding)
        try {
            return [int]$Binding['sslFlags']
        }
        catch {
            Write-VerboseLog "sslFlags not available for $($Binding.BindingInformation); assuming 0."
            return 0
        }
    }

    function Get-SharedEndpointBinding {
        # Other https bindings (any site) without SNI or central store on the same ip:port.
        # HTTP.sys holds one certificate per ip:port for all of them.
        param($Manager, [string]$SiteName, [string]$Info)
        $Wanted = Split-BindingInformation -Info $Info
        foreach ($OtherSite in $Manager.Sites) {
            foreach ($OtherBinding in $OtherSite.Bindings) {
                if ($OtherBinding.Protocol -ne 'https') { continue }
                $OtherInfo = [string]$OtherBinding.BindingInformation
                if ($OtherSite.Name -eq $SiteName -and $OtherInfo -eq $Info) { continue }
                $Other = Split-BindingInformation -Info $OtherInfo
                if ($Other.IpAddress -ne $Wanted.IpAddress -or $Other.Port -ne $Wanted.Port) { continue }
                if ((Get-BindingFlag -Binding $OtherBinding) -band 3) { continue }
                [pscustomobject]@{
                    SiteName = $OtherSite.Name
                    Info     = $OtherInfo
                    Hash     = ConvertTo-HexText -Bytes $OtherBinding.CertificateHash
                    Label    = "'$($OtherSite.Name)' ($OtherInfo)"
                }
            }
        }
    }

    function Format-CertificateBinding {
        param([string]$Hex, [string]$Store, $Flags)
        if (-not $Hex) { return '<none>' }
        return '{0} (store {1}, sslFlags {2})' -f $Hex, $Store, $Flags
    }

    function Resolve-PropertyTarget {
        # Walks "A.B.C" from Root; returns @{ Owner; Leaf } and throws when a step does not exist.
        param($Root, [string]$Path)
        $Owner = $Root
        $Parts = $Path.Split('.')
        for ($Step = 0; $Step -lt $Parts.Length - 1; $Step++) {
            $Member = $Owner.PSObject.Properties[$Parts[$Step]]
            if ($null -eq $Member -or $null -eq $Member.Value) { throw "Property '$Path' was not found ('$($Parts[$Step])')." }
            $Owner = $Member.Value
        }
        $Leaf = $Parts[$Parts.Length - 1]
        $LeafMember = $Owner.PSObject.Properties[$Leaf]
        if ($null -eq $LeafMember) { throw "Property '$Path' was not found." }
        if (-not $LeafMember.IsSettable) { throw "Property '$Path' is read-only." }
        return @{ Owner = $Owner; Leaf = $Leaf; Current = $LeafMember.Value; TypeName = $LeafMember.TypeNameOfValue }
    }

    function Get-EmptyPlan {
        param([int]$Index, [string]$ActionName, [string]$Target)
        return [pscustomobject]@{
            Index    = $Index
            Action   = $ActionName
            Target   = $Target
            Spec     = $null
            Phase    = 'Config'
            Previous = $null
            New      = $null
            Status   = 'Pending'
            Changed  = $false
            Success  = $false
            Message  = $null
            Data     = @{}
        }
    }

    function Read-ActionPlan {
        # Read-only: checks one action and works out the previous and new values.
        param($Plan, $Manager)
        $Spec = $Plan.Spec
        switch ($Spec.Type) {
            'SiteState' {
                $Site = $Manager.Sites[$Spec.SiteName]
                if ($null -eq $Site) { throw "Site '$($Spec.SiteName)' not found." }
                $Plan.Phase = 'Runtime'
                $Plan.Previous = Get-StateText -Item $Site
                $Plan.New = if ($Spec.State -eq 'Stop') { 'Stopped' } else { 'Started' }
                if ($Spec.State -ne 'Restart' -and $Plan.Previous -eq $Plan.New) {
                    $Plan.Status = 'NoChange'
                    $Plan.Message = "Already $($Plan.Previous)."
                }
            }
            'AppPoolState' {
                $Pool = $Manager.ApplicationPools[$Spec.AppPoolName]
                if ($null -eq $Pool) { throw "Application pool '$($Spec.AppPoolName)' not found." }
                $Plan.Phase = 'Runtime'
                $Plan.Previous = Get-StateText -Item $Pool
                $Plan.New = if ($Spec.State -eq 'Stop') { 'Stopped' } else { 'Started' }
                if ($Spec.State -eq 'Recycle') {
                    if ($Plan.Previous -ne 'Started') {
                        $Plan.Status = 'NoChange'
                        $Plan.New = $Plan.Previous
                        $Plan.Message = "Application pool is $($Plan.Previous); nothing to recycle."
                    }
                }
                elseif ($Plan.Previous -eq $Plan.New) {
                    $Plan.Status = 'NoChange'
                    $Plan.Message = "Already $($Plan.Previous)."
                }
            }
            'IisReset' {
                $Plan.Phase = 'Runtime'
                $ExePath = Join-Path $env:windir 'system32\iisreset.exe'
                if (-not (Test-Path -LiteralPath $ExePath)) { throw "$ExePath not found." }
                $Plan.Data.ExePath = $ExePath
                $Plan.Previous = 'Running'
                $Plan.New = 'Restarted'
            }
            'AddBinding' {
                $Site = $Manager.Sites[$Spec.SiteName]
                if ($null -eq $Site) { throw "Site '$($Spec.SiteName)' not found." }
                if ($null -ne $Spec.SslFlags -and ($Spec.SslFlags -band 1) -and -not $Spec.HostName) {
                    throw 'SslFlags 1 (SNI) requires a HostName.'
                }
                $Plan.Data.Site = $Site
                $Plan.Previous = '<absent>'
                $Plan.New = '{0} {1}' -f $Spec.Protocol, $Spec.BindingInformation
                $Existing = Find-SiteBinding -Site $Site -Info $Spec.BindingInformation -ProtocolName $Spec.Protocol
                $CentralStore = $null -ne $Spec.SslFlags -and ($Spec.SslFlags -band 2)
                if ($null -ne $Existing) {
                    $Plan.Previous = $Plan.New
                    if ($Spec.Protocol -eq 'https') {
                        $ExistingHash = ConvertTo-HexText -Bytes $Existing.CertificateHash
                        $ExistingStore = [string]$Existing.CertificateStoreName
                        $ExistingFlags = Get-BindingFlag -Binding $Existing
                        if ($CentralStore) {
                            $Same = $ExistingFlags -eq $Spec.SslFlags
                        }
                        else {
                            $Same = ($ExistingHash -eq $Spec.Thumbprint) -and ($ExistingStore -eq $Spec.CertificateStoreName) -and
                            ($null -eq $Spec.SslFlags -or $ExistingFlags -eq $Spec.SslFlags)
                        }
                        if (-not $Same) {
                            throw "Binding $($Plan.New) already exists with certificate $(Format-CertificateBinding $ExistingHash $ExistingStore $ExistingFlags); use SetBindingCertificate to change it."
                        }
                    }
                    $Plan.Status = 'NoChange'
                    $Plan.Message = 'Binding already exists.'
                    return
                }

                # http and https share HTTP.sys, so the same ip:port:host can exist only once on the server.
                foreach ($OtherSite in $Manager.Sites) {
                    foreach ($OtherBinding in $OtherSite.Bindings) {
                        if ($OtherBinding.Protocol -in 'http', 'https' -and $OtherBinding.BindingInformation -eq $Spec.BindingInformation) {
                            throw "Binding $($Spec.BindingInformation) is already used by site '$($OtherSite.Name)' ($($OtherBinding.Protocol)); it can exist only once on the server."
                        }
                    }
                }

                if ($Spec.Protocol -eq 'https' -and -not $CentralStore) {
                    Assert-BindingCertificate -Hex $Spec.Thumbprint -Store $Spec.CertificateStoreName
                    if ($null -eq $Spec.SslFlags -or -not ($Spec.SslFlags -band 1)) {
                        $Different = @(Get-SharedEndpointBinding -Manager $Manager -SiteName $Spec.SiteName -Info $Spec.BindingInformation |
                                Where-Object { $_.Hash -ne $Spec.Thumbprint })
                        if ($Different.Count -gt 0) {
                            $Plan.Data.Warning = "This binding has no SNI, so its certificate also replaces the one used by $(($Different | ForEach-Object { $_.Label }) -join ', ') on the same address and port."
                        }
                    }
                }
            }
            'RemoveBinding' {
                $Site = $Manager.Sites[$Spec.SiteName]
                if ($null -eq $Site) { throw "Site '$($Spec.SiteName)' not found." }
                $Plan.Data.Site = $Site
                $Existing = Find-SiteBinding -Site $Site -Info $Spec.BindingInformation -ProtocolName $Spec.Protocol
                $Plan.New = '<absent>'
                if ($null -eq $Existing) {
                    $Plan.Previous = '<absent>'
                    $Plan.Status = 'NoChange'
                    $Plan.Message = 'Binding not present.'
                    return
                }
                $Plan.Previous = '{0} {1}' -f $Existing.Protocol, $Existing.BindingInformation
                $Plan.Data.ConfigOnly = $false
                if ($Existing.Protocol -eq 'https' -and -not ((Get-BindingFlag -Binding $Existing) -band 3)) {
                    $Sharing = @(Get-SharedEndpointBinding -Manager $Manager -SiteName $Spec.SiteName -Info ([string]$Existing.BindingInformation))
                    if ($Sharing.Count -gt 0) {
                        # Remove(Binding) also deletes the HTTP.sys certificate for the ip:port; the others still need it.
                        $ConfigOnlyRemove = $Site.Bindings.GetType().GetMethod('Remove', [type[]]@($Existing.GetType(), [bool]))
                        if ($null -eq $ConfigOnlyRemove) {
                            throw "Removing this binding would also remove the certificate that $(($Sharing | ForEach-Object { $_.Label }) -join ', ') use on the same address and port, and this IIS version cannot keep it."
                        }
                        $Plan.Data.ConfigOnly = $true
                        $Plan.Message = "The HTTP.sys certificate for this address and port is kept: $(($Sharing | ForEach-Object { $_.Label }) -join ', ') still use it."
                    }
                }
            }
            'SetBindingCertificate' {
                $Site = $Manager.Sites[$Spec.SiteName]
                if ($null -eq $Site) { throw "Site '$($Spec.SiteName)' not found." }
                $Existing = Find-SiteBinding -Site $Site -Info $Spec.BindingInformation -ProtocolName 'https'
                if ($null -eq $Existing) { throw "No https binding '$($Spec.BindingInformation)' on site '$($Spec.SiteName)'." }
                $Plan.Data.Site = $Site
                $ExistingHash = ConvertTo-HexText -Bytes $Existing.CertificateHash
                $ExistingStore = [string]$Existing.CertificateStoreName
                $ExistingFlags = Get-BindingFlag -Binding $Existing
                if ($ExistingFlags -band 2) {
                    throw "Binding '$($Spec.BindingInformation)' uses the central certificate store (sslFlags $ExistingFlags); it has no certificate to set."
                }
                $NewFlags = if ($null -ne $Spec.SslFlags) { $Spec.SslFlags } else { $ExistingFlags }
                $Plan.Previous = Format-CertificateBinding $ExistingHash $ExistingStore $ExistingFlags
                $Plan.New = Format-CertificateBinding $Spec.Thumbprint $Spec.CertificateStoreName $NewFlags
                if ($ExistingHash -eq $Spec.Thumbprint -and $ExistingStore -eq $Spec.CertificateStoreName -and $ExistingFlags -eq $NewFlags) {
                    $Plan.Status = 'NoChange'
                    $Plan.Message = 'Already bound to this certificate.'
                    return
                }
                if (($NewFlags -band 1) -and -not ($Spec.BindingInformation -match ':[^:]+$')) {
                    throw 'SslFlags 1 (SNI) requires a binding with a host name.'
                }
                Assert-BindingCertificate -Hex $Spec.Thumbprint -Store $Spec.CertificateStoreName
                if (-not ($NewFlags -band 1)) {
                    $Sharing = @(Get-SharedEndpointBinding -Manager $Manager -SiteName $Spec.SiteName -Info $Spec.BindingInformation)
                    if ($Sharing.Count -gt 0) {
                        $Plan.Data.Warning = "This binding has no SNI, so the new certificate also applies to $(($Sharing | ForEach-Object { $_.Label }) -join ', ') on the same address and port."
                    }
                }
            }
            { $_ -in 'SetSiteProperty', 'SetAppPoolProperty' } {
                if ($Spec.Type -eq 'SetSiteProperty') {
                    $Root = $Manager.Sites[$Spec.SiteName]
                    if ($null -eq $Root) { throw "Site '$($Spec.SiteName)' not found." }
                }
                else {
                    $Root = $Manager.ApplicationPools[$Spec.AppPoolName]
                    if ($null -eq $Root) { throw "Application pool '$($Spec.AppPoolName)' not found." }
                }
                $Resolved = Resolve-PropertyTarget -Root $Root -Path $Spec.Property
                # Never show a password: not in the results, the confirmation text or an error.
                $Secret = $Resolved.Leaf -match 'Password'
                $NewValue = $Spec.Value
                $TargetType = $null
                if ($null -ne $Resolved.Current) { $TargetType = $Resolved.Current.GetType() }
                elseif ($Resolved.TypeName) { $TargetType = $Resolved.TypeName -as [type] }
                if ($null -ne $TargetType -and $null -ne $NewValue) {
                    try {
                        $NewValue = [System.Management.Automation.LanguagePrimitives]::ConvertTo($NewValue, $TargetType)
                    }
                    catch {
                        $ShownValue = if ($Secret) { '***' } else { $Spec.Value }
                        $Reason = if ($Secret) { 'conversion failed' } else { $_.Exception.Message }
                        throw "Value '$ShownValue' cannot be converted to $($TargetType.Name) for '$($Spec.Property)': $Reason"
                    }
                }
                $Plan.Data.Owner = $Resolved.Owner
                $Plan.Data.Leaf = $Resolved.Leaf
                $Plan.Data.Value = $NewValue
                $Plan.Data.Secret = $Secret
                $Plan.Previous = [string]$Resolved.Current
                $Plan.New = [string]$NewValue
                $Unchanged = [string]::Equals($Plan.Previous, $Plan.New, [System.StringComparison]::Ordinal)
                if ($Secret) {
                    $Plan.Previous = '***'
                    $Plan.New = '***'
                }
                if ($Unchanged) {
                    $Plan.Status = 'NoChange'
                    $Plan.Message = 'Already set.'
                }
            }
        }
    }

    function Invoke-ConfigChange {
        # Stages one configuration change in memory; nothing is saved until CommitChanges.
        param($Plan)
        $Spec = $Plan.Spec
        switch ($Spec.Type) {
            'AddBinding' {
                $Site = $Plan.Data.Site
                if ($null -ne (Find-SiteBinding -Site $Site -Info $Spec.BindingInformation -ProtocolName $Spec.Protocol)) {
                    # An earlier action in this batch already added it.
                    $Plan.Status = 'NoChange'
                    $Plan.Message = 'Binding already exists.'
                    return
                }
                if ($Spec.Protocol -eq 'https' -and -not $Spec.Thumbprint) {
                    # Central certificate store: the binding carries no certificate.
                    $NewBinding = $Site.Bindings.Add($Spec.BindingInformation, 'https')
                    $NewBinding['sslFlags'] = $Spec.SslFlags
                }
                elseif ($Spec.Protocol -eq 'https') {
                    $Hash = ConvertTo-ThumbprintByteArray -Hex $Spec.Thumbprint
                    $FlagsType = 'Microsoft.Web.Administration.SslFlags' -as [type]
                    if ($null -ne $Spec.SslFlags -and $null -ne $FlagsType) {
                        $NewBinding = $Site.Bindings.Add($Spec.BindingInformation, $Hash, $Spec.CertificateStoreName, ($Spec.SslFlags -as $FlagsType))
                    }
                    else {
                        $NewBinding = $Site.Bindings.Add($Spec.BindingInformation, $Hash, $Spec.CertificateStoreName)
                        if ($null -ne $Spec.SslFlags) { $NewBinding['sslFlags'] = $Spec.SslFlags }
                    }
                }
                else {
                    [void]$Site.Bindings.Add($Spec.BindingInformation, $Spec.Protocol)
                }
            }
            'RemoveBinding' {
                $Existing = Find-SiteBinding -Site $Plan.Data.Site -Info $Spec.BindingInformation -ProtocolName $Spec.Protocol
                if ($null -eq $Existing) {
                    $Plan.Status = 'NoChange'
                    $Plan.Message = 'Binding not present.'
                    return
                }
                if ($Plan.Data.ConfigOnly) {
                    $Plan.Data.Site.Bindings.Remove($Existing, $true)
                }
                else {
                    $Plan.Data.Site.Bindings.Remove($Existing)
                }
            }
            'SetBindingCertificate' {
                $Existing = Find-SiteBinding -Site $Plan.Data.Site -Info $Spec.BindingInformation -ProtocolName 'https'
                $Existing.CertificateStoreName = $Spec.CertificateStoreName
                $Existing.CertificateHash = ConvertTo-ThumbprintByteArray -Hex $Spec.Thumbprint
                if ($null -ne $Spec.SslFlags) { $Existing['sslFlags'] = $Spec.SslFlags }
            }
            { $_ -in 'SetSiteProperty', 'SetAppPoolProperty' } {
                $Plan.Data.Owner.($Plan.Data.Leaf) = $Plan.Data.Value
                if (-not $Plan.Data.Secret) { $Plan.New = [string]$Plan.Data.Owner.($Plan.Data.Leaf) }
            }
        }
        $Plan.Status = 'Staged'
    }

    function Invoke-RuntimeChange {
        # Runs one state action or iisreset; these take effect immediately.
        param($Plan, $Manager)
        $Spec = $Plan.Spec
        switch ($Spec.Type) {
            'SiteState' {
                $Item = $Manager.Sites[$Spec.SiteName]
                if ($null -eq $Item) { throw "Site '$($Spec.SiteName)' not found." }
                if ($Spec.State -in 'Stop', 'Restart' -and (Get-StateText -Item $Item) -ne 'Stopped') {
                    [void]$Item.Stop()
                    [void](Wait-ItemState -Item $Item -Desired 'Stopped')
                }
                if ($Spec.State -in 'Start', 'Restart' -and (Get-StateText -Item $Item) -ne 'Started') {
                    [void]$Item.Start()
                }
                $Now = Wait-ItemState -Item $Item -Desired $Plan.New
                if ($Now -ne $Plan.New) { throw "Site '$($Spec.SiteName)' is $Now after $($Spec.State); expected $($Plan.New)." }
                $Plan.New = $Now
            }
            'AppPoolState' {
                $Item = $Manager.ApplicationPools[$Spec.AppPoolName]
                if ($null -eq $Item) { throw "Application pool '$($Spec.AppPoolName)' not found." }
                switch ($Spec.State) {
                    'Start' { [void]$Item.Start() }
                    'Stop' { [void]$Item.Stop() }
                    'Recycle' { [void]$Item.Recycle() }
                }
                $Now = Wait-ItemState -Item $Item -Desired $Plan.New
                if ($Now -ne $Plan.New) { throw "Application pool '$($Spec.AppPoolName)' is $Now after $($Spec.State); expected $($Plan.New)." }
                $Plan.New = $Now
                if ($Spec.State -eq 'Recycle') { $Plan.Message = 'Recycled.' }
            }
            'IisReset' {
                $Output = (& $Plan.Data.ExePath /restart 2>&1 | Out-String).Trim()
                $ExitCode = $LASTEXITCODE
                # Its output goes to Verbose; the row gets one line (the default 'IIS restarted.').
                if ($ExitCode -ne 0) { throw "iisreset failed with exit code $ExitCode. $(($Output -split '\s*\r?\n\s*' | Where-Object { $_ }) -join ' ')" }
                Write-VerboseLog "iisreset: $(($Output -split '\s*\r?\n\s*' | Where-Object { $_ }) -join ' ')"
            }
        }
        $Plan.Status = 'Done'
    }

    # With -ComputerName, the script runs on those computers instead (see Invoke-ScriptOnServer):
    # begin and process only collect pipeline input, and end sends it.
    if ($PSBoundParameters.ContainsKey('ComputerName')) {
        $RemotingInput = New-Object System.Collections.Generic.List[object]
        return
    }

    Import-IisAdministration
    Assert-Administrator

    # An action given by parameters is collected here, not in process: Windows PowerShell 5.1
    # started with -File and a redirected, empty standard input never runs the process block.
    if ($PSCmdlet.ParameterSetName -ne 'InputObject') {
        $Raw = @{ Type = $PSCmdlet.ParameterSetName }
        foreach ($Name in $PSBoundParameters.Keys) {
            if ($Name -notin 'AddBinding', 'RemoveBinding', 'IisReset', 'WhatIf', 'Confirm', 'Verbose', 'Debug',
                'ComputerName', 'Credential', 'UseSSL', 'ConfigurationName', 'SessionOption') {
                $Raw[$Name] = $PSBoundParameters[$Name]
            }
        }
        if ($PSCmdlet.ParameterSetName -eq 'SiteState') { $Raw.State = $SiteState }
        if ($PSCmdlet.ParameterSetName -eq 'AppPoolState') { $Raw.State = $AppPoolState }
        if ($PSCmdlet.ParameterSetName -eq 'AddBinding') {
            if (-not $PSBoundParameters.ContainsKey('Protocol')) { $Raw.Protocol = 'http' }
            $Raw.IpAddress = $IpAddress
            $Raw.HostName = $HostName
        }
        if ($PSCmdlet.ParameterSetName -in 'AddBinding', 'SetBindingCertificate') { $Raw.CertificateStoreName = $CertificateStoreName }
        $RawActions.Add($Raw)
    }
}

process {
    if ($PSBoundParameters.ContainsKey('ComputerName')) {
        if ($PSCmdlet.ParameterSetName -eq 'InputObject') {
            foreach ($Item in $InputObject) { $RemotingInput.Add($Item) }
        }
        return
    }

    if ($PSCmdlet.ParameterSetName -eq 'InputObject') {
        foreach ($Item in $InputObject) { $RawActions.Add($Item) }
    }
}

end {
    if ($PSBoundParameters.ContainsKey('ComputerName')) {
        $RemotingCall = @{}
        foreach ($RemotingKey in $PSBoundParameters.Keys) {
            $RemotingCall[$RemotingKey] = $PSBoundParameters[$RemotingKey]
        }
        if ($PSCmdlet.ParameterSetName -eq 'InputObject') {
            if ($RemotingInput.Count -eq 0) {
                return
            }
            $RemotingCall['InputObject'] = $RemotingInput.ToArray()
        }
        Invoke-ScriptOnServer -RemotingInvocation $MyInvocation -RemotingBound $RemotingCall
        return
    }

    if ($RawActions.Count -eq 0) { return }

    # ------------------------------------------------------------- normalize
    $Plans = New-Object System.Collections.Generic.List[object]
    for ($Position = 0; $Position -lt $RawActions.Count; $Position++) {
        $RawAction = $RawActions[$Position]
        $TypeText = 'Unknown'
        try {
            $TypeText = [string](Get-ActionField -Raw $RawAction -Keys 'Type').Value
        }
        catch {
            Write-VerboseLog "Action $Position has no readable Type."
        }
        $Plan = Get-EmptyPlan -Index $Position -ActionName $TypeText -Target "Action #$($Position + 1)"
        try {
            $Plan.Spec = ConvertTo-ActionSpec -Raw $RawAction
            $Plan.Action = $Plan.Spec.Type
            $Plan.Target = switch ($Plan.Spec.Type) {
                'SiteState' { "Site:$($Plan.Spec.SiteName)" }
                'AppPoolState' { "AppPool:$($Plan.Spec.AppPoolName)" }
                'SetSiteProperty' { "Site:$($Plan.Spec.SiteName).$($Plan.Spec.Property)" }
                'SetAppPoolProperty' { "AppPool:$($Plan.Spec.AppPoolName).$($Plan.Spec.Property)" }
                'IisReset' { 'IIS' }
                default { "Site:$($Plan.Spec.SiteName) $($Plan.Spec.BindingInformation)" }
            }
            if ($Plan.Spec.Type -in $RuntimeTypes) { $Plan.Phase = 'Runtime' }
        }
        catch {
            $Plan.Status = 'Invalid'
            $Plan.Message = $_.Exception.Message
        }
        $Plans.Add($Plan)
    }

    # Every action is checked against the configuration before the batch, so two actions on the
    # same binding (or the same new binding on two sites) cannot be checked properly: refuse them.
    $BindingPlans = @($Plans | Where-Object { $_.Status -eq 'Pending' -and $_.Action -in 'AddBinding', 'RemoveBinding', 'SetBindingCertificate' })
    foreach ($Group in @($BindingPlans | Group-Object -Property { "$($_.Spec.SiteName)|$($_.Spec.BindingInformation)".ToLowerInvariant() })) {
        if ($Group.Count -lt 2) { continue }
        foreach ($Plan in $Group.Group) {
            $Plan.Status = 'Invalid'
            $Plan.Message = "$($Group.Count) actions in this batch target binding '$($Plan.Spec.BindingInformation)' on site '$($Plan.Spec.SiteName)'; only one per binding is allowed. Run the others in a second batch."
        }
    }
    $AddPlans = @($Plans | Where-Object { $_.Status -eq 'Pending' -and $_.Action -eq 'AddBinding' })
    foreach ($Group in @($AddPlans | Group-Object -Property { "$($_.Spec.BindingInformation)".ToLowerInvariant() })) {
        if ($Group.Count -lt 2) { continue }
        foreach ($Plan in $Group.Group) {
            $Plan.Status = 'Invalid'
            $Plan.Message = "$($Group.Count) AddBinding actions in this batch use '$($Plan.Spec.BindingInformation)'; two sites cannot share a binding."
        }
    }

    # ------------------------------------------------------- open IIS config
    $Manager = $null
    $Failure = $null
    $BatchDeclined = $false
    try {
        $Manager = New-Object Microsoft.Web.Administration.ServerManager
        try {
            [void]$Manager.Sites.Count
        }
        catch {
            throw "Could not read the IIS configuration: $($_.Exception.Message)"
        }

        # ----------------------------------------------------- validate all
        foreach ($Plan in $Plans) {
            if ($Plan.Status -ne 'Pending') { continue }
            try {
                Read-ActionPlan -Plan $Plan -Manager $Manager
            }
            catch {
                $Plan.Status = 'Invalid'
                $Plan.Message = $_.Exception.Message
            }
        }

        $InvalidCount = @($Plans | Where-Object { $_.Status -eq 'Invalid' }).Count
        if ($InvalidCount -gt 0) {
            foreach ($Plan in $Plans) {
                if ($Plan.Status -ne 'Invalid') {
                    $Plan.Status = 'Skipped'
                    $Plan.Message = 'Not applied: another action in the batch failed validation.'
                }
            }
            $Failure = "$InvalidCount of $($Plans.Count) action(s) failed validation; nothing was changed."
        }

        # ---------------------------------------- stage configuration changes
        if (-not $Failure) {
            foreach ($Plan in $Plans) {
                if ($Plan.Phase -ne 'Config' -or $Plan.Status -ne 'Pending') { continue }
                if ($Plan.Data['Warning']) { Write-Warning "$($Plan.Target): $($Plan.Data['Warning'])" }
                if (-not $PSCmdlet.ShouldProcess($Plan.Target, "$($Plan.Action): '$($Plan.Previous)' -> '$($Plan.New)'")) {
                    $Plan.Status = 'Declined'
                    if ($WhatIfPreference) { continue }
                    # All or nothing: one change that is not confirmed cancels the whole batch.
                    $BatchDeclined = $true
                    break
                }
                try {
                    Invoke-ConfigChange -Plan $Plan
                }
                catch {
                    $Plan.Status = 'Failed'
                    $Plan.Message = "Could not stage the change: $(Get-ErrorText -ErrorRecord $_)"
                    $Failure = 'A configuration change could not be staged; nothing was committed and no state actions were run.'
                    break
                }
            }

            $Staged = @($Plans | Where-Object { $_.Status -eq 'Staged' })
            if ($Failure -or $BatchDeclined) {
                $SkipText = 'Not applied: another configuration change failed; nothing was committed.'
                if ($BatchDeclined) { $SkipText = 'Not applied: another action in the batch was not confirmed; nothing was changed.' }
                foreach ($Plan in $Plans) {
                    if ($Plan.Status -eq 'Staged' -or ($Plan.Phase -eq 'Config' -and $Plan.Status -eq 'Pending')) {
                        $Plan.Status = 'Skipped'
                        $Plan.Message = $SkipText
                    }
                }
            }
            elseif ($Staged.Count -gt 0) {
                try {
                    $Manager.CommitChanges()
                    foreach ($Plan in $Staged) {
                        $Plan.Status = 'Done'
                    }
                }
                catch {
                    $CommitError = Get-ErrorText -ErrorRecord $_
                    foreach ($Plan in $Staged) {
                        $Plan.Status = 'Failed'
                        $Plan.Message = "Commit failed; no configuration changes were saved: $CommitError"
                    }
                    $Failure = "Committing $($Staged.Count) configuration change(s) failed; none were saved and no state actions were run: $CommitError"
                }
            }

            if ($Failure -or $BatchDeclined) {
                $SkipText = 'Not run because the configuration changes failed.'
                if ($BatchDeclined) { $SkipText = 'Not run: a configuration change in the batch was not confirmed.' }
                foreach ($Plan in $Plans) {
                    if ($Plan.Phase -eq 'Runtime' -and $Plan.Status -eq 'Pending') {
                        $Plan.Status = 'Skipped'
                        $Plan.Message = $SkipText
                    }
                }
            }
        }

        # ---------------------------------- state actions and iisreset, in order
        if (-not $Failure -and -not $BatchDeclined -and @($Plans | Where-Object { $_.Phase -eq 'Runtime' -and $_.Status -eq 'Pending' }).Count -gt 0) {
            # Fresh view of the committed configuration.
            $Manager.Dispose()
            $Manager = New-Object Microsoft.Web.Administration.ServerManager
            foreach ($Plan in $Plans) {
                if ($Plan.Phase -ne 'Runtime' -or $Plan.Status -ne 'Pending') { continue }
                if (-not $PSCmdlet.ShouldProcess($Plan.Target, "$($Plan.Action) $($Plan.Spec['State'])".Trim())) {
                    $Plan.Status = 'Declined'
                    continue
                }
                try {
                    Invoke-RuntimeChange -Plan $Plan -Manager $Manager
                }
                catch {
                    $Plan.Status = 'Failed'
                    $Plan.Message = Get-ErrorText -ErrorRecord $_
                }
            }
        }
    }
    catch {
        $Failure = $_.Exception.Message
        foreach ($Plan in $Plans) {
            if ($Plan.Status -in 'Pending', 'Staged') {
                $Plan.Status = 'Failed'
                $Plan.Message = "Not applied: $Failure"
            }
        }
    }
    finally {
        if ($null -ne $Manager) { $Manager.Dispose() }
    }

    # ---------------------------------------------------------------- results
    foreach ($Plan in $Plans) {
        $Changed = $false
        $Success = $false
        $Message = $Plan.Message
        switch ($Plan.Status) {
            'Done' {
                $Changed = $true
                $Success = $true
            }
            'NoChange' {
                $Success = $true
            }
            'Declined' {
                if ($WhatIfPreference) {
                    $Success = $true
                    $Would = switch ($Plan.Action) {
                        'SiteState' { "$($Plan.Spec.State.ToLowerInvariant()) the site" }
                        'AppPoolState' { "$($Plan.Spec.State.ToLowerInvariant()) the application pool" }
                        'IisReset' { 'run iisreset /restart' }
                        default { "change '$($Plan.Previous)' to '$($Plan.New)'" }
                    }
                    $Message = "WhatIf: would $Would."
                    if ($Plan.Message) { $Message = "$Message $($Plan.Message)" }
                    elseif ($Plan.Data['Warning']) { $Message = "$Message $($Plan.Data['Warning'])" }
                }
                else {
                    $Message = 'Skipped: not confirmed.'
                }
            }
        }
        if ($Plan.Status -eq 'Done' -and -not $Message) {
            $Message = switch ($Plan.Action) {
                'SiteState' { "$(@{ Start = 'Started'; Stop = 'Stopped'; Restart = 'Restarted' }[$Plan.Spec.State])." }
                'AppPoolState' { "$(@{ Start = 'Started'; Stop = 'Stopped'; Recycle = 'Recycled' }[$Plan.Spec.State])." }
                'AddBinding' { 'Binding added.' }
                'RemoveBinding' { 'Binding removed.' }
                'SetBindingCertificate' { 'Certificate bound.' }
                'IisReset' { 'IIS restarted.' }
                default { "Changed '$($Plan.Previous)' to '$($Plan.New)'." }
            }
            if ($Plan.Data['Warning']) { $Message = "$Message $($Plan.Data['Warning'])" }
        }
        [pscustomobject]@{
            PSTypeName    = 'IisConfiguration.ChangeResult'
            Date          = "$(Get-Date)"
            ComputerName  = $env:COMPUTERNAME
            Action        = $Plan.Action
            Target        = $Plan.Target
            PreviousValue = $Plan.Previous
            NewValue      = $Plan.New
            Changed       = $Changed
            Success       = $Success
            Message       = $Message
        }
    }

    # The results above come first; then fail for real, so -File and callers see the failure.
    if ($Failure) {
        throw $Failure
    }
    $FailedCount = @($Plans | Where-Object { $_.Status -eq 'Failed' }).Count
    if ($FailedCount -gt 0) {
        throw "$FailedCount action(s) failed; see the results for details."
    }
}
