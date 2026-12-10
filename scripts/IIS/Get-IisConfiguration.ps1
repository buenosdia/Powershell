#requires -Version 5.1

<#
.SYNOPSIS
Reports the IIS configuration of the local machine: sites, bindings, applications and app pools.
.DESCRIPTION
Reads IIS through Microsoft.Web.Administration (the WebAdministration module is not needed)
and returns one object with Sites (each with Bindings and Applications) and AppPools.
HTTPS bindings include details of the bound certificate from the LocalMachine store.
Read-only. Run as administrator; IIS configuration cannot be read otherwise. If IIS is not
installed, the script throws. Items that cannot be read are skipped with a warning.

-IncludeWebConfig and -IncludeApplicationHost put the files' text in the output, including any
connection strings, machine keys and encrypted passwords in them. Treat that output as secret.
.PARAMETER IncludeWebConfig
Also return the text of each application's web.config (up to -MaxConfigBytes).
.PARAMETER IncludeApplicationHost
Also return the text of applicationHost.config (up to -MaxConfigBytes).
.PARAMETER MaxConfigBytes
Largest number of bytes read from a config file; larger files are truncated and flagged.
.PARAMETER SkipCertificateLookup
Do not look up the certificates bound to HTTPS bindings.
.PARAMETER CheckRevocation
Check revocation online when validating certificate chains. Without it, revocation is not
checked and ChainValid only reflects trust, validity period and chain building.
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
.\Get-IisConfiguration.ps1 | Select-Object -ExpandProperty Sites | Format-Table Name, State, PhysicalPath
.EXAMPLE
(.\Get-IisConfiguration.ps1).Sites.Bindings | Where-Object Protocol -eq 'https' |
    Select-Object SiteName, BindingInformation, @{ n = 'Expires'; e = { $_.Certificate.NotAfter } }
.EXAMPLE
.\Get-IisConfiguration.ps1 -IncludeWebConfig | ConvertTo-Json -Depth 8 | Set-Content .\iis.json
.EXAMPLE
.\Get-IisConfiguration.ps1 -ComputerName web01, web02 -UseSSL | Select-Object ComputerName -ExpandProperty Sites
#>
[CmdletBinding()]
[OutputType([pscustomobject])]
param(
    [switch]$IncludeWebConfig,

    [switch]$IncludeApplicationHost,

    [ValidateRange(1024, 67108864)]
    [int]$MaxConfigBytes = 262144,

    [switch]$SkipCertificateLookup,

    [switch]$CheckRevocation,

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

function Get-SafeValue {
    # Returns the getter's value, or Default when it is null or throws (optional/unsupported properties).
    param([scriptblock]$Getter, $Default = $null)
    try {
        $Value = & $Getter
        if ($null -eq $Value) { return $Default }
        return $Value
    }
    catch {
        Write-VerboseLog "Value not available: $($_.Exception.Message)"
        return $Default
    }
}

function Read-TextFile {
    param([string]$Path, [int]$MaxBytes)

    $FileInfo = [pscustomobject]@{ Exists = $false; Size = 0L; Text = $null; Truncated = $false }
    if (-not $Path) { return $FileInfo }

    try {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $FileInfo }
        $Item = Get-Item -LiteralPath $Path -Force
        $FileInfo.Exists = $true
        $FileInfo.Size = [long]$Item.Length

        $ReadLength = [int][math]::Min([long]$MaxBytes, $FileInfo.Size)
        $Buffer = New-Object byte[] $ReadLength
        $Stream = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        try {
            $Total = 0
            while ($Total -lt $ReadLength) {
                $Count = $Stream.Read($Buffer, $Total, $ReadLength - $Total)
                if ($Count -le 0) { break }
                $Total += $Count
            }
        }
        finally {
            $Stream.Dispose()
        }

        # StreamReader detects and strips a UTF-8/UTF-16/UTF-32 byte order mark; defaults to UTF-8.
        $Memory = New-Object System.IO.MemoryStream -ArgumentList $Buffer, 0, $Total
        $Reader = New-Object System.IO.StreamReader -ArgumentList $Memory, ([System.Text.Encoding]::UTF8), $true
        try {
            $FileInfo.Text = $Reader.ReadToEnd()
        }
        finally {
            $Reader.Dispose()
        }
        $FileInfo.Truncated = ($FileInfo.Size -gt $Total)
    }
    catch {
        Write-Warning "Could not read '$Path': $($_.Exception.Message)"
    }
    return $FileInfo
}

function Get-CertificateKeySize {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)

    # PublicKey.Key throws for ECC keys on .NET Framework, so use the algorithm-specific accessors.
    $Oid = $Certificate.PublicKey.Oid.Value
    $Key = $null
    try {
        switch ($Oid) {
            '1.2.840.113549.1.1.1' {
                $Key = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Certificate)
            }
            '1.2.840.10045.2.1' {
                $Key = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Certificate)
            }
            default {
                $Key = $Certificate.PublicKey.Key
            }
        }
        if ($null -ne $Key) { return [int]$Key.KeySize }
    }
    catch {
        Write-Warning "Could not read key size of certificate $($Certificate.Thumbprint): $($_.Exception.Message)"
    }
    finally {
        if ($Key -is [System.IDisposable]) { $Key.Dispose() }
    }
    return $null
}

function ConvertTo-CertificateInfo {
    param(
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
        [string]$StoreName,
        [switch]$OnlineRevocation
    )

    $AltNames = New-Object System.Collections.Generic.List[string]
    $KeyUsages = New-Object System.Collections.Generic.List[string]

    foreach ($Extension in $Certificate.Extensions) {
        try {
            if ($Extension.Oid.Value -eq '2.5.29.17') {
                foreach ($Line in ($Extension.Format($true) -split "`r?`n")) {
                    $Trimmed = $Line.Trim()
                    if ($Trimmed) { $AltNames.Add($Trimmed) }
                }
            }
            elseif ($Extension.Oid.Value -eq '2.5.29.37') {
                $Eku = $Extension -as [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]
                if ($Eku) {
                    foreach ($UsageOid in $Eku.EnhancedKeyUsages) {
                        if ($UsageOid.FriendlyName) { $KeyUsages.Add($UsageOid.FriendlyName) } else { $KeyUsages.Add($UsageOid.Value) }
                    }
                }
            }
        }
        catch {
            Write-Warning "Could not decode extension $($Extension.Oid.Value) of certificate $($Certificate.Thumbprint): $($_.Exception.Message)"
        }
    }

    $ChainValid = $false
    $ChainStatus = @()
    $Chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    try {
        if ($OnlineRevocation) {
            $Chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::Online
        }
        else {
            $Chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
        }
        $ChainValid = $Chain.Build($Certificate)
        $ChainStatus = @($Chain.ChainStatus | ForEach-Object { "$($_.Status): $($_.StatusInformation.Trim())" })
    }
    catch {
        Write-Warning "Could not build the chain for certificate $($Certificate.Thumbprint): $($_.Exception.Message)"
    }
    finally {
        if ($Chain -is [System.IDisposable]) { $Chain.Dispose() }
    }

    [pscustomobject]@{
        PSTypeName              = 'IisConfiguration.Certificate'
        Thumbprint              = $Certificate.Thumbprint
        Subject                 = $Certificate.Subject
        Issuer                  = $Certificate.Issuer
        FriendlyName            = $Certificate.FriendlyName
        SerialNumber            = $Certificate.SerialNumber
        NotBefore               = $Certificate.NotBefore
        NotAfter                = $Certificate.NotAfter
        HasPrivateKey           = [bool]$Certificate.HasPrivateKey
        SignatureAlgorithm      = $Certificate.SignatureAlgorithm.FriendlyName
        KeyAlgorithm            = $Certificate.PublicKey.Oid.FriendlyName
        KeySize                 = Get-CertificateKeySize -Certificate $Certificate
        StoreName               = $StoreName
        StoreLocation           = 'LocalMachine'
        IsSelfSigned            = ($Certificate.Subject -eq $Certificate.Issuer)
        ChainValid              = [bool]$ChainValid
        ChainStatus             = $ChainStatus
        SubjectAlternativeNames = $AltNames.ToArray()
        EnhancedKeyUsages       = $KeyUsages.ToArray()
    }
}

$CertificateCache = @{}

function Get-BoundCertificate {
    param([string]$StoreName, [string]$Thumbprint, [switch]$Skip, [switch]$OnlineRevocation)

    if ($Skip -or -not $Thumbprint) { return $null }
    if (-not $StoreName) { $StoreName = 'My' }

    $CacheKey = "$StoreName|$Thumbprint"
    if ($CertificateCache.ContainsKey($CacheKey)) { return $CertificateCache[$CacheKey] }

    $Found = $null
    $Matched = @()
    $Store = New-Object System.Security.Cryptography.X509Certificates.X509Store -ArgumentList $StoreName, 'LocalMachine'
    try {
        $Store.Open('ReadOnly, OpenExistingOnly')
        $Matched = @($Store.Certificates.Find('FindByThumbprint', $Thumbprint, $false))
        if ($Matched.Count -gt 0) {
            $Found = ConvertTo-CertificateInfo -Certificate $Matched[0] -StoreName $StoreName -OnlineRevocation:$OnlineRevocation
        }
        else {
            Write-Warning "Certificate $Thumbprint was not found in LocalMachine\$StoreName."
        }
    }
    catch {
        Write-Warning "Certificate lookup failed for $Thumbprint in LocalMachine\$StoreName : $($_.Exception.Message)"
    }
    finally {
        foreach ($MatchedCertificate in $Matched) {
            if ($MatchedCertificate -is [System.IDisposable]) { $MatchedCertificate.Dispose() }
        }
        $Store.Close()
    }

    $CertificateCache[$CacheKey] = $Found
    return $Found
}

# ------------------------------------------------------------------- probe
Import-IisAdministration
Assert-Administrator

$IisVersion = Get-SafeValue { (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\InetStp').VersionString }
$OsCaption = Get-SafeValue { (Get-CimInstance -ClassName Win32_OperatingSystem).Caption }

$ServerManager = New-Object Microsoft.Web.Administration.ServerManager
try {
    try {
        $AllPools = @($ServerManager.ApplicationPools)
        $AllSites = @($ServerManager.Sites)
    }
    catch {
        throw "Could not read the IIS configuration: $($_.Exception.Message)"
    }

    # --------------------------------------------------------------- app pools
    $PoolList = New-Object System.Collections.Generic.List[object]
    foreach ($Pool in $AllPools) {
        try {
            $ProcessModel = $Pool.ProcessModel
            $Restart = $Pool.Recycling.PeriodicRestart
            $Cpu = $Pool.Cpu

            $Schedule = @()
            try {
                $Schedule = @($Restart.Schedule | ForEach-Object { $_.Time.ToString() })
            }
            catch {
                Write-Warning "Could not read the recycling schedule of app pool '$($Pool.Name)': $($_.Exception.Message)"
            }

            $PoolList.Add([pscustomobject]@{
                    PSTypeName                   = 'IisConfiguration.AppPool'
                    Name                         = $Pool.Name
                    State                        = Get-SafeValue { $Pool.State.ToString() } 'Unknown'
                    ManagedRuntimeVersion        = $Pool.ManagedRuntimeVersion
                    ManagedPipelineMode          = Get-SafeValue { $Pool.ManagedPipelineMode.ToString() }
                    Enable32BitAppOnWin64        = [bool]$Pool.Enable32BitAppOnWin64
                    AutoStart                    = [bool]$Pool.AutoStart
                    StartMode                    = Get-SafeValue { $Pool.StartMode.ToString() }
                    IdentityType                 = Get-SafeValue { $ProcessModel.IdentityType.ToString() }
                    UserName                     = $ProcessModel.UserName
                    QueueLength                  = [long]$Pool.QueueLength
                    MaxProcesses                 = [long]$ProcessModel.MaxProcesses
                    IdleTimeout                  = Get-SafeValue { $ProcessModel.IdleTimeout }
                    IdleTimeoutAction            = Get-SafeValue { $ProcessModel.IdleTimeoutAction.ToString() }
                    PeriodicRestartTime          = Get-SafeValue { $Restart.Time }
                    PeriodicRestartRequests      = [long]$Restart.Requests
                    PeriodicRestartMemory        = [long]$Restart.Memory
                    PeriodicRestartPrivateMemory = [long]$Restart.PrivateMemory
                    PeriodicRestartSchedule      = $Schedule
                    RapidFailProtection          = [bool]$Pool.Failure.RapidFailProtection
                    CpuLimitPercent              = [math]::Round(([long]$Cpu.Limit) / 1000, 3)
                    CpuLimitAction               = Get-SafeValue { $Cpu.Action.ToString() }
                })
        }
        catch {
            Write-Warning "Skipped app pool '$(Get-SafeValue { $Pool.Name } '<unknown>')': $($_.Exception.Message)"
        }
    }

    # ------------------------------------------------------------------- sites
    $SiteList = New-Object System.Collections.Generic.List[object]
    foreach ($Site in $AllSites) {
        $SiteName = Get-SafeValue { $Site.Name } '<unknown>'
        try {
            $BindingList = New-Object System.Collections.Generic.List[object]
            foreach ($Binding in $Site.Bindings) {
                try {
                    $IpAddress = $null
                    $Port = 0
                    $HostName = $null
                    # BindingInformation is "ip:port:host"; IPv6 addresses are bracketed, so split from the ends.
                    $Info = [string]$Binding.BindingInformation
                    $LastColon = $Info.LastIndexOf(':')
                    $PortColon = if ($LastColon -gt 0) { $Info.LastIndexOf(':', $LastColon - 1) } else { -1 }
                    if ($PortColon -ge 0) {
                        $IpAddress = $Info.Substring(0, $PortColon)
                        [void][int]::TryParse($Info.Substring($PortColon + 1, $LastColon - $PortColon - 1), [ref]$Port)
                        $HostName = $Info.Substring($LastColon + 1)
                    }

                    $SslFlags = Get-SafeValue { [int]$Binding['sslFlags'] } 0
                    $Hash = Get-SafeValue { $Binding.CertificateHash }
                    $StoreName = Get-SafeValue { $Binding.CertificateStoreName }
                    $Thumbprint = $null
                    if ($Hash -and $Hash.Length -gt 0) {
                        $Thumbprint = ($Hash | ForEach-Object { $_.ToString('X2') }) -join ''
                    }

                    $BindingList.Add([pscustomobject]@{
                            PSTypeName           = 'IisConfiguration.Binding'
                            SiteName             = $SiteName
                            Protocol             = $Binding.Protocol
                            BindingInformation   = $Info
                            IpAddress            = $IpAddress
                            Port                 = $Port
                            HostName             = $HostName
                            SslFlags             = $SslFlags
                            CertificateHash      = $Thumbprint
                            CertificateStoreName = $StoreName
                            Certificate          = Get-BoundCertificate -StoreName $StoreName -Thumbprint $Thumbprint -Skip:$SkipCertificateLookup -OnlineRevocation:$CheckRevocation
                        })
                }
                catch {
                    Write-Warning "Skipped a binding on site '$SiteName': $($_.Exception.Message)"
                }
            }

            $AppList = New-Object System.Collections.Generic.List[object]
            $SitePhysicalPath = $null
            foreach ($App in $Site.Applications) {
                $VdirList = New-Object System.Collections.Generic.List[object]
                $AppPhysicalPath = $null
                foreach ($Vdir in $App.VirtualDirectories) {
                    $Expanded = [System.Environment]::ExpandEnvironmentVariables([string]$Vdir.PhysicalPath)
                    if ($Vdir.Path -eq '/') { $AppPhysicalPath = $Expanded }
                    $VdirList.Add([pscustomobject]@{
                            PSTypeName   = 'IisConfiguration.VirtualDirectory'
                            Path         = $Vdir.Path
                            PhysicalPath = $Expanded
                            LogonMethod  = Get-SafeValue { $Vdir.LogonMethod.ToString() }
                            UserName     = $Vdir.UserName
                        })
                }
                if ($App.Path -eq '/') { $SitePhysicalPath = $AppPhysicalPath }

                $ConfigPath = $null
                $ConfigFile = [pscustomobject]@{ Exists = $false; Size = 0L; Text = $null; Truncated = $false }
                if ($AppPhysicalPath) {
                    $ConfigPath = Join-Path $AppPhysicalPath 'web.config'
                    if ($IncludeWebConfig) {
                        $ConfigFile = Read-TextFile -Path $ConfigPath -MaxBytes $MaxConfigBytes
                    }
                    elseif (Test-Path -LiteralPath $ConfigPath -PathType Leaf) {
                        $ConfigFile.Exists = $true
                        $ConfigFile.Size = (Get-Item -LiteralPath $ConfigPath -Force).Length
                    }
                }

                $AppList.Add([pscustomobject]@{
                        PSTypeName         = 'IisConfiguration.Application'
                        SiteName           = $SiteName
                        Path               = $App.Path
                        ApplicationPool    = $App.ApplicationPoolName
                        PhysicalPath       = $AppPhysicalPath
                        EnabledProtocols   = $App.EnabledProtocols
                        WebConfigPath      = $ConfigPath
                        WebConfigExists    = [bool]$ConfigFile.Exists
                        WebConfigSizeBytes = [long]$ConfigFile.Size
                        WebConfig          = $ConfigFile.Text
                        WebConfigTruncated = [bool]$ConfigFile.Truncated
                        VirtualDirectories = $VdirList.ToArray()
                    })
            }

            $SiteList.Add([pscustomobject]@{
                    PSTypeName      = 'IisConfiguration.Site'
                    Name            = $SiteName
                    Id              = [long]$Site.Id
                    State           = Get-SafeValue { $Site.State.ToString() } 'Unknown'
                    PhysicalPath    = $SitePhysicalPath
                    ServerAutoStart = [bool]$Site.ServerAutoStart
                    LogDirectory    = Get-SafeValue { [System.Environment]::ExpandEnvironmentVariables($Site.LogFile.Directory) }
                    LogFormat       = Get-SafeValue { $Site.LogFile.LogFormat.ToString() }
                    Bindings        = $BindingList.ToArray()
                    Applications    = $AppList.ToArray()
                })
        }
        catch {
            Write-Warning "Skipped site '$SiteName': $($_.Exception.Message)"
        }
    }

    # -------------------------------------------------- applicationHost.config
    $AppHostPath = Join-Path $env:windir 'system32\inetsrv\config\applicationHost.config'
    $AppHost = [pscustomobject]@{ Text = $null; Truncated = $false }
    if ($IncludeApplicationHost) {
        $AppHost = Read-TextFile -Path $AppHostPath -MaxBytes $MaxConfigBytes
    }

    [pscustomobject]@{
        PSTypeName                     = 'IisConfiguration'
        Date                           = "$(Get-Date)"
        ComputerName                   = $env:COMPUTERNAME
        IisVersion                     = $IisVersion
        OsCaption                      = $OsCaption
        Sites                          = $SiteList.ToArray()
        AppPools                       = $PoolList.ToArray()
        ApplicationHostConfigPath      = $AppHostPath
        ApplicationHostConfig          = $AppHost.Text
        ApplicationHostConfigTruncated = [bool]$AppHost.Truncated
        # Empty here; with -ComputerName, a server that fails gets a row with its error here.
        Message                        = $null
    }
}
finally {
    $ServerManager.Dispose()
}
