#requires -Version 5.1

<#
.SYNOPSIS
Lists the certificates in LocalMachine certificate stores with their key, usage, and CA details.
.DESCRIPTION
Read-only. Returns one object per certificate in the selected LocalMachine stores,
including subject, issuer, validity dates, DaysRemaining, Expired, SANs, EKUs, key
algorithm and size, private key storage, CA flags, and key identifiers. Stores that do
not exist or cannot be opened are skipped with a warning.

SubjectAlternativeNames holds typed entries in the same form on every Windows language,
such as 'DNS:www.example.com', 'IP:10.0.0.1', 'Email:', 'URI:' and 'UPN:'; DnsNames
holds just the DNS names.

KeyStorage (CNG or CSP, judged by the provider name), KeyProvider, KeyContainer and
KeyExportable describe the private key. Reading them opens the key, so they are empty without administrator rights or when
the key is missing, and a smart card key may ask for its PIN; -SkipPrivateKeyInfo leaves
them empty.

IsSelfIssued means Subject equals Issuer. IsSelfSigned additionally requires the
Authority Key Identifier to be absent or to match the Subject Key Identifier; the
signature itself is not verified.
.PARAMETER StoreName
LocalMachine stores to read. Defaults to My, CA, Root, AuthRoot, and WebHosting.
.PARAMETER ValidateChain
Build a chain for every certificate and report ChainValid and ChainStatus. Slower;
without this switch both properties are empty.
.PARAMETER RevocationMode
Revocation checking used with -ValidateChain. Online can be slow or time out on
servers without internet access.
.PARAMETER SkipPrivateKeyInfo
Don't open private keys; KeyStorage, KeyProvider, KeyContainer and KeyExportable stay empty.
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
.\Get-CertificateInventory.ps1 | Where-Object DaysRemaining -lt 30 | Format-Table StoreName, Subject, NotAfter, DaysRemaining
.EXAMPLE
.\Get-CertificateInventory.ps1 -StoreName My, WebHosting -ValidateChain | ConvertTo-Json -Depth 3
.EXAMPLE
.\Get-CertificateInventory.ps1 -ComputerName web01, web02 -UseSSL | Where-Object DaysRemaining -lt 30
#>
[CmdletBinding()]
[OutputType([pscustomobject])]
param(
    [ValidateSet('My', 'Root', 'CA', 'AuthRoot', 'TrustedPeople', 'TrustedPublisher', 'Disallowed', 'WebHosting', 'Remote Desktop')]
    [string[]]$StoreName = @('My', 'CA', 'Root', 'AuthRoot', 'WebHosting'),

    [switch]$ValidateChain,

    [ValidateSet('NoCheck', 'Online', 'Offline')]
    [string]$RevocationMode = 'NoCheck',

    [switch]$SkipPrivateKeyInfo,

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

function Close-CryptoObject {
    # Releases a certificate or chain. Dispose exists from .NET Framework 4.6; Reset before that.
    param($Target)

    if ($null -eq $Target) {
        return
    }
    if ($Target -is [System.IDisposable]) {
        $Target.Dispose()
    }
    else {
        $Target.Reset()
    }
}

function Get-CertificateChainStatus {
    param(
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
        [string]$Mode
    )
    $Chain = $null
    try {
        $Chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
        $Chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]$Mode
        $Chain.ChainPolicy.RevocationFlag = [System.Security.Cryptography.X509Certificates.X509RevocationFlag]::ExcludeRoot
        $Chain.ChainPolicy.VerificationFlags = [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::NoFlag
        $IsValid = $Chain.Build($Certificate)
        $Statuses = @($Chain.ChainStatus | ForEach-Object { $_.Status.ToString() })
        @{ Valid = [bool]$IsValid; Status = ($Statuses -join ', ') }
    }
    catch {
        @{ Valid = $false; Status = $_.Exception.Message }
    }
    finally {
        if ($Chain) {
            foreach ($Element in $Chain.ChainElements) {
                Close-CryptoObject -Target $Element.Certificate
            }
            Close-CryptoObject -Target $Chain
        }
    }
}

function Get-PublicKeySize {
    # PublicKey.Key throws for ECC keys on .NET Framework, so ask for the
    # algorithm-specific key instead.
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)

    $Getters = @(
        { [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Certificate) },
        { [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Certificate) }
    )
    if ('System.Security.Cryptography.X509Certificates.DSACertificateExtensions' -as [type]) {
        $Getters += { [System.Security.Cryptography.X509Certificates.DSACertificateExtensions]::GetDSAPublicKey($Certificate) }
    }

    foreach ($Getter in $Getters) {
        try {
            $Key = & $Getter
            if ($null -ne $Key) {
                $Size = [int]$Key.KeySize
                $Key.Dispose()
                return $Size
            }
        }
        catch {
            Write-VerboseLog "Key size lookup failed for $($Certificate.Thumbprint): $($_.Exception.Message)"
        }
    }

    try {
        return [int]$Certificate.PublicKey.Key.KeySize
    }
    catch {
        Write-VerboseLog "Key size unknown for $($Certificate.Thumbprint): $($_.Exception.Message)"
    }
    $null
}

function Get-PrivateKeyStorage {
    # Where the private key lives and whether it can be exported. Opens the key, which needs
    # administrator rights for machine keys; every field stays $null when it can't be read.
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)

    $Storage = [pscustomobject]@{ Storage = $null; Provider = $null; Container = $null; Exportable = $null }
    $Getters = @(
        { [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate) },
        { [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Certificate) }
    )
    foreach ($Getter in $Getters) {
        $Key = $null
        try {
            $Key = & $Getter
            if ($null -eq $Key) {
                continue
            }
            if ($Key -is [System.Security.Cryptography.RSACryptoServiceProvider]) {
                $Storage.Storage = 'CSP'
                $Storage.Provider = $Key.CspKeyContainerInfo.ProviderName
                $Storage.Container = $Key.CspKeyContainerInfo.UniqueKeyContainerName
                $Storage.Exportable = [bool]$Key.CspKeyContainerInfo.Exportable
            }
            elseif ($Key.PSObject.Properties['Key'] -and $Key.Key -is [System.Security.Cryptography.CngKey]) {
                # Keys of legacy CSPs are also opened through CNG; tell them apart by provider name.
                $Storage.Provider = $Key.Key.Provider.Provider
                $Storage.Storage = 'CSP'
                if ($Storage.Provider -match 'Key Storage Provider$|Platform Crypto Provider$') {
                    $Storage.Storage = 'CNG'
                }
                $Storage.Container = $Key.Key.UniqueName
                $AllowExport = [System.Security.Cryptography.CngExportPolicies]::AllowExport -bor [System.Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
                $Storage.Exportable = [bool]($Key.Key.ExportPolicy -band $AllowExport)
            }
            break
        }
        catch {
            Write-VerboseLog "Private key of $($Certificate.Thumbprint) could not be read: $($_.Exception.Message)"
        }
        finally {
            if ($null -ne $Key) {
                $Key.Dispose()
            }
        }
    }
    $Storage
}

function Read-DerElement {
    # Reads the header of one DER element. The formatted text of an extension depends on the
    # Windows display language, so the SAN and AKI extensions are decoded from their bytes.
    param([byte[]]$Bytes, [int]$Offset)

    if ($Offset + 2 -gt $Bytes.Length) {
        throw 'Truncated DER data.'
    }
    $ContentOffset = $Offset + 2
    $ContentLength = [int]$Bytes[$Offset + 1]
    if ($ContentLength -band 0x80) {
        $LengthBytes = $ContentLength -band 0x7F
        if ($LengthBytes -lt 1 -or $LengthBytes -gt 4 -or $ContentOffset + $LengthBytes -gt $Bytes.Length) {
            throw 'Unsupported DER length.'
        }
        $ContentLength = 0
        for ($Index = 0; $Index -lt $LengthBytes; $Index++) {
            $ContentLength = ($ContentLength * 256) + $Bytes[$ContentOffset + $Index]
        }
        $ContentOffset += $LengthBytes
    }
    if ($ContentLength -lt 0 -or $ContentOffset + $ContentLength -gt $Bytes.Length) {
        throw 'DER element is longer than the data.'
    }
    [pscustomobject]@{
        Tag           = [int]$Bytes[$Offset]
        ContentOffset = $ContentOffset
        ContentLength = $ContentLength
        NextOffset    = $ContentOffset + $ContentLength
    }
}

function Get-DerContent {
    param([byte[]]$Bytes, $Element)

    $Content = New-Object byte[] $Element.ContentLength
    [System.Array]::Copy($Bytes, $Element.ContentOffset, $Content, 0, $Element.ContentLength)
    , $Content
}

function ConvertFrom-SubjectAlternativeName {
    # Decodes the GeneralNames of a subjectAltName extension (RFC 5280) into 'Type:value' strings.
    param([byte[]]$RawData)

    # 1.3.6.1.4.1.311.20.2.3, the user principal name otherName.
    $UpnOid = '2B-06-01-04-01-82-37-14-02-03'
    $Outer = Read-DerElement -Bytes $RawData -Offset 0
    $Offset = $Outer.ContentOffset
    while ($Offset -lt $Outer.NextOffset) {
        $Element = Read-DerElement -Bytes $RawData -Offset $Offset
        $Offset = $Element.NextOffset
        $Content = Get-DerContent -Bytes $RawData -Element $Element
        switch ($Element.Tag -band 0x1F) {
            0 {
                $OidElement = Read-DerElement -Bytes $Content -Offset 0
                $OidText = [System.BitConverter]::ToString((Get-DerContent -Bytes $Content -Element $OidElement))
                if ($OidText -eq $UpnOid -and $OidElement.NextOffset -lt $Content.Length) {
                    $Wrapper = Read-DerElement -Bytes $Content -Offset $OidElement.NextOffset
                    $Text = Read-DerElement -Bytes $Content -Offset $Wrapper.ContentOffset
                    'UPN:' + [System.Text.Encoding]::UTF8.GetString($Content, $Text.ContentOffset, $Text.ContentLength)
                }
                else {
                    'Other:' + $OidText
                }
            }
            1 { 'Email:' + [System.Text.Encoding]::ASCII.GetString($Content) }
            2 { 'DNS:' + [System.Text.Encoding]::ASCII.GetString($Content) }
            4 {
                $NameElement = Read-DerElement -Bytes $Content -Offset 0
                $NameBytes = New-Object byte[] ($NameElement.NextOffset)
                [System.Array]::Copy($Content, 0, $NameBytes, 0, $NameElement.NextOffset)
                'DirName:' + (New-Object System.Security.Cryptography.X509Certificates.X500DistinguishedName -ArgumentList (, $NameBytes)).Name
            }
            6 { 'URI:' + [System.Text.Encoding]::ASCII.GetString($Content) }
            7 {
                if ($Content.Length -eq 4 -or $Content.Length -eq 16) {
                    'IP:' + (New-Object System.Net.IPAddress -ArgumentList (, $Content)).ToString()
                }
                else {
                    'IP:' + [System.BitConverter]::ToString($Content)
                }
            }
            8 { 'RegisteredID:' + [System.BitConverter]::ToString($Content) }
            default { "Other:tag$($Element.Tag -band 0x1F)" }
        }
    }
}

function ConvertFrom-AuthorityKeyIdentifier {
    # Returns the keyIdentifier ([0]) of an authorityKeyIdentifier extension as hex, or $null.
    param([byte[]]$RawData)

    $Outer = Read-DerElement -Bytes $RawData -Offset 0
    $Offset = $Outer.ContentOffset
    while ($Offset -lt $Outer.NextOffset) {
        $Element = Read-DerElement -Bytes $RawData -Offset $Offset
        $Offset = $Element.NextOffset
        if ($Element.Tag -eq 0x80) {
            return ([System.BitConverter]::ToString((Get-DerContent -Bytes $RawData -Element $Element)) -replace '-', '')
        }
    }
    $null
}

$Now = Get-Date
foreach ($CurrentStoreName in $StoreName) {
    $Store = New-Object System.Security.Cryptography.X509Certificates.X509Store($CurrentStoreName, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
    try {
        $Store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]'ReadOnly, OpenExistingOnly')
    }
    catch {
        Write-Warning "Could not open store 'LocalMachine\$CurrentStoreName': $($_.Exception.Message)"
        continue
    }

    try {
        $StoreCount = 0
        foreach ($Cert in $Store.Certificates) {
            $StoreCount++
            try {
                $Sans = New-Object System.Collections.Generic.List[string]
                $Ekus = New-Object System.Collections.Generic.List[string]
                $HasBasicConstraints = $false
                $IsCa = $false
                $PathLength = $null
                $Ski = $null
                $Aki = $null
                $HasKeyUsage = $false
                $CanSignCerts = $false

                foreach ($Extension in $Cert.Extensions) {
                    try {
                        switch ($Extension.Oid.Value) {
                            '2.5.29.17' {
                                foreach ($SanEntry in @(ConvertFrom-SubjectAlternativeName -RawData $Extension.RawData)) {
                                    $Sans.Add($SanEntry)
                                }
                            }
                            '2.5.29.37' {
                                $EkuExtension = $Extension -as [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]
                                if ($EkuExtension) {
                                    foreach ($EkuOid in $EkuExtension.EnhancedKeyUsages) {
                                        if ($EkuOid.FriendlyName) {
                                            $Ekus.Add($EkuOid.FriendlyName)
                                        }
                                        else {
                                            $Ekus.Add($EkuOid.Value)
                                        }
                                    }
                                }
                            }
                            '2.5.29.19' {
                                $BcExtension = $Extension -as [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]
                                if ($BcExtension) {
                                    $HasBasicConstraints = $true
                                    $IsCa = [bool]$BcExtension.CertificateAuthority
                                    if ($BcExtension.HasPathLengthConstraint) {
                                        $PathLength = [int]$BcExtension.PathLengthConstraint
                                    }
                                }
                            }
                            '2.5.29.14' {
                                $SkiExtension = $Extension -as [System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]
                                if ($SkiExtension) {
                                    $Ski = ($SkiExtension.SubjectKeyIdentifier -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
                                }
                            }
                            '2.5.29.15' {
                                $KuExtension = $Extension -as [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]
                                if ($KuExtension) {
                                    $HasKeyUsage = $true
                                    $CanSignCerts = [bool]($KuExtension.KeyUsages -band [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign)
                                }
                            }
                            '2.5.29.35' {
                                $Aki = ConvertFrom-AuthorityKeyIdentifier -RawData $Extension.RawData
                            }
                        }
                    }
                    catch {
                        Write-VerboseLog "Extension $($Extension.Oid.Value) unreadable on $($Cert.Thumbprint): $($_.Exception.Message)"
                    }
                }

                $IsSelfIssued = ($Cert.Subject -eq $Cert.Issuer)
                $ChainValid = $null
                $ChainStatus = $null
                if ($ValidateChain) {
                    $ChainResult = Get-CertificateChainStatus -Certificate $Cert -Mode $RevocationMode
                    $ChainValid = $ChainResult.Valid
                    $ChainStatus = $ChainResult.Status
                }
                $KeyStorage = [pscustomobject]@{ Storage = $null; Provider = $null; Container = $null; Exportable = $null }
                if ($Cert.HasPrivateKey -and -not $SkipPrivateKeyInfo) {
                    $KeyStorage = Get-PrivateKeyStorage -Certificate $Cert
                }

                [pscustomobject]@{
                    Date                    = "$(Get-Date)"
                    ComputerName            = $env:COMPUTERNAME
                    StoreLocation           = 'LocalMachine'
                    StoreName               = $CurrentStoreName
                    Thumbprint              = $Cert.Thumbprint
                    Subject                 = $Cert.Subject
                    Issuer                  = $Cert.Issuer
                    FriendlyName            = $Cert.FriendlyName
                    SerialNumber            = $Cert.SerialNumber
                    NotBefore               = $Cert.NotBefore
                    NotAfter                = $Cert.NotAfter
                    ValidityDays            = [int][math]::Round(($Cert.NotAfter - $Cert.NotBefore).TotalDays)
                    DaysRemaining           = [int][math]::Floor(($Cert.NotAfter - $Now).TotalDays)
                    Expired                 = ($Now -gt $Cert.NotAfter)
                    NotYetValid             = ($Now -lt $Cert.NotBefore)
                    HasPrivateKey           = [bool]$Cert.HasPrivateKey
                    KeyStorage              = $KeyStorage.Storage
                    KeyProvider             = $KeyStorage.Provider
                    KeyContainer            = $KeyStorage.Container
                    KeyExportable           = $KeyStorage.Exportable
                    SignatureAlgorithm      = $Cert.SignatureAlgorithm.FriendlyName
                    KeyAlgorithm            = $Cert.PublicKey.Oid.FriendlyName
                    KeySize                 = Get-PublicKeySize -Certificate $Cert
                    IsSelfIssued            = $IsSelfIssued
                    IsSelfSigned            = $IsSelfIssued -and ((-not $Aki) -or ($Aki -eq $Ski))
                    HasBasicConstraints     = $HasBasicConstraints
                    IsCertificateAuthority  = $IsCa
                    PathLength              = $PathLength
                    HasKeyUsage             = $HasKeyUsage
                    CanSignCertificates     = $CanSignCerts
                    SubjectKeyIdentifier    = $Ski
                    AuthorityKeyIdentifier  = $Aki
                    ChainValid              = $ChainValid
                    ChainStatus             = $ChainStatus
                    SubjectAlternativeNames = $Sans.ToArray()
                    DnsNames                = [string[]]@($Sans | Where-Object { $_ -like 'DNS:*' } | ForEach-Object { $_.Substring(4) })
                    EnhancedKeyUsages       = $Ekus.ToArray()
                    # Empty here; with -ComputerName, a server that fails gets a row with its error here.
                    Message                 = $null
                }
            }
            catch {
                Write-Warning "Could not read certificate $($Cert.Thumbprint) in '$CurrentStoreName': $($_.Exception.Message)"
            }
            finally {
                Close-CryptoObject -Target $Cert
            }
        }
        Write-VerboseLog "Read $StoreCount certificate(s) from LocalMachine\$CurrentStoreName."
    }
    finally {
        $Store.Close()
    }
}
