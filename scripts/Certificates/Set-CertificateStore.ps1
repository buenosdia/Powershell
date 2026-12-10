#requires -Version 5.1

<#
.SYNOPSIS
Imports, removes, or moves a certificate in a LocalMachine certificate store.
.DESCRIPTION
Performs one action per run against the LocalMachine certificate stores:
  -Import  adds a .pfx/.p12 (with private key) or .cer/.crt file to a store.
  -Remove  deletes a certificate from a store by thumbprint.
  -Move    copies a certificate to another store, checks that it arrived with its
           private key link, then removes it from the original store.
Returns one object per certificate handled: Date, ComputerName, Action, Thumbprint,
Subject, Store, Changed and Message. Re-running with the same input returns
Changed = False. With -WhatIf, or when the prompt is declined, the object is still
returned with Changed = False and a Message that says what would have been done.

Gotchas:
  - Run as administrator (-WhatIf works without).
  - Imported private keys are NOT exportable unless -Exportable is given.
  - Only certificate files (DER or Base64), PFX/PKCS#12 files and serialized
    certificates are accepted; .p7b files and signed programs are refused.
  - A PFX often also holds the issuing (intermediate) and root certificates. They are
    not imported; a warning lists them. -IncludeChain imports the intermediates into
    the CA store. Root certificates are never imported from a PFX.
  - A PFX with more than one private key is refused.
  - Store names are validated and the store must already exist.
  - -Remove also deletes the certificate's private key file, unless another certificate
    in a LocalMachine store still uses that key (then the key is kept, and the message
    says which certificate uses it) or -KeepPrivateKey is given. -Move keeps the key,
    linked to the moved certificate. A warning is given when the certificate is used by
    an HTTPS binding (HTTP.sys, IIS), the Remote Desktop listener or a WinRM listener.
  - -WhatIf only reads the file and the stores; no key or store is written.
.PARAMETER Import
Import the certificate file given in -Path into -StoreName.
.PARAMETER Remove
Remove the certificate with -Thumbprint from -StoreName.
.PARAMETER Move
Move the certificate with -Thumbprint from -FromStore to -ToStore.
.PARAMETER Path
Certificate file to import: .pfx/.p12 (PKCS#12) or .cer/.crt (DER or Base64).
With -ComputerName, a path on each server; a share works only if the server's computer account can read it.
.PARAMETER Password
Password of the PFX file as a SecureString, e.g. from Read-Host -AsSecureString.
Omit for files without a password.
.PARAMETER Exportable
Mark the imported private key as exportable. By default it is not exportable.
.PARAMETER IncludeChain
With -Import of a PFX: also import the intermediate CA certificates in the file into
the CA store (public certificates only), each with its own confirmation.
.PARAMETER StoreName
LocalMachine store to import into or remove from.
.PARAMETER Thumbprint
SHA-1 thumbprint (40 hex characters). Spaces, colons and invisible characters copied
from the certificate dialog are ignored.
.PARAMETER KeepPrivateKey
With -Remove: keep the certificate's private key file on disk.
.PARAMETER FromStore
LocalMachine store that holds the certificate to move.
.PARAMETER ToStore
LocalMachine store to move the certificate to.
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
$Pfx = Read-Host -AsSecureString -Prompt 'PFX password'
.\Set-CertificateStore.ps1 -Import -Path C:\Temp\www.example.com.pfx -Password $Pfx -StoreName WebHosting -IncludeChain -WhatIf
.EXAMPLE
.\Set-CertificateStore.ps1 -Import -Path C:\Temp\ContosoRootCA.cer -StoreName Root -WhatIf
.EXAMPLE
.\Set-CertificateStore.ps1 -Remove -Thumbprint 'A1B2C3D4E5F60718293A4B5C6D7E8F9012345678' -StoreName My -WhatIf
.EXAMPLE
.\Set-CertificateStore.ps1 -Move -Thumbprint 'A1B2C3D4E5F60718293A4B5C6D7E8F9012345678' -FromStore CA -ToStore Root -WhatIf
.EXAMPLE
.\Set-CertificateStore.ps1 -Remove -StoreName My -Thumbprint 0123456789ABCDEF0123456789ABCDEF01234567 -ComputerName web01, web02 -UseSSL -WhatIf
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'Import')]
[OutputType([pscustomobject])]
param(
    [Parameter(Mandatory, ParameterSetName = 'Import')]
    [switch]$Import,

    [Parameter(Mandatory, ParameterSetName = 'Remove')]
    [switch]$Remove,

    [Parameter(Mandatory, ParameterSetName = 'Move')]
    [switch]$Move,

    [Parameter(Mandatory, ParameterSetName = 'Import')]
    [ValidateNotNullOrEmpty()]
    [string]$Path,

    [Parameter(ParameterSetName = 'Import')]
    [System.Security.SecureString]$Password,

    [Parameter(ParameterSetName = 'Import')]
    [switch]$Exportable,

    [Parameter(ParameterSetName = 'Import')]
    [switch]$IncludeChain,

    [Parameter(Mandatory, ParameterSetName = 'Import')]
    [Parameter(Mandatory, ParameterSetName = 'Remove')]
    [ValidateSet('My', 'Root', 'CA', 'AuthRoot', 'TrustedPeople', 'TrustedPublisher', 'Disallowed', 'WebHosting', 'Remote Desktop')]
    [string]$StoreName,

    [Parameter(Mandatory, ParameterSetName = 'Remove')]
    [Parameter(Mandatory, ParameterSetName = 'Move')]
    [ValidateNotNullOrEmpty()]
    [string]$Thumbprint,

    [Parameter(ParameterSetName = 'Remove')]
    [switch]$KeepPrivateKey,

    [Parameter(Mandatory, ParameterSetName = 'Move')]
    [ValidateSet('My', 'Root', 'CA', 'AuthRoot', 'TrustedPeople', 'TrustedPublisher', 'Disallowed', 'WebHosting', 'Remote Desktop')]
    [string]$FromStore,

    [Parameter(Mandatory, ParameterSetName = 'Move')]
    [ValidateSet('My', 'Root', 'CA', 'AuthRoot', 'TrustedPeople', 'TrustedPublisher', 'Disallowed', 'WebHosting', 'Remote Desktop')]
    [string]$ToStore,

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
    $Principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script as administrator: it changes the LocalMachine certificate stores and machine keys. Nothing was changed.'
    }
}

$KeyFlags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]
$ContentTypes = [System.Security.Cryptography.X509Certificates.X509ContentType]

function Close-Certificate {
    # Releases the native certificate handle. Dispose exists from .NET Framework 4.6; Reset before that.
    param($Certificate)

    if ($null -eq $Certificate) {
        return
    }
    if ($Certificate -is [System.IDisposable]) {
        $Certificate.Dispose()
    }
    else {
        $Certificate.Reset()
    }
}

function Open-CertificateStore {
    # Opens an existing LocalMachine store. OpenExistingOnly stops a mistyped or
    # missing store from being created silently.
    param(
        [string]$Name,
        [switch]$ReadWrite
    )
    $OpenFlags = [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly
    if ($ReadWrite) {
        $OpenFlags = $OpenFlags -bor [System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite
    }
    else {
        $OpenFlags = $OpenFlags -bor [System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly
    }
    $Store = New-Object System.Security.Cryptography.X509Certificates.X509Store($Name, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
    try {
        $Store.Open($OpenFlags)
    }
    catch {
        throw "Certificate store 'LocalMachine\$Name' could not be opened (it may not exist on this computer): $($_.Exception.Message)"
    }
    $Store
}

function Import-CertificateFile {
    # Constructs the certificate object. With PersistKeySet|MachineKeySet this
    # writes the private key to disk, so it is only called that way after ShouldProcess.
    param(
        [string]$FilePath,
        [System.Security.SecureString]$FilePassword,
        [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]$Flags
    )
    New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $FilePath, $FilePassword, $Flags
}

function Get-PrivateKeyObject {
    # The RSA and ECDSA private key objects of a certificate (normally one).
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)

    try {
        [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
    }
    catch {
        Write-VerboseLog "No RSA private key: $($_.Exception.Message)"
    }
    try {
        [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Certificate)
    }
    catch {
        Write-VerboseLog "No ECDsa private key: $($_.Exception.Message)"
    }
}

function Clear-PersistedPrivateKey {
    # Deletes the private key file that was persisted for a certificate whose store add
    # failed, so no orphaned key is left behind. Names the key container if it can't.
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)

    $Keys = @(Get-PrivateKeyObject -Certificate $Certificate | Where-Object { $null -ne $_ })
    if ($Keys.Count -eq 0) {
        Write-Warning "The private key of $($Certificate.Thumbprint) could not be opened to delete it after the failed import. Look for it with: certutil -key"
        return
    }
    foreach ($Key in $Keys) {
        $ContainerText = 'unknown container'
        try {
            if ($Key -is [System.Security.Cryptography.RSACryptoServiceProvider]) {
                $ContainerText = "container '$($Key.CspKeyContainerInfo.UniqueKeyContainerName)', provider '$($Key.CspKeyContainerInfo.ProviderName)'"
                $Key.PersistKeyInCsp = $false
                $Key.Clear()
            }
            elseif ($Key.PSObject.Properties['Key'] -and $Key.Key -is [System.Security.Cryptography.CngKey]) {
                $ContainerText = "container '$($Key.Key.UniqueName)', provider '$($Key.Key.Provider.Provider)'"
                $Key.Key.Delete()
            }
            else {
                Write-Warning "Could not delete the persisted private key of type $($Key.GetType().FullName) after the failed import; remove it manually (certutil -key lists the machine keys)."
            }
            Write-VerboseLog "Deleted the persisted private key ($ContainerText)."
        }
        catch {
            Write-Warning "Could not delete the persisted private key after the failed import ($ContainerText): $($_.Exception.Message) Remove it manually, for example: certutil -delkey <container>"
        }
    }
}

function Get-PrivateKeyName {
    # The unique key container name of a private key object, or $null.
    param($Key)
    if ($Key -is [System.Security.Cryptography.RSACryptoServiceProvider]) {
        return $Key.CspKeyContainerInfo.UniqueKeyContainerName
    }
    if ($Key.PSObject.Properties['Key'] -and $Key.Key -is [System.Security.Cryptography.CngKey]) {
        return $Key.Key.UniqueName
    }
    $null
}

function Find-PrivateKeyUser {
    # The certificates in the LocalMachine stores whose private key is the named key container.
    param([string]$KeyName)

    foreach ($ScanStoreName in 'My', 'Root', 'CA', 'AuthRoot', 'TrustedPeople', 'TrustedPublisher', 'Disallowed', 'WebHosting', 'Remote Desktop') {
        try {
            $ScanStore = Open-CertificateStore -Name $ScanStoreName
        }
        catch {
            continue
        }
        try {
            foreach ($Candidate in $ScanStore.Certificates) {
                try {
                    if ($Candidate.HasPrivateKey) {
                        foreach ($CandidateKey in @(Get-PrivateKeyObject -Certificate $Candidate | Where-Object { $null -ne $_ })) {
                            if ((Get-PrivateKeyName -Key $CandidateKey) -eq $KeyName) {
                                "$ScanStoreName\$($Candidate.Thumbprint)"
                            }
                            $CandidateKey.Dispose()
                        }
                    }
                }
                finally {
                    Close-Certificate -Certificate $Candidate
                }
            }
        }
        finally {
            $ScanStore.Close()
        }
    }
}

function Find-CertificateInStore {
    # Returns the certificate with this thumbprint, or $null. The caller disposes it.
    param(
        $Store,
        [string]$Thumb
    )
    $Match = $null
    foreach ($Candidate in $Store.Certificates) {
        if ($null -eq $Match -and $Candidate.Thumbprint -eq $Thumb) {
            $Match = $Candidate
        }
        else {
            Close-Certificate -Certificate $Candidate
        }
    }
    $Match
}

function Get-StoreCertificateState {
    # Whether a store holds the thumbprint, and whether that copy is linked to a private key.
    param([string]$Name, [string]$Thumb)

    $Store = Open-CertificateStore -Name $Name
    try {
        $Copy = Find-CertificateInStore -Store $Store -Thumb $Thumb
        $State = [pscustomobject]@{ Present = ($null -ne $Copy); HasPrivateKey = $false; Subject = $null }
        if ($null -ne $Copy) {
            $State.HasPrivateKey = [bool]$Copy.HasPrivateKey
            $State.Subject = $Copy.Subject
            Close-Certificate -Certificate $Copy
        }
        $State
    }
    finally {
        $Store.Close()
    }
}

function ConvertTo-Thumbprint {
    # Removes spaces, colons, dashes and invisible formatting characters (the certificate dialog
    # adds a left-to-right mark), then insists on 40 hex characters.
    param([string]$Text)

    $Clean = ($Text -replace '[\s:\-\p{Cf}]', '').ToUpperInvariant()
    if ($Clean -notmatch '^[0-9A-F]{40}$') {
        throw "-Thumbprint must be a SHA-1 thumbprint: 40 hexadecimal characters (0-9, A-F). After removing spaces, colons and invisible characters the value is '$Clean' ($($Clean.Length) characters)."
    }
    $Clean
}

function Get-CertificateUsage {
    # Where Windows is configured to use this certificate: HTTP.sys bindings (IIS, WinRM HTTPS and
    # others), the Remote Desktop listener and WinRM listeners. Read-only, from the registry.
    param([string]$Thumb)

    # This function only reads. Without this, -WhatIf makes Windows PowerShell 5.1 print a
    # "What if: Set Alias" line for every alias of the CIM module it loads below.
    $WhatIfPreference = $false
    $BaseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        foreach ($BindingKind in @('SslBindingInfo', 'SslSniBindingInfo')) {
            $ParentPath = "SYSTEM\CurrentControlSet\Services\HTTP\Parameters\$BindingKind"
            $Parent = $BaseKey.OpenSubKey($ParentPath, $false)
            if ($null -eq $Parent) {
                continue
            }
            try {
                foreach ($BindingName in $Parent.GetSubKeyNames()) {
                    $Binding = $Parent.OpenSubKey($BindingName, $false)
                    if ($null -eq $Binding) {
                        continue
                    }
                    try {
                        $HashBytes = $Binding.GetValue('SslCertHash', $null)
                        if ($HashBytes -is [byte[]] -and ([System.BitConverter]::ToString($HashBytes) -replace '-', '') -eq $Thumb) {
                            "HTTPS binding $BindingName (HTTP.sys, store $($Binding.GetValue('SslCertStoreName', 'MY')))"
                        }
                    }
                    finally {
                        $Binding.Dispose()
                    }
                }
            }
            finally {
                $Parent.Dispose()
            }
        }

        # A configured Remote Desktop certificate is in the registry. Without one, Remote Desktop
        # uses a certificate it creates itself, which only the TerminalServices WMI class reports.
        $RdpThumbprint = $null
        $RdpKey = $BaseKey.OpenSubKey('SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp', $false)
        if ($null -ne $RdpKey) {
            try {
                $HashBytes = $RdpKey.GetValue('SSLCertificateSHA1Hash', $null)
                if ($HashBytes -is [byte[]]) {
                    $RdpThumbprint = [System.BitConverter]::ToString($HashBytes) -replace '-', ''
                }
            }
            finally {
                $RdpKey.Dispose()
            }
        }
        if (-not $RdpThumbprint) {
            try {
                $RdpSetting = Get-CimInstance -Namespace 'root\cimv2\TerminalServices' -ClassName 'Win32_TSGeneralSetting' -Filter "TerminalName='RDP-Tcp'" -ErrorAction Stop
                $RdpThumbprint = [string]($RdpSetting | Select-Object -First 1).SSLCertificateSHA1Hash
            }
            catch {
                Write-VerboseLog "The Remote Desktop certificate could not be read from WMI: $($_.Exception.Message)"
            }
        }
        if ($RdpThumbprint -and $RdpThumbprint -eq $Thumb) {
            'Remote Desktop listener (RDP-Tcp)'
        }

        $WinRmParent = $BaseKey.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener', $false)
        if ($null -ne $WinRmParent) {
            try {
                foreach ($ListenerName in $WinRmParent.GetSubKeyNames()) {
                    $Listener = $WinRmParent.OpenSubKey($ListenerName, $false)
                    if ($null -eq $Listener) {
                        continue
                    }
                    try {
                        foreach ($ValueName in $Listener.GetValueNames()) {
                            $ValueText = $Listener.GetValue($ValueName, $null)
                            if ($ValueText -is [string] -and ($ValueText -replace '[^0-9A-Fa-f]', '') -eq $Thumb) {
                                "WinRM listener $ListenerName"
                            }
                        }
                    }
                    finally {
                        $Listener.Dispose()
                    }
                }
            }
            finally {
                $WinRmParent.Dispose()
            }
        }
    }
    catch {
        Write-Warning "Could not check whether the certificate is in use: $($_.Exception.Message)"
    }
    finally {
        $BaseKey.Dispose()
    }
}

function Format-UsageList {
    # At most five entries, so a certificate on many bindings doesn't flood the warning.
    param([string[]]$Usage)

    $Text = @($Usage | Select-Object -First 5) -join '; '
    if ($Usage.Count -gt 5) {
        $Text += "; and $($Usage.Count - 5) more"
    }
    $Text
}

function Get-ActionResult {
    param(
        [string]$Action,
        [string]$Thumb,
        [string]$Subject,
        [string]$Store,
        [bool]$Changed,
        [string]$Message
    )
    [pscustomobject]@{
        Date         = "$(Get-Date)"
        ComputerName = $env:COMPUTERNAME
        Action       = $Action
        Thumbprint   = $Thumb
        Subject      = $Subject
        Store        = $Store
        Changed      = $Changed
        Message      = $Message
    }
}

function Get-SkippedMessage {
    # Message for an item that ShouldProcess did not approve.
    param([string]$WouldText)

    if ($WhatIfPreference) {
        return "WhatIf: would $WouldText"
    }
    'Skipped: not confirmed.'
}

$NormalizedThumbprint = $null
if ($PSBoundParameters.ContainsKey('Thumbprint')) {
    $NormalizedThumbprint = ConvertTo-Thumbprint -Text $Thumbprint
}

switch ($PSCmdlet.ParameterSetName) {
    'Import' {
        $FileItem = Get-Item -LiteralPath $Path
        if ($FileItem.PSProvider.Name -ne 'FileSystem' -or $FileItem.PSIsContainer) {
            throw "'$Path' is not a file."
        }
        $FilePath = $FileItem.FullName

        # Only single certificates and PFX files. A .p7b or a signed program would otherwise
        # be read as "some certificate in it", which is never what was meant.
        try {
            $ContentType = [System.Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($FilePath)
        }
        catch {
            throw "'$FilePath' is not a certificate or PFX file: $($_.Exception.GetBaseException().Message.Trim())"
        }
        if (@($ContentTypes::Cert, $ContentTypes::Pfx, $ContentTypes::SerializedCert) -notcontains $ContentType) {
            throw "'$FilePath' is a $ContentType file. Only certificate files (.cer/.crt), PFX files (.pfx/.p12) and serialized certificates can be imported."
        }
        $IsPfx = ($ContentType -eq $ContentTypes::Pfx)
        if ($IncludeChain -and -not $IsPfx) {
            Write-Warning '-IncludeChain only applies to PFX files; this file holds one certificate.'
        }

        $SecurePassword = $Password
        $OwnsPassword = $false
        if ($null -eq $SecurePassword) {
            $SecurePassword = New-Object System.Security.SecureString
            $OwnsPassword = $true
        }
        try {
            # Read metadata without persisting any private key (EphemeralKeySet keeps
            # the key in memory only; available on .NET Framework 4.7.2 and later).
            $ProbeFlags = $KeyFlags::DefaultKeySet
            if ([System.Enum]::IsDefined($KeyFlags, 'EphemeralKeySet')) {
                $ProbeFlags = [System.Enum]::Parse($KeyFlags, 'EphemeralKeySet')
            }
            try {
                $Probe = Import-CertificateFile -FilePath $FilePath -FilePassword $SecurePassword -Flags $ProbeFlags
            }
            catch {
                throw "Could not read '$FilePath' (wrong or missing -Password, or a damaged file): $($_.Exception.GetBaseException().Message)"
            }
            try {
                $CertThumbprint = $Probe.Thumbprint
                $CertSubject = $Probe.Subject
                $FileHasKey = [bool]$Probe.HasPrivateKey
            }
            finally {
                # Without EphemeralKeySet, this deletes the temporary key container.
                Close-Certificate -Certificate $Probe
            }

            # The other certificates in a PFX: usually the issuing chain.
            $ChainCertificates = New-Object System.Collections.Generic.List[object]
            if ($IsPfx) {
                $Collection = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
                # The collection import has no SecureString overload, so the password is
                # plain text in memory for the length of this call. It is never written out.
                $PlainPassword = (New-Object System.Net.NetworkCredential -ArgumentList '', $SecurePassword).Password
                try {
                    $Collection.Import($FilePath, $PlainPassword, $ProbeFlags)
                }
                finally {
                    $PlainPassword = $null
                }
                foreach ($Extra in $Collection) {
                    try {
                        if ($Extra.Thumbprint -eq $CertThumbprint) {
                            continue
                        }
                        $IsCa = $false
                        foreach ($Extension in $Extra.Extensions) {
                            $BasicConstraints = $Extension -as [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]
                            if ($BasicConstraints) {
                                $IsCa = [bool]$BasicConstraints.CertificateAuthority
                            }
                        }
                        $ChainCertificates.Add([pscustomobject]@{
                                Thumbprint    = $Extra.Thumbprint
                                Subject       = $Extra.Subject
                                IsRoot        = ($Extra.Subject -eq $Extra.Issuer)
                                IsCa          = $IsCa
                                HasPrivateKey = [bool]$Extra.HasPrivateKey
                                RawData       = $Extra.RawData
                            })
                    }
                    finally {
                        Close-Certificate -Certificate $Extra
                    }
                }
            }
            $ExtraKeys = @($ChainCertificates | Where-Object { $_.HasPrivateKey })
            if ($ExtraKeys.Count -gt 0) {
                throw "The PFX holds more than one private key ($CertThumbprint and $(@($ExtraKeys | ForEach-Object { $_.Thumbprint }) -join ', ')). Importing it would leave keys on disk that no certificate in the store uses. Export one certificate per PFX and import them separately."
            }
            $RootCertificates = @($ChainCertificates | Where-Object { $_.IsRoot })
            $Intermediates = @($ChainCertificates | Where-Object { -not $_.IsRoot -and $_.IsCa })
            $OtherCertificates = @($ChainCertificates | Where-Object { -not $_.IsRoot -and -not $_.IsCa })
            if ($RootCertificates.Count -gt 0) {
                Write-Warning "The PFX also holds $($RootCertificates.Count) root certificate(s), which are never imported from a PFX: $(@($RootCertificates | ForEach-Object { "$($_.Subject) [$($_.Thumbprint)]" }) -join '; '). If this computer must trust one, check it and import its .cer file into Root yourself."
            }
            if ($OtherCertificates.Count -gt 0) {
                Write-Warning "The PFX also holds $($OtherCertificates.Count) certificate(s) that are not CA certificates and were not imported: $(@($OtherCertificates | ForEach-Object { "$($_.Subject) [$($_.Thumbprint)]" }) -join '; ')."
            }
            if ($Intermediates.Count -gt 0 -and -not $IncludeChain) {
                Write-Warning "The PFX also holds $($Intermediates.Count) intermediate CA certificate(s) that were not imported: $(@($Intermediates | ForEach-Object { "$($_.Subject) [$($_.Thumbprint)]" }) -join '; '). Clients may not trust the certificate unless they are in the CA store; use -IncludeChain to import them."
            }

            if ($FileHasKey -and @('My', 'WebHosting', 'Remote Desktop') -notcontains $StoreName) {
                Write-Warning "This file holds a private key, and the $StoreName store normally holds public certificates only. The key will be stored on this computer; import the .cer file instead unless that is intended."
            }
            $Existing = Get-StoreCertificateState -Name $StoreName -Thumb $CertThumbprint
            $Description = 'Import certificate'
            $WouldText = "import the certificate into $StoreName."
            if ($Existing.Present) {
                $Description = 'Add private key to existing certificate'
                $WouldText = "add the private key to the certificate that is already in $StoreName."
            }

            if ($Existing.Present -and ($Existing.HasPrivateKey -or -not $FileHasKey)) {
                Get-ActionResult -Action 'Import' -Thumb $CertThumbprint -Subject $CertSubject -Store $StoreName -Changed $false -Message 'Already present; nothing to do.'
            }
            elseif (-not $PSCmdlet.ShouldProcess("LocalMachine\$StoreName\$CertThumbprint ($CertSubject)", $Description)) {
                Get-ActionResult -Action 'Import' -Thumb $CertThumbprint -Subject $CertSubject -Store $StoreName -Changed $false -Message (Get-SkippedMessage -WouldText $WouldText)
            }
            else {
                Assert-Administrator
                $ImportFlags = $KeyFlags::DefaultKeySet
                if ($FileHasKey) {
                    $ImportFlags = $KeyFlags::MachineKeySet -bor $KeyFlags::PersistKeySet
                    if ($Exportable) {
                        $ImportFlags = $ImportFlags -bor $KeyFlags::Exportable
                    }
                }

                $Certificate = Import-CertificateFile -FilePath $FilePath -FilePassword $SecurePassword -Flags $ImportFlags
                try {
                    try {
                        $Store = Open-CertificateStore -Name $StoreName -ReadWrite
                        try {
                            $Store.Add($Certificate)
                        }
                        finally {
                            $Store.Close()
                        }
                        if ($FileHasKey -and -not (Get-StoreCertificateState -Name $StoreName -Thumb $CertThumbprint).HasPrivateKey) {
                            throw "The certificate was added to $StoreName but is not linked to its private key."
                        }
                    }
                    catch {
                        $AddError = $_
                        if ($FileHasKey) {
                            Clear-PersistedPrivateKey -Certificate $Certificate
                        }
                        throw $AddError
                    }
                }
                finally {
                    Close-Certificate -Certificate $Certificate
                }

                $Message = 'Imported.'
                if ($Existing.Present) {
                    $Message = 'Private key added to existing certificate.'
                }
                if ($FileHasKey) {
                    if ($Exportable) {
                        $Message += ' Private key is exportable.'
                    }
                    else {
                        $Message += ' Private key is not exportable.'
                    }
                }
                Write-VerboseLog "Import of $CertThumbprint into $StoreName : $Message"
                Get-ActionResult -Action 'Import' -Thumb $CertThumbprint -Subject $CertSubject -Store $StoreName -Changed $true -Message $Message
            }

            if ($IncludeChain) {
                foreach ($Intermediate in $Intermediates) {
                    if ((Get-StoreCertificateState -Name 'CA' -Thumb $Intermediate.Thumbprint).Present) {
                        Get-ActionResult -Action 'ImportChain' -Thumb $Intermediate.Thumbprint -Subject $Intermediate.Subject -Store 'CA' -Changed $false -Message 'Already present; nothing to do.'
                        continue
                    }
                    if (-not $PSCmdlet.ShouldProcess("LocalMachine\CA\$($Intermediate.Thumbprint) ($($Intermediate.Subject))", 'Import intermediate CA certificate from the PFX')) {
                        Get-ActionResult -Action 'ImportChain' -Thumb $Intermediate.Thumbprint -Subject $Intermediate.Subject -Store 'CA' -Changed $false -Message (Get-SkippedMessage -WouldText 'import this intermediate CA certificate from the PFX into CA.')
                        continue
                    }
                    Assert-Administrator
                    # From the raw bytes, so only the public certificate is added.
                    $PublicCertificate = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, [byte[]]$Intermediate.RawData)
                    try {
                        $Store = Open-CertificateStore -Name 'CA' -ReadWrite
                        try {
                            $Store.Add($PublicCertificate)
                        }
                        finally {
                            $Store.Close()
                        }
                    }
                    finally {
                        Close-Certificate -Certificate $PublicCertificate
                    }
                    Get-ActionResult -Action 'ImportChain' -Thumb $Intermediate.Thumbprint -Subject $Intermediate.Subject -Store 'CA' -Changed $true -Message 'Imported intermediate CA certificate from the PFX.'
                }
            }
        }
        finally {
            if ($OwnsPassword) {
                $SecurePassword.Dispose()
            }
        }
    }

    'Remove' {
        $Existing = Get-StoreCertificateState -Name $StoreName -Thumb $NormalizedThumbprint
        if (-not $Existing.Present) {
            Get-ActionResult -Action 'Remove' -Thumb $NormalizedThumbprint -Subject $null -Store $StoreName -Changed $false -Message 'Not present; nothing to do.'
            return
        }

        $CertSubject = $Existing.Subject
        $Usage = @(Get-CertificateUsage -Thumb $NormalizedThumbprint)
        if ($Usage.Count -gt 0) {
            Write-Warning "Certificate $NormalizedThumbprint ($CertSubject) is in use by: $(Format-UsageList -Usage $Usage). Removing it breaks those endpoints; if you are connected through one of them you will lose the connection."
        }
        if (-not $PSCmdlet.ShouldProcess("LocalMachine\$StoreName\$NormalizedThumbprint ($CertSubject)", 'Remove certificate')) {
            $WouldText = "remove the certificate from $StoreName."
            if ($Existing.HasPrivateKey -and -not $KeepPrivateKey) {
                $WouldText = "remove the certificate from $StoreName and delete its private key unless another certificate uses it."
            }
            Get-ActionResult -Action 'Remove' -Thumb $NormalizedThumbprint -Subject $CertSubject -Store $StoreName -Changed $false -Message (Get-SkippedMessage -WouldText $WouldText)
            return
        }

        Assert-Administrator
        # The key objects are opened before the certificate leaves the store, so the key can
        # still be found and deleted afterwards.
        $KeyObjects = @()
        $Store = Open-CertificateStore -Name $StoreName -ReadWrite
        try {
            $Found = Find-CertificateInStore -Store $Store -Thumb $NormalizedThumbprint
            if ($null -ne $Found) {
                try {
                    if ($Existing.HasPrivateKey -and -not $KeepPrivateKey) {
                        $KeyObjects = @(Get-PrivateKeyObject -Certificate $Found | Where-Object { $null -ne $_ })
                    }
                    $Store.Remove($Found)
                }
                finally {
                    Close-Certificate -Certificate $Found
                }
            }
        }
        finally {
            $Store.Close()
        }

        $Message = 'Removed.'
        if ($Existing.HasPrivateKey -and $KeepPrivateKey) {
            $Message += ' The private key file was kept (-KeepPrivateKey).'
        }
        elseif ($Existing.HasPrivateKey -and $KeyObjects.Count -eq 0) {
            $Message += ' The private key could not be opened, so its file was not deleted.'
            Write-Warning "The private key of $NormalizedThumbprint could not be opened, so its file was not deleted. Look for it with: certutil -key"
        }
        foreach ($Key in $KeyObjects) {
            $KeyName = Get-PrivateKeyName -Key $Key
            if (-not $KeyName) {
                $Message += " The private key ($($Key.GetType().Name)) was not deleted: its container name is unknown."
                $Key.Dispose()
                continue
            }
            $KeyUsers = @(Find-PrivateKeyUser -KeyName $KeyName)
            if ($KeyUsers.Count -gt 0) {
                $Message += " The private key was kept: $($KeyUsers -join ', ') still use(s) it."
                $Key.Dispose()
                continue
            }
            try {
                if ($Key -is [System.Security.Cryptography.RSACryptoServiceProvider]) {
                    $Key.PersistKeyInCsp = $false
                    $Key.Clear()
                }
                else {
                    $Key.Key.Delete()
                }
                $Message += ' Its private key was deleted.'
                Write-VerboseLog "Deleted the private key container $KeyName."
            }
            catch {
                $Message += " The private key ($KeyName) could not be deleted: $($_.Exception.Message)"
                Write-Warning "The private key $KeyName of $NormalizedThumbprint could not be deleted: $($_.Exception.Message) Remove it with: certutil -delkey $KeyName"
            }
        }
        Write-VerboseLog "Removed $NormalizedThumbprint from $StoreName."
        Get-ActionResult -Action 'Remove' -Thumb $NormalizedThumbprint -Subject $CertSubject -Store $StoreName -Changed $true -Message $Message
    }

    'Move' {
        if ($FromStore -eq $ToStore) {
            throw '-FromStore and -ToStore must be different stores.'
        }
        $StoreLabel = "$FromStore -> $ToStore"

        $SourceState = Get-StoreCertificateState -Name $FromStore -Thumb $NormalizedThumbprint
        if (-not $SourceState.Present) {
            Get-ActionResult -Action 'Move' -Thumb $NormalizedThumbprint -Subject $null -Store $StoreLabel -Changed $false -Message "Not present in $FromStore; nothing to do."
            return
        }

        $CertSubject = $SourceState.Subject
        $DestinationState = Get-StoreCertificateState -Name $ToStore -Thumb $NormalizedThumbprint
        # A copy without the private key link must not be allowed to replace the one that has it.
        $NeedsAdd = (-not $DestinationState.Present) -or ($SourceState.HasPrivateKey -and -not $DestinationState.HasPrivateKey)

        $Usage = @(Get-CertificateUsage -Thumb $NormalizedThumbprint)
        if ($Usage.Count -gt 0) {
            Write-Warning "Certificate $NormalizedThumbprint ($CertSubject) is in use by: $(Format-UsageList -Usage $Usage). HTTPS bindings name the store, so moving the certificate out of $FromStore can break those endpoints."
        }
        if (-not $PSCmdlet.ShouldProcess("LocalMachine\$FromStore\$NormalizedThumbprint ($CertSubject)", "Move certificate to $ToStore")) {
            Get-ActionResult -Action 'Move' -Thumb $NormalizedThumbprint -Subject $CertSubject -Store $StoreLabel -Changed $false -Message (Get-SkippedMessage -WouldText "move the certificate from $FromStore to $ToStore.")
            return
        }

        Assert-Administrator
        $Source = Open-CertificateStore -Name $FromStore -ReadWrite
        try {
            $Found = Find-CertificateInStore -Store $Source -Thumb $NormalizedThumbprint
            if ($null -eq $Found) {
                throw "The certificate is no longer in $FromStore; nothing was moved."
            }
            try {
                # Add to the destination and verify it landed, with its key link, before
                # removing the original, so a failure can never lose the certificate or key.
                if ($NeedsAdd) {
                    $Destination = Open-CertificateStore -Name $ToStore -ReadWrite
                    try {
                        $Destination.Add($Found)
                    }
                    finally {
                        $Destination.Close()
                    }
                }
                $Verified = Get-StoreCertificateState -Name $ToStore -Thumb $NormalizedThumbprint
                if (-not $Verified.Present) {
                    throw "Copy to $ToStore could not be verified; the certificate was left in $FromStore."
                }
                if ($SourceState.HasPrivateKey -and -not $Verified.HasPrivateKey) {
                    throw "The copy in $ToStore is not linked to the private key; the certificate was left in $FromStore so the key is not lost."
                }
                $Source.Remove($Found)
            }
            finally {
                Close-Certificate -Certificate $Found
            }
        }
        finally {
            $Source.Close()
        }

        $Message = "Copied to $ToStore, then removed from $FromStore."
        if (-not $NeedsAdd) {
            $Message = "Already in $ToStore; removed the copy in $FromStore."
        }
        elseif ($DestinationState.Present) {
            $Message = "Replaced the copy in $ToStore, which had no private key, then removed the certificate from $FromStore."
        }
        if ($SourceState.HasPrivateKey) {
            $Message += " The private key is linked to the certificate in $ToStore."
        }
        Write-VerboseLog "Moved $NormalizedThumbprint : $Message"
        Get-ActionResult -Action 'Move' -Thumb $NormalizedThumbprint -Subject $CertSubject -Store $StoreLabel -Changed $true -Message $Message
    }
}
