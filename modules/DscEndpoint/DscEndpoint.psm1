#requires -Version 5.1
# DscEndpoint: functions that run on a managed server, inside a remote session (PowerShell remoting or a JEA
# endpoint), on behalf of a DSC management client. They are read-only and report what the client needs to know.
#
# Design rules for this module:
#   - Compatible with Windows PowerShell 5.1 and PowerShell 7.
#   - Parameters are primitives only and are validated here; the public functions take none.
#   - No Invoke-Expression, no script blocks built from strings, no Add-Type, no Start-Process, no network calls.
#   - Paths are built inside the functions, never taken from the caller.
#   - Every public function returns exactly one compressed JSON string. This is deliberate: a JEA endpoint
#     (NoLanguage mode) cannot rely on rich objects surviving serialization, so the client parses the JSON.
#
# Expected layout of the managed DSC install (written by the management client):
#   %ProgramFiles%\DscEndpoint\dsc\<version>\dsc.exe
#   %ProgramFiles%\DscEndpoint\dsc\current.json   {"version":"<version>"}

Set-StrictMode -Version 3.0

function Get-DscEndpointManagedDscRoot {
    Join-Path -Path $env:ProgramFiles -ChildPath 'DscEndpoint\dsc'
}

function Test-DscEndpointVersionText {
    param([string] $Text)
    return ($null -ne $Text) -and ($Text -match '^\d{1,9}\.\d{1,9}\.\d{1,9}(-[0-9A-Za-z.-]{1,64})?$')
}

function Get-DscEndpointFileSha256 {
    # Returns the lowercase SHA-256 of a file, or $null when the file cannot be read.
    param([string] $Path)
    try {
        $Hash = Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop
        if ($null -eq $Hash) {
            return $null
        }
        return $Hash.Hash.ToLowerInvariant()
    }
    catch {
        Write-Verbose -Message ("Could not hash '{0}': {1}" -f $Path, $_.Exception.Message)
        return $null
    }
}

function Get-DscEndpointPrerequisite {
    <#
    .SYNOPSIS
        Reports what a DSC management client needs to know about this server, as one JSON string.

    .DESCRIPTION
        Runs on a managed server inside a remote session. Read-only; takes no parameters.

        Reports the operating system, whether the session is elevated, the installed Windows PowerShell and
        PowerShell 7 versions, the managed DSC (dsc.exe) install under %ProgramFiles%\DscEndpoint\dsc (version and
        SHA-256), any other dsc.exe found on PATH (path and SHA-256 only; never executed), and the available
        PSDesiredStateConfiguration module versions.

        Output is a single compressed JSON string (not objects) so it survives JEA / NoLanguage endpoints. Pipe to
        ConvertFrom-Json to inspect it locally. A dsc.exe that cannot be read reports "sha256": null and
        "readable": false instead of failing the call; a managed dsc.exe that cannot start reports an empty
        "versionOutput". PSDesiredStateConfiguration 1.1 is listed under PowerShell 7 endpoints too.

    .EXAMPLE
        Get-DscEndpointPrerequisite | ConvertFrom-Json

    .EXAMPLE
        Invoke-Command -ComputerName server01.example.com -ScriptBlock { Get-DscEndpointPrerequisite }
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $OperatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem
    $ComputerSystem = Get-CimInstance -ClassName Win32_ComputerSystem

    $Identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $Principal = New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList $Identity
    $IsAdministrator = $Principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)

    # PowerShell 7 installs register themselves here (one subkey per installation).
    $PowerShell7 = @()
    $InstalledKey = 'HKLM:\SOFTWARE\Microsoft\PowerShellCore\InstalledVersions'
    if (Test-Path -LiteralPath $InstalledKey) {
        foreach ($Key in Get-ChildItem -LiteralPath $InstalledKey) {
            $Values = Get-ItemProperty -LiteralPath $Key.PSPath
            $VersionProperty = $Values.PSObject.Properties['SemanticVersion']
            $LocationProperty = $Values.PSObject.Properties['InstallLocation']
            if ($null -ne $VersionProperty -and (Test-DscEndpointVersionText -Text ([string]$VersionProperty.Value))) {
                $InstallPath = $null
                if ($null -ne $LocationProperty) {
                    $InstallPath = [string]$LocationProperty.Value
                }
                $PowerShell7 += [ordered]@{
                    version = [string]$VersionProperty.Value
                    path    = $InstallPath
                }
            }
        }
    }

    # The managed DSC: the only dsc.exe this function runs.
    $Managed = $null
    $Root = Get-DscEndpointManagedDscRoot
    $Pointer = Join-Path -Path $Root -ChildPath 'current.json'
    if (Test-Path -LiteralPath $Pointer -PathType Leaf) {
        $Current = $null
        try {
            $PointerProperty = (Get-Content -LiteralPath $Pointer -Raw | ConvertFrom-Json).PSObject.Properties['version']
            if ($null -ne $PointerProperty) {
                $Current = [string]$PointerProperty.Value
            }
        }
        catch {
            Write-Verbose -Message ("Could not read '{0}': {1}" -f $Pointer, $_.Exception.Message)
            $Current = $null
        }

        if (Test-DscEndpointVersionText -Text $Current) {
            $ManagedDscExe = Join-Path -Path (Join-Path -Path $Root -ChildPath $Current) -ChildPath 'dsc.exe'
            if (Test-Path -LiteralPath $ManagedDscExe -PathType Leaf) {
                # The one dynamic invocation in this module: a path built here from a validated version string.
                # A dsc.exe that can't start (locked, blocked) is reported with no version, not thrown.
                try {
                    $VersionOutput = & $ManagedDscExe --version 2>&1 | Select-Object -First 1
                }
                catch {
                    Write-Verbose -Message ("Could not run '{0}': {1}" -f $ManagedDscExe, $_.Exception.Message)
                    $VersionOutput = $null
                }
                $ManagedHash = Get-DscEndpointFileSha256 -Path $ManagedDscExe
                $Managed = [ordered]@{
                    path           = $ManagedDscExe
                    currentVersion = $Current
                    versionOutput  = [string]$VersionOutput
                    sha256         = $ManagedHash
                    readable       = ($null -ne $ManagedHash)
                }
            }
        }
    }

    # Other dsc.exe copies on PATH are reported and hashed, never executed.
    $OnPath = @()
    foreach ($Command in @(Get-Command -Name 'dsc.exe' -CommandType Application -All -ErrorAction SilentlyContinue)) {
        $PathHash = Get-DscEndpointFileSha256 -Path $Command.Source
        $OnPath += [ordered]@{
            path     = [string]$Command.Source
            sha256   = $PathHash
            readable = ($null -ne $PathHash)
        }
    }

    # Windows PowerShell's own version, independent of which PowerShell runs this endpoint.
    $WindowsPowerShell = $null
    $EngineKey = 'HKLM:\SOFTWARE\Microsoft\PowerShell\3\PowerShellEngine'
    if (Test-Path -LiteralPath $EngineKey) {
        $EngineVersion = (Get-ItemProperty -LiteralPath $EngineKey).PSObject.Properties['PowerShellVersion']
        if ($null -ne $EngineVersion) {
            $WindowsPowerShell = [string]$EngineVersion.Value
        }
    }

    # PowerShell 7 hides Windows PowerShell-only modules (PSDesiredStateConfiguration 1.1)
    # unless told otherwise, so both endpoints report the same list.
    $ListArguments = @{ ListAvailable = $true; Name = 'PSDesiredStateConfiguration' }
    if ($PSVersionTable.PSVersion.Major -ge 6) { $ListArguments['SkipEditionCheck'] = $true }
    $DscModules = @()
    foreach ($Module in @(Get-Module @ListArguments)) {
        $DscModules += [ordered]@{ name = $Module.Name; version = $Module.Version.ToString() }
    }

    $Result = [ordered]@{
        schema            = 1
        computerName      = $env:COMPUTERNAME
        os                = [ordered]@{
            caption            = [string]$OperatingSystem.Caption
            version            = [string]$OperatingSystem.Version
            productType        = [int]$OperatingSystem.ProductType
            isDomainController = ([int]$ComputerSystem.DomainRole -ge 4)
        }
        isAdministrator   = [bool]$IsAdministrator
        windowsPowerShell = $WindowsPowerShell
        endpointVersion   = [string]$PSVersionTable.PSVersion
        endpointEdition   = [string]$PSVersionTable.PSEdition
        powerShell7       = @($PowerShell7)
        managedDsc        = $Managed
        dscOnPath         = @($OnPath)
        dscModules        = @($DscModules)
    }

    ConvertTo-Json -InputObject $Result -Depth 5 -Compress
}

function Get-DscEndpointConnectionInfo {
    <#
    .SYNOPSIS
        Reports how the current remote session arrived (account, authentication, elevation, language mode) as JSON.

    .DESCRIPTION
        Runs on a managed server inside a remote session so a DSC management client can confirm who it is connected
        as and what the endpoint allows. Read-only; takes no parameters.

        Language mode fields:
          sessionLanguageMode   - the language mode the session was configured with (for example NoLanguage or
                                  ConstrainedLanguage on a JEA endpoint). $null if the host did not configure one.
          moduleLanguageMode    - the mode this module's code runs in. Modules loaded by the endpoint usually run in
                                  FullLanguage even when the session is constrained, so this is NOT the session's mode.
          systemLockdownPolicy  - the WDAC / AppLocker system lockdown policy (None, Audit or Enforce). Under Enforce,
                                  interactive input is constrained even if sessionLanguageMode says FullLanguage.
        A language mode changed at run time inside the session is not visible to this function.

        Output is a single compressed JSON string (not objects). Pipe to ConvertFrom-Json to inspect it locally.

    .EXAMPLE
        Get-DscEndpointConnectionInfo | ConvertFrom-Json

    .EXAMPLE
        Invoke-Command -ComputerName server01.example.com -ConfigurationName DscJea -ScriptBlock { Get-DscEndpointConnectionInfo }
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $Identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $Principal = New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList $Identity

    # Inside a module function the engine switches to the module's language mode, so $ExecutionContext,
    # $Host.Runspace and [runspace]::DefaultRunspace.SessionStateProxy all report the module's mode. The session's
    # configured mode is kept on the runspace's InitialSessionState.
    $SessionLanguageMode = $null
    $Runspace = [System.Management.Automation.Runspaces.Runspace]::DefaultRunspace
    if ($null -ne $Runspace -and $null -ne $Runspace.InitialSessionState) {
        $SessionLanguageMode = [string]$Runspace.InitialSessionState.LanguageMode
    }

    $LockdownPolicy = $null
    try {
        $LockdownPolicy = [string][System.Management.Automation.Security.SystemPolicy]::GetSystemLockdownPolicy()
    }
    catch {
        Write-Verbose -Message ("Could not read the system lockdown policy: {0}" -f $_.Exception.Message)
    }

    $Result = [ordered]@{
        schema               = 1
        computerName         = $env:COMPUTERNAME
        account              = [string]$Identity.Name
        authenticationType   = [string]$Identity.AuthenticationType
        isAdministrator      = [bool]$Principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
        sessionLanguageMode  = $SessionLanguageMode
        moduleLanguageMode   = [string]$ExecutionContext.SessionState.LanguageMode
        systemLockdownPolicy = $LockdownPolicy
        endpointVersion      = [string]$PSVersionTable.PSVersion
        endpointEdition      = [string]$PSVersionTable.PSEdition
    }

    ConvertTo-Json -InputObject $Result -Compress
}

Export-ModuleMember -Function 'Get-DscEndpointPrerequisite', 'Get-DscEndpointConnectionInfo'
