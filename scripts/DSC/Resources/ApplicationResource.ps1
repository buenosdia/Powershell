#requires -Version 5.1

<#
.SYNOPSIS
DSC v3 resource WebServer/Application: keeps Chrome, Firefox, Notepad++ or SSMS installed
(and optionally current) or removed.
.DESCRIPTION
dsc.exe runs this script through Application.dsc.resource.json; you don't normally run it
yourself. It reads the desired state as JSON on standard input and writes the resulting
state as one line of JSON on standard output. Messages go to standard error as dsc trace
lines. Exit code 0 means success, 1 means failure.

It is a wrapper: the work is done by Install-<name>.ps1 and Uninstall-<name>.ps1 from
scripts/Applications, which it looks for in scriptsPath, then next to this script, then in
..\..\Applications (this repository's layout).

Input properties: name (Chrome, Firefox, NotepadPlusPlus or Ssms; required), ensure
(Present or Absent, default Present), keepUpdated (default false), scriptsPath, and for
installing: proxy, installerPath (a local installer; for SSMS the vs_SSMS.exe of an offline
layout), channel and language (Firefox), noUpdater (Notepad++), majorVersion and noWeb
(SSMS). A setting for another application is an error; install settings are ignored with
ensure Absent. The state echoes every given setting back. A proxy credential can't be given here;
the proxy gets the Windows credentials of the account that runs dsc.

  - get   reports whether the application is installed, its version, and (with ensure
          Present) the latest version.
  - test  adds _inDesiredState: true when the application matches ensure, and with
          keepUpdated is not older than the latest version.
  - set   installs, upgrades (keepUpdated) or uninstalls. It adds _restartRequired with
          system when the installer or uninstaller asks for a restart, so dsc reports it in
          metadata.Microsoft.DSC.restartRequired. With -WhatIf (dsc --what-if) it reports
          the planned state and changes nothing.

Things that may surprise you:
  - With ensure Present, the latest version is looked up on the vendor's site when the
    application is missing or keepUpdated is true; then get and test need internet access
    (or proxy). If the lookup fails, an installed application still counts as in the desired
    state, with a warning.
  - The scripts run elevated, so the folder they are found in must be writable by
    administrators only: a folder under C:\Program Files is, one under C:\ProgramData is not.
  - The work runs in a separate runspace with no console, so that "What if" messages can't
    reach standard output and break the JSON.
.PARAMETER Operation
The DSC operation: get, test or set.
.EXAMPLE
'{"name":"NotepadPlusPlus"}' | pwsh -NoProfile -File .\ApplicationResource.ps1 -Operation test
#>
[CmdletBinding(SupportsShouldProcess)]
[OutputType([string])]
param(
    [Parameter(Mandatory)]
    [ValidateSet('get', 'test', 'set')]
    [string]$Operation
)

$ErrorActionPreference = 'Stop'

function Write-DscTrace {
    param(
        [ValidateSet('error', 'warn', 'info', 'debug', 'trace')]
        [string]$Level,
        [string]$Message
    )
    [Console]::Error.WriteLine((ConvertTo-Json -InputObject @{ $Level = $Message } -Compress))
}

# The resource logic. It returns the resource state as an ordered dictionary.
$Worker = {
    [CmdletBinding(SupportsShouldProcess)]
    param($Desired, [string]$Operation, [string]$ResourceRoot)

    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $KnownNames = @('Chrome', 'Firefox', 'NotepadPlusPlus', 'Ssms')

    function Get-InputValue {
        param($InputObject, [string]$Property, $Default)
        if ($null -ne $InputObject -and $InputObject.PSObject.Properties[$Property] -and $null -ne $InputObject.$Property) {
            return $InputObject.$Property
        }
        $Default
    }

    $AppName = [string](Get-InputValue $Desired 'name' '')
    $KnownName = $KnownNames | Where-Object { $_ -eq $AppName } | Select-Object -First 1
    if (-not $KnownName) { throw "name must be one of: $($KnownNames -join ', ')." }
    $Ensure = [string](Get-InputValue $Desired 'ensure' 'Present')
    if ($Ensure -notin 'Present', 'Absent') { throw 'ensure must be Present or Absent.' }
    $KeepUpdated = [bool](Get-InputValue $Desired 'keepUpdated' $false)
    $ScriptsPath = [string](Get-InputValue $Desired 'scriptsPath' '')

    function Test-Given {
        # A document passes every parameter, so an empty string or false means "not given".
        param([string]$Property)
        $Value = Get-InputValue $Desired $Property $null
        $null -ne $Value -and "$Value" -ne '' -and -not ($Value -is [bool] -and -not $Value)
    }

    # Settings that only some applications have. Giving one to another application is an error,
    # so a typo in name can't silently drop it.
    $OnlyFor = [ordered]@{ channel = 'Firefox'; language = 'Firefox'; noUpdater = 'NotepadPlusPlus'; majorVersion = 'Ssms'; noWeb = 'Ssms' }
    foreach ($Property in $OnlyFor.Keys) {
        if ((Test-Given $Property) -and $OnlyFor[$Property] -ne $KnownName) {
            throw "$Property applies to $($OnlyFor[$Property]) only, not to $KnownName."
        }
    }

    $ScriptName = if ($Ensure -eq 'Present') { "Install-$KnownName.ps1" } else { "Uninstall-$KnownName.ps1" }
    $Folders = if ($ScriptsPath) { @($ScriptsPath) } else { @($ResourceRoot, (Join-Path $ResourceRoot '..\..\Applications')) }
    $Candidates = @($Folders | ForEach-Object { Join-Path $_ $ScriptName })
    $AppScript = $Candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    if (-not $AppScript) {
        throw "$ScriptName not found (looked in: $($Candidates -join '; ')). Copy scripts/Applications next to this resource or set scriptsPath."
    }

    $ReadOnly = $Operation -ne 'set' -or -not $PSCmdlet.ShouldProcess($KnownName, $(if ($Ensure -eq 'Present') { 'Install or update' } else { 'Uninstall' }))
    $Arguments = @{}
    if ($ReadOnly) { $Arguments.WhatIf = $true } else { $Arguments.Confirm = $false }
    if ($Ensure -eq 'Present') {
        if ($KeepUpdated) { $Arguments.Upgrade = $true }
        $Map = @{ channel = 'Channel'; language = 'Language'; proxy = 'Proxy'; installerPath = 'InstallerPath' }
        foreach ($Property in $Map.Keys) {
            $Value = [string](Get-InputValue $Desired $Property '')
            if ($Value) { $Arguments[$Map[$Property]] = $Value }
        }
        if ([bool](Get-InputValue $Desired 'noUpdater' $false)) { $Arguments.NoUpdater = $true }
        if ([bool](Get-InputValue $Desired 'noWeb' $false)) { $Arguments.NoWeb = $true }
    }
    $MajorVersion = Get-InputValue $Desired 'majorVersion' $null
    if ($null -ne $MajorVersion -and [int]$MajorVersion -lt 21 -and $Ensure -eq 'Present') {
        throw "SSMS $MajorVersion (a setup bundle, not a Visual Studio Installer product) can only be removed: use ensure Absent, or majorVersion 21 or later."
    }
    if ($null -ne $MajorVersion) { $Arguments.MajorVersion = [int]$MajorVersion }
    Write-Verbose "Running $AppScript$(if ($ReadOnly) { ' -WhatIf' })"
    $Row = @(& $AppScript @Arguments) | Select-Object -Last 1
    if (-not $Row) { throw "$ScriptName returned no result." }

    $Planned = $Operation -eq 'set' -and $ReadOnly
    if ($Ensure -eq 'Present') {
        # Under -WhatIf, Version is empty and InstalledVersion is the version before the change.
        $Version = if ($ReadOnly) { "$($Row.InstalledVersion)" } else { "$($Row.Version)" }
        $Installed = [bool]$Version
        $UpToDate = $Row.UpToDate
        $InDesiredState = $Installed -and -not ($KeepUpdated -and $false -eq $UpToDate)
    }
    else {
        $Version = "$($Row.PreviousVersion)"
        $Installed = [bool]$Row.Installed
        $UpToDate = $null
        $InDesiredState = -not $Installed
    }
    if ($Planned) {
        # The state set would leave behind.
        $Installed = $Ensure -eq 'Present'
        $InDesiredState = $true
    }

    $State = [ordered]@{
        name             = $KnownName
        ensure           = $Ensure
        installed        = $Installed
        installedVersion = $Version
        latestVersion    = "$($Row.LatestVersion)"
        upToDate         = $UpToDate
        changed          = [bool]$Row.Changed
        rebootRequired   = [bool]$Row.RebootRequired
        message          = "$($Row.Message)"
    }
    # Echo the other settings that were given, so dsc doesn't list them as differences.
    foreach ($Property in 'keepUpdated', 'scriptsPath', 'channel', 'language', 'noUpdater', 'majorVersion', 'proxy', 'installerPath', 'noWeb') {
        if ($null -ne $Desired -and $Desired.PSObject.Properties[$Property]) { $State[$Property] = $Desired.$Property }
    }

    if ($Operation -eq 'test') {
        $State['_inDesiredState'] = $InDesiredState
    }
    elseif (-not $ReadOnly -and $Row.RebootRequired) {
        $State['_restartRequired'] = @(@{ system = [System.Environment]::MachineName })
    }
    $State
}

$Shell = $null
try {
    # dsc sends and reads UTF-8; the console code page of a server may be something else.
    try {
        $Utf8 = New-Object System.Text.UTF8Encoding($false)
        [Console]::InputEncoding = $Utf8
        [Console]::OutputEncoding = $Utf8
    }
    catch {
        Write-DscTrace -Level debug -Message "Could not set the console encoding to UTF-8: $($_.Exception.Message)"
    }
    $InputText = [Console]::In.ReadToEnd()
    $Desired = if ([string]::IsNullOrWhiteSpace($InputText)) { $null } else { $InputText | ConvertFrom-Json }

    $Shell = [powershell]::Create()
    $null = $Shell.AddScript($Worker.ToString()).AddParameter('Desired', $Desired).AddParameter('Operation', $Operation).AddParameter('ResourceRoot', $PSScriptRoot).AddParameter('WhatIf', [bool]$WhatIfPreference)
    $Output = $null
    try {
        $Output = $Shell.Invoke()
    }
    finally {
        foreach ($Record in $Shell.Streams.Verbose) { Write-DscTrace -Level info -Message $Record.Message }
        foreach ($Record in $Shell.Streams.Information) { Write-DscTrace -Level info -Message "$($Record.MessageData)" }
        foreach ($Record in $Shell.Streams.Warning) { Write-DscTrace -Level warn -Message $Record.Message }
        foreach ($Record in $Shell.Streams.Error) { Write-DscTrace -Level warn -Message "$Record" }
    }
    if (@($Output).Count -ne 1) { throw "The resource returned $(@($Output).Count) objects instead of one state." }
    ConvertTo-Json -InputObject $Output[0] -Compress -Depth 5
    exit 0
}
catch {
    $Exception = $_.Exception
    while ($Exception.InnerException -and $Exception -is [System.Management.Automation.MethodInvocationException]) { $Exception = $Exception.InnerException }
    Write-DscTrace -Level error -Message $Exception.Message
    exit 1
}
finally {
    if ($Shell) { $Shell.Dispose() }
}
