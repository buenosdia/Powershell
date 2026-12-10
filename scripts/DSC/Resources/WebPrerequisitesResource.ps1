#requires -Version 5.1

<#
.SYNOPSIS
DSC v3 resource WebServer/Prerequisites: keeps the web server prerequisites (Visual C++,
URL Rewrite, the ASP.NET Core Hosting Bundle, OLE DB Driver 19) installed and current.
.DESCRIPTION
dsc.exe runs this script through WebPrerequisites.dsc.resource.json; you don't normally
run it yourself. It reads the desired state as JSON on standard input and writes the
resulting state as one line of JSON on standard output. Messages go to standard error as
dsc trace lines. Exit code 0 means success, 1 means failure.

It is a wrapper: the work is done by Install-WebServerPrerequisite.ps1, which it looks for
in scriptPath, then next to this script, then in ..\..\IIS (this repository's layout).

Input properties: packages (default all five), dotNetChannel (one channel or a list of
channels such as ["10.0", "11.0"]; default LatestLts),
oleDbDriverUrl, sourcePath (a folder of installers, for servers without internet access),
proxy, logPath, restartIis (default true) and scriptPath. restartIis, logPath and
scriptPath only affect set; the state echoes every given setting back.

  - get   reports each package's installed and latest version (results).
  - test  adds _inDesiredState: true when every package is at the latest version.
  - set   installs or updates what is missing or older. It adds _restartRequired with
          system when an installer asks for a restart, and with service W3SVC when the
          Hosting Bundle changed and IIS was not restarted (restartIis is false, or the
          restart failed). With -WhatIf (dsc --what-if) it reports the planned state and
          installs nothing.

Things that may surprise you:
  - Every operation downloads the installers (or copies them from sourcePath) to a
    temporary folder to read their versions (the script's -WhatIf), so get and test take
    about a minute. A dsc set runs get first, so it downloads twice.
  - The latest version is looked up at run time, so test turns false when Microsoft ships
    a newer version. With dotNetChannel Latest, that includes a new major version.
  - On a server without IIS, get and test report URL Rewrite and the Hosting Bundle as
    not up to date with a warning; set fails until IIS is installed.
  - A proxy credential can't be given here; the proxy gets the Windows credentials of
    the account that runs dsc.
  - The work runs in a separate runspace with no console, so that "What if" messages
    can't reach standard output and break the JSON.
.PARAMETER Operation
The DSC operation: get, test or set.
.EXAMPLE
'{"packages":["VcRedistX64","VcRedistX86"]}' | pwsh -NoProfile -File .\WebPrerequisitesResource.ps1 -Operation test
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
    $AllPackages = @('VcRedistX64', 'VcRedistX86', 'UrlRewrite', 'DotNetHostingBundle', 'OleDbDriver19')

    function Get-InputValue {
        param($InputObject, [string]$Property, $Default)
        if ($null -ne $InputObject -and $InputObject.PSObject.Properties[$Property] -and $null -ne $InputObject.$Property) {
            return $InputObject.$Property
        }
        $Default
    }

    $Packages = [string[]]@(Get-InputValue $Desired 'packages' $AllPackages)
    # A single channel ("10.0") or a list (["10.0", "11.0"]); echoed back in the form it was given.
    # Read directly: Get-InputValue would unroll a one-item list into a string.
    $DotNetChannelInput = 'LatestLts'
    if ($null -ne $Desired -and $Desired.PSObject.Properties['dotNetChannel'] -and $null -ne $Desired.dotNetChannel) {
        $DotNetChannelInput = $Desired.dotNetChannel
    }
    $DotNetChannel = [string[]]@($DotNetChannelInput)
    $OleDbDriverUrl = [string](Get-InputValue $Desired 'oleDbDriverUrl' '')
    $SourcePath = [string](Get-InputValue $Desired 'sourcePath' '')
    $ProxyUrl = [string](Get-InputValue $Desired 'proxy' '')
    $LogPath = [string](Get-InputValue $Desired 'logPath' '')
    $RestartIis = [bool](Get-InputValue $Desired 'restartIis' $true)
    $ScriptPath = [string](Get-InputValue $Desired 'scriptPath' '')

    $Candidates = if ($ScriptPath) { @($ScriptPath) } else {
        @((Join-Path $ResourceRoot 'Install-WebServerPrerequisite.ps1'),
            (Join-Path $ResourceRoot '..\..\IIS\Install-WebServerPrerequisite.ps1'))
    }
    $InstallScript = $Candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    if (-not $InstallScript) {
        throw "Install-WebServerPrerequisite.ps1 not found (looked in: $($Candidates -join '; ')). Copy it next to this resource or set scriptPath."
    }

    $Arguments = @{ Name = $Packages; DotNetChannel = $DotNetChannel }
    if ($OleDbDriverUrl) { $Arguments.OleDbDriverUrl = $OleDbDriverUrl }
    if ($SourcePath) { $Arguments.SourcePath = $SourcePath }
    if ($ProxyUrl) { $Arguments.Proxy = $ProxyUrl }
    if ($LogPath) { $Arguments.LogPath = $LogPath }
    $ReadOnly = $Operation -ne 'set' -or -not $PSCmdlet.ShouldProcess("$($Packages -join ', ')", 'Install or update web server prerequisites')
    if ($ReadOnly) {
        $Arguments.WhatIf = $true
    }
    else {
        $Arguments.Confirm = $false
        if ($RestartIis) { $Arguments.RestartIis = $true }
    }
    Write-Verbose "Running $InstallScript$(if ($ReadOnly) { ' -WhatIf' })"
    $Results = @(& $InstallScript @Arguments)

    $Planned = $Operation -eq 'set' -and $ReadOnly
    $State = [ordered]@{
        packages      = $Packages
        dotNetChannel = $DotNetChannelInput
        results       = @($Results | ForEach-Object {
                # A plan shows the version a package would move to; a package that wouldn't change
                # keeps the version get reports, so dsc lists no difference for it.
                $Version = if ($Planned -and -not $_.UpToDate -and $_.LatestVersion) { $_.LatestVersion } else { $_.Version }
                [ordered]@{
                    name             = $_.Name
                    channel          = "$($_.Channel)"
                    installedVersion = "$Version"
                    latestVersion    = "$($_.LatestVersion)"
                    upToDate         = [bool]($Planned -or $_.UpToDate)
                    changed          = [bool]$_.Changed
                    rebootRequired   = [bool]$_.RebootRequired
                    message          = "$($_.Message)"
                }
            })
    }
    # Echo the other settings that were given, so dsc doesn't list them as differences.
    foreach ($Property in 'oleDbDriverUrl', 'sourcePath', 'proxy', 'logPath', 'restartIis', 'scriptPath') {
        if ($null -ne $Desired -and $Desired.PSObject.Properties[$Property]) { $State[$Property] = $Desired.$Property }
    }

    if ($Operation -eq 'test') {
        $State['_inDesiredState'] = (@($Results | Where-Object { -not $_.UpToDate }).Count -eq 0)
    }
    elseif (-not $ReadOnly) {
        $Restarts = @()
        if (@($Results | Where-Object { $_.RebootRequired }).Count -gt 0) {
            $Restarts += @{ system = [System.Environment]::MachineName }
        }
        # The Hosting Bundle changed and IIS was not restarted (restartIis is false, or the restart failed).
        if (@($Results | Where-Object { $_.IisRestartRequired }).Count -gt 0) {
            $Restarts += @{ service = 'W3SVC' }
        }
        if ($Restarts.Count -gt 0) { $State['_restartRequired'] = $Restarts }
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
    ConvertTo-Json -InputObject $Output[0] -Compress -Depth 6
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
