#requires -Version 5.1

<#
.SYNOPSIS
DSC v3 resource WebServer/IisFeatures: installs Windows optional features (DISM names)
such as the IIS role, .NET 3.5 and WCF.
.DESCRIPTION
dsc.exe runs this script through IisFeatures.dsc.resource.json; you don't normally run it
yourself. It reads the desired state as JSON on standard input and writes the resulting
state as one line of JSON on standard output. Messages go to standard error as dsc trace
lines. Exit code 0 means success, 1 means failure.

Input properties: features (DISM feature names, required), sourcePaths, limitAccess
(default true) and enableAll (default true). The last three only matter while installing:
test doesn't judge them, and the state echoes them back as given.

  - get   reports which features are not installed (notInstalled) and which names DISM
          does not know (unknown).
  - test  adds _inDesiredState: true when every feature is installed. A feature waiting
          for a restart (EnablePending) counts as installed.
  - set   installs the missing features in one DISM call and adds _restartRequired when
          Windows needs a restart. It never removes a feature. With -WhatIf (dsc
          --what-if) it reports the planned state and changes nothing.

Things that may surprise you:
  - All operations need an elevated session (DISM refuses to run otherwise).
  - A name DISM does not know makes set fail before anything is installed.
  - .NET 3.5 (NetFx3) has no payload on Server images: give sourcePaths (a "sources\sxs"
    folder of the matching Server ISO) or set limitAccess to false so DISM may use
    Windows Update. Windows Update refuses the download in a remote (WinRM) session
    (0x80070005).
  - The work runs in a separate runspace with no console, so that "What if" messages
    can't reach standard output and break the JSON.
.PARAMETER Operation
The DSC operation: get, test or set.
.EXAMPLE
'{"features":["IIS-WebServerRole","IIS-WebServer"]}' | pwsh -NoProfile -File .\IisFeaturesResource.ps1 -Operation test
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
    param($Desired, [string]$Operation)

    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    function Get-InputValue {
        param($InputObject, [string]$Property, $Default)
        if ($null -ne $InputObject -and $InputObject.PSObject.Properties[$Property] -and $null -ne $InputObject.$Property) {
            return $InputObject.$Property
        }
        $Default
    }

    function Get-FeatureReport {
        param([string[]]$FeatureName)
        $StateByName = @{}
        foreach ($Feature in Get-WindowsOptionalFeature -Online) {
            $StateByName[$Feature.FeatureName] = [string]$Feature.State
        }
        [pscustomobject]@{
            NotInstalled = [string[]]@($FeatureName | Where-Object {
                    $StateByName.ContainsKey($_) -and $StateByName[$_] -notin 'Enabled', 'EnablePending'
                })
            Unknown      = [string[]]@($FeatureName | Where-Object { -not $StateByName.ContainsKey($_) })
        }
    }

    function ConvertTo-ResourceState {
        param([string[]]$FeatureName, $Report)
        [ordered]@{
            features     = [string[]]$FeatureName
            notInstalled = [string[]]@($Report.NotInstalled)
            unknown      = [string[]]@($Report.Unknown)
        }
    }

    $Principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'WebServer/IisFeatures needs an elevated session (DISM).'
    }

    $FeatureNames = [string[]]@(Get-InputValue $Desired 'features' @() | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Sort-Object -Unique)
    if ($FeatureNames.Count -eq 0) { throw 'The features property needs at least one DISM feature name.' }
    $SourcePaths = [string[]]@(Get-InputValue $Desired 'sourcePaths' @() | Where-Object { $_ })
    $LimitAccess = [bool](Get-InputValue $Desired 'limitAccess' $true)
    $EnableAll = [bool](Get-InputValue $Desired 'enableAll' $true)

    $Report = Get-FeatureReport -FeatureName $FeatureNames
    $State = ConvertTo-ResourceState -FeatureName $FeatureNames -Report $Report

    if ($Operation -eq 'test') {
        $State['_inDesiredState'] = ($Report.NotInstalled.Count -eq 0 -and $Report.Unknown.Count -eq 0)
    }
    elseif ($Operation -eq 'set') {
        if ($Report.Unknown.Count -gt 0) {
            throw "DISM doesn't know these features: $($Report.Unknown -join ', '). Nothing was installed. List the names with: dism /online /get-features"
        }
        if ($Report.NotInstalled.Count -gt 0) {
            $Target = "$($Report.NotInstalled.Count) feature(s): $($Report.NotInstalled -join ', ')"
            if ($PSCmdlet.ShouldProcess($Target, 'Enable Windows optional features')) {
                $EnableParameters = @{
                    Online      = $true
                    FeatureName = $Report.NotInstalled
                    All         = $EnableAll
                    LimitAccess = $LimitAccess
                    NoRestart   = $true
                }
                if ($SourcePaths.Count -gt 0) { $EnableParameters.Source = $SourcePaths }
                Write-Verbose "Enabling $Target"
                $Results = @(Enable-WindowsOptionalFeature @EnableParameters)
                $State = ConvertTo-ResourceState -FeatureName $FeatureNames -Report (Get-FeatureReport -FeatureName $FeatureNames)
                if (@($Results | Where-Object { $_.RestartNeeded }).Count -gt 0) {
                    $State['_restartRequired'] = @(@{ system = [System.Environment]::MachineName })
                }
            }
            else {
                # -WhatIf: report the state set would produce.
                $State['notInstalled'] = [string[]]@()
            }
        }
    }
    # Echo the install-only settings that were given, so dsc doesn't list them as differences.
    foreach ($Property in 'sourcePaths', 'limitAccess', 'enableAll') {
        if ($null -ne $Desired -and $Desired.PSObject.Properties[$Property]) { $State[$Property] = $Desired.$Property }
    }
    $State
}

$Shell = $null
try {
    $InputText = [Console]::In.ReadToEnd()
    $Desired = if ([string]::IsNullOrWhiteSpace($InputText)) { $null } else { $InputText | ConvertFrom-Json }

    $Shell = [powershell]::Create()
    $null = $Shell.AddScript($Worker.ToString()).AddParameter('Desired', $Desired).AddParameter('Operation', $Operation).AddParameter('WhatIf', [bool]$WhatIfPreference)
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
