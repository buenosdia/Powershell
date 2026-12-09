#requires -Version 5.1

<#
.SYNOPSIS
DSC v3 resource WebServer/PendingRestart: a gate that stops a configuration while Windows
waits for a restart, and can schedule that restart.
.DESCRIPTION
dsc.exe runs this script through PendingRestart.dsc.resource.json; you don't normally run
it yourself. It reads the desired state as JSON on standard input and writes the resulting
state as one line of JSON on standard output. Messages go to standard error as dsc trace
lines. Exit code 0 means success, 1 means failure.

Input properties: allowRestart (default false), restartDelaySeconds (default 60) and
ignoreReasons (reasons that don't count). The first two only matter to set: test doesn't
judge them. The state echoes all three back as given.

  - get   reports restartPending and the reasons: Windows Update, component servicing,
          pending file renames, a pending computer rename or a pending domain join.
          Reasons named in ignoreReasons are listed in ignoredReasons instead.
  - test  adds _inDesiredState: true when no restart is pending.
  - set   does nothing when no restart is pending. Otherwise it fails, so dsc stops before
          the resources that depend on it. With allowRestart it first schedules a restart
          (shutdown.exe, restartDelaySeconds from now). With -WhatIf (dsc --what-if) it only
          warns and doesn't fail, so the rest of the plan is still shown.

Things that may surprise you:
  - Failing is how set stops dsc: the error message says whether a restart was scheduled.
    Nothing runs the configuration again after the restart; run set again yourself.
  - Pending file renames are common (installers leave them), and they count. Where an
    agent writes them again after every restart, list "Pending file rename operations"
    in ignoreReasons. The values are: Component Based Servicing, Windows Update,
    Pending file rename operations, Computer rename, Domain join.
  - With allowRestart, when something else has already scheduled a shutdown or restart,
    set leaves that one alone and says so.
  - A restart you schedule can be cancelled with: shutdown /a
.PARAMETER Operation
The DSC operation: get, test or set.
.EXAMPLE
'{}' | pwsh -NoProfile -File .\PendingRestartResource.ps1 -Operation test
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

    function Get-InputValue {
        param($InputObject, [string]$Property, $Default)
        if ($null -ne $InputObject -and $InputObject.PSObject.Properties[$Property] -and $null -ne $InputObject.$Property) {
            return $InputObject.$Property
        }
        $Default
    }

    function Get-RegistryValue {
        param([string]$Path, [string]$Name)
        $Item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
        if ($Item) { $Item.$Name }
    }

    function Get-RestartReason {
        $Reasons = New-Object System.Collections.Generic.List[string]
        if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
            $Reasons.Add('Component Based Servicing')
        }
        if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
            $Reasons.Add('Windows Update')
        }
        $SessionManager = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
        $Renames = @(
            Get-RegistryValue $SessionManager 'PendingFileRenameOperations'
            Get-RegistryValue $SessionManager 'PendingFileRenameOperations2'
        ) | Where-Object { $_ }
        if (@($Renames).Count -gt 0) { $Reasons.Add('Pending file rename operations') }
        $ActiveName = Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName' 'ComputerName'
        $PendingName = Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName' 'ComputerName'
        if ($ActiveName -and $PendingName -and $ActiveName -ne $PendingName) { $Reasons.Add('Computer rename') }
        $Netlogon = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon' -ErrorAction SilentlyContinue
        if ($Netlogon -and @($Netlogon.GetValueNames() | Where-Object { $_ -in 'JoinDomain', 'AvoidSpnSet' }).Count -gt 0) {
            $Reasons.Add('Domain join')
        }
        $Reasons.ToArray()
    }

    $AllowRestart = [bool](Get-InputValue $Desired 'allowRestart' $false)
    $DelaySeconds = [int](Get-InputValue $Desired 'restartDelaySeconds' 60)
    if ($DelaySeconds -lt 0 -or $DelaySeconds -gt 3600) { throw 'restartDelaySeconds must be between 0 and 3600.' }

    $KnownReasons = 'Component Based Servicing', 'Windows Update', 'Pending file rename operations', 'Computer rename', 'Domain join'
    $IgnoreReasons = [string[]]@(Get-InputValue $Desired 'ignoreReasons' @() | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    $UnknownReasons = @($IgnoreReasons | Where-Object { $KnownReasons -notcontains $_ })
    if ($UnknownReasons.Count -gt 0) {
        throw "ignoreReasons has unknown values: $($UnknownReasons -join ', '). Use: $($KnownReasons -join ', ')."
    }

    # @() keeps an empty result an array (a function returning nothing gives $null).
    $FoundReasons = [string[]]@(Get-RestartReason)
    $Reasons = [string[]]@($FoundReasons | Where-Object { $IgnoreReasons -notcontains $_ })
    $IgnoredReasons = [string[]]@($FoundReasons | Where-Object { $IgnoreReasons -contains $_ })
    $State = [ordered]@{
        restartPending = ($Reasons.Count -gt 0)
        reasons        = [string[]]$Reasons
        ignoredReasons = [string[]]$IgnoredReasons
    }

    if ($Operation -eq 'test') {
        $State['_inDesiredState'] = -not $State.restartPending
    }
    elseif ($Operation -eq 'set' -and $State.restartPending) {
        $Machine = [System.Environment]::MachineName
        $Why = $Reasons -join ', '
        $Action = if ($AllowRestart) { "Restart the computer in $DelaySeconds seconds" } else { 'Stop the configuration until the computer restarts' }
        if ($PSCmdlet.ShouldProcess($Machine, $Action)) {
            if ($AllowRestart) {
                $Comment = "DSC: restart pending ($Why). Run the configuration again after the restart."
                & "$env:SystemRoot\System32\shutdown.exe" /r /t $DelaySeconds /d p:4:2 /c $Comment
                if ($LASTEXITCODE -eq 1190) {
                    # Something else scheduled a shutdown first. It may be a power-off, or at another time.
                    throw "A restart is pending ($Why). A shutdown or restart was already scheduled on $Machine by something else, so this resource scheduled none: check that one (cancel it with: shutdown /a). Run set again after the restart."
                }
                if ($LASTEXITCODE -ne 0) { throw "A restart is pending ($Why), and shutdown.exe failed with exit code ${LASTEXITCODE}: no restart was scheduled." }
                throw "A restart is pending ($Why). The computer restarts in $DelaySeconds seconds (cancel with: shutdown /a). Run set again after the restart."
            }
            throw "A restart is pending ($Why). Restart the computer and run set again, or set allowRestart to let this resource restart it."
        }
        $Planned = if ($AllowRestart) { "set would restart the computer in $DelaySeconds seconds and stop here" } else { 'set would stop here' }
        Write-Warning "A restart is pending ($Why): $Planned."
    }
    # Echo the set-only settings that were given, so dsc doesn't list them as differences.
    foreach ($Property in 'allowRestart', 'restartDelaySeconds', 'ignoreReasons') {
        if ($null -ne $Desired -and $Desired.PSObject.Properties[$Property]) { $State[$Property] = $Desired.$Property }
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
