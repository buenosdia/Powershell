#requires -Version 5.1

<#
.SYNOPSIS
Copies PowerShell modules from this computer to remote servers.
.DESCRIPTION
For each server, over PowerShell remoting (WinRM), copies each named module from this
computer to %ProgramFiles%\WindowsPowerShell\Modules\<Name>\<Version> on the server when
the server has no copy or only an older one (Windows PowerShell 5.1, PowerShell 7 and
classic DSC all load modules from there). A newer copy on the server is left alone; nothing
is ever downgraded or removed. One row per module per server, with Changed.

To run a script from this repository on servers, give the script itself -ComputerName.

Things that may surprise you:
  - The remote session decides elevation: an administrator connecting over WinRM gets an
    elevated session. Writing to %ProgramFiles% needs one.
  - A failure on one server doesn't stop the others. A server that fails gets a row with
    Action = Failed and the error in Message; after every row, the script throws one error
    that lists the servers that failed; use -OutVariable to keep the rows.
  - Modules are compared by version only; a changed module with the same version number is
    not copied again.
.PARAMETER Module
Names of modules to copy to the servers when theirs are missing or older. The newest
version installed on this computer is used.
.PARAMETER ComputerName
Servers to connect to.
.PARAMETER Session
Existing PowerShell sessions to use instead of -ComputerName. They are left open.
.PARAMETER Credential
Account for the remote sessions. Default: the current account.
.PARAMETER UseSSL
Connect over HTTPS (port 5986 unless -Port is given).
.PARAMETER Port
WinRM port, when it isn't the default.
.PARAMETER ConfigurationName
Remoting endpoint, e.g. PowerShell.7. Default: the server's default (Windows PowerShell 5.1).
.PARAMETER SessionOption
Session options, e.g. New-PSSessionOption -OperationTimeout 0.
.EXAMPLE
.\Copy-RemoteModule.ps1 -ComputerName web01.example.com -UseSSL -Credential (Get-Credential) -Module WebAdministrationDsc, ComputerManagementDsc, cNtfsAccessControl
Copies the modules WebServerDsc.ps1 needs; then compile it here and push it with Start-DscConfiguration.
.EXAMPLE
.\Copy-RemoteModule.ps1 -ComputerName web01, web02 -Module ComputerManagementDsc -WhatIf
#>
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'ComputerName')]
[OutputType([pscustomobject])]
param(
    [Parameter(Mandatory, Position = 0, ParameterSetName = 'ComputerName')]
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName,

    [Parameter(Mandatory, ParameterSetName = 'Session')]
    [ValidateNotNullOrEmpty()]
    [System.Management.Automation.Runspaces.PSSession[]]$Session,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string[]]$Module,

    [Parameter(ParameterSetName = 'ComputerName')]
    [pscredential]$Credential,

    [Parameter(ParameterSetName = 'ComputerName')]
    [switch]$UseSSL,

    [Parameter(ParameterSetName = 'ComputerName')]
    [ValidateRange(1, 65535)]
    [int]$Port,

    [Parameter(ParameterSetName = 'ComputerName')]
    [ValidateNotNullOrEmpty()]
    [string]$ConfigurationName,

    [Parameter(ParameterSetName = 'ComputerName')]
    [System.Management.Automation.Remoting.PSSessionOption]$SessionOption
)

$ErrorActionPreference = 'Stop'

function Write-VerboseLog {
    # Verbose text with the date and computer name, so logs from several servers can be merged.
    param([string]$Message)
    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
}

function ConvertTo-ModuleRow {
    param([string]$Server, [string]$Name, [string]$Action, [string]$PreviousVersion, [string]$Version, [bool]$Changed, [string]$Message)
    [pscustomobject]@{
        Date            = "$(Get-Date)"
        ComputerName    = $Server
        Module          = $Name
        Action          = $Action
        PreviousVersion = $PreviousVersion
        Version         = $Version
        Changed         = $Changed
        Message         = $Message
    }
}

# Script blocks that run on the servers. They are variables, not inline, so each declares what it uses.
$RemoteComputerName = { $env:COMPUTERNAME }
$RemoteModuleVersion = {
    param($ModuleName)
    $Found = Get-Module -ListAvailable -Name $ModuleName | Sort-Object Version -Descending | Select-Object -First 1
    if ($Found) { "$($Found.Version)" }
}
$RemoteNewStaging = {
    param($ModuleName, $ModuleVersion)
    $Root = Join-Path $env:ProgramFiles "WindowsPowerShell\Modules\$ModuleName"
    $Staging = Join-Path $Root ("$ModuleVersion.partial-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $Staging -Force | Out-Null
    [pscustomobject]@{ Staging = $Staging; Final = (Join-Path $Root $ModuleVersion) }
}
$RemotePromoteStaging = {
    param($Staging, $Final, $ModuleName)
    if (Test-Path -LiteralPath $Final) {
        # A folder of this version that PowerShell didn't load (incomplete or broken).
        Remove-Item -LiteralPath $Final -Recurse -Force
    }
    Rename-Item -LiteralPath $Staging -NewName (Split-Path -Leaf $Final)
    $Found = Get-Module -ListAvailable -Name $ModuleName | Sort-Object Version -Descending | Select-Object -First 1
    if ($Found) { "$($Found.Version)" }
}

# The newest local copy of each module.
$LocalModules = @(foreach ($Name in $Module) {
        $Found = Get-Module -ListAvailable -Name $Name -Verbose:$false | Sort-Object Version -Descending | Select-Object -First 1
        if (-not $Found) {
            throw "Module '$Name' is not installed on $env:COMPUTERNAME, so it can't be copied."
        }
        $Found
    })

$Failures = New-Object System.Collections.Generic.List[string]
$CreatedSessions = New-Object System.Collections.Generic.List[object]
$Targets = New-Object System.Collections.Generic.List[object]

try {
    if ($PSCmdlet.ParameterSetName -eq 'Session') {
        foreach ($Existing in $Session) {
            if ($Existing.State -ne 'Opened') {
                $Failures.Add("$($Existing.ComputerName): the session is $($Existing.State).")
                ConvertTo-ModuleRow $Existing.ComputerName $null 'Failed' $null $null $false "The session is $($Existing.State)."
                continue
            }
            $Targets.Add($Existing)
        }
    }
    else {
        $SessionParameters = @{}
        foreach ($Key in 'Credential', 'UseSSL', 'Port', 'ConfigurationName', 'SessionOption') {
            if ($PSBoundParameters.ContainsKey($Key)) {
                $SessionParameters[$Key] = $PSBoundParameters[$Key]
            }
        }
        foreach ($Name in $ComputerName) {
            try {
                Write-VerboseLog "Connecting to $Name"
                $NewSession = New-PSSession -ComputerName $Name @SessionParameters
                $CreatedSessions.Add($NewSession)
                $Targets.Add($NewSession)
            }
            catch {
                $Failures.Add("${Name}: could not connect: $($_.Exception.Message)")
                ConvertTo-ModuleRow $Name $null 'Failed' $null $null $false "Could not connect: $($_.Exception.Message)"
            }
        }
    }

    foreach ($Target in $Targets) {
        $Server = $Target.ComputerName
        $CurrentModule = $null
        try {
            $Server = Invoke-Command -Session $Target -ScriptBlock $RemoteComputerName

            foreach ($LocalModule in $LocalModules) {
                $Name = $LocalModule.Name
                $CurrentModule = $Name
                $LocalVersion = [version]$LocalModule.Version
                $RemoteText = Invoke-Command -Session $Target -ScriptBlock $RemoteModuleVersion -ArgumentList $Name
                $RemoteVersion = if ($RemoteText) { [version]$RemoteText } else { $null }
                if ($RemoteVersion -and $RemoteVersion -ge $LocalVersion) {
                    ConvertTo-ModuleRow $Server $Name 'None' "$RemoteVersion" "$RemoteVersion" $false "Already has $Name $RemoteVersion (this computer has $LocalVersion)."
                    continue
                }
                $Previous = if ($RemoteVersion) { "$RemoteVersion" } else { '' }
                $Operation = if ($RemoteVersion) { "copy module $Name $LocalVersion (replacing $RemoteVersion as the newest)" } else { "copy module $Name $LocalVersion" }
                if (-not $PSCmdlet.ShouldProcess($Server, $Operation)) {
                    $Message = if ($WhatIfPreference) { "WhatIf: would $Operation." } else { 'Skipped: not confirmed.' }
                    ConvertTo-ModuleRow $Server $Name 'None' $Previous $Previous $false $Message
                    continue
                }
                # Copy into a staging folder, then rename it into place, so a broken copy is never loaded.
                $Paths = Invoke-Command -Session $Target -ScriptBlock $RemoteNewStaging -ArgumentList $Name, "$LocalVersion"
                Write-VerboseLog "Copying $Name $LocalVersion to $Server"
                Copy-Item -Path (Join-Path $LocalModule.ModuleBase '*') -Destination $Paths.Staging -ToSession $Target -Recurse -Force -WhatIf:$false
                $NewText = Invoke-Command -Session $Target -ScriptBlock $RemotePromoteStaging -ArgumentList $Paths.Staging, $Paths.Final, $Name
                if ([version]$NewText -ne $LocalVersion) {
                    throw "after copying $Name $LocalVersion, the newest version PowerShell finds is $NewText."
                }
                ConvertTo-ModuleRow $Server $Name 'Copied' $Previous "$NewText" $true "Copied $Name $LocalVersion to $($Paths.Final)."
            }
        }
        catch {
            $Failures.Add("${Server}: $($_.Exception.Message)")
            ConvertTo-ModuleRow $Server $CurrentModule 'Failed' $null $null $false $_.Exception.Message
        }
    }
}
finally {
    foreach ($Created in $CreatedSessions) {
        Remove-PSSession -Session $Created -WhatIf:$false -ErrorAction SilentlyContinue
    }
}

if ($Failures.Count -gt 0) {
    throw "Failed on $($Failures.Count) server(s):`n - $($Failures -join "`n - ")"
}
