#requires -Version 5.1

<#
.SYNOPSIS
Runs a script from this repository on remote servers, and copies PowerShell modules to them.
.DESCRIPTION
For each server, over PowerShell remoting (WinRM):
  - With -Module: copies each named module from this computer to
    %ProgramFiles%\WindowsPowerShell\Modules\<Name>\<Version> on the server when the server
    has no copy or only an older one (Windows PowerShell 5.1, PowerShell 7 and classic DSC
    all load modules from there). A newer copy on the server is left alone; nothing is
    ever downgraded or removed. One row per module per server, with Changed.
  - With -Path: copies the script's folder (its files, not subfolders, so a script finds
    files it loads from $PSScriptRoot) to a new folder in the remote account's temp folder,
    runs the script there with -Parameters, returns its rows, and deletes the folder.
    The script runs on all servers at the same time.

-WhatIf, -Confirm and -Verbose given here are passed on to the script where it supports
them; a script without -WhatIf support is not run at all under -WhatIf. -Parameters is
checked against the script's parameters before any server is contacted. Under -WhatIf the
script folder is still copied to the server's temp folder and deleted afterwards, because
the script has to run there to report what it would do; modules are not copied.

Things that may surprise you:
  - The script's rows come back as they are: ComputerName in each row is the server's name.
    Remoting adds PSComputerName, RunspaceId and PSShowComputerName; they are removed.
  - Parameters are passed by name in a hashtable; switches are $true. Credentials and secure
    strings pass through the encrypted remoting channel.
  - The remote session decides elevation: an administrator connecting over WinRM gets an
    elevated session. The default endpoint is Windows PowerShell 5.1; use
    -ConfigurationName PowerShell.7 for PowerShell 7.
  - A failure on one server doesn't stop the others. Rows from every server are returned
    first, then the script throws one error that lists the servers that failed; use
    -OutVariable to keep the rows.
  - Modules are compared by version only; a changed module with the same version number is
    not copied again.
.PARAMETER ComputerName
Servers to connect to.
.PARAMETER Session
Existing PowerShell sessions to use instead of -ComputerName. They are left open.
.PARAMETER Path
The script to run, e.g. .\scripts\TLS\Test-TlsConfiguration.ps1.
.PARAMETER Parameters
Named parameters for the script, e.g. @{ AppPoolName = 'ContosoApi'; Start = $true }.
.PARAMETER Module
Names of modules to copy to the servers when theirs are missing or older. The newest
version installed on this computer is used.
.PARAMETER Credential
Account for the remote sessions. Default: the current account.
.PARAMETER UseSSL
Connect over HTTPS (port 5986 unless -Port is given).
.PARAMETER Port
WinRM port, when it isn't the default.
.PARAMETER ConfigurationName
Remoting endpoint, e.g. PowerShell.7. Default: the server's default (Windows PowerShell 5.1).
.PARAMETER SessionOption
Session options, e.g. New-PSSessionOption -OperationTimeout 0 for long installs.
.EXAMPLE
.\Invoke-RemoteScript.ps1 -ComputerName web01, web02 -Path .\scripts\TLS\Test-TlsConfiguration.ps1 | Where-Object { -not $_.Compliant }
.EXAMPLE
.\Invoke-RemoteScript.ps1 -ComputerName web01 -Path .\scripts\IIS\Restart-IisAppPool.ps1 -Parameters @{ AppPoolName = 'ContosoApi' } -WhatIf
.EXAMPLE
.\Invoke-RemoteScript.ps1 -ComputerName web01.example.com -UseSSL -Credential (Get-Credential) -Module WebAdministrationDsc, ComputerManagementDsc, cNtfsAccessControl
Copies the modules WebServerDsc.ps1 needs; then compile it here and push it with Start-DscConfiguration.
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

    [ValidateNotNullOrEmpty()]
    [string]$Path,

    [hashtable]$Parameters = @{},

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
$RemoteNewFolder = {
    param($FolderName)
    $Folder = Join-Path $env:TEMP $FolderName
    # -Force: two sessions to the same server under the same account share this folder.
    New-Item -ItemType Directory -Path $Folder -Force | Out-Null
    $Folder
}
$RemoteRunScript = {
    param($FolderName, $Leaf, $Arguments)
    # A throw would otherwise end Invoke-Command for every server, so it comes back as a marker.
    try {
        & (Join-Path (Join-Path $env:TEMP $FolderName) $Leaf) @Arguments
    }
    catch {
        [pscustomobject]@{ RemoteScriptFailure = $_.Exception.Message }
    }
}
$RemoteRemoveFolder = {
    param($FolderName)
    $Folder = Join-Path $env:TEMP $FolderName
    if (Test-Path -LiteralPath $Folder) {
        Remove-Item -LiteralPath $Folder -Recurse -Force -ErrorAction SilentlyContinue
    }
}
if (-not $Path -and -not $Module) {
    throw 'Give -Path (a script to run), -Module (modules to copy), or both.'
}

$ScriptFolder = $null
$ScriptLeaf = $null
if ($Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf) -or [System.IO.Path]::GetExtension($Path) -ne '.ps1') {
        throw "-Path '$Path' is not a .ps1 file on this computer."
    }
    $ResolvedPath = (Resolve-Path -LiteralPath $Path).ProviderPath
    $ScriptFolder = Split-Path -Parent $ResolvedPath
    $ScriptLeaf = Split-Path -Leaf $ResolvedPath
    # The script's parameters, read here so a typo fails before any server is touched.
    $ScriptParameters = @((Get-Command -Name $ResolvedPath).Parameters.Keys)
    $Unknown = @($Parameters.Keys | Where-Object { $ScriptParameters -notcontains $_ })
    if ($Unknown.Count -gt 0) {
        throw "$ScriptLeaf has no parameter(s) $($Unknown -join ', '). Its parameters: $(($ScriptParameters | Where-Object { $_ -notin [System.Management.Automation.PSCmdlet]::CommonParameters -and $_ -notin [System.Management.Automation.PSCmdlet]::OptionalCommonParameters }) -join ', ')."
    }
    if ($WhatIfPreference -and $ScriptParameters -notcontains 'WhatIf') {
        throw "$ScriptLeaf doesn't support -WhatIf, so it wasn't run anywhere: it can't preview its changes."
    }
}

# The newest local copy of each module.
$LocalModules = @(foreach ($Name in $Module) {
        $Found = Get-Module -ListAvailable -Name $Name -Verbose:$false | Sort-Object Version -Descending | Select-Object -First 1
        if (-not $Found) {
            throw "Module '$Name' is not installed on $env:COMPUTERNAME, so it can't be copied."
        }
        $Found
    })

# -WhatIf, -Confirm and -Verbose given here go to the script.
$Forward = @{}
foreach ($Key in $Parameters.Keys) {
    $Forward[$Key] = $Parameters[$Key]
}
if ($Path -and $WhatIfPreference) {
    $Forward.WhatIf = $true
}
foreach ($Common in 'Confirm', 'Verbose') {
    # Only where the script has them: a script without ShouldProcess has nothing to confirm.
    if ($Path -and $PSBoundParameters.ContainsKey($Common) -and $ScriptParameters -contains $Common) {
        $Forward[$Common] = [bool]$PSBoundParameters[$Common]
    }
}

$Failures = New-Object System.Collections.Generic.List[string]
$CreatedSessions = New-Object System.Collections.Generic.List[object]
$Targets = New-Object System.Collections.Generic.List[object]
$FolderName = 'RemoteScript-' + [guid]::NewGuid().ToString('N')

try {
    if ($PSCmdlet.ParameterSetName -eq 'Session') {
        foreach ($Existing in $Session) {
            if ($Existing.State -ne 'Opened') {
                $Failures.Add("$($Existing.ComputerName): the session is $($Existing.State).")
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
            }
        }
    }

    $Ready = New-Object System.Collections.Generic.List[object]
    foreach ($Target in $Targets) {
        $Server = $Target.ComputerName
        try {
            $Server = Invoke-Command -Session $Target -ScriptBlock $RemoteComputerName

            foreach ($LocalModule in $LocalModules) {
                $Name = $LocalModule.Name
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

            if ($Path) {
                $RemoteFolder = Invoke-Command -Session $Target -ScriptBlock $RemoteNewFolder -ArgumentList $FolderName
                $Files = @(Get-ChildItem -LiteralPath $ScriptFolder -File | ForEach-Object { $_.FullName })
                Write-VerboseLog "Copying $($Files.Count) file(s) from $ScriptFolder to $Server ($RemoteFolder)"
                Copy-Item -Path $Files -Destination $RemoteFolder -ToSession $Target -Force -WhatIf:$false
                $Ready.Add($Target)
            }
        }
        catch {
            $Failures.Add("${Server}: $($_.Exception.Message)")
        }
    }

    if ($Path -and $Ready.Count -gt 0) {
        Write-VerboseLog "Running $ScriptLeaf on $($Ready.Count) server(s)"
        $RunErrors = $null
        $Rows = Invoke-Command -Session $Ready.ToArray() -ScriptBlock $RemoteRunScript -ArgumentList $FolderName, $ScriptLeaf, $Forward -ErrorAction SilentlyContinue -ErrorVariable RunErrors
        foreach ($Row in $Rows) {
            if ($Row -is [string] -or $Row -is [ValueType]) {
                $Row
            }
            elseif ($Row.PSObject.Properties['RemoteScriptFailure']) {
                $Failures.Add("$($Row.PSComputerName): $($Row.RemoteScriptFailure)")
            }
            else {
                $Row | Select-Object -Property * -ExcludeProperty PSComputerName, RunspaceId, PSShowComputerName
            }
        }
        foreach ($RunError in @($RunErrors)) {
            $Origin = if ($RunError.OriginInfo) { $RunError.OriginInfo.PSComputerName } else { 'unknown server' }
            $Failures.Add("${Origin}: $($RunError.Exception.Message)")
        }
    }
}
finally {
    if ($Path) {
        foreach ($Target in $Targets) {
            if ($Target.State -eq 'Opened') {
                Invoke-Command -Session $Target -ScriptBlock $RemoteRemoveFolder -ArgumentList $FolderName -ErrorAction SilentlyContinue
            }
        }
    }
    foreach ($Created in $CreatedSessions) {
        Remove-PSSession -Session $Created -WhatIf:$false -ErrorAction SilentlyContinue
    }
}

if ($Failures.Count -gt 0) {
    throw "Failed on $($Failures.Count) server(s):`n - $($Failures -join "`n - ")"
}
