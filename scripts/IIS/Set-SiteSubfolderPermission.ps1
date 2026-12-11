#requires -Version 5.1

<#
.SYNOPSIS
Checks, and with -Apply creates and secures, one subfolder in every site folder under a web root.
.DESCRIPTION
For every folder under -RootPath whose name matches -SiteFilter, the script looks at the
subfolder named -FolderName (for example D:\wwwroot\Main\<site>\AVScan) and compares it with
this baseline:

  Owner        BUILTIN\Administrators
  Inheritance  off, with no inherited entries
  SYSTEM, Administrators   Full control
  Users                    Read and execute
  IIS_IUSRS                Modify, plus delete subfolders and files

All entries apply to the folder, its subfolders and its files. Any other entry on the folder
counts as a difference, and -Apply removes it.

Without -Apply (or with -Check) nothing is changed. With -Apply a missing folder is created
and the owner and permissions are replaced in one write; folders that already match are left
alone. -Apply needs an elevated session. Files and folders already inside the subfolder keep
their own owner and explicit entries.

Returns one object per site folder: Date, ComputerName, Path, Result (Compliant,
NonCompliant, Fixed, Pending under -WhatIf or when not confirmed, Failed, or NA when no
site folder matches), Compliant, Changed and Message. When a folder fails, the rows come
first and then one error; use -OutVariable to keep the rows.
.PARAMETER RootPath
Full path of the folder that holds the site folders, on each server.
.PARAMETER FolderName
Name of the subfolder to check in every site folder.
.PARAMETER SiteFilter
Wildcard for the site folder names. Default: * (all).
.PARAMETER Check
Only reports; nothing is changed. This is the default.
.PARAMETER Apply
Creates missing folders and sets the owner and permissions where they differ.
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
.\Set-SiteSubfolderPermission.ps1 -RootPath D:\wwwroot\Main -FolderName AVScan
.EXAMPLE
.\Set-SiteSubfolderPermission.ps1 -RootPath D:\wwwroot\Main -FolderName AVScan -SiteFilter 'Contoso-*' -Apply -WhatIf
.EXAMPLE
.\Set-SiteSubfolderPermission.ps1 -RootPath D:\wwwroot\Main -FolderName AVScan -ComputerName (Get-Content .\servers.txt) |
    Where-Object { $_.Result -ne 'Compliant' }
.EXAMPLE
.\Set-SiteSubfolderPermission.ps1 -RootPath D:\wwwroot\Main -FolderName AVScan -ComputerName web01, web02 -UseSSL -Apply
#>
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Check')]
[OutputType([pscustomobject])]
param(
    [Parameter(Mandatory)]
    [ValidateScript({ [System.IO.Path]::IsPathRooted($_) })]
    [string]$RootPath,

    [Parameter(Mandatory)]
    [ValidatePattern('^(?!\.+$)[^\\/:*?"<>|]+$')]
    [string]$FolderName,

    [ValidateNotNullOrEmpty()]
    [string]$SiteFilter = '*',

    [Parameter(ParameterSetName = 'Check')]
    [switch]$Check,

    [Parameter(Mandatory, ParameterSetName = 'Apply')]
    [switch]$Apply,

    [string[]]$ComputerName,

    [pscredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [System.Management.Automation.Remoting.PSSessionOption]$SessionOption
)

$ErrorActionPreference = 'Stop'

function Write-VerboseLog {
    param([string]$Message)
    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
}

function Invoke-ScriptOnServer {
    # Runs this script on the -ComputerName servers over PowerShell remoting and returns their rows.
    # Every variable starts with Remoting so it cannot clash with the script's own (dynamic scoping).
    param(
        [System.Management.Automation.InvocationInfo]$RemotingInvocation,
        [System.Collections.IDictionary]$RemotingBound
    )

    $RemotingScript = $RemotingInvocation.MyCommand
    $RemotingFailures = New-Object System.Collections.Generic.List[string]
    $RemotingFailedComputers = New-Object System.Collections.Generic.List[string]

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
    if ($WhatIfPreference -and $RemotingScript.Parameters.ContainsKey('WhatIf')) {
        $RemotingForward['WhatIf'] = $true
    }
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

    $RemotingThrottle = 64
    $RemotingSessionParameters = @{}
    foreach ($RemotingKey in 'Credential', 'UseSSL', 'ConfigurationName', 'SessionOption') {
        if ($RemotingBound.ContainsKey($RemotingKey)) {
            $RemotingSessionParameters[$RemotingKey] = $RemotingBound[$RemotingKey]
        }
    }
    if (-not $RemotingSessionParameters.ContainsKey('SessionOption')) {
        $RemotingSessionParameters['SessionOption'] = New-PSSessionOption -OperationTimeout 0
    }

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
        $RemotingOpened = @()
        $RemotingOpenErrors = @()
        $RemotingNameOf = @{}
        if ($RemotingServers.Count -gt 0) {
            Write-VerboseLog "Connecting to $($RemotingServers -join ', ')"
            try {
                $RemotingOpened = @(New-PSSession -ComputerName $RemotingServers.ToArray() -ThrottleLimit $RemotingThrottle @RemotingSessionParameters -ErrorAction SilentlyContinue -ErrorVariable RemotingOpenErrors)
            }
            catch {
                $RemotingOpenErrors = @($_)
            }
            foreach ($RemotingSession in $RemotingOpened) {
                $RemotingSessions.Add($RemotingSession)
            }
        }
        if ($RemotingOpened.Count -gt 0) {
            Invoke-Command -Session $RemotingOpened -ScriptBlock $RemotingHostName -ThrottleLimit $RemotingThrottle -ErrorAction SilentlyContinue |
                ForEach-Object { $RemotingNameOf[$_.PSComputerName] = "$_" }
        }
        foreach ($RemotingName in $RemotingServers) {
            $RemotingHost = $RemotingName
            try {
                $RemotingSession = $RemotingOpened | Where-Object { $_.ComputerName -eq $RemotingName } | Select-Object -First 1
                if (-not $RemotingSession) {
                    $RemotingReason = "Could not connect to $RemotingName."
                    foreach ($RemotingError in @($RemotingOpenErrors)) {
                        $RemotingTarget = $RemotingError.TargetObject
                        if ($RemotingTarget -and $RemotingTarget.PSObject.Properties['ConnectionInfo']) {
                            $RemotingTarget = $RemotingTarget.ConnectionInfo.ComputerName
                        }
                        if ("$RemotingTarget" -eq $RemotingName -or @($RemotingOpenErrors).Count -eq 1) {
                            $RemotingReason = $RemotingError.Exception.Message
                            break
                        }
                    }
                    throw $RemotingReason
                }
                if (-not $RemotingNameOf[$RemotingName]) {
                    throw "$RemotingName did not return its computer name."
                }
                $RemotingHost = $RemotingNameOf[$RemotingName]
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
            Invoke-Command -Session $RemotingGroup -ScriptBlock $RemotingRun -ArgumentList $RemotingFolder, $RemotingScript.Name, $RemotingText, $RemotingForward -ThrottleLimit $RemotingThrottle -ErrorAction SilentlyContinue -ErrorVariable RemotingErrors |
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
        throw "Run this script as administrator (elevated) on $env:COMPUTERNAME to use -Apply."
    }
}

function Get-AccountName {
    # The account's name for messages; the SID itself when it can't be translated.
    param([string]$Sid)
    try {
        (New-Object System.Security.Principal.SecurityIdentifier -ArgumentList $Sid).Translate([System.Security.Principal.NTAccount]).Value
    }
    catch {
        $Sid
    }
}

function Get-AccessRuleKey {
    # One comparable text per access entry.
    param([System.Security.AccessControl.FileSystemAccessRule]$Rule)
    '{0}|{1}|{2}|{3}|{4}' -f $Rule.AccessControlType, $Rule.IdentityReference.Value, [int]$Rule.FileSystemRights, [int]$Rule.InheritanceFlags, [int]$Rule.PropagationFlags
}

function Format-AccessRule {
    param([System.Security.AccessControl.FileSystemAccessRule]$Rule)
    '{0} {1}: {2}' -f $Rule.AccessControlType, (Get-AccountName -Sid $Rule.IdentityReference.Value), $Rule.FileSystemRights
}

function Get-BaselineSecurity {
    # A new security descriptor holding only the baseline owner and entries, with inheritance off.
    param([string]$OwnerSid, [hashtable[]]$Access)
    $Security = New-Object System.Security.AccessControl.DirectorySecurity
    $Security.SetOwner((New-Object System.Security.Principal.SecurityIdentifier -ArgumentList $OwnerSid))
    $Security.SetAccessRuleProtection($true, $false)
    foreach ($Entry in $Access) {
        $Identity = New-Object System.Security.Principal.SecurityIdentifier -ArgumentList $Entry.Sid
        $Rule = New-Object System.Security.AccessControl.FileSystemAccessRule -ArgumentList @(
            $Identity,
            $Entry.Rights,
            ([System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'),
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        $Security.AddAccessRule($Rule)
    }
    $Security
}

function Get-SecurityDifference {
    # The differences between the folder and the baseline, as text; none when it matches.
    param([string]$Path, [System.Security.AccessControl.DirectorySecurity]$Baseline)
    $Sections = [System.Security.AccessControl.AccessControlSections]'Owner, Access'
    $SidType = [System.Security.Principal.SecurityIdentifier]
    $Current = New-Object System.Security.AccessControl.DirectorySecurity -ArgumentList $Path, $Sections
    $Differences = New-Object System.Collections.Generic.List[string]

    $WantedOwner = $Baseline.GetOwner($SidType).Value
    $CurrentOwner = $Current.GetOwner($SidType)
    if ($null -eq $CurrentOwner -or $CurrentOwner.Value -ne $WantedOwner) {
        $Differences.Add("owner is $(Get-AccountName -Sid "$CurrentOwner"), not $(Get-AccountName -Sid $WantedOwner)")
    }
    if (-not $Current.AreAccessRulesProtected) {
        $Differences.Add('inheritance is on')
    }

    $WantedRules = @($Baseline.GetAccessRules($true, $false, $SidType))
    $CurrentRules = @($Current.GetAccessRules($true, $true, $SidType))
    $WantedKeys = @($WantedRules | ForEach-Object { Get-AccessRuleKey -Rule $_ })
    $CurrentKeys = @($CurrentRules | Where-Object { -not $_.IsInherited } | ForEach-Object { Get-AccessRuleKey -Rule $_ })
    foreach ($Rule in $WantedRules) {
        if ($CurrentKeys -notcontains (Get-AccessRuleKey -Rule $Rule)) {
            $Differences.Add("missing entry ($(Format-AccessRule -Rule $Rule))")
        }
    }
    $InheritedCount = @($CurrentRules | Where-Object { $_.IsInherited }).Count
    if ($InheritedCount -gt 0) {
        $Differences.Add("$InheritedCount inherited entry(ies)")
    }
    foreach ($Rule in $CurrentRules) {
        if (-not $Rule.IsInherited -and $WantedKeys -notcontains (Get-AccessRuleKey -Rule $Rule)) {
            $Differences.Add("extra entry ($(Format-AccessRule -Rule $Rule))")
        }
    }
    $Differences.ToArray()
}

function Write-FolderSecurity {
    # Writes the owner and the access list in one call; group and audit settings are not touched.
    param([string]$Path, [System.Security.AccessControl.DirectorySecurity]$Security)
    $FolderInfo = New-Object System.IO.DirectoryInfo -ArgumentList $Path
    if ('System.IO.FileSystemAclExtensions' -as [type]) {
        # PowerShell 7: DirectoryInfo has no SetAccessControl method of its own.
        [System.IO.FileSystemAclExtensions]::SetAccessControl($FolderInfo, $Security)
    }
    else {
        $FolderInfo.SetAccessControl($Security)
    }
}

# The baseline. Well-known SIDs, so it works in any display language.
$BaselineOwnerSid = 'S-1-5-32-544'
$BaselineAccess = @(
    @{ Sid = 'S-1-5-18'; Rights = [System.Security.AccessControl.FileSystemRights]::FullControl }
    @{ Sid = 'S-1-5-32-544'; Rights = [System.Security.AccessControl.FileSystemRights]::FullControl }
    @{ Sid = 'S-1-5-32-545'; Rights = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute }
    @{ Sid = 'S-1-5-32-568'; Rights = [System.Security.AccessControl.FileSystemRights]'Modify, DeleteSubdirectoriesAndFiles' }
)

$ApplyChanges = $Apply.IsPresent
Write-VerboseLog "Mode: $(if ($ApplyChanges) { 'Apply' } else { 'Check' }) (Check given: $($Check.IsPresent)). Root '$RootPath', site filter '$SiteFilter', folder '$FolderName'."

if (-not [System.IO.Directory]::Exists($RootPath)) {
    throw "The root folder '$RootPath' was not found on $env:COMPUTERNAME."
}
$SiteFolders = @([System.IO.Directory]::GetDirectories($RootPath, $SiteFilter) | Sort-Object)
Write-VerboseLog "$($SiteFolders.Count) site folder(s) match."

if ($SiteFolders.Count -eq 0) {
    [pscustomobject]@{
        Date         = "$(Get-Date)"
        ComputerName = $env:COMPUTERNAME
        Path         = $RootPath
        Result       = 'NA'
        Compliant    = $null
        Changed      = $false
        Message      = "No folder under '$RootPath' matches '$SiteFilter'."
    }
    return
}

$AdminChecked = $false
$FailedPaths = New-Object System.Collections.Generic.List[string]

foreach ($SiteFolder in $SiteFolders) {
    $TargetPath = Join-Path $SiteFolder $FolderName
    $Result = 'Compliant'
    $Compliant = $null
    $Changed = $false
    $Message = 'The folder exists with the baseline owner and permissions.'
    $RunApply = $false

    try {
        $Baseline = Get-BaselineSecurity -OwnerSid $BaselineOwnerSid -Access $BaselineAccess
        $FolderExists = [System.IO.Directory]::Exists($TargetPath)
        if ($FolderExists) {
            $Differences = @(Get-SecurityDifference -Path $TargetPath -Baseline $Baseline)
        }
        else {
            $Differences = @('the folder does not exist')
        }
        $Compliant = $Differences.Count -eq 0
        $DifferenceText = $Differences -join '; '

        if (-not $Compliant) {
            Write-VerboseLog "${TargetPath}: $DifferenceText"
            if (-not $ApplyChanges) {
                $Result = 'NonCompliant'
                $Message = "Not compliant: $DifferenceText. Run with -Apply to fix."
            }
            elseif ($PSCmdlet.ShouldProcess($TargetPath, 'Create the folder if missing and set the baseline owner and permissions')) {
                $RunApply = $true
            }
            elseif ($WhatIfPreference) {
                $Result = 'Pending'
                $Message = "WhatIf: would fix: $DifferenceText."
            }
            else {
                $Result = 'Pending'
                $Message = 'Skipped: not confirmed.'
            }
        }
    }
    catch {
        $Result = 'Failed'
        $Message = $_.Exception.Message
        $FailedPaths.Add($TargetPath)
    }

    if ($RunApply) {
        if (-not $AdminChecked) {
            # Outside the try: without elevation the whole run stops here, before any change.
            Assert-Administrator
            $AdminChecked = $true
        }
        try {
            if (-not $FolderExists) {
                [void][System.IO.Directory]::CreateDirectory($TargetPath)
                $Changed = $true
            }
            Write-FolderSecurity -Path $TargetPath -Security $Baseline
            $Changed = $true
            $Remaining = @(Get-SecurityDifference -Path $TargetPath -Baseline $Baseline)
            $Compliant = $Remaining.Count -eq 0
            if (-not $Compliant) {
                throw "Still not compliant after the change: $($Remaining -join '; ')."
            }
            $Result = 'Fixed'
            $Message = "Fixed: $DifferenceText."
        }
        catch {
            $Result = 'Failed'
            $Message = $_.Exception.Message
            $FailedPaths.Add($TargetPath)
        }
    }

    [pscustomobject]@{
        Date         = "$(Get-Date)"
        ComputerName = $env:COMPUTERNAME
        Path         = $TargetPath
        Result       = $Result
        Compliant    = $Compliant
        Changed      = $Changed
        Message      = $Message
    }
}

if ($FailedPaths.Count -gt 0) {
    throw "$($FailedPaths.Count) folder(s) failed on ${env:COMPUTERNAME}: $($FailedPaths -join ', '). See the Failed rows."
}
