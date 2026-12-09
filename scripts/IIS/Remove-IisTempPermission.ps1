#requires -Version 5.1

<#
.SYNOPSIS
Removes explicit IIS_IUSRS allow permissions from the Windows Temp folder.
.DESCRIPTION
Removes explicit IIS_IUSRS allow entries from %windir%\Temp. Deny entries, other accounts,
the owner and the audit settings are not touched. If the permission is inherited, the script
stops without making changes; fix it on the parent folder instead.

Returns one object: Date, ComputerName, Path, Result (Fixed, NA when there was nothing to
remove, or Pending under -WhatIf or when not confirmed), Changed, RemovedRules,
PreviousAccessSddl and Message. PreviousAccessSddl is the folder's access list before the
change; to undo, load it with SetSecurityDescriptorSddlForm.

Application pools that do not load a user profile use this folder as their TEMP folder. They
keep the access that the Users group has, but an application that lists the folder's contents
can fail after the change. Needs an elevated session, also for -WhatIf: reading the folder's
permissions already requires it.
.EXAMPLE
.\Remove-IisTempPermission.ps1 -WhatIf
.EXAMPLE
.\Remove-IisTempPermission.ps1
#>
[CmdletBinding(SupportsShouldProcess)]
[OutputType([pscustomobject])]
param()

$ErrorActionPreference = 'Stop'

function Write-VerboseLog {
    # Verbose text with the date and computer name, so logs from several servers can be merged.
    param([string]$Message)
    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
}

function Assert-Administrator {
    # Throws unless this session is elevated.
    $Principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Run this script as administrator (elevated) on $env:COMPUTERNAME."
    }
}

function Get-AccessSecurity {
    # Only the access section, so saving it cannot rewrite the owner, group or audit rules.
    param([string]$Path)
    New-Object System.Security.AccessControl.DirectorySecurity -ArgumentList $Path, ([System.Security.AccessControl.AccessControlSections]::Access)
}

function Get-GroupAllowRule {
    param([System.Security.AccessControl.DirectorySecurity]$Security, [string]$Sid)
    @(
        $Security.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
            Where-Object {
                $_.IdentityReference.Value -eq $Sid -and
                $_.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow
            }
    )
}

$FolderPath = Join-Path $env:windir 'Temp'
$GroupSid = 'S-1-5-32-568'
# Reading the folder's access list already needs elevation, so this check comes before -WhatIf.
Assert-Administrator
$FolderSecurity = Get-AccessSecurity -Path $FolderPath
$AllowRules = Get-GroupAllowRule -Security $FolderSecurity -Sid $GroupSid
$PreviousSddl = $FolderSecurity.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
$RuleTexts = @($AllowRules | ForEach-Object {
        'Allow {0} (inheritance: {1}; propagation: {2})' -f $_.FileSystemRights, $_.InheritanceFlags, $_.PropagationFlags
    })
Write-VerboseLog "$FolderPath has $($AllowRules.Count) IIS_IUSRS allow rule(s)."

$Result = 'NA'
$Changed = $false
$Message = 'IIS_IUSRS has no allow permissions on the folder.'
$RemovedRules = @()

if ($AllowRules.Count -gt 0) {
    if (@($AllowRules | Where-Object { $_.IsInherited }).Count -gt 0) {
        throw "IIS_IUSRS has inherited allow permissions on '$FolderPath'. Remove them at the parent folder; no changes were made."
    }

    if ($PSCmdlet.ShouldProcess($FolderPath, 'Remove explicit IIS_IUSRS allow permissions')) {
        foreach ($AccessRule in $AllowRules) {
            [void]$FolderSecurity.RemoveAccessRuleSpecific($AccessRule)
        }
        $FolderInfo = New-Object System.IO.DirectoryInfo -ArgumentList $FolderPath
        if ('System.IO.FileSystemAclExtensions' -as [type]) {
            # PowerShell 7: DirectoryInfo has no SetAccessControl method of its own.
            [System.IO.FileSystemAclExtensions]::SetAccessControl($FolderInfo, $FolderSecurity)
        }
        else {
            $FolderInfo.SetAccessControl($FolderSecurity)
        }

        $RemainingRules = Get-GroupAllowRule -Security (Get-AccessSecurity -Path $FolderPath) -Sid $GroupSid
        if ($RemainingRules.Count -gt 0) {
            throw "IIS_IUSRS still has allow permissions on '$FolderPath' after updating the access list."
        }
        $Result = 'Fixed'
        $Changed = $true
        $RemovedRules = $RuleTexts
        $Message = "Removed $($RuleTexts.Count) explicit IIS_IUSRS allow rule(s)."
    }
    elseif ($WhatIfPreference) {
        $Result = 'Pending'
        $Message = "WhatIf: would remove $($RuleTexts.Count) explicit IIS_IUSRS allow rule(s): $($RuleTexts -join '; ')"
    }
    else {
        $Result = 'Pending'
        $Message = 'Skipped: not confirmed.'
    }
}

[pscustomobject]@{
    Date               = "$(Get-Date)"
    ComputerName       = $env:COMPUTERNAME
    Path               = $FolderPath
    Result             = $Result
    Changed            = $Changed
    RemovedRules       = $RemovedRules
    PreviousAccessSddl = $PreviousSddl
    Message            = $Message
}
