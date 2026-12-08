#requires -Version 5.1

<#
.SYNOPSIS
Removes explicit IIS_IUSRS allow permissions from C:\Windows\Temp.
.DESCRIPTION
Removes explicit IIS_IUSRS allow entries from C:\Windows\Temp. Deny entries and
other accounts are not changed. If the permission is inherited, the script stops
without making changes; fix it on the parent folder instead. Run as administrator.
Returns Date, Computername, and Result (Fixed, or NA when there was nothing to remove).
.EXAMPLE
.\Remove-IisTempPermission.ps1 -WhatIf
.EXAMPLE
.\Remove-IisTempPermission.ps1
#>
[CmdletBinding(SupportsShouldProcess)]
[OutputType([pscustomobject])]
param()

$FolderPath = 'C:\Windows\Temp'
$GroupSid = 'S-1-5-32-568'
$FolderAcl = Get-Acl -LiteralPath $FolderPath -ErrorAction Stop
$AllowRules = @(
    $FolderAcl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
        Where-Object {
            $_.IdentityReference.Value -eq $GroupSid -and
            $_.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow
        }
)

$Result = 'NA'
if ($AllowRules.Count -gt 0) {
    if (@($AllowRules | Where-Object { $_.IsInherited }).Count -gt 0) {
        throw "IIS_IUSRS has inherited allow permissions on '$FolderPath'. Remove them at the parent folder; no changes were made."
    }

    if (-not $PSCmdlet.ShouldProcess($FolderPath, 'Remove explicit IIS_IUSRS allow permissions')) {
        return
    }

    foreach ($AccessRule in $AllowRules) {
        $FolderAcl.RemoveAccessRuleSpecific($AccessRule)
    }
    Set-Acl -LiteralPath $FolderPath -AclObject $FolderAcl -ErrorAction Stop

    $UpdatedAcl = Get-Acl -LiteralPath $FolderPath -ErrorAction Stop
    $RemainingRules = @(
        $UpdatedAcl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
            Where-Object {
                $_.IdentityReference.Value -eq $GroupSid -and
                $_.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow
            }
    )
    if ($RemainingRules.Count -gt 0) {
        throw "IIS_IUSRS still has allow permissions on '$FolderPath' after updating the ACL."
    }
    $Result = 'Fixed'
}

[pscustomobject]@{
    Date         = Get-Date
    Computername = $env:COMPUTERNAME
    Result       = $Result
}