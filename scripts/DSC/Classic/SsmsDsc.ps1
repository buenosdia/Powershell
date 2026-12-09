#requires -Version 5.1

<#
.SYNOPSIS
DSC configuration that manages SQL Server Management Studio (SSMS) on a Windows node.
.DESCRIPTION
Defines the classic DSC configuration SsmsDsc (Windows PowerShell 5.1). Dot-source this
file, call SsmsDsc to compile a .mof, and apply it with Start-DscConfiguration.

Uses only the built-in PSDesiredStateConfiguration Script resource. It runs
Install-Ssms.ps1 and Uninstall-Ssms.ps1 (scripts/Applications in this repo), which must
be copied to -ScriptsPath on the target node. The scripts run as SYSTEM, so that folder
must be writable by administrators only; a folder under C:\Program Files is, one under
C:\ProgramData is not.

With -KeepUpdated the node needs internet access for the version lookup. When the lookup
fails, the test reports the installed SSMS as compliant, with a warning.
.PARAMETER ComputerName
Node name(s) to compile a .mof for. Default: localhost.
.PARAMETER ScriptsPath
Local folder on the target node containing Install-Ssms.ps1 and Uninstall-Ssms.ps1.
.PARAMETER Ensure
Desired state: Present (default) or Absent.
.PARAMETER KeepUpdated
When -Ensure is Present, fail TestScript on older builds and upgrade in SetScript.
Off by default.
.PARAMETER MajorVersion
Major release branch of SSMS (21 or later). Default: 22.
.EXAMPLE
. .\SsmsDsc.ps1
SsmsDsc -ComputerName SQL01 -ScriptsPath 'C:\Program Files\AppScripts' -MajorVersion 22 -KeepUpdated -OutputPath 'C:\Dsc\Ssms'
Start-DscConfiguration -Path 'C:\Dsc\Ssms' -ComputerName SQL01 -Wait -Verbose
.EXAMPLE
. .\SsmsDsc.ps1
SsmsDsc -ComputerName SQL01 -ScriptsPath 'C:\Program Files\AppScripts' -MajorVersion 22 -Ensure Absent -OutputPath 'C:\Dsc\Ssms'
Start-DscConfiguration -Path 'C:\Dsc\Ssms' -ComputerName SQL01 -Wait -Verbose
#>
Configuration SsmsDsc {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSReviewUnusedParameter', '',
        Justification = 'Parameters are used inside the Node block, which this rule does not scan.'
    )]
    param(
        [ValidateNotNullOrEmpty()]
        [string[]]$ComputerName = 'localhost',

        [Parameter(Mandatory = $true)]
        [ValidatePattern('^[A-Za-z]:\\')]
        [string]$ScriptsPath,

        [ValidateSet('Present', 'Absent')]
        [string]$Ensure = 'Present',

        [switch]$KeepUpdated,

        [ValidateRange(21, 99)]
        [int]$MajorVersion = 22
    )

    Import-DscResource -ModuleName PSDesiredStateConfiguration

    $InstallScriptPath = [System.IO.Path]::Combine($ScriptsPath, 'Install-Ssms.ps1')
    $UninstallScriptPath = [System.IO.Path]::Combine($ScriptsPath, 'Uninstall-Ssms.ps1')
    $KeepUpdatedText = [string][bool]$KeepUpdated

    Node $ComputerName {
        if ($Ensure -eq 'Present') {
            Script SSMS {
                GetScript  = {
                    if (-not (Test-Path -LiteralPath $using:InstallScriptPath)) {
                        throw "Install-Ssms.ps1 not found at $($using:InstallScriptPath)."
                    }
                    $Arguments = @{ MajorVersion = $using:MajorVersion; WhatIf = $true }
                    if ($using:KeepUpdatedText -eq 'True') {
                        $Arguments.Upgrade = $true
                    }
                    $State = & $using:InstallScriptPath @Arguments | Select-Object -First 1
                    @{ Result = "Installed=$($State.InstalledVersion); Latest=$($State.LatestVersion); UpToDate=$($State.UpToDate)" }
                }
                TestScript = {
                    if (-not (Test-Path -LiteralPath $using:InstallScriptPath)) {
                        throw "Install-Ssms.ps1 not found at $($using:InstallScriptPath)."
                    }
                    $Arguments = @{ MajorVersion = $using:MajorVersion; WhatIf = $true }
                    if ($using:KeepUpdatedText -eq 'True') {
                        $Arguments.Upgrade = $true
                    }
                    $State = & $using:InstallScriptPath @Arguments | Select-Object -First 1
                    if (-not $State.InstalledVersion) {
                        Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] SSMS is not installed."
                        return $false
                    }
                    # UpToDate is empty when the latest version could not be looked up; only a known older version fails.
                    if ($using:KeepUpdatedText -eq 'True' -and $false -eq $State.UpToDate) {
                        Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] SSMS is at $($State.InstalledVersion), latest is $($State.LatestVersion)."
                        return $false
                    }
                    $true
                }
                SetScript  = {
                    $ErrorActionPreference = 'Stop'
                    if (-not (Test-Path -LiteralPath $using:InstallScriptPath)) {
                        throw "Install-Ssms.ps1 not found at $($using:InstallScriptPath)."
                    }
                    $Arguments = @{ MajorVersion = $using:MajorVersion; Confirm = $false }
                    if ($using:KeepUpdatedText -eq 'True') {
                        $Arguments.Upgrade = $true
                    }
                    $Result = & $using:InstallScriptPath @Arguments | Select-Object -First 1
                    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] SSMS: $($Result.Message)"
                    if ($Result.RebootRequired) {
                        Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] SSMS requires a reboot."
                        Set-Variable -Name DSCMachineStatus -Scope Global -Value 1
                    }
                }
            }
        }
        else {
            Script SSMS {
                GetScript  = {
                    if (-not (Test-Path -LiteralPath $using:UninstallScriptPath)) {
                        throw "Uninstall-Ssms.ps1 not found at $($using:UninstallScriptPath)."
                    }
                    $State = & $using:UninstallScriptPath -MajorVersion $using:MajorVersion -WhatIf | Select-Object -First 1
                    @{ Result = "Installed=$($State.Installed); Version=$($State.PreviousVersion)" }
                }
                TestScript = {
                    if (-not (Test-Path -LiteralPath $using:UninstallScriptPath)) {
                        throw "Uninstall-Ssms.ps1 not found at $($using:UninstallScriptPath)."
                    }
                    $State = & $using:UninstallScriptPath -MajorVersion $using:MajorVersion -WhatIf | Select-Object -First 1
                    if ($State.Installed) {
                        Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] SSMS $($State.PreviousVersion) is installed and should be absent."
                        return $false
                    }
                    $true
                }
                SetScript  = {
                    $ErrorActionPreference = 'Stop'
                    if (-not (Test-Path -LiteralPath $using:UninstallScriptPath)) {
                        throw "Uninstall-Ssms.ps1 not found at $($using:UninstallScriptPath)."
                    }
                    $Result = & $using:UninstallScriptPath -MajorVersion $using:MajorVersion -Confirm:$false | Select-Object -First 1
                    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] SSMS: $($Result.Message)"
                    if ($Result.RebootRequired) {
                        Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] SSMS uninstall requires a reboot."
                        Set-Variable -Name DSCMachineStatus -Scope Global -Value 1
                    }
                }
            }
        }
    }
}
