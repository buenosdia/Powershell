#requires -Version 5.1

<#
.SYNOPSIS
DSC configuration that manages Notepad++ (64-bit) on a Windows node.
.DESCRIPTION
Defines the classic DSC configuration NotepadPlusPlusDsc (Windows PowerShell 5.1). Dot-source this
file, call NotepadPlusPlusDsc to compile a .mof, and apply it with Start-DscConfiguration.

Uses only the built-in PSDesiredStateConfiguration Script resource. It runs
Install-NotepadPlusPlus.ps1 and Uninstall-NotepadPlusPlus.ps1 (scripts/Applications in this repo), which must
be copied to -ScriptsPath on the target node. The scripts run as SYSTEM, so that folder
must be writable by administrators only; a folder under C:\Program Files is, one under
C:\ProgramData is not.

With -KeepUpdated the node needs internet access for the version lookup. When the lookup
fails, the test reports the installed Notepad++ as compliant, with a warning.
.PARAMETER ComputerName
Node name(s) to compile a .mof for. Default: localhost.
.PARAMETER ScriptsPath
Local folder on the target node containing Install-NotepadPlusPlus.ps1 and Uninstall-NotepadPlusPlus.ps1.
.PARAMETER Ensure
Desired state: Present (default) or Absent.
.PARAMETER KeepUpdated
When -Ensure is Present, fail TestScript on older installations and upgrade in SetScript.
Off by default.
.PARAMETER NoUpdater
Pass /noUpdater to the Notepad++ installer to disable its built-in WinGUp updater.
.EXAMPLE
. .\NotepadPlusPlusDsc.ps1
NotepadPlusPlusDsc -ComputerName APP01 -ScriptsPath 'C:\Program Files\AppScripts' -KeepUpdated -OutputPath 'C:\Dsc\NotepadPlusPlus'
Start-DscConfiguration -Path 'C:\Dsc\NotepadPlusPlus' -ComputerName APP01 -Wait -Verbose
.EXAMPLE
. .\NotepadPlusPlusDsc.ps1
NotepadPlusPlusDsc -ComputerName APP01 -ScriptsPath 'C:\Program Files\AppScripts' -Ensure Absent -OutputPath 'C:\Dsc\NotepadPlusPlus'
Start-DscConfiguration -Path 'C:\Dsc\NotepadPlusPlus' -ComputerName APP01 -Wait -Verbose
#>
Configuration NotepadPlusPlusDsc {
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

        [switch]$NoUpdater
    )

    Import-DscResource -ModuleName PSDesiredStateConfiguration

    $InstallScriptPath = [System.IO.Path]::Combine($ScriptsPath, 'Install-NotepadPlusPlus.ps1')
    $UninstallScriptPath = [System.IO.Path]::Combine($ScriptsPath, 'Uninstall-NotepadPlusPlus.ps1')
    $KeepUpdatedText = [string][bool]$KeepUpdated
    $NoUpdaterText = [string][bool]$NoUpdater

    Node $ComputerName {
        if ($Ensure -eq 'Present') {
            Script NotepadPlusPlus {
                GetScript  = {
                    if (-not (Test-Path -LiteralPath $using:InstallScriptPath)) {
                        throw "Install-NotepadPlusPlus.ps1 not found at $($using:InstallScriptPath)."
                    }
                    $Arguments = @{ WhatIf = $true }
                    if ($using:KeepUpdatedText -eq 'True') {
                        $Arguments.Upgrade = $true
                    }
                    $State = & $using:InstallScriptPath @Arguments | Select-Object -First 1
                    @{ Result = "Installed=$($State.InstalledVersion); Latest=$($State.LatestVersion); UpToDate=$($State.UpToDate)" }
                }
                TestScript = {
                    if (-not (Test-Path -LiteralPath $using:InstallScriptPath)) {
                        throw "Install-NotepadPlusPlus.ps1 not found at $($using:InstallScriptPath)."
                    }
                    $Arguments = @{ WhatIf = $true }
                    if ($using:KeepUpdatedText -eq 'True') {
                        $Arguments.Upgrade = $true
                    }
                    $State = & $using:InstallScriptPath @Arguments | Select-Object -First 1
                    if (-not $State.InstalledVersion) {
                        Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] Notepad++ is not installed."
                        return $false
                    }
                    # UpToDate is empty when the latest version could not be looked up; only a known older version fails.
                    if ($using:KeepUpdatedText -eq 'True' -and $false -eq $State.UpToDate) {
                        Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] Notepad++ is at $($State.InstalledVersion), latest is $($State.LatestVersion)."
                        return $false
                    }
                    $true
                }
                SetScript  = {
                    $ErrorActionPreference = 'Stop'
                    if (-not (Test-Path -LiteralPath $using:InstallScriptPath)) {
                        throw "Install-NotepadPlusPlus.ps1 not found at $($using:InstallScriptPath)."
                    }
                    $Arguments = @{ Confirm = $false }
                    if ($using:KeepUpdatedText -eq 'True') {
                        $Arguments.Upgrade = $true
                    }
                    if ($using:NoUpdaterText -eq 'True') {
                        $Arguments.NoUpdater = $true
                    }
                    $Result = & $using:InstallScriptPath @Arguments | Select-Object -First 1
                    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] Notepad++: $($Result.Message)"
                    if ($Result.RebootRequired) {
                        Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] Notepad++ requires a reboot."
                        Set-Variable -Name DSCMachineStatus -Scope Global -Value 1
                    }
                }
            }
        }
        else {
            Script NotepadPlusPlus {
                GetScript  = {
                    if (-not (Test-Path -LiteralPath $using:UninstallScriptPath)) {
                        throw "Uninstall-NotepadPlusPlus.ps1 not found at $($using:UninstallScriptPath)."
                    }
                    $State = & $using:UninstallScriptPath -WhatIf | Select-Object -First 1
                    @{ Result = "Installed=$($State.Installed); Version=$($State.PreviousVersion)" }
                }
                TestScript = {
                    if (-not (Test-Path -LiteralPath $using:UninstallScriptPath)) {
                        throw "Uninstall-NotepadPlusPlus.ps1 not found at $($using:UninstallScriptPath)."
                    }
                    $State = & $using:UninstallScriptPath -WhatIf | Select-Object -First 1
                    if ($State.Installed) {
                        Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] Notepad++ $($State.PreviousVersion) is installed and should be absent."
                        return $false
                    }
                    $true
                }
                SetScript  = {
                    $ErrorActionPreference = 'Stop'
                    if (-not (Test-Path -LiteralPath $using:UninstallScriptPath)) {
                        throw "Uninstall-NotepadPlusPlus.ps1 not found at $($using:UninstallScriptPath)."
                    }
                    $Result = & $using:UninstallScriptPath -Confirm:$false | Select-Object -First 1
                    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] Notepad++: $($Result.Message)"
                    if ($Result.RebootRequired) {
                        Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] Notepad++ uninstall requires a reboot."
                        Set-Variable -Name DSCMachineStatus -Scope Global -Value 1
                    }
                }
            }
        }
    }
}
