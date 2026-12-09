#requires -Version 5.1

<#
.SYNOPSIS
Installs Google Chrome (64-bit Enterprise MSI) from Google's official download URL.
.DESCRIPTION
Installs the machine-wide 64-bit Chrome Enterprise MSI silently when Chrome is missing. An
existing installation is left alone unless -Upgrade or -UpgradeOnly is given. Run as
administrator on 64-bit (x64) Windows; -WhatIf works without elevation.

The MSI must carry a valid Authenticode signature from Google LLC before msiexec runs.
Google's version API is queried only when an install or upgrade is requested; under -WhatIf
nothing is downloaded. The published MSI can be one build behind the version API: the MSI's
own version is read after the download and msiexec is skipped when it is not newer.

With -InstallerPath no version lookup is made, so -Upgrade always opens the MSI. If msiexec
fails, its log is kept in $env:TEMP and named in the error.

Returns one object: Date, ComputerName, Name, InstalledVersion (before), LatestVersion,
InstallerVersion, Version (after), UpToDate, Action (Installed, Updated, None or
NotInstalled), Changed, RebootRequired, Message, Source and Verification. LatestVersion and
UpToDate are empty when the latest version was not looked up.
.PARAMETER Upgrade
Also upgrade Chrome when an older version is already installed.
.PARAMETER UpgradeOnly
Upgrade an existing installation, but never install Chrome when it is missing.
.PARAMETER InstallerPath
Path to an already downloaded googlechromestandaloneenterprise64.msi, for servers without
internet access. The same signature check applies.
.PARAMETER Proxy
Proxy server URI for the version lookup and the download.
.PARAMETER ProxyCredential
Credential for -Proxy. Without it, your Windows credentials are offered to the proxy.
.PARAMETER TimeoutMinutes
How long to wait for msiexec before failing. Default: 60.
.EXAMPLE
.\Install-Chrome.ps1 -WhatIf
.EXAMPLE
.\Install-Chrome.ps1 -Upgrade -Proxy http://proxy.example.com:8080
.EXAMPLE
.\Install-Chrome.ps1 -InstallerPath D:\Media\googlechromestandaloneenterprise64.msi
#>
[CmdletBinding(SupportsShouldProcess)]
[OutputType([pscustomobject])]
param(
    [switch]$Upgrade,

    [switch]$UpgradeOnly,

    [ValidateNotNullOrEmpty()]
    [string]$InstallerPath,

    [uri]$Proxy,

    [pscredential]$ProxyCredential,

    [ValidateRange(1, 1440)]
    [int]$TimeoutMinutes = 60
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version 2.0

function Write-VerboseLog {
    # Verbose text with the date and computer name, so logs from several servers can be merged.
    param([string]$Message)
    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
}

$DownloadUrl = 'https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi'
$ChromeGuid = '{8A69D345-D564-463c-AFF1-A69D9E530f96}'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$OsArchitecture = $env:PROCESSOR_ARCHITEW6432
if (-not $OsArchitecture) {
    $OsArchitecture = $env:PROCESSOR_ARCHITECTURE
}
if ($OsArchitecture -ne 'AMD64') {
    throw "This script supports x64 Windows only (this machine is $OsArchitecture)."
}
if ($ProxyCredential -and -not $Proxy) {
    throw '-ProxyCredential requires -Proxy.'
}
if ($InstallerPath) {
    if (-not (Test-Path -LiteralPath $InstallerPath -PathType Leaf)) {
        throw "Chrome: -InstallerPath '$InstallerPath' was not found."
    }
    $InstallerPath = (Resolve-Path -LiteralPath $InstallerPath).ProviderPath
}

$WebParameters = @{ UseBasicParsing = $true }
if ($Proxy) {
    $WebParameters.Proxy = $Proxy
    if ($ProxyCredential) {
        $WebParameters.ProxyCredential = $ProxyCredential
    }
    else {
        # Most authenticating proxies accept the Windows logon (NTLM/Kerberos).
        $WebParameters.ProxyUseDefaultCredentials = $true
    }
}

function Assert-Administrator {
    $Principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script as administrator: installing Google Chrome requires it.'
    }
}

function ConvertTo-NormalizedVersion {
    param([string]$Text)

    if (-not $Text) {
        return $null
    }
    if ($Text -match '(\d+)\.(\d+)(\.(\d+))?(\.(\d+))?') {
        $Major = [int]$Matches[1]
        $Minor = [int]$Matches[2]
        $Build = if ($Matches[4]) { [int]$Matches[4] } else { 0 }
        $Revision = if ($Matches[6]) { [int]$Matches[6] } else { 0 }
        return [version]::new($Major, $Minor, $Build, $Revision)
    }
    $null
}

function Compare-AppVersion {
    param([string]$Left, [string]$Right)

    $LeftVersion = ConvertTo-NormalizedVersion -Text $Left
    $RightVersion = ConvertTo-NormalizedVersion -Text $Right
    if ($null -eq $LeftVersion -or $null -eq $RightVersion) {
        return $null
    }
    $LeftVersion.CompareTo($RightVersion)
}

function Assert-InstallerSignature {
    # Throws unless the file has a valid Authenticode signature from the expected organization.
    param([string]$Path, [string]$Organization)

    $Signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($Signature.Status -ne 'Valid') {
        throw "The installer signature is $($Signature.Status) ($($Signature.StatusMessage)). Nothing was installed."
    }
    $Pattern = '(^|,\s*)O="?' + [regex]::Escape($Organization) + '"?(,|$)'
    if ($Signature.SignerCertificate.Subject -notmatch $Pattern) {
        throw "The installer is signed by '$($Signature.SignerCertificate.Subject)', expected $Organization. Nothing was installed."
    }
}

function Invoke-Installer {
    # Runs an installer, waits for it up to the timeout and returns its exit code. Retries while Windows Installer is busy (1618).
    param([string]$FilePath, [string]$ArgumentList, [int]$Minutes)

    $Attempt = 0
    while ($true) {
        $Attempt++
        Write-VerboseLog "Running $FilePath $ArgumentList"
        $Process = Start-Process -FilePath $FilePath -ArgumentList $ArgumentList -PassThru
        $null = $Process.Handle
        if (-not $Process.WaitForExit($Minutes * 60000)) {
            throw "$FilePath is still running after $Minutes minutes (process id $($Process.Id)). It was left running; check it before trying again."
        }
        $ExitCode = $Process.ExitCode
        Write-VerboseLog "$FilePath exited with code $ExitCode"
        if ($ExitCode -eq 1618 -and $Attempt -lt 5) {
            Write-Warning "Another installation is in progress (exit code 1618). Waiting 60 seconds; attempt $Attempt of 5."
            Start-Sleep -Seconds 60
            continue
        }
        return $ExitCode
    }
}

function Save-InstallerLog {
    # Moves an installer log to $env:TEMP so it survives the work folder cleanup; returns the new path.
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) {
        return '(no log was written)'
    }
    $KeptName = '{0}-{1:yyyyMMdd-HHmmss}.log' -f [System.IO.Path]::GetFileNameWithoutExtension($Path), (Get-Date)
    $KeptPath = Join-Path $env:TEMP $KeptName
    Move-Item -LiteralPath $Path -Destination $KeptPath -Force
    $KeptPath
}

function Get-InstalledChrome {
    # Google Update tracks the active browser version in pv; MSI DisplayVersion stays at the synthetic MSI version.
    $BestVersion = $null
    foreach ($View in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
        $BaseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $View)
        try {
            $ClientKey = $BaseKey.OpenSubKey("SOFTWARE\Google\Update\Clients\$ChromeGuid", $false)
            if ($null -ne $ClientKey) {
                try {
                    $ProductVersion = [string]$ClientKey.GetValue('pv', '')
                    if ($ProductVersion -and ($null -eq $BestVersion -or (Compare-AppVersion -Left $ProductVersion -Right $BestVersion) -gt 0)) {
                        $BestVersion = $ProductVersion
                    }
                }
                finally {
                    $ClientKey.Dispose()
                }
            }
        }
        finally {
            $BaseKey.Dispose()
        }
    }
    if (-not $BestVersion) {
        foreach ($Root in @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ }) {
            $Exe = Join-Path $Root 'Google\Chrome\Application\chrome.exe'
            if (Test-Path -LiteralPath $Exe) {
                $BestVersion = (Get-Item -LiteralPath $Exe).VersionInfo.ProductVersion
                break
            }
        }
    }
    $BestVersion
}

function Test-PerUserChrome {
    # True when the current user has a per-user Chrome, which this script does not manage.
    $UserKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("SOFTWARE\Google\Update\Clients\$ChromeGuid", $false)
    if ($null -eq $UserKey) {
        return $false
    }
    try {
        [bool]$UserKey.GetValue('pv', '')
    }
    finally {
        $UserKey.Dispose()
    }
}

function Get-LatestChromeVersion {
    $ApiUrl = 'https://versionhistory.googleapis.com/v1/chrome/platforms/win64/channels/stable/versions?pageSize=1'
    $History = Invoke-RestMethod -Uri $ApiUrl @WebParameters
    $LatestEntry = @($History.versions) | Select-Object -First 1
    if ($null -eq $LatestEntry -or -not $LatestEntry.version) {
        throw "could not read the latest win64 stable version from $ApiUrl."
    }
    [string]$LatestEntry.version
}

function Get-ChromeMsiVersion {
    # The Enterprise MSI's ProductVersion is synthetic; the browser version is in the summary Comments field.
    param([string]$Path)

    $Installer = $null
    $Summary = $null
    try {
        $Flags = [System.Reflection.BindingFlags]::GetProperty
        $Installer = New-Object -ComObject WindowsInstaller.Installer
        $Summary = $Installer.GetType().InvokeMember('SummaryInformation', $Flags, $null, $Installer, @($Path, 0))
        $Comments = [string]$Summary.GetType().InvokeMember('Property', $Flags, $null, $Summary, @(6))
        if ($Comments -match '(\d+\.\d+\.\d+\.\d+)') {
            return $Matches[1]
        }
    }
    catch {
        Write-VerboseLog "Chrome: the MSI version could not be read: $($_.Exception.Message)"
    }
    finally {
        foreach ($ComObject in @($Summary, $Installer)) {
            if ($null -ne $ComObject) {
                $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($ComObject)
            }
        }
    }
    $null
}

$InstalledVersion = Get-InstalledChrome
$IsInstalled = [bool]$InstalledVersion
$WantInstall = (-not $IsInstalled) -and (-not $UpgradeOnly)
$WantUpgrade = $IsInstalled -and ($Upgrade -or $UpgradeOnly)
if ($WantInstall -and (Test-PerUserChrome)) {
    Write-Warning 'Chrome: the current user has a per-user Chrome installation. This script manages the machine-wide installation only.'
}

# The latest version is looked up only when an install or upgrade was asked for.
$LatestVersion = $null
$LookupFailed = $false
if (($WantInstall -or $WantUpgrade) -and -not $InstallerPath) {
    try {
        $LatestVersion = Get-LatestChromeVersion
    }
    catch {
        if ($WantInstall -and -not $WhatIfPreference) {
            throw "Chrome: the latest version could not be looked up, so nothing was installed: $($_.Exception.Message)"
        }
        $LookupFailed = $true
        Write-Warning "Chrome: the latest version could not be looked up: $($_.Exception.Message)"
    }
}

$UpToDate = $null
if ($IsInstalled -and $LatestVersion) {
    $Comparison = Compare-AppVersion -Left $InstalledVersion -Right $LatestVersion
    if ($null -ne $Comparison) {
        $UpToDate = $Comparison -ge 0
    }
}
$NeedsAction = $WantInstall -or ($WantUpgrade -and ([bool]$InstallerPath -or ($false -eq $UpToDate)))

$Action = 'None'
$Changed = $false
$RebootRequired = $false
$ResultVersion = $InstalledVersion
$InstallerVersion = $null
$Source = if ($InstallerPath) { $InstallerPath } else { $DownloadUrl }
$Message = if (-not $IsInstalled) {
    $Action = 'NotInstalled'
    'Not installed; -UpgradeOnly never installs.'
}
elseif (-not $WantUpgrade) {
    "Already installed ($InstalledVersion); the latest version was not checked."
}
elseif ($LookupFailed) {
    "Installed ($InstalledVersion); the latest version could not be looked up, so nothing changed."
}
else {
    "Already up to date ($InstalledVersion)."
}

if ($NeedsAction) {
    $Action = 'None'
    $TargetText = if ($LatestVersion) { "version $LatestVersion" } elseif ($InstallerPath) { "from $InstallerPath" } else { 'the latest version' }
    $UpgradeText = if ($InstallerPath) { "from $InstallerPath" } else { "to $TargetText" }
    $Operation = if ($IsInstalled) { "upgrade Chrome $InstalledVersion $UpgradeText" } else { "install Chrome $TargetText" }
    if ($PSCmdlet.ShouldProcess("Chrome on $env:COMPUTERNAME", $Operation)) {
        Assert-Administrator
        $WorkFolder = Join-Path ([System.IO.Path]::GetTempPath()) ('Chrome-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $WorkFolder | Out-Null
        try {
            $MsiPath = Join-Path $WorkFolder 'googlechromestandaloneenterprise64.msi'
            if ($InstallerPath) {
                Write-VerboseLog "Copying the Chrome MSI from $InstallerPath"
                Copy-Item -LiteralPath $InstallerPath -Destination $MsiPath
            }
            else {
                Write-VerboseLog "Downloading Chrome from $DownloadUrl"
                Invoke-WebRequest -Uri $DownloadUrl -OutFile $MsiPath @WebParameters
            }
            Assert-InstallerSignature -Path $MsiPath -Organization 'Google LLC'

            $InstallerVersion = Get-ChromeMsiVersion -Path $MsiPath
            $MsiComparison = if ($IsInstalled -and $InstallerVersion) { Compare-AppVersion -Left $InstalledVersion -Right $InstallerVersion } else { $null }
            if ($null -ne $MsiComparison -and $MsiComparison -ge 0) {
                $Message = "Installed version $InstalledVersion is already the newest the MSI provides ($InstallerVersion); msiexec was not run."
            }
            else {
                $LogFile = Join-Path $WorkFolder 'Chrome-install.log'
                $MsiArguments = "/i `"$MsiPath`" /qn /norestart /l*v `"$LogFile`""
                $ExitCode = Invoke-Installer -FilePath (Join-Path $env:SystemRoot 'System32\msiexec.exe') -ArgumentList $MsiArguments -Minutes $TimeoutMinutes
                if (@(0, 3010, 1641) -notcontains $ExitCode) {
                    $KeptLog = Save-InstallerLog -Path $LogFile
                    throw "Chrome: msiexec failed with exit code $ExitCode. Log: $KeptLog"
                }
                $RebootRequired = $ExitCode -ne 0
                $ResultVersion = Get-InstalledChrome
                if (-not $ResultVersion) {
                    $KeptLog = Save-InstallerLog -Path $LogFile
                    throw "Chrome: msiexec returned $ExitCode but Chrome was not detected afterwards. Log: $KeptLog"
                }
                $Changed = (-not $IsInstalled) -or ($ResultVersion -ne $InstalledVersion)
                if (-not $Changed) {
                    $Message = "msiexec ran but the version is still $ResultVersion."
                }
                elseif ($IsInstalled) {
                    $Action = 'Updated'
                    $Message = "Upgraded from $InstalledVersion to $ResultVersion."
                }
                else {
                    $Action = 'Installed'
                    $Message = "Installed version $ResultVersion."
                }
            }
        }
        finally {
            Remove-Item -LiteralPath $WorkFolder -Recurse -Force -ErrorAction SilentlyContinue -WhatIf:$false
        }
        if ($LatestVersion) {
            $PostComparison = Compare-AppVersion -Left $ResultVersion -Right $LatestVersion
            $UpToDate = if ($null -ne $PostComparison) { $PostComparison -ge 0 } else { $null }
        }
    }
    elseif ($WhatIfPreference) {
        $Message = "WhatIf: would $Operation."
    }
    else {
        $Message = 'Skipped: not confirmed.'
    }
}

[pscustomobject]@{
    Date             = "$(Get-Date)"
    ComputerName     = $env:COMPUTERNAME
    Name             = 'Chrome'
    InstalledVersion = $InstalledVersion
    LatestVersion    = $LatestVersion
    InstallerVersion = $InstallerVersion
    Version          = $ResultVersion
    UpToDate         = $UpToDate
    Action           = $Action
    Changed          = $Changed
    RebootRequired   = $RebootRequired
    Message          = $Message
    Source           = $Source
    Verification     = 'Signature'
}
