#requires -Version 5.1

<#
.SYNOPSIS
Installs SQL Server Management Studio (SSMS) via Microsoft's Visual Studio Installer bootstrapper.
.DESCRIPTION
Installs SSMS of -MajorVersion (default 22) silently with vs_SSMS.exe --quiet --norestart
--wait when vswhere.exe finds no instance of that branch. An existing instance is left
alone unless -Upgrade or -UpgradeOnly is given. Run as administrator on 64-bit (x64)
Windows; -WhatIf works without elevation.

The bootstrapper must carry a valid Authenticode signature from Microsoft Corporation
before it runs (a download must also match the SHA256 in its download URL, when present).
Microsoft is queried only when an install or upgrade is requested; under -WhatIf nothing is
downloaded.

Limitation: vs_SSMS.exe is only a bootstrapper. The Visual Studio Installer downloads SSMS
itself, with the system proxy settings: -Proxy applies to this script's own requests only,
and this script cannot verify that payload. With -LayoutPath the script first builds (or
refreshes) an offline layout in that folder and installs from it; about 3.5 GB for one
language. Servers without internet access then use -InstallerPath <layout>\vs_SSMS.exe
-NoWeb. With -InstallerPath no version lookup is made, so -Upgrade always runs the
bootstrapper. Installer logs are in $env:TEMP (dd_*.log).

Returns one object: Date, ComputerName, Name, MajorVersion, InstalledVersion (before),
LatestVersion, Version (after), UpToDate, Action (Installed, Updated, None or
NotInstalled), Changed, RebootRequired, Message, Source and Verification. LatestVersion and
UpToDate are empty when the latest version was not looked up.
.PARAMETER MajorVersion
Major release branch of SSMS to install (21 or later). Default: 22.
.PARAMETER Upgrade
Also upgrade SSMS when an older build of -MajorVersion is already installed.
.PARAMETER UpgradeOnly
Upgrade an existing instance, but never install SSMS when it is missing.
.PARAMETER InstallerPath
Path to an already downloaded vs_SSMS.exe. It is run in place (not copied), so that a
bootstrapper inside an offline layout finds its layout. The same signature check applies.
.PARAMETER NoWeb
Pass --noWeb to the bootstrapper, so it installs from the offline layout only.
.PARAMETER LayoutPath
Folder (local or UNC) for an offline layout. When an install or upgrade is needed, the
downloaded bootstrapper builds the layout there (or adds what is new to an existing one) and
SSMS is installed from it with --noWeb. The layout's bootstrapper is run elevated on every
server that uses it, so the folder must be writable by administrators only. Not with
-InstallerPath.
.PARAMETER LayoutLanguage
Languages of the layout, e.g. en-US, de-DE. Default: en-US.
.PARAMETER Proxy
Proxy server URI for this script's release lookup and bootstrapper download.
.PARAMETER ProxyCredential
Credential for -Proxy. Without it, your Windows credentials are offered to the proxy.
.PARAMETER TimeoutMinutes
How long to wait for the Visual Studio Installer before failing. Default: 180.
.EXAMPLE
.\Install-Ssms.ps1 -WhatIf
.EXAMPLE
.\Install-Ssms.ps1 -MajorVersion 22 -Upgrade
.EXAMPLE
.\Install-Ssms.ps1 -InstallerPath D:\SsmsLayout\vs_SSMS.exe -NoWeb
.EXAMPLE
.\Install-Ssms.ps1 -Upgrade -LayoutPath \\fs01.example.com\Software\SsmsLayout
#>
[CmdletBinding(SupportsShouldProcess)]
[OutputType([pscustomobject])]
param(
    [ValidateRange(21, 99)]
    [int]$MajorVersion = 22,

    [switch]$Upgrade,

    [switch]$UpgradeOnly,

    [ValidateNotNullOrEmpty()]
    [string]$InstallerPath,

    [switch]$NoWeb,

    [ValidateNotNullOrEmpty()]
    [string]$LayoutPath,

    [ValidatePattern('^[A-Za-z]{2,3}-[A-Za-z0-9]{2,8}$')]
    [string[]]$LayoutLanguage = @('en-US'),

    [uri]$Proxy,

    [pscredential]$ProxyCredential,

    [ValidateRange(1, 1440)]
    [int]$TimeoutMinutes = 180
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version 2.0

function Write-VerboseLog {
    # Verbose text with the date and computer name, so logs from several servers can be merged.
    param([string]$Message)
    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
}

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
        throw "SSMS: -InstallerPath '$InstallerPath' was not found."
    }
    $InstallerPath = (Resolve-Path -LiteralPath $InstallerPath).ProviderPath
}
if ($LayoutPath) {
    if ($InstallerPath) {
        throw '-LayoutPath and -InstallerPath can''t be combined: to install from an existing layout, use -InstallerPath <layout>\vs_SSMS.exe -NoWeb.'
    }
    if ($NoWeb) {
        throw '-NoWeb is implied by -LayoutPath (the layout is built first, then used offline); leave it out.'
    }
    if (-not [System.IO.Path]::IsPathRooted($LayoutPath)) {
        throw "-LayoutPath '$LayoutPath' must be a full local or UNC path."
    }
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
        throw 'Run this script as administrator: installing SSMS requires it.'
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

function Invoke-VsInstaller {
    # Runs the Visual Studio Installer. Exit code 8006 means Visual Studio processes are running: right
    # after an install, its background native-image compile (VSNgenRunner, mscorsvw); otherwise an open
    # SSMS. Waits for them instead of forcing them closed, up to 10 attempts a minute apart.
    param([string]$FilePath, [string]$ArgumentList, [int]$Minutes)

    for ($Attempt = 1; $true; $Attempt++) {
        $ExitCode = Invoke-Installer -FilePath $FilePath -ArgumentList $ArgumentList -Minutes $Minutes
        if ($ExitCode -ne 8006) {
            return $ExitCode
        }
        if ($Attempt -ge 10) {
            throw "SSMS: Visual Studio processes are still running after $Attempt attempts (exit code 8006): close SSMS, or wait for the background compile after an install to finish, and run this again. The logs are in $env:TEMP (dd_*.log)."
        }
        Write-Warning "SSMS: Visual Studio processes are running (exit code 8006). Waiting 60 seconds; attempt $Attempt of 10."
        Start-Sleep -Seconds 60
    }
}
function Get-InstalledSsmsInstance {
    # Returns the newest SSMS instance of one major branch (Version, InstallPath) from vswhere.exe, or nothing.
    param([int]$Major)

    $ProgramFilesX86 = ${env:ProgramFiles(x86)}
    if (-not $ProgramFilesX86) {
        return
    }
    $VsWhere = Join-Path $ProgramFilesX86 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path -LiteralPath $VsWhere)) {
        return
    }
    $Range = "[$Major.0,$($Major + 1).0)"
    # No stderr redirection: under Windows PowerShell 5.1 it turns native stderr text into terminating errors.
    $JsonText = (& $VsWhere -products Microsoft.VisualStudio.Product.Ssms -version $Range -format json) -join "`n"
    if (-not $JsonText -or -not $JsonText.Trim().StartsWith('[')) {
        return
    }
    $Best = $null
    # Windows PowerShell 5.1 emits a JSON array as one object; ForEach-Object unrolls it on both versions.
    foreach ($Instance in @($JsonText | ConvertFrom-Json | ForEach-Object { $_ })) {
        if ($null -eq $Instance -or -not $Instance.PSObject.Properties['installationVersion']) {
            continue
        }
        if ($null -eq $Best -or (Compare-AppVersion -Left $Instance.installationVersion -Right $Best.Version) -gt 0) {
            $Best = [pscustomobject]@{
                Version     = [string]$Instance.installationVersion
                InstallPath = [string]$Instance.installationPath
            }
        }
    }
    $Best
}

function Resolve-RedirectUrl {
    param([string]$Url)

    $Response = Invoke-WebRequest -Uri $Url -Method Head -MaximumRedirection 5 @WebParameters
    if ($Response.BaseResponse.PSObject.Properties['RequestMessage'] -and $null -ne $Response.BaseResponse.RequestMessage) {
        return $Response.BaseResponse.RequestMessage.RequestUri.AbsoluteUri
    }
    if ($Response.BaseResponse.PSObject.Properties['ResponseUri'] -and $null -ne $Response.BaseResponse.ResponseUri) {
        return $Response.BaseResponse.ResponseUri.AbsoluteUri
    }
    $Url
}

function Resolve-SsmsRelease {
    param([int]$Major)

    $ChannelUrl = "https://aka.ms/ssms/$Major/release/channel"
    $ChannelData = Invoke-RestMethod -Uri $ChannelUrl @WebParameters
    $BuildVersion = [string]$ChannelData.info.buildVersion
    if (-not (ConvertTo-NormalizedVersion -Text $BuildVersion)) {
        throw "could not read buildVersion from $ChannelUrl."
    }
    $BootstrapperAlias = "https://aka.ms/ssms/$Major/release/vs_SSMS.exe"
    $ResolvedUrl = Resolve-RedirectUrl -Url $BootstrapperAlias
    if ($ResolvedUrl -notmatch '^https://download\.visualstudio\.microsoft\.com/') {
        throw "unexpected bootstrapper download URL '$ResolvedUrl'."
    }
    $ExpectedSha256 = $null
    if ($ResolvedUrl -match '/([A-Fa-f0-9]{64})/vs_SSMS\.exe$') {
        $ExpectedSha256 = $Matches[1].ToUpperInvariant()
    }
    [pscustomobject]@{
        LatestVersion  = $BuildVersion
        Url            = $ResolvedUrl
        ExpectedSha256 = $ExpectedSha256
    }
}

$Current = Get-InstalledSsmsInstance -Major $MajorVersion
$IsInstalled = $null -ne $Current
$InstalledVersion = if ($IsInstalled) { $Current.Version } else { $null }
$WantInstall = (-not $IsInstalled) -and (-not $UpgradeOnly)
$WantUpgrade = $IsInstalled -and ($Upgrade -or $UpgradeOnly)

# The latest release is looked up only when an install or upgrade was asked for.
$Release = $null
$LatestVersion = $null
$LookupFailed = $false
if (($WantInstall -or $WantUpgrade) -and -not $InstallerPath) {
    try {
        $Release = Resolve-SsmsRelease -Major $MajorVersion
        $LatestVersion = $Release.LatestVersion
    }
    catch {
        if ($WantInstall -and -not $WhatIfPreference) {
            throw "SSMS: the latest release could not be looked up, so nothing was installed: $($_.Exception.Message)"
        }
        $LookupFailed = $true
        Write-Warning "SSMS: the latest release could not be looked up: $($_.Exception.Message)"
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

$Action = if ($IsInstalled) { 'None' } else { 'NotInstalled' }
$Changed = $false
$RebootRequired = $false
$ResultVersion = $InstalledVersion
$Source = if ($InstallerPath) { $InstallerPath } elseif ($LayoutPath -and $Release) { "$LayoutPath (layout from $($Release.Url))" } elseif ($Release) { $Release.Url } else { $null }
$Verification = if ($Release -and $Release.ExpectedSha256) { 'SHA256+Signature' } else { 'Signature' }
$Message = if (-not $IsInstalled) {
    'Not installed; -UpgradeOnly never installs.'
}
elseif (-not $WantUpgrade) {
    "Already installed ($InstalledVersion); the latest version was not checked."
}
elseif ($LookupFailed) {
    "Installed ($InstalledVersion); the latest release could not be looked up, so nothing changed."
}
else {
    "Already up to date ($InstalledVersion)."
}

if ($NeedsAction) {
    $Action = 'None'
    $TargetText = if ($LatestVersion) { "version $LatestVersion" } elseif ($InstallerPath) { "from $InstallerPath" } else { 'the latest version' }
    $UpgradeText = if ($InstallerPath) { "from $InstallerPath" } else { "to $TargetText" }
    $Operation = if ($IsInstalled) { "upgrade SSMS $InstalledVersion $UpgradeText" } else { "install SSMS $MajorVersion $TargetText" }
    if ($LayoutPath) {
        $Operation += " through the offline layout in $LayoutPath ($($LayoutLanguage -join ', '))"
    }
    if ($PSCmdlet.ShouldProcess("SSMS $MajorVersion on $env:COMPUTERNAME", $Operation)) {
        Assert-Administrator
        if ($IsInstalled -and -not $Current.InstallPath) {
            throw 'SSMS: the path of the installed instance could not be determined, so it cannot be upgraded.'
        }
        $WorkFolder = $null
        try {
            if ($InstallerPath) {
                $SetupPath = $InstallerPath
            }
            else {
                $WorkFolder = Join-Path ([System.IO.Path]::GetTempPath()) ('Ssms-' + [guid]::NewGuid().ToString('N'))
                New-Item -ItemType Directory -Path $WorkFolder | Out-Null
                $SetupPath = Join-Path $WorkFolder 'vs_SSMS.exe'
                Write-VerboseLog "Downloading the SSMS bootstrapper from $($Release.Url)"
                Invoke-WebRequest -Uri $Release.Url -OutFile $SetupPath @WebParameters
                if ($Release.ExpectedSha256) {
                    $ActualHash = (Get-FileHash -LiteralPath $SetupPath -Algorithm SHA256).Hash.ToUpperInvariant()
                    if ($ActualHash -ne $Release.ExpectedSha256) {
                        throw "SSMS: SHA256 mismatch (expected $($Release.ExpectedSha256), got $ActualHash). Nothing was installed."
                    }
                }
            }
            Assert-InstallerSignature -Path $SetupPath -Organization 'Microsoft Corporation'

            if ($LayoutPath) {
                if (-not (Test-Path -LiteralPath $LayoutPath)) {
                    New-Item -ItemType Directory -Path $LayoutPath | Out-Null
                }
                # Running a newer bootstrapper against an existing layout adds only what changed.
                Write-VerboseLog "Building the SSMS layout in $LayoutPath ($($LayoutLanguage -join ', '))"
                $LayoutArguments = "--layout `"$LayoutPath`" --lang $($LayoutLanguage -join ' ') --quiet --wait"
                $LayoutExitCode = Invoke-Installer -FilePath $SetupPath -ArgumentList $LayoutArguments -Minutes $TimeoutMinutes
                if ($LayoutExitCode -ne 0) {
                    throw "SSMS: building the layout in $LayoutPath failed with exit code $LayoutExitCode; nothing was installed. Its logs are in $env:TEMP (dd_*.log)."
                }
                $SetupPath = Join-Path $LayoutPath 'vs_SSMS.exe'
                if (-not (Test-Path -LiteralPath $SetupPath -PathType Leaf)) {
                    throw "SSMS: the layout in $LayoutPath has no vs_SSMS.exe; nothing was installed."
                }
                Assert-InstallerSignature -Path $SetupPath -Organization 'Microsoft Corporation'
            }

            $Arguments = if ($IsInstalled) { "update --installPath `"$($Current.InstallPath)`" --quiet --norestart --wait" } else { '--quiet --norestart --wait' }
            if ($NoWeb -or $LayoutPath) {
                $Arguments += ' --noWeb'
            }
            $ExitCode = Invoke-VsInstaller -FilePath $SetupPath -ArgumentList $Arguments -Minutes $TimeoutMinutes
            if (@(0, 3010, 1641) -notcontains $ExitCode) {
                throw "SSMS: the Visual Studio Installer failed with exit code $ExitCode. Its logs are in $env:TEMP (dd_*.log)."
            }
            $RebootRequired = $ExitCode -ne 0
            $After = Get-InstalledSsmsInstance -Major $MajorVersion
            if ($null -eq $After) {
                if (-not $RebootRequired) {
                    throw "SSMS: the Visual Studio Installer returned $ExitCode but vswhere.exe finds no SSMS $MajorVersion instance. Its logs are in $env:TEMP (dd_*.log)."
                }
                # vswhere.exe hides an instance that still needs a restart to complete.
                $ResultVersion = $null
                $Changed = $true
                $Action = if ($IsInstalled) { 'Updated' } else { 'Installed' }
                $Message = 'The installer finished and needs a restart; the instance is not listed by vswhere.exe until then, so the version was not read.'
            }
            else {
                $ResultVersion = $After.Version
                $Changed = (-not $IsInstalled) -or ($ResultVersion -ne $InstalledVersion)
                if (-not $Changed) {
                    $Message = "The installer ran but the version is still $ResultVersion."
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
            if ($null -ne $WorkFolder) {
                Remove-Item -LiteralPath $WorkFolder -Recurse -Force -ErrorAction SilentlyContinue -WhatIf:$false
            }
        }
        $UpToDate = $null
        if ($LatestVersion -and $ResultVersion) {
            $PostComparison = Compare-AppVersion -Left $ResultVersion -Right $LatestVersion
            if ($null -ne $PostComparison) {
                $UpToDate = $PostComparison -ge 0
            }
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
    Name             = 'SSMS'
    MajorVersion     = $MajorVersion
    InstalledVersion = $InstalledVersion
    LatestVersion    = $LatestVersion
    Version          = $ResultVersion
    UpToDate         = $UpToDate
    Action           = $Action
    Changed          = $Changed
    RebootRequired   = $RebootRequired
    Message          = $Message
    Source           = $Source
    Verification     = $Verification
}
