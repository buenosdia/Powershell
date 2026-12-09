#requires -Version 5.1

<#
.SYNOPSIS
Installs or updates web server prerequisites: Visual C++ Redistributable (x64 and x86),
IIS URL Rewrite, the ASP.NET Core Hosting Bundle and Microsoft OLE DB Driver 19 for SQL Server.
.DESCRIPTION
For each package in -Name, finds the latest version from Microsoft, downloads it, and
installs it if the installed version is older or missing. A package that is already up to
date is left alone (Changed = $false). Run as administrator on 64-bit (x64) Windows.

Every download is checked before anything is installed: it must carry a valid Authenticode
signature from Microsoft Corporation. The Hosting Bundle must also match the SHA512 that
Microsoft publishes in the .NET release metadata, and URL Rewrite must match a SHA256
pinned in this script. If any check fails, nothing is installed. Packages are installed in
this order: VcRedistX64, VcRedistX86, UrlRewrite, DotNetHostingBundle, OleDbDriver19. The
script stops at the first failure.

Where "latest" comes from:
  - Visual C++: https://aka.ms/vc14/vc_redist.x64.exe and .x86.exe (Visual C++ v14).
  - URL Rewrite: the 2.1 x64 MSI (no newer version exists).
  - Hosting Bundle: the .NET release metadata, for the channel in -DotNetChannel.
  - OLE DB Driver 19: the x64 link on Microsoft's download page, unless -OleDbDriverUrl
    is given (the link changes with every release).

Things that may surprise you:
  - -WhatIf still downloads the installers to a temporary folder to read their versions,
    then deletes them. Nothing is installed or changed.
  - URL Rewrite and the Hosting Bundle need IIS; the script refuses to run them if IIS
    isn't installed.
  - After the Hosting Bundle is installed or updated, IIS must be restarted to load it.
    Use -RestartIis, or restart it yourself. Older Hosting Bundle versions stay installed.
  - OLE DB Driver 19 needs both Visual C++ packages: select them too or install them first.

Returns one object per package: Name, InstalledVersion, LatestVersion, Version, UpToDate,
Action (Installed, Updated or None), Changed, RebootRequired, Source and Verification.
.PARAMETER Name
Packages to install or update. Default: all five.
.PARAMETER DotNetChannel
Hosting Bundle channel: Latest (newest supported release, default), LatestLts (newest
long-term support release), or a channel number such as 10.0.
.PARAMETER OleDbDriverUrl
HTTPS download link for the OLE DB Driver 19 x64 MSI, instead of reading it from the
download page.
.PARAMETER RestartIis
Restart IIS (WAS and W3SVC) after the Hosting Bundle is installed or updated.
.EXAMPLE
.\Install-WebServerPrerequisite.ps1 -WhatIf | Format-Table Name, InstalledVersion, LatestVersion, UpToDate
.EXAMPLE
.\Install-WebServerPrerequisite.ps1 -RestartIis
.EXAMPLE
.\Install-WebServerPrerequisite.ps1 -Name DotNetHostingBundle -DotNetChannel LatestLts -RestartIis
#>
[CmdletBinding(SupportsShouldProcess)]
[OutputType([pscustomobject])]
param(
    [ValidateSet('VcRedistX64', 'VcRedistX86', 'UrlRewrite', 'DotNetHostingBundle', 'OleDbDriver19')]
    [string[]]$Name = @('VcRedistX64', 'VcRedistX86', 'UrlRewrite', 'DotNetHostingBundle', 'OleDbDriver19'),

    [ValidatePattern('^(Latest|LatestLts|\d+\.\d+)$')]
    [string]$DotNetChannel = 'Latest',

    [ValidatePattern('^https://')]
    [string]$OleDbDriverUrl,

    [switch]$RestartIis
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version 2.0

$ComputerName = [System.Environment]::MachineName
$PackageOrder = @('VcRedistX64', 'VcRedistX86', 'UrlRewrite', 'DotNetHostingBundle', 'OleDbDriver19')
# Fixed-version MSIs: download URL, pinned SHA256, and the installed program's display name.
$FixedMsi = @{
    UrlRewrite = @{
        Url         = 'https://download.microsoft.com/download/1/2/8/128E2E22-C1B9-44A4-BE2A-5859ED1D4592/rewrite_amd64_en-US.msi'
        Sha256      = '37342FF2F585F263F34F48E9DE59EB1051D61015A8E967DBDE4075716230A32A'
        DisplayName = '^IIS URL Rewrite Module 2$'
    }
}
$Selected = @($PackageOrder | Where-Object { $Name -contains $_ })
$OleDbDownloadPage = 'https://learn.microsoft.com/en-us/sql/connect/oledb/download-oledb-driver-for-sql-server'
$DotNetIndexUrl = 'https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json'

# Windows PowerShell 5.1 on older servers may not offer TLS 1.2 by default.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$OsArchitecture = $env:PROCESSOR_ARCHITEW6432
if (-not $OsArchitecture) {
    $OsArchitecture = $env:PROCESSOR_ARCHITECTURE
}
if ($OsArchitecture -ne 'AMD64') {
    throw "This script supports x64 Windows only (this machine is $OsArchitecture)."
}

function Assert-Administrator {
    $Principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script as administrator: installing packages requires it.'
    }
}

function ConvertTo-Version {
    # Returns a [version] from text such as 'v14.44.35211.00' or '19.4.4.0', or $null.
    param([string]$Text)

    if ($Text -match '(\d+)\.(\d+)(\.(\d+))?(\.(\d+))?') {
        $Parts = @($Matches[1], $Matches[2])
        if ($Matches[4]) {
            $Parts += $Matches[4]
        }
        if ($Matches[6]) {
            $Parts += $Matches[6]
        }
        return [version]($Parts -join '.')
    }
    $null
}

function Get-UninstallEntry {
    # Installed programs whose DisplayName matches, from the 64-bit and 32-bit views.
    param([string]$Pattern)

    foreach ($View in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
        $BaseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $View)
        try {
            $UninstallKey = $BaseKey.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', $false)
            if ($null -eq $UninstallKey) {
                continue
            }
            try {
                foreach ($SubKeyName in $UninstallKey.GetSubKeyNames()) {
                    $Entry = $UninstallKey.OpenSubKey($SubKeyName, $false)
                    try {
                        $DisplayName = [string]$Entry.GetValue('DisplayName', '')
                        if ($DisplayName -match $Pattern) {
                            [pscustomobject]@{
                                DisplayName    = $DisplayName
                                DisplayVersion = [string]$Entry.GetValue('DisplayVersion', '')
                            }
                        }
                    }
                    finally {
                        $Entry.Dispose()
                    }
                }
            }
            finally {
                $UninstallKey.Dispose()
            }
        }
        finally {
            $BaseKey.Dispose()
        }
    }
}

function Get-VcRuntimeVersion {
    # The Visual C++ v14 runtime records its version under VisualStudio\14.0\VC\Runtimes.
    param([string]$Architecture)

    $View = [Microsoft.Win32.RegistryView]::Registry64
    if ($Architecture -eq 'x86') {
        $View = [Microsoft.Win32.RegistryView]::Registry32
    }
    $BaseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $View)
    try {
        $Key = $BaseKey.OpenSubKey("SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\$Architecture", $false)
        if ($null -eq $Key) {
            return $null
        }
        try {
            if ([int]$Key.GetValue('Installed', 0) -ne 1) {
                return $null
            }
            return [version]('{0}.{1}.{2}.{3}' -f $Key.GetValue('Major', 0), $Key.GetValue('Minor', 0), $Key.GetValue('Bld', 0), $Key.GetValue('Rbld', 0))
        }
        finally {
            $Key.Dispose()
        }
    }
    finally {
        $BaseKey.Dispose()
    }
}

function Get-HighestVersion {
    param([object[]]$Versions)

    @($Versions | Where-Object { $null -ne $_ } | Sort-Object -Descending) | Select-Object -First 1
}

function Get-MsiProperty {
    # Reads one property from an MSI's Property table through the Windows Installer COM API.
    param([string]$Path, [string]$PropertyName)

    $Installer = New-Object -ComObject WindowsInstaller.Installer
    $Database = $null
    $View = $null
    try {
        $Database = $Installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $Installer, @($Path, 0))
        $Query = "SELECT ``Value`` FROM ``Property`` WHERE ``Property`` = '$PropertyName'"
        $View = $Database.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $Database, @($Query))
        [void]$View.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $View, $null)
        $Record = $View.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $View, $null)
        if ($null -eq $Record) {
            return $null
        }
        $Record.GetType().InvokeMember('StringData', 'GetProperty', $null, $Record, @(1))
    }
    finally {
        if ($null -ne $View) {
            [void]$View.GetType().InvokeMember('Close', 'InvokeMethod', $null, $View, $null)
            [void][Runtime.InteropServices.Marshal]::ReleaseComObject($View)
        }
        if ($null -ne $Database) {
            [void][Runtime.InteropServices.Marshal]::ReleaseComObject($Database)
        }
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($Installer)
    }
}

function Assert-MicrosoftSignature {
    param([string]$Path, [string]$PackageName)

    $Signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($Signature.Status -ne 'Valid') {
        throw "$PackageName : the download's signature is $($Signature.Status) ($($Signature.StatusMessage)). Nothing was installed."
    }
    if ($Signature.SignerCertificate.Subject -notmatch '(^|,\s*)O=Microsoft Corporation(,|$)') {
        throw "$PackageName : the download is signed by '$($Signature.SignerCertificate.Subject)', not Microsoft Corporation. Nothing was installed."
    }
}

function Save-Download {
    param([string]$Url, [string]$Folder, [string]$FileName)

    $Target = Join-Path $Folder $FileName
    Write-Verbose "Downloading $Url"
    Invoke-WebRequest -Uri $Url -OutFile $Target -UseBasicParsing
    $Target
}

function Resolve-DotNetRelease {
    # Returns the latest Hosting Bundle file (version, URL, SHA512) for the requested channel.
    param([string]$Channel)

    $Index = Invoke-RestMethod -Uri $DotNetIndexUrl -UseBasicParsing
    $Channels = @($Index.'releases-index' | Where-Object { $_.'support-phase' -eq 'active' -or $_.'support-phase' -eq 'maintenance' })
    switch -Regex ($Channel) {
        '^Latest$' {
            $Picked = $Channels | Sort-Object { [version]$_.'channel-version' } -Descending | Select-Object -First 1
        }
        '^LatestLts$' {
            $Picked = $Channels | Where-Object { $_.'release-type' -eq 'lts' } | Sort-Object { [version]$_.'channel-version' } -Descending | Select-Object -First 1
        }
        default {
            $Picked = @($Index.'releases-index' | Where-Object { $_.'channel-version' -eq $Channel }) | Select-Object -First 1
            if ($null -ne $Picked -and $Picked.'support-phase' -eq 'eol') {
                Write-Warning ".NET $Channel is out of support (end of life); it gets no security fixes."
            }
        }
    }
    if ($null -eq $Picked) {
        throw "No supported .NET channel matches '$Channel'."
    }
    $Releases = Invoke-RestMethod -Uri $Picked.'releases.json' -UseBasicParsing
    $Release = @($Releases.releases | Where-Object { $_.'release-version' -eq $Releases.'latest-release' }) | Select-Object -First 1
    $File = @($Release.'aspnetcore-runtime'.files | Where-Object { $_.name -eq 'dotnet-hosting-win.exe' }) | Select-Object -First 1
    if ($null -eq $File -or -not $File.hash) {
        throw ".NET $($Picked.'channel-version') release $($Releases.'latest-release') lists no Hosting Bundle with a hash."
    }
    [pscustomobject]@{
        Version = [version]([string]$Release.'aspnetcore-runtime'.version -replace '-.*$', '')
        Url     = [string]$File.url
        Sha512  = ([string]$File.hash).ToUpperInvariant()
    }
}

function Resolve-OleDbDriverUrl {
    $Page = (Invoke-WebRequest -Uri $OleDbDownloadPage -UseBasicParsing).Content
    $Pattern = 'href="(https://go\.microsoft\.com/fwlink/\?linkid=\d+)"[^>]*>(\s*<[^>]+>)*\s*Download Microsoft OLE DB Driver 19 for SQL Server \(x64'
    if ($Page -notmatch $Pattern) {
        throw "Could not find the OLE DB Driver 19 x64 link on $OleDbDownloadPage. Pass -OleDbDriverUrl with the link from that page."
    }
    $Matches[1]
}

function Test-IisInstalled {
    Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\inetsrv\Microsoft.Web.Administration.dll')
}

if (-not (Test-IisInstalled)) {
    $NeedsIis = @($Selected | Where-Object { $_ -eq 'UrlRewrite' -or $_ -eq 'DotNetHostingBundle' })
    if ($NeedsIis.Count -gt 0) {
        throw "IIS is not installed on $ComputerName, but $($NeedsIis -join ' and ') need it. Install IIS first (for example with IisFeatures.dsc.config.yaml)."
    }
}
if ($Selected -contains 'OleDbDriver19') {
    $MissingVc = @('x64', 'x86' | Where-Object { $null -eq (Get-VcRuntimeVersion -Architecture $_) -and $Selected -notcontains "VcRedist$($_.ToUpperInvariant())" })
    if ($MissingVc.Count -gt 0) {
        throw "OLE DB Driver 19 needs the Visual C++ Redistributable ($($MissingVc -join ' and ')). Add VcRedistX64 and VcRedistX86 to -Name."
    }
}

$WorkFolder = Join-Path ([System.IO.Path]::GetTempPath()) ('WebServerPrerequisite-' + [guid]::NewGuid().ToString('N'))
# The temporary folder is created and deleted even under -WhatIf (see the description).
New-Item -ItemType Directory -Path $WorkFolder -WhatIf:$false | Out-Null
try {
    # Phase 1: find, download and verify every package before installing anything.
    $Plans = New-Object System.Collections.Generic.List[object]
    foreach ($PackageName in $Selected) {
        $Verification = 'Signature'
        switch ($PackageName) {
            { $_ -like 'VcRedist*' } {
                $Architecture = $PackageName.Substring(8).ToLowerInvariant()
                $Url = "https://aka.ms/vc14/vc_redist.$Architecture.exe"
                $File = Save-Download -Url $Url -Folder $WorkFolder -FileName "vc_redist.$Architecture.exe"
                Assert-MicrosoftSignature -Path $File -PackageName $PackageName
                $Latest = ConvertTo-Version (Get-Item -LiteralPath $File).VersionInfo.ProductVersion
                $Installed = Get-VcRuntimeVersion -Architecture $Architecture
                $Type = 'Exe'
                $Arguments = "/install /quiet /norestart /log `"$WorkFolder\$PackageName.log`""
            }
            { $FixedMsi.ContainsKey($_) } {
                $Fixed = $FixedMsi[$PackageName]
                $Url = $Fixed.Url
                $File = Save-Download -Url $Url -Folder $WorkFolder -FileName "$PackageName.msi"
                $ActualHash = (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToUpperInvariant()
                if ($ActualHash -ne $Fixed.Sha256) {
                    throw "$PackageName : SHA256 mismatch (expected $($Fixed.Sha256), got $ActualHash). Nothing was installed."
                }
                Assert-MicrosoftSignature -Path $File -PackageName $PackageName
                $Verification = 'SHA256+Signature'
                $Latest = ConvertTo-Version (Get-MsiProperty -Path $File -PropertyName 'ProductVersion')
                $Installed = Get-HighestVersion @(Get-UninstallEntry -Pattern $Fixed.DisplayName | ForEach-Object { ConvertTo-Version $_.DisplayVersion })
                $Type = 'Msi'
                $Arguments = ''
            }
            'DotNetHostingBundle' {
                $DotNet = Resolve-DotNetRelease -Channel $DotNetChannel
                $Url = $DotNet.Url
                $File = Save-Download -Url $Url -Folder $WorkFolder -FileName 'dotnet-hosting-win.exe'
                $ActualHash = (Get-FileHash -LiteralPath $File -Algorithm SHA512).Hash.ToUpperInvariant()
                if ($ActualHash -ne $DotNet.Sha512) {
                    throw "DotNetHostingBundle : SHA512 mismatch (expected $($DotNet.Sha512), got $ActualHash). Nothing was installed."
                }
                Assert-MicrosoftSignature -Path $File -PackageName $PackageName
                $Verification = 'SHA512+Signature'
                $Latest = $DotNet.Version
                # Display names look like 'Microsoft .NET 10.0.1 - Windows Server Hosting'.
                $Installed = Get-HighestVersion @(Get-UninstallEntry -Pattern '^Microsoft \.NET( Core)? \d+\.\d+\.\d+.* - Windows Server Hosting' |
                        ForEach-Object { ConvertTo-Version ($_.DisplayName -replace '^Microsoft \.NET( Core)? ', '') } |
                        Where-Object { $_.Major -eq $Latest.Major -and $_.Minor -eq $Latest.Minor })
                $Type = 'Exe'
                $Arguments = "/install /quiet /norestart /log `"$WorkFolder\$PackageName.log`""
            }
            'OleDbDriver19' {
                $Url = $OleDbDriverUrl
                if (-not $Url) {
                    $Url = Resolve-OleDbDriverUrl
                }
                $File = Save-Download -Url $Url -Folder $WorkFolder -FileName 'msoledbsql.msi'
                Assert-MicrosoftSignature -Path $File -PackageName $PackageName
                $ProductName = [string](Get-MsiProperty -Path $File -PropertyName 'ProductName')
                if ($ProductName -notmatch 'OLE DB Driver 19 for SQL Server') {
                    throw "OleDbDriver19 : the download is '$ProductName', not OLE DB Driver 19 for SQL Server. Nothing was installed."
                }
                $Latest = ConvertTo-Version (Get-MsiProperty -Path $File -PropertyName 'ProductVersion')
                $Installed = Get-HighestVersion @(Get-UninstallEntry -Pattern '^Microsoft OLE DB Driver 19 for SQL Server$' | ForEach-Object { ConvertTo-Version $_.DisplayVersion })
                $Type = 'Msi'
                $Arguments = 'IACCEPTMSOLEDBSQLLICENSETERMS=YES'
            }
        }
        if ($null -eq $Latest) {
            throw "$PackageName : could not read the version of the download from $Url."
        }
        $Plans.Add([pscustomobject]@{
                Name         = $PackageName
                Url          = $Url
                File         = $File
                Type         = $Type
                Arguments    = $Arguments
                Installed    = $Installed
                Latest       = $Latest
                Verification = $Verification
            })
    }

    # Phase 2: install what is missing or older, in order; stop at the first failure.
    $HostingChanged = $false
    foreach ($Plan in $Plans) {
        $Action = 'None'
        $Changed = $false
        $RebootRequired = $false
        $Current = $Plan.Installed
        $NeedsInstall = ($null -eq $Plan.Installed) -or ($Plan.Installed -lt $Plan.Latest)

        if ($NeedsInstall) {
            $Verb = 'Install'
            if ($null -ne $Plan.Installed) {
                $Verb = "Update from $($Plan.Installed) to"
            }
            if ($PSCmdlet.ShouldProcess("$($Plan.Name) on $ComputerName", "$Verb $($Plan.Latest)")) {
                Assert-Administrator
                if ($Plan.Type -eq 'Msi') {
                    $LogFile = Join-Path $WorkFolder "$($Plan.Name).log"
                    $MsiArguments = "/i `"$($Plan.File)`" /qn /norestart /l*v `"$LogFile`" $($Plan.Arguments)".Trim()
                    $Process = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\msiexec.exe') -ArgumentList $MsiArguments -Wait -PassThru
                }
                else {
                    $Process = Start-Process -FilePath $Plan.File -ArgumentList $Plan.Arguments -Wait -PassThru
                }
                $ExitCode = $Process.ExitCode
                if ($ExitCode -eq 1618) {
                    throw "$($Plan.Name) : another installation is in progress (exit code 1618). Try again later."
                }
                if ($ExitCode -eq 1638) {
                    # A newer version is already installed; nothing to do.
                    Write-Verbose "$($Plan.Name) : a newer version is already installed (exit code 1638)."
                }
                elseif (@(0, 3010, 1641) -notcontains $ExitCode) {
                    throw "$($Plan.Name) : the installer failed with exit code $ExitCode. Earlier packages in this run stay installed."
                }
                else {
                    $Changed = $true
                    $RebootRequired = $ExitCode -ne 0
                    $Action = 'Installed'
                    if ($null -ne $Plan.Installed) {
                        $Action = 'Updated'
                    }
                    $Current = $Plan.Latest
                    if ($Plan.Name -eq 'DotNetHostingBundle') {
                        $HostingChanged = $true
                    }
                }
            }
        }

        [pscustomobject]@{
            ComputerName     = $ComputerName
            Name             = $Plan.Name
            InstalledVersion = $Plan.Installed
            LatestVersion    = $Plan.Latest
            Version          = $Current
            UpToDate         = ($null -ne $Current) -and ($Current -ge $Plan.Latest)
            Action           = $Action
            Changed          = $Changed
            RebootRequired   = $RebootRequired
            Source           = $Plan.Url
            Verification     = $Plan.Verification
        }
    }

    if ($HostingChanged) {
        if ($RestartIis) {
            if ($PSCmdlet.ShouldProcess("IIS on $ComputerName", 'Restart WAS and W3SVC to load the Hosting Bundle')) {
                Restart-Service -Name WAS -Force
                Start-Service -Name W3SVC
            }
        }
        else {
            Write-Warning 'The Hosting Bundle changed: restart IIS (net stop was /y, then net start w3svc) or use -RestartIis so sites load it.'
        }
    }
}
finally {
    Remove-Item -LiteralPath $WorkFolder -Recurse -Force -ErrorAction SilentlyContinue -WhatIf:$false
}
