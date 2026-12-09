#requires -Version 5.1

<#
.SYNOPSIS
DSC configuration that builds an IIS web server with hardened defaults.
.DESCRIPTION
Defines the DSC configuration WebServerDsc (Windows PowerShell 5.1 only). Dot-source
this file, call WebServerDsc to compile a .mof, then apply it with Start-DscConfiguration.

The configuration:
  - copies build files from -SourcePath and installs .NET 3.5 from <files>\sources\sxs
  - installs the Windows features in -WindowsFeature
  - removes the Default Web Site and the default application pools
  - sets server-wide IIS W3C logging (with an X-Forwarded-For request header field)
  - installs the packages in -Package (MSI or EXE, SHA256-verified)
  - creates the web root and grants NTFS rights; shares it only if -ShareName is given
  - if Web-ASP is in -WindowsFeature (it isn't by default), turns classic ASP debugging,
    browser error output and parent paths OFF
  - sets MSDTC network security (Mutual authentication, no inbound/outbound) and turns
    SNA LU 6.2 (mainframe) transactions off, although Windows has them on

Every insecure setting of the original build is off by default and has a parameter
to loosen it per server.

Required DSC resource modules (install on the authoring machine and the node):
  PSDesiredStateConfiguration 1.1 (built in), WebAdministrationDsc 4.1.0 or later,
  ComputerManagementDsc 8.0.0 or later (SmbShare), cNtfsAccessControl 1.4.1 or later.

Gotchas:
  - The default paths assume this drive layout: build files in C:\Temp\ServerBuilder,
    IIS logs in D:\LogFiles, web root in E:\wwwroot. A server without a D: or E: drive
    needs -IisLogPath and -WebRootPath.
  - NTFS rights are added for the listed principals only. Inherited rights and other
    principals' rights on the web root stay, unless you use -DisableWebRootInheritance.
  - Every package needs a Sha256; a mismatch fails the resource. Downloads must use
    https://. Installers on a URL or UNC path are copied to the node, checked, and run
    from the copy. UNC paths are read as the computer account.
  - Installers run as SYSTEM with no desktop: every EXE needs silent arguments.
  - Package Arguments and URLs are stored in the .mof as plain text, also when the
    credential is encrypted. Don't put passwords or license keys in Arguments.
  - A package fails if its DisplayName pattern matches nothing after the install, so a
    wrong pattern doesn't reinstall it at every consistency check.
  - If another installation is running (exit code 1618) the resource fails and is
    retried at the next consistency check; no installer process is ever killed.
  - DefaultAppPool is removed by default: give every new site its own application pool.
  - -SourceCredential is stored in the .mof: encrypt it with a certificate (see
    the examples). PSDscAllowPlainTextPassword is for labs only.
.PARAMETER ComputerName
Node name(s) to compile a .mof for. Must match NodeName in -ConfigurationData.
.PARAMETER SourcePath
Folder (local or UNC) with the build files. Copied to -WorkingPath, and copied again
when a file's modified date changes or a file is added. Must contain sources\sxs for
.NET 3.5 unless -Net35SourcePath points elsewhere.
.PARAMETER SourceCredential
Account used to read -SourcePath when the computer account cannot.
.PARAMETER WorkingPath
Local folder the build files are copied to. Downloads go to <WorkingPath>\PreReqs,
installer logs to <WorkingPath>\Logs. Default: C:\Temp\ServerBuilder.
.PARAMETER Net35SourcePath
Folder with the .NET 3.5 payload. Default: <WorkingPath>\sources\sxs.
.PARAMETER WindowsFeature
Windows features to install (ServerManager names). Must include Web-Server.
NET-Framework-Core is always installed, from -Net35SourcePath.
.PARAMETER RemoveAppPool
Application pools to remove. Default: the pools IIS and .NET create, DefaultAppPool included.
.PARAMETER IisLogPath
Local folder for the IIS logs. Default: D:\LogFiles.
.PARAMETER Package
Packages to install, in this order. Each entry is a hashtable with these keys (any
other key is an error):
  Name            Letters and digits only; used for the resource and file names.
  DisplayName     Regex matched against installed programs (both registry views).
                  Anchor it (^...$) so an x64 product does not satisfy an x86 test.
  Path            https:// URL, UNC path or full local path of the installer.
  Sha256          SHA256 of the installer. Required.
  Type            Msi or Exe. Inferred from the extension when omitted.
  Arguments       Extra msiexec properties (Msi) or silent switches (Exe; required).
  SuccessExitCode Extra exit codes (numbers) that mean success (0, 3010, 1641 always do).
.PARAMETER WebRootPath
Local folder that receives the NTFS rights (the parent of the site folders).
Default: E:\wwwroot.
.PARAMETER SiteFolder
Site folders created under -WebRootPath.
.PARAMETER ShareName
Share name for -WebRootPath. Default: empty, which creates no share.
.PARAMETER ShareFullAccess
Principals given Full Control on the share. Default: BUILTIN\Administrators.
.PARAMETER ShareChangeAccess
Principals given Change on the share (default none). With -ShareName, the three
-Share*Access lists are enforced exactly as given; a principal may be in only one.
.PARAMETER ShareReadAccess
Principals given Read on the share (default none).
.PARAMETER WebRootFullControl
Principals granted FullControl on -WebRootPath. Default: BUILTIN\Administrators.
.PARAMETER WebRootModify
Principals granted Modify on the whole web root (e.g. a deployment group).
.PARAMETER WebRootReadAndExecute
Principals granted ReadAndExecute on -WebRootPath (includes the IIS accounts).
.PARAMETER DisableWebRootInheritance
Stops -WebRootPath inheriting rights from its parent and removes the inherited ones, so
only the -WebRoot* principals keep access. NT AUTHORITY\SYSTEM gets FullControl unless
you list it yourself. Check running sites first: accounts that relied on inherited
rights lose access.
.PARAMETER WritableFolder
Folders, relative to -WebRootPath, where -WritableFolderPrincipal gets Modify
(e.g. upload or cache folders an application writes to).
.PARAMETER WritableFolderPrincipal
Principals granted Modify on each -WritableFolder. Default: BUILTIN\IIS_IUSRS.
.PARAMETER EnableAspParentPaths
Turns the server-wide classic ASP setting enableParentPaths on. The -EnableAsp* switches
are off by default and need Web-ASP in -WindowsFeature.
.PARAMETER EnableAspClientDebug
Turns classic ASP client-side debugging (appAllowClientDebug) on.
.PARAMETER EnableAspServerDebugging
Turns classic ASP server-side debugging (appAllowDebugging) on.
.PARAMETER EnableAspScriptErrorsToBrowser
Sends classic ASP script errors to the browser (scriptErrorSentToBrowser).
.PARAMETER DtcAuthenticationLevel
MSDTC network authentication: Mutual (default), Incoming or NoAuth.
.PARAMETER DtcInboundTransactions
Allows inbound MSDTC network transactions (off by default).
.PARAMETER DtcOutboundTransactions
Allows outbound MSDTC network transactions (off by default).
.PARAMETER DtcLuTransactions
Leaves MSDTC SNA LU 6.2 transactions on, as Windows has them. They are only used to
run transactions with IBM mainframes through Host Integration Server; without this
switch they are turned off.
.EXAMPLE
. .\WebServerDsc.ps1
$Packages = @(
    @{ Name = 'IisUrlRewrite'; DisplayName = '^IIS URL Rewrite Module 2$'
       Path = 'https://download.microsoft.com/download/1/2/8/128E2E22-C1B9-44A4-BE2A-5859ED1D4592/rewrite_amd64_en-US.msi'
       Sha256 = '<SHA256 of the vetted file>' }
    @{ Name = 'VcRedistX64'; DisplayName = '^Microsoft Visual C\+\+ (2015-20\d\d|v14) Redistributable \(x64\)'
       Path = 'https://aka.ms/vc14/vc_redist.x64.exe'; Type = 'Exe'
       Arguments = '/install /quiet /norestart'; SuccessExitCode = 1638
       Sha256 = '<SHA256 of the vetted file>' }
)
WebServerDsc -ComputerName WEB01 -SourcePath '\\fs01.contoso.com\Build\Web' -Package $Packages -OutputPath C:\Dsc\WebServerDsc
Start-DscConfiguration -Path C:\Dsc\WebServerDsc -ComputerName WEB01 -Wait -Verbose

Compiles WEB01.mof and applies it. Get each Sha256 with Get-FileHash after vetting the download.
.EXAMPLE
. .\WebServerDsc.ps1
$ConfigData = @{
    AllNodes = @(
        @{
            NodeName             = 'WEB01'
            CertificateFile      = 'C:\Dsc\Certs\WEB01-DscEncryption.cer'
            Thumbprint           = '0123456789ABCDEF0123456789ABCDEF01234567'
            PSDscAllowDomainUser = $true
        }
    )
}
$BuildCred = Get-Credential -Message 'Account that can read the build share'
WebServerDsc -ComputerName WEB01 -ConfigurationData $ConfigData -SourcePath '\\fs01.contoso.com\Build\Web' `
    -SourceCredential $BuildCred -ShareName wwwroot -ShareChangeAccess 'CONTOSO\WebDeploy' `
    -WritableFolder 'MAIN\App_Data' -DisableWebRootInheritance -OutputPath C:\Dsc\WebServerDsc
Start-DscConfiguration -Path C:\Dsc\WebServerDsc -ComputerName WEB01 -Wait -Verbose

Encrypts the source credential in the .mof with the node's DSC certificate (the LCM
must be configured with the same thumbprint), shares the web root with the deployment
group and removes inherited NTFS rights from it. Delete the .mof files when done.
#>
Configuration WebServerDsc {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSReviewUnusedParameter', '',
        Justification = 'Parameters are used inside the Node block, which this rule does not scan.'
    )]
    param (
        [ValidateNotNullOrEmpty()]
        [string[]]$ComputerName = 'localhost',

        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$SourcePath,

        [System.Management.Automation.PSCredential]
        $SourceCredential,

        [ValidatePattern('^[A-Za-z]:\\')]
        [string]$WorkingPath = 'C:\Temp\ServerBuilder',

        [string]$Net35SourcePath,

        [ValidateNotNullOrEmpty()]
        [string[]]$WindowsFeature = @(
            'NET-Framework-45-Features', 'NET-Framework-45-Core', 'NET-Framework-45-ASPNET',
            'NET-WCF-Services45', 'NET-WCF-HTTP-Activation45', 'NET-WCF-TCP-PortSharing45',
            'WAS-Process-Model', 'WAS-NET-Environment', 'WAS-Config-APIs',
            'RSAT-SNMP', 'SNMP-WMI-Provider', 'Web-Server', 'Web-WebServer', 'Web-Common-Http',
            'Web-Default-Doc', 'Web-Http-Errors', 'Web-Static-Content',
            'Web-Http-Redirect', 'Web-Health', 'Web-Http-Logging', 'Web-Custom-Logging',
            'Web-Log-Libraries', 'Web-Request-Monitor', 'Web-Http-Tracing', 'Web-Performance',
            'Web-Stat-Compression', 'Web-Dyn-Compression', 'Web-Security', 'Web-Filtering',
            'Web-Basic-Auth', 'Web-IP-Security', 'Web-Url-Auth', 'Web-App-Dev', 'Web-Net-Ext',
            'Web-Net-Ext45', 'Web-Asp-Net', 'Web-Asp-Net45', 'Web-ISAPI-Ext',
            'Web-ISAPI-Filter', 'Web-Includes', 'Web-WebSockets', 'Web-Mgmt-Tools', 'Web-Mgmt-Console',
            'Web-Mgmt-Compat', 'Web-Metabase', 'Web-Lgcy-Mgmt-Console', 'Web-Lgcy-Scripting',
            'Web-WMI', 'Web-Scripting-Tools', 'Web-Mgmt-Service'
        ),

        [string[]]$RemoveAppPool = @(
            '.NET v2.0', '.NET v2.0 Classic', '.NET v4.5', '.NET v4.5 Classic',
            'Classic .NET AppPool', 'DefaultAppPool'
        ),

        [ValidatePattern('^[A-Za-z]:\\')]
        [string]$IisLogPath = 'D:\LogFiles',

        [hashtable[]]$Package,

        [ValidatePattern('^[A-Za-z]:\\')]
        [string]$WebRootPath = 'E:\wwwroot',

        [string[]]$SiteFolder = @('MAIN'),

        [string]$ShareName = '',

        [string[]]$ShareFullAccess = @('BUILTIN\Administrators'),

        [string[]]$ShareChangeAccess = @(),

        [string[]]$ShareReadAccess = @(),

        [string[]]$WebRootFullControl = @('BUILTIN\Administrators'),

        [string[]]$WebRootModify = @(),

        [string[]]$WebRootReadAndExecute = @('BUILTIN\Users', 'BUILTIN\IIS_IUSRS', 'NT AUTHORITY\IUSR'),

        [switch]$DisableWebRootInheritance,

        [string[]]$WritableFolder = @(),

        [string[]]$WritableFolderPrincipal = @('BUILTIN\IIS_IUSRS'),

        [switch]$EnableAspParentPaths,

        [switch]$EnableAspClientDebug,

        [switch]$EnableAspServerDebugging,

        [switch]$EnableAspScriptErrorsToBrowser,

        [ValidateSet('Mutual', 'Incoming', 'NoAuth')]
        [string]$DtcAuthenticationLevel = 'Mutual',

        [switch]$DtcInboundTransactions,

        [switch]$DtcOutboundTransactions,

        [switch]$DtcLuTransactions
    )

    Import-DscResource -ModuleName PSDesiredStateConfiguration
    Import-DscResource -ModuleName WebAdministrationDsc
    Import-DscResource -ModuleName ComputerManagementDsc
    Import-DscResource -ModuleName cNtfsAccessControl

    # ---- Validate input at compile time ----
    if ($WindowsFeature -notcontains 'Web-Server') {
        throw "-WindowsFeature must include 'Web-Server'."
    }
    # Each feature once (names are not case-sensitive). NET-Framework-Core has its own resource.
    $SeenFeature = @{ 'NET-Framework-Core' = $true }
    $FeatureList = @()
    foreach ($FeatureName in @($WindowsFeature | Where-Object { $_ } | ForEach-Object { $_.Trim() })) {
        if (-not $SeenFeature.ContainsKey($FeatureName)) {
            $SeenFeature[$FeatureName] = $true
            $FeatureList += $FeatureName
        }
    }

    if (-not $Net35SourcePath) {
        $Net35SourcePath = [System.IO.Path]::Combine($WorkingPath, 'sources\sxs')
    }
    $PreReqPath = [System.IO.Path]::Combine($WorkingPath, 'PreReqs')
    $InstallLogPath = [System.IO.Path]::Combine($WorkingPath, 'Logs')

    # With inheritance off, SYSTEM needs its own entry.
    $FullControlList = @($WebRootFullControl | Where-Object { $_ })
    if ($DisableWebRootInheritance) {
        $ListedPrincipal = $FullControlList + @($WebRootModify) + @($WebRootReadAndExecute)
        if (@($ListedPrincipal | Where-Object { $_ -in 'NT AUTHORITY\SYSTEM', 'SYSTEM' }).Count -eq 0) {
            $FullControlList += 'NT AUTHORITY\SYSTEM'
        }
    }
    $AllAclPrincipal = $FullControlList + @($WebRootModify) + @($WebRootReadAndExecute) | Where-Object { $_ }
    $DuplicatePrincipal = @($AllAclPrincipal | Group-Object | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
    if ($DuplicatePrincipal.Count -gt 0) {
        throw "Principal(s) listed in more than one -WebRoot* access list: $($DuplicatePrincipal -join ', ')."
    }
    if ($ShareName) {
        $AllSharePrincipal = @($ShareFullAccess) + @($ShareChangeAccess) + @($ShareReadAccess) | Where-Object { $_ }
        $DuplicateSharePrincipal = @($AllSharePrincipal | Group-Object | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
        if ($DuplicateSharePrincipal.Count -gt 0) {
            throw "Principal(s) listed in more than one -Share*Access list: $($DuplicateSharePrincipal -join ', ')."
        }
    }

    # Folders under the web root: normalized, each one once (names are not case-sensitive).
    $SiteFolderList = @($SiteFolder | Where-Object { $_ } | ForEach-Object { ($_ -replace '/', '\').Trim().Trim('\') } | Where-Object { $_ })
    $WritableFolderInput = @($WritableFolder | Where-Object { $_ } | ForEach-Object { ($_ -replace '/', '\').Trim().Trim('\') } | Where-Object { $_ })
    $SeenFolder = @{}
    $FolderResourceOwner = @{}
    $AllFolderList = @()
    $WritableFolderList = @()
    foreach ($Folder in $SiteFolderList + $WritableFolderInput) {
        if ([System.IO.Path]::IsPathRooted($Folder) -or $Folder -match '(^|\\)\.\.(\\|$)') {
            throw "Folder '$Folder' must be a relative path under -WebRootPath without '..'."
        }
        $FolderResourceName = $Folder -replace '[^A-Za-z0-9]', '_'
        if ($FolderResourceOwner.ContainsKey($FolderResourceName) -and $FolderResourceOwner[$FolderResourceName] -ne $Folder) {
            throw "Folders '$Folder' and '$($FolderResourceOwner[$FolderResourceName])' differ only in punctuation and can't be told apart. Rename one."
        }
        $FolderResourceOwner[$FolderResourceName] = $Folder
        if (-not $SeenFolder.ContainsKey($Folder)) {
            $SeenFolder[$Folder] = $true
            $AllFolderList += $Folder
        }
    }
    foreach ($Folder in $WritableFolderInput) {
        if ($WritableFolderList -notcontains $Folder) {
            $WritableFolderList += $Folder
        }
    }

    if (($EnableAspParentPaths -or $EnableAspClientDebug -or $EnableAspServerDebugging -or $EnableAspScriptErrorsToBrowser) -and
        $WindowsFeature -notcontains 'Web-ASP') {
        throw "The -EnableAsp* switches need 'Web-ASP' in -WindowsFeature."
    }

    $PackageKeys = 'Name', 'DisplayName', 'Path', 'Sha256', 'Type', 'Arguments', 'SuccessExitCode'
    $PackageNames = @()
    foreach ($Entry in @($Package | Where-Object { $_ })) {
        $UnknownKey = @($Entry.Keys | Where-Object { $_ -notin $PackageKeys })
        if ($UnknownKey.Count -gt 0) {
            throw "A -Package entry ('$($Entry['Name'])') has unknown key(s): $($UnknownKey -join ', '). Allowed: $($PackageKeys -join ', ')."
        }
        foreach ($Key in 'Name', 'DisplayName', 'Path', 'Sha256') {
            if (-not $Entry[$Key]) {
                throw "A -Package entry ('$($Entry['Name'])') is missing the required key '$Key'."
            }
        }
        if ($Entry.Name -notmatch '^[A-Za-z0-9]+$') {
            throw "Package name '$($Entry.Name)' may contain only letters and digits."
        }
        if ($PackageNames -contains $Entry.Name) {
            throw "Package name '$($Entry.Name)' is used more than once."
        }
        $PackageNames += $Entry.Name
        try {
            [void][regex]::new([string]$Entry.DisplayName)
        }
        catch {
            throw "Package '$($Entry.Name)': DisplayName is not a valid regular expression: $($_.Exception.Message)"
        }
        if ($Entry.Path -match '^[A-Za-z][A-Za-z0-9+.-]*://') {
            if ($Entry.Path -notmatch '^https://') {
                throw "Package '$($Entry.Name)': only https:// URLs are allowed."
            }
        }
        elseif ($Entry.Path -notmatch '^\\\\[^\\]+\\[^\\]+\\' -and $Entry.Path -notmatch '^[A-Za-z]:\\') {
            throw "Package '$($Entry.Name)': Path must be an https:// URL, a UNC path or a full local path."
        }
        if ($Entry.Sha256 -notmatch '^[0-9A-Fa-f]{64}$') {
            throw "Package '$($Entry.Name)': Sha256 must be 64 hexadecimal characters."
        }
        if ($Entry.Type -and $Entry.Type -notin 'Msi', 'Exe') {
            throw "Package '$($Entry.Name)': Type must be Msi or Exe."
        }
        if (-not $Entry.Type -and $Entry.Path -notmatch '\.(msi|exe)$') {
            throw "Package '$($Entry.Name)': cannot infer Type from the path; add Type = 'Msi' or 'Exe'."
        }
        if (($Entry.Type -eq 'Exe' -or (-not $Entry.Type -and $Entry.Path -match '\.exe$')) -and -not $Entry.Arguments) {
            throw "Package '$($Entry.Name)': an EXE needs silent install Arguments (it runs without a desktop)."
        }
        try {
            [void][int[]]@($Entry.SuccessExitCode | Where-Object { $null -ne $_ })
        }
        catch {
            throw "Package '$($Entry.Name)': SuccessExitCode must be one or more whole numbers."
        }
    }

    Node $ComputerName {
        # ---- Build files and .NET 3.5 ----
        File WorkingFiles {
            Ensure          = 'Present'
            Type            = 'Directory'
            SourcePath      = $SourcePath
            DestinationPath = $WorkingPath
            Recurse         = $true
            Force           = $true
            Checksum        = 'ModifiedDate'
            MatchSource     = $true
            Credential      = $SourceCredential
        }

        File PreReqFolder {
            Ensure          = 'Present'
            Type            = 'Directory'
            DestinationPath = $PreReqPath
            DependsOn       = '[File]WorkingFiles'
        }

        File InstallLogFolder {
            Ensure          = 'Present'
            Type            = 'Directory'
            DestinationPath = $InstallLogPath
            DependsOn       = '[File]WorkingFiles'
        }

        WindowsFeature 'NET-Framework-Core' {
            Name      = 'NET-Framework-Core'
            Ensure    = 'Present'
            Source    = $Net35SourcePath
            DependsOn = '[File]WorkingFiles'
        }

        # ---- Windows features ----
        foreach ($FeatureName in $FeatureList) {
            WindowsFeature $FeatureName {
                Name   = $FeatureName
                Ensure = 'Present'
            }
        }

        # ---- IIS defaults and logging ----
        WebSite DefaultSite {
            Ensure          = 'Absent'
            Name            = 'Default Web Site'
            State           = 'Stopped'
            PhysicalPath    = 'C:\inetpub\wwwroot'
            ServerAutoStart = $false
            DependsOn       = '[WindowsFeature]Web-Server'
        }

        foreach ($PoolName in $RemoveAppPool) {
            WebAppPool "Remove $PoolName" {
                Name      = $PoolName
                State     = 'Stopped'
                Ensure    = 'Absent'
                DependsOn = '[WindowsFeature]Web-Server'
            }
        }

        File IisLogFolder {
            Ensure          = 'Present'
            Type            = 'Directory'
            DestinationPath = $IisLogPath
        }

        IisLogging Logging {
            LogPath              = $IisLogPath
            LogFlags             = @(
                'Date', 'Time', 'ClientIP', 'UserName', 'SiteName', 'ComputerName', 'ServerIP',
                'Method', 'UriStem', 'UriQuery', 'HttpStatus', 'Win32Status', 'BytesSent',
                'BytesRecv', 'TimeTaken', 'ServerPort', 'UserAgent', 'Cookie', 'Referer', 'Host',
                'HttpSubStatus', 'ProtocolVersion'
            )
            LogPeriod            = 'Daily'
            LoglocalTimeRollover = $true
            LogTargetW3C         = 'File'
            LogCustomFields      = @(
                DSC_LogCustomField {
                    LogFieldName = 'X-Forwarded-For'
                    SourceName   = 'X-Forwarded-For'
                    SourceType   = 'RequestHeader'
                    Ensure       = 'Present'
                }
            )
            DependsOn            = '[WindowsFeature]Web-Server', '[File]IisLogFolder'
        }

        # ---- Packages (MSI / EXE), SHA256-verified, installed one after the other ----
        $PreviousPackageId = $null
        foreach ($Entry in @($Package | Where-Object { $_ })) {
            $PackageName = [string]$Entry.Name
            $PackageDisplayName = [string]$Entry.DisplayName
            $PackageSource = [string]$Entry.Path
            $PackageSha256 = ([string]$Entry.Sha256).ToUpperInvariant()
            $PackageArguments = [string]$Entry.Arguments
            $PackageType = if ($Entry.Type) {
                [string]$Entry.Type
            }
            elseif ($PackageSource -match '\.exe$') {
                'Exe'
            }
            else {
                'Msi'
            }
            $PackageExtension = $PackageType.ToLowerInvariant()
            $PackageDownloadPath = [System.IO.Path]::Combine($PreReqPath, "$PackageName.$PackageExtension")
            $PackageLogFile = [System.IO.Path]::Combine($InstallLogPath, "$PackageName.log")
            $PackageSuccessCodes = (@(0, 3010, 1641) + [int[]]@($Entry.SuccessExitCode | Where-Object { $null -ne $_ })) -join ','
            $PackageDependsOn = @('[File]PreReqFolder', '[File]InstallLogFolder', '[WindowsFeature]Web-Server')
            if ($PreviousPackageId) {
                $PackageDependsOn += $PreviousPackageId
            }
            $PreviousPackageId = "[Script]Package$PackageName"

            Script "Package$PackageName" {
                GetScript  = {
                    $UninstallKeys = @(
                        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
                    )
                    $Installed = @(Get-ItemProperty -Path $UninstallKeys -ErrorAction SilentlyContinue |
                            Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -match $using:PackageDisplayName } |
                            ForEach-Object { $_.DisplayName })
                    @{ Result = ($Installed -join '; ') }
                }
                TestScript = {
                    $UninstallKeys = @(
                        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
                    )
                    $Installed = @(Get-ItemProperty -Path $UninstallKeys -ErrorAction SilentlyContinue |
                            Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -match $using:PackageDisplayName })
                    $Installed.Count -gt 0
                }
                SetScript  = {
                    $ErrorActionPreference = 'Stop'
                    $ProgressPreference = 'SilentlyContinue'
                    $Name = $using:PackageName
                    $Source = $using:PackageSource
                    $ExpectedHash = $using:PackageSha256
                    $LogFile = $using:PackageLogFile
                    $DisplayPattern = $using:PackageDisplayName
                    $ExtraArguments = $using:PackageArguments
                    $InstallerPath = $Source

                    if ($Source -match '^https://' -or $Source -match '^\\\\') {
                        # Not on this computer: copy it here, check the copy, run the copy.
                        $InstallerPath = $using:PackageDownloadPath
                        $IsValid = (Test-Path -LiteralPath $InstallerPath) -and
                        ((Get-FileHash -LiteralPath $InstallerPath -Algorithm SHA256).Hash -eq $ExpectedHash)
                        if (-not $IsValid) {
                            $PartialPath = "$InstallerPath.partial"
                            Remove-Item -LiteralPath $PartialPath, $InstallerPath -Force -ErrorAction SilentlyContinue
                            Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] Copying $Name from $Source"
                            if ($Source -match '^https://') {
                                [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
                                Invoke-WebRequest -Uri $Source -OutFile $PartialPath -UseBasicParsing
                            }
                            else {
                                Copy-Item -LiteralPath $Source -Destination $PartialPath -Force
                            }
                            $ActualHash = (Get-FileHash -LiteralPath $PartialPath -Algorithm SHA256).Hash
                            if ($ActualHash -ne $ExpectedHash) {
                                Remove-Item -LiteralPath $PartialPath -Force
                                throw "Package '$Name': SHA256 of the file from '$Source' is $ActualHash, expected $ExpectedHash. Not installing."
                            }
                            Move-Item -LiteralPath $PartialPath -Destination $InstallerPath -Force
                        }
                    }
                    else {
                        if (-not (Test-Path -LiteralPath $InstallerPath -PathType Leaf)) {
                            throw "Package '$Name': installer not found: $InstallerPath"
                        }
                        $ActualHash = (Get-FileHash -LiteralPath $InstallerPath -Algorithm SHA256).Hash
                        if ($ActualHash -ne $ExpectedHash) {
                            throw "Package '$Name': SHA256 of '$InstallerPath' is $ActualHash, expected $ExpectedHash. Not installing."
                        }
                    }

                    # No -Wait: it would also wait for every program the installer leaves running.
                    if ($using:PackageType -eq 'Msi') {
                        $ArgumentList = "/i `"$InstallerPath`" /qn /norestart /l*v `"$LogFile`" $ExtraArguments"
                        $Process = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList $ArgumentList -PassThru
                    }
                    else {
                        $Process = Start-Process -FilePath $InstallerPath -ArgumentList $ExtraArguments -PassThru
                    }
                    # Keeping the handle makes the exit code available after the process ends.
                    $null = $Process.Handle
                    $Process.WaitForExit()

                    $ExitCode = $Process.ExitCode
                    $SuccessCodes = @(($using:PackageSuccessCodes) -split ',' | ForEach-Object { [int]$_ })
                    if ($ExitCode -eq 1618) {
                        throw "Package '$Name': another installation is in progress (exit code 1618). It will be retried at the next consistency check."
                    }
                    if ($SuccessCodes -notcontains $ExitCode) {
                        throw "Package '$Name': installer failed with exit code $ExitCode. MSI log (if any): $LogFile"
                    }
                    if ($ExitCode -eq 3010 -or $ExitCode -eq 1641) {
                        Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] Package '$Name' requires a reboot (exit code $ExitCode)."
                        Set-Variable -Name DSCMachineStatus -Scope Global -Value 1
                    }

                    # The same check as TestScript: a pattern that matches nothing would reinstall forever.
                    $UninstallKeys = @(
                        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
                    )
                    $Installed = @(Get-ItemProperty -Path $UninstallKeys -ErrorAction SilentlyContinue |
                            Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -match $DisplayPattern })
                    if ($Installed.Count -eq 0) {
                        throw "Package '$Name': the installer ended with exit code $ExitCode, but no installed program matches the DisplayName pattern '$DisplayPattern'. Correct DisplayName in -Package."
                    }
                }
                DependsOn  = $PackageDependsOn
            }
        }

        # ---- Web root, share and NTFS rights ----
        File WebRoot {
            Ensure          = 'Present'
            Type            = 'Directory'
            DestinationPath = $WebRootPath
        }

        foreach ($Folder in $AllFolderList) {
            File "WebRootFolder_$($Folder -replace '[^A-Za-z0-9]', '_')" {
                Ensure          = 'Present'
                Type            = 'Directory'
                DestinationPath = [System.IO.Path]::Combine($WebRootPath, $Folder)
                DependsOn       = '[File]WebRoot'
            }
        }

        if ($ShareName) {
            SmbShare WebRootShare {
                Ensure       = 'Present'
                Name         = $ShareName
                Path         = $WebRootPath
                FullAccess   = $ShareFullAccess
                ChangeAccess = $ShareChangeAccess
                ReadAccess   = $ShareReadAccess
                Force        = $true
                DependsOn    = '[File]WebRoot'
            }
        }

        $AclRule = @()
        $AclRule += @($FullControlList | ForEach-Object { @{ Principal = $_; Rights = 'FullControl' } })
        $AclRule += @($WebRootModify | Where-Object { $_ } | ForEach-Object { @{ Principal = $_; Rights = 'Modify' } })
        $AclRule += @($WebRootReadAndExecute | Where-Object { $_ } | ForEach-Object { @{ Principal = $_; Rights = 'ReadAndExecute' } })
        $AclResourceId = @()
        foreach ($Rule in $AclRule) {
            $AclResourceName = "WebRoot_$($Rule.Rights)_$($Rule.Principal -replace '[^A-Za-z0-9]', '_')"
            $AclResourceId += "[cNtfsPermissionEntry]$AclResourceName"
            cNtfsPermissionEntry $AclResourceName {
                Ensure                   = 'Present'
                Path                     = $WebRootPath
                Principal                = $Rule.Principal
                AccessControlInformation = @(
                    cNtfsAccessControlInformation {
                        AccessControlType  = 'Allow'
                        FileSystemRights   = $Rule.Rights
                        Inheritance        = 'ThisFolderSubfoldersAndFiles'
                        NoPropagateInherit = $false
                    }
                )
                DependsOn                = '[File]WebRoot', '[WindowsFeature]Web-Server'
            }
        }

        if ($DisableWebRootInheritance) {
            # After the explicit entries exist, so nobody is locked out in between.
            cNtfsPermissionsInheritance WebRootInheritance {
                Path              = $WebRootPath
                Enabled           = $false
                PreserveInherited = $false
                DependsOn         = $AclResourceId
            }
        }

        foreach ($Folder in $WritableFolderList) {
            foreach ($WriterPrincipal in @($WritableFolderPrincipal | Where-Object { $_ })) {
                cNtfsPermissionEntry "Writable_$($Folder -replace '[^A-Za-z0-9]', '_')_$($WriterPrincipal -replace '[^A-Za-z0-9]', '_')" {
                    Ensure                   = 'Present'
                    Path                     = [System.IO.Path]::Combine($WebRootPath, $Folder)
                    Principal                = $WriterPrincipal
                    AccessControlInformation = @(
                        cNtfsAccessControlInformation {
                            AccessControlType  = 'Allow'
                            FileSystemRights   = 'Modify'
                            Inheritance        = 'ThisFolderSubfoldersAndFiles'
                            NoPropagateInherit = $false
                        }
                    )
                    DependsOn                = "[File]WebRootFolder_$($Folder -replace '[^A-Za-z0-9]', '_')", '[WindowsFeature]Web-Server'
                }
            }
        }

        # ---- Classic ASP (server-wide): off unless enabled ----
        if ($WindowsFeature -contains 'Web-ASP') {
            # name=True|False pairs, e.g. 'enableParentPaths=False;appAllowClientDebug=False'
            $AspDesired = @(
                "enableParentPaths=$([bool]$EnableAspParentPaths)"
                "appAllowClientDebug=$([bool]$EnableAspClientDebug)"
                "appAllowDebugging=$([bool]$EnableAspServerDebugging)"
                "scriptErrorSentToBrowser=$([bool]$EnableAspScriptErrorsToBrowser)"
            ) -join ';'

            Script AspServerSetting {
                GetScript  = {
                    Import-Module WebAdministration -ErrorAction Stop
                    $Current = foreach ($Pair in ($using:AspDesired -split ';')) {
                        $SettingName = ($Pair -split '=')[0]
                        $Value = Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/asp' -Name $SettingName
                        "$SettingName=$([bool]$Value.Value)"
                    }
                    @{ Result = ($Current -join ';') }
                }
                TestScript = {
                    Import-Module WebAdministration -ErrorAction Stop
                    $InState = $true
                    foreach ($Pair in ($using:AspDesired -split ';')) {
                        $SettingName, $Wanted = $Pair -split '='
                        $Value = Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/asp' -Name $SettingName
                        if ([string][bool]$Value.Value -ne $Wanted) {
                            Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] ASP $SettingName is $([bool]$Value.Value), want $Wanted."
                            $InState = $false
                        }
                    }
                    $InState
                }
                SetScript  = {
                    $ErrorActionPreference = 'Stop'
                    Import-Module WebAdministration
                    foreach ($Pair in ($using:AspDesired -split ';')) {
                        $SettingName, $Wanted = $Pair -split '='
                        Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/asp' -Name $SettingName -Value ($Wanted -eq 'True')
                    }
                }
                DependsOn  = '[WindowsFeature]Web-ASP'
            }
        }

        # ---- MSDTC network security ----
        $DtcAuthLevel = $DtcAuthenticationLevel
        $DtcInbound = [string][bool]$DtcInboundTransactions
        $DtcOutbound = [string][bool]$DtcOutboundTransactions
        $DtcLu = [string][bool]$DtcLuTransactions

        Script MsdtcNetworkSetting {
            GetScript  = {
                $Setting = Get-DtcNetworkSetting -DtcName 'Local'
                @{ Result = "AuthenticationLevel=$($Setting.AuthenticationLevel); Inbound=$($Setting.InboundTransactionsEnabled); Outbound=$($Setting.OutboundTransactionsEnabled); LU=$($Setting.LUTransactionsEnabled)" }
            }
            TestScript = {
                $Setting = Get-DtcNetworkSetting -DtcName 'Local'
                ($Setting.AuthenticationLevel -eq $using:DtcAuthLevel) -and
                ([string]$Setting.InboundTransactionsEnabled -eq $using:DtcInbound) -and
                ([string]$Setting.OutboundTransactionsEnabled -eq $using:DtcOutbound) -and
                ([string]$Setting.LUTransactionsEnabled -eq $using:DtcLu) -and
                (-not $Setting.RemoteClientAccessEnabled) -and
                (-not $Setting.RemoteAdministrationAccessEnabled) -and
                (-not $Setting.XATransactionsEnabled)
            }
            SetScript  = {
                $ErrorActionPreference = 'Stop'
                $DtcParameter = @{
                    DtcName                           = 'Local'
                    AuthenticationLevel               = $using:DtcAuthLevel
                    InboundTransactionsEnabled        = ($using:DtcInbound -eq 'True')
                    OutboundTransactionsEnabled       = ($using:DtcOutbound -eq 'True')
                    LUTransactionsEnabled             = ($using:DtcLu -eq 'True')
                    RemoteClientAccessEnabled         = $false
                    RemoteAdministrationAccessEnabled = $false
                    XATransactionsEnabled             = $false
                    Confirm                           = $false
                }
                Set-DtcNetworkSetting @DtcParameter
            }
        }
    }
}
