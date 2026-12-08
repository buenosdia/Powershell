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
  - sets server-wide IIS W3C logging (with an X-Forwarded-For custom field)
  - installs the packages in -Package (MSI or EXE, SHA256-verified) and, optionally,
    a custom culture installer that supports a silent install
  - creates the web root, shares it and grants NTFS rights
  - turns classic ASP debugging, browser error output and parent paths OFF
  - sets MSDTC network security (Mutual authentication, no inbound/outbound)

Every insecure setting of the original build is off by default and has a parameter
to loosen it per server. NTFS rights and share access lists are enforced as given.

Required DSC resource modules (install on the authoring machine and the node):
  PSDesiredStateConfiguration 1.1 (built in), WebAdministrationDsc 4.1.0 or later,
  ComputerManagementDsc 8.0.0 or later (SmbShare), cNtfsAccessControl 1.4.1 or later.

Gotchas:
  - Downloads must use https:// and must have a Sha256; a mismatch fails the resource.
  - Installers run as SYSTEM with no desktop: every EXE needs silent arguments.
  - If another installation is running (exit code 1618) the resource fails and is
    retried at the next consistency check; no installer process is ever killed.
  - -SourceCredential is stored in the .mof: encrypt it with a certificate (see
    the examples). PSDscAllowPlainTextPassword is for labs only.
.PARAMETER ComputerName
Node name(s) to compile a .mof for. Must match NodeName in -ConfigurationData.
.PARAMETER SourcePath
Folder (local or UNC) with the build files. Copied to -WorkingPath. Must contain
sources\sxs for .NET 3.5 unless -Net35SourcePath points elsewhere.
.PARAMETER SourceCredential
Account used to read -SourcePath when the computer account cannot.
.PARAMETER WorkingPath
Local folder the build files are copied to. Downloads go to <WorkingPath>\PreReqs,
installer logs to <WorkingPath>\Logs.
.PARAMETER Package
Packages to install. Each entry is a hashtable with these keys:
  Name            Letters and digits only; used for the resource and file names.
  DisplayName     Regex matched against installed programs (both registry views).
                  Anchor it (^...$) so an x64 product does not satisfy an x86 test.
  Path            https:// URL or local/UNC path of the installer.
  Sha256          SHA256 of the installer. Required for URLs, checked when given.
  Type            Msi or Exe. Inferred from the extension when omitted.
  Arguments       Extra msiexec properties (Msi) or silent switches (Exe; required).
  SuccessExitCode Extra exit codes that mean success (0, 3010, 1641 always do).
.PARAMETER CustomCultureName
Culture name the custom culture installer registers (checked under
HKLM:\SYSTEM\CurrentControlSet\Control\Nls\CustomLocale), e.g. ht.
.PARAMETER CustomCultureInstallerPath
Local/UNC path of a custom culture installer EXE. Skipped when empty. It must
support an unattended install; give the switches in -CustomCultureInstallerArguments.
.PARAMETER WebRootPath
Folder that is shared and receives the NTFS rights (the parent of the site folders).
.PARAMETER SiteFolder
Site folders created under -WebRootPath.
.PARAMETER ShareName
Share name for -WebRootPath. Empty skips the share.
.PARAMETER ShareChangeAccess
Principals given Change on the share (default none). -ShareFullAccess,
-ShareChangeAccess and -ShareReadAccess are enforced exactly as given.
.PARAMETER WebRootModify
Principals granted Modify on the whole web root (e.g. a deployment group).
.PARAMETER WebRootReadAndExecute
Principals granted ReadAndExecute on -WebRootPath (includes the IIS accounts).
.PARAMETER WritableFolder
Folders, relative to -WebRootPath, where -WritableFolderPrincipal gets Modify
(e.g. upload or cache folders an application writes to).
.PARAMETER EnableAspParentPaths
Each -EnableAsp* switch turns the matching server-wide classic ASP setting on.
They are off by default; enable them only on servers whose applications need them.
.PARAMETER DtcAuthenticationLevel
MSDTC network authentication: Mutual (default), Incoming or NoAuth.
.EXAMPLE
. .\WebServerDsc.ps1
$Packages = @(
    @{ Name = 'IisUrlRewrite'; DisplayName = '^IIS URL Rewrite Module 2$'
       Path = 'https://download.microsoft.com/download/1/2/8/128E2E22-C1B9-44A4-BE2A-5859ED1D4592/rewrite_amd64_en-US.msi'
       Sha256 = '<SHA256 of the vetted file>' }
    @{ Name = 'VcRedistX64'; DisplayName = '^Microsoft Visual C\+\+ (2015-20\d\d|v14) Redistributable \(x64\)'
       Path = 'https://aka.ms/vs/17/release/vc_redist.x64.exe'; Type = 'Exe'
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
    -SourceCredential $BuildCred -ShareChangeAccess 'CONTOSO\WebDeploy' -WritableFolder 'MAIN\App_Data' `
    -OutputPath C:\Dsc\WebServerDsc
Start-DscConfiguration -Path C:\Dsc\WebServerDsc -ComputerName WEB01 -Wait -Verbose

Encrypts the source credential in the .mof with the node's DSC certificate (the LCM
must be configured with the same thumbprint). Delete the .mof files when done.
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
            'Web-Default-Doc', 'Web-Dir-Browsing', 'Web-Http-Errors', 'Web-Static-Content',
            'Web-Http-Redirect', 'Web-Health', 'Web-Http-Logging', 'Web-Custom-Logging',
            'Web-Log-Libraries', 'Web-Request-Monitor', 'Web-Http-Tracing', 'Web-Performance',
            'Web-Stat-Compression', 'Web-Dyn-Compression', 'Web-Security', 'Web-Filtering',
            'Web-Basic-Auth', 'Web-IP-Security', 'Web-Url-Auth', 'Web-App-Dev', 'Web-Net-Ext',
            'Web-Net-Ext45', 'Web-ASP', 'Web-Asp-Net', 'Web-Asp-Net45', 'Web-ISAPI-Ext',
            'Web-ISAPI-Filter', 'Web-Includes', 'Web-Mgmt-Tools', 'Web-Mgmt-Console',
            'Web-Mgmt-Compat', 'Web-Metabase', 'Web-Lgcy-Mgmt-Console', 'Web-Lgcy-Scripting',
            'Web-WMI', 'Web-Scripting-Tools', 'Web-Mgmt-Service'
        ),

        [string[]]$RemoveAppPool = @(
            '.NET v2.0', '.NET v2.0 Classic', '.NET v4.5', '.NET v4.5 Classic',
            'Classic .NET AppPool', 'DefaultAppPool'
        ),

        [ValidateNotNullOrEmpty()]
        [string]$IisLogPath = 'D:\LogFiles',

        [hashtable[]]$Package,

        [ValidatePattern('^[A-Za-z0-9-]*$')]
        [string]$CustomCultureName,

        [string]$CustomCultureInstallerPath,

        [string]$CustomCultureInstallerArguments,

        [ValidatePattern('^([0-9A-Fa-f]{64})?$')]
        [string]$CustomCultureInstallerSha256,

        [ValidatePattern('^[A-Za-z]:\\')]
        [string]$WebRootPath = 'E:\wwwroot',

        [string[]]$SiteFolder = @('MAIN'),

        [string]$ShareName = 'wwwroot',

        [string[]]$ShareFullAccess = @('BUILTIN\Administrators'),

        [string[]]$ShareChangeAccess = @(),

        [string[]]$ShareReadAccess = @('NT AUTHORITY\Authenticated Users'),

        [string[]]$WebRootFullControl = @('BUILTIN\Administrators'),

        [string[]]$WebRootModify = @(),

        [string[]]$WebRootReadAndExecute = @('BUILTIN\Users', 'BUILTIN\IIS_IUSRS', 'NT AUTHORITY\IUSR'),

        [string[]]$WritableFolder = @(),

        [string[]]$WritableFolderPrincipal = @('BUILTIN\IIS_IUSRS'),

        [switch]$EnableAspParentPaths,

        [switch]$EnableAspClientDebug,

        [switch]$EnableAspServerDebugging,

        [switch]$EnableAspScriptErrorsToBrowser,

        [ValidateSet('Mutual', 'Incoming', 'NoAuth')]
        [string]$DtcAuthenticationLevel = 'Mutual',

        [switch]$DtcInboundTransactions,

        [switch]$DtcOutboundTransactions
    )

    Import-DscResource -ModuleName PSDesiredStateConfiguration
    Import-DscResource -ModuleName WebAdministrationDsc
    Import-DscResource -ModuleName ComputerManagementDsc
    Import-DscResource -ModuleName cNtfsAccessControl

    # ---- Validate input at compile time ----
    if ($WindowsFeature -notcontains 'Web-Server') {
        throw "-WindowsFeature must include 'Web-Server'."
    }
    if (-not $Net35SourcePath) {
        $Net35SourcePath = [System.IO.Path]::Combine($WorkingPath, 'sources\sxs')
    }
    $PreReqPath = [System.IO.Path]::Combine($WorkingPath, 'PreReqs')
    $InstallLogPath = [System.IO.Path]::Combine($WorkingPath, 'Logs')

    $AllAclPrincipal = @($WebRootFullControl) + @($WebRootModify) + @($WebRootReadAndExecute) | Where-Object { $_ }
    $DuplicatePrincipal = @($AllAclPrincipal | Group-Object | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
    if ($DuplicatePrincipal.Count -gt 0) {
        throw "Principal(s) listed in more than one -WebRoot* access list: $($DuplicatePrincipal -join ', ')."
    }
    foreach ($Folder in @($SiteFolder) + @($WritableFolder) | Where-Object { $_ }) {
        if ([System.IO.Path]::IsPathRooted($Folder) -or $Folder -match '(^|[\\/])\.\.([\\/]|$)') {
            throw "Folder '$Folder' must be a relative path under -WebRootPath without '..'."
        }
    }

    if ($CustomCultureInstallerPath -and (-not $CustomCultureName -or -not $CustomCultureInstallerArguments)) {
        throw '-CustomCultureInstallerPath requires -CustomCultureName and -CustomCultureInstallerArguments (silent install switches).'
    }

    $PackageNames = @()
    foreach ($Entry in @($Package | Where-Object { $_ })) {
        foreach ($Key in 'Name', 'DisplayName', 'Path') {
            if (-not $Entry[$Key]) {
                throw "A -Package entry is missing the required key '$Key'."
            }
        }
        if ($Entry.Name -notmatch '^[A-Za-z0-9]+$') {
            throw "Package name '$($Entry.Name)' may contain only letters and digits."
        }
        if ($PackageNames -contains $Entry.Name) {
            throw "Package name '$($Entry.Name)' is used more than once."
        }
        $PackageNames += $Entry.Name
        if ($Entry.Path -match '^[A-Za-z][A-Za-z0-9+.-]*://') {
            if ($Entry.Path -notmatch '^https://') {
                throw "Package '$($Entry.Name)': only https:// URLs are allowed."
            }
            if (-not $Entry.Sha256) {
                throw "Package '$($Entry.Name)': Sha256 is required for a download."
            }
        }
        if ($Entry.Sha256 -and $Entry.Sha256 -notmatch '^[0-9A-Fa-f]{64}$') {
            throw "Package '$($Entry.Name)': Sha256 must be 64 hexadecimal characters."
        }
        if ($Entry.Type -and $Entry.Type -notin 'Msi', 'Exe') {
            throw "Package '$($Entry.Name)': Type must be Msi or Exe."
        }
        if (-not $Entry.Type -and $Entry.Path -notmatch '\.(msi|exe)$') {
            throw "Package '$($Entry.Name)': cannot infer Type from the path; add Type = 'Msi' or 'Exe'."
        }
        if (($Entry.Type -eq 'Exe' -or $Entry.Path -match '\.exe$') -and -not $Entry.Arguments) {
            throw "Package '$($Entry.Name)': an EXE needs silent install Arguments (it runs without a desktop)."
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
        foreach ($FeatureName in $WindowsFeature) {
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
                    SourceType   = 'ResponseHeader'
                    Ensure       = 'Present'
                }
            )
            DependsOn            = '[WindowsFeature]Web-Server', '[File]IisLogFolder'
        }

        # ---- Packages (MSI / EXE), SHA256-verified, installed synchronously ----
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
            $PackageSuccessCodes = (@(0, 3010, 1641) + @($Entry.SuccessExitCode | Where-Object { $null -ne $_ })) -join ','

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
                    $InstallerPath = $Source

                    if ($Source -match '^https://') {
                        $InstallerPath = $using:PackageDownloadPath
                        $IsValid = (Test-Path -LiteralPath $InstallerPath) -and
                        ((Get-FileHash -LiteralPath $InstallerPath -Algorithm SHA256).Hash -eq $ExpectedHash)
                        if (-not $IsValid) {
                            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
                            $PartialPath = "$InstallerPath.partial"
                            Remove-Item -LiteralPath $PartialPath, $InstallerPath -Force -ErrorAction SilentlyContinue
                            Write-Verbose "Downloading $Name from $Source"
                            Invoke-WebRequest -Uri $Source -OutFile $PartialPath -UseBasicParsing
                            $ActualHash = (Get-FileHash -LiteralPath $PartialPath -Algorithm SHA256).Hash
                            if ($ActualHash -ne $ExpectedHash) {
                                Remove-Item -LiteralPath $PartialPath -Force
                                throw "Package '$Name': SHA256 of the download is $ActualHash, expected $ExpectedHash. Not installing."
                            }
                            Move-Item -LiteralPath $PartialPath -Destination $InstallerPath -Force
                        }
                    }
                    elseif ($ExpectedHash) {
                        $ActualHash = (Get-FileHash -LiteralPath $InstallerPath -Algorithm SHA256).Hash
                        if ($ActualHash -ne $ExpectedHash) {
                            throw "Package '$Name': SHA256 of '$InstallerPath' is $ActualHash, expected $ExpectedHash. Not installing."
                        }
                    }

                    if ($using:PackageType -eq 'Msi') {
                        $ArgumentList = "/i `"$InstallerPath`" /qn /norestart /l*v `"$LogFile`" $($using:PackageArguments)"
                        $Process = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList $ArgumentList -Wait -PassThru
                    }
                    else {
                        $Process = Start-Process -FilePath $InstallerPath -ArgumentList $using:PackageArguments -Wait -PassThru
                    }

                    $ExitCode = $Process.ExitCode
                    $SuccessCodes = @(($using:PackageSuccessCodes) -split ',' | ForEach-Object { [int]$_ })
                    if ($ExitCode -eq 1618) {
                        throw "Package '$Name': another installation is in progress (exit code 1618). It will be retried at the next consistency check."
                    }
                    if ($SuccessCodes -notcontains $ExitCode) {
                        throw "Package '$Name': installer failed with exit code $ExitCode. MSI log (if any): $LogFile"
                    }
                    if ($ExitCode -eq 3010 -or $ExitCode -eq 1641) {
                        Write-Verbose "Package '$Name' requires a reboot (exit code $ExitCode)."
                        Set-Variable -Name DSCMachineStatus -Scope Global -Value 1
                    }
                }
                DependsOn  = '[File]PreReqFolder', '[File]InstallLogFolder'
            }
        }

        # ---- Optional custom culture installer (must support a silent install) ----
        if ($CustomCultureInstallerPath) {
            $CultureName = $CustomCultureName
            $CultureInstaller = $CustomCultureInstallerPath
            $CultureArguments = $CustomCultureInstallerArguments
            $CultureSha256 = $CustomCultureInstallerSha256.ToUpperInvariant()

            Script CustomCulture {
                GetScript  = {
                    $Name = $using:CultureName
                    $Value = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Nls\CustomLocale' -Name $Name -ErrorAction SilentlyContinue
                    @{ Result = [string]($Value.$Name) }
                }
                TestScript = {
                    $Name = $using:CultureName
                    $Value = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Nls\CustomLocale' -Name $Name -ErrorAction SilentlyContinue
                    [bool]($Value.$Name)
                }
                SetScript  = {
                    $ErrorActionPreference = 'Stop'
                    $Installer = $using:CultureInstaller
                    if ($using:CultureSha256) {
                        $ActualHash = (Get-FileHash -LiteralPath $Installer -Algorithm SHA256).Hash
                        if ($ActualHash -ne $using:CultureSha256) {
                            throw "Custom culture installer '$Installer' has SHA256 $ActualHash, expected $($using:CultureSha256). Not installing."
                        }
                    }
                    $Process = Start-Process -FilePath $Installer -ArgumentList $using:CultureArguments -Wait -PassThru
                    if ($Process.ExitCode -eq 1618) {
                        throw 'Custom culture installer: another installation is in progress (exit code 1618). It will be retried at the next consistency check.'
                    }
                    if ($Process.ExitCode -ne 0 -and $Process.ExitCode -ne 3010) {
                        throw "Custom culture installer '$Installer' failed with exit code $($Process.ExitCode)."
                    }
                }
                DependsOn  = '[File]WorkingFiles'
            }
        }

        # ---- Web root, share and NTFS rights ----
        File WebRoot {
            Ensure          = 'Present'
            Type            = 'Directory'
            DestinationPath = $WebRootPath
        }

        foreach ($Folder in @($SiteFolder) + @($WritableFolder) | Where-Object { $_ } | Select-Object -Unique) {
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
        $AclRule += @($WebRootFullControl | Where-Object { $_ } | ForEach-Object { @{ Principal = $_; Rights = 'FullControl' } })
        $AclRule += @($WebRootModify | Where-Object { $_ } | ForEach-Object { @{ Principal = $_; Rights = 'Modify' } })
        $AclRule += @($WebRootReadAndExecute | Where-Object { $_ } | ForEach-Object { @{ Principal = $_; Rights = 'ReadAndExecute' } })
        foreach ($Rule in $AclRule) {
            cNtfsPermissionEntry "WebRoot_$($Rule.Rights)_$($Rule.Principal -replace '[^A-Za-z0-9]', '_')" {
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

        foreach ($Folder in @($WritableFolder | Where-Object { $_ } | Select-Object -Unique)) {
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
                            Write-Verbose "ASP $SettingName is $([bool]$Value.Value), want $Wanted."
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

        Script MsdtcNetworkSetting {
            GetScript  = {
                $Setting = Get-DtcNetworkSetting -DtcName 'Local'
                @{ Result = "AuthenticationLevel=$($Setting.AuthenticationLevel); Inbound=$($Setting.InboundTransactionsEnabled); Outbound=$($Setting.OutboundTransactionsEnabled)" }
            }
            TestScript = {
                $Setting = Get-DtcNetworkSetting -DtcName 'Local'
                ($Setting.AuthenticationLevel -eq $using:DtcAuthLevel) -and
                ([string]$Setting.InboundTransactionsEnabled -eq $using:DtcInbound) -and
                ([string]$Setting.OutboundTransactionsEnabled -eq $using:DtcOutbound) -and
                (-not $Setting.LUTransactionsEnabled) -and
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
                    LUTransactionsEnabled             = $false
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
