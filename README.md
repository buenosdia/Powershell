# PowerShell

PowerShell scripts and modules for Windows Server and infrastructure automation, grouped by platform.

```
scripts/
  Applications/   Install, update and uninstall third-party applications (Notepad++, Chrome, Firefox, SSMS)
  Certificates/   Certificate inventory and store management
  DSC/            DSC v3 documents, the dsc.exe installer, custom resources, and classic DSC configurations
    Resources/    Custom DSC v3 resources used by the web server and application documents
    Classic/      Classic DSC configurations (Windows PowerShell 5.1)
  IIS/            IIS configuration, reporting and remediation
  Nutanix/        Deploy AHV VMs from Prism Central templates
  TLS/            SChannel / cipher suite / .NET TLS settings
  Windows/        Windows Server features, and running scripts on remote servers
modules/
  DscEndpoint/    Read-only prerequisite and connection checks for a DSC management endpoint
  NutanixPrism/   Prism Central v4 REST API helpers
```

## Requirements

- PowerShell 7 or Windows PowerShell 5.1. The scripts are written for PowerShell 7 and still run on 5.1 for servers that don't have it yet. Exceptions: the classic DSC configurations in `scripts/DSC/Classic` need Windows PowerShell 5.1, and the `NutanixPrism` module needs PowerShell 7.
- An elevated (administrator) session for anything that changes the machine. Most scripts can be run with `-WhatIf` without elevation. Scripts that can't even read without it need elevation for `-WhatIf` too: the IIS configuration scripts (except `Install-WebServerPrerequisite.ps1`, `Set-IisMachineKey.ps1` and `Get-IisEventReport.ps1`) and the Windows feature scripts.
- If the execution policy blocks downloaded scripts, run `Unblock-File` on them.

| Folder | Also needs |
|---|---|
| Applications | 64-bit Windows; outbound HTTPS to the vendor, or `-InstallerPath` for offline servers |
| DSC | `dsc.exe` 3.x for the `.dsc.config.yaml` documents (`Install-DscV3.ps1` installs it); the classic configurations need their DSC modules |
| IIS | IIS installed; `Install-WebServerPrerequisite.ps1` needs outbound HTTPS or `-SourcePath` |
| Nutanix | Prism Central with the v4 API |
| TLS | `TlsBaseline.psd1` in the same folder as the three scripts |
| Windows | The feature scripts need Windows Server; `Copy-RemoteModule.ps1` needs PowerShell remoting (WinRM) to the servers |

## How the scripts behave

Every script has built-in help with examples:

```powershell
Get-Help .\scripts\TLS\Set-TlsConfiguration.ps1 -Full
```

For the classic DSC configurations, run `Get-Help` in Windows PowerShell 5.1.

**Output.** Every script returns objects that you can filter, sort, or pipe to `Export-Csv` / `ConvertTo-Json`. Every object starts with `Date` and `ComputerName`, so rows collected from several servers can be merged. Scripts that change things also return `Changed` (true only when something was really changed), `Message`, and `RebootRequired` where Windows may need a restart. Verbose messages (`-Verbose`) carry the date and computer name too.

**Dry run.** Scripts that change systems support `-WhatIf` and `-Confirm`. Run with `-WhatIf` first: it changes nothing and still returns one row per item, with `Changed = False` and a `Message` that starts with `WhatIf: would`. Risky scripts prompt for confirmation.

**Running unattended.** A failure throws, so the process exit code is non-zero. Pass every credential and password as a parameter, because nothing prompts in a non-interactive session.

```powershell
pwsh -NoProfile -NonInteractive -File .\scripts\IIS\Restart-IisAppPool.ps1 -AppPoolName MyPool -Confirm:$false
powershell.exe -NoProfile -NonInteractive -Command "& '.\scripts\IIS\Restart-IisAppPool.ps1' -AppPoolName MyPool -Confirm:`$false"
```

Windows PowerShell 5.1 can't pass `-Confirm:$false` through `-File`; use `-Command` there, as in the second line.

When a script throws after returning some rows, `$Rows = .\Script.ps1` leaves `$Rows` empty. Use `-OutVariable Rows` to keep them.

**Running on other servers.** Without `-ComputerName`, a script acts on the machine it runs on. With `-ComputerName web01, web02`, it runs on those servers instead, all at once, over PowerShell remoting (WinRM), and returns every server's rows; `ComputerName` in each row is the server's name. This computer's own names (`localhost`, `.`, its name) run here, so `-ComputerName localhost, web01` covers both. The other parameters, including `-WhatIf`, `-Confirm` and `-Verbose`, are passed on, so the same command works locally and remotely.

```powershell
.\scripts\TLS\Test-TlsConfiguration.ps1 -ComputerName web01, web02 -UseSSL | Where-Object { -not $_.Compliant }
.\scripts\IIS\Restart-IisAppPool.ps1 -AppPoolName ContosoApi -ComputerName web01, web02 -UseSSL -WhatIf
```

- `-Credential`, `-UseSSL` (HTTPS, port 5986), `-ConfigurationName` (e.g. `PowerShell.7`, administrators only) and `-SessionOption` set up the connection. The default session option has no operation time-out, so long installs aren't cut off. Pass `-Credential` and `-SessionOption` with `-Command`, not `-File`.
- Paths given as parameters (`-InstallerPath`, `-SourcePath`, `-LogPath` and so on) are paths **on each server**. A share works only if the server's computer account can read it, because your credentials don't pass on from the server; for the same reason, give `-ProxyCredential` when a proxy needs credentials.
- A failure on one server doesn't stop the others. A server that can't be reached, or where the script fails, still returns a row with the usual columns: `Date`, `ComputerName`, the error message in `Message` (or `Detail` / `Problems` for scripts whose rows have those instead), `Changed = False`, and the other columns empty. Every row of a script has the same columns, so the results of several servers go into one CSV with `Export-Csv`. After all rows, one error lists the servers that failed, so the exit code is still non-zero (use `-OutVariable` to keep the rows).
- Under `-Confirm`, or when a script would prompt anyway, the servers run one at a time so the prompts don't mix; each prompt is answered here, at your console. When nobody is there to answer (a scheduled task, a pipeline, `-NonInteractive`), pass `-Confirm:$false`: otherwise nothing is changed and every server returns an error row saying prompting isn't available.
- The TLS scripts and `Install-WebServerPrerequisite.ps1` copy their folder to the server's temp folder for the run and delete it afterwards, also under `-WhatIf`. Other scripts are sent as text and write nothing to the server.
- Up to 64 servers are connected to and run at the same time; a longer list is worked through 64 at a time. A server that doesn't answer holds its place until the connection times out, so for a long list with servers that may be off, shorten that wait: `-SessionOption (New-PSSessionOption -OpenTimeout 15000 -OperationTimeout 0)`.
- An empty `-ComputerName` (for example from an empty server list) is an error; it never falls back to this computer.
- The Nutanix scripts (which call Prism Central from your machine) and the DSC configurations and resources don't take `-ComputerName`.

## Applications

| Application | Install | Update | Uninstall |
|---|---|---|---|
| Notepad++ (64-bit) | `Install-NotepadPlusPlus.ps1` | `Update-NotepadPlusPlus.ps1` | `Uninstall-NotepadPlusPlus.ps1` |
| Google Chrome (64-bit Enterprise MSI) | `Install-Chrome.ps1` | `Update-Chrome.ps1` | `Uninstall-Chrome.ps1` |
| Mozilla Firefox (64-bit MSI, Release or ESR) | `Install-Firefox.ps1` | `Update-Firefox.ps1` | `Uninstall-Firefox.ps1` |
| SQL Server Management Studio (SSMS 21 and later; `Uninstall-Ssms.ps1 -MajorVersion 18`–`20` also removes the older setup-based SSMS) | `Install-Ssms.ps1` | `Update-Ssms.ps1` | `Uninstall-Ssms.ps1` |

- `Install-*` installs the application when it is missing and leaves an installed one alone unless you pass `-Upgrade`.
- `Update-*` upgrades only when the application is already installed. It runs `Install-*.ps1 -UpgradeOnly` from the same folder, so keep the two files together.
- `Uninstall-*` prompts for confirmation unless you pass `-Confirm:$false`.
- Every installer must carry a valid signature from its publisher before it runs. Where the vendor publishes a SHA256, the download is checked against it as well.
- After an install or uninstall the script checks the result and throws if the application is not in the expected state.
- `-InstallerPath` uses an installer you downloaded yourself (the signature is still checked). `-Proxy` goes through a proxy, offering your Windows credentials unless you give `-ProxyCredential`. `-TimeoutMinutes` limits how long the installer may run.
- Firefox follows the channel that is already installed (Release or ESR) and refuses to switch channels; uninstall first to change channel.
- Firefox's default browser agent (a task that reports the default browser to Mozilla) is not registered unless `-RegisterDefaultAgent` is given. Over remoting, Firefox's installer and uninstaller run as SYSTEM through a one-time scheduled task, because they otherwise hang or give up in a remote session.
- A 32-bit Notepad++ or Firefox is not upgraded to 64-bit; uninstall it first.
- SSMS is installed by Microsoft's bootstrapper, which downloads the product itself. `-LayoutPath` builds (or refreshes) an offline layout in a folder or share first, about 3.5 GB for one language, and installs from it; other servers, including ones without internet access, then install with `-InstallerPath <layout>\vs_SSMS.exe -NoWeb`. Right after an install, Visual Studio compiles in the background for a few minutes; an uninstall or upgrade in that time waits for it (up to 10 minutes).
- When the installer fails, the MSI log is kept in `%TEMP%` and its path is in the error.

```powershell
.\scripts\Applications\Install-NotepadPlusPlus.ps1 -WhatIf
.\scripts\Applications\Update-Chrome.ps1 -WhatIf
.\scripts\Applications\Install-Firefox.ps1 -Channel ESR -WhatIf
.\scripts\Applications\Uninstall-Ssms.ps1 -MajorVersion 22 -WhatIf
```

## Certificates

| Script | What it does |
|---|---|
| `Get-CertificateInventory.ps1` | Lists certificates in LocalMachine stores with expiry (`DaysRemaining`, `Expired`), key storage, usage, DNS names and CA details |
| `Set-CertificateStore.ps1` | Imports (PFX/CER), removes, or moves a certificate between LocalMachine stores. Private keys are non-exportable unless `-Exportable`. `-Remove` also deletes the private key unless another certificate still uses it (`-KeepPrivateKey` keeps it) |

- Importing a PFX adds only the certificate itself. Other certificates in the file are listed in a warning; `-IncludeChain` also imports the intermediates into the CA store. Root certificates are never imported.
- Removing or moving a certificate that IIS (HTTP.sys), Remote Desktop or WinRM is using gives a warning first.
- `SubjectAlternativeNames` is reported as `DNS:name`, `IP:address` and so on, in any Windows display language.

```powershell
.\scripts\Certificates\Get-CertificateInventory.ps1 -StoreName My | Where-Object DaysRemaining -lt 30
.\scripts\Certificates\Set-CertificateStore.ps1 -Import -Path .\site.pfx -Password (Read-Host -AsSecureString) -StoreName My -WhatIf
```

## DSC

### 1. Install dsc.exe

| Script | What it does |
|---|---|
| `Install-DscV3.ps1` | Installs or updates dsc.exe from the GitHub release zip (latest stable, or `-Version`), refusing any download whose SHA256 doesn't match. `-Path` and `-Sha256` for offline servers; `-Proxy`, `-ProxyCredential` and `-GitHubToken` for restricted networks. winget isn't used: its MSIX build can't run the DISM resources |
| `Uninstall-DscV3.ps1` | Removes dsc.exe and its PATH entry |

`-InstallPath` must be missing, empty, or an existing DSC folder; the scripts refuse system folders and folders that hold anything else. Uninstalling removes the whole DSC folder, including files you added to it. Programs and services that are already running keep the old PATH until they are restarted.

```powershell
.\scripts\DSC\Install-DscV3.ps1 -WhatIf
```

### 2. Web server documents (DSC v3)

| Document | What it does |
|---|---|
| `IisFeatures.dsc.config.yaml` | Installs the IIS and .NET Windows features, by DISM feature name. .NET 3.5 needs a `sources\sxs` path from the matching Server ISO, or `limitAccess: false` to allow Windows Update |
| `WebPrerequisites.dsc.config.yaml` | Keeps the web server prerequisites current by running `Install-WebServerPrerequisite.ps1`. `test` turns false when Microsoft ships an update; `set` installs it |
| `WebServer.dsc.config.yaml` | Runs the pieces in order: IIS features, then the restart gate, then the prerequisites |

When a restart is pending, `set` on `WebServer.dsc.config.yaml` stops at the gate. Restart and run `set` again, or pass `allowRestart: true` to let it schedule the restart. Some agents leave a pending file rename after every boot; list such a reason in `ignoreRestartReasons` so the gate ignores it. dsc 3.3 can't run this document with `--what-if`; plan with each piece instead.

```powershell
dsc config test --file .\scripts\DSC\IisFeatures.dsc.config.yaml
dsc config set --file .\scripts\DSC\IisFeatures.dsc.config.yaml --what-if
dsc config test --file .\scripts\DSC\WebPrerequisites.dsc.config.yaml
dsc config test --file .\scripts\DSC\WebServer.dsc.config.yaml
```

### 3. Custom resources

The documents use custom DSC v3 resources in `scripts/DSC/Resources` (PowerShell 7 scripts with a `.dsc.resource.json` manifest each). Their `test` is accurate, and `set` reports a needed restart in dsc's `restartRequired` metadata.

| Resource | What it does |
|---|---|
| `WebServer/IisFeatures` | Installs Windows optional features by DISM name in one call; reports `notInstalled` and `unknown` names. Never removes a feature |
| `WebServer/Prerequisites` | Wraps `Install-WebServerPrerequisite.ps1` |
| `WebServer/PendingRestart` | Gate: `test` is false while Windows waits for a restart; `set` stops the configuration there and, with `allowRestart`, schedules the restart first |
| `WebServer/Application` | Keeps Chrome, Firefox, Notepad++ or SSMS `Present` (optionally current) or `Absent` by running the matching `Install-*` / `Uninstall-*` script |

To use them on a server, copy `scripts/DSC/Resources` to the server, copy `scripts/IIS/Install-WebServerPrerequisite.ps1` (and, for the application documents, the `scripts/Applications` scripts) into that folder, and add the folder to the machine `PATH`. Keep it out of the dsc.exe folder, which `Install-DscV3.ps1` replaces on update. The scripts run elevated, so the folder must be writable by administrators only: use a folder under `C:\Program Files`, not `C:\ProgramData`.

### 4. Application documents

`Chrome.dsc.config.yaml`, `Firefox.dsc.config.yaml`, `NotepadPlusPlus.dsc.config.yaml` and `Ssms.dsc.config.yaml` keep one application `Present` or `Absent` through `WebServer/Application`. `keepUpdated` (off by default) also upgrades an installed application; with it off, any installed version counts as compliant. `proxy` goes through a proxy, and the SSMS document takes `installerPath` and `noWeb` to install from an offline layout. When an install or uninstall needs a restart, dsc reports it in its `restartRequired` metadata.

### 5. Classic DSC (Windows PowerShell 5.1)

`scripts/DSC/Classic` holds configurations for servers managed with classic DSC. Dot-source the file, call the configuration to compile a `.mof`, and apply it with `Start-DscConfiguration`. Compiled `.mof` files can contain credentials and are excluded from git. The resource modules must be installed on the server too; pushing a configuration doesn't copy them. `Copy-RemoteModule.ps1` copies them from your machine when a server's copy is missing or older:

```powershell
.\scripts\Windows\Copy-RemoteModule.ps1 -ComputerName web01 -Module WebAdministrationDsc, ComputerManagementDsc, cNtfsAccessControl
```

| File | What it does |
|---|---|
| `WebServerDsc.ps1` | Builds an IIS web server: Windows features, verified package installs, web root permissions, ASP and MSDTC settings. Needs the WebAdministrationDsc, ComputerManagementDsc and cNtfsAccessControl modules |
| `ChromeDsc.ps1`, `FirefoxDsc.ps1`, `NotepadPlusPlusDsc.ps1`, `SsmsDsc.ps1` | The classic form of the application documents (`-ScriptsPath`, `-Ensure`, `-KeepUpdated`) |

`WebServerDsc.ps1` has secure defaults, and each relaxation is an explicit parameter. Every `-Package` entry needs a SHA256. The web root is shared only when you pass `-ShareName`, and `-DisableWebRootInheritance` removes inherited NTFS permissions from the web root. Its default paths assume `D:\LogFiles` and `E:\wwwroot`; pass `-IisLogPath` and `-WebRootPath` on servers with a different drive layout.

## IIS

| Script | What it does |
|---|---|
| `Get-IisConfiguration.ps1` | Sites, bindings, applications and app pools (optionally web.config / applicationHost.config, which can contain secrets) |
| `Get-IisSiteReport.ps1` | One row per site with state, bindings, app pool and certificate expiry |
| `Get-IisEventReport.ps1` | ASP.NET, ASP.NET Core Module, WAS, Schannel, HTTP.sys, W3SVC, worker process and w3wp crash events |
| `Set-IisConfiguration.ps1` | Site/app pool state, bindings, binding certificates, properties, iisreset. All checks run before anything is changed, and password values are never shown |
| `Restart-IisAppPool.ps1` | Recycles an app pool, waits for a new worker process, and optionally checks a URL (`-HealthUri`, or `-HealthPath` on localhost). A stopped pool is left alone unless you pass `-Start` |
| `Set-IisMachineKey.ps1` | Sets new ASP.NET machine keys (HMACSHA256 / AES-256) at machine level, for a site path or for given `web.config` files, after an Administrators-only backup. `-RestoreFrom` undoes it; `-ExportKeysTo` and `-ImportKeysFrom` share keys across a farm |
| `Install-WebServerPrerequisite.ps1` | Installs or updates to the latest: Visual C++ Redistributable v14 (x64 and x86), URL Rewrite 2.1, the ASP.NET Core Hosting Bundle and OLE DB Driver 19. Every installer must be Microsoft-signed before anything installs. `-WhatIf` reports what is out of date |
| `Set-SiteSubfolderPermission.ps1` | Checks one subfolder (e.g. `AVScan`) in every site folder under a web root against a fixed baseline: owner Administrators, inheritance off, SYSTEM and Administrators full control, Users read, `IIS_IUSRS` modify. Only reports by default (`-Check`); `-Apply` creates missing folders and replaces the owner and permissions where they differ |
| `Remove-IisTempPermission.ps1` | Removes explicit `IIS_IUSRS` allow permissions from `%windir%\Temp` and reports the removed rules so the change can be undone |

- `Set-IisConfiguration.ps1` checks a new binding against every site, allows one action per binding in a batch, and warns when a certificate change on a shared address and port also affects other sites. If you decline one confirmation, the whole batch is cancelled.
- `Install-WebServerPrerequisite.ps1` installs the newest long-term-support Hosting Bundle by default (`-DotNetChannel LatestLts`). `Latest` follows the newest release, including across major versions, and then stops updating the previous one; a number such as `10.0` pins a channel. Give several to keep them side by side (`-DotNetChannel 10.0, 11.0`): each gets its own row, and IIS is restarted once after the last one. `-SourcePath` installs from files you downloaded (`vc_redist.x64.exe`, `vc_redist.x86.exe`, `rewrite_amd64_en-US.msi`, `dotnet-hosting-<version>-win.exe`, `msoledbsql.msi`); `-Proxy` goes through a proxy. Installer logs are kept in `-LogPath` (default `%TEMP%\WebServerPrerequisite-Logs`).

```powershell
.\scripts\IIS\Get-IisSiteReport.ps1 | Format-Table
.\scripts\IIS\Restart-IisAppPool.ps1 -AppPoolName DefaultAppPool -HealthPath /health -WhatIf
.\scripts\IIS\Install-WebServerPrerequisite.ps1 -WhatIf | Format-Table Name, InstalledVersion, LatestVersion, UpToDate
```

## Nutanix

These scripts deploy VMs from **Prism Central VM templates** (not ISOs or disk images). On unmanaged subnets they also set the hostname and static IP through Sysprep (Windows) or cloud-init (Linux).

Deploy one VM:

```powershell
.\scripts\Nutanix\Deploy-NutanixVMs.ps1 -PrismCentral pc.example.com -Name app01 -Template W2022-Gold `
    -Cluster AHV01 -Subnet VLAN20 -IPAddress 10.0.20.31 -CpuSockets 2 -CoresPerSocket 1 -MemoryGiB 8 -WhatIf
```

Deploy several VMs from a CSV:

```powershell
.\scripts\Nutanix\New-NutanixVMCsvTemplate.ps1 -IncludeExamples        # creates Nutanix-VMs.csv to fill in
.\scripts\Nutanix\Deploy-NutanixVMsFromCsv.ps1 -PrismCentral pc.example.com -CsvPath .\Nutanix-VMs.csv -WhatIf
```

Remove `-WhatIf` to deploy, and add `-PowerOn` to start the VMs afterwards.

- Everything is checked before the first VM is created: names and IP addresses already in use in Prism, the gateway against each subnet, and the Windows administrator password.
- In an interactive session you are prompted for Prism Central credentials and, for Windows VMs on unmanaged subnets, the local Administrator password. Unattended, pass `-Credential` and `-AdminPassword`. That password is written to the Sysprep answer file in plain text and is the same for every VM in the run, so change it after the build.
- VMs are deployed one at a time. If one fails, the error lists the VMs already created; remove those rows before running again. Use `-OutVariable` to keep the result rows.
- `-TimeZone` has no default; leave it empty to keep the template's time zone.
- `-Delimiter` reads or writes a CSV that doesn't use commas.
- `-SkipCertificateCheck` needs PowerShell 7.

The `NutanixPrism` module (PowerShell 7) has read and resize helpers:

```powershell
Import-Module .\modules\NutanixPrism
$Session = New-NtxSession -PrismCentral pc.example.com
Get-NtxVm -Session $Session
```

Its commands are `New-NtxSession`, `Get-NtxVm`, `Get-NtxSubnet`, `Get-NtxCluster`, `Get-NtxHost`, `Get-NtxTemplate`, `Get-NtxImage`, `Get-NtxTask` and `Resize-NtxVmHardware`. `Get-NtxVm` lists every VM, or returns one with `-VmExtId`.

## TLS

| Script | What it does |
|---|---|
| `Get-TlsConfiguration.ps1` | SChannel protocols, ciphers, hashes, key exchanges, cipher suite order (with which suites have forward secrecy and which can't be used), .NET strong-crypto settings, and whether this Windows build supports TLS 1.3 |
| `Test-TlsConfiguration.ps1` | Read-only check against a secure baseline: one row per protocol, cipher, suite and .NET setting with `Compliant` and what to fix |
| `Set-TlsConfiguration.ps1` | Changes those settings. `-CipherSuitePreset ForwardSecrecy` keeps only the forward-secret suites (TLS 1.3 and ECDHE) among the ones that are enabled now, and adds the ChaCha20 suites Windows ships switched off. Most changes need a restart |

All three read the baseline from `TlsBaseline.psd1`, which must stay in the same folder.

`Set-TlsConfiguration.ps1` always refuses, with no override, to:

- disable TLS 1.2, or leave neither TLS 1.2 nor TLS 1.3 enabled;
- enable SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1 or DTLS 1.0, or TLS 1.3 before Server 2022;
- enable a NULL, DES, RC2, RC4 or Triple DES cipher;
- disable AES 128, AES 256, SHA256, SHA384 or the ECDH key exchange;
- set a cipher suite order that is empty, has an unknown or insecure suite, or has no TLS 1.2 suite that works with a certificate;
- make any change that would leave no usable TLS 1.2 cipher suite;
- turn .NET strong crypto off.

To undo the preset, pass the earlier list (the `PreviousValue` in its output) to `-CipherSuiteOrder`, leaving out the NULL and Triple DES suites that Windows includes by default. A new suite order is used only after a restart; until then `Get-TlsConfiguration.ps1` and `Test-TlsConfiguration.ps1` still report the old list. `-RemovePolicyCipherSuiteOrder` removes an order set with `-Scope Policy`.

```powershell
.\scripts\TLS\Test-TlsConfiguration.ps1 | Where-Object { -not $_.Compliant } | Format-Table Check, Name, Side, Actual, Detail
.\scripts\TLS\Set-TlsConfiguration.ps1 -Protocol 'TLS 1.0' -Side Both -State Disabled -WhatIf
.\scripts\TLS\Get-TlsConfiguration.ps1 -Category EffectiveCipherSuite | Where-Object ForwardSecrecy -eq $false   # suites the preset would drop
.\scripts\TLS\Set-TlsConfiguration.ps1 -CipherSuitePreset ForwardSecrecy -WhatIf
```

## Windows

| Script | What it does |
|---|---|
| `Install-WindowsServerFeature.ps1` | Installs Windows Server roles/features (Server only) |
| `Uninstall-WindowsServerFeature.ps1` | Removes roles/features. Refuses, with no override, anything that would also remove PowerShell, .NET 4.x, WoW64, AD DS, AD CS, DNS on a domain controller, Hyper-V, Failover Clustering, storage services, Windows Defender or the desktop shell |
| `Copy-RemoteModule.ps1` | Copies PowerShell modules to servers when theirs are missing or older (e.g. the classic DSC modules). A failure on one server doesn't stop the others; rows come first, then one error lists the failed servers. To run a script on servers, give the script `-ComputerName` (see "Running on other servers" above) |

```powershell
.\scripts\Windows\Install-WindowsServerFeature.ps1 -FeatureName Web-Server -IncludeManagementTools -WhatIf
```
