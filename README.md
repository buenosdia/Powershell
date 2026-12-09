# PowerShell

PowerShell scripts and modules for Windows Server and infrastructure automation, grouped by platform.

```
scripts/
  Certificates/   Certificate inventory and store management
  DSC/            DSC configurations
  IIS/            IIS configuration, reporting and remediation
  Nutanix/        Deploy AHV VMs from Prism Central templates
  TLS/            SChannel / cipher suite / .NET TLS settings
  Windows/        Windows Server features and WinRM
modules/
  DscEndpoint/    Read-only prerequisite and connection checks for a DSC management endpoint
  NutanixPrism/   Prism Central v4 REST API helpers
```

## Requirements

- PowerShell 7 or Windows PowerShell 5.1. The scripts are written for PowerShell 7 and still run on 5.1 for servers that don't have it yet. Exceptions: `WebServerDsc.ps1` (classic DSC) needs Windows PowerShell 5.1, and the `NutanixPrism` module needs PowerShell 7.
- Most scripts change the local machine and must be run as administrator.
- If the execution policy blocks downloaded scripts, run `Unblock-File` on them.

Every script has built-in help with examples, and every script returns objects that you can filter, sort, or pipe to `Export-Csv` / `ConvertTo-Json`:

```powershell
Get-Help .\scripts\TLS\Set-TlsConfiguration.ps1 -Full
```

Scripts that change systems support `-WhatIf` and `-Confirm`. Run with `-WhatIf` first. Risky ones prompt for confirmation; use `-Confirm:$false` in automation.

## Certificates

| Script | What it does |
|---|---|
| `Get-CertificateInventory.ps1` | Lists certificates in LocalMachine stores with key, usage and CA details |
| `Set-CertificateStore.ps1` | Imports (PFX/CER), removes, or moves a certificate between LocalMachine stores. Private keys are non-exportable unless `-Exportable` |

```powershell
.\scripts\Certificates\Get-CertificateInventory.ps1 -StoreName My | Where-Object NotAfter -lt (Get-Date).AddDays(30)
.\scripts\Certificates\Set-CertificateStore.ps1 -Import -Path .\site.pfx -Password (Read-Host -AsSecureString) -StoreName My -WhatIf
```

## DSC

`WebServerDsc.ps1` defines `Configuration WebServerDsc`, which builds an IIS web server: Windows features, verified package installs (HTTPS + SHA256), web root and share permissions, ASP and MSDTC settings. Secure defaults; each relaxation is an explicit parameter. It needs the WebAdministrationDsc, ComputerManagementDsc and cNtfsAccessControl modules; see the file's help for compiling and applying it. Compiled `.mof` files can contain credentials and are excluded from git.

`IisFeatures.dsc.config.yaml` is the first piece of a move to **DSC v3** (`dsc.exe`, PowerShell 7 era): it installs the same IIS and .NET features using DISM feature names. .NET 3.5 needs a `sources\sxs` path from the matching Server ISO (or `limitAccess: false` to allow Windows Update).

| Script | What it does |
|---|---|
| `Install-DscV3.ps1` | Installs or updates dsc.exe from the GitHub release zip (latest stable, or `-Version`), refusing any download whose SHA256 doesn't match. `-Path` and `-Sha256` for offline servers. winget isn't used: its MSIX build can't run the DISM resources |
| `Uninstall-DscV3.ps1` | Removes dsc.exe and its PATH entry |

`WebPrerequisites.dsc.config.yaml` keeps the web server prerequisites current by running `Install-WebServerPrerequisite.ps1`. `test` turns false when Microsoft ships an update; `set` installs it.

Both documents use custom DSC v3 resources in `scripts/DSC/Resources/` (PowerShell 7 scripts with a `.dsc.resource.json` manifest each). Their `test` is accurate, and `set` reports a needed restart in dsc's `restartRequired` metadata. dsc finds them through `PATH`:

| Resource | What it does |
|---|---|
| `WebServer/IisFeatures` | Installs Windows optional features by DISM name in one call; reports `notInstalled` and `unknown` names. Never removes a feature |
| `WebServer/Prerequisites` | Wraps `Install-WebServerPrerequisite.ps1`, which it finds next to itself or in `..\..\IIS` (or `scriptPath`) |
| `WebServer/PendingRestart` | Gate: `test` is false while Windows waits for a restart; `set` stops the configuration there and, with `allowRestart`, schedules the restart first |

To use them on a server, copy `scripts/DSC/Resources` (and `scripts/IIS/Install-WebServerPrerequisite.ps1` next to it) and add that folder to the machine `PATH`. Keep it out of the dsc.exe folder, which `Install-DscV3.ps1` replaces on update.

`WebServer.dsc.config.yaml` runs the pieces in order: IIS features, then the restart gate, then the prerequisites. When a restart is pending, `set` stops at the gate; restart (or pass `allowRestart: true` to let it schedule the restart) and run `set` again. dsc 3.3 can't run it with `--what-if`; plan with each piece instead.

```powershell
.\scripts\DSC\Install-DscV3.ps1 -WhatIf
dsc config test --file .\scripts\DSC\IisFeatures.dsc.config.yaml
dsc config set --file .\scripts\DSC\IisFeatures.dsc.config.yaml --what-if
dsc config test --file .\scripts\DSC\WebPrerequisites.dsc.config.yaml
dsc config test --file .\scripts\DSC\WebServer.dsc.config.yaml
```

## IIS

| Script | What it does |
|---|---|
| `Get-IisConfiguration.ps1` | Sites, bindings, applications and app pools (optionally web.config / applicationHost.config) |
| `Get-IisSiteReport.ps1` | One row per site with state, bindings, app pool and certificate expiry |
| `Get-IisEventReport.ps1` | ASP.NET, WAS, Schannel, HTTP.sys and W3SVC events |
| `Set-IisConfiguration.ps1` | Site/app pool state, bindings, binding certificates, properties, iisreset. All checks run before anything is changed |
| `Restart-IisAppPool.ps1` | Recycles (or starts) an app pool and optionally checks a local URL |
| `Install-WebServerPrerequisite.ps1` | Installs or updates to the latest: Visual C++ Redistributable v14 (x64 and x86), URL Rewrite 2.1, the ASP.NET Core Hosting Bundle (`-DotNetChannel Latest`, `LatestLts` or e.g. `10.0`) and OLE DB Driver 19. Every download must be Microsoft-signed (plus SHA512 for .NET, a pinned SHA256 for URL Rewrite) before anything installs. `-WhatIf` reports what is out of date |
| `Remove-IisTempPermission.ps1` | Removes explicit `IIS_IUSRS` allow permissions from `C:\Windows\Temp` |
| `Set-IISMachineKey.ps1` | Sets new ASP.NET machine keys (HMACSHA256 / AES-256) at machine level, for a site path or for given `web.config` files, after an Administrators-only backup; `-RestoreFrom` undoes it, `-ExportKeysTo` and `-ValidationKey`/`-DecryptionKey` share keys across a farm |

```powershell
.\scripts\IIS\Get-IisSiteReport.ps1 | Format-Table
.\scripts\IIS\Restart-IisAppPool.ps1 -AppPoolName DefaultAppPool -HealthPath /health -WhatIf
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

Remove `-WhatIf` to deploy, and add `-PowerOn` to start the VMs afterwards. You'll be prompted for Prism Central credentials.

The `NutanixPrism` module (PowerShell 7) has read and resize helpers:

```powershell
Import-Module .\modules\NutanixPrism
$Session = New-NxSession -PrismCentral pc.example.com
Get-NxVms -Session $Session
```

## TLS

| Script | What it does |
|---|---|
| `Get-TlsConfiguration.ps1` | SChannel protocols, ciphers, hashes, key exchanges, cipher suite order (with which suites have forward secrecy), .NET strong-crypto settings, and whether this Windows build supports TLS 1.3 |
| `Test-TlsConfiguration.ps1` | Read-only check against a secure baseline: one row per protocol, cipher, suite and .NET setting with `Compliant` and what to fix |
| `Set-TlsConfiguration.ps1` | Changes those settings. `-CipherSuitePreset ForwardSecrecy` keeps only forward-secret suites (TLS 1.3 and ECDHE) from the ones this OS supports. Always refuses, with no override, to disable TLS 1.2, leave no TLS 1.2/1.3, enable TLS 1.3 before Server 2022, disable ECDH, enable SSL 2.0/3.0, TLS 1.0/1.1 or DTLS 1.0, enable NULL/DES/RC4/3DES ciphers, or set an invalid or insecure suite order. Most changes need a reboot |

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
| `Uninstall-WindowsServerFeature.ps1` | Removes roles/features; refuses core features that would break the server |
| `Enable-WinRmHttpsListener.ps1` | Creates or replaces the WinRM HTTPS listener with an existing CA-issued certificate and opens the firewall (local subnet by default) |

```powershell
.\scripts\Windows\Install-WindowsServerFeature.ps1 -FeatureName Web-Server -IncludeManagementTools -WhatIf
```
