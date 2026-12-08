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

`IisFeatures.dsc.config.yaml` is the first piece of a move to **DSC v3** (`dsc.exe`, PowerShell 7 era): it installs the same IIS and .NET features using DISM feature names. It needs dsc.exe 3.3+ installed from the GitHub zip release (the MSIX/winget package can't run the DISM resource), and a `sources\sxs` path for .NET 3.5. Preview it first:

```powershell
dsc config set --file .\scripts\DSC\IisFeatures.dsc.config.yaml --what-if
```

## IIS

| Script | What it does |
|---|---|
| `Get-IisConfiguration.ps1` | Sites, bindings, applications and app pools (optionally web.config / applicationHost.config) |
| `Get-IisSiteReport.ps1` | One row per site with state, bindings, app pool and certificate expiry |
| `Get-IisEventReport.ps1` | ASP.NET, WAS, Schannel, HTTP.sys and W3SVC events |
| `Set-IisConfiguration.ps1` | Site/app pool state, bindings, binding certificates, properties, iisreset. All checks run before anything is changed |
| `Restart-IisAppPool.ps1` | Recycles (or starts) an app pool and optionally checks a local URL |
| `Remove-IisTempPermission.ps1` | Removes explicit `IIS_IUSRS` allow permissions from `C:\Windows\Temp` |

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
