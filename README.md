# PowerShell

PowerShell scripts and modules for infrastructure automation, grouped by platform.

```
scripts/
  Nutanix/        Deploy AHV VMs from Prism Central templates
  IIS/            IIS server remediation
  DSC/            (coming soon)
  Certificates/   (coming soon)
modules/
  NutanixPrism/   Prism Central v4 REST API helpers
```

## Requirements

- Windows PowerShell 5.1 or PowerShell 7. The `NutanixPrism` module needs PowerShell 7.
- Run scripts from a folder you trust. If the execution policy blocks them, run `Unblock-File` on the downloaded files.

Every script has built-in help with examples:

```powershell
Get-Help .\scripts\Nutanix\Deploy-NutanixVMs.ps1 -Full
```

Scripts that change systems support `-WhatIf`, so you can see what they would do before running them for real.

## Nutanix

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

To use the module, import it by path:

```powershell
Import-Module .\modules\NutanixPrism
$Session = New-NxSession -PrismCentral pc.example.com
Get-NxVms -Session $Session
```

## IIS

Remove explicit `IIS_IUSRS` allow permissions from `C:\Windows\Temp` (run as administrator):

```powershell
.\scripts\IIS\Remove-IisTempPermission.ps1 -WhatIf
```
