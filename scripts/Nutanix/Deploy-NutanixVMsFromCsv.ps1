#requires -Version 5.1

<#
.SYNOPSIS
Deploys AHV VMs from Prism Central templates with hardware sizing from a CSV.

.DESCRIPTION
Deploys the VMs in a CSV, one row per VM, using Deploy-NutanixVMs.ps1. The columns
match that script's parameters; see its help for which are required. Create a CSV
with New-NutanixVMCsvTemplate.ps1. Separate multiple DnsServers with semicolons.
Errors refer to VM entries: entry 1 is the first data row.

.EXAMPLE
.\Deploy-NutanixVMsFromCsv.ps1 -PrismCentral pc.example.com -CsvPath .\Nutanix-VMs.csv -WhatIf

.EXAMPLE
.\Deploy-NutanixVMsFromCsv.ps1 -PrismCentral pc.example.com -CsvPath .\Nutanix-VMs.csv -PowerOn -Verbose
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)] [string]$PrismCentral,
    [Parameter(Mandatory)] [string]$CsvPath,
    [pscredential]$Credential,
    [securestring]$AdminPassword,
    [switch]$PowerOn,
    [switch]$SkipCertificateCheck,
    [ValidateRange(1, 65535)] [int]$Port = 9440,
    [ValidateRange(10, 86400)] [int]$TimeoutSeconds = 900,
    [ValidatePattern('^v4\.\d+$')] [string]$VmmApiVersion = 'v4.0',
    [ValidatePattern('^v4\.\d+$')] [string]$PrismApiVersion = 'v4.0'
)

$ErrorActionPreference = 'Stop'
$Rows = @(Import-Csv -LiteralPath $CsvPath)
if (-not $Rows.Count) { throw 'The CSV must contain at least one VM.' }

# Forward every other bound parameter, including -WhatIf, -Confirm, and -Verbose.
$Forward = @{}
foreach ($Key in $PSBoundParameters.Keys) {
    if ($Key -ne 'CsvPath') { $Forward[$Key] = $PSBoundParameters[$Key] }
}
& (Join-Path $PSScriptRoot 'Deploy-NutanixVMs.ps1') @Forward -VM $Rows
