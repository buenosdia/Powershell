#requires -Version 5.1

<#
.SYNOPSIS
Deploys AHV VMs from Prism Central templates with hardware sizing from a CSV.

.DESCRIPTION
Deploys the VMs in a CSV, one row per VM, using Deploy-NutanixVMs.ps1 from the same folder.
The columns match that script's parameters; see its help for which are required, what is
checked before anything is deployed, and what a failure halfway leaves behind. Create a CSV
with New-NutanixVMCsvTemplate.ps1. Separate multiple DnsServers with semicolons. Errors
refer to VM entries: entry 1 is the first data row.

Returns one row per VM. If a later VM fails the script throws, and a plain assignment then
receives nothing: use -OutVariable to keep the rows of the VMs already created.

.PARAMETER PrismCentral
Prism Central host name or IPv4 address only, such as pc.example.com (no https://, port or path).

.PARAMETER CsvPath
Path of the CSV file.

.PARAMETER Delimiter
Column separator of the CSV. Default: comma. If you use ';' here, the file must quote a
DnsServers value that holds more than one address.

.PARAMETER Credential
Prism Central account. Prompted for in an interactive session when omitted.

.PARAMETER AdminPassword
Local Administrator password for Windows VMs on unmanaged subnets: one password for the whole
run, sent as plain text in the Sysprep answer file. Rotate it after the build.

.PARAMETER PowerOn
Power each VM on after its sizing is verified.

.PARAMETER SkipCertificateCheck
Accept an untrusted Prism Central certificate. PowerShell 7 only.

.PARAMETER Port
Prism Central port. Default: 9440.

.PARAMETER TimeoutSeconds
Longest wait for each Prism task. Default: 900.

.PARAMETER VmmApiVersion
Version of the vmm API namespace, such as v4.0 or v4.0.b1. Default: v4.0.

.PARAMETER PrismApiVersion
Version of the prism API namespace (tasks). Default: v4.0.

.PARAMETER ClusterApiVersion
Version of the clustermgmt API namespace. Default: v4.0.

.PARAMETER NetworkingApiVersion
Version of the networking API namespace (subnets). Default: v4.0.

.EXAMPLE
.\Deploy-NutanixVMsFromCsv.ps1 -PrismCentral pc.example.com -CsvPath .\Nutanix-VMs.csv -WhatIf

.EXAMPLE
.\Deploy-NutanixVMsFromCsv.ps1 -PrismCentral pc.example.com -CsvPath .\Nutanix-VMs.csv -PowerOn -Verbose -OutVariable Rows
#>
[CmdletBinding(SupportsShouldProcess)]
[OutputType([pscustomobject])]
param(
    [Parameter(Mandatory)]
    [ValidateScript({
            if ($_ -match '^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$') {
                return $true
            }
            throw 'PrismCentral must be a host name or IPv4 address only, such as pc.example.com: no https://, port or path (use -Port).'
        })]
    [string]$PrismCentral,
    [Parameter(Mandatory)] [string]$CsvPath,
    [char]$Delimiter = ',',
    [pscredential]$Credential,
    [securestring]$AdminPassword,
    [switch]$PowerOn,
    [switch]$SkipCertificateCheck,
    [ValidateRange(1, 65535)] [int]$Port = 9440,
    [ValidateRange(10, 86400)] [int]$TimeoutSeconds = 900,
    [ValidatePattern('^v4\.\d+(\.[ab]\d+)?$')] [string]$VmmApiVersion = 'v4.0',
    [ValidatePattern('^v4\.\d+(\.[ab]\d+)?$')] [string]$PrismApiVersion = 'v4.0',
    [ValidatePattern('^v4\.\d+(\.[ab]\d+)?$')] [string]$ClusterApiVersion = 'v4.0',
    [ValidatePattern('^v4\.\d+(\.[ab]\d+)?$')] [string]$NetworkingApiVersion = 'v4.0'
)

$ErrorActionPreference = 'Stop'

function Write-VerboseLog {
    # Verbose text with the date and computer name, so logs from several servers can be merged.
    param([string]$Message)
    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
}

$Rows = @(Import-Csv -LiteralPath $CsvPath -Delimiter $Delimiter)
if (-not $Rows.Count) { throw 'The CSV must contain at least one VM.' }
Write-VerboseLog "Read $($Rows.Count) VM row(s) from $CsvPath."

# Forward every other bound parameter, including -WhatIf, -Confirm, and -Verbose.
$Forward = @{}
foreach ($Key in $PSBoundParameters.Keys) {
    if ($Key -notin 'CsvPath', 'Delimiter') { $Forward[$Key] = $PSBoundParameters[$Key] }
}
& (Join-Path $PSScriptRoot 'Deploy-NutanixVMs.ps1') @Forward -VM $Rows
