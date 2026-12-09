#requires -Version 5.1

<#
.SYNOPSIS
Creates a CSV template for Deploy-NutanixVMsFromCsv.ps1.

.DESCRIPTION
Creates a CSV with every column Deploy-NutanixVMsFromCsv.ps1 accepts, read from
Deploy-NutanixVMs.ps1 in the same folder. Use -IncludeExamples to add sample rows, and
replace their values before deploying.

An existing file with different content is only overwritten with -Force. A file that
already has the same content is left alone and reported with Changed = False.

.PARAMETER Path
File to create. Default: Nutanix-VMs.csv in the current folder.

.PARAMETER IncludeExamples
Add three sample rows: a managed subnet, an unmanaged Linux VM and an unmanaged Windows VM.

.PARAMETER Delimiter
Column separator. Default: comma. Pass the same value to Deploy-NutanixVMsFromCsv.ps1.

.PARAMETER Force
Overwrite an existing file that has different content.

.EXAMPLE
.\New-NutanixVMCsvTemplate.ps1

Creates Nutanix-VMs.csv in the current folder with the header row only.

.EXAMPLE
.\New-NutanixVMCsvTemplate.ps1 -Path C:\Temp\Build.csv -IncludeExamples -Force
#>
[CmdletBinding(SupportsShouldProcess)]
[OutputType([pscustomobject])]
param(
    [string]$Path = 'Nutanix-VMs.csv',
    [switch]$IncludeExamples,
    [char]$Delimiter = ',',
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

function Write-VerboseLog {
    # Verbose text with the date and computer name, so logs from several servers can be merged.
    param([string]$Message)
    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
}

$DeployScript = Join-Path $PSScriptRoot 'Deploy-NutanixVMs.ps1'
$ParseErrors = $null
$Ast = [System.Management.Automation.Language.Parser]::ParseFile($DeployScript, [ref]$null, [ref]$ParseErrors)
if ($ParseErrors) { throw "Could not read the columns from $DeployScript." }

# Columns are the parameters in the deploy script's 'Single' parameter set, in declaration order.
$Columns = foreach ($Parameter in $Ast.ParamBlock.Parameters) {
    $Attribute = $Parameter.Attributes | Where-Object { $_.TypeName.Name -eq 'Parameter' }
    $Set = $Attribute.NamedArguments | Where-Object { $_.ArgumentName -eq 'ParameterSetName' }
    if ($Set.Argument.Value -eq 'Single') { $Parameter.Name.VariablePath.UserPath }
}
if (-not $Columns) { throw "No VM columns found in $DeployScript." }
Write-VerboseLog "Columns from ${DeployScript}: $($Columns -join ', ')"

$Samples = @(
    @{
        Name = 'example-web01'; Template = 'Linux-Template'; Cluster = 'Cluster01'; Subnet = 'Managed-VLAN10'
        IPAddress = '10.0.10.21'; CpuSockets = '2'; CoresPerSocket = '1'; MemoryGiB = '4'
    }
    @{
        Name = 'example-lnx01'; Template = 'Linux-Template'; Cluster = 'Cluster01'; Subnet = 'Unmanaged-VLAN20'
        IPAddress = '192.168.20.21'; CpuSockets = '1'; CoresPerSocket = '2'; MemoryGiB = '8'
        GuestOS = 'Linux'; PrefixLength = '24'; Gateway = '192.168.20.1'
        DnsServers = '192.168.0.10;192.168.0.11'; DnsSuffix = 'example.com'; LinuxNetworkTool = 'netplan'
    }
    @{
        Name = 'example-win01'; Template = 'Windows-Template'; Cluster = 'Cluster01'; Subnet = 'Unmanaged-VLAN20'
        IPAddress = '192.168.20.22'; CpuSockets = '2'; CoresPerSocket = '2'; MemoryGiB = '16'
        GuestOS = 'Windows'; PrefixLength = '24'; Gateway = '192.168.20.1'
        DnsServers = '192.168.0.10;192.168.0.11'; DnsSuffix = 'example.com'
        TimeZone = 'UTC'; WindowsInterfaceName = 'Ethernet'
    }
)

# Build rows with every column in order. A header-only file uses one blank row and keeps just its header line.
$SourceRows = if ($IncludeExamples) { $Samples } else { @(@{}) }
$Rows = foreach ($Sample in $SourceRows) {
    $Row = [ordered]@{}
    foreach ($Column in $Columns) { $Row[$Column] = [string]$Sample[$Column] }
    [pscustomobject]$Row
}
$Lines = @($Rows | ConvertTo-Csv -NoTypeInformation -Delimiter $Delimiter)
if (-not $IncludeExamples) { $Lines = @($Lines[0]) }

$FullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
$Changed = $false
$Exists = Test-Path -LiteralPath $FullPath
if ($Exists -and (@(Get-Content -LiteralPath $FullPath) -join "`n") -ceq ($Lines -join "`n")) {
    $Message = 'The file already has this content.'
}
elseif ($Exists -and -not $Force) {
    throw "$FullPath already exists with different content. Use -Force to overwrite it."
}
elseif ($PSCmdlet.ShouldProcess($FullPath, 'Create Nutanix VM CSV template')) {
    Set-Content -LiteralPath $FullPath -Value $Lines -Encoding UTF8
    $Changed = $true
    $Message = "Wrote $($Columns.Count) columns and $($Lines.Count - 1) sample row(s)."
}
elseif ($WhatIfPreference) {
    $Message = "WhatIf: would write the CSV template ($($Columns.Count) columns, $($Lines.Count - 1) sample row(s))."
}
else {
    $Message = 'Skipped: not confirmed.'
}

[pscustomobject]@{
    Date         = "$(Get-Date)"
    ComputerName = $env:COMPUTERNAME
    Path         = $FullPath
    Changed      = $Changed
    Message      = $Message
}
