#requires -Version 5.1

<#
.SYNOPSIS
Creates a CSV template for Deploy-NutanixVMsFromCsv.ps1.

.DESCRIPTION
Creates a CSV with every column Deploy-NutanixVMsFromCsv.ps1 accepts. Use
-IncludeExamples to add sample rows, and replace their values before deploying.

.EXAMPLE
.\New-NutanixVMCsvTemplate.ps1

Creates Nutanix-VMs.csv in the current folder with the header row only.

.EXAMPLE
.\New-NutanixVMCsvTemplate.ps1 -Path C:\Temp\Build.csv -IncludeExamples -Force
#>
[CmdletBinding(SupportsShouldProcess)]
[OutputType([System.IO.FileInfo])]
param(
    [string]$Path = 'Nutanix-VMs.csv',
    [switch]$IncludeExamples,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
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
        TimeZone = 'Eastern Standard Time'; WindowsInterfaceName = 'Ethernet'
    }
)

# Build rows with every column in order. A header-only file uses one blank row and keeps just its header line.
$SourceRows = if ($IncludeExamples) { $Samples } else { @(@{}) }
$Rows = foreach ($Sample in $SourceRows) {
    $Row = [ordered]@{}
    foreach ($Column in $Columns) { $Row[$Column] = [string]$Sample[$Column] }
    [pscustomobject]$Row
}
$Lines = @($Rows | ConvertTo-Csv -NoTypeInformation)
if (-not $IncludeExamples) { $Lines = $Lines[0] }

$FullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
if ((Test-Path -LiteralPath $FullPath) -and -not $Force) {
    throw "$FullPath already exists. Use -Force to overwrite it."
}
if ($PSCmdlet.ShouldProcess($FullPath, 'Create Nutanix VM CSV template')) {
    Set-Content -LiteralPath $FullPath -Value $Lines -Encoding UTF8
    Get-Item -LiteralPath $FullPath
}
