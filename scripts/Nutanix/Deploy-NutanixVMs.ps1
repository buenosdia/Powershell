#requires -Version 5.1

<#
.SYNOPSIS
Deploys AHV VMs from Prism Central templates with explicit hardware sizing.

.DESCRIPTION
Deploys one VM from parameters, or several from -VM or the pipeline (hashtables or
objects with the same property names as the parameters).

Required: Name, Template, Cluster, Subnet, IPAddress, CpuSockets, CoresPerSocket, MemoryGiB.
On an unmanaged subnet, GuestOS, PrefixLength, and Gateway are also required, and the IP
is set in the guest by Sysprep (Windows) or cloud-init (Linux), so the template must
support that. On a managed subnet AHV IPAM sets the IP and the guest fields are ignored
with a warning. Each VM gets one NIC on the chosen subnet in place of the template's NICs.

Everything that can be checked is checked before the first VM is created: the input,
names and IPs already used in Prism, the gateway and subnet arithmetic, and the Windows
Administrator password. Deployment then runs one VM at a time and stops at the first
error. VMs already created stay in Prism; the error lists them (name and extId) and says
whether the failing VM exists. Remove them from the input before retrying.

Returns one row per VM as it finishes (Changed, Message). If a later VM fails the script
throws, and a plain assignment ($Rows = ...) then receives nothing: use -OutVariable, or
pipe the output onwards, to keep the rows of the VMs already created. -WhatIf returns one
row per planned VM and only reads from Prism.

Prompts for the Prism credential and the Windows password only in an interactive session;
otherwise pass -Credential and -AdminPassword. -SkipCertificateCheck needs PowerShell 7.

.PARAMETER PrismCentral
Prism Central host name or IPv4 address only, such as pc.example.com (no https://, port or path).

.PARAMETER Name
VM name. On an unmanaged subnet it is also the guest host name (Windows: 15 characters at most).

.PARAMETER Template
Name of the Prism Central VM template. Its active version is deployed.

.PARAMETER Cluster
Name of the AHV cluster to deploy on.

.PARAMETER Subnet
Name of the subnet, on that cluster or not tied to a cluster.

.PARAMETER IPAddress
IPv4 address for the VM. It must not be in use by another VM that Prism knows on that subnet.

.PARAMETER CpuSockets
Number of virtual CPU sockets.

.PARAMETER CoresPerSocket
Cores per socket.

.PARAMETER MemoryGiB
Memory in GiB.

.PARAMETER ThreadsPerCore
Threads per core. Default: 1.

.PARAMETER GuestOS
Windows or Linux. Required on an unmanaged subnet: it selects Sysprep or cloud-init.

.PARAMETER PrefixLength
Subnet prefix length, such as 24. Required on an unmanaged subnet.

.PARAMETER Gateway
Default gateway, inside the subnet of IPAddress. Required on an unmanaged subnet.

.PARAMETER DnsServers
DNS server IPv4 addresses (unmanaged subnet). In a CSV, separate them with semicolons.

.PARAMETER DnsSuffix
DNS suffix such as example.com (unmanaged subnet).

.PARAMETER TimeZone
Windows time zone name, such as 'W. Europe Standard Time' (unmanaged Windows). Left out of
the answer file when empty, so the template's time zone stays.

.PARAMETER WindowsInterfaceName
Network adapter name inside the Windows guest. Default: Ethernet.

.PARAMETER LinuxNetworkTool
netplan (default) or nmcli: how cloud-init sets the static IP in the Linux guest.

.PARAMETER VM
One or more hashtables or objects with the properties above. Accepts pipeline input.

.PARAMETER Credential
Prism Central account (basic authentication over HTTPS).

.PARAMETER AdminPassword
Local Administrator password for Windows VMs on unmanaged subnets. The same password is used
for every such VM in the run, and it is sent as plain text inside the Sysprep answer file,
which Prism stores with the VM. Rotate it after the build (for example with Windows LAPS).

.PARAMETER PowerOn
Power each VM on after its sizing is verified.

.PARAMETER SkipCertificateCheck
Accept an untrusted Prism Central certificate. PowerShell 7 only: Windows PowerShell 5.1 refuses it.

.PARAMETER Port
Prism Central port. Default: 9440.

.PARAMETER TimeoutSeconds
Longest wait for each Prism task (deploy, power on). Default: 900.

.PARAMETER VmmApiVersion
Version of the vmm API namespace, such as v4.0 or v4.0.b1. Default: v4.0.

.PARAMETER PrismApiVersion
Version of the prism API namespace (tasks). Default: v4.0.

.PARAMETER ClusterApiVersion
Version of the clustermgmt API namespace. Default: v4.0.

.PARAMETER NetworkingApiVersion
Version of the networking API namespace (subnets). Default: v4.0.

.EXAMPLE
.\Deploy-NutanixVMs.ps1 -PrismCentral pc.example.com -Name app01 -Template W2022-Gold -Cluster AHV01 -Subnet VLAN20 -IPAddress 10.0.20.31 -CpuSockets 2 -CoresPerSocket 1 -MemoryGiB 8 -WhatIf

.EXAMPLE
$Vms = @(
    @{ Name = 'web01'; Template = 'Ubuntu-24'; Cluster = 'AHV01'; Subnet = 'VLAN10'; IPAddress = '10.0.10.21'
       CpuSockets = 2; CoresPerSocket = 1; MemoryGiB = 4; GuestOS = 'Linux'; PrefixLength = 24
       Gateway = '10.0.10.1'; DnsServers = '10.0.0.10', '10.0.0.11' }
    @{ Name = 'web02'; Template = 'Ubuntu-24'; Cluster = 'AHV01'; Subnet = 'VLAN10'; IPAddress = '10.0.10.22'
       CpuSockets = 2; CoresPerSocket = 1; MemoryGiB = 4; GuestOS = 'Linux'; PrefixLength = 24
       Gateway = '10.0.10.1'; DnsServers = '10.0.0.10', '10.0.0.11' }
)
$Vms | .\Deploy-NutanixVMs.ps1 -PrismCentral pc.example.com -PowerOn -Verbose -OutVariable Rows
#>
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Single')]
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

    [Parameter(Mandatory, ParameterSetName = 'Single')] [string]$Name,
    [Parameter(Mandatory, ParameterSetName = 'Single')] [string]$Template,
    [Parameter(Mandatory, ParameterSetName = 'Single')] [string]$Cluster,
    [Parameter(Mandatory, ParameterSetName = 'Single')] [string]$Subnet,
    [Parameter(Mandatory, ParameterSetName = 'Single')] [string]$IPAddress,
    [Parameter(Mandatory, ParameterSetName = 'Single')] [int]$CpuSockets,
    [Parameter(Mandatory, ParameterSetName = 'Single')] [int]$CoresPerSocket,
    [Parameter(Mandatory, ParameterSetName = 'Single')] [int]$MemoryGiB,
    [Parameter(ParameterSetName = 'Single')] [int]$ThreadsPerCore,
    [Parameter(ParameterSetName = 'Single')] [ValidateSet('Windows', 'Linux')] [string]$GuestOS,
    [Parameter(ParameterSetName = 'Single')] [int]$PrefixLength,
    [Parameter(ParameterSetName = 'Single')] [string]$Gateway,
    [Parameter(ParameterSetName = 'Single')] [string[]]$DnsServers,
    [Parameter(ParameterSetName = 'Single')] [string]$DnsSuffix,
    [Parameter(ParameterSetName = 'Single')] [string]$TimeZone,
    [Parameter(ParameterSetName = 'Single')] [string]$WindowsInterfaceName,
    [Parameter(ParameterSetName = 'Single')] [ValidateSet('netplan', 'nmcli')] [string]$LinuxNetworkTool,

    [Parameter(Mandatory, ParameterSetName = 'VM', ValueFromPipeline)] [object[]]$VM,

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

begin {
    $ErrorActionPreference = 'Stop'

    function Write-VerboseLog {
        # Verbose text with the date and computer name, so logs from several servers can be merged.
        param([string]$Message)
        Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
    }

    $IsPS5 = $PSVersionTable.PSVersion.Major -eq 5
    if ($IsPS5 -and $SkipCertificateCheck) {
        throw 'For -SkipCertificateCheck, run this script with PowerShell 7 or use a trusted Prism certificate.'
    }
    $PcRoot = 'https://{0}:{1}/api' -f $PrismCentral, $Port
    $VmCollection = "vmm/$VmmApiVersion/ahv/config/vms"
    $TemplateCollection = "vmm/$VmmApiVersion/content/templates"
    $TaskCollection = "prism/$PrismApiVersion/config/tasks"
    $ClusterCollection = "clustermgmt/$ClusterApiVersion/config/clusters"
    $SubnetCollection = "networking/$NetworkingApiVersion/config/subnets"
    $Redactions = @()
    $AuthHeader = $null
    $SpecFields = @(
        'Name', 'Template', 'Cluster', 'Subnet', 'IPAddress', 'CpuSockets', 'CoresPerSocket', 'MemoryGiB',
        'ThreadsPerCore', 'GuestOS', 'PrefixLength', 'Gateway', 'DnsServers', 'DnsSuffix', 'TimeZone',
        'WindowsInterfaceName', 'LinuxNetworkTool'
    )
    $RequiredFields = $SpecFields[0..7]
    $GuestFields = $SpecFields[9..16]
    $InputItems = [System.Collections.Generic.List[object]]::new()

    function Protect-Detail([string]$Detail) {
        foreach ($Secret in $script:Redactions) {
            if ($Secret) { $Detail = $Detail.Replace($Secret, '[redacted]') }
        }
        $Detail
    }

    function Test-Interactive {
        # False under -NonInteractive and in services or scheduled tasks, where a prompt would fail or hang.
        [Environment]::UserInteractive -and
        -not ([Environment]::GetCommandLineArgs() | Where-Object { $_ -match '^-NonI' })
    }

    function Invoke-Prism {
        param([string]$Path, [string]$Method = 'GET', $Body, [string]$ETag, [switch]$WithHeaders)
        $Headers = @{ Authorization = $script:AuthHeader; Accept = 'application/json' }
        $RequestId = $null
        if ($Method -ne 'GET') {
            $RequestId = [guid]::NewGuid().ToString()
            $Headers['NTNX-Request-Id'] = $RequestId
        }
        if ($ETag) { $Headers['If-Match'] = $ETag }
        $Request = @{
            Uri = "$script:PcRoot/$Path"; Method = $Method; Headers = $Headers
            UseBasicParsing = $true; TimeoutSec = 60; MaximumRedirection = 0
        }
        if ($null -ne $Body) {
            $Request.Body = $Body | ConvertTo-Json -Depth 30 -Compress
            $Request.ContentType = 'application/json'
        }
        if ($SkipCertificateCheck -and -not $script:IsPS5) { $Request.SkipCertificateCheck = $true }
        try {
            $Response = Invoke-WebRequest @Request
            $Json = if ($Response.Content) { $Response.Content | ConvertFrom-Json }
        }
        catch {
            $Status = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode }
            $Detail = if ($_.ErrorDetails.Message) { $_.ErrorDetails.Message } else { $_.Exception.Message }
            if (-not $Status -and "$Detail $($_.Exception.InnerException.Message)" -match 'SSL|TLS|certificate|trust relationship') {
                $Detail += ' If Prism Central uses an untrusted certificate, trust it or use -SkipCertificateCheck (PowerShell 7).'
            }
            # A rejected request can echo the answer file or the password, so every detail is redacted first.
            throw "Prism $Method $Path failed (HTTP $Status, request ID $RequestId). $(Protect-Detail $Detail)"
        }
        if ($WithHeaders) {
            return [pscustomobject]@{ Data = $Json; ETag = @($Response.Headers['ETag'])[0] }
        }
        $Json
    }

    function Get-V4All([string]$Path, [string]$Filter) {
        $Page = 0
        $Seen = 0
        $SeenIds = @{}
        do {
            $Query = '$page={0}&$limit=100' -f $Page
            if ($Filter) { $Query += '&$filter=' + [uri]::EscapeDataString($Filter) }
            $Response = Invoke-Prism -Path "${Path}?$Query"
            $Items = @($Response.data | Where-Object { $_ })
            foreach ($Entity in $Items) {
                if (-not $Entity.extId) { continue }
                if ($SeenIds.ContainsKey($Entity.extId)) {
                    throw "Prism returned '$($Entity.extId)' twice while paging $Path (the inventory changed during the read). Run the script again."
                }
                $SeenIds[$Entity.extId] = $true
            }
            $Seen += $Items.Count
            $Items
            $Page++
            $Total = $Response.metadata.totalAvailableResults
            $More = if ($null -ne $Total) { $Seen -lt $Total } else { $Items.Count -eq 100 }
        } while ($Items.Count -gt 0 -and $More)
    }

    function Wait-PrismTask([string]$TaskId, [int]$Timeout) {
        if (-not $TaskId) { throw 'Prism returned no task ID. Check Prism before retrying.' }
        $Deadline = (Get-Date).AddSeconds($Timeout)
        $Failures = 0
        $Task = $null
        do {
            try {
                $Task = (Invoke-Prism -Path "$script:TaskCollection/$([uri]::EscapeDataString($TaskId))").data
                $Failures = 0
            }
            catch {
                # Network errors, HTTP 429 and 5xx are retried a few times; any other answer is final.
                $Failures++
                if ($Failures -gt 5 -or $_.Exception.Message -match '\(HTTP 4(?!29)\d\d,') { throw }
                Write-Warning "Reading task $TaskId failed (attempt $Failures of 5 tolerated): $($_.Exception.Message)"
                Start-Sleep -Seconds 3
                continue
            }
            Write-VerboseLog "Task $TaskId was $($Task.status) at $($Task.progressPercentage)%."
            if ($Task.status -eq 'SUCCEEDED') { return $Task }
            if ($Task.status -in 'FAILED', 'CANCELED', 'CANCELLED', 'ABORTED') {
                $Detail = (@($Task.errorMessages.message) + @($Task.legacyErrorMessage) | Where-Object { $_ }) -join ' | '
                throw "Task $TaskId ended with status $($Task.status). $(Protect-Detail $Detail)"
            }
            Start-Sleep -Seconds 3
        } while ((Get-Date) -lt $Deadline)
        throw "Timed out waiting for task $TaskId ($($Task.status)). Check Prism before retrying."
    }

    function ConvertTo-IPv4([string]$Value, [string]$Label) {
        $Address = $null
        $Valid = $Value -match '^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$' -and
        [ipaddress]::TryParse($Value, [ref]$Address) -and $Address.AddressFamily -eq 'InterNetwork'
        if (-not $Valid) { throw "$Label must be a dotted-decimal IPv4 address." }
        $Address
    }

    function Get-PositiveInteger([string]$Value, [string]$Label) {
        $Number = 0
        if (-not [int]::TryParse($Value, [ref]$Number) -or $Number -lt 1) {
            throw "$Label must be a positive whole number."
        }
        $Number
    }

    function ConvertTo-IPv4Number([ipaddress]$Address) {
        $Bytes = $Address.GetAddressBytes()
        if ([BitConverter]::IsLittleEndian) { [Array]::Reverse($Bytes) }
        [uint64][BitConverter]::ToUInt32($Bytes, 0)
    }

    function Get-IPv4Mask([int]$Prefix) {
        ([uint64]4294967295 -shl (32 - $Prefix)) -band [uint64]4294967295
    }

    function Test-IPv4InSubnet([ipaddress]$Address, [ipaddress]$Network, [int]$Prefix) {
        $Mask = Get-IPv4Mask $Prefix
        ((ConvertTo-IPv4Number $Address) -band $Mask) -eq ((ConvertTo-IPv4Number $Network) -band $Mask)
    }

    # False for the network and broadcast addresses of the address's own subnet (/31 and /32 have neither).
    function Test-IPv4HostAddress([ipaddress]$Address, [int]$Prefix) {
        if ($Prefix -ge 31) { return $true }
        $HostMask = [uint64]4294967295 - (Get-IPv4Mask $Prefix)
        $HostBits = (ConvertTo-IPv4Number $Address) -band $HostMask
        $HostBits -ne 0 -and $HostBits -ne $HostMask
    }

    function Find-UniqueByName($Items, [string]$Property, [string]$Name, [string]$Kind) {
        $MatchesByName = @($Items | Where-Object { $_.$Property -eq $Name })
        if ($MatchesByName.Count -ne 1) { throw "Expected one $Kind named '$Name'. Found $($MatchesByName.Count)." }
        $MatchesByName[0]
    }

    function ConvertTo-Base64([string]$Text) {
        [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Text))
    }

    function Test-HostName([string]$Value, [int]$MaxLength) {
        $Value.Length -le $MaxLength -and $Value -match '^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$'
    }

    # Turns a hashtable, CSV row, or object into a spec with every known field as a trimmed string.
    function ConvertTo-VmSpec($InputObject, [int]$Index, [hashtable]$UnknownNames) {
        if ($InputObject -is [System.Collections.IDictionary]) {
            $InputObject = New-Object -TypeName psobject -Property $InputObject
        }
        $Spec = [ordered]@{}
        foreach ($Field in $script:SpecFields) { $Spec[$Field] = '' }
        foreach ($Property in $InputObject.PSObject.Properties) {
            $Field = $script:SpecFields | Where-Object { $_ -eq $Property.Name }
            if (-not $Field) {
                $UnknownNames[$Property.Name] = $true
                continue
            }
            $Value = $Property.Value
            if ($Value -is [array]) {
                if ($Field -ne 'DnsServers') { throw "VM entry $Index has more than one value for '$Field'." }
                $Value = $Value -join ';'
            }
            $Spec[$Field] = ([string]$Value).Trim()
        }
        foreach ($Field in $script:RequiredFields) {
            if (-not $Spec[$Field]) { throw "VM entry $Index is missing '$Field'." }
        }
        [pscustomobject]$Spec
    }

    function ConvertTo-GuestCustomization($Plan, [securestring]$Password) {
        if ($Plan.Managed) { return }
        $IpCidr = "$($Plan.IPAddress)/$($Plan.PrefixLength)"
        if ($Plan.GuestOS -eq 'Windows') {
            $PlainPassword = [pscredential]::new('Administrator', $Password).GetNetworkCredential().Password
            $EscapeXml = { param([string]$Value) [Security.SecurityElement]::Escape($Value) }
            $Computer = & $EscapeXml $Plan.Name
            $Adapter = & $EscapeXml $Plan.WindowsInterfaceName
            $EscapedPassword = & $EscapeXml $PlainPassword
            # No time zone given: leave the element out, so the template's time zone stays.
            $ZoneXml = ''
            if ($Plan.TimeZone) { $ZoneXml = "`n      <TimeZone>$(& $EscapeXml $Plan.TimeZone)</TimeZone>" }
            $Arch = 'processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"'
            $DnsXml = ''
            if ($Plan.DnsServers.Count -or $Plan.DnsSuffix) {
                $DnsXml = "<component name=`"Microsoft-Windows-DNS-Client`" $Arch>"
                if ($Plan.DnsSuffix) { $DnsXml += "<DNSDomain>$(& $EscapeXml $Plan.DnsSuffix)</DNSDomain>" }
                if ($Plan.DnsServers.Count) {
                    $DnsXml += "<Interfaces><Interface wcm:action=`"add`"><Identifier>$Adapter</Identifier><DNSServerSearchOrder>"
                    $Index = 1
                    foreach ($Server in $Plan.DnsServers) {
                        $DnsXml += "<IpAddress wcm:action=`"add`" wcm:keyValue=`"$Index`">$Server</IpAddress>"
                        $Index++
                    }
                    $DnsXml += '</DNSServerSearchOrder></Interface></Interfaces>'
                }
                $DnsXml += '</component>'
            }
            $Unattend = @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" $Arch>
      <ComputerName>$Computer</ComputerName>$ZoneXml
    </component>
    <component name="Microsoft-Windows-TCPIP" $Arch>
      <Interfaces>
        <Interface wcm:action="add">
          <Ipv4Settings><DhcpEnabled>false</DhcpEnabled></Ipv4Settings>
          <Identifier>$Adapter</Identifier>
          <UnicastIpAddresses><IpAddress wcm:action="add" wcm:keyValue="1">$IpCidr</IpAddress></UnicastIpAddresses>
          <Routes><Route wcm:action="add"><Identifier>1</Identifier><Metric>10</Metric><NextHopAddress>$($Plan.Gateway)</NextHopAddress><Prefix>0.0.0.0/0</Prefix></Route></Routes>
        </Interface>
      </Interfaces>
    </component>
    $DnsXml
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup" $Arch>
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <UserAccounts>
        <AdministratorPassword><Value>$EscapedPassword</Value><PlainText>true</PlainText></AdministratorPassword>
      </UserAccounts>
    </component>
  </settings>
</unattend>
"@
            $null = [xml]$Unattend
            $Encoded = ConvertTo-Base64 $Unattend
            # Every form the password can take in an echoed request: encoded, plain, XML-escaped, JSON-escaped.
            $JsonPassword = $PlainPassword.Replace('\', '\\').Replace('"', '\"')
            $script:Redactions = @($Encoded, $PlainPassword, $EscapedPassword, $JsonPassword)
            $Sysprep = @{
                '$objectType' = 'vmm.v4.ahv.config.Sysprep'
                installType   = 'PREPARED'
                sysprepScript = @{ '$objectType' = 'vmm.v4.ahv.config.Unattendxml'; value = $Encoded }
            }
            return @{ config = $Sysprep }
        }

        if ($Plan.LinuxNetworkTool -eq 'netplan') {
            $Nameservers = ''
            if ($Plan.DnsServers.Count -or $Plan.DnsSuffix) {
                $Nameservers = "`n            nameservers:"
                if ($Plan.DnsServers.Count) { $Nameservers += "`n              addresses: [$($Plan.DnsServers -join ', ')]" }
                if ($Plan.DnsSuffix) { $Nameservers += "`n              search: ['$($Plan.DnsSuffix)']" }
            }
            $NetworkConfig = @"
write_files:
  - path: /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg
    content: |
      network: {config: disabled}
  - path: /etc/netplan/60-static.yaml
    permissions: '0600'
    content: |
      network:
        version: 2
        ethernets:
          primary:
            match: {name: 'e*'}
            dhcp4: false
            addresses: [$IpCidr]
            routes:
              - to: default
                via: $($Plan.Gateway)$Nameservers
runcmd:
  - [rm, -f, /etc/netplan/50-cloud-init.yaml]
  - [netplan, apply]
"@
        }
        else {
            $DnsArg = if ($Plan.DnsServers.Count) { " ipv4.dns '$($Plan.DnsServers -join ' ')'" }
            $SuffixArg = if ($Plan.DnsSuffix) { " ipv4.dns-search '$($Plan.DnsSuffix)'" }
            $NetworkConfig = @"
runcmd:
  - |
    set -e
    CON=`$(nmcli -t -f UUID,TYPE connection show --active | awk -F: '`$2=="802-3-ethernet"{print `$1; exit}')
    if [ -z "`$CON" ]; then
      CON=`$(nmcli -t -f UUID,TYPE connection show | awk -F: '`$2=="802-3-ethernet"{print `$1; exit}')
    fi
    test -n "`$CON"
    nmcli connection modify uuid "`$CON" ipv4.method manual ipv4.addresses '$IpCidr' ipv4.gateway '$($Plan.Gateway)'$DnsArg$SuffixArg
    nmcli connection up uuid "`$CON"
"@
        }
        $Fqdn = if ($Plan.DnsSuffix) { "$($Plan.Name).$($Plan.DnsSuffix)" } else { $Plan.Name }
        $UserData = "#cloud-config`nhostname: '$($Plan.Name)'`nfqdn: '$Fqdn'`nmanage_etc_hosts: true`n$NetworkConfig`n"
        $CloudInit = @{
            '$objectType'   = 'vmm.v4.ahv.config.CloudInit'
            datasourceType  = 'CONFIG_DRIVE_V2'
            cloudInitScript = @{
                '$objectType' = 'vmm.v4.ahv.config.Userdata'
                value         = ConvertTo-Base64 ($UserData -replace "`r`n", "`n")
            }
        }
        @{ config = $CloudInit }
    }

    function Get-DeployedVM($Task, [string]$Name, [int]$Timeout) {
        $Id = @($Task.entitiesAffected | Where-Object { $_.rel -like '*:vm' -and $_.extId }) |
            Select-Object -First 1 -ExpandProperty extId
        $Deadline = (Get-Date).AddSeconds([Math]::Min(90, $Timeout))
        $Filter = "name eq '$($Name.Replace("'", "''"))'"
        do {
            if (-not $Id) {
                $Hits = @(Get-V4All -Path $script:VmCollection -Filter $Filter | Where-Object { $_.name -eq $Name })
                if ($Hits.Count -gt 1) { throw "Multiple VMs named '$Name' after deployment." }
                if ($Hits.Count -eq 1) { $Id = $Hits[0].extId }
            }
            if ($Id) {
                try {
                    $Result = Invoke-Prism -Path "$script:VmCollection/$Id" -WithHeaders
                    if ($Result.Data.data.name -ne $Name) { throw "VM $Id does not match '$Name'." }
                    return $Result
                }
                catch {
                    if ($_.Exception.Message -notlike '*(HTTP 404,*') { throw }
                }
            }
            Start-Sleep -Seconds 3
        } while ((Get-Date) -lt $Deadline)
        throw "Deploy task succeeded but VM '$Name' did not become visible. Check Prism before retrying."
    }

    # One result row per VM. $NewVm is what Prism returned for a created VM, or $null for a planned one.
    function ConvertTo-ResultRow($Item, $NewVm, [bool]$Changed, [bool]$PoweredOn, [string]$Message) {
        $IpSetBy = if ($Item.Managed) { 'AHV IPAM / DHCP' } else { "$($Item.GuestOS) guest customization" }
        $Row = [ordered]@{
            Date           = "$(Get-Date)"
            ComputerName   = $env:COMPUTERNAME
            Name           = $Item.Name
            VmExtId        = $null
            Template       = $Item.Template
            Cluster        = $Item.Cluster
            Subnet         = $Item.Subnet
            IPAddress      = "$($Item.IPAddress)/$($Item.PrefixLength)"
            Gateway        = $Item.Gateway
            IPSetBy        = $IpSetBy
            CpuSockets     = $Item.CpuSockets
            CoresPerSocket = $Item.CoresPerSocket
            ThreadsPerCore = $Item.ThreadsPerCore
            MemoryGiB      = $Item.MemoryGiB
            PoweredOn      = $PoweredOn
            Changed        = $Changed
            Message        = $Message
        }
        if ($NewVm) {
            $Row.VmExtId = $NewVm.extId
            $Row.CpuSockets = $NewVm.numSockets
            $Row.CoresPerSocket = $NewVm.numCoresPerSocket
            $Row.ThreadsPerCore = $NewVm.numThreadsPerCore
            $Row.MemoryGiB = $NewVm.memorySizeBytes / 1GB
        }
        [pscustomobject]$Row
    }
}

process {
    if ($PSCmdlet.ParameterSetName -eq 'VM') {
        foreach ($Item in $VM) { $InputItems.Add($Item) }
    }
}

end {
    if ($PSCmdlet.ParameterSetName -eq 'Single') {
        $Single = @{}
        foreach ($Field in $SpecFields) {
            if ($PSBoundParameters.ContainsKey($Field)) { $Single[$Field] = $PSBoundParameters[$Field] }
        }
        $InputItems.Add($Single)
    }
    if (-not $InputItems.Count) { throw 'Supply at least one VM.' }

    $UnknownNames = @{}
    $Rows = @()
    $Index = 0
    foreach ($Item in $InputItems) {
        $Index++
        $Rows += ConvertTo-VmSpec $Item $Index $UnknownNames
    }
    foreach ($Unknown in $UnknownNames.Keys) { Write-Warning "Ignoring unknown VM property '$Unknown'." }

    $Names = @{}
    foreach ($Row in $Rows) {
        if ($Row.Name.Length -gt 80) { throw "VM name '$($Row.Name)' is longer than 80 characters." }
        if ($Names.ContainsKey($Row.Name)) { throw "Duplicate VM name '$($Row.Name)' in the input." }
        $Names[$Row.Name] = $true
        $null = ConvertTo-IPv4 $Row.IPAddress "IP address for $($Row.Name)"
        $Row.CpuSockets = Get-PositiveInteger $Row.CpuSockets "CpuSockets for $($Row.Name)"
        $Row.CoresPerSocket = Get-PositiveInteger $Row.CoresPerSocket "CoresPerSocket for $($Row.Name)"
        $Row.MemoryGiB = Get-PositiveInteger $Row.MemoryGiB "MemoryGiB for $($Row.Name)"
    }

    if (-not $Credential) {
        if (-not (Test-Interactive)) { throw 'Pass -Credential: this session is not interactive, so the script cannot prompt for the Prism Central account.' }
        $Credential = Get-Credential -Message 'Prism Central credentials'
    }
    if (-not $Credential) { throw 'No Prism Central credentials supplied.' }
    $PrismUser = $Credential.UserName.TrimStart('\')
    $AuthHeader = 'Basic ' + (ConvertTo-Base64 ('{0}:{1}' -f $PrismUser, $Credential.GetNetworkCredential().Password))
    $PreviousProtocol = [Net.ServicePointManager]::SecurityProtocol

    try {
        if ($IsPS5) { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 }

        $Templates = @(Get-V4All -Path $TemplateCollection)
        $Clusters = @(Get-V4All -Path $ClusterCollection |
                Where-Object { $_.config.clusterFunction -notcontains 'PRISM_CENTRAL' })
        $Subnets = @(Get-V4All -Path $SubnetCollection)

        # One listing gives the names and the IPs (configured or learned) that Prism already knows, per subnet.
        $ExistingNames = @{}
        $ExistingIps = @{}
        foreach ($ExistingVm in @(Get-V4All -Path $VmCollection)) {
            if ($ExistingVm.name) { $ExistingNames[$ExistingVm.name] = $true }
            foreach ($Nic in @($ExistingVm.nics)) {
                foreach ($Info in @($Nic.networkInfo) + @($Nic.nicNetworkInfo) | Where-Object { $_ }) {
                    $Addresses = @($Info.ipv4Config.ipAddress.value) + @($Info.ipv4Config.secondaryIpAddressList.value) +
                    @($Info.ipv4Info.learnedIpAddresses.value) | Where-Object { $_ }
                    foreach ($Address in $Addresses) { $ExistingIps["$($Info.subnet.extId)/$Address"] = $ExistingVm.name }
                }
            }
        }
        $AlreadyThere = @($Rows | Where-Object { $ExistingNames.ContainsKey($_.Name) } | ForEach-Object { $_.Name })
        if ($AlreadyThere) {
            throw "VM name(s) already exist in Prism: $($AlreadyThere -join ', '). Remove those entries before retrying. Nothing was deployed."
        }

        $PlannedIps = @{}
        $IpConflicts = @()
        $Plan = foreach ($Row in $Rows) {
            $TemplateEntity = Find-UniqueByName $Templates templateName $Row.Template 'template'
            $ClusterEntity = Find-UniqueByName $Clusters name $Row.Cluster 'AHV cluster'
            $EligibleSubnets = @($Subnets | Where-Object {
                    -not $_.clusterReference -or $_.clusterReference -eq $ClusterEntity.extId
                })
            $SubnetEntity = Find-UniqueByName $EligibleSubnets name $Row.Subnet "subnet on cluster '$($Row.Cluster)' or unscoped"
            $IpKey = "$($SubnetEntity.extId)/$($Row.IPAddress)"
            if ($PlannedIps.ContainsKey($IpKey)) { throw "Duplicate IP $($Row.IPAddress) on subnet '$($Row.Subnet)' in the input." }
            $PlannedIps[$IpKey] = $true
            if ($ExistingIps.ContainsKey($IpKey)) {
                $IpConflicts += "$($Row.IPAddress) on '$($Row.Subnet)' (wanted for '$($Row.Name)', used by VM '$($ExistingIps[$IpKey])')"
            }

            $Prefix = $null
            $GatewayIp = $null
            $DnsList = @()
            $Ipv4Networks = @($SubnetEntity.ipConfig | ForEach-Object { $_.ipv4 } |
                    Where-Object { $_.ipSubnet.ip.value })
            $Managed = $Ipv4Networks.Count -gt 0
            $NetworkInfo = @{ nicType = 'NORMAL_NIC'; subnet = @{ extId = $SubnetEntity.extId } }
            if ($Managed) {
                $MatchingNetworks = @($Ipv4Networks | Where-Object {
                        $Length = $_.ipSubnet.prefixLength
                        if ($null -eq $Length) { $Length = $_.ipSubnet.ip.prefixLength }
                        if ($null -eq $Length) { throw "Prism returned no prefix length for subnet '$($Row.Subnet)'." }
                        Test-IPv4InSubnet $Row.IPAddress $_.ipSubnet.ip.value $Length
                    })
                if ($MatchingNetworks.Count -ne 1) {
                    throw "IP $($Row.IPAddress) must match exactly one IPv4 network on managed subnet '$($Row.Subnet)'."
                }
                $Ipv4 = $MatchingNetworks[0]
                $Prefix = $Ipv4.ipSubnet.prefixLength
                if ($null -eq $Prefix) { $Prefix = $Ipv4.ipSubnet.ip.prefixLength }
                $Prefix = [int]$Prefix
                $GatewayIp = $Ipv4.defaultGatewayIp.value
                if (-not (Test-IPv4HostAddress $Row.IPAddress $Prefix)) {
                    throw "IP $($Row.IPAddress) for '$($Row.Name)' is the network or broadcast address of its /$Prefix subnet."
                }
                if ($GatewayIp -and $GatewayIp -eq $Row.IPAddress) {
                    throw "IP $($Row.IPAddress) for '$($Row.Name)' is the gateway of subnet '$($Row.Subnet)'."
                }
                $Ignored = @($GuestFields | Where-Object { $Row.$_ })
                if ($Ignored) {
                    Write-Warning ("'{0}' is on managed subnet '{1}': {2} ignored. AHV IPAM sets the address; the guest's host name and settings are not changed." -f
                        $Row.Name, $Row.Subnet, ($Ignored -join ', '))
                }
                $NetworkInfo.ipv4Config = @{
                    shouldAssignIp = $true
                    ipAddress      = @{ value = $Row.IPAddress; prefixLength = 32 }
                }
            }
            else {
                if ($Row.GuestOS -notin 'Windows', 'Linux') {
                    throw "Set GuestOS to Windows or Linux for '$($Row.Name)' on an unmanaged subnet."
                }
                if ($Row.GuestOS -eq 'Windows' -and (-not (Test-HostName $Row.Name 15) -or $Row.Name -match '^\d+$')) {
                    throw "'$($Row.Name)' is not a valid Windows computer name for Sysprep."
                }
                if ($Row.GuestOS -eq 'Linux' -and -not (Test-HostName $Row.Name 63)) {
                    throw "'$($Row.Name)' is not a valid Linux hostname for cloud-init."
                }
                $Prefix = Get-PositiveInteger $Row.PrefixLength "PrefixLength for $($Row.Name)"
                if ($Prefix -gt 32) { throw "PrefixLength must be 1 through 32 for '$($Row.Name)'." }
                $GatewayIp = (ConvertTo-IPv4 $Row.Gateway "Gateway for $($Row.Name)").IPAddressToString
                if (-not (Test-IPv4HostAddress $Row.IPAddress $Prefix)) {
                    throw "IP $($Row.IPAddress) for '$($Row.Name)' is the network or broadcast address of its /$Prefix subnet."
                }
                if ($GatewayIp -eq $Row.IPAddress) {
                    throw "Gateway and IP address are both $GatewayIp for '$($Row.Name)'."
                }
                if (-not (Test-IPv4InSubnet $GatewayIp $Row.IPAddress $Prefix)) {
                    throw "Gateway $GatewayIp for '$($Row.Name)' is not in the subnet of $($Row.IPAddress)/$Prefix."
                }
                if (-not (Test-IPv4HostAddress $GatewayIp $Prefix)) {
                    throw "Gateway $GatewayIp for '$($Row.Name)' is the network or broadcast address of its /$Prefix subnet."
                }
                $DnsList = @($Row.DnsServers -split ';' | ForEach-Object { $_.Trim() } |
                        Where-Object { $_ } | ForEach-Object {
                            (ConvertTo-IPv4 $_ "DNS server for $($Row.Name)").IPAddressToString
                        })
                if ($Row.DnsSuffix -and $Row.DnsSuffix -notmatch '^[a-z0-9][a-z0-9.-]*$') {
                    throw "DnsSuffix for '$($Row.Name)' must be a DNS suffix such as example.com."
                }
                if ($Row.GuestOS -eq 'Linux' -and $Row.LinuxNetworkTool -and
                    $Row.LinuxNetworkTool -notin 'netplan', 'nmcli') {
                    throw "LinuxNetworkTool for '$($Row.Name)' must be netplan or nmcli."
                }
            }
            $Threads = 1
            if ($Row.ThreadsPerCore) { $Threads = Get-PositiveInteger $Row.ThreadsPerCore "ThreadsPerCore for $($Row.Name)" }
            $InterfaceName = if ($Row.WindowsInterfaceName) { $Row.WindowsInterfaceName } else { 'Ethernet' }
            $NetworkTool = if ($Row.LinuxNetworkTool) { $Row.LinuxNetworkTool } else { 'netplan' }
            [pscustomobject]@{
                Name = $Row.Name; Template = $TemplateEntity.templateName; TemplateId = $TemplateEntity.extId
                Cluster = $ClusterEntity.name; ClusterId = $ClusterEntity.extId; Subnet = $SubnetEntity.name
                Managed = $Managed; NetworkInfo = $NetworkInfo
                IPAddress = $Row.IPAddress; PrefixLength = $Prefix; Gateway = $GatewayIp
                GuestOS = $Row.GuestOS; DnsServers = $DnsList; DnsSuffix = $Row.DnsSuffix
                TimeZone = $Row.TimeZone; WindowsInterfaceName = $InterfaceName; LinuxNetworkTool = $NetworkTool
                CpuSockets = $Row.CpuSockets; CoresPerSocket = $Row.CoresPerSocket
                ThreadsPerCore = $Threads; MemoryGiB = $Row.MemoryGiB; MemoryBytes = [long]$Row.MemoryGiB * 1GB
            }
        }
        if ($IpConflicts) {
            throw "IP address(es) already in use in Prism: $($IpConflicts -join '; '). Nothing was deployed."
        }

        # The Windows password is settled here, before the first VM, so a batch cannot stop halfway for it.
        $NeedsPassword = @($Plan | Where-Object { -not $_.Managed -and $_.GuestOS -eq 'Windows' })
        if ($NeedsPassword.Count -and (-not $AdminPassword -or $AdminPassword.Length -eq 0)) {
            if ($WhatIfPreference) {
                Write-Warning "A real run needs -AdminPassword for the Windows VM(s) on unmanaged subnets: $($NeedsPassword.Name -join ', ')."
            }
            elseif (Test-Interactive) {
                $AdminPassword = Read-Host -AsSecureString 'Local Administrator password for unmanaged Windows VMs'
                if (-not $AdminPassword -or $AdminPassword.Length -eq 0) {
                    throw 'An Administrator password is required for unmanaged Windows deployment. Nothing was deployed.'
                }
            }
            else {
                throw "Pass -AdminPassword: this session is not interactive, and $($NeedsPassword.Name -join ', ') need a local Administrator password. Nothing was deployed."
            }
        }

        $CreatedVms = [System.Collections.Generic.List[string]]::new()
        foreach ($Item in @($Plan)) {
            $Target = '{0} on {1}/{2}, {3}, {4} socket(s) x {5} core(s) x {6} thread(s), {7} GiB' -f
            $Item.Name, $Item.Cluster, $Item.Subnet, $Item.IPAddress, $Item.CpuSockets,
            $Item.CoresPerSocket, $Item.ThreadsPerCore, $Item.MemoryGiB
            $Action = if ($PowerOn) { 'Deploy, verify sizing, then power on' } else { 'Deploy and verify sizing' }
            if (-not $PSCmdlet.ShouldProcess($Target, $Action)) {
                $Skipped = 'Skipped: not confirmed.'
                if ($WhatIfPreference) {
                    $Skipped = "WhatIf: would deploy from template '$($Item.Template)' and verify sizing"
                    if ($PowerOn) { $Skipped += ', then power on' }
                    $Skipped += '.'
                }
                ConvertTo-ResultRow $Item $null $false $false $Skipped
                continue
            }

            $VmState = 'was not created'
            try {
                $Override = @{
                    name              = $Item.Name
                    numSockets        = $Item.CpuSockets
                    numCoresPerSocket = $Item.CoresPerSocket
                    numThreadsPerCore = $Item.ThreadsPerCore
                    memorySizeBytes   = $Item.MemoryBytes
                    nics              = @(@{ networkInfo = $Item.NetworkInfo })
                }
                $Customization = ConvertTo-GuestCustomization $Item $AdminPassword
                if ($Customization) { $Override.guestCustomization = $Customization }
                $Body = @{
                    numberOfVms         = 1
                    clusterReference    = $Item.ClusterId
                    overrideVmConfigMap = @{ '0' = $Override }
                }
                $TemplatePath = "$TemplateCollection/$($Item.TemplateId)"
                $TemplateResponse = Invoke-Prism -Path $TemplatePath -WithHeaders
                if (-not $TemplateResponse.ETag) {
                    throw "Prism returned no ETag for template '$($Item.Template)', so the deploy request was not sent."
                }
                $VmState = 'may exist in Prism (the deploy request was sent but did not finish cleanly): check before retrying'
                try {
                    $Deployment = Invoke-Prism -Method POST -Path "$TemplatePath/`$actions/deploy" -Body $Body -ETag $TemplateResponse.ETag
                }
                catch {
                    # A 4xx answer means Prism refused the request, so nothing was created.
                    if ($_.Exception.Message -match '\(HTTP 4\d\d,') { $VmState = 'was not created' }
                    throw
                }
                Write-VerboseLog "Deployment task for $($Item.Name) is $($Deployment.data.extId)."
                $Task = Wait-PrismTask $Deployment.data.extId $TimeoutSeconds
                $Created = Get-DeployedVM $Task $Item.Name $TimeoutSeconds
                $NewVm = $Created.Data.data
                $VmState = "exists in Prism (extId $($NewVm.extId)): finish or delete it by hand"

                $SizingMatches = $NewVm.numSockets -eq $Item.CpuSockets -and
                $NewVm.numCoresPerSocket -eq $Item.CoresPerSocket -and
                $NewVm.numThreadsPerCore -eq $Item.ThreadsPerCore -and
                $NewVm.memorySizeBytes -eq $Item.MemoryBytes
                if (-not $SizingMatches) {
                    throw ('Sizing mismatch for VM {0}. Prism returned {1} socket(s) x {2} core(s) x {3} thread(s), {4} bytes, power state {5}.' -f
                        $NewVm.extId, $NewVm.numSockets, $NewVm.numCoresPerSocket,
                        $NewVm.numThreadsPerCore, $NewVm.memorySizeBytes, $NewVm.powerState)
                }
                if ($NewVm.powerState -ne 'OFF') {
                    throw "VM $($NewVm.extId) was '$($NewVm.powerState)' after deploy. Verified sizing but expected OFF before requesting power-on."
                }
                $Done = 'Deployed and sizing verified.'
                if ($PowerOn) {
                    if (-not $Created.ETag) { throw "VM $($NewVm.extId) returned no ETag for power-on." }
                    $Power = Invoke-Prism -Method POST -Path "$VmCollection/$($NewVm.extId)/`$actions/power-on" -ETag $Created.ETag
                    Wait-PrismTask $Power.data.extId $TimeoutSeconds | Out-Null
                    $Done = 'Deployed, sizing verified and powered on.'
                }
                $CreatedVms.Add("$($Item.Name) ($($NewVm.extId))")
                ConvertTo-ResultRow $Item $NewVm $true ([bool]$PowerOn) $Done
            }
            catch {
                $CreatedText = 'No VM was created before it.'
                if ($CreatedVms.Count) {
                    $CreatedText = "Created before the failure and still in Prism: $($CreatedVms -join ', ')."
                }
                throw "Deployment stopped at '$($Item.Name)'. $(Protect-Detail $_.Exception.Message) The failing VM $VmState. $CreatedText"
            }
            finally {
                $Redactions = @()
            }
        }
    }
    finally {
        if ($IsPS5) { [Net.ServicePointManager]::SecurityProtocol = $PreviousProtocol }
    }
}
