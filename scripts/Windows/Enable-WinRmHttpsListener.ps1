#requires -Version 5.1
#requires -RunAsAdministrator

<#
.SYNOPSIS
    Creates or replaces the WinRM HTTPS listener using an existing CA-issued certificate and opens the firewall.

.DESCRIPTION
    Picks a valid CA-issued Server Authentication certificate with a private key from Cert:\LocalMachine\My whose
    subject or DNS names match this server's FQDN (or -HostName), binds the WinRM HTTPS listener (Address *) to it,
    and creates or updates an inbound firewall rule for the listener port, scoped to -RemoteAddress.

    Requirements and gotchas:
      - Run elevated. The certificate must already be enrolled from a CA; self-signed certificates are never used
        or created, and the certificate chain must verify on this server.
      - Certificates expiring within 7 days are skipped.
      - Replacing the listener briefly drops existing WinRM HTTPS sessions. If the new listener cannot be created,
        the previous one is restored and the script fails.
      - AllowUnencrypted, Basic, CredSSP and TrustedHosts are never changed. Each insecure setting that is on is
        reported with a warning and in the output object.
      - Re-running with the same input reports NoChange.

.PARAMETER Thumbprint
    Use this certificate instead of picking the newest matching one. It must still meet every requirement.

.PARAMETER HostName
    Name clients will connect to; the certificate must match it. Default: this computer's FQDN.

.PARAMETER RemoteAddress
    Remote addresses the firewall rule allows: LocalSubnet (default), Any, IP addresses, ranges or subnets.

.PARAMETER FirewallProfile
    Firewall profiles the rule applies to. Default: Domain and Private.

.EXAMPLE
    .\Enable-WinRmHttpsListener.ps1 -WhatIf

.EXAMPLE
    .\Enable-WinRmHttpsListener.ps1 -HostName server01.example.com -RemoteAddress 10.0.0.0/24 -FirewallProfile Domain -WhatIf

.EXAMPLE
    .\Enable-WinRmHttpsListener.ps1 -Thumbprint 0123456789ABCDEF0123456789ABCDEF01234567 -Confirm:$false
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
[OutputType([pscustomobject])]
param(
    [Parameter()]
    [ValidatePattern('^[0-9A-Fa-f]{40}$')]
    [string] $Thumbprint,

    [Parameter()]
    [ValidatePattern('^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$')]
    [string] $HostName,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string[]] $RemoteAddress = @('LocalSubnet'),

    [Parameter()]
    [ValidateSet('Domain', 'Private', 'Public')]
    [string[]] $FirewallProfile = @('Domain', 'Private'),

    [Parameter()]
    [ValidateRange(1, 65535)]
    [int] $Port = 5986,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string] $FirewallRuleName = 'WinRM-HTTPS-In-TCP'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$ServerAuthenticationOid = '1.3.6.1.5.5.7.3.1'
$ListenerUri = 'winrm/config/listener'
$ListenerSelector = @{ Address = '*'; Transport = 'HTTPS' }

function Get-ObjectPropertyText {
    param($InputObject, [string] $PropertyName)
    if ($null -eq $InputObject) {
        return $null
    }
    $Property = $InputObject.PSObject.Properties[$PropertyName]
    if ($null -eq $Property -or $null -eq $Property.Value -or [string]::IsNullOrEmpty([string]$Property.Value)) {
        return $null
    }
    return [string]$Property.Value
}

function Get-LocalFqdn {
    # Read-only. Stops Windows PowerShell 5.1 printing "What if: Set Alias" lines when CimCmdlets auto-loads.
    $WhatIfPreference = $false
    $ComputerSystem = Get-CimInstance -ClassName Win32_ComputerSystem
    $ShortName = [Environment]::MachineName
    $DnsHostName = Get-ObjectPropertyText -InputObject $ComputerSystem -PropertyName 'DNSHostName'
    if (-not [string]::IsNullOrEmpty($DnsHostName)) {
        $ShortName = $DnsHostName
    }

    if ($ComputerSystem.PartOfDomain) {
        return ('{0}.{1}' -f $ShortName, $ComputerSystem.Domain).ToLowerInvariant()
    }

    # Workgroup: Win32_ComputerSystem.Domain is the workgroup name, so use the primary DNS suffix if one is set.
    $Suffix = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().DomainName
    if (-not [string]::IsNullOrEmpty($Suffix)) {
        return ('{0}.{1}' -f $ShortName, $Suffix).ToLowerInvariant()
    }

    $Resolved = [System.Net.Dns]::GetHostEntry($ShortName).HostName
    if ($Resolved -notmatch '\.') {
        Write-Warning -Message "Could not determine a fully qualified name for '$Resolved' (no primary DNS suffix). Pass -HostName if clients use a different name."
    }
    return $Resolved.ToLowerInvariant()
}

function Get-CertificateProblem {
    # Returns $null when the certificate is usable for the listener, otherwise the reason it is not.
    param($Certificate, [string] $ExpectedName, [datetime] $Now)
    $DnsNames = @($Certificate.DnsNameList | ForEach-Object { [string]$_.Unicode })
    $UsageOids = @($Certificate.EnhancedKeyUsageList | ForEach-Object { [string]$_.ObjectId })

    if (-not $Certificate.HasPrivateKey) {
        return 'it has no private key'
    }
    if ($Certificate.NotBefore -gt $Now -or $Certificate.NotAfter -le $Now.AddDays(7)) {
        return 'it is not yet valid, expired, or expires within 7 days'
    }
    if ($UsageOids -notcontains $ServerAuthenticationOid) {
        return 'it does not have the Server Authentication enhanced key usage'
    }
    if (($DnsNames -notcontains $ExpectedName) -and ($Certificate.Subject -ne "CN=$ExpectedName")) {
        return "its subject and DNS names do not include '$ExpectedName'"
    }
    if ($Certificate.Issuer -eq $Certificate.Subject) {
        return 'it is self-signed'
    }
    return $null
}

function Get-WSManSettingText {
    param([string] $SettingPath)
    try {
        return [string](Get-Item -Path $SettingPath).Value
    }
    catch {
        Write-Warning -Message "Could not read ${SettingPath}: $($_.Exception.Message)"
        return $null
    }
}

# --- Host name and certificate -------------------------------------------------------------------------------------
if ($PSBoundParameters.ContainsKey('HostName')) {
    $ListenerHostName = $HostName.ToLowerInvariant()
}
else {
    $ListenerHostName = Get-LocalFqdn
}
Write-Verbose -Message "Listener host name: $ListenerHostName"

$Now = Get-Date
$AllCertificates = @(Get-ChildItem -Path 'Cert:\LocalMachine\My')

if ($PSBoundParameters.ContainsKey('Thumbprint')) {
    $Certificate = $AllCertificates | Where-Object { $_.Thumbprint -eq $Thumbprint } | Select-Object -First 1
    if ($null -eq $Certificate) {
        throw "Certificate $Thumbprint was not found in Cert:\LocalMachine\My."
    }
    $Problem = Get-CertificateProblem -Certificate $Certificate -ExpectedName $ListenerHostName -Now $Now
    if ($null -ne $Problem) {
        throw "Certificate $Thumbprint cannot be used for the WinRM HTTPS listener: $Problem."
    }
}
else {
    $Certificate = $AllCertificates |
        Where-Object { $null -eq (Get-CertificateProblem -Certificate $_ -ExpectedName $ListenerHostName -Now $Now) } |
        Sort-Object -Property NotAfter -Descending |
        Select-Object -First 1
    if ($null -eq $Certificate) {
        throw "No valid CA-issued Server Authentication certificate with a private key for '$ListenerHostName' was found in Cert:\LocalMachine\My. Enrol one from your CA first, or pass -HostName / -Thumbprint."
    }
}

if (-not $Certificate.Verify()) {
    throw "Certificate $($Certificate.Thumbprint) for '$ListenerHostName' does not chain to a trusted root on this server (or its revocation status cannot be checked)."
}
$CertificateThumbprint = ([string]$Certificate.Thumbprint).ToUpperInvariant()
Write-Verbose -Message "Certificate: $CertificateThumbprint, issued by $($Certificate.Issuer), valid until $($Certificate.NotAfter.ToString('yyyy-MM-dd'))"

# --- Listener ------------------------------------------------------------------------------------------------------
$ExistingListener = Get-WSManInstance -ResourceURI $ListenerUri -SelectorSet $ListenerSelector -ErrorAction SilentlyContinue
$ListenerAction = 'Created'
$PreviousValues = $null
if ($null -ne $ExistingListener) {
    $PreviousValues = @{}
    foreach ($SettingName in @('Hostname', 'Port', 'CertificateThumbprint', 'Enabled', 'URLPrefix')) {
        $SettingValue = Get-ObjectPropertyText -InputObject $ExistingListener -PropertyName $SettingName
        if ($null -ne $SettingValue) {
            $PreviousValues[$SettingName] = $SettingValue
        }
    }

    $OldThumbprint = ''
    if ($PreviousValues.ContainsKey('CertificateThumbprint')) {
        $OldThumbprint = ($PreviousValues['CertificateThumbprint'] -replace '\s', '').ToUpperInvariant()
    }
    $Differences = @(
        ($OldThumbprint -ne $CertificateThumbprint)
        ($PreviousValues['Hostname'] -ne $ListenerHostName)
        ([string]$PreviousValues['Port'] -ne [string]$Port)
        ($PreviousValues['Enabled'] -ne 'true')
    ) -contains $true
    if (-not $Differences) {
        $ListenerAction = 'NoChange'
    }
    else {
        $ListenerAction = 'Replaced'
    }
}

$NewValues = @{
    Hostname              = $ListenerHostName
    Port                  = [string]$Port
    CertificateThumbprint = $CertificateThumbprint
}

if ($ListenerAction -ne 'NoChange') {
    $Verb = 'Create'
    if ($ListenerAction -eq 'Replaced') {
        $Verb = 'Replace'
    }
    if ($PSCmdlet.ShouldProcess("WinRM HTTPS listener on port $Port for $ListenerHostName (certificate $CertificateThumbprint)", $Verb)) {
        if ($null -ne $PreviousValues) {
            Remove-WSManInstance -ResourceURI $ListenerUri -SelectorSet $ListenerSelector
        }

        try {
            New-WSManInstance -ResourceURI $ListenerUri -SelectorSet $ListenerSelector -ValueSet $NewValues | Out-Null
        }
        catch {
            $CreateMessage = $_.Exception.Message
            if ($null -eq $PreviousValues) {
                throw "Creating the WinRM HTTPS listener failed: $CreateMessage"
            }

            $RestoreMessage = $null
            try {
                New-WSManInstance -ResourceURI $ListenerUri -SelectorSet $ListenerSelector -ValueSet $PreviousValues | Out-Null
            }
            catch {
                $RestoreMessage = $_.Exception.Message
            }

            if ($null -eq $RestoreMessage) {
                throw "Creating the new WinRM HTTPS listener failed; the previous listener was restored. Error: $CreateMessage"
            }
            throw "Creating the new WinRM HTTPS listener failed and restoring the previous listener also failed, so there is now no WinRM HTTPS listener. Create error: $CreateMessage Restore error: $RestoreMessage"
        }
    }
    else {
        $ListenerAction = "WhatIf:$ListenerAction"
    }
}

# --- Firewall rule -------------------------------------------------------------------------------------------------
$WantedProfiles = @($FirewallProfile | Sort-Object -Unique)
$WantedAddresses = @($RemoteAddress | Sort-Object -Unique)
$ExistingRule = Get-NetFirewallRule -Name $FirewallRuleName -ErrorAction SilentlyContinue
$FirewallAction = 'Created'
if ($null -ne $ExistingRule) {
    $PortFilter = $ExistingRule | Get-NetFirewallPortFilter
    $AddressFilter = $ExistingRule | Get-NetFirewallAddressFilter
    $CurrentProfiles = @(([string]$ExistingRule.Profile -split ',\s*') | Where-Object { $_ } | Sort-Object -Unique)
    $CurrentAddresses = @($AddressFilter.RemoteAddress | ForEach-Object { [string]$_ } | Sort-Object -Unique)
    $Differences = @(
        ([string]$ExistingRule.Enabled -ne 'True')
        ([string]$ExistingRule.Direction -ne 'Inbound')
        ([string]$ExistingRule.Action -ne 'Allow')
        ([string]$PortFilter.Protocol -ne 'TCP')
        ((@($PortFilter.LocalPort) -join ',') -ne [string]$Port)
        (($CurrentProfiles -join ',') -ne ($WantedProfiles -join ','))
        (($CurrentAddresses -join ',') -ne ($WantedAddresses -join ','))
    ) -contains $true
    if (-not $Differences) {
        $FirewallAction = 'NoChange'
    }
    else {
        $FirewallAction = 'Updated'
    }
}

$RuleSettings = @{
    Direction     = 'Inbound'
    Action        = 'Allow'
    Protocol      = 'TCP'
    LocalPort     = [string]$Port
    Profile       = $WantedProfiles
    RemoteAddress = $WantedAddresses
}
if ($FirewallAction -eq 'Created') {
    if ($PSCmdlet.ShouldProcess("Firewall rule $FirewallRuleName (TCP $Port from $($WantedAddresses -join ', '))", 'Create')) {
        New-NetFirewallRule -Name $FirewallRuleName -DisplayName "Windows Remote Management (HTTPS-In, TCP $Port)" -Enabled True @RuleSettings | Out-Null
    }
    else {
        $FirewallAction = 'WhatIf:Created'
    }
}
elseif ($FirewallAction -eq 'Updated') {
    if ($PSCmdlet.ShouldProcess("Firewall rule $FirewallRuleName (TCP $Port from $($WantedAddresses -join ', '))", 'Update')) {
        Set-NetFirewallRule -Name $FirewallRuleName -Enabled True @RuleSettings
    }
    else {
        $FirewallAction = 'WhatIf:Updated'
    }
}

# --- Insecure settings (reported, never changed) ------------------------------------------------------------------
$AllowUnencrypted = Get-WSManSettingText -SettingPath 'WSMan:\localhost\Service\AllowUnencrypted'
$BasicAuth = Get-WSManSettingText -SettingPath 'WSMan:\localhost\Service\Auth\Basic'
$CredSsp = Get-WSManSettingText -SettingPath 'WSMan:\localhost\Service\Auth\CredSSP'
$TrustedHosts = Get-WSManSettingText -SettingPath 'WSMan:\localhost\Client\TrustedHosts'

$InsecureSettings = @()
if ($AllowUnencrypted -eq 'true') {
    $InsecureSettings += 'AllowUnencrypted'
    Write-Warning -Message 'WinRM service AllowUnencrypted is ON: traffic on the HTTP listener can be sent unencrypted. This script did not change it.'
}
if ($BasicAuth -eq 'true') {
    $InsecureSettings += 'BasicAuth'
    Write-Warning -Message 'WinRM service Basic authentication is ON. This script did not change it.'
}
if ($CredSsp -eq 'true') {
    $InsecureSettings += 'CredSSP'
    Write-Warning -Message 'WinRM service CredSSP authentication is ON: credentials are delegated to this server. This script did not change it.'
}
if (-not [string]::IsNullOrEmpty($TrustedHosts)) {
    $InsecureSettings += 'TrustedHosts'
    Write-Warning -Message "WinRM client TrustedHosts is set to '$TrustedHosts'. This script did not change it."
}

[pscustomobject]@{
    HostName              = $ListenerHostName
    Port                  = $Port
    CertificateThumbprint = $CertificateThumbprint
    CertificateIssuer     = [string]$Certificate.Issuer
    CertificateNotAfter   = $Certificate.NotAfter
    ListenerAction        = $ListenerAction
    FirewallRuleName      = $FirewallRuleName
    FirewallAction        = $FirewallAction
    FirewallProfile       = $WantedProfiles
    RemoteAddress         = $WantedAddresses
    AllowUnencrypted      = $AllowUnencrypted
    BasicAuth             = $BasicAuth
    CredSSP               = $CredSsp
    TrustedHosts          = $TrustedHosts
    InsecureSettings      = $InsecureSettings
}
