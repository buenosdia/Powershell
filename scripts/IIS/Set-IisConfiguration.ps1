#requires -Version 5.1

<#
.SYNOPSIS
Changes IIS on the local machine: site and app pool state, bindings, certificates, properties, iisreset.
.DESCRIPTION
Applies one action given by parameters, or a batch of action objects given to -InputObject.
Returns one result per action: Action, Target, PreviousValue, NewValue, Changed, Success, Message.
Actions that are already in the requested state report Changed = False.

How a batch runs:
- Every action is checked first. If any check fails (missing site, bad thumbprint, certificate
  not found or without a private key, ...), nothing is changed.
- Configuration changes (bindings, certificates, properties) are saved together in one commit.
  If the commit fails, none of them is saved and the state actions are not run.
- Then site/app pool state actions and IisReset run in the order given.

Uses Microsoft.Web.Administration (the WebAdministration module is not needed). Run as administrator.
Every change asks for confirmation; use -Confirm:$false in automation and -WhatIf to preview.

Action objects for -InputObject are hashtables or objects with a Type property plus the fields of
that action, named like the parameters:
  @{ Type = 'SiteState';             SiteName = 'Default Web Site'; State = 'Start' | 'Stop' | 'Restart' }
  @{ Type = 'AppPoolState';          AppPoolName = 'DefaultAppPool'; State = 'Start' | 'Stop' | 'Recycle' }
  @{ Type = 'AddBinding';            SiteName = '...'; Protocol = 'https'; IpAddress = '*'; Port = 443;
                                     HostName = 'www.example.com'; Thumbprint = '...'; CertificateStoreName = 'My'; SslFlags = 1 }
  @{ Type = 'RemoveBinding';         SiteName = '...'; BindingInformation = '*:443:www.example.com'; Protocol = 'https' }
  @{ Type = 'SetBindingCertificate'; SiteName = '...'; BindingInformation = '*:443:'; Thumbprint = '...'; CertificateStoreName = 'My' }
  @{ Type = 'SetSiteProperty';       SiteName = '...'; Property = 'ServerAutoStart'; Value = $true }
  @{ Type = 'SetAppPoolProperty';    AppPoolName = '...'; Property = 'ProcessModel.IdleTimeout'; Value = '00:30:00' }
  @{ Type = 'IisReset' }
Name (site or app pool, by Type), Site and StoreName are accepted as aliases.
.PARAMETER InputObject
Action objects (see the description). Accepts pipeline input.
.PARAMETER BindingInformation
Binding as "ip:port:hostname", for example "*:443:www.example.com".
.PARAMETER Thumbprint
Certificate thumbprint. The certificate must be in LocalMachine\<CertificateStoreName> and have a private key.
.PARAMETER SslFlags
IIS sslFlags value: 1 = SNI (requires a host name), 2 = central certificate store.
.PARAMETER Property
Property name on the site or app pool object; use dots for nested properties, for example
ProcessModel.IdleTimeout or Recycling.PeriodicRestart.Time. The value is converted to the property's type.
.EXAMPLE
.\Set-IisConfiguration.ps1 -SiteName 'Default Web Site' -SiteState Stop -WhatIf
.EXAMPLE
.\Set-IisConfiguration.ps1 -SiteName 'Default Web Site' -AddBinding -Protocol https -Port 443 -HostName www.example.com -Thumbprint 0123456789ABCDEF0123456789ABCDEF01234567 -SslFlags 1 -WhatIf
.EXAMPLE
.\Set-IisConfiguration.ps1 -AppPoolName DefaultAppPool -Property ManagedRuntimeVersion -Value '' -WhatIf
.EXAMPLE
$Actions = @(
    @{ Type = 'SetBindingCertificate'; SiteName = 'Default Web Site'; BindingInformation = '*:443:'; Thumbprint = '0123456789ABCDEF0123456789ABCDEF01234567' }
    @{ Type = 'AppPoolState'; AppPoolName = 'DefaultAppPool'; State = 'Recycle' }
)
$Actions | .\Set-IisConfiguration.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'InputObject')]
[OutputType([pscustomobject])]
param(
    [Parameter(Mandatory, ValueFromPipeline, ParameterSetName = 'InputObject')]
    [object[]]$InputObject,

    [Parameter(Mandatory, ParameterSetName = 'SiteState')]
    [Parameter(Mandatory, ParameterSetName = 'AddBinding')]
    [Parameter(Mandatory, ParameterSetName = 'RemoveBinding')]
    [Parameter(Mandatory, ParameterSetName = 'SetBindingCertificate')]
    [Parameter(Mandatory, ParameterSetName = 'SetSiteProperty')]
    [ValidateNotNullOrEmpty()]
    [string]$SiteName,

    [Parameter(Mandatory, ParameterSetName = 'SiteState')]
    [ValidateSet('Start', 'Stop', 'Restart')]
    [string]$SiteState,

    [Parameter(Mandatory, ParameterSetName = 'AppPoolState')]
    [Parameter(Mandatory, ParameterSetName = 'SetAppPoolProperty')]
    [ValidateNotNullOrEmpty()]
    [string]$AppPoolName,

    [Parameter(Mandatory, ParameterSetName = 'AppPoolState')]
    [ValidateSet('Start', 'Stop', 'Recycle')]
    [string]$AppPoolState,

    [Parameter(Mandatory, ParameterSetName = 'AddBinding')]
    [switch]$AddBinding,

    [Parameter(Mandatory, ParameterSetName = 'RemoveBinding')]
    [switch]$RemoveBinding,

    [Parameter(ParameterSetName = 'AddBinding')]
    [Parameter(ParameterSetName = 'RemoveBinding')]
    [ValidatePattern('^[A-Za-z][A-Za-z0-9.+-]*$')]
    [string]$Protocol,

    [Parameter(ParameterSetName = 'AddBinding')]
    [ValidateNotNullOrEmpty()]
    [string]$IpAddress = '*',

    [Parameter(Mandatory, ParameterSetName = 'AddBinding')]
    [ValidateRange(1, 65535)]
    [int]$Port,

    [Parameter(ParameterSetName = 'AddBinding')]
    [ValidatePattern('^[A-Za-z0-9.*-]*$')]
    [string]$HostName = '',

    [Parameter(Mandatory, ParameterSetName = 'RemoveBinding')]
    [Parameter(Mandatory, ParameterSetName = 'SetBindingCertificate')]
    [ValidateNotNullOrEmpty()]
    [string]$BindingInformation,

    [Parameter(ParameterSetName = 'AddBinding')]
    [Parameter(Mandatory, ParameterSetName = 'SetBindingCertificate')]
    [ValidateNotNullOrEmpty()]
    [string]$Thumbprint,

    [Parameter(ParameterSetName = 'AddBinding')]
    [Parameter(ParameterSetName = 'SetBindingCertificate')]
    [ValidateNotNullOrEmpty()]
    [string]$CertificateStoreName = 'My',

    [Parameter(ParameterSetName = 'AddBinding')]
    [Parameter(ParameterSetName = 'SetBindingCertificate')]
    [ValidateRange(0, 15)]
    [int]$SslFlags,

    [Parameter(Mandatory, ParameterSetName = 'SetSiteProperty')]
    [Parameter(Mandatory, ParameterSetName = 'SetAppPoolProperty')]
    [ValidateNotNullOrEmpty()]
    [string]$Property,

    [Parameter(Mandatory, ParameterSetName = 'SetSiteProperty')]
    [Parameter(Mandatory, ParameterSetName = 'SetAppPoolProperty')]
    [AllowNull()]
    [AllowEmptyString()]
    [object]$Value,

    [Parameter(Mandatory, ParameterSetName = 'IisReset')]
    [switch]$IisReset
)

begin {
    Set-StrictMode -Version 2.0

    $ActionTypes = @('SiteState', 'AppPoolState', 'AddBinding', 'RemoveBinding', 'SetBindingCertificate', 'SetSiteProperty', 'SetAppPoolProperty', 'IisReset')
    $RuntimeTypes = @('SiteState', 'AppPoolState', 'IisReset')
    $RawActions = New-Object System.Collections.Generic.List[object]

    function Get-ActionField {
        # Returns @{ Found; Value } for the first key present on a hashtable or object.
        param($Raw, [string[]]$Keys)
        foreach ($Key in $Keys) {
            if ($Raw -is [System.Collections.IDictionary]) {
                if ($Raw.Contains($Key)) { return @{ Found = $true; Value = $Raw[$Key] } }
            }
            elseif ($null -ne $Raw.PSObject.Properties[$Key]) {
                return @{ Found = $true; Value = $Raw.PSObject.Properties[$Key].Value }
            }
        }
        return @{ Found = $false; Value = $null }
    }

    function Get-ActionText {
        param($Raw, [string[]]$Keys, $Default = $null)
        $Field = Get-ActionField -Raw $Raw -Keys $Keys
        if ($Field.Found -and $null -ne $Field.Value -and [string]$Field.Value -ne '') { return [string]$Field.Value }
        return $Default
    }

    function ConvertTo-NormalizedThumbprint {
        param([string]$Text)
        $Clean = ($Text -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
        if ($Clean.Length -ne 40) { throw "Thumbprint '$Text' is not 40 hexadecimal characters." }
        return $Clean
    }

    function ConvertTo-ThumbprintByteArray {
        param([string]$Hex)
        $Bytes = New-Object byte[] 20
        for ($Offset = 0; $Offset -lt 20; $Offset++) {
            $Bytes[$Offset] = [Convert]::ToByte($Hex.Substring($Offset * 2, 2), 16)
        }
        return , $Bytes
    }

    function ConvertTo-HexText {
        param($Bytes)
        if ($null -eq $Bytes -or @($Bytes).Count -eq 0) { return $null }
        return (@($Bytes) | ForEach-Object { ([byte]$_).ToString('X2') }) -join ''
    }

    function ConvertTo-ActionSpec {
        # Normalizes a hashtable/object action into a spec hashtable; throws when it is malformed.
        param($Raw)
        if ($null -eq $Raw) { throw 'Action is null.' }
        $TypeName = Get-ActionText -Raw $Raw -Keys 'Type'
        if (-not $TypeName) { throw 'Action has no Type.' }
        $TypeMatch = $ActionTypes | Where-Object { $_ -eq $TypeName }
        if (-not $TypeMatch) { throw "Unsupported action type '$TypeName'. Valid types: $($ActionTypes -join ', ')." }
        $TypeName = [string]$TypeMatch

        $Spec = @{ Type = $TypeName }
        if ($TypeName -in 'SiteState', 'AddBinding', 'RemoveBinding', 'SetBindingCertificate', 'SetSiteProperty') {
            $Spec.SiteName = Get-ActionText -Raw $Raw -Keys 'SiteName', 'Site', 'Name'
            if (-not $Spec.SiteName) { throw "$TypeName requires SiteName." }
        }
        if ($TypeName -in 'AppPoolState', 'SetAppPoolProperty') {
            $Spec.AppPoolName = Get-ActionText -Raw $Raw -Keys 'AppPoolName', 'Name'
            if (-not $Spec.AppPoolName) { throw "$TypeName requires AppPoolName." }
        }

        switch ($TypeName) {
            'SiteState' {
                $Spec.State = Get-ActionText -Raw $Raw -Keys 'State', 'SiteState'
                if ($Spec.State -notin 'Start', 'Stop', 'Restart') { throw "SiteState requires State Start, Stop or Restart (got '$($Spec.State)')." }
            }
            'AppPoolState' {
                $Spec.State = Get-ActionText -Raw $Raw -Keys 'State', 'AppPoolState'
                if ($Spec.State -notin 'Start', 'Stop', 'Recycle') { throw "AppPoolState requires State Start, Stop or Recycle (got '$($Spec.State)')." }
            }
            'AddBinding' {
                $Spec.Protocol = (Get-ActionText -Raw $Raw -Keys 'Protocol' -Default 'http').ToLowerInvariant()
                if ($Spec.Protocol -notin 'http', 'https') { throw "AddBinding supports Protocol http or https (got '$($Spec.Protocol)')." }
                $Spec.IpAddress = Get-ActionText -Raw $Raw -Keys 'IpAddress' -Default '*'
                $PortText = Get-ActionText -Raw $Raw -Keys 'Port'
                $PortNumber = 0
                if (-not [int]::TryParse([string]$PortText, [ref]$PortNumber) -or $PortNumber -lt 1 -or $PortNumber -gt 65535) {
                    throw "AddBinding requires Port 1-65535 (got '$PortText')."
                }
                $Spec.Port = $PortNumber
                $Spec.HostName = Get-ActionText -Raw $Raw -Keys 'HostName' -Default ''
                if ($Spec.HostName -notmatch '^[A-Za-z0-9.*-]*$') { throw "HostName '$($Spec.HostName)' is not valid." }
                $Spec.BindingInformation = '{0}:{1}:{2}' -f $Spec.IpAddress, $Spec.Port, $Spec.HostName
            }
            { $_ -in 'RemoveBinding', 'SetBindingCertificate' } {
                $Spec.BindingInformation = Get-ActionText -Raw $Raw -Keys 'BindingInformation'
                if (-not $Spec.BindingInformation) { throw "$TypeName requires BindingInformation ('ip:port:hostname')." }
                $Spec.Protocol = Get-ActionText -Raw $Raw -Keys 'Protocol'
            }
            { $_ -in 'SetSiteProperty', 'SetAppPoolProperty' } {
                $Spec.Property = Get-ActionText -Raw $Raw -Keys 'Property'
                if (-not $Spec.Property) { throw "$TypeName requires Property." }
                $Field = Get-ActionField -Raw $Raw -Keys 'Value'
                if (-not $Field.Found) { throw "$TypeName requires Value." }
                $Spec.Value = $Field.Value
            }
        }

        if ($TypeName -in 'AddBinding', 'SetBindingCertificate') {
            $ThumbText = Get-ActionText -Raw $Raw -Keys 'Thumbprint'
            $Spec.Thumbprint = $null
            if ($ThumbText) { $Spec.Thumbprint = ConvertTo-NormalizedThumbprint -Text $ThumbText }
            if ($TypeName -eq 'SetBindingCertificate' -and -not $Spec.Thumbprint) { throw 'SetBindingCertificate requires Thumbprint.' }
            if ($TypeName -eq 'AddBinding' -and $Spec.Protocol -eq 'https' -and -not $Spec.Thumbprint) { throw 'An https binding requires Thumbprint.' }
            $Spec.CertificateStoreName = Get-ActionText -Raw $Raw -Keys 'CertificateStoreName', 'StoreName' -Default 'My'
            $Spec.SslFlags = $null
            $FlagsText = Get-ActionText -Raw $Raw -Keys 'SslFlags'
            if ($null -ne $FlagsText) {
                $FlagsNumber = 0
                if (-not [int]::TryParse($FlagsText, [ref]$FlagsNumber) -or $FlagsNumber -lt 0 -or $FlagsNumber -gt 15) {
                    throw "SslFlags must be 0-15 (got '$FlagsText')."
                }
                $Spec.SslFlags = $FlagsNumber
            }
        }
        return $Spec
    }

    function Assert-BindingCertificate {
        # Throws unless the certificate exists in LocalMachine\<store> and has a private key.
        param([string]$Hex, [string]$Store)
        $X509Store = New-Object System.Security.Cryptography.X509Certificates.X509Store -ArgumentList $Store, 'LocalMachine'
        try {
            try {
                $X509Store.Open('ReadOnly, OpenExistingOnly')
            }
            catch {
                throw "Certificate store LocalMachine\$Store could not be opened: $($_.Exception.Message)"
            }
            $Found = $X509Store.Certificates.Find('FindByThumbprint', $Hex, $false)
            if ($Found.Count -eq 0) { throw "Certificate $Hex was not found in LocalMachine\$Store." }
            if (-not $Found[0].HasPrivateKey) { throw "Certificate $Hex in LocalMachine\$Store has no private key." }
            if ($Found[0].NotAfter -lt (Get-Date)) { Write-Warning "Certificate $Hex expired on $($Found[0].NotAfter)." }
        }
        finally {
            $X509Store.Close()
        }
    }

    function Get-ErrorText {
        # .NET method failures arrive wrapped in MethodInvocationException; report the real cause.
        param($ErrorRecord)
        $Exception = $ErrorRecord.Exception
        if ($Exception -is [System.Management.Automation.MethodInvocationException] -and $null -ne $Exception.InnerException) {
            return $Exception.InnerException.Message
        }
        return $Exception.Message
    }

    function Get-StateText {
        param($Item)
        try {
            return $Item.State.ToString()
        }
        catch {
            return 'Unknown'
        }
    }

    function Wait-ItemState {
        param($Item, [string]$Desired, [int]$TimeoutSeconds = 30)
        $Deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        while ((Get-StateText -Item $Item) -ne $Desired -and (Get-Date) -lt $Deadline) {
            Start-Sleep -Milliseconds 250
        }
        return (Get-StateText -Item $Item)
    }

    function Find-SiteBinding {
        param($Site, [string]$Info, [string]$ProtocolName)
        foreach ($Binding in $Site.Bindings) {
            if ($Binding.BindingInformation -eq $Info -and (-not $ProtocolName -or $Binding.Protocol -eq $ProtocolName)) {
                return $Binding
            }
        }
        return $null
    }

    function Format-CertificateBinding {
        param([string]$Hex, [string]$Store, $Flags)
        if (-not $Hex) { return '<none>' }
        return '{0} (store {1}, sslFlags {2})' -f $Hex, $Store, $Flags
    }

    function Resolve-PropertyTarget {
        # Walks "A.B.C" from Root; returns @{ Owner; Leaf } and throws when a step does not exist.
        param($Root, [string]$Path)
        $Owner = $Root
        $Parts = $Path.Split('.')
        for ($Step = 0; $Step -lt $Parts.Length - 1; $Step++) {
            $Member = $Owner.PSObject.Properties[$Parts[$Step]]
            if ($null -eq $Member -or $null -eq $Member.Value) { throw "Property '$Path' was not found ('$($Parts[$Step])')." }
            $Owner = $Member.Value
        }
        $Leaf = $Parts[$Parts.Length - 1]
        $LeafMember = $Owner.PSObject.Properties[$Leaf]
        if ($null -eq $LeafMember) { throw "Property '$Path' was not found." }
        if (-not $LeafMember.IsSettable) { throw "Property '$Path' is read-only." }
        return @{ Owner = $Owner; Leaf = $Leaf; Current = $LeafMember.Value; TypeName = $LeafMember.TypeNameOfValue }
    }

    function Get-EmptyPlan {
        param([int]$Index, [string]$ActionName, [string]$Target)
        return [pscustomobject]@{
            Index    = $Index
            Action   = $ActionName
            Target   = $Target
            Spec     = $null
            Phase    = 'Config'
            Previous = $null
            New      = $null
            Status   = 'Pending'
            Changed  = $false
            Success  = $false
            Message  = $null
            Data     = @{}
        }
    }

    function Read-ActionPlan {
        # Read-only: checks one action and works out the previous and new values.
        param($Plan, $Manager)
        $Spec = $Plan.Spec
        switch ($Spec.Type) {
            'SiteState' {
                $Site = $Manager.Sites[$Spec.SiteName]
                if ($null -eq $Site) { throw "Site '$($Spec.SiteName)' not found." }
                $Plan.Phase = 'Runtime'
                $Plan.Previous = Get-StateText -Item $Site
                $Plan.New = if ($Spec.State -eq 'Stop') { 'Stopped' } else { 'Started' }
                if ($Spec.State -ne 'Restart' -and $Plan.Previous -eq $Plan.New) {
                    $Plan.Status = 'NoChange'
                    $Plan.Message = "Already $($Plan.Previous)."
                }
            }
            'AppPoolState' {
                $Pool = $Manager.ApplicationPools[$Spec.AppPoolName]
                if ($null -eq $Pool) { throw "Application pool '$($Spec.AppPoolName)' not found." }
                $Plan.Phase = 'Runtime'
                $Plan.Previous = Get-StateText -Item $Pool
                $Plan.New = if ($Spec.State -eq 'Stop') { 'Stopped' } else { 'Started' }
                if ($Spec.State -eq 'Recycle') {
                    if ($Plan.Previous -ne 'Started') {
                        $Plan.Status = 'NoChange'
                        $Plan.New = $Plan.Previous
                        $Plan.Message = "Application pool is $($Plan.Previous); nothing to recycle."
                    }
                }
                elseif ($Plan.Previous -eq $Plan.New) {
                    $Plan.Status = 'NoChange'
                    $Plan.Message = "Already $($Plan.Previous)."
                }
            }
            'IisReset' {
                $Plan.Phase = 'Runtime'
                $ExePath = Join-Path $env:windir 'system32\iisreset.exe'
                if (-not (Test-Path -LiteralPath $ExePath)) { throw "$ExePath not found." }
                $Plan.Data.ExePath = $ExePath
                $Plan.Previous = 'Running'
                $Plan.New = 'Restarted'
            }
            'AddBinding' {
                $Site = $Manager.Sites[$Spec.SiteName]
                if ($null -eq $Site) { throw "Site '$($Spec.SiteName)' not found." }
                if ($null -ne $Spec.SslFlags -and ($Spec.SslFlags -band 1) -and -not $Spec.HostName) {
                    throw 'SslFlags 1 (SNI) requires a HostName.'
                }
                $Plan.Data.Site = $Site
                $Plan.Previous = '<absent>'
                $Plan.New = '{0} {1}' -f $Spec.Protocol, $Spec.BindingInformation
                $Existing = Find-SiteBinding -Site $Site -Info $Spec.BindingInformation -ProtocolName $Spec.Protocol
                if ($null -ne $Existing) {
                    $Plan.Previous = $Plan.New
                    if ($Spec.Protocol -eq 'https') {
                        $ExistingHash = ConvertTo-HexText -Bytes $Existing.CertificateHash
                        $ExistingStore = [string]$Existing.CertificateStoreName
                        $ExistingFlags = [int]$Existing['sslFlags']
                        $Same = ($ExistingHash -eq $Spec.Thumbprint) -and ($ExistingStore -eq $Spec.CertificateStoreName) -and
                        ($null -eq $Spec.SslFlags -or $ExistingFlags -eq $Spec.SslFlags)
                        if (-not $Same) {
                            throw "Binding $($Plan.New) already exists with certificate $(Format-CertificateBinding $ExistingHash $ExistingStore $ExistingFlags); use SetBindingCertificate to change it."
                        }
                    }
                    $Plan.Status = 'NoChange'
                    $Plan.Message = 'Binding already exists.'
                    return
                }
                if ($Spec.Protocol -eq 'https') {
                    Assert-BindingCertificate -Hex $Spec.Thumbprint -Store $Spec.CertificateStoreName
                }
            }
            'RemoveBinding' {
                $Site = $Manager.Sites[$Spec.SiteName]
                if ($null -eq $Site) { throw "Site '$($Spec.SiteName)' not found." }
                $Plan.Data.Site = $Site
                $Existing = Find-SiteBinding -Site $Site -Info $Spec.BindingInformation -ProtocolName $Spec.Protocol
                $Plan.New = '<absent>'
                if ($null -eq $Existing) {
                    $Plan.Previous = '<absent>'
                    $Plan.Status = 'NoChange'
                    $Plan.Message = 'Binding not present.'
                    return
                }
                $Plan.Previous = '{0} {1}' -f $Existing.Protocol, $Existing.BindingInformation
            }
            'SetBindingCertificate' {
                $Site = $Manager.Sites[$Spec.SiteName]
                if ($null -eq $Site) { throw "Site '$($Spec.SiteName)' not found." }
                $Existing = Find-SiteBinding -Site $Site -Info $Spec.BindingInformation -ProtocolName 'https'
                if ($null -eq $Existing) { throw "No https binding '$($Spec.BindingInformation)' on site '$($Spec.SiteName)'." }
                $Plan.Data.Site = $Site
                $ExistingHash = ConvertTo-HexText -Bytes $Existing.CertificateHash
                $ExistingStore = [string]$Existing.CertificateStoreName
                $ExistingFlags = [int]$Existing['sslFlags']
                $NewFlags = if ($null -ne $Spec.SslFlags) { $Spec.SslFlags } else { $ExistingFlags }
                $Plan.Previous = Format-CertificateBinding $ExistingHash $ExistingStore $ExistingFlags
                $Plan.New = Format-CertificateBinding $Spec.Thumbprint $Spec.CertificateStoreName $NewFlags
                if ($ExistingHash -eq $Spec.Thumbprint -and $ExistingStore -eq $Spec.CertificateStoreName -and $ExistingFlags -eq $NewFlags) {
                    $Plan.Status = 'NoChange'
                    $Plan.Message = 'Already bound to this certificate.'
                    return
                }
                if (($NewFlags -band 1) -and -not ($Spec.BindingInformation -match ':[^:]+$')) {
                    throw 'SslFlags 1 (SNI) requires a binding with a host name.'
                }
                Assert-BindingCertificate -Hex $Spec.Thumbprint -Store $Spec.CertificateStoreName
            }
            { $_ -in 'SetSiteProperty', 'SetAppPoolProperty' } {
                if ($Spec.Type -eq 'SetSiteProperty') {
                    $Root = $Manager.Sites[$Spec.SiteName]
                    if ($null -eq $Root) { throw "Site '$($Spec.SiteName)' not found." }
                }
                else {
                    $Root = $Manager.ApplicationPools[$Spec.AppPoolName]
                    if ($null -eq $Root) { throw "Application pool '$($Spec.AppPoolName)' not found." }
                }
                $Resolved = Resolve-PropertyTarget -Root $Root -Path $Spec.Property
                $NewValue = $Spec.Value
                $TargetType = $null
                if ($null -ne $Resolved.Current) { $TargetType = $Resolved.Current.GetType() }
                elseif ($Resolved.TypeName) { $TargetType = $Resolved.TypeName -as [type] }
                if ($null -ne $TargetType -and $null -ne $NewValue) {
                    try {
                        $NewValue = [System.Management.Automation.LanguagePrimitives]::ConvertTo($NewValue, $TargetType)
                    }
                    catch {
                        throw "Value '$($Spec.Value)' cannot be converted to $($TargetType.Name) for '$($Spec.Property)': $($_.Exception.Message)"
                    }
                }
                $Plan.Data.Owner = $Resolved.Owner
                $Plan.Data.Leaf = $Resolved.Leaf
                $Plan.Data.Value = $NewValue
                $Plan.Previous = [string]$Resolved.Current
                $Plan.New = [string]$NewValue
                if ([string]::Equals($Plan.Previous, $Plan.New, [System.StringComparison]::Ordinal)) {
                    $Plan.Status = 'NoChange'
                    $Plan.Message = 'Already set.'
                }
            }
        }
    }

    function Invoke-ConfigChange {
        # Stages one configuration change in memory; nothing is saved until CommitChanges.
        param($Plan)
        $Spec = $Plan.Spec
        switch ($Spec.Type) {
            'AddBinding' {
                $Site = $Plan.Data.Site
                if ($null -ne (Find-SiteBinding -Site $Site -Info $Spec.BindingInformation -ProtocolName $Spec.Protocol)) {
                    # An earlier action in this batch already added it.
                    $Plan.Status = 'NoChange'
                    $Plan.Message = 'Binding already exists.'
                    return
                }
                if ($Spec.Protocol -eq 'https') {
                    $Hash = ConvertTo-ThumbprintByteArray -Hex $Spec.Thumbprint
                    $FlagsType = 'Microsoft.Web.Administration.SslFlags' -as [type]
                    if ($null -ne $Spec.SslFlags -and $null -ne $FlagsType) {
                        $NewBinding = $Site.Bindings.Add($Spec.BindingInformation, $Hash, $Spec.CertificateStoreName, ($Spec.SslFlags -as $FlagsType))
                    }
                    else {
                        $NewBinding = $Site.Bindings.Add($Spec.BindingInformation, $Hash, $Spec.CertificateStoreName)
                        if ($null -ne $Spec.SslFlags) { $NewBinding['sslFlags'] = $Spec.SslFlags }
                    }
                }
                else {
                    [void]$Site.Bindings.Add($Spec.BindingInformation, $Spec.Protocol)
                }
            }
            'RemoveBinding' {
                $Existing = Find-SiteBinding -Site $Plan.Data.Site -Info $Spec.BindingInformation -ProtocolName $Spec.Protocol
                if ($null -eq $Existing) {
                    $Plan.Status = 'NoChange'
                    $Plan.Message = 'Binding not present.'
                    return
                }
                $Plan.Data.Site.Bindings.Remove($Existing)
            }
            'SetBindingCertificate' {
                $Existing = Find-SiteBinding -Site $Plan.Data.Site -Info $Spec.BindingInformation -ProtocolName 'https'
                $Existing.CertificateStoreName = $Spec.CertificateStoreName
                $Existing.CertificateHash = ConvertTo-ThumbprintByteArray -Hex $Spec.Thumbprint
                if ($null -ne $Spec.SslFlags) { $Existing['sslFlags'] = $Spec.SslFlags }
            }
            { $_ -in 'SetSiteProperty', 'SetAppPoolProperty' } {
                $Plan.Data.Owner.($Plan.Data.Leaf) = $Plan.Data.Value
                $Plan.New = [string]$Plan.Data.Owner.($Plan.Data.Leaf)
            }
        }
        $Plan.Status = 'Staged'
    }

    function Invoke-RuntimeChange {
        # Runs one state action or iisreset; these take effect immediately.
        param($Plan, $Manager)
        $Spec = $Plan.Spec
        switch ($Spec.Type) {
            'SiteState' {
                $Item = $Manager.Sites[$Spec.SiteName]
                if ($null -eq $Item) { throw "Site '$($Spec.SiteName)' not found." }
                if ($Spec.State -in 'Stop', 'Restart' -and (Get-StateText -Item $Item) -ne 'Stopped') {
                    [void]$Item.Stop()
                    [void](Wait-ItemState -Item $Item -Desired 'Stopped')
                }
                if ($Spec.State -in 'Start', 'Restart' -and (Get-StateText -Item $Item) -ne 'Started') {
                    [void]$Item.Start()
                }
                $Now = Wait-ItemState -Item $Item -Desired $Plan.New
                if ($Now -ne $Plan.New) { throw "Site '$($Spec.SiteName)' is $Now after $($Spec.State); expected $($Plan.New)." }
                $Plan.New = $Now
            }
            'AppPoolState' {
                $Item = $Manager.ApplicationPools[$Spec.AppPoolName]
                if ($null -eq $Item) { throw "Application pool '$($Spec.AppPoolName)' not found." }
                switch ($Spec.State) {
                    'Start' { [void]$Item.Start() }
                    'Stop' { [void]$Item.Stop() }
                    'Recycle' { [void]$Item.Recycle() }
                }
                $Now = Wait-ItemState -Item $Item -Desired $Plan.New
                if ($Now -ne $Plan.New) { throw "Application pool '$($Spec.AppPoolName)' is $Now after $($Spec.State); expected $($Plan.New)." }
                $Plan.New = $Now
                if ($Spec.State -eq 'Recycle') { $Plan.Message = 'Recycled.' }
            }
            'IisReset' {
                $Output = (& $Plan.Data.ExePath /restart 2>&1 | Out-String).Trim()
                $ExitCode = $LASTEXITCODE
                if ($ExitCode -ne 0) { throw "iisreset failed with exit code $ExitCode. $Output" }
                $Plan.Message = $Output
            }
        }
        $Plan.Status = 'Done'
    }
}

process {
    if ($PSCmdlet.ParameterSetName -eq 'InputObject') {
        foreach ($Item in $InputObject) { $RawActions.Add($Item) }
        return
    }

    $Raw = @{ Type = $PSCmdlet.ParameterSetName }
    foreach ($Name in $PSBoundParameters.Keys) {
        if ($Name -notin 'AddBinding', 'RemoveBinding', 'IisReset', 'WhatIf', 'Confirm', 'Verbose', 'Debug') {
            $Raw[$Name] = $PSBoundParameters[$Name]
        }
    }
    if ($PSCmdlet.ParameterSetName -eq 'SiteState') { $Raw.State = $SiteState }
    if ($PSCmdlet.ParameterSetName -eq 'AppPoolState') { $Raw.State = $AppPoolState }
    if ($PSCmdlet.ParameterSetName -eq 'AddBinding') {
        if (-not $PSBoundParameters.ContainsKey('Protocol')) { $Raw.Protocol = 'http' }
        $Raw.IpAddress = $IpAddress
        $Raw.HostName = $HostName
    }
    if ($PSCmdlet.ParameterSetName -in 'AddBinding', 'SetBindingCertificate') { $Raw.CertificateStoreName = $CertificateStoreName }
    $RawActions.Add($Raw)
}

end {
    if ($RawActions.Count -eq 0) { return }

    # ------------------------------------------------------------- normalize
    $Plans = New-Object System.Collections.Generic.List[object]
    for ($Position = 0; $Position -lt $RawActions.Count; $Position++) {
        $RawAction = $RawActions[$Position]
        $TypeText = 'Unknown'
        try {
            $TypeText = [string](Get-ActionField -Raw $RawAction -Keys 'Type').Value
        }
        catch {
            Write-Verbose "Action $Position has no readable Type."
        }
        $Plan = Get-EmptyPlan -Index $Position -ActionName $TypeText -Target "Action #$($Position + 1)"
        try {
            $Plan.Spec = ConvertTo-ActionSpec -Raw $RawAction
            $Plan.Action = $Plan.Spec.Type
            $Plan.Target = switch ($Plan.Spec.Type) {
                'SiteState' { "Site:$($Plan.Spec.SiteName)" }
                'AppPoolState' { "AppPool:$($Plan.Spec.AppPoolName)" }
                'SetSiteProperty' { "Site:$($Plan.Spec.SiteName).$($Plan.Spec.Property)" }
                'SetAppPoolProperty' { "AppPool:$($Plan.Spec.AppPoolName).$($Plan.Spec.Property)" }
                'IisReset' { 'IIS' }
                default { "Site:$($Plan.Spec.SiteName) $($Plan.Spec.BindingInformation)" }
            }
            if ($Plan.Spec.Type -in $RuntimeTypes) { $Plan.Phase = 'Runtime' }
        }
        catch {
            $Plan.Status = 'Invalid'
            $Plan.Message = $_.Exception.Message
        }
        $Plans.Add($Plan)
    }

    # ------------------------------------------------------- open IIS config
    $Manager = $null
    $Failure = $null
    try {
        if (-not ('Microsoft.Web.Administration.ServerManager' -as [type])) {
            $MwaPath = Join-Path $env:windir 'system32\inetsrv\Microsoft.Web.Administration.dll'
            if (-not (Test-Path -LiteralPath $MwaPath)) { throw "IIS is not installed on this computer ($MwaPath not found)." }
            Add-Type -Path $MwaPath -ErrorAction Stop
        }
        $Manager = New-Object Microsoft.Web.Administration.ServerManager
        try {
            [void]$Manager.Sites.Count
        }
        catch {
            throw "Could not read the IIS configuration (run as administrator): $($_.Exception.Message)"
        }

        # ----------------------------------------------------- validate all
        foreach ($Plan in $Plans) {
            if ($Plan.Status -ne 'Pending') { continue }
            try {
                Read-ActionPlan -Plan $Plan -Manager $Manager
            }
            catch {
                $Plan.Status = 'Invalid'
                $Plan.Message = $_.Exception.Message
            }
        }

        $InvalidCount = @($Plans | Where-Object { $_.Status -eq 'Invalid' }).Count
        if ($InvalidCount -gt 0) {
            foreach ($Plan in $Plans) {
                if ($Plan.Status -ne 'Invalid') {
                    $Plan.Status = 'Skipped'
                    $Plan.Message = 'Not applied: another action in the batch failed validation.'
                }
            }
            $Failure = "$InvalidCount of $($Plans.Count) action(s) failed validation; nothing was changed."
        }

        # ---------------------------------------- stage configuration changes
        if (-not $Failure) {
            foreach ($Plan in $Plans) {
                if ($Plan.Phase -ne 'Config' -or $Plan.Status -ne 'Pending') { continue }
                if (-not $PSCmdlet.ShouldProcess($Plan.Target, "$($Plan.Action): '$($Plan.Previous)' -> '$($Plan.New)'")) {
                    $Plan.Status = 'Declined'
                    continue
                }
                try {
                    Invoke-ConfigChange -Plan $Plan
                }
                catch {
                    $Plan.Status = 'Failed'
                    $Plan.Message = "Could not stage the change: $(Get-ErrorText -ErrorRecord $_)"
                    $Failure = 'A configuration change could not be staged; nothing was committed and no state actions were run.'
                    break
                }
            }

            $Staged = @($Plans | Where-Object { $_.Status -eq 'Staged' })
            if ($Failure) {
                foreach ($Plan in $Staged) {
                    $Plan.Status = 'Skipped'
                    $Plan.Message = 'Not applied: another configuration change failed; nothing was committed.'
                }
            }
            elseif ($Staged.Count -gt 0) {
                try {
                    $Manager.CommitChanges()
                    foreach ($Plan in $Staged) {
                        $Plan.Status = 'Done'
                    }
                }
                catch {
                    $CommitError = Get-ErrorText -ErrorRecord $_
                    foreach ($Plan in $Staged) {
                        $Plan.Status = 'Failed'
                        $Plan.Message = "Commit failed; no configuration changes were saved: $CommitError"
                    }
                    $Failure = "Committing $($Staged.Count) configuration change(s) failed; none were saved and no state actions were run: $CommitError"
                }
            }

            if ($Failure) {
                foreach ($Plan in $Plans) {
                    if ($Plan.Phase -eq 'Runtime' -and $Plan.Status -eq 'Pending') {
                        $Plan.Status = 'Skipped'
                        $Plan.Message = 'Not run because the configuration changes failed.'
                    }
                }
            }
        }

        # ---------------------------------- state actions and iisreset, in order
        if (-not $Failure -and @($Plans | Where-Object { $_.Phase -eq 'Runtime' -and $_.Status -eq 'Pending' }).Count -gt 0) {
            # Fresh view of the committed configuration.
            $Manager.Dispose()
            $Manager = New-Object Microsoft.Web.Administration.ServerManager
            foreach ($Plan in $Plans) {
                if ($Plan.Phase -ne 'Runtime' -or $Plan.Status -ne 'Pending') { continue }
                if (-not $PSCmdlet.ShouldProcess($Plan.Target, "$($Plan.Action) $($Plan.Spec['State'])".Trim())) {
                    $Plan.Status = 'Declined'
                    continue
                }
                try {
                    Invoke-RuntimeChange -Plan $Plan -Manager $Manager
                }
                catch {
                    $Plan.Status = 'Failed'
                    $Plan.Message = Get-ErrorText -ErrorRecord $_
                }
            }
        }
    }
    catch {
        $Failure = $_.Exception.Message
        foreach ($Plan in $Plans) {
            if ($Plan.Status -in 'Pending', 'Staged') {
                $Plan.Status = 'Failed'
                $Plan.Message = "Not applied: $Failure"
            }
        }
    }
    finally {
        if ($null -ne $Manager) { $Manager.Dispose() }
    }

    # ---------------------------------------------------------------- results
    foreach ($Plan in $Plans) {
        $Changed = $false
        $Success = $false
        $Message = $Plan.Message
        switch ($Plan.Status) {
            'Done' {
                $Changed = $true
                $Success = $true
            }
            'NoChange' {
                $Success = $true
            }
            'Declined' {
                if ($WhatIfPreference) {
                    $Success = $true
                    $Message = 'WhatIf: would change.'
                }
                else {
                    $Message = 'Skipped: not confirmed.'
                }
            }
        }
        [pscustomobject]@{
            PSTypeName    = 'IisConfiguration.ChangeResult'
            Action        = $Plan.Action
            Target        = $Plan.Target
            PreviousValue = $Plan.Previous
            NewValue      = $Plan.New
            Changed       = $Changed
            Success       = $Success
            Message       = $Message
        }
    }

    if ($Failure) {
        Write-Error -Message $Failure -Category InvalidOperation
    }
    else {
        $FailedCount = @($Plans | Where-Object { $_.Status -eq 'Failed' }).Count
        if ($FailedCount -gt 0) {
            Write-Error -Message "$FailedCount action(s) failed; see the results for details." -Category InvalidOperation
        }
    }
}
