#requires -Version 5.1

<#
.SYNOPSIS
Lists the certificates in LocalMachine certificate stores with their key, usage, and CA details.
.DESCRIPTION
Read-only. Returns one object per certificate in the selected LocalMachine stores,
including subject, issuer, validity dates, DaysRemaining, Expired, SANs, EKUs, key
algorithm and size, private key storage, CA flags, and key identifiers. Stores that do
not exist or cannot be opened are skipped with a warning.

SubjectAlternativeNames holds typed entries in the same form on every Windows language,
such as 'DNS:www.example.com', 'IP:10.0.0.1', 'Email:', 'URI:' and 'UPN:'; DnsNames
holds just the DNS names.

KeyStorage (CNG or CSP, judged by the provider name), KeyProvider, KeyContainer and
KeyExportable describe the private key. Reading them opens the key, so they are empty without administrator rights or when
the key is missing, and a smart card key may ask for its PIN; -SkipPrivateKeyInfo leaves
them empty.

IsSelfIssued means Subject equals Issuer. IsSelfSigned additionally requires the
Authority Key Identifier to be absent or to match the Subject Key Identifier; the
signature itself is not verified.
.PARAMETER StoreName
LocalMachine stores to read. Defaults to My, CA, Root, AuthRoot, and WebHosting.
.PARAMETER ValidateChain
Build a chain for every certificate and report ChainValid and ChainStatus. Slower;
without this switch both properties are empty.
.PARAMETER RevocationMode
Revocation checking used with -ValidateChain. Online can be slow or time out on
servers without internet access.
.PARAMETER SkipPrivateKeyInfo
Don't open private keys; KeyStorage, KeyProvider, KeyContainer and KeyExportable stay empty.
.EXAMPLE
.\Get-CertificateInventory.ps1 | Where-Object DaysRemaining -lt 30 | Format-Table StoreName, Subject, NotAfter, DaysRemaining
.EXAMPLE
.\Get-CertificateInventory.ps1 -StoreName My, WebHosting -ValidateChain | ConvertTo-Json -Depth 3
#>
[CmdletBinding()]
[OutputType([pscustomobject])]
param(
    [ValidateSet('My', 'Root', 'CA', 'AuthRoot', 'TrustedPeople', 'TrustedPublisher', 'Disallowed', 'WebHosting', 'Remote Desktop')]
    [string[]]$StoreName = @('My', 'CA', 'Root', 'AuthRoot', 'WebHosting'),

    [switch]$ValidateChain,

    [ValidateSet('NoCheck', 'Online', 'Offline')]
    [string]$RevocationMode = 'NoCheck',

    [switch]$SkipPrivateKeyInfo
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

function Write-VerboseLog {
    # Verbose text with the date and computer name, so logs from several servers can be merged.
    param([string]$Message)
    Write-Verbose "$(Get-Date) [$env:COMPUTERNAME] $Message"
}

function Close-CryptoObject {
    # Releases a certificate or chain. Dispose exists from .NET Framework 4.6; Reset before that.
    param($Target)

    if ($null -eq $Target) {
        return
    }
    if ($Target -is [System.IDisposable]) {
        $Target.Dispose()
    }
    else {
        $Target.Reset()
    }
}

function Get-CertificateChainStatus {
    param(
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
        [string]$Mode
    )
    $Chain = $null
    try {
        $Chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
        $Chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]$Mode
        $Chain.ChainPolicy.RevocationFlag = [System.Security.Cryptography.X509Certificates.X509RevocationFlag]::ExcludeRoot
        $Chain.ChainPolicy.VerificationFlags = [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::NoFlag
        $IsValid = $Chain.Build($Certificate)
        $Statuses = @($Chain.ChainStatus | ForEach-Object { $_.Status.ToString() })
        @{ Valid = [bool]$IsValid; Status = ($Statuses -join ', ') }
    }
    catch {
        @{ Valid = $false; Status = $_.Exception.Message }
    }
    finally {
        if ($Chain) {
            foreach ($Element in $Chain.ChainElements) {
                Close-CryptoObject -Target $Element.Certificate
            }
            Close-CryptoObject -Target $Chain
        }
    }
}

function Get-PublicKeySize {
    # PublicKey.Key throws for ECC keys on .NET Framework, so ask for the
    # algorithm-specific key instead.
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)

    $Getters = @(
        { [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Certificate) },
        { [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Certificate) }
    )
    if ('System.Security.Cryptography.X509Certificates.DSACertificateExtensions' -as [type]) {
        $Getters += { [System.Security.Cryptography.X509Certificates.DSACertificateExtensions]::GetDSAPublicKey($Certificate) }
    }

    foreach ($Getter in $Getters) {
        try {
            $Key = & $Getter
            if ($null -ne $Key) {
                $Size = [int]$Key.KeySize
                $Key.Dispose()
                return $Size
            }
        }
        catch {
            Write-VerboseLog "Key size lookup failed for $($Certificate.Thumbprint): $($_.Exception.Message)"
        }
    }

    try {
        return [int]$Certificate.PublicKey.Key.KeySize
    }
    catch {
        Write-VerboseLog "Key size unknown for $($Certificate.Thumbprint): $($_.Exception.Message)"
    }
    $null
}

function Get-PrivateKeyStorage {
    # Where the private key lives and whether it can be exported. Opens the key, which needs
    # administrator rights for machine keys; every field stays $null when it can't be read.
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)

    $Storage = [pscustomobject]@{ Storage = $null; Provider = $null; Container = $null; Exportable = $null }
    $Getters = @(
        { [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate) },
        { [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Certificate) }
    )
    foreach ($Getter in $Getters) {
        $Key = $null
        try {
            $Key = & $Getter
            if ($null -eq $Key) {
                continue
            }
            if ($Key -is [System.Security.Cryptography.RSACryptoServiceProvider]) {
                $Storage.Storage = 'CSP'
                $Storage.Provider = $Key.CspKeyContainerInfo.ProviderName
                $Storage.Container = $Key.CspKeyContainerInfo.UniqueKeyContainerName
                $Storage.Exportable = [bool]$Key.CspKeyContainerInfo.Exportable
            }
            elseif ($Key.PSObject.Properties['Key'] -and $Key.Key -is [System.Security.Cryptography.CngKey]) {
                # Keys of legacy CSPs are also opened through CNG; tell them apart by provider name.
                $Storage.Provider = $Key.Key.Provider.Provider
                $Storage.Storage = 'CSP'
                if ($Storage.Provider -match 'Key Storage Provider$|Platform Crypto Provider$') {
                    $Storage.Storage = 'CNG'
                }
                $Storage.Container = $Key.Key.UniqueName
                $AllowExport = [System.Security.Cryptography.CngExportPolicies]::AllowExport -bor [System.Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
                $Storage.Exportable = [bool]($Key.Key.ExportPolicy -band $AllowExport)
            }
            break
        }
        catch {
            Write-VerboseLog "Private key of $($Certificate.Thumbprint) could not be read: $($_.Exception.Message)"
        }
        finally {
            if ($null -ne $Key) {
                $Key.Dispose()
            }
        }
    }
    $Storage
}

function Read-DerElement {
    # Reads the header of one DER element. The formatted text of an extension depends on the
    # Windows display language, so the SAN and AKI extensions are decoded from their bytes.
    param([byte[]]$Bytes, [int]$Offset)

    if ($Offset + 2 -gt $Bytes.Length) {
        throw 'Truncated DER data.'
    }
    $ContentOffset = $Offset + 2
    $ContentLength = [int]$Bytes[$Offset + 1]
    if ($ContentLength -band 0x80) {
        $LengthBytes = $ContentLength -band 0x7F
        if ($LengthBytes -lt 1 -or $LengthBytes -gt 4 -or $ContentOffset + $LengthBytes -gt $Bytes.Length) {
            throw 'Unsupported DER length.'
        }
        $ContentLength = 0
        for ($Index = 0; $Index -lt $LengthBytes; $Index++) {
            $ContentLength = ($ContentLength * 256) + $Bytes[$ContentOffset + $Index]
        }
        $ContentOffset += $LengthBytes
    }
    if ($ContentLength -lt 0 -or $ContentOffset + $ContentLength -gt $Bytes.Length) {
        throw 'DER element is longer than the data.'
    }
    [pscustomobject]@{
        Tag           = [int]$Bytes[$Offset]
        ContentOffset = $ContentOffset
        ContentLength = $ContentLength
        NextOffset    = $ContentOffset + $ContentLength
    }
}

function Get-DerContent {
    param([byte[]]$Bytes, $Element)

    $Content = New-Object byte[] $Element.ContentLength
    [System.Array]::Copy($Bytes, $Element.ContentOffset, $Content, 0, $Element.ContentLength)
    , $Content
}

function ConvertFrom-SubjectAlternativeName {
    # Decodes the GeneralNames of a subjectAltName extension (RFC 5280) into 'Type:value' strings.
    param([byte[]]$RawData)

    # 1.3.6.1.4.1.311.20.2.3, the user principal name otherName.
    $UpnOid = '2B-06-01-04-01-82-37-14-02-03'
    $Outer = Read-DerElement -Bytes $RawData -Offset 0
    $Offset = $Outer.ContentOffset
    while ($Offset -lt $Outer.NextOffset) {
        $Element = Read-DerElement -Bytes $RawData -Offset $Offset
        $Offset = $Element.NextOffset
        $Content = Get-DerContent -Bytes $RawData -Element $Element
        switch ($Element.Tag -band 0x1F) {
            0 {
                $OidElement = Read-DerElement -Bytes $Content -Offset 0
                $OidText = [System.BitConverter]::ToString((Get-DerContent -Bytes $Content -Element $OidElement))
                if ($OidText -eq $UpnOid -and $OidElement.NextOffset -lt $Content.Length) {
                    $Wrapper = Read-DerElement -Bytes $Content -Offset $OidElement.NextOffset
                    $Text = Read-DerElement -Bytes $Content -Offset $Wrapper.ContentOffset
                    'UPN:' + [System.Text.Encoding]::UTF8.GetString($Content, $Text.ContentOffset, $Text.ContentLength)
                }
                else {
                    'Other:' + $OidText
                }
            }
            1 { 'Email:' + [System.Text.Encoding]::ASCII.GetString($Content) }
            2 { 'DNS:' + [System.Text.Encoding]::ASCII.GetString($Content) }
            4 {
                $NameElement = Read-DerElement -Bytes $Content -Offset 0
                $NameBytes = New-Object byte[] ($NameElement.NextOffset)
                [System.Array]::Copy($Content, 0, $NameBytes, 0, $NameElement.NextOffset)
                'DirName:' + (New-Object System.Security.Cryptography.X509Certificates.X500DistinguishedName -ArgumentList (, $NameBytes)).Name
            }
            6 { 'URI:' + [System.Text.Encoding]::ASCII.GetString($Content) }
            7 {
                if ($Content.Length -eq 4 -or $Content.Length -eq 16) {
                    'IP:' + (New-Object System.Net.IPAddress -ArgumentList (, $Content)).ToString()
                }
                else {
                    'IP:' + [System.BitConverter]::ToString($Content)
                }
            }
            8 { 'RegisteredID:' + [System.BitConverter]::ToString($Content) }
            default { "Other:tag$($Element.Tag -band 0x1F)" }
        }
    }
}

function ConvertFrom-AuthorityKeyIdentifier {
    # Returns the keyIdentifier ([0]) of an authorityKeyIdentifier extension as hex, or $null.
    param([byte[]]$RawData)

    $Outer = Read-DerElement -Bytes $RawData -Offset 0
    $Offset = $Outer.ContentOffset
    while ($Offset -lt $Outer.NextOffset) {
        $Element = Read-DerElement -Bytes $RawData -Offset $Offset
        $Offset = $Element.NextOffset
        if ($Element.Tag -eq 0x80) {
            return ([System.BitConverter]::ToString((Get-DerContent -Bytes $RawData -Element $Element)) -replace '-', '')
        }
    }
    $null
}

$Now = Get-Date
foreach ($CurrentStoreName in $StoreName) {
    $Store = New-Object System.Security.Cryptography.X509Certificates.X509Store($CurrentStoreName, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
    try {
        $Store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]'ReadOnly, OpenExistingOnly')
    }
    catch {
        Write-Warning "Could not open store 'LocalMachine\$CurrentStoreName': $($_.Exception.Message)"
        continue
    }

    try {
        $StoreCount = 0
        foreach ($Cert in $Store.Certificates) {
            $StoreCount++
            try {
                $Sans = New-Object System.Collections.Generic.List[string]
                $Ekus = New-Object System.Collections.Generic.List[string]
                $HasBasicConstraints = $false
                $IsCa = $false
                $PathLength = $null
                $Ski = $null
                $Aki = $null
                $HasKeyUsage = $false
                $CanSignCerts = $false

                foreach ($Extension in $Cert.Extensions) {
                    try {
                        switch ($Extension.Oid.Value) {
                            '2.5.29.17' {
                                foreach ($SanEntry in @(ConvertFrom-SubjectAlternativeName -RawData $Extension.RawData)) {
                                    $Sans.Add($SanEntry)
                                }
                            }
                            '2.5.29.37' {
                                $EkuExtension = $Extension -as [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]
                                if ($EkuExtension) {
                                    foreach ($EkuOid in $EkuExtension.EnhancedKeyUsages) {
                                        if ($EkuOid.FriendlyName) {
                                            $Ekus.Add($EkuOid.FriendlyName)
                                        }
                                        else {
                                            $Ekus.Add($EkuOid.Value)
                                        }
                                    }
                                }
                            }
                            '2.5.29.19' {
                                $BcExtension = $Extension -as [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]
                                if ($BcExtension) {
                                    $HasBasicConstraints = $true
                                    $IsCa = [bool]$BcExtension.CertificateAuthority
                                    if ($BcExtension.HasPathLengthConstraint) {
                                        $PathLength = [int]$BcExtension.PathLengthConstraint
                                    }
                                }
                            }
                            '2.5.29.14' {
                                $SkiExtension = $Extension -as [System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]
                                if ($SkiExtension) {
                                    $Ski = ($SkiExtension.SubjectKeyIdentifier -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
                                }
                            }
                            '2.5.29.15' {
                                $KuExtension = $Extension -as [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]
                                if ($KuExtension) {
                                    $HasKeyUsage = $true
                                    $CanSignCerts = [bool]($KuExtension.KeyUsages -band [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign)
                                }
                            }
                            '2.5.29.35' {
                                $Aki = ConvertFrom-AuthorityKeyIdentifier -RawData $Extension.RawData
                            }
                        }
                    }
                    catch {
                        Write-VerboseLog "Extension $($Extension.Oid.Value) unreadable on $($Cert.Thumbprint): $($_.Exception.Message)"
                    }
                }

                $IsSelfIssued = ($Cert.Subject -eq $Cert.Issuer)
                $ChainValid = $null
                $ChainStatus = $null
                if ($ValidateChain) {
                    $ChainResult = Get-CertificateChainStatus -Certificate $Cert -Mode $RevocationMode
                    $ChainValid = $ChainResult.Valid
                    $ChainStatus = $ChainResult.Status
                }
                $KeyStorage = [pscustomobject]@{ Storage = $null; Provider = $null; Container = $null; Exportable = $null }
                if ($Cert.HasPrivateKey -and -not $SkipPrivateKeyInfo) {
                    $KeyStorage = Get-PrivateKeyStorage -Certificate $Cert
                }

                [pscustomobject]@{
                    Date                    = "$(Get-Date)"
                    ComputerName            = $env:COMPUTERNAME
                    StoreLocation           = 'LocalMachine'
                    StoreName               = $CurrentStoreName
                    Thumbprint              = $Cert.Thumbprint
                    Subject                 = $Cert.Subject
                    Issuer                  = $Cert.Issuer
                    FriendlyName            = $Cert.FriendlyName
                    SerialNumber            = $Cert.SerialNumber
                    NotBefore               = $Cert.NotBefore
                    NotAfter                = $Cert.NotAfter
                    ValidityDays            = [int][math]::Round(($Cert.NotAfter - $Cert.NotBefore).TotalDays)
                    DaysRemaining           = [int][math]::Floor(($Cert.NotAfter - $Now).TotalDays)
                    Expired                 = ($Now -gt $Cert.NotAfter)
                    NotYetValid             = ($Now -lt $Cert.NotBefore)
                    HasPrivateKey           = [bool]$Cert.HasPrivateKey
                    KeyStorage              = $KeyStorage.Storage
                    KeyProvider             = $KeyStorage.Provider
                    KeyContainer            = $KeyStorage.Container
                    KeyExportable           = $KeyStorage.Exportable
                    SignatureAlgorithm      = $Cert.SignatureAlgorithm.FriendlyName
                    KeyAlgorithm            = $Cert.PublicKey.Oid.FriendlyName
                    KeySize                 = Get-PublicKeySize -Certificate $Cert
                    IsSelfIssued            = $IsSelfIssued
                    IsSelfSigned            = $IsSelfIssued -and ((-not $Aki) -or ($Aki -eq $Ski))
                    HasBasicConstraints     = $HasBasicConstraints
                    IsCertificateAuthority  = $IsCa
                    PathLength              = $PathLength
                    HasKeyUsage             = $HasKeyUsage
                    CanSignCertificates     = $CanSignCerts
                    SubjectKeyIdentifier    = $Ski
                    AuthorityKeyIdentifier  = $Aki
                    ChainValid              = $ChainValid
                    ChainStatus             = $ChainStatus
                    SubjectAlternativeNames = $Sans.ToArray()
                    DnsNames                = [string[]]@($Sans | Where-Object { $_ -like 'DNS:*' } | ForEach-Object { $_.Substring(4) })
                    EnhancedKeyUsages       = $Ekus.ToArray()
                }
            }
            catch {
                Write-Warning "Could not read certificate $($Cert.Thumbprint) in '$CurrentStoreName': $($_.Exception.Message)"
            }
            finally {
                Close-CryptoObject -Target $Cert
            }
        }
        Write-VerboseLog "Read $StoreCount certificate(s) from LocalMachine\$CurrentStoreName."
    }
    finally {
        $Store.Close()
    }
}
