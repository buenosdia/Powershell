#requires -Version 5.1

<#
.SYNOPSIS
Lists the certificates in LocalMachine certificate stores with their key, usage, and CA details.
.DESCRIPTION
Read-only. Returns one object per certificate in the selected LocalMachine stores,
including subject, issuer, validity dates, SANs, EKUs, key algorithm and size, CA
flags, and key identifiers. Stores that do not exist or cannot be opened are
skipped with a warning.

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
.EXAMPLE
.\Get-CertificateInventory.ps1 | Where-Object NotAfter -lt (Get-Date).AddDays(30) | Format-Table StoreName, Subject, NotAfter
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
    [string]$RevocationMode = 'NoCheck'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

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
            $Chain.Reset()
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
            Write-Verbose "Key size lookup failed for $($Certificate.Thumbprint): $($_.Exception.Message)"
        }
    }

    try {
        return [int]$Certificate.PublicKey.Key.KeySize
    }
    catch {
        Write-Verbose "Key size unknown for $($Certificate.Thumbprint): $($_.Exception.Message)"
    }
    $null
}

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
        foreach ($Cert in $Store.Certificates) {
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
                                foreach ($Line in ($Extension.Format($true) -split "`r?`n")) {
                                    $Trimmed = $Line.Trim()
                                    if ($Trimmed) {
                                        $Sans.Add($Trimmed)
                                    }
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
                                # Windows PowerShell has no managed AKI class; read KeyID from the formatted text.
                                if ($Extension.Format($false) -match '(?i)KeyID=([0-9a-f\s]+)') {
                                    $Aki = ($Matches[1] -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
                                }
                            }
                        }
                    }
                    catch {
                        Write-Verbose "Extension $($Extension.Oid.Value) unreadable on $($Cert.Thumbprint): $($_.Exception.Message)"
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

                [pscustomobject]@{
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
                    HasPrivateKey           = [bool]$Cert.HasPrivateKey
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
                    EnhancedKeyUsages       = $Ekus.ToArray()
                }
            }
            catch {
                Write-Warning "Could not read certificate $($Cert.Thumbprint) in '$CurrentStoreName': $($_.Exception.Message)"
            }
        }
    }
    finally {
        $Store.Close()
    }
}
