#requires -Version 5.1

<#
.SYNOPSIS
Imports, removes, or moves a certificate in a LocalMachine certificate store.
.DESCRIPTION
Performs one action per run against the LocalMachine certificate stores:
  -Import  adds a .pfx/.p12 (with private key) or .cer/.crt file to a store.
  -Remove  deletes a certificate from a store by thumbprint.
  -Move    copies a certificate to another store, verifies it arrived, then
           removes it from the original store.
Returns one object: Action, Thumbprint, Subject, Store, Changed, Message.
Re-running with the same input returns Changed = False.

Gotchas:
  - Run as administrator.
  - Imported private keys are NOT exportable unless -Exportable is given.
  - Store names are validated and the store must already exist; a missing store
    is an error rather than being created.
  - -Remove and -Move do not delete the private key file of a certificate; the
    key stays on disk and stays linked to the certificate when moved.
  - -WhatIf only reads the file and the stores; no key or store is written.
.PARAMETER Path
Certificate file to import: .pfx/.p12 (PKCS#12) or .cer/.crt (DER or Base64).
.PARAMETER Password
Password of the PFX file as a SecureString, e.g. from Read-Host -AsSecureString.
Omit for files without a password.
.PARAMETER Exportable
Mark the imported private key as exportable. By default it is not exportable.
.PARAMETER Thumbprint
SHA-1 thumbprint (40 hex characters). Spaces and stray characters copied from
the certificate dialog are ignored.
.EXAMPLE
$Pfx = Read-Host -AsSecureString -Prompt 'PFX password'
.\Set-CertificateStore.ps1 -Import -Path C:\Temp\www.example.com.pfx -Password $Pfx -StoreName WebHosting -WhatIf
.EXAMPLE
.\Set-CertificateStore.ps1 -Import -Path C:\Temp\ContosoRootCA.cer -StoreName Root -WhatIf
.EXAMPLE
.\Set-CertificateStore.ps1 -Remove -Thumbprint 'A1B2C3D4E5F60718293A4B5C6D7E8F9012345678' -StoreName My -WhatIf
.EXAMPLE
.\Set-CertificateStore.ps1 -Move -Thumbprint 'A1B2C3D4E5F60718293A4B5C6D7E8F9012345678' -FromStore CA -ToStore Root -WhatIf
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'Import')]
[OutputType([pscustomobject])]
param(
    [Parameter(Mandatory, ParameterSetName = 'Import')]
    [switch]$Import,

    [Parameter(Mandatory, ParameterSetName = 'Remove')]
    [switch]$Remove,

    [Parameter(Mandatory, ParameterSetName = 'Move')]
    [switch]$Move,

    [Parameter(Mandatory, ParameterSetName = 'Import')]
    [ValidateNotNullOrEmpty()]
    [string]$Path,

    [Parameter(ParameterSetName = 'Import')]
    [System.Security.SecureString]$Password,

    [Parameter(ParameterSetName = 'Import')]
    [switch]$Exportable,

    [Parameter(Mandatory, ParameterSetName = 'Import')]
    [Parameter(Mandatory, ParameterSetName = 'Remove')]
    [ValidateSet('My', 'Root', 'CA', 'AuthRoot', 'TrustedPeople', 'TrustedPublisher', 'Disallowed', 'WebHosting', 'Remote Desktop')]
    [string]$StoreName,

    [Parameter(Mandatory, ParameterSetName = 'Remove')]
    [Parameter(Mandatory, ParameterSetName = 'Move')]
    [ValidatePattern('^[\s\u200e\u200f]*(?:[0-9A-Fa-f][\s:\u200e\u200f]*){40}$')]
    [string]$Thumbprint,

    [Parameter(Mandatory, ParameterSetName = 'Move')]
    [ValidateSet('My', 'Root', 'CA', 'AuthRoot', 'TrustedPeople', 'TrustedPublisher', 'Disallowed', 'WebHosting', 'Remote Desktop')]
    [string]$FromStore,

    [Parameter(Mandatory, ParameterSetName = 'Move')]
    [ValidateSet('My', 'Root', 'CA', 'AuthRoot', 'TrustedPeople', 'TrustedPublisher', 'Disallowed', 'WebHosting', 'Remote Desktop')]
    [string]$ToStore
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$KeyFlags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]

function Open-CertificateStore {
    # Opens an existing LocalMachine store. OpenExistingOnly stops a mistyped or
    # missing store from being created silently.
    param(
        [string]$Name,
        [switch]$ReadWrite
    )
    $OpenFlags = [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly
    if ($ReadWrite) {
        $OpenFlags = $OpenFlags -bor [System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite
    }
    else {
        $OpenFlags = $OpenFlags -bor [System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly
    }
    $Store = New-Object System.Security.Cryptography.X509Certificates.X509Store($Name, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
    try {
        $Store.Open($OpenFlags)
    }
    catch {
        throw "Certificate store 'LocalMachine\$Name' could not be opened (it may not exist on this computer): $($_.Exception.Message)"
    }
    $Store
}

function Import-CertificateFile {
    # Constructs the certificate object. With PersistKeySet|MachineKeySet this
    # writes the private key to disk, so it is only called that way after ShouldProcess.
    param(
        [string]$FilePath,
        [System.Security.SecureString]$FilePassword,
        [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]$Flags
    )
    New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $FilePath, $FilePassword, $Flags
}

function Clear-PersistedPrivateKey {
    # Deletes the private key file that was persisted for a certificate whose
    # store add failed, so no orphaned key is left behind.
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)

    $Keys = @()
    try {
        $Keys += [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
    }
    catch {
        Write-Verbose "No RSA private key: $($_.Exception.Message)"
    }
    try {
        $Keys += [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Certificate)
    }
    catch {
        Write-Verbose "No ECDsa private key: $($_.Exception.Message)"
    }

    foreach ($Key in @($Keys | Where-Object { $null -ne $_ })) {
        if ($Key -is [System.Security.Cryptography.RSACryptoServiceProvider]) {
            $Key.PersistKeyInCsp = $false
            $Key.Clear()
        }
        elseif ($Key.PSObject.Properties['Key'] -and $Key.Key -is [System.Security.Cryptography.CngKey]) {
            $Key.Key.Delete()
        }
        else {
            Write-Warning "Could not delete the persisted private key of type $($Key.GetType().FullName); remove it manually."
        }
    }
}

function Find-CertificateInStore {
    param(
        $Store,
        [string]$Thumb
    )
    foreach ($Candidate in $Store.Certificates) {
        if ($Candidate.Thumbprint -eq $Thumb) {
            return $Candidate
        }
    }
    $null
}

function Get-ActionResult {
    param(
        [string]$Action,
        [string]$Thumb,
        [string]$Subject,
        [string]$Store,
        [bool]$Changed,
        [string]$Message
    )
    [pscustomobject]@{
        Action     = $Action
        Thumbprint = $Thumb
        Subject    = $Subject
        Store      = $Store
        Changed    = $Changed
        Message    = $Message
    }
}

$NormalizedThumbprint = $null
if ($PSBoundParameters.ContainsKey('Thumbprint')) {
    $NormalizedThumbprint = ($Thumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
}

switch ($PSCmdlet.ParameterSetName) {
    'Import' {
        $FileItem = Get-Item -LiteralPath $Path
        if ($FileItem.PSProvider.Name -ne 'FileSystem' -or $FileItem.PSIsContainer) {
            throw "'$Path' is not a file."
        }
        $FilePath = $FileItem.FullName
        $SecurePassword = $Password
        if ($null -eq $SecurePassword) {
            $SecurePassword = New-Object System.Security.SecureString
        }

        # Read metadata without persisting any private key (EphemeralKeySet keeps
        # the key in memory only; available on .NET Framework 4.7.2 and later).
        $ProbeFlags = $KeyFlags::DefaultKeySet
        if ([System.Enum]::IsDefined($KeyFlags, 'EphemeralKeySet')) {
            $ProbeFlags = [System.Enum]::Parse($KeyFlags, 'EphemeralKeySet')
        }
        $Probe = Import-CertificateFile -FilePath $FilePath -FilePassword $SecurePassword -Flags $ProbeFlags
        try {
            $CertThumbprint = $Probe.Thumbprint
            $CertSubject = $Probe.Subject
            $FileHasKey = [bool]$Probe.HasPrivateKey
        }
        finally {
            # Without EphemeralKeySet, Reset deletes the temporary key container.
            $Probe.Reset()
        }

        $Store = Open-CertificateStore -Name $StoreName
        try {
            $Existing = Find-CertificateInStore -Store $Store -Thumb $CertThumbprint
            $ExistingHasKey = ($null -ne $Existing) -and [bool]$Existing.HasPrivateKey
        }
        finally {
            $Store.Close()
        }

        if ($null -ne $Existing -and ($ExistingHasKey -or -not $FileHasKey)) {
            Get-ActionResult -Action 'Import' -Thumb $CertThumbprint -Subject $CertSubject -Store $StoreName -Changed $false -Message 'Already present; nothing to do.'
            return
        }

        $Description = if ($null -ne $Existing) { 'Add private key to existing certificate' } else { 'Import certificate' }
        if (-not $PSCmdlet.ShouldProcess("LocalMachine\$StoreName\$CertThumbprint ($CertSubject)", $Description)) {
            return
        }

        $ImportFlags = $KeyFlags::DefaultKeySet
        if ($FileHasKey) {
            $ImportFlags = $KeyFlags::MachineKeySet -bor $KeyFlags::PersistKeySet
            if ($Exportable) {
                $ImportFlags = $ImportFlags -bor $KeyFlags::Exportable
            }
        }

        $Certificate = Import-CertificateFile -FilePath $FilePath -FilePassword $SecurePassword -Flags $ImportFlags
        try {
            $Store = Open-CertificateStore -Name $StoreName -ReadWrite
            try {
                $Store.Add($Certificate)
            }
            finally {
                $Store.Close()
            }
        }
        catch {
            $AddError = $_
            if ($FileHasKey) {
                try {
                    Clear-PersistedPrivateKey -Certificate $Certificate
                }
                catch {
                    Write-Warning "Could not delete the persisted private key after the failed import: $($_.Exception.Message)"
                }
            }
            throw $AddError
        }

        $Message = if ($null -ne $Existing) { 'Private key added to existing certificate.' } else { 'Imported.' }
        if ($FileHasKey) {
            $Message += if ($Exportable) { ' Private key is exportable.' } else { ' Private key is not exportable.' }
        }
        Get-ActionResult -Action 'Import' -Thumb $CertThumbprint -Subject $CertSubject -Store $StoreName -Changed $true -Message $Message
    }

    'Remove' {
        $Store = Open-CertificateStore -Name $StoreName
        try {
            $Found = Find-CertificateInStore -Store $Store -Thumb $NormalizedThumbprint
        }
        finally {
            $Store.Close()
        }

        if ($null -eq $Found) {
            Get-ActionResult -Action 'Remove' -Thumb $NormalizedThumbprint -Subject $null -Store $StoreName -Changed $false -Message 'Not present; nothing to do.'
            return
        }

        $CertSubject = $Found.Subject
        if (-not $PSCmdlet.ShouldProcess("LocalMachine\$StoreName\$NormalizedThumbprint ($CertSubject)", 'Remove certificate')) {
            return
        }

        $Store = Open-CertificateStore -Name $StoreName -ReadWrite
        try {
            $Store.Remove($Found)
        }
        finally {
            $Store.Close()
        }

        $Message = 'Removed.'
        if ($Found.HasPrivateKey) {
            $Message += ' The private key file was not deleted.'
        }
        Get-ActionResult -Action 'Remove' -Thumb $NormalizedThumbprint -Subject $CertSubject -Store $StoreName -Changed $true -Message $Message
    }

    'Move' {
        if ($FromStore -eq $ToStore) {
            throw '-FromStore and -ToStore must be different stores.'
        }
        $StoreLabel = "$FromStore -> $ToStore"

        $Source = Open-CertificateStore -Name $FromStore
        try {
            $Found = Find-CertificateInStore -Store $Source -Thumb $NormalizedThumbprint
        }
        finally {
            $Source.Close()
        }

        if ($null -eq $Found) {
            Get-ActionResult -Action 'Move' -Thumb $NormalizedThumbprint -Subject $null -Store $StoreLabel -Changed $false -Message "Not present in $FromStore; nothing to do."
            return
        }

        $CertSubject = $Found.Subject
        $Destination = Open-CertificateStore -Name $ToStore
        try {
            $AlreadyThere = $null -ne (Find-CertificateInStore -Store $Destination -Thumb $NormalizedThumbprint)
        }
        finally {
            $Destination.Close()
        }

        if (-not $PSCmdlet.ShouldProcess("LocalMachine\$FromStore\$NormalizedThumbprint ($CertSubject)", "Move certificate to $ToStore")) {
            return
        }

        # Add to the destination and verify it landed before removing the original,
        # so a failure can never lose the certificate.
        if (-not $AlreadyThere) {
            $Destination = Open-CertificateStore -Name $ToStore -ReadWrite
            try {
                $Destination.Add($Found)
            }
            finally {
                $Destination.Close()
            }

            $Destination = Open-CertificateStore -Name $ToStore
            try {
                $Verified = $null -ne (Find-CertificateInStore -Store $Destination -Thumb $NormalizedThumbprint)
            }
            finally {
                $Destination.Close()
            }
            if (-not $Verified) {
                throw "Copy to $ToStore could not be verified; the certificate was left in $FromStore."
            }
        }

        $Source = Open-CertificateStore -Name $FromStore -ReadWrite
        try {
            $Source.Remove($Found)
        }
        finally {
            $Source.Close()
        }

        $Message = if ($AlreadyThere) { "Already in $ToStore; removed the copy in $FromStore." } else { "Copied to $ToStore, then removed from $FromStore." }
        if ($Found.HasPrivateKey) {
            $Message += ' The private key stays linked to the certificate.'
        }
        Get-ActionResult -Action 'Move' -Thumb $NormalizedThumbprint -Subject $CertSubject -Store $StoreLabel -Changed $true -Message $Message
    }
}
