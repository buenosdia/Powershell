@{
    # The one TLS baseline. Get-TlsConfiguration.ps1, Test-TlsConfiguration.ps1 and
    # Set-TlsConfiguration.ps1 all load this file from their own folder; keep it next to them.

    # TLS 1.3 is supported from Windows Server 2022 / Windows 11.
    Tls13MinimumBuild        = 20348

    ProtocolNames            = @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3', 'DTLS 1.0', 'DTLS 1.2')
    # Deprecated protocols (RFC 8996): never enabled, and expected to be disabled explicitly.
    InsecureProtocols        = @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'DTLS 1.0')

    # SCHANNEL subkey names that Windows reads. Other names are ignored by Windows, so they are refused.
    KnownCiphers             = @(
        'NULL', 'DES 56/56', 'RC2 40/128', 'RC2 56/128', 'RC2 128/128',
        'RC4 40/128', 'RC4 56/128', 'RC4 64/128', 'RC4 128/128', 'Triple DES 168',
        'AES 128/128', 'AES 256/256'
    )
    KnownHashes              = @('MD5', 'SHA', 'SHA256', 'SHA384', 'SHA512')
    KnownKeyExchanges        = @('Diffie-Hellman', 'ECDH', 'PKCS')

    # Broken or weak ciphers (Sweet32 for Triple DES): never enabled, expected to be disabled explicitly.
    InsecureCipherPattern    = '^(NULL|RC2|RC4|DES|Triple DES)'
    InsecureCiphers          = @(
        'NULL', 'DES 56/56', 'RC2 40/128', 'RC2 56/128', 'RC2 128/128',
        'RC4 40/128', 'RC4 56/128', 'RC4 64/128', 'RC4 128/128', 'Triple DES 168'
    )

    # Never disabled: without these no TLS 1.2 or TLS 1.3 suite can be negotiated.
    ProtectedCiphers         = @('AES 128/128', 'AES 256/256')
    ProtectedHashes          = @('SHA256', 'SHA384')
    ProtectedKeyExchanges    = @('ECDH')

    # Cipher suites that are never allowed in an order.
    InsecureSuitePattern     = '_(NULL|anon|EXPORT\d*|RC2|RC4|DES|3DES)_|_MD5$|_DES40_|_NULL$'

    # The suites the baseline accepts, and the groups (in this order) of the ForwardSecrecy preset.
    # The preset also adds the ChaCha20-Poly1305 suites of the first two groups when they are off.
    # The CBC group is only added by the preset with -IncludeCbc. DHE suites and CBC suites with
    # SHA-1 are forward-secret but are not part of the baseline.
    Tls13SuitePattern        = '^TLS_(AES_(128|256)_GCM|CHACHA20_POLY1305)_SHA(256|384)$'
    AeadSuitePattern         = '^TLS_ECDHE_(ECDSA|RSA)_WITH_(AES_(128|256)_GCM_SHA(256|384)|CHACHA20_POLY1305_SHA256)$'
    CbcSuitePattern          = '^TLS_ECDHE_(ECDSA|RSA)_WITH_AES_(128|256)_CBC_SHA(256|384)$'

    # Any suite with an ephemeral key exchange (reported by Get-TlsConfiguration.ps1).
    ForwardSecrecyPattern    = '^TLS_(AES|CHACHA20)_|^TLS_(ECDHE|DHE)_'

    # Which SCHANNEL key a suite depends on, by suite name; the first matching pattern wins.
    # AEAD suites (GCM, CCM, ChaCha20-Poly1305) have no separate hash key.
    SuiteKeyMap              = @{
        KeyExchangeAlgorithms = @(
            @{ Pattern = '^TLS_(AES|CHACHA20)_'; Key = 'ECDH' }
            @{ Pattern = '^TLS_ECDHE_'; Key = 'ECDH' }
            @{ Pattern = '^TLS_DHE_'; Key = 'Diffie-Hellman' }
            @{ Pattern = '^TLS_RSA_'; Key = 'PKCS' }
        )
        Ciphers               = @(
            @{ Pattern = '_AES_128_'; Key = 'AES 128/128' }
            @{ Pattern = '_AES_256_'; Key = 'AES 256/256' }
            @{ Pattern = '_3DES_'; Key = 'Triple DES 168' }
            @{ Pattern = '_RC4_128_'; Key = 'RC4 128/128' }
            @{ Pattern = '_DES_'; Key = 'DES 56/56' }
            @{ Pattern = '_NULL(_|$)'; Key = 'NULL' }
        )
        Hashes                = @(
            @{ Pattern = '_(GCM|CCM|CCM_8|POLY1305)_SHA\d+$'; Key = '' }
            @{ Pattern = '_SHA256$'; Key = 'SHA256' }
            @{ Pattern = '_SHA384$'; Key = 'SHA384' }
            @{ Pattern = '_SHA$'; Key = 'SHA' }
            @{ Pattern = '_MD5$'; Key = 'MD5' }
        )
    }

    # .NET Framework strong crypto: both values are expected to be 1, in the 64-bit and 32-bit views.
    DotNetSettings           = @('SchUseStrongCrypto', 'SystemDefaultTlsVersions')
    DotNetFrameworkVersions  = @('v4.0.30319', 'v2.0.50727')

    # Group Policy stores the suite order as one comma-separated string of at most this length.
    PolicySuiteListMaxLength = 1023
}
