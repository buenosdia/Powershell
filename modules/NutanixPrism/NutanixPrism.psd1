@{
    RootModule        = 'NutanixPrism.psm1'
    ModuleVersion     = '0.1.0'
    GUID              = '6255f692-e28d-427c-a936-1caf0b7c7a10'
    Author            = 'Dev'
    CompanyName       = 'Unknown'
    Copyright         = '(c) Dev. All rights reserved.'
    Description       = 'Nutanix Prism Central v4 REST API helpers.'
    PowerShellVersion = '7.0'
    FunctionsToExport = @(
        'New-NtxSession', 'Get-NtxVm', 'Get-NtxSubnet', 'Get-NtxCluster', 'Get-NtxHost',
        'Get-NtxTemplate', 'Get-NtxImage', 'Get-NtxTask', 'Resize-NtxVmHardware'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
    PrivateData       = @{
        PSData = @{}
    }
}
