#
# Module manifest for module 'DscEndpoint'
# Created with New-ModuleManifest; comments trimmed.
#

@{
    RootModule           = 'DscEndpoint.psm1'
    ModuleVersion        = '0.1.0'
    CompatiblePSEditions = @('Desktop', 'Core')
    GUID                 = 'e0ef0e33-5918-4b0b-8e4a-5fadb889e614'
    Author               = 'Dev'
    CompanyName          = 'Unknown'
    Copyright            = '(c) Dev. All rights reserved.'
    Description          = 'Read-only functions that run on a managed server inside a remote (PowerShell remoting or JEA) session and report DSC prerequisites and connection details to a DSC management client as JSON.'
    PowerShellVersion    = '5.1'
    FunctionsToExport    = @('Get-DscEndpointPrerequisite', 'Get-DscEndpointConnectionInfo')
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    PrivateData          = @{
        PSData = @{
            Tags = @('DSC', 'JEA', 'Remoting')
        }
    }
}
