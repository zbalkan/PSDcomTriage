@{
    RootModule           = 'PSDcomTriage.psm1'
    ModuleVersion        = '1.4.1'
    GUID                 = 'a847e9b2-6c1d-4e9f-9b3a-7f2d1c8e5a40'
    Author               = 'Zafer Balkan'
    Description          = 'Triage, enrichment and Event Viewer XML filter generator for Windows DCOM Event ID 10016, with optional backed-up repair of application-specific DCOM permissions.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FormatsToProcess     = @('PSDcomTriage.Format.ps1xml')
    FunctionsToExport    = @(
        'Get-Dcom10016Report',
        'New-Dcom10016Filter',
        'New-Dcom10016RepairPlan',
        'Repair-Dcom10016Permission',
        'Restore-Dcom10016Permission'
    )
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @(
        'New-Dcom10016SuppressionQuery'
    )
    PrivateData          = @{
        PSData = @{
            Tags       = @('Windows', 'DCOM', 'EventLog', 'Security', 'SysAdmin', 'Triage', 'DFIR')
            ProjectUri = 'https://github.com/zbalkan/PSDcomTriage'
            LicenseUri = 'https://github.com/zbalkan/PSDcomTriage/blob/main/LICENSE'
        }
    }
}
