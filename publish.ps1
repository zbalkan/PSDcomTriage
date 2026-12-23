[CmdletBinding()]
param(
    [string]$ApiKey = $env:PSGALLERY_API_KEY
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

if (-not $ApiKey) {
    $keyFile = Join-Path -Path $HOME -ChildPath '.apikey'
    if (Test-Path -LiteralPath $keyFile) {
        $ApiKey = (Get-Content -LiteralPath $keyFile -Raw).Trim()
    }
    else {
        throw 'Provide -ApiKey, set $env:PSGALLERY_API_KEY, or place the key in ~/.apikey.'
    }
}

$testResult = Invoke-Pester -Path (Join-Path $PSScriptRoot 'src\PSDcomTriage.Tests.ps1') -PassThru
if ($testResult.FailedCount -gt 0) {
    throw "Aborted publish: $($testResult.FailedCount) Pester test(s) failed."
}

$stageDir = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath 'PSDcomTriage'
if (Test-Path -LiteralPath $stageDir) { Remove-Item -LiteralPath $stageDir -Recurse -Force }
New-Item -Path $stageDir -ItemType Directory | Out-Null

try {
    Copy-Item -Path (Join-Path $PSScriptRoot 'src\PSDcomTriage.psd1') -Destination $stageDir
    Copy-Item -Path (Join-Path $PSScriptRoot 'src\PSDcomTriage.psm1') -Destination $stageDir
    Copy-Item -Path (Join-Path $PSScriptRoot 'src\PSDcomTriage.Format.ps1xml') -Destination $stageDir
    Copy-Item -Path (Join-Path $PSScriptRoot 'README.md')             -Destination $stageDir
    Copy-Item -Path (Join-Path $PSScriptRoot 'LICENSE')               -Destination $stageDir

    Publish-Module -Path $stageDir -NuGetApiKey $ApiKey -Repository PSGallery
}
finally {
    if (Test-Path -LiteralPath $stageDir) { Remove-Item -LiteralPath $stageDir -Recurse -Force }
}
