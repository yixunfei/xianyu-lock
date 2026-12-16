param([string[]]$TestPaths, [string]$LogPath = "$env:TEMP/cvt-veracrypt-audit-tests.log")
$ErrorActionPreference = 'Stop'
$auditRoot = Split-Path -Parent $PSScriptRoot
Push-Location $auditRoot
try {
    if (!$TestPaths) {
        $TestPaths = @(
            Get-ChildItem -LiteralPath 'test' -File -Filter '*veracrypt*test.dart' |
                Sort-Object Name | ForEach-Object { $_.FullName }
            'test/toolbox_native_crypto_test.dart'
            'verification/veracrypt_production_abi_test.dart'
        )
    }
    & flutter test --no-pub --concurrency=2 --reporter expanded @TestPaths *> $LogPath
    $auditExit = $LASTEXITCODE
} finally {
    Pop-Location
}
Write-Output "VeraCrypt tests exited $auditExit; log: $LogPath"
exit $auditExit
