Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$testScript = Join-Path $PSScriptRoot 'test_all.ps1'
$hostPath = (Get-Process -Id $PID).Path
& $hostPath -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $testScript
exit $LASTEXITCODE
