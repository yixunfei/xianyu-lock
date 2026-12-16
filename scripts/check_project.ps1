Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$testScript = Join-Path $PSScriptRoot 'test_all.ps1'
powershell -NoProfile -ExecutionPolicy Bypass -File $testScript
