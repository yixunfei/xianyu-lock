param(
  [string[]]$FlutterArgs = @(),
  [switch]$NoPub,
  [ValidateRange(0, 64)]
  [int]$Concurrency = 0,
  [ValidateRange(0, 86400)]
  [int]$TimeoutSeconds = 0,
  [ValidateRange(0, 86400)]
  [int]$IdleTimeoutSeconds = 0
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

& (Join-Path $PSScriptRoot 'run_test_suite.ps1') `
  -Suite security `
  -FlutterArgs $FlutterArgs `
  -NoPub:$NoPub `
  -Concurrency $Concurrency `
  -TimeoutSeconds $TimeoutSeconds `
  -IdleTimeoutSeconds $IdleTimeoutSeconds
