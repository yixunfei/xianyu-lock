Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$releaseSecurityRoot = Join-Path $PSScriptRoot 'release_security'
$helpersModulePath = Join-Path `
  $releaseSecurityRoot `
  'release_security_audit_helpers.psm1'
Import-Module `
  -Name $helpersModulePath `
  -Force `
  -DisableNameChecking

# These suites are dot-sourced deliberately. The original audit is one ordered
# transaction whose later checks reuse paths and source snapshots established
# by earlier checks. Dot-sourcing preserves that scope and the exact throw/exit
# behavior while keeping each responsibility in a bounded source file.
$checkDirectory = Join-Path $releaseSecurityRoot 'checks'
$checkScripts = @(
  '00_foundation_and_platform.ps1'
  '10_crypto_tool_surfaces.ps1'
  '20_password_vault.ps1'
  '30_native_release_and_capabilities.ps1'
)

$root = Resolve-Path (Join-Path $PSScriptRoot '..')
Push-Location $root
try {
  foreach ($checkScript in $checkScripts) {
    . (Join-Path $checkDirectory $checkScript)
  }

  & dart scripts/check_credential_boundary.dart
  if ($LASTEXITCODE -ne 0) {
    throw 'Credential memory boundary audit failed.'
  }

  Write-Host 'Release security configuration audit passed.'
} finally {
  Pop-Location
}
