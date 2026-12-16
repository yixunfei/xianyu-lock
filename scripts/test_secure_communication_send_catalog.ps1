param(
  [ValidateSet('native', 'core', 'records', 'product', 'analyze', 'architecture')]
  [string[]]$Groups = @('native', 'core', 'records', 'product', 'analyze', 'architecture'),
  [string]$EvidenceDirectory = '.r/security/send_catalog'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'test_process_runner.ps1')
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$evidence = [IO.Path]::GetFullPath((Join-Path $root $EvidenceDirectory))
if (-not $evidence.StartsWith($root + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
  throw 'Evidence must remain inside the workspace.'
}
New-Item -ItemType Directory -Path $evidence -Force | Out-Null
$definitions = @{
  native = @{ executable = 'cargo'; directory = (Join-Path $root 'rust'); arguments = @('test', '-p', 'cipher-vault-crypto-core', 'send_catalog', '--', '--test-threads=1') }
  core = @{ executable = 'cargo'; directory = (Join-Path $root 'rust'); arguments = @('test', '-p', 'cipher-vault-secure-comm-core', 'durable_record_store', '--', '--test-threads=1') }
  records = @{ executable = 'flutter'; directory = $root; arguments = @('test', '--no-pub', '--timeout', '30s',
    'test/secure_communication/native_send_record_store_test.dart',
    'test/secure_communication/native_send_catalog_abi_test.dart',
    'test/secure_communication/send_record_test.dart',
    'test/secure_communication/send_record_binding_test.dart',
    'test/secure_communication/send_record_persistence_test.dart',
    'test/secure_communication/recorded_send_recovery_test.dart') }
  product = @{ executable = 'flutter'; directory = $root; arguments = @('test', '--no-pub', '--timeout', '30s',
    'test/secure_communication/channel_session_test.dart',
    'test/secure_communication/channel_recovery_test.dart',
    'test/secure_communication/channel_admission_test.dart',
    'test/secure_communication/product_session_flow_test.dart',
    'test/secure_communication/product_pairing_flow_test.dart',
    'test/secure_communication/native_product_build_feature_test.dart',
    'test/secure_communication_startup_widget_test.dart',
    'test/secure_communication_page_widget_test.dart',
    'test/secure_communication/public_carrier_controls_test.dart') }
  analyze = @{ executable = 'flutter'; directory = $root; arguments = @('analyze', '--no-pub') }
  architecture = @{ executable = 'dart'; directory = $root; arguments = @('--disable-dart-dev', 'scripts/check_architecture.dart') }
}
foreach ($group in $Groups) {
  $definition = $definitions[$group]
  $messages = @()
  $failure = $null
  try {
    $code = Invoke-TestProcess -Executable $definition.executable -Arguments $definition.arguments `
      -WorkingDirectory $definition.directory -TimeoutSeconds 180 -IdleTimeoutSeconds 90 `
      -Description "Authenticated send catalog $group" -InformationVariable messages
  } catch {
    $code = 124
    $failure = $_.Exception.Message.Replace($root, '<workspace>')
    $messages += $failure
  }
  $text = ($messages | ForEach-Object {
    $_.ToString().Replace($root, '<workspace>').Replace($root.Replace('\', '/'), '<workspace>')
  }) -join "`n"
  [IO.File]::WriteAllText((Join-Path $evidence "$group.txt"), $text, [Text.UTF8Encoding]::new($false))
  $count = [regex]::Match($text, '\+(\d+): All tests passed!')
  $rustCount = [regex]::Match($text, 'test result: ok\. (\d+) passed;')
  $result = [ordered]@{
    name = $group; exitCode = $code; failure = $failure; recordedAtUtc = [DateTime]::UtcNow.ToString('o')
    tests = if ($count.Success) { [int]$count.Groups[1].Value } elseif ($rustCount.Success) { [int]$rustCount.Groups[1].Value } else { $null }
    executable = $definition.executable; arguments = $definition.arguments
  }
  [IO.File]::WriteAllText((Join-Path $evidence "$group.json"), ($result | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
  if ($code -ne 0 -and $group -ne 'architecture') { throw "Authenticated send catalog $group failed: $code" }
}
$changedSources = @(
  git -C $root ls-files --modified -- lib rust test scripts
  git -C $root ls-files --others --exclude-standard -- lib rust test scripts
) | Sort-Object -Unique
$nativeAsset = $null
$mappingPath = Join-Path $root 'build/native_assets/windows/native_assets.json'
if (Test-Path -LiteralPath $mappingPath) {
  $mapping = Get-Content -LiteralPath $mappingPath -Raw | ConvertFrom-Json
  $asset = $mapping.'native-assets'.windows_x64.'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart'
  $nativeAsset = [ordered]@{
    abi = 'send catalog v1'; target = 'windows_x64'
    path = $asset[1].Replace($root + '\', '').Replace('\', '/')
    sha256 = (Get-FileHash -LiteralPath $asset[1] -Algorithm SHA256).Hash.ToLowerInvariant()
  }
}
$manifest = [ordered]@{
  recordedAtUtc = [DateTime]::UtcNow.ToString('o')
  baseCommit = (git -C $root rev-parse HEAD)
  sourceState = 'uncommitted native authenticated send catalog implementation'
  platform = [Environment]::OSVersion.VersionString
  nativeAsset = $nativeAsset
  testTimeoutSeconds = 30; byteCapacityTestTimeoutSeconds = 60; batchTimeoutSeconds = 180
  groups = @($definitions.Keys | Sort-Object | ForEach-Object {
    $resultPath = Join-Path $evidence "$_.json"
    if (Test-Path -LiteralPath $resultPath) { Get-Content -LiteralPath $resultPath -Raw | ConvertFrom-Json }
  })
  changedSources = @($changedSources | ForEach-Object {
    [ordered]@{ path = $_; sha256 = (Get-FileHash -LiteralPath (Join-Path $root $_) -Algorithm SHA256).Hash.ToLowerInvariant() }
  })
  boundaries = @(
    'Windows host tests use actual encrypted file slots and locks, with deterministic device-key and checkpoint host substitutes.'
    'Dart adapter invokes the built native ABI for runtime rejection; admitted round trips are native host tests.'
    'Rollback detection requires the retained platform anchor and stable catalog location/device root; simultaneous rollback of all local state is outside scope.'
    'Native persistence authenticates opaque ciphertext catalog bytes, not their original business command/outbox provenance or Dart state transitions.'
    'Write fault injection does not establish real disk-full or power-loss durability.'
    'No physical peer, installation build or new platform capability evidence.'
  )
}
[IO.File]::WriteAllText((Join-Path $evidence 'manifest.json'), ($manifest | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
