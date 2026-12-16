param(
  [ValidateSet('native', 'recovery', 'ui', 'channels', 'analyze', 'architecture')]
  [string[]]$Groups = @('native', 'recovery', 'ui', 'channels', 'analyze', 'architecture'),
  [string]$EvidenceDirectory = '.r/security/public_reception'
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
$flutterArguments = @('test', '--no-pub', '--timeout', '30s', '--reporter', 'expanded')
$definitions = @{
  native = @{ executable = 'cargo'; directory = (Join-Path $root 'rust'); arguments = @('test', '-p', 'cipher-vault-crypto-core', 'catalog', '--', '--test-threads=1') }
  recovery = @{ executable = 'flutter'; directory = $root; arguments = $flutterArguments + @(
    'test/secure_communication/public_reception_persistence_test.dart',
    'test/secure_communication/public_carrier_flow_test.dart',
    'test/secure_communication/native_public_reception_catalog_abi_test.dart',
    'test/secure_communication/mailbox_exact_recovery_test.dart',
    'test/secure_communication/mailbox_inbox_recovery_test.dart') }
  ui = @{ executable = 'flutter'; directory = $root; arguments = $flutterArguments + @(
    'test/secure_communication/public_reception_controls_test.dart',
    'test/secure_communication/public_carrier_controls_test.dart',
    'test/secure_communication/public_carrier_product_boundary_test.dart',
    'test/secure_communication/public_carrier_product_png_test.dart',
    'test/secure_communication/mailbox_inbox_controls_test.dart',
    'test/secure_communication_startup_widget_test.dart',
    'test/secure_communication/product_session_flow_test.dart',
    'test/secure_communication/product_pairing_flow_test.dart') }
  channels = @{ executable = 'flutter'; directory = $root; arguments = $flutterArguments + @(
    'test/secure_communication/channel_session_test.dart',
    'test/secure_communication/channel_recovery_test.dart',
    'test/secure_communication/channel_admission_test.dart',
    'test/secure_communication/inbox_record_store_test.dart',
    'test/secure_communication/inbox_archive_test.dart',
    'test/secure_communication/native_inbox_catalog_abi_test.dart',
    'test/secure_communication/native_send_catalog_abi_test.dart',
    'test/secure_communication/public_carrier_recovery_test.dart') }
  analyze = @{ executable = 'dart'; directory = $root; arguments = @('analyze',
    'lib/src/features/secure_communication', 'lib/src/ui/features/secure_communication',
    'lib/src/services/secure_communication_channel_session.dart',
    'lib/src/services/secure_communication_durable_reception.dart',
    'lib/src/services/secure_communication_native_inbox_store.dart',
    'lib/src/services/secure_communication_public_reception.dart', 'test/secure_communication') }
  architecture = @{ executable = 'dart'; directory = $root; arguments = @('scripts/check_architecture.dart') }
}

foreach ($group in $Groups) {
  $definition = $definitions[$group]
  $messages = @()
  $failure = $null
  $budget = if ($group -eq 'native') { 300 } else { 180 }
  $idle = if ($group -eq 'native') { 120 } else { 60 }
  try {
    $code = Invoke-TestProcess -Executable $definition.executable -Arguments $definition.arguments `
      -WorkingDirectory $definition.directory -TimeoutSeconds $budget -IdleTimeoutSeconds $idle `
      -Description "Public reception $group" -InformationVariable messages
  } catch {
    $code = 124
    $failure = $_.Exception.Message.Replace($root, '<workspace>')
    $messages += $failure
  }
  $output = ($messages | ForEach-Object {
    $_.ToString().Replace($root, '<workspace>').Replace($root.Replace('\', '/'), '<workspace>')
  }) -join "`n"
  [IO.File]::WriteAllText((Join-Path $evidence "$group.txt"), $output, [Text.UTF8Encoding]::new($false))
  $count = [regex]::Match($output, '\+(\d+): All tests passed!|test result: ok\. (\d+) passed;')
  $result = [ordered]@{
    name = $group; exitCode = $code; failure = $failure; recordedAtUtc = [DateTime]::UtcNow.ToString('o')
    tests = if ($count.Success) { [int]($count.Groups[1].Value + $count.Groups[2].Value) } else { $null }
    timeoutSeconds = $budget; idleTimeoutSeconds = $idle
    executable = $definition.executable; arguments = $definition.arguments
  }
  [IO.File]::WriteAllText((Join-Path $evidence "$group.json"), ($result | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
  if ($code -ne 0) { throw "Public reception $group failed: $code" }
}
