param(
  [ValidateSet('native', 'inbox', 'channels', 'product', 'analyze', 'architecture')]
  [string[]]$Groups = @('native', 'inbox', 'channels', 'product', 'analyze', 'architecture'),
  [string]$EvidenceDirectory = '.r/security/mailbox_inbox'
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
  native = @{ executable = 'cargo'; directory = (Join-Path $root 'rust'); arguments = @('test', '-p', 'cipher-vault-crypto-core', 'catalog', '--', '--test-threads=1') }
  inbox = @{ executable = 'flutter'; directory = $root; arguments = @('test', '--no-pub', '--timeout', '30s',
    'test/secure_communication/inbox_record_store_test.dart',
    'test/secure_communication/mailbox_inbox_recovery_test.dart',
    'test/secure_communication/native_inbox_catalog_abi_test.dart',
    "--dart-define=INBOX_VISUAL_DIR=$($evidence.Replace('\', '/'))",
    'test/secure_communication/mailbox_inbox_controls_test.dart') }
  channels = @{ executable = 'flutter'; directory = $root; arguments = @('test', '--no-pub', '--timeout', '30s',
    'test/secure_communication/channel_session_test.dart', 'test/secure_communication/channel_recovery_test.dart',
    'test/secure_communication/channel_admission_test.dart', 'test/secure_communication/mailbox_lifecycle_test.dart',
    'test/secure_communication/channel_tls_test.dart', 'test/secure_communication/channel_controls_test.dart',
    'test/secure_communication/native_send_record_store_test.dart', 'test/secure_communication/native_send_catalog_abi_test.dart',
    'test/secure_communication/provider_file_send_test.dart', 'test/secure_communication/recorded_send_recovery_test.dart') }
  product = @{ executable = 'flutter'; directory = $root; arguments = @('test', '--no-pub', '--timeout', '30s',
    'test/secure_communication/product_session_flow_test.dart', 'test/secure_communication/product_pairing_flow_test.dart',
    'test/secure_communication_startup_widget_test.dart', 'test/secure_communication_page_widget_test.dart',
    'test/secure_communication/public_carrier_controls_test.dart', 'test/secure_communication/artifact_receiver_test.dart') }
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
      -Description "Mailbox inbox $group" -InformationVariable messages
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
    executable = $definition.executable; arguments = @($definition.arguments | ForEach-Object {
      $_.Replace($root, '<workspace>').Replace($root.Replace('\', '/'), '<workspace>')
    })
  }
  [IO.File]::WriteAllText((Join-Path $evidence "$group.json"), ($result | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
  if ($code -ne 0 -and $group -ne 'architecture') { throw "Mailbox inbox $group failed: $code" }
}
$sources = @(
  git -C $root ls-files --modified -- lib rust test scripts verification
  git -C $root ls-files --others --exclude-standard -- lib rust test scripts verification
) | Sort-Object -Unique
$manifest = [ordered]@{
  recordedAtUtc = [DateTime]::UtcNow.ToString('o'); baseCommit = (git -C $root rev-parse HEAD)
  sourceState = 'Uncommitted inbox work on retained send-origin and provider-file batches; hashes include all three.'
  platform = [Environment]::OSVersion.VersionString
  testTimeoutSeconds = 30; batchTimeoutSeconds = 180; storageTimeoutSeconds = 5; processingTimeoutSeconds = 180
  groups = @($definitions.Keys | Sort-Object | ForEach-Object {
    $resultPath = Join-Path $evidence "$_.json"
    if (Test-Path -LiteralPath $resultPath) { Get-Content -LiteralPath $resultPath -Raw | ConvertFrom-Json }
  })
  changedSources = @($sources | ForEach-Object {
    [ordered]@{ path = $_; sha256 = (Get-FileHash -LiteralPath (Join-Path $root $_) -Algorithm SHA256).Hash.ToLowerInvariant() }
  })
  boundaries = @(
    'Native tests use real encrypted files and locks with registered host fixtures; no physical provider or power-loss evidence.'
    'Flutter tests inject inbox catalogs and HTTP responses; shipped ABI tests verify revoked admission.'
    'Processing barriers never authorize native command replay or infer success from an unrelated workflow command.'
    'Terminal fingerprints remain bounded at 64 records; discard is logical payload removal, not forensic erasure of old slots.'
    'Remote mailbox deletion, external TLS deployment, installation builds and device capabilities are not promoted.'
  )
}
[IO.File]::WriteAllText((Join-Path $evidence 'manifest.json'), ($manifest | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
