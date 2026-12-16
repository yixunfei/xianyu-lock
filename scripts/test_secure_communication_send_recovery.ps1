param([string]$EvidenceDirectory = '.r/security/send_recovery')

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'test_process_runner.ps1')
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$evidence = [IO.Path]::GetFullPath((Join-Path $root $EvidenceDirectory))
if (-not $evidence.StartsWith($root + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
  throw 'Evidence must remain inside the workspace.'
}
New-Item -ItemType Directory -Path $evidence -Force | Out-Null
$groups = [ordered]@{
  records = @(
    'test/secure_communication/send_record_test.dart',
    'test/secure_communication/send_record_binding_test.dart',
    'test/secure_communication/send_record_persistence_test.dart',
    'test/secure_communication/recorded_send_recovery_test.dart'
  )
  transport = @(
    'test/secure_communication/transport_prepare_test.dart',
    'test/secure_communication/transport_receipt_lifecycle_test.dart',
    'test/secure_communication/transport_lifecycle_test.dart',
    'test/secure_communication/file_transport_lifecycle_test.dart',
    'test/secure_communication/mailbox_lifecycle_test.dart',
    'test/secure_communication/public_carrier_transport_test.dart',
    'test/secure_communication/transport_composition_test.dart'
  )
  product = @(
    'test/secure_communication/channel_session_test.dart',
    'test/secure_communication/channel_recovery_test.dart',
    'test/secure_communication/channel_admission_test.dart',
    'test/secure_communication/public_carrier_flow_test.dart',
    'test/secure_communication/public_carrier_controls_test.dart'
  )
}
$results = @()
foreach ($group in $groups.GetEnumerator()) {
  $messages = @()
  $code = Invoke-TestProcess -Executable flutter `
    -Arguments (@('test', '--no-pub', '--timeout', '30s') + $group.Value) `
    -WorkingDirectory $root -TimeoutSeconds 180 -IdleTimeoutSeconds 90 `
    -Description "Send recovery $($group.Key)" -InformationVariable messages
  $text = ($messages | ForEach-Object { $_.ToString().Replace($root, '<workspace>').Replace($root.Replace('\', '/'), '<workspace>') }) -join "`n"
  [IO.File]::WriteAllText((Join-Path $evidence "$($group.Key).log"), $text, [Text.UTF8Encoding]::new($false))
  $count = [regex]::Match($text, '\+(\d+): All tests passed!')
  $results += [ordered]@{ name = $group.Key; exitCode = $code; tests = if ($count.Success) { [int]$count.Groups[1].Value } else { $null }; files = $group.Value }
  if ($code -ne 0) { throw "Send recovery $($group.Key) failed: $code" }
}
$changedSources = @(
  git -C $root ls-files --modified -- lib test scripts
  git -C $root ls-files --others --exclude-standard -- lib test scripts
) | Sort-Object -Unique
$sourceHashes = @($changedSources | ForEach-Object {
  [ordered]@{ path = $_; sha256 = (Get-FileHash -LiteralPath (Join-Path $root $_) -Algorithm SHA256).Hash.ToLowerInvariant() }
})
$manifest = [ordered]@{
  recordedAtUtc = [DateTime]::UtcNow.ToString('o')
  baseCommit = (git -C $root rev-parse HEAD)
  sourceState = 'uncommitted send recovery implementation'
  platform = [Environment]::OSVersion.VersionString
  testTimeoutSeconds = 30
  byteCapacityTestTimeoutSeconds = 60
  batchTimeoutSeconds = 180
  groups = $results
  changedSources = $sourceHashes
  boundaries = @(
    'Catalog checksum detects corruption but does not authenticate records or prevent rollback.'
    'Original native business command/outbox authentication is not established by these tests.'
    'Process tests use the real local filesystem, OS locks and forced process termination after a completed pending write.'
    'Storage failure tests inject write errors; they do not prove disk-full or power-loss durability.'
    'No physical peer, installation build or new platform capability evidence.'
  )
}
[IO.File]::WriteAllText((Join-Path $evidence 'manifest.json'), ($manifest | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
