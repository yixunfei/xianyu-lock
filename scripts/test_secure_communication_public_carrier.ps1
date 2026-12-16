param([string]$EvidenceDirectory = '.r/security/public_carrier_product')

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
  product = @(
    'test/secure_communication/public_carrier_flow_test.dart',
    'test/secure_communication/public_carrier_product_png_test.dart',
    'test/secure_communication/public_carrier_controls_test.dart',
    'test/secure_communication/public_carrier_product_boundary_test.dart',
    'test/secure_communication/send_record_test.dart',
    'test/secure_communication/channel_session_test.dart'
  )
  download = @(
    'test/secure_communication/public_carrier_download_policy_test.dart',
    'test/public_space_download_service_test.dart',
    'test/public_space_download_stream_test.dart',
    'test/toolbox_network_address_policy_test.dart'
  )
  lifecycle = @(
    'test/secure_communication/channel_recovery_test.dart',
    'test/secure_communication/channel_admission_test.dart',
    'test/secure_communication/product_session_flow_test.dart',
    'test/secure_communication_startup_widget_test.dart'
  )
}
$results = @()
foreach ($group in $groups.GetEnumerator()) {
  $messages = @()
  $code = Invoke-TestProcess -Executable flutter `
    -Arguments (@('test', '--no-pub', '--timeout', '30s') + $group.Value) `
    -WorkingDirectory $root -TimeoutSeconds 180 -IdleTimeoutSeconds 90 `
    -Description "Public carrier $($group.Key)" -InformationVariable messages
  $text = ($messages | ForEach-Object { $_.ToString().Replace($root, '<workspace>').Replace($root.Replace('\', '/'), '<workspace>') }) -join "`n"
  [IO.File]::WriteAllText((Join-Path $evidence "$($group.Key).log"), $text, [Text.UTF8Encoding]::new($false))
  $count = [regex]::Match($text, '\+(\d+): All tests passed!')
  $results += [ordered]@{ name = $group.Key; exitCode = $code; tests = if ($count.Success) { [int]$count.Groups[1].Value } else { $null }; files = $group.Value }
  if ($code -ne 0) { throw "Public carrier $($group.Key) failed: $code" }
}
$manifest = [ordered]@{
  recordedAtUtc = [DateTime]::UtcNow.ToString('o')
  baseCommit = (git -C $root rev-parse HEAD)
  sourceState = 'uncommitted public carrier product implementation'
  platform = [Environment]::OSVersion.VersionString
  testTimeoutSeconds = 30
  nativePngTestTimeoutSeconds = 60
  batchTimeoutSeconds = 180
  groups = $results
  boundaries = @('Loopback TLS uses a mapped test download gateway.', 'Product gateway private-address rejection is tested independently.', 'Protocol ingress is a test callback; no installation or physical peer evidence.', 'Public publication remains unverified in product composition.')
}
[IO.File]::WriteAllText((Join-Path $evidence 'manifest.json'), ($manifest | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
