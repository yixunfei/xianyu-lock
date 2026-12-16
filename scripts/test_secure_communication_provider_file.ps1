param(
  [ValidateSet('file', 'history', 'regression', 'analyze', 'architecture')]
  [string[]]$Groups = @('file', 'history', 'regression', 'analyze', 'architecture'),
  [string]$EvidenceDirectory = '.r/security/provider_file'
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
  file = @{ executable = 'flutter'; arguments = @('test', '--no-pub', '--timeout', '30s',
    'test/secure_communication/provider_file_send_test.dart',
    'test/secure_communication/provider_file_picker_test.dart',
    'test/secure_communication/channel_file_picker_test.dart') }
  history = @{ executable = 'flutter'; arguments = @('test', '--no-pub', '--timeout', '30s',
    "--dart-define=FILE_HISTORY_VISUAL_DIR=$($evidence.Replace('\', '/'))",
    'test/secure_communication/file_send_history_test.dart',
    'test/secure_communication_startup_widget_test.dart',
    'test/secure_communication/product_session_flow_test.dart',
    'test/secure_communication_page_widget_test.dart') }
  regression = @{ executable = 'flutter'; arguments = @('test', '--no-pub', '--timeout', '30s',
    'test/secure_communication/recorded_send_recovery_test.dart',
    'test/secure_communication/channel_session_test.dart',
    'test/secure_communication/channel_recovery_test.dart',
    'test/secure_communication/channel_admission_test.dart',
    'test/secure_communication/file_transport_lifecycle_test.dart',
    'test/secure_communication/native_send_record_store_test.dart',
    'test/secure_communication/send_origin_test.dart',
    'test/secure_communication/public_carrier_controls_test.dart',
    'test/toolbox_save_picker_interaction_test.dart') }
  analyze = @{ executable = 'flutter'; arguments = @('analyze', '--no-pub') }
  architecture = @{ executable = 'dart'; arguments = @('--disable-dart-dev', 'scripts/check_architecture.dart') }
}
foreach ($group in $Groups) {
  $definition = $definitions[$group]
  $messages = @()
  $failure = $null
  try {
    $code = Invoke-TestProcess -Executable $definition.executable -Arguments $definition.arguments `
      -WorkingDirectory $root -TimeoutSeconds 180 -IdleTimeoutSeconds 90 `
      -Description "Recorded provider file $group" -InformationVariable messages
  } catch {
    $code = 124
    $failure = $_.Exception.Message.Replace($root, '<workspace>')
    $messages += $failure
  }
  $output = ($messages | ForEach-Object {
    $_.ToString().Replace($root, '<workspace>').Replace($root.Replace('\', '/'), '<workspace>')
  }) -join "`n"
  [IO.File]::WriteAllText((Join-Path $evidence "$group.txt"), $output, [Text.UTF8Encoding]::new($false))
  $count = [regex]::Match($output, '\+(\d+): All tests passed!')
  $result = [ordered]@{
    name = $group; exitCode = $code; failure = $failure; recordedAtUtc = [DateTime]::UtcNow.ToString('o')
    tests = if ($count.Success) { [int]$count.Groups[1].Value } else { $null }
    executable = $definition.executable; arguments = @($definition.arguments | ForEach-Object {
      $_.Replace($root, '<workspace>').Replace($root.Replace('\', '/'), '<workspace>')
    })
  }
  [IO.File]::WriteAllText((Join-Path $evidence "$group.json"), ($result | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
  if ($code -ne 0 -and $group -ne 'architecture') { throw "Recorded provider file $group failed: $code" }
}
$changedSources = @(
  git -C $root ls-files --modified -- lib rust test scripts verification
  git -C $root ls-files --others --exclude-standard -- lib rust test scripts verification
) | Sort-Object -Unique
$manifest = [ordered]@{
  recordedAtUtc = [DateTime]::UtcNow.ToString('o')
  baseCommit = (git -C $root rev-parse HEAD)
  sourceState = 'Uncommitted provider file implementation on the retained send-origin worktree; hashes cover both batches.'
  platform = [Environment]::OSVersion.VersionString
  testTimeoutSeconds = 30; batchTimeoutSeconds = 180
  providerTimeoutSeconds = 90; pickerTimeoutSeconds = 60; revalidationTimeoutSeconds = 5
  groups = @($definitions.Keys | Sort-Object | ForEach-Object {
    $resultPath = Join-Path $evidence "$_.json"
    if (Test-Path -LiteralPath $resultPath) { Get-Content -LiteralPath $resultPath -Raw | ConvertFrom-Json }
  })
  changedSources = @($changedSources | ForEach-Object {
    [ordered]@{ path = $_; sha256 = (Get-FileHash -LiteralPath (Join-Path $root $_) -Algorithm SHA256).Hash.ToLowerInvariant() }
  })
  boundaries = @(
    'Provider platform responses and admitted send-record storage are host fixtures; the desktop fallback writes a real temporary file.'
    'The unchanged native catalog remains the product store; this batch changes no Rust ABI or record format.'
    'Provider acceptance does not prove filesystem readback, power-loss durability, peer delivery or MLS admission.'
    'File retry reads the original capsule and origin under the existing logical ID; copy export does not create a send.'
    'Mobile lifecycle tests simulate controlled hidden/paused/resumed states and abandonment, not Android/iOS device execution.'
    'No new installation build, physical peer or platform capability evidence.'
  )
}
[IO.File]::WriteAllText((Join-Path $evidence 'manifest.json'), ($manifest | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
