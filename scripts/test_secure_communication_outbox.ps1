param(
  [ValidateSet('native', 'journal', 'schema', 'history', 'workflow', 'product', 'analyze', 'architecture')]
  [string[]]$Groups = @('native', 'journal', 'schema', 'history', 'workflow', 'product', 'analyze', 'architecture'),
  [string]$EvidenceDirectory = '.r/security/outbox_history'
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
  native = @{ executable = 'cargo'; directory = (Join-Path $root 'rust'); arguments = @('test', '-p', 'cipher-vault-crypto-core', 'durable_job', '--', '--test-threads=1') }
  journal = @{ executable = 'cargo'; directory = (Join-Path $root 'rust'); arguments = @('test', '-p', 'cipher-vault-crypto-core', 'durable_session_job::command', '--', '--test-threads=1') }
  schema = @{ executable = 'cargo'; directory = (Join-Path $root 'rust'); arguments = @('test', '-p', 'secure-communication-durable-provider-probe', '--lib', 'schema::tests', '--', '--test-threads=1') }
  history = @{ executable = 'flutter'; directory = $root; arguments = @('test', '--no-pub', '--timeout', '30s',
    'test/secure_communication/outbox_history_test.dart',
    'test/secure_communication/outbox_history_controls_test.dart',
    'test/secure_communication/product_outbox_history_test.dart',
    "--dart-define=OUTBOX_VISUAL_DIR=$($evidence.Replace('\', '/'))") }
  workflow = @{ executable = 'flutter'; directory = $root; arguments = @('test', '--no-pub', '--timeout', '30s',
    'test/secure_communication/durable_job_boundary_test.dart',
    'test/secure_communication/durable_session_use_cases_test.dart',
    'test/secure_communication/send_origin_test.dart') }
  product = @{ executable = 'flutter'; directory = $root; arguments = @('test', '--no-pub', '--timeout', '30s',
    'test/secure_communication/product_session_flow_test.dart', 'test/secure_communication/product_pairing_flow_test.dart',
    'test/secure_communication_startup_widget_test.dart', 'test/secure_communication_page_widget_test.dart',
    'test/secure_communication/mailbox_inbox_recovery_test.dart', 'test/secure_communication/provider_file_send_test.dart') }
  analyze = @{ executable = 'flutter'; directory = $root; arguments = @('analyze', '--no-pub') }
  architecture = @{ executable = 'dart'; directory = $root; arguments = @('--disable-dart-dev', 'scripts/check_architecture.dart') }
}
foreach ($group in $Groups) {
  $definition = $definitions[$group]
  foreach ($testPath in @($definition.arguments | Where-Object { $_.StartsWith('test/') })) {
    if (-not (Test-Path -LiteralPath (Join-Path $root $testPath) -PathType Leaf)) {
      throw "Test entry does not exist: $testPath"
    }
  }
  $messages = @()
  $failure = $null
  try {
    $code = Invoke-TestProcess -Executable $definition.executable -Arguments $definition.arguments `
      -WorkingDirectory $definition.directory -TimeoutSeconds 180 -IdleTimeoutSeconds 90 `
      -Description "Outbox history $group" -InformationVariable messages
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
  if ($code -ne 0 -and $group -ne 'architecture') { throw "Outbox history $group failed: $code" }
}
$sources = @(
  git -C $root ls-files --modified -- lib rust test scripts verification
  git -C $root ls-files --others --exclude-standard -- lib rust test scripts verification
) | Sort-Object -Unique
$manifest = [ordered]@{
  recordedAtUtc = [DateTime]::UtcNow.ToString('o'); baseCommit = (git -C $root rev-parse HEAD)
  sourceState = 'Uncommitted outbox history on retained send-origin, provider-file and mailbox-inbox batches.'
  platform = [Environment]::OSVersion.VersionString
  testTimeoutSeconds = 30; batchTimeoutSeconds = 180; idleTimeoutSeconds = 90
  groups = @($definitions.Keys | Sort-Object | ForEach-Object {
    $resultPath = Join-Path $evidence "$_.json"
    if (Test-Path -LiteralPath $resultPath) { Get-Content -LiteralPath $resultPath -Raw | ConvertFrom-Json }
  })
  changedSources = @($sources | ForEach-Object {
    [ordered]@{ path = $_; sha256 = (Get-FileHash -LiteralPath (Join-Path $root $_) -Algorithm SHA256).Hash.ToLowerInvariant() }
  })
  boundaries = @(
    'Native tests use registered host fixtures and real encrypted provider files; no physical device or power-loss evidence.'
    'Recorded time is the local wall clock at first command staging, not a trusted timestamp or remote delivery time.'
    'Command outcomes use the v1 format.'
    'History reads only metadata and exact committed ciphertext; no mutation, encryption or automatic send is authorized.'
    'Existing command capacity remains 256 per provider and 16 MiB; list pages are bounded at 32 entries.'
    'Channel capabilities and installation builds are not promoted.'
  )
}
[IO.File]::WriteAllText((Join-Path $evidence 'manifest.json'), ($manifest | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
