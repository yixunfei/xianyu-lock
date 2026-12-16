param(
  [ValidateSet('core', 'native', 'files', 'regression', 'product', 'android', 'analyze', 'architecture')]
  [string[]]$Groups = @('core', 'native', 'files', 'regression', 'product', 'android', 'analyze', 'architecture'),
  [string]$EvidenceDirectory = '.r/security/storage_provider_recovery'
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
  core = @{ executable = 'cargo'; directory = 'rust'; arguments = @('test', '-p', 'cipher-vault-secure-comm-core', 'durable_record_store', '--', '--test-threads=1') }
  native = @{ executable = 'cargo'; directory = 'rust'; arguments = @('test', '-p', 'cipher-vault-crypto-core', 'send_catalog', '--', '--test-threads=1') }
  files = @{ executable = 'flutter'; directory = '.'; arguments = @('test', '--no-pub', '--timeout', '30s',
    'test/secure_communication/android_file_save_test.dart', 'test/secure_communication/file_verification_test.dart',
    'test/secure_communication/provider_file_send_test.dart', 'test/secure_communication/provider_file_picker_test.dart',
    'test/secure_communication/channel_file_picker_test.dart') }
  regression = @{ executable = 'flutter'; directory = '.'; arguments = @('test', '--no-pub', '--timeout', '30s',
    'test/secure_communication/send_record_persistence_test.dart', 'test/secure_communication/native_send_record_store_test.dart',
    'test/secure_communication/recorded_send_recovery_test.dart', 'test/secure_communication/channel_recovery_test.dart',
    'test/secure_communication/channel_session_test.dart', 'test/secure_communication/channel_admission_test.dart',
    'test/toolbox_save_picker_interaction_test.dart') }
  product = @{ executable = 'flutter'; directory = '.'; arguments = @('test', '--no-pub', '--timeout', '30s',
    'test/secure_communication/file_send_history_test.dart', 'test/secure_communication/file_verification_widget_test.dart',
    'test/secure_communication/product_session_flow_test.dart', 'test/secure_communication_startup_widget_test.dart',
    'test/secure_communication_page_widget_test.dart') }
  android = @{ executable = (Join-Path $root 'android/gradlew.bat'); directory = 'android'; arguments = @('--no-daemon',
    ':app:testDebugUnitTest', '--tests', 'app.vocabulary.cipher_vault_toolbox.SecureCommunicationDocumentWriterTest',
    '-x', ':app:compileFlutterBuildDebug',
    '-Ptarget=lib/main.dart', '-Ptarget-platform=android-arm64') }
  analyze = @{ executable = 'flutter'; directory = '.'; arguments = @('analyze', '--no-pub') }
  architecture = @{ executable = 'dart'; directory = '.'; arguments = @('--disable-dart-dev', 'scripts/check_architecture.dart') }
}
foreach ($group in $Groups) {
  $definition = $definitions[$group]
  $messages = @()
  $failure = $null
  try {
    $budget = if ($group -eq 'android') { 300 } else { 180 }
    $code = Invoke-TestProcess -Executable $definition.executable -Arguments $definition.arguments `
      -WorkingDirectory (Join-Path $root $definition.directory) -TimeoutSeconds $budget -IdleTimeoutSeconds 90 `
      -Description "Storage/provider recovery $group" -InformationVariable messages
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
    arguments = $definition.arguments
  }
  if ($group -eq 'android' -and $code -eq 0) {
    $report = Join-Path $root 'build/app/test-results/testDebugUnitTest/TEST-app.vocabulary.cipher_vault_toolbox.SecureCommunicationDocumentWriterTest.xml'
    [xml]$xml = Get-Content -LiteralPath $report -Raw
    $result.tests = [int]$xml.testsuite.tests
    Copy-Item -LiteralPath $report -Destination (Join-Path $evidence 'android-tests.xml')
  }
  [IO.File]::WriteAllText((Join-Path $evidence "$group.json"), ($result | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
  if ($code -ne 0 -and $group -ne 'architecture') { throw "Storage/provider recovery $group failed: $code" }
}
$sources = @(git -C $root ls-files --modified -- lib rust test android scripts
  git -C $root ls-files --others --exclude-standard -- lib rust test android scripts) | Sort-Object -Unique
$manifest = [ordered]@{
  recordedAtUtc = [DateTime]::UtcNow.ToString('o'); baseCommit = (git -C $root rev-parse HEAD)
  sourceState = 'Uncommitted storage/provider recovery on retained communication changes.'
  platform = [Environment]::OSVersion.VersionString
  groups = @($definitions.Keys | Sort-Object | ForEach-Object {
    $resultPath = Join-Path $evidence "$_.json"
    if (Test-Path -LiteralPath $resultPath) { Get-Content -LiteralPath $resultPath -Raw | ConvertFrom-Json }
  })
  sources = @($sources | ForEach-Object {
    [ordered]@{ path = $_; sha256 = (Get-FileHash -LiteralPath (Join-Path $root $_) -Algorithm SHA256).Hash.ToLowerInvariant() }
  })
  boundaries = @(
    'Core child_process is a helper and is not counted as a substantive test. Ten cases terminate a real child at explicit slot/anchor boundaries.'
    'Native catalog tests use registered device/checkpoint fixtures; crash tests use a separate file anchor. Neither establishes platform anchor or power-loss durability.'
    'Windows sharing locks and JVM temporary files are real; simulated write failures are not physical disk-full evidence.'
    'Android Kotlin and SAF/ContentResolver wiring are compiled for JVM tests, excluding the unrelated Flutter/Rust APK build task; Dart channel responses are fixtures. No connected Android device or Apple execution.'
    'Readback confirms observed ciphertext bytes only. Explicit history verification never settles uncertain sends or removes retry barriers.'
  )
}
[IO.File]::WriteAllText((Join-Path $evidence 'manifest.json'), ($manifest | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
