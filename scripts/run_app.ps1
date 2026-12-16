param(
  [string]$Device = 'windows',
  [string]$Target = 'lib/main.dart',
  [switch]$Release,
  [switch]$DisableDiagnostics,
  [string[]]$FlutterArgs = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-RunAppEvent {
  param(
    [Parameter(Mandatory = $true)][string]$Phase,
    [Parameter(Mandatory = $true)][string]$Status,
    [hashtable]$Data = @{}
  )

  $payload = [ordered]@{
    time = [DateTimeOffset]::Now.ToString('o')
    component = 'run_app'
    phase = $Phase
    status = $Status
  }
  foreach ($entry in $Data.GetEnumerator()) {
    $payload[$entry.Key] = $entry.Value
  }
  Write-Host ($payload | ConvertTo-Json -Compress -Depth 4)
}

function Invoke-CheckedFlutter {
  param(
    [Parameter(Mandatory = $true)][string]$Phase,
    [Parameter(Mandatory = $true)][string[]]$Arguments
  )

  $timer = [System.Diagnostics.Stopwatch]::StartNew()
  Write-RunAppEvent -Phase $Phase -Status 'started'
  & flutter @Arguments
  $exitCode = $LASTEXITCODE
  $timer.Stop()
  if ($exitCode -ne 0) {
    Write-RunAppEvent -Phase $Phase -Status 'failed' -Data @{
      exitCode = $exitCode
      elapsedMs = $timer.ElapsedMilliseconds
    }
    throw "Flutter command failed during $Phase with exit code $exitCode."
  }
  Write-RunAppEvent -Phase $Phase -Status 'completed' -Data @{
    exitCode = $exitCode
    elapsedMs = $timer.ElapsedMilliseconds
  }
}

$root = Resolve-Path (Join-Path $PSScriptRoot '..')
$runTimer = [System.Diagnostics.Stopwatch]::StartNew()
Push-Location $root
try {
  $mode = if ($Release) { 'release' } else { 'debug' }
  $diagnosticsEnabled = -not $Release -and -not $DisableDiagnostics
  Write-RunAppEvent -Phase 'script' -Status 'started' -Data @{
    mode = $mode
    target = $Target
    deviceSpecified = $Device.Trim().Length -gt 0
    device = $Device.Trim()
    diagnosticLogsEnabled = $diagnosticsEnabled
    additionalFlutterArgCount = $FlutterArgs.Count
  }

  Invoke-CheckedFlutter -Phase 'flutter_pub_get' -Arguments @('pub', 'get')

  # Dependencies were resolved above; do not repeat that work in flutter run.
  $runArguments = @('run', '--no-pub', '-t', $Target)
  if ($Device.Trim().Length -gt 0) {
    $runArguments += @('-d', $Device.Trim())
  }
  if ($Release) {
    $runArguments += '--release'
  }
  if ($diagnosticsEnabled) {
    $runArguments += '--dart-define=CVT_ENABLE_DIAGNOSTIC_LOGS=true'
    $runArguments += '--dart-define=CVT_ENABLE_VERACRYPT_MANAGEMENT_LOGS=true'
  }
  $runArguments += $FlutterArgs

  Write-RunAppEvent -Phase 'flutter_run_configuration' -Status 'completed' -Data @{
    mode = $mode
    diagnosticLogsEnabled = $diagnosticsEnabled
    argumentCount = $runArguments.Count
  }
  Write-Host ''
  Write-Host '[run_app] Flutter keeps this terminal attached to the running app by default.'
  Write-Host '[run_app] READY: when "Flutter run key commands" / "A Dart VM Service" appears, startup has succeeded.'
  Write-Host '[run_app] Continued device logs are normal; the script completes only after you detach or quit.'
  Write-Host '[run_app] Keys: r = hot reload; R = hot restart; d = return to terminal, keep app running; q = stop app and return.'
  Write-Host ''
  Invoke-CheckedFlutter -Phase 'flutter_run' -Arguments $runArguments
  $runTimer.Stop()
  Write-RunAppEvent -Phase 'script' -Status 'completed' -Data @{
    elapsedMs = $runTimer.ElapsedMilliseconds
  }
} catch {
  $runTimer.Stop()
  Write-RunAppEvent -Phase 'script' -Status 'failed' -Data @{
    errorType = $_.Exception.GetType().Name
    elapsedMs = $runTimer.ElapsedMilliseconds
  }
  throw
} finally {
  Pop-Location
}
