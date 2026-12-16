param(
  [ValidateSet('fast', 'full', 'slow', 'security')]
  [string]$Suite = 'full',
  [ValidateRange(1, 100)]
  [int]$Top = 20,
  [ValidateRange(0, 64)]
  [int]$Concurrency = 0,
  [ValidateRange(0, 86400)]
  [int]$TimeoutSeconds = 0,
  [ValidateRange(0, 86400)]
  [int]$IdleTimeoutSeconds = 0,
  [string[]]$FlutterArgs = @(),
  [switch]$NoPub
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$suites = @{}
$testSuites = @{}
$testNames = @{}
$testStarts = @{}
$suiteFirst = @{}
$suiteLast = @{}
$testDurations = New-Object System.Collections.Generic.List[object]
$failureDetails = New-Object System.Collections.Generic.List[object]
$completed = 0
$failed = 0
$wall = [System.Diagnostics.Stopwatch]::StartNew()

$runnerExitCode = 0
$runnerFailed = $false
try {
  & (Join-Path $PSScriptRoot 'run_test_suite.ps1') `
    -Suite $Suite `
    -Reporter json `
    -Concurrency $Concurrency `
    -TimeoutSeconds $TimeoutSeconds `
    -IdleTimeoutSeconds $IdleTimeoutSeconds `
    -FlutterArgs $FlutterArgs `
    -NoPub:$NoPub 2>&1 6>&1 | ForEach-Object {
    try {
      $event = $_.ToString() | ConvertFrom-Json -ErrorAction Stop
    } catch {
      return
    }
    if ($event.type -eq 'suite') {
      $suites[[string]$event.suite.id] = [string]$event.suite.path
      return
    }
    if ($event.type -eq 'testStart') {
      $testId = [string]$event.test.id
      $suiteId = [string]$event.test.suiteID
      $testSuites[$testId] = $suiteId
      $testNames[$testId] = [string]$event.test.name
      $testStarts[$testId] = [int64]$event.time
      if (-not $suiteFirst.ContainsKey($suiteId)) {
        $suiteFirst[$suiteId] = [int64]$event.time
      }
      return
    }
    if ($event.type -ne 'testDone') {
      return
    }

    $completed += 1
    if ($event.result -eq 'failure' -or $event.result -eq 'error') {
      $failed += 1
      $failedTestId = [string]$event.testID
      $failureDetails.Add([PSCustomObject]@{
          Test = if ($testNames.ContainsKey($failedTestId)) {
            $testNames[$failedTestId]
          } else {
            $failedTestId
          }
          Error = if ($event.PSObject.Properties.Name -contains 'error') {
            [string]$event.error
          } else {
            ''
          }
          Stack = if ($event.PSObject.Properties.Name -contains 'stackTrace') {
            [string]$event.stackTrace
          } else {
            ''
          }
        })
    }
    $testId = [string]$event.testID
    if (-not $testSuites.ContainsKey($testId)) {
      return
    }
    $suiteId = $testSuites[$testId]
    $suiteLast[$suiteId] = [int64]$event.time
    $seconds = ([int64]$event.time - [int64]$testStarts[$testId]) / 1000.0
    $testDurations.Add([PSCustomObject]@{
        Seconds = [math]::Round($seconds, 3)
        File = Split-Path -Leaf $suites[$suiteId]
        Test = $testNames[$testId]
      })
    }
  $lastExitCodeVariable = Get-Variable `
    -Name LASTEXITCODE `
    -ValueOnly `
    -ErrorAction SilentlyContinue
  if ($null -ne $lastExitCodeVariable) {
    $runnerExitCode = [int]$lastExitCodeVariable
  }
} catch {
  $runnerFailed = $true
  [Console]::Error.WriteLine($_.Exception.Message)
}

$wall.Stop()
$suiteDurations = foreach ($suiteId in $suiteLast.Keys) {
  [PSCustomObject]@{
    Seconds = [math]::Round(
      ([int64]$suiteLast[$suiteId] - [int64]$suiteFirst[$suiteId]) / 1000.0,
      3
    )
    File = Split-Path -Leaf $suites[$suiteId]
  }
}

Write-Output 'Slowest test-file windows (concurrent; do not sum):'
$suiteDurations |
  Sort-Object Seconds -Descending |
  Select-Object -First $Top |
  Format-Table -AutoSize
Write-Output 'Slowest individual test events:'
$testDurations |
  Where-Object { -not $_.Test.StartsWith('loading ') } |
  Sort-Object Seconds -Descending |
  Select-Object -First $Top |
  Format-Table -Wrap -AutoSize
if ($failureDetails.Count -gt 0) {
  Write-Output 'Failure details:'
  foreach ($failure in $failureDetails) {
    Write-Output ("- " + $failure.Test)
    if (-not [string]::IsNullOrWhiteSpace($failure.Error)) {
      Write-Output ('  ' + $failure.Error)
    }
    if (-not [string]::IsNullOrWhiteSpace($failure.Stack)) {
      Write-Output ('  ' + $failure.Stack.Trim())
    }
  }
}
Write-Output "Suite: $Suite"
Write-Output "Completed events: $completed"
Write-Output "Failed events: $failed"
Write-Output ("Wall seconds: {0:N2}" -f $wall.Elapsed.TotalSeconds)

if ($runnerFailed -or $runnerExitCode -ne 0 -or $failed -ne 0) {
  exit 1
}
