#Requires -Version 5.1

Set-StrictMode -Version Latest

function Read-TestTimingEvents {
  param(
    [Parameter(Mandatory = $true)]
    [string[]]$Paths
  )

  $events = New-Object System.Collections.Generic.List[object]
  foreach ($path in $Paths) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
      throw "Test timing input does not exist: $path"
    }
    foreach ($line in [System.IO.File]::ReadLines($path)) {
      if ([string]::IsNullOrWhiteSpace($line)) {
        continue
      }
      $events.Add(($line | ConvertFrom-Json))
    }
  }
  return [object[]]$events
}

function ConvertTo-TestTimingFacts {
  param(
    [Parameter(Mandatory = $true)]
    [object[]]$Events
  )

  $suites = @{}
  $starts = @{}
  $tests = @{}
  foreach ($event in $Events) {
    if ($event.type -eq 'suite') {
      $suites[[int]$event.suite.id] = [string]$event.suite.path
      continue
    }
    if ($event.type -eq 'testStart') {
      $id = [int]$event.test.id
      $starts[$id] = [int64]$event.time
      $tests[$id] = $event.test
      continue
    }
    if ($event.type -ne 'testDone') {
      continue
    }
    $testId = [int]$event.testID
    if (-not $starts.ContainsKey($testId) -or -not $tests.ContainsKey($testId)) {
      continue
    }
    $test = $tests[$testId]
    $isHidden = $event.PSObject.Properties.Name -contains 'hidden' -and
      [bool]$event.hidden
    if ($isHidden) {
      continue
    }
    $suiteId = [int]$test.suiteID
    if (-not $suites.ContainsKey($suiteId)) {
      continue
    }
    $suitePath = [string]$suites[$suiteId]
    $isSkipped = $event.PSObject.Properties.Name -contains 'skipped' -and
      [bool]$event.skipped
    [pscustomobject]@{
      path = $suitePath.Replace('\', '/')
      name = [string]$test.name
      durationMilliseconds = [int64]$event.time - [int64]$starts[$testId]
      result = [string]$event.result
      skipped = $isSkipped
    }
  }
}

function Write-TestTimingReport {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Suite,
    [Parameter(Mandatory = $true)]
    [string[]]$JsonEventPaths,
    [Parameter(Mandatory = $true)]
    [string]$OutputPath,
    [Parameter(Mandatory = $true)]
    [double]$ElapsedSeconds,
    [ValidateRange(1, 100)]
    [int]$Limit = 10
  )

  $facts = @(ConvertTo-TestTimingFacts -Events @(
      Read-TestTimingEvents -Paths $JsonEventPaths
    ))
  $slowEvents = @($facts | Sort-Object durationMilliseconds -Descending |
      Select-Object -First $Limit)
  $slowFiles = @($facts | Group-Object path | ForEach-Object {
      [pscustomobject]@{
        path = $_.Name
        durationMilliseconds = [int64](
          ($_.Group | Measure-Object durationMilliseconds -Sum).Sum
        )
        testCount = $_.Count
      }
    } | Sort-Object durationMilliseconds -Descending | Select-Object -First $Limit)
  $report = [ordered]@{
    schema = 'cipher-vault/test-timing/v1'
    suite = $Suite
    elapsedSeconds = [math]::Round($ElapsedSeconds, 3)
    completedTests = @($facts | Where-Object { -not $_.skipped }).Count
    slowestFiles = $slowFiles
    slowestTests = $slowEvents
  }
  $directory = Split-Path -Parent $OutputPath
  New-Item -ItemType Directory -Path $directory -Force | Out-Null
  $report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $OutputPath -Encoding utf8

  Write-Output ("Test timing report: {0}" -f $OutputPath)
  Write-Output ("Suite elapsed: {0:N3}s" -f $ElapsedSeconds)
  foreach ($file in $slowFiles) {
    Write-Output ("  file {0:N3}s {1}" -f `
        ($file.durationMilliseconds / 1000), $file.path)
  }
  foreach ($test in $slowEvents) {
    Write-Output ("  test {0:N3}s {1}" -f `
        ($test.durationMilliseconds / 1000), $test.name)
  }
}
