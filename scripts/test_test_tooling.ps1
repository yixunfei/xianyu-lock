#Requires -Version 5.1

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'test_timing_report.ps1')

function Assert-Equal {
  param(
    [Parameter(Mandatory = $true)]
    [object]$Actual,
    [Parameter(Mandatory = $true)]
    [object]$Expected,
    [Parameter(Mandatory = $true)]
    [string]$Message
  )

  if ($Actual -ne $Expected) {
    throw "$Message Expected '$Expected', received '$Actual'."
  }
}

$eventPath = [System.IO.Path]::GetTempFileName()
$reportPath = "$eventPath-report.json"
try {
  [System.IO.File]::WriteAllLines($eventPath, [string[]]@(
      '{"type":"suite","suite":{"id":0,"path":"test/example_test.dart"},"time":0}',
      '{"type":"testStart","test":{"id":1,"name":"visible","suiteID":0},"time":10}',
      '{"type":"testDone","testID":1,"result":"success","skipped":false,"hidden":false,"time":25}',
      '{"type":"testStart","test":{"id":2,"name":"loader","suiteID":0},"time":30}',
      '{"type":"testDone","testID":2,"result":"success","hidden":true,"time":50}'
    ))

  Write-TestTimingReport `
    -Suite 'self-test' `
    -JsonEventPaths ([string[]]@($eventPath)) `
    -OutputPath $reportPath `
    -ElapsedSeconds 0.05 `
    -Limit 5 | Out-Null

  $report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
  Assert-Equal -Actual $report.schema -Expected 'cipher-vault/test-timing/v1' `
    -Message 'Timing report schema mismatch.'
  Assert-Equal -Actual $report.completedTests -Expected 1 `
    -Message 'Hidden events must not count as completed tests.'
  Assert-Equal -Actual $report.slowestFiles.Count -Expected 1 `
    -Message 'Expected one visible test file.'
  Assert-Equal -Actual $report.slowestTests[0].name -Expected 'visible' `
    -Message 'Visible event was not retained.'
  Write-Output 'Test tooling self-check passed.'
} finally {
  Remove-Item -LiteralPath $eventPath -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $reportPath -Force -ErrorAction SilentlyContinue
}
