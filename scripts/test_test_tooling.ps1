#Requires -Version 5.1

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'test_timing_report.ps1')
. (Join-Path $PSScriptRoot 'test_coverage.ps1')
. (Join-Path $PSScriptRoot 'android_apk_common.ps1')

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
  $first = "$eventPath-first.info"
  $last = "$eventPath-last.info"
  $merged = "$eventPath-merged.info"
  try {
    [IO.File]::WriteAllLines($first, [string[]]@(
      'SF:first.dart','DA:1,1','end_of_record','SF:shared.dart','DA:2,1','end_of_record'
    ))
    [IO.File]::WriteAllLines($last, [string[]]@(
      'SF:last.dart','DA:1,0','end_of_record','SF:shared.dart','DA:2,2','end_of_record'
    ))
    Merge-CvtCoverage -Paths @($first,$last) -Destination $merged
    Merge-CvtCoverage -Paths @($last,$first) -Destination $merged
    $lines = [IO.File]::ReadAllLines($merged)
    foreach ($entry in @('SF:first.dart','SF:last.dart','SF:shared.dart','DA:2,3','LH:0')) {
      Assert-Equal -Actual ($lines -contains $entry) -Expected $true -Message "Missing $entry"
    }
  } finally {
    foreach ($part in @($first,$last,$merged)) { [IO.File]::Delete($part) }
  }

  $project = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
  $version = (Get-CvtProjectVersion -ProjectRoot $project).Split('+')
  Assert-Equal -Actual (Resolve-CvtBuildVersion -ProjectRoot $project -BuildName '2.3.4') -Expected "2.3.4+$($version[1])" -Message 'Build name was ignored.'
  Assert-Equal -Actual (Resolve-CvtBuildVersion -ProjectRoot $project -BuildNumber '99') -Expected "$($version[0])+99" -Message 'Build number was ignored.'
  Assert-Equal -Actual (Resolve-CvtBuildVersion -ProjectRoot $project -FlutterArgs @('--build-number=2','--build-name','1.0.1')) -Expected '1.0.1+2' -Message 'Flutter overrides were ignored.'
  $params = @(Get-CvtVersionedFlutterArgs -Version '2.3.4+1' -FlutterArgs @('--build-name','2.3.4','--no-pub'))
  Assert-Equal -Actual ($params -join ' ') -Expected '--build-number=1 --build-name 2.3.4 --no-pub' -Message 'Partial version overrides must preserve the build number.'
  $package = "package: name='sample' versionCode='2001' versionName='2.3.4' platformBuildVersionName='16'"
  Assert-CvtAndroidPackageVersion -PackageLine $package -Abi 'arm64-v8a' -Version '2.3.4+1'
  foreach ($invalid in @('2.3.4+2', '2.3.3+1')) {
    $rejected = $false
    try { Assert-CvtAndroidPackageVersion -PackageLine $package -Abi 'arm64-v8a' -Version $invalid }
    catch { $rejected = $true }
    Assert-Equal -Actual $rejected -Expected $true -Message 'Stale APK metadata must fail verification.'
  }
  $abis = @(Get-CvtTargetAbis -FlutterArgs @('--target-platform=android-arm64'))
  Assert-Equal -Actual ($abis -join ',') -Expected 'arm64-v8a' -Message 'Unexpected APK set.'

  Write-Output 'Test tooling self-check passed.'
} finally {
  Remove-Item -LiteralPath $eventPath -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $reportPath -Force -ErrorAction SilentlyContinue
}
