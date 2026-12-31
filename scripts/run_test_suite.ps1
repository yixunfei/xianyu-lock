param(
  [ValidateSet('fast', 'full', 'slow', 'security')]
  [string]$Suite = 'fast',
  [switch]$Coverage,
  [ValidateSet('compact', 'expanded', 'json')]
  [string]$Reporter = 'compact',
  [string[]]$FlutterArgs = @(),
  [switch]$NoPub,
  [ValidateRange(0, 64)]
  [int]$Concurrency = 0,
  [ValidateRange(0, 86400)]
  [int]$TimeoutSeconds = 0,
  [ValidateRange(0, 86400)]
  [int]$IdleTimeoutSeconds = 0
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'test_process_runner.ps1')
. (Join-Path $PSScriptRoot 'test_timing_report.ps1')
. (Join-Path $PSScriptRoot 'test_coverage.ps1')

function Get-NormalizedRelativePath {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Root,
    [Parameter(Mandatory = $true)]
    [string]$Path
  )

  $prefix = (Resolve-Path -LiteralPath $Root).Path.TrimEnd('\','/') + [IO.Path]::DirectorySeparatorChar
  $fullPath = (Resolve-Path -LiteralPath $Path).Path
  if (-not $fullPath.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Test file is outside project root: $Path"
  }
  return $fullPath.Substring($prefix.Length).Replace('\', '/')
}

function Get-TestPathBatches {
  param(
    [Parameter(Mandatory = $true)]
    [string[]]$Paths,
    [Parameter(Mandatory = $true)]
    [int]$MaximumCharacters
  )

  $batches = New-Object System.Collections.Generic.List[object]
  $current = New-Object System.Collections.Generic.List[string]
  $currentCharacters = 0
  foreach ($path in $Paths) {
    $addedCharacters = $path.Length + 3
    if ($current.Count -gt 0 -and
        $currentCharacters + $addedCharacters -gt $MaximumCharacters) {
      $batches.Add([pscustomobject]@{ Paths = @($current) })
      $current = New-Object System.Collections.Generic.List[string]
      $currentCharacters = 0
    }
    if ($addedCharacters -gt $MaximumCharacters) {
      throw "Test path exceeds the command budget: $path"
    }
    $current.Add($path)
    $currentCharacters += $addedCharacters
  }
  if ($current.Count -gt 0) {
    $batches.Add([pscustomobject]@{ Paths = @($current) })
  }
  return [object[]]$batches
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$configPath = Join-Path $PSScriptRoot 'test_suites.json'
$config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
$fastConcurrency = [int]$config.fast_concurrency
if ($fastConcurrency -lt 1 -or $fastConcurrency -gt 64) {
  throw 'fast_concurrency must be between 1 and 64.'
}
$allTests = @(
  Get-ChildItem -LiteralPath (Join-Path $root 'test') -Recurse -File -Filter '*_test.dart' |
    Sort-Object FullName
)
$fastFiles = @{}
foreach ($path in $config.fast_files) {
  $normalized = $path.ToString().Replace('\', '/')
  if ($fastFiles.ContainsKey($normalized)) {
    throw "Configured fast test file is duplicated: $normalized"
  }
  $fastFiles[$normalized] = $true
}
$slowFiles = @{}
foreach ($path in $config.slow_files) {
  $normalized = $path.ToString().Replace('\', '/')
  if ($slowFiles.ContainsKey($normalized)) {
    throw "Configured slow test file is duplicated: $normalized"
  }
  $slowFiles[$normalized] = $true
}

$allRelativePaths = @{}
foreach ($testPath in $allTests) {
  $relative = Get-NormalizedRelativePath -Root $root -Path $testPath.FullName
  $allRelativePaths[$relative] = $true
  $source = [IO.File]::ReadAllText($testPath.FullName)
  $tag = [regex]::Escape($config.slow_tag)
  $tagged = $source -match ('(?m)^\s*@Tags\s*\(\s*(?:<String>\s*)?\[[^\]]*?[''"]' + $tag + '[''"]')
  if ($tagged -ne $slowFiles.ContainsKey($relative)) {
    throw "Slow tag and test_suites.json disagree: $relative (tagged=$tagged)"
  }
}
foreach ($slowPath in @($slowFiles.Keys)) {
  if (-not $allRelativePaths.ContainsKey($slowPath)) {
    throw "Configured slow test file does not exist: $slowPath"
  }
}
foreach ($fastPath in @($fastFiles.Keys)) {
  if (-not $allRelativePaths.ContainsKey($fastPath)) {
    throw "Configured fast test file does not exist: $fastPath"
  }
  if ($slowFiles.ContainsKey($fastPath)) {
    throw "Test file cannot be configured as both fast and slow: $fastPath"
  }
}

$selected = @(switch ($Suite) {
  'full' {
    @('test')
    break
  }
  'slow' {
    @($allTests | Where-Object {
        $relative = Get-NormalizedRelativePath -Root $root -Path $_.FullName
        $slowFiles.ContainsKey($relative)
      } | ForEach-Object {
        Get-NormalizedRelativePath -Root $root -Path $_.FullName
      })
    break
  }
  'fast' {
    @($fastFiles.Keys | Sort-Object)
    break
  }
  'security' {
    $patterns = @($config.security_name_patterns | ForEach-Object { $_.ToString() })
    @($allTests | Where-Object {
        $relative = Get-NormalizedRelativePath -Root $root -Path $_.FullName
        if ($slowFiles.ContainsKey($relative)) {
          return $true
        }
        foreach ($pattern in $patterns) {
          if ($_.Name -like "*$pattern*") {
            return $true
          }
        }
        return $false
      } | ForEach-Object {
        Get-NormalizedRelativePath -Root $root -Path $_.FullName
      })
    break
  }
})

if ($selected.Count -eq 0) {
  throw "Test suite '$Suite' selected no tests."
}
$duplicateSelections = @(
  $selected |
    Group-Object |
    Where-Object { $_.Count -gt 1 }
)
if ($duplicateSelections.Count -gt 0) {
  $duplicateNames = $duplicateSelections.Name -join ', '
  throw "Test suite '$Suite' selected duplicate test paths: $duplicateNames"
}

$effectiveConcurrency = $Concurrency
if ($effectiveConcurrency -eq 0) {
  $effectiveConcurrency = switch ($Suite) {
    'fast' { $fastConcurrency; break }
    default { 2; break }
  }
}
$hasExplicitConcurrency = @($FlutterArgs | Where-Object {
    $_ -eq '--concurrency' -or $_ -like '--concurrency=*'
  }).Count -gt 0
$effectiveTimeoutSeconds = $TimeoutSeconds
if ($effectiveTimeoutSeconds -eq 0) {
  $effectiveTimeoutSeconds = switch ($Suite) {
    'fast' { 900; break }
    default { 1800; break }
  }
}
$effectiveIdleTimeoutSeconds = $IdleTimeoutSeconds
if ($effectiveIdleTimeoutSeconds -eq 0) {
  $effectiveIdleTimeoutSeconds = switch ($Suite) {
    'fast' { 180; break }
    default { 300; break }
  }
}

$pathBatches = @(if ($Suite -ne 'full') {
    Get-TestPathBatches `
      -Paths $selected `
      -MaximumCharacters ([int]$config.maximum_test_command_characters)
  } else {
    [pscustomobject]@{ Paths = @() }
  })
$reportDirectory = Join-Path $root 'build/reports/tests'
New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null
$coveragePaths = New-Object System.Collections.Generic.List[string]
if ($Coverage -and @($FlutterArgs | Where-Object { $_ -match '^--coverage-path(=|$)' }).Count) {
  throw 'Use -Coverage without a custom --coverage-path for managed coverage.'
}
$eventPaths = New-Object System.Collections.Generic.List[string]
$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
try {
  Write-Output ("Running '{0}' suite with {1} test path(s) in {2} batch(es)." -f `
      $Suite, $selected.Count, $pathBatches.Count)
  for ($batchIndex = 0; $batchIndex -lt $pathBatches.Count; $batchIndex += 1) {
    $arguments = @('test')
    if ($Suite -eq 'fast') {
      $arguments += @($pathBatches[$batchIndex].Paths)
      $arguments += "--exclude-tags=$($config.slow_tag)"
    } elseif ($Suite -eq 'slow') {
      $arguments += @($pathBatches[$batchIndex].Paths)
      $arguments += "--tags=$($config.slow_tag)"
    } elseif ($Suite -eq 'security') {
      $arguments += @($pathBatches[$batchIndex].Paths)
    }
    if ($NoPub) {
      $arguments += '--no-pub'
    }
    if (-not $hasExplicitConcurrency) {
      $arguments += "--concurrency=$effectiveConcurrency"
    }
    $arguments += @('--reporter', $Reporter)
    if ($Coverage) {
      $coveragePath = Join-Path $reportDirectory ('.coverage-{0}-{1}.info' -f [guid]::NewGuid(), $batchIndex)
      $coveragePaths.Add($coveragePath)
      $arguments += @('--coverage', "--coverage-path=$coveragePath")
    }
    $eventPath = Join-Path `
      $reportDirectory `
      ('.events-{0}-{1}-{2}.jsonl' -f $Suite, $PID, $batchIndex)
    $eventPaths.Add($eventPath)
    $arguments += "--file-reporter=json:$eventPath"
    if ($FlutterArgs.Count -gt 0) {
      $arguments += $FlutterArgs
    }

    if ($Reporter -eq 'json') {
      Write-Output ('{"type":"cvtBatch","batch":' + $batchIndex + '}')
    }
    $exitCode = Invoke-TestProcess `
      -Executable 'flutter' `
      -Arguments $arguments `
      -WorkingDirectory $root `
      -TimeoutSeconds $effectiveTimeoutSeconds `
      -IdleTimeoutSeconds $effectiveIdleTimeoutSeconds `
      -Description ("Flutter '$Suite' tests batch $($batchIndex + 1)/$($pathBatches.Count)")
    if ($exitCode -ne 0) {
      throw "Flutter '$Suite' tests failed with exit code $exitCode."
    }
  }
  $stopwatch.Stop()
  if ($Coverage) {
    Merge-CvtCoverage -Paths $coveragePaths.ToArray() -Destination (Join-Path $root 'coverage/lcov.info')
  }
  $timingPath = Join-Path $reportDirectory ("$Suite-timing.json")
  Write-TestTimingReport `
    -Suite $Suite `
    -JsonEventPaths ([string[]]$eventPaths) `
    -OutputPath $timingPath `
    -ElapsedSeconds $stopwatch.Elapsed.TotalSeconds `
    -Limit ([int]$config.timing_report_limit)
  if ($Suite -eq 'fast' -and
      $stopwatch.Elapsed.TotalSeconds -gt [double]$config.fast_target_seconds) {
    throw ("Fast suite took {0:N3}s; target is {1}s." -f `
        $stopwatch.Elapsed.TotalSeconds, $config.fast_target_seconds)
  }
} finally {
  $stopwatch.Stop()
  foreach ($eventPath in @($eventPaths.ToArray()) + @($coveragePaths.ToArray())) {
    Remove-Item -LiteralPath $eventPath -Force -ErrorAction SilentlyContinue
  }
}
