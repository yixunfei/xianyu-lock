param(
  [switch]$Coverage,
  [ValidateRange(1, 64)]
  [int]$Concurrency = 2,
  [ValidateRange(1, 86400)]
  [int]$TestTimeoutSeconds = 1800,
  [ValidateRange(0, 86400)]
  [int]$TestIdleTimeoutSeconds = 300
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'test_process_runner.ps1')

$script:TestAllConcurrency = $Concurrency
$script:TestAllTimeoutSeconds = $TestTimeoutSeconds
$script:TestAllIdleTimeoutSeconds = $TestIdleTimeoutSeconds

function Invoke-NativeChecked {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Executable,
    [string[]]$Arguments = @(),
    [Parameter(Mandatory = $true)]
    [string]$Description
  )

  $isFlutterTest = $Executable -eq 'flutter' -and
    $Arguments.Count -gt 0 -and
    $Arguments[0] -eq 'test'
  if ($isFlutterTest) {
    $testArguments = @($Arguments)
    $hasConcurrency = @($testArguments | Where-Object {
        $_ -eq '--concurrency' -or $_ -like '--concurrency=*'
      }).Count -gt 0
    if (-not $hasConcurrency) {
      $testArguments += "--concurrency=$script:TestAllConcurrency"
    }
    $exitCode = Invoke-TestProcess `
      -Executable $Executable `
      -Arguments $testArguments `
      -WorkingDirectory (Get-Location).Path `
      -TimeoutSeconds $script:TestAllTimeoutSeconds `
      -IdleTimeoutSeconds $script:TestAllIdleTimeoutSeconds `
      -Description $Description
    $global:LASTEXITCODE = $exitCode
  } else {
    & $Executable @Arguments
  }
  if ($LASTEXITCODE -ne 0) {
    throw "$Description failed with exit code $LASTEXITCODE."
  }
}

function Invoke-ExpectNoMatches {
  param(
    [Parameter(Mandatory = $true)]
    [string[]]$Command
  )

  $executable = $Command[0]
  $arguments = @()
  if ($Command.Length -gt 1) {
    $arguments = $Command[1..($Command.Length - 1)]
  }

  if ($executable -eq 'rg' -and -not (Get-Command 'rg' -ErrorAction SilentlyContinue)) {
    $pattern = $arguments[0]
    $globIndex = [Array]::IndexOf($arguments, '--glob')
    $glob = if ($globIndex -ge 0) { $arguments[$globIndex + 1] } else { '*' }
    $paths = if ($globIndex -ge 0) {
      $arguments[1..($globIndex - 1)]
    } else {
      $arguments[1..($arguments.Length - 1)]
    }

    $files = foreach ($path in $paths) {
      if (Test-Path -LiteralPath $path -PathType Container) {
        Get-ChildItem -LiteralPath $path -Recurse -File -Filter $glob
      } else {
        Get-Item -LiteralPath $path
      }
    }
    $matches = $files | Select-String -Pattern $pattern
    if ($matches) {
      throw "Forbidden matches found: $($Command -join ' ')"
    }
  } else {
    & $executable @arguments
    if ($LASTEXITCODE -eq 1) {
      $global:LASTEXITCODE = 0
      return
    }
    if ($LASTEXITCODE -eq 0) {
      throw "Forbidden matches found: $($Command -join ' ')"
    }
    throw "Command failed with exit code ${LASTEXITCODE}: $($Command -join ' ')"
  }
}

$root = Resolve-Path (Join-Path $PSScriptRoot '..')
Push-Location $root
try {
  & (Join-Path $PSScriptRoot 'test_test_tooling.ps1')
  if (-not $?) {
    throw 'Test tooling self-check failed.'
  }
  Invoke-NativeChecked `
    -Executable 'flutter' `
    -Arguments @('pub', 'get', '--enforce-lockfile') `
    -Description 'Dependency lockfile validation'
  Invoke-NativeChecked `
    -Executable 'dart' `
    -Arguments @(
      'format',
      '--output=none',
      '--set-exit-if-changed',
      'lib',
      'test',
      'scripts'
    ) `
    -Description 'Dart formatting validation'
  Invoke-NativeChecked `
    -Executable 'dart' `
    -Arguments @('run', 'scripts/check_architecture.dart') `
    -Description 'Architecture size and part-boundary validation'
  Invoke-NativeChecked `
    -Executable 'flutter' `
    -Arguments @('analyze', '--no-pub') `
    -Description 'Flutter static analysis'

  if ($Coverage) {
    Invoke-NativeChecked `
      -Executable 'flutter' `
      -Arguments @('test', '--no-pub', '--coverage') `
      -Description 'Flutter behavior tests with coverage'
  } else {
    Invoke-NativeChecked `
      -Executable 'flutter' `
      -Arguments @('test', '--no-pub') `
      -Description 'Flutter behavior tests'
  }

  Invoke-NativeChecked `
    -Executable 'node' `
    -Arguments @('scripts/audit_i18n_placeholders.js') `
    -Description 'Localization placeholder audit'
  Invoke-NativeChecked `
    -Executable 'node' `
    -Arguments @('scripts/maintain_i18n_catalog.js', '--limit', '20') `
    -Description 'Localization catalog audit'
  & (Join-Path $PSScriptRoot 'audit_release_security.ps1')
  if (-not $?) {
    throw 'Release security audit failed.'
  }

  Invoke-ExpectNoMatches @(
    'rg',
    'pickUiText|lookupBySourcePair|source-pair|_lifeText|_lifeCatalogPairText|_uiText|pickSleepText',
    'lib',
    'test',
    '--glob',
    '*.dart'
  )
  Invoke-ExpectNoMatches @(
    'rg',
    '\$\{|\\$[A-Za-z_][A-Za-z0-9_]*',
    'lib/l10n/catalog/app_texts.csv'
  )
} finally {
  Pop-Location
}
