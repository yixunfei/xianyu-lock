param(
  [ValidateSet('debug', 'profile')]
  [string]$BuildMode = 'profile',
  [string]$BuildName = '',
  [string]$BuildNumber = '',
  [switch]$UniversalApk,
  [switch]$FullValidation,
  [switch]$SkipValidation,
  [string[]]$FlutterArgs = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'android_apk_common.ps1')
. (Join-Path $PSScriptRoot 'test_build_provenance.ps1')

if ($FullValidation -and $SkipValidation) {
  throw 'Choose either -FullValidation or -SkipValidation, not both.'
}

$root = Get-CvtProjectRoot
$version = Get-CvtProjectVersion -ProjectRoot $root
$splitPerAbi = -not $UniversalApk

Push-Location $root
try {
  $dependencyParams = @{
    Executable = 'flutter'
    Arguments = @('pub', 'get', '--enforce-lockfile')
    Description = 'Dependency lockfile validation'
  }
  Invoke-CvtNativeChecked @dependencyParams

  if ($FullValidation) {
    & (Join-Path $PSScriptRoot 'test_all.ps1')
    if ($LASTEXITCODE -ne 0 -or -not $?) {
      throw 'Full Android test APK validation failed.'
    }
  } elseif (-not $SkipValidation) {
    $formatParams = @{
      Executable = 'dart'
      Arguments = @(
        'format',
        '--output=none',
        '--set-exit-if-changed',
        'lib',
        'test',
        'scripts'
      )
      Description = 'Dart formatting validation'
    }
    Invoke-CvtNativeChecked @formatParams

    $architectureParams = @{
      Executable = 'dart'
      Arguments = @('run', 'scripts/check_architecture.dart')
      Description = 'Architecture size and part-boundary validation'
    }
    Invoke-CvtNativeChecked @architectureParams

    $analysisParams = @{
      Executable = 'flutter'
      Arguments = @('analyze', '--no-pub')
      Description = 'Flutter static analysis'
    }
    Invoke-CvtNativeChecked @analysisParams

    & (Join-Path $PSScriptRoot 'test_fast.ps1') -NoPub
    if ($LASTEXITCODE -ne 0 -or -not $?) {
      throw 'Fast Android test APK behavior tests failed.'
    }
  }

  $buildArguments = @('build', 'apk', "--$BuildMode", '--no-pub', '--android-project-arg=cvtCommunicationRuntimeTest=true')
  if ($splitPerAbi) {
    $buildArguments += '--split-per-abi'
  }
  if (-not [string]::IsNullOrWhiteSpace($BuildName)) {
    $buildArguments += "--build-name=$($BuildName.Trim())"
  }
  if (-not [string]::IsNullOrWhiteSpace($BuildNumber)) {
    $buildArguments += "--build-number=$($BuildNumber.Trim())"
  }
  $buildArguments += $FlutterArgs

  $buildParams = @{
    Executable = 'flutter'
    Arguments = $buildArguments
    Description = "Android $BuildMode test APK build"
  }
  Initialize-CvtAndroidBuild -ProjectRoot $root
  $evidence = Get-CvtTestBuildProvenance -ProjectRoot $root -Platform android -Instance communication_test -BuildArguments $buildArguments
  Invoke-CvtNativeChecked @buildParams

  $sourceParams = @{
    ProjectRoot = $root
    BuildMode = $BuildMode
    SplitPerAbi = $splitPerAbi
  }
  $sourceArtifacts = @(Get-CvtAndroidApkSources @sourceParams)
  Assert-CvtAndroidApkSignatures -Artifacts $sourceArtifacts
  Assert-CvtAndroidTestPackage -Artifacts $sourceArtifacts

  $managedOutputRoot = Join-Path $root 'dist\android-test'
  $targetRoot = Join-Path $managedOutputRoot "$version\$BuildMode"
  $resetParams = @{
    ManagedRoot = $managedOutputRoot
    TargetPath = $targetRoot
  }
  Reset-CvtOutputDirectory @resetParams

  $copyParams = @{
    Artifacts = $sourceArtifacts
    DestinationRoot = $targetRoot
    Version = $version
    BuildMode = $BuildMode
  }
  $packagedArtifacts = @(Copy-CvtAndroidApks @copyParams)

  $markerParams = @{
    LiteralPath = (Join-Path $targetRoot 'DEVELOPMENT_BUILD.txt')
    Encoding = 'UTF8'
    Value = @(
      "This is a locally signed Android $BuildMode build for device testing.",
      'It is not a publisher-authenticated release and must not be distributed.'
    )
  }
  Set-Content @markerParams

  $manifestParams = @{
    Artifacts = $packagedArtifacts
    ManifestPath = (Join-Path $targetRoot 'SHA256SUMS.txt')
  }
  Write-CvtSha256Manifest @manifestParams
  Write-CvtTestBuildProvenance -Evidence $evidence -Artifacts $packagedArtifacts `
    -Destination (Join-Path $targetRoot 'BUILD_PROVENANCE.json')
  Write-CvtApkSizeSummary -Artifacts $packagedArtifacts
  Write-Host "Android device-test package written to $targetRoot"
} finally {
  Pop-Location
}
