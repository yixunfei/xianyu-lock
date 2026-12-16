param(
  [string]$BuildName = '',
  [string]$BuildNumber = '',
  [string]$ChecksumSignaturePath = '',
  [string]$ChecksumSigningKeyFingerprint = '',
  [string]$ChecksumSignaturePublicKeyPath = '',
  [string]$SbomPath = '',
  [switch]$UniversalApk,
  [switch]$Obfuscate
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'release_common.ps1')

$symbolRoot = 'build\symbols\android-apk'
$optimizationArgs = @(
  '--tree-shake-icons',
  "--split-debug-info=$symbolRoot"
)
if ($Obfuscate) {
  $optimizationArgs += '--obfuscate'
}

$releaseParams = @{
  BuildName = $BuildName
  BuildNumber = $BuildNumber
  ChecksumSignaturePath = $ChecksumSignaturePath
  ChecksumSigningKeyFingerprint = $ChecksumSigningKeyFingerprint
  ChecksumSignaturePublicKeyPath = $ChecksumSignaturePublicKeyPath
  SbomPath = $SbomPath
  FlutterArgs = $optimizationArgs
  SplitAndroidApkPerAbi = (-not $UniversalApk)
}

# This entry point is intentionally publisher-only. Device-test APKs are built
# through build_android_test_apk.ps1 and never enter the formal trust pipeline.
Invoke-CvtRelease -Target 'android-apk' -AllowUnsignedDevelopmentRelease:$false @releaseParams
