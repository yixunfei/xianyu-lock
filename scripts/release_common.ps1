Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:ReleaseScriptRoot = $PSScriptRoot

function Set-ReleaseTextParam {
  param(
    [Parameter(Mandatory = $true)]
    [hashtable]$Params,
    [Parameter(Mandatory = $true)]
    [string]$Name,
    [string]$Value
  )

  if ($null -eq $Value -or $Value.Trim().Length -eq 0) {
    return
  }
  $Params[$Name] = $Value.Trim()
}

function Invoke-CvtRelease {
  param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('windows', 'android-apk', 'android-appbundle', 'linux', 'macos', 'ios')]
    [string]$Target,
    [string]$BuildName = '',
    [string]$BuildNumber = '',
    [string]$ChecksumSignaturePath = '',
    [string]$ChecksumSigningKeyFingerprint = '',
    [string]$ChecksumSignaturePublicKeyPath = '',
    [string]$SbomPath = '',
    [string[]]$FlutterArgs = @(),
    [switch]$SkipBuild,
    [switch]$SplitAndroidApkPerAbi,
    [switch]$AllowUnsignedDevelopmentRelease
  )

  $releaseParams = @{
    Task = 'release'
    Target = $Target
  }
  Set-ReleaseTextParam `
    -Params $releaseParams `
    -Name 'BuildName' `
    -Value $BuildName
  Set-ReleaseTextParam `
    -Params $releaseParams `
    -Name 'BuildNumber' `
    -Value $BuildNumber
  Set-ReleaseTextParam `
    -Params $releaseParams `
    -Name 'ChecksumSignaturePath' `
    -Value $ChecksumSignaturePath
  Set-ReleaseTextParam `
    -Params $releaseParams `
    -Name 'ChecksumSigningKeyFingerprint' `
    -Value $ChecksumSigningKeyFingerprint
  Set-ReleaseTextParam `
    -Params $releaseParams `
    -Name 'ChecksumSignaturePublicKeyPath' `
    -Value $ChecksumSignaturePublicKeyPath
  Set-ReleaseTextParam `
    -Params $releaseParams `
    -Name 'SbomPath' `
    -Value $SbomPath

  if ($SkipBuild) {
    $releaseParams['SkipBuild'] = $true
  }
  if ($FlutterArgs.Count -gt 0) {
    $releaseParams['FlutterArgs'] = $FlutterArgs
  }
  if ($SplitAndroidApkPerAbi) {
    $releaseParams['SplitAndroidApkPerAbi'] = $true
  }
  if ($AllowUnsignedDevelopmentRelease) {
    $releaseParams['AllowUnsignedDevelopmentRelease'] = $true
  }

  & (Join-Path $script:ReleaseScriptRoot 'cvt.ps1') @releaseParams
}
