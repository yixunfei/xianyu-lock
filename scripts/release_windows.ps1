param(
  [string]$BuildName = '',
  [string]$BuildNumber = '',
  [string]$ChecksumSignaturePath = '',
  [string]$ChecksumSignaturePublicKeyPath = '',
  [string]$SbomPath = '',
  [switch]$SkipBuild,
  [switch]$AllowUnsignedDevelopmentRelease
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'release_common.ps1')

Invoke-CvtRelease `
  -Target 'windows' `
  -BuildName $BuildName `
  -BuildNumber $BuildNumber `
  -ChecksumSignaturePath $ChecksumSignaturePath `
  -ChecksumSignaturePublicKeyPath $ChecksumSignaturePublicKeyPath `
  -SbomPath $SbomPath `
  -SkipBuild:$SkipBuild `
  -AllowUnsignedDevelopmentRelease:$AllowUnsignedDevelopmentRelease
