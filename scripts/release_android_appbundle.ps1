param(
  [string]$BuildName = '',
  [string]$BuildNumber = '',
  [string]$ChecksumSignaturePath = '',
  [string]$ChecksumSignaturePublicKeyPath = '',
  [string]$SbomPath = '',
  [switch]$SkipBuild,
  [switch]$TrustedRelease,
  [switch]$AllowUnsignedDevelopmentRelease
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'release_common.ps1')

if ($TrustedRelease -and $AllowUnsignedDevelopmentRelease) {
  throw 'Choose either -TrustedRelease or -AllowUnsignedDevelopmentRelease, not both.'
}
if ((-not $TrustedRelease) -and (-not $AllowUnsignedDevelopmentRelease)) {
  throw 'Choose -TrustedRelease for publisher releases or -AllowUnsignedDevelopmentRelease for local development packages.'
}

$allowUnsignedPackage = $AllowUnsignedDevelopmentRelease

Invoke-CvtRelease `
  -Target 'android-appbundle' `
  -BuildName $BuildName `
  -BuildNumber $BuildNumber `
  -ChecksumSignaturePath $ChecksumSignaturePath `
  -ChecksumSignaturePublicKeyPath $ChecksumSignaturePublicKeyPath `
  -SbomPath $SbomPath `
  -SkipBuild:$SkipBuild `
  -AllowUnsignedDevelopmentRelease:$allowUnsignedPackage
