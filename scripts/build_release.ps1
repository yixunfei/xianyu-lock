param(
  [ValidateSet('windows', 'android-apk', 'android-appbundle', 'linux', 'macos', 'ios')]
  [string]$Target = 'windows',
  [string]$BuildName = '',
  [string]$BuildNumber = '',
  [switch]$SkipValidation,
  [string[]]$FlutterArgs = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'android_apk_common.ps1')

function Get-HostPlatform {
  if ($env:OS -eq 'Windows_NT') {
    return 'windows'
  }
  if ($PSVersionTable.ContainsKey('Platform') -and $PSVersionTable.Platform -eq 'Unix') {
    if (Test-Path '/System/Library/CoreServices/SystemVersion.plist') {
      return 'macos'
    }
    return 'linux'
  }
  return 'unknown'
}

function Assert-Platform {
  param(
    [string]$Required,
    [string]$TargetName
  )

  $hostPlatform = Get-HostPlatform
  if ($hostPlatform -ne $Required) {
    throw "$TargetName release builds require $Required host. Current host: $hostPlatform."
  }
}

function Build-Args {
  param([string[]]$Base)

  $args = @($Base)
  if ($BuildName.Trim().Length -gt 0) {
    $args += "--build-name=$($BuildName.Trim())"
  }
  if ($BuildNumber.Trim().Length -gt 0) {
    $args += "--build-number=$($BuildNumber.Trim())"
  }
  $args += $FlutterArgs
  return $args
}

function Invoke-FlutterChecked {
  param(
    [Parameter(Mandatory = $true)]
    [string[]]$ArgsList,
    [Parameter(Mandatory = $true)]
    [string]$Description
  )

  flutter @ArgsList
  if ($LASTEXITCODE -ne 0) {
    throw "$Description failed with exit code $LASTEXITCODE."
  }
}

function Invoke-AndroidReleaseBuild {
  param(
    [string]$ProjectRoot,
    [string[]]$FlutterArgs,
    [string]$Description
  )

  Initialize-CvtAndroidBuild -ProjectRoot $ProjectRoot
  Invoke-FlutterChecked -ArgsList $FlutterArgs -Description $Description
}

function Read-PropertiesFile {
  param([string]$Path)

  $properties = @{}
  if (-not (Test-Path $Path)) {
    return $properties
  }

  foreach ($line in Get-Content -Path $Path) {
    $trimmed = $line.Trim()
    if ($trimmed.Length -eq 0 -or $trimmed.StartsWith('#')) {
      continue
    }
    $separator = $trimmed.IndexOf('=')
    if ($separator -lt 1) {
      continue
    }
    $key = $trimmed.Substring(0, $separator).Trim()
    $value = $trimmed.Substring($separator + 1).Trim()
    $properties[$key] = $value
  }

  return $properties
}

function Get-ConfiguredValue {
  param(
    [hashtable]$Properties,
    [string]$PropertyName,
    [string]$EnvironmentName
  )

  if ($Properties.ContainsKey($PropertyName)) {
    $propertyValue = [string]$Properties[$PropertyName]
    if ($propertyValue.Trim().Length -gt 0) {
      return $propertyValue.Trim()
    }
  }

  $environmentValue = [Environment]::GetEnvironmentVariable($EnvironmentName)
  if ($null -ne $environmentValue -and $environmentValue.Trim().Length -gt 0) {
    return $environmentValue.Trim()
  }

  return ''
}

function Assert-AndroidReleaseSigning {
  param([string]$ProjectRoot)

  $androidRoot = Join-Path $ProjectRoot 'android'
  $properties = Read-PropertiesFile -Path (Join-Path $androidRoot 'key.properties')
  $storeFile = Get-ConfiguredValue $properties 'storeFile' 'CVT_ANDROID_KEYSTORE'
  $storePassword = Get-ConfiguredValue $properties 'storePassword' 'CVT_ANDROID_KEYSTORE_PASSWORD'
  $keyAlias = Get-ConfiguredValue $properties 'keyAlias' 'CVT_ANDROID_KEY_ALIAS'
  $keyPassword = Get-ConfiguredValue $properties 'keyPassword' 'CVT_ANDROID_KEY_PASSWORD'

  $missing = @()
  if ($storeFile.Length -eq 0) { $missing += 'storeFile/CVT_ANDROID_KEYSTORE' }
  if ($storePassword.Length -eq 0) { $missing += 'storePassword/CVT_ANDROID_KEYSTORE_PASSWORD' }
  if ($keyAlias.Length -eq 0) { $missing += 'keyAlias/CVT_ANDROID_KEY_ALIAS' }
  if ($keyPassword.Length -eq 0) { $missing += 'keyPassword/CVT_ANDROID_KEY_PASSWORD' }

  if ($storeFile.Length -gt 0) {
    $storeFilePath = $storeFile
    if (-not [System.IO.Path]::IsPathRooted($storeFilePath)) {
      $storeFilePath = Join-Path $androidRoot $storeFilePath
    }
    if (-not (Test-Path $storeFilePath -PathType Leaf)) {
      $missing += "storeFile path not found: $storeFile"
    }
  }

  if ($missing.Count -gt 0) {
    throw "Android release signing is required. Configure android/key.properties (storeFile, storePassword, keyAlias, keyPassword) or CVT_ANDROID_KEYSTORE, CVT_ANDROID_KEYSTORE_PASSWORD, CVT_ANDROID_KEY_ALIAS, CVT_ANDROID_KEY_PASSWORD. Missing: $($missing -join ', ')"
  }
}

function Assert-PortableRustRelease {
  if ($env:RUSTC_BOOTSTRAP -and $env:RUSTC_BOOTSTRAP -ne '0') {
    throw 'General release builds require stable Rust without bootstrap overrides.'
  }
  foreach ($setting in (Get-ChildItem Env:)) {
    if ($setting.Name -match '^(RUSTFLAGS|CARGO_ENCODED_RUSTFLAGS|CARGO_BUILD_RUSTFLAGS|CARGO_TARGET_.+_RUSTFLAGS)$') {
      $flags = $setting.Value.Replace([char]31, [char]32)
      if ($flags -match 'target-cpu\s*=\s*native|target-feature\s*=\s*\S*\+avx512|curve25519_dalek_backend') {
        throw "Portable release cannot use host-specific CPU or unaudited cryptography settings in $($setting.Name)."
      }
    }
  }
}

$root = Resolve-Path (Join-Path $PSScriptRoot '..')
Push-Location $root
try {
  Assert-PortableRustRelease
  if (-not $SkipValidation) {
    & (Join-Path $PSScriptRoot 'test_all.ps1')
    if ($LASTEXITCODE -ne 0 -or -not $?) {
      throw 'Full release validation failed. Fix formatting, analysis, behavior tests, localization, or security audit failures before building.'
    }
  } else {
    flutter pub get --enforce-lockfile
    if ($LASTEXITCODE -ne 0) {
      throw "flutter pub get --enforce-lockfile failed with exit code $LASTEXITCODE."
    }
  }

  switch ($Target) {
    'windows' {
      Assert-Platform 'windows' 'Windows'
      $flutterArgs = Build-Args -Base @('build', 'windows', '--release')
      Invoke-FlutterChecked -ArgsList $flutterArgs -Description 'Windows release build'
    }
    'android-apk' {
      Assert-AndroidReleaseSigning $root
      $flutterArgs = Build-Args -Base @('build', 'apk', '--release')
      Invoke-AndroidReleaseBuild `
        -ProjectRoot $root `
        -FlutterArgs $flutterArgs `
        -Description 'Android APK release build'
    }
    'android-appbundle' {
      Assert-AndroidReleaseSigning $root
      $flutterArgs = Build-Args -Base @('build', 'appbundle', '--release')
      Invoke-AndroidReleaseBuild `
        -ProjectRoot $root `
        -FlutterArgs $flutterArgs `
        -Description 'Android App Bundle release build'
    }
    'linux' {
      Assert-Platform 'linux' 'Linux'
      $flutterArgs = Build-Args -Base @('build', 'linux', '--release')
      Invoke-FlutterChecked -ArgsList $flutterArgs -Description 'Linux release build'
    }
    'macos' {
      Assert-Platform 'macos' 'macOS'
      $flutterArgs = Build-Args -Base @('build', 'macos', '--release')
      Invoke-FlutterChecked -ArgsList $flutterArgs -Description 'macOS release build'
    }
    'ios' {
      Assert-Platform 'macos' 'iOS'
      $flutterArgs = Build-Args -Base @(
        'build',
        'ios',
        '--release'
      )
      Invoke-FlutterChecked -ArgsList $flutterArgs -Description 'iOS release build'
    }
  }
} finally {
  Pop-Location
}
