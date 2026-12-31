Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-CvtProjectRoot {
  return (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
}

function Get-CvtProjectVersion {
  param(
    [Parameter(Mandatory = $true)]
    [string]$ProjectRoot
  )

  $pubspecPath = Join-Path $ProjectRoot 'pubspec.yaml'
  $pubspec = Get-Content -LiteralPath $pubspecPath -Raw
  $match = [regex]::Match($pubspec, '(?m)^version:\s*([^\s]+)')
  if (-not $match.Success) {
    throw "pubspec.yaml version is missing: $pubspecPath"
  }
  return $match.Groups[1].Value.Trim()
}

function Get-CvtFlutterOption {
  param([string[]]$Arguments, [string]$Name)
  $value = $null
  for ($i = 0; $i -lt $Arguments.Count; $i++) {
    $item = $Arguments[$i]
    if ($item -ceq "--$Name") {
      $i++
      if ($i -ge $Arguments.Count) { throw "Missing --$Name value." }
      $candidate = $Arguments[$i]
    } elseif ($item.StartsWith("--$Name=", [StringComparison]::Ordinal)) {
      $candidate = $item.Substring($Name.Length + 3)
    } else { continue }
    if ($null -ne $value -or [string]::IsNullOrWhiteSpace($candidate)) {
      throw "Empty or duplicate --$Name option."
    }
    $value = $candidate
  }
  return $value
}

function Resolve-CvtBuildVersion {
  param([string]$ProjectRoot, [string]$BuildName = '', [string]$BuildNumber = '',
        [string[]]$FlutterArgs = @())
  $parts = (Get-CvtProjectVersion -ProjectRoot $ProjectRoot).Split('+')
  $name = Get-CvtFlutterOption -Arguments $FlutterArgs -Name 'build-name'
  $number = Get-CvtFlutterOption -Arguments $FlutterArgs -Name 'build-number'
  if (($name -and $BuildName.Trim()) -or ($number -and $BuildNumber.Trim())) {
    throw 'Specify each version component only once.'
  }
  if (-not $name) { $name = $BuildName.Trim() }
  if (-not $number) { $number = $BuildNumber.Trim() }
  if (-not $name) { $name = $parts[0] }
  if (-not $number -and $parts.Count -gt 1) { $number = $parts[1] }
  if ($name -notmatch '^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$' -or $number -notmatch '^[1-9]\d*$') {
    throw 'Expected a valid build name and a positive numeric build number.'
  }
  return "$name+$number"
}

function Get-CvtTargetAbis {
  param([string[]]$FlutterArgs = @())
  if (@($FlutterArgs | Where-Object { $_ -match '^--(no-)?split-per-abi(=|$)' }).Count) {
    throw 'Choose APK splitting with the packaging switch, not FlutterArgs.'
  }
  $mapping = [ordered]@{
    'android-arm' = 'armeabi-v7a'
    'android-arm64' = 'arm64-v8a'
    'android-x64' = 'x86_64'
  }
  $platforms = Get-CvtFlutterOption -Arguments $FlutterArgs -Name 'target-platform'
  if (-not $platforms) { return @($mapping.Values) }
  $seen = @{}
  foreach ($platform in $platforms.Split(',')) {
    if (-not $mapping.Contains($platform) -or $seen.ContainsKey($platform)) {
      throw "Unsupported or duplicate Android target: $platform"
    }
    $seen[$platform] = $true
    $mapping[$platform]
  }
}

function Get-CvtVersionedFlutterArgs {
  param([string]$Version, [string[]]$FlutterArgs = @())
  # Desktop Flutter does not inherit a build number when only a name is set.
  $parts = $Version.Split('+')
  if (-not (Get-CvtFlutterOption -Arguments $FlutterArgs -Name 'build-name')) {
    "--build-name=$($parts[0])"
  }
  if (-not (Get-CvtFlutterOption -Arguments $FlutterArgs -Name 'build-number')) {
    "--build-number=$($parts[1])"
  }
  $FlutterArgs
}

function Assert-CvtAndroidPackageVersion {
  param([string]$PackageLine, [string]$Abi, [string]$Version)
  $parts = $Version.Split('+')
  $offsets = @{ 'universal'=0; 'armeabi-v7a'=1000; 'arm64-v8a'=2000; 'x86_64'=4000 }
  if (-not $offsets.ContainsKey($Abi) -or
      $PackageLine -cnotmatch "^package: .*?\bversionCode='(\d+)' .*?\bversionName='([^']+)'") {
    throw "Cannot read Android package version for $Abi."
  }
  if ($Matches[2] -cne $parts[0] -or [long]$Matches[1] -ne ([long]$parts[1] + $offsets[$Abi])) {
    throw "Android package metadata does not match $Version for $Abi."
  }
}

function Assert-CvtApkVersion {
  param([object[]]$Artifacts, [string]$Version)
  $aapt = Get-CvtAndroidSdkTool -ToolName 'aapt2'
  foreach ($artifact in $Artifacts) {
    $metadata = @(& $aapt dump badging $artifact.Path)
    if ($LASTEXITCODE -ne 0 -or $metadata.Count -eq 0) {
      throw "Cannot read APK version: $($artifact.Path)"
    }
    Assert-CvtAndroidPackageVersion -PackageLine $metadata[0] -Abi $artifact.Abi -Version $Version
  }
}

function Assert-CvtAppBundleVersion {
  param([string]$Path, [string]$Version)
  # aapt2 reads the protobuf manifest if it is at the root of the archive.
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $manifestArchive = [IO.Path]::GetTempFileName()
  try {
    $bundle = [IO.Compression.ZipFile]::OpenRead($Path)
    try {
      $entry = $bundle.GetEntry('base/manifest/AndroidManifest.xml')
      if ($null -eq $entry) { throw 'Missing base manifest in App Bundle.' }
      $stream = [IO.File]::OpenWrite($manifestArchive)
      try {
        $archive = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Create)
      } catch { $stream.Dispose(); throw }
      try {
        $target = $archive.CreateEntry('AndroidManifest.xml').Open()
        try {
          $source = $entry.Open()
          try { $source.CopyTo($target) } finally { $source.Dispose() }
        } finally { $target.Dispose() }
      } finally { $archive.Dispose() }
    } finally { $bundle.Dispose() }
    Assert-CvtApkVersion -Artifacts @([pscustomobject]@{ Abi='universal'; Path=$manifestArchive }) -Version $Version
  } finally { [IO.File]::Delete($manifestArchive) }
}

function Assert-CvtWindowsVersion {
  param([string]$Path, [string]$Version)
  if ((Get-Item -LiteralPath $Path).VersionInfo.ProductVersion -cne $Version) {
    throw "Windows executable version does not match $Version."
  }
}

function Invoke-CvtNativeChecked {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Executable,
    [string[]]$Arguments = @(),
    [Parameter(Mandatory = $true)]
    [string]$Description
  )

  & $Executable @Arguments
  if ($LASTEXITCODE -ne 0) {
    throw "$Description failed with exit code $LASTEXITCODE."
  }
}

function Get-CvtAndroidSdkTool {
  param(
    [Parameter(Mandatory = $true)]
    [string]$ToolName
  )

  $command = Get-Command $ToolName -ErrorAction SilentlyContinue
  if ($null -ne $command) {
    return $command.Source
  }

  $sdkRoots = @()
  foreach ($environmentName in @('ANDROID_HOME', 'ANDROID_SDK_ROOT')) {
    $environmentValue = [Environment]::GetEnvironmentVariable($environmentName)
    if (-not [string]::IsNullOrWhiteSpace($environmentValue)) {
      $sdkRoots += $environmentValue.Trim()
    }
  }
  if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
    $sdkRoots += (Join-Path $env:LOCALAPPDATA 'Android\Sdk')
  }

  $candidateNames = @($ToolName)
  if ($env:OS -eq 'Windows_NT') {
    $candidateNames += "$ToolName.bat"
    $candidateNames += "$ToolName.exe"
  }

  foreach ($sdkRoot in ($sdkRoots | Select-Object -Unique)) {
    $buildToolsRoot = Join-Path $sdkRoot 'build-tools'
    if (-not (Test-Path -LiteralPath $buildToolsRoot -PathType Container)) {
      continue
    }
    $buildToolDirectories = Get-ChildItem -LiteralPath $buildToolsRoot -Directory |
      Sort-Object -Property Name -Descending
    foreach ($buildToolDirectory in $buildToolDirectories) {
      foreach ($candidateName in $candidateNames) {
        $candidatePath = Join-Path $buildToolDirectory.FullName $candidateName
        if (Test-Path -LiteralPath $candidatePath -PathType Leaf) {
          return (Resolve-Path -LiteralPath $candidatePath).Path
        }
      }
    }
  }

  throw "Android SDK tool '$ToolName' was not found."
}

function Get-CvtAndroidApkSources {
  param(
    [Parameter(Mandatory = $true)]
    [string]$ProjectRoot,
    [Parameter(Mandatory = $true)]
    [ValidateSet('debug', 'profile', 'release')]
    [string]$BuildMode,
    [switch]$SplitPerAbi,
    [string[]]$TargetAbis = @('armeabi-v7a', 'arm64-v8a', 'x86_64')
  )

  $outputRoot = Join-Path $ProjectRoot 'build\app\outputs\flutter-apk'
  if (-not (Test-Path -LiteralPath $outputRoot -PathType Container)) {
    throw "Flutter APK output directory not found: $outputRoot"
  }

  if (-not $SplitPerAbi) {
    $universalPath = Join-Path $outputRoot "app-$BuildMode.apk"
    if (-not (Test-Path -LiteralPath $universalPath -PathType Leaf)) {
      throw "Universal Android APK not found: $universalPath"
    }
    return ,([pscustomobject]@{
        Abi = 'universal'
        Path = (Resolve-Path -LiteralPath $universalPath).Path
      })
  }

  $artifacts = @()
  foreach ($abi in $TargetAbis) {
    $apkPath = Join-Path $outputRoot "app-$abi-$BuildMode.apk"
    if (-not (Test-Path -LiteralPath $apkPath -PathType Leaf)) {
      throw "Split Android APK not found for ABI '$abi': $apkPath"
    }
    $artifacts += [pscustomobject]@{
      Abi = $abi
      Path = (Resolve-Path -LiteralPath $apkPath).Path
    }
  }
  return $artifacts
}

function Assert-CvtAndroidApkSignatures {
  param(
    [Parameter(Mandatory = $true)]
    [object[]]$Artifacts
  )

  $apksigner = Get-CvtAndroidSdkTool -ToolName 'apksigner'
  foreach ($artifact in $Artifacts) {
    & $apksigner verify --verbose $artifact.Path
    if ($LASTEXITCODE -ne 0) {
      throw "Android APK signature verification failed: $($artifact.Path)"
    }
  }
}

function Stop-CvtAndroidGradleDaemons {
  param(
    [Parameter(Mandatory = $true)]
    [string]$ProjectRoot
  )

  $androidRoot = Join-Path $ProjectRoot 'android'
  $gradlewPath = Join-Path $androidRoot 'gradlew.bat'
  if (-not (Test-Path -LiteralPath $gradlewPath -PathType Leaf)) {
    throw "Android Gradle wrapper not found: $gradlewPath"
  }

  Push-Location $androidRoot
  try {
    & $gradlewPath --stop
    if ($LASTEXITCODE -ne 0) {
      throw "Stopping Android Gradle daemons failed with exit code $LASTEXITCODE."
    }
  } finally {
    Pop-Location
  }
}

function Clear-CvtAndroidKotlinBuildCaches {
  param(
    [Parameter(Mandatory = $true)]
    [string]$ProjectRoot
  )

  $buildRoot = Join-Path $ProjectRoot 'build'
  if (-not (Test-Path -LiteralPath $buildRoot -PathType Container)) {
    return
  }

  $buildFullPath = [System.IO.Path]::GetFullPath($buildRoot).TrimEnd(
    [System.IO.Path]::DirectorySeparatorChar,
    [System.IO.Path]::AltDirectorySeparatorChar
  )
  $buildPrefix = $buildFullPath + [System.IO.Path]::DirectorySeparatorChar
  $cacheSearchParams = @{
    LiteralPath = $buildFullPath
    Directory = $true
    Recurse = $true
    Filter = 'cacheable'
    ErrorAction = 'SilentlyContinue'
  }
  $cacheRoots = @(Get-ChildItem @cacheSearchParams)

  foreach ($cacheRoot in $cacheRoots) {
    $cacheFullPath = [System.IO.Path]::GetFullPath($cacheRoot.FullName)
    if (-not $cacheFullPath.StartsWith(
        $buildPrefix,
        [System.StringComparison]::OrdinalIgnoreCase
      )) {
      throw "Refusing to clean cache outside build directory: $cacheFullPath"
    }
    Remove-Item -LiteralPath $cacheFullPath -Recurse -Force
  }
}

function Initialize-CvtAndroidBuild {
  param(
    [Parameter(Mandatory = $true)]
    [string]$ProjectRoot
  )

  Stop-CvtAndroidGradleDaemons -ProjectRoot $ProjectRoot
  Clear-CvtAndroidKotlinBuildCaches -ProjectRoot $ProjectRoot
}

function Reset-CvtOutputDirectory {
  param(
    [Parameter(Mandatory = $true)]
    [string]$ManagedRoot,
    [Parameter(Mandatory = $true)]
    [string]$TargetPath
  )

  $managedFullPath = [System.IO.Path]::GetFullPath($ManagedRoot).TrimEnd(
    [System.IO.Path]::DirectorySeparatorChar,
    [System.IO.Path]::AltDirectorySeparatorChar
  )
  $targetFullPath = [System.IO.Path]::GetFullPath($TargetPath)
  $managedPrefix = $managedFullPath + [System.IO.Path]::DirectorySeparatorChar
  if (-not $targetFullPath.StartsWith(
      $managedPrefix,
      [System.StringComparison]::OrdinalIgnoreCase
    )) {
    throw "Refusing to reset output outside managed root: $targetFullPath"
  }

  if (Test-Path -LiteralPath $targetFullPath) {
    Remove-Item -LiteralPath $targetFullPath -Recurse -Force
  }
  New-Item -ItemType Directory -Path $targetFullPath -Force | Out-Null
}

function Copy-CvtAndroidApks {
  param(
    [Parameter(Mandatory = $true)]
    [object[]]$Artifacts,
    [Parameter(Mandatory = $true)]
    [string]$DestinationRoot,
    [Parameter(Mandatory = $true)]
    [string]$Version,
    [Parameter(Mandatory = $true)]
    [string]$BuildMode
  )

  $copiedArtifacts = @()
  foreach ($artifact in $Artifacts) {
    $fileName = 'cipher_vault_toolbox_{0}_{1}_{2}.apk' -f
      $Version,
      $BuildMode,
      $artifact.Abi
    $destinationPath = Join-Path $DestinationRoot $fileName
    Copy-Item -LiteralPath $artifact.Path -Destination $destinationPath -Force
    $copiedArtifacts += [pscustomobject]@{
      Abi = $artifact.Abi
      Path = (Resolve-Path -LiteralPath $destinationPath).Path
    }
  }
  return $copiedArtifacts
}

function Write-CvtSha256Manifest {
  param(
    [Parameter(Mandatory = $true)]
    [object[]]$Artifacts,
    [Parameter(Mandatory = $true)]
    [string]$ManifestPath
  )

  $lines = foreach ($artifact in $Artifacts) {
    $hash = Get-FileHash -Algorithm SHA256 -LiteralPath $artifact.Path
    '{0}  {1}' -f
      $hash.Hash.ToLowerInvariant(),
      [System.IO.Path]::GetFileName($artifact.Path)
  }
  Set-Content -LiteralPath $ManifestPath -Value $lines -Encoding UTF8
}

function Write-CvtApkSizeSummary {
  param(
    [Parameter(Mandatory = $true)]
    [object[]]$Artifacts
  )

  foreach ($artifact in $Artifacts) {
    $file = Get-Item -LiteralPath $artifact.Path
    $sizeMiB = [math]::Round($file.Length / 1MB, 2)
    Write-Host ("[{0}] {1} MiB - {2}" -f $artifact.Abi, $sizeMiB, $file.FullName)
  }
}
