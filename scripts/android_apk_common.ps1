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
    [switch]$SplitPerAbi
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
  foreach ($abi in @('armeabi-v7a', 'arm64-v8a', 'x86_64')) {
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
