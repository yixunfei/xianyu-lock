param(
  [ValidateSet('windows', 'android-apk', 'android-appbundle', 'linux', 'macos', 'ios')]
  [string]$Target = 'windows',
  [switch]$SkipBuild,
  [string]$BuildName = '',
  [string]$BuildNumber = '',
  [string]$ChecksumSignaturePath = '',
  [string]$ChecksumSigningKeyFingerprint = '',
  [string]$ChecksumSignaturePublicKeyPath = '',
  [string]$SbomPath = '',
  [string[]]$FlutterArgs = @(),
  [switch]$SplitAndroidApkPerAbi,
  [switch]$AllowUnsignedDevelopmentRelease
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'android_apk_common.ps1')
. (Join-Path $PSScriptRoot 'release_publication.ps1')

function Get-CvtMacBundle {
  param([string]$Directory)
  $name = (Get-Content -LiteralPath 'macos/Flutter/ephemeral/.app_filename' -Raw -Encoding utf8).Trim()
  if ($name -notmatch '^[^/\\]+\.app$') { throw 'Invalid macOS build product name.' }
  $bundle = Join-Path $Directory $name
  if (-not (Test-Path -LiteralPath $bundle -PathType Container)) { throw "Missing macOS app: $bundle" }
  return $bundle
}

function Assert-CvtAppleVersion {
  param([string]$Bundle, [string]$Version, [switch]$Mac)
  $directory = if ($Mac) { Join-Path $Bundle 'Contents' } else { $Bundle }
  $plist = Join-Path $directory 'Info.plist'
  $values = @{}
  foreach ($key in @('CFBundleShortVersionString', 'CFBundleVersion', 'CFBundleExecutable')) {
    $values[$key] = & /usr/libexec/PlistBuddy -c "Print :$key" $plist
    if ($LASTEXITCODE -ne 0) { throw "Cannot read $key from $plist." }
  }
  $bin = if ($Mac) { Join-Path $directory 'MacOS' } else { $directory }
  if (($values.CFBundleShortVersionString + '+' + $values.CFBundleVersion) -cne $Version -or
      -not (Test-Path -LiteralPath (Join-Path $bin $values.CFBundleExecutable) -PathType Leaf)) {
    throw "Apple bundle does not match $Version."
  }
}

function Get-GitReleaseIdentity {
  $head = (& git rev-parse HEAD).Trim()
  if ($LASTEXITCODE -ne 0 -or $head -notmatch '^[0-9a-f]{40}$') {
    throw 'Formal release packaging requires a valid Git HEAD.'
  }
  $tree = (& git rev-parse 'HEAD^{tree}').Trim()
  if ($LASTEXITCODE -ne 0 -or $tree -notmatch '^[0-9a-f]{40}$') {
    throw 'Formal release packaging requires a valid Git tree.'
  }
  return @{
    Head = $head
    Tree = $tree
  }
}

function Assert-CleanReleaseSource {
  param(
    [Parameter(Mandatory = $true)]
    [hashtable]$ExpectedIdentity
  )

  $status = @(& git status --porcelain=v1 --untracked-files=all)
  if ($LASTEXITCODE -ne 0) {
    throw 'Formal release packaging could not inspect the Git worktree.'
  }
  if ($status.Count -ne 0) {
    throw 'Formal release packaging requires a clean Git worktree.'
  }
  $actual = Get-GitReleaseIdentity
  if ($actual.Head -ne $ExpectedIdentity.Head -or $actual.Tree -ne $ExpectedIdentity.Tree) {
    throw 'Release source changed after validation; refusing to package artifacts.'
  }
}

function Write-BuildProvenance {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [Parameter(Mandatory = $true)]
    [string]$Target,
    [Parameter(Mandatory = $true)]
    [string]$Version,
    [Parameter(Mandatory = $true)]
    [hashtable]$SourceIdentity
  )

  $flutterVersion = (& flutter --version --machine | Out-String).Trim()
  if ($LASTEXITCODE -ne 0 -or $flutterVersion.Length -eq 0) {
    throw 'Flutter toolchain provenance could not be collected.'
  }
  Push-Location (Join-Path $PSScriptRoot '../rust')
  try {
    $rustCompiler = (& rustc -vV | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $rustCompiler.Length -eq 0) {
      throw 'Rust compiler provenance could not be collected.'
    }
  } finally {
    Pop-Location
  }
  $document = [ordered]@{
    schema = 'cipher-vault-toolbox-build-provenance-v1'
    target = $Target
    version = $Version
    gitHead = $SourceIdentity.Head
    gitTree = $SourceIdentity.Tree
    cargoLockSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath 'rust/Cargo.lock').Hash.ToLowerInvariant()
    pubspecSha256 = (Get-FileHash -Algorithm SHA256 -Path 'pubspec.yaml').Hash.ToLowerInvariant()
    lockfileSha256 = (Get-FileHash -Algorithm SHA256 -Path 'pubspec.lock').Hash.ToLowerInvariant()
    flutter = ($flutterVersion | ConvertFrom-Json)
    rustc = $rustCompiler
  }
  $document | ConvertTo-Json -Depth 8 | Set-Content -Path $Path -Encoding UTF8
}

function Copy-RequiredItem {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [Parameter(Mandatory = $true)]
    [string]$Destination
  )

  if (-not (Test-Path $Path)) {
    throw "Release artifact not found: $Path"
  }
  Copy-Item -Path $Path -Destination $Destination -Recurse -Force
}

function Compress-Directory {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [Parameter(Mandatory = $true)]
    [string]$Destination
  )

  if (Test-Path $Destination) {
    Remove-Item -Path $Destination -Force
  }
  Compress-Archive -Path (Join-Path $Path '*') -DestinationPath $Destination
}

function Get-RelativePath {
  param(
    [Parameter(Mandatory = $true)]
    [string]$BasePath,
    [Parameter(Mandatory = $true)]
    [string]$Path
  )

  $baseFullPath = (Resolve-Path $BasePath).Path.TrimEnd(
    [System.IO.Path]::DirectorySeparatorChar,
    [System.IO.Path]::AltDirectorySeparatorChar
  )
  $pathFullPath = (Resolve-Path $Path).Path
  $baseUri = [Uri]($baseFullPath + [System.IO.Path]::DirectorySeparatorChar)
  $pathUri = [Uri]$pathFullPath
  return [Uri]::UnescapeDataString(
    $baseUri.MakeRelativeUri($pathUri).ToString()
  )
}

function Write-Sha256Manifest {
  param(
    [Parameter(Mandatory = $true)]
    [string]$ManifestPath,
    [Parameter(Mandatory = $true)]
    [string[]]$ArtifactPaths,
    [Parameter(Mandatory = $true)]
    [string]$BasePath,
    [string]$PublishedPrefix
  )

  $lines = @()
  foreach ($artifactPath in $ArtifactPaths) {
    if (-not (Test-Path $artifactPath -PathType Leaf)) {
      throw "Release artifact not found for checksum: $artifactPath"
    }
    $hash = Get-FileHash -Algorithm SHA256 -Path $artifactPath
    $relativePath = Get-RelativePath -BasePath $BasePath -Path $artifactPath
    $lines += "$($hash.Hash.ToLowerInvariant())  $PublishedPrefix/$relativePath"
  }

  if ($lines.Count -eq 0) {
    throw 'No release artifacts were provided for SHA256 manifest generation.'
  }
  Set-Content -Path $ManifestPath -Value $lines -Encoding UTF8
}

function Get-ReleasePathSetting {
  param(
    [string]$Value,
    [string]$EnvironmentName
  )

  if ($null -ne $Value -and $Value.Trim().Length -gt 0) {
    return $Value.Trim()
  }

  $environmentValue = [Environment]::GetEnvironmentVariable($EnvironmentName)
  if ($null -ne $environmentValue -and $environmentValue.Trim().Length -gt 0) {
    return $environmentValue.Trim()
  }

  return ''
}

function Get-RequiredReleaseSetting {
  param([string]$EnvironmentName)

  $value = [Environment]::GetEnvironmentVariable($EnvironmentName)
  if ($null -eq $value -or $value.Trim().Length -eq 0) {
    throw "Trusted release requires $EnvironmentName."
  }
  return $value.Trim()
}

function Resolve-ReleaseInputFile {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [Parameter(Mandatory = $true)]
    [string]$Label
  )

  $candidate = $Path
  if (-not [System.IO.Path]::IsPathRooted($candidate)) {
    $candidate = Join-Path (Get-Location) $candidate
  }
  if (-not (Test-Path $candidate -PathType Leaf)) {
    throw "$Label not found: $Path"
  }
  return (Resolve-Path $candidate).Path
}

function Assert-WindowsAuthenticode {
  param([string]$TargetRoot)

  $expectedThumbprint = (Get-RequiredReleaseSetting `
    -EnvironmentName 'CVT_RELEASE_WINDOWS_CERT_THUMBPRINT').Replace(' ', '').ToUpperInvariant()
  $appRoot = Join-Path $TargetRoot 'app'
  $peFiles = @(Get-ChildItem -Path $appRoot -Include '*.exe', '*.dll' -File -Recurse)
  if ($peFiles.Count -eq 0) {
    throw 'Windows release package does not contain PE files to verify.'
  }

  foreach ($pe in $peFiles) {
    $signature = Get-AuthenticodeSignature -FilePath $pe.FullName
    if ($signature.Status -ne 'Valid') {
      throw "Windows PE file is not Authenticode signed with a valid signature: $($pe.Name) ($($signature.Status))"
    }
    $actualThumbprint = $signature.SignerCertificate.Thumbprint.Replace(' ', '').ToUpperInvariant()
    if ($actualThumbprint -ne $expectedThumbprint) {
      throw "Windows PE file is signed by an unexpected certificate: $($pe.Name)"
    }
  }
}

function Get-AndroidBuildTool {
  param([string]$ToolName)

  $command = Get-Command $ToolName -ErrorAction SilentlyContinue
  if ($null -ne $command) {
    return $command.Source
  }

  $sdkRoots = @()
  foreach ($environmentName in @('ANDROID_HOME', 'ANDROID_SDK_ROOT')) {
    $environmentValue = [Environment]::GetEnvironmentVariable($environmentName)
    if ($null -ne $environmentValue -and $environmentValue.Trim().Length -gt 0) {
      $sdkRoots += $environmentValue.Trim()
    }
  }
  if ($null -ne $env:LOCALAPPDATA -and $env:LOCALAPPDATA.Trim().Length -gt 0) {
    $sdkRoots += (Join-Path $env:LOCALAPPDATA 'Android\Sdk')
  }

  $candidateNames = @($ToolName)
  if ($env:OS -eq 'Windows_NT') {
    $candidateNames += "$ToolName.bat"
    $candidateNames += "$ToolName.exe"
  }

  foreach ($sdkRoot in ($sdkRoots | Select-Object -Unique)) {
    $buildToolsRoot = Join-Path $sdkRoot 'build-tools'
    if (-not (Test-Path $buildToolsRoot -PathType Container)) {
      continue
    }
    $buildToolDirs = Get-ChildItem -Path $buildToolsRoot -Directory |
      Sort-Object -Property Name -Descending
    foreach ($buildToolDir in $buildToolDirs) {
      foreach ($candidateName in $candidateNames) {
        $candidatePath = Join-Path $buildToolDir.FullName $candidateName
        if (Test-Path $candidatePath -PathType Leaf) {
          return (Resolve-Path $candidatePath).Path
        }
      }
    }
  }

  return ''
}

function Get-AndroidSignerDigest {
  $value = Get-RequiredReleaseSetting -EnvironmentName 'CVT_RELEASE_ANDROID_CERT_SHA256'
  if ($value -notmatch '^(?:[0-9a-fA-F]{64}|(?:[0-9a-fA-F]{2}:){31}[0-9a-fA-F]{2})$') {
    throw 'Expected a complete SHA-256 certificate fingerprint.'
  }
  return $value.Replace(':', '').ToUpperInvariant()
}

function Assert-AndroidApkSignature {
  param([string]$ArtifactPath)

  $expectedDigest = Get-AndroidSignerDigest
  $apksigner = Get-AndroidBuildTool -ToolName 'apksigner'
  if ($apksigner.Length -eq 0) {
    throw 'apksigner is required to verify Android APK release signatures.'
  }

  $output = & $apksigner verify --verbose --print-certs $ArtifactPath 2>&1
  if ($LASTEXITCODE -ne 0) {
    throw "Android APK signature verification failed: $ArtifactPath"
  }
  $signers = @($output | ForEach-Object {
    if ("$_" -cmatch '^Signer #[0-9]+ certificate SHA-256 digest: ([0-9a-fA-F]{64})$') {
      $Matches[1].ToUpperInvariant()
    }
  })
  if ($signers.Count -ne 1 -or $signers[0] -cne $expectedDigest) {
    throw 'Android APK signer certificate digest does not match CVT_RELEASE_ANDROID_CERT_SHA256.'
  }
}

function Assert-AndroidAppBundleSignature {
  param([string]$ArtifactPath)

  $expectedDigest = Get-AndroidSignerDigest
  $jarsignerCommand = Get-Command 'jarsigner' -ErrorAction SilentlyContinue
  if ($null -eq $jarsignerCommand) {
    throw 'jarsigner is required to verify Android App Bundle signatures.'
  }

  & $jarsignerCommand.Source -verify -certs $ArtifactPath
  if ($LASTEXITCODE -ne 0) {
    throw "Android App Bundle signature verification failed: $ArtifactPath"
  }
  & java (Join-Path $PSScriptRoot 'VerifyBundleSigner.java') $ArtifactPath $expectedDigest
  if ($LASTEXITCODE -ne 0) {
    throw 'Android App Bundle payload signer verification failed.'
  }
}

function Assert-MacosNotarizedApp {
  param([string]$TargetRoot)

  $expectedTeamId = Get-RequiredReleaseSetting `
    -EnvironmentName 'CVT_RELEASE_APPLE_TEAM_ID'
  $appPath = Get-CvtMacBundle -Directory $TargetRoot
  if (-not (Test-Path $appPath -PathType Container)) {
    throw "macOS app bundle not found: $appPath"
  }
  if (-not (Get-Command 'codesign' -ErrorAction SilentlyContinue)) {
    throw 'codesign is required to verify macOS release signatures.'
  }
  if (-not (Get-Command 'xcrun' -ErrorAction SilentlyContinue)) {
    throw 'xcrun is required to verify macOS notarization.'
  }

  & codesign --verify --deep --strict $appPath
  if ($LASTEXITCODE -ne 0) {
    throw 'macOS app bundle code signature verification failed.'
  }
  $signatureDetails = & codesign -dv --verbose=4 $appPath 2>&1
  $teams = @($signatureDetails | ForEach-Object { if ("$_" -clike 'TeamIdentifier=*') { "$_" } })
  if ($LASTEXITCODE -ne 0 -or $expectedTeamId -cnotmatch '^[A-Z0-9]{10}$' -or
      $teams.Count -ne 1 -or $teams[0] -cne "TeamIdentifier=$expectedTeamId") {
    throw 'macOS app bundle TeamIdentifier does not match CVT_RELEASE_APPLE_TEAM_ID.'
  }
  & xcrun stapler validate $appPath
  if ($LASTEXITCODE -ne 0) {
    throw 'macOS app bundle is not stapled with a valid notarization ticket.'
  }
}

function Assert-IosCodesign {
  param([string]$TargetRoot)

  $expectedTeamId = Get-RequiredReleaseSetting `
    -EnvironmentName 'CVT_RELEASE_APPLE_TEAM_ID'
  $appPath = Join-Path $TargetRoot 'Runner.app'
  if (-not (Test-Path $appPath -PathType Container)) {
    throw "iOS app bundle not found: $appPath"
  }
  if (-not (Get-Command 'codesign' -ErrorAction SilentlyContinue)) {
    throw 'codesign is required to verify iOS release signatures.'
  }

  & codesign --verify --deep --strict $appPath
  if ($LASTEXITCODE -ne 0) {
    throw 'iOS app bundle code signature verification failed.'
  }
  $signatureDetails = & codesign -dv --verbose=4 $appPath 2>&1
  $teams = @($signatureDetails | ForEach-Object { if ("$_" -clike 'TeamIdentifier=*') { "$_" } })
  if ($LASTEXITCODE -ne 0 -or $expectedTeamId -cnotmatch '^[A-Z0-9]{10}$' -or
      $teams.Count -ne 1 -or $teams[0] -cne "TeamIdentifier=$expectedTeamId") {
    throw 'iOS app bundle TeamIdentifier does not match CVT_RELEASE_APPLE_TEAM_ID.'
  }
}

function Assert-LinuxChecksumOnlyTrustAccepted {
  $acknowledgement = [Environment]::GetEnvironmentVariable(
    'CVT_RELEASE_LINUX_CHECKSUM_ONLY_OK'
  )
  if ($null -eq $acknowledgement -or
      @('1', 'true', 'yes') -notcontains $acknowledgement.Trim().ToLowerInvariant()) {
    throw 'Linux trusted releases currently rely on the signed SHA256 manifest as the publisher root. Set CVT_RELEASE_LINUX_CHECKSUM_ONLY_OK=true to acknowledge this target policy, or use -AllowUnsignedDevelopmentRelease.'
  }
}

function Assert-TargetPublisherTrust {
  param(
    [string]$Target,
    [string]$TargetRoot,
    [string[]]$ReleaseArtifacts,
    [switch]$AllowUnsignedDevelopmentRelease
  )

  if ($AllowUnsignedDevelopmentRelease) {
    switch ($Target) {
      'android-apk' {
        $apkArtifacts = @(
          $ReleaseArtifacts |
            Where-Object { [System.IO.Path]::GetExtension($_) -eq '.apk' }
        )
        if ($apkArtifacts.Count -eq 0) {
          throw 'Android APK release packaging did not produce any APK artifacts.'
        }
        foreach ($apkArtifact in $apkArtifacts) {
          Assert-AndroidApkSignature -ArtifactPath $apkArtifact
        }
      }
      'android-appbundle' {
        Assert-AndroidAppBundleSignature -ArtifactPath $ReleaseArtifacts[0]
      }
    }
    return
  }

  switch ($Target) {
    'windows' {
      Assert-WindowsAuthenticode -TargetRoot $TargetRoot
    }
    'android-apk' {
      $apkArtifacts = @(
        $ReleaseArtifacts |
          Where-Object { [System.IO.Path]::GetExtension($_) -eq '.apk' }
      )
      if ($apkArtifacts.Count -eq 0) {
        throw 'Android APK release packaging did not produce any APK artifacts.'
      }
      foreach ($apkArtifact in $apkArtifacts) {
        Assert-AndroidApkSignature -ArtifactPath $apkArtifact
      }
    }
    'android-appbundle' {
      Assert-AndroidAppBundleSignature -ArtifactPath $ReleaseArtifacts[0]
    }
    'linux' {
      Assert-LinuxChecksumOnlyTrustAccepted
    }
    'macos' {
      Assert-MacosNotarizedApp -TargetRoot $TargetRoot
    }
    'ios' {
      Assert-IosCodesign -TargetRoot $TargetRoot
    }
  }
}

function Assert-DetachedChecksumSignature {
  param(
    [string]$ManifestPath,
    [string]$SignaturePath,
    [string]$PublicKeyPath,
    [string]$ExpectedFingerprint
  )

  if (-not (Test-Path $ManifestPath -PathType Leaf)) {
    throw "SHA256 manifest is missing before signature verification: $ManifestPath"
  }

  $gpgCommand = Get-Command 'gpg' -ErrorAction SilentlyContinue
  if ($null -eq $gpgCommand) {
    throw 'gpg is required to verify the detached SHA256 manifest signature.'
  }

  $gpgHome = Join-Path ([System.IO.Path]::GetTempPath()) (
    "cvt-gpg-$([Guid]::NewGuid().ToString('N'))"
  )
  New-Item -ItemType Directory -Path $gpgHome -Force | Out-Null
  $previousGpgHome = $env:GNUPGHOME
  try {
    $env:GNUPGHOME = $gpgHome
    & $gpgCommand.Source --batch --import $PublicKeyPath
    if ($LASTEXITCODE -ne 0) {
      throw "Failed to import checksum signature public key: $PublicKeyPath"
    }
    $fingerprintOutput = & $gpgCommand.Source --batch --with-colons --fingerprint
    $normalizedExpectedFingerprint = $ExpectedFingerprint.Replace(' ', '').ToUpperInvariant()
    $fingerprintLines = $fingerprintOutput | Where-Object {
      $_ -like 'fpr:*'
    }
    $fingerprintMatched = $false
    foreach ($line in $fingerprintLines) {
      $parts = $line.Split(':')
      if ($parts.Count -gt 9 -and
          $parts[9].Replace(' ', '').ToUpperInvariant() -eq $normalizedExpectedFingerprint) {
        $fingerprintMatched = $true
      }
    }
    if (-not $fingerprintMatched) {
      throw 'Checksum signature public key fingerprint does not match CVT_RELEASE_CHECKSUM_SIGNATURE_FINGERPRINT.'
    }
    & $gpgCommand.Source `
      --batch `
      --trust-model always `
      --verify `
      $SignaturePath `
      $ManifestPath
    if ($LASTEXITCODE -ne 0) {
      throw 'Detached SHA256 manifest signature verification failed.'
    }
  } finally {
    $env:GNUPGHOME = $previousGpgHome
    Remove-Item -Path $gpgHome -Recurse -Force -ErrorAction SilentlyContinue
  }
}

function Assert-PublisherTrustPreflight {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Target,
    [string]$ChecksumSignaturePath,
    [string]$ChecksumSigningKeyFingerprint,
    [string]$ChecksumSignaturePublicKeyPath,
    [string]$SbomPath
  )

  $signatureParams = @{
    Value = $ChecksumSignaturePath
    EnvironmentName = 'CVT_RELEASE_CHECKSUM_SIGNATURE'
  }
  $signatureSetting = Get-ReleasePathSetting @signatureParams
  $signingKeyParams = @{
    Value = $ChecksumSigningKeyFingerprint
    EnvironmentName = 'CVT_RELEASE_CHECKSUM_SIGNING_KEY_FINGERPRINT'
  }
  $signingKeySetting = Get-ReleasePathSetting @signingKeyParams
  if ($signatureSetting.Length -gt 0 -and $signingKeySetting.Length -gt 0) {
    throw 'Choose a checksum signing key or an external checksum signature, not both.'
  }
  if ($signatureSetting.Length -eq 0 -and $signingKeySetting.Length -eq 0) {
    throw 'Publisher release requires ChecksumSigningKeyFingerprint/CVT_RELEASE_CHECKSUM_SIGNING_KEY_FINGERPRINT or ChecksumSignaturePath/CVT_RELEASE_CHECKSUM_SIGNATURE.'
  }

  $publicKeyParams = @{
    Value = $ChecksumSignaturePublicKeyPath
    EnvironmentName = 'CVT_RELEASE_CHECKSUM_SIGNATURE_PUBLIC_KEY'
  }
  $publicKeySetting = Get-ReleasePathSetting @publicKeyParams
  if ($publicKeySetting.Length -eq 0) {
    throw 'Publisher release requires ChecksumSignaturePublicKeyPath/CVT_RELEASE_CHECKSUM_SIGNATURE_PUBLIC_KEY.'
  }
  $resolvePublicKeyParams = @{
    Path = $publicKeySetting
    Label = 'Checksum signature public key'
  }
  Resolve-ReleaseInputFile @resolvePublicKeyParams | Out-Null

  $sbomParams = @{
    Value = $SbomPath
    EnvironmentName = 'CVT_RELEASE_SBOM'
  }
  $sbomSetting = Get-ReleasePathSetting @sbomParams
  if ($sbomSetting.Length -eq 0) {
    throw 'Publisher release requires SbomPath/CVT_RELEASE_SBOM.'
  }
  Resolve-ReleaseInputFile -Path $sbomSetting -Label 'SBOM' | Out-Null

  $expectedFingerprint = Get-RequiredReleaseSetting -EnvironmentName 'CVT_RELEASE_CHECKSUM_SIGNATURE_FINGERPRINT'
  if ($signingKeySetting.Length -gt 0) {
    $normalizedSigningKey = $signingKeySetting.Replace(':', '').Replace(' ', '')
    $normalizedExpected = $expectedFingerprint.Replace(':', '').Replace(' ', '')
    if ($normalizedSigningKey -notmatch '^[0-9A-Fa-f]{40}([0-9A-Fa-f]{24})?$' -or
        $normalizedSigningKey -ne $normalizedExpected) {
      throw 'Checksum signing key fingerprint is invalid or does not match the pinned release fingerprint.'
    }
  } else {
    $resolveSignatureParams = @{
      Path = $signatureSetting
      Label = 'Detached SHA256 manifest signature'
    }
    Resolve-ReleaseInputFile @resolveSignatureParams | Out-Null
  }

  if (-not (Get-Command 'gpg' -ErrorAction SilentlyContinue)) {
    throw 'gpg is required before publisher release validation and packaging.'
  }
  if ($Target -in @('android-apk', 'android-appbundle')) {
    Get-AndroidSignerDigest | Out-Null
  }
}

function New-DetachedChecksumSignature {
  param(
    [Parameter(Mandatory = $true)]
    [string]$ManifestPath,
    [Parameter(Mandatory = $true)]
    [string]$DestinationPath,
    [Parameter(Mandatory = $true)]
    [string]$SigningKeyFingerprint,
    [Parameter(Mandatory = $true)]
    [string]$ExpectedFingerprint
  )

  $normalizedSigningFingerprint = $SigningKeyFingerprint.Replace(
    ':',
    ''
  ).Replace(' ', '').ToUpperInvariant()
  $normalizedExpectedFingerprint = $ExpectedFingerprint.Replace(
    ':',
    ''
  ).Replace(' ', '').ToUpperInvariant()
  if ($normalizedSigningFingerprint -notmatch '^[0-9A-F]{40}([0-9A-F]{24})?$') {
    throw 'Checksum signing key fingerprint must contain 40 or 64 hexadecimal characters.'
  }
  if ($normalizedSigningFingerprint -ne $normalizedExpectedFingerprint) {
    throw 'Checksum signing key fingerprint does not match the pinned release fingerprint.'
  }

  $gpg = Get-Command 'gpg' -ErrorAction SilentlyContinue
  if ($null -eq $gpg) {
    throw 'gpg is required to sign the release checksum manifest.'
  }
  $gpgArguments = @(
    '--batch',
    '--yes',
    '--local-user',
    $normalizedSigningFingerprint,
    '--output',
    $DestinationPath,
    '--detach-sign',
    $ManifestPath
  )
  & $gpg.Source @gpgArguments
  if ($LASTEXITCODE -ne 0) {
    throw 'GPG failed to sign the release checksum manifest.'
  }
  if (-not (Test-Path -LiteralPath $DestinationPath -PathType Leaf) -or
      (Get-Item -LiteralPath $DestinationPath).Length -eq 0) {
    throw 'GPG did not produce a detached checksum signature.'
  }
}

function Copy-ReleaseTrustArtifacts {
  param(
    [string]$TargetRoot,
    [string]$ManifestPath,
    [string]$ChecksumSignaturePath,
    [string]$ChecksumSigningKeyFingerprint,
    [string]$ChecksumSignaturePublicKeyPath,
    [string]$PackagedSbomPath,
    [switch]$AllowUnsignedDevelopmentRelease
  )

  if ($AllowUnsignedDevelopmentRelease) {
    Set-Content `
      -Path (Join-Path $TargetRoot 'UNSIGNED_DEVELOPMENT_RELEASE.txt') `
      -Encoding UTF8 `
      -Value @(
        'This package was produced with -AllowUnsignedDevelopmentRelease.',
        'It is not a publisher-authenticated release and must not be distributed as a trusted build.'
      )
    return
  }

  $signatureSettingParams = @{
    Value = $ChecksumSignaturePath
    EnvironmentName = 'CVT_RELEASE_CHECKSUM_SIGNATURE'
  }
  $signatureSetting = Get-ReleasePathSetting @signatureSettingParams
  $signingKeySettingParams = @{
    Value = $ChecksumSigningKeyFingerprint
    EnvironmentName = 'CVT_RELEASE_CHECKSUM_SIGNING_KEY_FINGERPRINT'
  }
  $signingKeySetting = Get-ReleasePathSetting @signingKeySettingParams
  if ($signatureSetting.Length -gt 0 -and $signingKeySetting.Length -gt 0) {
    throw 'Choose a checksum signing key or an external checksum signature, not both.'
  }

  $publicKeySettingParams = @{
    Value = $ChecksumSignaturePublicKeyPath
    EnvironmentName = 'CVT_RELEASE_CHECKSUM_SIGNATURE_PUBLIC_KEY'
  }
  $signaturePublicKeySetting = Get-ReleasePathSetting @publicKeySettingParams
  $expectedFingerprint = Get-RequiredReleaseSetting -EnvironmentName `
    'CVT_RELEASE_CHECKSUM_SIGNATURE_FINGERPRINT'

  $missing = @()
  if ($signatureSetting.Length -eq 0 -and $signingKeySetting.Length -eq 0) {
    $missing += 'ChecksumSigningKeyFingerprint/CVT_RELEASE_CHECKSUM_SIGNING_KEY_FINGERPRINT or ChecksumSignaturePath/CVT_RELEASE_CHECKSUM_SIGNATURE'
  }
  if ($signaturePublicKeySetting.Length -eq 0) {
    $missing += 'ChecksumSignaturePublicKeyPath/CVT_RELEASE_CHECKSUM_SIGNATURE_PUBLIC_KEY'
  }
  if ($PackagedSbomPath.Trim().Length -eq 0 -or -not (Test-Path $PackagedSbomPath -PathType Leaf)) {
    $missing += 'packaged SBOM'
  }
  if ($missing.Count -gt 0) {
    throw "Publisher trust artifacts are required for release packaging. Missing: $($missing -join ', '). Use -AllowUnsignedDevelopmentRelease only for local unsigned development packages."
  }

  $publicKeyParams = @{
    Path = $signaturePublicKeySetting
    Label = 'Checksum signature public key'
  }
  $signaturePublicKeyPath = Resolve-ReleaseInputFile @publicKeyParams
  $packagedSignaturePath = Join-Path $TargetRoot 'SHA256SUMS.txt.sig'
  if ($signingKeySetting.Length -gt 0) {
    $signingParams = @{
      ManifestPath = $ManifestPath
      DestinationPath = $packagedSignaturePath
      SigningKeyFingerprint = $signingKeySetting
      ExpectedFingerprint = $expectedFingerprint
    }
    New-DetachedChecksumSignature @signingParams
    $signatureToVerifyPath = $packagedSignaturePath
  } else {
    $externalSignatureParams = @{
      Path = $signatureSetting
      Label = 'Detached SHA256 manifest signature'
    }
    $externalSignaturePath = Resolve-ReleaseInputFile @externalSignatureParams
    $signatureToVerifyPath = $externalSignaturePath
  }

  $verifySignatureParams = @{
    ManifestPath = $ManifestPath
    SignaturePath = $signatureToVerifyPath
    PublicKeyPath = $signaturePublicKeyPath
    ExpectedFingerprint = $expectedFingerprint
  }
  Assert-DetachedChecksumSignature @verifySignatureParams
  if ($signingKeySetting.Length -eq 0) {
    $copySignatureParams = @{
      LiteralPath = $signatureToVerifyPath
      Destination = $packagedSignaturePath
      Force = $true
    }
    Copy-Item @copySignatureParams
  }

  if (-not (Test-Path $ManifestPath -PathType Leaf)) {
    throw "SHA256 manifest is missing after trust artifact copy: $ManifestPath"
  }
}

$root = Resolve-Path (Join-Path $PSScriptRoot '..')
Push-Location $root
try {
  if ($SplitAndroidApkPerAbi -and $Target -ne 'android-apk') {
    throw '-SplitAndroidApkPerAbi is supported only for the android-apk target.'
  }

  $version = Resolve-CvtBuildVersion -ProjectRoot $root -BuildName $BuildName -BuildNumber $BuildNumber -FlutterArgs $FlutterArgs
  if ($Target -eq 'android-apk') {
    $targetAbis = @(Get-CvtTargetAbis -FlutterArgs $FlutterArgs)
  }
  $sourceIdentity = $null
  if (-not $AllowUnsignedDevelopmentRelease) {
    if ($SkipBuild) {
      throw '-SkipBuild is forbidden for publisher-authenticated releases; rebuild and validate in this packaging invocation.'
    }
    $sourceIdentity = Get-GitReleaseIdentity
    Assert-CleanReleaseSource -ExpectedIdentity $sourceIdentity
    $trustPreflightParams = @{
      Target = $Target
      ChecksumSignaturePath = $ChecksumSignaturePath
      ChecksumSigningKeyFingerprint = $ChecksumSigningKeyFingerprint
      ChecksumSignaturePublicKeyPath = $ChecksumSignaturePublicKeyPath
      SbomPath = $SbomPath
    }
    Assert-PublisherTrustPreflight @trustPreflightParams
    & python (Join-Path $PSScriptRoot 'check_security_exceptions.py')
    $exceptionStatus = $LASTEXITCODE
    & python (Join-Path $PSScriptRoot 'verify_release_inventory.py') openssl-support 'rust/Cargo.lock'
    $opensslStatus = $LASTEXITCODE
    Push-Location (Join-Path $root 'rust')
    try {
      & cargo deny check advisories licenses
      $dependencyStatus = $LASTEXITCODE
    } finally { Pop-Location }
    if ($exceptionStatus -ne 0 -or $opensslStatus -ne 0 -or $dependencyStatus -ne 0) {
      throw 'Release dependency checks failed. Check exception expiry, bundled OpenSSL support and cargo-deny results.'
    }
  }

  if (-not $SkipBuild) {
    $buildParams = @{
      Target = $Target
    }
    if ($BuildName.Trim().Length -gt 0) {
      $buildParams['BuildName'] = $BuildName.Trim()
    }
    if ($BuildNumber.Trim().Length -gt 0) {
      $buildParams['BuildNumber'] = $BuildNumber.Trim()
    }
    $effectiveFlutterArgs = @($FlutterArgs)
    if ($SplitAndroidApkPerAbi) {
      $effectiveFlutterArgs += '--split-per-abi'
    }
    if ($effectiveFlutterArgs.Count -gt 0) {
      $buildParams['FlutterArgs'] = $effectiveFlutterArgs
    }
    & (Join-Path $PSScriptRoot 'build_release.ps1') @buildParams
    if ($LASTEXITCODE -ne 0 -or -not $?) {
      throw "Release build failed for target '$Target'. Fix the build error above before packaging."
    }
  } else {
    # Skipping compilation must not skip the security and behavior gates for
    # the current source tree. This path is useful for repackaging an already
    # built artifact, but it still has to prove formatting, analysis, tests,
    # localization, and release-audit invariants before copying bytes to dist.
    & (Join-Path $PSScriptRoot 'test_all.ps1')
    if ($LASTEXITCODE -ne 0 -or -not $?) {
      throw 'Full release validation failed; existing artifacts will not be packaged.'
    }
  }

  if ($null -ne $sourceIdentity) {
    Assert-CleanReleaseSource -ExpectedIdentity $sourceIdentity
  }

  if ($version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.+-]+)?$') {
    throw 'Invalid release version directory.'
  }
  $releaseRoot = [IO.Path]::GetFullPath((Join-Path (Join-Path $root 'dist/releases') $version))
  [IO.Directory]::CreateDirectory($releaseRoot) | Out-Null
  $finalTarget = Join-Path $releaseRoot $Target
  $targetRoot = Join-Path $releaseRoot ('.stage-' + $Target + '-' + [guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $targetRoot | Out-Null

  $releaseArtifacts = @()
  switch ($Target) {
    'windows' {
      $source = 'build/windows/x64/runner/Release'
      Assert-CvtWindowsVersion -Path (Join-Path $source 'cipher_vault_toolbox.exe') -Version $version
      Copy-RequiredItem $source (Join-Path $targetRoot 'app')
      $archivePath = Join-Path $targetRoot "cipher_vault_toolbox_windows_$version.zip"
      Compress-Directory (Join-Path $targetRoot 'app') $archivePath
      $releaseArtifacts += $archivePath
    }
    'android-apk' {
      $sourceApkParams = @{
        ProjectRoot = $root
        BuildMode = 'release'
        SplitPerAbi = $SplitAndroidApkPerAbi
        TargetAbis = $targetAbis
      }
      $sourceApks = @(Get-CvtAndroidApkSources @sourceApkParams)
      Assert-CvtApkVersion -Artifacts $sourceApks -Version $version
      $copyApkParams = @{
        Artifacts = $sourceApks
        DestinationRoot = $targetRoot
        Version = $version
        BuildMode = 'release'
      }
      $packagedApks = @(Copy-CvtAndroidApks @copyApkParams)
      $apkArtifacts = @($packagedApks | ForEach-Object { $_.Path })
      $releaseArtifacts += $apkArtifacts
    }
    'android-appbundle' {
      $artifactPath = Join-Path $targetRoot "cipher_vault_toolbox_$version.aab"
      Copy-RequiredItem 'build/app/outputs/bundle/release/app-release.aab' $artifactPath
      Assert-CvtAppBundleVersion -Path $artifactPath -Version $version
      $releaseArtifacts += $artifactPath
    }
    'linux' {
      $source = 'build/linux/x64/release/bundle'
      if ((Get-Content -LiteralPath (Join-Path $source 'data/app-version.txt') -Raw).Trim() -cne $version) {
        throw "Linux bundle does not match $version."
      }
      Copy-RequiredItem $source (Join-Path $targetRoot 'app')
      $archivePath = Join-Path $targetRoot "cipher_vault_toolbox_linux_$version.zip"
      Compress-Directory (Join-Path $targetRoot 'app') $archivePath
      $releaseArtifacts += $archivePath
    }
    'macos' {
      $source = Get-CvtMacBundle -Directory 'build/macos/Build/Products/Release'
      Assert-CvtAppleVersion -Bundle $source -Version $version -Mac
      $bundle = Join-Path $targetRoot (Split-Path -Leaf $source)
      Copy-RequiredItem $source $bundle
      $archivePath = Join-Path $targetRoot "cipher_vault_toolbox_macos_$version.zip"
      Compress-Archive -LiteralPath $bundle -DestinationPath $archivePath
      $releaseArtifacts += $archivePath
    }
    'ios' {
      Assert-CvtAppleVersion -Bundle 'build/ios/iphoneos/Runner.app' -Version $version
      Copy-RequiredItem 'build/ios/iphoneos/Runner.app' (Join-Path $targetRoot 'Runner.app')
      $archivePath = Join-Path $targetRoot "cipher_vault_toolbox_ios_runner_$version.zip"
      Compress-Archive -LiteralPath (Join-Path $targetRoot 'Runner.app') -DestinationPath $archivePath
      $releaseArtifacts += $archivePath
    }
  }

  $packagedSbomPath = ''
  if (-not $AllowUnsignedDevelopmentRelease) {
    $sbomSetting = Get-ReleasePathSetting `
      -Value $SbomPath `
      -EnvironmentName 'CVT_RELEASE_SBOM'
    if ($sbomSetting.Length -eq 0) {
      throw 'Publisher trust artifacts are required for release packaging. Missing: SbomPath/CVT_RELEASE_SBOM.'
    }
    $sbomInputPath = Resolve-ReleaseInputFile -Path $sbomSetting -Label 'SBOM'
    $packagedSbomPath = Join-Path $targetRoot 'SBOM.json'
    [System.IO.File]::Copy($sbomInputPath, [System.IO.Path]::GetFullPath($packagedSbomPath), $false)
    $releaseArtifacts += $packagedSbomPath

    $provenancePath = Join-Path $targetRoot 'BUILD_PROVENANCE.json'
    Write-BuildProvenance `
      -Path $provenancePath `
      -Target $Target `
      -Version $version `
      -SourceIdentity $sourceIdentity
    $releaseArtifacts += $provenancePath
    & python (Join-Path $PSScriptRoot 'verify_release_inventory.py') sbom $packagedSbomPath $provenancePath
    if ($LASTEXITCODE -ne 0) { throw 'Packaged SBOM failed dependency verification.' }
    Assert-CleanReleaseSource -ExpectedIdentity $sourceIdentity
  }

  Assert-TargetPublisherTrust `
    -Target $Target `
    -TargetRoot $targetRoot `
    -ReleaseArtifacts $releaseArtifacts `
    -AllowUnsignedDevelopmentRelease:$AllowUnsignedDevelopmentRelease

  if ($Target -eq 'windows' -and -not $AllowUnsignedDevelopmentRelease) {
    & python (Join-Path $PSScriptRoot 'verify_release_inventory.py') archive $archivePath (Join-Path $targetRoot 'app')
    if ($LASTEXITCODE -ne 0) { throw 'Windows archive differs from the verified application directory.' }
  }

  $sha256ManifestPath = Join-Path $targetRoot 'SHA256SUMS.txt'
  Write-Sha256Manifest `
    -ManifestPath $sha256ManifestPath `
    -ArtifactPaths $releaseArtifacts `
    -BasePath $targetRoot `
    -PublishedPrefix "dist/releases/$version/$Target"

  Copy-ReleaseTrustArtifacts `
    -TargetRoot $targetRoot `
    -ManifestPath $sha256ManifestPath `
    -ChecksumSignaturePath $ChecksumSignaturePath `
    -ChecksumSigningKeyFingerprint $ChecksumSigningKeyFingerprint `
    -ChecksumSignaturePublicKeyPath $ChecksumSignaturePublicKeyPath `
    -PackagedSbomPath $packagedSbomPath `
    -AllowUnsignedDevelopmentRelease:$AllowUnsignedDevelopmentRelease

  Publish-CvtVerifiedRelease -ReleaseRoot $releaseRoot -Target $Target -TargetRoot $targetRoot
  Write-Host "Release package written to $finalTarget"
} finally {
  Pop-Location
}
