Set-StrictMode -Version Latest

function Get-CvtTestBuildProvenance {
  param([string]$ProjectRoot, [string]$Platform, [string]$Instance, [string[]]$BuildArguments)
  $commit = & git -C $ProjectRoot rev-parse HEAD
  if ($LASTEXITCODE -ne 0) { throw 'Build provenance requires a Git checkout.' }
  $status = @(& git -C $ProjectRoot status --porcelain=v1 --untracked-files=all)
  if ($LASTEXITCODE -ne 0) { throw 'Cannot read build worktree state.' }
  $paths = @(& git -C $ProjectRoot -c core.quotepath=false ls-files --cached --others --exclude-standard -- lib rust hook windows android scripts verification pubspec.yaml pubspec.lock)
  if ($LASTEXITCODE -ne 0) { throw 'Cannot enumerate build inputs.' }
  $inputs = @(
    foreach ($relative in ($paths | Sort-Object -Unique)) {
      $file = Join-Path $ProjectRoot $relative
      if (Test-Path -LiteralPath $file -PathType Leaf) {
        [ordered]@{ path = $relative; sha256 = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant() }
      }
    }
  )
  $canonical = ($inputs | ForEach-Object { $_.sha256 + '  ' + $_.path }) -join "`n"
  $hasher = [Security.Cryptography.SHA256]::Create()
  try {
    $bytes = $hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($canonical))
    $digest = [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
  } finally { $hasher.Dispose() }
  return [ordered]@{
    schemaVersion = 1
    buildId = "$Instance-$($digest.Substring(0, 12))"
    startedUtc = [DateTime]::UtcNow.ToString('o')
    platform = $Platform
    instance = $Instance
    commit = $commit.Trim()
    dirty = $status.Count -gt 0
    worktreeStatus = $status
    sourceSha256 = $digest
    sourceFiles = $inputs
    arguments = $BuildArguments
    signing = 'Local development build; not publisher authenticated'
  }
}

function Write-CvtTestBuildProvenance {
  param([System.Collections.IDictionary]$Evidence, [object[]]$Artifacts, [string]$Destination)
  $Evidence['artifacts'] = @(
    foreach ($artifact in $Artifacts) {
      [ordered]@{
        file = [IO.Path]::GetFileName($artifact.Path)
        bytes = (Get-Item -LiteralPath $artifact.Path).Length
        sha256 = (Get-FileHash -LiteralPath $artifact.Path -Algorithm SHA256).Hash.ToLowerInvariant()
      }
    }
  )
  $Evidence | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $Destination -Encoding utf8
}

function Assert-CvtAndroidTestPackage {
  param([object[]]$Artifacts, [string[]]$TargetAbis = @('armeabi-v7a', 'arm64-v8a', 'x86_64'))
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $aapt = Get-CvtAndroidSdkTool -ToolName 'aapt2'
  foreach ($artifact in $Artifacts) {
    $metadata = & $aapt dump badging $artifact.Path
    if ($LASTEXITCODE -ne 0 -or $metadata[0] -notmatch "^package: name='app\.vocabulary\.cipher_vault_toolbox\.communication_test' ") {
      throw 'Test APK must use the isolated communication_test application ID.'
    }
    $archive = [IO.Compression.ZipFile]::OpenRead($artifact.Path)
    try {
      $expected = @(if ($artifact.Abi -eq 'universal') { $TargetAbis } else { $artifact.Abi })
      $actual = @($archive.Entries | Where-Object { $_.FullName -match '^lib/[^/]+/libcipher_vault_crypto_core\.so$' })
      if ($actual.Count -ne $expected.Count) { throw 'Unexpected native communication ABI count.' }
      foreach ($abi in $expected) {
        $entry = $archive.GetEntry("lib/$abi/libcipher_vault_crypto_core.so")
        if ($null -eq $entry -or $entry.Length -le 0) { throw "Missing native communication library for $abi." }
      }
    } finally { $archive.Dispose() }
  }
}
