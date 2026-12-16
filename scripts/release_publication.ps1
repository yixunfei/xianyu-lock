function Publish-CvtVerifiedRelease {
  param(
    [Parameter(Mandatory)][string]$ReleaseRoot,
    [Parameter(Mandatory)][ValidateSet('windows','android-apk','android-appbundle','linux','macos','ios')][string]$Target,
    [Parameter(Mandatory)][string]$TargetRoot
  )
  $releaseRoot = [IO.Path]::GetFullPath($ReleaseRoot)
  $targetRoot = [IO.Path]::GetFullPath($TargetRoot)
  $finalTarget = Join-Path $releaseRoot $Target
  if ([IO.Path]::GetFileName($targetRoot) -cnotmatch ('^\.stage-' + [Regex]::Escape($Target) + '-[a-f0-9]{32}$')) {
    throw 'Invalid verified release staging name.'
  }
  # Stage and verify every file before taking the publication lock. Keep the
  # previous verified set recoverable even if the host stops between renames.
  $lock = [IO.File]::Open((Join-Path $releaseRoot ('.publish-' + $Target + '.lock')),
    [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
  try {
    $previous = Join-Path $releaseRoot ('.previous-' + $Target + '-' + [guid]::NewGuid().ToString('N'))
    foreach ($candidate in @($previous, $finalTarget, $targetRoot)) {
      if ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($candidate)) -ne $releaseRoot) {
        throw 'Release directory escaped its version root.'
      }
      if ((Test-Path -LiteralPath $candidate) -and
          ((Get-Item -LiteralPath $candidate -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Refusing to publish through a linked release directory.'
      }
    }
    $hadPrevious = [IO.Directory]::Exists($finalTarget)
    if ($hadPrevious) { [IO.Directory]::Move($finalTarget, $previous) }
    try {
      [IO.Directory]::Move($targetRoot, $finalTarget)
    } catch {
      if ($hadPrevious -and -not [IO.Directory]::Exists($finalTarget)) {
        [IO.Directory]::Move($previous, $finalTarget)
      }
      throw
    }
    if ($hadPrevious) { Write-Host "Previous package retained at $previous" }
  } finally {
    $lock.Dispose()
  }
}
