param(
  [string]$Task = 'doctor',
  [string]$Target = 'windows',
  [string]$Device = '',
  [string]$BuildName = '',
  [string]$BuildNumber = '',
  [string]$ChecksumSignaturePath = '',
  [string]$ChecksumSigningKeyFingerprint = '',
  [string]$ChecksumSignaturePublicKeyPath = '',
  [string]$SbomPath = '',
  [string]$SignedFile = '',
  [string]$SignerPublicKey = '',
  [string]$SignerKid = '',
  [string]$FileSignature = '',
  [switch]$Coverage,
  [ValidateSet('fast', 'full', 'slow', 'security')]
  [string]$TestSuite = 'full',
  [ValidateRange(0, 64)]
  [int]$Concurrency = 0,
  [ValidateRange(0, 86400)]
  [int]$TestTimeoutSeconds = 0,
  [ValidateRange(0, 86400)]
  [int]$TestIdleTimeoutSeconds = 0,
  [switch]$NoPub,
  [switch]$SkipValidation,
  [switch]$SkipBuild,
  [switch]$SplitAndroidApkPerAbi,
  [switch]$AllowUnsignedDevelopmentRelease,
  [string[]]$FlutterArgs = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-CvtFlutter {
  param([string[]]$Arguments)
  & flutter @Arguments
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

function Set-TextParam {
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

$allowedTasks = @('doctor', 'run', 'test', 'verify-pq-file', 'build', 'release', 'clean')
if ($allowedTasks -notcontains $Task) {
  throw "Unsupported task: $Task"
}

$root = Resolve-Path (Join-Path $PSScriptRoot '..')
if ($Task -eq 'verify-pq-file') {
  if (!$SignedFile -or !$SignerPublicKey -or !$FileSignature -or $SignerKid -notmatch '^[0-9A-Fa-f]{64}$') {
    throw 'Supply -SignedFile, -SignerPublicKey (DER), -SignerKid (64 hex digits), and -FileSignature.'
  }
  $signedPath = (Get-Item -LiteralPath $SignedFile).FullName
  $signerPath = (Get-Item -LiteralPath $SignerPublicKey).FullName
  $signaturePath = (Get-Item -LiteralPath $FileSignature).FullName
  Push-Location (Join-Path $root 'rust')
  try {
    & cargo run --locked --quiet --manifest-path ../verification/post_quantum_probe/Cargo.toml --example verify_file -- $signedPath $signerPath $SignerKid $signaturePath
    exit $LASTEXITCODE
  } finally {
    Pop-Location
  }
}
Push-Location $root
try {
  if ($Task -eq 'doctor') {
    Invoke-CvtFlutter -Arguments @('--version')
    Invoke-CvtFlutter -Arguments @('doctor','-v')
    Invoke-CvtFlutter -Arguments @('pub','get')
  } elseif ($Task -eq 'run') {
    $runParams = @{}
    Set-TextParam -Params $runParams -Name 'Device' -Value $Device
    if ($FlutterArgs.Count -gt 0) {
      $runParams['FlutterArgs'] = $FlutterArgs
    }
    $global:LASTEXITCODE = 0
    & (Join-Path $PSScriptRoot 'run_app.ps1') @runParams
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  } elseif ($Task -eq 'test') {
    if ($TestSuite -eq 'full') {
      $testParams = @{}
      if ($Coverage) {
        $testParams['Coverage'] = $true
      }
      if ($Concurrency -gt 0) {
        $testParams['Concurrency'] = $Concurrency
      }
      if ($TestTimeoutSeconds -gt 0) {
        $testParams['TestTimeoutSeconds'] = $TestTimeoutSeconds
      }
      if ($TestIdleTimeoutSeconds -gt 0) {
        $testParams['TestIdleTimeoutSeconds'] = $TestIdleTimeoutSeconds
      }
      $global:LASTEXITCODE = 0
      & (Join-Path $PSScriptRoot 'test_all.ps1') @testParams
      if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } else {
      $testParams = @{
        Suite = $TestSuite
      }
      if ($Coverage) {
        $testParams['Coverage'] = $true
      }
      if ($Concurrency -gt 0) {
        $testParams['Concurrency'] = $Concurrency
      }
      if ($TestTimeoutSeconds -gt 0) {
        $testParams['TimeoutSeconds'] = $TestTimeoutSeconds
      }
      if ($TestIdleTimeoutSeconds -gt 0) {
        $testParams['IdleTimeoutSeconds'] = $TestIdleTimeoutSeconds
      }
      if ($NoPub) {
        $testParams['NoPub'] = $true
      }
      if ($FlutterArgs.Count -gt 0) {
        $testParams['FlutterArgs'] = $FlutterArgs
      }
      $global:LASTEXITCODE = 0
      & (Join-Path $PSScriptRoot 'run_test_suite.ps1') @testParams
      if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
  } elseif ($Task -eq 'build') {
    $buildParams = @{
      Target = $Target
    }
    Set-TextParam -Params $buildParams -Name 'BuildName' -Value $BuildName
    Set-TextParam -Params $buildParams -Name 'BuildNumber' -Value $BuildNumber
    if ($SkipValidation) {
      $buildParams['SkipValidation'] = $true
    }
    if ($FlutterArgs.Count -gt 0) {
      $buildParams['FlutterArgs'] = $FlutterArgs
    }
    $global:LASTEXITCODE = 0
    & (Join-Path $PSScriptRoot 'build_release.ps1') @buildParams
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  } elseif ($Task -eq 'release') {
    $releaseParams = @{
      Target = $Target
    }
    Set-TextParam -Params $releaseParams -Name 'BuildName' -Value $BuildName
    Set-TextParam -Params $releaseParams -Name 'BuildNumber' -Value $BuildNumber
    if ($SkipBuild) {
      $releaseParams['SkipBuild'] = $true
    }
    Set-TextParam `
      -Params $releaseParams `
      -Name 'ChecksumSignaturePath' `
      -Value $ChecksumSignaturePath
    Set-TextParam `
      -Params $releaseParams `
      -Name 'ChecksumSigningKeyFingerprint' `
      -Value $ChecksumSigningKeyFingerprint
    Set-TextParam `
      -Params $releaseParams `
      -Name 'ChecksumSignaturePublicKeyPath' `
      -Value $ChecksumSignaturePublicKeyPath
    Set-TextParam `
      -Params $releaseParams `
      -Name 'SbomPath' `
      -Value $SbomPath
    if ($AllowUnsignedDevelopmentRelease) {
      $releaseParams['AllowUnsignedDevelopmentRelease'] = $true
    }
    if ($SplitAndroidApkPerAbi) {
      $releaseParams['SplitAndroidApkPerAbi'] = $true
    }
    if ($FlutterArgs.Count -gt 0) {
      $releaseParams['FlutterArgs'] = $FlutterArgs
    }
    $global:LASTEXITCODE = 0
    & (Join-Path $PSScriptRoot 'package_release.ps1') @releaseParams
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  } elseif ($Task -eq 'clean') {
    Invoke-CvtFlutter -Arguments @('clean')
    if (Test-Path 'dist') {
      Remove-Item -Path 'dist' -Recurse -Force
    }
  }
} finally {
  Pop-Location
}
