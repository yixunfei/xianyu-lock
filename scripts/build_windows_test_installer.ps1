param(
  [string]$InnoCompilerPath = '',
  [string]$VcRuntimeDirectory = '',
  [ValidatePattern('^[a-zA-Z0-9_-]{1,32}$')]
  [string]$TestInstance = 'communication',
  [string[]]$FlutterArgs = @(),
  [switch]$SkipBuild
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'test_process_runner.ps1')
. (Join-Path $PSScriptRoot 'android_apk_common.ps1')
. (Join-Path $PSScriptRoot 'test_build_provenance.ps1')

$root = Get-CvtProjectRoot
$version = Resolve-CvtBuildVersion -ProjectRoot $root -FlutterArgs $FlutterArgs
if ($version -notmatch '^\d+\.\d+\.\d+\+\d+$') {
  throw 'The test installer requires a numeric major.minor.patch+build version.'
}
if ([string]::IsNullOrWhiteSpace($InnoCompilerPath)) {
  $compiler = Get-Command ISCC.exe -ErrorAction SilentlyContinue
  if ($null -eq $compiler) {
    throw 'Install Inno Setup 6 or pass -InnoCompilerPath with the ISCC.exe path.'
  }
  $InnoCompilerPath = $compiler.Source
}
$InnoCompilerPath = (Resolve-Path -LiteralPath $InnoCompilerPath).Path

if ([string]::IsNullOrWhiteSpace($VcRuntimeDirectory)) {
  $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
  $visualStudio = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
  if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($visualStudio)) {
    throw 'Visual Studio C++ tools or -VcRuntimeDirectory is required.'
  }
  $runtime = Get-ChildItem -Path (Join-Path $visualStudio 'VC\Redist\MSVC\*\x64\Microsoft.VC143.CRT') -Directory |
    Sort-Object FullName -Descending | Select-Object -First 1
  if ($null -eq $runtime) { throw 'The redistributable x64 VC++ runtime was not found.' }
  $VcRuntimeDirectory = $runtime.FullName
}
foreach ($dll in @('vcruntime140.dll', 'vcruntime140_1.dll', 'msvcp140.dll')) {
  if (-not (Test-Path -LiteralPath (Join-Path $VcRuntimeDirectory $dll))) {
    throw "Required redistributable DLL missing: $dll"
  }
}

if (-not $SkipBuild) {
  $buildArguments = @('build', 'windows', '--release', '--no-pub') + @(Get-CvtVersionedFlutterArgs -Version $version -FlutterArgs $FlutterArgs)
  $evidence = Get-CvtTestBuildProvenance -ProjectRoot $root -Platform windows-x64 -Instance $TestInstance -BuildArguments $buildArguments
  $evidence['version'] = $version
  $priorInstance = $env:CVT_TEST_INSTANCE
  $env:CVT_TEST_INSTANCE = $TestInstance
  try {
  $buildExit = Invoke-TestProcess -Executable 'flutter' `
    -Arguments $buildArguments `
    -WorkingDirectory $root -TimeoutSeconds 900 -IdleTimeoutSeconds 300 `
    -Description 'Windows test build'
  if ($buildExit -ne 0) { throw "Windows test build failed: $buildExit" }
  Write-CvtTestBuildProvenance -Evidence $evidence -Artifacts @() `
    -Destination (Join-Path $root 'build/windows/x64/runner/Release/BUILD_PROVENANCE.json')
  } finally {
    $env:CVT_TEST_INSTANCE = $priorInstance
  }
}

$source = Join-Path $root 'build\windows\x64\runner\Release'
Assert-CvtWindowsVersion -Path (Join-Path $source 'cipher_vault_toolbox.exe') -Version $version
$product = (Get-Item -LiteralPath (Join-Path $source 'cipher_vault_toolbox.exe')).VersionInfo.ProductName
$evidencePath = Join-Path $source 'BUILD_PROVENANCE.json'
if (-not (Test-Path -LiteralPath $evidencePath)) { throw 'Rebuild to establish source provenance before packaging.' }
if ($product -ne "CipherVaultToolbox-Test-$TestInstance") {
  throw 'Test installer requires a build with the requested isolated ProductName.'
}
foreach ($file in @('cipher_vault_toolbox.exe', 'flutter_windows.dll', 'cipher_vault_crypto_core.dll', 'data\app.so')) {
  if (-not (Test-Path -LiteralPath (Join-Path $source $file))) {
    throw "Windows build artifact missing: $file"
  }
}
$managedRoot = Join-Path $root 'build\windows-test-installer'
$staging = Join-Path $managedRoot 'app'
Reset-CvtOutputDirectory -ManagedRoot $managedRoot -TargetPath $staging
Copy-Item -Path (Join-Path $source '*') -Destination $staging -Recurse -Force
Copy-Item -Path (Join-Path $VcRuntimeDirectory '*.dll') -Destination $staging -Force
$output = Join-Path $root "dist\windows-test\$version\$TestInstance"
New-Item -ItemType Directory -Path $output -Force | Out-Null
$arguments = @(
  '/Qp',
  "/DAppVersion=$($version.Split('+')[0])",
  "/DPackageVersion=$version",
  "/DTestInstance=$TestInstance",
  "/DSourceDir=$staging",
  "/DOutputDir=$output",
  (Join-Path $PSScriptRoot 'packaging\windows_test_installer.iss')
)
$compileExit = Invoke-TestProcess -Executable $InnoCompilerPath -Arguments $arguments `
  -WorkingDirectory $root -TimeoutSeconds 180 -IdleTimeoutSeconds 90 `
  -Description 'Windows test installer packaging'
if ($compileExit -ne 0) { throw "Installer packaging failed: $compileExit" }
$installer = Join-Path $output "cipher_vault_toolbox_${version}_windows_x64_setup.exe"
Write-CvtSha256Manifest -Artifacts @([pscustomobject]@{Path = $installer}) `
  -ManifestPath (Join-Path $output 'SHA256SUMS.txt')
$document = Get-Content -LiteralPath $evidencePath -Raw -Encoding utf8 | ConvertFrom-Json
$evidence = [ordered]@{}
foreach ($property in $document.PSObject.Properties) {
  $evidence[$property.Name] = $property.Value
}
Write-CvtTestBuildProvenance -Evidence $evidence -Artifacts @(
  [pscustomobject]@{Path = $installer},
  [pscustomobject]@{Path = (Join-Path $source 'cipher_vault_crypto_core.dll')},
  [pscustomobject]@{Path = (Join-Path $source 'data/app.so')}
) -Destination (Join-Path $output 'BUILD_PROVENANCE.json')
Write-Host "Unsigned Windows test installer written to $installer"
