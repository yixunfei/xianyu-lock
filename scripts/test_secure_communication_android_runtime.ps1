param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-zA-Z0-9._:-]+$')]
    [string]$Device,
    [ValidateSet('android-x64', 'android-arm64')]
    [string]$TargetPlatform = 'android-x64',
    [ValidateSet('runtime', 'native', 'outputs')]
    [string]$Suite = 'runtime',
    [switch]$Offline,
    [switch]$ExpectEmulator
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'android_apk_common.ps1')
$root = Get-CvtProjectRoot
$testTarget = 'integration_test/secure_communication_android_runtime_gate_test.dart'
$testId = 'app.vocabulary.cipher_vault_toolbox.communication_test'
$apk = 'build/app/outputs/flutter-apk/app-debug.apk'
$stagedApk = Join-Path $root '.r/secure-communication-runtime-test.apk'
$testProperty = 'cvtCommunicationRuntimeTest=true'
if ($Suite -eq 'outputs') {
    $testId = 'app.vocabulary.cipher_vault_toolbox.output_test'
    $testProperty = 'cvtOutputSourceTest=true'
    $stagedApk = Join-Path $root '.r/saved-output-runtime-test.apk'
}
$flutterCommand = (Get-Command flutter -ErrorAction Stop).Source
$aapt = Get-CvtAndroidSdkTool -ToolName aapt2
$adb = Join-Path $env:ANDROID_HOME 'platform-tools/adb.exe'
if (-not (Test-Path -LiteralPath $adb -PathType Leaf)) { throw 'ANDROID_HOME must provide platform-tools/adb.exe.' }
$logRoot = Join-Path $root '.r/diagnostics/secure-communication-android-runtime'
if ($Suite -eq 'outputs') { $logRoot = Join-Path $root '.r/diagnostics/saved-output-test' }
New-Item -ItemType Directory -Force -Path $logRoot | Out-Null

function Invoke-BoundedNative {
    param([string]$Executable, [string[]]$Arguments, [string]$Name, [int]$TimeoutSeconds)
    $output = Join-Path $logRoot "$Name.out"
    $errorOutput = Join-Path $logRoot "$Name.err"
    $process = Start-Process -FilePath $Executable -ArgumentList $Arguments -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput $output -RedirectStandardError $errorOutput
    if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
        & taskkill.exe /PID $process.Id /T /F | Out-Null
        throw "$Name exceeded $TimeoutSeconds seconds. See $logRoot"
    }
    Get-Content -LiteralPath $output -Tail 10
    if ($process.ExitCode -ne 0) {
        Get-Content -LiteralPath $errorOutput | Select-String -Pattern '^e:|^error:' | Select-Object -First 10
        Get-Content -LiteralPath $errorOutput -Tail 15
        throw "$Name failed with exit code $($process.ExitCode). See $logRoot"
    }
}

function Get-NormalInstallRecord {
    $record = & $adb -s $Device shell dumpsys package app.vocabulary.cipher_vault_toolbox
    if ($LASTEXITCODE -ne 0) { throw 'Cannot inspect the normal application before testing.' }
    return ($record | Select-String -Pattern 'appId=|versionCode=|versionName=|firstInstallTime=' |
        ForEach-Object { $_.Line }) -join "`n"
}

function Invoke-NativeSuite {
    $nativeApk = Join-Path $root '.r/secure-communication-native-tests.apk'
    if ($Suite -eq 'outputs') { $nativeApk = Join-Path $root '.r/saved-output-native-tests.apk' }
    $runnerId = "$testId.test"
    $analyzer = Join-Path $env:ANDROID_HOME 'cmdline-tools/latest/bin/apkanalyzer.bat'
    if (-not (Test-Path -LiteralPath $analyzer)) { throw 'Android cmdline-tools/latest is required.' }
    $gradleArgs = @('-p', 'android', '--no-daemon')
    if ($Offline) { $gradleArgs += '--offline' }
    Invoke-BoundedNative -Executable (Join-Path $root 'android/gradlew.bat') `
        -Name native-build -TimeoutSeconds 300 -Arguments ($gradleArgs + @(
            ':app:assembleDebugAndroidTest', "-P$testProperty",
            '-Ptarget=lib/main.dart', "-Ptarget-platform=$TargetPlatform"
        ))
    Copy-Item -LiteralPath 'build/app/outputs/apk/androidTest/debug/app-debug-androidTest.apk' `
        -Destination $nativeApk -Force
    $rawManifest = & $analyzer manifest print $nativeApk
    if ($LASTEXITCODE -ne 0) { throw 'Cannot read instrumentation manifest.' }
    [xml]$manifest = $rawManifest -join "`n"
    $androidNamespace = 'http://schemas.android.com/apk/res/android'
    $instrumentation = $manifest.manifest.instrumentation
    if ($manifest.manifest.package -cne $runnerId -or
        $instrumentation.GetAttribute('targetPackage', $androidNamespace) -cne $testId -or
        $instrumentation.GetAttribute('name', $androidNamespace) -cne 'androidx.test.runner.AndroidJUnitRunner') {
        throw 'Refusing instrumentation outside the dedicated application ID.'
    }
    $installFlags = @('-s', $Device, 'install', '-r', '-d')
    if ($Suite -eq 'outputs') {
        $installed = & $adb -s $Device shell pm list packages $testId
        if ($LASTEXITCODE -ne 0 -or $installed) {
            throw 'Use a fresh emulator without an existing output test installation.'
        }
        $installFlags = @('-s', $Device, 'install', '-t')
    }
    Invoke-BoundedNative -Executable $adb -Name native-app-install -TimeoutSeconds 120 `
        -Arguments ($installFlags + $stagedApk)
    Invoke-BoundedNative -Executable $adb -Name native-test-install -TimeoutSeconds 120 `
        -Arguments ($installFlags + $nativeApk)
    $classes = 'app.vocabulary.cipher_vault_toolbox.SecureCommunicationPairingTest,' +
        'app.vocabulary.cipher_vault_toolbox.SecureCommunicationStoreFilesTest'
    $expected = 'OK (5 tests)'
    if ($Suite -eq 'outputs') {
        $classes = 'app.vocabulary.cipher_vault_toolbox.SavedOutputSourceDeviceTest'
        $expected = 'OK (1 test)'
    }
    Invoke-BoundedNative -Executable $adb -Name native-tests -TimeoutSeconds 180 -Arguments @(
        '-s', $Device, 'shell', 'am', 'instrument', '-w', '-e', 'class', $classes,
        '-e', 'disableAnalytics', 'true',
        "$runnerId/androidx.test.runner.AndroidJUnitRunner"
    )
    $testOutput = Get-Content -LiteralPath (Join-Path $logRoot 'native-tests.out') -Raw
    if ($testOutput -notmatch ('(?m)^' + [regex]::Escape($expected) + '\s*$') -or
        $testOutput -match 'FAILURES|INSTRUMENTATION_FAILED|INSTRUMENTATION_ABORTED') {
        throw "Native suite did not report $expected."
    }
}

Push-Location $root
$before = Get-NormalInstallRecord
try {
    if ($Suite -ne 'runtime') { $testTarget = 'lib/main.dart' }
    $defines = @()
    if ($ExpectEmulator) { $defines += '--dart-define=CVT_EXPECT_EMULATOR=true' }
    if ($Offline) {
        if ($Suite -eq 'runtime') { throw 'Offline Gradle mode is only for native instrumentation.' }
        Invoke-BoundedNative -Executable (Join-Path $root 'android/gradlew.bat') -Name build -TimeoutSeconds 600 -Arguments @(
            '-p', 'android', '--offline', ':app:assembleDebug', '-Ptarget=lib/main.dart',
            "-P$testProperty", "-Ptarget-platform=$TargetPlatform", '--max-workers=3'
        )
        $apk = 'build/app/outputs/apk/debug/app-debug.apk'
    } else {
        Invoke-BoundedNative -Executable $flutterCommand -Name build -TimeoutSeconds 600 -Arguments (
            @('build', 'apk', '--debug', '--no-pub', '--no-android-gradle-daemon',
                "--android-project-arg=$testProperty",
                "--target-platform=$TargetPlatform", "--target=$testTarget") + $defines
        )
    }
    Copy-Item -LiteralPath $apk -Destination $stagedApk -Force
    $metadata = & $aapt dump badging $stagedApk
    if ($LASTEXITCODE -ne 0 -or $metadata[0] -notmatch "^package: name='$([regex]::Escape($testId))' ") {
        throw 'Refusing to install a runtime test APK outside the dedicated application ID.'
    }
    if ($Suite -ne 'runtime') {
        Invoke-NativeSuite
    } else {
        # Read the package from this exact APK; never rebuild a temporary listener.
        Invoke-BoundedNative -Executable $flutterCommand -Name runtime -TimeoutSeconds 300 -Arguments @(
            'drive', "--target=$testTarget", '-d', $Device, '--no-pub',
            '--driver=test_driver/secure_communication_runtime_test.dart',
            "--use-application-binary=$stagedApk", '--timeout=120'
        )
    }
} finally {
    $after = Get-NormalInstallRecord
    Pop-Location
    if ($after -cne $before) { throw 'Normal application installation changed during isolated tests.' }
    Write-Output 'Normal application ID, version and installation time are unchanged.'
}
