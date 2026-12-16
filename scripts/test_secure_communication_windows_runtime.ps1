param(
    [string]$CoreDll = 'build/windows/x64/runner/Debug/cipher_vault_crypto_core.dll',
    [string]$RunId = ('strict-' + [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss'))
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($RunId -notmatch '^[a-zA-Z0-9-]{1,64}$') { throw 'Invalid run ID.' }
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$run = Join-Path $root ".r/$RunId"
if (Test-Path -LiteralPath $run) { throw 'Run directory must be fresh.' }
$logs = Join-Path $run 'logs'
New-Item -ItemType Directory -Path $logs | Out-Null

function Invoke-Stage {
    param([string]$Executable, [string[]]$Arguments, [string]$Name, [int]$Seconds)
    $stdout = Join-Path $logs "$Name.out"
    $stderr = Join-Path $logs "$Name.err"
    $process = Start-Process -FilePath $Executable -ArgumentList $Arguments -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    # Retain the native process handle so ExitCode remains available after exit.
    $null = $process.Handle
    if (-not $process.WaitForExit($Seconds * 1000)) {
        & taskkill.exe /PID $process.Id /T /F | Out-Null
        throw "$Name exceeded $Seconds seconds. Logs: $logs"
    }
    $process.WaitForExit()
    $code = $process.ExitCode
    $code | Set-Content -LiteralPath (Join-Path $logs "$Name.exit") -Encoding utf8
    Get-Content -LiteralPath $stdout -Tail 3
    if ($code -ne 0) {
        Get-Content -LiteralPath $stderr -Tail 10
        throw "$Name failed: $code. Logs: $logs"
    }
}

Push-Location $root
$priorDiagnostics = $env:CVT_COMMUNICATION_NATIVE_DIAGNOSTICS_DIR
try {
    $core = (Resolve-Path -LiteralPath $CoreDll).Path
    $env:CVT_COMMUNICATION_NATIVE_DIAGNOSTICS_DIR = $logs
    $build = Join-Path $run 'build'
    Invoke-Stage cmake @('-S', 'verification/secure_communication_windows_runtime', '-B', "`"$build`"",
        '-G', '"Visual Studio 17 2022"', '-A', 'x64', "`"-DCVT_CORE_DLL=$core`"") configure 120
    Invoke-Stage cmake @('--build', "`"$build`"", '--config', 'Release', '--parallel', '4') build 300
    $binary = Join-Path $build 'Release/cvt_communication_runtime.exe'
    $storage = Join-Path $build "Release/cvt-storage-$RunId.exe"
    Copy-Item -LiteralPath $binary -Destination $storage
    # The executable name selects the real platform store namespace. Never reset
    # the historical harness namespace to make a storage test pass.
    Invoke-Stage $storage @('--storage-schema') schema 45
    Invoke-Stage $storage @('--storage') storage-first 45
    Invoke-Stage $storage @('--storage') storage-restart 45
    Invoke-Stage $storage @('--ui') protected-ui 60
    Invoke-Stage $binary @('--pair', "`"$(Join-Path $run "$RunId-pair")`"") pair 600
    $pair = Get-Content -LiteralPath (Join-Path $logs 'pair.out') |
        Where-Object { $_.StartsWith('{') } | Select-Object -Last 1 | ConvertFrom-Json
    if ($pair.processRestartStages -ne 43 -or $pair.bidirectionalMessages -ne 7 -or
        $pair.epochs -ne 3 -or $pair.processFaults -ne 4) { throw 'Incomplete strict matrix.' }
    $sources = @(
        foreach ($path in (& git ls-files -- windows rust lib verification pubspec.yaml pubspec.lock)) {
            [ordered]@{ path = $path; sha256 = (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant() }
        }
    )
    $manifest = [ordered]@{
        profile = 'strict_v1'; scope = 'Windows native harness, one interactive desktop'
        commit = (& git rev-parse HEAD).Trim(); runId = $RunId
        timestampUtc = [DateTime]::UtcNow.ToString('o')
        coreSha256 = (Get-FileHash -LiteralPath $core).Hash.ToLowerInvariant()
        harnessSha256 = (Get-FileHash -LiteralPath $binary).Hash.ToLowerInvariant()
        scriptSha256 = (Get-FileHash -LiteralPath $PSCommandPath).Hash.ToLowerInvariant()
        sourceFiles = $sources; result = $pair
        exclusions = @('installed Flutter UI', 'human safety-code comparison', 'physical LAN', 'power loss')
    }
    $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $run 'manifest.json') -Encoding utf8
    Write-Output "Strict local verification PASS: $run"
} finally {
    $env:CVT_COMMUNICATION_NATIVE_DIAGNOSTICS_DIR = $priorDiagnostics
    Pop-Location
}
