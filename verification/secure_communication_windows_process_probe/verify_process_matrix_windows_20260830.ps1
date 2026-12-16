param(
    [Parameter(Mandatory = $true)][string]$Executable
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../../scripts/test_process_runner.ps1')
. (Join-Path $PSScriptRoot 'system_storage_faults.ps1')
if (Test-Path Variable:PSNativeCommandUseErrorActionPreference) {
    $PSNativeCommandUseErrorActionPreference = $false
}

function New-ProbeStorageKey {
    param([Parameter(Mandatory = $true)][string]$Domain)

    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $digest = $sha256.ComputeHash([Text.Encoding]::UTF8.GetBytes($Domain))
        return [BitConverter]::ToString($digest).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $sha256.Dispose()
    }
}

function Invoke-ProbeProcess {
    param(
        [Parameter(Mandatory = $true)][string]$Mode,
        [Parameter(Mandatory = $true)][string]$Database,
        [string]$DirectCheckpointKey,
        [string]$ExecutablePath = $script:probeExecutable
    )

    $arguments = @($Mode, $Database)
    if ($Mode -like '*direct*') {
        if ([string]::IsNullOrWhiteSpace($DirectCheckpointKey)) {
            throw "[$Mode] direct checkpoint key is missing"
        }
        $arguments += $DirectCheckpointKey
    }
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $ExecutablePath
    $start.Arguments = ($arguments | ForEach-Object { ConvertTo-TestProcessArgument $_ }) -join ' '
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(45000)) {
            & taskkill.exe /PID $process.Id /T /F | Out-Null
            [void]$process.WaitForExit(5000)
            throw "[$Mode] child exceeded 45 seconds"
        }
        $text = $stdout.GetAwaiter().GetResult() + $stderr.GetAwaiter().GetResult()
        $output = @($text.TrimEnd("`r", "`n") -split '\r?\n')
        return [pscustomobject]@{ ExitCode = $process.ExitCode; Output = $output }
    } finally { $process.Dispose() }
}

function Assert-ProbeResult {
    param(
        [Parameter(Mandatory = $true)]$Result,
        [Parameter(Mandatory = $true)][int]$ExpectedExitCode,
        [AllowEmptyString()][string]$ExpectedOutput,
        [Parameter(Mandatory = $true)][string]$Label
    )

    $actualOutput = $Result.Output -join [Environment]::NewLine
    if ($Result.ExitCode -ne $ExpectedExitCode -or
        $actualOutput -cne $ExpectedOutput) {
        throw "[$Label] exit=$($Result.ExitCode), output=$actualOutput"
    }
    Write-Host "[$Label] exit=$ExpectedExitCode output=$ExpectedOutput"
}

function Invoke-FirstCreationCase {
    param(
        [Parameter(Mandatory = $true)][string]$BaseExecutable,
        [Parameter(Mandatory = $true)][string]$TemporaryRoot,
        [Parameter(Mandatory = $true)][string]$LocalAppData,
        [Parameter(Mandatory = $true)][string]$Mode,
        [Parameter(Mandatory = $true)][string]$RecoveryMode,
        [Parameter(Mandatory = $true)][string]$ExpectedRecoveryOutput,
        [Parameter(Mandatory = $true)][string]$Label
    )

    $caseNonce = [Guid]::NewGuid().ToString('N')
    $caseExecutable = Join-Path $TemporaryRoot "cvt-secure-$Label-$caseNonce.exe"
    $caseDatabase = Join-Path $TemporaryRoot "cvt-secure-$Label-$caseNonce.sqlite3"
    $caseStorageKey = New-ProbeStorageKey "CVT/process-probe/$Label/$caseNonce"
    $caseParent = Join-Path $LocalAppData `
        ([IO.Path]::GetFileNameWithoutExtension($caseExecutable))
    $caseRoot = Join-Path $caseParent 'rollback_anchors_v1'
    if (![IO.Path]::GetFullPath($caseRoot).StartsWith(
        "$LocalAppData$([IO.Path]::DirectorySeparatorChar)",
        [StringComparison]::OrdinalIgnoreCase
    ) -or [IO.Directory]::Exists($caseParent)) {
        throw "[$Label] unique probe namespace is invalid"
    }
    [IO.File]::Copy($BaseExecutable, $caseExecutable, $false)
    try {
        Assert-ProbeResult `
            (Invoke-ProbeProcess $Mode $caseDatabase $caseStorageKey $caseExecutable) `
            199 '' "$Label-crash"
        Assert-ProbeResult `
            (Invoke-ProbeProcess $RecoveryMode $caseDatabase $caseStorageKey $caseExecutable) `
            0 $ExpectedRecoveryOutput "$Label-recover"
    }
    finally {
        foreach ($path in @($caseDatabase, "$caseDatabase-wal", "$caseDatabase-shm")) {
            [IO.File]::Delete($path)
        }
        if ([IO.Directory]::Exists($caseParent)) {
            [IO.Directory]::Delete($caseParent, $true)
        }
        [IO.File]::Delete($caseExecutable)
    }
}

$baseProbeExecutable = (Resolve-Path -LiteralPath $Executable).Path
$version = (Get-Item -LiteralPath $baseProbeExecutable).VersionInfo
if (![string]::IsNullOrWhiteSpace($version.ProductName) -or
    ![string]::IsNullOrWhiteSpace($version.CompanyName)) {
    throw '[setup] probe executable identity derivation changed'
}
$nonce = [Guid]::NewGuid().ToString('N')
$temporaryRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$probeExecutable = Join-Path $temporaryRoot "cvt-secure-main-$nonce.exe"
$productDatabase = Join-Path $temporaryRoot "cvt-secure-product-$nonce.sqlite3"
[IO.File]::Copy($baseProbeExecutable, $probeExecutable, $false)
$localAppData = [IO.Path]::GetFullPath(
    [Environment]::GetFolderPath('LocalApplicationData')
).TrimEnd([IO.Path]::DirectorySeparatorChar)
$probeName = [IO.Path]::GetFileNameWithoutExtension($probeExecutable)
$anchorParent = Join-Path $localAppData $probeName
$anchorRoot = Join-Path $anchorParent 'rollback_anchors_v1'
if (![IO.Path]::GetFullPath($anchorRoot).StartsWith(
    "$localAppData$([IO.Path]::DirectorySeparatorChar)",
    [StringComparison]::OrdinalIgnoreCase
)) {
    throw '[setup] anchor root escaped LocalAppData'
}
if ([IO.Directory]::Exists($anchorParent)) {
    throw '[setup] unique process-probe namespace already exists'
}

try {
    Invoke-FirstCreationCase $probeExecutable $temporaryRoot $localAppData `
        'crash-direct-count-partial' 'direct-write' `
        'PASS mode=direct-write payload=committed' 'first-count-partial'
    Invoke-FirstCreationCase $probeExecutable $temporaryRoot $localAppData `
        'crash-direct-count-marker' 'direct-write' `
        'PASS mode=direct-write payload=committed' 'first-count-marker'
    Invoke-FirstCreationCase $probeExecutable $temporaryRoot $localAppData `
        'crash-direct-anchor-marker' 'direct-read' `
        'PASS mode=direct-read payload=committed' 'first-anchor-marker'
    Invoke-FirstCreationCase $probeExecutable $temporaryRoot $localAppData `
        'crash-direct-anchor-publish' 'direct-read' `
        'PASS mode=direct-read payload=committed' 'first-anchor-publish'

    Assert-ProbeResult (Invoke-ProbeProcess 'initialize' $productDatabase) 0 `
        'PASS mode=initialize before=0 after=1 same_process_recovery=1' 'normal-initialize'
    Assert-ProbeResult (Invoke-ProbeProcess 'recover' $productDatabase) 0 `
        'PASS mode=recover before=1 after=2 cross_process_recovery=1' 'normal-recover'

    Assert-ProbeResult (Invoke-ProbeProcess 'crash-after-pending' $productDatabase) `
        199 '' 'crash-after-pending'
    Assert-ProbeResult (Invoke-ProbeProcess 'inspect' $productDatabase) 0 `
        'PASS mode=inspect generation=2 action=ClearUncommittedPending' 'recover-pending'
    Assert-ProbeResult (Invoke-ProbeProcess 'crash-before-promote' $productDatabase) `
        199 '' 'crash-before-promote'
    Assert-ProbeResult (Invoke-ProbeProcess 'inspect' $productDatabase) 0 `
        'PASS mode=inspect generation=3 action=PromoteCommittedPending' 'recover-committed'
    Assert-ProbeResult (Invoke-ProbeProcess 'crash-after-promote' $productDatabase) `
        199 '' 'crash-after-promote'
    Assert-ProbeResult (Invoke-ProbeProcess 'inspect' $productDatabase) 0 `
        'PASS mode=inspect generation=4 action=Current' 'recover-promoted'

    Assert-ProbeResult (Invoke-ProbeProcess 'crash-pending-slot-open' $productDatabase) `
        199 '' 'crash-pending-slot-open'
    Assert-ProbeResult (Invoke-ProbeProcess 'inspect' $productDatabase) 0 `
        'PASS mode=inspect generation=4 action=Current' 'recover-pending-slot-open'
    Assert-ProbeResult (Invoke-ProbeProcess 'crash-pending-slot-partial' $productDatabase) `
        199 '' 'crash-pending-slot-partial'
    Assert-ProbeResult (Invoke-ProbeProcess 'inspect' $productDatabase) 0 `
        'PASS mode=inspect generation=4 action=Current' 'recover-pending-slot-partial'
    Assert-ProbeResult (Invoke-ProbeProcess 'crash-pending-slot-flush' $productDatabase) `
        199 '' 'crash-pending-slot-flush'
    Assert-ProbeResult (Invoke-ProbeProcess 'inspect' $productDatabase) 0 `
        'PASS mode=inspect generation=4 action=Current' 'recover-pending-slot-flush'
    Assert-ProbeResult (Invoke-ProbeProcess 'crash-pending-slot-rename' $productDatabase) `
        199 '' 'crash-pending-slot-rename'
    Assert-ProbeResult (Invoke-ProbeProcess 'inspect' $productDatabase) 0 `
        'PASS mode=inspect generation=4 action=ClearUncommittedPending' `
        'recover-pending-slot-rename'

    Assert-ProbeResult (Invoke-ProbeProcess 'crash-promote-slot-partial' $productDatabase) `
        199 '' 'crash-promote-slot-partial'
    Assert-ProbeResult (Invoke-ProbeProcess 'inspect' $productDatabase) 0 `
        'PASS mode=inspect generation=5 action=PromoteCommittedPending' `
        'recover-promote-slot-partial'
    Assert-ProbeResult (Invoke-ProbeProcess 'crash-promote-slot-flush' $productDatabase) `
        199 '' 'crash-promote-slot-flush'
    Assert-ProbeResult (Invoke-ProbeProcess 'inspect' $productDatabase) 0 `
        'PASS mode=inspect generation=6 action=PromoteCommittedPending' `
        'recover-promote-slot-flush'
    Assert-ProbeResult (Invoke-ProbeProcess 'crash-promote-slot-rename' $productDatabase) `
        199 '' 'crash-promote-slot-rename'
    Assert-ProbeResult (Invoke-ProbeProcess 'inspect' $productDatabase) 0 `
        'PASS mode=inspect generation=7 action=Current' 'recover-promote-slot-rename'
    Invoke-SystemStorageCases $temporaryRoot $productDatabase
}
finally {
    foreach ($path in @($productDatabase, "$productDatabase-wal", "$productDatabase-shm")) {
        [IO.File]::Delete($path)
    }
    if ([IO.Directory]::Exists($anchorParent)) {
        [IO.Directory]::Delete($anchorParent, $true)
    }
    [IO.File]::Delete($probeExecutable)
}

Write-Host 'PASS: Windows DPAPI/SQLCipher operation and internal-slot process-kill matrix reproduced'
