param(
    [Parameter(Mandatory = $true)][string]$PerlBin
)

$ErrorActionPreference = 'Stop'

$probeRoot = Split-Path -Parent $PSScriptRoot
$verificationRoot = Split-Path -Parent $probeRoot
$workspaceRoot = Split-Path -Parent $verificationRoot
$rustRoot = Join-Path $workspaceRoot 'rust'
$openMlsProbe = Join-Path $verificationRoot 'secure_communication_openmls_probe'
$sqlCipherProbe = Join-Path $verificationRoot 'secure_communication_sqlcipher_probe'
$windowsProcessProbe = Join-Path $verificationRoot 'secure_communication_windows_process_probe'
$windowsProcessMatrixScript = Join-Path `
    $windowsProcessProbe 'verify_process_matrix_windows_20260830.ps1'
$rollbackAnchorStore = Join-Path $workspaceRoot 'windows/runner/rollback_anchor_store.cpp'
$cargoDeny = Join-Path $openMlsProbe 'target/tooling/bin/cargo-deny.exe'
$cargoCycloneDx = Join-Path $openMlsProbe 'target/tooling/bin/cargo-cyclonedx.exe'
$manifestPath = Join-Path $probeRoot 'Cargo.toml'
$denyConfig = Join-Path $probeRoot 'deny.toml'
$lockPath = Join-Path $probeRoot 'Cargo.lock'
$productLockPath = Join-Path $rustRoot 'Cargo.lock'
$windowsProcessProbeLockPath = Join-Path $windowsProcessProbe 'Cargo.lock'
$expectedPerlSha256 = 'CEDB9DC636E89EEB6CF7AB467830B72A2467E744D01492A349255B1272B99F5E'
$expectedAmalgamationSha256 = 'F240498B2F20D6876905041417903B7FD837F964AD6C94C04727EF022F386151'
$expectedLibsqliteBuildSha256 = '5F1984827787B3E4777D89FB6626A4A0A3889FAC875443CD074EBE5141ED7259'
$expectedRusqliteManifestSha256 = 'A9F4C5A7D4C6EAB35360BC5B34004E26AC287A1668E943E5DF3BEA481F83FD6A'
$expectedLockSha256 = 'B0C51D0354CAC9B924E98DCBB8DA310E1D85A62CF82E093E0ED8A1F3CA47BC68'
$expectedProductLockSha256 = '438C96BF279B0E2300DBDE1AAE45D8F33FF25BD38541A0EB98404FEE4585E588'
$expectedWindowsProcessProbeLockSha256 = '312E4A916EEC23B1887D6EC2F8A2B9B2511894A34E7DED681BE2A84F814F2DA3'

function Invoke-CargoChecked {
    param(
        [Parameter(Mandatory = $true)][string]$WorkingDirectory,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$Label
    )

    Write-Host "[$Label] cargo $($Arguments -join ' ')"
    Push-Location $WorkingDirectory
    try {
        & cargo @Arguments
        if ($LASTEXITCODE -ne 0) {
            throw "[$Label] failed with exit code $LASTEXITCODE"
        }
    }
    finally {
        Pop-Location
    }
}

function Invoke-ToolChecked {
    param(
        [Parameter(Mandatory = $true)][string]$WorkingDirectory,
        [Parameter(Mandatory = $true)][string]$Executable,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$Label
    )

    Write-Host "[$Label] $Executable $($Arguments -join ' ')"
    Push-Location $WorkingDirectory
    try {
        & $Executable @Arguments
        if ($LASTEXITCODE -ne 0) {
            throw "[$Label] failed with exit code $LASTEXITCODE"
        }
    }
    finally {
        Pop-Location
    }
}

function Invoke-DenyChecked {
    param(
        [Parameter(Mandatory = $true)][string[]]$Checks,
        [Parameter(Mandatory = $true)][string]$Label
    )

    $arguments = @(
        '--manifest-path', $manifestPath,
        '--config', $denyConfig,
        '--locked', '--offline', '--color', 'never', 'check'
    ) + $Checks
    Write-Host "[$Label] cargo-deny $($Checks -join ' ')"
    & $cargoDeny @arguments
    if ($LASTEXITCODE -ne 0) {
        throw "[$Label] failed with exit code $LASTEXITCODE"
    }
}

function Assert-ReviewedLockfiles {
    if ((Get-FileHash -LiteralPath $lockPath -Algorithm SHA256).Hash -ne $expectedLockSha256) {
        throw '[supply-chain] durable provider lockfile changed; review and refresh evidence first'
    }
    if ((Get-FileHash -LiteralPath $productLockPath -Algorithm SHA256).Hash -ne
        $expectedProductLockSha256) {
        throw '[supply-chain] product candidate lockfile changed; review the combined graph first'
    }
    if ((Get-FileHash -LiteralPath $windowsProcessProbeLockPath -Algorithm SHA256).Hash -ne
        $expectedWindowsProcessProbeLockSha256) {
        throw '[supply-chain] Windows process-probe lockfile changed; review the graph first'
    }
}

if (!(Test-Path -LiteralPath $cargoDeny)) {
    throw '[tooling] cargo-deny 0.20.2 is unavailable'
}
if ((& $cargoDeny '--version') -ne 'cargo-deny 0.20.2') {
    throw '[tooling] cargo-deny version changed; review policy behavior first'
}
if (!(Test-Path -LiteralPath $cargoCycloneDx)) {
    throw '[tooling] cargo-cyclonedx 0.5.9 is unavailable'
}
if ((& $cargoCycloneDx 'cyclonedx' '--version') -ne 'cargo-cyclonedx-cyclonedx 0.5.9') {
    throw '[tooling] cargo-cyclonedx version changed; review SBOM output first'
}
Assert-ReviewedLockfiles

$rollbackAnchorStoreSource = Get-Content -LiteralPath $rollbackAnchorStore -Raw
foreach ($required in @(
    'PendingSlotFileName',
    'NtSetInformationFile',
    'marker.payload.size() == descriptor.payload_bytes',
    'WriteSlot(descriptor, 1, 0, payload, nullptr)',
    'kProcessFaultAfterSlotOpen',
    'kProcessFaultAfterSlotPartialWrite',
    'kProcessFaultAfterSlotFlush',
    'kProcessFaultAfterSlotRename'
)) {
    if (!$rollbackAnchorStoreSource.Contains($required)) {
        throw "[windows-store-audit] crash-consistency invariant is absent: $required"
    }
}
if ($rollbackAnchorStoreSource.Contains('FILE_OVERWRITE_IF')) {
    throw '[windows-store-audit] pending leaves must be opened and validated before reuse'
}
$windowsProcessMatrixSource = Get-Content -LiteralPath $windowsProcessMatrixScript -Raw
foreach ($required in @(
    'crash-direct-count-partial',
    'crash-direct-count-marker',
    'crash-direct-anchor-marker',
    'crash-direct-anchor-publish',
    'crash-pending-slot-open',
    'crash-pending-slot-partial',
    'crash-pending-slot-flush',
    'crash-pending-slot-rename',
    'crash-promote-slot-partial',
    'crash-promote-slot-flush',
    'crash-promote-slot-rename'
)) {
    if (!$windowsProcessMatrixSource.Contains($required)) {
        throw "[windows-store-audit] process matrix case is absent: $required"
    }
}
$productDurableAdapter = Get-Content -LiteralPath `
    (Join-Path $rustRoot 'src/secure_communication/durable_checkpoint_store.rs') -Raw
foreach ($required in @(
    'load_registered(&key_id, PURPOSE_STORAGE_ROOT, PROTECTION_OS_BOUND)',
    'cvt.secure-comm/sqlcipher-database-key/v1',
    'cvt.secure-comm/provider-anchor-auth-key/v1',
    'cvt.secure-comm/checkpoint-storage-key/v1'
)) {
    if (!$productDurableAdapter.Contains($required)) {
        throw "[device-key-binding-audit] product key schedule is absent: $required"
    }
}
foreach ($forbidden in @(
    'database_key: &[u8; 32]',
    'anchor_key: [u8; 32]',
    'storage_key: [u8;'
)) {
    if ($productDurableAdapter.Contains($forbidden)) {
        throw "[device-key-binding-audit] caller key injection returned: $forbidden"
    }
}

$perlPath = (Resolve-Path -LiteralPath $PerlBin).Path
if ((Get-FileHash -LiteralPath $perlPath -Algorithm SHA256).Hash -ne $expectedPerlSha256) {
    throw '[tooling] Perl executable is not the reviewed Strawberry Perl 5.42.2.1 binary'
}

$previousPath = $env:Path
$previousLcAll = $env:LC_ALL
$previousLang = $env:LANG
$previousSourceDateEpoch = $env:SOURCE_DATE_EPOCH
$previousCargoTargetDir = $env:CARGO_TARGET_DIR
$durableTargetDir = Join-Path $sqlCipherProbe 'target'
$productTargetDir = Join-Path $rustRoot 'target'
try {
    $env:Path = "$(Split-Path -Parent $perlPath);$previousPath"
    $env:LC_ALL = 'C'
    $env:LANG = 'C'
    $env:CARGO_TARGET_DIR = $durableTargetDir
    $perlIdentity = & $perlPath -e 'print join(q{|}, $^O, $^V)'
    if ($LASTEXITCODE -ne 0 -or $perlIdentity -ne 'MSWin32|v5.42.2') {
        throw "[tooling] native Perl identity changed: $perlIdentity"
    }

    Write-Host '[toolchain] reviewed durable provider toolchain'
    Write-Host "perl $perlIdentity"
    & rustc '+1.91.0' '--version'
    & cargo '+1.91.0' '--version'

    Invoke-CargoChecked $probeRoot @(
        '+1.91.0', 'fmt', '--all', '--', '--check'
    ) 'durable-format'
    Invoke-CargoChecked $probeRoot @(
        '+1.91.0', 'test', '--locked', '--', '--test-threads=1'
    ) 'durable-tests-serial'
    Invoke-CargoChecked $probeRoot @(
        '+1.91.0', 'test', '--locked', '--features', 'product-openmls-session',
        '--', '--test-threads=1'
    ) 'durable-product-openmls-tests-serial'
    Invoke-CargoChecked $probeRoot @(
        '+1.91.0', 'test', '--locked',
        'delivery_ratchet_openmls_state_and_exact_capsule_commit_and_reopen_together',
        '--', '--test-threads=1'
    ) 'durable-openmls-delivery-transaction'
    Invoke-CargoChecked $probeRoot @(
        '+1.91.0', 'clippy', '--locked', '--all-targets', '--', '-D', 'warnings'
    ) 'durable-clippy'
    Invoke-CargoChecked $probeRoot @(
        '+1.91.0', 'clippy', '--locked', '--all-targets',
        '--features', 'product-openmls-session', '--', '-D', 'warnings'
    ) 'durable-product-openmls-clippy'
    $env:CARGO_TARGET_DIR = $productTargetDir
    Invoke-CargoChecked $rustRoot @(
        '+1.91.0', 'test', '--locked', '-p', 'cipher-vault-secure-comm-core',
        'secure_communication::storage_transaction', '--', '--test-threads=1'
    ) 'memory-recovery-contract'
    Invoke-CargoChecked $rustRoot @(
        '+1.91.0', 'test', '--locked', 'checkpoint_host', '--', '--test-threads=1'
    ) 'native-checkpoint-host-capability'
    Invoke-CargoChecked $rustRoot @(
        '+1.91.0', 'test', '--locked', 'device_key_host', '--', '--test-threads=1'
    ) 'native-device-key-host-capability'
    Invoke-CargoChecked $rustRoot @(
        '+1.91.0', 'test', '--locked', '-p', 'cipher-vault-crypto-core',
        '--features', 'secure-communication-durable-provider',
        'key_schedule_is_stable', '--', '--test-threads=1'
    ) 'device-bound-durable-key-schedule'
    Invoke-CargoChecked $rustRoot @(
        '+1.91.0', 'test', '--locked', '-p', 'cipher-vault-crypto-core',
        '--features', 'secure-communication-durable-provider',
        'native_durable_checkpoint', '--', '--test-threads=1'
    ) 'product-native-durable-composition'
    Invoke-CargoChecked $rustRoot @(
        '+1.91.0', 'test', '--locked', '-p', 'cipher-vault-crypto-core',
        '--features',
        'secure-communication-durable-provider,secure-communication-openmls-provider',
        'durable_session_job_',
        '--', '--test-threads=1'
    ) 'product-native-openmls-durable-session-transactions'
    Invoke-CargoChecked $rustRoot @(
        '+1.91.0', 'test', '--locked', '-p', 'cipher-vault-crypto-core',
        '--features',
        'secure-communication-durable-provider,secure-communication-openmls-provider',
        'durable_recipient_job_',
        '--', '--test-threads=1'
    ) 'product-native-openmls-durable-recipient-transaction'
    Invoke-CargoChecked $rustRoot @(
        '+1.91.0', 'test', '--locked', 'handle_table', '--', '--test-threads=1'
    ) 'generation-protected-handle-contract'
    Invoke-CargoChecked $rustRoot @(
        '+1.91.0', 'clippy', '--locked', '-p', 'cipher-vault-crypto-core',
        '--all-targets', '--features', 'secure-communication-durable-provider',
        '--', '-D', 'warnings'
    ) 'product-native-composition-clippy'
    Invoke-CargoChecked $rustRoot @(
        '+1.91.0', 'clippy', '--locked', '-p', 'cipher-vault-crypto-core',
        '--all-targets', '--features',
        'secure-communication-durable-provider,secure-communication-openmls-provider',
        '--', '-D', 'warnings'
    ) 'product-native-openmls-durable-clippy'
    $env:CARGO_TARGET_DIR = $durableTargetDir
    Invoke-CargoChecked $windowsProcessProbe @(
        '+1.91.0', 'fmt', '--all', '--', '--check'
    ) 'windows-process-format'
    # The product crate emits rlib/staticlib/cdylib outputs. Never reuse a
    # cross-workspace product artifact whose enabled feature set is ambiguous.
    Invoke-CargoChecked $windowsProcessProbe @(
        '+1.91.0', 'clean', '-p', 'cipher-vault-crypto-core'
    ) 'windows-process-product-isolation'
    Invoke-CargoChecked $windowsProcessProbe @(
        '+1.91.0', 'test', '--locked', '--offline', '-j', '2',
        '--', '--test-threads=1'
    ) 'windows-process-tests'
    Invoke-CargoChecked $windowsProcessProbe @(
        '+1.91.0', 'clippy', '--locked', '--offline', '-j', '2',
        '--all-targets', '--', '-D', 'warnings'
    ) 'windows-process-clippy'
    Invoke-CargoChecked $windowsProcessProbe @(
        '+1.91.0', 'build', '--locked', '--offline', '-j', '2'
    ) 'windows-process-build'
    $windowsProcessExecutable = Join-Path `
        $env:CARGO_TARGET_DIR 'debug/secure-communication-windows-process-probe.exe'
    Invoke-ToolChecked $workspaceRoot 'powershell' @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass',
        '-File', $windowsProcessMatrixScript,
        '-Executable', $windowsProcessExecutable
    ) 'windows-process-kill-matrix'
    Write-Host '[windows-process-feature-audit] exact active dependency graph'
    Push-Location $windowsProcessProbe
    try {
        $windowsProcessTree = @(& cargo '+1.91.0' 'tree' '--locked' `
            '--offline' '-e' 'features') -join [Environment]::NewLine
        if ($LASTEXITCODE -ne 0) {
            throw '[windows-process-feature-audit] cargo tree failed'
        }
    }
    finally {
        Pop-Location
    }
    foreach ($required in @(
        'cipher-vault-crypto-core feature "secure-communication-durable-provider"',
        'secure-communication-durable-provider-probe v0.1.0',
        'secure-communication-openmls-probe v0.1.0',
        'secure-communication-sqlcipher-probe v0.1.0'
    )) {
        if ($windowsProcessTree -notmatch [regex]::Escape($required)) {
            throw "[windows-process-feature-audit] dependency is absent: $required"
        }
    }
    foreach ($forbidden in @(
        'libp2p', 'openmls_rust_crypto', 'hpke-rs', 'libcrux-',
        'ml-kem', 'x-wing', 'ml-dsa'
    )) {
        if ($windowsProcessTree -match [regex]::Escape($forbidden)) {
            throw "[windows-process-feature-audit] forbidden dependency returned: $forbidden"
        }
    }
    Invoke-ToolChecked $workspaceRoot 'dart' @(
        'analyze',
        'lib/src/features/secure_communication/infrastructure/persistence/secure_checkpoint_store.dart',
        'lib/src/features/secure_communication/secure_communication.dart',
        'test/secure_communication/secure_checkpoint_store_test.dart',
        'integration_test/windows_rollback_anchor_test.dart'
    ) 'checkpoint-dart-analyze'
    Invoke-ToolChecked $workspaceRoot 'flutter' @(
        'test', 'test/secure_communication/secure_checkpoint_store_test.dart',
        '--timeout', '30s'
    ) 'checkpoint-dart-tests'
    Invoke-ToolChecked $workspaceRoot 'flutter' @(
        'test', 'integration_test/windows_rollback_anchor_test.dart',
        '-d', 'windows', '--timeout', '3m'
    ) 'checkpoint-windows-runner'

    Write-Host '[feature-audit] exact transactional SQLCipher/OpenMLS graph'
    Push-Location $probeRoot
    try {
        $featureTree = @(& cargo '+1.91.0' 'tree' '--locked' '-e' 'features') -join `
            [Environment]::NewLine
        if ($LASTEXITCODE -ne 0) {
            throw '[feature-audit] cargo tree failed'
        }
    }
    finally {
        Pop-Location
    }
    foreach ($required in @(
        'rusqlite feature "bundled-sqlcipher-vendored-openssl"',
        'libsqlite3-sys feature "bundled-sqlcipher-vendored-openssl"',
        'openssl-sys feature "vendored"',
        'openmls v0.9.0',
        'openmls_sqlite_storage v0.3.0',
        'secure-communication-openmls-probe feature "openmls-api"',
        'libsqlite3-sys v0.35.0',
        'openssl-src v300.6.1+3.6.3',
        'openssl-sys v0.9.117'
    )) {
        if ($featureTree -notmatch [regex]::Escape($required)) {
            throw "[feature-audit] reviewed dependency or feature is absent: $required"
        }
    }
    foreach ($forbidden in @(
        'openmls_rust_crypto',
        'hpke-rs',
        'libcrux-',
        'ml-kem',
        'x-wing',
        'ml-dsa',
        'proc-macro-error2',
        'libp2p',
        'cipher-vault-crypto-core'
    )) {
        if ($featureTree -match [regex]::Escape($forbidden)) {
            throw "[feature-audit] forbidden dependency returned: $forbidden"
        }
    }
    if ($featureTree -notmatch [regex]::Escape('rusqlite feature "bundled"')) {
        throw '[feature-audit] reviewed SQLCipher base-feature relationship changed'
    }
    Write-Host '[feature-audit] bundled is the reviewed base of bundled-sqlcipher, not a fallback result'

    Write-Host '[feature-audit] product-native durable composition graph'
    Push-Location $rustRoot
    try {
        $productTreeArguments = @(
            '+1.91.0', 'tree', '--locked', '-p', 'cipher-vault-crypto-core',
            '--features',
            'secure-communication-durable-provider,secure-communication-openmls-provider',
            '-e', 'features'
        )
        $productFeatureTree = @(& cargo @productTreeArguments) -join `
            [Environment]::NewLine
        if ($LASTEXITCODE -ne 0) {
            throw '[feature-audit] product composition cargo tree failed'
        }
        $productCoreFeatureTree = @(& cargo @productTreeArguments `
            '-i' 'cipher-vault-secure-comm-core') -join [Environment]::NewLine
        if ($LASTEXITCODE -ne 0) {
            throw '[feature-audit] product core inverse feature tree failed'
        }
    }
    finally {
        Pop-Location
    }
    foreach ($required in @(
        'secure-communication-durable-provider-probe v0.1.0',
        'secure-communication-openmls-probe v0.1.0',
        'secure-communication-sqlcipher-probe v0.1.0',
        'rusqlite feature "bundled-sqlcipher-vendored-openssl"',
        'openmls v0.9.0'
    )) {
        if ($productFeatureTree -notmatch [regex]::Escape($required)) {
            throw "[feature-audit] product composition dependency is absent: $required"
        }
    }
    foreach ($required in @(
        'cipher-vault-secure-comm-core feature "openmls-provider"',
        'cipher-vault-crypto-core feature "secure-communication-openmls-provider"',
        'secure-communication-durable-provider-probe feature "product-openmls-session"'
    )) {
        if ($productCoreFeatureTree -notmatch [regex]::Escape($required)) {
            throw "[feature-audit] product composition feature is inactive: $required"
        }
    }
    foreach ($forbidden in @(
        'openmls_rust_crypto', 'hpke-rs', 'libcrux-', 'ml-kem', 'x-wing',
        'ml-dsa', 'proc-macro-error2', 'libp2p'
    )) {
        if ($productFeatureTree -match [regex]::Escape($forbidden)) {
            throw "[feature-audit] forbidden product composition dependency returned: $forbidden"
        }
    }

    Invoke-DenyChecked @('bans', '-A', 'duplicate') 'supply-chain-bans'
    Invoke-DenyChecked @('licenses', '--hide-inclusion-graph') 'supply-chain-licenses'
    Invoke-DenyChecked @('advisories', '--hide-inclusion-graph') 'supply-chain-advisories'
    Invoke-DenyChecked @('sources') 'supply-chain-sources'

    Write-Host '[source-audit] verify the resolved SQLCipher amalgamation'
    Push-Location $probeRoot
    try {
        $metadata = & cargo '+1.91.0' 'metadata' '--locked' '--format-version' '1' |
            ConvertFrom-Json
        if ($LASTEXITCODE -ne 0) {
            throw '[source-audit] cargo metadata failed'
        }
    }
    finally {
        Pop-Location
    }
    $libsqlitePackages = @($metadata.packages | Where-Object {
        $_.name -eq 'libsqlite3-sys' -and $_.version -eq '0.35.0'
    })
    if ($libsqlitePackages.Count -ne 1) {
        throw '[source-audit] resolved libsqlite3-sys package changed'
    }
    $amalgamationPath = Join-Path `
        (Split-Path -Parent $libsqlitePackages[0].manifest_path) `
        'sqlcipher/sqlite3.c'
    if ((Get-FileHash -LiteralPath $amalgamationPath -Algorithm SHA256).Hash -ne
        $expectedAmalgamationSha256) {
        throw '[source-audit] SQLCipher amalgamation hash changed'
    }
    $libsqliteBuildPath = Join-Path `
        (Split-Path -Parent $libsqlitePackages[0].manifest_path) 'build.rs'
    if ((Get-FileHash -LiteralPath $libsqliteBuildPath -Algorithm SHA256).Hash -ne
        $expectedLibsqliteBuildSha256) {
        throw '[source-audit] libsqlite3 build selection logic changed'
    }
    $rusqlitePackages = @($metadata.packages | Where-Object {
        $_.name -eq 'rusqlite' -and $_.version -eq '0.37.0'
    })
    if ($rusqlitePackages.Count -ne 1 -or
        (Get-FileHash -LiteralPath $rusqlitePackages[0].manifest_path -Algorithm SHA256).Hash -ne
            $expectedRusqliteManifestSha256) {
        throw '[source-audit] rusqlite SQLCipher feature definition changed'
    }

    Write-Host '[sbom] regenerate the isolated durable provider inventory'
    $lockHashBefore = (Get-FileHash -LiteralPath $lockPath -Algorithm SHA256).Hash
    $env:SOURCE_DATE_EPOCH = '1788393600'
    & $cargoCycloneDx 'cyclonedx' '--manifest-path' $manifestPath '--target' 'all' `
        '--format' 'json' '--spec-version' '1.5' `
        '--override-filename' 'evidence/durable-provider-windows-x64'
    if ($LASTEXITCODE -ne 0) {
        throw '[sbom] CycloneDX generation failed'
    }
    if ((Get-FileHash -LiteralPath $lockPath -Algorithm SHA256).Hash -ne $lockHashBefore) {
        throw '[sbom] generation changed the locked graph'
    }
    $sbomPath = Join-Path $PSScriptRoot 'durable-provider-windows-x64.json'
    $datedSbomPath = Join-Path $PSScriptRoot 'durable-provider-windows-x64-20260903.json'
    $sbom = Get-Content -LiteralPath $sbomPath -Raw | ConvertFrom-Json
    if ($sbom.bomFormat -ne 'CycloneDX' -or $sbom.specVersion -ne '1.5' -or
        $sbom.metadata.component.name -ne 'secure-communication-durable-provider-probe' -or
        @($sbom.components).Count -ne 169) {
        throw '[sbom] generated CycloneDX document failed structural validation'
    }
    $requiredComponents = @{
        'libsqlite3-sys' = '0.35.0'
        'openmls' = '0.9.0'
        'openmls_sqlite_storage' = '0.3.0'
        'openssl-src' = '300.6.1+3.6.3'
        'openssl-sys' = '0.9.117'
        'rusqlite' = '0.37.0'
    }
    foreach ($name in $requiredComponents.Keys) {
        $matches = @($sbom.components | Where-Object { $_.name -eq $name })
        if ($matches.Count -ne 1 -or $matches[0].version -ne $requiredComponents[$name]) {
            throw "[sbom] reviewed component changed: $name"
        }
    }
    foreach ($forbidden in @(
        'openmls_rust_crypto', 'hpke-rs', 'hpke-rs-crypto',
        'hpke-rs-rust-crypto', 'proc-macro-error2'
    )) {
        if (@($sbom.components | Where-Object { $_.name -eq $forbidden }).Count -ne 0) {
            throw "[sbom] forbidden component returned: $forbidden"
        }
    }
    if ((Get-FileHash -LiteralPath $sbomPath -Algorithm SHA256).Hash -ne
        (Get-FileHash -LiteralPath $datedSbomPath -Algorithm SHA256).Hash) {
        throw '[sbom] dated evidence does not match the reproducible inventory'
    }
    Assert-ReviewedLockfiles

    Write-Warning '[platform] power-loss/directory-fsync, disk-full, VirtualLock stress, and non-Windows runtime gates remain open'
    Write-Warning '[checkpoint] the device-bound OpenMLS/durable native-job candidate is verified, but default product adoption, Dart capability enablement, cross-platform durability and release evidence remain open'
    Write-Host '[result] PASS: Windows DPAPI/native coordinator/SQLCipher operation and slot-crash candidate reproduced; product remains NO-GO'
}
finally {
    $env:Path = $previousPath
    $env:LC_ALL = $previousLcAll
    $env:LANG = $previousLang
    $env:SOURCE_DATE_EPOCH = $previousSourceDateEpoch
    $env:CARGO_TARGET_DIR = $previousCargoTargetDir
}
