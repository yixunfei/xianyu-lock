#Requires -Version 5.1

<#
.SYNOPSIS
Resets Cipher Vault Toolbox data on the current Windows user profile.

.DESCRIPTION
Deletes only the application's managed support, local-security, document
fallback, and temporary-data roots. Repository files and build artifacts are
never included. The application must be stopped first.

Run without switches for a preview and one explicit confirmation. Use -Force
for an unattended test reset, or -WhatIf for a non-mutating preview.
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
param(
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function ConvertTo-NormalizedAbsolutePath {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $separators = [char[]]@(
        [System.IO.Path]::DirectorySeparatorChar,
        [System.IO.Path]::AltDirectorySeparatorChar
    )
    return [System.IO.Path]::GetFullPath($Path).TrimEnd($separators)
}

function Assert-ManagedTarget {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Target,

        [Parameter(Mandatory = $true)]
        [string]$Root
    )

    $normalizedTarget = ConvertTo-NormalizedAbsolutePath -Path $Target
    $normalizedRoot = ConvertTo-NormalizedAbsolutePath -Path $Root
    $rootPrefix = $normalizedRoot + [System.IO.Path]::DirectorySeparatorChar
    if ($normalizedTarget.Length -le $normalizedRoot.Length -or
        -not $normalizedTarget.StartsWith(
            $rootPrefix,
            [System.StringComparison]::OrdinalIgnoreCase
        )) {
        throw "Refusing unmanaged cleanup target: $normalizedTarget"
    }
    return $normalizedTarget
}

function Remove-ManagedTree {
    param(
        [Parameter(Mandatory = $true)]
        [string]$LiteralPath
    )

    $item = Get-Item -LiteralPath $LiteralPath -Force -ErrorAction Stop
    $isReparsePoint = ($item.Attributes -band
        [System.IO.FileAttributes]::ReparsePoint) -ne 0
    if ($isReparsePoint -or -not $item.PSIsContainer) {
        Remove-Item -LiteralPath $item.FullName -Force -ErrorAction Stop
        return
    }

    foreach ($child in Get-ChildItem -LiteralPath $item.FullName -Force) {
        Remove-ManagedTree -LiteralPath $child.FullName
    }
    Remove-Item -LiteralPath $item.FullName -Force -ErrorAction Stop
}

if ([System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT) {
    throw 'scripts/cleaner.ps1 supports Windows only.'
}

$runningProcesses = @(
    Get-Process -Name 'cipher_vault_toolbox' -ErrorAction SilentlyContinue
)
if ($runningProcesses.Count -gt 0) {
    $processIds = ($runningProcesses | ForEach-Object { $_.Id }) -join ', '
    throw "Cipher Vault Toolbox is running (PID: $processIds). Close it before resetting data."
}

$companyName = 'app.vocabulary'
$productName = [string]::Concat(
    [char]0x54b8,
    [char]0x9c7c,
    [char]0x9501
)
$targets = [System.Collections.Generic.List[object]]::new()

if (-not [string]::IsNullOrWhiteSpace($env:APPDATA)) {
    $targets.Add([pscustomobject]@{
        Label = 'Roaming application support, vaults, settings, logs, and indexes'
        Root = $env:APPDATA
        Path = Join-Path (Join-Path $env:APPDATA $companyName) $productName
    })
}

if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
    $targets.Add([pscustomobject]@{
        Label = 'Local protected rollback-anchor and cache data'
        Root = $env:LOCALAPPDATA
        Path = Join-Path (Join-Path $env:LOCALAPPDATA $companyName) $productName
    })
}

$documents = [Environment]::GetFolderPath(
    [Environment+SpecialFolder]::MyDocuments
)
if (-not [string]::IsNullOrWhiteSpace($documents)) {
    foreach ($directoryName in @('cipher_vault', 'crypto_security')) {
        $targets.Add([pscustomobject]@{
            Label = "Application-managed document fallback: $directoryName"
            Root = $documents
            Path = Join-Path $documents $directoryName
        })
    }
}

$temporaryRoot = [System.IO.Path]::GetTempPath()
foreach ($directoryName in @(
    'cipher_vault',
    'cipher_vault_audio_preview_temp_v1'
)) {
    $targets.Add([pscustomobject]@{
        Label = "Application temporary data: $directoryName"
        Root = $temporaryRoot
        Path = Join-Path $temporaryRoot $directoryName
    })
}

$managedTargets = [System.Collections.Generic.List[object]]::new()
$seen = [System.Collections.Generic.HashSet[string]]::new(
    [System.StringComparer]::OrdinalIgnoreCase
)
foreach ($target in $targets) {
    $validated = Assert-ManagedTarget -Target $target.Path -Root $target.Root
    if ($seen.Add($validated)) {
        $managedTargets.Add([pscustomobject]@{
            Label = $target.Label
            Path = $validated
        })
    }
}

$existingTargets = @(
    $managedTargets | Where-Object {
        Test-Path -LiteralPath $_.Path
    }
)

Write-Host 'Cipher Vault Toolbox reset targets:' -ForegroundColor Cyan
foreach ($target in $managedTargets) {
    $state = if (Test-Path -LiteralPath $target.Path) { 'present' } else { 'absent' }
    Write-Host "  [$state] $($target.Label)"
    Write-Host "           $($target.Path)"
}

if ($existingTargets.Count -eq 0) {
    Write-Host 'No managed application data exists. Nothing to remove.'
    return
}

if (-not $Force -and -not $WhatIfPreference) {
    Write-Warning 'This permanently removes local vaults, settings, rollback anchors, fallback exports, and temporary data.'
    $confirmation = Read-Host 'Type RESET to continue'
    if ($confirmation -cne 'RESET') {
        Write-Host 'Reset cancelled.'
        return
    }
}

$failures = [System.Collections.Generic.List[string]]::new()
foreach ($target in $existingTargets) {
    if (-not $PSCmdlet.ShouldProcess($target.Path, 'Remove managed application data')) {
        continue
    }
    try {
        Remove-ManagedTree -LiteralPath $target.Path
        Write-Host "Removed: $($target.Path)" -ForegroundColor Green
    }
    catch {
        $failures.Add("$($target.Path): $($_.Exception.Message)")
    }
}

if ($failures.Count -gt 0) {
    throw "Reset was incomplete:`n$($failures -join [Environment]::NewLine)"
}

if (-not $WhatIfPreference) {
    Write-Host 'Cipher Vault Toolbox local data reset completed.' -ForegroundColor Green
}
