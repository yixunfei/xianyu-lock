[CmdletBinding()]
param(
    [string]$OutputDirectory = (Join-Path (Get-Location) '.r/benchmarks/robust_video_transcode'),
    [string]$FfmpegPath = 'ffmpeg',
    [string]$FfprobePath = 'ffprobe',
    [switch]$KeepIntermediates
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Get-Command $FfmpegPath -ErrorAction SilentlyContinue)) {
    throw "ffmpeg executable was not found: $FfmpegPath"
}
if (-not (Get-Command $FfprobePath -ErrorAction SilentlyContinue)) {
    throw "ffprobe executable was not found: $FfprobePath"
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$fixtureProject = Join-Path $repoRoot 'rust'
$resolvedOutput = [System.IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Force -Path $resolvedOutput | Out-Null

$workDirectory = Join-Path ([System.IO.Path]::GetTempPath()) (
    'cvt-robust-video-' + [Guid]::NewGuid().ToString('N')
)
New-Item -ItemType Directory -Force -Path $workDirectory | Out-Null
$script:PeakWorkingSetBytes = [int64]0

function ConvertTo-NativeArgument {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value)
    if ($Value.Length -gt 0 -and $Value -notmatch '[\s"]') {
        return $Value
    }
    $builder = [Text.StringBuilder]::new()
    [void]$builder.Append([char]34)
    $backslashes = 0
    foreach ($character in $Value.ToCharArray()) {
        if ($character -eq [char]92) {
            $backslashes++
            continue
        }
        if ($character -eq [char]34) {
            [void]$builder.Append([char]92, 2 * $backslashes + 1)
        } elseif ($backslashes -gt 0) {
            [void]$builder.Append([char]92, $backslashes)
        }
        [void]$builder.Append($character)
        $backslashes = 0
    }
    if ($backslashes -gt 0) {
        [void]$builder.Append([char]92, 2 * $backslashes)
    }
    [void]$builder.Append([char]34)
    return $builder.ToString()
}

function Invoke-External {
    param(
        [Parameter(Mandatory = $true)][string]$FileName,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [string]$WorkingDirectory = $repoRoot
    )

    $resolvedFileName = if ([IO.Path]::IsPathRooted($FileName)) {
        $FileName
    } else {
        (Get-Command $FileName -ErrorAction Stop).Source
    }
    $startInfo = [Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $resolvedFileName
    $startInfo.Arguments = (($Arguments | ForEach-Object {
        ConvertTo-NativeArgument $_
    }) -join ' ')
    $startInfo.WorkingDirectory = $WorkingDirectory
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    try {
        if (-not $process.Start()) {
            throw "External command did not start: $FileName"
        }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        $peakWorkingSetBytes = [int64]0
        while (-not $process.WaitForExit(50)) {
            $process.Refresh()
            $peakWorkingSetBytes = [Math]::Max(
                $peakWorkingSetBytes,
                [Math]::Max(
                    [int64]$process.WorkingSet64,
                    [int64]$process.PeakWorkingSet64
                )
            )
        }
        $process.WaitForExit()
        $process.Refresh()
        $exitCode = $process.ExitCode
        $peakWorkingSetBytes = [Math]::Max(
            $peakWorkingSetBytes,
            [int64]$process.PeakWorkingSet64
        )
        if ($peakWorkingSetBytes -gt $script:PeakWorkingSetBytes) {
            $script:PeakWorkingSetBytes = $peakWorkingSetBytes
        }
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        if ($exitCode -ne 0) {
            throw "External command failed ($exitCode): $FileName $($Arguments -join ' ')`n$stderr"
        }
        return [pscustomobject]@{
            Stdout = $stdout
            Stderr = $stderr
            PeakWorkingSetBytes = $peakWorkingSetBytes
        }
    } finally {
        $process.Dispose()
    }
}

function Invoke-Fixture {
    param([string[]]$Arguments)
    $result = Invoke-External -FileName $fixtureExecutable -Arguments $Arguments `
        -WorkingDirectory $fixtureProject
    $jsonLine = ($result.Stdout -split "`r?`n" | Where-Object { $_ -match '^\s*\{' } | Select-Object -Last 1)
    if (-not $jsonLine) {
        throw "Fixture did not return a JSON result: $($result.Stdout)"
    }
    return $jsonLine | ConvertFrom-Json
}

function Invoke-FixtureScores {
    param([string]$InputPath, [string]$Fps)
    $result = Invoke-External -FileName $fixtureExecutable `
        -Arguments @('score', $InputPath, $Fps) `
        -WorkingDirectory $fixtureProject
    return @($result.Stdout -split "`r?`n" |
        Where-Object { $_ -match '^\s*\{' } |
        ForEach-Object { $_ | ConvertFrom-Json })
}

function Invoke-Encode {
    param(
        [string]$InputPath,
        [string]$OutputPath,
        [int]$InputFps,
        [string[]]$VideoArguments
    )
    $arguments = @(
        '-y', '-loglevel', 'error',
        '-f', 'rawvideo', '-pix_fmt', 'yuv420p', '-s:v', '640x480',
        '-r', $InputFps.ToString(), '-i', $InputPath,
        '-f', 'lavfi', '-i', 'anullsrc=channel_layout=stereo:sample_rate=48000',
        '-t', '10', '-map', '0:v:0', '-map', '1:a:0'
    ) + $VideoArguments + @('-c:a', 'aac', '-b:a', '128k', '-shortest', $OutputPath)
    Invoke-External -FileName $FfmpegPath -Arguments $arguments | Out-Null
}

function Invoke-Transcode {
    param([string]$InputPath, [string]$OutputPath, [string[]]$VideoArguments)
    $arguments = @(
        '-y', '-loglevel', 'error', '-i', $InputPath,
        '-map', '0:v:0', '-map', '0:a:0?', '-c:a', 'copy'
    ) + $VideoArguments + @('-movflags', '+faststart', $OutputPath)
    Invoke-External -FileName $FfmpegPath -Arguments $arguments | Out-Null
}

function Invoke-Decode {
    param([string]$InputPath, [string]$OutputPath)
    Invoke-External -FileName $FfmpegPath -Arguments @(
        '-y', '-loglevel', 'error', '-i', $InputPath,
        '-map', '0:v:0', '-pix_fmt', 'yuv420p', '-f', 'rawvideo', $OutputPath
    ) | Out-Null
}

function Invoke-TransformReference {
    param(
        [string]$InputPath,
        [string]$OutputPath,
        [int]$InputFps,
        [string]$Filter
    )
    Invoke-External -FileName $FfmpegPath -Arguments @(
        '-y', '-loglevel', 'error',
        '-f', 'rawvideo', '-pix_fmt', 'yuv420p', '-s:v', '640x480',
        '-r', $InputFps.ToString(), '-i', $InputPath,
        '-vf', $Filter, '-r', '24', '-pix_fmt', 'yuv420p',
        '-f', 'rawvideo', $OutputPath
    ) | Out-Null
}

function Invoke-QualityMetrics {
    param([string]$DistortedPath, [string]$ReferencePath)
    $commonArguments = @(
        '-f', 'rawvideo', '-pix_fmt', 'yuv420p', '-s:v', '640x480',
        '-r', '24', '-i', $DistortedPath,
        '-f', 'rawvideo', '-pix_fmt', 'yuv420p', '-s:v', '640x480',
        '-r', '24', '-i', $ReferencePath
    )
    $vmafResult = Invoke-External -FileName $FfmpegPath -Arguments (
        @('-hide_banner', '-loglevel', 'info') + $commonArguments +
        @('-lavfi', '[0:v][1:v]libvmaf=n_threads=1', '-f', 'null', '-')
    )
    if ($vmafResult.Stderr -notmatch 'VMAF score:\s+([0-9]+(?:\.[0-9]+)?)') {
        throw 'FFmpeg did not report a VMAF score.'
    }
    $vmaf = [double]::Parse(
        $Matches[1],
        [Globalization.CultureInfo]::InvariantCulture
    )
    $ssimResult = Invoke-External -FileName $FfmpegPath -Arguments (
        @('-hide_banner', '-loglevel', 'info') + $commonArguments +
        @('-lavfi', '[0:v][1:v]ssim', '-f', 'null', '-')
    )
    if ($ssimResult.Stderr -notmatch 'All:([0-9]+(?:\.[0-9]+)?)') {
        throw 'FFmpeg did not report an SSIM score.'
    }
    $ssim = [double]::Parse(
        $Matches[1],
        [Globalization.CultureInfo]::InvariantCulture
    )
    return [pscustomobject]@{ Vmaf = $vmaf; Ssim = $ssim }
}

function Get-FileBytes([string]$Path) {
    return [int64](Get-Item -LiteralPath $Path).Length
}

function Get-FormatFacts([string]$Path) {
    $result = Invoke-External -FileName $FfprobePath -Arguments @(
        '-v', 'error', '-show_entries', 'format=duration,size', '-of', 'json', $Path
    )
    return ($result.Stdout | ConvertFrom-Json).format
}

$fixtureName = if ($env:OS -eq 'Windows_NT') {
    'steganography_robust_video_fixture.exe'
} else {
    'steganography_robust_video_fixture'
}
$fixtureExecutable = Join-Path $fixtureProject (Join-Path 'target/release' $fixtureName)
Invoke-External -FileName 'cargo' -Arguments @(
    'build', '--release', '--quiet', '--bin', 'steganography_robust_video_fixture'
) -WorkingDirectory $fixtureProject | Out-Null

try {
    $embedded24 = Join-Path $workDirectory 'embedded-24.yuv'
    $reference24 = Join-Path $workDirectory 'reference-24.yuv'
    Invoke-Fixture @('embed', $embedded24, $reference24, '24') | Out-Null

    $embedded30 = Join-Path $workDirectory 'embedded-30.yuv'
    $reference30 = Join-Path $workDirectory 'reference-30.yuv'
    Invoke-Fixture @('embed', $embedded30, $reference30, '30') | Out-Null

    $variants = @(
        [pscustomobject]@{ Name = 'h264-crf18'; Input = $embedded24; InputFps = 24; Reference = $reference24; ReferenceFilter = $null; Mode = 'encode'; Args = @('-c:v', 'libx264', '-preset', 'medium', '-crf', '18', '-pix_fmt', 'yuv420p') },
        [pscustomobject]@{ Name = 'h264-crf23'; Input = $embedded24; InputFps = 24; Reference = $reference24; ReferenceFilter = $null; Mode = 'encode'; Args = @('-c:v', 'libx264', '-preset', 'medium', '-crf', '23', '-pix_fmt', 'yuv420p') },
        [pscustomobject]@{ Name = 'h264-crf28'; Input = $embedded24; InputFps = 24; Reference = $reference24; ReferenceFilter = $null; Mode = 'encode'; Args = @('-c:v', 'libx264', '-preset', 'medium', '-crf', '28', '-pix_fmt', 'yuv420p') },
        [pscustomobject]@{ Name = 'h265-crf23'; Input = $embedded24; InputFps = 24; Reference = $reference24; ReferenceFilter = $null; Mode = 'transcode'; Args = @('-c:v', 'libx265', '-preset', 'medium', '-crf', '23', '-pix_fmt', 'yuv420p') },
        [pscustomobject]@{ Name = 'fps30-to-24'; Input = $embedded30; InputFps = 30; Reference = $reference30; ReferenceFilter = 'fps=24'; Mode = 'encode'; Args = @('-c:v', 'libx264', '-preset', 'medium', '-crf', '23', '-vf', 'fps=24', '-pix_fmt', 'yuv420p') },
        [pscustomobject]@{ Name = 'resize75-roundtrip'; Input = $embedded24; InputFps = 24; Reference = $reference24; ReferenceFilter = 'scale=480:360:flags=bicubic,scale=640:480:flags=bicubic'; Mode = 'encode'; Args = @('-c:v', 'libx264', '-preset', 'medium', '-crf', '23', '-vf', 'scale=480:360:flags=bicubic,scale=640:480:flags=bicubic', '-pix_fmt', 'yuv420p') },
        [pscustomobject]@{ Name = 'combined'; Input = $embedded30; InputFps = 30; Reference = $reference30; ReferenceFilter = 'fps=24,scale=480:360:flags=bicubic,scale=640:480:flags=bicubic'; Mode = 'encode'; Args = @('-c:v', 'libx264', '-preset', 'medium', '-crf', '28', '-vf', 'fps=24,scale=480:360:flags=bicubic,scale=640:480:flags=bicubic', '-pix_fmt', 'yuv420p') }
    )

    $records = @()
    foreach ($variant in $variants) {
        $script:PeakWorkingSetBytes = [int64]0
        $mediaPath = Join-Path $workDirectory ($variant.Name + '.mp4')
        $decodedPath = Join-Path $workDirectory ($variant.Name + '.yuv')
        $qualityReferencePath = $variant.Reference
        $started = [DateTime]::UtcNow
        if ($variant.Mode -eq 'encode') {
            Invoke-Encode $variant.Input $mediaPath $variant.InputFps $variant.Args
        } else {
            $source = Join-Path $workDirectory 'h264-crf23.mp4'
            if (-not (Test-Path -LiteralPath $source)) {
                Invoke-Encode $embedded24 $source 24 @('-c:v', 'libx264', '-preset', 'medium', '-crf', '23', '-pix_fmt', 'yuv420p')
            }
            Invoke-Transcode $source $mediaPath $variant.Args
        }
        Invoke-Decode $mediaPath $decodedPath
        if ($null -ne $variant.ReferenceFilter) {
            $qualityReferencePath = Join-Path $workDirectory ($variant.Name + '-reference.yuv')
            Invoke-TransformReference $variant.Reference $qualityReferencePath `
                $variant.InputFps $variant.ReferenceFilter
        }
        $quality = Invoke-QualityMetrics $decodedPath $qualityReferencePath
        $scores = Invoke-FixtureScores $decodedPath '24'
        $bestScore = $scores |
            Where-Object { $null -ne $_.PSObject.Properties['symbols'] } |
            Sort-Object @{ Expression = { [int64]$_.errors + [int64]$_.erasures } } |
            Select-Object -First 1
        $revealError = $null
        try {
            $reveal = Invoke-Fixture @('reveal', $decodedPath, '24')
        } catch {
            $reveal = $null
            $revealError = $_.Exception.Message
        }
        $facts = Get-FormatFacts $mediaPath
        $records += [pscustomobject]@{
            name = $variant.Name
            recovery = $null -ne $reveal -and $reveal.operation -eq 'reveal'
            authenticatedBytes = if ($null -eq $reveal) { 0 } else { [int]$reveal.authenticatedBytes }
            observedSymbols = if ($null -eq $reveal) { 0 } else { [int]$reveal.observedSymbols }
            unknownSymbols = if ($null -eq $reveal) { 0 } else { [int]$reveal.unknownSymbols }
            bestPhaseMicros = if ($null -eq $bestScore) { $null } else { [int]$bestScore.phaseMicros }
            scoreSymbols = if ($null -eq $bestScore) { 0 } else { [int64]$bestScore.symbols }
            scoreErrors = if ($null -eq $bestScore) { 0 } else { [int64]$bestScore.errors }
            scoreErasures = if ($null -eq $bestScore) { 0 } else { [int64]$bestScore.erasures }
            scoreBerPpm = if ($null -eq $bestScore) { $null } else { [int64]$bestScore.berPpm }
            vmaf = $quality.Vmaf
            ssim = $quality.Ssim
            error = $revealError
            outputBytes = Get-FileBytes $mediaPath
            durationSeconds = [double]$facts.duration
            elapsedMilliseconds = [int](([DateTime]::UtcNow - $started).TotalMilliseconds)
            peakWorkingSetBytes = $script:PeakWorkingSetBytes
        }
    }

    $recoveredVariants = @($records | Where-Object { $_.recovery }).Count
    $report = [pscustomobject]@{
        schema = 'cipher-vault/robust-video-transcode-matrix/v1'
        generatedUtc = [DateTime]::UtcNow.ToString('o')
        host = [Environment]::OSVersion.VersionString
        ffmpeg = (Invoke-External -FileName $FfmpegPath -Arguments @('-version')).Stdout.Split("`n")[0].Trim()
        fixture = 'steganography_robust_video_fixture'
        geometry = '640x480 yuv420p'
        recoveredVariants = $recoveredVariants
        totalVariants = $records.Count
        recoveryRateBasisPoints = [int](10000 * $recoveredVariants / $records.Count)
        variants = $records
        limitations = @(
            'This is a development/CI FFmpeg oracle, not Android MediaCodec, AVFoundation, or Media Foundation evidence.',
            'The fixture transport is a deterministic test block; it is not a production user payload.',
            'The matrix does not authorize CLEAN-01 or runtime robust-video capability.'
        )
    }
    $jsonPath = Join-Path $resolvedOutput 'matrix.json'
    $report | ConvertTo-Json -Depth 8 | Set-Content -Encoding utf8 -LiteralPath $jsonPath
    $markdown = @(
        '# Robust-video independent transcode matrix',
        '',
        "Generated: $($report.generatedUtc)",
        '',
        "Recovery: $recoveredVariants/$($records.Count) ($($report.recoveryRateBasisPoints) basis points)",
        '',
        '| Variant | Recovery | Auth bytes | BER ppm | VMAF | SSIM | Peak RSS MiB | Output bytes | Elapsed ms |',
        '|---|---:|---:|---:|---:|---:|---:|---:|---:|'
    )
    foreach ($record in $records) {
        $peakMiB = [Math]::Round($record.peakWorkingSetBytes / 1MB, 2)
        $markdown += "| $($record.name) | $($record.recovery) | $($record.authenticatedBytes) | $($record.scoreBerPpm) | $($record.vmaf) | $($record.ssim) | $peakMiB | $($record.outputBytes) | $($record.elapsedMilliseconds) |"
    }
    $markdown += @('', '## Limitations', '') + ($report.limitations | ForEach-Object { "- $_" })
    $markdown -join "`n" | Set-Content -Encoding utf8 -LiteralPath (Join-Path $resolvedOutput 'matrix.md')
    $report | ConvertTo-Json -Depth 8
    if ($recoveredVariants -ne $records.Count) {
        throw "Robust-video transcode recovery failed for $($records.Count - $recoveredVariants) variant(s)."
    }
} finally {
    if (-not $KeepIntermediates) {
        Remove-Item -LiteralPath $workDirectory -Recurse -Force -ErrorAction SilentlyContinue
    }
}
