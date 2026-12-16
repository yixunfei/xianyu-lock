param([string]$Address = '')

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'test_process_runner.ps1')

function Get-LanProbeExecutableDigest([string]$Path) {
  $stream = [IO.File]::OpenRead($Path)
  $hasher = [Security.Cryptography.SHA256]::Create()
  try {
    return [BitConverter]::ToString($hasher.ComputeHash($stream)).Replace('-', '').ToLowerInvariant()
  } finally {
    $hasher.Dispose()
    $stream.Dispose()
  }
}
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if ([string]::IsNullOrWhiteSpace($Address)) {
  $addresses = @(Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred |
    Where-Object { $_.IPAddress -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)' })
  if ($addresses.Count -eq 0) { throw 'A local IPv4 interface is required; use -Address explicitly for loopback tests.' }
  $Address = [string]$addresses[0].IPAddress
}
$parsed = [Net.IPAddress]::Parse($Address)
$bind = if ($parsed.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6) { "[${Address}]:0" } else { "${Address}:0" }
$code = Invoke-TestProcess -Executable cargo -Arguments @('build','--manifest-path','rust/Cargo.toml',
  '-p','cipher-vault-secure-comm-lan','--example','lan_probe') -WorkingDirectory $root `
  -TimeoutSeconds 180 -IdleTimeoutSeconds 90 -Description 'LAN two-process probe build'
if ($code -ne 0) { throw "Probe build failed: $code" }
$managed = [IO.Path]::GetFullPath((Join-Path $root '.r/lan-verification'))
$directory = Join-Path $managed ([guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $directory -Force | Out-Null
$executable = Join-Path $root 'rust/target/debug/examples/lan_probe.exe'
$processes = @()
$exitCodes = @{}
$passed = $false
try {
  foreach ($role in @('receive','send')) {
    $arguments = @($role,$bind,$directory) | ForEach-Object { ConvertTo-TestProcessArgument $_ }
    $processes += [pscustomobject]@{
      Role = $role
      Process = Start-Process -FilePath $executable -ArgumentList ($arguments -join ' ') `
        -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $directory "$role.out") `
        -RedirectStandardError (Join-Path $directory "$role.err")
    }
  }
  $deadline = [DateTime]::UtcNow.AddSeconds(45)
  foreach ($entry in $processes) {
    $remaining = [Math]::Max(1, ($deadline - [DateTime]::UtcNow).TotalMilliseconds)
    if (-not $entry.Process.WaitForExit([int]$remaining)) {
      throw "LAN probe exceeded 45 seconds while waiting for $($entry.Role)."
    }
    # WaitForExit does not guarantee that the Process wrapper's cached fields
    # have been refreshed. Read the exit code only after an explicit refresh.
    $entry.Process.Refresh()
    $exitCodes[$entry.Role] = [int]$entry.Process.ExitCode
    if ($exitCodes[$entry.Role] -ne 0) {
      throw "LAN child '$($entry.Role)' failed with exit code $($exitCodes[$entry.Role]). Inspect $directory"
    }
  }
  $results = @('receive','send') | ForEach-Object {
    Get-Content -LiteralPath (Join-Path $directory "$_.out") -Raw | ConvertFrom-Json
  }
  foreach ($result in $results) {
    if (-not $result.realQuic -or -not $result.mdnsMatched -or -not $result.exactBytes) {
      throw 'LAN probe did not prove QUIC, mDNS matching, and exact bytes.'
    }
  }
  [pscustomobject]@{
    ipv6 = $parsed.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6
    loopback = [Net.IPAddress]::IsLoopback($parsed)
    processes = @($processes | ForEach-Object {
      [pscustomobject]@{
        role = $_.Role
        pid = $_.Process.Id
        exitCode = $exitCodes[$_.Role]
        stdout = Join-Path $directory "$($_.Role).out"
        stderr = Join-Path $directory "$($_.Role).err"
      }
    })
    exactBidirectionalQuic = $true
    mdnsBothMatched = $true
    executableSha256 = Get-LanProbeExecutableDigest $executable
  } | ConvertTo-Json -Depth 5 -Compress
  $passed = $true
} finally {
  foreach ($entry in $processes) {
    if (-not $entry.Process.HasExited) { Stop-Process -Id $entry.Process.Id -Force }
    $entry.Process.Dispose()
  }
  if ($passed) {
    $resolved = [IO.Path]::GetFullPath($directory)
    if (-not $resolved.StartsWith($managed + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
      throw 'Refusing cleanup outside LAN verification directory.'
    }
    Remove-Item -LiteralPath $resolved -Recurse -Force
  }
}
