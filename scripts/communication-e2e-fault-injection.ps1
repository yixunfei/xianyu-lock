#Requires -Version 5.1
# F-011 end-to-end fault-injection drill (black-box chaos) for the secure
# communication fixtures. Serial flow per target: capture a pinned-TLS health
# baseline -> Stop-Process kill the script-owned fixture process -> hold an
# impact window -> Start-Process restart -> probe recovery -> assert the 120s
# SLA. Guardrails keep every kill scoped to processes this script started (or
# adopted from a prior interrupted run): owned temp workspace, PID ledger and
# a command-line fingerprint re-checked immediately before each kill.

[CmdletBinding()]
param(
  [ValidateSet('rendezvous', 'relay', 'mailbox', 'proxy')]
  [string[]]$Targets = @('rendezvous', 'relay', 'mailbox'),
  [int]$RecoverySlaSeconds = 120,
  [double]$ImpactWindowSeconds = 2,
  [int]$ProbeTimeoutSeconds = 5,
  [string]$EvidenceDirectory = '.r/security/communication_e2e_fault_injection'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:RepoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$evidence = [IO.Path]::GetFullPath((Join-Path $script:RepoRoot $EvidenceDirectory))
if (-not $evidence.StartsWith($script:RepoRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
  throw 'Evidence must remain inside the workspace.'
}
New-Item -ItemType Directory -Path $evidence -Force | Out-Null

# Ownership is anchored to a dedicated temp directory: only processes whose
# store/work paths live under this directory are eligible targets.
$script:Workspace = Join-Path ([IO.Path]::GetTempPath()) ('cvt-fault-injection-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $script:Workspace -Force | Out-Null
$script:LedgerPath = Join-Path $script:Workspace 'owned-processes.json'
$script:Owned = [ordered]@{}

& python (Join-Path $script:RepoRoot 'test/secure_communication/fixtures/prepare_tls.py')
if ($LASTEXITCODE -ne 0) { throw 'Loopback TLS fixture generation failed.' }
$script:FixturesDirectory = Join-Path $script:RepoRoot '.dart_tool/loopback-tls'
$script:CertificatePath = Join-Path $script:FixturesDirectory 'localhost_certificate.pem'
$script:CertificateKeyPath = Join-Path $script:FixturesDirectory 'localhost_test_key.pem'
foreach ($required in @($script:CertificatePath, $script:CertificateKeyPath)) {
  if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
    throw "Missing TLS fixture material: $required"
  }
}
$script:PinnedCertificate = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($script:CertificatePath)
$script:PythonPath = [string](Get-Command python -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source

function Save-OwnedLedger {
  $rows = @()
  foreach ($entry in $script:Owned.GetEnumerator()) {
    $rows += [pscustomobject]@{
      target = $entry.Value.Target
      pid = $entry.Value.Pid
      startedUtc = $entry.Value.StartedUtc
      store = $entry.Value.Store
      port = $entry.Value.Port
    }
  }
  [IO.File]::WriteAllText($script:LedgerPath, ($rows | ConvertTo-Json -Depth 4), [Text.UTF8Encoding]::new($false))
}

function Test-FixtureCommandLine {
  param([AllowNull()][string]$CommandLine, [Parameter(Mandatory = $true)][string]$StorePath)
  if ([string]::IsNullOrEmpty($CommandLine)) { return $false }
  if ($CommandLine -notlike '*cipher_vault_toolbox\services\*') { return $false }
  # Store paths are unique per scenario generation; an exact (quoted or
  # whitespace-delimited) match proves this fixture belongs to the drill.
  $escaped = [regex]::Escape($StorePath)
  return ($CommandLine -match ('(^|[\s"'']|)' + $escaped + '([\s"'']|$)'))
}

function Get-ProcessFingerprint {
  param([Parameter(Mandatory = $true)][int]$ProcessId)
  $process = Get-Process -Id $ProcessId -ErrorAction Stop
  $cim = Get-CimInstance Win32_Process -Filter "ProcessId = $ProcessId" -ErrorAction Stop
  return [pscustomobject]@{
    ProcessName = [string]$process.ProcessName
    CommandLine = [string]$cim.CommandLine
  }
}

function Wait-PortReleased {
  param([Parameter(Mandatory = $true)][int]$Port, [Parameter(Mandatory = $true)][int]$TimeoutSeconds)
  $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
  while ([DateTime]::UtcNow -lt $deadline) {
    try {
      $client = New-Object System.Net.Sockets.TcpClient
      try {
        $client.Connect('127.0.0.1', $Port)
        $client.Close()
      } finally {
        $client.Dispose()
      }
      Start-Sleep -Milliseconds 200
      continue
    } catch [System.Net.Sockets.SocketException] {
      return $true
    } catch {
      return $true
    }
  }
  return $false
}

function Get-ServiceDefinition {
  param([Parameter(Mandatory = $true)][string]$Target)
  switch ($Target) {
    'rendezvous' {
      return [pscustomobject]@{
        Target = 'rendezvous'
        Port = 9443
        Store = Join-Path $script:Workspace 'rendezvous.sqlite3'
        ScriptPath = Join-Path $script:RepoRoot 'services/secure_rendezvous/server.py'
        WorkingDirectory = Join-Path $script:RepoRoot 'services/secure_rendezvous'
      }
    }
    'relay' {
      return [pscustomobject]@{
        Target = 'relay'
        Port = 8443
        Store = Join-Path $script:Workspace 'relay.sqlite3'
        ScriptPath = Join-Path $script:RepoRoot 'services/secure_ciphertext_service/server.py'
        WorkingDirectory = Join-Path $script:RepoRoot 'services/secure_ciphertext_service'
      }
    }
    'mailbox' {
      return [pscustomobject]@{
        Target = 'mailbox'
        Port = 8444
        Store = Join-Path $script:Workspace 'mailbox.sqlite3'
        ScriptPath = Join-Path $script:RepoRoot 'services/secure_ciphertext_service/server.py'
        WorkingDirectory = Join-Path $script:RepoRoot 'services/secure_ciphertext_service'
      }
    }
    default { return $null }
  }
}

function Start-Fixture {
  param([Parameter(Mandatory = $true)]$Definition)
  foreach ($peer in @($Definition.Target, $null)) {
    # Sequential scenarios reuse the mailbox/relay port; refuse to start while
    # an unknown listener still owns it so a kill can never hit a stranger.
    $existing = Get-NetTCPConnection -LocalPort $Definition.Port -State Listen -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
      throw "Port $($Definition.Port) is still bound by an unknown process; refusing to start $($Definition.Target)."
    }
    break
  }
  $arguments = @(
    '-u', $Definition.ScriptPath,
    '--store', $Definition.Store,
    'serve',
    '--host', '127.0.0.1',
    '--port', [string]$Definition.Port,
    '--certificate', $script:CertificatePath,
    '--key', $script:CertificateKeyPath
  )
  $argumentLine = @($arguments | ForEach-Object { ConvertTo-TestProcessArgument -Value ([string]$_) }) -join ' '
  $process = Start-Process -FilePath $script:PythonPath -ArgumentList $argumentLine `
    -WorkingDirectory $Definition.WorkingDirectory -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput (Join-Path $script:Workspace ($Definition.Target + '.stdout.log')) `
    -RedirectStandardError (Join-Path $script:Workspace ($Definition.Target + '.stderr.log'))
  $script:Owned[$Definition.Target] = [pscustomobject]@{
    Target = $Definition.Target
    Pid = $process.Id
    Process = $process
    Store = $Definition.Store
    Port = $Definition.Port
    StartedUtc = [DateTime]::UtcNow.ToString('o')
    Generation = 0
  }
  Save-OwnedLedger
  return $process
}

function Stop-OwnedFixture {
  param([Parameter(Mandatory = $true)][string]$Target)
  if (-not $script:Owned.Contains($Target)) {
    throw "Guardrail: no owned process recorded for '$Target'; kill refused."
  }
  $entry = $script:Owned[$Target]
  $process = [System.Diagnostics.Process]$entry.Process
  if ($process.HasExited) {
    return [pscustomobject]@{ killed = $false; pid = $entry.Pid; note = 'already exited before kill' }
  }
  # Re-validate identity immediately before the kill: the recorded PID must
  # still be the python fixture serving this scenario's unique store path.
  $fingerprint = Get-ProcessFingerprint -ProcessId $entry.Pid
  $nameMatches = $fingerprint.ProcessName -match '^(python|python3|pythonw)'
  if (-not $nameMatches -or -not (Test-FixtureCommandLine -CommandLine $fingerprint.CommandLine -StorePath $entry.Store)) {
    throw "Guardrail: PID $($entry.Pid) no longer matches the owned $($Target) fixture (name=$($fingerprint.ProcessName)); kill refused."
  }
  Stop-Process -Id $entry.Pid -Force -ErrorAction Stop
  $process.WaitForExit()
  return [pscustomobject]@{ killed = $true; pid = $entry.Pid; note = 'killed after fingerprint re-check' }
}

function Test-ServiceHealth {
  param([Parameter(Mandatory = $true)][int]$Port)
  $result = [ordered]@{ healthy = $false; statusCode = $null; certificateMatch = $false; error = $null }
  try {
    $request = [System.Net.HttpWebRequest]::Create("https://127.0.0.1:$Port/v1/status")
    $request.Method = 'GET'
    $request.Timeout = $script:ProbeTimeoutMs
    $request.ReadWriteTimeout = $script:ProbeTimeoutMs
    $request.ServerCertificateValidationCallback = {
      param($sender, $certificate, $chain, $sslPolicyErrors)
      if ($null -eq $certificate) { return $false }
      $presented = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($certificate)
      return $presented.GetCertHashString() -eq $script:PinnedCertificate.GetCertHashString()
    }
    $response = $request.GetResponse()
    try {
      $result.statusCode = [int]$response.StatusCode
      $result.healthy = ($result.statusCode -eq 204)
      $result.certificateMatch = $true
    } finally {
      $response.Close()
    }
  } catch [System.Net.WebException] {
    $webResponse = $_.Exception.Response
    if ($null -ne $webResponse) {
      $result.statusCode = [int]$webResponse.StatusCode
      $webResponse.Close()
    }
    $result.error = $_.Exception.Message
  } catch {
    $result.error = $_.Exception.Message
  }
  return [pscustomobject]$result
}

function Measure-RecoverySeconds {
  param([Parameter(Mandatory = $true)][int]$Port, [Parameter(Mandatory = $true)][int]$SlaSeconds)
  $started = [DateTime]::UtcNow
  $attempts = 0
  $lastError = $null
  while (([DateTime]::UtcNow - $started).TotalSeconds -lt $SlaSeconds) {
    $attempts += 1
    $probe = Test-ServiceHealth -Port $Port
    if ($probe.healthy) {
      return [pscustomobject]@{
        recovered = $true
        seconds = [Math]::Round((([DateTime]::UtcNow) - $started).TotalSeconds, 3)
        attempts = $attempts
        lastError = $null
      }
    }
    if ($null -ne $probe.error) { $lastError = [string]$probe.error }
    Start-Sleep -Milliseconds 500
  }
  return [pscustomobject]@{
    recovered = $false
    seconds = [Math]::Round($SlaSeconds, 3)
    attempts = $attempts
    lastError = $lastError
  }
}

# Probe cadence and per-request ceiling for both the baseline and recovery polls.
$script:ProbeTimeoutMs = [int]([Math]::Max(1, $ProbeTimeoutSeconds) * 1000)
. (Join-Path $PSScriptRoot 'test_process_runner.ps1')

$results = @()
$skipped = @()
$exitCode = 0
try {
  foreach ($target in $Targets) {
    $definition = Get-ServiceDefinition -Target $target
    if ($null -eq $definition) {
      $skipped += [pscustomobject]@{ target = $target; reason = 'no local fixture in services/ (not applicable)' }
      continue
    }
    $record = [ordered]@{
      target = $target
      port = $definition.Port
      store = $definition.Store.Replace($script:RepoRoot, '<workspace>')
      slaSeconds = $RecoverySlaSeconds
      impactWindowSeconds = $ImpactWindowSeconds
      baseline = $null
      kill = $null
      restartPid = $null
      recovery = $null
      passed = $false
      recordedAtUtc = [DateTime]::UtcNow.ToString('o')
    }

    $process = Start-Fixture -Definition $definition
    $script:Owned[$target].Generation = 1
    Save-OwnedLedger
    $baselineProbe = $null
    $baselineReady = $false
    $baselineDeadline = [DateTime]::UtcNow.AddSeconds(30)
    while ([DateTime]::UtcNow -lt $baselineDeadline) {
      $baselineProbe = Test-ServiceHealth -Port $definition.Port
      if ($baselineProbe.healthy) { $baselineReady = $true; break }
      Start-Sleep -Milliseconds 500
    }
    $record.baseline = [pscustomobject]@{
      ready = $baselineReady
      statusCode = $baselineProbe.statusCode
      pid = $process.Id
    }
    if (-not $baselineReady) {
      $record.kill = [pscustomobject]@{ skipped = 'baseline health probe never returned 204' }
      $results += [pscustomobject]$record
      $exitCode = 1
      continue
    }

    $killInfo = Stop-OwnedFixture -Target $target
    $record.kill = $killInfo
    $released = Wait-PortReleased -Port $definition.Port -TimeoutSeconds 15
    Start-Sleep -Milliseconds ([int]([Math]::Max(0, $ImpactWindowSeconds) * 1000))
    if (-not $released) {
      $record.recovery = [pscustomobject]@{ recovered = $false; seconds = $null; attempts = 0; lastError = 'port still bound after kill' }
      $results += [pscustomobject]$record
      $exitCode = 1
      continue
    }

    $restart = Start-Fixture -Definition $definition
    $script:Owned[$target].Generation = 2
    Save-OwnedLedger
    $record.restartPid = $restart.Id
    $recovery = Measure-RecoverySeconds -Port $definition.Port -SlaSeconds $RecoverySlaSeconds
    $record.recovery = $recovery
    $record.passed = $recovery.recovered
    if (-not $recovery.recovered) { $exitCode = 1 }
    $results += [pscustomobject]$record
  }
} finally {
  foreach ($target in @($script:Owned.Keys)) {
    try {
      $null = Stop-OwnedFixture -Target $target
    } catch {
      Write-Warning "Cleanup for '$target' skipped: $($_.Exception.Message)"
    }
  }
  Save-OwnedLedger
}

$summary = [ordered]@{
  scenario = 'communication-e2e-fault-injection'
  generatedAtUtc = [DateTime]::UtcNow.ToString('o')
  slaSeconds = $RecoverySlaSeconds
  impactWindowSeconds = $ImpactWindowSeconds
  probeTimeoutSeconds = $ProbeTimeoutSeconds
  workspace = $script:Workspace
  results = $results
  skipped = $skipped
}
[IO.File]::WriteAllText((Join-Path $evidence 'fault-injection-results.json'), ($summary | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))

foreach ($item in $results) {
  $state = if ($item.passed) { 'PASS' } else { 'FAIL' }
  $seconds = if ($null -ne $item.recovery -and $null -ne $item.recovery.seconds) { ('{0:n1}s' -f [double]$item.recovery.seconds) } else { 'n/a' }
  Write-Host ('[{0}] {1}: baseline pid={2} kill={3} restart pid={4} recovery={5} ({6})' -f `
      $state, $item.target, $item.baseline.pid, $item.kill.killed, $item.restartPid, $seconds, $item.recovery.attempts)
}
foreach ($item in $skipped) {
  Write-Host ("[SKIP] {0}: {1}" -f $item.target, $item.reason)
}
Write-Host ("Evidence written to {0}" -f (Join-Path $EvidenceDirectory 'fault-injection-results.json'))
exit $exitCode
