#Requires -Version 5.1

Set-StrictMode -Version Latest

$script:TestProcessRunnerRoot = $PSScriptRoot

function ConvertTo-TestProcessArgument {
  param(
    [Parameter(Mandatory = $true)]
    [AllowEmptyString()]
    [string]$Value
  )

  if ($Value.Length -eq 0) {
    return '""'
  }
  if ($Value -notmatch '[\s"]') {
    return $Value
  }

  $builder = New-Object System.Text.StringBuilder
  [void]$builder.Append('"')
  $backslashes = 0
  foreach ($character in $Value.ToCharArray()) {
    if ($character -eq [char]0x5c) {
      $backslashes += 1
      continue
    }
    if ($character -eq [char]0x22) {
      [void]$builder.Append(('\' * (($backslashes * 2) + 1)))
      [void]$builder.Append('"')
      $backslashes = 0
      continue
    }
    if ($backslashes -gt 0) {
      [void]$builder.Append(('\' * $backslashes))
      $backslashes = 0
    }
    [void]$builder.Append($character)
  }
  if ($backslashes -gt 0) {
    [void]$builder.Append(('\' * ($backslashes * 2)))
  }
  [void]$builder.Append('"')
  return $builder.ToString()
}

function Get-TestProcessInvocation {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Executable,
    [Parameter(Mandatory = $true)]
    [string[]]$Arguments
  )

  $command = Get-Command $Executable -CommandType Application -ErrorAction Stop |
    Select-Object -First 1
  $commandPath = [string]$command.Source
  if ([string]::IsNullOrWhiteSpace($commandPath)) {
    $commandPath = [string]$command.Path
  }
  if ([string]::IsNullOrWhiteSpace($commandPath)) {
    throw "Unable to resolve executable '$Executable'."
  }

  return [pscustomobject]@{
    FilePath = $commandPath
    ArgumentList = @($Arguments)
  }
}

function Write-TestProcessText {
  param(
    [Parameter(Mandatory = $true)]
    [AllowEmptyString()]
    [string]$Text,
    [switch]$ErrorOutput
  )

  $tag = if ($ErrorOutput) { 'stderr' } else { 'stdout' }
  Write-Information `
    -MessageData $Text `
    -Tags $tag `
    -InformationAction Continue
}

function Publish-TestProcessOutput {
  param(
    [Parameter(Mandatory = $true)]
    [hashtable]$State,
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [Parameter(Mandatory = $true)]
    [string]$Label,
    [switch]$Flush
  )

  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    return
  }
  try {
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try {
      $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::UTF8, $true)
      try { $content = $reader.ReadToEnd() } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
  } catch {
    return
  }
  $offsetKey = $Label + 'Offset'
  $offset = [int]$State[$offsetKey]
  if ($content.Length -lt $offset) {
    $offset = 0
  }
  if ($content.Length -eq $offset) {
    if ($Flush -and $State.LineMode) {
      $pendingKey = $Label + 'Pending'
      if (([string]$State[$pendingKey]).Length -gt 0) {
        if ($Label -eq 'StdErr') {
          Write-TestProcessText `
            -Text ([string]$State[$pendingKey]) `
            -ErrorOutput
        } else {
          Write-TestProcessText -Text ([string]$State[$pendingKey])
        }
        $State[$pendingKey] = ''
      }
    }
    return
  }
  $delta = $content.Substring($offset)
  $State[$offsetKey] = $content.Length
  $State.LastOutputUtc = [DateTime]::UtcNow
  $pendingKey = $Label + 'Pending'
  if ($State.LineMode) {
    $combined = [string]$State[$pendingKey] + $delta
    $consumed = 0
    foreach ($match in [regex]::Matches($combined, '.*?(?:\r\n|\r|\n)')) {
      $line = $match.Value.TrimEnd("`r", "`n")
      if ($Label -eq 'StdErr') {
        Write-TestProcessText -Text $line -ErrorOutput
      } else {
        Write-TestProcessText -Text $line
      }
      $consumed = $match.Index + $match.Length
    }
    $State[$pendingKey] = $combined.Substring($consumed)
    if (-not $Flush) {
      return
    }
    if (([string]$State[$pendingKey]).Length -eq 0) {
      return
    }
    if ($Label -eq 'StdErr') {
      Write-TestProcessText `
        -Text ([string]$State[$pendingKey]) `
        -ErrorOutput
    } else {
      Write-TestProcessText -Text ([string]$State[$pendingKey])
    }
    $State[$pendingKey] = ''
    return
  }
  if ($Label -eq 'StdErr') {
    Write-TestProcessText -Text $delta -ErrorOutput
  } else {
    Write-TestProcessText -Text $delta
  }
}

function Get-CvtProcessSnapshot {
  if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
    Get-CimInstance Win32_Process -ErrorAction Stop
    return
  }
  foreach ($item in (Get-Process -ErrorAction SilentlyContinue)) {
    try {
      $parent = $item.Parent
      if ($null -eq $parent) { continue }
      [pscustomobject]@{
        ParentProcessId = $parent.Id
        ProcessId = $item.Id
        Name = $item.ProcessName
        WorkingSetSize = $item.WorkingSet64
      }
    } catch { continue }
  }
}

function Get-TestProcessTreeSnapshot {
  param(
    [Parameter(Mandatory = $true)]
    [int]$ProcessId
  )

  $lines = New-Object System.Collections.Generic.List[string]
  try {
    $processes = @(Get-CvtProcessSnapshot)
    $byParent = @{}
    foreach ($item in $processes) {
      $parentId = [int]$item.ParentProcessId
      if (-not $byParent.ContainsKey($parentId)) {
        $byParent[$parentId] = New-Object System.Collections.Generic.List[object]
      }
      $byParent[$parentId].Add($item)
    }
    $queue = New-Object System.Collections.Generic.Queue[int]
    $queue.Enqueue($ProcessId)
    while ($queue.Count -gt 0) {
      $current = $queue.Dequeue()
      if (-not $byParent.ContainsKey($current)) {
        continue
      }
      foreach ($child in $byParent[$current]) {
        $lines.Add(('PID {0} {1} ({2} MB)' -f `
            $child.ProcessId,
            $child.Name,
            [math]::Round(([double]$child.WorkingSetSize / 1MB), 1)))
        $queue.Enqueue([int]$child.ProcessId)
      }
    }
  } catch {
    $lines.Add(('Unable to enumerate child processes: ' + $_.Exception.Message))
  }
  if ($lines.Count -eq 0) {
    $lines.Add('No child processes were visible at diagnostic time.')
  }
  return @($lines)
}

function Get-TestProcessActivity {
  param(
    [Parameter(Mandatory = $true)]
    [int]$ProcessId
  )

  $cpuSeconds = 0.0
  $processCount = 0
  try {
    $processes = @(Get-CvtProcessSnapshot)
    $byParent = @{}
    foreach ($item in $processes) {
      $parentId = [int]$item.ParentProcessId
      if (-not $byParent.ContainsKey($parentId)) {
        $byParent[$parentId] = New-Object System.Collections.Generic.List[int]
      }
      $byParent[$parentId].Add([int]$item.ProcessId)
    }
    $queue = New-Object System.Collections.Generic.Queue[int]
    $queue.Enqueue($ProcessId)
    while ($queue.Count -gt 0) {
      $current = $queue.Dequeue()
      $processCount += 1
      try {
        $process = Get-Process -Id $current -ErrorAction Stop
        if ($null -ne $process.CPU) {
          $cpuSeconds += [double]$process.CPU
        }
      } catch {
        # A short-lived child may exit between the WMI and process queries.
      }
      if ($byParent.ContainsKey($current)) {
        foreach ($childId in $byParent[$current]) {
          $queue.Enqueue($childId)
        }
      }
    }
  } catch {
    return [pscustomobject]@{
      CpuSeconds = 0.0
      ProcessCount = 0
    }
  }
  return [pscustomobject]@{
    CpuSeconds = $cpuSeconds
    ProcessCount = $processCount
  }
}

function Stop-TestProcessTree {
  param(
    [Parameter(Mandatory = $true)]
    [int]$ProcessId
  )

  if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
    & taskkill.exe /PID $ProcessId /T /F 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) {
      return
    }
  } else {
    try {
      [Diagnostics.Process]::GetProcessById($ProcessId).Kill($true)
      return
    } catch { }
  }
  try {
    Stop-Process -Id $ProcessId -Force -ErrorAction SilentlyContinue
  } catch {
    # The process may have exited between the timeout check and cleanup.
  }
}

function Invoke-TestProcess {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Executable,
    [string[]]$Arguments = @(),
    [Parameter(Mandatory = $true)]
    [string]$WorkingDirectory,
    [ValidateRange(1, 86400)]
    [int]$TimeoutSeconds = 1800,
    [ValidateRange(0, 86400)]
    [int]$IdleTimeoutSeconds = 300,
    [string]$Description = 'Native test process'
  )

  $invocation = Get-TestProcessInvocation `
    -Executable $Executable `
    -Arguments $Arguments
  $token = [guid]::NewGuid().ToString('N')
  $stdoutPath = Join-Path `
    ([System.IO.Path]::GetTempPath()) `
    ('cipher-vault-test-' + $token + '.stdout.log')
  $stderrPath = $stdoutPath + '.stderr'
  $exitPath = $stdoutPath + '.exit'
  New-Item -ItemType File -Path $stdoutPath,$stderrPath,$exitPath -Force | Out-Null
  $state = @{
    StdOutOffset = 0
    StdErrOffset = 0
    StdOutPending = ''
    StdErrPending = ''
    LineMode = @($Arguments | Where-Object {
        $_ -eq 'json' -or $_ -like '--reporter=json'
      }).Count -gt 0
    LastOutputUtc = [DateTime]::UtcNow
  }
  $lastActivityCheckUtc = [DateTime]::UtcNow
  $lastCpuSeconds = 0.0
  $lastProcessCount = 0
  $process = $null
  $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
  try {
    Write-Host ("Starting {0} (timeout {1}s, idle timeout {2}s)." -f `
        $Description, $TimeoutSeconds, $IdleTimeoutSeconds)
    $onWindows = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
    $program = if (-not $onWindows) { 'pwsh' } elseif ($PSVersionTable.PSEdition -eq 'Core') {
      'pwsh.exe'
    } else { 'powershell.exe' }
    $hostPath = Join-Path $PSHOME $program
    $startOptions = @{}
    if ($onWindows) { $startOptions['WindowStyle'] = 'Hidden' }
    $hostScriptPath = Join-Path `
      $script:TestProcessRunnerRoot `
      'test_process_host.ps1'
    $payloadJson = @{
      executable = $invocation.FilePath
      arguments = @($invocation.ArgumentList)
      workingDirectory = $WorkingDirectory
    } | ConvertTo-Json -Compress
    $payloadBase64 = [Convert]::ToBase64String(
      [Text.Encoding]::UTF8.GetBytes($payloadJson)
    )
    $hostArguments = @(
      '-NoProfile',
      '-NonInteractive',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      $hostScriptPath,
      '-PayloadBase64',
      $payloadBase64,
      '-ExitCodePath',
      $exitPath
    )
    $hostArgumentLine = @($hostArguments | ForEach-Object {
        ConvertTo-TestProcessArgument -Value ([string]$_)
      }) -join ' '
    $process = Start-Process `
      -FilePath $hostPath `
      -ArgumentList @($hostArgumentLine) `
      -WorkingDirectory $WorkingDirectory `
      -RedirectStandardOutput $stdoutPath `
      -RedirectStandardError $stderrPath `
      -PassThru `
      @startOptions

    while (-not $process.HasExited) {
      Publish-TestProcessOutput -State $state -Path $stdoutPath -Label 'StdOut'
      Publish-TestProcessOutput -State $state -Path $stderrPath -Label 'StdErr'
      $nowUtc = [DateTime]::UtcNow
      if (($nowUtc - $lastActivityCheckUtc).TotalSeconds -ge 2) {
        $activity = Get-TestProcessActivity -ProcessId $process.Id
        if ($activity.CpuSeconds -gt ($lastCpuSeconds + 0.05) -or
            $activity.ProcessCount -ne $lastProcessCount) {
          $state.LastOutputUtc = $nowUtc
        }
        $lastCpuSeconds = $activity.CpuSeconds
        $lastProcessCount = $activity.ProcessCount
        $lastActivityCheckUtc = $nowUtc
      }
      $elapsedSeconds = $stopwatch.Elapsed.TotalSeconds
      $idleSeconds = ([DateTime]::UtcNow - [DateTime]$state.LastOutputUtc).TotalSeconds
      if ($elapsedSeconds -ge $TimeoutSeconds -or
          ($IdleTimeoutSeconds -gt 0 -and $idleSeconds -ge $IdleTimeoutSeconds)) {
        $reason = if ($elapsedSeconds -ge $TimeoutSeconds) {
          "overall timeout of $TimeoutSeconds seconds"
        } else {
          "no output for $IdleTimeoutSeconds seconds"
        }
        [Console]::Error.WriteLine(
          ("{0} stopped after {1}; process tree:" -f $Description, $reason)
        )
        foreach ($line in @(Get-TestProcessTreeSnapshot -ProcessId $process.Id)) {
          [Console]::Error.WriteLine('  ' + $line)
        }
        Stop-TestProcessTree -ProcessId $process.Id
        throw "$Description exceeded $reason."
      }
      Start-Sleep -Milliseconds 250
    }
    $process.WaitForExit()
    $process.Refresh()
    Publish-TestProcessOutput -State $state -Path $stdoutPath -Label 'StdOut' -Flush
    Publish-TestProcessOutput -State $state -Path $stderrPath -Label 'StdErr' -Flush
    $exitText = Get-Content -LiteralPath $exitPath -Raw -ErrorAction SilentlyContinue
    $exitMatch = [regex]::Match([string]$exitText, '__CVT_EXIT__(\d+)')
    if (-not $exitMatch.Success) {
      throw "Unable to determine the exit code for $Description."
    }
    return [int]$exitMatch.Groups[1].Value
  } finally {
    $stopwatch.Stop()
    if ($null -ne $process -and -not $process.HasExited) {
      Stop-TestProcessTree -ProcessId $process.Id
    }
    Remove-Item -LiteralPath $stdoutPath,$stderrPath,$exitPath -Force -ErrorAction SilentlyContinue
  }
}
