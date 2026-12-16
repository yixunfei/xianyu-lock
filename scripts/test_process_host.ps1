#Requires -Version 5.1

param(
  [Parameter(Mandatory = $true)]
  [string]$PayloadBase64,
  [Parameter(Mandatory = $true)]
  [string]$ExitCodePath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$exitCode = 1
try {
  $payloadBytes = [Convert]::FromBase64String($PayloadBase64)
  $payloadJson = [Text.Encoding]::UTF8.GetString($payloadBytes)
  $payload = $payloadJson | ConvertFrom-Json
  $executable = [string]$payload.executable
  $workingDirectory = [string]$payload.workingDirectory
  $arguments = @($payload.arguments | ForEach-Object { [string]$_ })
  if ([string]::IsNullOrWhiteSpace($executable) -or
      [string]::IsNullOrWhiteSpace($workingDirectory)) {
    throw 'Test process payload is incomplete.'
  }

  Push-Location $workingDirectory
  try {
    & $executable @arguments
    $exitCode = [int]$LASTEXITCODE
  } finally {
    Pop-Location
  }
} catch {
  [Console]::Error.WriteLine($_.Exception.Message)
  $exitCode = 1
} finally {
  [IO.File]::WriteAllText(
    $ExitCodePath,
    '__CVT_EXIT__' + $exitCode,
    [Text.Encoding]::ASCII
  )
}

exit $exitCode
