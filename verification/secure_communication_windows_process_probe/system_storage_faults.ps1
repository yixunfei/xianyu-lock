function Assert-ProbeRejected {
    param([string]$Mode, [string]$Database, [string]$Label)
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $result = Invoke-ProbeProcess $Mode $Database
    if ($result.ExitCode -ne 1 -or ($result.Output -join "`n") -notmatch '^FAIL ' -or
        $watch.Elapsed.TotalSeconds -gt 12) {
        throw "[$Label] rejection failed or exceeded 12 seconds"
    }
    Write-Host "[$Label] rejected in $([Math]::Round($watch.Elapsed.TotalSeconds, 2)) seconds"
}

function Invoke-CompetingProcessCase {
    param([string]$Database)
    $ready = [IO.Path]::ChangeExtension($Database, 'ready')
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $script:probeExecutable
    $start.Arguments = (@('hold-write', $Database) | ForEach-Object { ConvertTo-TestProcessArgument $_ }) -join ' '
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $holder = [Diagnostics.Process]::Start($start)
    try {
        $watch = [Diagnostics.Stopwatch]::StartNew()
        while (-not [IO.File]::Exists($ready)) {
            if ($holder.HasExited -or $watch.Elapsed.TotalSeconds -gt 10) {
                throw '[two-process] writer did not acquire the lock in time'
            }
            Start-Sleep -Milliseconds 50
        }
        Assert-ProbeRejected 'recover' $Database 'two-process-writer'
    } finally {
        if (-not $holder.HasExited) { $holder.Kill() }
        if (-not $holder.WaitForExit(5000)) { throw '[two-process] holder did not terminate' }
        $holder.Dispose()
        [IO.File]::Delete($ready)
    }
    Assert-ProbeResult (Invoke-ProbeProcess 'inspect' $Database) 0 `
        'PASS mode=inspect generation=7 action=Current' 'two-process-recover'
}

function Invoke-SystemStorageCases {
    param([string]$TemporaryRoot, [string]$ExistingDatabase)
    Invoke-CompetingProcessCase $ExistingDatabase
    $lock = [IO.File]::Open($ExistingDatabase, 'Open', 'ReadWrite', 'None')
    try { Assert-ProbeRejected 'inspect' $ExistingDatabase 'exclusive-file-lock' }
    finally { $lock.Dispose() }
    Assert-ProbeResult (Invoke-ProbeProcess 'inspect' $ExistingDatabase) 0 `
        'PASS mode=inspect generation=7 action=Current' 'file-lock-recover'

    $directory = [IO.Path]::GetFullPath((Join-Path $TemporaryRoot ('cvt-directory-fault-' + [guid]::NewGuid().ToString('N'))))
    $prefix = [IO.Path]::GetFullPath($TemporaryRoot).TrimEnd('\') + '\'
    if (-not $directory.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -or
        [IO.Directory]::Exists($directory)) { throw 'Invalid isolated storage-fault path' }
    [IO.Directory]::CreateDirectory($directory) | Out-Null
    $database = Join-Path $directory 'session.sqlite3'
    $originalAcl = Get-Acl -LiteralPath $directory
    try {
        Assert-ProbeResult (Invoke-ProbeProcess 'initialize' $database) 0 `
            'PASS mode=initialize before=0 after=1 same_process_recovery=1' 'directory-initialize'
        $originalHash = (Get-FileHash -LiteralPath $database -Algorithm SHA256).Hash
        $deniedAcl = Get-Acl -LiteralPath $directory
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $sid, [Security.AccessControl.FileSystemRights]'WriteData,AppendData',
            [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',
            [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Deny)
        $deniedAcl.AddAccessRule($rule)
        Set-Acl -LiteralPath $directory -AclObject $deniedAcl
        $denied = $false
        try { [IO.File]::WriteAllBytes((Join-Path $directory 'must-not-exist'), [byte[]]@(1)) }
        catch [UnauthorizedAccessException] { $denied = $true }
        if (-not $denied) { throw 'Directory write denial was not enforced' }
        Assert-ProbeRejected 'recover' $database 'directory-write-denied'
        if ((Get-FileHash -LiteralPath $database -Algorithm SHA256).Hash -cne $originalHash) {
            throw 'Denied recovery changed the database'
        }
        Set-Acl -LiteralPath $directory -AclObject $originalAcl
        Assert-ProbeResult (Invoke-ProbeProcess 'inspect' $database) 0 `
            'PASS mode=inspect generation=1 action=Current' 'directory-permission-recovered'
    } finally {
        Set-Acl -LiteralPath $directory -AclObject $originalAcl
        Remove-Item -LiteralPath $directory -Recurse -Force
    }
}
