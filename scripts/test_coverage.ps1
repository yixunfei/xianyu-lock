# Flutter emits LCOV line records. Merge shared lines before computing LF/LH.
function Merge-CvtCoverage {
  param([string[]]$Paths, [string]$Destination)
  $files = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
  foreach ($path in $Paths) {
    $source = $null
    $records = 0
    foreach ($line in [IO.File]::ReadLines($path)) {
      if ($line -match '^SF:(.+)$') {
        if ($null -ne $source) { throw "Unterminated LCOV record in $path" }
        $source = $Matches[1]
        if (-not $files.ContainsKey($source)) { $files[$source] = @{} }
      } elseif ($line -match '^DA:(\d+),(\d+)(?:,.*)?$' -and $null -ne $source) {
        $index = [int]$Matches[1]
        $files[$source][$index] = [long]$files[$source][$index] + [long]$Matches[2]
      } elseif ($line -eq 'end_of_record' -and $null -ne $source) {
        $records++
        $source = $null
      } elseif ($line -notmatch '^(?:TN:.*|L[HF]:\d+)?$') {
        throw "Unexpected Flutter LCOV data in $path"
      }
    }
    if ($null -ne $source -or $records -eq 0) { throw "Incomplete LCOV file: $path" }
  }
  $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Destination))
  $temp = $Destination + '.' + [guid]::NewGuid()
  try {
    $writer = [IO.StreamWriter]::new($temp, $false, [Text.UTF8Encoding]::new($false))
    try {
      $writer.NewLine = [string][char]10
      foreach ($source in ($files.Keys | Sort-Object)) {
        $writer.WriteLine("SF:$source")
        $hits = 0
        $lines = $files[$source]
        foreach ($index in ($lines.Keys | Sort-Object)) {
          $writer.WriteLine("DA:$index,$($lines[$index])")
          if ($lines[$index] -gt 0) { $hits++ }
        }
        $writer.WriteLine("LF:$($lines.Count)")
        $writer.WriteLine("LH:$hits")
        $writer.WriteLine('end_of_record')
      }
    } finally { $writer.Dispose() }
    if ([IO.File]::Exists($Destination)) {
      [IO.File]::Replace($temp, $Destination, [NullString]::Value)
    } else {
      [IO.File]::Move($temp, $Destination)
    }
  } finally { [IO.File]::Delete($temp) }
}
