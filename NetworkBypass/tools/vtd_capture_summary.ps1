param(
  [Parameter(Mandatory = $false)]
  [string]$CapturesDir = '',

  [Parameter(Mandatory = $false)]
  [string]$OutDir = '',

  [Parameter(Mandatory = $false)]
  [int]$ScanPrefixBytes = 256
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($CapturesDir)) {
  $CapturesDir = Join-Path $scriptRoot '..\proxy_server_output\vtd-proxy\vtd_captures'
}
if ([string]::IsNullOrWhiteSpace($OutDir)) {
  $OutDir = Join-Path $scriptRoot '..\proxy_server_output\vtd-proxy'
}

function ReadPrefixBytesShared([string]$path, [int]$n) {
  $fs = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
  try {
    $n = [Math]::Min($n, [int]$fs.Length)
    $buf = New-Object byte[] $n
    $read = $fs.Read($buf, 0, $n)
    if ($read -lt $n) { return $buf[0..($read-1)] }
    return $buf
  } finally {
    $fs.Dispose()
  }
}

function ParseCaptureUtc([string]$name) {
  # Filename: YYYYMMDD_HHMMSS_microseconds_...
  if ($name -match '^(\d{8})_(\d{6})_(\d{6})_') {
    $d = $Matches[1]
    $t = $Matches[2]
    $mic = $Matches[3]
    $dt = [DateTime]::ParseExact(($d + $t), 'yyyyMMddHHmmss', $null)
    $dt = [DateTime]::SpecifyKind($dt, [DateTimeKind]::Utc)
    $ticks = [int64]$mic * 10 # microseconds -> ticks
    return [DateTimeOffset]::new($dt.AddTicks($ticks))
  }
  return $null
}

function FindBestEpochCandidate([byte[]]$bytes, $captureUtc, [int64]$minEpoch, [int64]$maxEpoch) {
  # Defensive heuristic:
  # - Scan the first N bytes for 32-bit LE values within a plausible epoch window.
  # - Choose the candidate closest to the capture timestamp from the filename.
  # This avoids hardcoding a single offset in this tooling.

  $bestEpoch = $null
  $bestAbsSkew = $null

  $capEpoch = $null
  if ($captureUtc -ne $null) { $capEpoch = ([DateTimeOffset]$captureUtc).ToUnixTimeSeconds() }

  for ($i = 0; $i -le ($bytes.Length - 4); $i++) {
    $v = [int64][BitConverter]::ToUInt32($bytes, $i)
    if ($v -lt $minEpoch -or $v -gt $maxEpoch) { continue }

    if ($capEpoch -eq $null) {
      if ($bestEpoch -eq $null) { $bestEpoch = $v; $bestAbsSkew = 0 }
      continue
    }

    $absSkew = [Math]::Abs([int64]($capEpoch - $v))
    if ($bestAbsSkew -eq $null -or $absSkew -lt $bestAbsSkew) {
      $bestEpoch = $v
      $bestAbsSkew = $absSkew
    }
  }

  return $bestEpoch
}

if (-not (Test-Path $CapturesDir)) {
  throw "CapturesDir not found: $CapturesDir"
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$responseCsv = Join-Path $OutDir 'vtd_response_timestamps.csv'
$responseLengthsCsv = Join-Path $OutDir 'vtd_response_length_distribution.csv'

$responses = Get-ChildItem $CapturesDir -File -Filter '*_record_RESPONSE_*.bin' | Sort-Object Name
if ($responses.Count -eq 0) {
  throw "No response captures found under: $CapturesDir"
}

$captureTimes = @()
foreach ($f in $responses) {
  $t = ParseCaptureUtc $f.Name
  if ($t -ne $null) { $captureTimes += $t }
}
if ($captureTimes.Count -eq 0) {
  throw "Could not parse capture timestamps from filenames under: $CapturesDir"
}
$minCap = ($captureTimes | Measure-Object -Minimum).Minimum
$maxCap = ($captureTimes | Measure-Object -Maximum).Maximum
$minEpochWindow = $minCap.ToUnixTimeSeconds() - (2 * 86400)
$maxEpochWindow = $maxCap.ToUnixTimeSeconds() + (2 * 86400)

$rows = New-Object System.Collections.Generic.List[object]
foreach ($f in $responses) {
  $capUtc = ParseCaptureUtc $f.Name
  $prefix = ReadPrefixBytesShared $f.FullName $ScanPrefixBytes
  $epoch = FindBestEpochCandidate $prefix $capUtc $minEpochWindow $maxEpochWindow

  $embUtc = ''
  if ($epoch -ne $null) {
    $embUtc = [DateTimeOffset]::FromUnixTimeSeconds([int64]$epoch).ToString('u')
  }

  $rows.Add([pscustomobject]@{
    file = $f.Name
    size_bytes = $f.Length
    capture_utc = $(if ($capUtc -ne $null) { $capUtc.ToString('u') } else { '' })
    embedded_epoch = $epoch
    embedded_utc = $embUtc
  }) | Out-Null
}

$rows | Export-Csv -NoTypeInformation -Encoding UTF8 $responseCsv

# Compute deltas between consecutive embedded timestamps (sorted by embedded time)
$withTs = $rows | Where-Object { $_.embedded_epoch -ne $null } | Sort-Object embedded_epoch
$deltaRows = New-Object System.Collections.Generic.List[object]
for ($i = 1; $i -lt $withTs.Count; $i++) {
  $deltaRows.Add([pscustomobject]@{
    prev_file = $withTs[$i-1].file
    curr_file = $withTs[$i].file
    delta_sec = [int]([int64]$withTs[$i].embedded_epoch - [int64]$withTs[$i-1].embedded_epoch)
  }) | Out-Null
}

Write-Host "Wrote: $responseCsv"
Write-Host "Responses: $($responses.Count), With embedded timestamp: $($withTs.Count)"
if ($withTs.Count -gt 0) {
  $epochs = @($withTs | Select-Object -ExpandProperty embedded_epoch)
  $min = ($epochs | Measure-Object -Minimum).Minimum
  $max = ($epochs | Measure-Object -Maximum).Maximum
  Write-Host ("Embedded timestamp range (UTC): {0} .. {1}" -f `
    ([DateTimeOffset]::FromUnixTimeSeconds([int64]$min).ToString('u')), `
    ([DateTimeOffset]::FromUnixTimeSeconds([int64]$max).ToString('u')))
}
if ($deltaRows.Count -gt 0) {
  $stats = $deltaRows.delta_sec | Measure-Object -Minimum -Maximum -Average
  Write-Host ("Delta seconds: min={0} max={1} avg={2}" -f $stats.Minimum, $stats.Maximum, ([Math]::Round($stats.Average, 2)))
  $deltaRows.delta_sec | Group-Object | Sort-Object Count -Descending | Select-Object -First 10 | ForEach-Object {
    Write-Host ("  delta={0}s count={1}" -f $_.Name, $_.Count)
  }
}

# Response length distribution
$responses | Group-Object Length | Sort-Object Count -Descending | ForEach-Object {
  [pscustomobject]@{ size_bytes = [int]$_.Name; count = [int]$_.Count }
} | Export-Csv -NoTypeInformation -Encoding UTF8 $responseLengthsCsv
Write-Host "Wrote: $responseLengthsCsv"
