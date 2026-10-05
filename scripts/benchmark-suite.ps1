param(
    [string]$Binary = 'target/release/examples/benchmark.exe',
    [string]$OutputDirectory = '.verification',
    [long[]]$Rows = @(1000000, 10000000, 100000000)
)
$ErrorActionPreference = 'Stop'
Push-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
try {
    $binaryPath = (Resolve-Path -LiteralPath $Binary).Path
    $null = New-Item -ItemType Directory -Force -Path $OutputDirectory
    $outputPath = (Resolve-Path -LiteralPath $OutputDirectory).Path
    foreach ($count in $Rows) {
        $archivePath = Join-Path $outputPath "archive-$count"
        if (Test-Path -LiteralPath $archivePath) { throw "Refusing to overwrite $archivePath" }
        $stdoutPath = Join-Path $outputPath "benchmark-$count.jsonl"
        $stderrPath = Join-Path $outputPath "benchmark-$count.stderr.log"
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $process = Start-Process -FilePath $binaryPath -ArgumentList @('--rows', $count, '--output', ('"' + $archivePath + '"')) -WindowStyle Hidden -PassThru -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath
        $peakBytes = 0L
        $cpuSeconds = 0.0
        while (-not $process.HasExited) {
            $process.Refresh()
            try {
                $peakBytes = [Math]::Max($peakBytes, $process.PeakWorkingSet64)
                $cpuSeconds = $process.TotalProcessorTime.TotalSeconds
            } catch { if (-not $process.HasExited) { throw } }
            $null = $process.WaitForExit(1000)
        }
        $process.WaitForExit()
        $timer.Stop()
        if ($process.ExitCode -ne 0) { throw ([IO.File]::ReadAllText($stderrPath)) }
        $metrics = [pscustomobject]@{ rows = $count; wall_seconds = $timer.Elapsed.TotalSeconds; sampled_cpu_seconds = $cpuSeconds; peak_working_set_bytes = $peakBytes; scope = 'generation plus all benchmark operations'; archive_path = $archivePath }
        $metrics | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $outputPath "process-$count.json")
        Get-Content -LiteralPath $stdoutPath
        $metrics | ConvertTo-Json -Compress
    }
} finally { Pop-Location }
