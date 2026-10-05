param(
    [string]$Binary = 'target/release/coldctl-archive.exe',
    [string]$Storage = '.verification/archive-1m',
    [ValidateRange(1024, 65535)][int]$Port = 18084
)
$ErrorActionPreference = 'Stop'
$projectDirectory = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $projectDirectory
$previousToken = $env:COLDCTL_GATEWAY_SMOKE_TOKEN
$serverProcess = $null
try {
    $binaryPath = (Resolve-Path -LiteralPath $Binary).Path
    $storagePath = (Resolve-Path -LiteralPath $Storage).Path
    $runDirectory = Join-Path $projectDirectory ('.verification/smoke-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $runDirectory
    $stateDirectory = Join-Path $runDirectory 'state'
    $configPath = Join-Path $runDirectory 'smoke.toml'
    $env:COLDCTL_GATEWAY_SMOKE_TOKEN = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    $configuration = @"
storage = $($storagePath | ConvertTo-Json -Compress)
state_dir = $($stateDirectory | ConvertTo-Json -Compress)
[server]
listen = "127.0.0.1:$Port"
[[users]]
name = "smoke"
token_env = "COLDCTL_GATEWAY_SMOKE_TOKEN"
tenants = ["demo"]
admin = true
"@
    [IO.File]::WriteAllText($configPath, $configuration)
    & $binaryPath --config $configPath config check
    if ($LASTEXITCODE -ne 0) { throw 'Configuration check failed' }
    & $binaryPath --config $configPath verify
    if ($LASTEXITCODE -ne 0) { throw 'Footer verification failed' }
    $serverProcess = Start-Process -FilePath $binaryPath -ArgumentList @('--config', ('"' + $configPath + '"'), 'serve') -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $runDirectory 'server.stdout.log') -RedirectStandardError (Join-Path $runDirectory 'server.stderr.log')
    $baseUrl = "http://127.0.0.1:$Port"
    $headers = @{ Authorization = 'Bearer ' + $env:COLDCTL_GATEWAY_SMOKE_TOKEN }
    $healthy = $false
    for ($attempt = 0; $attempt -lt 100; $attempt++) {
        if ($serverProcess.HasExited) { throw ('Server exited: ' + [IO.File]::ReadAllText((Join-Path $runDirectory 'server.stderr.log'))) }
        try { $null = Invoke-RestMethod "$baseUrl/health" -TimeoutSec 2; $healthy = $true; break } catch { Start-Sleep -Milliseconds 100 }
    }
    if (-not $healthy) { throw 'Server did not become healthy' }
    $null = Invoke-WebRequest "$baseUrl/ready" -TimeoutSec 5
    $unauthorized = Invoke-WebRequest "$baseUrl/api/datasets" -SkipHttpErrorCheck
    if ([int]$unauthorized.StatusCode -ne 401) { throw 'Unauthenticated API request was not rejected' }
    $null = Invoke-RestMethod "$baseUrl/api/admin/catalog/refresh" -Method Post -Headers $headers
    $datasets = Invoke-RestMethod "$baseUrl/api/datasets" -Headers $headers
    $dataset = $datasets | Where-Object name -eq 'events' | Select-Object -First 1
    if (-not $dataset -or $dataset.record_count -lt 1000000) { throw 'Expected generated events archive with at least 1M rows' }
    $search = @{ columns = @('id','org_id','severity','created_at'); filters = @(@{ column = 'org_id'; op = '='; values = @(183) }, @{ column = 'created_at'; op = 'BETWEEN'; values = @('2024-02-01','2024-02-28') }) }
    $results = Invoke-RestMethod "$baseUrl/api/datasets/$($dataset.id)/search" -Method Post -Headers $headers -ContentType 'application/json' -Body ($search | ConvertTo-Json -Depth 8 -Compress)
    if ($results.files_selected -ne 1 -or $results.records.Count -eq 0) { throw 'Expected matching records and one selected February file' }
    $first = $results.records[0]
    $record = Invoke-RestMethod "$baseUrl/api/datasets/$($dataset.id)/records/$($first.object_id)/$($first.row)" -Headers $headers
    if ($record.id -ne $first.data.id -or -not $record.payload) { throw 'Full record retrieval failed' }
    $exportRequest = @{ dataset_id = $dataset.id; format = 'csv'; search = $search }
    $job = Invoke-RestMethod "$baseUrl/api/exports" -Method Post -Headers $headers -ContentType 'application/json' -Body ($exportRequest | ConvertTo-Json -Depth 10 -Compress)
    for ($attempt = 0; $attempt -lt 100; $attempt++) {
        $job = Invoke-RestMethod "$baseUrl/api/exports/$($job.id)" -Headers $headers
        if ($job.status -eq 'READY') { break }
        if ($job.status -eq 'FAILED') { throw 'Export failed' }
        Start-Sleep -Milliseconds 100
    }
    if ($job.status -ne 'READY') { throw 'Export did not become ready' }
    $ticket = Invoke-RestMethod "$baseUrl/api/downloads" -Method Post -Headers $headers -ContentType 'application/json' -Body (@{ kind = 'export'; id = $job.id } | ConvertTo-Json -Compress)
    $csvPath = Join-Path $runDirectory 'export.csv'
    $null = Invoke-WebRequest ($baseUrl + $ticket.url) -OutFile $csvPath
    $exportRows = @(Import-Csv -LiteralPath $csvPath)
    if ($exportRows.Count -eq 0 -or (-not $results.truncated -and $exportRows.Count -ne $results.records.Count)) { throw 'Filtered export differs from preview' }
    foreach ($row in $exportRows) {
        if ($row.org_id -ne '183' -or -not $row.created_at.StartsWith('2024-02-')) { throw 'Export contains an unrequested row' }
    }
    $reused = Invoke-WebRequest ($baseUrl + $ticket.url) -SkipHttpErrorCheck
    if ([int]$reused.StatusCode -ne 404) { throw 'Download ticket was reusable' }
    $detail = Invoke-RestMethod "$baseUrl/api/datasets/$($dataset.id)" -Headers $headers
    $original = $detail.objects[0]
    $originalPath = Join-Path $runDirectory 'original.parquet'
    $null = Invoke-WebRequest "$baseUrl/api/datasets/$($dataset.id)/archives/$($original.id)/download" -Headers $headers -OutFile $originalPath
    $sourcePath = Join-Path $storagePath $original.stored.key
    if ((Get-FileHash -LiteralPath $sourcePath).Hash -ne (Get-FileHash -LiteralPath $originalPath).Hash) { throw 'Original archive download was altered' }
    [pscustomobject]@{ status = 'passed'; archive_rows = $dataset.record_count; preview_rows = $results.records.Count; files_selected = $results.files_selected; exported_rows = $exportRows.Count; original_archive_sha256_verified = $true; output_directory = $runDirectory } | ConvertTo-Json
} finally {
    if ($serverProcess -and -not $serverProcess.HasExited) { $serverProcess.Kill(); $serverProcess.WaitForExit() }
    $env:COLDCTL_GATEWAY_SMOKE_TOKEN = $previousToken
    Pop-Location
}
