param(
    [ValidateRange(1, 32)][int]$Jobs = 4,
    [string]$TargetDirectory = 'target'
)
$ErrorActionPreference = 'Stop'
$projectDirectory = Split-Path -Parent $PSScriptRoot
$previousRustFlags = $env:RUSTFLAGS
$previousEncodedFlags = $env:CARGO_ENCODED_RUSTFLAGS
Push-Location -LiteralPath $projectDirectory
try {
    # Static MSVC runtime keeps the Windows deployment to one executable.
    if ($IsWindows -or $env:OS -eq 'Windows_NT') {
        if ($previousEncodedFlags) {
            $env:CARGO_ENCODED_RUSTFLAGS = $previousEncodedFlags + [char]31 + '-C' + [char]31 + 'target-feature=+crt-static'
        } else {
            $env:RUSTFLAGS = ($previousRustFlags + ' -C target-feature=+crt-static').Trim()
        }
    }
    & cargo build --release --locked --offline --all-targets --jobs $Jobs --target-dir $TargetDirectory
    if ($LASTEXITCODE -ne 0) { throw 'Release build failed' }
    $binaryName = if ($IsWindows -or $env:OS -eq 'Windows_NT') { 'coldctl-archive.exe' } else { 'coldctl-archive' }
    Write-Output (Join-Path ([System.IO.Path]::GetFullPath($TargetDirectory)) ('release/' + $binaryName))
} finally {
    $env:RUSTFLAGS = $previousRustFlags
    $env:CARGO_ENCODED_RUSTFLAGS = $previousEncodedFlags
    Pop-Location
}
