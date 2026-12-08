$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw 'Rust/Cargo not found. Use a development machine with Rust stable, Visual Studio C++ Build Tools and Windows SDK installed.'
}
if (-not (Get-Command rustup -ErrorAction SilentlyContinue)) {
    throw 'rustup not found. Install the Windows MSVC Rust toolchain on the authorized development machine.'
}
$target = 'x86_64-pc-windows-msvc'
$dist = Join-Path $PSScriptRoot 'dist'
$exe = Join-Path $dist 'NetworkSwitch1291_1.1.3_Rust_x64.exe'
New-Item -ItemType Directory -Force $dist | Out-Null
if (Test-Path -LiteralPath $exe) { Remove-Item -LiteralPath $exe -Force }
Start-Transcript -Path (Join-Path $dist 'BUILD_RESULT.txt') -Force | Out-Null
try {
    rustc --version
    if ($LASTEXITCODE -ne 0) { throw 'rustc failed' }
    cargo --version
    if ($LASTEXITCODE -ne 0) { throw 'cargo failed' }
    $installed = rustup target list --installed
    if ($LASTEXITCODE -ne 0 -or $installed -notcontains $target) { throw 'Missing x86_64-pc-windows-msvc target. Install on build machine using rustup target add x86_64-pc-windows-msvc.' }
    if (-not (Test-Path -LiteralPath 'Cargo.lock')) {
        cargo generate-lockfile
        if ($LASTEXITCODE -ne 0) { throw 'Dependency resolution failed' }
    }
    cargo check --locked --target $target --all-targets
    if ($LASTEXITCODE -ne 0) { throw 'cargo check failed' }
    cargo test --locked --target $target
    if ($LASTEXITCODE -ne 0) { throw 'cargo test failed' }
    cargo build --locked --release --target $target
    if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
    Copy-Item -LiteralPath "target\$target\release\network-switch1291.exe" -Destination $exe
    Get-FileHash -Algorithm SHA256 -LiteralPath $exe | Format-List
    Write-Host 'BUILD PASSED. Windows GUI and real network acceptance tests are still required.'
} finally {
    Stop-Transcript | Out-Null
}
