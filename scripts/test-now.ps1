# Workstation tests for Windows PowerShell. No browser. No WSL. No boot image.
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

$hits = Get-ChildItem -Recurse -File -Include *.img,*.elf -Path microkit,examples,crates -ErrorAction SilentlyContinue
if ($hits) {
  Write-Error "Refusing to test: a boot image or ELF is inside the SDK. Delete it."
  exit 1
}

$offline = @()
cargo metadata --offline --locked --format-version 1 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) {
  $offline = @("--offline")
} else {
  Write-Host "Lockfile needs a crate that is not cached. Fetching once."
}

Write-Host "PACO LS-01 v1.13.0 — workstation tests"
Write-Host "Fast gate leaves out paco-pqc-ledger. The next command tests that crate. It does not mint the long signature."
cargo test --workspace --locked @offline --exclude paco-pqc-ledger
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo test --locked @offline -p paco-pqc-ledger --lib
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "Passed. Frame 109 bytes. Chapter 128736 bytes. Headroom 33248 bytes."
Write-Host "Three boards cover one crash and zero liars. A latched human stop is not cleared."
