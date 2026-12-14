param([string]$BuildDir = "build/windows-x64", [switch]$SkipTests)
$ErrorActionPreference = 'Stop'

function Invoke-Checked {
    param([string]$Program, [string[]]$Arguments)
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program exited with code $LASTEXITCODE" }
}

if ([string]::IsNullOrWhiteSpace($env:VSCMD_ARG_TGT_ARCH) -or $env:VSCMD_ARG_TGT_ARCH -notin @('x64','amd64')) {
    throw 'Open Developer PowerShell for Visual Studio targeting x64 (or run VsDevCmd.bat -arch=amd64 first).'
}
$Root = Split-Path -Parent $PSScriptRoot
$ConfigTests = if ($SkipTests) { '-DBUILD_TESTING=OFF' } else { '-DBUILD_TESTING=ON' }
$PreviousRustToolchain = $env:RUSTUP_TOOLCHAIN
Push-Location $Root
try {
    Invoke-Checked rustup @('target','add','x86_64-pc-windows-msvc','--toolchain','stable')
    $env:RUSTUP_TOOLCHAIN = 'stable'
    Invoke-Checked cmake @('-S','.','-B',$BuildDir,'-G','Ninja','-DCMAKE_BUILD_TYPE=Release',$ConfigTests)
    Invoke-Checked cmake @('--build',$BuildDir,'--parallel')
    if (-not $SkipTests) {
        Invoke-Checked ctest @('--test-dir',$BuildDir,'--output-on-failure')
    }
} finally {
    $env:RUSTUP_TOOLCHAIN = $PreviousRustToolchain
    Pop-Location
}
