param(
    [string]$Package = 'i2p-router',
    [ValidateSet('build', 'test', 'check', 'clippy', 'doc', 'run')][string]$Task = 'build',
    [switch]$AllTargets,
    [string]$Extra = ''
)
# This wrapper runs a cargo command inside the Visual Studio x64 environment, where the linker and SDK paths are set for it.
#
# `cargo build` had begun failing with 'linker `link.exe` not found', because the
# shell and the VS Code task environment had lost the MSVC variables, leaving
# cargo unable to find the linker, LIB, or the Windows SDK. `vcvars64.bat`
# restores all three for the child process, which is the supported way to obtain
# a Visual Studio environment without changing global state.
#
# The environment is per-process, and that is the whole reason
# this wrapper exists: exporting vcvars in one PowerShell session
# and then opening another is the ordinary way to lose it again.
$ErrorActionPreference = 'Stop'
$vcvars = 'C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path $vcvars)) {
    # When the installer's usual location is not found, the script falls back to whatever the installer itself knows about.
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $root = & $vswhere -latest -products * -property installationPath
        if ($root) { $vcvars = Join-Path $root 'VC\Auxiliary\Build\vcvars64.bat' }
    }
}
if (-not (Test-Path $vcvars)) { "vcvars64.bat not found"; exit 1 }

$args = switch ($Task) {
    'build' { 'build' }
    'test' { 'test' }
    'check' { 'check' }
    'clippy' { 'clippy' }
    'doc' { 'doc' }
    'run' { 'run' }
}
# `--workspace` conflicts with `-p`, so the package is selected
# only when Extra does not already select the whole workspace.
if ($Package -and $Extra -notmatch '--workspace') { $args = "$args -p $Package" }
if ($AllTargets) { $args = "$args --all-targets" }
if ($Extra) { $args = "$args $Extra" }
# Extra may already carry the lint gate, along with flags that must precede the `--` separator.
if ($Task -eq 'clippy' -and $Extra -notmatch '-D\s+warnings') { $args = "$args -- -D warnings" }

Write-Host "vcvars: $vcvars" -ForegroundColor DarkGray
Push-Location (Join-Path $PSScriptRoot '..')
try {
    & cmd /c "`"$vcvars`" >nul && cargo $args 2>&1"
    "exit=$LASTEXITCODE"
} finally {
    Pop-Location
}
