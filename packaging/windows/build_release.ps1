<#
.SYNOPSIS
Builds the Windows release artifacts (zip and MSI) locally, without GitHub Actions.

.DESCRIPTION
Mirrors the windows job in .github/workflows/release.yml:
  * builds i2p-router with the release-max profile and a static CRT
  * stages the binary, certificates, README.md and LICENSE
  * writes dist\i2p-router-<version>-windows-x86_64.zip
  * builds dist\i2p-router-<version>-windows-x86_64.msi with WiX v5
  * regenerates dist\SHA256SUMS for every file in dist
#>
[CmdletBinding()]
param(
    [string]$Version = '',
    [string]$OutDir = 'dist',
    [string]$WixVersion = '5.0.2',
    [switch]$SkipBuild,
    [switch]$SkipMsi,
    [switch]$InstallTools
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
Set-Location -LiteralPath $RepoRoot

if ([System.IO.Path]::IsPathRooted($OutDir)) {
    $DistDir = $OutDir
} else {
    $DistDir = Join-Path $RepoRoot $OutDir
}

function Write-Step {
    param([string]$Message)
    Write-Host "==> $Message"
}

function Invoke-NativeCapture {
    param(
        [string]$FilePath,
        [string[]]$Arguments
    )
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $FilePath @Arguments 2>$null
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    if ($code -ne 0) {
        return $null
    }
    return (($output | Out-String).Trim())
}

function Get-CargoPackageVersion {
    $manifest = Join-Path $RepoRoot 'crates\i2p-router\Cargo.toml'
    $line = Select-String -LiteralPath $manifest -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1
    if (-not $line) {
        throw 'Unable to read the package version from crates\i2p-router\Cargo.toml'
    }
    return $line.Matches[0].Groups[1].Value
}

function Resolve-ReleaseVersion {
    if ($Version -ne '') {
        return $Version
    }
    if ($env:GITHUB_REF -like 'refs/tags/v*') {
        return $env:GITHUB_REF.Substring('refs/tags/v'.Length)
    }
    if (Get-Command git -ErrorAction SilentlyContinue) {
        $tag = Invoke-NativeCapture -FilePath 'git' -Arguments @('describe', '--tags', '--exact-match', 'HEAD')
        if ($tag -and $tag.StartsWith('v')) {
            return $tag.Substring(1)
        }
    }
    $base = Get-CargoPackageVersion
    $sha = $null
    if (Get-Command git -ErrorAction SilentlyContinue) {
        $sha = Invoke-NativeCapture -FilePath 'git' -Arguments @('rev-parse', '--short=7', 'HEAD')
        if ($sha) {
            $sha = $sha.Substring(0, [Math]::Min(7, $sha.Length))
        }
    }
    if (-not $sha) {
        $sha = 'local'
    }
    return "$base-dev.$sha"
}

function Find-VcVars {
    $programFilesX86 = [Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
    if ($programFilesX86) {
        $vswhere = Join-Path $programFilesX86 'Microsoft Visual Studio\Installer\vswhere.exe'
        if (Test-Path -LiteralPath $vswhere) {
            $root = Invoke-NativeCapture -FilePath $vswhere -Arguments @('-latest', '-products', '*', '-property', 'installationPath')
            if ($root) {
                $candidate = Join-Path $root 'VC\Auxiliary\Build\vcvars64.bat'
                if (Test-Path -LiteralPath $candidate) {
                    return $candidate
                }
            }
        }
    }
    $fallback = 'C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat'
    if (Test-Path -LiteralPath $fallback) {
        return $fallback
    }
    return $null
}

function Invoke-CargoBuild {
    $cargoArgs = @('build', '--profile', 'release-max', '--locked', '-p', 'i2p-router')
    $quotedArgs = ($cargoArgs | ForEach-Object {
            if ($_ -match '\s') { '"' + $_ + '"' } else { $_ }
        }) -join ' '

    $previousRustflags = [Environment]::GetEnvironmentVariable('RUSTFLAGS', 'Process')
    $env:RUSTFLAGS = '-C target-feature=+crt-static'
    try {
        $vcvars = Find-VcVars
        if ($vcvars) {
            Write-Step "cargo $quotedArgs (static CRT, vcvars: $vcvars)"
            & cmd.exe /c "`"$vcvars`" >nul && cargo $quotedArgs"
            $code = $LASTEXITCODE
        } else {
            Write-Step "cargo $quotedArgs (static CRT; vcvars64.bat not found, using the current MSVC environment)"
            & cargo @cargoArgs
            $code = $LASTEXITCODE
        }
    } finally {
        if ($null -eq $previousRustflags) {
            Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue
        } else {
            $env:RUSTFLAGS = $previousRustflags
        }
    }
    if ($code -ne 0) {
        throw "cargo build failed with exit code $code"
    }
}

function Resolve-Wix {
    $command = Get-Command wix.exe -ErrorAction SilentlyContinue
    if (-not $command) {
        $command = Get-Command wix -ErrorAction SilentlyContinue
    }
    if ($command) {
        return $command.Source
    }
    if ($env:USERPROFILE) {
        $candidate = Join-Path $env:USERPROFILE '.dotnet\tools\wix.exe'
        if (Test-Path -LiteralPath $candidate) {
            return $candidate
        }
    }
    return $null
}

function Write-Sha256Sums {
    param([string]$Directory)
    $files = @(Get-ChildItem -LiteralPath $Directory -File |
            Where-Object { $_.Name -ne 'SHA256SUMS' } |
            Sort-Object -Property Name)
    $lines = @(foreach ($file in $files) {
            $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $file.FullName).Hash.ToLowerInvariant()
            "$hash  $($file.Name)"
        })
    $path = Join-Path $Directory 'SHA256SUMS'
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $text = if ($lines.Count -gt 0) { ($lines -join "`n") + "`n" } else { '' }
    [System.IO.File]::WriteAllText($path, $text, $utf8)
}

$ReleaseVersion = Resolve-ReleaseVersion
if ($ReleaseVersion -notmatch '^[0-9A-Za-z][0-9A-Za-z._+~-]*$') {
    throw "Invalid version '$ReleaseVersion' (allowed: 0-9 A-Z a-z . _ + ~ -)"
}

$MsiVersion = ($ReleaseVersion -split '[-+]')[0]
if (-not $SkipMsi) {
    if ($MsiVersion -notmatch '^\d+(\.\d+){1,2}$') {
        throw "Version '$ReleaseVersion' does not yield a numeric MSI version ($MsiVersion)"
    }
    if ($MsiVersion.Split('.').Count -eq 2) {
        $MsiVersion = "$MsiVersion.0"
    }
}

$wix = $null
if (-not $SkipMsi) {
    $wix = Resolve-Wix
    if (-not $wix) {
        if ($InstallTools) {
            if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
                throw 'dotnet is not installed; install the .NET SDK to get WiX, or pass -SkipMsi'
            }
            Write-Step "dotnet tool install --global wix --version $WixVersion"
            & dotnet tool install --global wix --version $WixVersion
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "dotnet tool install exited with code $LASTEXITCODE; checking for an existing WiX installation"
            }
            $wix = Resolve-Wix
        }
        if (-not $wix) {
            throw (("WiX Toolset {0} is required to build the MSI.`n" +
                    "  Install it with: dotnet tool install --global wix --version {0}`n" +
                    "  or pass -InstallTools, or pass -SkipMsi to build the zip only.") -f $WixVersion)
        }
    }
}

if (-not $SkipBuild) {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw 'cargo not found in PATH; install the Rust stable toolchain'
    }
    Invoke-CargoBuild
}

$BinPath = Join-Path $RepoRoot 'target\release-max\i2p-router.exe'
if (-not (Test-Path -LiteralPath $BinPath)) {
    throw "Binary not found: $BinPath (build it first or drop -SkipBuild)"
}

$ReseedDir = Join-Path $RepoRoot 'crates\i2p-router\certs\reseed'
$FamilyDir = Join-Path $RepoRoot 'crates\i2p-router\certs\family'
$ReseedCerts = @(Get-ChildItem -LiteralPath $ReseedDir -Filter '*.crt' -File)
$FamilyCerts = @(Get-ChildItem -LiteralPath $FamilyDir -Filter '*.crt' -File)
if ($ReseedCerts.Count -eq 0 -or $FamilyCerts.Count -eq 0) {
    throw "Certificate files are missing under $ReseedDir or $FamilyDir"
}

New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
$stage = Join-Path ([System.IO.Path]::GetTempPath()) ("i2p-router-stage-" + [Guid]::NewGuid().ToString('N'))
$tag = "i2p-router-$ReleaseVersion-windows-x86_64"
$zipPath = Join-Path $DistDir "$tag.zip"
$msiPath = Join-Path $DistDir "$tag.msi"

try {
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $stage 'certs\reseed') | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $stage 'certs\family') | Out-Null

    Copy-Item -LiteralPath $BinPath -Destination (Join-Path $stage 'i2p-router.exe')
    Copy-Item -Path (Join-Path $ReseedDir '*.crt') -Destination (Join-Path $stage 'certs\reseed')
    Copy-Item -Path (Join-Path $FamilyDir '*.crt') -Destination (Join-Path $stage 'certs\family')
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'README.md') -Destination (Join-Path $stage 'README.md')
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'LICENSE') -Destination (Join-Path $stage 'LICENSE')

    Write-Step "zip -> $zipPath"
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zipPath -Force

    if (-not $SkipMsi) {
        $wxs = Join-Path $RepoRoot 'packaging\windows\i2p-router.wxs'
        Write-Step "msi -> $msiPath"
        & $wix build $wxs -arch x64 -d "Version=$MsiVersion" -d "StageDir=$stage" -o $msiPath
        if ($LASTEXITCODE -ne 0) {
            throw "wix build failed with exit code $LASTEXITCODE"
        }
    }
} finally {
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Step 'SHA256SUMS'
Write-Sha256Sums -Directory $DistDir

Write-Host ''
Write-Host "Artifacts written to ${DistDir}:"
Get-ChildItem -LiteralPath $DistDir -File |
    Sort-Object -Property Name |
    Format-Table Name, Length -AutoSize |
    Out-String |
    Write-Host
