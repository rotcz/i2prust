# Local release packaging

These scripts build the same release artifacts as the `linux`, `windows`, and
`freebsd` jobs in [`.github/workflows/release.yml`](../.github/workflows/release.yml)
from the command line, on the target operating system itself and without GitHub
Actions. Each script builds `i2p-router` with the `release-max` profile, stages
it with `README.md`, `LICENSE`, and the reseed/family certificates, writes the
packages into `dist/`, and regenerates `dist/SHA256SUMS` for every file in
`dist/`.

| OS | Script | Artifacts |
|---|---|---|
| Linux (x86_64, aarch64) | [`linux/build_release.sh`](linux/build_release.sh) | `.tar.gz`, `.deb`, `.rpm` |
| Windows (x86_64) | [`windows/build_release.ps1`](windows/build_release.ps1) | `.zip`, `.msi` (plus the WiX `.wixpdb`) |
| FreeBSD 14 (amd64) | [`freebsd/build_release.sh`](freebsd/build_release.sh) | `.tar.gz`, `.pkg` |

## Version

Without an explicit `--version` / `-Version`, the scripts take the version from
`GITHUB_REF` when it is a `refs/tags/v*` tag, then from an exact `v*` git tag on
`HEAD`, and otherwise from the `version` field in
`crates/i2p-router/Cargo.toml` with a `-dev.<sha7>` suffix. The Windows MSI
uses the numeric prefix before `-` or `+`, as the release workflow does. Pass a
version without the leading `v`.

## Linux

Requires the Rust stable toolchain, OpenSSL headers and `pkg-config`
(`libssl-dev pkg-config` on Debian/Ubuntu), and
[nfpm](https://nfpm.goreleaser.com/docs/install/) (the workflow pins `2.41.3`).
Run from any directory:

```sh
sh packaging/linux/build_release.sh
sh packaging/linux/build_release.sh --version 1.2.3
sh packaging/linux/build_release.sh --arch aarch64
sh packaging/linux/build_release.sh --skip-build
sh packaging/linux/build_release.sh --skip-nfpm    # tar.gz only, no nfpm needed
```

The default architecture is the host one. `--arch aarch64` on an x86_64 host
uses the same cross-compilation settings as the workflow and needs
`gcc-aarch64-linux-gnu`, `libc6-dev-arm64-cross`, `libssl-dev:arm64`, and the
`aarch64-unknown-linux-gnu` Rust target. `NFPM=/path/to/nfpm` overrides the
nfpm binary on `PATH`. Nothing is downloaded by the script.

## Windows

Requires the Rust stable toolchain, Visual Studio Build Tools, and
[WiX v5](https://wixtoolset.org/) for the MSI. The script loads `vcvars64.bat`
(found via `vswhere.exe`, like [`tools/cargo-vs.ps1`](../tools/cargo-vs.ps1))
and builds with a static CRT (`-C target-feature=+crt-static`), so the binary
does not need the VC++ Redistributable. Run from PowerShell:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File packaging\windows\build_release.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File packaging\windows\build_release.ps1 -Version 1.2.3
powershell -NoProfile -ExecutionPolicy Bypass -File packaging\windows\build_release.ps1 -SkipBuild
powershell -NoProfile -ExecutionPolicy Bypass -File packaging\windows\build_release.ps1 -SkipMsi
```

If WiX is not found, pass `-InstallTools` to install it with
`dotnet tool install --global wix --version 5.0.2` (override the version with
`-WixVersion`) or install it manually; `-SkipMsi` builds the zip only. `-OutDir`
selects another output directory. Like the release workflow, WiX writes a
`.wixpdb` next to the `.msi`.

## FreeBSD

Requires FreeBSD 14 on amd64, the Rust stable toolchain, and `pkg(8)`. The
script builds the native binary and delegates packaging to
[`freebsd/build_pkg.sh`](freebsd/build_pkg.sh):

```sh
sh packaging/freebsd/build_release.sh
sh packaging/freebsd/build_release.sh --version 1.2.3
sh packaging/freebsd/build_release.sh --skip-build
```

The script refuses to run on another OS, architecture, or FreeBSD major
version, because the artifact names, the pkg manifest ABI, and the rc script
target FreeBSD 14 amd64.

## SHA256SUMS

Each run rewrites `dist/SHA256SUMS` over all files currently in `dist/`, in the
`sha256sum` format (`<hash>  <file>`), so artifacts from several runs can be
collected in one directory and verified with `sha256sum -c SHA256SUMS`.
