#!/bin/sh
# Builds the FreeBSD 14 amd64 release artifacts locally, without GitHub
# Actions, mirroring the freebsd job in .github/workflows/release.yml: a
# portable tar.gz and a pkg(8) package via build_pkg.sh, followed by SHA256SUMS.
set -eu

LC_ALL=C
export LC_ALL

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

usage() {
    cat <<EOF
Usage: $0 [options]

Builds i2p-router FreeBSD 14 amd64 release artifacts into dist/:
  i2p-router-<version>-freebsd14-amd64.tar.gz
  i2p-router-<version>-freebsd14-amd64.pkg
  SHA256SUMS                               (for every file in dist/)

Options:
  --version <version>  Explicit version, without a leading "v". Defaults to a
                       v* tag, else the Cargo.toml version with -dev.<sha7>.
  --skip-build         Reuse target/release-max/i2p-router.
  -h, --help           Show this help.

Requires FreeBSD 14 on amd64, the Rust stable toolchain, and pkg(8).
EOF
}

VERSION=""
SKIP_BUILD=0

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            if [ "$#" -lt 2 ]; then
                echo "error: --version requires a value" >&2
                exit 2
            fi
            VERSION="$2"
            shift 2
            ;;
        --version=*)
            VERSION="${1#*=}"
            shift
            ;;
        --skip-build)
            SKIP_BUILD=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ "$(uname -s)" != "FreeBSD" ]; then
    echo "error: this script must be run on FreeBSD (it targets FreeBSD 14 amd64)" >&2
    exit 1
fi
if [ "$(uname -m)" != "amd64" ]; then
    echo "error: release artifacts target FreeBSD amd64; detected $(uname -m)" >&2
    exit 1
fi
case "$(uname -r)" in
    14.*) ;;
    *)
        echo "error: release artifacts target FreeBSD 14; detected $(uname -r)" >&2
        exit 1
        ;;
esac

if [ -z "${VERSION}" ]; then
    if [ -n "${GITHUB_REF:-}" ] && [ "${GITHUB_REF#refs/tags/v}" != "${GITHUB_REF}" ]; then
        VERSION="${GITHUB_REF#refs/tags/v}"
    else
        TAG=""
        if command -v git >/dev/null 2>&1; then
            TAG="$(git describe --tags --exact-match HEAD 2>/dev/null || true)"
        fi
        case "${TAG}" in
            v*) VERSION="${TAG#v}" ;;
            *)
                BASE="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' \
                    crates/i2p-router/Cargo.toml | head -n 1)"
                if [ -z "${BASE}" ]; then
                    echo "error: could not read the version from crates/i2p-router/Cargo.toml" >&2
                    exit 1
                fi
                SHA=""
                if command -v git >/dev/null 2>&1; then
                    SHA="$(git rev-parse --short=7 HEAD 2>/dev/null | cut -c1-7 || true)"
                fi
                VERSION="${BASE}-dev.${SHA:-local}"
                ;;
        esac
    fi
fi

case "${VERSION}" in
    ''|*[!0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._+~-]*)
        echo "error: invalid version '${VERSION}' (allowed: 0-9 A-Z a-z . _ + ~ -)" >&2
        exit 1
        ;;
esac

if command -v sha256sum >/dev/null 2>&1; then
    SHA_MODE="sum"
elif command -v sha256 >/dev/null 2>&1; then
    SHA_MODE="bsd"
else
    echo "error: neither sha256sum nor sha256 is available" >&2
    exit 1
fi

if ! command -v pkg >/dev/null 2>&1; then
    echo "error: pkg(8) not found in PATH" >&2
    exit 1
fi

if [ "${SKIP_BUILD}" -eq 0 ] && ! command -v cargo >/dev/null 2>&1; then
    echo "error: cargo not found in PATH; install the Rust stable toolchain" >&2
    exit 1
fi

BIN_PATH="target/release-max/i2p-router"

if [ "${SKIP_BUILD}" -eq 0 ]; then
    echo "==> cargo build --profile release-max --locked -p i2p-router"
    cargo build --profile release-max --locked -p i2p-router
fi

if [ ! -f "${BIN_PATH}" ]; then
    echo "error: binary not found: ${BIN_PATH} (build it first or drop --skip-build)" >&2
    exit 1
fi

echo "==> build_pkg.sh (tar.gz + pkg)"
sh packaging/freebsd/build_pkg.sh "${VERSION}" "${BIN_PATH}" dist

hash_file() {
    if [ "${SHA_MODE}" = "sum" ]; then
        sha256sum "$1" | awk '{print $1}'
    else
        sha256 -q "$1"
    fi
}

(
    cd dist
    : > SHA256SUMS.tmp
    for f in *; do
        [ -f "${f}" ] || continue
        [ "${f}" = "SHA256SUMS" ] && continue
        [ "${f}" = "SHA256SUMS.tmp" ] && continue
        printf '%s  %s\n' "$(hash_file "${f}")" "${f}" >> SHA256SUMS.tmp
    done
    mv SHA256SUMS.tmp SHA256SUMS
)

echo
echo "Artifacts written to dist/:"
ls -lh dist/
