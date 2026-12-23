#!/bin/sh
# Builds the Linux release artifacts locally, without GitHub Actions, mirroring
# the linux job in .github/workflows/release.yml: a portable tar.gz and, when
# nfpm is available, .deb and .rpm packages, followed by SHA256SUMS.
set -eu

LC_ALL=C
export LC_ALL

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

NFPM_VERSION="2.41.3"

usage() {
    cat <<EOF
Usage: $0 [options]

Builds i2p-router Linux release artifacts into dist/:
  i2p-router-<version>-linux-<arch>.tar.gz
  i2p-router_<version>_<deb-arch>.deb      (unless --skip-nfpm)
  i2p-router-<version>.<arch>.rpm          (unless --skip-nfpm)
  SHA256SUMS                               (for every file in dist/)

Options:
  --version <version>  Explicit version, without a leading "v". Defaults to a
                       v* tag, else the Cargo.toml version with -dev.<sha7>.
  --arch <arch>        x86_64 or aarch64 (also accepts amd64/arm64); defaults
                       to the host architecture.
  --skip-build         Reuse target/<target>/release-max/i2p-router.
  --skip-nfpm          Build only the tar.gz; do not require nfpm.
  -h, --help           Show this help.

Environment:
  NFPM                 Path to the nfpm binary (default: nfpm from PATH).
EOF
}

VERSION=""
ARCH=""
SKIP_BUILD=0
SKIP_NFPM=0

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
        --arch)
            if [ "$#" -lt 2 ]; then
                echo "error: --arch requires a value" >&2
                exit 2
            fi
            ARCH="$2"
            shift 2
            ;;
        --arch=*)
            ARCH="${1#*=}"
            shift
            ;;
        --skip-build)
            SKIP_BUILD=1
            shift
            ;;
        --skip-nfpm)
            SKIP_NFPM=1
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

HOST_ARCH="$(uname -m 2>/dev/null || echo unknown)"
case "${HOST_ARCH}" in
    x86_64|amd64) HOST_ARCH="x86_64" ;;
    aarch64|arm64) HOST_ARCH="aarch64" ;;
esac

if [ -z "${ARCH}" ]; then
    ARCH="${HOST_ARCH}"
fi

case "${ARCH}" in
    x86_64|amd64)
        ARCH_NAME="x86_64"
        DEB_ARCH="amd64"
        TARGET="x86_64-unknown-linux-gnu"
        ;;
    aarch64|arm64)
        ARCH_NAME="aarch64"
        DEB_ARCH="arm64"
        TARGET="aarch64-unknown-linux-gnu"
        ;;
    *)
        echo "error: unsupported architecture '${ARCH}' (expected x86_64 or aarch64)" >&2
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

NFPM_BIN="${NFPM:-nfpm}"
if [ "${SKIP_NFPM}" -eq 0 ] && ! command -v "${NFPM_BIN}" >/dev/null 2>&1; then
    echo "error: nfpm not found (release.yml pins nfpm ${NFPM_VERSION})" >&2
    echo "       install nfpm, set NFPM=/path/to/nfpm, or pass --skip-nfpm for tar.gz only" >&2
    exit 1
fi

if [ "${SKIP_BUILD}" -eq 0 ]; then
    if ! command -v cargo >/dev/null 2>&1; then
        echo "error: cargo not found in PATH; install the Rust stable toolchain" >&2
        exit 1
    fi
    if [ "${ARCH_NAME}" != "${HOST_ARCH}" ]; then
        if [ "${ARCH_NAME}" != "aarch64" ]; then
            echo "error: cross-building ${ARCH_NAME} from ${HOST_ARCH} is not supported" >&2
            exit 1
        fi
        if ! command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
            echo "error: aarch64 cross compiler not found" >&2
            echo "       Debian/Ubuntu: apt install gcc-aarch64-linux-gnu libc6-dev-arm64-cross libssl-dev:arm64" >&2
            exit 1
        fi
        if command -v rustup >/dev/null 2>&1 && \
            ! rustup target list --installed 2>/dev/null | grep -qx "${TARGET}"; then
            echo "error: Rust target ${TARGET} is not installed; run: rustup target add ${TARGET}" >&2
            exit 1
        fi
        CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="aarch64-linux-gnu-gcc"
        CC_aarch64_unknown_linux_gnu="aarch64-linux-gnu-gcc"
        PKG_CONFIG_ALLOW_CROSS="1"
        PKG_CONFIG_PATH="/usr/lib/aarch64-linux-gnu/pkgconfig${PKG_CONFIG_PATH:+:${PKG_CONFIG_PATH}}"
        export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER CC_aarch64_unknown_linux_gnu \
            PKG_CONFIG_ALLOW_CROSS PKG_CONFIG_PATH
    fi
fi

BIN_PATH="target/${TARGET}/release-max/i2p-router"

if [ "${SKIP_BUILD}" -eq 0 ]; then
    echo "==> cargo build --profile release-max --locked -p i2p-router --target ${TARGET}"
    cargo build --profile release-max --locked -p i2p-router --target "${TARGET}"
fi

if [ ! -f "${BIN_PATH}" ]; then
    echo "error: binary not found: ${BIN_PATH} (build it first or drop --skip-build)" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

STAGE_ROOT="${WORK_DIR}/stage"
STAGE_NAME="i2p-router-${VERSION}-linux-${ARCH_NAME}"
STAGE="${STAGE_ROOT}/${STAGE_NAME}"
mkdir -p "${STAGE}/certs/reseed" "${STAGE}/certs/family" dist

install -m 0755 "${BIN_PATH}" "${STAGE}/i2p-router"
install -m 0644 packaging/linux/i2p-router.service "${STAGE}/i2p-router.service"
cp crates/i2p-router/certs/reseed/*.crt "${STAGE}/certs/reseed/"
cp crates/i2p-router/certs/family/*.crt "${STAGE}/certs/family/"
install -m 0644 README.md "${STAGE}/README.md"
install -m 0644 LICENSE "${STAGE}/LICENSE"

echo "==> tar.gz"
tar -C "${STAGE_ROOT}" -czf "dist/i2p-router-${VERSION}-linux-${ARCH_NAME}.tar.gz" "${STAGE_NAME}"

if [ "${SKIP_NFPM}" -eq 0 ]; then
    echo "==> nfpm deb/rpm"
    VERSION="${VERSION}" ARCH="${DEB_ARCH}" BIN_PATH="${BIN_PATH}" \
        "${NFPM_BIN}" package --config packaging/nfpm.yaml --packager deb \
        --target "dist/i2p-router_${VERSION}_${DEB_ARCH}.deb"
    VERSION="${VERSION}" ARCH="${DEB_ARCH}" BIN_PATH="${BIN_PATH}" \
        "${NFPM_BIN}" package --config packaging/nfpm.yaml --packager rpm \
        --target "dist/i2p-router-${VERSION}.${ARCH_NAME}.rpm"
fi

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
