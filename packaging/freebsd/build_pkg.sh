#!/bin/sh
set -eu

if [ "$#" -ne 3 ]; then
    echo "Usage: $0 <version> <bin_path> <out_dir>" >&2
    exit 1
fi

VERSION="$1"
BIN_PATH="$2"
OUT_DIR="$3"

REPO_ROOT="$(pwd)"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

mkdir -p "${OUT_DIR}"

STAGE_DIR="${WORK_DIR}/stage"
TAR_STAGE="${WORK_DIR}/tar/i2p-router-${VERSION}-freebsd14-amd64"
ABI="$(pkg config ABI)"

# Stage portable tarball layout.
mkdir -p "${TAR_STAGE}/certs/reseed" "${TAR_STAGE}/certs/family"
install -m 0755 "${BIN_PATH}" "${TAR_STAGE}/i2p-router"
install -m 0755 "${REPO_ROOT}/packaging/freebsd/i2p_router" "${TAR_STAGE}/i2p_router"
cp "${REPO_ROOT}"/crates/i2p-router/certs/reseed/*.crt "${TAR_STAGE}/certs/reseed/"
cp "${REPO_ROOT}"/crates/i2p-router/certs/family/*.crt "${TAR_STAGE}/certs/family/"
install -m 0644 "${REPO_ROOT}/README.md" "${TAR_STAGE}/README.md"
install -m 0644 "${REPO_ROOT}/LICENSE" "${TAR_STAGE}/LICENSE"

tar -C "${WORK_DIR}/tar" -czf "${OUT_DIR}/i2p-router-${VERSION}-freebsd14-amd64.tar.gz" \
    "i2p-router-${VERSION}-freebsd14-amd64"

# Stage FreeBSD pkg(8) layout.
mkdir -p \
    "${STAGE_DIR}/usr/local/bin" \
    "${STAGE_DIR}/usr/local/etc/rc.d" \
    "${STAGE_DIR}/usr/local/share/i2p-router/certs/reseed" \
    "${STAGE_DIR}/usr/local/share/i2p-router/certs/family" \
    "${STAGE_DIR}/usr/local/share/doc/i2p-router"

install -m 0755 "${BIN_PATH}" "${STAGE_DIR}/usr/local/bin/i2p-router"
install -m 0555 "${REPO_ROOT}/packaging/freebsd/i2p_router" "${STAGE_DIR}/usr/local/etc/rc.d/i2p_router"
cp "${REPO_ROOT}"/crates/i2p-router/certs/reseed/*.crt "${STAGE_DIR}/usr/local/share/i2p-router/certs/reseed/"
cp "${REPO_ROOT}"/crates/i2p-router/certs/family/*.crt "${STAGE_DIR}/usr/local/share/i2p-router/certs/family/"
install -m 0644 "${REPO_ROOT}/README.md" "${STAGE_DIR}/usr/local/share/doc/i2p-router/README.md"
install -m 0644 "${REPO_ROOT}/LICENSE" "${STAGE_DIR}/usr/local/share/doc/i2p-router/LICENSE"

FLATSIZE="$(find "${STAGE_DIR}" -type f -exec stat -f '%z' {} + | awk '{s+=$1} END {print s+0}')"

# Generate plist dynamically with explicit modes for executables.
PLIST="${WORK_DIR}/plist"
{
    echo "@mode 0755"
    echo "/usr/local/bin/i2p-router"
    echo "@mode 0555"
    echo "/usr/local/etc/rc.d/i2p_router"
    echo "@mode 0644"
    (cd "${STAGE_DIR}" && find usr/local/share -type f | sort | sed 's|^|/|')
    echo "@mode"
} > "${PLIST}"

MANIFEST="${WORK_DIR}/+MANIFEST"
cat > "${MANIFEST}" <<EOF
name: "i2p-router"
version: "${VERSION}"
origin: "net-p2p/i2p-router"
comment: "Clean-room Rust implementation of an I2P router"
desc: "Clean-room Rust implementation of an I2P router with NTCP2, SSU2, tunnels, NetDB, SAM/BOB/I2CP bridges, SOCKS5/HTTP proxies, and an embedded web console."
maintainer: "i2p-rust contributors"
www: "https://github.com/i2p-rust/i2p-rust"
abi: "${ABI}"
prefix: "/usr/local"
flatsize: ${FLATSIZE}
licenselogic: "single"
licenses: ["BSD3CLAUSE"]
scripts: {
  post-install: <<EOD
if ! pw groupshow _i2prs >/dev/null 2>&1; then
    pw groupadd _i2prs
fi
if ! pw usershow _i2prs >/dev/null 2>&1; then
    pw useradd _i2prs -g _i2prs -d /var/db/i2p-rs -s /usr/sbin/nologin -c "i2p-rust router"
fi
install -d -m 0750 -o _i2prs -g _i2prs /var/db/i2p-rs
EOD
  post-deinstall: <<EOD
if [ -x /usr/local/etc/rc.d/i2p_router ]; then
    /usr/local/etc/rc.d/i2p_router stop >/dev/null 2>&1 || true
fi
EOD
}
EOF

PKG_OUT="${WORK_DIR}/pkgout"
mkdir -p "${PKG_OUT}"
pkg create -M "${MANIFEST}" -p "${PLIST}" -r "${STAGE_DIR}" -o "${PKG_OUT}"
BUILT_PKG="$(find "${PKG_OUT}" -maxdepth 1 -name '*.pkg' | head -n 1)"
mv "${BUILT_PKG}" "${OUT_DIR}/i2p-router-${VERSION}-freebsd14-amd64.pkg"
