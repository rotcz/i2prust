#!/bin/sh
set -eu

USER_NAME="i2p-rs"
GROUP_NAME="i2p-rs"
STATE_DIR="/var/lib/i2p-rs"

if ! getent group "${GROUP_NAME}" >/dev/null 2>&1; then
    if command -v groupadd >/dev/null 2>&1; then
        groupadd --system "${GROUP_NAME}"
    elif command -v addgroup >/dev/null 2>&1; then
        addgroup --system "${GROUP_NAME}"
    fi
fi

if ! id -u "${USER_NAME}" >/dev/null 2>&1; then
    NOLOGIN="$(command -v nologin || echo /usr/sbin/nologin)"
    if [ ! -x "${NOLOGIN}" ]; then
        NOLOGIN="/bin/false"
    fi
    if command -v useradd >/dev/null 2>&1; then
        useradd --system --gid "${GROUP_NAME}" --home-dir "${STATE_DIR}" \
            --no-create-home --shell "${NOLOGIN}" "${USER_NAME}"
    elif command -v adduser >/dev/null 2>&1; then
        adduser --system --ingroup "${GROUP_NAME}" --home "${STATE_DIR}" \
            --no-create-home --shell "${NOLOGIN}" "${USER_NAME}"
    fi
fi

install -d -m 0750 -o "${USER_NAME}" -g "${GROUP_NAME}" "${STATE_DIR}"

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
