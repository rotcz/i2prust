#!/bin/sh
set -eu

ACTION="${1:-}"
# deb passes "remove" on uninstall; rpm passes "0" on full erase.
if [ "${ACTION}" = "remove" ] || [ "${ACTION}" = "0" ]; then
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl stop i2p-router.service >/dev/null 2>&1 || true
        systemctl disable i2p-router.service >/dev/null 2>&1 || true
    fi
fi
