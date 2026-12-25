#!/bin/bash
# Install Debian/Ubuntu build dependencies for FEMU.
# Please run this script as root.
set -euo pipefail

SYSTEM="$(uname -s)"

if [[ -f /etc/debian_version ]]; then
    apt-get update
    apt-get install -y --no-install-recommends \
        build-essential gcc pkg-config git ninja-build python3 python3-venv \
        libglib2.0-dev libfdt-dev libpixman-1-dev zlib1g-dev libdw-dev \
        libaio-dev liburing-dev libslirp-dev libnuma-dev liblz4-dev \
        libcap-ng-dev libattr1-dev
else
    echo "pkgdep: unsupported system ($SYSTEM); install QEMU deps manually" >&2
    exit 1
fi

echo "===> Dependency installation ... Done!"
