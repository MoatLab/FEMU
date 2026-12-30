#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Boot a diskless VM with Linux as the client of both local daemons.
set -euo pipefail
qemu=$(realpath "${1:?QEMU binary}")
kernel=$(realpath "${2:?Linux kernel}")
out=$(realpath "${3:?output directory}")
here=$(cd "$(dirname "$0")" && pwd)
bb=${BUSYBOX:-/usr/bin/busybox}
file -L "$bb" | grep -q 'statically linked' || {
    echo 'The guest needs a static busybox.' >&2
    exit 1
}
mkdir -p "$out"
work=$(mktemp -d "$out/transport.XXXXXX")
echo "Guest logs and build products in $work"
root=$work/root
mkdir -p "$root"/{bin,proc,sys,dev,tmp}
cp "$bb" "$root/bin/busybox"
ln -s busybox "$root/bin/sh"
cp "$here/transport-init" "$root/init"
chmod 755 "$root/init"
make -C "$here" all
for daemon in "$here"/{femu-hostd,femu-nvmf}; do
    cp "$daemon" "$root/bin/"
    LC_ALL=C ldd "$daemon" > "$work/ldd"
    if grep -q 'not found' "$work/ldd"; then
        cat "$work/ldd" >&2
        exit 1
    fi
    awk '$2 == "=>" { print $3 } $1 ~ /^\// { print $1 }' "$work/ldd" |
        while read -r lib; do
            cp -L --parents "$lib" "$root/"
        done
done
(cd "$root" && find . | cpio --quiet -o -H newc -R 0:0) |
    gzip -1 > "$work/initrd.gz"
args="console=ttyS0 panic=1 nvme_core.multipath=N femu.transport=1"
timeout 90 "$qemu" -accel "${FEMU_GUEST_ACCEL:-tcg}" -smp 2 -m 768 \
    -nodefaults -display none -serial stdio -no-reboot \
    -kernel "$kernel" -initrd "$work/initrd.gz" \
    -append 'console=ttyS0 panic=1 nvme_core.multipath=N femu.transport=1' |
    stdbuf -oL tr -d '\r' | tee "$work/console"
grep -qx 'PASS /dev/ublkb0' "$work/console"
grep -qx 'PASS /dev/nvme0n1' "$work/console"
grep -qx 'PASS clients' "$work/console"
grep -qx 'PASS reconnect' "$work/console"
grep -qx 'PASS ublk restart' "$work/console"
grep -qx 'PASS interrupted ublk' "$work/console"
grep -qx 'END-TEST' "$work/console"
