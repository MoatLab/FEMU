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
# The ublk interruption and TCP outage tests need uncached I/O.
dd_help=$("$bb" dd --help 2>&1 || true)
if [[ $dd_help != *iflag=direct* ]] ||
   [[ ${FEMU_TRANSPORT_CLUSTER:-0} == 1 && $dd_help != *oflag=direct* ]]; then
    echo 'Set BUSYBOX to a static build with dd direct I/O support.' >&2
    exit 1
fi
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
if [[ ${FEMU_TRANSPORT_CLUSTER:-0} == 1 ]]; then
    cp "$here/cluster-init" "$root/"
    if [[ -n ${FEMU_TRANSPORT_MODULES:-} ]]; then
        mkdir "$root/modules"
        cp "$FEMU_TRANSPORT_MODULES"/*.ko "$root/modules/"
    fi
fi
(cd "$root" && find . | cpio --quiet -o -H newc -R 0:0) |
    gzip -1 > "$work/initrd.gz"
args="console=ttyS0 panic=1 nvme_core.multipath=N femu.transport=1"
if [[ ${FEMU_TRANSPORT_CLUSTER:-0} == 1 ]]; then
    exec python3 -I "$here/transport-cluster.py" "$qemu" "$kernel" \
        "$work" "$args"
fi
timeout 90 "$qemu" -accel "${FEMU_GUEST_ACCEL:-tcg}" -smp 2 -m 768 \
    -nodefaults -display none -serial stdio -no-reboot \
    -kernel "$kernel" -initrd "$work/initrd.gz" \
    -append "$args femu.pace=${FEMU_GUEST_PACE:-0}" |
    stdbuf -oL tr -d '\r' | tee "$work/console"
grep -qx 'PASS /dev/ublkb0' "$work/console"
grep -qx 'PASS /dev/nvme0n1' "$work/console"
grep -qx 'PASS clients' "$work/console"
grep -qx 'PASS reconnect' "$work/console"
grep -qx 'PASS ublk restart' "$work/console"
grep -qx 'PASS interrupted ublk' "$work/console"
grep -qx 'END-TEST' "$work/console"
