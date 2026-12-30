#!/bin/bash
# Step 3: place the live VM after guest preparation has started the pollers.
set -e
cd "$(dirname "$0")"
. ./env.sh

QP=$(qemu_pid || true)
[[ $QP =~ ^[0-9]+$ ]] || { echo "no unique live QEMU found" >&2; exit 1; }
case "$GUEST_NODE" in
    0) placement=(--guest-node 0 --io-node 1 --allow-smt) ;;
    1) placement=(--shared-node 1) ;;
    *) echo "GUEST_NODE must be 0 or 1" >&2; exit 1 ;;
esac
sudo python3 -I ../femu-placement.py --pid "$QP" --expected-pairs "$SMP" \
    "${placement[@]}" --apply
for n in 0 1; do echo "  node$n 1G free: $(hp1g_free "$n")"; done
